import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

/** Trace MEngine FUN_601910b0 calls while replacing external services with scripted stubs. */
public class RunMengineStopHelperProbe extends GhidraScript {
    private static final long ENTRY = 0x601910b0L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc15000L;
    private static final int RAM_SIZE = 0x7000;
    private static final long STACK = 0x9fc1bff0L;
    private static final long STATE = 0x9fc15c88L;
    private static final long HANDLE_CELL = 0x9fc15c0cL;
    private static final long ERROR_STATE = STATE + 3;
    private static final long GENERIC_CALL = 0xbfc11cc4L;
    private static final long[] CALLBACKS = {
        0x60150dd4L, 0x60b50f18L, 0xbfc11cbcL
    };

    private static final class CommandCall {
        private final long[] args;

        private CommandCall(long[] args) {
            this.args = args;
        }
    }

    private Address addr(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private void require(boolean condition, String message) throws Exception {
        if (!condition) {
            throw new Exception(message);
        }
    }

    private long reg(EmulatorHelper emulator, String name) throws Exception {
        return emulator.readRegister(name).longValue() & 0xffffffffL;
    }

    private int byteAt(EmulatorHelper emulator, long address) throws Exception {
        return emulator.readMemory(addr(address), 1)[0] & 0xff;
    }

    private void writeByte(EmulatorHelper emulator, long address, int value) throws Exception {
        emulator.writeMemory(addr(address), new byte[] {(byte)value});
    }

    private void writeWord(EmulatorHelper emulator, long address, long value) throws Exception {
        emulator.writeMemory(addr(address), new byte[] {
            (byte)value,
            (byte)(value >>> 8),
            (byte)(value >>> 16),
            (byte)(value >>> 24)
        });
    }

    private long[] arguments(EmulatorHelper emulator) throws Exception {
        return new long[] {
            reg(emulator, "a0"),
            reg(emulator, "a1"),
            reg(emulator, "a2"),
            reg(emulator, "a3")
        };
    }

    private String formatArguments(long[] values) {
        return String.format("%08x,%08x,%08x,%08x",
            values[0], values[1], values[2], values[3]);
    }

    private void returnFromStub(EmulatorHelper emulator, int result) throws Exception {
        long returnAddress = reg(emulator, "ra");
        require((returnAddress & 1L) == 1L,
            String.format("callee return address lost MIPS16 tag: 0x%08x", returnAddress));
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
    }

    private void runCase(
        String name,
        int initialState,
        int inputMode,
        int commandResult,
        long errorQueryValue,
        int expectedState,
        int expectedErrorState,
        int expectedState3c,
        int expectedState3d
    ) throws Exception {
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        List<CommandCall> commandCalls = new ArrayList<>();
        List<String> callbackCalls = new ArrayList<>();
        boolean returned = false;

        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            writeByte(emulator, STATE, initialState);
            writeByte(emulator, ERROR_STATE, 0xcc);
            writeByte(emulator, STATE + 0x3c, 0xaa);
            writeByte(emulator, STATE + 0x3d, 0xbb);
            writeByte(emulator, STATE + 0x2b, 0x04);
            writeByte(emulator, STATE + 0x2c, 0x08);
            writeWord(emulator, HANDLE_CELL, 0x12345678L);
            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", inputMode);
            emulator.writeRegister("a1", 0x11111111L);
            emulator.writeRegister("a2", 0x22222222L);
            // FUN_60191368 calls this helper with one explicit argument;
            // its remaining argument registers retain the caller's values.
            emulator.writeRegister("a3", 0);
            emulator.writeRegister("pc", ENTRY);

            for (int step = 0; step < 10000; step++) {
                long pc = reg(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }

                if (pc == GENERIC_CALL) {
                    long[] args = arguments(emulator);
                    commandCalls.add(new CommandCall(args));
                    int result = args[1] == 0x1a ? commandResult : 0;
                    if (args[1] == 0x1d) {
                        require(args[0] == 0x12345678L
                                && args[2] >= STACK - 0x100
                                && args[2] < STACK + 0x100,
                            name + ": error query did not target the local result buffer");
                        writeWord(emulator, args[2], errorQueryValue);
                    }
                    println(String.format("MENGINE STOP COMMAND %s selector=%02x args=%s result=%d%s",
                        name, args[1], formatArguments(args), result,
                        args[1] == 0x1a ? " synthetic-command-result"
                            : (args[1] == 0x1d ? " synthetic-error-query"
                                : " synthetic-zero")));
                    returnFromStub(emulator, result);
                    continue;
                }

                boolean callbackMatched = false;
                for (long callback : CALLBACKS) {
                    if (pc == callback) {
                        long[] args = arguments(emulator);
                        callbackCalls.add(String.format("%08x:%s", pc, formatArguments(args)));
                        String boundary = pc == 0xbfc11cbcL
                            ? "MIPS16-IMPORT"
                            : "CALLBACK";
                        println(String.format("MENGINE STOP %s %s pc=%08x args=%s result=0 synthetic",
                            boundary, name, pc, formatArguments(args)));
                        returnFromStub(emulator, 0);
                        callbackMatched = true;
                        break;
                    }
                }
                if (callbackMatched) {
                    continue;
                }

                if (!currentProgram.getMemory().contains(addr(pc))) {
                    throw new Exception(String.format(
                        "%s: reached unmapped code at 0x%08x", name, pc));
                }
                if (!emulator.step(monitor)) {
                    throw new Exception(String.format("%s: stopped at 0x%08x: %s",
                        name, pc, emulator.getLastError()));
                }
            }

            require(returned, name + ": function did not return");
            int helperReturn = (int)reg(emulator, "v0");
            require(helperReturn == (commandResult == 0 ? 1 : 0),
                name + ": helper return=" + helperReturn);
            int expectedCommandCalls = (initialState == 4 ? 4 : 3)
                + (commandResult == 0 ? 0 : 1);
            require(commandCalls.size() == expectedCommandCalls,
                name + ": generic command call count=" + commandCalls.size());
            require(commandCalls.get(0).args[1] == (initialState == 4 ? 0x20 : 0x16),
                name + ": unexpected first selector");
            require(commandCalls.get(commandCalls.size() - 1).args[1] == 0x12,
                name + ": final selector was not 0x12");
            require(byteAt(emulator, STATE) == expectedState,
                name + ": unexpected final state byte=" + byteAt(emulator, STATE));
            require(byteAt(emulator, ERROR_STATE) == expectedErrorState,
                name + ": unexpected error-state byte=" + byteAt(emulator, ERROR_STATE));
            require(byteAt(emulator, STATE + 0x3c) == expectedState3c,
                name + ": unexpected state+0x3c=" + byteAt(emulator, STATE + 0x3c));
            require(byteAt(emulator, STATE + 0x3d) == expectedState3d,
                name + ": unexpected state+0x3d=" + byteAt(emulator, STATE + 0x3d));

            if (initialState == 4) {
                require(commandCalls.get(0).args[0] == 0x12345678L,
                    name + ": command handle mismatch");
                require(commandCalls.get(0).args[1] == 0x20,
                    name + ": stop selector mismatch");
                require(commandCalls.get(0).args[3] == 0,
                    name + ": fourth command register differs from the real caller setup");
            }

            println(String.format(
                "MENGINE STOP CASE %s state=%02x mode=%02x command-1a=%d helper-return=%d error=%02x final=%02x state3c=%02x state3d=%02x callbacks=%d",
                name,
                initialState,
                inputMode,
                commandResult,
                helperReturn,
                byteAt(emulator, ERROR_STATE),
                byteAt(emulator, STATE),
                byteAt(emulator, STATE + 0x3c),
                byteAt(emulator, STATE + 0x3d),
                callbackCalls.size()));
        }
        finally {
            emulator.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        Memory memory = currentProgram.getMemory();
        if (!memory.contains(addr(RAM))) {
            memory.createInitializedBlock(
                "mengine_stop_helper_probe_ram",
                addr(RAM),
                new ByteArrayInputStream(new byte[RAM_SIZE]),
                RAM_SIZE,
                monitor,
                false
            ).setWrite(true);
        }

        runCase("state-four-mode-78-success", 4, 0x78, 0, 0, 0, 0xcc, 1, 0);
        runCase("state-four-mode-78-failure", 4, 0x78, -1, 0x10001, 2, 1, 0xaa, 0xbb);
        runCase("state-two-mode-78-success", 2, 0x78, 0, 0, 0, 0xcc, 1, 0);
        runCase("state-two-mode-78-failure", 2, 0x78, -1, 0x10007, 2, 6, 0xaa, 0xbb);
        runCase("state-two-mode-78-unknown-error", 2, 0x78, -1, 0x77777777, 2, 3, 0xaa, 0xbb);
        runCase("state-four-mode-one-success", 4, 1, 0, 0, 1, 0xcc, 0xaa, 0xbb);
        println("MENGINE STOP HELPER P-CODE PASS cases=6 external-services=synthetic");
    }
}
