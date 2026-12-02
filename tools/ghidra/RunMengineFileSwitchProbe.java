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

/** Execute the real MEngine file-switch decision path with scripted callees. */
public class RunMengineFileSwitchProbe extends GhidraScript {
    private static final long ENTRY = 0x60191368L;
    private static final long STOP_HELPER = 0x601910b0L;
    private static final long READY_HELPER = 0x60150e18L;
    private static final long ADVANCE_HELPER = 0x601911b4L;
    private static final long IDLE_HELPER = 0x60190d58L;
    private static final long PLAY_HELPER = 0x60190eecL;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc15000L;
    private static final int RAM_SIZE = 0x7000;
    private static final long STACK = 0x9fc1bff0L;
    private static final long ACTIVE_BYTE = 0x9fc1a1caL;
    private static final long SHARED_FLAG = 0x9fc15c9aL;
    private static final long IDLE_FLAG = 0x9fc15c0bL;
    private static final long IDLE_STATE_POINTER_CELL = 0x9fc15eccL;
    private static final long IDLE_STATE_TARGET = 0x9fc17000L;
    private static final long MODE_CELL = 0x9fc15ec4L;
    private static final long RESUME_DESTINATION = 0x9fc15c90L;
    private static final long RESUME_SOURCE = 0x9fc15c9cL;
    private static final long INITIAL_RESUME_DESTINATION = 0xaabbccddL;
    private static final long RESUME_SOURCE_VALUE = 0x11223344L;

    private static final class ProbeCase {
        private final String name;
        private final int switchMode;
        private final int requestedMode;
        private final boolean stopSucceeded;
        private final boolean engineReady;
        private final boolean[] advanceResults;
        private final boolean musicActive;
        private final boolean idleCheckTrue;
        private final boolean playSucceeded;
        private final int expectedStatus;
        private final int expectedModeCell;
        private final int expectedAdvanceCalls;
        private final int expectedPlayArgument;
        private final boolean expectedIdleClear;
        private final boolean expectedResumeCopy;

        private ProbeCase(
            String name,
            int switchMode,
            int requestedMode,
            boolean stopSucceeded,
            boolean engineReady,
            boolean[] advanceResults,
            boolean musicActive,
            boolean idleCheckTrue,
            boolean playSucceeded,
            int expectedStatus,
            int expectedModeCell,
            int expectedAdvanceCalls,
            int expectedPlayArgument,
            boolean expectedIdleClear,
            boolean expectedResumeCopy
        ) {
            this.name = name;
            this.switchMode = switchMode;
            this.requestedMode = requestedMode;
            this.stopSucceeded = stopSucceeded;
            this.engineReady = engineReady;
            this.advanceResults = advanceResults;
            this.musicActive = musicActive;
            this.idleCheckTrue = idleCheckTrue;
            this.playSucceeded = playSucceeded;
            this.expectedStatus = expectedStatus;
            this.expectedModeCell = expectedModeCell;
            this.expectedAdvanceCalls = expectedAdvanceCalls;
            this.expectedPlayArgument = expectedPlayArgument;
            this.expectedIdleClear = expectedIdleClear;
            this.expectedResumeCopy = expectedResumeCopy;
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

    private int byteAt(EmulatorHelper emulator, long at) throws Exception {
        return emulator.readMemory(addr(at), 1)[0] & 0xff;
    }

    private long wordAt(EmulatorHelper emulator, long at) throws Exception {
        byte[] bytes = emulator.readMemory(addr(at), 4);
        return (bytes[0] & 0xffL) | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16) | ((bytes[3] & 0xffL) << 24);
    }

    private void writeByte(EmulatorHelper emulator, long at, int value) throws Exception {
        emulator.writeMemory(addr(at), new byte[] {(byte)value});
    }

    private void writeWord(EmulatorHelper emulator, long at, long value) throws Exception {
        emulator.writeMemory(addr(at), new byte[] {
            (byte)value,
            (byte)(value >>> 8),
            (byte)(value >>> 16),
            (byte)(value >>> 24)
        });
    }

    private void returnFromStub(EmulatorHelper emulator, int result) throws Exception {
        long returnAddress = reg(emulator, "ra");
        require((returnAddress & 1L) == 1L,
            String.format("callee return address lost MIPS16 tag: 0x%08x", returnAddress));
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
    }

    private void runCase(ProbeCase probeCase) throws Exception {
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        List<Boolean> advanceResults = new ArrayList<>();
        for (boolean result : probeCase.advanceResults) {
            advanceResults.add(result);
        }

        int advanceCalls = 0;
        int stopCalls = 0;
        int readyCalls = 0;
        int idleCalls = 0;
        int playCalls = 0;
        long stopArgument = -1;
        int playArgument = -1;
        boolean returned = false;
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            writeByte(emulator, ACTIVE_BYTE, probeCase.musicActive ? 1 : 0);
            writeByte(emulator, IDLE_FLAG, 0x5a);
            writeWord(emulator, IDLE_STATE_POINTER_CELL, IDLE_STATE_TARGET);
            writeByte(emulator, IDLE_STATE_TARGET + 3, 0x5b);
            writeByte(emulator, SHARED_FLAG, 0x5c);
            writeByte(emulator, MODE_CELL, 0xcc);
            writeWord(emulator, RESUME_DESTINATION, INITIAL_RESUME_DESTINATION);
            writeWord(emulator, RESUME_SOURCE, RESUME_SOURCE_VALUE);
            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", 0x12345678L);
            emulator.writeRegister("a1", probeCase.switchMode);
            emulator.writeRegister("a2", probeCase.requestedMode);
            emulator.writeRegister("a3", 0);
            emulator.writeRegister("s0", 0);
            emulator.writeRegister("s1", 0);
            emulator.writeRegister("s2", 0);
            emulator.writeRegister("s3", 0);
            emulator.writeRegister("s4", 0);
            emulator.writeRegister("s5", 0);
            emulator.writeRegister("s6", 0);
            emulator.writeRegister("s7", 0);
            emulator.writeRegister("pc", ENTRY);

            for (int step = 0; step < 10000; step++) {
                long pc = reg(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }

                if (pc == STOP_HELPER) {
                    stopArgument = reg(emulator, "a0");
                    stopCalls++;
                    returnFromStub(emulator, probeCase.stopSucceeded ? 1 : 0);
                    continue;
                }

                if (pc == READY_HELPER) {
                    readyCalls++;
                    returnFromStub(emulator, probeCase.engineReady ? 1 : 0);
                    continue;
                }

                if (pc == ADVANCE_HELPER) {
                    require(advanceCalls < advanceResults.size(),
                        probeCase.name + ": unexpected extra advance call");
                    int expectedArgument = advanceCalls == 0 ? probeCase.switchMode : 2;
                    require(reg(emulator, "a0") == expectedArgument,
                        probeCase.name + ": unexpected advance mode " + reg(emulator, "a0"));
                    boolean result = advanceResults.get(advanceCalls);
                    advanceCalls++;
                    returnFromStub(emulator, result ? 1 : 0);
                    continue;
                }

                if (pc == IDLE_HELPER) {
                    idleCalls++;
                    returnFromStub(emulator, probeCase.idleCheckTrue ? 1 : 0);
                    continue;
                }

                if (pc == PLAY_HELPER) {
                    playCalls++;
                    playArgument = (int)reg(emulator, "a0");
                    returnFromStub(emulator, probeCase.playSucceeded ? 1 : 0);
                    continue;
                }

                if (!currentProgram.getMemory().contains(addr(pc))) {
                    throw new Exception(String.format(
                        "%s: reached unmapped code at 0x%08x", probeCase.name, pc));
                }
                if (!emulator.step(monitor)) {
                    throw new Exception(String.format("%s: stopped at 0x%08x: %s",
                        probeCase.name, pc, emulator.getLastError()));
                }
            }

            require(returned, probeCase.name + ": function did not return");
            require(stopCalls == 1, probeCase.name + ": stop helper call count=" + stopCalls);
            require(readyCalls == (probeCase.stopSucceeded ? 1 : 0),
                probeCase.name + ": readiness call count=" + readyCalls);
            require(advanceCalls == probeCase.expectedAdvanceCalls,
                probeCase.name + ": advance calls=" + advanceCalls);
            require(idleCalls == (probeCase.musicActive && probeCase.stopSucceeded
                    && probeCase.engineReady ? 1 : 0),
                probeCase.name + ": idle check call count=" + idleCalls);
            require(playCalls == (probeCase.expectedPlayArgument >= 0 ? 1 : 0),
                probeCase.name + ": play call count=" + playCalls);
            require(playArgument == probeCase.expectedPlayArgument,
                probeCase.name + ": play argument=" + playArgument);
            require((int)reg(emulator, "v0") == probeCase.expectedStatus,
                probeCase.name + ": status=" + reg(emulator, "v0"));
            require(byteAt(emulator, MODE_CELL) == (probeCase.expectedModeCell >= 0
                    ? probeCase.expectedModeCell : 0xcc),
                probeCase.name + ": mode cell changed unexpectedly");
            int expectedSharedFlag = probeCase.expectedStatus == 1
                    || probeCase.expectedStatus == 2
                ? 0x5c
                : (probeCase.musicActive ? 0 : 1);
            int actualSharedFlag = byteAt(emulator, SHARED_FLAG);
            require(actualSharedFlag == expectedSharedFlag,
                probeCase.name + ": shared flag=" + actualSharedFlag
                    + " expected=" + expectedSharedFlag);
            boolean idleFlagsCleared = probeCase.expectedIdleClear;
            require(byteAt(emulator, IDLE_FLAG) == (idleFlagsCleared ? 0 : 0x5a),
                probeCase.name + ": idle flag state changed unexpectedly");
            require(byteAt(emulator, IDLE_STATE_TARGET + 3) == (idleFlagsCleared ? 0 : 0x5b),
                probeCase.name + ": idle state byte changed unexpectedly");
            require(wordAt(emulator, RESUME_DESTINATION) == (probeCase.expectedResumeCopy
                    ? RESUME_SOURCE_VALUE : INITIAL_RESUME_DESTINATION),
                probeCase.name + ": resume position copy differs");

            println(String.format(
                "MENGINE FILE SWITCH CASE %s status=%d stop-arg=%08x advances=%d play=%d mode-cell=%02x",
                probeCase.name,
                probeCase.expectedStatus,
                stopArgument,
                advanceCalls,
                playArgument,
                byteAt(emulator, MODE_CELL)));
        } finally {
            emulator.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        Memory memory = currentProgram.getMemory();
        if (!memory.contains(addr(RAM))) {
            memory.createInitializedBlock(
                "mengine_file_switch_probe_ram",
                addr(RAM),
                new ByteArrayInputStream(new byte[RAM_SIZE]),
                RAM_SIZE,
                monitor,
                false
            ).setWrite(true);
        }

        ProbeCase[] cases = {
            new ProbeCase("stop-failure", 1, 0, false, true, new boolean[0],
                false, true, true, 1, -1, 0, -1, false, false),
            new ProbeCase("ready-failure", 1, 0, true, false, new boolean[0],
                false, true, true, 1, -1, 0, -1, false, false),
            new ProbeCase("advance-failure", 1, 0, true, true, new boolean[] {false},
                false, true, true, 2, -1, 1, -1, false, false),
            new ProbeCase("eof-retry", 4, 0, true, true, new boolean[] {false, true},
                true, true, true, 0, 4, 2, -1, false, false),
            new ProbeCase("eof-request-two", 4, 2, true, true, new boolean[] {false},
                true, true, true, 0, 4, 1, -1, false, false),
            new ProbeCase("active-resume-copy", 4, 3, true, true, new boolean[] {true},
                true, true, true, 0, 3, 1, -1, false, true),
            new ProbeCase("active-idle-clear", 4, 0, true, true, new boolean[] {true},
                true, false, true, 0, 0, 1, -1, true, false),
            new ProbeCase("inactive-play-failure", 1, 0, true, true, new boolean[] {true},
                false, true, false, 3, -1, 1, 0, false, false),
            new ProbeCase("inactive-mode-four", 4, 4, true, true, new boolean[] {true},
                false, true, true, 0, -1, 1, -1, false, false)
        };

        for (ProbeCase probeCase : cases) {
            runCase(probeCase);
        }

        println("MENGINE FILE SWITCH P-CODE PASS cases=" + cases.length
            + " external-callees=synthetic");
    }
}
