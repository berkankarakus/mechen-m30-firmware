import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;

/** Execute MEngine's real 0x331 dispatcher and handler with a synthetic callback. */
public class RunMengine331DispatchProbe extends GhidraScript {
    private static final long DISPATCHER = 0x60090d64L;
    private static final long HANDLER = 0x601d0d24L;
    private static final long ACK_SERVICE = 0xbfc1197cL;
    private static final long POINTER_CELL = 0x9fc15ec8L;
    private static final long STATE = 0x9fc15cb0L;
    private static final long RAM = 0x9fc14000L;
    private static final int RAM_SIZE = 0x8000;
    private static final long MESSAGE = RAM + 0x1000L;
    private static final long PAYLOAD = RAM + 0x1100L;
    private static final long STACK = RAM + RAM_SIZE - 0x100L;
    private static final long STOP = 0x700300L;
    private static final int MESSAGE_ID = 0x331;
    private static final String EXPECTED_SHA256 =
        "b569605e9f66ef94023cf82d665ae119f6bbb7ed0c9d8f5e6c5be867ce91be49";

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

    private long programWord(long location) throws Exception {
        byte[] data = new byte[4];
        currentProgram.getMemory().getBytes(addr(location), data);
        return (data[0] & 0xffL)
            | ((data[1] & 0xffL) << 8)
            | ((data[2] & 0xffL) << 16)
            | ((data[3] & 0xffL) << 24);
    }

    private long memoryWord(EmulatorHelper emulator, long location) throws Exception {
        byte[] data = emulator.readMemory(addr(location), 4);
        return (data[0] & 0xffL)
            | ((data[1] & 0xffL) << 8)
            | ((data[2] & 0xffL) << 16)
            | ((data[3] & 0xffL) << 24);
    }

    private void putWord(EmulatorHelper emulator, long location, long value) throws Exception {
        emulator.writeMemory(addr(location), new byte[] {
            (byte)value,
            (byte)(value >>> 8),
            (byte)(value >>> 16),
            (byte)(value >>> 24)
        });
    }

    private String sha256(String path) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256")
            .digest(Files.readAllBytes(Paths.get(path)));
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1, "usage: probe MENGINE_AP_PATH");
        String actualHash = sha256(getScriptArgs()[0]);
        require(EXPECTED_SHA256.equals(actualHash), "mengine.ap SHA-256 mismatch: " + actualHash);
        require(programWord(0x60091018L) == (HANDLER | 1L),
            "MEngine dispatcher entry for message 0x331 changed");
        require(programWord(0x601d0d50L) == POINTER_CELL,
            "0x331 state-pointer cell literal changed");
        require(programWord(0x601d0d54L) == (ACK_SERVICE | 1L),
            "0x331 callback literal changed");

        Memory memory = currentProgram.getMemory();
        require(memory.getBlock(addr(RAM)) == null, "synthetic RAM address is already mapped");
        MemoryBlock ram = memory.createInitializedBlock("mengine_331_probe_ram", addr(RAM),
            new ByteArrayInputStream(new byte[RAM_SIZE]), RAM_SIZE, monitor, false);
        ram.setRead(true);
        ram.setWrite(true);
        ram.setExecute(true);

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        int callbackCalls = 0;
        int steps = 0;
        int payload = 0x7b;
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);

            // The state pointer and callback return are controlled synthetic inputs.
            putWord(emulator, POINTER_CELL, STATE);
            emulator.writeMemory(addr(STATE), new byte[] {0x11, 0x22, (byte)0xa5, 0x44});
            putWord(emulator, MESSAGE, MESSAGE_ID);
            putWord(emulator, MESSAGE + 4, PAYLOAD);
            emulator.writeMemory(addr(PAYLOAD), new byte[] {(byte)payload});

            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", MESSAGE);
            emulator.writeRegister("a1", 0);
            emulator.writeRegister("a2", 0);
            emulator.writeRegister("a3", 0);
            emulator.writeRegister("pc", DISPATCHER);

            boolean returned = false;
            for (steps = 0; steps < 2000; steps++) {
                long pc = reg(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }

                if (pc == ACK_SERVICE) {
                    require(reg(emulator, "a0") == MESSAGE && reg(emulator, "a1") == 1,
                        String.format("unexpected 0x331 callback args %08x,%08x",
                            reg(emulator, "a0"), reg(emulator, "a1")));
                    callbackCalls++;
                    long returnAddress = reg(emulator, "ra");
                    require((returnAddress & 1L) == 1L, "callback return address lost MIPS16 tag");
                    emulator.writeRegister("v0", 0);
                    emulator.writeRegister("pc", returnAddress & ~1L);
                    continue;
                }

                if (!memory.contains(addr(pc))) {
                    throw new Exception(String.format("unmapped 0x331 dispatch address %08x", pc));
                }
                if (!emulator.step(monitor)) {
                    throw new Exception(String.format("stopped at %08x: %s", pc, emulator.getLastError()));
                }
            }

            require(returned, "message 0x331 dispatcher did not return");
            require(callbackCalls == 1, "0x331 callback count=" + callbackCalls);
            require(emulator.readMemory(addr(STATE + 2), 1)[0] == (byte)payload,
                "message 0x331 did not write payload byte to state +2");
            require(emulator.readMemory(addr(STATE + 1), 1)[0] == 0x22
                    && emulator.readMemory(addr(STATE + 3), 1)[0] == 0x44,
                "message 0x331 changed adjacent state bytes");

            println(String.format(
                "MENGINE 0x331 DISPATCH P-CODE PASS id=0x%03x handler=%08x state=%08x+2 payload=%02x callback=%d steps=%d synthetic=pointer-cell,callback",
                MESSAGE_ID, HANDLER, STATE, payload, callbackCalls, steps));
        }
        finally {
            emulator.dispose();
        }
    }
}
