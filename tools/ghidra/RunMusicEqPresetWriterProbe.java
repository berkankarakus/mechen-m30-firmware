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

/** Execute the seven music.ap EQ preset handlers and capture their writes. */
public class RunMusicEqPresetWriterProbe extends GhidraScript {
    private static final long EQ_SENDER = 0x40614f08L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc15000L;
    private static final long RAM_SIZE = 0x7000L;
    private static final long STACK = RAM + RAM_SIZE - 0x100L;
    private static final long SELECTOR = 0x9fc1570dL;
    private static final int SENTINEL = 0x55;
    private static final long[] ENTRIES = {
        0x403d4cecL, 0x403d4d18L, 0x403d4d44L, 0x403d4d70L,
        0x403d4d9cL, 0x403d4dc8L, 0x403d4df4L
    };

    private Address address(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private long register(EmulatorHelper emulator, String name) throws Exception {
        return emulator.readRegister(name).longValue() & 0xffffffffL;
    }

    private void require(boolean condition, String message) throws Exception {
        if (!condition) {
            throw new Exception(message);
        }
    }

    private String sha256(byte[] data) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

    private void verifyImage(String path) throws Exception {
        String actual = sha256(Files.readAllBytes(Paths.get(path)));
        String expected = "662e379602707a9c4b0dcd6b94b591dd77c2b5f7a557fcb03b8c2a5c9b1baac3";
        require(actual.equals(expected),
            String.format("music.ap hash mismatch: expected %s, got %s", expected, actual));
    }

    private void mapRam(Memory memory) throws Exception {
        MemoryBlock block = memory.createInitializedBlock(
            "music_eq_preset_probe_ram",
            address(RAM),
            new ByteArrayInputStream(new byte[(int)RAM_SIZE]),
            RAM_SIZE,
            monitor,
            false
        );
        block.setRead(true);
        block.setWrite(true);
    }

    private void initializeRegisters(EmulatorHelper emulator, long entry) throws Exception {
        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", 0);
        emulator.writeRegister("a1", 0);
        emulator.writeRegister("a2", 0);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("v0", 0);
        emulator.writeRegister("v1", 0);
        emulator.writeRegister("gp", 0);

        for (int index = 0; index <= 9; index++) {
            emulator.writeRegister("t" + index, 0);
        }

        for (int index = 0; index <= 7; index++) {
            emulator.writeRegister("s" + index, 0);
        }

        emulator.writeRegister("pc", entry);
    }

    private void runCase(long entry, int expectedSelector) throws Exception {
        Memory memory = currentProgram.getMemory();
        memory.setBytes(address(RAM), new byte[(int)RAM_SIZE]);
        memory.setBytes(address(SELECTOR), new byte[] {(byte)SENTINEL});

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        int senderCalls = 0;
        long[] payload = new long[2];

        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw operation) {
                    return true;
                }
            });
            emulator.setContextRegister(
                currentProgram.getRegister("ISA_MODE"),
                BigInteger.ONE
            );
            initializeRegisters(emulator, entry);

            for (int steps = 0; steps < 10000; steps++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    int expectedType = expectedSelector == 0 ? 0 : 7;
                    require(senderCalls == 1,
                        String.format("entry 0x%08x sender call count=%d", entry, senderCalls));
                    require(payload[0] == expectedType && payload[1] == expectedSelector,
                        String.format("entry 0x%08x payload={%d,%d}, expected={%d,%d}",
                            entry, payload[0], payload[1], expectedType, expectedSelector));
                    require((emulator.readMemory(address(SELECTOR), 1)[0] & 0xff)
                            == expectedSelector,
                        String.format("entry 0x%08x stored unexpected selector", entry));
                    require((register(emulator, "v0") & 0xffffL) == 0x8201L,
                        String.format("entry 0x%08x returned 0x%08x",
                            entry, register(emulator, "v0")));
                    println(String.format(
                        "MUSIC EQ PRESET PASS entry=0x%08x payload={%d,%d} selector@0x%08x=%d return=0x8201 synthetic=message-sender,ram",
                        entry, payload[0], payload[1], SELECTOR, expectedSelector));
                    return;
                }

                if (pc == EQ_SENDER) {
                    senderCalls++;
                    long payloadAddress = register(emulator, "a0");
                    byte[] bytes = emulator.readMemory(address(payloadAddress), 2);
                    payload[0] = bytes[0] & 0xffL;
                    payload[1] = bytes[1] & 0xffL;
                    emulator.writeRegister("v0", 0);
                    emulator.writeRegister("pc", register(emulator, "ra") & ~1L);
                    continue;
                }

                if (!emulator.step(monitor)) {
                    throw new Exception(String.format("stopped at 0x%08x: %s",
                        pc, emulator.getLastError()));
                }
            }

            throw new Exception(String.format("entry 0x%08x exceeded step limit", entry));
        }
        finally {
            emulator.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        require(args.length == 1, "usage: probe MUSIC_AP_PATH");
        verifyImage(args[0]);
        mapRam(currentProgram.getMemory());

        for (int selector = 0; selector < ENTRIES.length; selector++) {
            runCase(ENTRIES[selector], selector);
        }

        println("MUSIC EQ PRESET WRITER P-CODE PASS cases=7");
    }
}
