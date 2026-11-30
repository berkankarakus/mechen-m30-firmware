import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

/** Execute the music.ap persistent EQ-state save wrapper with a synthetic flash service. */
public class RunMusicEqPersistProbe extends GhidraScript {
    private static final long ENTRY = 0x40054ce8L;
    private static final long SAVE_SERVICE = 0xbfc16bb0L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc18000L;
    private static final int RAM_SIZE = 0x1000;
    private static final long STACK = RAM + RAM_SIZE - 0x10;
    private static final String EXPECTED_SHA256 =
        "662e379602707a9c4b0dcd6b94b591dd77c2b5f7a557fcb03b8c2a5c9b1baac3";

    private final List<long[]> writes = new ArrayList<>();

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

    private String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

    private void verifyInput() throws Exception {
        require(getScriptArgs().length == 1, "usage: RunMusicEqPersistProbe.java MUSIC.AP");
        Path path = Paths.get(getScriptArgs()[0]);
        require(sha256(Files.readAllBytes(path)).equals(EXPECTED_SHA256),
            "music.ap SHA-256 mismatch");

        long[] poolAddresses = {0x40054d10L, 0x40054d14L, 0x40054d18L, 0x40054d1cL};
        long[] expectedPoolValues = {0x9fc156e0L, 0x00040000L, 0xbfc16bb1L, 0x9fc156f4L};
        byte[] bytes = new byte[4];
        for (int index = 0; index < poolAddresses.length; index++) {
            currentProgram.getMemory().getBytes(address(poolAddresses[index]), bytes);
            long actual = (bytes[0] & 0xffL)
                | ((bytes[1] & 0xffL) << 8)
                | ((bytes[2] & 0xffL) << 16)
                | ((bytes[3] & 0xffL) << 24);
            require(actual == expectedPoolValues[index],
                String.format("literal mismatch at 0x%08x: 0x%08x", poolAddresses[index], actual));
        }
    }

    private void mapRam() throws Exception {
        MemoryBlock block = currentProgram.getMemory().createInitializedBlock(
            "music_eq_persist_probe_ram",
            address(RAM),
            new ByteArrayInputStream(new byte[RAM_SIZE]),
            RAM_SIZE,
            monitor,
            false
        );
        block.setRead(true);
        block.setWrite(true);

        for (MemoryBlock existing : currentProgram.getMemory().getBlocks()) {
            existing.setWrite(true);
        }
    }

    @Override
    public void run() throws Exception {
        verifyInput();
        mapRam();

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw operation) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", 0);
            emulator.writeRegister("a1", 0);
            emulator.writeRegister("a2", 0);
            emulator.writeRegister("a3", 0);
            emulator.writeRegister("pc", ENTRY);

            boolean returned = false;
            int steps;
            for (steps = 0; steps < 5000; steps++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }

                if (pc == SAVE_SERVICE) {
                    long[] call = {
                        register(emulator, "a0"),
                        register(emulator, "a1"),
                        register(emulator, "a2"),
                        register(emulator, "a3")
                    };
                    writes.add(call);
                    long returnAddress = register(emulator, "ra");
                    require((returnAddress & 1L) == 1L,
                        "save-service return address lost MIPS16 tag");
                    emulator.writeRegister("v0", 0);
                    emulator.writeRegister("pc", returnAddress & ~1L);
                    continue;
                }

                emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
                emulator.step(monitor);
            }

            require(returned, "save function did not return within the instruction limit");
            require(writes.size() == 2, "expected two persistent writes, got " + writes.size());
            verifyWrite(0, 0x9fc156e0L, 0x00040000L, 0x12, 0x13);
            verifyWrite(1, 0x9fc156f4L, 0, 0x38, 0x13);
            println("MUSIC EQ PERSIST P-CODE PASS record=0 base=0x9fc156f4 size=0x38 selector-offset=0x19 steps=" + steps);
            println("  SYNTHETIC flash-service=0xbfc16bb0 returns=0; no persistent storage was executed");
        }

        finally {
            emulator.dispose();
        }
    }

    private void verifyWrite(int index, long expectedBuffer, long expectedId,
        long expectedLength, long expectedOperation) throws Exception {
        long[] call = writes.get(index);
        require(call[0] == expectedBuffer && call[1] == expectedId
                && call[2] == expectedLength && call[3] == expectedOperation,
            String.format("persistent call %d mismatch: {%08x,%08x,%x,%x}",
                index, call[0], call[1], call[2], call[3]));
    }
}
