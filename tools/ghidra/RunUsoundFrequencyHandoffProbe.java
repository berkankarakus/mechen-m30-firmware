import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.program.model.lang.Register;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.Arrays;

/** Trace the SET_CUR frequency flag through the USOUND state getter and clear operation. */
public class RunUsoundFrequencyHandoffProbe extends GhidraScript {
    private static final long SET_CUR_ENTRY = 0xbfc303c4L;
    private static final long GET_STATE_ENTRY = 0xbfc3154cL;
    private static final long CLEAR_CHANGED_ENTRY = 0xbfc31754L;
    private static final long STOP = 0x700300L;
    private static final long DATA = 0x9fc33c00L;
    private static final int DATA_SIZE = 0x400;
    private static final long MMIO = 0xc0080000L;
    private static final int MMIO_SIZE = 0x400;
    private static final long SETUP = MMIO + 0x180;
    private static final long EP0_OUT_FIFO = MMIO + 0x140;
    private static final long STACK = 0x9fc35000L;
    private static final long OUTPUT = DATA + 0x300;
    private static final int DATA_FILE_OFFSET = 0x2900;
    private static final int DATA_FILE_LENGTH = 0x154;
    private static final int CHANGED_FLAG_OFFSET = 0x1d7;
    private static final String EXPECTED_SHA256 =
        "e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc";

    private Address address(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private void require(boolean condition, String message) throws Exception {
        if (!condition) {
            throw new Exception(message);
        }
    }

    private long register(EmulatorHelper emulator, String name) throws Exception {
        return emulator.readRegister(name).longValue() & 0xffffffffL;
    }

    private int byteAt(EmulatorHelper emulator, long location) throws Exception {
        return emulator.readMemory(address(location), 1)[0] & 0xff;
    }

    private long wordAt(EmulatorHelper emulator, long location) throws Exception {
        byte[] bytes = emulator.readMemory(address(location), 4);
        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    private String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

    private void addMemoryBlock(
        Memory memory,
        String name,
        long start,
        int size
    ) throws Exception {
        MemoryBlock block = memory.createInitializedBlock(
            name,
            address(start),
            new ByteArrayInputStream(new byte[size]),
            size,
            monitor,
            false
        );
        block.setRead(true);
        block.setWrite(true);
        block.setExecute(true);
    }

    private int execute(
        EmulatorHelper emulator,
        long entry,
        long firstArgument,
        long secondArgument
    ) throws Exception {
        emulator.writeRegister("sp", STACK + 0x800);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", firstArgument);
        emulator.writeRegister("a1", secondArgument);
        emulator.writeRegister("pc", entry);

        for (int steps = 0; steps < 100000; steps++) {
            long pc = register(emulator, "pc") & ~1L;
            if (pc == STOP) {
                return steps;
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "function 0x%08x stopped at 0x%08x: %s",
                    entry,
                    pc,
                    emulator.getLastError()
                ));
            }
        }

        throw new Exception(String.format("function 0x%08x exceeded the instruction limit", entry));
    }

    private void runCase(byte[] dataSegment, int sampleRateHz) throws Exception {
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);

        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(
                currentProgram.getRegister("ISA_MODE"),
                BigInteger.ONE
            );
            emulator.writeMemory(address(DATA), new byte[DATA_SIZE]);
            emulator.writeMemory(address(DATA), dataSegment);
            emulator.writeMemory(address(MMIO), new byte[MMIO_SIZE]);
            emulator.writeMemory(address(STACK), new byte[0x1000]);

            byte[] requestedRate = {
                (byte)sampleRateHz,
                (byte)(sampleRateHz >>> 8),
                (byte)(sampleRateHz >>> 16)
            };
            emulator.writeMemory(address(EP0_OUT_FIFO), requestedRate);
            emulator.writeMemory(address(SETUP), new byte[] {
                0x22, 0x01, 0x00, 0x01, 0x01, 0x00, 0x03, 0x00
            });
            int setSteps = execute(emulator, SET_CUR_ENTRY, 0, 0);

            require(Arrays.equals(
                    emulator.readMemory(address(DATA), requestedRate.length),
                    requestedRate
                ),
                "SET_CUR did not store the requested 3-byte rate");
            require(byteAt(emulator, DATA + CHANGED_FLAG_OFFSET) == 1,
                "SET_CUR did not set the changed flag");

            emulator.writeMemory(address(OUTPUT), new byte[0x20]);
            int getSteps = execute(emulator, GET_STATE_ENTRY, OUTPUT, 0);
            long exportedRate = wordAt(emulator, OUTPUT + 8);
            long expectedExportedRate =
                ((long)sampleRateHz * 0x10624dd3L) >>> 38;
            require(wordAt(emulator, OUTPUT + 8) != 0,
                "state getter did not export a nonzero converted sample rate");
            require(exportedRate == expectedExportedRate,
                String.format(
                    "state getter rate conversion mismatch: expected %d got %d",
                    expectedExportedRate,
                    exportedRate
                ));
            require(wordAt(emulator, OUTPUT + 4) == 1,
                "state getter did not export the changed flag");

            int clearSteps = execute(emulator, CLEAR_CHANGED_ENTRY, 2, 0);
            require(byteAt(emulator, DATA + CHANGED_FLAG_OFFSET) == 0,
                "state operation 2 did not clear the changed flag");

            emulator.writeMemory(address(OUTPUT), new byte[0x20]);
            int rereadSteps = execute(emulator, GET_STATE_ENTRY, OUTPUT, 0);
            require(wordAt(emulator, OUTPUT + 4) == 0,
                "state getter still reports changed after operation 2");
            require(wordAt(emulator, OUTPUT + 8) == exportedRate,
                "clearing the changed flag altered the sample-rate state");

            println(String.format(
                "USOUND FREQUENCY HANDOFF P-CODE PASS requested=%d exported-rate=%d changed=1->0 steps=set:%d,get:%d,clear:%d,reread:%d services=none hardware=not-modeled",
                sampleRateHz,
                exportedRate,
                setSteps,
                getSteps,
                clearSteps,
                rereadSteps
            ));
        }
        finally {
            emulator.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1,
            "usage: RunUsoundFrequencyHandoffProbe.java USOUND.DRV");

        byte[] driver = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        require(EXPECTED_SHA256.equals(sha256(driver)), "usound.drv SHA-256 mismatch");
        require(DATA_FILE_OFFSET + DATA_FILE_LENGTH <= driver.length,
            "usound data segment is truncated");

        byte[] dataSegment = Arrays.copyOfRange(
            driver,
            DATA_FILE_OFFSET,
            DATA_FILE_OFFSET + DATA_FILE_LENGTH
        );
        Memory memory = currentProgram.getMemory();
        addMemoryBlock(memory, "usound_frequency_handoff_ram", DATA, DATA_SIZE);
        addMemoryBlock(memory, "usound_frequency_handoff_mmio", MMIO, MMIO_SIZE);
        addMemoryBlock(memory, "usound_frequency_handoff_stack", STACK, 0x1000);

        runCase(dataSegment, 32_000);
        runCase(dataSegment, 48_000);
        runCase(dataSegment, 96_000);
    }
}
