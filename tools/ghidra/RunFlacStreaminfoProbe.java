import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.pcode.emulate.BreakCallBack;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;

/** Execute the M30 FLAC STREAMINFO parser with a synthetic read/seek provider. */
public class RunFlacStreaminfoProbe extends GhidraScript {
    private static final long ENTRY = 0x68212ef4L;
    private static final long STOP = 0x10000300L;
    private static final long READ_STUB = 0x10000100L;
    private static final long SEEK_STUB = 0x10000120L;
    private static final long RAM = 0x10000000L;
    private static final int RAM_SIZE = 0x8000;
    private static final long CONTEXT = RAM + 0x1000L;
    private static final long OPS = RAM + 0x2000L;
    private static final long BUFFER = RAM + 0x3000L;
    private static final long STACK = RAM + RAM_SIZE - 0x100L;
    private static final long TOTAL_SAMPLES = 9_908_192L;
    private static final String EXPECTED_SHA256 =
        "57b541ad791637e30135db6c114da98d5680b5f0907ffabf74bf57fa4977a199";

    private long fileOffset;
    private byte[] inputFile;
    private int readCalls;
    private int seekCalls;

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

    private long readWord(EmulatorHelper emulator, long location) throws Exception {
        byte[] bytes = emulator.readMemory(address(location), 4);
        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    private byte[] streamInfoFile(int sampleRate, int channels, int bitsPerSample)
        throws Exception {
        byte[] file = new byte[0x200];
        file[0] = 'f';
        file[1] = 'L';
        file[2] = 'a';
        file[3] = 'C';
        file[4] = (byte)0x80;
        file[5] = 0;
        file[6] = 0;
        file[7] = 0x22;

        file[8] = 0x10;
        file[9] = 0;
        file[10] = 0x10;
        file[11] = 0;

        long packedFields = ((long)sampleRate << 44)
            | ((long)(channels - 1) << 41)
            | ((long)(bitsPerSample - 1) << 36)
            | TOTAL_SAMPLES;

        for (int index = 0; index < 8; index++) {
            int shift = (7 - index) * 8;
            file[18 + index] = (byte)(packedFields >>> shift);
        }

        return file;
    }

    private void returnFromStub(EmulatorHelper emulator, long result) throws Exception {
        long returnAddress = register(emulator, "ra");
        require((returnAddress & 1L) == 1L,
            String.format("external call lost MIPS16 return tag: 0x%08x", returnAddress));
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
    }

    private void readSector(EmulatorHelper emulator) throws Exception {
        long destination = register(emulator, "a0");
        long unit = register(emulator, "a1");
        long length = register(emulator, "a2");
        long operationTable = register(emulator, "a3");
        require(destination == BUFFER && unit == 1 && length == 0x200
                && operationTable == OPS,
            String.format("unexpected VFS read args %08x,%08x,%08x,%08x",
                destination, unit, length, operationTable));

        byte[] sector = new byte[0x200];
        int sourceOffset = (int)fileOffset;
        int available = Math.max(0, Math.min(sector.length, inputFile.length - sourceOffset));
        if (available > 0) {
            System.arraycopy(inputFile, sourceOffset, sector, 0, available);
        }
        emulator.writeMemory(address(destination), sector);
        fileOffset += available;
        readCalls++;
        returnFromStub(emulator, available);
    }

    private void seek(EmulatorHelper emulator) throws Exception {
        long operationTable = register(emulator, "a0");
        long newOffset = register(emulator, "a1");
        require(operationTable == OPS,
            String.format("unexpected VFS seek table %08x", operationTable));
        fileOffset = newOffset;
        seekCalls++;
        returnFromStub(emulator, 0);
    }

    private void writeWord(EmulatorHelper emulator, long location, long value) throws Exception {
        emulator.writeMemory(address(location), new byte[] {
            (byte)value,
            (byte)(value >>> 8),
            (byte)(value >>> 16),
            (byte)(value >>> 24)
        });
    }

    private void runCase(int sampleRate) throws Exception {
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw operation) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            emulator.writeMemory(address(RAM), new byte[RAM_SIZE]);
            inputFile = streamInfoFile(sampleRate, 2, 24);
            fileOffset = 0;
            readCalls = 0;
            seekCalls = 0;

            emulator.writeMemory(address(OPS), new byte[] {
                (byte)(READ_STUB | 1L), (byte)((READ_STUB | 1L) >>> 8),
                (byte)((READ_STUB | 1L) >>> 16), (byte)((READ_STUB | 1L) >>> 24),
                0, 0, 0, 0,
                (byte)(SEEK_STUB | 1L), (byte)((SEEK_STUB | 1L) >>> 8),
                (byte)((SEEK_STUB | 1L) >>> 16), (byte)((SEEK_STUB | 1L) >>> 24)
            });
            writeWord(emulator, CONTEXT + 0x34, 0);
            writeWord(emulator, CONTEXT + 0x38, OPS);
            writeWord(emulator, CONTEXT + 0x3c, BUFFER);
            writeWord(emulator, CONTEXT + 0x40, 0);

            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("s0", 0);
            emulator.writeRegister("s1", 0);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", CONTEXT);
            emulator.writeRegister("pc", ENTRY);

            boolean returned = false;
            for (int step = 0; step < 100_000; step++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }

                if (pc == READ_STUB) {
                    readSector(emulator);
                    continue;
                }

                if (pc == SEEK_STUB) {
                    seek(emulator);
                    continue;
                }

                if (!emulator.step(monitor)) {
                    throw new Exception(String.format("parser stopped at 0x%08x: %s",
                        pc, emulator.getLastError()));
                }
            }

            require(returned, "FLAC STREAMINFO parser did not return");
            long result = register(emulator, "v0");
            long parsedRate = readWord(emulator, CONTEXT + 0x0c);
            long parsedChannels = readWord(emulator, CONTEXT + 0x14);
            long parsedBits = readWord(emulator, CONTEXT + 0x18);
            long durationMilliseconds = readWord(emulator, CONTEXT + 4);
            long parsedSampleCountIn256SampleUnits = readWord(emulator, CONTEXT + 0x4c);
            require(result == 0, "parser rejected valid STREAMINFO at " + sampleRate + " Hz");
            require(parsedRate == sampleRate,
                "parsed sample rate mismatch at " + sampleRate + " Hz: " + parsedRate);
            require(parsedChannels == 2 && parsedBits == 24,
                "parsed channel count or bit depth mismatch at " + sampleRate + " Hz");
            require(parsedSampleCountIn256SampleUnits == (TOTAL_SAMPLES >>> 8),
                "scaled sample count mismatch at " + sampleRate + " Hz: "
                    + parsedSampleCountIn256SampleUnits);
            long expectedDuration = TOTAL_SAMPLES * 1000L / sampleRate;
            require(Math.abs(durationMilliseconds - expectedDuration) <= 5,
                "duration mismatch at " + sampleRate + " Hz: " + durationMilliseconds);
            println(String.format(
                "FLAC STREAMINFO rate=%d result=%d parsed-rate=%d channels=%d bits=%d samples-div256=%d reads=%d seeks=%d duration-ms=%d",
                sampleRate, (int)result, parsedRate, parsedChannels, parsedBits,
                parsedSampleCountIn256SampleUnits, readCalls, seekCalls, durationMilliseconds));
        } finally {
            emulator.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1, "usage: RunFlacStreaminfoProbe.java MMM_MP.AL");
        byte[] module = Files.readAllBytes(Path.of(getScriptArgs()[0]));
        String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(module));
        require(EXPECTED_SHA256.equals(hash), "mmm_mp.al SHA-256 mismatch: " + hash);

        Memory memory = currentProgram.getMemory();
        MemoryBlock ram = memory.getBlock(address(RAM));
        if (ram == null) {
            ram = memory.createInitializedBlock(
                "flac_streaminfo_synthetic_ram",
                address(RAM),
                new ByteArrayInputStream(new byte[RAM_SIZE]),
                RAM_SIZE,
                monitor,
                false
            );
        }
        require(ram.getStart().equals(address(RAM)) && ram.getSize() == RAM_SIZE
                && "flac_streaminfo_synthetic_ram".equals(ram.getName()),
            "refusing unexpected synthetic RAM block");
        ram.setRead(true);
        ram.setWrite(true);
        ram.setExecute(true);

        runCase(44_100);
        runCase(48_000);
        runCase(96_000);
        runCase(192_000);
        println("FLAC STREAMINFO P-CODE PASS synthetic_vfs=1 synthetic_file_header=1");
    }
}
