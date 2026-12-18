import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.Address;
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

/** Execute M30's FLAC signature dispatcher and STREAMINFO parser with synthetic VFS callbacks. */
public class RunFlacFormatDispatchProbe extends GhidraScript {
    private static final long ENTRY = 0x68152d70L;
    private static final long STOP = 0x9fc1b300L;
    private static final long RAM = 0x9fc00000L;
    private static final int RAM_SIZE = 0x40000;
    private static final long CONTEXT = 0x9fc18000L;
    private static final long OPS = 0x9fc19000L;
    private static final long READ_BUFFER = 0x9fc3d000L;
    private static final long READ_STUB = 0x9fc1b100L;
    private static final long SEEK_STUB = 0x9fc1b120L;
    private static final long SIZE_STUB = 0x9fc1b140L;
    private static final long FLAC_BUFFER = 0x9fc3d200L;
    private static final long TOTAL_SAMPLES = 9_908_192L;
    private static final String EXPECTED_SHA256 =
        "57b541ad791637e30135db6c114da98d5680b5f0907ffabf74bf57fa4977a199";

    private long fileOffset;
    private byte[] inputFile;
    private int readCalls;
    private int seekCalls;
    private int sizeCalls;

    private Address addr(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private long reg(EmulatorHelper emulator, String name) throws Exception {
        return emulator.readRegister(name).longValue() & 0xffffffffL;
    }

    private void require(boolean condition, String message) throws Exception {
        if (!condition) {
            throw new Exception(message);
        }
    }

    private void putWord(EmulatorHelper emulator, long location, long value) throws Exception {
        emulator.writeMemory(addr(location), new byte[] {
            (byte)value,
            (byte)(value >>> 8),
            (byte)(value >>> 16),
            (byte)(value >>> 24)
        });
    }

    private long word(EmulatorHelper emulator, long location) throws Exception {
        byte[] bytes = emulator.readMemory(addr(location), 4);
        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    private byte[] streamInfoFile(int sampleRate) {
        byte[] file = new byte[0x800];
        file[0] = 'f';
        file[1] = 'L';
        file[2] = 'a';
        file[3] = 'C';
        file[4] = (byte)0x80;
        file[7] = 0x22;
        file[8] = 0x10;
        file[10] = 0x10;

        long packed = ((long)sampleRate << 44)
            | (1L << 41)
            | (23L << 36)
            | TOTAL_SAMPLES;
        for (int index = 0; index < 8; index++) {
            file[18 + index] = (byte)(packed >>> ((7 - index) * 8));
        }

        return file;
    }

    private void returnFromStub(EmulatorHelper emulator, long result) throws Exception {
        long returnAddress = reg(emulator, "ra");
        require((returnAddress & 1L) == 1L,
            String.format("external call lost MIPS16 tag: 0x%08x", returnAddress));
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
    }

    private void read(EmulatorHelper emulator) throws Exception {
        long destination = reg(emulator, "a0");
        long unit = reg(emulator, "a1");
        long length = reg(emulator, "a2");
        long operations = reg(emulator, "a3");
        require(destination == READ_BUFFER && unit == 1 && length == 0x200 && operations == OPS,
            String.format("unexpected read args %08x,%08x,%08x,%08x",
                destination, unit, length, operations));

        byte[] sector = new byte[0x200];
        int offset = (int)fileOffset;
        int available = Math.max(0, Math.min(sector.length, inputFile.length - offset));
        if (available > 0) {
            System.arraycopy(inputFile, offset, sector, 0, available);
        }
        emulator.writeMemory(addr(destination), sector);
        fileOffset += available;
        readCalls++;
        returnFromStub(emulator, available);
    }

    private void seek(EmulatorHelper emulator) throws Exception {
        require(reg(emulator, "a0") == OPS, "unexpected seek operation table");
        long offset = reg(emulator, "a1");
        if (offset < inputFile.length) {
            fileOffset = offset;
        }
        seekCalls++;
        returnFromStub(emulator, 0);
    }

    private void fileSize(EmulatorHelper emulator) throws Exception {
        require(reg(emulator, "a0") == OPS, "unexpected size operation table");
        sizeCalls++;
        returnFromStub(emulator, inputFile.length);
    }

    private void runCase(int sampleRate) throws Exception {
        runCase(sampleRate, false);
    }

    private void runCase(int sampleRate, boolean enableHighRateGate) throws Exception {
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw operation) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            emulator.writeMemory(addr(RAM), new byte[RAM_SIZE]);
            if (enableHighRateGate) {
                emulator.writeMemory(addr(0x9fc09f7aL), new byte[] {'Z', 1});
            }

            inputFile = streamInfoFile(sampleRate);
            fileOffset = 0;
            readCalls = 0;
            seekCalls = 0;
            sizeCalls = 0;

            byte[] operationTable = new byte[16];
            putPointer(operationTable, 0, READ_STUB | 1L);
            putPointer(operationTable, 8, SEEK_STUB | 1L);
            putPointer(operationTable, 12, SIZE_STUB | 1L);
            emulator.writeMemory(addr(OPS), operationTable);
            putWord(emulator, CONTEXT + 0x34, 0);
            putWord(emulator, CONTEXT + 0x38, OPS);
            putWord(emulator, CONTEXT + 0x3c, READ_BUFFER);
            putWord(emulator, CONTEXT + 0x40, 0);

            // Force the parser's file-size lookup through the synthetic VFS table.
            putWord(emulator, 0x9fc13b2cL + 0x5c, 1);

            emulator.writeRegister("sp", RAM + RAM_SIZE - 0x100L);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("s0", 0);
            emulator.writeRegister("s1", 0);
            emulator.writeRegister("a0", CONTEXT);
            emulator.writeRegister("pc", ENTRY);

            boolean returned = false;
            for (int step = 0; step < 200_000; step++) {
                long pc = reg(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }

                if (pc == READ_STUB) {
                    read(emulator);
                    continue;
                }
                if (pc == SEEK_STUB) {
                    seek(emulator);
                    continue;
                }
                if (pc == SIZE_STUB) {
                    fileSize(emulator);
                    continue;
                }
                if (!emulator.step(monitor)) {
                    throw new Exception(String.format("format detector stopped at %08x: %s",
                        pc, emulator.getLastError()));
                }
            }

            require(returned, "format detector did not return");
            long result = reg(emulator, "v0");
            long format = word(emulator, CONTEXT);
            long parsedRate = word(emulator, CONTEXT + 0x0c);
            long parsedRateCopy = word(emulator, CONTEXT + 0x10);
            long channels = word(emulator, CONTEXT + 0x14);
            long bits = word(emulator, CONTEXT + 0x18);
            long scaledSamples = word(emulator, CONTEXT + 0x4c);
            long duration = word(emulator, CONTEXT + 4);
            long parserPathMarker = word(emulator, 0x9fc13b0cL);
            long detectorWord0 = word(emulator, 0x68153270L);
            long detectorWord1 = word(emulator, 0x68153274L);
            byte[] gateState = emulator.readMemory(addr(0x9fc09f7aL), 2);
            println(String.format(
                "FLAC DISPATCH TRACE rate=%d result=%d format=%d rate-fields=%d/%d duration=%d marker=%d guard-pointers=%08x/%08x gate=%02x,%02x",
                sampleRate, (int)result, format, parsedRate, parsedRateCopy, duration, parserPathMarker,
                detectorWord0, detectorWord1, gateState[0] & 0xff, gateState[1] & 0xff));
            boolean expectedAccepted = sampleRate / 1_000 <= 48 || enableHighRateGate;
            require((result == 0) == expectedAccepted && format == 4,
                String.format("unexpected FLAC dispatch status at %d Hz: result=%d format=%d",
                    sampleRate, (int)result, format));
            require(parserPathMarker == 1,
                String.format("stream parser path marker mismatch at %d Hz: %d",
                    sampleRate, parserPathMarker));
            require(parsedRate == sampleRate / 1000 && parsedRateCopy == sampleRate,
                String.format("parsed rate fields mismatch at %d Hz: %d/%d",
                    sampleRate, parsedRate, parsedRateCopy));
            require(channels == 2 && bits == 24 && scaledSamples == (TOTAL_SAMPLES >>> 8),
                String.format("FLAC output metadata mismatch: channels=%d bits=%d samples-div256=%d expected=%d",
                    channels, bits, scaledSamples, TOTAL_SAMPLES >>> 8));
            require(readCalls > 0 && seekCalls > 0 && sizeCalls == 1,
                "synthetic VFS callbacks were not exercised as expected");

            println(String.format(
                "FLAC DISPATCH rate=%d result=%d format=%d rate-fields=%d/%d marker=%d channels=%d bits=%d samples-div256=%d duration-ms=%d vfs=%d/%d/%d",
                sampleRate, (int)result, format, parsedRate, parsedRateCopy, parserPathMarker, channels, bits,
                scaledSamples, duration, readCalls, seekCalls, sizeCalls));
        } finally {
            emulator.dispose();
        }
    }

    private void putPointer(byte[] data, int offset, long value) {
        for (int index = 0; index < 4; index++) {
            data[offset + index] = (byte)(value >>> (8 * index));
        }
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1, "usage: RunFlacFormatDispatchProbe.java MMM_MP.AL");
        byte[] input = Files.readAllBytes(Path.of(getScriptArgs()[0]));
        String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(input));
        require(EXPECTED_SHA256.equals(hash), "mmm_mp.al SHA-256 mismatch: " + hash);

        Memory memory = currentProgram.getMemory();
        MemoryBlock ram = memory.getBlock(addr(RAM));
        if (ram == null) {
            ram = memory.createInitializedBlock(
                "flac_format_dispatch_probe_ram",
                addr(RAM),
                new ByteArrayInputStream(new byte[RAM_SIZE]),
                RAM_SIZE,
                monitor,
                false
            );
        }

        require(ram.getStart().equals(addr(RAM)) && ram.getSize() == RAM_SIZE,
            "refusing unexpected existing RAM mapping");
        ram.setRead(true);
        ram.setWrite(true);
        ram.setExecute(true);

        runCase(44_100);
        runCase(48_000);
        runCase(48_001);
        runCase(48_999);
        runCase(49_000);
        runCase(96_000);
        runCase(192_000);
        runCase(48_999, true);
        runCase(49_000, true);
        runCase(48_001, true);
        runCase(96_000, true);
        runCase(192_000, true);
        println("FLAC FORMAT DISPATCH P-CODE PASS synthetic_vfs=1 synthetic_file=1 high_rate_gate=synthetic");
    }
}
