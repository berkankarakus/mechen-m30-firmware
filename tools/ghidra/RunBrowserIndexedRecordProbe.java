import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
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
import java.util.Arrays;
import java.util.HexFormat;

/** Exercise the browser's indexed-record and name-page paths with synthetic cache data. */
public class RunBrowserIndexedRecordProbe extends GhidraScript {
    private static final long ENTRY = 0x7141267cL;
    private static final long NAME_ENTRY = 0x714125b8L;
    private static final long FILE_READ_BOUNDARY = 0xbfc16a2cL;
    private static final long TEXT_CONVERTER = 0xbfc16a20L;
    private static final long STOP = 0x700300L;
    private static final long STACK = 0x10003000L;
    private static final long CACHE = 0x780db5e0L;
    private static final long PAGE_INDEX = 0x9fc15754L;
    private static final long NAME_PAGE_BASE = 0x9fc15778L;
    private static final long LAST_RECORD = 0x9fc1578aL;
    private static final long RAM_START = 0x9fc15700L;
    private static final int RAM_SIZE = 0x200;
    private static final int PAGE_SIZE = 0x200;
    private static final int RECORD_SIZE = 0x10;
    private static final long NAME_DESTINATION = RAM_START + 0x100;
    private static final String EXPECTED_SHA256 =
        "10b0e5d8ed725a76ebce0bfa6e843427115d55b59216fd461a22703e3fed34b3";

    private Address address(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private void require(boolean condition, String message) throws Exception {
        if (!condition) {
            throw new Exception(message);
        }
    }

    private void writeWord(Memory memory, long location, long value) throws Exception {
        memory.setBytes(address(location), new byte[] {
            (byte)value,
            (byte)(value >>> 8),
            (byte)(value >>> 16),
            (byte)(value >>> 24)
        });
    }

    private void writeHalf(Memory memory, long location, int value) throws Exception {
        memory.setBytes(address(location), new byte[] {
            (byte)value,
            (byte)(value >>> 8)
        });
    }

    private int readByte(EmulatorHelper emulator, long location) throws Exception {
        return emulator.readMemory(address(location), 1)[0] & 0xff;
    }

    private int readHalf(EmulatorHelper emulator, long location) throws Exception {
        byte[] bytes = emulator.readMemory(address(location), 2);

        return (bytes[0] & 0xff) | ((bytes[1] & 0xff) << 8);
    }

    private void writeHalf(EmulatorHelper emulator, long location, int value) throws Exception {
        emulator.writeMemory(address(location), new byte[] {(byte)value, (byte)(value >>> 8)});
    }

    private long register(EmulatorHelper emulator, String name) throws Exception {
        return emulator.readRegister(name).longValue() & 0xffffffffL;
    }

    private void ensureWritable(Memory memory, long location, int size, String name)
            throws Exception {
        Address start = address(location);
        MemoryBlock block = memory.getBlock(start);
        if (block == null) {
            block = memory.createInitializedBlock(
                name,
                start,
                new ByteArrayInputStream(new byte[size]),
                size,
                monitor,
                false
            );
        }
        block.setRead(true);
        block.setWrite(true);
        block.setExecute(true);
    }

    private void seedRecord(Memory memory, int index, int marker, int type, int nameIndex)
            throws Exception {
        long record = CACHE + (long)index * RECORD_SIZE;
        memory.setBytes(address(record), new byte[RECORD_SIZE]);
        memory.setBytes(address(record), new byte[] {(byte)marker, (byte)type});
        writeHalf(memory, record + 6, nameIndex);
    }

    private void verifyNameCase(int nameIndex, int recordType, int capacity,
            int expectedPage, int expectedSourceOffset, int expectedLength) throws Exception {
        Memory memory = currentProgram.getMemory();
        memory.setBytes(address(RAM_START), new byte[RAM_SIZE]);
        memory.setBytes(address(CACHE), new byte[PAGE_SIZE]);
        byte[] destinationSeed = new byte[0x40];
        Arrays.fill(destinationSeed, (byte)0xa5);
        memory.setBytes(address(NAME_DESTINATION), destinationSeed);
        writeHalf(memory, PAGE_INDEX, expectedPage);
        writeHalf(memory, NAME_PAGE_BASE, 0);
        memory.setBytes(address(CACHE + expectedSourceOffset), new byte[] {'Q', 0});

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        int steps = 0;
        int converterCalls = 0;
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", NAME_DESTINATION);
            emulator.writeRegister("a1", capacity);
            emulator.writeRegister("a2", recordType);
            emulator.writeRegister("a3", nameIndex);
            emulator.writeRegister("pc", NAME_ENTRY);

            boolean returned = false;
            for (; steps < 10000; steps++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }
                if (pc == FILE_READ_BOUNDARY) {
                    throw new Exception("name lookup reached the ROM file-read boundary on a seeded cache hit");
                }
                if (pc == TEXT_CONVERTER) {
                    require(register(emulator, "a0") == NAME_DESTINATION,
                        "text converter destination mismatch");
                    require(register(emulator, "a1") == CACHE + expectedSourceOffset,
                        String.format("text converter source 0x%08x did not match expected 0x%08x",
                            register(emulator, "a1"), CACHE + expectedSourceOffset));
                    require(register(emulator, "a2") == expectedLength,
                        "text converter length mismatch");
                    require(register(emulator, "a3") == 0, "text converter flag mismatch");
                    emulator.writeRegister("v0", 0);
                    emulator.writeRegister("pc", register(emulator, "ra") & ~1L);
                    converterCalls++;

                    continue;
                }
                if (!emulator.step(monitor)) {
                    throw new Exception(String.format(
                        "name lookup stopped at 0x%08x: %s",
                        pc,
                        emulator.getLastError()
                    ));
                }
            }

            require(returned, "name lookup did not return");
            require(converterCalls == 1, "name lookup did not call the text-converter boundary once");
            require(register(emulator, "v0") == 1, "name lookup return value mismatch");
            require(readHalf(emulator, CACHE + expectedSourceOffset) == 'Q',
                "synthetic first UTF-16 code unit missing at computed name source");
            require(readByte(emulator, NAME_DESTINATION + expectedLength) == 0,
                "name output terminator byte 0 missing");
            require(readByte(emulator, NAME_DESTINATION + expectedLength + 1) == 0,
                "name output terminator byte 1 missing");
        }
        finally {
            emulator.dispose();
        }
    }

    private void verifyNamePageMapping() throws Exception {
        verifyNameCase(0x3300, 3, 26, 0x1980, 0x88, 0x18);
        verifyNameCase(0x3301, 1, 50, 0x1980, 0x158, 0x30);
        verifyNameCase(0x3302, 2, 26, 0x1981, 0x40, 0x18);
    }

    private void verifyPageBoundaryLookup() throws Exception {
        Memory memory = currentProgram.getMemory();
        memory.setBytes(address(RAM_START), new byte[RAM_SIZE]);
        memory.setBytes(address(CACHE), new byte[PAGE_SIZE]);
        writeHalf(memory, PAGE_INDEX, 0);
        writeWord(memory, 0x9fc15748L, 0x11112222L);
        writeWord(memory, 0x9fc15744L, 0x33334444L);
        seedRecord(memory, 31, 0, 0, 0);

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        int steps = 0;
        int cachePageReads = 0;
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", 0);
            emulator.writeRegister("a1", 31);
            emulator.writeRegister("a2", 1);
            emulator.writeRegister("a3", 1);
            emulator.writeRegister("pc", ENTRY);

            boolean returned = false;
            for (; steps < 10000; steps++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }
                if (pc == FILE_READ_BOUNDARY) {
                    long destination = register(emulator, "a1");
                    long length = register(emulator, "a2");
                    if (destination != CACHE || length != PAGE_SIZE) {
                        throw new Exception(String.format(
                            "unexpected file-read boundary args a1=0x%08x a2=0x%08x",
                            destination,
                            length
                        ));
                    }

                    byte[] nextPage = new byte[PAGE_SIZE];
                    nextPage[0] = 1;
                    nextPage[1] = 3;
                    nextPage[6] = 0x77;
                    nextPage[7] = 0x77;
                    emulator.writeMemory(address(CACHE), nextPage);
                    emulator.writeRegister("v0", 0);
                    emulator.writeRegister("pc", register(emulator, "ra") & ~1L);
                    emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
                    cachePageReads++;

                    continue;
                }
                if (!emulator.step(monitor)) {
                    throw new Exception(String.format(
                        "page-boundary lookup stopped at 0x%08x: %s",
                        pc,
                        emulator.getLastError()
                    ));
                }
            }

            require(returned, "page-boundary record lookup did not return");
            require(cachePageReads == 1, "page-boundary lookup did not fetch exactly one new page");
            require(register(emulator, "v0") == CACHE,
                "page-boundary lookup did not return record zero of the next page");
            require(readByte(emulator, CACHE) == 1, "next-page record marker mismatch");
            require(readByte(emulator, CACHE + 1) == 3, "next-page record type mismatch");
            require(readHalf(emulator, CACHE + 6) == 0x7777, "next-page name index mismatch");
            require(readHalf(emulator, PAGE_INDEX) == 1, "page cache did not advance to page one");
            require(readHalf(emulator, LAST_RECORD) == 32, "logical record index did not cross the page boundary");
        }
        finally {
            emulator.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1, "usage: RunBrowserIndexedRecordProbe.java BROWSER.AP");

        byte[] input = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        String actualHash = HexFormat.of().formatHex(
            MessageDigest.getInstance("SHA-256").digest(input)
        );
        require(EXPECTED_SHA256.equals(actualHash), "unexpected browser.ap SHA-256: " + actualHash);

        Memory memory = currentProgram.getMemory();
        ensureWritable(memory, RAM_START, RAM_SIZE, "browser_indexed_record_probe_ram");
        ensureWritable(memory, CACHE, PAGE_SIZE, "browser_indexed_record_probe_cache");
        ensureWritable(memory, STACK - 0x20, 0x100, "browser_indexed_record_probe_stack");
        memory.setBytes(address(RAM_START), new byte[RAM_SIZE]);
        memory.setBytes(address(CACHE), new byte[PAGE_SIZE]);
        writeHalf(memory, PAGE_INDEX, 0);

        // The real page-cache routine sees page zero already cached, so the
        // specific ROM file-read callback at 0xbfc16a2d must not be reached.
        seedRecord(memory, 0, 0, 0, 0x1100);
        seedRecord(memory, 1, 2, 0, 0x2200);
        seedRecord(memory, 2, 1, 3, 0x3300);
        seedRecord(memory, 3, 1, 2, 0x4400);

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        int steps = 0;
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", 0);
            emulator.writeRegister("a1", 0);
            emulator.writeRegister("a2", 1);
            emulator.writeRegister("a3", 1);
            emulator.writeRegister("pc", ENTRY);

            boolean returned = false;
            for (; steps < 10000; steps++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }
                if (pc == 0xbfc16a2cL) {
                    throw new Exception("unexpected ROM file-read call on a seeded cache hit");
                }
                if (!emulator.step(monitor)) {
                    throw new Exception(String.format(
                        "emulation stopped at 0x%08x: %s",
                        pc,
                        emulator.getLastError()
                    ));
                }
            }

            require(returned, "indexed-record scan did not return");
            long result = register(emulator, "v0");
            long expectedRecord = CACHE + 2L * RECORD_SIZE;
            require(result == expectedRecord,
                String.format("returned record 0x%08x, expected 0x%08x", result, expectedRecord));
            require(readByte(emulator, result) == 1, "returned record is not marked valid");
            require(readByte(emulator, result + 1) == 3, "returned record type mismatch");
            require(readHalf(emulator, result + 6) == 0x3300, "returned name index mismatch");
            require(readHalf(emulator, LAST_RECORD) == 2, "last-valid-record index mismatch");
        }
        finally {
            emulator.dispose();
        }

        verifyNamePageMapping();
        verifyPageBoundaryLookup();
        println(String.format(
            "BROWSER INDEXED RECORD PASS steps=%d skipped=2 returned-index=2 name-index=0x3300 file-read-boundary=not-reached cache-page=0",
            steps
        ));
        println("BROWSER NAME PAGE PASS cases=3 name-types=1,2,3 synthetic_page_cache=1 synthetic_text_converter=1");
        println("BROWSER PAGE BOUNDARY PASS from-record=31 returned-record=32 synthetic_file_read=1");
    }
}
