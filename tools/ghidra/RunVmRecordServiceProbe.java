import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.util.Arrays;

/** Exercise the extracted ker_xsys VM read/write handlers with explicit synthetic services. */
public class RunVmRecordServiceProbe extends GhidraScript {
    private static final String EXPECTED_SHA256 =
        "deaf67edce7eca6397abd1ca91f742ccbe70f451bb4926c75c7e46862e3b2988";
    private static final long READ_ENTRY = 0xbfc19bacL;
    private static final long WRITE_ENTRY = 0xbfc19cbcL;
    private static final long LOCK = 0xbfc08270L;
    private static final long DEBUG_PRINT = 0xbfc07e40L;
    private static final long WRITE_BACKEND = 0xbfc07980L;
    private static final long ROM_MEMCPY = 0xbfc04634L;
    private static final long LOCK_TOKEN = 0x5a5a1234L;
    private static final long SERVICE = 0x700100L;
    private static final long STOP = 0x700300L;
    private static final long STACK = 0x9fc1af00L;
    private static final long TABLE_POINTER_CELL = 0xbfc1992cL;
    private static final long TABLE = 0x9fc1a100L;
    private static final long SERVICE_POINTER = 0x9fc1aae0L;
    private static final long STAGING = 0x9000L;
    private static final int MAX_HANDLER_STEPS = 200000;
    private static final long SOURCE = 0x9fc1a200L;
    private static final long DESTINATION = 0x9fc1a300L;
    private static final int SELECTOR = 2;
    private static final int LOGICAL_ADDRESS = SELECTOR << 16;
    private static final int PAYLOAD_LENGTH = 8;
    private static final int REGION_SIZE = PAYLOAD_LENGTH + 4;

    private EmulatorHelper emulator;
    private int[] readSelectors;
    private byte[][] readRegions;
    private int mappedSelectorCount;
    private final int[] mappedSelectors = new int[8];
    private byte[] capturedWrite;
    private int serviceCalls;
    private int writeCalls;
    private int lockCalls;
    private int totalWriteCalls;
    private int totalLockCalls;
    private int debugCalls;
    private int totalDebugCalls;
    private int syntheticMemcpyCalls;
    private long serviceArg0;
    private long serviceArg1;
    private long serviceArg2;
    private long functionResult;
    private long expectedWriteAddress;
    private int expectedWriteLength;

    private Address address(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private long register(String name) throws Exception {
        return emulator.readRegister(name).longValue() & 0xffffffffL;
    }

    private void require(boolean condition, String message) throws Exception {
        if (!condition) {
            throw new Exception(message);
        }
    }

    private byte[] littleEndianWord(long value) {
        return new byte[] {
            (byte)value,
            (byte)(value >>> 8),
            (byte)(value >>> 16),
            (byte)(value >>> 24)
        };
    }

    private void write(long location, byte[] bytes) throws Exception {
        emulator.writeMemory(address(location), bytes);
    }

    private byte[] checksumRecord(byte[] payload) {
        int sum = 0;
        int xor = 0;
        for (byte value : payload) {
            int unsignedValue = value & 0xff;
            sum = (sum + unsignedValue) & 0xff;
            xor ^= unsignedValue;
        }

        byte[] record = Arrays.copyOf(payload, payload.length + 4);
        record[payload.length] = (byte)sum;
        record[payload.length + 1] = (byte)xor;
        record[payload.length + 2] = (byte)(~sum + 0x5a);
        record[payload.length + 3] = (byte)(~xor + 0xa5);
        return record;
    }

    private String describeBytes(byte[] bytes) throws Exception {
        if (bytes.length <= 32) {
            return java.util.HexFormat.of().formatHex(bytes);
        }

        byte[] digest = java.security.MessageDigest.getInstance("SHA-256").digest(bytes);
        String prefix = java.util.HexFormat.of().formatHex(Arrays.copyOfRange(bytes, 0, 8));
        String suffix = java.util.HexFormat.of().formatHex(
            Arrays.copyOfRange(bytes, bytes.length - 8, bytes.length));
        return String.format("length=0x%x sha256=%s prefix=%s suffix=%s",
            bytes.length,
            java.util.HexFormat.of().formatHex(digest),
            prefix,
            suffix);
    }

    private void returnFromService(long returnValue) throws Exception {
        long returnAddress = register("ra");
        require((returnAddress & 1L) == 1L,
            String.format("MIPS16 return address lost mode bit: 0x%08x", returnAddress));
        emulator.writeRegister("v0", returnValue);
        emulator.writeRegister("pc", returnAddress & ~1L);
        emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
    }

    private void handleService() throws Exception {
        serviceArg0 = register("a0");
        serviceArg1 = register("a1");
        serviceArg2 = register("a2");

        if (register("pc") == SERVICE) {
            serviceCalls++;
            long returnAddress = register("ra") & ~1L;
            require(returnAddress >= 0xbfc19c00L && returnAddress < 0xbfc19c80L,
                String.format("unexpected VM map call site 0x%08x", returnAddress));
            require(serviceArg0 == STAGING,
                String.format("read map destination is 0x%08x", serviceArg0));
            int selector = (int)(serviceArg1 >>> 16);
            int regionIndex = -1;
            for (int index = 0; index < readSelectors.length; index++) {
                if (readSelectors[index] == selector) {
                    regionIndex = index;
                    break;
                }
            }
            require(regionIndex >= 0,
                String.format("read map selector 0x%x has no synthetic backing", selector));

            byte[] region = readRegions[regionIndex];
            require(serviceArg1 == ((long)selector << 16),
                String.format("read map address is 0x%08x", serviceArg1));
            require(serviceArg2 == region.length,
                String.format("read map size is 0x%x, expected 0x%x", serviceArg2, region.length));
            require(mappedSelectorCount < mappedSelectors.length,
                "too many read map calls for selector trace");
            mappedSelectors[mappedSelectorCount++] = selector;

            write(STAGING, region);
            println(String.format("VM_MAP_READ a0=%08x a1=%08x a2=%x a3=%08x data=%s",
                serviceArg0,
                serviceArg1,
                serviceArg2,
                register("a3"),
                describeBytes(emulator.readMemory(address(STAGING), region.length))));
            returnFromService(0);
            return;
        }

        require(register("pc") == LOCK, "unexpected synthetic service address");
        lockCalls++;
        totalLockCalls++;
        long operation = register("a0");
        if (operation == 0) {
            returnFromService(LOCK_TOKEN);
            return;
        }

        require(operation == 1, String.format("unexpected lock operation 0x%x", operation));
        require(register("a1") == LOCK_TOKEN,
            String.format("unlock token is 0x%08x", register("a1")));
        returnFromService(0);
    }

    private void invoke(long function, long buffer, long logicalAddress, long length)
        throws Exception {
        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("s0", 0);
        emulator.writeRegister("s1", 0);
        emulator.writeRegister("a0", buffer);
        emulator.writeRegister("a1", logicalAddress);
        emulator.writeRegister("a2", length);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("pc", function);

        for (int step = 0; step < MAX_HANDLER_STEPS; step++) {
            long pc = register("pc") & ~1L;
            if (pc == STOP) {
                functionResult = register("v0");
                return;
            }

            if (pc == SERVICE || pc == LOCK) {
                handleService();
                continue;
            }

            if (pc == ROM_MEMCPY) {
                long destination = register("a0");
                long source = register("a1");
                long copyLength = register("a2");
                require(destination >= DESTINATION
                        && destination + copyLength <= DESTINATION + 0x100,
                    String.format("synthetic memcpy destination is 0x%08x + 0x%x",
                        destination,
                        copyLength));
                require(source >= STAGING && source + copyLength <= STAGING + 0x1000,
                    String.format("synthetic memcpy source is 0x%08x + 0x%x",
                        source,
                        copyLength));
                require(copyLength > 0 && copyLength <= 0x100,
                    String.format("synthetic memcpy length is 0x%x", copyLength));

                byte[] bytes = emulator.readMemory(address(source), (int)copyLength);
                write(destination, bytes);
                syntheticMemcpyCalls++;
                println(String.format(
                    "VM_SYNTHETIC_MEMCPY a0=%08x a1=%08x a2=%x",
                    destination,
                    source,
                    copyLength));
                returnFromService(0);
                continue;
            }

            if (pc == WRITE_BACKEND) {
                long source = register("a0");
                long backingAddress = register("a1");
                long backingLength = register("a2");
                require((source >= STAGING && source + backingLength <= STAGING + 0x1000)
                    || (source >= 0x9fc1a000L && source + backingLength <= 0x9fc1b000L),
                    String.format("write backend source is unmapped: 0x%08x + 0x%x",
                        source,
                        backingLength));
                require(backingAddress == expectedWriteAddress,
                    String.format("write backend address is 0x%08x", backingAddress));
                require(backingLength == expectedWriteLength,
                    String.format("write backend length is 0x%x, expected 0x%x",
                        backingLength,
                        expectedWriteLength));
                capturedWrite = emulator.readMemory(address(source), (int)backingLength);
                writeCalls++;
                totalWriteCalls++;
                println(String.format("VM_MAP_WRITE a0=%08x a1=%08x a2=%x data=%s",
                    source,
                    backingAddress,
                    backingLength,
                    describeBytes(capturedWrite)));
                returnFromService(0);
                continue;
            }

            if (pc == DEBUG_PRINT) {
                debugCalls++;
                totalDebugCalls++;
                returnFromService(0);
                continue;
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "VM handler stopped at 0x%08x: %s",
                    pc,
                    emulator.getLastError()));
            }
        }

        throw new Exception(String.format(
            "VM handler exceeded the %d-instruction limit", MAX_HANDLER_STEPS));
    }

    private void setBackingRegions(int[] selectors, byte[][] regions) throws Exception {
        require(selectors.length == regions.length, "selector and backing-region counts differ");
        readSelectors = selectors.clone();
        readRegions = regions.clone();
        serviceCalls = 0;
        mappedSelectorCount = 0;
        writeCalls = 0;
        lockCalls = 0;
        debugCalls = 0;
        capturedWrite = null;
        serviceArg0 = 0;
        serviceArg1 = 0;
        serviceArg2 = 0;
        functionResult = 0;

        for (int index = 0; index < selectors.length; index++) {
            int regionSize = regions[index].length;
            byte[] tableEntry = new byte[] {
                0,
                0,
                (byte)regionSize,
                (byte)(regionSize >>> 8)
            };
            write(TABLE + selectors[index] * 4L, tableEntry);
        }
    }

    private void runReadCase(byte[] record, boolean corruptTrailer) throws Exception {
        byte[] region = record.clone();
        if (corruptTrailer) {
            region[region.length - 1] ^= 1;
        }
        byte[] payload = Arrays.copyOf(region, PAYLOAD_LENGTH);
        setBackingRegions(new int[] {SELECTOR}, new byte[][] {region});
        write(DESTINATION, new byte[PAYLOAD_LENGTH]);
        invoke(READ_ENTRY, DESTINATION, LOGICAL_ADDRESS, PAYLOAD_LENGTH);

        byte[] actual = emulator.readMemory(address(DESTINATION), PAYLOAD_LENGTH);
        println(String.format("VM_READ_TRACE corrupt=%s returned=0x%08x destination=%s debug=%d map=%d",
            corruptTrailer,
            functionResult,
            java.util.HexFormat.of().formatHex(actual),
            debugCalls,
            serviceCalls));
        if (corruptTrailer) {
            require(functionResult == 0xffffffffL, "bad trailer was not rejected with -1");
            require((actual[0] & 0xff) == 0xff, "bad trailer did not mark destination byte 0xff");
            require(debugCalls == 1, "bad trailer did not invoke the debug-print boundary once");
            println("VM_READ_BAD_TRAILER PASS return=-1 first-byte=0xff synthetic-debug=1");
        }
        else {
            require(Arrays.equals(actual, payload), "valid record payload differs after VM_READ");
            require(functionResult == 0,
                String.format("valid VM_READ returned 0x%08x", functionResult));
            require(debugCalls == 0, "valid trailer unexpectedly invoked debug output");
            println("VM_READ_VALID_TRAILER PASS return=0 payload-bytes=" + actual.length);
        }
        require(serviceCalls == 1, "VM_READ did not make exactly one backing-map call");
    }

    private void runOffsetReadCase(byte[] record, int offset, int length) throws Exception {
        byte[] payload = Arrays.copyOf(record, PAYLOAD_LENGTH);
        byte[] expected = Arrays.copyOfRange(payload, offset, offset + length);
        int memcpyCallsBefore = syntheticMemcpyCalls;
        setBackingRegions(new int[] {SELECTOR}, new byte[][] {record.clone()});
        write(DESTINATION, new byte[length]);
        invoke(READ_ENTRY, DESTINATION, LOGICAL_ADDRESS | offset, length);

        byte[] actual = emulator.readMemory(address(DESTINATION), length);
        require(functionResult == 0,
            String.format("offset VM_READ returned 0x%08x", functionResult));
        require(Arrays.equals(actual, expected), "offset VM_READ returned the wrong payload slice");
        require(serviceCalls == 1, "offset VM_READ did not map exactly one backing region");
        require(debugCalls == 0, "valid offset VM_READ unexpectedly invoked debug output");
        require(syntheticMemcpyCalls == memcpyCallsBefore + 1,
            "offset VM_READ did not use exactly one synthetic ROM memcpy call");

        println(String.format(
            "VM_READ_OFFSET PASS offset=%d length=%d bytes=%s",
            offset,
            length,
            java.util.HexFormat.of().formatHex(actual)));
    }

    private void runPrefixReadCase(
        byte[] record,
        int payloadLength,
        int requestedLength,
        boolean corruptTrailer
    ) throws Exception {
        runPrefixReadCase(record, payloadLength, requestedLength, corruptTrailer, LOGICAL_ADDRESS);
    }

    private void runPrefixReadCase(
        byte[] record,
        int payloadLength,
        int requestedLength,
        boolean corruptTrailer,
        int logicalAddress
    ) throws Exception {
        byte[] payload = Arrays.copyOf(record, payloadLength);
        byte[] expected = Arrays.copyOf(payload, requestedLength);
        byte[] backingRecord = record.clone();
        if (corruptTrailer) {
            backingRecord[backingRecord.length - 1] ^= 1;
        }

        int memcpyCallsBefore = syntheticMemcpyCalls;
        int selector = logicalAddress >>> 16;
        setBackingRegions(new int[] {selector}, new byte[][] {backingRecord});
        write(DESTINATION, new byte[requestedLength]);
        invoke(READ_ENTRY, DESTINATION, logicalAddress, requestedLength);

        byte[] actual = emulator.readMemory(address(DESTINATION), requestedLength);
        require(serviceCalls == 1, "prefix VM_READ did not map exactly one backing region");

        if (corruptTrailer) {
            require(functionResult == 0xffffffffL,
                "prefix VM_READ accepted a record with a corrupt trailer");
            require((actual[0] & 0xff) == 0xff,
                "bad prefix trailer did not mark destination byte 0xff");
            require(debugCalls == 1,
                "bad prefix trailer did not invoke the debug-print boundary once");
        }
        else {
            require(functionResult == 0,
                String.format("prefix VM_READ returned 0x%08x", functionResult));
            require(Arrays.equals(actual, expected),
                String.format("prefix VM_READ returned incorrect bytes for length 0x%x",
                    requestedLength));
            require(debugCalls == 0,
                "valid prefix VM_READ unexpectedly invoked debug output");
        }

        println(String.format(
            "VM_READ_PREFIX_%s PASS stored-payload=0x%x requested=0x%x selector=0x%x memcpy-stub-intercepts=%d bytes=%s",
            corruptTrailer ? "BAD_TRAILER" : "VALID",
            payloadLength,
            requestedLength,
            selector,
            syntheticMemcpyCalls - memcpyCallsBefore,
            describeBytes(actual)));
    }

    private void runMultiSelectorReadCase() throws Exception {
        byte[] firstPayload = new byte[] {
            0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78
        };
        byte[] secondPayload = new byte[] {
            (byte)0x89, (byte)0x9a, (byte)0xab, (byte)0xbc,
            (byte)0xcd, (byte)0xde, (byte)0xef, (byte)0xf0,
            0x10, 0x21, 0x32, 0x43
        };
        byte[] firstRecord = checksumRecord(firstPayload);
        byte[] secondRecord = checksumRecord(secondPayload);
        byte[] expected = new byte[firstPayload.length + 6];
        System.arraycopy(firstPayload, 0, expected, 0, firstPayload.length);
        System.arraycopy(secondPayload, 0, expected, firstPayload.length, 6);

        setBackingRegions(
            new int[] {SELECTOR, SELECTOR + 1},
            new byte[][] {firstRecord, secondRecord});
        write(DESTINATION, new byte[expected.length]);
        invoke(READ_ENTRY, DESTINATION, LOGICAL_ADDRESS, expected.length);

        byte[] actual = emulator.readMemory(address(DESTINATION), expected.length);
        require(functionResult == 0,
            String.format("multi-selector VM_READ returned 0x%08x", functionResult));
        require(Arrays.equals(actual, expected),
            "multi-selector VM_READ did not concatenate payload bytes in order");
        require(serviceCalls == 2, "multi-selector VM_READ did not map two regions");
        require(mappedSelectorCount == 2
                && mappedSelectors[0] == SELECTOR
                && mappedSelectors[1] == SELECTOR + 1,
            String.format("unexpected selector sequence: %d calls, %d then %d",
                mappedSelectorCount,
                mappedSelectors[0],
                mappedSelectors[1]));
        require(debugCalls == 0, "multi-selector VM_READ unexpectedly invoked debug output");

        println(String.format(
            "VM_READ_MULTI_SELECTOR PASS return=0 payload-bytes=%d selectors=%d,%d",
            actual.length,
            mappedSelectors[0],
            mappedSelectors[1]));
    }

    private byte[] runWriteCase(int payloadLength) throws Exception {
        return runWriteCase(payloadLength, LOGICAL_ADDRESS);
    }

    private byte[] runWriteCase(int payloadLength, int logicalAddress) throws Exception {
        byte[] payload = new byte[payloadLength];
        for (int index = 0; index < payload.length; index++) {
            payload[index] = (byte)(index * 37 + 0x12);
        }

        byte[] expectedRecord = payloadLength <= 0x3fc
            ? checksumRecord(payload)
            : payload;
        expectedWriteAddress = logicalAddress;
        expectedWriteLength = expectedRecord.length;
        write(SOURCE, payload);
        setBackingRegions(new int[0], new byte[0][]);
        invoke(WRITE_ENTRY, SOURCE, logicalAddress, payload.length);

        require(capturedWrite != null, "VM_WRITE backing operation was not observed");
        require(functionResult == 0,
            String.format("VM_WRITE returned 0x%08x for payload size 0x%x",
                functionResult,
                payloadLength));
        require(Arrays.equals(capturedWrite, expectedRecord),
            String.format("VM_WRITE payload/trailer mismatch at payload size 0x%x", payloadLength));
        require(writeCalls == 1, "VM_WRITE did not make exactly one backing-write call");
        require(debugCalls == 0, "VM_WRITE unexpectedly invoked debug output");
        if (payloadLength <= 0x3fc) {
            println(String.format(
                "VM_WRITE_CHECKSUM PASS payload=0x%x stored=0x%x address=0x%08x trailer=%02x,%02x,%02x,%02x",
                payload.length,
                capturedWrite.length,
                logicalAddress,
                capturedWrite[payload.length] & 0xff,
                capturedWrite[payload.length + 1] & 0xff,
                capturedWrite[payload.length + 2] & 0xff,
                capturedWrite[payload.length + 3] & 0xff));
        }
        else {
            println(String.format(
                "VM_WRITE_DIRECT PASS payload=0x%x stored=0x%x address=0x%08x",
                payload.length,
                capturedWrite.length,
                logicalAddress));
        }

        return capturedWrite.clone();
    }

    @Override
    public void run() throws Exception {
        if (getScriptArgs().length != 1) {
            throw new Exception("usage: RunVmRecordServiceProbe.java KER_XSYS.BIN");
        }

        byte[] image = java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(getScriptArgs()[0]));
        require(image.length == 0x800, String.format("unexpected ker_xsys.bin size 0x%x", image.length));
        String digest = java.util.HexFormat.of().formatHex(
            java.security.MessageDigest.getInstance("SHA-256").digest(image));
        require(EXPECTED_SHA256.equals(digest), "ker_xsys.bin SHA-256 mismatch: " + digest);

        Memory memory = currentProgram.getMemory();
        MemoryBlock code = memory.getBlock(address(0xbfc19580L));
        require(code != null, "mapped ker_xsys code is missing");
        code.setWrite(true);

        MemoryBlock ram = memory.createInitializedBlock(
            "vm_record_ram",
            address(0x9fc1a000L),
            new ByteArrayInputStream(new byte[0x1000]),
            0x1000,
            monitor,
            false);
        ram.setRead(true);
        ram.setWrite(true);

        MemoryBlock window = memory.createInitializedBlock(
            "vm_record_window",
            address(STAGING),
            new ByteArrayInputStream(new byte[0x1000]),
            0x1000,
            monitor,
            false);
        window.setRead(true);
        window.setWrite(true);

        emulator = new EmulatorHelper(currentProgram);
        write(TABLE_POINTER_CELL, littleEndianWord(TABLE));
        write(TABLE + SELECTOR * 4L, new byte[] {0, 0, REGION_SIZE, 0});
        write(SERVICE_POINTER, littleEndianWord(SERVICE | 1L));

        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw operation) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            byte[] roundTripRecord = runWriteCase(PAYLOAD_LENGTH);
            runReadCase(roundTripRecord, false);
            runReadCase(roundTripRecord, true);
            runOffsetReadCase(roundTripRecord, 3, 4);
            runOffsetReadCase(roundTripRecord, PAYLOAD_LENGTH - 2, 2);
            runMultiSelectorReadCase();
            byte[] sectorRecord = runWriteCase(0x200);
            runPrefixReadCase(sectorRecord, 0x200, 2, false);
            runPrefixReadCase(sectorRecord, 0x200, 0xe, false);
            runPrefixReadCase(sectorRecord, 0x200, 2, true);

            int playlistRecordAddress = 0xd0000;
            byte[] configRecord = runWriteCase(0xe, playlistRecordAddress);
            runPrefixReadCase(configRecord, 0xe, 0xe, false, playlistRecordAddress);

            byte[] playlistRecord = runWriteCase(0x200, playlistRecordAddress);
            runPrefixReadCase(playlistRecord, 0x200, 0xe, false, playlistRecordAddress);
            runPrefixReadCase(playlistRecord, 0x200, 0x200, false, playlistRecordAddress);

            runWriteCase(0x3fc);
            runWriteCase(0x3fd);
            println(String.format(
                "VM RECORD SERVICE P-CODE PASS input-sha256=%s synthetic-map-service=1 "
                    + "synthetic-write-backend=%d synthetic-locks=%d synthetic-debug=%d "
                    + "synthetic-memcpy=%d",
                digest,
                totalWriteCalls,
                totalLockCalls,
                totalDebugCalls,
                syntheticMemcpyCalls));
        }
        finally {
            emulator.dispose();
        }
    }
}
