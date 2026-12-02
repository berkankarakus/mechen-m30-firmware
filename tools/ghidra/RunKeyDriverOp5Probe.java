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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/** Execute key.drv bank-A operation 5 and record its caller-visible effects. */
public class RunKeyDriverOp5Probe extends GhidraScript {
    private static final long ENTRY = 0x0900912cL;
    private static final long STOP = 0x700300L;
    private static final long KERNEL_STUB = 0xbfc10004L;
    private static final long KERNEL_BREAK = KERNEL_STUB + 2;
    private static final long KEY_RAM = 0x9fc14000L;
    private static final int KEY_RAM_SIZE = 0x400;
    private static final long BANK_CODE_ALIAS = 0x09009000L;
    private static final long BANK_DATA_ALIAS = 0x19009000L;
    private static final long MMIO = 0xc00d0000L;
    private static final int MMIO_SIZE = 0x20;
    private static final long STACK = 0x10003f00L;
    private static final int MAX_STEPS = 10000;
    private static final int[] OPERATION_VALUES = {
        0x00, 0x01, 0x02, 0x04, 0x06, 0x08, 0x0a, 0x14, 0x1e, 0x28, 0x3c
    };
    private static final String EXPECTED_SHA256 =
        "858d56ff19106fccb75e35552c9cecca99dce0579c7daac5dce376d742f67ba1";
    private final Map<Integer, Set<Long>> operationArgumentsByKeyId = new TreeMap<>();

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

    private byte[] read(EmulatorHelper emulator, long start, int length) throws Exception {
        return emulator.readMemory(address(start), length);
    }

    private void addWritableBlock(
        Memory memory,
        String name,
        long start,
        byte[] initial
    ) throws Exception {
        MemoryBlock block = memory.getBlock(address(start));
        if (block == null) {
            block = memory.createInitializedBlock(
                name,
                address(start),
                new ByteArrayInputStream(initial),
                initial.length,
                monitor,
                false
            );
        }
        block.setRead(true);
        block.setWrite(true);
        block.setExecute(true);
    }

    private String changedBytes(byte[] before, byte[] after, long base) {
        List<String> changes = new ArrayList<>();
        for (int offset = 0; offset < before.length; offset++) {
            if (before[offset] != after[offset]) {
                changes.add(String.format(
                    "%08x:%02x>%02x",
                    base + offset,
                    before[offset] & 0xff,
                    after[offset] & 0xff
                ));
            }
        }

        if (changes.isEmpty()) {
            return "none";
        }

        return String.join(",", changes);
    }

    private String runCase(
        EmulatorHelper emulator,
        int keyId,
        int value
    ) throws Exception {
        emulator.writeMemory(address(KEY_RAM), new byte[KEY_RAM_SIZE]);
        emulator.writeMemory(address(MMIO), new byte[MMIO_SIZE]);
        emulator.writeMemory(address(STACK - 0x100), new byte[0x200]);
        byte[] ramBefore = read(emulator, KEY_RAM, KEY_RAM_SIZE);
        byte[] mmioBefore = read(emulator, MMIO, MMIO_SIZE);
        List<String> calls = new ArrayList<>();

        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", keyId);
        emulator.writeRegister("a1", value);
        emulator.writeRegister("a2", 0);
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

        List<Long> kernelOps = new ArrayList<>();
        int steps;
        for (steps = 0; steps < MAX_STEPS; steps++) {
            long pc = register(emulator, "pc") & ~1L;
            if (pc == STOP) {
                break;
            }

            if (pc == KERNEL_BREAK) {
                long selector = register(emulator, "v1");
                long a0 = register(emulator, "a0");
                long a1 = register(emulator, "a1");
                long a2 = register(emulator, "a2");
                long a3 = register(emulator, "a3");
                long ra = register(emulator, "ra");
                require(selector == 0x0f,
                    String.format("kernel break used selector %02x", selector));
                require((ra & 1L) == 1L,
                    String.format("kernel return address lacks MIPS16 tag: %08x", ra));
                kernelOps.add(a3);
                calls.add(String.format(
                    "op=%02x args=%08x/%08x/%08x/%08x",
                    a3,
                    a0,
                    a1,
                    a2,
                    a3
                ));
                emulator.writeRegister("v0", 0);
                emulator.writeRegister("pc", ra & ~1L);
                continue;
            }

            emulator.setContextRegister(
                currentProgram.getRegister("ISA_MODE"),
                BigInteger.ONE
            );
            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "key.drv op5 stopped at %08x: %s",
                    pc,
                    emulator.getLastError()
                ));
            }
        }

        require(steps < MAX_STEPS, "key.drv op5 exceeded the instruction limit");
        long returnValue = register(emulator, "v0");
        int stateOffset = stateOffset(keyId);
        if (stateOffset >= 0) {
            require(kernelOps.equals(Arrays.asList(0x33L, 0x3aL, 0x34L)),
                "valid key ID used an unexpected kernel-op sequence: " + kernelOps);
            require(calls.get(1).startsWith("op=3a args=")
                    && calls.get(1).endsWith("/00000000/00000000/0000003a"),
                "valid key ID produced an unexpected operation-0x3a call: " + calls);
            long operationArgument = Long.parseUnsignedLong(
                calls.get(1).substring("op=3a args=".length(), "op=3a args=".length() + 8),
                16
            );
            operationArgumentsByKeyId
                .computeIfAbsent(keyId, ignored -> new TreeSet<>())
                .add(operationArgument);
            int mappedValue = value < OPERATION_VALUES.length
                ? OPERATION_VALUES[value]
                : 0x55;
            String expectedOperationCall = String.format(
                "op=3a args=%08x/00000000/00000000/0000003a",
                mappedValue
            );
            require(calls.get(1).equals(expectedOperationCall),
                String.format(
                    "key ID 0x%02x value 0x%02x produced %s, expected %s",
                    keyId,
                    value,
                    calls.get(1),
                    expectedOperationCall
                ));
            require(returnValue == 0,
                "valid key/value pair returned a nonzero status: "
                    + String.format("%08x", returnValue));
            byte[] expectedRam = new byte[KEY_RAM_SIZE];
            expectedRam[stateOffset] = (byte)Math.min(value, 0x0b);
            if (keyId == 0x03) {
                expectedRam[stateOffset + 1] = 0x10;
            }
            byte[] actualRam = read(emulator, KEY_RAM, KEY_RAM_SIZE);
            require(Arrays.equals(actualRam, expectedRam),
                String.format(
                    "valid key/value pair changed unexpected RAM for id=0x%02x value=0x%02x: %s",
                    keyId,
                    value,
                    changedBytes(new byte[KEY_RAM_SIZE], actualRam, KEY_RAM)
                ));
            byte[] expectedMmio = new byte[MMIO_SIZE];
            expectedMmio[4] = 1;
            expectedMmio[5] = 1;
            expectedMmio[0x0c] = 2;
            expectedMmio[0x0d] = 2;
            require(Arrays.equals(read(emulator, MMIO, MMIO_SIZE), expectedMmio),
                "valid key/value pair produced unexpected MMIO writes");
        }
        else {
            require(kernelOps.equals(Arrays.asList(0x33L, 0x4bL, 0x4bL, 0x34L)),
                "invalid key ID used an unexpected kernel-op sequence: " + kernelOps);
            require(returnValue == 0xffffffffL,
                "invalid key ID did not return -1: " + String.format("%08x", returnValue));
            require(Arrays.equals(read(emulator, KEY_RAM, KEY_RAM_SIZE),
                    new byte[KEY_RAM_SIZE]),
                "invalid key ID changed driver RAM");
            require(Arrays.equals(read(emulator, MMIO, MMIO_SIZE), new byte[MMIO_SIZE]),
                "invalid key ID changed MMIO state");
        }

        byte[] ramAfter = read(emulator, KEY_RAM, KEY_RAM_SIZE);
        byte[] mmioAfter = read(emulator, MMIO, MMIO_SIZE);
        return String.format(
            "id=%02x value=%02x steps=%d return=%08x calls=%s ram-delta=%s mmio-delta=%s",
            keyId,
            value,
            steps,
            returnValue,
            calls.isEmpty() ? "none" : String.join("|", calls),
            changedBytes(ramBefore, ramAfter, KEY_RAM),
            changedBytes(mmioBefore, mmioAfter, MMIO)
        );
    }

    private int stateOffset(int keyId) {
        switch (keyId) {
            case 0x03: return 0x35a;
            case 0x04: return 0x362;
            case 0x06: return 0x35c;
            case 0x09: return 0x35e;
            case 0x0a: return 0x360;
            case 0x0c: return 0x358;
            default: return -1;
        }
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1,
            "usage: RunKeyDriverOp5Probe.java KEY.DRV");
        byte[] driver = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        String sha256 = HexFormat.of().formatHex(
            MessageDigest.getInstance("SHA-256").digest(driver)
        );
        require(EXPECTED_SHA256.equals(sha256), "key.drv SHA-256 mismatch: " + sha256);
        require(driver.length >= 0x1000
                && Arrays.equals(
                    Arrays.copyOfRange(driver, 0x200, 0x208),
                    new byte[] {0x10, 0x6b, 0x05, (byte)0xe8,
                        0x0f, 0x6b, 0x05, (byte)0xe8}),
            "key.drv resident import stubs differ from the pinned image");
        require(currentProgram.getMemory().getBlock(address(KERNEL_STUB)) != null,
            "resident kernel stub is not mapped");
        byte[] kernelStubBytes = readMappedBytes(KERNEL_STUB, 4);
        require(Arrays.equals(kernelStubBytes,
                new byte[] {0x0f, 0x6b, 0x05, (byte)0xe8}),
            "mapped kernel slot-0x0f stub bytes differ");

        Memory memory = currentProgram.getMemory();
        byte[] bankA0 = Arrays.copyOfRange(driver, 0x0d00, 0x1000);
        addWritableBlock(memory, "key_op5_ram", KEY_RAM, new byte[KEY_RAM_SIZE]);
        addWritableBlock(memory, "key_op5_mmio_c00d", MMIO, new byte[MMIO_SIZE]);
        addWritableBlock(memory, "key_op5_stack", STACK - 0x1000,
            new byte[0x2000]);
        addWritableBlock(memory, "key_op5_bank_code_alias", BANK_CODE_ALIAS, bankA0);
        addWritableBlock(memory, "key_op5_bank_data_alias", BANK_DATA_ALIAS, bankA0);
        require(Arrays.equals(readMappedBytes(BANK_CODE_ALIAS, bankA0.length), bankA0),
            "mapped code-window alias differs from key.drv bank A0");
        require(Arrays.equals(readMappedBytes(BANK_DATA_ALIAS, bankA0.length), bankA0),
            "mapped data-window alias differs from key.drv bank A0");
        require(currentProgram.getMemory().getBlock(address(ENTRY)) != null,
            "key.drv bank A0 code alias is not mapped");
        byte[] entryBytes = readMappedBytes(ENTRY, 4);
        require(Arrays.equals(entryBytes, new byte[] {0x04, (byte)0xf0, (byte)0xf5, 0x64}),
            "key.drv op5 entry bytes differ from file offset 0xe2c");

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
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

            int validIdValueCases = 0;
            for (int keyId = 0; keyId <= 0xff; keyId++) {
                if (stateOffset(keyId) < 0) {
                    continue;
                }

                for (int value = 0; value <= 0xff; value++) {
                    runCase(emulator, keyId, value);
                    validIdValueCases++;
                }
            }

            int idCases = 0;
            for (int keyId = 0; keyId <= 0xff; keyId++) {
                runCase(emulator, keyId, 8);
                idCases++;
            }

            for (Map.Entry<Integer, Set<Long>> entry : operationArgumentsByKeyId.entrySet()) {
                println(String.format(
                    "KEY DRIVER OP5 ARGUMENTS id=%02x values=%s",
                    entry.getKey(),
                    entry.getValue()
                ));
            }

            println("KEY DRIVER OP5 P-CODE PASS cases=" + (validIdValueCases + idCases)
                + " valid-id-value-cases=" + validIdValueCases
                + " id-scan-cases=" + idCases
                + " synthetic=kernel-services,ram,mmio,far-bank-alias"
                + " device-meaning=unknown");
        }
        finally {
            emulator.dispose();
        }
    }

    private byte[] readMappedBytes(long start, int length) throws Exception {
        byte[] bytes = new byte[length];
        currentProgram.getMemory().getBytes(address(start), bytes);
        return bytes;
    }
}
