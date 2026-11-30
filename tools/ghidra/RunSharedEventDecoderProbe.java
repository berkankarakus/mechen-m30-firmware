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
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;

/** Execute the shared M30 event decoder and verify recovered mainmenu event maps. */
public class RunSharedEventDecoderProbe extends GhidraScript {
    private static final long ENTRY = 0x485547ecL;
    private static final long CALLER_TABLE = 0x485546bcL;
    private static final long FALLBACK_POINTER = 0x4855489cL;
    private static final long FALLBACK_TABLE = 0x485547c0L;
    private static final long RAM = 0x10000000L;
    private static final long DESCRIPTOR = RAM + 0x100L;
    private static final long OUTPUT = RAM + 0x120L;
    private static final long STACK = RAM + 0x3f00L;
    private static final long STOP = 0x700300L;
    private static final String EXPECTED_SHA256 =
        "1ef9b7a466a0f3a6bec8ce8654422c372fd68105ff94739077bfe34b435a1105";
    private static final String EXPECTED_CALLER_TABLE =
        "0100000401290300003803290a00002004290200003804290b0000200329070000040529"
            + "800000040629000000000000";
    private static final String EXPECTED_FALLBACK_TABLE =
        "7f00003f2400050000042100060000042100090000180222080000180122800000100801"
            + "000000000000";
    private static final long[] EXPECTED_TABLE_ADDRESSES = {
        0x48554618L,
        0x48554680L,
        0x4855468cL,
        0x485546bcL,
        0x485546ecL,
        0x485546f4L,
        0x48554714L,
        0x48554750L,
        0x40055004L
    };
    private static final String[] EXPECTED_TABLE_BYTES = {
        "0200003801200b00002001200300003802200a0000200220070000040320"
            + "800000040420000000000000",
        "040000040000000000000000",
        "0200003802260b00002001260300003801260a0000200226070000040326"
            + "800000040426800000100801000000000000",
        EXPECTED_CALLER_TABLE,
        "000000000000",
        "02000038022a03000038012a80000004072a07000004072a000000000000",
        "020000380120"
            + "0b0000200120"
            + "030000380220"
            + "0a0000200220"
            + "070000040320"
            + "800000040420"
            + "810000100000"
            + "7f00003f0000"
            + "040000040000"
            + "000000000000",
        "0500003801250b00002001250600003802250a0000200225010000040425"
            + "0700000404258000000404250400001800000000000000",
        "02000028022c0a000020022c03000028012c0b000020012c07000004032c"
            + "80000004052c000000000000"
    };
    private static final long[] EXPECTED_TABLE_POINTER_LOCATIONS = {
        0x40d94d5cL,
        0x40c94d7cL,
        0x40154f28L,
        0x40054fccL,
        0x40d54f14L,
        0x48b147a8L,
        0x489146c0L,
        0x48a5480cL,
        0x48ad4798L,
        0x48954820L,
        0x401552fcL,
        0x40c14fe0L,
        0x489149acL
    };
    private static final long[] EXPECTED_TABLE_POINTER_TARGETS = {
        0x485546f4L,
        0x4855468cL,
        0x485546bcL,
        0x40055004L,
        0x485546bcL,
        0x48554714L,
        0x48554680L,
        0x48554750L,
        0x48554618L,
        0x485546ecL,
        0x485546bcL,
        0x4855468cL,
        0x48554680L
    };
    private static final long INDIRECT_EVENT_CALLBACK_LOCATION = 0x489149b0L;
    private static final long INDIRECT_EVENT_CALLBACK = 0x48a14601L;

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

    private byte[] read(EmulatorHelper emulator, long location, int length) throws Exception {
        return emulator.readMemory(address(location), length);
    }

    private void write(EmulatorHelper emulator, long location, byte[] data) throws Exception {
        emulator.writeMemory(address(location), data);
    }

    private long readWord(Memory memory, long location) throws Exception {
        byte[] data = new byte[4];
        memory.getBytes(address(location), data);
        return (data[0] & 0xffL)
            | ((data[1] & 0xffL) << 8)
            | ((data[2] & 0xffL) << 16)
            | ((data[3] & 0xffL) << 24);
    }

    private byte[] readProgramBytes(long location, int length) throws Exception {
        byte[] data = new byte[length];
        currentProgram.getMemory().getBytes(address(location), data);
        return data;
    }

    private void verifyInputs() throws Exception {
        require(getScriptArgs().length == 1, "usage: RunSharedEventDecoderProbe.java MAINMENU_AP");
        Path path = Paths.get(getScriptArgs()[0]);
        byte[] image = Files.readAllBytes(path);
        String actualHash = HexFormat.of().formatHex(
            MessageDigest.getInstance("SHA-256").digest(image)
        );
        require(EXPECTED_SHA256.equals(actualHash), "mainmenu.ap SHA-256 mismatch: " + actualHash);

        Memory memory = currentProgram.getMemory();
        require(readWord(memory, FALLBACK_POINTER) == FALLBACK_TABLE,
            "shared fallback-table pointer changed");
        require(Arrays.equals(readProgramBytes(CALLER_TABLE, EXPECTED_CALLER_TABLE.length() / 2),
                HexFormat.of().parseHex(EXPECTED_CALLER_TABLE)),
            "mainmenu EQ event table bytes changed");
        require(Arrays.equals(readProgramBytes(FALLBACK_TABLE, EXPECTED_FALLBACK_TABLE.length() / 2),
                HexFormat.of().parseHex(EXPECTED_FALLBACK_TABLE)),
            "shared fallback event table bytes changed");

        for (int index = 0; index < EXPECTED_TABLE_ADDRESSES.length; index++) {
            byte[] expected = HexFormat.of().parseHex(EXPECTED_TABLE_BYTES[index]);
            require(Arrays.equals(
                    readProgramBytes(EXPECTED_TABLE_ADDRESSES[index], expected.length),
                    expected),
                String.format("event table bytes changed at 0x%08x", EXPECTED_TABLE_ADDRESSES[index]));
        }

        for (int index = 0; index < EXPECTED_TABLE_POINTER_LOCATIONS.length; index++) {
            long location = EXPECTED_TABLE_POINTER_LOCATIONS[index];
            long expectedTarget = EXPECTED_TABLE_POINTER_TARGETS[index];
            require(readWord(memory, location) == expectedTarget,
                String.format("event table pointer changed at 0x%08x", location));
        }

        require(readWord(memory, INDIRECT_EVENT_CALLBACK_LOCATION) == INDIRECT_EVENT_CALLBACK,
            "indirect event callback pointer changed");
    }

    private void mapRam(Memory memory) throws Exception {
        MemoryBlock block = memory.getBlock(address(RAM));
        if (block == null) {
            block = memory.createInitializedBlock(
                "shared_event_decoder_probe_ram",
                address(RAM),
                new ByteArrayInputStream(new byte[0x4000]),
                0x4000,
                monitor,
                false
            );
        }

        require(block.getStart().equals(address(RAM)) && block.getSize() == 0x4000,
            "unexpected synthetic RAM mapping");
        block.setRead(true);
        block.setWrite(true);
        block.setExecute(true);
    }

    private int runCase(
        EmulatorHelper emulator,
        String name,
        int active,
        int eventType,
        int eventMask,
        long callerTable,
        int initialOutput,
        int expectedReturn,
        int expectedOutput
    ) throws Exception {
        write(emulator, RAM, new byte[0x4000]);
        write(emulator, DESCRIPTOR, new byte[] {
            (byte)active,
            0,
            (byte)eventType,
            0,
            (byte)eventMask,
            (byte)(eventMask >>> 8)
        });
        write(emulator, OUTPUT, new byte[] {
            (byte)initialOutput,
            (byte)(initialOutput >>> 8)
        });

        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", DESCRIPTOR);
        emulator.writeRegister("a1", OUTPUT);
        emulator.writeRegister("a2", callerTable);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("s0", 0);
        emulator.writeRegister("s1", 0);
        emulator.writeRegister("pc", ENTRY);

        boolean returned = false;
        for (int step = 0; step < 2000; step++) {
            long pc = register(emulator, "pc") & ~1L;
            if (pc == STOP) {
                returned = true;
                break;
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "%s stopped at 0x%08x: %s",
                    name,
                    pc,
                    emulator.getLastError()
                ));
            }
        }

        require(returned, name + " did not return within the instruction limit");
        int result = (int)register(emulator, "v0");
        byte[] output = read(emulator, OUTPUT, 2);
        int outputCode = (output[0] & 0xff) | ((output[1] & 0xff) << 8);
        require(result == expectedReturn,
            String.format("%s returned %d, expected %d", name, result, expectedReturn));
        require(outputCode == expectedOutput,
            String.format("%s output 0x%04x, expected 0x%04x", name, outputCode, expectedOutput));
        println(String.format(
            "SHARED EVENT CASE name=%s type=0x%02x mask=0x%04x table=0x%08x return=%d output=0x%04x",
            name,
            eventType,
            eventMask,
            callerTable,
            result,
            outputCode
        ));
        return result;
    }

    @Override
    public void run() throws Exception {
        verifyInputs();
        mapRam(currentProgram.getMemory());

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

            int[][] eqCases = {
                {0x01, 0x0400, 0x2901},
                {0x03, 0x0800, 0x2903},
                {0x0a, 0x2000, 0x2904},
                {0x02, 0x1000, 0x2904},
                {0x0b, 0x2000, 0x2903},
                {0x07, 0x0400, 0x2905},
                {0x80, 0x0400, 0x2906}
            };
            for (int[] testCase : eqCases) {
                runCase(
                    emulator,
                    "mainmenu-eq-" + Integer.toHexString(testCase[2]),
                    0,
                    testCase[0],
                    testCase[1],
                    CALLER_TABLE,
                    0x5555,
                    1,
                    testCase[2]
                );
            }

            runCase(emulator, "fallback-7f", 0, 0x7f, 0x0100, 0, 0x5555, 1, 0x0024);
            runCase(emulator, "fallback-09", 0, 0x09, 0x0800, 0, 0x5555, 1, 0x2202);
            runCase(emulator, "caller-miss-fallback", 0, 0x05, 0x0400,
                CALLER_TABLE, 0x5555, 1, 0x0021);
            runCase(emulator, "no-match-preserves-output", 0, 0x01, 0x1000,
                0, 0x5555, 0, 0x5555);
            runCase(emulator, "inactive-descriptor", 1, 0x03, 0x0800,
                CALLER_TABLE, 0x5555, 0, 0x5555);

            println("SHARED EVENT DECODER P-CODE PASS entry=0x485547ec "
                + "real_mips16=true caller_table=7 fallback_table=6 "
                + "mainmenu_tables=8 local_tables=1 table_pointers=13 "
                + "indirect_callback=0x48a14600 "
                + "synthetic_ram=1 external_services=none");
        }
        finally {
            emulator.dispose();
        }
    }
}
