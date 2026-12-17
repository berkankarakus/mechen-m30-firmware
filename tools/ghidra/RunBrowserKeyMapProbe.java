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
import java.util.Arrays;
import java.util.HexFormat;

/** Execute the real MIPS16 event-table decoder against browser key maps. */
public class RunBrowserKeyMapProbe extends GhidraScript {
    private static final long ENTRY = 0x485547ecL;
    private static final long LONG_PRESS_TABLE = 0x485546b0L;
    private static final long DIRECTORY_TABLE = 0x4855466eL;
    private static final long RAM = 0x10000000L;
    private static final long DESCRIPTOR = RAM + 0x100L;
    private static final long OUTPUT = RAM + 0x120L;
    private static final long STACK = RAM + 0x3f00L;
    private static final long STOP = 0x700300L;
    private static final String EXPECTED_SHA256 =
        "10b0e5d8ed725a76ebce0bfa6e843427115d55b59216fd461a22703e3fed34b3";
    private static final byte[] EXPECTED_LONG_PRESS_ENTRY = {
        (byte)0x80, 0x00, 0x00, 0x10, 0x08, 0x01
    };
    private static final byte[] EXPECTED_DIRECTORY_ENTRY = {
        (byte)0x80, 0x00, 0x00, 0x04, 0x05, 0x27
    };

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

    private byte[] readProgramBytes(long location, int length) throws Exception {
        byte[] data = new byte[length];
        currentProgram.getMemory().getBytes(address(location), data);
        return data;
    }

    private void verifyInputs() throws Exception {
        require(getScriptArgs().length == 1,
            "usage: RunBrowserKeyMapProbe.java BROWSER_AP");
        byte[] image = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        String actualHash = HexFormat.of().formatHex(
            MessageDigest.getInstance("SHA-256").digest(image));
        require(EXPECTED_SHA256.equals(actualHash),
            "browser.ap SHA-256 mismatch: " + actualHash);

        Memory memory = currentProgram.getMemory();
        require(Arrays.equals(readProgramBytes(LONG_PRESS_TABLE, EXPECTED_LONG_PRESS_ENTRY.length),
                EXPECTED_LONG_PRESS_ENTRY),
            "browser long-press key-map entry changed");
        require(Arrays.equals(readProgramBytes(DIRECTORY_TABLE, EXPECTED_DIRECTORY_ENTRY.length),
                EXPECTED_DIRECTORY_ENTRY),
            "browser directory key-map entry changed");
        require(memory.getBlock(address(ENTRY)) != null,
            "shared event decoder is not mapped in the imported browser image");
    }

    private void mapRam(Memory memory) throws Exception {
        MemoryBlock block = memory.getBlock(address(RAM));
        if (block == null) {
            block = memory.createInitializedBlock(
                "browser_key_map_probe_ram",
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

    private void runCase(
        EmulatorHelper emulator,
        String name,
        long table,
        int eventMask,
        int expectedOutput
    ) throws Exception {
        write(emulator, RAM, new byte[0x4000]);
        write(emulator, DESCRIPTOR, new byte[] {
            0,
            0,
            (byte)0x80,
            0,
            (byte)eventMask,
            (byte)(eventMask >>> 8)
        });
        write(emulator, OUTPUT, new byte[] {(byte)0x55, (byte)0x55});

        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", DESCRIPTOR);
        emulator.writeRegister("a1", OUTPUT);
        emulator.writeRegister("a2", table);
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
        long result = register(emulator, "v0");
        byte[] output = read(emulator, OUTPUT, 2);
        int outputCode = (output[0] & 0xff) | ((output[1] & 0xff) << 8);
        require(result == 1, String.format("%s returned %d, expected 1", name, result));
        require(outputCode == expectedOutput, String.format(
            "%s output 0x%04x, expected 0x%04x",
            name,
            outputCode,
            expectedOutput
        ));
        println(String.format(
            "BROWSER KEY MAP CASE name=%s key=0x80 mask=0x%04x table=0x%08x "
                + "return=%d output=0x%04x",
            name,
            eventMask,
            table,
            result,
            outputCode
        ));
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

            runCase(emulator, "menu-long-press", LONG_PRESS_TABLE, 0x1000, 0x0108);
            runCase(emulator, "directory-release-parent", DIRECTORY_TABLE, 0x0400, 0x2705);
            println("BROWSER KEY MAP P-CODE PASS entry=0x485547ec real_mips16=true "
                + "real_browser_tables=2 synthetic_event_descriptor=1 synthetic_ram=1");
        }
        finally {
            emulator.dispose();
        }
    }
}
