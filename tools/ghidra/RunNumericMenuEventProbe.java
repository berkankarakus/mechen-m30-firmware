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

/** Execute the shared numeric menu event handler with its UI callbacks stubbed. */
public class RunNumericMenuEventProbe extends GhidraScript {
    private static final long ENTRY = 0x48a54614L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc18000L;
    private static final long STACK = RAM + 0x0ff0L;
    private static final long CONTEXT = RAM + 0x0100L;
    private static final long STATE = RAM + 0x0180L;
    private static final long ROWS = RAM + 0x0200L;
    private static final long LIMIT_BASE = RAM + 0x0300L;
    private static final long LIMIT_POINTER_SLOT = 0x9fc15424L;
    private static final String EXPECTED_SHA256 =
        "1ef9b7a466a0f3a6bec8ce8654422c372fd68105ff94739077bfe34b435a1105";

    private EmulatorHelper emulator;
    private long initCallback;
    private long startCallback;
    private long decodeCallback;
    private long updateCallback;
    private int requestedEvent;
    private int updateCalls;
    private int lastUpdateValue;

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

    private long readWord(long location) throws Exception {
        byte[] data = emulator.readMemory(address(location), 4);
        return (data[0] & 0xffL)
            | ((data[1] & 0xffL) << 8)
            | ((data[2] & 0xffL) << 16)
            | ((data[3] & 0xffL) << 24);
    }

    private void writeWord(long location, long value) throws Exception {
        emulator.writeMemory(address(location), new byte[] {
            (byte) value,
            (byte) (value >>> 8),
            (byte) (value >>> 16),
            (byte) (value >>> 24)
        });
    }

    private void writeHalf(long location, int value) throws Exception {
        emulator.writeMemory(address(location), new byte[] {
            (byte) value,
            (byte) (value >>> 8)
        });
    }

    private int readHalf(long location) throws Exception {
        byte[] data = emulator.readMemory(address(location), 2);
        return (short) ((data[0] & 0xff) | ((data[1] & 0xff) << 8));
    }

    private int readByte(long location) throws Exception {
        return emulator.readMemory(address(location), 1)[0] & 0xff;
    }

    private String sha256(byte[] data) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

    private void verifyInput(String path) throws Exception {
        byte[] data = Files.readAllBytes(Paths.get(path));
        require(sha256(data).equals(EXPECTED_SHA256), "unexpected mainmenu.ap hash");
    }

    private long pointer(long slot) throws Exception {
        long value = readWord(slot);
        require(value != 0, String.format("null callback at 0x%08x", slot));

        return value & ~1L;
    }

    private void initializeCase(int mode, int event, int minimum, int maximum,
        int step, int current, int globalMaximum) throws Exception {
        emulator.writeMemory(address(RAM), new byte[0x1000]);
        writeWord(CONTEXT, STATE);
        writeWord(STATE + 0x0c, ROWS);
        emulator.writeMemory(address(STATE + 7), new byte[] { 0 });
        writeHalf(ROWS + 2, minimum);
        writeHalf(ROWS + 4, maximum);
        writeHalf(ROWS + 6, step);
        writeHalf(ROWS + 8, current);
        writeHalf(LIMIT_BASE + 0x12, globalMaximum);
        writeWord(LIMIT_POINTER_SLOT, LIMIT_BASE);
        emulator.writeMemory(address(RAM + 0x0400), new byte[] { (byte) mode });

        requestedEvent = event;
        updateCalls = 0;
        lastUpdateValue = 0;
    }

    private int executeCase(int mode, int event, int minimum, int maximum,
        int step, int current, int globalMaximum) throws Exception {
        initializeCase(mode, event, minimum, maximum, step, current, globalMaximum);
        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", CONTEXT);
        emulator.writeRegister("a1", 0);
        emulator.writeRegister("a2", mode);
        emulator.writeRegister("a3", RAM + 0x0400L);
        emulator.writeRegister("s1", CONTEXT);
        emulator.writeRegister("pc", ENTRY);

        for (int stepIndex = 0; stepIndex < 10000; stepIndex++) {
            long pc = register("pc") & ~1L;
            if (pc == STOP) {
                return (short) register("v0");
            }

            long returnAddress = register("ra") & ~1L;
            if (pc == initCallback) {
                emulator.writeRegister("v0", 1);
                emulator.writeRegister("pc", returnAddress);
                continue;
            }

            if (pc == startCallback) {
                emulator.writeRegister("pc", returnAddress);
                continue;
            }

            if (pc == decodeCallback) {
                long output = register("a1");
                writeHalf(output, requestedEvent);
                emulator.writeRegister("v0", 1);
                emulator.writeRegister("pc", returnAddress);
                continue;
            }

            if (pc == updateCallback) {
                updateCalls++;
                lastUpdateValue = (byte) register("a0");
                emulator.writeRegister("pc", returnAddress);
                continue;
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "stopped at 0x%08x: %s",
                    pc,
                    emulator.getLastError()
                ));
            }
        }

        throw new Exception("numeric event handler exceeded step limit");
    }

    private void verify(int mode, int event, int start, int expected,
        int expectedRefresh, int expectedUpdates, int expectedReturn) throws Exception {
        int actualReturn = executeCase(mode, event, 2, 12, 3, start, 10);
        require(readHalf(ROWS + 8) == expected,
            String.format("mode=%d event=0x%04x value mismatch", mode, event));
        require(readByte(CONTEXT + 4) == expectedRefresh,
            String.format("mode=%d event=0x%04x refresh mismatch", mode, event));
        require(updateCalls == expectedUpdates,
            String.format("mode=%d event=0x%04x update callback count mismatch", mode, event));
        if (expectedUpdates != 0) {
            require(lastUpdateValue == (byte) expected,
                String.format("mode=%d event=0x%04x callback value mismatch", mode, event));
        }
        require(actualReturn == expectedReturn,
            String.format("mode=%d event=0x%04x return mismatch", mode, event));
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1, "expected mainmenu.ap path");
        verifyInput(getScriptArgs()[0]);

        Memory memory = currentProgram.getMemory();
        MemoryBlock ram = memory.createInitializedBlock(
            "numeric_menu_event_ram",
            address(RAM),
            new ByteArrayInputStream(new byte[0x1000]),
            0x1000,
            monitor,
            false
        );
        ram.setRead(true);
        ram.setWrite(true);

        MemoryBlock limitSlot = memory.createInitializedBlock(
            "numeric_menu_event_limit_slot",
            address(0x9fc15400L),
            new ByteArrayInputStream(new byte[0x100]),
            0x100,
            monitor,
            false
        );
        limitSlot.setRead(true);
        limitSlot.setWrite(true);

        for (MemoryBlock block : memory.getBlocks()) {
            block.setWrite(true);
        }

        emulator = new EmulatorHelper(currentProgram);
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

            initCallback = pointer(0x48a54804L);
            startCallback = pointer(0x48a54808L);
            decodeCallback = pointer(0x48a54810L);
            updateCallback = pointer(0x48a54818L);

            verify(0, 0x2501, 8, 11, 1, 1, 0);
            verify(0, 0x2501, 10, 10, 0, 0, 0);
            verify(0, 0x2502, 8, 5, 1, 1, 0);
            verify(0, 0x2502, 2, 2, 0, 0, 0);
            verify(1, 0x2501, 11, 14, 1, 1, 0);
            verify(1, 0x2501, 12, 12, 0, 0, 0);
            verify(1, 0x2502, 8, 5, 1, 1, 0);
            verify(2, 0x2501, 8, 11, 1, 1, 0);
            verify(2, 0x2501, 10, 10, 0, 0, 0);
            verify(2, 0x2502, 8, 5, 1, 0, 0);
            verify(0, 0x2503, 8, 8, 0, 0, -0x7fef);
            verify(0, 0x2504, 8, 8, 0, 0, -0x7fec);

            println("NUMERIC MENU EVENT P-CODE PASS "
                + "real_mips16=true modes=0,1,2 events=0x2501..0x2504 "
                + "synthetic=event-input,ui-callbacks,ram");
        }
        finally {
            emulator.dispose();
        }
    }
}
