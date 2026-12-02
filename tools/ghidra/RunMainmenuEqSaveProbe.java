import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Execute the real mainmenu save helper and capture its persistent-service arguments. */
public class RunMainmenuEqSaveProbe extends GhidraScript {
    private static final long ENTRY = 0x40014facL;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc15000L;
    private static final int RAM_SIZE = 0x8000;
    private static final long SETTINGS = 0x9fc155f4L;
    private static final int ACTIVE_FLAG_OFFSET = 0x18;
    private static final int EQ_SELECTOR_OFFSET = 0x19;
    private static final long MENU = 0x9fc155d0L;
    private static final long SAVE_STUB = 0xbfc16918L;
    private static final long SAVE_ENABLE = 0x9fc15400L;
    private static final String EXPECTED_SHA256 =
        "1ef9b7a466a0f3a6bec8ce8654422c372fd68105ff94739077bfe34b435a1105";

    private final List<String> writes = new ArrayList<>();
    private int settingsSelector;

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

    private void writeByte(EmulatorHelper emulator, long location, int value) throws Exception {
        emulator.writeMemory(address(location), new byte[] {(byte)value});
    }

    private void returnFromStub(EmulatorHelper emulator) throws Exception {
        long returnAddress = register(emulator, "ra");
        require((returnAddress & 1L) == 1L, "MIPS16 return address lost its tag");
        emulator.writeRegister("v0", 0);
        emulator.writeRegister("pc", returnAddress & ~1L);
    }

    private void capturePersistentWrite(EmulatorHelper emulator, long pc) throws Exception {
        long base = register(emulator, "a0");
        long recordId = register(emulator, "a1");
        int length = (int)register(emulator, "a2");
        long operation = register(emulator, "a3");

        require(operation == 0x13, String.format("unexpected service op 0x%x", operation));

        require(pc == SAVE_STUB,
            String.format("unexpected persistent service entry 0x%08x", pc));

        if (base == MENU) {
            require(recordId == 0x10000 && length == 0x22,
                String.format("unexpected menu save args base=%08x id=%x len=%x",
                    base, recordId, length));
            writes.add(String.format("menu:id=0x10000,len=0x22,stub=%08x", pc));
        }
        else {
            require(base == SETTINGS && recordId == 0
                    && length == 0x38,
                String.format("unexpected settings save args pc=%08x base=%08x id=%x len=%x",
                    pc, base, recordId, length));

            byte[] saved = emulator.readMemory(address(base), length);
            require((saved[ACTIVE_FLAG_OFFSET] & 0xff) == 1,
                String.format("saved EQ active flag changed expected=1 actual=%d",
                    saved[ACTIVE_FLAG_OFFSET] & 0xff));
            require((saved[EQ_SELECTOR_OFFSET] & 0xff) == settingsSelector,
                String.format("saved EQ selector mismatch expected=%d actual=%d",
                    settingsSelector, saved[EQ_SELECTOR_OFFSET] & 0xff));
            require(Arrays.equals(Arrays.copyOfRange(saved, 0x2c, 0x33),
                    new byte[] {1, 2, 3, 4, 5, 6, 7}),
                "saved Custom EQ bytes differ from the seeded block");
            writes.add(String.format(
                "settings:id=0,len=0x38,active=%d,selector=%d,custom=01020304050607,stub=%08x",
                saved[ACTIVE_FLAG_OFFSET] & 0xff,
                saved[EQ_SELECTOR_OFFSET] & 0xff,
                pc));
        }

        println(String.format("MAINMENU EQ SAVE CALL base=%08x id=%x len=%x op=%x",
            base, recordId, length, operation));

        if (base == SETTINGS) {
            emulator.writeRegister("pc", STOP);
        }
        else {
            returnFromStub(emulator);
        }
    }

    private void runCase(Memory memory, int selector) throws Exception {
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        writes.clear();
        settingsSelector = selector;
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            emulator.writeMemory(address(RAM), new byte[RAM_SIZE]);
            writeByte(emulator, SAVE_ENABLE, 1);
            writeByte(emulator, SETTINGS + ACTIVE_FLAG_OFFSET, 1);
            writeByte(emulator, SETTINGS + EQ_SELECTOR_OFFSET, selector);
            emulator.writeMemory(address(SETTINGS + 0x2c),
                new byte[] {1, 2, 3, 4, 5, 6, 7});
            emulator.writeRegister("sp", RAM + RAM_SIZE - 0x100);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", 0);
            emulator.writeRegister("a1", 0);
            emulator.writeRegister("a2", 0);
            emulator.writeRegister("a3", 0);
            for (int index = 0; index <= 9; index++) {
                emulator.writeRegister("t" + index, 0);
            }
            for (int index = 0; index <= 7; index++) {
                emulator.writeRegister("s" + index, 0);
            }
            emulator.writeRegister("pc", ENTRY);

            boolean returned = false;
            for (int step = 0; step < 20000; step++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }

                if (pc == SAVE_STUB) {
                    capturePersistentWrite(emulator, pc);
                    continue;
                }

                if (!memory.contains(address(pc))) {
                    throw new Exception(String.format("unmodeled external call at 0x%08x", pc));
                }

                if (!emulator.step(monitor)) {
                    throw new Exception(String.format("stopped at 0x%08x: %s",
                        pc, emulator.getLastError()));
                }
            }

            require(returned, "mainmenu save helper did not return");
            require(writes.size() == 2
                    && writes.get(0).startsWith("menu:id=0x10000,len=0x22")
                    && writes.get(1).startsWith(String.format(
                        "settings:id=0,len=0x38,active=1,selector=%d,custom=01020304050607", selector)),
                "unexpected persistent write sequence: " + writes);
            println(String.format("MAINMENU EQ SAVE CASE selector=%d PASS writes=%s",
                selector, writes));
        }
        finally {
            emulator.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        if (getScriptArgs().length != 1) {
            throw new Exception("usage: RunMainmenuEqSaveProbe.java MAINMENU.AP");
        }

        byte[] image = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        require(sha256(image).equals(EXPECTED_SHA256), "unexpected mainmenu.ap SHA-256");

        Memory memory = currentProgram.getMemory();
        memory.createInitializedBlock("mainmenu_eq_save_ram", address(RAM),
            new ByteArrayInputStream(new byte[RAM_SIZE]), RAM_SIZE, monitor, false)
            .setWrite(true);

        for (int selector = 0; selector <= 7; selector++) {
            runCase(memory, selector);
        }

        println("MAINMENU EQ SAVE P-CODE PASS selectors=0..7 saved-record=0x38 "
            + "synthetic=persistent-write-service,save-enable");
    }
}
