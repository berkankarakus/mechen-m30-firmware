import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/** Execute USOUND's config-backed volume selector update and its real dispatch helper. */
public class RunUsoundVolumeSelectorChainProbe extends GhidraScript {
    private static final long STATE_UPDATE = 0x48414600L;
    private static final long CONFIG_GETTER = 0x485146bcL;
    private static final long DISPATCH = 0x486d4600L;
    private static final long STATE = 0x9fc1a1c8L;
    private static final long STATE_RECORDS = 0x9fc1a1a4L;
    private static final long STATE_RECORD_POINTER = 0x9fc15404L;
    private static final long RAM = 0x9fc15000L;
    private static final int RAM_LENGTH = 0x8000;
    private static final long STACK = 0x9fc1bf00L;
    private static final long STOP = 0x700300L;
    private static final long DAC_STOP = 0x700310L;
    private static final long DAC_OP1 = 0x926cL;
    private static final long DAC_WRITE_HELPER = 0x0b009344L;
    private static final long DAC_BANK_BASE = 0x9000L;
    private static final long DAC_STACK = STACK - 0x400;
    private static final int SELECTOR_CONFIG_ITEM = 1;
    private static final int AUXILIARY_CONFIG_ITEM = 2;
    private static final String EXPECTED_USOUND_SHA256 =
        "e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf";
    private static final String EXPECTED_CONFIG_SHA256 =
        "900f814711f50446802ee36bcc2d1560df55b9d2fb4e2d964bb35004517b6d19";
    private static final String EXPECTED_DAC_SHA256 =
        "a3d21100a8fd324a77c08aaecf444ddc4f66ace56bd9dfbdc228e508ef956a33";
    private static final int[] EXPECTED_SLOTS = {0x0c, 0x0b, 0x0c, 0x0c, 0x0c};
    private static final int[] EXPECTED_OPERATIONS = {0x02, 0x01, 0x14, 0x02, 0x02};
    private static final String[] EXPECTED_ARGUMENTS = {
        "args=(00000007,000000be,00000000,00000002)",
        "args=(00000000,00000000,00000000,00000001)",
        "args=(00000011,00000000,00000000,00000014)",
        "args=(00000007,000000be,00000000,00000002)",
        "args=(00000007,000000be,00000000,00000002)"
    };

    private byte[] config;
    private byte[] dacDriver;
    private byte[] selectorItem;
    private byte[] auxiliaryItem;
    private long currentSelector;
    private boolean dispatchPhase;
    private final List<Integer> configReads = new ArrayList<>();
    private final List<String> dispatchCalls = new ArrayList<>();
    private final List<String> moduleCalls = new ArrayList<>();
    private final List<String> dacWrites = new ArrayList<>();

    private Address address(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace()
            .getAddress(value & 0xffffffffL);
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

    private long readWord(EmulatorHelper emulator, long location) throws Exception {
        byte[] bytes = read(emulator, location, 4);
        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    private int readByte(EmulatorHelper emulator, long location) throws Exception {
        return read(emulator, location, 1)[0] & 0xff;
    }

    private int readU16(byte[] bytes, int offset) {
        return (bytes[offset] & 0xff) | ((bytes[offset + 1] & 0xff) << 8);
    }

    private byte[] configItem(int itemId) throws Exception {
        int entryOffset = 0x10 + itemId * 8;
        require(entryOffset + 8 <= config.length, "config item entry is outside config.bin");
        ByteBuffer buffer = ByteBuffer.wrap(config).order(ByteOrder.LITTLE_ENDIAN);
        int itemOffset = buffer.getInt(entryOffset);
        int itemLength = buffer.getInt(entryOffset + 4);
        require(itemOffset >= 0 && itemLength >= 2 && itemOffset + itemLength <= config.length,
            String.format("config item 0x%x has an invalid span", itemId));

        return java.util.Arrays.copyOfRange(config, itemOffset, itemOffset + itemLength);
    }

    private String sha256(Path path) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
            .digest(Files.readAllBytes(path)));
    }

    private long poolWord(long location) throws Exception {
        byte[] bytes = new byte[4];
        currentProgram.getMemory().getBytes(address(location), bytes);

        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    private boolean isModuleCallTrap(long location) throws Exception {
        if (location < 0xbfc00000L || location >= 0xbfd00000L) {
            return false;
        }

        byte[] instruction = new byte[2];
        currentProgram.getMemory().getBytes(address(location), instruction);
        int halfword = (instruction[0] & 0xff) | ((instruction[1] & 0xff) << 8);

        return halfword == 0xe805;
    }

    private void returnFromSyntheticCall(EmulatorHelper emulator, long result)
        throws Exception {
        long returnAddress = register(emulator, "ra");
        require((returnAddress & 1L) == 1L,
            String.format("synthetic call lost MIPS16 return tag: 0x%08x", returnAddress));
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
        emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
    }

    private void runDacOperationOne(EmulatorHelper emulator, long argument)
        throws Exception {
        emulator.writeRegister("sp", DAC_STACK);
        emulator.writeRegister("ra", DAC_STOP | 1L);
        emulator.writeRegister("a0", argument);
        emulator.writeRegister("a1", 0);
        emulator.writeRegister("a2", 0);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("pc", DAC_OP1);

        for (int steps = 0; steps < 20000; steps++) {
            long pc = register(emulator, "pc") & ~1L;
            if (pc == DAC_STOP) {
                require(register(emulator, "v0") == 1,
                    "drv_dac operation 1 returned an unexpected result");

                return;
            }

            if (pc == DAC_WRITE_HELPER) {
                long stack = register(emulator, "sp");
                int count = (int)readWord(emulator, stack + 0x10) & 0xff;
                dacWrites.add(String.format(
                    "dev=0x%02x bytes=%02x,%02x,%02x n=%d",
                    register(emulator, "a0") & 0xff,
                    register(emulator, "a1") & 0xff,
                    register(emulator, "a2") & 0xff,
                    register(emulator, "a3") & 0xff,
                    count
                ));
                returnFromSyntheticCall(emulator, 0);

                continue;
            }

            if ((pc & 0xffff0000L) == 0x1b000000L) {
                emulator.writeRegister("pc", pc & 0xfffeL);
                emulator.setContextRegister(
                    currentProgram.getRegister("ISA_MODE"),
                    BigInteger.ONE
                );

                continue;
            }

            if (!currentProgram.getMemory().contains(address(pc))) {
                throw new Exception(String.format(
                    "drv_dac operation 1 reached unmapped address 0x%08x",
                    pc
                ));
            }

            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "drv_dac operation 1 stopped at 0x%08x: %s",
                    pc,
                    emulator.getLastError()
                ));
            }
        }

        throw new Exception("drv_dac operation 1 exceeded its step limit");
    }

    private void mapDacBank(Memory memory) throws Exception {
        byte[] bankBytes = java.util.Arrays.copyOfRange(dacDriver, 0x0b00, 0x0f00);
        MemoryBlock bank = memory.createInitializedBlock(
            "usound_selector_dac_bank_a0",
            address(DAC_BANK_BASE),
            new ByteArrayInputStream(bankBytes),
            bankBytes.length,
            monitor,
            false
        );
        bank.setRead(true);
        bank.setWrite(true);
        bank.setExecute(true);
        currentProgram.getProgramContext().setValue(
            currentProgram.getRegister("ISA_MODE"),
            address(DAC_BANK_BASE),
            address(DAC_BANK_BASE + bankBytes.length - 1),
            BigInteger.ONE
        );
    }

    private void runFunction(
        EmulatorHelper emulator,
        long entry,
        long a0,
        long a1,
        long a2,
        long a3
    ) throws Exception {
        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", a0);
        emulator.writeRegister("a1", a1);
        emulator.writeRegister("a2", a2);
        emulator.writeRegister("a3", a3);
        emulator.writeRegister("pc", entry);

        for (int steps = 0; steps < 10000; steps++) {
            long pc = register(emulator, "pc") & ~1L;
            if (pc == STOP) {
                return;
            }

            if (pc == CONFIG_GETTER) {
                long itemId = register(emulator, "a0") & 0xffff;
                require(itemId == SELECTOR_CONFIG_ITEM || itemId == AUXILIARY_CONFIG_ITEM,
                    String.format("unexpected config getter item 0x%x", itemId));
                configReads.add((int)itemId);
                byte[] item = itemId == SELECTOR_CONFIG_ITEM ? selectorItem : auxiliaryItem;
                long result = itemId == SELECTOR_CONFIG_ITEM
                    ? currentSelector
                    : readU16(item, 0);
                returnFromSyntheticCall(emulator, result);
                continue;
            }

            if (isModuleCallTrap(pc)) {
                long slot = register(emulator, "v1");
                long operation = register(emulator, "a3");
                moduleCalls.add(String.format(
                    "slot=0x%x op=0x%x args=(%08x,%08x,%08x)",
                    slot,
                    operation,
                    register(emulator, "a0"),
                    register(emulator, "a1"),
                    register(emulator, "a2")
                ));
                if (dispatchPhase) {
                    dispatchCalls.add(String.format(
                        "slot=0x%x op=0x%x args=(%08x,%08x,%08x,%08x)",
                        slot,
                        operation,
                        register(emulator, "a0"),
                        register(emulator, "a1"),
                        register(emulator, "a2"),
                        operation
                    ));
                }

                if (dispatchPhase && slot == 0x0b && operation == 0x01) {
                    long argument = register(emulator, "a0");
                    long outerReturn = register(emulator, "ra");
                    long outerStack = register(emulator, "sp");
                    require(argument == 0
                            && register(emulator, "a1") == 0
                            && register(emulator, "a2") == 0,
                        "default drv_dac operation 1 call arguments changed");
                    runDacOperationOne(emulator, argument);
                    emulator.writeRegister("sp", outerStack);
                    emulator.writeRegister("ra", outerReturn);
                    emulator.writeRegister("pc", outerReturn & ~1L);
                    emulator.setContextRegister(
                        currentProgram.getRegister("ISA_MODE"),
                        BigInteger.ONE
                    );

                    continue;
                }

                returnFromSyntheticCall(emulator, 0);
                continue;
            }

            if (!currentProgram.getMemory().contains(address(pc))) {
                require(pc >= 0xbfc00000L && pc < 0xbfd00000L,
                    String.format("unmapped nonresident PC 0x%08x", pc));
                if (dispatchPhase) {
                    dispatchCalls.add(String.format(
                        "slot=0x%x op=0x%x args=(%08x,%08x,%08x,%08x)",
                        register(emulator, "v1"),
                        register(emulator, "a3"),
                        register(emulator, "a0"),
                        register(emulator, "a1"),
                        register(emulator, "a2"),
                        register(emulator, "a3")
                    ));
                }
                returnFromSyntheticCall(emulator, 0);
                continue;
            }

            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "function 0x%08x stopped at 0x%08x: %s",
                    entry,
                    pc,
                    emulator.getLastError()
                ));
            }
        }

        throw new Exception(String.format("function 0x%08x exceeded its step limit", entry));
    }

    private void runCase(EmulatorHelper emulator, int selector) throws Exception {
        currentSelector = selector;
        configReads.clear();
        dispatchCalls.clear();
        moduleCalls.clear();
        dacWrites.clear();
        dispatchPhase = false;
        emulator.writeMemory(address(RAM), new byte[RAM_LENGTH]);
        emulator.writeMemory(address(STATE), new byte[0x20]);
        emulator.writeMemory(address(STATE_RECORDS), new byte[0x60]);
        emulator.writeMemory(address(STATE_RECORD_POINTER), new byte[4]);
        emulator.writeRegister("s0", 0);
        emulator.writeRegister("s1", 0);

        runFunction(emulator, STATE_UPDATE, 0, 1, 0, 0);

        require(readByte(emulator, STATE + 8) == selector,
            String.format("FUN_48414600 failed to store selector %d at state+8", selector));
        require(readByte(emulator, STATE + 7) == readU16(auxiliaryItem, 0),
            "FUN_48414600 did not store config item 2 at state+7");
        require(configReads.equals(List.of(SELECTOR_CONFIG_ITEM, AUXILIARY_CONFIG_ITEM)),
            "FUN_48414600 config getter order differs: " + configReads);
        require(readWord(emulator, STATE_RECORD_POINTER)
                == STATE_RECORDS + 0x0c,
            "FUN_48414600 did not publish the event-1 state record");
        require(!moduleCalls.isEmpty(),
            "FUN_48414600 did not cross the synthetic module-call boundary");

        dispatchPhase = true;
        runFunction(emulator, DISPATCH, 16, 1, 0, 0);
        dispatchPhase = false;
        require(dispatchCalls.size() == 1,
            String.format("selector %d dispatched %d external calls", selector, dispatchCalls.size()));
        require(dispatchCalls.get(0).contains(String.format(
                "slot=0x%x op=0x%x args=(", EXPECTED_SLOTS[selector], EXPECTED_OPERATIONS[selector])),
            String.format("selector %d reached the wrong module operation: %s",
                selector, dispatchCalls.get(0)));
        require(dispatchCalls.get(0).contains(EXPECTED_ARGUMENTS[selector]),
            String.format("selector %d passed unexpected dispatch arguments: %s",
                selector, dispatchCalls.get(0)));

        if (selector == 1) {
            require(dacWrites.equals(List.of(
                    "dev=0x34 bytes=58,ea,bd n=2",
                    "dev=0xc0 bytes=02,c0,00 n=1",
                    "dev=0x34 bytes=56,c0,00 n=2")),
                "default selector drv_dac operation 1 writes changed: " + dacWrites);
        }
        else {
            require(dacWrites.isEmpty(),
                String.format("selector %d unexpectedly ran drv_dac: %s", selector, dacWrites));
        }

        println(String.format(
            "USOUND CONFIG VOLUME SELECTOR selector=%d stored=%d config_reads=%s dispatch=%s dac_i2c=%s module_calls=%s synthetic=config-getter,module-boundary,i2c-helper,external-services,ram",
            selector,
            readByte(emulator, STATE + 8),
            configReads,
            dispatchCalls.get(0),
            dacWrites,
            moduleCalls
        ));
    }

    private void verifyConfig() throws Exception {
        Path usoundPath = Path.of(getScriptArgs()[0]);
        Path configPath = Path.of(getScriptArgs()[1]);
        Path dacPath = Path.of(getScriptArgs()[2]);
        require(EXPECTED_USOUND_SHA256.equals(sha256(usoundPath)),
            "usound.ap SHA-256 mismatch");
        require(EXPECTED_CONFIG_SHA256.equals(sha256(configPath)),
            "config.bin SHA-256 mismatch");
        require(EXPECTED_DAC_SHA256.equals(sha256(dacPath)),
            "drv_dac.drv SHA-256 mismatch");
        config = Files.readAllBytes(configPath);
        dacDriver = Files.readAllBytes(dacPath);
        selectorItem = configItem(SELECTOR_CONFIG_ITEM);
        auxiliaryItem = configItem(AUXILIARY_CONFIG_ITEM);
        require(selectorItem.length == 14
                && readU16(selectorItem, 0) == 1
                && readU16(selectorItem, 2) == 5,
            "config item 1 does not contain the expected default and enum count");
        for (int selector = 0; selector < 5; selector++) {
            require(readU16(selectorItem, 4 + selector * 2) == selector,
                "config item 1 does not enumerate selectors 0..4");
        }
        require(poolWord(0x484146f8L) == (CONFIG_GETTER | 1L),
            "state updater config getter pool pointer changed");
        require(poolWord(0x484146f4L) == STATE,
            "state updater shared-state pool pointer changed");
        require(poolWord(0x486d4680L) == STATE,
            "volume dispatcher shared-state pool pointer changed");
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 3,
            "usage: RunUsoundVolumeSelectorChainProbe.java USOUND.AP CONFIG.BIN DRV_DAC.DRV");
        verifyConfig();

        Memory memory = currentProgram.getMemory();
        mapDacBank(memory);
        MemoryBlock ram = memory.createInitializedBlock(
            "usound_volume_selector_chain_ram",
            address(RAM),
            new ByteArrayInputStream(new byte[RAM_LENGTH]),
            RAM_LENGTH,
            monitor,
            false
        );
        ram.setRead(true);
        ram.setWrite(true);

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw operation) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);

            for (int selector = 0; selector < 5; selector++) {
                runCase(emulator, selector);
            }

            println("USOUND CONFIG VOLUME SELECTOR CHAIN P-CODE PASS "
                + "selectors=0..4 real_mips16=true "
                + "synthetic=config-getter,other-module-calls,i2c-write-helper,external-services,ram");
        }
        finally {
            emulator.dispose();
        }
    }
}
