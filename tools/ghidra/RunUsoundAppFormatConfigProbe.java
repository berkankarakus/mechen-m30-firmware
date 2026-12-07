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
import java.util.Arrays;
import java.util.List;

/** Trace USOUND's real config-item-to-driver-format setter with synthetic API edges. */
public class RunUsoundAppFormatConfigProbe extends GhidraScript {
    private static final long ENTRY = 0x40054c00L;
    private static final long STOP = 0x700300L;
    private static final long CONFIG_GETTER = 0x4851464cL;
    private static final long MODULE_5_BREAK = 0xbfc166aeL;
    private static final long DRIVER_SETTER = 0xbfc31628L;
    private static final long DRIVER_COPY_STUB = 0xbfc326a8L;
    private static final long DRIVER_RETURN = 0x700320L;
    private static final long DRIVER_CODE = 0xbfc30000L;
    private static final long DRIVER_DATA = 0x9fc33c00L;
    private static final long FORMAT_FLAG = 0x9fc33e20L;
    private static final int DRIVER_CODE_FILE_OFFSET = 0x200;
    private static final int DRIVER_CODE_LENGTH = 0x26b0;
    private static final int DRIVER_DATA_FILE_OFFSET = 0x2900;
    private static final int DRIVER_DATA_LENGTH = 0x154;
    private static final int DRIVER_BSS_LENGTH = 0xd4;
    private static final long RAM = 0x9fc10000L;
    private static final int RAM_SIZE = 0x2000;
    private static final long STACK = RAM + 0x1000L;
    private static final String EXPECTED_AP_SHA256 =
        "e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf";
    private static final String EXPECTED_CONFIG_SHA256 =
        "900f814711f50446802ee36bcc2d1560df55b9d2fb4e2d964bb35004517b6d19";
    private static final String EXPECTED_DRIVER_SHA256 =
        "e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc";
    private static final int[] CONFIG_ITEMS = {0x107, 0x108, 0x10c, 0x10f, 0x114, 0x115};
    private static final int[] SETTER_LENGTHS = {6, 6, 8, 16, 1, 1};

    private byte[] configBin;
    private final List<String> getterCalls = new ArrayList<>();
    private final List<String> setterCalls = new ArrayList<>();
    private boolean executeDriverSetter;
    private int driverSetterCalls;
    private int syntheticCopyCalls;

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

    private String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

    private byte[] configItem(int itemId) throws Exception {
        int directoryOffset = 0x10 + itemId * 8;
        ByteBuffer directory = ByteBuffer.wrap(configBin).order(ByteOrder.LITTLE_ENDIAN);
        long payloadOffset = directory.getInt(directoryOffset) & 0xffffffffL;
        long payloadLength = directory.getInt(directoryOffset + 4) & 0xffffffffL;
        require(payloadOffset + payloadLength <= configBin.length,
            String.format("config item 0x%x payload is outside config.bin", itemId));

        return Arrays.copyOfRange(
            configBin,
            (int)payloadOffset,
            (int)(payloadOffset + payloadLength)
        );
    }

    private void returnFromBoundary(EmulatorHelper emulator, long value) throws Exception {
        long returnAddress = register(emulator, "ra");
        require((returnAddress & 1L) == 1L,
            String.format("MIPS16 return address lost its mode bit: 0x%08x", returnAddress));
        emulator.writeRegister("v0", value);
        emulator.writeRegister("pc", returnAddress & ~1L);
        emulator.setContextRegister(
            currentProgram.getRegister("ISA_MODE"),
            BigInteger.ONE
        );
    }

    private void handleConfigGetter(EmulatorHelper emulator) throws Exception {
        int itemId = (int)register(emulator, "a0");
        long destination = register(emulator, "a1");
        int requestedLength = (int)register(emulator, "a2");
        int callIndex = getterCalls.size();
        require(callIndex < CONFIG_ITEMS.length,
            "USOUND requested more config items than expected");
        require(itemId == CONFIG_ITEMS[callIndex],
            String.format("unexpected config getter id at call %d: 0x%x", callIndex, itemId));

        byte[] payload = configItem(itemId);
        int copiedLength = Math.min(requestedLength, payload.length);
        emulator.writeMemory(address(destination), Arrays.copyOf(payload, copiedLength));
        getterCalls.add(String.format(
            "item=0x%x requested=%d actual=%d data=%s",
            itemId,
            requestedLength,
            copiedLength,
            hex(payload, copiedLength)
        ));
        returnFromBoundary(emulator, 0);
    }

    private void handleDriverSetter(EmulatorHelper emulator) throws Exception {
        long index = register(emulator, "a0");
        long source = register(emulator, "a1");
        int length = (int)register(emulator, "a2");
        long operation = register(emulator, "a3");
        require(operation == 3, "USOUND called an unexpected module-5 operation");
        require(index == setterCalls.size(),
            String.format("unexpected driver config index: %d", index));
        require(index < CONFIG_ITEMS.length, "USOUND wrote more driver items than expected");
        require(length == SETTER_LENGTHS[(int)index],
            String.format("driver config index %d has unexpected length %d", index, length));

        byte[] value = emulator.readMemory(address(source), length);
        setterCalls.add(String.format(
            "index=%d len=%d value=%s",
            index,
            length,
            hex(value, value.length)
        ));

        if (executeDriverSetter) {
            invokeDriverSetter(emulator, index, source, length);
            driverSetterCalls++;
        }

        returnFromBoundary(emulator, 0);
    }

    private void invokeDriverSetter(
        EmulatorHelper emulator,
        long index,
        long source,
        int length
    ) throws Exception {
        long applicationReturn = register(emulator, "ra");
        emulator.writeRegister("ra", DRIVER_RETURN | 1L);
        emulator.writeRegister("a0", index);
        emulator.writeRegister("a1", source);
        emulator.writeRegister("a2", length);
        emulator.setContextRegister(
            currentProgram.getProgramContext().getRegister("ISA_MODE"),
            BigInteger.ONE
        );
        emulator.writeRegister("pc", DRIVER_SETTER);

        for (int steps = 0; steps < 10000; steps++) {
            long pc = register(emulator, "pc") & ~1L;
            if (pc == DRIVER_RETURN) {
                require(register(emulator, "v0") == 0,
                    String.format("driver setter index %d returned an error", index));
                emulator.writeRegister("ra", applicationReturn);
                emulator.setContextRegister(
                    currentProgram.getProgramContext().getRegister("ISA_MODE"),
                    BigInteger.ONE
                );
                emulator.writeRegister("pc", applicationReturn & ~1L);

                return;
            }

            if (pc == DRIVER_COPY_STUB) {
                long destination = register(emulator, "a0");
                long copySource = register(emulator, "a1");
                int copyLength = (int)register(emulator, "a2");
                long copyMode = register(emulator, "a3");
                require(copyMode == 0,
                    String.format("unexpected driver copy mode 0x%x", copyMode));
                require(copyLength >= 0 && copyLength <= 0x10,
                    String.format("unexpected driver copy length %d", copyLength));

                byte[] bytes = emulator.readMemory(address(copySource), copyLength);
                emulator.writeMemory(address(destination), bytes);
                syntheticCopyCalls++;
                emulator.writeRegister("v0", 0);
                emulator.setContextRegister(
                    currentProgram.getProgramContext().getRegister("ISA_MODE"),
                    BigInteger.ONE
                );
                emulator.writeRegister("pc", register(emulator, "ra") & ~1L);

                continue;
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "driver setter stopped at 0x%08x: %s",
                    pc,
                    emulator.getLastError()
                ));
            }
        }

        throw new Exception("driver setter exceeded the instruction limit");
    }

    private void mapDriver(Memory memory, byte[] driver) throws Exception {
        byte[] code = Arrays.copyOfRange(
            driver,
            DRIVER_CODE_FILE_OFFSET,
            DRIVER_CODE_FILE_OFFSET + DRIVER_CODE_LENGTH
        );
        MemoryBlock codeBlock = memory.createInitializedBlock(
            "usound_config_probe_driver_code",
            address(DRIVER_CODE),
            new ByteArrayInputStream(code),
            code.length,
            monitor,
            false
        );
        codeBlock.setRead(true);
        codeBlock.setExecute(true);
        currentProgram.getProgramContext().setValue(
            currentProgram.getProgramContext().getRegister("ISA_MODE"),
            address(DRIVER_CODE),
            address(DRIVER_CODE + DRIVER_CODE_LENGTH - 1L),
            BigInteger.ONE
        );
        for (long entry : new long[] {DRIVER_SETTER, 0xbfc31de8L}) {
            disassemble(address(entry));
            createFunction(address(entry), null);
        }

        byte[] data = new byte[DRIVER_DATA_LENGTH + DRIVER_BSS_LENGTH];
        System.arraycopy(
            driver,
            DRIVER_DATA_FILE_OFFSET,
            data,
            0,
            DRIVER_DATA_LENGTH
        );
        MemoryBlock dataBlock = memory.createInitializedBlock(
            "usound_config_probe_driver_data",
            address(DRIVER_DATA),
            new ByteArrayInputStream(data),
            data.length,
            monitor,
            false
        );
        dataBlock.setRead(true);
        dataBlock.setWrite(true);
    }

    private String hex(byte[] bytes, int length) {
        StringBuilder result = new StringBuilder();
        for (int index = 0; index < length; index++) {
            result.append(String.format("%02x", bytes[index] & 0xff));
        }

        return result.toString();
    }

    private void addRam(Memory memory) throws Exception {
        MemoryBlock block = memory.createInitializedBlock(
            "usound_app_format_probe_ram",
            address(RAM),
            new ByteArrayInputStream(new byte[RAM_SIZE]),
            RAM_SIZE,
            monitor,
            false
        );
        block.setRead(true);
        block.setWrite(true);
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 2 || getScriptArgs().length == 3,
            "usage: RunUsoundAppFormatConfigProbe.java USOUND.AP config.bin [USOUND.DRV]");
        byte[] ap = Files.readAllBytes(Path.of(getScriptArgs()[0]));
        configBin = Files.readAllBytes(Path.of(getScriptArgs()[1]));
        require(EXPECTED_AP_SHA256.equals(sha256(ap)), "usound.ap SHA-256 mismatch");
        require(EXPECTED_CONFIG_SHA256.equals(sha256(configBin)), "config.bin SHA-256 mismatch");

        executeDriverSetter = getScriptArgs().length == 3;
        byte[] driver = null;
        if (executeDriverSetter) {
            driver = Files.readAllBytes(Path.of(getScriptArgs()[2]));
            require(EXPECTED_DRIVER_SHA256.equals(sha256(driver)),
                "usound.drv SHA-256 mismatch");
        }

        require(currentProgram.getMemory().getBlock(address(ENTRY)) != null,
            "USOUND AP function was not loaded at the expected address");
        addRam(currentProgram.getMemory());
        if (executeDriverSetter) {
            mapDriver(currentProgram.getMemory(), driver);
        }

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
            emulator.writeRegister("sp", STACK + 0x800);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", 0);
            emulator.writeRegister("a1", 0);
            emulator.writeRegister("a2", 0);
            emulator.writeRegister("a3", 0);
            emulator.writeRegister("s0", 0);
            emulator.writeRegister("s1", 0);
            emulator.writeRegister("pc", ENTRY);

            int steps = 0;
            for (; steps < 10000; steps++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    break;
                }

                if (pc == CONFIG_GETTER) {
                    handleConfigGetter(emulator);
                    continue;
                }

                if (pc == MODULE_5_BREAK) {
                    handleDriverSetter(emulator);
                    continue;
                }

                if (!currentProgram.getMemory().contains(address(pc))) {
                    throw new Exception(String.format(
                        "unexpected unmapped control-flow target 0x%08x",
                        pc
                    ));
                }

                if (!emulator.step(monitor)) {
                    throw new Exception(String.format(
                        "USOUND format initializer stopped at 0x%08x: %s",
                        pc,
                        emulator.getLastError()
                    ));
                }
            }

            require((register(emulator, "pc") & ~1L) == STOP,
                "USOUND format initializer did not return");
            require(getterCalls.size() == CONFIG_ITEMS.length,
                "unexpected number of config getter calls: " + getterCalls);
            require(setterCalls.size() == CONFIG_ITEMS.length,
                "unexpected number of module-5 op-3 calls: " + setterCalls);
            require(setterCalls.get(5).equals("index=5 len=1 value=00"),
                "config item 0x115 default did not reach format index 5: " + setterCalls.get(5));
            if (executeDriverSetter) {
                require(driverSetterCalls == CONFIG_ITEMS.length,
                    "not every module-5 setter call reached the real driver handler");
                require(syntheticCopyCalls == CONFIG_ITEMS.length,
                    "unexpected number of synthetic driver copy calls: " + syntheticCopyCalls);
                require(register(emulator, "pc") == STOP,
                    "unexpected program counter after driver setters returned");
                int formatFlag = emulator.readMemory(address(FORMAT_FLAG), 1)[0] & 0xff;
                require(formatFlag == 0,
                    String.format("driver format flag is 0x%02x, expected config default 0", formatFlag));
                println(String.format(
                    "USOUND APP TO DRIVER FORMAT P-CODE PASS driver-sha256=%s "
                        + "module5-op3=%d driver-setter=%d format-flag@%08x=%02x "
                        + "synthetic=module5-dispatch,memcpy",
                    EXPECTED_DRIVER_SHA256,
                    setterCalls.size(),
                    driverSetterCalls,
                    FORMAT_FLAG,
                    formatFlag
                ));
            }

            for (int index = 0; index < getterCalls.size(); index++) {
                println("USOUND APP FORMAT CONFIG GET " + getterCalls.get(index));
                println("USOUND APP FORMAT CONFIG SET " + setterCalls.get(index));
            }
            println(String.format(
                "USOUND APP FORMAT CONFIG P-CODE PASS ap-sha256=%s config-sha256=%s entry=0x%08x index5-default=0 [synthetic=config-getter,module5-op3-return] steps=%d",
                EXPECTED_AP_SHA256,
                EXPECTED_CONFIG_SHA256,
                ENTRY,
                steps
            ));
        }
        finally {
            emulator.dispose();
        }
    }
}
