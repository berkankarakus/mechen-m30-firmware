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
    private static final long RAM = 0x9fc10000L;
    private static final int RAM_SIZE = 0x2000;
    private static final long STACK = RAM + 0x1000L;
    private static final String EXPECTED_AP_SHA256 =
        "e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf";
    private static final String EXPECTED_CONFIG_SHA256 =
        "900f814711f50446802ee36bcc2d1560df55b9d2fb4e2d964bb35004517b6d19";
    private static final int[] CONFIG_ITEMS = {0x107, 0x108, 0x10c, 0x10f, 0x114, 0x115};
    private static final int[] SETTER_LENGTHS = {6, 6, 8, 16, 1, 1};

    private byte[] configBin;
    private final List<String> getterCalls = new ArrayList<>();
    private final List<String> setterCalls = new ArrayList<>();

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
        returnFromBoundary(emulator, 0);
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
        require(getScriptArgs().length == 2,
            "usage: RunUsoundAppFormatConfigProbe.java USOUND.AP config.bin");
        byte[] ap = Files.readAllBytes(Path.of(getScriptArgs()[0]));
        configBin = Files.readAllBytes(Path.of(getScriptArgs()[1]));
        require(EXPECTED_AP_SHA256.equals(sha256(ap)), "usound.ap SHA-256 mismatch");
        require(EXPECTED_CONFIG_SHA256.equals(sha256(configBin)), "config.bin SHA-256 mismatch");
        require(currentProgram.getMemory().getBlock(address(ENTRY)) != null,
            "USOUND AP function was not loaded at the expected address");
        addRam(currentProgram.getMemory());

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
