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
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/** Trace the real shared USOUND alternate-volume dispatch for selectors 0..5. */
public class RunUsoundAlternateVolumeDispatchProbe extends GhidraScript {
    private static final long ENTRY = 0x486d4600L;
    private static final long DISPATCH_TABLE = 0x486d4630L;
    private static final long GLOBALS = 0x486d4680L;
    private static final long STOP = 0x700300L;
    private static final long STACK = 0x9fc1af00L;
    private static final long RAM = 0x9fc1a000L;
    private static final int RAM_LENGTH = 0x2000;
    private static final long EXPECTED_STATE = 0x9fc1a1c8L;
    private static final String EXPECTED_SHA256 =
        "e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf";
    private static final int[] EXPECTED_OFFSETS = {0x33, 0x0b, 0x17, 0x33, 0x33};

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

    private long programWord(long location) throws Exception {
        byte[] bytes = new byte[4];
        currentProgram.getMemory().getBytes(address(location), bytes);
        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    private int signedHalf(Memory memory, long location) throws Exception {
        byte[] bytes = new byte[2];
        memory.getBytes(address(location), bytes);
        return (short)((bytes[0] & 0xff) | ((bytes[1] & 0xff) << 8));
    }

    private long targetForSelector(int selector) throws Exception {
        int offset = signedHalf(currentProgram.getMemory(), DISPATCH_TABLE + selector * 2L);
        return DISPATCH_TABLE + offset;
    }

    private void verifyService(int selector, int volume, List<String> services)
        throws Exception {
        if (selector == 5) {
            require(services.isEmpty(), "selector 5 unexpectedly issued an external call");

            return;
        }

        require(services.size() == 1,
            String.format("selector %d issued %d external calls", selector, services.size()));
        String service = services.get(0);
        if (selector == 1) {
            require(service.contains("slot=0xb op=0x1 args=("),
                "selector 1 did not call drv_dac operation 1: " + service);

            return;
        }

        if (selector == 2) {
            require(service.contains("slot=0xc op=0x14 args=("),
                "selector 2 did not call audio-device operation 0x14: " + service);

            return;
        }

        require(service.contains("slot=0xc op=0x2 args=("),
            String.format("selector %d did not call audio-device operation 2: %s",
                selector, service));
    }

    private void verifyInput(String path) throws Exception {
        byte[] image = Files.readAllBytes(Path.of(path));
        String digest = HexFormat.of().formatHex(
            MessageDigest.getInstance("SHA-256").digest(image)
        );
        require(EXPECTED_SHA256.equals(digest), "usound.ap SHA-256 mismatch: " + digest);

        for (int selector = 0; selector < EXPECTED_OFFSETS.length; selector++) {
            int actualOffset = signedHalf(
                currentProgram.getMemory(),
                DISPATCH_TABLE + selector * 2L
            );
            require(actualOffset == EXPECTED_OFFSETS[selector],
                String.format("selector %d table offset 0x%x != 0x%x",
                    selector, actualOffset, EXPECTED_OFFSETS[selector]));
        }
    }

    private void makeWritable(Memory memory) throws Exception {
        for (MemoryBlock block : memory.getBlocks()) {
            if (block.contains(address(ENTRY))) {
                block.setWrite(true);
            }
        }

        MemoryBlock ram = memory.createInitializedBlock(
            "usound_alternate_volume_probe_ram",
            address(RAM),
            new ByteArrayInputStream(new byte[RAM_LENGTH]),
            RAM_LENGTH,
            monitor,
            false
        );
        ram.setRead(true);
        ram.setWrite(true);
    }

    private void runCase(int selector, int volume, int enabled) throws Exception {
        long state = programWord(GLOBALS);
        long selectorAddress = state + 8;
        Memory memory = currentProgram.getMemory();
        memory.setBytes(address(RAM), new byte[RAM_LENGTH]);
        memory.setBytes(address(selectorAddress), new byte[] {(byte)selector});

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        List<String> dispatches = new ArrayList<>();
        List<String> services = new ArrayList<>();
        boolean dispatchObserved = false;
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
            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", volume);
            emulator.writeRegister("a1", enabled);
            emulator.writeRegister("a2", 0);
            emulator.writeRegister("a3", 0);
            emulator.writeRegister("pc", ENTRY);

            long expectedTarget = selector < EXPECTED_OFFSETS.length
                ? targetForSelector(selector) & ~1L
                : -1L;
            int steps;
            for (steps = 0; steps < 2000; steps++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    break;
                }

                if (expectedTarget >= 0 && pc == expectedTarget && !dispatchObserved) {
                    long argument0 = register(emulator, "a0");
                    long argument1 = register(emulator, "a1");
                    long argument2 = register(emulator, "a2");
                    int clampedVolume = Math.min(volume, 100);
                    require(argument0 == 100 - clampedVolume,
                        "dispatch did not receive reversed, clamped volume");
                    require(argument1 == state,
                        "dispatch did not receive the shared helper state pointer");
                    require(argument2 == (enabled == 0 ? 0 : 1),
                        "dispatch did not normalize the enable argument");
                    dispatches.add(String.format(
                        "target=0x%08x args=(%08x,%08x,%08x)",
                        pc,
                        argument0,
                        argument1,
                        argument2
                    ));
                    dispatchObserved = true;
                }

                boolean kernelImportTrap = pc >= 0xbfc16400L
                    && pc < 0xbfc16420L
                    && ((pc - 0xbfc16400L) & 3L) == 2L;
                boolean moduleImportTrap = pc == 0xbfc166aaL
                    || pc == 0xbfc166aeL
                    || pc == 0xbfc166b2L;
                if (kernelImportTrap || moduleImportTrap) {
                    services.add(String.format(
                        "import=0x%08x slot=0x%x op=0x%x args=(%08x,%08x,%08x,%08x)",
                        pc,
                        register(emulator, "v1"),
                        register(emulator, "a3"),
                        register(emulator, "a0"),
                        register(emulator, "a1"),
                        register(emulator, "a2"),
                        register(emulator, "a3")
                    ));
                    long returnAddress = register(emulator, "ra");
                    emulator.writeRegister("v0", 0);
                    emulator.writeRegister("pc", returnAddress & ~1L);
                    emulator.setContextRegister(
                        currentProgram.getRegister("ISA_MODE"),
                        BigInteger.ONE
                    );
                    continue;
                }

                if (!currentProgram.getMemory().contains(address(pc))) {
                    require(pc >= 0xbfc00000L && pc < 0xbfd00000L,
                        String.format("unclassified external transfer to 0x%08x", pc));
                    services.add(String.format("resident=0x%08x synthetic-return=0", pc));
                    long returnAddress = register(emulator, "ra");
                    emulator.writeRegister("v0", 0);
                    emulator.writeRegister("pc", returnAddress & ~1L);
                    emulator.setContextRegister(
                        currentProgram.getRegister("ISA_MODE"),
                        BigInteger.ONE
                    );
                    continue;
                }

                if (!emulator.step(monitor)) {
                    throw new Exception(String.format(
                        "selector %d stopped at 0x%08x: %s",
                        selector,
                        pc,
                        emulator.getLastError()
                    ));
                }
            }

            require(steps < 2000 && (register(emulator, "pc") & ~1L) == STOP,
                "alternate-volume helper did not return");
            require(dispatchObserved == (selector < 5),
                "unexpected number of selector dispatches");
            verifyService(selector, volume, services);
            println(String.format(
                "USOUND ALT VOLUME selector=%d volume=%d enabled=%d dispatch=%s services=%s steps=%d",
                selector,
                volume,
                enabled,
                dispatches.isEmpty() ? "none" : dispatches.get(0),
                services,
                steps
            ));
        }
        finally {
            emulator.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1,
            "usage: RunUsoundAlternateVolumeDispatchProbe.java USOUND_AP");
        verifyInput(getScriptArgs()[0]);
        makeWritable(currentProgram.getMemory());
        require(programWord(GLOBALS) == EXPECTED_STATE,
            "alternate-volume state pointer changed");

        byte[] initialSelectorBytes = new byte[1];
        currentProgram.getMemory().getBytes(address(EXPECTED_STATE + 8), initialSelectorBytes);
        int initialSelector = initialSelectorBytes[0] & 0xff;
        println(String.format(
            "USOUND ALT VOLUME SYNTHETIC INITIAL selector=%d source=zeroed-RAM",
            initialSelector
        ));
        runCase(0, 16, 1);
        for (int volume : new int[] {0, 16, 33, 34, 100, 120}) {
            runCase(1, volume, 1);
        }
        runCase(2, 16, 0);
        runCase(3, 16, 1);
        runCase(4, 16, 1);
        runCase(5, 16, 1);
        println("USOUND ALT VOLUME DISPATCH P-CODE PASS real_mips16=true "
            + "synthetic=selector-state,syscall-returns; real-handler-code=true");
    }
}
