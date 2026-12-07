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

/** Execute the kernel's special IRQ-0x10 timer registration path. */
public class RunKernelTimerIrqProbe extends GhidraScript {
    private static final long REQUEST_TIMER_IRQ = 0x9118L;
    private static final long FREE_TIMER_IRQ = 0x91f0L;
    private static final long SET_CALLBACK_HOOK = 0x956cL;
    private static final long CALLBACK_HOOK_CELL = 0x00013d34L;
    private static final long USOUND_HOOK = 0xbfc311a1L;
    private static final long TIMER_CALLBACKS = 0x9fc1aa6cL;
    private static final long TIMER_PRIORITY = 0xc00a00d0L;
    private static final long TIMER_ARGUMENT_0 = 0xc00a00dcL;
    private static final long TIMER_ARGUMENT_1 = 0xc00a00e0L;
    private static final long TIMER_ENABLE = 0xc00a00d8L;
    private static final long IRQ_SAVE = 0xbfc064b0L;
    private static final long IRQ_RESTORE = 0xbfc064bcL;
    private static final long DEFAULT_CALLBACK = 0xbfc19a75L;
    private static final long STOP = 0x700300L;
    private static final long STACK = 0x10000000L;
    private static final long DESCRIPTORS = 0x10001000L;
    private static final int TIMER_COUNT = 4;
    private static final int TIMER_MMIO_BYTES = 0x1000;
    private static final int MAX_STEPS = 2000;
    private static final String EXPECTED_SHA256 =
        "58f9d0c62bdbdab7cfeee1c5e65bbe8b88ee962f8eecd3dd0515d1a1056d8bd6";

    private final List<Long> restoredIrqStates = new ArrayList<>();
    private EmulatorHelper emulator;

    private Address address(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private void require(boolean condition, String message) throws Exception {
        if (!condition) {
            throw new Exception(message);
        }
    }

    private long register(String name) throws Exception {
        return emulator.readRegister(name).longValue() & 0xffffffffL;
    }

    private long readWord(long location) throws Exception {
        byte[] bytes = emulator.readMemory(address(location), 4);
        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    private void writeWord(long location, long value) throws Exception {
        emulator.writeMemory(address(location), new byte[] {
            (byte)value,
            (byte)(value >>> 8),
            (byte)(value >>> 16),
            (byte)(value >>> 24)
        });
    }

    private void initializeWord(Memory memory, long location, long value) throws Exception {
        memory.setBytes(address(location), new byte[] {
            (byte)value,
            (byte)(value >>> 8),
            (byte)(value >>> 16),
            (byte)(value >>> 24)
        });
    }

    private void writeDescriptor(int timer, int priority, long argument0,
            long argument1, long callback) throws Exception {
        long descriptor = DESCRIPTORS + timer * 0x10L;
        emulator.writeMemory(address(descriptor), new byte[] {
            (byte)timer,
            (byte)priority,
            0,
            0,
            (byte)argument0,
            (byte)(argument0 >>> 8),
            (byte)(argument0 >>> 16),
            (byte)(argument0 >>> 24),
            (byte)argument1,
            (byte)(argument1 >>> 8),
            (byte)(argument1 >>> 16),
            (byte)(argument1 >>> 24),
            (byte)callback,
            (byte)(callback >>> 8),
            (byte)(callback >>> 16),
            (byte)(callback >>> 24)
        });
    }

    private void returnFromBoundary(long result) throws Exception {
        long returnAddress = register("ra");
        require((returnAddress & 1L) == 1L,
            String.format("MIPS16 return address lost its mode bit: 0x%08x", returnAddress));
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
        emulator.setContextRegister(
            currentProgram.getRegister("ISA_MODE"),
            BigInteger.ONE
        );
    }

    private long invoke(long function, long argument0, long argument1, String label)
        throws Exception {
        emulator.writeRegister("sp", STACK + 0x800);
        emulator.writeRegister("s1", 0);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", argument0);
        emulator.writeRegister("a1", argument1);
        emulator.writeRegister("a2", 0);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("pc", function);

        for (int step = 0; step < MAX_STEPS; step++) {
            long pc = register("pc") & ~1L;
            if (pc == STOP) {
                return register("v0");
            }

            if ((pc >= 0x9000L && pc < 0x9400L)
                    || (pc >= 0x9400L && pc < 0x9700L)) {
                emulator.setContextRegister(
                    currentProgram.getRegister("ISA_MODE"),
                    BigInteger.ONE
                );
            }

            if (pc == IRQ_SAVE) {
                returnFromBoundary(0x1234);
                continue;
            }

            if (pc == IRQ_RESTORE) {
                restoredIrqStates.add(register("a0"));
                returnFromBoundary(0);
                continue;
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "%s stopped at 0x%08x: %s",
                    label,
                    pc,
                    emulator.getLastError()
                ));
            }
        }

        throw new Exception(label + " exceeded the instruction limit");
    }

    private void addWritableBlock(Memory memory, String name, long start, int size)
        throws Exception {
        MemoryBlock block = memory.createInitializedBlock(
            name,
            address(start),
            new ByteArrayInputStream(new byte[size]),
            size,
            monitor,
            false
        );
        block.setRead(true);
        block.setWrite(true);
        block.setExecute(true);
    }

    private String hash(byte[] data) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1,
            "usage: RunKernelTimerIrqProbe.java KERNEL.DRV");
        byte[] image = Files.readAllBytes(Path.of(getScriptArgs()[0]));
        require(EXPECTED_SHA256.equals(hash(image)), "kernel.drv SHA-256 mismatch");

        Memory memory = currentProgram.getMemory();
        addWritableBlock(memory, "timer_irq_probe_ram", 0x9fc1a000L, 0x2000);
        addWritableBlock(memory, "timer_irq_probe_mmio", 0xc00a0000L, TIMER_MMIO_BYTES);
        addWritableBlock(memory, "timer_irq_probe_stack", STACK, 0x1000);
        addWritableBlock(memory, "timer_irq_probe_descriptors", DESCRIPTORS, 0x100);
        addWritableBlock(memory, "timer_irq_probe_low_ram", 0x00013000L, 0x1000);
        initializeWord(memory, CALLBACK_HOOK_CELL, 0);

        for (int timer = 0; timer < TIMER_COUNT; timer++) {
            initializeWord(memory, TIMER_CALLBACKS + timer * 4L, 0);
            initializeWord(memory, TIMER_ARGUMENT_0 + timer * 0x10L, 0);
            initializeWord(memory, TIMER_ARGUMENT_1 + timer * 0x10L, 0);
            initializeWord(memory, TIMER_ENABLE + timer * 0x10L, 0);
        }

        emulator = new EmulatorHelper(currentProgram);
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

            long hookResult = invoke(
                SET_CALLBACK_HOOK,
                USOUND_HOOK,
                2,
                "register callback hook"
            );
            require(hookResult == 0,
                "kernel callback-hook subcommand 2 returned nonzero");
            require(readWord(CALLBACK_HOOK_CELL) == USOUND_HOOK,
                "kernel callback-hook subcommand 2 did not store the USOUND callback");
            println(String.format(
                "KERNEL_CALLBACK_HOOK subcommand=2 callback=0x%08x cell=0x%08x result=%d",
                USOUND_HOOK,
                CALLBACK_HOOK_CELL,
                hookResult
            ));

            for (int timer = 0; timer < TIMER_COUNT; timer++) {
                int priority = 0x20 + timer;
                long argument0 = 0x11220000L + timer;
                long argument1 = 0x33440000L + timer;
                long callback = 0xbfc30001L + timer * 0x20L;
                writeDescriptor(timer, priority, argument0, argument1, callback);

                long result = invoke(
                    REQUEST_TIMER_IRQ,
                    DESCRIPTORS + timer * 0x10L,
                    0,
                    "request timer IRQ"
                );
                require(result == 0, "timer IRQ request failed for channel " + timer);
                require(readWord(TIMER_CALLBACKS + timer * 4L) == callback,
                    "timer callback pointer mismatch for channel " + timer);
                require(readWord(TIMER_ARGUMENT_0 + timer * 0x10L) == argument0,
                    "timer argument 0 mismatch for channel " + timer);
                require(readWord(TIMER_ARGUMENT_1 + timer * 0x10L) == argument1,
                    "timer argument 1 mismatch for channel " + timer);
                require(((readWord(TIMER_PRIORITY) >>> (timer * 8)) & 0xff) == priority,
                    "timer priority byte mismatch for channel " + timer);
                require(readWord(TIMER_ENABLE + timer * 0x10L) == ((priority << 1) | 1),
                    "timer enable word mismatch for channel " + timer);
                println(String.format(
                    "TIMER_IRQ_REQUEST channel=%d callback=0x%08x priority=0x%02x args=(0x%08x,0x%08x)",
                    timer,
                    callback,
                    priority,
                    argument0,
                    argument1
                ));
            }

            writeDescriptor(2, 0x7f, 0, 0, 0);
            long defaultResult = invoke(
                REQUEST_TIMER_IRQ,
                DESCRIPTORS + 2 * 0x10L,
                0,
                "duplicate timer IRQ request"
            );
            require(defaultResult == 0xffffffffL,
                "duplicate timer registration did not reject the occupied channel");
            require(readWord(TIMER_CALLBACKS + 2 * 4L) == 0xbfc30041L,
                "duplicate request replaced the registered callback with the default");

            long expectedPriorityRegister = readWord(TIMER_PRIORITY);
            for (int timer = 0; timer < TIMER_COUNT; timer++) {
                invoke(FREE_TIMER_IRQ, timer, 0, "free timer IRQ");
                require(readWord(TIMER_CALLBACKS + timer * 4L) == 0,
                    "timer callback slot was not cleared for channel " + timer);
                require(readWord(TIMER_ARGUMENT_0 + timer * 0x10L)
                        == 0x11220000L + timer,
                    "timer argument 0 changed unexpectedly while freeing channel " + timer);
                require(readWord(TIMER_ARGUMENT_1 + timer * 0x10L)
                        == 0x33440000L + timer,
                    "timer argument 1 changed unexpectedly while freeing channel " + timer);
                require(readWord(TIMER_ENABLE + timer * 0x10L) == 0,
                    "timer enable register was not cleared for channel " + timer);
                expectedPriorityRegister |= (~(0xffL << (timer * 8))) & 0xffffffffL;
                require(readWord(TIMER_PRIORITY) == expectedPriorityRegister,
                    String.format("priority-register write after channel %d was 0x%08x, expected 0x%08x",
                        timer, readWord(TIMER_PRIORITY), expectedPriorityRegister));
            }

            writeDescriptor(2, 0x55, 0x55667788L, 0x10203040L, 0);
            long defaultCallbackResult = invoke(
                REQUEST_TIMER_IRQ,
                DESCRIPTORS + 2 * 0x10L,
                0,
                "request timer IRQ with default callback"
            );
            require(defaultCallbackResult == 0,
                "timer request with a null callback did not use the default");
            require(readWord(TIMER_CALLBACKS + 2 * 4L) == DEFAULT_CALLBACK,
                "null timer callback did not select the default handler");
            require(readWord(TIMER_ARGUMENT_0 + 2 * 0x10L) == 0x55667788L
                    && readWord(TIMER_ARGUMENT_1 + 2 * 0x10L) == 0x10203040L,
                "default callback registration lost its arguments");
            invoke(FREE_TIMER_IRQ, 2, 0, "free default timer IRQ");

            require(restoredIrqStates.size() == 10,
                "unexpected number of synthetic IRQ restore calls");
            require(restoredIrqStates.stream().allMatch(value -> value == 0x1234),
                "IRQ restore did not receive the synthetic saved state");
            println(String.format(
                "KERNEL TIMER IRQ P-CODE PASS channels=%d default_callback=0x%08x null-callback-tested=true freed-argument-fields-retained=true priority-mmio-write-pattern=verified hardware-mmio-semantics=synthetic",
                TIMER_COUNT,
                DEFAULT_CALLBACK
            ));
        }
        finally {
            emulator.dispose();
        }
    }
}
