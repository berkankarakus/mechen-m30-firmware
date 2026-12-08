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
import java.util.List;

/** Execute the five-slot callback consumer; callback targets are synthetic. */
public class RunKernelTimerCallbackConsumerProbe extends GhidraScript {
    private static final long ENTRY = 0xbfc084ecL;
    private static final long TABLE = 0x13da0L;
    private static final long TABLE_POINTER_LITERAL = 0xbfc08558L;
    private static final long STACK = 0x10003000L;
    private static final long STOP = 0x700300L;
    private static final long CALLBACK_A = 0x10001001L;
    private static final long CALLBACK_B = 0x10001011L;
    private static final long CALLBACK_C = 0x10001021L;
    private static final String KERNEL_SHA256 =
        "58f9d0c62bdbdab7cfeee1c5e65bbe8b88ee962f8eecd3dd0515d1a1056d8bd6";
    private static final int MAX_STEPS = 2000;

    private EmulatorHelper emulator;
    private final List<Long> callbackCalls = new ArrayList<>();

    private Address address(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace()
            .getAddress(value & 0xffffffffL);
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

    private int readHalf(long location) throws Exception {
        byte[] bytes = emulator.readMemory(address(location), 2);

        return (bytes[0] & 0xff) | ((bytes[1] & 0xff) << 8);
    }

    private void writeWord(long location, long value) throws Exception {
        emulator.writeMemory(address(location), new byte[] {
            (byte)value,
            (byte)(value >>> 8),
            (byte)(value >>> 16),
            (byte)(value >>> 24)
        });
    }

    private void writeHalf(long location, int value) throws Exception {
        emulator.writeMemory(address(location), new byte[] {
            (byte)value,
            (byte)(value >>> 8)
        });
    }

    private void returnFromCallback() throws Exception {
        long returnAddress = register("ra");
        require((returnAddress & 1L) == 1L,
            String.format("callback return address lost MIPS16 tag: 0x%08x", returnAddress));
        emulator.writeRegister("v0", 0);
        emulator.writeRegister("pc", returnAddress & ~1L);
        emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
    }

    private void runTick(String label) throws Exception {
        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("s0", 0);
        emulator.writeRegister("s1", 0);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", 0);
        emulator.writeRegister("a1", 0);
        emulator.writeRegister("a2", 0);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("pc", ENTRY);
        emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);

        for (int step = 0; step < MAX_STEPS; step++) {
            long pc = register("pc") & ~1L;

            if (pc == STOP) {
                return;
            }

            if (pc == (CALLBACK_A & ~1L)
                    || pc == (CALLBACK_B & ~1L)
                    || pc == (CALLBACK_C & ~1L)) {
                callbackCalls.add(pc | 1L);
                returnFromCallback();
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

        throw new Exception("step limit exceeded: " + label);
    }

    private void initializeCallbacks() throws Exception {
        writeWord(TABLE, CALLBACK_A);
        writeHalf(TABLE + 4, 2);
        writeHalf(TABLE + 6, 2);

        writeWord(TABLE + 8, CALLBACK_B);
        writeHalf(TABLE + 12, 1);
        writeHalf(TABLE + 14, 1);

        writeWord(TABLE + 16, CALLBACK_C);
        writeHalf(TABLE + 20, 3);
        writeHalf(TABLE + 22, 1);

        writeWord(TABLE + 24, 0x10001031L);
        writeHalf(TABLE + 28, 0);
        writeHalf(TABLE + 30, 7);
    }

    private void verifyTick(
        String label,
        long[] expectedCalls,
        int[] expectedCountdowns
    ) throws Exception {
        int previousCallCount = callbackCalls.size();
        runTick(label);

        require(callbackCalls.size() - previousCallCount == expectedCalls.length,
            label + " invoked an unexpected number of callbacks");
        for (int index = 0; index < expectedCalls.length; index++) {
            require(callbackCalls.get(previousCallCount + index) == expectedCalls[index],
                String.format("%s callback %d target mismatch", label, index));
        }
        for (int index = 0; index < expectedCountdowns.length; index++) {
            require(readHalf(TABLE + index * 8L + 6) == expectedCountdowns[index],
                String.format("%s slot %d countdown mismatch", label, index));
        }
    }

    private String sha256(byte[] image) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(image);
        StringBuilder text = new StringBuilder();
        for (byte value : digest) {
            text.append(String.format("%02x", value & 0xff));
        }

        return text.toString();
    }

    private void addRamBlock(Memory memory, String name, long start, int size)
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
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1,
            "usage: RunKernelTimerCallbackConsumerProbe.java KERNEL.DRV");
        byte[] image = Files.readAllBytes(Path.of(getScriptArgs()[0]));
        require(KERNEL_SHA256.equals(sha256(image)), "kernel.drv SHA-256 mismatch");

        Memory memory = currentProgram.getMemory();
        addRamBlock(memory, "timer_callback_consumer_low_ram", 0x13d80L, 0x100);
        addRamBlock(memory, "timer_callback_consumer_stack", STACK, 0x1000);

        emulator = new EmulatorHelper(currentProgram);
        try {
            long tablePointer = readWord(TABLE_POINTER_LITERAL);
            require(tablePointer == TABLE,
                String.format("callback table pointer changed: 0x%08x", tablePointer));
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw operation) {
                    return true;
                }
            });
            initializeCallbacks();

            verifyTick("tick-1", new long[] {CALLBACK_B, CALLBACK_C},
                new int[] {1, 1, 3, 7, 0});
            verifyTick("tick-2", new long[] {CALLBACK_A, CALLBACK_B},
                new int[] {2, 1, 2, 7, 0});
            verifyTick("tick-3", new long[] {CALLBACK_B},
                new int[] {1, 1, 1, 7, 0});
        }
        finally {
            emulator.dispose();
        }

        println("KERNEL TIMER CALLBACK CONSUMER P-CODE PASS table=0x13da0 slots=5 "
            + "periodic-reload=true callback-delivery=synthetic event-source=unknown");
    }
}
