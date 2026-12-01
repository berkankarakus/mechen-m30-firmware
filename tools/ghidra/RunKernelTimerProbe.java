import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;

/** Probe kernel operation 0x42; the ROM tick source and divisor are synthetic. */
public class RunKernelTimerProbe extends GhidraScript {
    private static final long ENTRY = 0xbfc08224L;
    private static final long TICK_SOURCE = 0xbfc04fd8L;
    private static final long STOP = 0x700300L;
    private static final long BASELINE = 0x13d28L;
    private static final long DIVISOR = 0x9fc1a8aaL;
    private static final long STACK = 0x10003f00L;
    private static final int DIVISOR_VALUE = 10;

    private EmulatorHelper emulator;
    private long syntheticTicks;
    private int tickReads;

    private Address address(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace()
            .getAddress(value & 0xffffffffL);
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

    private void require(boolean condition, String message) throws Exception {
        if (!condition) {
            throw new Exception(message);
        }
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
        block.setExecute(true);
    }

    private long invoke(int parameter, long ticks, String label) throws Exception {
        syntheticTicks = ticks & 0xffffffffL;
        tickReads = 0;
        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", parameter);
        emulator.writeRegister("a1", 0);
        emulator.writeRegister("a2", 0);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("pc", ENTRY);

        for (int step = 0; step < 10000; step++) {
            long pc = register("pc") & ~1L;
            if (pc == STOP) {
                require(tickReads == 1, label + " tick-service call count=" + tickReads);
                return register("v0");
            }

            if (pc == TICK_SOURCE) {
                long returnAddress = register("ra");
                require((returnAddress & 1L) == 1L,
                    label + " tick-service return address lacks MIPS16 tag");
                tickReads++;
                emulator.writeRegister("v0", syntheticTicks);
                emulator.writeRegister("pc", returnAddress & ~1L);
                emulator.setContextRegister(
                    currentProgram.getRegister("ISA_MODE"),
                    BigInteger.ONE
                );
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

    @Override
    public void run() throws Exception {
        Memory memory = currentProgram.getMemory();
        addRamBlock(memory, "kernel_timer_probe_baseline", 0x13000L, 0x1000);
        addRamBlock(memory, "kernel_timer_probe_divisor", 0x9fc1a800L, 0x100);
        addRamBlock(memory, "kernel_timer_probe_stack", 0x10000000L, 0x4000);

        byte[] baselinePointer = new byte[4];
        byte[] divisorPointer = new byte[4];
        memory.getBytes(address(0xbfc0826cL), baselinePointer);
        memory.getBytes(address(0xbfc08268L), divisorPointer);
        require(readLe32(baselinePointer) == BASELINE,
            "timer baseline pointer differs from the recovered kernel literal");
        require(readLe32(divisorPointer) == DIVISOR,
            "timer divisor pointer differs from the recovered kernel literal");
        memory.setByte(address(DIVISOR), (byte)DIVISOR_VALUE);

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

            long result = invoke(0, 100, "baseline capture");
            require(result == 20 && readWord(BASELINE) == 20,
                String.format("baseline capture mismatch: result=%d baseline=%d", result, readWord(BASELINE)));
            long capturedBaseline = readWord(BASELINE);

            result = invoke(1, 160, "elapsed interval");
            require(result == 12,
                String.format("scaled elapsed interval mismatch: %d", result));

            long maximumScaledTicks = (0xffffffffL / DIVISOR_VALUE * 2L) & 0xffffffffL;
            writeWord(BASELINE, maximumScaledTicks - 10);
            result = invoke(1, 20, "counter wrap");
            require(result == 14,
                String.format("counter-wrap interval mismatch: got=%d expected=14", result));

            println(String.format(
                "KERNEL TIMER OP 0x42 P-CODE PASS divisor=%d captured-baseline=%d elapsed=%d wrap-baseline=%d wrap=%d synthetic=rom-tick,divisor",
                DIVISOR_VALUE,
                capturedBaseline,
                12,
                maximumScaledTicks - 10,
                result
            ));
        }
        finally {
            emulator.dispose();
        }
    }

    private long readLe32(byte[] bytes) {
        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }
}
