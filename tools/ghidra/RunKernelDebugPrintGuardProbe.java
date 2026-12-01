import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;

/** Probe kernel operation 0x4c; its ROM debug-output target is synthetic. */
public class RunKernelDebugPrintGuardProbe extends GhidraScript {
    private static final long ENTRY = 0xbfc087a4L;
    private static final long WRAPPER_ENTRY = 0xbfc08770L;
    private static final long DEBUG_OUTPUT = 0xbfc04a2cL;
    private static final long WRAPPER_OUTPUT = 0xbfc04840L;
    private static final long STOP = 0x700300L;
    private static final long FLAG_CELL = 0x13d9cL;
    private static final long STACK = 0x10003f00L;

    private EmulatorHelper emulator;
    private int outputCalls;
    private int wrapperCalls;

    private Address address(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace()
            .getAddress(value & 0xffffffffL);
    }

    private long register(String name) throws Exception {
        return emulator.readRegister(name).longValue() & 0xffffffffL;
    }

    private void require(boolean condition, String message) throws Exception {
        if (!condition) {
            throw new Exception(message);
        }
    }

    private void returnFromExternal(long result) throws Exception {
        long returnAddress = register("ra");
        require((returnAddress & 1L) == 1L,
            "debug-output return address is not MIPS16 tagged");
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
        emulator.setContextRegister(
            currentProgram.getRegister("ISA_MODE"),
            BigInteger.ONE
        );
    }

    private void runCase(long entry, long flags, boolean expectOutput, long expectedFlags)
        throws Exception {
        outputCalls = 0;
        wrapperCalls = 0;
        emulator.writeMemory(address(FLAG_CELL), new byte[] {(byte)flags});
        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("s0", 0);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", 0x11223344L);
        emulator.writeRegister("a1", 0x55667788L);
        emulator.writeRegister("a2", 0x99aabbccL);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("pc", entry);

        for (int step = 0; step < 5000; step++) {
            long pc = register("pc") & ~1L;
            if (pc == STOP) {
                require(outputCalls == (expectOutput ? 1 : 0),
                    String.format("flags=0x%x output calls=%d", flags, outputCalls));
                require(wrapperCalls == (entry == WRAPPER_ENTRY ? 1 : 0),
                    String.format("entry=0x%08x wrapper calls=%d", entry, wrapperCalls));
                long finalFlags = emulator.readMemory(address(FLAG_CELL), 1)[0] & 0xffL;
                require(finalFlags == expectedFlags,
                    String.format("flags=0x%x final flag=0x%x expected=0x%x",
                        flags,
                        finalFlags,
                        expectedFlags));
                return;
            }

            if (pc == DEBUG_OUTPUT) {
                require(register("a0") == 0x11223344L
                        && register("a1") == 0x55667788L
                        && register("a2") == 0xccL,
                    String.format("unexpected debug-output args: %08x/%08x/%08x",
                        register("a0"),
                        register("a1"),
                        register("a2")));
                outputCalls++;
                returnFromExternal(0);
                continue;
            }

            if (pc == WRAPPER_OUTPUT) {
                long activeFlags = emulator.readMemory(address(FLAG_CELL), 1)[0] & 0xffL;
                require((activeFlags & 6) == 6,
                    String.format("wrapper output entered without active guard: flags=0x%x", activeFlags));
                wrapperCalls++;
                returnFromExternal(0);
                continue;
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "flags=0x%x stopped at 0x%08x: %s",
                    flags,
                    pc,
                    emulator.getLastError()
                ));
            }
        }

        throw new Exception(String.format("flags=0x%x exceeded the step limit", flags));
    }

    @Override
    public void run() throws Exception {
        Memory memory = currentProgram.getMemory();
        MemoryBlock ram = memory.createInitializedBlock(
            "kernel_debug_print_guard_probe_ram",
            address(0x13000L),
            new ByteArrayInputStream(new byte[0x1000]),
            0x1000,
            monitor,
            false
        );
        ram.setRead(true);
        ram.setWrite(true);

        byte[] flagPointer = new byte[4];
        memory.getBytes(address(0xbfc087c8L), flagPointer);
        long pointer = (flagPointer[0] & 0xffL)
            | ((flagPointer[1] & 0xffL) << 8)
            | ((flagPointer[2] & 0xffL) << 16)
            | ((flagPointer[3] & 0xffL) << 24);
        require(pointer == FLAG_CELL,
            String.format("debug flag pointer is 0x%08x", pointer));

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

            runCase(ENTRY, 0, false, 0);
            runCase(ENTRY, 2, true, 2);
            runCase(ENTRY, 6, false, 6);
            runCase(WRAPPER_ENTRY, 2, false, 2);

            println("KERNEL DEBUG PRINT OPS 0x4b/0x4c P-CODE PASS direct-flags=0,2,6 nested-guard=2 synthetic=rom-debug-output");
        }
        finally {
            emulator.dispose();
        }
    }
}
