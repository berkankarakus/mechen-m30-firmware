import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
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

/** Execute kernel.drv bank-3 IRQ request/free entries with synthetic ROM boundaries. */
public class RunKernelIrqRegistryProbe extends GhidraScript {
    private static final long REQUEST_IRQ = 0x9000L;
    private static final long FREE_IRQ = 0x90acL;
    private static final long IRQ_TABLE = 0x9fc1a7a0L;
    private static final long IRQ_MASK = 0xc00b0004L;
    private static final long IRQ_SAVE = 0xbfc064b0L;
    private static final long IRQ_RESTORE = 0xbfc064bcL;
    private static final long DEBUG_PRINT = 0xbfc08770L;
    private static final long STOP = 0x700300L;
    private static final long STACK = 0x10000000L;
    private static final int IRQ_TABLE_BYTES = 0x80;
    private static final int MMIO_BYTES = 0x1000;
    private static final String EXPECTED_SHA256 =
        "58f9d0c62bdbdab7cfeee1c5e65bbe8b88ee962f8eecd3dd0515d1a1056d8bd6";

    private final List<String> serviceCalls = new ArrayList<>();
    private EmulatorHelper emulator;
    private Register isaMode;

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

    private void addWritableBlock(
        Memory memory,
        String name,
        long start,
        int size
    ) throws Exception {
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

    private void returnFromBoundary(long result) throws Exception {
        long returnAddress = register("ra");
        require((returnAddress & 1L) == 1L,
            String.format("MIPS16 return address lost its mode bit: 0x%08x", returnAddress));
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
        emulator.setContextRegister(isaMode, BigInteger.ONE);
    }

    private long invoke(long function, int irq, long callback, String label)
        throws Exception {
        emulator.writeRegister("sp", STACK + 0x800);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", irq);
        emulator.writeRegister("a1", callback);
        emulator.writeRegister("a2", 0);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("pc", function);

        for (int step = 0; step < 10000; step++) {
            long pc = register("pc") & ~1L;
            if (pc == STOP) {
                return register("v0");
            }

            if (pc >= 0x9000L && pc < 0x9400L) {
                emulator.setContextRegister(isaMode, BigInteger.ONE);
            }

            if (pc == IRQ_SAVE) {
                serviceCalls.add("irq-save [synthetic ROM service]");
                returnFromBoundary(0x1234);
                continue;
            }

            if (pc == IRQ_RESTORE) {
                serviceCalls.add(String.format(
                    "irq-restore state=0x%08x [synthetic ROM service]",
                    register("a0")
                ));
                returnFromBoundary(0);
                continue;
            }

            if (pc == DEBUG_PRINT) {
                serviceCalls.add(String.format(
                    "debug-print string=0x%08x [synthetic ROM service]",
                    register("a0")
                ));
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

    private String hash(byte[] data) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1,
            "usage: RunKernelIrqRegistryProbe.java KERNEL.DRV");
        byte[] image = Files.readAllBytes(Path.of(getScriptArgs()[0]));
        require(EXPECTED_SHA256.equals(hash(image)), "kernel.drv SHA-256 mismatch");

        Memory memory = currentProgram.getMemory();
        addWritableBlock(memory, "irq_registry_ram", 0x9fc1a000L, 0x1000);
        addWritableBlock(memory, "irq_registry_mmio", 0xc00b0000L, MMIO_BYTES);
        addWritableBlock(memory, "irq_registry_stack", STACK, 0x1000);
        isaMode = currentProgram.getProgramContext().getRegister("ISA_MODE");
        require(isaMode != null, "MIPS ISA_MODE context register is missing");
        memory.setBytes(address(IRQ_TABLE), new byte[IRQ_TABLE_BYTES]);
        memory.setBytes(address(IRQ_MASK), new byte[] {0, 0, 0, (byte)0x80});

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

            long[] callbacks = {0xbfc31115L, 0xbfc3125dL};
            int[] irqNumbers = {0x0a, 0x14};
            long expectedMask = 0x80000000L;
            for (int index = 0; index < irqNumbers.length; index++) {
                int irq = irqNumbers[index];
                long callback = callbacks[index];
                long result = invoke(REQUEST_IRQ, irq, callback, "request IRQ");
                long storedCallback = readWord(IRQ_TABLE + irq * 4L);
                expectedMask |= 1L << irq;
                require(result == 0, "request IRQ returned nonzero for id " + irq);
                require(storedCallback == callback,
                    String.format("IRQ 0x%x stored 0x%08x, expected 0x%08x",
                        irq, storedCallback, callback));
                require(readWord(IRQ_MASK) == expectedMask,
                    String.format("IRQ mask after id 0x%x was 0x%08x", irq, readWord(IRQ_MASK)));
                println(String.format(
                    "REQUEST_IRQ id=0x%02x handler=0x%08x result=%d mask=0x%08x",
                    irq,
                    storedCallback,
                    result,
                    readWord(IRQ_MASK)
                ));
            }

            long duplicateResult = invoke(
                REQUEST_IRQ,
                irqNumbers[0],
                callbacks[0],
                "duplicate request IRQ"
            );
            require(duplicateResult == 0xffffffffL,
                "duplicate IRQ registration did not return -1");
            require(readWord(IRQ_TABLE + irqNumbers[0] * 4L) == callbacks[0],
                "duplicate IRQ registration replaced the original callback");

            long invalidResult = invoke(REQUEST_IRQ, 0x20, callbacks[0], "invalid IRQ");
            require(invalidResult == 0xffffffffL, "out-of-range IRQ id was accepted");
            long nullResult = invoke(REQUEST_IRQ, 0x0b, 0, "null callback");
            require(nullResult == 0xffffffffL, "null IRQ callback was accepted");

            long freeResult = invoke(FREE_IRQ, irqNumbers[0], 0, "free IRQ");
            require(freeResult == 0, "free IRQ returned unexpected status");
            require(readWord(IRQ_TABLE + irqNumbers[0] * 4L) == 0,
                "free IRQ did not clear its callback slot");
            require(readWord(IRQ_MASK) == (0x80000000L | (1L << irqNumbers[1])),
                "free IRQ changed unrelated bits in the IRQ mask");
            require(serviceCalls.size() == 3
                    && serviceCalls.get(0).startsWith("debug-print ")
                    && serviceCalls.get(1).startsWith("irq-save ")
                    && serviceCalls.get(2).startsWith("irq-restore "),
                "free IRQ did not call the expected synthetic IRQ save/restore pair");
            println(String.format(
                "FREE_IRQ id=0x%02x result=%d remaining_mask=0x%08x",
                irqNumbers[0],
                freeResult,
                readWord(IRQ_MASK)
            ));

            for (String serviceCall : serviceCalls) {
                println("IRQ_BOUNDARY " + serviceCall);
            }
            println("KERNEL IRQ REGISTRY P-CODE PASS bank=3 request=0x9000 free=0x90ac "
                + "synthetic=irq-save,irq-restore,debug-print,hardware-dispatch");
        }
        finally {
            emulator.dispose();
        }
    }
}
