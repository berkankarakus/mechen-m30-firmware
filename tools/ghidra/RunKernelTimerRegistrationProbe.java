import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

/** Execute kernel.drv operations 0x21 and 0x22; external services are synthetic. */
public class RunKernelTimerRegistrationProbe extends GhidraScript {
    private static final long ENTRY = 0x9254L;
    private static final long DELETE_ENTRY = 0x92f8L;
    private static final long STOP = 0x700300L;
    private static final long IRQ_SAVE = 0xbfc064b0L;
    private static final long IRQ_RESTORE = 0xbfc064bcL;
    private static final long DEBUG_PRINT = 0xbfc08770L;
    private static final long ZERO_MEMORY_HELPER = 0xbfc045f4L;
    private static final long TABLE_A = 0x9fc1a9ecL;
    private static final long TABLE_B = 0x00013da0L;
    private static final long STACK = 0x9fc1bf00L;
    private static final long EXPECTED_OP_POINTER = 0x1f0c9255L;
    private static final long EXPECTED_DELETE_POINTER = 0x1f0c92f9L;
    private static final String KERNEL_SHA256 =
        "58f9d0c62bdbdab7cfeee1c5e65bbe8b88ee962f8eecd3dd0515d1a1056d8bd6";
    private static final int MAX_STEPS = 10000;

    private EmulatorHelper emulator;
    private final List<String> externalCalls = new ArrayList<>();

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

    private int readHalf(long location) throws Exception {
        byte[] bytes = emulator.readMemory(address(location), 2);

        return (bytes[0] & 0xff) | ((bytes[1] & 0xff) << 8);
    }

    private void clearTables() throws Exception {
        emulator.writeMemory(address(TABLE_A), new byte[6 * 8]);
        emulator.writeMemory(address(TABLE_B), new byte[5 * 8]);
    }

    private int countCalls(String expected) {
        int count = 0;
        for (String call : externalCalls) {
            if (call.equals(expected)) {
                count++;
            }
        }

        return count;
    }

    private void returnFromExternal(long result) throws Exception {
        long returnAddress = register("ra");
        require((returnAddress & 1L) == 1L,
            String.format("external call return address is not MIPS16-tagged: 0x%08x",
                returnAddress));

        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
        emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
    }

    private long invoke(long entry, long argument0, long argument1, String label)
        throws Exception {
        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", argument0);
        emulator.writeRegister("a1", argument1);
        emulator.writeRegister("a2", 0);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("pc", entry);
        emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);

        for (int step = 0; step < MAX_STEPS; step++) {
            long pc = register("pc") & ~1L;

            if (pc == STOP) {
                return register("v0");
            }

            if (pc == IRQ_SAVE) {
                externalCalls.add("irq-save");
                returnFromExternal(0x1234);
                continue;
            }

            if (pc == IRQ_RESTORE) {
                externalCalls.add(String.format("irq-restore(%08x)", register("a0")));
                returnFromExternal(0);
                continue;
            }

            if (pc == DEBUG_PRINT) {
                externalCalls.add(String.format("debug-print(%08x)", register("a0")));
                returnFromExternal(0);
                continue;
            }

            if (pc == ZERO_MEMORY_HELPER) {
                long destination = register("a0");
                long value = register("a1");
                long length = register("a2");
                require(value == 0 && length == 8,
                    String.format("unexpected clear request: value=%d length=%d", value, length));
                emulator.writeMemory(address(destination), new byte[(int)length]);
                externalCalls.add(String.format("zero-memory(%08x,8)", destination));
                returnFromExternal(destination);
                continue;
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format("%s stopped at 0x%08x: %s",
                    label, pc, emulator.getLastError()));
            }
        }

        throw new Exception("step limit exceeded: " + label);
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

    private String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

    private void verifyKernelImage(byte[] kernel) throws Exception {
        require(KERNEL_SHA256.equals(sha256(kernel)), "kernel.drv SHA-256 mismatch");
        long operationPointer = (kernel[0x284] & 0xffL)
            | ((kernel[0x285] & 0xffL) << 8)
            | ((kernel[0x286] & 0xffL) << 16)
            | ((kernel[0x287] & 0xffL) << 24);
        require(operationPointer == EXPECTED_OP_POINTER,
            String.format("op 0x21 table pointer changed: 0x%08x", operationPointer));
        long deletePointer = (kernel[0x288] & 0xffL)
            | ((kernel[0x289] & 0xffL) << 8)
            | ((kernel[0x28a] & 0xffL) << 16)
            | ((kernel[0x28b] & 0xffL) << 24);
        require(deletePointer == EXPECTED_DELETE_POINTER,
            String.format("op 0x22 table pointer changed: 0x%08x", deletePointer));
        require(currentProgram.getMemory().getBlock(address(ENTRY)) != null,
            "kernel bank A3 is not mapped at 0x9000");
    }

    private void runRegistrationMatrix() throws Exception {
        clearTables();
        for (int index = 0; index < 11; index++) {
            long callback = 0x10001001L + index * 0x20L;
            long result = invoke(ENTRY, callback, 2, "registration-" + index);
            long table = index < 6 ? TABLE_A : TABLE_B;
            int slot = index < 6 ? index : index - 6;
            long slotAddress = table + slot * 8L;

            require(result == index,
                String.format("registration %d returned 0x%08x", index, result));
            require(readWord(slotAddress) == callback,
                String.format("slot %d callback pointer mismatch", index));
            require(readHalf(slotAddress + 4) == 2 && readHalf(slotAddress + 6) == 2,
                String.format("slot %d argument fields mismatch", index));
        }

        long overflow = invoke(ENTRY, 0x10002001L, 2, "registration-overflow");
        require(overflow == 0xffffffffL,
            String.format("full registry returned 0x%08x", overflow));
        require(externalCalls.contains("debug-print(000092c8)"),
            "full registry did not reach the debug-print service");
        require(countCalls("irq-save") == 12
                && countCalls("irq-restore(00001234)") == 12,
            "registration matrix did not save and restore IRQ state on every call");

        println("KERNEL OP-0x21 REGISTRATION PASS slots=11 returns=0..10 "
            + "overflow=ffffffff argument-copied-to=slot+4,+6 irq=synthetic debug-print=synthetic");
    }

    private void runZeroArgumentCase() throws Exception {
        clearTables();
        long firstResult = invoke(ENTRY, 0x10003001L, 0, "zero-argument-first");
        long secondResult = invoke(ENTRY, 0x10004001L, 2, "zero-argument-second");

        require(firstResult == 0 && secondResult == 0,
            "zero argument did not leave the first slot eligible for reuse");
        require(readWord(TABLE_A) == 0x10004001L,
            "second registration did not replace the zero-argument slot");
        require(readHalf(TABLE_A + 4) == 2 && readHalf(TABLE_A + 6) == 2,
            "replacement registration did not update both argument fields");
        require(countCalls("irq-save") == 14
                && countCalls("irq-restore(00001234)") == 14,
            "zero-argument cases did not save and restore IRQ state");

        println("KERNEL OP-0x21 ZERO-ARGUMENT PASS first-slot-reused=true "
            + "callback-overwritten=true argument-zero-is-empty-marker=true");
    }

    private void runDeletionMatrix() throws Exception {
        clearTables();
        for (int index = 0; index < 11; index++) {
            long callback = 0x10005001L + index * 0x20L;
            long result = invoke(ENTRY, callback, 2, "delete-setup-" + index);
            require(result == index,
                String.format("delete setup registration %d returned 0x%08x", index, result));
        }

        int initialIrqSaveCount = countCalls("irq-save");
        int initialIrqRestoreCount = countCalls("irq-restore(00001234)");
        for (int index = 0; index < 11; index++) {
            long table = index < 6 ? TABLE_A : TABLE_B;
            int slot = index < 6 ? index : index - 6;
            long slotAddress = table + slot * 8L;
            long result = invoke(DELETE_ENTRY, index, 0, "delete-" + index);

            require(result == 0,
                String.format("delete %d returned 0x%08x", index, result));
            require(readWord(slotAddress) == 0
                    && readHalf(slotAddress + 4) == 0
                    && readHalf(slotAddress + 6) == 0,
                String.format("delete %d did not clear its complete slot", index));

            for (int checkedIndex = 0; checkedIndex < 11; checkedIndex++) {
                long checkedTable = checkedIndex < 6 ? TABLE_A : TABLE_B;
                int checkedSlot = checkedIndex < 6 ? checkedIndex : checkedIndex - 6;
                long checkedAddress = checkedTable + checkedSlot * 8L;
                if (checkedIndex <= index) {
                    require(readWord(checkedAddress) == 0
                            && readHalf(checkedAddress + 4) == 0
                            && readHalf(checkedAddress + 6) == 0,
                        String.format("delete %d left slot %d populated", index, checkedIndex));
                }
                else {
                    long expectedCallback = 0x10005001L + checkedIndex * 0x20L;
                    require(readWord(checkedAddress) == expectedCallback
                            && readHalf(checkedAddress + 4) == 2
                            && readHalf(checkedAddress + 6) == 2,
                        String.format("delete %d changed unrelated slot %d", index, checkedIndex));
                }
            }
        }

        require(countCalls("irq-save") - initialIrqSaveCount == 11
                && countCalls("irq-restore(00001234)") - initialIrqRestoreCount == 11,
            "delete operations did not save and restore IRQ state once per valid index");
        require(externalCalls.stream().filter(call -> call.startsWith("zero-memory(")).count() == 11,
            "delete operations did not clear exactly one record per valid index");

        long debugPrintCount = externalCalls.stream()
            .filter(call -> call.startsWith("debug-print("))
            .count();
        int irqSaveCount = countCalls("irq-save");
        long zeroMemoryCount = externalCalls.stream()
            .filter(call -> call.startsWith("zero-memory("))
            .count();
        long invalidResult = invoke(DELETE_ENTRY, 11, 0, "delete-out-of-range");
        require(invalidResult == 0xffffffffL,
            String.format("out-of-range delete returned 0x%08x", invalidResult));
        require(externalCalls.stream().filter(call -> call.startsWith("debug-print("))
                    .count() == debugPrintCount + 1,
            "out-of-range delete did not reach the debug-print service");
        require(countCalls("irq-save") == irqSaveCount
                && externalCalls.stream().filter(call -> call.startsWith("zero-memory("))
                    .count() == zeroMemoryCount,
            "out-of-range delete touched a slot or entered the IRQ-protected path");

        println("KERNEL OP-0x22 DELETION PASS slots=11 cleared-individually=true "
            + "out-of-range=ffffffff irq=synthetic zero-memory=synthetic "
            + "debug-print=synthetic");
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1,
            "usage: RunKernelTimerRegistrationProbe.java KERNEL.DRV");
        byte[] kernel = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        verifyKernelImage(kernel);

        Memory memory = currentProgram.getMemory();
        addRamBlock(memory, "kernel_timer_registration_ram", 0x9fc1a900L, 0x200);
        addRamBlock(memory, "kernel_timer_registration_low", 0x00013d00L, 0x200);
        addRamBlock(memory, "kernel_timer_registration_stack", STACK - 0x1000L, 0x1000);

        emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw operation) {
                    return true;
                }
            });
            runRegistrationMatrix();
            runZeroArgumentCase();
            runDeletionMatrix();
        }
        finally {
            emulator.dispose();
        }

        println("KERNEL TIMER CALLBACK REGISTRY COMPLETE real-code=mips16 "
            + "kernel-sha256=" + KERNEL_SHA256
            + " op-0x22-delete=verified callback-invocation=not-tested "
            + "irq-and-debug-services=synthetic");
    }
}
