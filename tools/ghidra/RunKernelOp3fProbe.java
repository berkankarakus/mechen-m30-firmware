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
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.Arrays;

/** Probe kernel.drv selector 0x3f with synthetic lock and copy helpers. */
public class RunKernelOp3fProbe extends GhidraScript {
    private static final long ENTRY = 0xbfc085b5L;
    private static final long STOP = 0x700300L;
    private static final long LOCK = 0xbfc064b0L;
    private static final long COPY = 0xbfc04634L;
    private static final long UNLOCK = 0xbfc064bcL;
    private static final long CONTEXT = 0x9fc1a798L;
    private static final long TABLE = 0x9fc1a800L;
    private static final long RING = 0x9fc1b000L;
    private static final long OUTPUT = 0x9fc1b100L;
    private static final long STACK = 0x9fc1bff0L;
    private static final long LOCK_TOKEN = 0x5a5a1234L;
    private static final String KERNEL_SHA256 =
        "58f9d0c62bdbdab7cfeee1c5e65bbe8b88ee962f8eecd3dd0515d1a1056d8bd6";

    private EmulatorHelper emulator;
    private int lockCalls;
    private int unlockCalls;
    private int copyCalls;
    private long copySource;
    private long copyLength;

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

    private void putWord(long at, long value) throws Exception {
        emulator.writeMemory(address(at), new byte[] {
            (byte)value, (byte)(value >>> 8), (byte)(value >>> 16), (byte)(value >>> 24)
        });
    }

    private long readWord(long at) throws Exception {
        byte[] bytes = emulator.readMemory(address(at), 4);
        return (bytes[0] & 0xffL) | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16) | ((bytes[3] & 0xffL) << 24);
    }

    private String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

    private void returnFromHelper(long result) throws Exception {
        long returnAddress = register("ra");
        require((returnAddress & 1L) == 1L, "helper return lost MIPS16 tag");
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
        emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
    }

    private void invoke(int index, long output, int count) throws Exception {
        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("s0", 0);
        emulator.writeRegister("s1", 0);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", index);
        emulator.writeRegister("a1", output);
        emulator.writeRegister("a2", count);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("pc", ENTRY & ~1L);
        emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);

        for (int step = 0; step < 5000; step++) {
            long pc = register("pc") & ~1L;
            if (pc == STOP) {
                return;
            }

            if (pc == LOCK) {
                lockCalls++;
                returnFromHelper(LOCK_TOKEN);
                continue;
            }

            if (pc == UNLOCK) {
                unlockCalls++;
                returnFromHelper(0);
                continue;
            }

            if (pc == COPY) {
                long destination = register("a0");
                copySource = register("a1");
                copyLength = register("a2");
                println(String.format("OP3F COPY a0=%08x a1=%08x a2=%08x a3=%08x",
                    destination, copySource, copyLength, register("a3")));
                byte[] bytes = emulator.readMemory(address(copySource), (int)copyLength);
                emulator.writeMemory(address(destination), bytes);
                copyCalls++;
                returnFromHelper(destination);
                continue;
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format("stopped at %08x: %s", pc, emulator.getLastError()));
            }
        }

        throw new Exception("op 0x3f exceeded instruction limit");
    }

    private void initialize(int capacity, int used, int cursor) throws Exception {
        emulator.writeMemory(address(0x9fc1a000L), new byte[0x3000]);
        putWord(CONTEXT, 1);
        putWord(CONTEXT + 4, TABLE);
        putWord(TABLE, RING);
        putWord(TABLE + 4, 4);
        emulator.writeMemory(address(TABLE + 8), new byte[] {
            (byte)capacity, (byte)used, 0, (byte)cursor
        });

        byte[] ring = new byte[capacity * 4];
        for (int slot = 0; slot < capacity; slot++) {
            Arrays.fill(ring, slot * 4, slot * 4 + 4, (byte)(0x30 + slot));
        }
        emulator.writeMemory(address(RING), ring);
        lockCalls = 0;
        unlockCalls = 0;
        copyCalls = 0;
        copySource = 0;
        copyLength = 0;
    }

    private void runCase(String label, int index, int capacity, int used, int cursor,
        long output, int count, long expectedResult, int expectedCopies, long expectedSource)
        throws Exception {
        initialize(capacity, used, cursor);
        invoke(index, output, count);
        long result = register("v0");
        require(result == expectedResult,
            String.format("%s returned %08x expected %08x", label, result, expectedResult));
        require(lockCalls == (index == 0 ? 1 : 0), label + " lock count mismatch");
        require(unlockCalls == (index == 0 ? 1 : 0), label + " unlock count mismatch");
        require(copyCalls == expectedCopies, label + " copy count mismatch");
        if (expectedCopies != 0) {
            require(copySource == expectedSource,
                String.format("%s source %08x expected %08x", label, copySource, expectedSource));
            byte[] copiedBytes = emulator.readMemory(address(output), 4);
            require(Arrays.equals(copiedBytes, new byte[] {0x37, 0x37, 0x37, 0x37}),
                label + " copied bytes do not match ring slot 7");
        }
        println(String.format(
            "OP3F %s result=%08x locks=%d copies=%d source=%08x length=%d",
            label, result, lockCalls, copyCalls, copySource, copyLength));
    }

    private void mapRam(Memory memory) throws Exception {
        MemoryBlock block = memory.createInitializedBlock(
            "op3f_probe_ram",
            address(0x9fc1a000L),
            new ByteArrayInputStream(new byte[0x3000]),
            0x3000,
            monitor,
            false);
        block.setRead(true);
        block.setWrite(true);
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1, "usage: RunKernelOp3fProbe.java KERNEL.DRV");
        byte[] kernelImage = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        require(KERNEL_SHA256.equals(sha256(kernelImage)), "kernel.drv SHA-256 mismatch");
        long tablePointer = (kernelImage[0x2fc] & 0xffL)
            | ((kernelImage[0x2fd] & 0xffL) << 8)
            | ((kernelImage[0x2fe] & 0xffL) << 16)
            | ((kernelImage[0x2ff] & 0xffL) << 24);
        require(tablePointer == ENTRY,
            String.format("kernel op 0x3f points to %08x", tablePointer));

        Memory memory = currentProgram.getMemory();
        mapRam(memory);
        Address entryAddress = address(ENTRY & ~1L);
        currentProgram.getProgramContext().setValue(
            currentProgram.getRegister("ISA_MODE"), entryAddress, entryAddress.add(0x80),
            BigInteger.ONE);

        emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.writeRegister("s8", 0x9fc1bff0L);
            runCase("available-read", 0, 8, 2, 5, OUTPUT, 2, 6, 1, RING + 7 * 4L);
            runCase("full-reject", 0, 8, 6, 2, OUTPUT, 2, 0xffffffffL, 0, 0);
            runCase("count-query", 0, 8, 2, 5, 0, 0, 6, 0, 0);
            runCase("bad-index", 1, 8, 2, 5, OUTPUT, 2, 0xffffffffL, 0, 0);
        }
        finally {
            emulator.dispose();
        }
        println("KERNEL OP 0x3f PROBE PASS (lock, memcpy and unlock are synthetic)");
    }
}
