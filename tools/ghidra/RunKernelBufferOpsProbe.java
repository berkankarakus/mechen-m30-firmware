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

/** Probe kernel table entries 0x45 and 0x46; IRQ and memcpy boundaries are synthetic. */
public class RunKernelBufferOpsProbe extends GhidraScript {
    private static final long OP45 = 0xbfc087f0L;
    private static final long OP46 = 0xbfc08844L;
    private static final long STOP = 0x700300L;
    private static final long IRQ_SAVE = 0xbfc064b0L;
    private static final long IRQ_RESTORE = 0xbfc064bcL;
    private static final long MEMCPY = 0xbfc04634L;
    private static final long DESCRIPTOR_TABLE = 0x13d38L;
    private static final long DATA = 0x9fc1a800L;
    private static final long OUTPUT = 0x9fc1a900L;
    private static final long STACK = 0x9fc1aff0L;
    private static final int STRIDE = 4;
    private static final long IRQ_TOKEN = 0x5a5a1234L;
    private static final String KERNEL_SHA256 =
        "58f9d0c62bdbdab7cfeee1c5e65bbe8b88ee962f8eecd3dd0515d1a1056d8bd6";

    private EmulatorHelper emulator;
    private int irqSaveCalls;
    private int irqRestoreCalls;
    private int memcpyCalls;
    private long memcpyDestination;
    private long memcpySource;
    private long memcpyLength;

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

    private void writeByte(long location, int value) throws Exception {
        emulator.writeMemory(address(location), new byte[] {(byte)value});
    }

    private void writeHalfWord(long location, int value) throws Exception {
        emulator.writeMemory(address(location), new byte[] {(byte)value, (byte)(value >>> 8)});
    }

    private long readByte(long location) throws Exception {
        return emulator.readMemory(address(location), 1)[0] & 0xffL;
    }

    private byte[] readBytes(long location, int count) throws Exception {
        return emulator.readMemory(address(location), count);
    }

    private boolean containsRange(long start, long size, long rangeStart, long rangeSize) {
        return size > 0 && start >= rangeStart && start + size >= start
            && start + size <= rangeStart + rangeSize;
    }

    private void returnFromHelper(long result) throws Exception {
        long returnAddress = register("ra");
        require((returnAddress & 1L) == 1L, "helper return lost MIPS16 mode bit");
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
        emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
    }

    private long invoke(long entry, long id, long argument1) throws Exception {
        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", id);
        emulator.writeRegister("a1", argument1);
        emulator.writeRegister("a2", 0);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("pc", entry & ~1L);
        emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);

        for (int step = 0; step < 5000; step++) {
            long pc = register("pc") & ~1L;
            if (pc == STOP) {
                return register("v0");
            }

            if (pc == IRQ_SAVE) {
                irqSaveCalls++;
                returnFromHelper(IRQ_TOKEN);
                continue;
            }

            if (pc == IRQ_RESTORE) {
                irqRestoreCalls++;
                returnFromHelper(0);
                continue;
            }

            if (pc == MEMCPY) {
                memcpyDestination = register("a0");
                memcpySource = register("a1");
                memcpyLength = register("a2");
                require(memcpyLength <= 0x100,
                    String.format("synthetic memcpy length is out of bounds: %08x", memcpyLength));
                require(containsRange(memcpySource, memcpyLength, DATA, 0x100)
                    || containsRange(memcpySource, memcpyLength, OUTPUT, 0x100),
                    String.format("synthetic memcpy source is out of bounds: %08x", memcpySource));
                require(containsRange(memcpyDestination, memcpyLength, DATA, 0x100)
                    || containsRange(memcpyDestination, memcpyLength, OUTPUT, 0x100),
                    String.format("synthetic memcpy destination is out of bounds: %08x",
                        memcpyDestination));
                byte[] bytes = readBytes(memcpySource, (int)memcpyLength);
                emulator.writeMemory(address(memcpyDestination), bytes);
                memcpyCalls++;
                returnFromHelper(memcpyDestination);
                continue;
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "stopped at %08x: %s", pc, emulator.getLastError()));
            }
        }

        throw new Exception(String.format("entry %08x exceeded instruction limit", entry));
    }

    private void resetCounts() {
        irqSaveCalls = 0;
        irqRestoreCalls = 0;
        memcpyCalls = 0;
        memcpyDestination = 0;
        memcpySource = 0;
        memcpyLength = 0;
    }

    private void initializeDescriptor(int id, int packedState, long dataAddress)
        throws Exception {
        emulator.writeMemory(address(DESCRIPTOR_TABLE), new byte[0x20]);
        writeByte(DESCRIPTOR_TABLE, id);
        writeByte(DESCRIPTOR_TABLE + 1, packedState);
        writeHalfWord(DESCRIPTOR_TABLE + 2, STRIDE);
        emulator.writeMemory(address(DESCRIPTOR_TABLE + 4), new byte[] {
            (byte)dataAddress, (byte)(dataAddress >>> 8),
            (byte)(dataAddress >>> 16), (byte)(dataAddress >>> 24)
        });

        for (int slot = 0; slot < 4; slot++) {
            byte[] slotBytes = {
                (byte)(0x30 + slot), (byte)(0x40 + slot),
                (byte)(0x50 + slot), (byte)(0x60 + slot)
            };
            emulator.writeMemory(address(dataAddress + slot * STRIDE), slotBytes);
        }

        resetCounts();
    }

    private void verifyOp45() throws Exception {
        initializeDescriptor(3, 0x02, DATA);
        long result = invoke(OP45, 3, OUTPUT);
        require(result == 0, String.format("op 0x45 returned %08x", result));
        require(Arrays.equals(readBytes(OUTPUT, STRIDE), readBytes(DATA + 2 * STRIDE, STRIDE)),
            "op 0x45 did not copy the slot selected by the low state nibble");
        require(readByte(DESCRIPTOR_TABLE + 1) == 0x02,
            "op 0x45 modified the descriptor state byte");
        require(irqSaveCalls == 1 && irqRestoreCalls == 1,
            "op 0x45 IRQ boundary call count mismatch");
        require(memcpyCalls == 1 && memcpySource == DATA + 2 * STRIDE
            && memcpyDestination == OUTPUT && memcpyLength == STRIDE,
            "op 0x45 memcpy arguments mismatch");
        println("KERNEL_OP45_COPY PASS id=3 state=02 slot=2 length=4");

        resetCounts();
        long missingResult = invoke(OP45, 9, OUTPUT);
        require(missingResult == 0xffffffffL, "missing op 0x45 id did not return -1");
        require(memcpyCalls == 0, "missing op 0x45 id unexpectedly copied data");
        require(irqSaveCalls == 1 && irqRestoreCalls == 1,
            "missing op 0x45 IRQ boundary call count mismatch");
        println("KERNEL_OP45_MISSING_ID PASS result=ffffffff");
    }

    private void verifyOp46(int initialState, int expectedState, int sourceSlot,
        int destinationSlot)
        throws Exception {
        initializeDescriptor(3, initialState, DATA);
        byte[] expectedSource = readBytes(DATA + sourceSlot * STRIDE, STRIDE);
        long result = invoke(OP46, 3, 0);
        require(result == DATA + destinationSlot * STRIDE,
            String.format("op 0x46 returned %08x", result));
        require(readByte(DESCRIPTOR_TABLE + 1) == expectedState,
            String.format("op 0x46 state=%02x expected=%02x",
                readByte(DESCRIPTOR_TABLE + 1), expectedState));
        require(Arrays.equals(readBytes(DATA + destinationSlot * STRIDE, STRIDE), expectedSource),
            "op 0x46 did not copy between the computed slots");
        require(irqSaveCalls == 1 && irqRestoreCalls == 1,
            "op 0x46 IRQ boundary call count mismatch");
        require(memcpyCalls == 1
            && memcpySource == DATA + sourceSlot * STRIDE
            && memcpyDestination == DATA + destinationSlot * STRIDE
            && memcpyLength == STRIDE,
            "op 0x46 memcpy arguments mismatch");
        println(String.format(
            "KERNEL_OP46_INDEX_COPY PASS state=%02x->%02x source_slot=%d destination_slot=%d",
            initialState, expectedState, sourceSlot, destinationSlot));
    }

    private void mapRam(Memory memory) throws Exception {
        MemoryBlock table = memory.createInitializedBlock(
            "kernel_buffer_ops_table",
            address(DESCRIPTOR_TABLE),
            new ByteArrayInputStream(new byte[0x100]),
            0x100,
            monitor,
            false
        );
        table.setRead(true);
        table.setWrite(true);

        MemoryBlock ram = memory.createInitializedBlock(
            "kernel_buffer_ops_stack",
            address(0x9fc19000L),
            new ByteArrayInputStream(new byte[0x3000]),
            0x3000,
            monitor,
            false
        );
        ram.setRead(true);
        ram.setWrite(true);
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1,
            "usage: RunKernelBufferOpsProbe.java HASH_MATCHING_KERNEL.DRV");
        byte[] kernel = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        String digest = sha256(kernel);
        require(KERNEL_SHA256.equals(digest), "kernel.drv SHA-256 mismatch");
        require(readLe32(kernel, 0x314) == OP45 + 1,
            "kernel op table entry 0x45 changed");
        require(readLe32(kernel, 0x318) == OP46 + 1,
            "kernel op table entry 0x46 changed");

        mapRam(currentProgram.getMemory());
        Address codeStart = address(OP45);
        currentProgram.getProgramContext().setValue(
            currentProgram.getRegister("ISA_MODE"), codeStart, address(OP46 + 0x100),
            BigInteger.ONE);
        emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            verifyOp45();
            verifyOp46(0x10, 0x01, 1, 0);
            verifyOp46(0x01, 0x10, 0, 1);
        }
        finally {
            emulator.dispose();
        }

        println("KERNEL BUFFER OPS P-CODE PASS (IRQ save/restore and memcpy are synthetic)");
    }

    private long readLe32(byte[] bytes, int offset) {
        return (bytes[offset] & 0xffL)
            | ((bytes[offset + 1] & 0xffL) << 8)
            | ((bytes[offset + 2] & 0xffL) << 16)
            | ((bytes[offset + 3] & 0xffL) << 24);
    }

    private String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }
}
