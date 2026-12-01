import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Probe kernel.drv bank-6 operations 0x43 and 0x44; IRQ and memcpy are synthetic. */
public class RunKernelCopyRegistryOps extends GhidraScript {
    private static final long CREATE_COPY = 0x9078L;
    private static final long DELETE = 0x911cL;
    private static final long STOP = 0x700300L;
    private static final long TABLE = 0x13d38L;
    private static final long SOURCE = 0x10001000L;
    private static final long STACK = 0x10003f00L;
    private static final long IRQ_SAVE = 0xbfc064b0L;
    private static final long IRQ_RESTORE = 0xbfc064bcL;
    private static final long MEMCPY = 0xbfc04634L;
    private static final int RECORD_COUNT = 4;
    private static final int COPY_LENGTH = 4;

    private final List<String> syntheticCalls = new ArrayList<>();
    private EmulatorHelper emulator;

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

    private byte[] read(long location, int length) throws Exception {
        return emulator.readMemory(address(location), length);
    }

    private void write(long location, byte[] data) throws Exception {
        emulator.writeMemory(address(location), data);
    }

    private long littleEndianWord(byte[] data, int offset) {
        return (data[offset] & 0xffL)
            | ((data[offset + 1] & 0xffL) << 8)
            | ((data[offset + 2] & 0xffL) << 16)
            | ((data[offset + 3] & 0xffL) << 24);
    }

    private void returnFromExternal(long result) throws Exception {
        long returnAddress = register("ra");
        require((returnAddress & 1L) == 1L,
            String.format("external call return address is not MIPS16 tagged: 0x%08x", returnAddress));
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
        emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
    }

    private long invoke(long function, long a0, long a1, long a2, String label)
        throws Exception {
        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("s0", 0);
        emulator.writeRegister("s1", 0);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", a0);
        emulator.writeRegister("a1", a1);
        emulator.writeRegister("a2", a2);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("pc", function);

        for (int step = 0; step < 20000; step++) {
            long pc = register("pc") & ~1L;
            if (pc == STOP) {
                return register("v0");
            }

            if (pc == IRQ_SAVE) {
                syntheticCalls.add("irq-save");
                returnFromExternal(0x1234L);
                continue;
            }

            if (pc == IRQ_RESTORE) {
                syntheticCalls.add(String.format("irq-restore(0x%08x)", register("a0")));
                returnFromExternal(0);
                continue;
            }

            if (pc == MEMCPY) {
                long destination = register("a0");
                long source = register("a1");
                long length = register("a2");
                require(length <= 0x1000, "memcpy request exceeds probe buffer");
                write(destination, read(source, (int)length));
                syntheticCalls.add(String.format(
                    "memcpy(dst=0x%08x,src=0x%08x,len=0x%x)",
                    destination,
                    source,
                    length
                ));
                returnFromExternal(destination);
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

    private void initializeFreeTable() throws Exception {
        for (int index = 0; index < RECORD_COUNT; index++) {
            write(TABLE + index * 8L, new byte[] {(byte)0xff});
        }
    }

    @Override
    public void run() throws Exception {
        Memory memory = currentProgram.getMemory();
        addRamBlock(memory, "kernel_copy_registry_probe_ram", 0x13000L, 0x1000);
        addRamBlock(memory, "kernel_copy_registry_probe_buffer", 0x10000000L, 0x4000);

        byte[] tablePointer = new byte[4];
        memory.getBytes(address(0xbfc087ecL), tablePointer);
        require(littleEndianWord(tablePointer, 0) == TABLE,
            "op table literal does not resolve to the expected registry address");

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
            initializeFreeTable();

            byte[] sourceBytes = {(byte)0x12, (byte)0x34, (byte)0x56, (byte)0x78};
            write(SOURCE, sourceBytes);

            long result = invoke(CREATE_COPY, 0x23, SOURCE, COPY_LENGTH, "op-0x43");
            require(result == SOURCE + COPY_LENGTH,
                String.format("op 0x43 returned 0x%08x", result));

            byte[] record = read(TABLE, 8);
            require((record[0] & 0xff) == 0x23, "op 0x43 did not store the record id");
            require((record[1] & 0xff) == 0x10, "op 0x43 record marker differs");
            require((record[2] & 0xff) == COPY_LENGTH && record[3] == 0,
                "op 0x43 stored an unexpected length");
            require(littleEndianWord(record, 4) == SOURCE,
                "op 0x43 stored an unexpected source pointer");
            require(Arrays.equals(read(SOURCE + COPY_LENGTH, COPY_LENGTH), sourceBytes),
                "op 0x43 did not copy the source bytes immediately after the source block");

            result = invoke(DELETE, 0x23, 0, 0, "op-0x44");
            require(result == 0, String.format("op 0x44 returned 0x%08x", result));
            require((read(TABLE, 1)[0] & 0xff) == 0xff,
                "op 0x44 did not mark the matching record as free");

            require(syntheticCalls.stream().filter(call -> call.startsWith("memcpy(")).count() == 1,
                "unexpected synthetic memcpy count: " + syntheticCalls);
            require(syntheticCalls.stream().filter(call -> call.startsWith("irq-save")).count() == 2,
                "unexpected IRQ save count: " + syntheticCalls);

            println(String.format(
                "KERNEL COPY REGISTRY P-CODE PASS id=0x23 len=%d copied-to=0x%08x deleted=true synthetic=%s",
                COPY_LENGTH,
                SOURCE + COPY_LENGTH,
                syntheticCalls
            ));
        }
        finally {
            emulator.dispose();
        }
    }
}
