import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.lang.Register;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Execute kernel.drv op 0x3a with explicitly synthetic external services and MMIO. */
public class RunKernelOp3AProbe extends GhidraScript {
    private static final long ENTRY = 0x9400L;
    private static final long CODE_START = 0x9400L;
    private static final long CODE_END = 0x9a00L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x13000L;
    private static final int RAM_SIZE = 0x1000;
    private static final long SHARED_RAM = 0x9fc1a000L;
    private static final int SHARED_RAM_SIZE = 0x1000;
    private static final long MMIO = 0xc0000000L;
    private static final int MMIO_SIZE = 0x30000;
    private static final long STACK = 0x10003f00L;
    private static final long COPY_SERVICE = 0xbfc04634L;
    private static final long[] ZERO_RETURN_SERVICES = {
        0xbfc05124L,
        0xbfc064c8L,
        0xbfc07d48L,
        0xbfc083fcL,
        0xbfc04f60L,
        0xbfc064d4L,
        0xbfc05368L
    };
    private static final String EXPECTED_SHA256 =
        "58f9d0c62bdbdab7cfeee1c5e65bbe8b88ee962f8eecd3dd0515d1a1056d8bd6";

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

    private byte[] read(EmulatorHelper emulator, long start, int length) throws Exception {
        return emulator.readMemory(address(start), length);
    }

    private long readWord(EmulatorHelper emulator, long location) throws Exception {
        byte[] bytes = read(emulator, location, 4);
        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    private void writeWord(EmulatorHelper emulator, long location, long value) throws Exception {
        emulator.writeMemory(address(location), new byte[] {
            (byte)value,
            (byte)(value >>> 8),
            (byte)(value >>> 16),
            (byte)(value >>> 24)
        });
    }

    private String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

    private void createWritableBlock(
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

    private String changes(byte[] before, byte[] after, long base) {
        List<String> changed = new ArrayList<>();
        for (int index = 0; index < before.length; index++) {
            if (before[index] != after[index]) {
                changed.add(String.format("%08x:%02x>%02x", base + index,
                    before[index] & 0xff, after[index] & 0xff));
            }
        }

        return changed.isEmpty() ? "none" : String.join(",", changed);
    }

    private boolean isZeroReturnService(long pc) {
        for (long service : ZERO_RETURN_SERVICES) {
            if (service == pc) {
                return true;
            }
        }

        return false;
    }

    private void runCase(
        EmulatorHelper emulator,
        int input,
        int mode,
        long statusWord,
        long expectedOutput
    ) throws Exception {
        emulator.writeMemory(address(RAM), new byte[RAM_SIZE]);
        emulator.writeMemory(address(SHARED_RAM), new byte[SHARED_RAM_SIZE]);
        emulator.writeMemory(address(MMIO), new byte[MMIO_SIZE]);
        emulator.writeMemory(address(STACK - 0x100), new byte[0x200]);
        writeWord(emulator, RAM + 0xd98, 0);
        writeWord(emulator, RAM + 0xd9c, statusWord);
        byte[] ramBefore = read(emulator, RAM, RAM_SIZE);
        byte[] mmioBefore = read(emulator, MMIO, MMIO_SIZE);
        List<String> externalCalls = new ArrayList<>();
        List<Long> externalTargets = new ArrayList<>();

        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", input & 0xffffffffL);
        emulator.writeRegister("a1", mode);
        emulator.writeRegister("a2", mode == 4 ? SHARED_RAM : 0);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("s0", 0);
        emulator.writeRegister("s1", 0);
        emulator.writeRegister("pc", ENTRY);

        boolean returned = false;
        int steps;
        for (steps = 0; steps < 100000; steps++) {
            long pc = register(emulator, "pc") & ~1L;
            if (pc == STOP) {
                returned = true;
                break;
            }

            if (pc < CODE_START || pc >= CODE_END) {
                long ra = register(emulator, "ra");
                require((ra & 1L) == 1L,
                    String.format("external call return address lacks MIPS16 tag: %08x", ra));
                externalCalls.add(String.format("pc=%08x args=%08x/%08x/%08x/%08x",
                    pc, register(emulator, "a0"), register(emulator, "a1"),
                    register(emulator, "a2"), register(emulator, "a3")));
                externalTargets.add(pc);

                if (pc == COPY_SERVICE) {
                    long destination = register(emulator, "a0");
                    long source = register(emulator, "a1");
                    int length = (int)register(emulator, "a2");
                    byte[] copied = read(emulator, source, length);
                    emulator.writeMemory(address(destination), copied);
                    emulator.writeRegister("v0", destination);
                }
                else {
                    require(isZeroReturnService(pc),
                        String.format("unmodeled external service target 0x%08x", pc));
                    emulator.writeRegister("v0", 0);
                }

                emulator.writeRegister("pc", ra & ~1L);
                emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
                continue;
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format("op 0x3a stopped at %08x: %s",
                    pc, emulator.getLastError()));
            }
        }

        require(returned, String.format("op 0x3a input=%08x mode=%d exceeded step limit", input, mode));
        byte[] ramAfter = read(emulator, RAM, RAM_SIZE);
        byte[] mmioAfter = read(emulator, MMIO, MMIO_SIZE);
        long output = readWord(emulator, SHARED_RAM);
        require(output == expectedOutput,
            String.format("mode=%d status=0x%08x output=0x%08x expected=0x%08x",
                mode, statusWord, output, expectedOutput));

        if (input == 0xb455 && mode == 0) {
            byte[] expectedRam = new byte[RAM_SIZE];
            expectedRam[0xd18] = (byte)0xb0;
            expectedRam[0xd24] = (byte)0xb0;
            expectedRam[0xd98] = 0x55;
            expectedRam[0xd99] = (byte)0xb4;
            expectedRam[0xd9e] = 0x01;
            require(Arrays.equals(ramAfter, expectedRam),
                "0xb455 fixture RAM delta: " + changes(expectedRam, ramAfter, RAM));

            byte[] expectedMmio = new byte[MMIO_SIZE];
            expectedMmio[0x010c] = (byte)0x9b;
            expectedMmio[0x1000] = 0x12;
            expectedMmio[0x20000] = 0x08;
            require(Arrays.equals(mmioAfter, expectedMmio),
                "0xb455 fixture MMIO delta: " + changes(expectedMmio, mmioAfter, MMIO));

            require(externalTargets.equals(List.of(
                    0xbfc05124L,
                    0xbfc064c8L,
                    0xbfc07d48L,
                    0xbfc083fcL,
                    0xbfc04f60L,
                    0xbfc04f60L,
                    COPY_SERVICE,
                    COPY_SERVICE,
                    0xbfc064d4L,
                    0xbfc05368L
                )),
                "0xb455 fixture external-call order changed");
        }

        println(String.format(
            "KERNEL OP3A input=%08x mode=%d status=%08x output=%08x return=%08x steps=%d state=%08x/%08x ram-delta=%s mmio-delta=%s synthetic-external=%s",
            input, mode, statusWord, output, register(emulator, "v0"), steps,
            readWord(emulator, RAM + 0xd98), readWord(emulator, RAM + 0xd9c),
            changes(ramBefore, ramAfter, RAM), changes(mmioBefore, mmioAfter, MMIO),
            externalCalls.isEmpty() ? "none" : String.join("|", externalCalls)));
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1, "usage: RunKernelOp3AProbe.java KERNEL.DRV");
        byte[] image = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        require(EXPECTED_SHA256.equals(sha256(image)), "kernel.drv SHA-256 mismatch");

        Memory memory = currentProgram.getMemory();
        require(memory.getBlock(address(ENTRY)) != null, "kernel.drv B7 code is not mapped at 0x9400");
        createWritableBlock(memory, "kernel_op3a_global_ram", RAM, RAM_SIZE);
        createWritableBlock(memory, "kernel_op3a_shared_ram", SHARED_RAM, SHARED_RAM_SIZE);
        createWritableBlock(memory, "kernel_op3a_synthetic_mmio", MMIO, MMIO_SIZE);
        createWritableBlock(memory, "kernel_op3a_stack", STACK - 0x1000L, 0x2000);

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw operation) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            int[] inputs = {0x00000000, 0x00000001, 0x00000002, 0x00000004,
                0x00000006, 0x00000008, 0x0000000a, 0x00000014, 0x0000001e,
                0x00000028, 0x0000003c, 0x00000055, 0x0000b455};
            for (int input : inputs) {
                runCase(emulator, input, 0, 0, 0);
            }
            runCase(emulator, 0, 4, 0x00000000L, 0);
            runCase(emulator, 0, 4, 0x00000008L, 1);
            runCase(emulator, 0, 4, 0x00000018L, 1);
            println("KERNEL OP3A PROBE COMPLETE: real kernel.drv B7 p-code; copy=synthetic memcpy; listed ROM services=synthetic zero; MMIO=synthetic writable RAM");
        }
        finally {
            emulator.dispose();
        }
    }
}
