import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoDisassemblerContext;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/** Run MEngine's real initialization path to the mmm_mp module-load syscall. */
public class RunMengineModuleLoadProbe extends GhidraScript {
    private static final long ENTRY = 0x60051034L;
    private static final long STOP = 0x700300L;
    private static final long MODULE_NAME = 0x6005114cL;
    private static final long MODULE_KERNEL_STUB = 0xbfc11cc8L;
    private static final long GENERIC_KERNEL_STUB = 0xbfc11cbcL;
    private static final long COMMAND_STUB = 0xbfc11cc4L;
    private static final long BUILDER = 0x60050d00L;
    private static final long STATUS_CALLBACK = 0x60050f18L;
    private static final String EXPECTED_SHA256 =
        "b569605e9f66ef94023cf82d665ae119f6bbb7ed0c9d8f5e6c5be867ce91be49";
    private static final long RAM = 0x9fc15000L;
    private static final int RAM_SIZE = 0x10000;
    private static final long STACK = RAM + RAM_SIZE - 0x100L;
    private static final int MAX_STEPS = 100000;

    private final List<String> calls = new ArrayList<>();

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

    private String stringAt(long location, int maximumLength) throws Exception {
        byte[] bytes = new byte[maximumLength];
        currentProgram.getMemory().getBytes(address(location), bytes);
        int length = 0;
        while (length < bytes.length && bytes[length] != 0) {
            length++;
        }

        return new String(bytes, 0, length, StandardCharsets.US_ASCII);
    }

    private void returnFromStub(EmulatorHelper emulator, long result) throws Exception {
        long returnAddress = register(emulator, "ra");
        require((returnAddress & 1L) == 1L,
            String.format("stub return address lost MIPS16 tag: 0x%08x", returnAddress));
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
    }

    private void addWritableBlock(Memory memory, long start, int size, String name)
        throws Exception {
        MemoryBlock block = memory.getBlock(address(start));
        if (block == null) {
            block = memory.createInitializedBlock(
                name,
                address(start),
                new ByteArrayInputStream(new byte[size]),
                size,
                monitor,
                false
            );
        }

        block.setRead(true);
        block.setWrite(true);
        block.setExecute(true);
    }

    private String sha256(byte[] image) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(image);
        return HexFormat.of().formatHex(digest);
    }

    private void verifyImage(String path) throws Exception {
        byte[] image = Files.readAllBytes(Paths.get(path));
        String actual = sha256(image);
        require(EXPECTED_SHA256.equals(actual), "mengine.ap SHA-256 mismatch: " + actual);
        require("mmm_mp.al".equals(stringAt(MODULE_NAME, 16)),
            "MEngine module-name literal changed");

        byte[] kernelPointer = new byte[4];
        currentProgram.getMemory().getBytes(address(0x6005116cL), kernelPointer);
        long pointer = (kernelPointer[0] & 0xffL)
            | ((kernelPointer[1] & 0xffL) << 8)
            | ((kernelPointer[2] & 0xffL) << 16)
            | ((kernelPointer[3] & 0xffL) << 24);
        require(pointer == (MODULE_KERNEL_STUB | 1L),
            String.format("module-load call target changed: 0x%08x", pointer));

        long stubWord = currentProgram.getMemory().getInt(address(MODULE_KERNEL_STUB))
            & 0xffffffffL;
        require(stubWord == 0xe8056b0fL,
            String.format("module-load import is not li v1,0x0f; break 0: %08x", stubWord));
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1,
            "usage: RunMengineModuleLoadProbe.java MENGINE.AP");
        verifyImage(getScriptArgs()[0]);

        Memory memory = currentProgram.getMemory();
        addWritableBlock(memory, RAM, RAM_SIZE, "mengine_module_load_probe_ram");
        addWritableBlock(memory, 0xc0000000L, 0x2000, "mengine_module_load_probe_mmio");

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"),
                java.math.BigInteger.ONE);
            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", 0);
            emulator.writeRegister("a1", 0);
            emulator.writeRegister("a2", 0);
            emulator.writeRegister("a3", 0);
            emulator.writeRegister("pc", ENTRY);

            boolean returned = false;
            for (int step = 0; step < MAX_STEPS; step++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }

                long ra = register(emulator, "ra");
                if (pc == MODULE_KERNEL_STUB) {
                    long a0 = register(emulator, "a0");
                    long a1 = register(emulator, "a1");
                    long a2 = register(emulator, "a2");
                    long a3 = register(emulator, "a3");
                    String name = stringAt(a0, 32);
                    calls.add(String.format(
                        "resident-stub-request(a0=%08x:%s,a1=%08x,a2=%08x,a3=%02x)",
                        a0, name, a1, a2, a3));
                    returnFromStub(emulator, 0);
                    continue;
                }

                if (pc == GENERIC_KERNEL_STUB || pc == COMMAND_STUB
                    || pc == BUILDER || pc == STATUS_CALLBACK || pc == 0x60a10d00L
                    || pc == 0x60a90d74L || pc == 0x60a50e6cL || pc == 0x60190d00L) {
                    calls.add(String.format("synthetic-return pc=%08x", pc));
                    returnFromStub(emulator, 0);
                    continue;
                }

                if (!emulator.step(monitor)) {
                    throw new Exception(String.format(
                        "MEngine module-load path stopped at 0x%08x: %s",
                        pc,
                        emulator.getLastError()));
                }
            }

            require(returned, "MEngine module-load path exceeded its step limit");
            String expected = "resident-stub-request(a0=6005114c:mmm_mp.al,a1=00000001,a2=00000000,a3=02)";
            require(calls.contains(expected), "mmm_mp module-load call not observed: " + calls);
            println("MENGINE MODULE LOAD P-CODE PASS " + expected);
            println("MENGINE MODULE LOAD STUB slot=0x0f break=0; a3=0x02 (dispatch-index meaning inferred)");
            println("MENGINE MODULE LOAD SYNTHETIC " + calls);
        }
        finally {
            emulator.dispose();
        }
    }
}
