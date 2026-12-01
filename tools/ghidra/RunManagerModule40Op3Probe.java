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
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.HexFormat;

/** Trace manager.ap's wait loop through module 0x40 and kernel imports. */
public class RunManagerModule40Op3Probe extends GhidraScript {
    private static final long ENTRY = 0x7f296200L;
    private static final long MODULE_40_STUB = 0xbfc13df0L;
    private static final long MODULE_40_BREAK = MODULE_40_STUB + 2;
    private static final long KERNEL_STUB = 0xbfc13de0L;
    private static final long KERNEL_BREAK = KERNEL_STUB + 2;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x10000000L;
    private static final int RAM_SIZE = 0x4000;
    private static final long STACK = RAM + RAM_SIZE - 0x100L;
    private static final String EXPECTED_SHA256 =
        "d94d2406d5e88efee1ffacff2d399ce7d865410ac7458efdb9f185eae359af7a";

    private int moduleCalls;
    private int sleepCalls;

    private Address address(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private long register(EmulatorHelper emulator, String name) throws Exception {
        return emulator.readRegister(name).longValue() & 0xffffffffL;
    }

    private long readWord(Memory memory, long location) throws Exception {
        byte[] bytes = new byte[4];
        memory.getBytes(address(location), bytes);
        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    private void require(boolean condition, String message) throws Exception {
        if (!condition) {
            throw new Exception(message);
        }
    }

    private void returnFromImport(EmulatorHelper emulator, long result) throws Exception {
        long returnAddress = register(emulator, "ra");
        require((returnAddress & 1L) == 1L,
            String.format("import return address lacks MIPS16 tag: 0x%08x", returnAddress));
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
    }

    private void verifyImage() throws Exception {
        require(getScriptArgs().length == 1, "usage: RunManagerModule40Op3Probe.java MANAGER.AP");
        byte[] image = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        String actualHash = HexFormat.of().formatHex(
            MessageDigest.getInstance("SHA-256").digest(image)
        );
        require(EXPECTED_SHA256.equals(actualHash), "manager.ap SHA-256 mismatch: " + actualHash);

        Memory memory = currentProgram.getMemory();
        require(readWord(memory, 0x7f29623cL) == (MODULE_40_STUB | 1L),
            "manager module-0x40 selector-3 import pointer changed");
        require(readWord(memory, 0x7f296240L) == (KERNEL_STUB | 1L),
            "manager kernel sleep import pointer changed");
        require(memory.getBlock(address(ENTRY)) != null, "manager wait-loop code is not mapped");
        require(readWord(memory, MODULE_40_STUB) == 0xe8056b40L,
            "module-0x40 stub does not encode li v1,0x40; break 0");
        require(readWord(memory, KERNEL_STUB) == 0xe8056b0fL,
            "kernel stub does not encode li v1,0x0f; break 0");
    }

    private void ensureRam(Memory memory) throws Exception {
        if (memory.getBlock(address(RAM)) != null) {
            return;
        }

        MemoryBlock block = memory.createInitializedBlock(
            "manager_module40_op3_probe_ram",
            address(RAM),
            new ByteArrayInputStream(new byte[RAM_SIZE]),
            RAM_SIZE,
            monitor,
            false
        );
        block.setRead(true);
        block.setWrite(true);
        block.setExecute(true);
    }

    @Override
    public void run() throws Exception {
        verifyImage();
        Memory memory = currentProgram.getMemory();
        ensureRam(memory);

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", 0);
            emulator.writeRegister("a1", 0);
            emulator.writeRegister("a2", 0);
            emulator.writeRegister("a3", 0);
            emulator.writeRegister("s1", 0);
            emulator.writeRegister("pc", ENTRY);

            for (int steps = 0; steps < 5000; steps++) {
                long pc = register(emulator, "pc") & ~1L;
                emulator.setContextRegister(
                    currentProgram.getRegister("ISA_MODE"),
                    BigInteger.ONE
                );

                if (pc == STOP) {
                    require(moduleCalls == 2, "expected two module-0x40 selector-3 calls");
                    require(sleepCalls == 1, "expected one kernel delay between polls");
                    println("MANAGER MODULE-0x40 SELECTOR-3 P-CODE PASS calls=2 "
                        + "kernel-sleep-op=0x31 count=1 semantics=unknown imports=synthetic");
                    return;
                }

                if (pc == MODULE_40_BREAK) {
                    require(register(emulator, "v1") == 0x40,
                        "resident import stub did not select module 0x40");
                    long a0 = register(emulator, "a0");
                    long a1 = register(emulator, "a1");
                    long a2 = register(emulator, "a2");
                    long a3 = register(emulator, "a3");
                    require(a0 == 0xff00L && a1 >= STACK - 0x100L && a1 < STACK
                            && a2 == 4 && a3 == 3,
                        String.format("unexpected module-0x40 service args %08x/%08x/%08x/%08x",
                            a0, a1, a2, a3));

                    moduleCalls++;
                    long syntheticResult = moduleCalls == 1 ? 1 : 0;
                    println(String.format(
                        "  synthetic import=0x40 selector=3 args=%08x/%08x/%08x/%08x return=%d",
                        a0, a1, a2, a3, syntheticResult
                    ));
                    returnFromImport(emulator, syntheticResult);
                    continue;
                }

                if (pc == KERNEL_BREAK) {
                    require(register(emulator, "v1") == 0x0f,
                        "resident delay stub did not select kernel module 0x0f");
                    long a0 = register(emulator, "a0");
                    long a1 = register(emulator, "a1");
                    long a2 = register(emulator, "a2");
                    long a3 = register(emulator, "a3");
                    require(a0 == 5 && a1 == 0 && a2 == 0 && a3 == 0x31,
                        String.format("unexpected kernel delay args %08x/%08x/%08x/%08x",
                            a0, a1, a2, a3));

                    sleepCalls++;
                    returnFromImport(emulator, 0);
                    continue;
                }

                if (!emulator.step(monitor)) {
                    throw new Exception(String.format(
                        "manager wait loop stopped at 0x%08x: %s",
                        pc,
                        emulator.getLastError()
                    ));
                }
            }

            throw new Exception("manager wait loop exceeded the instruction limit");
        }
        finally {
            emulator.dispose();
        }
    }
}
