import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.math.BigInteger;
import java.util.List;

/** Execute UDISK's IRQ-release routine and capture its real module-call arguments. */
public class RunUdiskIrqReleaseProbe extends GhidraScript {
    private static final long ENTRY = 0xbfc32cbcL;
    private static final long STOP = 0x700300L;
    private static final long SERVICE_TRAPS = 0xbfc32e42L;
    private static final long DATA = 0x9fc33c00L;
    private static final int DATA_OFFSET = 0x3100;
    private static final int DATA_LENGTH = 0x230;
    private static final long BSS = 0x9fc33e30L;
    private static final int BSS_LENGTH = 0xec;
    private static final long STACK = 0x9fc35000L;
    private static final long MMIO_START = 0xc0000000L;
    private static final int MMIO_LENGTH = 0x10000;
    private static final String EXPECTED_SHA256 =
        "afc02a4dcb383d6677eedf243448de848a534f8af67fde1508aec6dd672a14a4";

    private final List<String> moduleCalls = new ArrayList<>();

    private Address address(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private long register(EmulatorHelper emulator, String name) throws Exception {
        return emulator.readRegister(name).longValue() & 0xffffffffL;
    }

    private void require(boolean condition, String message) throws Exception {
        if (!condition) {
            throw new Exception(message);
        }
    }

    private String sha256(byte[] data) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    private void addWritableBlock(Memory memory, String name, long start, int size)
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

    private void returnFromBoundary(EmulatorHelper emulator, long result) throws Exception {
        long returnAddress = register(emulator, "ra");
        require((returnAddress & 1L) == 1L,
            String.format("MIPS16 return address lost mode bit: 0x%08x", returnAddress));
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
    }

    private int execute(EmulatorHelper emulator) throws Exception {
        emulator.writeRegister("sp", STACK + 0x800);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("s0", 0);
        emulator.writeRegister("s1", 0);
        emulator.writeRegister("a0", 0);
        emulator.writeRegister("a1", 0);
        emulator.writeRegister("a2", 0);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("pc", ENTRY);

        for (int steps = 0; steps < 10000; steps++) {
            long pc = register(emulator, "pc") & ~1L;
            if (pc == STOP) {
                return steps;
            }

            if (pc >= 0xbfc30000L && pc < 0xbfc33600L) {
                emulator.setContextRegister(
                    currentProgram.getRegister("ISA_MODE"),
                    BigInteger.ONE
                );
            }

            if (pc == SERVICE_TRAPS || pc == SERVICE_TRAPS + 4
                    || pc == SERVICE_TRAPS + 8 || pc == SERVICE_TRAPS + 12) {
                long module = register(emulator, "v1");
                long a0 = register(emulator, "a0");
                long a1 = register(emulator, "a1");
                long a2 = register(emulator, "a2");
                long a3 = register(emulator, "a3");
                moduleCalls.add(String.format(
                    "module=0x%02x a0=0x%08x a1=0x%08x a2=0x%08x a3=0x%08x",
                    module,
                    a0,
                    a1,
                    a2,
                    a3
                ));
                returnFromBoundary(emulator, 0);

                continue;
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "UDISK IRQ-release execution stopped at 0x%08x: %s",
                    pc,
                    emulator.getLastError()
                ));
            }
        }

        throw new Exception("UDISK IRQ-release execution exceeded the instruction limit");
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1,
            "usage: RunUdiskIrqReleaseProbe.java UDISK.DRV");

        byte[] driver = Files.readAllBytes(Path.of(getScriptArgs()[0]));
        require(EXPECTED_SHA256.equals(sha256(driver)), "udisk.drv SHA-256 mismatch");
        require(driver.length == 0x3800, "unexpected udisk.drv length");

        Memory memory = currentProgram.getMemory();
        byte[] dataAndBss = new byte[DATA_LENGTH + BSS_LENGTH];
        System.arraycopy(driver, DATA_OFFSET, dataAndBss, 0, DATA_LENGTH);
        MemoryBlock dataBlock = memory.createInitializedBlock(
            "udisk_irq_release_data_bss",
            address(DATA),
            new ByteArrayInputStream(dataAndBss),
            dataAndBss.length,
            monitor,
            false
        );
        dataBlock.setRead(true);
        dataBlock.setWrite(true);
        addWritableBlock(memory, "udisk_irq_release_stack", STACK, 0x1000);
        addWritableBlock(memory, "udisk_irq_release_mmio", MMIO_START, MMIO_LENGTH);

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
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

            int steps = execute(emulator);
            long releaseCalls = moduleCalls.stream()
                .filter(call -> call.contains("module=0x0f ")
                    && call.contains("a0=0x0000000a")
                    && call.contains("a3=0x00000015"))
                .count();
            require(releaseCalls == 1,
                "expected exactly one module-0x0f free-IRQ call for id 0x0a");
            for (String call : moduleCalls) {
                println("UDISK STOP MODULE CALL " + call);
            }
            println(String.format(
                "UDISK IRQ RELEASE P-CODE PASS entry=0x%08x steps=%d id=0x0a op=0x15 "
                    + "synthetic-module-calls=%d synthetic-mmio=1 kernel-free-not-invoked=1",
                ENTRY,
                steps,
                moduleCalls.size()
            ));
        }
        finally {
            emulator.dispose();
        }
    }
}
