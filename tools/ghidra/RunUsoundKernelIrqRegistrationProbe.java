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
import java.util.Arrays;
import java.util.List;

/** Run USOUND setup through the extracted kernel's real IRQ registration code. */
public class RunUsoundKernelIrqRegistrationProbe extends GhidraScript {
    private static final long USOUND_SETUP = 0xbfc322e4L;
    private static final long USOUND_MODULE_0F = 0xbfc326acL;
    private static final long USOUND_MODULE_10 = 0xbfc326a8L;
    private static final long USOUND_BASE = 0xbfc30000L;
    private static final long USOUND_END = 0xbfc326b0L;
    private static final long KERNEL_IRQ_REQUEST = 0x9000L;
    private static final long KERNEL_IRQ_END = 0x9400L;
    private static final long IRQ_TABLE = 0x9fc1a7a0L;
    private static final long IRQ_MASK = 0xc00b0004L;
    private static final long IRQ_SAVE = 0xbfc064b0L;
    private static final long IRQ_RESTORE = 0xbfc064bcL;
    private static final long DEBUG_PRINT = 0xbfc08770L;
    private static final long USOUND_DATA = 0x9fc33c00L;
    private static final long USOUND_STAGE = 0x9fc34000L;
    private static final long STACK = 0x9fc35000L;
    private static final long STOP = 0x700300L;
    private static final int[] EXPECTED_IRQ_IDS = {0x0a, 0x14};
    private static final long[] EXPECTED_CALLBACKS = {0xbfc31115L, 0xbfc3125dL};
    private static final String EXPECTED_KERNEL_SHA256 =
        "58f9d0c62bdbdab7cfeee1c5e65bbe8b88ee962f8eecd3dd0515d1a1056d8bd6";
    private static final String EXPECTED_USOUND_SHA256 =
        "e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc";

    private EmulatorHelper emulator;
    private Register isaMode;
    private int irqRequestCalls;
    private boolean irqRequestPending;
    private long irqRequestReturnPc;
    private final List<Long> irqRequestResults = new ArrayList<>();
    private int irqSaveCalls;
    private int irqRestoreCalls;
    private int module10Calls;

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

    private String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

    private void mapWritable(Memory memory, String name, long start, byte[] bytes)
        throws Exception {
        MemoryBlock block = memory.createInitializedBlock(
            name,
            address(start),
            new ByteArrayInputStream(bytes),
            bytes.length,
            monitor,
            false
        );
        block.setRead(true);
        block.setWrite(true);
        block.setExecute(true);
    }

    private void setIsaModeForPc(long pc) throws Exception {
        if ((pc >= USOUND_BASE && pc < USOUND_END)
            || (pc >= KERNEL_IRQ_REQUEST && pc < KERNEL_IRQ_END)) {
            emulator.setContextRegister(isaMode, BigInteger.ONE);
        }
    }

    private void returnFromService(long result) throws Exception {
        long returnAddress = register("ra");
        require((returnAddress & 1L) == 1L,
            String.format("MIPS16 return address lost mode bit: 0x%08x", returnAddress));
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
        emulator.setContextRegister(isaMode, BigInteger.ONE);
    }

    private void mapUsound(byte[] image) throws Exception {
        Memory memory = currentProgram.getMemory();
        byte[] code = Arrays.copyOfRange(image, 0x200, 0x200 + 0x26b0);
        mapWritable(memory, "usound_resident", USOUND_BASE, code);

        byte[] data = new byte[0x154 + 0xd4];
        System.arraycopy(image, 0x2900, data, 0, 0x154);
        mapWritable(memory, "usound_data_bss", USOUND_DATA, data);
        mapWritable(memory, "usound_stack", STACK, new byte[0x1000]);
        mapWritable(memory, "usound_stage", USOUND_STAGE, new byte[0x1000]);
        mapWritable(memory, "irq_registry_ram", 0x9fc1a000L, new byte[0x1000]);
        mapWritable(memory, "irq_registry_mmio", 0xc00b0000L, new byte[0x1000]);
    }

    private void handleModuleCall() throws Exception {
        long argument0 = register("a0");
        long argument1 = register("a1");
        long argument2 = register("a2");
        long argument3 = register("a3");

        if (argument3 == 0x14) {
            require(!irqRequestPending,
                String.format("nested IRQ request reached module stub at 0x%08x", register("pc")));
            require(irqRequestCalls < EXPECTED_IRQ_IDS.length,
                "USOUND issued more IRQ requests than expected");
            int requestIndex = irqRequestCalls;
            require(argument0 == EXPECTED_IRQ_IDS[requestIndex]
                    && argument1 == EXPECTED_CALLBACKS[requestIndex],
                String.format("unexpected IRQ request: id=0x%x callback=0x%08x",
                    argument0, argument1));
            require(argument2 == 0,
                String.format("unexpected IRQ request argument a2=0x%08x", argument2));

            irqRequestCalls++;
            irqRequestPending = true;
            irqRequestReturnPc = register("ra") & ~1L;
            emulator.writeRegister("pc", KERNEL_IRQ_REQUEST);
            emulator.setContextRegister(isaMode, BigInteger.ONE);
            println(String.format(
                "USOUND_IRQ_REQUEST id=0x%02x callback=0x%08x target=0x%08x "
                    + "[real kernel.drv bank-3 MIPS16 code]",
                argument0,
                argument1,
                KERNEL_IRQ_REQUEST
            ));

            return;
        }

        println(String.format(
            "USOUND_MODULE_0F op=0x%08x args=%08x,%08x,%08x [synthetic zero return]",
            argument3,
            argument0,
            argument1,
            argument2
        ));
        returnFromService(0);
    }

    private void handleLibcCall() throws Exception {
        long destination = register("a0");
        long source = register("a1");
        long length = register("a2");
        long operation = register("a3");
        require(length <= 0x1000,
            String.format("oversized USOUND libc request length=0x%x", length));

        if (operation == 0) {
            emulator.writeMemory(address(destination),
                emulator.readMemory(address(source), (int)length));
        }
        else if (operation == 1) {
            byte[] fill = new byte[(int)length];
            Arrays.fill(fill, (byte)source);
            emulator.writeMemory(address(destination), fill);
        }
        else {
            throw new Exception(String.format(
                "unsupported module-0x10 operation a0=%08x a1=%08x a2=%08x a3=%08x",
                destination, source, length, operation));
        }

        module10Calls++;
        println(String.format(
            "USOUND_LIBC operation=0x%x destination=0x%08x length=0x%x "
                + "[synthetic memory service]",
            operation,
            destination,
            length
        ));
        returnFromService(0);
    }

    private void runSetup() throws Exception {
        emulator.writeRegister("sp", STACK + 0x800);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", USOUND_DATA + 0x20);
        emulator.writeRegister("a1", 0);
        emulator.writeRegister("a2", 0);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("pc", USOUND_SETUP);

        for (int steps = 0; steps < 100000; steps++) {
            long pc = register("pc") & ~1L;
            if (pc == STOP) {
                return;
            }

            if (irqRequestPending && pc == irqRequestReturnPc) {
                long result = register("v0");
                irqRequestResults.add(result);
                irqRequestPending = false;
                println(String.format(
                    "USOUND_IRQ_REQUEST_RETURN index=%d result=0x%08x",
                    irqRequestResults.size() - 1,
                    result
                ));
            }

            setIsaModeForPc(pc);
            if (pc == USOUND_MODULE_0F) {
                handleModuleCall();

                continue;
            }

            if (pc == USOUND_MODULE_10) {
                handleLibcCall();

                continue;
            }

            if (pc == IRQ_SAVE) {
                irqSaveCalls++;
                returnFromService(0x1234);

                continue;
            }

            if (pc == IRQ_RESTORE) {
                irqRestoreCalls++;
                returnFromService(0);

                continue;
            }

            if (pc == DEBUG_PRINT) {
                println(String.format(
                    "KERNEL_DEBUG_PRINT string=0x%08x [synthetic ROM service]",
                    register("a0")
                ));
                returnFromService(0);

                continue;
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "setup stopped at 0x%08x: %s",
                    pc,
                    emulator.getLastError()
                ));
            }
        }

        throw new Exception("USOUND setup exceeded the instruction limit");
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 2,
            "usage: RunUsoundKernelIrqRegistrationProbe.java KERNEL.DRV USOUND.DRV");
        byte[] kernel = Files.readAllBytes(Path.of(getScriptArgs()[0]));
        byte[] usound = Files.readAllBytes(Path.of(getScriptArgs()[1]));
        require(EXPECTED_KERNEL_SHA256.equals(sha256(kernel)), "kernel.drv SHA-256 mismatch");
        require(EXPECTED_USOUND_SHA256.equals(sha256(usound)), "usound.drv SHA-256 mismatch");
        require((readFileWord(kernel, 0x200 + 0x14 * 4) & 0xffffffffL) == 0x1f0c9001L,
            "kernel operation-table IRQ-request entry changed");

        mapUsound(usound);
        isaMode = currentProgram.getProgramContext().getRegister("ISA_MODE");
        require(isaMode != null, "MIPS ISA_MODE context register is missing");

        emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw operation) {
                    return true;
                }
            });
            emulator.setContextRegister(isaMode, BigInteger.ONE);
            emulator.writeMemory(address(IRQ_MASK), new byte[4]);

            runSetup();

            require(irqRequestCalls == EXPECTED_IRQ_IDS.length,
                String.format("USOUND registered %d IRQ callbacks, expected %d",
                    irqRequestCalls, EXPECTED_IRQ_IDS.length));
            require(!irqRequestPending,
                "kernel IRQ request did not return to USOUND setup");
            require(irqRequestResults.size() == EXPECTED_IRQ_IDS.length,
                "kernel IRQ request return count differs from expected registrations");

            long expectedMask = 0;
            for (int index = 0; index < EXPECTED_IRQ_IDS.length; index++) {
                int irqId = EXPECTED_IRQ_IDS[index];
                long storedCallback = readWord(IRQ_TABLE + irqId * 4L);
                require(irqRequestResults.get(index) == 0,
                    String.format("kernel IRQ request %d returned 0x%08x",
                        index, irqRequestResults.get(index)));
                require(storedCallback == EXPECTED_CALLBACKS[index],
                    String.format("kernel IRQ slot 0x%x stores 0x%08x, expected 0x%08x",
                        irqId, storedCallback, EXPECTED_CALLBACKS[index]));
                expectedMask |= 1L << irqId;
            }

            long irqMask = readWord(IRQ_MASK);
            require(irqMask == expectedMask,
                String.format("kernel IRQ mask is 0x%08x, expected 0x%08x",
                    irqMask, expectedMask));

            println(String.format(
                "USOUND_KERNEL_IRQ_REGISTRATION PASS irq_ids=0x%02x,0x%02x "
                    + "callbacks=0x%08x,0x%08x requests=%s mask=0x%08x irq_save_calls=%d "
                    + "irq_restore_calls=%d libc_calls=%d "
                    + "synthetic=irq-save,irq-restore,debug-print,libc,hardware-interrupt-delivery",
                EXPECTED_IRQ_IDS[0],
                EXPECTED_IRQ_IDS[1],
                EXPECTED_CALLBACKS[0],
                EXPECTED_CALLBACKS[1],
                irqRequestResults,
                irqMask,
                irqSaveCalls,
                irqRestoreCalls,
                module10Calls
            ));
        }
        finally {
            emulator.dispose();
        }
    }

    private long readFileWord(byte[] bytes, int offset) {
        return (bytes[offset] & 0xffL)
            | ((bytes[offset + 1] & 0xffL) << 8)
            | ((bytes[offset + 2] & 0xffL) << 16)
            | ((bytes[offset + 3] & 0xffL) << 24);
    }
}
