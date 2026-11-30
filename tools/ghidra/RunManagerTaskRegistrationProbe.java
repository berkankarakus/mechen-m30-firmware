import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

/** Capture manager.ap's real operation-0x4a task-registration record in p-code. */
public class RunManagerTaskRegistrationProbe extends GhidraScript {
    private static final long ENTRY = 0x7f016230L;
    private static final long RESOURCE_SERVICE = 0xbfc13de4L;
    private static final long KERNEL_SERVICE = 0xbfc13de0L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc1b000L;
    private static final int RAM_SIZE = 0x2000;
    private static final long PARAMETERS = RAM + 0x100L;
    private static final long STACK = RAM + RAM_SIZE - 0x100L;
    private static final long INPUT_ARGUMENT = 0x12345678L;
    private static final int RESOURCE_HANDLE = 0x2a;
    private static final String EXPECTED_SHA256 =
        "d94d2406d5e88efee1ffacff2d399ce7d865410ac7458efdb9f185eae359af7a";

    private final List<String> calls = new ArrayList<>();
    private long registrationRecord;
    private long callbackPointer;
    private int resourceCalls;
    private int taskCalls;
    private int schedulerLocks;
    private int schedulerUnlocks;
    private int resourceAllocations;
    private int resourceReleases;
    private long configuredTaskResult;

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

    private long readWord(EmulatorHelper emulator, long location) throws Exception {
        byte[] bytes = emulator.readMemory(address(location), 4);
        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    private int readHalf(EmulatorHelper emulator, long location) throws Exception {
        byte[] bytes = emulator.readMemory(address(location), 2);
        return (bytes[0] & 0xff) | ((bytes[1] & 0xff) << 8);
    }

    private void writeWord(EmulatorHelper emulator, long location, long value) throws Exception {
        emulator.writeMemory(address(location), new byte[] {
            (byte)value, (byte)(value >>> 8), (byte)(value >>> 16), (byte)(value >>> 24)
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

    private void ensureRam(Memory memory) throws Exception {
        if (memory.getBlock(address(RAM)) != null) {
            return;
        }

        MemoryBlock block = memory.createInitializedBlock(
            "manager_task_registration_probe_ram",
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

    private void returnFromService(EmulatorHelper emulator, long result) throws Exception {
        long returnAddress = register(emulator, "ra");
        require((returnAddress & 1L) == 1L,
            String.format("service return address is not MIPS16 tagged: 0x%08x", returnAddress));
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
    }

    private void service(EmulatorHelper emulator, long pc) throws Exception {
        boolean resourceService = pc == RESOURCE_SERVICE;
        long expectedBreak = pc + 2;
        require(resourceService || pc == KERNEL_SERVICE, "unexpected resident service entry");
        require(emulator.step(monitor), "resident selector instruction failed");
        long breakPc = register(emulator, "pc") & ~1L;
        require(breakPc == expectedBreak,
            String.format("resident stub advanced to 0x%08x, expected 0x%08x", breakPc, expectedBreak));

        long a0 = register(emulator, "a0");
        long a1 = register(emulator, "a1");
        long a2 = register(emulator, "a2");
        long a3 = register(emulator, "a3");
        long selector = register(emulator, "v1");

        if (resourceService) {
            if (a3 == 0x10) {
                require(selector == 0x10 && a0 == 0 && a1 == 0 && a2 == 0,
                    String.format("unexpected resource allocation args=%08x/%08x/%08x/%08x",
                        a0, a1, a2, a3));
                resourceAllocations++;
                calls.add(String.format("resource allocate selector=0x10 handle=0x%08x",
                    RESOURCE_HANDLE));
                returnFromService(emulator, RESOURCE_HANDLE);
                return;
            }

            require(selector == 0x10 && a3 == 0x11 && a0 == RESOURCE_HANDLE
                    && a1 == 0 && a2 == 0,
                String.format("unexpected resource release selector=%x args=%08x/%08x/%08x/%08x",
                    selector, a0, a1, a2, a3));
            resourceReleases++;
            calls.add("resource release selector=0x11");
            returnFromService(emulator, 0);
            return;
        }

        require(pc == KERNEL_SERVICE && selector == 0x0f,
            String.format("unexpected service target pc=%08x selector=%x", pc, selector));
        if (a3 == 0x33) {
            require(a0 == 0 && a1 == 0 && a2 == 0,
                "scheduler lock arguments changed");
            schedulerLocks++;
            calls.add("kernel op=0x33 synthetic=scheduler-lock");
            returnFromService(emulator, 0);
            return;
        }

        if (a3 == 0x4a) {
            require(taskCalls == 0, "unexpected repeated operation-0x4a call");
            require(a0 >= STACK - 0x100 && a0 < STACK,
                String.format("task record is outside bounded stack: 0x%08x", a0));
            registrationRecord = a0;
            callbackPointer = readWord(emulator, a0);
            require(callbackPointer == 0x7f016201L,
                String.format("unexpected manager callback pointer: 0x%08x", callbackPointer));
            require(readWord(emulator, a0 + 4) == INPUT_ARGUMENT,
                "task record argument does not preserve param_1");
            require(readWord(emulator, a0 + 8) == 0x55667788L,
                "task record stack top does not match param_2 + 4 bytes");
            require(readHalf(emulator, a0 + 12) == 0x3344,
                "task record stack size does not match param_2[1]");
            require(a1 == 0x1122 && a2 == RESOURCE_HANDLE,
                String.format("unexpected task id/flags: 0x%08x/0x%08x", a1, a2));
            taskCalls++;
            calls.add(String.format(
                "kernel op=0x4a args=(record=0x%08x,id=0x%08x,flags=0x%08x) "
                    + "record=(entry=0x%08x,arg=0x%08x,stack_top=0x%08x,size=0x%04x)",
                a0, a1, a2, callbackPointer, readWord(emulator, a0 + 4),
                readWord(emulator, a0 + 8), readHalf(emulator, a0 + 12)));
            returnFromService(emulator, configuredTaskResult);
            return;
        }

        if (a3 == 0x34) {
            require(a0 == 0 && a1 == 0 && a2 == 0,
                "scheduler unlock arguments changed");
            schedulerUnlocks++;
            calls.add("kernel op=0x34 synthetic=scheduler-unlock");
            returnFromService(emulator, 0);
            return;
        }

        throw new Exception(String.format("unexpected kernel operation 0x%08x", a3));
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1 || getScriptArgs().length == 2,
            "usage: RunManagerTaskRegistrationProbe.java MANAGER.AP [success|failure]");
        String mode = getScriptArgs().length == 2 ? getScriptArgs()[1] : "success";
        require(mode.equals("success") || mode.equals("failure"),
            "mode must be success or failure");
        long taskServiceResult = mode.equals("success") ? 0 : 0xffffffffL;
        configuredTaskResult = taskServiceResult;
        byte[] manager = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        require(sha256(manager).equals(EXPECTED_SHA256), "manager.ap SHA-256 mismatch");
        ensureRam(currentProgram.getMemory());

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        boolean returned = false;
        int steps;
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
            emulator.writeRegister("a0", INPUT_ARGUMENT);
            emulator.writeRegister("a1", PARAMETERS);
            emulator.writeRegister("a2", 0);
            emulator.writeRegister("a3", 0);
            emulator.writeRegister("s0", 0);
            emulator.writeRegister("s1", 0);
            writeWord(emulator, PARAMETERS, 0x1122);
            emulator.writeMemory(address(PARAMETERS + 2), new byte[] {0x44, 0x33});
            writeWord(emulator, PARAMETERS + 4, 0x55667788L);
            emulator.writeRegister("pc", ENTRY);

            for (steps = 0; steps < 3000; steps++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }

                emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
                if (pc == RESOURCE_SERVICE || pc == KERNEL_SERVICE) {
                    service(emulator, pc);
                    continue;
                }

                if (!emulator.step(monitor)) {
                    throw new Exception(String.format("manager p-code stopped at 0x%08x: %s",
                        pc, emulator.getLastError()));
                }
            }

            require(returned, "manager task registration did not return");
            require(resourceAllocations == 1 && taskCalls == 1,
                "expected one resource allocation and one task registration");
            require(schedulerLocks == 1,
                "expected one synthetic scheduler lock before task registration");
            long expectedResult = mode.equals("success") ? 0 : 0xffffffffL;
            require(register(emulator, "v0") == expectedResult,
                "manager returned an unexpected task-registration result");
            require(resourceReleases == (mode.equals("success") ? 0 : 1),
                "resource release count did not match task-registration result");
            require(schedulerUnlocks == (mode.equals("success") ? 0 : 1),
                "scheduler unlock count did not match task-registration result");
            println("MANAGER TASK REGISTRATION P-CODE PASS mode=" + mode + " steps=" + steps
                + " record=0x" + Long.toHexString(registrationRecord)
                + " callback=0x" + Long.toHexString(callbackPointer)
                + " resource=0x" + Integer.toHexString(RESOURCE_HANDLE)
                + " resource-releases=" + resourceReleases
                + " scheduler-unlocks=" + schedulerUnlocks
                + " synthetic-services=true task-executed=false");
            for (String call : calls) {
                println("MANAGER TASK TRACE " + call);
            }
        }
        finally {
            emulator.dispose();
        }
    }
}
