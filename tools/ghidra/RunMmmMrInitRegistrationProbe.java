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
import java.util.ArrayList;
import java.util.List;

/** Execute mmm_mr initialization through its real op-0x4a registration call. */
public class RunMmmMrInitRegistrationProbe extends GhidraScript {
    private static final long ENTRY = 0x50012500L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc10000L;
    private static final int RAM_SIZE = 0x20000;
    private static final long TASK_CONTEXT = 0x9fc11248L;
    private static final long SLOT5_TRAP = 0xbfc10f8aL;
    private static final long KERNEL_TRAP = 0xbfc10f8eL;
    private static final long EXPECTED_TASK_ENTRY = 0xbfc10d49L;
    private static final long EXPECTED_STACK_TOP = 0x9fc1c480L;
    private static final int EXPECTED_STACK_SIZE = 0x500;
    private static final String EXPECTED_SHA256 =
        "1deb29d505e962d628353d2eb88bd7710f3206bb5df4f6bd95aae118ea8ab199";
    private static final int MAX_STEPS = 20000;

    private final List<String> calls = new ArrayList<>();
    private EmulatorHelper emulator;
    private long taskCreateResult;
    private int taskCreateCalls;
    private int module5Calls;
    private int schedulerLockCalls;
    private int schedulerUnlockCalls;
    private long returnedValue;

    private Address address(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace()
            .getAddress(value & 0xffffffffL);
    }

    private void require(boolean condition, String message) throws Exception {
        if (!condition) {
            throw new Exception(message);
        }
    }

    private long register(String name) throws Exception {
        return emulator.readRegister(name).longValue() & 0xffffffffL;
    }

    private long word(long location) throws Exception {
        byte[] bytes = emulator.readMemory(address(location), 4);
        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    private int half(long location) throws Exception {
        byte[] bytes = emulator.readMemory(address(location), 2);
        return (bytes[0] & 0xff) | ((bytes[1] & 0xff) << 8);
    }

    private String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

    private void returnFromService(long result) throws Exception {
        long returnAddress = register("ra");
        require((returnAddress & 1L) == 1L,
            String.format("service return address lacks MIPS16 tag: 0x%08x", returnAddress));
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
        emulator.setContextRegister(
            currentProgram.getRegister("ISA_MODE"),
            BigInteger.ONE
        );
    }

    private boolean service(long pc) throws Exception {
        long a0 = register("a0");
        long a1 = register("a1");
        long a2 = register("a2");
        long a3 = register("a3");

        if (pc == SLOT5_TRAP) {
            require(a3 == 1 || a3 == 0x17,
                String.format("unexpected module-5 operation 0x%08x", a3));
            if (module5Calls == 0) {
                require(a0 == TASK_CONTEXT && a1 == 0 && a2 == 0x17c && a3 == 1,
                    "unexpected module-5 initializer call");
            } else if (module5Calls == 1) {
                require(a0 == TASK_CONTEXT + 0x154 && a1 == 0 && a2 == 0 && a3 == 0x17,
                    "unexpected module-5 context callback setup");
            } else {
                throw new Exception("module-5 initializer made too many external calls");
            }
            module5Calls++;
            calls.add(String.format(
                "synthetic module-5 op=0x%02x args=%08x,%08x,%08x",
                a3, a0, a1, a2
            ));
            returnFromService(0);
            return true;
        }

        if (pc == KERNEL_TRAP) {
            if (a3 == 0x33) {
                require(a0 == 0 && a1 == 0 && a2 == 0,
                    "unexpected scheduler-lock arguments");
                schedulerLockCalls++;
            } else if (a3 == 0x34) {
                require(a0 == 0 && a1 == 0 && a2 == 0,
                    "unexpected scheduler-unlock arguments");
                schedulerUnlockCalls++;
            } else if (a3 == 0x4a) {
                require(a1 == 3 && a2 == 0xff,
                    "unexpected MEngine task id or flags");
                require(a0 >= RAM + RAM_SIZE - 0x1000 && a0 + 14 <= RAM + RAM_SIZE,
                    "task record is outside the bounded synthetic stack");
                require(word(a0) == EXPECTED_TASK_ENTRY
                        && word(a0 + 4) == TASK_CONTEXT
                        && word(a0 + 8) == EXPECTED_STACK_TOP
                        && half(a0 + 12) == EXPECTED_STACK_SIZE,
                    "MEngine task record differs from the mapped mmm_mr initializer");
                taskCreateCalls++;
                calls.add(String.format(
                    "synthetic kernel op=0x4a record=%08x entry=%08x arg=%08x stack=%08x size=%04x id=%d flags=%02x result=%08x",
                    a0, word(a0), word(a0 + 4), word(a0 + 8), half(a0 + 12),
                    a1, a2, taskCreateResult
                ));
            } else {
                throw new Exception(String.format("unexpected kernel operation 0x%08x", a3));
            }

            if (a3 == 0x33 || a3 == 0x34) {
                calls.add(String.format(
                    "synthetic kernel op=0x%02x args=%08x,%08x,%08x,%08x",
                    a3, a0, a1, a2, a3
                ));
            }
            long result = a3 == 0x4a ? taskCreateResult : 0;
            returnFromService(result);
            return true;
        }

        return false;
    }

    private void runCase(long createResult) throws Exception {
        taskCreateResult = createResult & 0xffffffffL;
        module5Calls = 0;
        taskCreateCalls = 0;
        schedulerLockCalls = 0;
        schedulerUnlockCalls = 0;
        calls.clear();

        emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.writeMemory(address(RAM), new byte[RAM_SIZE]);
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw operation) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            emulator.writeRegister("sp", RAM + RAM_SIZE - 0x100L);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", 0);
            emulator.writeRegister("a1", 0);
            emulator.writeRegister("a2", 0);
            emulator.writeRegister("a3", 0);
            emulator.writeRegister("pc", ENTRY);

            boolean returned = false;
            int steps = 0;
            for (; steps < MAX_STEPS; steps++) {
                long pc = register("pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    returnedValue = register("v0");
                    break;
                }

                if (service(pc)) {
                    continue;
                }

                if (!emulator.step(monitor)) {
                    throw new Exception(String.format(
                        "mmm_mr init stopped at 0x%08x: %s",
                        pc,
                        emulator.getLastError()
                    ));
                }
            }

            require(returned, "mmm_mr init exceeded the instruction limit");
            require(taskCreateCalls == 1, "expected exactly one op-0x4a registration");
            require(module5Calls == 2, "expected two module-5 initialization calls");
            require(schedulerLockCalls == 1 && schedulerUnlockCalls == 1,
                "expected a scheduler lock/unlock pair");
            long expectedReturn = (int)taskCreateResult < 0 ? 0 : TASK_CONTEXT;
            require(returnedValue == expectedReturn,
                String.format("unexpected initializer result 0x%08x", returnedValue));

            println(String.format(
                "MMM_MR INIT P-CODE PASS op4a-result=0x%08x return=0x%08x lock=%d unlock=%d steps=%d synthetic=module5,kernel-op33/34/4a task-not-executed",
                taskCreateResult, returnedValue, schedulerLockCalls, schedulerUnlockCalls, steps
            ));
            println("MMM_MR INIT calls=" + calls);
        } finally {
            emulator.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1,
            "usage: RunMmmMrInitRegistrationProbe.java MMM_MR.AL");
        byte[] image = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        require(EXPECTED_SHA256.equals(sha256(image)), "mmm_mr.al SHA-256 mismatch");
        Memory memory = currentProgram.getMemory();
        require(memory.getBlock(address(ENTRY)) != null,
            "LoadAP did not map the mmm_mr initializer");

        MemoryBlock ram = memory.createInitializedBlock(
            "mmm_mr_init_registration_ram",
            address(RAM),
            new ByteArrayInputStream(new byte[RAM_SIZE]),
            RAM_SIZE,
            monitor,
            false
        );
        ram.setRead(true);
        ram.setWrite(true);
        ram.setExecute(true);

        runCase(0);
        runCase(0xffffffffL);
    }
}
