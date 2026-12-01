import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

/** Execute mmm_mp initialization through its shared-memory and task-registration calls. */
public class RunMmmMpInitRegistrationProbe extends GhidraScript {
    private static final long ENTRY = 0x68052d00L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc13000L;
    private static final int RAM_SIZE = 0xa000;
    private static final long SHM_HANDLE = 0x9fc18000L;
    private static final long LIBC_TRAP = 0xbfc13948L;
    private static final long KERNEL_TRAP = 0xbfc1394cL;
    private static final String EXPECTED_SHA256 =
        "57b541ad791637e30135db6c114da98d5680b5f0907ffabf74bf57fa4977a199";
    private static final int MAX_STEPS = 100000;

    private final List<String> calls = new ArrayList<>();
    private int attachCount;
    private int taskCount;
    private int schedulerLockCount;
    private int schedulerUnlockCount;
    private int libcCallCount;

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

    private String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }
        return result.toString();
    }

    private void returnFromService(EmulatorHelper emulator, long returnAddress, long result)
        throws Exception {
        require((returnAddress & 1L) == 1L,
            String.format("external-call return address lacks MIPS16 tag: 0x%08x", returnAddress));
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
        emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
    }

    private boolean service(EmulatorHelper emulator, long pc) throws Exception {
        long a0 = register(emulator, "a0");
        long a1 = register(emulator, "a1");
        long a2 = register(emulator, "a2");
        long a3 = register(emulator, "a3");
        long ra = register(emulator, "ra");

        if (pc == LIBC_TRAP) {
            require(a3 == 1 || a3 == 0x12 || a3 == 0x17,
                String.format("unexpected libc operation 0x%08x", a3));
            if (a3 == 1) {
                require(a2 <= 0x1000, "synthetic memset exceeds the probe buffer");
                byte[] fill = new byte[(int)a2];
                java.util.Arrays.fill(fill, (byte)a1);
                emulator.writeMemory(address(a0), fill);
            }

            libcCallCount++;
            calls.add(String.format(
                "synthetic libc op=0x%02x args=%08x,%08x,%08x,%08x",
                a3, a0, a1, a2, a3
            ));
            returnFromService(emulator, ra, 0);
            return true;
        }

        if (pc == KERNEL_TRAP) {
            long result = 0;
            if (a3 == 0x49) {
                require(a0 == 3 && a1 == 0 && a2 == 0,
                    "unexpected id-3 shared-memory attach arguments");
                attachCount++;
                result = SHM_HANDLE;
            } else if (a3 == 0x4a) {
                require(a1 == 3 && a2 == 0xff,
                    "unexpected MEngine task id or flags");
                require(a0 >= RAM + RAM_SIZE - 0x200 && a0 + 0x10 <= RAM + RAM_SIZE,
                    "task record is outside the bounded synthetic stack");
                require(readWord(emulator, a0) == 0xbfc137d5L
                        && readWord(emulator, a0 + 4) == 0x9fc13b2cL
                        && readWord(emulator, a0 + 8) == 0x9fc1c480L
                        && readHalf(emulator, a0 + 12) == 0x500,
                    "MEngine task record fields differ from the mapped image");
                taskCount++;
            } else if (a3 == 0x33) {
                schedulerLockCount++;
            } else if (a3 == 0x34) {
                schedulerUnlockCount++;
            } else if (a3 == 0x4b) {
                throw new Exception("MEngine init entered its shared-memory failure path");
            } else {
                throw new Exception(String.format("unexpected kernel operation 0x%08x", a3));
            }

            calls.add(String.format(
                "synthetic kernel op=0x%02x args=%08x,%08x,%08x,%08x result=%08x",
                a3, a0, a1, a2, a3, result
            ));
            returnFromService(emulator, ra, result);
            return true;
        }

        return false;
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1,
            "usage: RunMmmMpInitRegistrationProbe.java MMM_MP.AL");
        byte[] image = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        require(EXPECTED_SHA256.equals(sha256(image)), "mmm_mp.al SHA-256 mismatch");
        require(currentProgram.getMemory().getBlock(address(ENTRY)) != null,
            "LoadAP did not map the MEngine initializer");

        Memory memory = currentProgram.getMemory();
        var ram = memory.createInitializedBlock(
            "mmm_mp_init_registration_ram",
            address(RAM),
            new ByteArrayInputStream(new byte[RAM_SIZE]),
            RAM_SIZE,
            monitor,
            false
        );
        ram.setRead(true);
        ram.setWrite(true);
        ram.setExecute(true);

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            emulator.writeRegister("sp", RAM + RAM_SIZE - 0x100);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", 0);
            emulator.writeRegister("a1", 0);
            emulator.writeRegister("a2", 0);
            emulator.writeRegister("a3", 0);
            emulator.writeRegister("pc", ENTRY);

            int steps;
            for (steps = 0; steps < MAX_STEPS; steps++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    break;
                }

                if (service(emulator, pc)) {
                    continue;
                }

                if (!emulator.step(monitor)) {
                    throw new Exception(String.format(
                        "MEngine init stopped at 0x%08x: %s",
                        pc,
                        emulator.getLastError()
                    ));
                }
            }

            require(steps < MAX_STEPS, "MEngine init exceeded the instruction limit");
            require(attachCount == 1, "expected exactly one id-3 SHM attach");
            require(taskCount == 1, "expected exactly one op-0x4a task registration");
            require(schedulerLockCount == 1 && schedulerUnlockCount == 1,
                "expected one scheduler lock/unlock pair");
            require(libcCallCount == 3, "unexpected number of synthetic libc calls");
            require(readWord(emulator, 0x9fc13b04L) == SHM_HANDLE,
                "SHM handle cell changed after init");

            println("MMM_MP INIT calls=" + calls);
            println(String.format(
                "MMM_MP INIT P-CODE PASS attach=id3 handle=0x%08x task=id3 entry=0xbfc137d4 stack=0x9fc1c480 size=0x500 steps=%d",
                SHM_HANDLE,
                steps
            ));
        } finally {
            emulator.dispose();
        }
    }
}
