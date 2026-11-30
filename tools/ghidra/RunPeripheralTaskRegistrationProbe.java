import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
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

/** Capture usound.ap and udisk.ap's peripheral task-registration calls. */
public class RunPeripheralTaskRegistrationProbe extends GhidraScript {
    private static final long SERVICE = 0xbfc16400L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc1c000L;
    private static final int RAM_SIZE = 0x2000;
    private static final long STACK = RAM + RAM_SIZE - 0x100L;
    private static final int TASK_ID = 4;
    private static final int TASK_FLAGS = 0xff;
    private static final int TASK_STACK_SIZE = 0x280;
    private static final int[] INPUTS = {0, 1, 0x12345678, 0xffffffff};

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

    private void ensureRam(Memory memory) throws Exception {
        if (memory.getBlock(address(RAM)) != null) {
            return;
        }

        MemoryBlock block = memory.createInitializedBlock(
            "peripheral_task_registration_probe_ram",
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

    private long runCase(long entry, long expectedCallback, int input) throws Exception {
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        boolean returned = false;
        boolean registered = false;
        long recordPointer = 0;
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
            emulator.writeRegister("a0", input);
            emulator.writeRegister("a1", 0);
            emulator.writeRegister("a2", 0);
            emulator.writeRegister("a3", 0);
            emulator.writeRegister("pc", entry);

            for (steps = 0; steps < 1000; steps++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }

                if (pc == SERVICE) {
                    long a0 = register(emulator, "a0");
                    long a1 = register(emulator, "a1");
                    long a2 = register(emulator, "a2");
                    long a3 = register(emulator, "a3");
                    require(!registered, "callback registered more than once");
                    require(a0 >= STACK - 0x100 && a0 + 0x10 <= STACK,
                        String.format("registration record outside the active stack: 0x%08x", a0));
                    require(a1 == TASK_ID && a2 == TASK_FLAGS && a3 == 0x4a,
                        String.format("unexpected op-0x4a ABI: %08x,%08x,%08x,%08x",
                            a0, a1, a2, a3));
                    require(readWord(emulator, a0) == expectedCallback,
                        "task entry pointer changed");
                    require(readWord(emulator, a0 + 4) == (input & 0xffL),
                        "task argument was not masked to one byte");
                    require(readWord(emulator, a0 + 8) == 0x9fc1cd00L,
                        "task stack-top pointer changed");
                    require(readHalf(emulator, a0 + 12) == TASK_STACK_SIZE,
                        "task stack-size field changed");

                    registered = true;
                    recordPointer = a0;
                    long returnAddress = register(emulator, "ra");
                    require((returnAddress & 1L) == 1L,
                        "syscall return address is not MIPS16 tagged");
                    emulator.writeRegister("v0", 0);
                    emulator.writeRegister("pc", returnAddress & ~1L);
                    continue;
                }

                emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
                if (!emulator.step(monitor)) {
                    throw new Exception(String.format("p-code stopped at 0x%08x: %s",
                        pc, emulator.getLastError()));
                }
            }

            require(returned && registered, "task setup did not return through op 0x4a");
            require(register(emulator, "v0") == 0,
                "task setup did not return the synthetic successful syscall result");
            println(String.format(
                "PERIPHERAL TASK P-CODE PASS entry=0x%08x callback=0x%08x input=0x%08x arg=0x%02x record=0x%08x steps=%d synthetic-kernel-result=0 task-executed=false",
                entry, expectedCallback, input, input & 0xff, recordPointer, steps));
            return recordPointer;
        }
        finally {
            emulator.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 2,
            "usage: RunPeripheralTaskRegistrationProbe.java AP_FILE usound|udisk");
        String apPath = getScriptArgs()[0];
        String member = getScriptArgs()[1];
        require(member.equals("usound") || member.equals("udisk"),
            "member must be usound or udisk");

        byte[] ap = Files.readAllBytes(Paths.get(apPath));
        long entry = member.equals("usound") ? 0x487146bcL : 0x486d46bcL;
        long callback = member.equals("usound") ? 0x487145c5L : 0x486d45c5L;
        String expectedHash = member.equals("usound")
            ? "e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf"
            : "a7c5a1fe9b73601bfad849fc71cff7f5c919b39f740e92d5e1864435f0c1cae4";
        require(sha256(ap).equals(expectedHash), member + ".ap SHA-256 mismatch");
        ensureRam(currentProgram.getMemory());

        for (int input : INPUTS) {
            runCase(entry, callback, input);
        }
    }
}
