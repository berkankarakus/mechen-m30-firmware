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

/** Execute real AP wrappers and capture their numeric-editor call arguments. */
public class RunNumericMenuCallsiteProbe extends GhidraScript {
    private static final long NUMERIC_EDITOR = 0x48a94798L;
    private static final long KERNEL_STUB = 0xbfc16404L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc15000L;
    private static final long RAM_SIZE = 0x5000L;
    private static final long STACK = RAM + RAM_SIZE - 0x10;
    private static final long SETTING_POINTER_SLOT = 0x9fc15614L;
    private static final long SYNTHETIC_SETTING = RAM + 0x3000L;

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

    private void writeWord(EmulatorHelper emulator, long location, long value) throws Exception {
        emulator.writeMemory(address(location), new byte[] {
            (byte) value,
            (byte) (value >>> 8),
            (byte) (value >>> 16),
            (byte) (value >>> 24)
        });
    }

    private String sha256(byte[] data) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

    private void verifyImage(String path, String expectedHash) throws Exception {
        String actualHash = sha256(Files.readAllBytes(Paths.get(path)));
        require(actualHash.equals(expectedHash),
            String.format("unexpected AP hash: expected %s, got %s", expectedHash, actualHash));
    }

    private long[] execute(
        long entry,
        int expectedMode,
        int expectedKernelCalls
    ) throws Exception {
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(
                currentProgram.getRegister("ISA_MODE"),
                BigInteger.ONE
            );

            emulator.writeMemory(address(RAM), new byte[(int) RAM_SIZE]);
            writeWord(emulator, SETTING_POINTER_SLOT, SYNTHETIC_SETTING);
            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("s0", 0);
            emulator.writeRegister("s1", 0);
            emulator.writeRegister("a0", 0);
            emulator.writeRegister("a1", 0);
            emulator.writeRegister("a2", 0);
            emulator.writeRegister("a3", 0);
            emulator.writeRegister("v0", 0);
            emulator.writeRegister("v1", 0);
            emulator.writeRegister("gp", 0);
            for (int index = 0; index <= 9; index++) {
                emulator.writeRegister("t" + index, 0);
            }
            for (int index = 0; index <= 7; index++) {
                emulator.writeRegister("s" + index, 0);
            }
            emulator.writeRegister("pc", entry);

            int numericCalls = 0;
            int kernelCalls = 0;
            long[] numericArguments = new long[4];
            for (int steps = 0; steps < 10000; steps++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    require(numericCalls == 1, "wrapper did not call numeric editor exactly once");
                    require(kernelCalls == expectedKernelCalls,
                        "unexpected kernel-call count after numeric editor returns");
                    require(numericArguments[0] != 0 && numericArguments[1] != 0,
                        "numeric editor received a null pointer");
                    require(numericArguments[2] == expectedMode,
                        String.format("expected editor mode %d, got %d", expectedMode, numericArguments[2]));

                    return new long[] {
                        numericArguments[0],
                        numericArguments[1],
                        numericArguments[2],
                        kernelCalls
                    };
                }

                long returnAddress = register(emulator, "ra") & ~1L;
                if (pc == NUMERIC_EDITOR) {
                    numericCalls++;
                    for (int index = 0; index < numericArguments.length; index++) {
                        numericArguments[index] = register(emulator, "a" + index);
                    }
                    emulator.writeRegister("v0", 0);
                    emulator.writeRegister("pc", returnAddress);
                    continue;
                }

                if (pc == KERNEL_STUB) {
                    kernelCalls++;
                    emulator.writeRegister("v0", 0);
                    emulator.writeRegister("pc", returnAddress);
                    continue;
                }

                if (!emulator.step(monitor)) {
                    throw new Exception(String.format(
                        "stopped at 0x%08x: %s",
                        pc,
                        emulator.getLastError()
                    ));
                }
            }

            throw new Exception("numeric caller exceeded step limit");
        }
        finally {
            emulator.dispose();
        }
    }

    private void mapRam(Memory memory) throws Exception {
        MemoryBlock block = memory.createInitializedBlock(
            "numeric_menu_callsite_ram",
            address(RAM),
            new ByteArrayInputStream(new byte[(int) RAM_SIZE]),
            RAM_SIZE,
            monitor,
            false
        );
        block.setRead(true);
        block.setWrite(true);

        for (MemoryBlock existing : memory.getBlocks()) {
            existing.setWrite(true);
        }
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        require(args.length >= 3 && (args.length - 1) % 2 == 0,
            "usage: probe AP_PATH ENTRY MODE [ENTRY MODE ...]");
        require(args[0].endsWith("music.ap") || args[0].endsWith("setting.ap"),
            "probe supports music.ap and setting.ap only");

        String expectedHash = args[0].endsWith("music.ap")
            ? "662e379602707a9c4b0dcd6b94b591dd77c2b5f7a557fcb03b8c2a5c9b1baac3"
            : "ad46a92fc0b12f58fdad3a7885502ef5e7481c7b2913fd7e28d46216d22a9ed7";
        verifyImage(args[0], expectedHash);
        mapRam(currentProgram.getMemory());

        for (int index = 1; index < args.length; index += 2) {
            long entry = Long.decode(args[index]);
            int mode = Integer.decode(args[index + 1]);
            int expectedKernelCalls = entry == 0x402d4c60L ? 2 : 0;
            long[] captured = execute(entry, mode, expectedKernelCalls);
            println(String.format(
                "NUMERIC EDITOR CALLSITE PASS ap=%s entry=0x%08x a0=0x%08x a1=0x%08x mode=%d kernel_calls=%d synthetic=editor,syscall,ram",
                args[0].substring(args[0].lastIndexOf('/') + 1),
                entry,
                captured[0],
                captured[1],
                captured[2],
                captured[3]
            ));
        }
    }
}
