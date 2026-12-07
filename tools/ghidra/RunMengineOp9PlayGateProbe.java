import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.app.emulator.EmulatorHelper;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

/** Execute MEngine's real op-9 play gate with explicitly synthetic kernel replies. */
public class RunMengineOp9PlayGateProbe extends GhidraScript {
    private static final long ENTRY = 0x60150e18L;
    private static final long KERNEL = 0xbfc11cc8L;
    private static final long STOP = 0x700300L;
    private static final long STACK = 0x9fc1bf00L;
    private static final long STATE_CELL = 0x60150e58L;
    private static final long SYNTHETIC_STATE = 0x9fc19000L;
    private static final long RAM = 0x9fc13000L;
    private static final int RAM_SIZE = 0x8000;
    private static final int MAX_STEPS = 1000;
    private static final String EXPECTED_SHA256 =
        "b569605e9f66ef94023cf82d665ae119f6bbb7ed0c9d8f5e6c5be867ce91be49";

    private Address address(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace()
            .getAddress(value & 0xffffffffL);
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

    private void addWritableRam(Memory memory) throws Exception {
        MemoryBlock block = memory.createInitializedBlock(
            "mengine_op9_gate_ram",
            address(RAM),
            new ByteArrayInputStream(new byte[RAM_SIZE]),
            RAM_SIZE,
            monitor,
            false
        );
        block.setRead(true);
        block.setWrite(true);
    }

    private int runCase(
        String label,
        int stateValue,
        long kernelResult,
        int expectedReturn,
        int expectedKernelCalls
    ) throws Exception {
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        List<String> calls = new ArrayList<>();
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);

            long statePointerCell = readWord(emulator, STATE_CELL);
            require(statePointerCell >= RAM && statePointerCell + 4 <= RAM + RAM_SIZE,
                String.format("state pointer cell outside mapped RAM: 0x%08x", statePointerCell));
            writeWord(emulator, statePointerCell, SYNTHETIC_STATE);
            emulator.writeMemory(address(SYNTHETIC_STATE + 0x30), new byte[] {(byte)stateValue});
            emulator.writeRegister("s1", 0);
            println(String.format("MENGINE OP9 PROBE INPUT %s state_ptr=0x%08x field=0x%02x",
                label,
                SYNTHETIC_STATE,
                emulator.readMemory(address(SYNTHETIC_STATE + 0x30), 1)[0] & 255));
            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("pc", ENTRY);

            boolean returned = false;
            for (int step = 0; step < MAX_STEPS; step++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }

                if (pc == KERNEL) {
                    long a0 = register(emulator, "a0");
                    long a1 = register(emulator, "a1");
                    long a2 = register(emulator, "a2");
                    long a3 = register(emulator, "a3");
                    require(a0 == 1 && a1 == 0 && a2 == 0 && a3 == 9,
                        String.format("unexpected kernel call %08x,%08x,%08x,%08x",
                            a0, a1, a2, a3));
                    calls.add(String.format("op9(%d,%d,%d) -> 0x%08x", a0, a1, a2, kernelResult));
                    emulator.writeRegister("v0", kernelResult);
                    long returnAddress = register(emulator, "ra");
                    require((returnAddress & 1L) == 1L,
                        "kernel call return address lost its MIPS16 mode bit");
                    emulator.writeRegister("pc", returnAddress & ~1L);
                    continue;
                }

                if (!currentProgram.getMemory().contains(address(pc))) {
                    throw new Exception(String.format(
                        "%s: reached unmapped code at 0x%08x", label, pc));
                }
                if (!emulator.step(monitor)) {
                    throw new Exception(String.format("%s: stopped at 0x%08x: %s",
                        label, pc, emulator.getLastError()));
                }
            }

            require(returned, label + ": gate did not return");
            require((int)register(emulator, "v0") == expectedReturn,
                String.format("%s: return=%d expected=%d", label,
                    (int)register(emulator, "v0"), expectedReturn));
            require(calls.size() == expectedKernelCalls,
                label + ": op9 call count=" + calls.size());
            println(String.format(
                "MENGINE OP9 PLAY GATE %s state=0x%02x result=%d calls=%s",
                label,
                stateValue,
                (int)register(emulator, "v0"),
                calls));
            return calls.size();
        } finally {
            emulator.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1, "usage: RunMengineOp9PlayGateProbe.java MENGINE.AP");
        byte[] image = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        String actualHash = sha256(image);
        require(EXPECTED_SHA256.equals(actualHash),
            "MEngine SHA-256 mismatch: " + actualHash);
        addWritableRam(currentProgram.getMemory());

        int calls = 0;
        calls += runCase("inactive-state", 7, 0, 1, 0);
        calls += runCase("active-kernel-miss", 0x10, 0xffffffffL, 0, 1);
        calls += runCase("active-kernel-zero", 0x10, 0, 1, 1);
        calls += runCase("active-kernel-positive", 0x10, 1, 1, 1);
        require(calls == 3, "unexpected total synthetic op9 call count=" + calls);
        println("MENGINE OP9 PLAY GATE P-CODE PASS cases=4 synthetic=kernel-op9-return");
    }
}
