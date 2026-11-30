import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;

/** Probe the real MEngine mode callback's state transition and helper branch. */
public class RunMengineModeTransitionProbe extends GhidraScript {
    private static final long ENTRY = 0x60b50f18L;
    private static final long STATE = 0x9fc1a1c8L;
    private static final long CALLBACK = 0x60150d79L;
    private static final long SYSTEM_HELPER = 0xbfc11cb4L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc15000L;
    private static final int RAM_SIZE = 0x6000;
    private static final long STACK = 0x9fc1a000L;

    private Address addr(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private void require(boolean condition, String message) throws Exception {
        if (!condition) {
            throw new Exception(message);
        }
    }

    private long reg(EmulatorHelper emulator, String name) throws Exception {
        return emulator.readRegister(name).longValue() & 0xffffffffL;
    }

    private int byteAt(EmulatorHelper emulator, long at) throws Exception {
        return emulator.readMemory(addr(at), 1)[0] & 0xff;
    }

    private void writeByte(EmulatorHelper emulator, long at, int value) throws Exception {
        emulator.writeMemory(addr(at), new byte[] {(byte)value});
    }

    private void returnFromStub(EmulatorHelper emulator) throws Exception {
        long returnAddress = reg(emulator, "ra");
        require((returnAddress & 1L) == 1L, "system helper return address lost MIPS16 tag");
        emulator.writeRegister("v0", 0);
        emulator.writeRegister("pc", returnAddress & ~1L);
    }

    private void runCase(
        int initialModeByte,
        int requestedMode,
        boolean callbackPresent,
        long[] expectedHelperArgs
    ) throws Exception {
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        int helperCalls = 0;
        boolean returned = false;
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            writeByte(emulator, STATE + 5, initialModeByte);
            writeByte(emulator, STATE + 6, 0x46);
            writeByte(emulator, STATE + 7, 0x27);
            writeByte(emulator, STATE + 8, 0x38);
            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", 1);
            emulator.writeRegister("a1", requestedMode);
            emulator.writeRegister("a2", callbackPresent ? CALLBACK : 0);
            emulator.writeRegister("a3", 0);
            emulator.writeRegister("pc", ENTRY);

            for (int step = 0; step < 2000; step++) {
                long pc = reg(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }
                if (pc == SYSTEM_HELPER) {
                    require(reg(emulator, "a0") == expectedHelperArgs[0]
                            && reg(emulator, "a1") == expectedHelperArgs[1]
                            && reg(emulator, "a2") == expectedHelperArgs[2]
                            && reg(emulator, "a3") == expectedHelperArgs[3],
                        String.format("unexpected mode-transition helper args: %08x,%08x,%08x,%08x",
                            reg(emulator, "a0"), reg(emulator, "a1"),
                            reg(emulator, "a2"), reg(emulator, "a3")));
                    helperCalls++;
                    returnFromStub(emulator);
                    continue;
                }
                if (!currentProgram.getMemory().contains(addr(pc))) {
                    throw new Exception(String.format("unmapped mode callback address 0x%08x", pc));
                }
                if (!emulator.step(monitor)) {
                    throw new Exception(String.format("stopped at 0x%08x: %s",
                        pc, emulator.getLastError()));
                }
            }

            require(returned, String.format("mode callback did not return for state=0x%02x",
                initialModeByte));
            require(helperCalls == (expectedHelperArgs == null ? 0 : 1),
                String.format("state=0x%02x helper calls=%d", initialModeByte, helperCalls));
            require(byteAt(emulator, STATE + 5) == ((initialModeByte & 0xf0) | requestedMode),
                String.format("state+5 nibble update failed: initial=0x%02x final=0x%02x",
                    initialModeByte, byteAt(emulator, STATE + 5)));
            if (callbackPresent) {
                require(byteAt(emulator, 0x9fc15cb2L) == 0x46,
                    "mode callback did not forward state+6 to the internal callback");
            }
            println(String.format(
                "MENGINE MODE TRANSITION CASE initial=0x%02x requested=%d final=0x%02x helper-calls=%d callback=%s",
                initialModeByte, requestedMode, byteAt(emulator, STATE + 5), helperCalls,
                callbackPresent ? String.format("state+0x2a=0x%02x", byteAt(emulator, 0x9fc15cb2L)) : "absent"));
        } finally {
            emulator.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        Memory memory = currentProgram.getMemory();
        if (!memory.contains(addr(RAM))) {
            memory.createInitializedBlock("mengine_mode_transition_ram", addr(RAM),
                new ByteArrayInputStream(new byte[RAM_SIZE]), RAM_SIZE, monitor, false)
                .setWrite(true);
        }

        runCase(0xa0, 3, true, null);
        runCase(0x01, 3, true, new long[] {0x27, 0, 0x38, 0});
        runCase(0x00, 1, false, new long[] {0x38, 0, 0, 1});
        runCase(0x00, 2, false, null);
        runCase(0x01, 0, false, new long[] {0x27, 0, 0x38, 0});
        println("MENGINE MODE TRANSITION P-CODE PASS cases=5 service=synthetic");
    }
}
