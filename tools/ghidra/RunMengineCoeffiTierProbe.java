import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import java.math.BigInteger;

/** Execute mengine.ap's coeffi.bin rate-tier selector (FUN_60150f14) on synthetic inputs. */
public class RunMengineCoeffiTierProbe extends GhidraScript {
    private static final long TIER_ENTRY = 0x60150f14L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc00000L;
    private static final int RAM_SIZE = 0x20000;
    private static final long STATE = 0x9fc15c88L;
    private static final long FLAG = 0x9fc09f75L;
    private static final long TIER_CELL = 0x9fc15eecL;
    private static final long ROM_STUB = 0xbfc11cb8L;

    private Address addr(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private long reg(EmulatorHelper emulator, String name) throws Exception {
        return emulator.readRegister(name).longValue() & 0xffffffffL;
    }

    private void word(EmulatorHelper emulator, long at, long value) throws Exception {
        emulator.writeMemory(addr(at), new byte[] {
            (byte)value, (byte)(value >>> 8), (byte)(value >>> 16), (byte)(value >>> 24)
        });
    }

    private int runCase(int doubledFlag, int stateWord20, int value) throws Exception {
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override public boolean pcodeCallback(PcodeOpRaw op) { return true; }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            word(emulator, STATE + 0x20, stateWord20);
            emulator.writeMemory(addr(FLAG), new byte[] {(byte)doubledFlag});
            emulator.writeMemory(addr(TIER_CELL), new byte[] {(byte)0xee});
            emulator.writeRegister("sp", RAM + RAM_SIZE - 0x100);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", value);
            emulator.writeRegister("pc", TIER_ENTRY);
            boolean returned = false;
            for (int step = 0; step < 5000; step++) {
                long pc = reg(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }
                if (pc == ROM_STUB) {
                    long ra = reg(emulator, "ra");
                    emulator.writeRegister("v0", 0);
                    emulator.writeRegister("pc", ra & ~1L);
                    continue;
                }
                if (!emulator.step(monitor)) {
                    throw new Exception(String.format("stopped at 0x%08x: %s", pc, emulator.getLastError()));
                }
            }
            if (!returned) {
                throw new Exception("tier selector did not return");
            }
            return emulator.readMemory(addr(TIER_CELL), 1)[0] & 255;
        } finally {
            emulator.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        int[] values = {0, 1, 48, 49, 96, 97, 192, 193, 288, 289, 384, 385, 576, 577, 705, 768, 1411, 1536};
        for (int flag = 0; flag <= 1; flag++) {
            for (int state20 : new int[] {1, 8}) {
                StringBuilder line = new StringBuilder();
                for (int value : values) {
                    line.append(value).append("=").append(runCase(flag, state20, value)).append(" ");
                }
                println("MENGINE COEFFI TIER flag=" + flag + " state+0x20=" + state20 + " " + line);
            }
        }
        println("MENGINE COEFFI TIER P-CODE PASS");
    }
}
