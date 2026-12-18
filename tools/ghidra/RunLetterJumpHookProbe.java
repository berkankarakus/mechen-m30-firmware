import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

/**
 * Stock browser.ap folder-list handler FUN_40d14f14 with and without the entry hook of
 * tools/letter_jump/entry_hook.S (argument: assembled hook binary linked at 0x40d15350). The hook
 * is installed in emulator memory only. Every call that leaves the bank 0x40d14e00..0x40d153ff is
 * recorded and answered with 0; the scan entry 0x40d153c0 is recorded and answers 0x77.
 */
public class RunLetterJumpHookProbe extends GhidraScript {
    private static final long HANDLER = 0x40d14f14L, HOOK = 0x40d15350L, SCAN = 0x48554900L, GUARD = 0x9fc15bf0L, STOP = 0x700300L;
    private static final long BANK = 0x40d14e00L, BANK_END = 0x40d15400L;
    private static final long RAM = 0x9fc14000L, RAM_SIZE = 0x8000L, STACK = RAM + RAM_SIZE - 0x100L;
    private static final long CTX = 0x9fc15000L, LIST = 0x9fc15100L;
    private Address addr(long x) { return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(x); }
    private long reg(EmulatorHelper e, String n) throws Exception { return e.readRegister(n).longValue() & 0xffffffffL; }
    private void w16(EmulatorHelper e, long a, int v) throws Exception { e.writeMemory(addr(a), new byte[]{(byte) v, (byte) (v >> 8)}); }

    private int flagAfter;
    private String runCase(EmulatorHelper e, int message, int flagBefore) throws Exception {
        e.writeMemory(addr(RAM), new byte[(int) RAM_SIZE]);
        e.writeMemory(addr(GUARD), new byte[]{(byte) flagBefore});
        w16(e, LIST + 0x0c, 40); w16(e, LIST + 0x0e, 5);
        e.writeRegister("sp", STACK); e.writeRegister("ra", STOP | 1L); e.writeRegister("pc", HANDLER);
        e.writeRegister("a0", CTX); e.writeRegister("a1", LIST); e.writeRegister("a2", message);
        List<String> calls = new ArrayList<>(); boolean done = false;
        for (int step = 0; step < 20000; step++) {
            long pc = reg(e, "pc"), base = pc & ~1L;
            if (base == STOP) { done = true; break; }
            boolean scan = base == SCAN;
            boolean outside = base < BANK || base >= BANK_END;
            if (scan || outside) {
                calls.add(String.format("%s(a0=%x,a1=%x,a2=%x)", scan ? "SCAN" : String.format("ext@%x", base), reg(e, "a0"), reg(e, "a1") == LIST ? 1 : reg(e, "a1"), reg(e, "a2")));
                long ra = reg(e, "ra");
                e.writeRegister("v0", scan ? 0x77 : 0); e.writeRegister("pc", ra & ~1L);
                continue;
            }
            if (!e.step(monitor)) throw new Exception(String.format("message 0x%x stopped at %08x: %s", message, pc, e.getLastError()));
        }
        if (!done) throw new Exception(String.format("message 0x%x: no return", message));
        flagAfter = e.readMemory(addr(GUARD), 1)[0] & 255;
        return String.format("v0=%x calls=%s", reg(e, "v0") & 0xffff, calls);
    }

    private List<String> runAll(Memory m, byte[] hook, boolean hooked, int[][] cases, List<Integer> flags) throws Exception {
        EmulatorHelper e = new EmulatorHelper(currentProgram);
        List<String> traces = new ArrayList<>();
        try {
            e.registerCallOtherCallback("setISAMode", new BreakCallBack() { @Override public boolean pcodeCallback(PcodeOpRaw op) { return true; } });
            e.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            if (hooked) {
                e.writeMemory(addr(HOOK), hook);
                e.writeMemory(addr(HANDLER), new byte[]{0x1f, 0x12});   // B 0x40d15354 (0x121f), test only
            }
            for (int[] c : cases) { traces.add(runCase(e, c[0], c[1])); flags.add(flagAfter); }
        } finally { e.dispose(); }
        return traces;
    }

    @Override public void run() throws Exception {
        byte[] hook = java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(getScriptArgs()[0]));
        Memory m = currentProgram.getMemory();
        MemoryBlock b = m.createInitializedBlock("probe_ram", addr(RAM), new ByteArrayInputStream(new byte[(int) RAM_SIZE]), RAM_SIZE, monitor, false);
        b.setRead(true); b.setWrite(true); b.setExecute(true);
        int[][] cases = {
            {0x2705, 0}, {0x2705, 1}, {0x2707, 0}, {0x2707, 1},
            {0x2701, 1}, {0x2702, 1}, {0x2703, 1}, {0x2704, 1}, {0x2706, 1}, {0x2702, 0},
            {0x2100, 1}, {0x2708, 1}, {0x2100, 0}
        };
        List<Integer> stockFlags = new ArrayList<>(), hookFlags = new ArrayList<>();
        List<String> stock = runAll(m, hook, false, cases, stockFlags);
        List<String> hooked = runAll(m, hook, true, cases, hookFlags);
        for (int i = 0; i < cases.length; i++) {
            boolean same = stock.get(i).equals(hooked.get(i));
            println(String.format("GUARD msg=0x%x flag=%d->%d hooked[%s] %s", cases[i][0], cases[i][1], hookFlags.get(i), hooked.get(i), same ? "EQUAL-TO-STOCK" : "DIFFERS"));
        }
    }
}
