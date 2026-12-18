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
 * Stock music.ap tick wrapper FUN_400d4edc followed by tools/play_counter/tick_hook.S (argument:
 * the assembled hook linked at 0x400d5100, installed in emulator memory only). The hook is entered
 * where the playing loop would call the wrapper. Stubs (synthetic): event/status 0xbfc164b0 (writes
 * the status byte), snapshot 0xbfc164dc (elapsed + new-track byte), record fetch 0xbfc16458, display
 * refresh 0x400d4e40, total query 0xbfc16484 (writes TOTAL), count entry 0x400d5200 (recorded).
 */
public class RunTickCountProbe extends GhidraScript {
    private static final long HOOK = 0x400d5100L, STOP = 0x700300L;
    private static final long RAM = 0x9fc14000L, RAM_SIZE = 0x8000L, STACK = RAM + RAM_SIZE - 0x100L;
    private static final long REC = 0x9fc15584L, EVT = 0xbfc164b0L, SNAP = 0xbfc164dcL, FETCH = 0xbfc16458L, DISP = 0x400d4e40L;
    private static final long TOTAL_STUB = 0xbfc16484L, COUNT = 0x400d5200L;
    private static final long FLAGS = 0x9fc15418L, TOTAL_CELL = 0x9fc1541cL, STATUS = 0x9fc156ccL;
    private long total = 200000;
    private int status = 2;
    private int totalCalls, countCalls;
    private Address addr(long x) { return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(x); }
    private long reg(EmulatorHelper e, String n) throws Exception { return e.readRegister(n).longValue() & 0xffffffffL; }
    private void ret(EmulatorHelper e, long v) throws Exception { long ra = reg(e, "ra"); e.writeRegister("v0", v); e.writeRegister("pc", ra & ~1L); }
    private void w8(EmulatorHelper e, long a, int v) throws Exception { e.writeMemory(addr(a), new byte[]{(byte) v}); }
    private void w32(EmulatorHelper e, long a, long v) throws Exception { e.writeMemory(addr(a), new byte[]{(byte) v, (byte) (v >> 8), (byte) (v >> 16), (byte) (v >> 24)}); }
    private long r32(EmulatorHelper e, long a) throws Exception { byte[] b = e.readMemory(addr(a), 4); return (b[0] & 255L) | ((b[1] & 255L) << 8) | ((b[2] & 255L) << 16) | ((b[3] & 255L) << 24); }

    private long tick(EmulatorHelper e, long elapsed, boolean newTrack, long entry) throws Exception {
        totalCalls = 0; countCalls = 0;
        e.writeRegister("sp", STACK); e.writeRegister("ra", STOP | 1L);
        e.writeRegister("a0", REC); e.writeRegister("a1", RAM + 0x1000); e.writeRegister("pc", entry);
        boolean done = false;
        for (int step = 0; step < 20000; step++) {
            long pc = reg(e, "pc"), base = pc & ~1L;
            if (base == STOP) { done = true; break; }
            if (base == EVT) { w8(e, STATUS, status); ret(e, 0); continue; }
            if (base == SNAP) { long buf = reg(e, "a0"); w32(e, buf, elapsed); w8(e, buf + 9, newTrack ? 1 : 0); w8(e, buf + 10, 0); ret(e, 0); continue; }
            if (base == FETCH) { e.writeMemory(addr(REC + 0xc), new byte[]{1, 2, 3, 4, 5, 6, 7, 8}); ret(e, 0); continue; }
            if (base == DISP) { ret(e, 0); continue; }
            if (base == TOTAL_STUB) { totalCalls++; w32(e, reg(e, "a0"), total); ret(e, 0); continue; }
            if (base == 0xbfc16408L) { ret(e, 0); continue; }
            if (base == COUNT) { countCalls++; ret(e, 0); continue; }
            if (!e.step(monitor)) throw new Exception(String.format("stopped at %08x: %s", pc, e.getLastError()));
        }
        if (!done) throw new Exception("no return");
        return reg(e, "v0") & 0xffff;
    }

    private void line(EmulatorHelper e, String label, long elapsed, boolean newTrack, long v0) throws Exception {
        println(String.format("TICKCOUNT %-34s elapsed=%-6d new=%-5s v0=%x total-calls=%d counts=%d flags=0x%x total-cell=%d", label, elapsed, newTrack, v0, totalCalls, countCalls, r32(e, FLAGS), r32(e, TOTAL_CELL)));
    }

    private void step(EmulatorHelper e, String label, long elapsed, boolean newTrack) throws Exception {
        long v0 = tick(e, elapsed, newTrack, HOOK);
        line(e, label, elapsed, newTrack, v0);
        long flags = r32(e, FLAGS);
        if ((flags & 1) != 0) {                       // the playing loop consumes the new-track bit after the call
            w32(e, FLAGS, (flags & ~1L) | 8);
        }
    }

    private void reset(EmulatorHelper e, long flags, int st, long tot) throws Exception {
        e.writeMemory(addr(RAM), new byte[(int) RAM_SIZE]);
        w32(e, FLAGS, flags); status = st; total = tot;
    }

    @Override public void run() throws Exception {
        byte[] hook = java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(getScriptArgs()[0]));
        Memory m = currentProgram.getMemory();
        MemoryBlock b = m.createInitializedBlock("probe_ram", addr(RAM), new ByteArrayInputStream(new byte[(int) RAM_SIZE]), RAM_SIZE, monitor, false);
        b.setRead(true); b.setWrite(true); b.setExecute(true);
        EmulatorHelper e = new EmulatorHelper(currentProgram);
        try {
            e.registerCallOtherCallback("setISAMode", new BreakCallBack() { @Override public boolean pcodeCallback(PcodeOpRaw op) { return true; } });
            e.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            e.writeMemory(addr(HOOK), hook);

            println("TICKCOUNT scenario A: normal track, total not yet cached, then restart, then new track");
            reset(e, 0, 2, 200000);
            step(e, "A1 start", 1000, false);
            step(e, "A2 just below half", 99999, false);
            step(e, "A3 exactly half", 100000, false);
            step(e, "A4 later in the track", 120000, false);
            step(e, "A5 restart (no new-track bit)", 500, false);
            step(e, "A6 half again after restart", 150000, false);
            step(e, "A7 new track detected", 300, true);
            total = 180000;
            step(e, "A8 second track start", 400, false);
            step(e, "A9 second track at half", 90000, false);

            println("TICKCOUNT scenario B: sub-item mode (0x4000)");
            reset(e, 0x4000, 2, 200000);
            step(e, "B1 sub-item at 150 s", 150000, false);

            println("TICKCOUNT scenario C: paused");
            reset(e, 0, 1, 200000);
            step(e, "C1 paused at 150 s", 150000, false);

            println("TICKCOUNT scenario D: engine reports total 0");
            reset(e, 0, 2, 0);
            step(e, "D1 total unknown", 150000, false);
            step(e, "D2 total unknown again", 160000, false);

            println("TICKCOUNT scenario E: total already cached by the painter");
            reset(e, 0, 2, 200000);
            w32(e, TOTAL_CELL, 200000);
            step(e, "E1 at half, cell filled", 100000, false);

            println("TICKCOUNT scenario F: return value equals the stock wrapper");
            reset(e, 0, 2, 200000);
            long stock = tick(e, 1000, false, 0x400d4edcL);
            reset(e, 0, 2, 200000);
            long hooked = tick(e, 1000, false, HOOK);
            println(String.format("TICKCOUNT F stock v0=%x hooked v0=%x %s", stock, hooked, stock == hooked ? "SAME" : "DIFFERENT"));
            println("SYNTHETIC: event/status, snapshot, record fetch, display refresh, total query and count entry stubs; sender 0xbfc16408 (answers 0); real: FUN_400d4edc body and the hook");
        } finally { e.dispose(); }
    }
}
