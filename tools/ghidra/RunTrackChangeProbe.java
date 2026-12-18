import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.util.Arrays;

/** Stock music.ap tick wrapper FUN_400d4edc over two ticks: what is still intact when a new track is detected? */
public class RunTrackChangeProbe extends GhidraScript {
    private static final long ENTRY = 0x400d4edcL, STOP = 0x700300L;
    private static final long RAM = 0x9fc14000L, RAM_SIZE = 0x8000L, STACK = RAM + RAM_SIZE - 0x100L;
    private static final long REC = 0x9fc15584L, EVT = 0xbfc164b0L, SNAP = 0xbfc164dcL, FETCH = 0xbfc16458L, DISP = 0x400d4e40L;
    private Address addr(long x) { return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(x); }
    private long reg(EmulatorHelper e, String n) throws Exception { return e.readRegister(n).longValue() & 0xffffffffL; }
    private void require(boolean ok, String m) throws Exception { if (!ok) throw new Exception(m); }
    private void ret(EmulatorHelper e, long v) throws Exception { long ra = reg(e, "ra"); require((ra & 1L) == 1L, "bad ra"); e.writeRegister("v0", v); e.writeRegister("pc", ra & ~1L); }
    private void w8(EmulatorHelper e, long a, int v) throws Exception { e.writeMemory(addr(a), new byte[]{(byte) v}); }
    private void w32(EmulatorHelper e, long a, long v) throws Exception { e.writeMemory(addr(a), new byte[]{(byte) v, (byte) (v >> 8), (byte) (v >> 16), (byte) (v >> 24)}); }
    private long r32(EmulatorHelper e, long a) throws Exception { byte[] b = e.readMemory(addr(a), 4); return (b[0] & 255L) | ((b[1] & 255L) << 8) | ((b[2] & 255L) << 16) | ((b[3] & 255L) << 24); }
    private String hex(byte[] b) { StringBuilder s = new StringBuilder(); for (byte x : b) s.append(String.format("%02x", x & 255)); return s.toString(); }
    private String st(EmulatorHelper e) throws Exception {
        return String.format("elapsed=%d last=%d total=%d key=%s", r32(e, 0x9fc15420L), r32(e, 0x9fc15424L), r32(e, 0x9fc1541cL), hex(e.readMemory(addr(REC + 0xc), 8)));
    }

    private void tick(EmulatorHelper e, String label, long cur, boolean newTrack, byte[] newKey) throws Exception {
        e.writeRegister("sp", STACK); e.writeRegister("ra", STOP | 1L);
        e.writeRegister("a0", REC); e.writeRegister("a1", RAM + 0x1000); e.writeRegister("pc", ENTRY);
        println(String.format("  [%s] entry   : %s", label, st(e)));
        boolean done = false; int fetches = 0;
        for (int step = 0; step < 8000; step++) {
            long pc = reg(e, "pc"), base = pc & ~1L;
            if (base == STOP) { done = true; break; }
            if (base == EVT) { ret(e, 0); continue; }
            if (base == SNAP) { long buf = reg(e, "a0"); w32(e, buf, cur); w8(e, buf + 9, newTrack ? 1 : 0); w8(e, buf + 10, 0); ret(e, 0); continue; }
            if (base == FETCH) {
                fetches++;
                println(String.format("  [%s] at fetch: %s", label, st(e)));
                e.writeMemory(addr(REC + 0xc), newKey); ret(e, 0); continue;
            }
            if (base == DISP) { ret(e, 0); continue; }
            if (!e.step(monitor)) throw new Exception(String.format("%s stopped at %08x: %s", label, pc, e.getLastError()));
        }
        require(done, label + " no return");
        println(String.format("  [%s] exit    : %s fetch-calls=%d", label, st(e), fetches));
    }

    private void scenario(EmulatorHelper e, String name, long total, long cur1, long cur2) throws Exception {
        println("TRACK-CHANGE " + name);
        e.writeMemory(addr(RAM), new byte[(int) RAM_SIZE]);
        byte[] oldKey = {1, 2, 3, 4, 5, 6, 7, 8}, newKey = {(byte) 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18};
        e.writeMemory(addr(REC + 0xc), oldKey);
        w32(e, 0x9fc1541cL, total);                    // old track total, set earlier
        w8(e, 0x9fc15418L, 0); w8(e, 0x9fc15419L, 0);  // 0x4000 clear (as after the end branch of FUN_40494e94)
        tick(e, "tick1 old track", cur1, false, oldKey);
        tick(e, "tick2 new track", cur2, true, newKey);
    }

    private void counterInputCase(EmulatorHelper e, long elapsed, long total)
        throws Exception {
        e.writeMemory(addr(RAM), new byte[(int) RAM_SIZE]);

        byte[] key = {0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x17, 0x28};
        e.writeMemory(addr(REC + 0xc), key);
        w32(e, 0x9fc15418L, 0x4000);
        w32(e, 0x9fc1541cL, total);
        w32(e, 0x9fc15420L, elapsed);
        w32(e, 0x9fc15424L, elapsed);

        tick(e, "counter inputs", elapsed, false, key);

        long elapsedAfter = r32(e, 0x9fc15420L);
        long totalAfter = r32(e, 0x9fc1541cL);
        byte[] keyAfter = e.readMemory(addr(REC + 0xc), 8);
        boolean countAtHalf = totalAfter != 0 && elapsedAfter >= (totalAfter + 1) / 2;

        require(elapsedAfter == elapsed,
            String.format("elapsed cell changed: %d -> %d", elapsed, elapsedAfter));
        require(totalAfter == total,
            String.format("total cell changed: %d -> %d", total, totalAfter));
        require(Arrays.equals(keyAfter, key), "live path-buffer key changed during the tick");
        require(countAtHalf == (total != 0 && elapsed >= (total + 1) / 2),
            "half-track policy did not use the post-tick elapsed/total values");

        println(String.format(
            "COUNTER-INPUT PASS elapsed-cell=0x9fc15420 elapsed=%d "
                + "total-cell=0x9fc1541c total=%d path-buffer=0x%08x key=%s "
                + "would-count=%s threshold-evaluation=synthetic-policy",
            elapsedAfter,
            totalAfter,
            REC,
            hex(keyAfter),
            countAtHalf
        ));
    }

    @Override public void run() throws Exception {
        Memory m = currentProgram.getMemory();
        MemoryBlock b = m.createInitializedBlock("probe_ram", addr(RAM), new ByteArrayInputStream(new byte[(int) RAM_SIZE]), RAM_SIZE, monitor, false);
        b.setRead(true); b.setWrite(true); b.setExecute(true);
        EmulatorHelper e = new EmulatorHelper(currentProgram);
        try {
            e.registerCallOtherCallback("setISAMode", new BreakCallBack() { @Override public boolean pcodeCallback(PcodeOpRaw op) { return true; } });
            e.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            scenario(e, "natural end (old cur == total, then new track)", 200000, 200000, 300);
            scenario(e, "skip mid-track (old cur 50000, then new track)", 200000, 50000, 300);
            counterInputCase(e, 99_999, 200_000);
            counterInputCase(e, 100_000, 200_000);
            counterInputCase(e, 100_001, 200_000);
            println("SYNTHETIC: event init 0xbfc164b0, snapshot 0xbfc164dc (cur + new-track byte), record fetch 0xbfc16458 (writes new key at +0xc), display refresh 0x400d4e40; real: FUN_400d4edc body");
        } finally { e.dispose(); }
    }
}
