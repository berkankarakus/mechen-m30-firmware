import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

/** Stock music.ap resident FUN_bfc16614 (previous key) for plain items: flags cleared and 0x319 sent, index untouched? */
public class RunPrevKeyProbe extends GhidraScript {
    private static final long ENTRY = 0xbfc16718L, STOP = 0x700300L;
    private static final long RAM = 0x9fc14000L, RAM_SIZE = 0x8000L, STACK = RAM + RAM_SIZE - 0x100L;
    private static final long SNAP = 0xbfc164dcL, MSG = 0xbfc16408L;
    private static final long[] STUBS = {0x40494c8cL, 0x405151a0L, 0x40394eb4L};
    private Address addr(long x) { return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(x); }
    private long reg(EmulatorHelper e, String n) throws Exception { return e.readRegister(n).longValue() & 0xffffffffL; }
    private void require(boolean ok, String m) throws Exception { if (!ok) throw new Exception(m); }
    private void ret(EmulatorHelper e, long v) throws Exception { long ra = reg(e, "ra"); require((ra & 1L) == 1L, "bad ra"); e.writeRegister("v0", v); e.writeRegister("pc", ra & ~1L); }
    private void w8(EmulatorHelper e, long a, int v) throws Exception { e.writeMemory(addr(a), new byte[]{(byte) v}); }
    private void w32(EmulatorHelper e, long a, long v) throws Exception { e.writeMemory(addr(a), new byte[]{(byte) v, (byte) (v >> 8), (byte) (v >> 16), (byte) (v >> 24)}); }
    private long r32(EmulatorHelper e, long a) throws Exception { byte[] b = e.readMemory(addr(a), 4); return (b[0] & 255L) | ((b[1] & 255L) << 8) | ((b[2] & 255L) << 16) | ((b[3] & 255L) << 24); }
    private int r8(EmulatorHelper e, long a) throws Exception { return e.readMemory(addr(a), 1)[0] & 255; }

    private void runCase(EmulatorHelper e, String name, long flags, int mode, int type, long total, long elapsed, int idx, int count) throws Exception {
        e.writeMemory(addr(RAM), new byte[(int) RAM_SIZE]);
        w8(e, 0x9fc15719L, mode); w8(e, 0x9fc1571aL, type); w8(e, 0x9fc156ceL, 0);
        w32(e, 0x9fc1541cL, total); w32(e, 0x9fc15420L, elapsed); w32(e, 0x9fc15418L, flags);
        w32(e, 0x9fc15730L, 0); w32(e, 0x9fc15734L, total);
        w8(e, 0x9fc15738L, idx); w8(e, 0x9fc15739L, count);
        w8(e, 0x9fc15428L, 0);
        e.writeRegister("sp", STACK); e.writeRegister("ra", STOP | 1L); e.writeRegister("pc", ENTRY);
        List<String> msgs = new ArrayList<>(); List<String> calls = new ArrayList<>(); boolean done = false;
        for (int step = 0; step < 6000; step++) {
            long pc = reg(e, "pc"), base = pc & ~1L;
            if (base == STOP) { done = true; break; }
            if (base == SNAP) { w32(e, reg(e, "a0"), elapsed); ret(e, 0); continue; }
            if (base == MSG) { msgs.add(String.format("0x%x", reg(e, "a2"))); ret(e, 0); continue; }
            boolean st = false; for (long s : STUBS) if (base == s) st = true;
            if (st) { calls.add(String.format("%x(a0=%x)", base, reg(e, "a0"))); ret(e, 0); continue; }
            if (!e.step(monitor)) throw new Exception(String.format("%s stopped at %08x: %s", name, pc, e.getLastError()));
        }
        require(done, name + " no return");
        println(String.format("PREV-KEY %-30s msgs=%s calls=%s idx-after=%d flags=0x%x", name, msgs, calls, r8(e, 0x9fc15738L), r32(e, 0x9fc15418L)));
    }

    @Override public void run() throws Exception {
        Memory m = currentProgram.getMemory();
        MemoryBlock b = m.createInitializedBlock("probe_ram", addr(RAM), new ByteArrayInputStream(new byte[(int) RAM_SIZE]), RAM_SIZE, monitor, false);
        b.setRead(true); b.setWrite(true); b.setExecute(true);
        EmulatorHelper e = new EmulatorHelper(currentProgram);
        try {
            e.registerCallOtherCallback("setISAMode", new BreakCallBack() { @Override public boolean pcodeCallback(PcodeOpRaw op) { return true; } });
            e.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            long T = 200000;
            runCase(e, "plain mode0 idx0 count1", 0x2000L, 0, 3, T, T / 2, 0, 1);
            runCase(e, "sub-item mode0 idx0 count1", 0x6000L, 0, 3, T, T / 2, 0, 1);
            runCase(e, "plain mode1 idx0 count1", 0x2000L, 1, 3, T, T / 2, 0, 1);
            runCase(e, "sub-item mode1 idx0 count1", 0x6000L, 1, 3, T, T / 2, 0, 1);
            runCase(e, "plain mode2 idx0 count1", 0x2000L, 2, 3, T, T / 2, 0, 1);
            runCase(e, "sub-item mode2 idx0 count1", 0x6000L, 2, 3, T, T / 2, 0, 1);
            runCase(e, "plain mode0 idx0 count0", 0x2000L, 0, 3, T, T / 2, 0, 0);
            runCase(e, "sub-item mode0 idx0 count0", 0x6000L, 0, 3, T, T / 2, 0, 0);
            runCase(e, "plain mode0 idx2 count5", 0x2000L, 0, 3, T, T / 2, 2, 5);
            runCase(e, "sub-item mode0 idx2 count5", 0x6000L, 0, 3, T, T / 2, 2, 5);
            runCase(e, "plain mode0 elapsed 100ms", 0x2000L, 0, 3, T, 100, 2, 5);
            runCase(e, "sub-item mode0 elapsed 100ms", 0x6000L, 0, 3, T, 100, 2, 5);
            println("SYNTHETIC: msg send 0xbfc16408, 0x40494c8c, 0x405151a0, 0x40394eb4; state RAM filled by probe (plain = flag 0x2000, sub-item = flag 0x6000)");
        } finally { e.dispose(); }
    }
}
