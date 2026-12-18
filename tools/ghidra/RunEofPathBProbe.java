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

/** Stock mengine.ap resident FUN_bfc11504 (engine status poll): which branches call file_switch(0,4,0)? */
public class RunEofPathBProbe extends GhidraScript {
    private static final long ENTRY = 0xbfc11504L, STOP = 0x700300L;
    private static final long RAM = 0x9fc14000L, RAM_SIZE = 0x8000L, STACK = RAM + RAM_SIZE - 0x100L;
    private static final long RAM_GAP = 0x9fc15fecL;
    private static final int RAM_GAP_SIZE = 0x14;
    private static final long STATUS = 0xbfc11cc4L, SWITCH = 0x60191368L;
    private static final long[] STUBS = {0x601910b0L, 0x600910e8L, 0x6011114cL};
    private static final long P1 = 0x9fc15f40L, P2 = 0x9fc15f80L, P3 = 0x9fc15fc0L;
    private Address addr(long x) { return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(x); }
    private long reg(EmulatorHelper e, String n) throws Exception { return e.readRegister(n).longValue() & 0xffffffffL; }
    private void require(boolean ok, String m) throws Exception { if (!ok) throw new Exception(m); }
    private void ret(EmulatorHelper e, long v) throws Exception { long ra = reg(e, "ra"); require((ra & 1L) == 1L, "bad ra"); e.writeRegister("v0", v); e.writeRegister("pc", ra & ~1L); }
    private void w8(EmulatorHelper e, long a, int v) throws Exception { e.writeMemory(addr(a), new byte[]{(byte) v}); }
    private void w32(EmulatorHelper e, long a, long v) throws Exception { e.writeMemory(addr(a), new byte[]{(byte) v, (byte) (v >> 8), (byte) (v >> 16), (byte) (v >> 24)}); }
    private long r32(EmulatorHelper e, long a) throws Exception { byte[] b = e.readMemory(addr(a), 4); return (b[0] & 255L) | ((b[1] & 255L) << 8) | ((b[2] & 255L) << 16) | ((b[3] & 255L) << 24); }

    private void runCase(EmulatorHelper e, String name, int state, int status, long total, long last, long cur, int p3m4, int polls) throws Exception {
        e.writeMemory(addr(RAM), new byte[(int) RAM_SIZE]);
        byte[] canary = new byte[RAM_GAP_SIZE];
        for (int index = 0; index < canary.length; index++) canary[index] = (byte)(0xd0 + index);
        e.writeMemory(addr(RAM_GAP), canary);
        w32(e, 0x9fc15ecc, P1); w32(e, 0x9fc15ed0, P2); w32(e, 0x9fc15ec8, P3);
        w32(e, 0x9fc15c88 + 0x14, total); w32(e, 0x9fc15d8c, 0);
        w8(e, P1, state); w8(e, P1 + 2, 0);
        w32(e, P2, last); w8(e, P3 + 4, p3m4); w8(e, P3 + 6, 0); w8(e, P3 + 9, 0);
        List<String> calls = new ArrayList<>();
        for (int poll = 0; poll < polls; poll++) {
            e.writeRegister("sp", STACK); e.writeRegister("ra", STOP | 1L); e.writeRegister("pc", ENTRY);
            boolean done = false;
            for (int step = 0; step < 6000; step++) {
                long pc = reg(e, "pc"), base = pc & ~1L;
                if (base == STOP) { done = true; break; }
                if (base == STATUS) { long buf = reg(e, "a2"); w32(e, buf, status); w32(e, buf + 0xc, cur); ret(e, 0); continue; }
                if (base == SWITCH) { calls.add(String.format("file_switch(%d,%d,%d)@poll%d", reg(e, "a0") & 255, reg(e, "a1") & 255, reg(e, "a2") & 255, poll)); ret(e, 0); continue; }
                boolean st = false; for (long s : STUBS) if (base == s) st = true;
                if (st) { calls.add(String.format("%x@poll%d", base, poll)); ret(e, 0); continue; }
                if (!e.step(monitor)) throw new Exception(String.format("%s stopped at %08x: %s", name, pc, e.getLastError()));
            }
            require(done, name + " no return");
        }
        require(java.util.Arrays.equals(canary, e.readMemory(addr(RAM_GAP), RAM_GAP_SIZE)),
            name + " changed the candidate 20-byte RAM gap");
        if (name.equals("stopped, last==total")) {
            println("B-CANARY PASS natural-end-file-switch-path address=0x9fc15fec size=0x14 preserved=yes");
        }
        println(String.format("B-CASE %-40s calls=%s last-cur-after=%d", name, calls, r32(e, P2)));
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
            runCase(e, "stopped, last==total", 2, 0, T, T, T, 0, 1);
            runCase(e, "stopped, last<total-5000 (early stop)", 2, 0, T, T - 100000, T - 100000, 0, 1);
            runCase(e, "stopped, last=total-3000", 2, 0, T, T - 3000, T - 3000, 0, 1);
            runCase(e, "stopped, last=total-1999", 2, 0, T, T - 1999, T - 1999, 0, 1);
            runCase(e, "playing mid-track", 2, 1, T, 90000, 90000, 0, 1);
            runCase(e, "playing, stalled 13 polls", 2, 1, T, 90000, 90000, 0, 13);
            runCase(e, "playing, intro mode p3+4==3, cur>=11000", 2, 1, T, 50000, 50000, 3, 1);
            println("SYNTHETIC: status service 0xbfc11cc4 (status+cur), file_switch 0x60191368 (recorded), 0x601910b0, 0x600910e8, 0x6011114c; state RAM written by probe");
        } finally { e.dispose(); }
    }
}
