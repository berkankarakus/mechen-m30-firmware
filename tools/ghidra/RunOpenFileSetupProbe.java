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
import java.util.Arrays;
import java.util.List;

/** Run stock music.ap FUN_40094dd4 (open/setup) for real; helpers are synthetic stubs listed in SYNTH. */
public class RunOpenFileSetupProbe extends GhidraScript {
    private long db4Ret = 0;
    private static final long ENTRY = 0x40094dd4L, STOP = 0x700300L;
    private static final long RAM = 0x9fc14000L, RAM_SIZE = 0x8000L, STACK = RAM + RAM_SIZE - 0x100L;
    private static final long REC = 0x9fc15584L, ACTIVE = 0x9fc15628L, MEMCPY = 0xbfc16400L;
    private static final long PLAY0 = 0xbfc165b0L, PLAY0B = 0xbfc16560L, OPEN1 = 0xbfc16458L, KERNEL = 0xbfc16bb0L;
    private static final long[] SYNTH = {0x40094c00L, 0x40094d10L, 0x40094c9cL, 0x40094d4cL, 0x40094d28L, 0x40614f30L,
        0x40614eacL, 0x40614db4L, 0x400950d4L, 0x400950bcL, 0x4009508cL, 0x400950a4L, 0x48494678L, 0x40614c00L,
        0x48ad4a2cL, 0x7801b468L, 0x7815b334L, 0x48454600L, PLAY0, PLAY0B, OPEN1, KERNEL};
    private Address addr(long x) { return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(x); }
    private long reg(EmulatorHelper e, String n) throws Exception { return e.readRegister(n).longValue() & 0xffffffffL; }
    private void require(boolean ok, String m) throws Exception { if (!ok) throw new Exception(m); }
    private void ret(EmulatorHelper e, long v) throws Exception { long ra = reg(e, "ra"); require((ra & 1L) == 1L, "bad ra"); e.writeRegister("v0", v); e.writeRegister("pc", ra & ~1L); }
    private byte[] rd(EmulatorHelper e, long a, int n) throws Exception { return e.readMemory(addr(a), n); }
    private String hex(byte[] b) { StringBuilder s = new StringBuilder(); for (byte x : b) s.append(String.format("%02x", x & 255)); return s.toString(); }

    private void runCase(EmulatorHelper e, String name, int kind, int newType, int oldType, int newSub, int oldSub,
                         int play0, long kernelRet, int pic60) throws Exception {
        e.writeMemory(addr(RAM), new byte[(int) RAM_SIZE]);
        byte[] key = {(byte) 0xa1, (byte) 0xb2, (byte) 0xc3, (byte) 0xd4, (byte) 0xe5, (byte) 0xf6, 0x07, 0x18};
        byte[] rec = new byte[0xa4];
        for (int i = 0; i < rec.length; i++) rec[i] = (byte) (0x80 + i);
        rec[0] = (byte) newType; rec[4] = (byte) newSub; rec[0x60] = (byte) pic60; rec[0x61] = 0;
        System.arraycopy(key, 0, rec, 0xc, 8);                       // key at +0xc (= +8 inside the +4 reader copy)
        e.writeMemory(addr(REC), rec);
        byte[] act = new byte[0xa4]; act[0] = (byte) oldType; act[4] = (byte) oldSub;
        e.writeMemory(addr(ACTIVE), act);
        e.writeRegister("sp", STACK); e.writeRegister("ra", STOP | 1L);
        e.writeRegister("a0", REC); e.writeRegister("a1", kind); e.writeRegister("pc", ENTRY);
        List<String> calls = new ArrayList<>(); int copies = 0; boolean done = false;
        for (int step = 0; step < 8000; step++) {
            long pc = reg(e, "pc"), base = pc & ~1L;
            if (base == STOP) { done = true; break; }
            if (base == MEMCPY) {
                long d = reg(e, "a0"), s = reg(e, "a1"), n = reg(e, "a2");
                require(reg(e, "a3") == 0, "memcpy mode");
                e.writeMemory(addr(d), rd(e, s, (int) n)); copies++;
                calls.add(String.format("memcpy(%x<-%x,%x)", d, s, n)); ret(e, 0); continue;
            }
            boolean synth = false; for (long s : SYNTH) if (base == s) synth = true;
            if (synth) {
                long v = 0;
                if (base == PLAY0) v = play0;
                if (base == KERNEL) v = kernelRet;
                if (base == 0x40094d10L) v = 0;
                if (base == 0x40614db4L) v = db4Ret;
                calls.add(String.format("%x", base)); ret(e, v); continue;
            }
            if (!e.step(monitor)) throw new Exception(String.format("%s stopped at %08x: %s", name, pc, e.getLastError()));
        }
        require(done, name + " did not return");
        int v0 = (int) (reg(e, "v0") & 255);
        byte[] a = rd(e, ACTIVE, 0xa4), r = rd(e, REC, 0xa4);
        boolean copied = copies > 0 && Arrays.equals(Arrays.copyOfRange(a, 0, 0xa4), r);
        println(String.format("CASE %-26s ret=%d active-copy=%s key@param1+0xc=%s key@9fc15634=%s type(param1)=%02x active-type=%02x",
            name, v0, copied, hex(Arrays.copyOfRange(r, 0xc, 0x14)), hex(rd(e, 0x9fc15634L, 8)), r[0] & 255, a[0] & 255));
        println("   calls=" + calls);
    }

    @Override public void run() throws Exception {
        Memory m = currentProgram.getMemory();
        MemoryBlock b = m.createInitializedBlock("probe_ram", addr(RAM), new ByteArrayInputStream(new byte[(int) RAM_SIZE]), RAM_SIZE, monitor, false);
        b.setRead(true); b.setWrite(true); b.setExecute(true);
        EmulatorHelper e = new EmulatorHelper(currentProgram);
        try {
            e.registerCallOtherCallback("setISAMode", new BreakCallBack() { @Override public boolean pcodeCallback(PcodeOpRaw op) { return true; } });
            e.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            // kind 0: resident play start (stub) decides success. types: new vs old active
            db4Ret = 1;
            runCase(e, "k0 same-type  play=ok",    0, 3, 3, 5, 5, 1, 0, 1);
            runCase(e, "k0 new-type   play=ok",    0, 3, 2, 5, 5, 1, 0, 1);
            runCase(e, "k0 same-type  play=FAIL",  0, 3, 3, 5, 5, 0, 0, 1);
            runCase(e, "k0 new-type   play=FAIL",  0, 3, 2, 5, 5, 0, 0, 1);
            // kind 1: open-next path; pic/size short at +0x60 decides; kernel op for type 0x10
            runCase(e, "k1 same-type  +60!=0",     1, 3, 3, 5, 5, 1, 0, 7);
            runCase(e, "k1 new-type   +60!=0",     1, 3, 2, 5, 5, 1, 0, 7);
            runCase(e, "k1 same-type  +60==0",     1, 3, 3, 5, 5, 1, 0, 0);
            runCase(e, "k1 type16 kernel=-1",      1, 3, 3, 0x10, 5, 1, 0xffffffffL, 7);
            runCase(e, "k1 type16 kernel=0",       1, 3, 3, 0x10, 5, 1, 0, 7);
            db4Ret = 0;
            runCase(e, "k0 new-type play=ok db4=0", 0, 3, 2, 5, 5, 1, 0, 1);
            println("SYNTHETIC helpers: " + Arrays.toString(Arrays.stream(SYNTH).mapToObj(x -> String.format("%08x", x)).toArray()) + " memcpy=real-semantics(mode0)");
        } finally { e.dispose(); }
    }
}
