import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

/** Run music.ap FUN_40394ca0 and check where the 8-byte MUSIC.LIB key lands. Arg: "changed" or "same". */
public class RunPlayKeyProbe extends GhidraScript {
    private static final long ENTRY = 0x40394ca0L, STOP = 0x700300L;
    private static final long RAM = 0x9fc14000L, RAM_SIZE = 0x4000L;
    private static final long REC = 0x9fc15584L, COPY1 = 0x9fc15588L, ACTIVE = 0x9fc15628L;
    private static final long CHECK = 0x40394c00L, SEARCH = 0x7805b370L, MEMCPY = 0xbfc16400L;
    private static final long[] STUBS = {0xbfc16458L, 0x40394c68L, 0x7801b468L, 0x40614db4L};
    private Address addr(long x) { return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(x); }
    private long reg(EmulatorHelper e, String n) throws Exception { return e.readRegister(n).longValue() & 0xffffffffL; }
    private void require(boolean ok, String m) throws Exception { if (!ok) throw new Exception(m); }
    private void ret(EmulatorHelper e) throws Exception { long ra = reg(e, "ra"); require((ra & 1L) == 1L, "bad ra"); e.writeRegister("pc", ra & ~1L); }
    private byte[] mem(EmulatorHelper e, long a, int n) throws Exception { return e.readMemory(addr(a), n); }

    @Override public void run() throws Exception {
        boolean same = getScriptArgs().length > 0 && "same".equals(getScriptArgs()[0]);
        Memory m = currentProgram.getMemory();
        MemoryBlock b = m.createInitializedBlock("probe_ram", addr(RAM), new ByteArrayInputStream(new byte[(int) RAM_SIZE]), RAM_SIZE, monitor, false);
        b.setRead(true); b.setWrite(true); b.setExecute(true);
        EmulatorHelper e = new EmulatorHelper(currentProgram);
        try {
            e.writeMemory(addr(RAM), new byte[(int) RAM_SIZE]);
            e.writeMemory(addr(REC), new byte[] {(byte) (same ? 3 : 0)});           // old record type byte
            byte[] result = new byte[0x70];
            for (int i = 0; i < result.length; i++) result[i] = (byte) (0x40 + i);   // synthetic reader output
            byte[] key = {(byte) 0xa1, (byte) 0xb2, (byte) 0xc3, (byte) 0xd4, (byte) 0xe5, (byte) 0xf6, 0x07, 0x18};
            System.arraycopy(key, 0, result, 8, 8);                                  // key at result+8
            e.registerCallOtherCallback("setISAMode", new BreakCallBack() { @Override public boolean pcodeCallback(PcodeOpRaw op) { return true; } });
            Register isa = currentProgram.getRegister("ISA_MODE");
            e.setContextRegister(isa, BigInteger.ONE);
            e.writeRegister("sp", RAM + 0x3f00); e.writeRegister("ra", STOP | 1L); e.writeRegister("a0", 0); e.writeRegister("pc", ENTRY);
            int search = 0, copies = 0; List<String> log = new ArrayList<>(); boolean done = false;
            for (int step = 0; step < 20000; step++) {
                long pc = reg(e, "pc"), base = pc & ~1L;
                if (base == STOP) { done = true; break; }
                if (base == CHECK) { e.writeRegister("v0", 1); ret(e); continue; }
                if (base == SEARCH) {
                    search++;
                    require(reg(e, "a0") == COPY1, "search a0 != 0x9fc15588");
                    e.writeMemory(addr(reg(e, "a1")), result);                       // fills auStack_80
                    e.writeRegister("v0", 1); ret(e); continue;
                }
                if (base == MEMCPY) {
                    long d = reg(e, "a0"), s = reg(e, "a1"), n = reg(e, "a2"), mode = reg(e, "a3");
                    require(mode == 0, "memcpy mode " + mode);
                    e.writeMemory(addr(d), mem(e, s, (int) n)); copies++;
                    log.add(String.format("copy dst=%08x src=%08x n=%x", d, s, n));
                    ret(e); continue;
                }
                boolean stub = false; for (long s : STUBS) if (base == s) stub = true;
                if (stub) { e.writeRegister("v0", 0); ret(e); continue; }
                if (!e.step(monitor)) throw new Exception(String.format("stopped at %08x: %s", pc, e.getLastError()));
            }
            require(done, "did not return");
            println("CALLS " + log);
            byte[] at90 = mem(e, 0x9fc15590L, 8), at34 = mem(e, 0x9fc15634L, 8);
            boolean k1 = java.util.Arrays.equals(at90, key), k2 = java.util.Arrays.equals(at34, key);
            require(search == 1, "search hits " + search);
            require(k1, "key not at 0x9fc15590");
            println(String.format("KEY PROBE PASS case=%s search=%d copies=%d key@9fc15590=%s key@9fc15634=%s type-byte=%02x",
                same ? "same" : "changed", search, copies, k1, k2, mem(e, REC, 1)[0] & 255));
        } finally { e.dispose(); }
    }
}
