import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

/**
 * Run the real usound.drv DMA-start function FUN_bfc31390 (which calls FUN_bfc312e0) on RAM-backed MMIO
 * seeded with arbitrary values, and log every register whose value changes, in order. A write that
 * leaves a register unchanged is not logged.
 */
public class RunUsoundDmaStartProbe extends GhidraScript {
    static final long SETUP = 0xbfc322e4L, STOP = 0x700300L, M10 = 0xbfc326a8L, M0F = 0xbfc326acL;
    static final long EVENT_CB = 0xbfc31114L, CONSUMER = 0xbfc31654L;
    static final long DATA = 0x9fc33c00L, STACK = 0x9fc35000L, RING = 0x9fc24000L, STAGE = 0x9fc34000L;
    static final long FLAG24 = 0x9fc33e20L, WOFF = 0x9fc33de8L, COUNT = 0x9fc33df0L;
    static final long READ_INDEX = 0x9fc33decL, UNDERRUN = 0x9fc33df4L, READY = 0x9fc33e13L;
    static final long PORT = 0xc0080084L;
    static final int RINGSZ = 0x6e40;
    static final String EXPECTED_SHA256 =
        "e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc";

    Memory mem;
    long streamPos = 0;
    List<String> copies = new ArrayList<>();
    List<long[]> copyRecords = new ArrayList<>();

    Address a(long v) { return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(v); }
    long reg(EmulatorHelper e, String n) throws Exception { return e.readRegister(n).longValue() & 0xffffffffL; }
    void need(boolean c, String m) throws Exception { if (!c) throw new Exception(m); }
    void block(String n, long addr, int size, byte[] init) throws Exception {
        byte[] b = init != null ? init : new byte[size];
        var blk = mem.createInitializedBlock(n, a(addr), new ByteArrayInputStream(b), size, monitor, false);
        blk.setRead(true); blk.setWrite(true);
    }
    byte[] rd(EmulatorHelper e, long addr, int n) throws Exception { return e.readMemory(a(addr), n); }
    long rd32(EmulatorHelper e, long addr) throws Exception {
        byte[] b = rd(e, addr, 4);
        return (b[0] & 0xffL) | ((b[1] & 0xffL) << 8) | ((b[2] & 0xffL) << 16) | ((b[3] & 0xffL) << 24);
    }
    void w32(EmulatorHelper e, long addr, long v) throws Exception {
        e.writeMemory(a(addr), new byte[]{(byte) v, (byte) (v >>> 8), (byte) (v >>> 16), (byte) (v >>> 24)});
    }
    void w8(EmulatorHelper e, long addr, int v) throws Exception { e.writeMemory(a(addr), new byte[]{(byte) v}); }

    EmulatorHelper fresh() throws Exception {
        EmulatorHelper e = new EmulatorHelper(currentProgram);
        e.registerCallOtherCallback("setISAMode", new BreakCallBack() {
            @Override public boolean pcodeCallback(PcodeOpRaw op) { return true; }
        });
        e.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
        return e;
    }

    long run(EmulatorHelper e, long pc0, long a0, long a1, long a2) throws Exception {
        e.writeRegister("sp", STACK + 0x800);
        e.writeRegister("ra", STOP | 1L);
        e.writeRegister("a0", a0);
        e.writeRegister("a1", a1);
        e.writeRegister("a2", a2);
        e.writeRegister("pc", pc0);
        for (int steps = 0; steps < 400000; steps++) {
            long pc = reg(e, "pc") & ~1L;
            if (pc == STOP) return reg(e, "v0");
            if (pc == 0xbfc3190cL) {
                byte[] w = new byte[4];
                for (int i = 0; i < 4; i++) w[i] = (byte) (streamPos++ & 0xff);
                e.writeMemory(a(PORT), w);
            }
            if (pc == M10 || pc == M0F) {
                long x0 = reg(e, "a0"), x1 = reg(e, "a1"), x2 = reg(e, "a2"), x3 = reg(e, "a3"), ra = reg(e, "ra");
                if (pc == M10 && x3 == 0) {
                    byte[] src = e.readMemory(a(x1), (int) x2);
                    e.writeMemory(a(x0), src);
                    copyRecords.add(new long[]{x0, x1, x2});
                    copies.add(String.format("memcpy dst=0x%08x src=0x%08x len=0x%x", x0, x1, x2));
                } else if (pc == M10 && x3 == 1) {
                    byte[] fill = new byte[(int) x2];
                    Arrays.fill(fill, (byte) x1);
                    e.writeMemory(a(x0), fill);
                } else if (pc == M10) {
                    throw new Exception(String.format("unsupported module-0x10 op %d", x3));
                }
                e.writeRegister("v0", 0);
                e.writeRegister("pc", ra & ~1L);
                continue;
            }
            e.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            if (!e.step(monitor)) throw new Exception(String.format("stopped at 0x%08x: %s", pc, e.getLastError()));
        }
        throw new Exception("step limit");
    }

    static final long[] REGS = {0xc0000000L, 0xc0000110L, 0xc000100cL, 0xc0001004L, 0xc0050000L, 0xc0050004L,
        0xc0050014L, 0xc0050018L, 0xc005001cL, 0xc0050024L, 0xc00c0004L, 0xc00c0008L, 0xc00c0040L,
        0xc00c0044L, 0xc00c0054L};

    long initialRegisterValue(long register) {
        if (register == 0xc000100cL) return 0x7;
        if (register == 0xc005001cL) return 0x80;
        if (register == 0xc0050024L) return 0x3f;
        if (register == 0xc00c0040L) return 0xffffffffL;

        return 0;
    }

    void dmaStart(String label, int flag) throws Exception {
        EmulatorHelper e = fresh();
        try {
            w8(e, FLAG24, flag);
            for (long r : REGS) w32(e, r, initialRegisterValue(r));
            long[] last = new long[REGS.length];
            for (int k = 0; k < REGS.length; k++) last[k] = rd32(e, REGS[k]);
            e.writeRegister("sp", STACK + 0x800);
            e.writeRegister("s1", 0);
            e.writeRegister("ra", STOP | 1L);
            e.writeRegister("pc", 0xbfc31390L);
            int writes = 0;
            boolean returned = false;
            for (int steps = 0; steps < 20000; steps++) {
                long pc = reg(e, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }
                e.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
                if (!e.step(monitor)) throw new Exception(String.format("stopped at 0x%08x: %s", pc, e.getLastError()));
                for (int k = 0; k < REGS.length; k++) {
                    long now = rd32(e, REGS[k]);
                    if (now != last[k]) {
                        writes++;
                        println(String.format("DMASTART %s write#%d pc=0x%08x reg=0x%08x 0x%08x->0x%08x",
                            label, writes, pc, REGS[k], last[k], now));
                        last[k] = now;
                    }
                }
            }
            need(returned, label + " did not reach the stop sentinel");
            println("DMASTART " + label + " done writes=" + writes);
        } finally { e.dispose(); }
    }

    @Override public void run() throws Exception {
        byte[] drv = Files.readAllBytes(Path.of(getScriptArgs()[0]));
        String actual = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(drv));
        need(EXPECTED_SHA256.equals(actual), "usound.drv SHA-256 mismatch");
        mem = currentProgram.getMemory();
        byte[] seg = Arrays.copyOfRange(drv, 0x2900, 0x2a54);
        byte[] data = new byte[seg.length + 0xd4];
        System.arraycopy(seg, 0, data, 0, seg.length);
        block("data_bss", DATA, data.length, data);
        block("stack", STACK, 0x1000, null);
        block("stage", STAGE, 0x1000, null);
        block("ring", RING, 0x7000, null);
        block("dest", 0x9fc2e000L, 0x2000, null);
        block("mmio0", 0xc0000000L, 0x3000, null);
        block("mmio2", 0xc0020000L, 0x1000, null);
        block("mmio5", 0xc0050000L, 0x1000, null);
        block("mmio8", 0xc0080000L, 0x5000, null);
        block("mmioc", 0xc00c0000L, 0x1000, null);

        dmaStart("flag16bit", 0);
        dmaStart("flag24bit", 1);
        println("USOUND DMA START PROBE COMPLETE sha256=" + actual
            + " real-mips16=FUN_bfc31390+FUN_bfc312e0 mmio=ram-backed-synthetic-seed-values write-detection=changed-values-only");
    }
}
