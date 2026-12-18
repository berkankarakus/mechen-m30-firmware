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
 * Run the real usound.drv producer (FUN_bfc30dc4 through the event callback) and the real op-4
 * consumer (FUN_bfc31654), and record which bytes the consumer asks module 0x10 to copy.
 * RAM, MMIO, FIFO and module services are synthetic.
 */
public class RunUsoundOp4DataPathProbe extends GhidraScript {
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

    void packet(EmulatorHelper e, int length) throws Exception {
        w8(e, 0xc0080191L, 2);
        w8(e, 0xc008000bL, 2);
        w8(e, 0xc008018cL, 0x40);
        w8(e, 0xc0080008L, length & 0xff);
        w8(e, 0xc0080009L, (length >> 8) & 0xff);
        run(e, EVENT_CB, 0, 0, 0);
    }

    String hex(byte[] b, int n) {
        StringBuilder s = new StringBuilder();
        for (int i = 0; i < n && i < b.length; i++) s.append(String.format("%02x", b[i] & 0xff));
        return s.toString();
    }

    int firstNonZero(byte[] b) {
        for (int i = 0; i < b.length; i++) if (b[i] != 0) return i;
        return -1;
    }

    int lastNonZero(byte[] b) {
        for (int i = b.length - 1; i >= 0; i--) if (b[i] != 0) return i;
        return -1;
    }

    void consume(EmulatorHelper e, String label, long dest, int request) throws Exception {
        long lenCell = STACK + 0x100;
        w32(e, lenCell, request);
        copies.clear();
        copyRecords.clear();
        long countBefore = rd32(e, COUNT), idxBefore = rd32(e, READ_INDEX), underBefore = rd32(e, UNDERRUN);
        byte[] stageBefore = rd(e, STAGE, 0x1000);
        byte[] ringBefore = rd(e, RING, RINGSZ);
        long ret = run(e, CONSUMER, 0, dest, lenCell);
        long countAfter = rd32(e, COUNT), idxAfter = rd32(e, READ_INDEX), underAfter = rd32(e, UNDERRUN);
        println(String.format(
            "OP4 %s consumer request=0x%x return=0x%x count=0x%x->0x%x read-index=0x%x->0x%x underrun=%d->%d copies=%s",
            label, request, ret, countBefore, countAfter, idxBefore, idxAfter, underBefore, underAfter, copies));
        for (long[] c : copyRecords) {
            byte[] got = rd(e, c[0], (int) c[2]);
            int srcOff = (int) (c[1] - STAGE);
            boolean fromStage = srcOff >= 0 && srcOff < 0x1000;
            int ringOff = (int) (idxBefore);
            byte[] ringSlice = Arrays.copyOfRange(ringBefore, ringOff, Math.min(RINGSZ, ringOff + (int) c[2]));
            boolean equalsRing = Arrays.equals(Arrays.copyOf(got, ringSlice.length), ringSlice);
            byte[] stageSlice = Arrays.copyOfRange(stageBefore, srcOff, srcOff + (int) c[2]);
            println(String.format(
                "OP4 %s   copy src=staging+0x%x len=0x%x dest-first-nonzero=%d dest-last-nonzero=%d "
                    + "equals-staging-bytes=%s equals-ring-bytes-at-same-index=%s dest[0..16]=%s ring[idx..16]=%s",
                label, srcOff, c[2], firstNonZero(got), lastNonZero(got),
                Arrays.equals(got, stageSlice), equalsRing, hex(got, 16), hex(ringSlice, 16)));
        }
    }

    void scenario(String label, int packetLength, int packets, int[] requests) throws Exception {
        EmulatorHelper e = fresh();
        try {
            streamPos = 0;
            w8(e, FLAG24, 0);
            e.writeRegister("a0", DATA + 0x20);
            run(e, SETUP, DATA + 0x20, 0, 0);
            w8(e, 0xc0080191L, 0);
            for (int p = 0; p < packets; p++) packet(e, packetLength);
            println(String.format(
                "OP4 %s after %d packets of %d: write-offset=0x%x count=0x%x ready=%d staging-nonzero-range=[%d..%d] "
                    + "ring[0..16]=%s",
                label, packets, packetLength, rd32(e, WOFF), rd32(e, COUNT), rd(e, READY, 1)[0],
                firstNonZero(rd(e, STAGE, 0x1000)), lastNonZero(rd(e, STAGE, 0x1000)), hex(rd(e, RING, 16), 16)));
            long dest = 0x9fc2e000L;
            for (int r : requests) {
                consume(e, label, dest, r);
                dest += 0x200;
            }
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

        scenario("S1-consume-before-enough-data", 192, 1, new int[]{0x200});
        scenario("S2-three-packets-then-0x200", 192, 3, new int[]{0x200});
        scenario("S3-ten-packets-then-0x200-x4", 192, 10, new int[]{0x200, 0x200, 0x200, 0x200});
        scenario("S4-ten-packets-len200-then-0x200-x4", 200, 10, new int[]{0x200, 0x200, 0x200, 0x200});
        println("USOUND OP4 DATA PATH PROBE COMPLETE sha256=" + actual
            + " real-mips16=producer+consumer ram-mmio-fifo-module-services=synthetic");
    }
}
