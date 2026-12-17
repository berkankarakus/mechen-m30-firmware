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
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Execute the real USB Audio producer and verify ring wrapping for 16/24-bit packets. */
public class RunUsoundIsoRingProbe extends GhidraScript {
    static final long SETUP = 0xbfc322e4L, STOP = 0x700300L, M10 = 0xbfc326a8L, M0F = 0xbfc326acL;
    static final long DATA = 0x9fc33c00L, STACK = 0x9fc35000L, RING = 0x9fc24000L, STAGE = 0x9fc34000L;
    static final long FLAG24 = 0x9fc33e20L, WOFF = 0x9fc33de8L, COUNT = 0x9fc33df0L, READY = 0x9fc33e13L;
    static final long PORT = 0xc0080084L;
    static final long SET_CUR = 0xbfc303c4L;
    static final long CONTROL_SETUP = 0xc0080180L;
    static final long CONTROL_OUT_FIFO = 0xc0080140L;
    static final int RINGSZ = 0x6e40;
    static final String EXPECTED_SHA256 =
        "e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc";
    static final Map<Long,String> NAMES = new LinkedHashMap<>();
    int stageFillOverride = -1;
    static {
        NAMES.put(0xbfc31114L, "event_cb FUN_bfc31114");
        NAMES.put(0xbfc311a0L, "ep_cb FUN_bfc311a0");
        NAMES.put(0xbfc30dc4L, "producer FUN_bfc30dc4");
        NAMES.put(0xbfc30d9cL, "poll FUN_bfc30d9c");
        NAMES.put(0xbfc318ccL, "fifo_read FUN_bfc318cc");
        NAMES.put(0xbfc30cacL, "copy16 FUN_bfc30cac");
        NAMES.put(0xbfc30ce8L, "copy24 FUN_bfc30ce8");
        NAMES.put(0xbfc31390L, "dma_start FUN_bfc31390");
        NAMES.put(0xbfc312e0L, "dma_cfg FUN_bfc312e0");
        NAMES.put(0xbfc314e0L, "stop FUN_bfc314e0");
        NAMES.put(M10, "module0x10 stub");
    }
    Memory mem;
    long streamPos = 0;
    List<String> traps = new ArrayList<>();
    long mod10calls = 0; long hits318f4=0, hits31908=0, hits31902=0;
    byte[] dataSegment;

    String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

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

    // run from pc until STOP; log named entries (first N per label); synth port + module stubs
    Map<String,Integer> run(EmulatorHelper e, long pc0, boolean log, List<String> order) throws Exception {
        Map<String,Integer> counts = new LinkedHashMap<>();
        e.writeRegister("sp", STACK + 0x800);
        e.writeRegister("ra", STOP | 1L);
        e.writeRegister("pc", pc0);
        for (int steps = 0; steps < 400000; steps++) {
            long pc = reg(e, "pc") & ~1L;
            if (pc == STOP) return counts;
            String nm = NAMES.get(pc);
            if (nm != null) {
                counts.merge(nm, 1, Integer::sum);
                if (order != null && !order.contains(nm))
                    order.add(String.format("%s @0x%08x ra=0x%08x a0=0x%x a1=0x%x a2=0x%x a3=0x%x", nm, pc, reg(e,"ra"),
                        reg(e,"a0"), reg(e,"a1"), reg(e,"a2"), reg(e,"a3")));
            }
            if (pc == 0xbfc318f4L) hits318f4++;
            if (pc == 0xbfc31908L) hits31908++;
            if (pc == 0xbfc3190cL) { hits31902++; // FUN_bfc318cc: just before the FIFO word-port load
                byte[] w = new byte[4];
                for (int i = 0; i < 4; i++) w[i] = (byte) (streamPos++ & 0xff);
                e.writeMemory(a(PORT), w);
            }
            if (pc == M10 || pc == M0F) {
                long a0 = reg(e,"a0"), a1 = reg(e,"a1"), a2 = reg(e,"a2"), a3 = reg(e,"a3"), ra = reg(e,"ra");
                if (order != null && pc == M10 && a0 == STAGE && a3 == 1) {
                    order.add(String.format(
                        "stage fill @0x%08x a0=0x%x a1=0x%x a2=0x%x a3=0x%x",
                        pc, a0, a1, a2, a3
                    ));
                }

                if (pc == M10) {
                    mod10calls++;
                    if (a3 == 0 && a2 <= 0x100) {
                        e.writeMemory(a(a0), e.readMemory(a(a1), (int)a2));
                        traps.add(String.format(
                            "module=0x10 a0=0x%08x a1=0x%08x a2=0x%08x a3=0x%08x [synthetic memcpy]",
                            a0, a1, a2, a3
                        ));
                    }
                    else if (a3 == 1 && a2 <= 0x1000) {
                        if (a0 == STAGE) {
                            need(a1 == 0, "stage fill byte argument changed");
                            need(a2 == 0x1000, "stage fill length changed");
                        }

                        byte[] fill = new byte[(int)a2];
                        int fillValue = (int)a1;
                        if (a0 == STAGE && stageFillOverride >= 0) {
                            fillValue = stageFillOverride;
                        }
                        Arrays.fill(fill, (byte)fillValue);
                        e.writeMemory(a(a0), fill);
                        traps.add(String.format(
                            "module=0x10 a0=0x%08x a1=0x%08x a2=0x%08x a3=0x%08x fill=0x%02x [synthetic memset]",
                            a0, a1, a2, a3, fillValue
                        ));
                    }
                    else {
                        throw new Exception(String.format(
                            "unsupported module-0x10 service call a0=%08x a1=%08x a2=%08x a3=%08x",
                            a0, a1, a2, a3
                        ));
                    }
                }
                else {
                    traps.add(String.format(
                        "module=0x0f a0=0x%08x a1=0x%08x a2=0x%08x a3=0x%08x [synthetic zero return]",
                        a0, a1, a2, a3
                    ));
                }
                e.writeRegister("v0", 0);
                e.writeRegister("pc", ra & ~1L);
                continue;
            }
            if (!e.step(monitor)) throw new Exception(String.format("stopped at 0x%08x: %s", pc, e.getLastError()));
        }
        throw new Exception("step limit");
    }

    EmulatorHelper fresh() throws Exception {
        EmulatorHelper e = new EmulatorHelper(currentProgram);
        e.registerCallOtherCallback("setISAMode", new BreakCallBack() {
            @Override public boolean pcodeCallback(PcodeOpRaw op) { return true; }
        });
        e.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
        return e;
    }

    void w8(EmulatorHelper e, long addr, int v) throws Exception { e.writeMemory(a(addr), new byte[]{(byte) v}); }

    void mode(
        String label,
        int flag,
        int pktLen,
        int pkts,
        int expectedDmaPacketIndex,
        int fillOverride,
        int sampleRateHz
    ) throws Exception {
        int[] packetLengths = new int[pkts];
        Arrays.fill(packetLengths, pktLen);
        mode(label, flag, packetLengths, expectedDmaPacketIndex, fillOverride, sampleRateHz);
    }

    void mode(
        String label,
        int flag,
        int[] packetLengths,
        int expectedDmaPacketIndex,
        int fillOverride,
        int sampleRateHz
    ) throws Exception {
        need(packetLengths.length > 0, label + ": packet schedule must not be empty");
        int pkts = packetLengths.length;
        int firstPacketLength = packetLengths[0];
        EmulatorHelper e = fresh();
        try {
            stageFillOverride = fillOverride;
            e.writeRegister("a0", DATA + 0x20);
            w8(e, FLAG24, flag);
            traps.clear();
            run(e, SETUP, false, null);
            for (String t : traps) println("ISO SETUP-TRAP " + t);

            if (sampleRateHz > 0) {
                byte[] rate = new byte[] {
                    (byte)sampleRateHz,
                    (byte)(sampleRateHz >>> 8),
                    (byte)(sampleRateHz >>> 16)
                };
                e.writeMemory(a(CONTROL_OUT_FIFO), rate);
                e.writeMemory(a(CONTROL_SETUP), new byte[] {
                    0x22, 0x01, 0x00, 0x01, 0x01, 0x00, 0x03, 0x00
                });
                e.writeRegister("a0", 0);
                e.writeRegister("a1", 0);
                e.writeRegister("a2", 0);
                e.writeRegister("a3", 0);
                e.writeRegister("s0", 0);
                e.writeRegister("s1", 0);
                e.writeRegister("s2", 0);
                e.writeRegister("s3", 0);
                e.writeRegister("s4", 0);
                e.writeRegister("s5", 0);
                e.writeRegister("s6", 0);
                e.writeRegister("s7", 0);
                run(e, SET_CUR, false, null);
                byte[] storedRate = rd(e, DATA, rate.length);
                need(Arrays.equals(storedRate, rate),
                    String.format("SET_CUR did not retain %d Hz", sampleRateHz));
                println(String.format(
                    "ISO %s SET_CUR retained=%dHz rate-bytes=%02x%02x%02x",
                    label,
                    sampleRateHz,
                    storedRate[0] & 0xff,
                    storedRate[1] & 0xff,
                    storedRate[2] & 0xff
                ));
            }

            // control: event bit clear -> no producer
            w8(e, 0xc0080191L, 0);
            Map<String,Integer> c0 = run(e, 0xbfc31114L, false, null);
            println(String.format("ISO %s control event-bit-clear: producer-entries=%d", label, c0.getOrDefault("producer FUN_bfc30dc4", 0)));

            if (flag == 1 && firstPacketLength % 4 != 0) {
                // Seed the unread tail after the control call; only the packet path can clear it.
                int readLength = (firstPacketLength >> 2) * 4;
                w8(e, STAGE + readLength, 0x3c);
                w8(e, STAGE + readLength + 1, 0x5a);
            }

            int dmaAt = -1; int wraps = 0; int bad = 0;
            boolean loggedPartialPacket = false;
            List<String> firstOrder = new ArrayList<>();
            Map<String,Integer> total = new LinkedHashMap<>();
            for (int p = 0; p < pkts; p++) {
                int pktLen = packetLengths[p];
                w8(e, 0xc0080191L, 2);          // synthetic USB event bit
                w8(e, 0xc008000bL, 2);          // synthetic FIFO-status bit polled by producer
                w8(e, 0xc008018cL, 0x40);       // synthetic bit tested by poll helper
                w8(e, 0xc0080008L, pktLen & 0xff);
                w8(e, 0xc0080009L, (pktLen >> 8) & 0xff);
                long off = rd32(e, WOFF);
                long startStream = streamPos;
                boolean inspectPacketOrder = p == 0 || (flag == 1 && pktLen % 4 != 0);
                List<String> packetOrder = inspectPacketOrder ? new ArrayList<>() : null;
                Map<String,Integer> c = run(e, 0xbfc31114L, inspectPacketOrder, packetOrder);
                if (p == 0) {
                    firstOrder.addAll(packetOrder);
                }
                for (var en : c.entrySet()) total.merge(en.getKey(), en.getValue(), Integer::sum);
                if (flag == 1 && pktLen % 4 != 0) {
                    int fillIndex = -1;
                    int fifoIndex = -1;
                    for (int index = 0; index < packetOrder.size(); index++) {
                        String call = packetOrder.get(index);
                        if (call.startsWith("stage fill @")) {
                            fillIndex = index;
                        }
                        else if (call.startsWith("fifo_read FUN_bfc318cc @")) {
                            fifoIndex = index;
                        }
                    }

                    need(fillIndex >= 0 && fifoIndex > fillIndex,
                        "stage fill must precede the FIFO read");
                }

                long newOff = rd32(e, WOFF);
                // independent expectation of the ring bytes this packet produced
                int words = (pktLen >> 2) * 4;
                byte[] in = new byte[pktLen]; // staging holds 'words' bytes, rest zero (memset synth)
                for (int i = 0; i < words; i++) in[i] = (byte) ((startStream + i) & 0xff);
                if (stageFillOverride >= 0) {
                    Arrays.fill(in, words, pktLen, (byte)stageFillOverride);
                }
                byte[] exp;
                if (flag == 1) {
                    int groups = 0; for (int r = pktLen; r > 2; r -= 3) groups++;
                    exp = new byte[groups * 4];
                    for (int g = 0; g < groups; g++) { exp[g*4] = 0; exp[g*4+1] = in[g*3]; exp[g*4+2] = in[g*3+1]; exp[g*4+3] = in[g*3+2]; }
                } else exp = Arrays.copyOf(in, pktLen);
                int adv = flag == 1 ? (int) (((long) pktLen * 4L * 0xaaaaaaabL) >>> 33) : pktLen;
                need(adv == exp.length,
                    label + ": expected packet output length does not match ring advance");
                long expectedOffset = (off + adv) % RINGSZ;
                need(newOff == expectedOffset,
                    String.format(
                        "%s: ring offset advanced to 0x%x, expected 0x%x",
                        label,
                        newOff,
                        expectedOffset
                    ));

                boolean ok = true;
                byte[] got = new byte[adv];
                for (int j = 0; j < adv; j++) got[j] = rd(e, RING + ((off + j) % RINGSZ), 1)[0];
                for (int j = 0; j < adv; j++) if (got[j] != exp[j]) ok = false;
                if (flag == 1 && pktLen % 4 != 0 && !loggedPartialPacket) {
                    println(String.format(
                        "ISO %s packet=%d final-group=%02x %02x %02x %02x source-fill=%s",
                        label,
                        p,
                        got[adv - 4] & 0xff,
                        got[adv - 3] & 0xff,
                        got[adv - 2] & 0xff,
                        got[adv - 1] & 0xff,
                        stageFillOverride < 0 ? "module-argument" : String.format("synthetic-0x%02x", stageFillOverride)
                    ));
                    loggedPartialPacket = true;
                }
                if (!ok) { bad++; if (bad == 1) { StringBuilder g = new StringBuilder(), x = new StringBuilder(); for (int j = 0; j < 16; j++) { g.append(String.format("%02x ", got[j])); x.append(String.format("%02x ", exp[j])); } println("ISO " + label + " first-mismatch pkt " + p + " got: " + g + " exp: " + x + " startStream=" + startStream + " streamPos=" + streamPos); } }
                if (newOff < off) { wraps++; println(String.format("ISO %s wrap at packet %d: write offset 0x%x -> 0x%x (advance %d)", label, p, off, newOff, adv)); }
                if (dmaAt < 0 && c.containsKey("dma_start FUN_bfc31390")) {
                    dmaAt = p;
                    println(String.format("ISO %s DMA start at packet %d: count=0x%x ready=%d  dma_ctl[0xc00c0040]=0x%x dma_addr[0xc00c0044]=0x%x dma_size[0xc00c0054]=0x%x",
                        label, p, rd32(e, COUNT), rd(e, READY, 1)[0], rd32(e, 0xc00c0040L) & 0xffff, rd32(e, 0xc00c0044L), rd32(e, 0xc00c0054L) & 0xffff));
                }
            }
            println(String.format("ISO %s e12=%d", label, rd(e, 0x9fc33e12L, 1)[0]));
            for (String s : firstOrder) println("ISO " + label + " first-packet call order: " + s);
            println("ISO " + label + " totals " + total);
            Set<Integer> packetSizes = new LinkedHashSet<>();
            for (int packetLength : packetLengths) {
                packetSizes.add(packetLength);
            }
            String packetSizeSummary = packetSizes.size() == 1
                ? Integer.toString(packetSizes.iterator().next())
                : packetSizes.toString();
            Map<Integer, Integer> advancesByPacketSize = new LinkedHashMap<>();
            for (int packetLength : packetSizes) {
                int ringAdvance = flag == 1
                    ? (int)(((long)packetLength * 4L * 0xaaaaaaabL) >>> 33)
                    : packetLength;
                advancesByPacketSize.put(packetLength, ringAdvance);
            }
            println(String.format("ISO %s result: packets=%d pktLen=%s ring-advance-by-size=%s dma-at=%d wraps=%d byte-mismatch-packets=%d mod10-calls=%d",
                label, pkts, packetSizeSummary, advancesByPacketSize, dmaAt, wraps, bad, mod10calls));
            println(String.format("ISO %s evt-write 0xc0080400=0x%02x 0xc0080191=0x%02x", label, rd(e, 0xc0080400L, 1)[0] & 0xff, rd(e, 0xc0080191L, 1)[0] & 0xff));
            need(c0.getOrDefault("producer FUN_bfc30dc4", 0) == 0,
                label + ": producer ran with the event bit clear");
            need(dmaAt == expectedDmaPacketIndex,
                label + ": unexpected zero-based DMA packet index " + dmaAt);
            need(wraps == 1, label + ": expected exactly one ring wrap, got " + wraps);
            need(bad == 0, label + ": ring data differed in " + bad + " packets");
        } finally { e.dispose(); }
    }

    @Override public void run() throws Exception {
        need(getScriptArgs().length == 1, "usage: probe USOUND.DRV");
        byte[] drv = Files.readAllBytes(Path.of(getScriptArgs()[0]));
        need(EXPECTED_SHA256.equals(sha256(drv)), "usound.drv SHA-256 mismatch");
        mem = currentProgram.getMemory();
        dataSegment = Arrays.copyOfRange(drv, 0x2900, 0x2a54);
        byte[] data = new byte[dataSegment.length + 0xd4];
        System.arraycopy(dataSegment, 0, data, 0, dataSegment.length);
        block("data_bss", DATA, data.length, data);
        block("stack", STACK, 0x1000, null);
        block("stage", STAGE, 0x1000, null);
        block("ring", RING, 0x7000, null);
        block("mmio0", 0xc0000000L, 0x3000, null);
        block("mmio2", 0xc0020000L, 0x1000, null);
        block("mmio5", 0xc0050000L, 0x1000, null);
        block("mmio8", 0xc0080000L, 0x5000, null);
        block("mmioc", 0xc00c0000L, 0x1000, null);
        mode("16bit-len192", 0, 192, 150, 73, -1, -1);
        streamPos = 0; mod10calls = 0;
        mode("16bit-len200", 0, 200, 150, 70, -1, -1);
        streamPos = 0; mod10calls = 0;
        mode("16bit-48000Hz-len192", 0, 192, 150, 73, -1, 48_000);
        streamPos = 0; mod10calls = 0;
        mode("forced-16bit-96000Hz-len384", 0, 384, 74, 36, -1, 96_000);
        streamPos = 0; mod10calls = 0;
        int[] sixteenBit44100 = new int[160];
        for (int packet = 0; packet < sixteenBit44100.length; packet++) {
            sixteenBit44100[packet] = packet % 10 == 9 ? 180 : 176;
        }
        mode("forced-16bit-44100Hz-10ms-packet-pattern", 0, sixteenBit44100, 79, -1, 44_100);
        streamPos = 0; mod10calls = 0;
        mode("forced-24bit-48000Hz-len288", 1, 288, 80, 18, -1, 48_000);
        streamPos = 0; mod10calls = 0;
        mode("24bit-96000Hz-len576", 1, 576, 50, 9, -1, 96_000);
        streamPos = 0; mod10calls = 0;
        mode("forced-24bit-len270", 1, 270, 90, 19, -1, -1);
        streamPos = 0; mod10calls = 0;
        mode("forced-24bit-len270-fill-a5", 1, 270, 90, 19, 0xa5, -1);
        streamPos = 0; mod10calls = 0;
        int[] twentyFourBit44100 = new int[80];
        for (int packet = 0; packet < twentyFourBit44100.length; packet++) {
            twentyFourBit44100[packet] = packet % 10 == 9 ? 270 : 264;
        }
        mode("forced-24bit-44100Hz-10ms-packet-pattern", 1, twentyFourBit44100, 19, -1, 44_100);
        streamPos = 0; mod10calls = 0;
        mode("forced-24bit-95frames-len570", 1, 570, 38, 9, -1, -1);
        streamPos = 0; mod10calls = 0;
        mode("forced-24bit-97frames-len582", 1, 582, 37, 9, -1, -1);
        println("ISO hits 318f4="+hits318f4+" 31908="+hits31908+" 31902="+hits31902);
        println("USOUND ISO RING PROBE PASS driver-sha256=" + EXPECTED_SHA256
            + " cases=12 real-mips16=1 fifo-mmio-kernel-services=synthetic");
    }
}
