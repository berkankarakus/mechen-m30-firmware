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
import java.util.List;
import java.util.Map;

/** Trace the USB format flag through setup, descriptors, and DMA setup. */
public class RunUsoundFormatFlagChainProbe extends GhidraScript {
    static final long STOP = 0x700300L, M10 = 0xbfc326a8L, M0F = 0xbfc326acL;
    static final long DATA = 0x9fc33c00L, STACK = 0x9fc35000L, RING = 0x9fc24000L, STAGE = 0x9fc34000L;
    static final long FLAG = 0x9fc33e20L, SRC = 0x9fc34800L;
    static final String EXPECTED_SHA256 =
        "e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc";
    static final Map<Long,String> NAMES = new LinkedHashMap<>();
    static {
        NAMES.put(0xbfc31628L, "op3 wrapper FUN_bfc31628");
        NAMES.put(0xbfc31de8L, "setter FUN_bfc31de8");
        NAMES.put(0xbfc322e4L, "setup FUN_bfc322e4");
        NAMES.put(0xbfc31f94L, "descriptor_build FUN_bfc31f94");
        NAMES.put(0xbfc303c4L, "ctrl_request FUN_bfc303c4");
        NAMES.put(0xbfc302f8L, "endpoint_cfg FUN_bfc302f8");
        NAMES.put(0xbfc3036cL, "ep_ctrl FUN_bfc3036c");
        NAMES.put(0xbfc30dc4L, "producer FUN_bfc30dc4");
        NAMES.put(0xbfc318ccL, "fifo_read FUN_bfc318cc");
        NAMES.put(0xbfc30cacL, "copy16 FUN_bfc30cac");
        NAMES.put(0xbfc30ce8L, "copy24 FUN_bfc30ce8");
        NAMES.put(0xbfc31390L, "dma_start FUN_bfc31390");
        NAMES.put(0xbfc312e0L, "dma_cfg FUN_bfc312e0");
        NAMES.put(M10, "module0x10 stub");
    }
    Memory mem;
    long streamPos = 0;
    Address a(long v) { return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(v); }
    long reg(EmulatorHelper e, String n) throws Exception { return e.readRegister(n).longValue() & 0xffffffffL; }
    void need(boolean c, String m) throws Exception { if (!c) throw new Exception(m); }
    String bytesHex(byte[] values) {
        StringBuilder result = new StringBuilder();
        for (byte value : values) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }
    void block(String n, long addr, int size, byte[] init) throws Exception {
        byte[] b = init != null ? init : new byte[size];
        var blk = mem.createInitializedBlock(n, a(addr), new ByteArrayInputStream(b), size, monitor, false);
        blk.setRead(true); blk.setWrite(true);
    }
    int rb(EmulatorHelper e, long addr) throws Exception { return e.readMemory(a(addr), 1)[0] & 0xff; }
    long r32(EmulatorHelper e, long addr) throws Exception {
        byte[] b = e.readMemory(a(addr), 4);
        return (b[0] & 0xffL) | ((b[1] & 0xffL) << 8) | ((b[2] & 0xffL) << 16) | ((b[3] & 0xffL) << 24);
    }
    void w(EmulatorHelper e, long addr, int... v) throws Exception {
        byte[] b = new byte[v.length]; for (int i = 0; i < v.length; i++) b[i] = (byte) v[i];
        e.writeMemory(a(addr), b);
    }

    List<String> path = new ArrayList<>();
    List<String> traps = new ArrayList<>();

    String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

    void exec(EmulatorHelper e, long pc0, long a0, long a1, long a2, long a3) throws Exception {
        path.clear(); traps.clear();
        e.writeRegister("sp", STACK + 0x800); e.writeRegister("ra", STOP | 1L);
        e.writeRegister("a0", a0); e.writeRegister("a1", a1); e.writeRegister("a2", a2); e.writeRegister("a3", a3);
        e.writeRegister("s0", 0); e.writeRegister("s1", 0);
        e.writeRegister("pc", pc0);
        for (int steps = 0; steps < 400000; steps++) {
            long pc = reg(e, "pc") & ~1L;
            if (pc == STOP) return;
            String nm = NAMES.get(pc);
            if (nm != null && path.size() < 40) {
                path.add(String.format("%s ra=0x%08x", nm, reg(e, "ra")));
            }
            if (pc == 0xbfc3190cL) {
                byte[] wd = new byte[4]; for (int i = 0; i < 4; i++) wd[i] = (byte) (streamPos++ & 0xff);
                e.writeMemory(a(0xc0080084L), wd);
            }
            if (pc == M10 || pc == M0F) {
                long x0 = reg(e,"a0"), x1 = reg(e,"a1"), x2 = reg(e,"a2"), x3 = reg(e,"a3"), ra = reg(e,"ra");
                String call = String.format("module=0x%02x a0=0x%08x a1=0x%08x a2=0x%08x a3=0x%08x", pc == M10 ? 0x10 : 0x0f, x0, x1, x2, x3);
                if (pc == M10) {
                    if (x3 == 0 && x2 <= 0x100) {
                        e.writeMemory(a(x0), e.readMemory(a(x1), (int)x2));
                        call += " [synthetic memcpy]";
                    }
                    else if (x3 == 1 && x2 <= 0x1000) {
                        byte[] fill = new byte[(int)x2];
                        Arrays.fill(fill, (byte)x1);
                        e.writeMemory(a(x0), fill);
                        call += " [synthetic memset]";
                    }
                    else {
                        throw new Exception("unsupported module-0x10 service call: " + call);
                    }
                }
                else {
                    call += " [synthetic zero return]";
                }
                traps.add(call);
                e.writeRegister("v0", 0); e.writeRegister("pc", ra & ~1L); continue;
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

    void report(String label, String what) {
        println("FLAG " + label + " " + what + " | path: " + String.join(" > ", path));
        for (String t : traps) println("FLAG " + label + "   trap " + t);
    }

    void chain(String label, int v, int pktLen, int maxPackets, boolean writeFlagAfterSetup) throws Exception {
        EmulatorHelper e = fresh();
        try {
            // 1. writer: op-3 entry, index 5, one synthetic source byte
            int setupFlag = writeFlagAfterSetup ? 0 : v;
            w(e, SRC, setupFlag); w(e, FLAG, 0xee);
            exec(e, 0xbfc31628L, 5, SRC, 1, 0);
            need(rb(e, FLAG) == setupFlag, "flag not written before setup");
            report(label, String.format("1 writer: op3(index=5,src=0x%x,len=1) wrote 0x%08x=0x%02x", SRC, FLAG, rb(e, FLAG)));

            // 2. setup (calls descriptor builder at its end)
            exec(e, 0xbfc322e4L, DATA + 0x20, 0, 0, 0);
            long d = 0x9fc33c48L;
            int expectedSubframe = setupFlag == 0 ? 2 : 3;
            int expectedResolution = setupFlag == 0 ? 16 : 24;
            int expectedPacket = setupFlag == 0 ? 200 : 800;
            need(rb(e, d + 0x36) == 1, label + ": unexpected audio interface count");
            need(rb(e, d + 0x58) == expectedSubframe,
                label + ": unexpected audio subframe size");
            need(rb(e, d + 0x59) == expectedResolution,
                label + ": unexpected audio bit resolution");
            int descriptorPacket = rb(e, d + 0x65) | (rb(e, d + 0x66) << 8);
            need(descriptorPacket == expectedPacket,
                label + ": unexpected descriptor maximum packet size");
            int endpointAttributes = rb(e, d + 0x64);
            int classEndpointAttributes = rb(e, d + 0x6d);
            need(endpointAttributes == 0x09,
                label + ": expected adaptive isochronous OUT endpoint attributes");
            need((classEndpointAttributes & 0x80) == 0,
                label + ": descriptor unexpectedly requires max-size packets only");
            report(label, String.format(
                "2 setup+descriptor: interfaces=%d subframe=%d resolution=%d max-packet=%d endpoint-attributes=0x%02x class-endpoint-attributes=0x%02x short-packets=allowed",
                rb(e, d + 0x36), rb(e, d + 0x58), rb(e, d + 0x59), descriptorPacket,
                endpointAttributes, classEndpointAttributes
            ));

            // GET_CUR must expose the rate selected into the descriptor above.
            w(e, 0xc0080180L, 0xa2, 0x81, 0, 1, 1, 0, 3, 0);
            exec(e, 0xbfc303c4L, 0, 0, 0, 0);
            long returnedRate = rb(e, 0xc0080100L)
                | ((long)rb(e, 0xc0080101L) << 8)
                | ((long)rb(e, 0xc0080102L) << 16);
            long descriptorRate = rb(e, d + 0x5b)
                | ((long)rb(e, d + 0x5c) << 8)
                | ((long)rb(e, d + 0x5d) << 16);
            long expectedRate = setupFlag == 0 ? 48_000 : 96_000;
            need(descriptorRate == expectedRate,
                label + ": descriptor contains an unexpected sample rate " + descriptorRate);
            need(returnedRate == descriptorRate,
                label + ": GET_CUR differs from descriptor sample rate " + returnedRate);
            report(label, String.format(
                "2b GET_CUR: returned-rate=%d descriptor-rate=%d",
                returnedRate,
                descriptorRate
            ));

            if (writeFlagAfterSetup) {
                w(e, SRC, v);
                exec(e, 0xbfc31628L, 5, SRC, 1, 0);
                need(rb(e, FLAG) == v, label + ": late op-3 writer did not update format flag");
                report(label, String.format(
                    "2c late writer after setup: format-flag=0x%02x descriptor-subframe=%d descriptor-resolution=%d descriptor-max-packet=%d",
                    rb(e, FLAG), rb(e, d + 0x58), rb(e, d + 0x59),
                    rb(e, d + 0x65) | (rb(e, d + 0x66) << 8)
                ));
            }

            // 3. SET_CONFIGURATION (standard, device): type 0, bRequest 9
            w(e, 0xc0080180L, 0x00); w(e, 0xc0080181L, 0x09); w(e, 0xc0080182L, 1, 0); w(e, 0xc0080184L, 0, 0); w(e, 0xc0080186L, 0, 0);
            w(e, 0xc00801e2L, 0xee); w(e, 0xc00801e3L, 0xee);
            exec(e, 0xbfc303c4L, 0, 0, 0, 0);
            int endpointPacket = rb(e, 0xc00801e2L) | (rb(e, 0xc00801e3L) << 8);
            int expectedEndpointPacket = v == 0 ? 200 : 800;
            need(endpointPacket == expectedEndpointPacket,
                label + ": SET_CONFIGURATION wrote an unexpected packet size");
            report(label, String.format("3 SET_CONFIGURATION: ep regs 0xc00801e2=0x%02x 0xc00801e3=0x%02x (max packet 0x%x)",
                rb(e, 0xc00801e2L), rb(e, 0xc00801e3L), endpointPacket));

            if (writeFlagAfterSetup) {
                report(label, String.format(
                    "late-write coherence: descriptor-max-packet=%d endpoint-max-packet=%d coherent=%s",
                    expectedPacket,
                    endpointPacket,
                    expectedPacket == endpointPacket
                ));
            }

            // 4. SET_INTERFACE: type 1, bRequest 0x0b, wValue 1, wIndex 1
            w(e, 0x9fc33de8L, 0x11, 0x11, 0, 0); w(e, 0x9fc33e13L, 1);
            w(e, 0xc0080180L, 0x01); w(e, 0xc0080181L, 0x0b); w(e, 0xc0080182L, 1, 0); w(e, 0xc0080184L, 1, 0); w(e, 0xc0080186L, 0, 0);
            exec(e, 0xbfc303c4L, 0, 0, 0, 0);
            need(r32(e, 0x9fc33de8L) == 0, label + ": SET_INTERFACE did not clear ring offset");
            need(r32(e, 0x9fc33df0L) == 0, label + ": SET_INTERFACE did not clear ring count");
            need(rb(e, 0x9fc33e13L) == 0, label + ": SET_INTERFACE did not clear ready flag");
            report(label, String.format("4 SET_INTERFACE(alt=1): ring offset=0x%x count=0x%x ready=%d (reset expected)",
                r32(e, 0x9fc33de8L), r32(e, 0x9fc33df0L), rb(e, 0x9fc33e13L)));

            // 5. packets through producer until DMA start
            boolean test24BitPacketTail = v == 1
                && (pktLen == 264 || pktLen == 270 || pktLen == 576);
            int dmaAt = -1; boolean sawCopy16 = false, sawCopy24 = false;
            for (int p = 0; p < maxPackets && dmaAt < 0; p++) {
                w(e, 0xc0080191L, 2); w(e, 0xc008000bL, 2); w(e, 0xc008018cL, 0x40);
                w(e, 0xc0080008L, pktLen & 0xff, (pktLen >> 8) & 0xff);
                long fifoPositionBeforePacket = streamPos;
                if (p == 0 && test24BitPacketTail) {
                    int sampleInputOffset = pktLen - 3;
                    int sampleOutputOffset = pktLen * 4 / 3 - 4;
                    w(e, STAGE + 0x800, 0xa5);
                    w(e, STAGE + sampleInputOffset, 0xaa, 0xbb, 0xcc);
                    w(e, RING + sampleOutputOffset, 0xde, 0xad, 0xbe, 0xef);
                }
                exec(e, 0xbfc31114L, 0, 0, 0, 0);
                if (p == 0 && test24BitPacketTail) {
                    long fifoBytesRead = streamPos - fifoPositionBeforePacket;
                    int expectedFifoBytes = pktLen / 4 * 4;
                    int finalSampleInputOffset = pktLen - 3;
                    int finalSampleOutputOffset = pktLen * 4 / 3 - 4;
                    byte[] finalInputBytes = e.readMemory(
                        a(STAGE + finalSampleInputOffset),
                        pktLen - finalSampleInputOffset
                    );
                    byte[] finalExpandedSample = e.readMemory(
                        a(RING + finalSampleOutputOffset),
                        4
                    );
                    boolean stageWasCleared = traps.stream().anyMatch(trap ->
                        trap.contains("module=0x10 a0=0x9fc34000 a1=0x00000000 "
                            + "a2=0x00001000 a3=0x00000001 [synthetic memset]"));

                    need(fifoBytesRead == expectedFifoBytes,
                        label + ": expected " + expectedFifoBytes
                            + " synthetic FIFO bytes, got " + fifoBytesRead);
                    need(stageWasCleared,
                        label + ": producer did not clear the staging buffer before FIFO input");
                    need(rb(e, STAGE + 0x800) == 0,
                        label + ": staging-buffer clear did not overwrite its canary");
                    if (pktLen == 264 || pktLen == 576) {
                        int expectedByte0 = pktLen == 264 ? 5 : 0x3d;
                        int expectedByte1 = pktLen == 264 ? 6 : 0x3e;
                        int expectedByte2 = pktLen == 264 ? 7 : 0x3f;
                        need(finalInputBytes.length == 3
                                && (finalInputBytes[0] & 0xff) == expectedByte0
                                && (finalInputBytes[1] & 0xff) == expectedByte1
                                && (finalInputBytes[2] & 0xff) == expectedByte2,
                            label + ": aligned packet's last source sample was not fully read");
                        need((finalExpandedSample[0] & 0xff) == 0
                                && (finalExpandedSample[1] & 0xff) == expectedByte0
                                && (finalExpandedSample[2] & 0xff) == expectedByte1
                                && (finalExpandedSample[3] & 0xff) == expectedByte2,
                            label + ": aligned packet's expanded final sample changed");
                    }
                    else {
                        need(finalInputBytes.length == 3
                                && (finalInputBytes[0] & 0xff) == 11
                                && (finalInputBytes[1] & 0xff) == 0
                                && (finalInputBytes[2] & 0xff) == 0,
                            label + ": unread packet tail was not zeroed before FIFO conversion");
                        need((finalExpandedSample[0] & 0xff) == 0
                                && (finalExpandedSample[1] & 0xff) == 11
                                && (finalExpandedSample[2] & 0xff) == 0
                                && (finalExpandedSample[3] & 0xff) == 0,
                            label + ": expanded final sample did not contain two cleared bytes");
                    }
                    report(label, String.format(
                        "5b packet-tail: requested=%d fifo-bytes=%d source-tail=%s expanded-tail=%02x%02x%02x%02x stage-clear=synthetic",
                        pktLen,
                        fifoBytesRead,
                        bytesHex(finalInputBytes),
                        finalExpandedSample[0] & 0xff,
                        finalExpandedSample[1] & 0xff,
                        finalExpandedSample[2] & 0xff,
                        finalExpandedSample[3] & 0xff
                    ));
                }
                for (String s : path) { if (s.startsWith("copy16")) sawCopy16 = true; if (s.startsWith("copy24")) sawCopy24 = true; if (s.startsWith("dma_start")) dmaAt = p; }
                if (p == 0) report(label, "5 first packet via event callback FUN_bfc31114");
            }
            long control = r32(e, 0xc00c0040L) & 0xffff;
            long address = r32(e, 0xc00c0044L);
            long size = r32(e, 0xc00c0054L) & 0xffff;
            boolean expected16 = v == 0;
            long expectedControl = v == 0 ? 0x4b03 : 0x8b03;
            long expectedSize = v == 0 ? 0x3720 : 0x1b90;
            long convertedBytesPerPacket = expected16 ? pktLen : pktLen * 4L / 3L;
            int expectedPacketNumber = (int)((expectedSize + convertedBytesPerPacket - 1)
                / convertedBytesPerPacket);
            need(dmaAt + 1 == expectedPacketNumber,
                label + ": DMA started at an unexpected packet number " + (dmaAt + 1));
            need(sawCopy16 == expected16 && sawCopy24 == !expected16,
                label + ": wrong format conversion path reached DMA");
            need(control == expectedControl,
                label + ": unexpected DMA control value");
            need(address == RING,
                label + ": unexpected DMA ring address");
            need(size == expectedSize,
                label + ": unexpected DMA size");
            report(label, String.format(
                "5 DMA: packet-number=%d conversion=%s control=0x%x address=0x%x size=0x%x",
                dmaAt + 1, expected16 ? "16-bit" : "24-bit", control, address, size
            ));
        } finally { e.dispose(); }
    }

    @Override public void run() throws Exception {
        need(getScriptArgs().length == 1, "usage: probe USOUND.DRV");
        byte[] drv = Files.readAllBytes(Path.of(getScriptArgs()[0]));
        need(EXPECTED_SHA256.equals(sha256(drv)), "usound.drv SHA-256 mismatch");
        mem = currentProgram.getMemory();
        byte[] data = new byte[0x154 + 0xd4];
        System.arraycopy(drv, 0x2900, data, 0, 0x154);
        block("data_bss", DATA, data.length, data);
        block("stack", STACK, 0x1000, null);
        block("stage", STAGE, 0x1000, null);
        block("ring", RING, 0x7000, null);
        block("mmio0", 0xc0000000L, 0x3000, null);
        block("mmio2", 0xc0020000L, 0x1000, null);
        block("mmio5", 0xc0050000L, 0x1000, null);
        block("mmio8", 0xc0080000L, 0x5000, null);
        block("mmioc", 0xc00c0000L, 0x1000, null);
        chain("flag0", 0, 192, 200, false);
        streamPos = 0;
        chain("flag1", 1, 288, 200, false);
        streamPos = 0;
        chain("flag1-264", 1, 264, 200, false);
        streamPos = 0;
        chain("flag1-270", 1, 270, 200, false);
        streamPos = 0;
        chain("flag1-576", 1, 576, 200, false);
        streamPos = 0;
        chain("late-flag1", 1, 288, 200, true);
        println("USOUND FORMAT FLAG CHAIN PROBE PASS driver-sha256=" + EXPECTED_SHA256
            + " cases=6 aligned-and-unaligned-24bit-packets=probed late-flag-order=probed "
            + "memcpy-memset-kernel-returns-fifo-mmio=synthetic");
    }
}
