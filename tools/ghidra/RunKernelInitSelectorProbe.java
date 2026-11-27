// Execute the real ker_init selector builder with synthetic ROM table bytes.
// This proves the caller's dataflow under fixtures, not the missing ROM tables.
import ghidra.app.plugin.processors.sleigh.SleighLanguage;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emu.PcodeEmulator;
import ghidra.pcode.emu.PcodeThread;
import ghidra.pcode.exec.PcodeExecutorStatePiece.Reason;
import ghidra.pcode.exec.SleighProgramCompiler;
import ghidra.pcode.utils.Utils;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;

public class RunKernelInitSelectorProbe extends GhidraScript {
    private static final long ENTRY = 0xbfc334b0L;
    private static final long FIXED_ROM = 0xbfc05bc8L;
    private static final long STATE = 0x9fc1a490L;
    private static final long TABLE = 0x9fc1a4bcL;
    private static final long ROM_BOUNDARY = 0xbfc06180L;
    private static final long RETURN_PC = 0x00700100L;
    private static final int MAX_STEPS = 500;

    private void require(boolean ok, String message) throws Exception {
        if (!ok) throw new Exception(message);
    }

    private long reg(PcodeThread<byte[]> t, Register r, SleighLanguage lang) {
        return Utils.bytesToLong(t.getState().getVar(r, Reason.INSPECT),
            r.getMinimumByteSize(), lang.isBigEndian()) & 0xffffffffL;
    }

    private int u8(PcodeThread<byte[]> t, AddressSpace s, long at) {
        return t.getState().getVar(s, at, 1, true, Reason.INSPECT)[0] & 0xff;
    }

    private long mode(PcodeThread<byte[]> t, Register r) {
        return t.getContext().getRegisterValue(r).getUnsignedValueIgnoreMask().longValue() & 1L;
    }

    private long word(PcodeThread<byte[]> t, AddressSpace s, long at,
            SleighLanguage lang) {
        byte[] b = t.getState().getVar(s, at, 4, true, Reason.INSPECT);
        return Utils.bytesToLong(b, 4, lang.isBigEndian()) & 0xffffffffL;
    }

    private void putByte(PcodeEmulator e, AddressSpace s, long at, int value) {
        e.getSharedState().setVar(s, at, 1, true, new byte[] {(byte)value});
    }

    private void putWord(PcodeEmulator e, AddressSpace s, long at, long value) {
        e.getSharedState().setVar(s, at, 4, true, new byte[] {
            (byte)value, (byte)(value >>> 8), (byte)(value >>> 16), (byte)(value >>> 24)
        });
    }

    private String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder out = new StringBuilder();
        for (byte b : digest) out.append(String.format("%02x", b & 0xff));
        return out.toString();
    }

    private void runProfile(byte[] image, String label, int inputIndex,
            int firstValue, int secondValue, int mappedValue, int expectedSelector,
            long expectedWord, boolean guard) throws Exception {
        SleighLanguage lang = (SleighLanguage)currentProgram.getLanguage();
        AddressSpace space = lang.getDefaultSpace();
        Register isa = lang.getRegister("ISA_MODE");
        Register relp = lang.getRegister("RELP");
        Register ra = lang.getRegister("ra");
        require(isa != null && relp != null && ra != null,
            "MIPS language lacks ISA_MODE/RELP/ra");

        PcodeEmulator emu = new PcodeEmulator(lang);
        emu.getSharedState().setVar(space, 0xbfc32000L, image.length, true, image);
        emu.getSharedState().setVar(space, 0x9fc1a000L, 0x1000, true,
            new byte[0x1000]);
        putByte(emu, space, FIXED_ROM + inputIndex, firstValue);
        putByte(emu, space, FIXED_ROM + mappedValue, secondValue);
        putByte(emu, space, STATE, inputIndex);
        putByte(emu, space, STATE + 1, guard ? 1 : 0);
        putByte(emu, space, STATE + 8 + firstValue, mappedValue);
        putByte(emu, space, STATE + 4, 0xa5);
        putByte(emu, space, STATE + 5, 0x5a);
        putWord(emu, space, STATE + 0x0c, 0x13579bdfL);
        putWord(emu, space, STATE + 0x1c, 0x2468ace0L);
        putWord(emu, space, TABLE + ((long)expectedSelector * 4), expectedWord);

        PcodeThread<byte[]> t = emu.newThread();
        var library = t.getUseropLibrary();
        require(library.getUserops().containsKey("setISAMode"),
            "native MIPS setISAMode userop was not loaded");
        t.getExecutor().execute(SleighProgramCompiler.compileProgram(lang,
            "kernel-init-selector-setup",
            "sp = 0x9fc1aff0; ra = 0x00700101; a0 = 0; a1 = 0; "
                + "a2 = 0; a3 = 0; v0 = 0; s0 = 0; s1 = 0; s2 = 0;",
            library), library);
        t.overrideContext(new RegisterValue(isa, BigInteger.ONE)
            .assign(relp, new RegisterValue(relp, BigInteger.ONE)));
        t.overrideCounter(space.getAddress(ENTRY));

        boolean reachedRom = false;
        boolean returnedEarly = false;
        int steps = 0;
        for (; steps < MAX_STEPS; steps++) {
            long pc = t.getCounter().getOffset() & 0xffffffffL;
            if (pc == ROM_BOUNDARY) { reachedRom = true; break; }
            if (pc == RETURN_PC) { returnedEarly = true; break; }
            t.stepInstruction();
        }
        require(reachedRom || returnedEarly, label + " did not reach a checked boundary");
        int out494 = u8(t, space, STATE + 4);
        int out495 = u8(t, space, STATE + 5);
        long out49c = word(t, space, STATE + 0x0c, lang);
        long out4ac = word(t, space, STATE + 0x1c, lang);
        long finalRa = reg(t, ra, lang);
        long finalMode = mode(t, isa);
        if (guard) {
            require(returnedEarly && !reachedRom,
                label + " nonzero guard did not bypass selector/service path");
            require(out494 == 0xa5 && out495 == 0x5a
                    && out49c == 0x13579bdfL && out4ac == 0x2468ace0L,
                label + " early-return path modified protected output sentinels");
        }
        else {
            require(reachedRom && !returnedEarly,
                label + " did not reach the fixed-ROM boundary");
            require(finalMode == 0 && finalRa == 0xbfc334f3L,
                label + " reached the fixed-ROM boundary with unexpected ISA mode/RA");
            require(out494 == expectedSelector && out495 == expectedSelector,
                label + " wrote an unexpected selector byte");
            require(out49c == expectedWord && out4ac == expectedWord,
                label + " wrote an unexpected selected descriptor");
        }
        if (guard)
            require(finalMode == 1 && finalRa == 0x00700101L,
                label + " returned from the MIPS16e function with unexpected mode/RA");
        println(String.format(
            "KER INIT SELECTOR PROFILE PASS label=%s index=%d first=%d mapped=%d second=%d path=%s selector=%d descriptor=0x%08x final-isa=%d final-ra=0x%08x steps=%d rom-service-executed=0",
            label, inputIndex, firstValue, mappedValue, secondValue,
            guard ? "guard-return" : "fixed-rom-boundary", out494, out49c,
            finalMode, finalRa, steps));
    }

    @Override public void run() throws Exception {
        require(getScriptArgs().length == 1,
            "usage: RunKernelInitSelectorProbe.java HASH_MATCHING_KER_INIT.BIN");
        byte[] image = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        require(sha256(image).equals("f4c62848fb06ccbe6fba4323c4e29e46791c1abb25af648f0518eb0747492ec8"),
            "unexpected ker_init.bin SHA-256: " + sha256(image));
        require(image.length >= 0x1520, "ker_init.bin truncated before selector function");

        // Same first lookup, different second lookup: selector 19 -> 20.
        runProfile(image, "second-lookup-3", 5, 2, 3, 10, 19,
            0x13579bdfL, false);
        runProfile(image, "second-lookup-4", 5, 2, 4, 11, 20,
            0x2468ace0L, false);
        // Different first lookup changes the stride contribution: 3*8+3=27.
        runProfile(image, "first-lookup-3", 5, 3, 3, 10, 27,
            0xdeadbeefL, false);
        // Probe the byte boundary: 31*8+7=255, then 32*8+0=256 wraps to 0.
        runProfile(image, "selector-max-byte", 5, 31, 7, 31, 255,
            0x55aa55aaL, false);
        runProfile(image, "selector-byte-wrap", 5, 32, 0, 32, 0,
            0xaa55aa55L, false);
        runProfile(image, "nonzero-state-guard", 5, 2, 3, 10, 19,
            0x13579bdfL, true);
        println("KER INIT SELECTOR PCODE PASS input-and-ROM-bytes-synthetic natural-selector-unknown");
    }
}
