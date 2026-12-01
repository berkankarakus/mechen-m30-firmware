// Execute ker_init's real MIPS16 bootstrap with explicit no-effect ROM stubs.
// Only the known fill helper gets a synthetic byte-fill effect.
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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class RunKernelInitBootstrapProbe extends GhidraScript {
    private static final long ENTRY = 0xbfc33500L;
    private static final long RETURN_PC = 0x00700100L;
    private static final long RAM_BASE = 0x9fc00000L;
    private static final int RAM_SIZE = 0x40000;
    private static final long FILL_ROM = 0xbfc045f4L;
    private static final long SETUP_ROM = 0xbfc05710L;
    private static final long SERVICE = 0x1f0c9000L;
    private static final long FILL_START = 0x9fc08b00L;
    private static final int FILL_LENGTH = 0x100;
    private static final int MAX_STEPS = 10000;
    private static final byte[] RETURN_STUB = {(byte)0xa0, (byte)0xe8};

    private void require(boolean ok, String message) throws Exception {
        if (!ok) throw new Exception(message);
    }

    private long reg(PcodeThread<byte[]> thread, Register register,
            SleighLanguage language) {
        byte[] bytes = thread.getState().getVar(register, Reason.INSPECT);
        return Utils.bytesToLong(bytes, register.getMinimumByteSize(),
            language.isBigEndian()) & 0xffffffffL;
    }

    private long word(PcodeThread<byte[]> thread, AddressSpace space, long at,
            SleighLanguage language) {
        byte[] bytes = thread.getState().getVar(space, at, 4, true, Reason.INSPECT);
        return Utils.bytesToLong(bytes, 4, language.isBigEndian()) & 0xffffffffL;
    }

    private int u8(PcodeThread<byte[]> thread, AddressSpace space, long at) {
        return thread.getState().getVar(space, at, 1, true, Reason.INSPECT)[0] & 0xff;
    }

    private long mode(PcodeThread<byte[]> thread, Register register) {
        RegisterValue value = thread.getContext().getRegisterValue(register);
        return value.getUnsignedValueIgnoreMask().longValue() & 1L;
    }

    private void fill(PcodeEmulator emulator, AddressSpace space,
            long destination, int length, byte value) {
        byte[] bytes = new byte[length];
        Arrays.fill(bytes, value);
        emulator.getSharedState().setVar(space, destination, length, true, bytes);
    }

    private String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder out = new StringBuilder();
        for (byte value : digest) out.append(String.format("%02x", value & 0xff));
        return out.toString();
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1,
            "usage: RunKernelInitBootstrapProbe.java HASH_MATCHING_KER_INIT.BIN");
        byte[] image = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        String digest = sha256(image);
        require(digest.equals("f4c62848fb06ccbe6fba4323c4e29e46791c1abb25af648f0518eb0747492ec8"),
            "unexpected ker_init.bin SHA-256: " + digest);

        SleighLanguage language = (SleighLanguage)currentProgram.getLanguage();
        AddressSpace space = language.getDefaultSpace();
        Register isa = language.getRegister("ISA_MODE");
        Register relp = language.getRegister("RELP");
        Register ra = language.getRegister("ra");
        Register v0 = language.getRegister("v0");
        Register a0 = language.getRegister("a0");
        Register a1 = language.getRegister("a1");
        Register a2 = language.getRegister("a2");
        require(isa != null && relp != null && ra != null && v0 != null
                && a0 != null && a1 != null && a2 != null,
            "MIPS language is missing required registers");

        PcodeEmulator emulator = new PcodeEmulator(language);
        emulator.getSharedState().setVar(space, 0xbfc32000L, image.length, true, image);
        fill(emulator, space, RAM_BASE, RAM_SIZE, (byte)0xa5);
        emulator.getSharedState().setVar(space, FILL_ROM, RETURN_STUB.length, true, RETURN_STUB);
        emulator.getSharedState().setVar(space, SETUP_ROM, RETURN_STUB.length, true, RETURN_STUB);
        emulator.getSharedState().setVar(space, SERVICE, RETURN_STUB.length, true, RETURN_STUB);

        PcodeThread<byte[]> thread = emulator.newThread();
        var library = thread.getUseropLibrary();
        require(library.getUserops().containsKey("setISAMode"),
            "native MIPS setISAMode userop was not loaded");
        thread.getExecutor().execute(SleighProgramCompiler.compileProgram(language,
            "kernel-init-bootstrap",
            "sp = 0x9fc2ff00; s8 = 0; "
                + "ra = 0x00700101; a0 = 0; a1 = 0; a2 = 0; a3 = 0; v0 = 0;",
            library), library);
        for (String name : List.of("s0", "s1", "s2")) {
            Register register = language.getRegister(name);
            if (register != null)
                thread.getState().setVar(register, emulator.getArithmetic().fromConst(
                    0, register.getMinimumByteSize()));
        }
        thread.overrideContext(new RegisterValue(isa, BigInteger.ONE)
            .assign(relp, new RegisterValue(relp, BigInteger.ONE)));
        thread.overrideCounter(space.getAddress(ENTRY));

        List<String> serviceCalls = new ArrayList<>();
        boolean sawFill = false;
        boolean sawSetup = false;
        int steps = 0;
        for (; steps < MAX_STEPS; steps++) {
            long pc = thread.getCounter().getOffset() & 0xffffffffL;
            if (pc == RETURN_PC) break;
            if (pc == FILL_ROM || pc == SETUP_ROM || pc == SERVICE) {
                require(mode(thread, isa) == 1 && mode(thread, relp) == 1,
                    String.format("expected MIPS16e boundary at %08x; ISA_MODE=%d RELP=%d",
                        pc, mode(thread, isa), mode(thread, relp)));
                long returnAddress = reg(thread, ra, language);
                long x0 = reg(thread, a0, language);
                long x1 = reg(thread, a1, language);
                long x2 = reg(thread, a2, language);
                if (pc == FILL_ROM) {
                    require(!sawFill && x0 == FILL_START && x1 == 0x5a
                            && x2 == FILL_LENGTH,
                        String.format("unexpected fill call %08x,%08x,%08x", x0, x1, x2));
                    fill(emulator, space, x0, (int)x2, (byte)x1);
                    sawFill = true;
                    println(String.format("SYNTHETIC FILL dst=%08x value=%02x len=%08x ra=%08x",
                        x0, x1, x2, returnAddress));
                } else if (pc == SETUP_ROM) {
                    require(!sawSetup && x1 == 0x0f && x2 == 0,
                        String.format("unexpected setup call %08x,%08x,%08x", x0, x1, x2));
                    long record0 = word(thread, space, x0, language);
                    long record1 = word(thread, space, x0 + 4, language);
                    long record2 = word(thread, space, x0 + 8, language);
                    require(record0 == 0xbfc05f79L && record1 == 0
                            && record2 == FILL_START + 0xf8,
                        String.format("unexpected setup record %08x,%08x,%08x",
                            record0, record1, record2));
                    sawSetup = true;
                    println(String.format("SYNTHETIC SETUP target=%08x record=%08x,%08x,%08x args=%08x,%08x ra=%08x",
                        pc, record0, record1, record2, x1, x2, returnAddress));
                } else {
                    String call = String.format("%08x,%08x,%08x",
                        x0, x1, x2);
                    serviceCalls.add(call);
                    println(String.format("SYNTHETIC SERVICE args=%s ra=%08x",
                        call, returnAddress));
                }
                thread.getState().setVar(v0,
                    emulator.getArithmetic().fromConst(0, v0.getMinimumByteSize()));
                thread.stepInstruction(); // execute only the synthetic MIPS16 jrc-ra stub
                require(thread.getCounter().getOffset() == (returnAddress & ~1L)
                        && mode(thread, isa) == 1 && mode(thread, relp) == 1,
                    String.format("MIPS16 stub return mismatch pc=%08x expected=%08x mode=%d",
                        thread.getCounter().getOffset(), returnAddress, mode(thread, isa)));
                continue;
            }
            thread.stepInstruction();
        }

        require(thread.getCounter().getOffset() == RETURN_PC,
            String.format("did not return from bootstrap; pc=%08x steps=%d",
                thread.getCounter().getOffset(), steps));
        require(mode(thread, isa) == 1 && mode(thread, relp) == 1,
            "bootstrap returned in unexpected ISA mode");
        require(sawFill && sawSetup, "did not cross both ROM helper boundaries");
        require(serviceCalls.equals(List.of(
                "00000004,bfc06cd5,00000000",
                "00000003,bfc06cf1,00000000",
                "00000005,bfc06cad,00000000",
                "0000001c,bfc1977d,00000000")),
            "unexpected indirect service calls: " + serviceCalls);

        require(word(thread, space, 0x9fc1a4a0L, language) == 0x9fc1a4fcL,
            "record-list head mismatch");
        require(word(thread, space, 0x9fc1a4a8L, language) == 0x9fc1a5b0L,
            "node-list head mismatch");
        require(word(thread, space, 0x9fc1a4b0L, language) == FILL_START,
            "fill buffer pointer mismatch");
        require(word(thread, space, 0x9fc1a48cL, language) == 0
                && u8(thread, space, 0x9fc1a490L) == 0
                && u8(thread, space, 0x9fc1a491L) == 0
                && u8(thread, space, 0x9fc1a492L) == 0
                && u8(thread, space, 0x9fc1a493L) == 0
                && u8(thread, space, 0x9fc1a494L) == 0
                && u8(thread, space, 0x9fc1a495L) == 0
                && u8(thread, space, 0x9fc1a497L) == 0
                && u8(thread, space, 0x9fc1a498L) == 0
                && u8(thread, space, 0x9fc1a499L) == 0,
            "state-block byte initialization mismatch");
        require(word(thread, space, 0x9fc1a49cL, language) == 0
                && word(thread, space, 0x9fc1a4a4L, language) == 0
                && word(thread, space, 0x9fc1a4acL, language) == 0
                && word(thread, space, 0x9fc1a4b4L, language) == 0
                && word(thread, space, 0x9fc1a4b8L, language) == 0,
            "state-block word initialization mismatch");
        for (int i = 0; i < 16; i++)
            require(word(thread, space, 0x9fc1a4bcL + i * 4L, language) == 0,
                "nonzero cleared slot at " + i);
        for (int i = 0; i < 9; i++) {
            long expected = i == 8 ? 0 : 0x9fc1a5d0L + i * 0x20L;
            require(word(thread, space, 0x9fc1a5b8L + i * 0x20L, language) == expected,
                String.format("node link %d mismatch", i));
        }
        for (int i = 0; i < 14; i++) {
            long record = 0x9fc1a4fcL + i * 0x0cL;
            require(u8(thread, space, record) == 0
                    && word(thread, space, record + 4, language) == 0x9fc1a508L + i * 0x0cL,
                String.format("record %d mismatch", i));
        }
        require(u8(thread, space, 0x9fc1a5a4L) == 0
                && word(thread, space, 0x9fc1a5a8L, language) == 0,
            "record sentinel mismatch");
        require(u8(thread, space, FILL_START) == 0x5a
                && u8(thread, space, FILL_START + FILL_LENGTH - 1) == 0x5a
                && u8(thread, space, FILL_START + FILL_LENGTH) == 0xa5,
            "synthetic fill model or end canary mismatch");

        println(String.format(
            "KERNEL INIT BOOTSTRAP PCODE PASS sha256=%s steps=%d service-calls=%d state-slots=16 linked-nodes=9 records=14 fill=synthetic rom-setup=synthetic",
            digest, steps, serviceCalls.size()));
    }
}
