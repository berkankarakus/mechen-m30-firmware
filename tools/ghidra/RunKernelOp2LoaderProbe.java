// Execute the real M30 kernel.drv bank-B0 operation-1 loader against
// hash-pinned adhifi.al bytes. Filesystem and ROM helpers are synthetic.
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

public class RunKernelOp2LoaderProbe extends GhidraScript {
    private static final long ENTRY = 0x96a0L;
    private static final long RETURN_PC = 0x00700100L;
    private static final long RAM = 0x9fc10000L;
    private static final int RAM_SIZE = 0x20000;
    private static final long STACK = 0x9fc2ff00L;
    private static final long FILE_NAME = 0x9fc21000L;
    private static final long HANDLE = 0x9fc23000L;
    private static final long HEADER = 0x9fc22200L;
    private static final long BSS_CANARY_VALUE = 0x13579bdfL;
    private static final long GLOBAL_BASE_CELL = 0x9fc1a8acL;
    private static final long BUFFER_BASE = 0x9fc22000L;
    private static final long SLOT_TABLE = 0x9fc1aaecL;
    private static final long REGISTER_TABLE = 0x9fc1a92cL;
    private static final long FLAG_WORD = 0xc00a0070L;
    private static final int SLOT = 1;
    private static final int MAX_STEPS = 20000;
    private static final byte[] RETURN_STUB = {(byte)0xa0, (byte)0xe8}; // MIPS16 jrc ra
    private static final String KERNEL_SHA = "58f9d0c62bdbdab7cfeee1c5e65bbe8b88ee962f8eecd3dd0515d1a1056d8bd6";
    private static final long[] STUBS = {
        0xbfc05124L, 0x1f089000L, 0xbfc043acL, 0xbfc04390L,
        0xbfc04418L, 0xbfc04698L, 0xbfc045f4L, 0xbfc04634L,
        0xbfc05368L
    };

    private void require(boolean ok, String message) throws Exception {
        if (!ok) throw new Exception(message);
    }

    private String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder out = new StringBuilder();
        for (byte b : digest) out.append(String.format("%02x", b & 0xff));
        return out.toString();
    }

    private long reg(PcodeThread<byte[]> thread, Register register, SleighLanguage language) {
        return Utils.bytesToLong(thread.getState().getVar(register, Reason.INSPECT),
            register.getMinimumByteSize(), language.isBigEndian()) & 0xffffffffL;
    }

    private long word(PcodeThread<byte[]> thread, AddressSpace space, long at,
            SleighLanguage language) {
        return Utils.bytesToLong(thread.getState().getVar(space, at, 4, true, Reason.INSPECT),
            4, language.isBigEndian()) & 0xffffffffL;
    }

    private byte[] read(PcodeThread<byte[]> thread, AddressSpace space, long at, int length) {
        return thread.getState().getVar(space, at, length, true, Reason.INSPECT);
    }

    private void put(PcodeEmulator emulator, AddressSpace space, long at, byte[] bytes) {
        emulator.getSharedState().setVar(space, at, bytes.length, true, bytes);
    }

    private void putWord(PcodeEmulator emulator, AddressSpace space, long at, long value) {
        put(emulator, space, at, new byte[] {(byte)value, (byte)(value >>> 8),
            (byte)(value >>> 16), (byte)(value >>> 24)});
    }

    private long mode(PcodeThread<byte[]> thread, Register register) {
        RegisterValue value = thread.getContext().getRegisterValue(register);
        return value.getUnsignedValueIgnoreMask().longValue() & 1L;
    }

    private String cString(PcodeThread<byte[]> thread, AddressSpace space, long at) {
        byte[] data = read(thread, space, at, 32);
        int end = 0;
        while (end < data.length && data[end] != 0) end++;
        return new String(data, 0, end, java.nio.charset.StandardCharsets.US_ASCII);
    }

    private boolean isStub(long target) {
        for (long stub : STUBS) if (stub == target) return true;
        return false;
    }

    private boolean allEqual(byte[] bytes, byte expected) {
        for (byte value : bytes) if (value != expected) return false;
        return true;
    }

    private void returnFromStub(PcodeThread<byte[]> thread, PcodeEmulator emulator,
            Register v0, Register ra, Register isa, AddressSpace space,
            SleighLanguage language, long result) throws Exception {
        long returnAddress = reg(thread, ra, language);
        require((returnAddress & 1L) == 1L,
            String.format("MIPS16 helper return is not tagged: %08x", returnAddress));
        thread.getState().setVar(v0,
            emulator.getArithmetic().fromConst(result, v0.getMinimumByteSize()));
        thread.stepInstruction();
        require((thread.getCounter().getOffset() & 0xffffffffL) == (returnAddress & ~1L),
            String.format("synthetic helper return pc=%08x expected=%08x",
                thread.getCounter().getOffset(), returnAddress & ~1L));
        require(mode(thread, isa) == 1, "synthetic helper return left MIPS16 mode");
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 2 || getScriptArgs().length == 3,
            "usage: RunKernelOp2LoaderProbe.java HASH_MATCHING_KERNEL.DRV HASH_MATCHING_AL_FILE [SYNTHETIC_VALIDATOR_RESULT]");
        long validatorResult = getScriptArgs().length == 3
            ? Long.decode(getScriptArgs()[2]) : 0;
        byte[] kernel = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        byte[] al = Files.readAllBytes(Paths.get(getScriptArgs()[1]));
        String fileName = Paths.get(getScriptArgs()[1]).getFileName().toString();
        String expectedAlSha = fileName.equals("adhifi.al")
            ? "101f148c3410583e4bbf050a0cd90d2707f65c63c42c139b97be5617baffc744"
            : fileName.equals("mmm_mp.al") || fileName.equals("stub.al")
                ? "57b541ad791637e30135db6c114da98d5680b5f0907ffabf74bf57fa4977a199" : "";
        require(sha256(kernel).equals(KERNEL_SHA), "unexpected kernel.drv SHA-256: " + sha256(kernel));
        require(!expectedAlSha.isEmpty() && sha256(al).equals(expectedAlSha),
            "unexpected or unsupported AL input: " + fileName + " sha256=" + sha256(al));
        require(al.length >= 0x44, fileName + " truncated before loader header");
        long headerWord = littleWord(al, 0x40) & 0xffffffffL;
        long expectedHeaderWord = fileName.equals("adhifi.al") ? 0xbfc27bdcL : 0xbfc13865L;
        require(headerWord == expectedHeaderWord,
            String.format("unexpected %s header word: %08x", fileName, headerWord));
        byte[] expectedMagic = {'y','q','h','x'};
        require(Arrays.equals(Arrays.copyOfRange(al, 4, 8), expectedMagic),
            "hash-pinned AL header does not contain yqhx at +4");
        List<int[]> expectedSections = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            int offset = littleWord(al, 8 + i * 12);
            int length = littleWord(al, 12 + i * 12);
            int destination = littleWord(al, 16 + i * 12);
            require(offset >= 0 && length >= 0 && offset <= al.length - length,
                String.format("invalid %s section %d: %08x,%08x,%08x", fileName,
                    i, offset, length, destination));
            if (length != 0) expectedSections.add(new int[] {offset, length, destination});
        }
        long expectedBssAddress = littleWord(al, 0x3c) & 0xffffffffL;
        int expectedBssLength = littleWord(al, 0x38);
        long expectedBssStart = fileName.equals("adhifi.al") ? 0x9fc28c00L : 0x9fc13b04L;
        int expectedBssSize = fileName.equals("adhifi.al") ? 0x330 : 0x1e0;
        require(expectedBssAddress == expectedBssStart && expectedBssLength == expectedBssSize,
            String.format("unexpected %s BSS range %08x+%x", fileName,
                expectedBssAddress, expectedBssLength));
        long bssCanary = expectedBssAddress + expectedBssLength;

        SleighLanguage language = (SleighLanguage) currentProgram.getLanguage();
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
        // File offset 0x2400 maps to the resident B0 window at 0x9400.
        emulator.getSharedState().setVar(space, 0x7000L, kernel.length, true, kernel);
        byte[] seededRam = new byte[RAM_SIZE];
        int bssOffset = (int)(expectedBssAddress - RAM);
        Arrays.fill(seededRam, bssOffset, bssOffset + expectedBssLength, (byte)0xa5);
        emulator.getSharedState().setVar(space, RAM, seededRam.length, true, seededRam);
        putWord(emulator, space, bssCanary, BSS_CANARY_VALUE);
        putWord(emulator, space, GLOBAL_BASE_CELL, BUFFER_BASE);
        putWord(emulator, space, HANDLE + 4, 0x12000L);
        putWord(emulator, space, FLAG_WORD, 0xa5a55a5aL);
        putWord(emulator, space, 0x13d9dL, 0x5a5aa5a5L);
        put(emulator, space, 0x2f009400L, new byte[] {'s','t','u','b','.','a','l',0});
        put(emulator, space, FILE_NAME,
            Arrays.copyOf((fileName + "\0").getBytes(java.nio.charset.StandardCharsets.US_ASCII),
                fileName.length() + 1));
        for (long stub : STUBS) put(emulator, space, stub, RETURN_STUB);

        PcodeThread<byte[]> thread = emulator.newThread();
        var library = thread.getUseropLibrary();
        require(library.getUserops().containsKey("setISAMode"),
            "native MIPS setISAMode userop was not loaded");
        thread.getExecutor().execute(SleighProgramCompiler.compileProgram(language,
            "kernel-op2-loader-init", "sp = 0x" + Long.toHexString(STACK)
                + "; ra = 0x00700100; a0 = 0x" + Long.toHexString(FILE_NAME)
                + "; a1 = " + SLOT + "; a2 = 0; v0 = 0;", library), library);
        RegisterValue mips16 = new RegisterValue(isa, BigInteger.ONE)
            .assign(relp, new RegisterValue(relp, BigInteger.ONE));
        thread.overrideContext(mips16);
        thread.overrideCounter(space.getAddress(ENTRY));

        int filePosition = 0;
        boolean opened = false;
        boolean headerRead = false;
        boolean validated = false;
        boolean clearedBss = false;
        boolean returned = false;
        List<String> calls = new ArrayList<>();
        int sectionReads = 0;
        int steps = 0;
        for (; steps < MAX_STEPS; steps++) {
            long pc = thread.getCounter().getOffset() & 0xffffffffL;
            if (pc == RETURN_PC) {
                returned = true;
                break;
            }
            long target = pc & ~1L;
            if (isStub(target)) {
                require(mode(thread, isa) == 1 && mode(thread, relp) == 1,
                    String.format("MIPS16 helper mode mismatch at %08x", target));
                long x0 = reg(thread, a0, language);
                long x1 = reg(thread, a1, language);
                long x2 = reg(thread, a2, language);
                long result = 0;
                String effect;
                if (target == 0x1f089000L) { // filesystem open
                    require(!opened && cString(thread, space, x0).equals(fileName),
                        "loader opened unexpected path: " + cString(thread, space, x0));
                    require(x1 == 0 && x2 == 0, "unexpected open flags/extra arg");
                    opened = true;
                    result = HANDLE;
                    effect = "open:synthetic-handle";
                } else if (target == 0xbfc043acL) { // seek(handle, origin, offset)
                    require(opened && x0 == HANDLE && x1 == 0,
                        String.format("unexpected seek %08x,%08x,%08x", x0, x1, x2));
                    require(x2 <= al.length, "seek exceeds " + fileName + " length");
                    filePosition = (int)x2;
                    effect = "seek:" + Integer.toHexString(filePosition);
                } else if (target == 0xbfc04418L) { // read(handle, dst, length)
                    require(opened && x0 == HANDLE && x2 <= al.length - filePosition,
                        String.format("invalid read handle/length %08x,%08x,%08x", x0, x1, x2));
                    if (!headerRead) {
                        require(filePosition == 0 && x1 == HEADER && x2 == 0x44,
                            String.format("unexpected AL header read off=%x dst=%08x len=%x",
                                filePosition, x1, x2));
                        headerRead = true;
                    } else {
                        require(sectionReads < expectedSections.size(),
                            "loader issued more section reads than adhifi.al declares");
                        int[] section = expectedSections.get(sectionReads);
                        require(filePosition == section[0] && x2 == section[1]
                                && x1 == (section[2] & 0xffffffffL),
                            String.format("section read %d differs from AP header: off=%x dst=%08x len=%x expected=%x,%08x,%x",
                                sectionReads, filePosition, x1, x2,
                                section[0], section[2], section[1]));
                    }
                    byte[] chunk = Arrays.copyOfRange(al, filePosition, filePosition + (int)x2);
                    put(emulator, space, x1, chunk);
                    filePosition += (int)x2;
                    if (x1 != HEADER) sectionReads++;
                    effect = String.format("read:off=%x,dst=%08x,len=%x", filePosition-(int)x2,x1,x2);
                } else if (target == 0xbfc04698L && x2 == 7) { // compare filename with stub.al
                    require(x1 == 0x2f009400L, "unexpected stub.al literal pointer");
                    result = cString(thread, space, x0).equals(cString(thread, space, x1)) ? 0 : 1;
                    effect = "stub-name-compare:synthetic-strncmp-result=" + result;
                } else if (target == 0xbfc04698L) { // header signature checker
                    require(x1 == 0xbfc04140L && x2 == 4,
                        String.format("unexpected header check args %08x,%08x,%08x", x0,x1,x2));
                    require(Arrays.equals(read(thread, space, x0, 4), expectedMagic),
                        "loaded AP header does not contain yqhx");
                    validated = validatorResult == 0;
                    result = validatorResult;
                    effect = String.format("header-check:synthetic-return=%08x-rom-validator-unmodeled", result);
                } else if (target == 0xbfc045f4L) { // fill (dst,value,length)
                    require(validated && x0 == expectedBssAddress && x1 == 0
                            && x2 == expectedBssLength,
                        String.format("unexpected BSS fill args %08x,%08x,%08x", x0,x1,x2));
                    require(allEqual(read(thread, space, x0, (int)x2), (byte)0xa5),
                        "BSS range was not nonzero before the synthetic fill");
                    require(word(thread, space, bssCanary, language) == BSS_CANARY_VALUE,
                        "BSS end canary was not intact before the synthetic fill");
                    // Synthetic fill obeys the checked length; the canary only checks this harness boundary.
                    put(emulator, space, x0, new byte[(int)x2]);
                    clearedBss = true;
                    effect = String.format("bss-clear:synthetic,dst=%08x,len=%x",x0,x2);
                } else if (target == 0xbfc04634L) { // copy(dst,src,length)
                    require(validated && x2 == 8, "unexpected AP entry-argument copy size");
                    put(emulator, space, x0, read(thread, space, x1, (int)x2));
                    effect = String.format("copy:dst=%08x,src=%08x,len=%x",x0,x1,x2);
                } else {
                    // Lock, unlock, and close are synthetic no-effect returns.
                    if (target == 0xbfc04390L)
                        require(x0 == HANDLE && x1 == 0 && x2 == 0,
                            "unexpected close arguments");
                    else
                        require(x0 == 0 && x1 == 0 && x2 == 0,
                            String.format("unexpected lock/unlock args %08x,%08x,%08x",x0,x1,x2));
                    effect = "no-effect";
                }
                calls.add(String.format("%08x %08x,%08x,%08x %s",target,x0,x1,x2,effect));
                returnFromStub(thread, emulator, v0, ra, isa, space, language, result);
                continue;
            }
            try {
                thread.stepInstruction();
            } catch (Exception ex) {
                throw new Exception(String.format("p-code decode/execute failed at %08x (ISA_MODE=%d RELP=%d): %s",
                    pc, mode(thread, isa), mode(thread, relp), ex), ex);
            }
        }

        long expectedResult = validatorResult == 0 ? 0 : 0xffffffffL;
        require(returned && reg(thread, v0, language) == expectedResult,
            String.format("op2 loader returned unexpected result; pc=%08x v0=%08x steps=%d calls=%s",
                thread.getCounter().getOffset(), reg(thread, v0, language), steps, calls));
        require(opened && headerRead, "loader missed open/header boundaries");
        if (validatorResult == 0) require(validated && clearedBss,
            "successful validation missed BSS clear");
        else require(!clearedBss && sectionReads == 0,
            "failed validation modified image sections or BSS");
        require(sectionReads == (validatorResult == 0 ? expectedSections.size() : 0),
            "unexpected non-header section read count: " + sectionReads);
        for (int[] section : expectedSections) {
            if (validatorResult != 0) break;
            require(Arrays.equals(read(thread, space, section[2], section[1]),
                Arrays.copyOfRange(al, section[0], section[0]+section[1])),
                String.format("section copy mismatch src=%x dst=%08x len=%x",section[0],section[2],section[1]));
        }
        if (validatorResult == 0) {
            byte[] bss = read(thread, space, expectedBssAddress, expectedBssLength);
            require(Arrays.equals(bss, new byte[expectedBssLength]),
                "BSS bytes were not cleared by synthetic fill");
            require(word(thread, space, bssCanary, language) == BSS_CANARY_VALUE,
                "synthetic fill crossed the probe boundary canary");
            require(word(thread, space, SLOT_TABLE + SLOT*12L + 4, language) == 0x12000L,
                "op2 loader did not store the synthetic file offset in the slot table");
            require(word(thread, space, REGISTER_TABLE + SLOT*8L, language) == headerWord,
                "op2 loader did not store the +0x40 header value in its secondary table");
            require(word(thread, space, FLAG_WORD, language) == 0,
                "op2 loader did not clear the global flag word");
            int expectedStubFlag = fileName.equals("stub.al") ? 1 : 0xa5;
            int actualStubFlag = read(thread, space, 0x13d9dL, 1)[0] & 0xff;
            require(actualStubFlag == expectedStubFlag,
                String.format("stub-name comparison produced byte %02x expected %02x",
                    actualStubFlag, expectedStubFlag));
        } else {
            require(allEqual(read(thread, space, expectedBssAddress, expectedBssLength), (byte)0xa5),
                "failed validation changed the seeded BSS range");
            require(word(thread, space, FLAG_WORD, language) == 0xa5a55a5aL,
                "failed validation changed the global flag word");
            require(word(thread, space, SLOT_TABLE + SLOT*12L + 4, language) == 0,
                "failed validation changed the op2 slot offset");
            require(word(thread, space, REGISTER_TABLE + SLOT*8L, language) == 0,
                "failed validation changed the op2 secondary table entry");
            require((read(thread, space, 0x13d9dL, 1)[0] & 0xff) == 0xa5,
                "failed validation changed the special flag byte");
        }

        for (String call : calls) println("KERNEL OP2 LOADER EDGE " + call);
        println(String.format("KERNEL OP2 LOADER PCODE PASS kernel-sha256=%s al-sha256=%s file=%s "
            + "entry=%08x steps=%d section-reads=%d slot=%d header-word=%08x "
            + "validator-return=%08x filesystem-and-ROM-effects=synthetic module-entry=not-called",
            KERNEL_SHA,expectedAlSha,fileName,ENTRY,steps,sectionReads,SLOT,headerWord,validatorResult));
    }

    private int littleWord(byte[] bytes, int offset) {
        return (bytes[offset] & 0xff) | ((bytes[offset + 1] & 0xff) << 8)
            | ((bytes[offset + 2] & 0xff) << 16) | ((bytes[offset + 3] & 0xff) << 24);
    }
}
