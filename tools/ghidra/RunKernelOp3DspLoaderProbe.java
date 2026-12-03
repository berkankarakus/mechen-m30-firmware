// Execute kernel.drv bank-B0 operation 3 against hash-pinned DSP images.
// Filesystem, ROM validation, fill, and memory-mapped state are synthetic.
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

public class RunKernelOp3DspLoaderProbe extends GhidraScript {
    private static final long ENTRY = 0x9808L;
    private static final long RETURN_PC = 0x00700100L;
    private static final long RAM = 0x9fc10000L;
    private static final int RAM_SIZE = 0x20000;
    private static final long STACK = 0x9fc2ff00L;
    private static final long FILE_NAME = 0x9fc21000L;
    private static final long HANDLE = 0x9fc23000L;
    private static final long HEADER = 0x9fc22200L;
    private static final long GLOBAL_BASE_CELL = 0x9fc1a8acL;
    private static final long BUFFER_BASE = 0x9fc22000L;
    private static final long SLOT_TABLE = 0x9fc1aaccL;
    private static final int MAX_STEPS = 30000;
    private static final byte[] RETURN_STUB = {(byte)0xa0, (byte)0xe8};
    private static final String KERNEL_SHA256 =
        "58f9d0c62bdbdab7cfeee1c5e65bbe8b88ee962f8eecd3dd0515d1a1056d8bd6";
    private static final long[] STUBS = {
        0xbfc05124L, 0x1f089000L, 0xbfc043acL, 0xbfc04390L,
        0xbfc04418L, 0xbfc04698L, 0xbfc045f4L, 0xbfc05368L
    };

    private void require(boolean condition, String message) throws Exception {
        if (!condition) {
            throw new Exception(message);
        }
    }

    private String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

    private long reg(PcodeThread<byte[]> thread, Register register, SleighLanguage language) {
        return Utils.bytesToLong(thread.getState().getVar(register, Reason.INSPECT),
            register.getMinimumByteSize(), language.isBigEndian()) & 0xffffffffL;
    }

    private byte[] read(PcodeThread<byte[]> thread, AddressSpace space, long address, int size) {
        return thread.getState().getVar(space, address, size, true, Reason.INSPECT);
    }

    private long word(PcodeThread<byte[]> thread, AddressSpace space, long address,
            SleighLanguage language) {
        return Utils.bytesToLong(thread.getState().getVar(space, address, 4, true,
            Reason.INSPECT), 4, language.isBigEndian()) & 0xffffffffL;
    }

    private void put(PcodeEmulator emulator, AddressSpace space, long address, byte[] bytes) {
        emulator.getSharedState().setVar(space, address, bytes.length, true, bytes);
    }

    private void putWord(PcodeEmulator emulator, AddressSpace space, long address, long value) {
        put(emulator, space, address, new byte[] {
            (byte)value, (byte)(value >>> 8), (byte)(value >>> 16), (byte)(value >>> 24)
        });
    }

    private long mode(PcodeThread<byte[]> thread, Register register) {
        RegisterValue value = thread.getContext().getRegisterValue(register);
        return value.getUnsignedValueIgnoreMask().longValue() & 1L;
    }

    private String cString(PcodeThread<byte[]> thread, AddressSpace space, long address) {
        byte[] bytes = read(thread, space, address, 32);
        int length = 0;
        while (length < bytes.length && bytes[length] != 0) {
            length++;
        }

        return new String(bytes, 0, length, java.nio.charset.StandardCharsets.US_ASCII);
    }

    private boolean isStub(long target) {
        for (long stub : STUBS) {
            if (stub == target) {
                return true;
            }
        }

        return false;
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

    private int littleWord(byte[] bytes, int offset) {
        return (bytes[offset] & 0xff) | ((bytes[offset + 1] & 0xff) << 8)
            | ((bytes[offset + 2] & 0xff) << 16) | ((bytes[offset + 3] & 0xff) << 24);
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 3,
            "usage: RunKernelOp3DspLoaderProbe.java HASH_MATCHING_KERNEL.DRV DSP_FILE SLOT_0_OR_1");
        byte[] kernel = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        byte[] dsp = Files.readAllBytes(Paths.get(getScriptArgs()[1]));
        String fileName = Paths.get(getScriptArgs()[1]).getFileName().toString();
        int slot = Integer.decode(getScriptArgs()[2]);
        String expectedDspSha = switch (fileName) {
            case "adwma.dsp" -> "a18b17641a21014408f679d2c44dd06c367df56c08887fe1fd7aafa17ec109f8";
            case "adppext.dsp" -> "eb0ec8818627d6df401c1cd299c268bbba21ed19e69cf61557d2f37f2a5b4603";
            case "adppdrc.dsp" -> "41ded2070af79c2741d601ec1c68f5b4b2b7a2d2312b1a1df147f51c0e2c62e2";
            case "audiopp.dsp" -> "18aea575682ea8e1ea7fb354ced3a24a02a5893480035b642ada24a9cf7e3036";
            default -> "";
        };
        require(sha256(kernel).equals(KERNEL_SHA256),
            "unexpected kernel.drv SHA-256: " + sha256(kernel));
        require(!expectedDspSha.isEmpty() && sha256(dsp).equals(expectedDspSha),
            "unexpected or unsupported DSP image: " + fileName + " sha256=" + sha256(dsp));
        require(slot == 0 || slot == 1, "only the observed DSP slots 0 and 1 are supported");
        require(dsp.length >= 0x4c && Arrays.equals(Arrays.copyOfRange(dsp, 0, 4),
            new byte[] {'y', 'q', 'h', 'x'}), "DSP image header is not yqhx/0x4c-byte format");

        long headerWord = littleWord(dsp, 4) & 0xffffffffL;
        long expectedHeaderWord = fileName.equals("adwma.dsp") ? 0x20040100L : 0x20040201L;
        require(headerWord == expectedHeaderWord,
            String.format("unexpected %s DSP header word: %08x", fileName, headerWord));

        List<int[]> sections = new ArrayList<>();
        for (int index = 0; index < 5; index++) {
            int source = littleWord(dsp, 8 + index * 12);
            int size = littleWord(dsp, 12 + index * 12);
            int destination = littleWord(dsp, 16 + index * 12);
            require(source >= 0 && size >= 0 && source <= dsp.length - size,
                String.format("invalid DSP section %d: %08x,%08x,%08x",
                    index, source, size, destination));
            if (size != 0) {
                sections.add(new int[] {source, size, destination});
            }
        }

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
        emulator.getSharedState().setVar(space, 0x7000L, kernel.length, true, kernel);
        emulator.getSharedState().setVar(space, RAM, RAM_SIZE, true, new byte[RAM_SIZE]);
        putWord(emulator, space, GLOBAL_BASE_CELL, BUFFER_BASE);
        putWord(emulator, space, HANDLE + 4, 0x12000L);
        put(emulator, space, FILE_NAME, Arrays.copyOf(
            (fileName + "\0").getBytes(java.nio.charset.StandardCharsets.US_ASCII),
            fileName.length() + 1));
        for (long stub : STUBS) {
            put(emulator, space, stub, RETURN_STUB);
        }

        PcodeThread<byte[]> thread = emulator.newThread();
        var library = thread.getUseropLibrary();
        require(library.getUserops().containsKey("setISAMode"),
            "native MIPS setISAMode userop was not loaded");
        thread.getExecutor().execute(SleighProgramCompiler.compileProgram(language,
            "kernel-op3-dsp-loader-init", "sp = 0x" + Long.toHexString(STACK)
                + "; ra = 0x00700100; a0 = 0x" + Long.toHexString(FILE_NAME)
                + "; a1 = " + slot + "; a2 = 0; v0 = 0;", library), library);
        RegisterValue mips16 = new RegisterValue(isa, BigInteger.ONE)
            .assign(relp, new RegisterValue(relp, BigInteger.ONE));
        thread.overrideContext(mips16);
        thread.overrideCounter(space.getAddress(ENTRY));

        int filePosition = 0;
        boolean opened = false;
        boolean headerRead = false;
        boolean validated = false;
        boolean closed = false;
        boolean returned = false;
        int sectionReads = 0;
        int steps = 0;
        List<String> calls = new ArrayList<>();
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
                if (target == 0x1f089000L) {
                    require(!opened && !closed && cString(thread, space, x0).equals(fileName)
                        && x1 == 0 && x2 == 0, "unexpected DSP open arguments");
                    opened = true;
                    result = HANDLE;
                    effect = "synthetic=open";
                } else if (target == 0xbfc043acL) {
                    require(opened && !closed && x0 == HANDLE && x1 == 0 && x2 <= dsp.length,
                        "unexpected DSP seek arguments");
                    filePosition = (int)x2;
                    effect = "synthetic=seek";
                } else if (target == 0xbfc04418L) {
                    require(opened && !closed && x0 == HANDLE
                        && x2 <= dsp.length - filePosition,
                        "invalid DSP read arguments");
                    if (!headerRead) {
                        require(filePosition == 0 && x1 == HEADER && x2 == 0x4c,
                            "operation 3 did not read a 0x4c-byte header");
                        headerRead = true;
                    } else {
                        require(sectionReads < sections.size(),
                            "operation 3 read beyond the declared DSP sections");
                        int[] section = sections.get(sectionReads);
                        require(filePosition == section[0] && x1 == (section[2] & 0xffffffffL)
                            && x2 == section[1],
                            String.format("DSP section %d read differs from header", sectionReads));
                    }
                    put(emulator, space, x1, Arrays.copyOfRange(
                        dsp, filePosition, filePosition + (int)x2));
                    filePosition += (int)x2;
                    if (x1 != HEADER) {
                        sectionReads++;
                    }
                    effect = "synthetic=read";
                } else if (target == 0xbfc04698L) {
                    require(x1 == 0xbfc04140L && x2 == 4
                        && Arrays.equals(read(thread, space, x0, 4),
                            new byte[] {'y', 'q', 'h', 'x'}),
                        "DSP header signature check arguments or bytes changed");
                    validated = true;
                    effect = "synthetic=signature-check-success";
                } else if (target == 0xbfc045f4L) {
                    require(slot == 0 && validated && x1 == 0xee && x2 == 0x20,
                        "unexpected slot-zero state fill");
                    put(emulator, space, x0, new byte[(int)x2]);
                    effect = "synthetic=slot-zero-state-fill";
                } else if (target == 0xbfc04390L) {
                    require(opened && !closed && x0 == HANDLE && x1 == 0 && x2 == 0,
                        "unexpected DSP close arguments");
                    closed = true;
                    effect = "synthetic=close";
                } else {
                    require(x0 == 0 && x1 == 0 && x2 == 0,
                        "unexpected lock/unlock arguments");
                    effect = "synthetic=no-effect";
                }

                calls.add(String.format("%08x %08x,%08x,%08x %s",
                    target, x0, x1, x2, effect));
                returnFromStub(thread, emulator, v0, ra, isa, space, language, result);
                continue;
            }

            try {
                thread.stepInstruction();
            }
            catch (Exception exception) {
                throw new Exception(String.format(
                    "p-code execution failed at %08x (ISA_MODE=%d RELP=%d): %s",
                    pc, mode(thread, isa), mode(thread, relp), exception), exception);
            }
        }

        require(returned && reg(thread, v0, language) == 0,
            String.format("op3 loader did not return success: pc=%08x v0=%08x",
                thread.getCounter().getOffset(), reg(thread, v0, language)));
        require(opened && headerRead && validated && closed,
            "op3 loader missed an expected file-service boundary");
        require(sectionReads == sections.size(),
            "op3 loader did not read every nonempty DSP section");
        require(word(thread, space, SLOT_TABLE + slot * 4L, language) == 0x12000L,
            "op3 loader did not save the file offset in the selected slot");
        for (int[] section : sections) {
            require(Arrays.equals(read(thread, space, section[2], section[1]),
                Arrays.copyOfRange(dsp, section[0], section[0] + section[1])),
                String.format("DSP section copy mismatch file=%x dst=%08x len=%x",
                    section[0], section[2], section[1]));
        }

        for (String call : calls) {
            println("KERNEL OP3 DSP EDGE " + call);
        }
        println(String.format(
            "KERNEL OP3 DSP LOADER PCODE PASS kernel-sha256=%s dsp-sha256=%s file=%s "
                + "slot=%d entry=%08x steps=%d section-reads=%d header-word=%08x "
                + "filesystem-ROM-fill-effects=synthetic",
            KERNEL_SHA256, expectedDspSha, fileName, slot, ENTRY, steps,
            sectionReads, headerWord));
    }
}
