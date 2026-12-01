import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

/** Trace aud_dev's speaker-compensation file calls with synthetic VFS and copy services. */
public class RunAuddevSpeakerCompProbe extends GhidraScript {
    private static final long ENTRY = 0x9400L;
    private static final long STOP = 0x700300L;
    private static final long COPY_STUB = 0x10003000L;
    private static final long VFS_STUB = 0x10003100L;
    private static final long RAM = 0x10000000L;
    private static final long SOURCE = RAM + 0x1000L;
    private static final long STACK = RAM + 0x4000L;
    private static final long STATE = 0x9fc34000L;
    private static final long SPEAKER_BUFFER = 0x9fbe0000L;
    private static final long SPEAKER_TABLE_SOURCE = 0x001f0000L;
    private static final long FILE_NAME_FAR_POINTER = 0x2c149958L;
    private static final long FILE_HANDLE = 0x1234L;
    private static final String EXPECTED_SHA256 =
        "3349287198faaa90a503353673674d5628e85711db9ee16217db5a803484f09c";

    private final List<String> calls = new ArrayList<>();
    private Memory memory;
    private int copies;
    private int fileReads;
    private int ramReads;

    private Address address(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private void require(boolean condition, String message) throws Exception {
        if (!condition) {
            throw new Exception(message);
        }
    }

    private long register(EmulatorHelper emulator, String name) throws Exception {
        return emulator.readRegister(name).longValue() & 0xffffffffL;
    }

    private long littleEndianWord(byte[] bytes, int offset) {
        return (bytes[offset] & 0xffL)
            | ((bytes[offset + 1] & 0xffL) << 8)
            | ((bytes[offset + 2] & 0xffL) << 16)
            | ((bytes[offset + 3] & 0xffL) << 24);
    }

    private String hex(byte[] bytes) {
        StringBuilder output = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            output.append(String.format("%02x", value & 0xff));
        }

        return output.toString();
    }

    private byte[] littleEndian(long value) {
        return new byte[] {
            (byte)value,
            (byte)(value >>> 8),
            (byte)(value >>> 16),
            (byte)(value >>> 24)
        };
    }

    private void writeWord(EmulatorHelper emulator, long at, long value) throws Exception {
        emulator.writeMemory(address(at), littleEndian(value));
    }

    private long readWord(EmulatorHelper emulator, long at) throws Exception {
        byte[] bytes = emulator.readMemory(address(at), 4);
        return littleEndianWord(bytes, 0);
    }

    private void mapWritable(Memory target, String name, long start, int size, boolean executable)
            throws Exception {
        MemoryBlock block = target.getBlock(address(start));
        if (block == null) {
            block = target.createInitializedBlock(
                name,
                address(start),
                new ByteArrayInputStream(new byte[size]),
                size,
                monitor,
                false
            );
        }
        block.setRead(true);
        block.setWrite(true);
        if (executable) {
            block.setExecute(true);
        }
    }

    private void returnFromExternal(EmulatorHelper emulator, long value) throws Exception {
        long returnAddress = register(emulator, "ra");
        require((returnAddress & 1L) == 1L, "external call return address is not MIPS16 tagged");
        emulator.writeRegister("v0", value);
        emulator.writeRegister("pc", returnAddress & ~1L);
    }

    private void handleFileAndVmService(EmulatorHelper emulator) throws Exception {
        long a0 = register(emulator, "a0");
        long a1 = register(emulator, "a1");
        long a2 = register(emulator, "a2");
        long a3 = register(emulator, "a3");

        if (a3 == 0x0d) {
            require(a0 == FILE_NAME_FAR_POINTER && a1 == 0 && a2 == 0,
                String.format("unexpected open args=%08x/%08x/%08x", a0, a1, a2));
            calls.add(String.format("open(path_far=0x%08x,mode=0,flags=0)->0x%08x", a0, FILE_HANDLE));
            returnFromExternal(emulator, FILE_HANDLE);
            return;
        }

        if (a3 == 0x11) {
            require(a0 == FILE_HANDLE && a2 == 8,
                String.format("unexpected read args=%08x/%08x/%08x", a0, a1, a2));
            require(a1 == SPEAKER_BUFFER || a1 == SPEAKER_BUFFER + 0x10,
                String.format("unexpected speaker-compensation buffer 0x%08x", a1));
            byte[] payload = new byte[(int)a2];
            Arrays.fill(payload, (byte)(0x40 + fileReads));
            emulator.writeMemory(address(a1), payload);
            calls.add(String.format("read(handle=0x%08x,dst=0x%08x,len=%d)->%d", a0, a1, a2, a2));
            fileReads++;
            returnFromExternal(emulator, a2);
            return;
        }

        if (a3 == 0x0e) {
            require(a0 == FILE_HANDLE && a1 == 0 && a2 == 0,
                String.format("unexpected close args=%08x/%08x/%08x", a0, a1, a2));
            calls.add(String.format("close(handle=0x%08x)", a0));
            returnFromExternal(emulator, 0);
            return;
        }

        if (a3 == 0x12) {
            require(a0 == SPEAKER_BUFFER || a0 == SPEAKER_BUFFER + 0x10,
                String.format("unexpected RAM-table destination 0x%08x", a0));
            long expectedSource = SPEAKER_TABLE_SOURCE + ramReads * 8L;
            require(a1 == expectedSource && a2 == 8,
                String.format("unexpected VM read source/size 0x%08x/%d", a1, a2));
            byte[] payload = new byte[(int)a2];
            Arrays.fill(payload, (byte)(0x60 + ramReads));
            emulator.writeMemory(address(a0), payload);
            calls.add(String.format("vm-read(src=0x%08x,dst=0x%08x,len=%d)", a1, a0, a2));
            ramReads++;
            returnFromExternal(emulator, a2);
            return;
        }

        throw new Exception(String.format("unexpected VFS operation 0x%08x", a3));
    }

    private void runCase(boolean fileBacked) throws Exception {
        byte[] input = new byte[0xf0];
        input[7] = 1;
        input[8] = 1;
        input[0x93] = (byte)(fileBacked ? 0 : 1);
        input[0x94] = 2;
        input[0x95] = 0;
        for (int band = 0; band < 16; band++) {
            int offset = 0x10 + band * 8;
            input[offset] = (byte)(80 + band);
            input[offset + 1] = 1;
            input[offset + 6] = 1;
        }

        byte[] state = new byte[0x200];
        state[0] = (byte)0x80;
        state[1] = (byte)0xbb; // 48000 Hz
        memory.setBytes(address(STATE), state);
        memory.setBytes(address(SOURCE), input);
        writeWordAt(0x9fc341f4L, 16);
        writeWordAt(0x9fc341f8L, 0);
        writeWordAt(0x9fc341fcL, 8);
        memory.setBytes(address(SPEAKER_BUFFER), new byte[0x40]);

        calls.clear();
        copies = 0;
        fileReads = 0;
        ramReads = 0;
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw operation) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("s0", 0);
            emulator.writeRegister("s1", 0);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", 1);
            emulator.writeRegister("a1", SOURCE);
            emulator.writeRegister("a2", 0);
            emulator.writeRegister("a3", 0);
            emulator.writeRegister("pc", ENTRY);

            for (int step = 0; step < 100000; step++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    require(register(emulator, "v0") == 0, "speaker-compensation path failed");
                    require(fileReads == (fileBacked ? 2 : 0), "speaker file-read count mismatch");
                    require(ramReads == (fileBacked ? 0 : 2), "speaker RAM-read count mismatch");
                    require(copies == 16, "expected the subsequent 16 EQ band copies");
                    byte[] expectedBands = Arrays.copyOfRange(input, 0x10, 0x90);
                    byte[] outputBands = emulator.readMemory(address(STATE + 0x94), 0x80);
                    require(Arrays.equals(outputBands, expectedBands),
                        "speaker data changed the EQ band array with zero adjustments");
                    require(readWord(emulator, STATE + 0x134) == 0x00020001L,
                        "speaker group enabled/count fields differ from the input");
                    calls.forEach(call -> println("SPEAKER IO " + call));
                    byte[] speakerInput = emulator.readMemory(address(SPEAKER_BUFFER), 0x20);
                    println(String.format("SPEAKER OUTPUT source=%s buffers=%s "
                            + "bands_match_input=yes group_state=0x%08x",
                        fileBacked ? "spk_comp.dat" : "RAM-table",
                        hex(speakerInput),
                        readWord(emulator, STATE + 0x134)));
                    println(String.format("SPEAKER CASE source=%s reads=%d eq-copies=%d",
                        fileBacked ? "spk_comp.dat" : "RAM-table",
                        fileBacked ? fileReads : ramReads,
                        copies));
                    return;
                }

                if (pc == VFS_STUB) {
                    handleFileAndVmService(emulator);
                    continue;
                }

                if (pc == COPY_STUB) {
                    long destination = register(emulator, "a0");
                    long source = register(emulator, "a1");
                    long length = register(emulator, "a2");
                    long flag = register(emulator, "a3");
                    require(length == 8 && flag == 0, "unexpected EQ band copy arguments");
                    emulator.writeMemory(address(destination),
                        emulator.readMemory(address(source), (int)length));
                    copies++;
                    returnFromExternal(emulator, 0);
                    continue;
                }

                if (pc >= 0x9400 && pc < 0x9a00) {
                    emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
                }
                if (!emulator.step(monitor)) {
                    throw new Exception(String.format("stopped at %08x: %s", pc, emulator.getLastError()));
                }
            }

            throw new Exception("speaker-compensation path exceeded the instruction limit");
        }
        finally {
            emulator.dispose();
        }
    }

    private void writeWordAt(long at, long value) throws Exception {
        memory.setBytes(address(at), littleEndian(value));
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1,
            "usage: RunAuddevSpeakerCompProbe.java AUD_DEV.DRV");
        byte[] driver = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        String sha256 = HexFormat.of().formatHex(
            MessageDigest.getInstance("SHA-256").digest(driver));
        require(EXPECTED_SHA256.equals(sha256), "aud_dev.drv SHA-256 mismatch: " + sha256);

        memory = currentProgram.getMemory();
        byte[] mappedBank = new byte[0x600];
        memory.getBytes(address(ENTRY), mappedBank);
        require(Arrays.equals(mappedBank, Arrays.copyOfRange(driver, 0x1f00, 0x2500)),
            "mapped bank-5 bytes differ from the hash-checked driver");
        memory.getBlock(address(ENTRY)).setWrite(true);
        writeWordAt(0x98fc, COPY_STUB | 1L);
        writeWordAt(0x9900, VFS_STUB | 1L);
        mapWritable(memory, "auddev_speaker_probe_ram", RAM, 0x5000, true);
        mapWritable(memory, "auddev_speaker_probe_state", STATE, 0x200, false);
        mapWritable(memory, "auddev_speaker_probe_file_buffers", SPEAKER_BUFFER, 0x100, false);
        runCase(true);
        runCase(false);
        println("AUDDEV SPEAKER-COMPENSATION P-CODE PASS paths=file+RAM reads=2 each eq-copies=16 synthetic=vfs,VM_READ,memcpy");
    }
}
