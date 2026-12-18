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
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

/** Verify stock config.ap's mode-2 sector read/modify/write path. */
public class RunConfigMode2WriteProbe extends GhidraScript {
    private static final long ENTRY = 0x40114c00L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x10000000L;
    private static final int RAM_SIZE = 0x8000;
    private static final long STACK = RAM + RAM_SIZE - 0x100L;
    private static final long VFS = 0xbfc1658cL;
    private static final long VOLUME_OPEN = 0x7801b200L;
    private static final long VOLUME_CLOSE = 0x7801b468L;
    private static final long BUFFER = 0x40114e88L;
    private static final String EXPECTED_SHA256 =
        "118c7f7af839901b803e331da19359ddf842fd956b4186290c727eb31bbc5470";

    private final List<VfsCall> vfsCalls = new ArrayList<>();
    private final List<String> serviceCalls = new ArrayList<>();
    private byte[] sectorRead;
    private byte[] sectorWritten;

    private record VfsCall(long operation, long a0, long a1, long a2, long a3) {
        private String describe() {
            return String.format(
                "vfs(op=%02x,a0=%08x,a1=%08x,a2=%08x,a3=%08x)",
                operation,
                a0,
                a1,
                a2,
                a3
            );
        }
    }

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

    private void write(EmulatorHelper emulator, long location, byte[] bytes) throws Exception {
        emulator.writeMemory(address(location), bytes);
    }

    private void writeWord(EmulatorHelper emulator, long location, long value) throws Exception {
        write(emulator, location, new byte[] {
            (byte)value,
            (byte)(value >>> 8),
            (byte)(value >>> 16),
            (byte)(value >>> 24)
        });
    }

    private void returnFromService(EmulatorHelper emulator, long value) throws Exception {
        long returnAddress = register(emulator, "ra");
        require((returnAddress & 1L) == 1L,
            String.format("external call return address is not MIPS16 tagged: 0x%08x", returnAddress));
        emulator.writeRegister("v0", value);
        emulator.writeRegister("pc", returnAddress & ~1L);
    }

    private long fifthArgument(EmulatorHelper emulator) throws Exception {
        long stackPointer = register(emulator, "sp");
        byte[] bytes = emulator.readMemory(address(stackPointer + 0x10L), 4);
        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    private void handleVfs(EmulatorHelper emulator) throws Exception {
        long a0 = register(emulator, "a0");
        long a1 = register(emulator, "a1");
        long a2 = register(emulator, "a2");
        long a3 = register(emulator, "a3");
        long operation = fifthArgument(emulator);
        VfsCall call = new VfsCall(operation, a0, a1, a2, a3);
        vfsCalls.add(call);

        long result = 1;
        if (operation == 5) {
            result = a2 == 2 ? 0x33 : 0x22;
        }

        if (operation == 0xd) {
            byte[] sector = new byte[0x200];
            for (int index = 0; index < sector.length; index++) {
                sector[index] = (byte)index;
            }
            write(emulator, a1, sector);
            sectorRead = sector.clone();
            result = sector.length;
        }

        if (operation == 0xe && a2 == 0x200 && a3 == 0x33) {
            sectorWritten = emulator.readMemory(address(a1), (int)a2);
        }

        returnFromService(emulator, result);
    }

    private String hash(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    private String changedRanges() {
        StringBuilder ranges = new StringBuilder();
        int index = 0;
        while (index < sectorRead.length) {
            if (sectorRead[index] == sectorWritten[index]) {
                index++;
                continue;
            }

            int start = index;
            while (index < sectorRead.length && sectorRead[index] != sectorWritten[index]) {
                index++;
            }

            if (ranges.length() > 0) {
                ranges.append(", ");
            }

            ranges.append(String.format("0x%03x..0x%03x ", start, index - 1));
            appendHexBytes(ranges, sectorRead, start, index);
            ranges.append(" -> ");
            appendHexBytes(ranges, sectorWritten, start, index);
        }

        return ranges.toString();
    }

    private void appendHexBytes(StringBuilder output, byte[] bytes, int start, int end) {
        for (int index = start; index < end; index++) {
            output.append(String.format("%02x", bytes[index] & 0xff));
        }
    }

    private void verifyTrace() throws Exception {
        long updateHandle = 0x33;
        int modeTwoOpenIndex = -1;
        for (int index = 0; index < vfsCalls.size(); index++) {
            VfsCall call = vfsCalls.get(index);
            if (call.operation() == 5 && call.a2() == 2) {
                modeTwoOpenIndex = index;
                break;
            }
        }

        boolean openedModeTwoHandle = modeTwoOpenIndex >= 0
            && vfsCalls.get(modeTwoOpenIndex).a1() == 0x10000200L;
        int firstUpdateSeekIndex = -1;
        int readIndex = -1;
        int secondUpdateSeekIndex = -1;
        int writeIndex = -1;
        int closeIndex = -1;
        for (int index = modeTwoOpenIndex + 1; index < vfsCalls.size(); index++) {
            VfsCall call = vfsCalls.get(index);

            if (call.a3() != updateHandle && call.operation() != 7) {
                continue;
            }

            if (call.operation() == 0xb && firstUpdateSeekIndex < 0) {
                firstUpdateSeekIndex = index;
            } else if (call.operation() == 0xd && readIndex < 0
                    && call.a1() == BUFFER && call.a2() == 0x200) {
                readIndex = index;
            } else if (call.operation() == 0xb && readIndex >= 0
                    && secondUpdateSeekIndex < 0) {
                secondUpdateSeekIndex = index;
            } else if (call.operation() == 0xe && call.a1() == BUFFER
                    && call.a2() == 0x200) {
                writeIndex = index;
            } else if (call.operation() == 7 && call.a1() == updateHandle) {
                closeIndex = index;
            }
        }

        boolean readModifyWriteOrder = modeTwoOpenIndex < firstUpdateSeekIndex
            && firstUpdateSeekIndex < readIndex
            && readIndex < secondUpdateSeekIndex
            && secondUpdateSeekIndex < writeIndex
            && writeIndex < closeIndex;
        boolean readAndWriteUseSameHandle = readIndex >= 0 && writeIndex >= 0
            && vfsCalls.get(readIndex).a3() == updateHandle
            && vfsCalls.get(writeIndex).a3() == updateHandle;
        boolean readAndWriteUseSameBuffer = readIndex >= 0 && writeIndex >= 0
            && vfsCalls.get(readIndex).a1() == vfsCalls.get(writeIndex).a1();

        /*
         * The stub fabricates a successful mode-2 open and handle.  This only
         * verifies the real code path after that synthetic response; it does
         * not establish that a device file exists or that storage persists.
         */
        require(openedModeTwoHandle,
            "mode-2 open call on the synthetic path was not observed");
        require(readModifyWriteOrder,
            "mode-2 handle did not perform seek/read/seek/write/close in order");
        require(readAndWriteUseSameHandle,
            "sector read and write did not use the synthetic mode-2 handle");
        require(readAndWriteUseSameBuffer,
            "sector read and write did not use the same buffer");
        require(sectorRead != null && sectorWritten != null, "sector contents were not captured");
        require(!Arrays.equals(sectorRead, sectorWritten),
            "stock code did not modify the sector between the synthetic read and write");
        require(changedRanges().equals("0x103..0x105 030405 -> 040000"),
            "the fixture should change only the three mode-2 offset-derived bytes");
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1, "usage: RunConfigMode2WriteProbe.java CONFIG.AP");
        Path imagePath = Path.of(getScriptArgs()[0]);
        String actualHash = hash(Files.readAllBytes(imagePath));
        require(EXPECTED_SHA256.equals(actualHash), "stock config.ap SHA-256 mismatch: " + actualHash);

        Memory memory = currentProgram.getMemory();
        MemoryBlock ram = memory.createInitializedBlock(
            "config_mode2_write_probe_ram",
            address(RAM),
            new ByteArrayInputStream(new byte[RAM_SIZE]),
            RAM_SIZE,
            monitor,
            false
        );
        ram.setRead(true);
        ram.setWrite(true);
        ram.setExecute(true);

        for (MemoryBlock block : memory.getBlocks()) {
            block.setWrite(true);
        }

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw operation) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);

            long syntheticStruct = RAM + 0x200;
            long syntheticHandleCell = RAM + 0x500;
            long syntheticMmio = RAM + 0x600;
            writeWord(emulator, 0x40114e54L, syntheticMmio + 0x14);
            writeWord(emulator, 0x40114e58L, syntheticStruct);
            writeWord(emulator, 0x40114e60L, syntheticHandleCell);

            byte[] pathObject = new byte[0x180];
            byte[] pathName = "TEST.DAT".getBytes("US-ASCII");
            System.arraycopy(pathName, 0, pathObject, 0, pathName.length);
            write(emulator, syntheticStruct, pathObject);
            writeWord(emulator, syntheticStruct + 0x24, 0x1234);
            writeWord(emulator, syntheticStruct + 0x28, 1);
            write(emulator, syntheticStruct + 0x75, new byte[] {0, 2});
            writeWord(emulator, syntheticHandleCell, 1);
            write(emulator, syntheticMmio + 0x14, new byte[] {1});

            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("ra", STOP | 1L);
            for (int index = 0; index < 8; index++) {
                emulator.writeRegister("s" + index, 0);
            }
            for (int index = 0; index < 10; index++) {
                emulator.writeRegister("t" + index, 0);
            }
            emulator.writeRegister("a0", 0);
            emulator.writeRegister("a1", 0);
            emulator.writeRegister("a2", 0);
            emulator.writeRegister("a3", 0);
            emulator.writeRegister("pc", ENTRY);

            boolean returned = false;
            for (int step = 0; step < 10000; step++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }

                if (pc == VFS) {
                    handleVfs(emulator);
                    continue;
                }

                if (pc == VOLUME_OPEN || pc == VOLUME_CLOSE) {
                    serviceCalls.add(pc == VOLUME_OPEN ? "volume-open" : "volume-close");
                    returnFromService(emulator, 1);
                    continue;
                }

                if (!emulator.step(monitor)) {
                    throw new Exception(String.format(
                        "emulation stopped at 0x%08x: %s",
                        pc,
                        emulator.getLastError()
                    ));
                }
            }

            require(returned, "function did not return before the instruction limit");
            verifyTrace();
            println("VFS TRACE=" + vfsCalls.stream().map(VfsCall::describe).toList());
            println("SECTOR READ/WRITE=" + sectorRead.length + "/" + sectorWritten.length
                + " bytes; same buffer and handle, modified data");
            println("CHANGED BYTE RANGES=" + changedRanges());
            println("SYNTHETIC SERVICES=" + serviceCalls
                + "; mode-2 open success, VFS read data, and persistence are synthetic");
            println("CONFIG MODE2 SECTOR UPDATE PATH P-CODE PASS");
        }
        finally {
            emulator.dispose();
        }
    }
}
