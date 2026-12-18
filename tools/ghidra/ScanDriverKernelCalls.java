import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.scalar.Scalar;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Map a yqhx driver's resident code and find calls through a kernel slot stub. */
public class ScanDriverKernelCalls extends GhidraScript {
    private static final int HEADER_SEGMENT_OFFSET = 0x08;
    private static final int SEGMENT_COUNT = 4;
    private static final int MIPS16_SAVE_MASK = 0xff80;
    private static final int MIPS16_SAVE_VALUE = 0x6480;
    private static final int MIPS16_EXTEND_MASK = 0xf800;
    private static final int MIPS16_EXTEND_VALUE = 0xf000;
    private static final int[] BANK_BASE_FIELDS = {0x48, 0x4c};
    private static final int[] BANK_TABLE_OFFSETS = {0x80, 0x100};
    private static final long BANK_SCRATCH_BASE = 0x10000000L;
    private static final long BANK_GROUP_STRIDE = 0x00400000L;
    private static final long BANK_INDEX_STRIDE = 0x00010000L;

    private static final class Segment {
        private final int fileOffset;
        private final int length;
        private final long address;

        private Segment(int fileOffset, int length, long address) {
            this.fileOffset = fileOffset;
            this.length = length;
            this.address = address;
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

    private long readLe32(byte[] bytes, int offset) {
        return (bytes[offset] & 0xffL)
            | ((bytes[offset + 1] & 0xffL) << 8)
            | ((bytes[offset + 2] & 0xffL) << 16)
            | ((bytes[offset + 3] & 0xffL) << 24);
    }

    private String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

    private List<Segment> parseSegments(byte[] image) throws Exception {
        require(image.length >= 0x4c, "driver image is shorter than the yqhx header");
        require(image[4] == 'y' && image[5] == 'q' && image[6] == 'h' && image[7] == 'x',
            "input does not have a yqhx signature");

        ByteBuffer header = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        List<Segment> segments = new ArrayList<>();
        for (int index = 0; index < SEGMENT_COUNT; index++) {
            int offset = HEADER_SEGMENT_OFFSET + index * 12;
            long fileOffset = header.getInt(offset) & 0xffffffffL;
            long length = header.getInt(offset + 4) & 0xffffffffL;
            long destination = header.getInt(offset + 8) & 0xffffffffL;
            if (length == 0) {
                continue;
            }

            require(fileOffset + length <= image.length,
                String.format("segment %d exceeds driver file", index));
            segments.add(new Segment((int)fileOffset, (int)length, destination));
        }

        require(!segments.isEmpty(), "driver has no loadable header segments");
        return segments;
    }

    private void mapSegments(byte[] image, List<Segment> segments) throws Exception {
        Memory memory = currentProgram.getMemory();
        for (MemoryBlock block : memory.getBlocks()) {
            memory.removeBlock(block, monitor);
        }

        Register isaMode = currentProgram.getRegister("ISA_MODE");
        for (int index = 0; index < segments.size(); index++) {
            Segment segment = segments.get(index);
            byte[] contents = Arrays.copyOfRange(
                image,
                segment.fileOffset,
                segment.fileOffset + segment.length);
            Address start = address(segment.address);
            MemoryBlock block = memory.createInitializedBlock(
                "driver_segment_" + index,
                start,
                new ByteArrayInputStream(contents),
                contents.length,
                monitor,
                false);
            block.setRead(true);
            boolean executable = (segment.address & 0xff000000L) == 0xbf000000L;
            block.setExecute(executable);
            if (executable) {
                currentProgram.getProgramContext().setValue(
                    isaMode,
                    start,
                    start.add(contents.length - 1),
                    BigInteger.ONE);
                createFunctions(image, segment, contents, start);
            }
        }
    }

    private void mapOverlayBanks(byte[] image) throws Exception {
        ByteBuffer header = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        Memory memory = currentProgram.getMemory();
        Register isaMode = currentProgram.getRegister("ISA_MODE");
        int mappedBanks = 0;

        for (int group = 0; group < BANK_BASE_FIELDS.length; group++) {
            long groupFileOffset = header.getInt(BANK_BASE_FIELDS[group]) & 0xffffffffL;
            if (groupFileOffset == 0) {
                continue;
            }

            for (int bank = 0; bank < 64; bank++) {
                int entryOffset = BANK_TABLE_OFFSETS[group] + bank * 2;
                if (entryOffset + 2 > image.length) {
                    break;
                }

                int entry = readLittleEndianHalf(image, entryOffset);
                if (entry == 0) {
                    break;
                }

                int bankLength = (entry >>> 12) * 0x100;
                int startUnits = entry & 0x0fff;
                if (bankLength == 0) {
                    println(String.format(
                        "DRIVER OVERLAY SKIP group=%d bank=%d zero-size entry=%04x",
                        group,
                        bank,
                        entry));
                    break;
                }

                long fileStart = groupFileOffset + (long)startUnits * 0x100;
                require(fileStart + bankLength <= image.length,
                    String.format("bank %d:%d exceeds driver image", group, bank));
                require(bankLength <= BANK_INDEX_STRIDE,
                    String.format("bank %d:%d exceeds scratch mapping size", group, bank));

                long scratchAddress = BANK_SCRATCH_BASE
                    + group * BANK_GROUP_STRIDE
                    + bank * BANK_INDEX_STRIDE;
                byte[] payload = Arrays.copyOfRange(
                    image,
                    (int)fileStart,
                    (int)(fileStart + bankLength));
                Address start = address(scratchAddress);
                MemoryBlock block = memory.createInitializedBlock(
                    String.format("driver_overlay_%d_%02d", group, bank),
                    start,
                    new ByteArrayInputStream(payload),
                    payload.length,
                    monitor,
                    false);
                block.setRead(true);
                block.setExecute(true);
                currentProgram.getProgramContext().setValue(
                    isaMode,
                    start,
                    start.add(payload.length - 1),
                    BigInteger.ONE);
                createFunctions(payload, start);
                println(String.format(
                    "DRIVER OVERLAY BANK group=%d bank=%d file=0x%x size=0x%x",
                    group,
                    bank,
                    fileStart,
                    bankLength));
                mappedBanks++;
            }
        }

        println(String.format("DRIVER OVERLAY MAP banks=%d", mappedBanks));
    }

    private int readLittleEndianHalf(byte[] bytes, int offset) {
        return (bytes[offset] & 0xff) | ((bytes[offset + 1] & 0xff) << 8);
    }

    private void createFunctions(
        byte[] image,
        Segment segment,
        byte[] contents,
        Address start
    ) throws Exception {
        createFunctions(contents, start);

        long entry = readLe32(image, 0x40) & ~1L;
        long segmentStart = segment.address;
        long segmentEnd = segmentStart + segment.length;
        if (entry >= segmentStart && entry < segmentEnd) {
            Address entryAddress = address(entry);
            if (getFunctionAt(entryAddress) == null
                && disassemble(entryAddress)
                && createFunction(entryAddress, "driver_entry") != null) {
                println(String.format("DRIVER ENTRY address=0x%08x", entry));
            }
        }
    }

    private void createFunctions(byte[] contents, Address start) throws Exception {
        int functions = 0;
        for (int offset = 0; offset + 1 < contents.length; offset += 2) {
            int halfword = (contents[offset] & 0xff) | ((contents[offset + 1] & 0xff) << 8);
            if ((halfword & MIPS16_SAVE_MASK) != MIPS16_SAVE_VALUE) {
                continue;
            }

            int functionOffset = offset;
            if (offset >= 2) {
                int previous = (contents[offset - 2] & 0xff)
                    | ((contents[offset - 1] & 0xff) << 8);
                if ((previous & MIPS16_EXTEND_MASK) == MIPS16_EXTEND_VALUE) {
                    functionOffset = offset - 2;
                }
            }

            Address functionAddress = start.add(functionOffset);
            if (getFunctionAt(functionAddress) == null
                && disassemble(functionAddress)
                && createFunction(functionAddress, null) != null) {
                functions++;
            }
        }

        println(String.format(
            "DRIVER CODE MAP address=0x%08x size=0x%x candidate_functions=%d",
            start.getOffset(),
            contents.length,
            functions));
    }

    private Set<Long> findSlotStubs(int slot) throws Exception {
        Set<Long> targets = new HashSet<>();
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            if (!block.isExecute()) {
                continue;
            }

            long start = block.getStart().getOffset();
            long end = block.getEnd().getOffset();
            for (long cursor = start; cursor + 3 <= end; cursor += 2) {
                int first = currentProgram.getMemory().getShort(address(cursor)) & 0xffff;
                int second = currentProgram.getMemory().getShort(address(cursor + 2)) & 0xffff;
                if (first == (0x6b00 | slot) && second == 0xe805) {
                    targets.add(cursor);
                    targets.add(cursor | 1L);
                }
            }
        }

        return targets;
    }

    private void scanCalls(Set<Long> targets, Set<Long> wantedOperations) throws Exception {
        Listing listing = currentProgram.getListing();
        List<Instruction> instructions = new ArrayList<>();
        for (Instruction instruction : listing.getInstructions(true)) {
            instructions.add(instruction);
        }

        int matches = 0;
        Memory memory = currentProgram.getMemory();
        for (int index = 0; index < instructions.size(); index++) {
            Instruction instruction = instructions.get(index);
            if (!instruction.getMnemonicString().equalsIgnoreCase("lw")
                || !instruction.toString().contains("(pc)")) {
                continue;
            }

            long offset = -1;
            for (Object object : instruction.getOpObjects(1)) {
                if (object instanceof Scalar scalar) {
                    offset = scalar.getUnsignedValue();
                }
            }
            if (offset < 0) {
                continue;
            }

            long literalAddress = ((instruction.getAddress().getOffset() + 4) & ~3L) + offset;
            long stubAddress;
            try {
                stubAddress = memory.getInt(address(literalAddress)) & 0xffffffffL;
            }
            catch (Exception ignored) {
                continue;
            }
            if (!targets.contains(stubAddress)) {
                continue;
            }

            Function function = getFunctionContaining(instruction.getAddress());
            if (function == null) {
                continue;
            }

            String loadedRegister = instruction.getDefaultOperandRepresentation(0);
            int callIndex = findFollowingIndirectCall(
                instructions,
                index,
                function,
                loadedRegister);
            if (callIndex < 0) {
                continue;
            }

            Map<String, String> argumentValues = new LinkedHashMap<>();
            Long a3Immediate = null;
            int sequenceStart = Math.max(0, callIndex - 24);
            int delaySlotIndex = Math.min(instructions.size() - 1, callIndex + 1);
            for (int nearby = sequenceStart; nearby <= delaySlotIndex; nearby++) {
                Instruction candidate = instructions.get(nearby);
                if (!function.getBody().contains(candidate.getAddress())) {
                    continue;
                }

                if (nearby < callIndex && (candidate.getFlowType().isJump()
                    || candidate.getFlowType().isCall())) {
                    argumentValues.clear();
                    a3Immediate = null;
                }

                String mnemonic = candidate.getMnemonicString().toLowerCase();
                String register = candidate.getDefaultOperandRepresentation(0);
                if (isArgumentRegister(register) && writesFirstOperand(candidate)) {
                    if (mnemonic.equals("li") || mnemonic.equals("move")) {
                        String value = candidate.getDefaultOperandRepresentation(1);
                        argumentValues.put(register, value);
                        if (register.equals("a3") && mnemonic.equals("li")) {
                            a3Immediate = scalarOperand(candidate, 1);
                        }
                        else if (register.equals("a3")) {
                            a3Immediate = null;
                        }
                    }
                    else {
                        argumentValues.remove(register);
                        if (register.equals("a3")) {
                            a3Immediate = null;
                        }
                    }
                }
            }

            boolean wantedOp = a3Immediate != null
                && wantedOperations.contains(a3Immediate);
            matches++;
            println(String.format(
                "DRIVER KERNEL CALL slot=0x%x load=%s call=%s function=%s ops=%s args=%s",
                0x0f,
                instruction.getAddress(),
                instructions.get(callIndex).getAddress(),
                function.getName(),
                wantedOp ? String.format("0x%x", a3Immediate) : "other-or-dynamic",
                argumentValues));
        }

        println(String.format("DRIVER KERNEL SLOT SCAN stubs=%d call_sites=%d",
            targets.size() / 2,
            matches));

        int immediateMatches = 0;
        for (Instruction instruction : instructions) {
            if (!instruction.getMnemonicString().equalsIgnoreCase("li")
                || !instruction.getDefaultOperandRepresentation(0).equals("a3")) {
                continue;
            }

            for (Object operand : instruction.getOpObjects(1)) {
                if (!(operand instanceof Scalar scalar)
                    || !wantedOperations.contains(scalar.getUnsignedValue())) {
                    continue;
                }

                Function function = getFunctionContaining(instruction.getAddress());
                println(String.format(
                    "DRIVER OP IMMEDIATE op=0x%x address=%s function=%s",
                    scalar.getUnsignedValue(),
                    instruction.getAddress(),
                    function == null ? "unknown" : function.getName()));
                immediateMatches++;
            }
        }

        println(String.format("DRIVER OP IMMEDIATE SCAN matches=%d", immediateMatches));
    }

    private int findFollowingIndirectCall(
        List<Instruction> instructions,
        int loadIndex,
        Function function,
        String loadedRegister
    ) throws Exception {
        int limit = Math.min(instructions.size(), loadIndex + 10);
        for (int index = loadIndex + 1; index < limit; index++) {
            Instruction candidate = instructions.get(index);
            if (!function.getBody().contains(candidate.getAddress())) {
                return -1;
            }

            String mnemonic = candidate.getMnemonicString().toLowerCase();
            if (mnemonic.startsWith("jalr")) {
                String callRegister = candidate.getDefaultOperandRepresentation(0);
                if (!loadedRegister.equals(callRegister)) {
                    return -1;
                }

                return index;
            }

            if (writesRegister(candidate, loadedRegister)) {
                return -1;
            }
            if (candidate.getFlowType().isJump() || candidate.getFlowType().isCall()) {
                return -1;
            }
        }

        return -1;
    }

    private boolean isArgumentRegister(String register) {
        return register.equals("a0") || register.equals("a1")
            || register.equals("a2") || register.equals("a3");
    }

    private boolean writesFirstOperand(Instruction instruction) {
        String mnemonic = instruction.getMnemonicString().toLowerCase();
        return !mnemonic.startsWith("b")
            && !mnemonic.startsWith("j")
            && !mnemonic.equals("sb")
            && !mnemonic.equals("sh")
            && !mnemonic.equals("sw")
            && !mnemonic.equals("break")
            && !mnemonic.equals("nop");
    }

    private boolean writesRegister(Instruction instruction, String register) {
        return writesFirstOperand(instruction)
            && instruction.getDefaultOperandRepresentation(0).equals(register);
    }

    private Long scalarOperand(Instruction instruction, int operandIndex) {
        for (Object object : instruction.getOpObjects(operandIndex)) {
            if (object instanceof Scalar scalar) {
                return scalar.getUnsignedValue();
            }
        }

        return null;
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1,
            "usage: ScanDriverKernelCalls.java DRIVER.DRV");
        byte[] image = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        List<Segment> segments = parseSegments(image);
        mapSegments(image, segments);
        mapOverlayBanks(image);

        Set<Long> slotStubs = findSlotStubs(0x0f);
        if (slotStubs.isEmpty()) {
            println(String.format("DRIVER INPUT sha256=%s segments=%d",
                sha256(image), segments.size()));
            println("DRIVER KERNEL SLOT SCAN stubs=0 call_sites=0");
            return;
        }
        Set<Long> operations = Set.of(0x43L, 0x44L);
        println(String.format("DRIVER INPUT sha256=%s segments=%d", sha256(image), segments.size()));
        scanCalls(slotStubs, operations);
    }
}
