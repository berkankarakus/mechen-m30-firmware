import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

/** Disassemble the first instructions at every banked kernel-op target. */
public class RunKernelOpTargetListing extends GhidraScript {
    private static final long TABLE_OFFSET = 0x200L;
    private static final long SCRATCH_BASE = 0x100000L;
    private static final int ENTRY_COUNT = 77;
    private static final int MAX_BANKS = 64;
    private static final String EXPECTED_SHA256 =
        "58f9d0c62bdbdab7cfeee1c5e65bbe8b88ee962f8eecd3dd0515d1a1056d8bd6";

    private Address address(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace()
            .getAddress(value & 0xffffffffL);
    }

    private long word(byte[] data, int offset) {
        return (data[offset] & 0xffL)
            | ((data[offset + 1] & 0xffL) << 8)
            | ((data[offset + 2] & 0xffL) << 16)
            | ((data[offset + 3] & 0xffL) << 24);
    }

    private int half(byte[] data, int offset) {
        return (data[offset] & 0xff) | ((data[offset + 1] & 0xff) << 8);
    }

    private static final class BankLocation {
        final int group;
        final int index;
        final long fileStart;
        final long size;
        final long window;

        BankLocation(int group, int index, long fileStart, long size, long window) {
            this.group = group;
            this.index = index;
            this.fileStart = fileStart;
            this.size = size;
            this.window = window;
        }

        long scratchBase() {
            return SCRATCH_BASE + ((long)group * MAX_BANKS + index) * 0x2000L;
        }
    }

    private String sha256(byte[] data) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder text = new StringBuilder();
        for (byte value : digest) {
            text.append(String.format("%02x", value & 0xff));
        }
        return text.toString();
    }

    private BankLocation resolveBank(byte[] data, long pointer) throws Exception {
        int group;
        int table;
        int baseField;
        long window;
        int highNibble = (int)(pointer >>> 28);

        if (highNibble == 1) {
            group = 1;
            table = 0x80;
            baseField = 0x48;
            window = 0x9000;
        }
        else if (highNibble == 2) {
            group = 2;
            table = 0x100;
            baseField = 0x4c;
            window = 0x9400;
        }
        else {
            throw new Exception(String.format("not a bank pointer: %08x", pointer));
        }

        int bankIndex = (int)(((pointer >>> 16) & 0xff) >>> 2);
        long entry = 0;
        for (int index = 0; index <= bankIndex; index++) {
            entry = half(data, table + index * 2);
            if (entry == 0) {
                throw new Exception(String.format("missing bank %d:%d", group, bankIndex));
            }
        }

        long bankStart = entry & 0x0fffL;
        long bankSize = (entry >>> 12) * 0x100L;
        long base = word(data, baseField);
        long relative = (pointer & 0xffffL & ~1L) - window;
        if (relative < 0 || relative >= bankSize) {
            throw new Exception(String.format("target outside bank: %08x", pointer));
        }

        long fileStart = base + bankStart * 0x100L;
        if (fileStart + bankSize > data.length) {
            throw new Exception(String.format("bank extends past image: %08x", pointer));
        }

        return new BankLocation(group, bankIndex, fileStart, bankSize, window);
    }

    private void mapBank(Memory memory, Register isa, BankLocation bank,
            byte[] data) throws Exception {
        long scratchAddress = bank.scratchBase();
        byte[] bytes = Arrays.copyOfRange(data, (int)bank.fileStart,
            (int)(bank.fileStart + bank.size));
        MemoryBlock block = memory.createInitializedBlock(
            "kernel_bank_" + bank.group + "_" + bank.index,
            address(scratchAddress),
            new ByteArrayInputStream(bytes),
            bytes.length,
            monitor,
            false
        );
        block.setRead(true);
        block.setExecute(true);
        currentProgram.getProgramContext().setValue(
            isa,
            address(scratchAddress),
            address(scratchAddress + bytes.length - 1),
            java.math.BigInteger.ONE
        );
    }

    private int instructionHalf(byte[] data, int offset) {
        return half(data, offset);
    }

    private void createSaveFunctions(BankLocation bank, byte[] data)
            throws Exception {
        int fileStart = (int)bank.fileStart;
        int bankSize = (int)bank.size;
        long scratchBase = bank.scratchBase();

        for (int offset = 0; offset + 1 < bankSize; offset += 2) {
            int value = instructionHalf(data, fileStart + offset);
            if ((value & 0xff80) != 0x6480) {
                continue;
            }

            int functionOffset = offset;
            if (offset >= 2) {
                int previous = instructionHalf(data, fileStart + offset - 2);
                if ((previous & 0xf800) == 0xf000) {
                    functionOffset -= 2;
                }
            }

            Address entry = address(scratchBase + functionOffset);
            if (getFunctionAt(entry) == null && disassemble(entry)) {
                createFunction(entry, null);
            }
        }
    }

    private String targetClassification(BankLocation bank, long pointer)
            throws Exception {
        long offset = (pointer & 0xffffL & ~1L) - bank.window;
        Address target = address(bank.scratchBase() + offset);
        Function function = getFunctionContaining(target);
        if (function == null) {
            return "uncovered-by-save-function";
        }

        long functionOffset = function.getEntryPoint().getOffset();
        if (functionOffset == target.getOffset()) {
            return "save-function-entry";
        }

        return String.format("inside-save-function@%08x", functionOffset);
    }

    @Override
    public void run() throws Exception {
        if (getScriptArgs().length != 1) {
            throw new Exception("usage: RunKernelOpTargetListing.java KERNEL.DRV");
        }

        byte[] data = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        if (!EXPECTED_SHA256.equals(sha256(data))) {
            throw new Exception("kernel.drv SHA-256 mismatch");
        }
        if (!Arrays.equals(Arrays.copyOfRange(data, 4, 8), new byte[] {'y', 'q', 'h', 'x'})) {
            throw new Exception("not a yqhx driver image");
        }

        Memory memory = currentProgram.getMemory();
        Register isa = currentProgram.getRegister("ISA_MODE");
        Map<String, BankLocation> bankLocations = new HashMap<>();
        int bankedCount = 0;
        int decodedCount = 0;

        for (int index = 0; index < ENTRY_COUNT; index++) {
            long pointer = word(data, (int)TABLE_OFFSET + index * 4);
            int highNibble = (int)(pointer >>> 28);
            if (highNibble != 1 && highNibble != 2) {
                continue;
            }

            BankLocation bank = resolveBank(data, pointer);
            String key = bank.group + ":" + bank.index;
            if (!bankLocations.containsKey(key)) {
                bankLocations.put(key, bank);
                mapBank(memory, isa, bank, data);
            }
        }

        for (BankLocation bank : bankLocations.values()) {
            createSaveFunctions(bank, data);
        }

        for (int index = 0; index < ENTRY_COUNT; index++) {
            long pointer = word(data, (int)TABLE_OFFSET + index * 4);
            int highNibble = (int)(pointer >>> 28);
            if (highNibble != 1 && highNibble != 2) {
                continue;
            }

            BankLocation bank = resolveBank(data, pointer);
            long targetOffset = (pointer & 0xffffL & ~1L) - bank.window;
            long targetAddress = bank.scratchBase() + targetOffset;
            Address cursor = address(targetAddress);
            StringBuilder listing = new StringBuilder();
            for (int instructionIndex = 0; instructionIndex < 8; instructionIndex++) {
                Instruction instruction = getInstructionAt(cursor);
                if (instruction == null) {
                    disassemble(cursor);
                    instruction = getInstructionAt(cursor);
                }
                if (instruction == null) {
                    listing.append(" undecoded@")
                        .append(String.format("%08x", cursor.getOffset()));
                    break;
                }

                listing.append(' ')
                    .append(instruction.getMnemonicString())
                    .append(instruction.getNumOperands() == 0
                        ? ""
                        : " " + instruction.getDefaultOperandRepresentation(0));
                cursor = instruction.getMaxAddress().add(1);
                decodedCount++;
            }

            bankedCount++;
            println(String.format(
                "OP_TARGET op=%02x ptr=%08x file=%08x first=%04x:%04x%s%s",
                index,
                pointer,
                bank.fileStart + targetOffset,
                half(data, (int)(bank.fileStart + targetOffset)),
                half(data, (int)(bank.fileStart + targetOffset + 2)),
                " class=" + targetClassification(bank, pointer),
                listing
            ));
        }

        println(String.format(
            "KERNEL OP TARGET LISTING banked=%d decoded-instructions=%d",
            bankedCount,
            decodedCount
        ));
    }
}
