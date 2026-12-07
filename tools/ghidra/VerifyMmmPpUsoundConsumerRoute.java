import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.HexFormat;

/** Verify mmm_pp's module-5 op-4 call and the corresponding USOUND table entry. */
public class VerifyMmmPpUsoundConsumerRoute extends GhidraScript {
    private static final long CALL_SEQUENCE = 0xbfc13602L;
    private static final long IMPORT_POINTER = 0xbfc136d4L;
    private static final long MODULE_5_STUB = 0xbfc13a68L;
    private static final long EXPECTED_MODULE_5_POINTER = 0xbfc13a69L;
    private static final int USOUND_OPERATION_TABLE_OFFSET = 0x2a34;
    private static final long EXPECTED_MODULE_5_OPERATION_3 = 0xbfc31629L;
    private static final long EXPECTED_MODULE_5_OPERATION_4 = 0xbfc31655L;
    private static final String EXPECTED_MMM_PP_SHA256 =
        "9a7a6c2215b2594e2ef816b8a3e592968921afff7747f3cadbd6e71bf74047d6";
    private static final String EXPECTED_USOUND_SHA256 =
        "e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc";

    private void require(boolean condition, String message) throws Exception {
        if (!condition) {
            throw new Exception(message);
        }
    }

    private Address address(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private long readProgramWord(long location) throws Exception {
        byte[] bytes = new byte[4];
        currentProgram.getMemory().getBytes(address(location), bytes);
        return littleEndianWord(bytes, 0);
    }

    private long littleEndianWord(byte[] bytes, int offset) {
        return (bytes[offset] & 0xffL)
            | ((bytes[offset + 1] & 0xffL) << 8)
            | ((bytes[offset + 2] & 0xffL) << 16)
            | ((bytes[offset + 3] & 0xffL) << 24);
    }

    private long operationPointer(byte[] driver, int operation) {
        int offset = USOUND_OPERATION_TABLE_OFFSET + operation * 4;
        return littleEndianWord(driver, offset);
    }

    private String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);

        return HexFormat.of().formatHex(digest);
    }

    private void requireInstruction(long location, String expected) throws Exception {
        Instruction instruction = currentProgram.getListing().getInstructionAt(address(location));
        require(instruction != null,
            String.format("missing MIPS16 instruction at 0x%08x", location));
        require(instruction.toString().equals(expected),
            String.format("instruction at 0x%08x changed: %s", location, instruction));
    }

    private void requirePcRelativeTarget(long instructionAddress, int displacement, long expectedTarget)
        throws Exception {
        long pcBase = instructionAddress & ~3L;
        long actualTarget = pcBase + displacement;
        require(actualTarget == expectedTarget,
            String.format(
                "PC-relative load at 0x%08x resolves to 0x%08x, expected 0x%08x",
                instructionAddress,
                actualTarget,
                expectedTarget
            ));
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 2,
            "usage: VerifyMmmPpUsoundConsumerRoute.java MMM_PP.AL USOUND.DRV");
        byte[] mmmPp = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        byte[] usound = Files.readAllBytes(Paths.get(getScriptArgs()[1]));
        String mmmPpSha256 = sha256(mmmPp);
        String usoundSha256 = sha256(usound);

        require(EXPECTED_MMM_PP_SHA256.equals(mmmPpSha256),
            "mmm_pp.al SHA-256 mismatch: " + mmmPpSha256);
        require(EXPECTED_USOUND_SHA256.equals(usoundSha256),
            "usound.drv SHA-256 mismatch: " + usoundSha256);
        requireInstruction(CALL_SEQUENCE, "li a0,0x0");
        requireInstruction(CALL_SEQUENCE + 2, "move a1,v0");
        requireInstruction(CALL_SEQUENCE + 4, "move a2,v1");
        requireInstruction(CALL_SEQUENCE + 6, "li a3,0x4");
        requireInstruction(CALL_SEQUENCE + 8, "lw v0,0xcc(pc)");
        requirePcRelativeTarget(CALL_SEQUENCE + 8, 0xcc, IMPORT_POINTER);
        requireInstruction(CALL_SEQUENCE + 10, "jalrc v0");
        require(readProgramWord(IMPORT_POINTER) == EXPECTED_MODULE_5_POINTER,
            "mmm_pp module-5 import pointer changed");
        require(readProgramWord(MODULE_5_STUB) == 0xe8056b05L,
            "module-5 import stub bytes changed");

        long operation3 = operationPointer(usound, 3);
        long operation4 = operationPointer(usound, 4);
        require(operation3 == EXPECTED_MODULE_5_OPERATION_3,
            String.format("USOUND operation-table entry 3 changed: 0x%08x", operation3));
        require(operation4 == EXPECTED_MODULE_5_OPERATION_4,
            String.format("USOUND operation-table entry 4 changed: 0x%08x", operation4));

        println(String.format(
            "MMM_PP USOUND CONSUMER ROUTE STATIC PASS call=0x%08x module=0x05 operation=0x04 "
                + "usound-table[3]=0x%08x usound-table[4]=0x%08x target=FUN_bfc31654 "
                + "operation-dispatch-mapping=INFERENCE producer-ring-link=UNKNOWN",
            CALL_SEQUENCE + 6,
            operation3,
            operation4
        ));
    }
}
