import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;

/** Verify mmm_pp's module-5 op-4 call and the corresponding USOUND table entry. */
public class VerifyMmmPpUsoundConsumerRoute extends GhidraScript {
    private static final long CALL_SEQUENCE = 0xbfc13602L;
    private static final long REGISTERED_WORKER = 0xbfc13768L;
    private static final long WORKER_CALLBACK_CELL = 0xbfc138b8L;
    private static final long WORKER_CALLBACK = 0x68052d00L;
    private static final long CALLBACK_OPERATION_CELL = 0x68052e44L;
    private static final long MODULE_0C_STUB = 0xbfc13a5cL;
    private static final long IMPORT_POINTER = 0xbfc136d4L;
    private static final long MODULE_5_STUB = 0xbfc13a68L;
    private static final long EXPECTED_MODULE_5_POINTER = 0xbfc13a69L;
    private static final int USOUND_OPERATION_TABLE_OFFSET = 0x2a34;
    private static final int UDISK_OPERATION_TABLE_OFFSET = 0x3308;
    private static final int UDISK_OP4_WRAPPER_OFFSET = 0x1138;
    private static final long UDISK_OP4_HELPER_CELL = 0xbfc30f54L;
    private static final long EXPECTED_MODULE_5_OPERATION_3 = 0xbfc31629L;
    private static final long EXPECTED_MODULE_5_OPERATION_4 = 0xbfc31655L;
    private static final long EXPECTED_UDISK_MODULE_5_OPERATION_4 = 0xbfc30f39L;
    private static final long EXPECTED_UDISK_OP4_HELPER = 0xbfc312c1L;
    private static final String EXPECTED_MMM_PP_SHA256 =
        "9a7a6c2215b2594e2ef816b8a3e592968921afff7747f3cadbd6e71bf74047d6";
    private static final String EXPECTED_USOUND_SHA256 =
        "e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc";
    private static final String EXPECTED_UDISK_SHA256 =
        "afc02a4dcb383d6677eedf243448de848a534f8af67fde1508aec6dd672a14a4";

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

    private long operationPointer(byte[] driver, int tableOffset, int operation) {
        int offset = tableOffset + operation * 4;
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

    private String decompileFunction(long functionAddress, String role) throws Exception {
        Address entry = address(functionAddress);
        Function function = getFunctionAt(entry);
        if (function == null) {
            disassemble(entry);
            function = createFunction(entry, null);
        }

        require(function != null,
            String.format("missing %s function at 0x%08x", role, functionAddress));

        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        DecompileResults results = decompiler.decompileFunction(function, 60, monitor);
        require(results.decompileCompleted(),
            role + " decompilation failed: " + results.getErrorMessage());

        return results.getDecompiledFunction().getC();
    }

    @Override
    public void run() throws Exception {
        String ghidraVersion = Application.getApplicationVersion();
        boolean isGhidra122 = ghidraVersion.equals("12.2")
            || ghidraVersion.startsWith("12.2.")
            || ghidraVersion.startsWith("12.2 ");
        require(isGhidra122,
            "expected Ghidra 12.2 decompiler output, got " + ghidraVersion);
        require(getScriptArgs().length == 3,
            "usage: VerifyMmmPpUsoundConsumerRoute.java MMM_PP.AL USOUND.DRV UDISK.DRV");
        byte[] mmmPp = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        byte[] usound = Files.readAllBytes(Paths.get(getScriptArgs()[1]));
        byte[] udisk = Files.readAllBytes(Paths.get(getScriptArgs()[2]));
        String mmmPpSha256 = sha256(mmmPp);
        String usoundSha256 = sha256(usound);
        String udiskSha256 = sha256(udisk);

        require(EXPECTED_MMM_PP_SHA256.equals(mmmPpSha256),
            "mmm_pp.al SHA-256 mismatch: " + mmmPpSha256);
        require(EXPECTED_USOUND_SHA256.equals(usoundSha256),
            "usound.drv SHA-256 mismatch: " + usoundSha256);
        require(EXPECTED_UDISK_SHA256.equals(udiskSha256),
            "udisk.drv SHA-256 mismatch: " + udiskSha256);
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

        String workerBody = decompileFunction(REGISTERED_WORKER, "worker");
        require(workerBody.contains("FUN_bfc136dc("),
            "registered worker no longer calls FUN_bfc136dc");
        require(!workerBody.contains("FUN_bfc13608("),
            "registered worker now directly calls the module-5/op-4 helper");

        require(readProgramWord(WORKER_CALLBACK_CELL) == (WORKER_CALLBACK | 1L),
            "registered worker callback pointer changed");
        require(readProgramWord(CALLBACK_OPERATION_CELL) == (MODULE_0C_STUB | 1L),
            "worker callback no longer uses the module-0x0c stub");
        require(readProgramWord(MODULE_0C_STUB) == 0xe8056b0cL,
            "module-0x0c stub bytes changed");
        String callbackBody = decompileFunction(WORKER_CALLBACK, "worker callback");
        require(callbackBody.contains("(*_UNK_68052e44)(2,param_1[7],0,0xc)"),
            "worker callback no longer issues module-0x0c operation 0x0c");
        require(callbackBody.contains("(*_UNK_68052e44)(0,param_1 + 0x22,0,0x12)"),
            "worker callback no longer issues the first module-0x0c operation 0x12");
        require(callbackBody.contains("(*_UNK_68052e44)(1,param_1[0x27],0,0x12)"),
            "worker callback no longer issues the second module-0x0c operation 0x12");
        require(!callbackBody.contains("FUN_bfc13608("),
            "worker callback now directly calls the module-5/op-4 helper");

        long operation3 = operationPointer(usound, USOUND_OPERATION_TABLE_OFFSET, 3);
        long operation4 = operationPointer(usound, USOUND_OPERATION_TABLE_OFFSET, 4);
        long udiskOperation4 = operationPointer(udisk, UDISK_OPERATION_TABLE_OFFSET, 4);
        require(operation3 == EXPECTED_MODULE_5_OPERATION_3,
            String.format("USOUND operation-table entry 3 changed: 0x%08x", operation3));
        require(operation4 == EXPECTED_MODULE_5_OPERATION_4,
            String.format("USOUND operation-table entry 4 changed: 0x%08x", operation4));
        require((udisk[1] & 0xff) == 0x05,
            "udisk.drv no longer declares module slot 5");
        require(udiskOperation4 == EXPECTED_UDISK_MODULE_5_OPERATION_4,
            String.format("UDISK operation-table entry 4 changed: 0x%08x", udiskOperation4));
        byte[] expectedWrapper = {
            (byte)0xd3, 0x64, 0x04, 0x01, (byte)0x82, (byte)0xd9, (byte)0xa3, (byte)0xd9,
            0x42, (byte)0x99, 0x63, (byte)0x99, (byte)0x82, 0x67, (byte)0xa3, 0x67,
            0x03, (byte)0xb2, (byte)0xc0, (byte)0xea, 0x00, 0x6a, (byte)0xb9, 0x65,
            0x51, 0x64, (byte)0xa0, (byte)0xe8
        };
        require(Arrays.equals(
                Arrays.copyOfRange(udisk, UDISK_OP4_WRAPPER_OFFSET,
                    UDISK_OP4_WRAPPER_OFFSET + expectedWrapper.length),
                expectedWrapper),
            "UDISK operation-4 wrapper instructions changed");
        require(((0xbfc30f48L & ~3L) + 0x0cL) == UDISK_OP4_HELPER_CELL,
            "UDISK operation-4 PC-relative call no longer uses the expected pointer cell");
        require(littleEndianWord(udisk, 0x1154) == EXPECTED_UDISK_OP4_HELPER,
            "UDISK operation-4 wrapper helper pointer changed");

        println(String.format(
            "MMM_PP SLOT-5 OP-4 ROUTE STATIC PASS call=0x%08x module=0x05 operation=0x04 "
                + "usound-table[3]=0x%08x usound-table[4]=0x%08x target=FUN_bfc31654 "
                + "udisk-table[4]=0x%08x wrapper-call-cell=0x%08x helper=0x%08x active-driver=UNKNOWN "
                + "worker=0xbfc13768 callback=0x%08x callback-conditional-ops=module0x0c:{0x0c,0x12} "
                + "callback-op4-direct=absent worker-op4-direct=absent "
                + "operation-dispatch-mapping=INFERENCE producer-ring-link=UNKNOWN",
            CALL_SEQUENCE + 6,
            operation3,
            operation4,
            udiskOperation4,
            UDISK_OP4_HELPER_CELL,
            EXPECTED_UDISK_OP4_HELPER,
            WORKER_CALLBACK
        ));
    }
}
