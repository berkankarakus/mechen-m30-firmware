import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/** Run the real mmm_pp FUN_bfc13598 and record the module-5 op-4 requests it makes (synthetic RAM and stubs). */
public class RunMmmPpOp4Probe extends GhidraScript {
    private static final long ENTRY = 0xbfc13598L;
    private static final long STOP = 0x700300L;
    private static final long CONTEXT = 0x9fc13c00L;
    private static final long RING_STATE = 0x9fc09f80L;
    private static final long CONSUMED_STATE = 0x9fc09fa0L;
    private static final long RING_BASE = 0x9fc2e000L;
    private static final long FLAG_CELL = 0xc0160050L;
    private static final long STACK = 0x9fc09800L;
    private static final long MODULE_5_STUB = 0xbfc13a68L;
    private static final long MFHI_PC = 0xbfc13638L;
    private static final long PRINT_STUB = 0xbfc13a64L;
    private static final String EXPECTED_SHA256 =
        "9a7a6c2215b2594e2ef816b8a3e592968921afff7747f3cadbd6e71bf74047d6";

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

    private long word(EmulatorHelper emulator, long location) throws Exception {
        byte[] bytes = emulator.readMemory(address(location), 4);
        return (bytes[0] & 0xffL) | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16) | ((bytes[3] & 0xffL) << 24);
    }

    private void writeWord(EmulatorHelper emulator, long location, long value) throws Exception {
        emulator.writeMemory(address(location), new byte[] {
            (byte)value, (byte)(value >>> 8), (byte)(value >>> 16), (byte)(value >>> 24)
        });
    }

    private void block(String name, long start, int size) throws Exception {
        Memory memory = currentProgram.getMemory();
        var created = memory.createInitializedBlock(
            name, address(start), new ByteArrayInputStream(new byte[size]), size, monitor, false);
        created.setRead(true);
        created.setWrite(true);
        created.setExecute(true);
    }

    private void runCase(String label, int slots, int startIndex, int successCalls, int failuresAfter,
        int contextState, long flagValue, int initialB4, int initialB8) throws Exception {
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            emulator.writeMemory(address(CONTEXT), new byte[0x200]);
            emulator.writeMemory(address(RING_STATE), new byte[0x40]);
            emulator.writeMemory(address(CONSUMED_STATE), new byte[0x40]);
            writeWord(emulator, CONTEXT + 0xc4, contextState);
            writeWord(emulator, RING_STATE + 0xc, 0);
            writeWord(emulator, RING_STATE + 0x10, startIndex);
            emulator.writeMemory(address(RING_STATE + 0x18), new byte[] {(byte)slots, (byte)(slots >>> 8)});
            writeWord(emulator, CONSUMED_STATE + 0xc, 0);
            writeWord(emulator, FLAG_CELL, flagValue);
            writeWord(emulator, CONTEXT + 0xb4, initialB4);
            writeWord(emulator, CONTEXT + 0xb8, initialB8);
            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("gp", 0);
            emulator.writeRegister("pc", ENTRY);

            List<String> requests = new ArrayList<>();
            int calls = 0;
            int prints = 0;
            boolean returned = false;
            for (int steps = 0; steps < 20000; steps++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }

                if (pc == MODULE_5_STUB) {
                    require(emulator.step(monitor), "module stub selector instruction failed");
                    long module = register(emulator, "v1");
                    long a0 = register(emulator, "a0");
                    long a1 = register(emulator, "a1");
                    long a2 = register(emulator, "a2");
                    long a3 = register(emulator, "a3");
                    long length = word(emulator, a2);
                    long contextBefore = word(emulator, CONTEXT + 0xc4);
                    long produced = word(emulator, RING_STATE + 0xc);
                    requests.add(String.format(
                        "call#%d module=%d a0=%d dest=0x%08x length-ptr=0x%08x *length=0x%x op=%d "
                            + "slot-index=%d",
                        calls, module, a0, a1, a2, length, a3, word(emulator, RING_STATE + 0x10)));
                    boolean success = calls < successCalls;
                    calls++;
                    emulator.writeRegister("v0", success ? 1 : 0);
                    emulator.writeRegister("pc", register(emulator, "ra") & ~1L);
                    continue;
                }

                if (pc == MFHI_PC) {
                    long divisor = (short)word(emulator, RING_STATE + 0x18);
                    long dividend = word(emulator, RING_STATE + 0x10);
                    long remainder = Long.remainderUnsigned(dividend, divisor);
                    emulator.writeRegister("v0", remainder);
                    emulator.writeRegister("pc", pc + 2);
                    emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
                    continue;
                }

                if (pc == PRINT_STUB) {
                    require(emulator.step(monitor), "print stub selector instruction failed");
                    prints++;
                    emulator.writeRegister("v0", 0);
                    emulator.writeRegister("pc", register(emulator, "ra") & ~1L);
                    continue;
                }

                emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
                if (!emulator.step(monitor)) {
                    throw new Exception(String.format("stopped at 0x%08x: %s", pc, emulator.getLastError()));
                }
            }

            require(returned, label + ": did not return");
            for (String request : requests) {
                println("MMM_PP_OP4 " + label + " " + request);
            }

            println(String.format(
                "MMM_PP_OP4 %s result: calls=%d produced=%d slot-index=%d state+0xb4=%d state+0xb8=%d "
                    + "state+0xbc=%d module-0x4b-prints=%d context+0xc4=%d",
                label, calls, word(emulator, RING_STATE + 0xc), word(emulator, RING_STATE + 0x10),
                word(emulator, CONTEXT + 0xb4), word(emulator, CONTEXT + 0xb8),
                word(emulator, CONTEXT + 0xbc), prints, word(emulator, CONTEXT + 0xc4)));
        } finally {
            emulator.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        byte[] image = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        String actual = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(image));
        require(EXPECTED_SHA256.equals(actual), "mmm_pp.al SHA-256 mismatch");

        block("p_ctx", 0x9fc13000L, 0x1000);
        block("p_state", 0x9fc09000L, 0x1000);
        block("p_ring", RING_BASE, 0x2000);
        block("p_mmio", 0xc0160000L, 0x100);

        runCase("gate-0-contextstate-2-all-success", 4, 3, 99, 0, 2, 0, 0, 0);
        runCase("gate-0-first-fails", 4, 1, 0, 0, 2, 0, 0, 0);
        runCase("flag-bit3-set-success", 2, 0, 99, 0, 2, 8, 0, 0);
        runCase("fail-after-prior-success-b8-14", 4, 1, 0, 0, 2, 0, 1, 14);
        runCase("fail-after-prior-success-b8-15", 4, 1, 0, 0, 2, 0, 1, 15);
        runCase("context-state-1", 4, 0, 99, 0, 1, 0, 0, 0);
        runCase("context-state-0", 4, 0, 99, 0, 0, 0, 0, 0);
        println("MMM_PP OP4 PCODE COMPLETE sha256=" + actual
            + " ram=synthetic module5-stub=synthetic kernel-effects=not-modelled");
    }
}
