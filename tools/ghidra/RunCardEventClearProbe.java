import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

/**
 * Shared event pre-handler FUN_48694898 (common bank 0x48694600, stock music.ap) for the card events
 * 0xb0 and 0xb1, stock versus a variant in which the two calls `jal 0x48694b2d` (clear of the
 * "library valid" byte 0x9fc1a1c8+0x11) are replaced by two NOPs. The variant exists in emulator
 * memory only. Calls that leave the bank are recorded and answered with 0.
 */
public class RunCardEventClearProbe extends GhidraScript {
    private static final long ENTRY = 0x48694898L, STOP = 0x700300L;
    private static final long BANK = 0x48694600L, BANK_END = 0x48694c00L;
    private static final long RAM = 0x9fc14000L, RAM_SIZE = 0x8000L, STACK = RAM + RAM_SIZE - 0x100L;
    private static final long EVENT = RAM + 0x100L, STATE = 0x9fc1a1c8L, PENDING = 0x9fc1593cL;
    private static final long[] CLEAR_SITES = {0x4869495cL, 0x4869497cL};
    private Address addr(long x) { return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(x); }
    private long reg(EmulatorHelper e, String n) throws Exception { return e.readRegister(n).longValue() & 0xffffffffL; }
    private int r8(EmulatorHelper e, long a) throws Exception { return e.readMemory(addr(a), 1)[0] & 255; }
    private void w8(EmulatorHelper e, long a, int v) throws Exception { e.writeMemory(addr(a), new byte[]{(byte) v}); }

    private String run(EmulatorHelper e, int event) throws Exception {
        e.writeMemory(addr(RAM), new byte[(int) RAM_SIZE]);
        w8(e, STATE + 0x11, 1); w8(e, STATE + 0x12, 1); w8(e, STATE + 0x0b, 0);
        e.writeMemory(addr(EVENT), new byte[]{(byte) event, (byte) (event >> 8), 0, 0});
        e.writeRegister("sp", STACK); e.writeRegister("ra", STOP | 1L); e.writeRegister("pc", ENTRY); e.writeRegister("a0", EVENT);
        List<String> calls = new ArrayList<>(); boolean done = false;
        for (int step = 0; step < 20000; step++) {
            long pc = reg(e, "pc"), base = pc & ~1L;
            if (base == STOP) { done = true; break; }
            if (base < BANK || base >= BANK_END) {
                calls.add(String.format("ext@%x", base));
                e.writeRegister("v0", 0); e.writeRegister("pc", reg(e, "ra") & ~1L);
                continue;
            }
            if (!e.step(monitor)) throw new Exception(String.format("event 0x%x stopped at %08x: %s", event, pc, e.getLastError()));
        }
        if (!done) throw new Exception("no return");
        return String.format("valid(+11)=%d other(+12)=%d +0b=%d pending=%d ret=%x calls=%s", r8(e, STATE + 0x11), r8(e, STATE + 0x12), r8(e, STATE + 0x0b), r8(e, PENDING), reg(e, "v0") & 0xffff, calls);
    }

    private List<String> runAll(boolean variant, int[] events) throws Exception {
        EmulatorHelper e = new EmulatorHelper(currentProgram);
        List<String> out = new ArrayList<>();
        try {
            e.registerCallOtherCallback("setISAMode", new BreakCallBack() { @Override public boolean pcodeCallback(PcodeOpRaw op) { return true; } });
            e.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            if (variant) {
                for (long site : CLEAR_SITES) e.writeMemory(addr(site), new byte[]{0x00, 0x65, 0x00, 0x65});
            }
            for (int event : events) out.add(run(e, event));
        } finally { e.dispose(); }
        return out;
    }

    @Override public void run() throws Exception {
        Memory m = currentProgram.getMemory();
        MemoryBlock b = m.createInitializedBlock("probe_ram", addr(RAM), new ByteArrayInputStream(new byte[(int) RAM_SIZE]), RAM_SIZE, monitor, false);
        b.setRead(true); b.setWrite(true); b.setExecute(true);
        MemoryBlock io = m.createInitializedBlock("probe_io", addr(0xc0080000L), new ByteArrayInputStream(new byte[0x1000]), 0x1000L, monitor, false);
        io.setRead(true); io.setWrite(true);
        int[] events = {0xb0, 0xb1, 0xc0, 0x82};
        List<String> stock = runAll(false, events), variant = runAll(true, events);
        for (int i = 0; i < events.length; i++) {
            println(String.format("CARDEVENT 0x%x stock[%s] | variant[%s]", events[i], stock.get(i), variant.get(i)));
        }
    }
}
