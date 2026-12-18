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
 * Stock browser.ap FUN_780db49c(handle, n): which file-system calls does it issue? The resident
 * file-system stub 0xbfc16a2c is intercepted and recorded; its result is synthetic (success until
 * failAt steps have been made). Arguments: N FAIL_AT (FAIL_AT 0 = never fail).
 */
public class RunDirSeekProbe extends GhidraScript {
    private static final long ENTRY = 0x780db49cL, STOP = 0x700300L, FS_STUB = 0xbfc16a2cL;
    private static final long RAM = 0x9fc14000L, RAM_SIZE = 0x8000L, STACK = RAM + RAM_SIZE - 0x100L;
    private Address addr(long x) { return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(x); }
    private long reg(EmulatorHelper e, String n) throws Exception { return e.readRegister(n).longValue() & 0xffffffffL; }
    private long r32(EmulatorHelper e, long a) throws Exception { byte[] b = e.readMemory(addr(a), 4); return (b[0] & 255L) | ((b[1] & 255L) << 8) | ((b[2] & 255L) << 16) | ((b[3] & 255L) << 24); }

    private void runCase(EmulatorHelper e, int handle, int n, int failAt) throws Exception {
        e.writeMemory(addr(RAM), new byte[(int) RAM_SIZE]);
        e.writeRegister("sp", STACK); e.writeRegister("ra", STOP | 1L); e.writeRegister("pc", ENTRY);
        e.writeRegister("a0", handle); e.writeRegister("a1", n);
        List<String> calls = new ArrayList<>(); int steps = 0; boolean done = false;
        for (int step = 0; step < 40000; step++) {
            long pc = reg(e, "pc"), base = pc & ~1L;
            if (base == STOP) { done = true; break; }
            if (base == FS_STUB) {
                long a0 = reg(e, "a0"), a1 = reg(e, "a1"), a2 = reg(e, "a2"), a3 = reg(e, "a3");
                long fn = r32(e, reg(e, "sp") + 16);
                calls.add(String.format("(h=%x,a=%x,c=%x,h2=%x,fn=%x)", a0, a1, a2, a3, fn));
                steps++;
                long result = (failAt != 0 && steps >= failAt) ? 0 : 1;
                long ra = reg(e, "ra");
                e.writeRegister("v0", result); e.writeRegister("pc", ra & ~1L);
                continue;
            }
            if (!e.step(monitor)) throw new Exception(String.format("stopped at %08x: %s", pc, e.getLastError()));
        }
        if (!done) throw new Exception("no return");
        String shown = calls.size() <= 4 ? calls.toString() : calls.subList(0, 3) + "..." + calls.get(calls.size() - 1);
        println(String.format("DIR-SEEK handle=%d n=%d failAt=%d ret=%d calls=%d %s", handle, n, failAt, reg(e, "v0") & 0xff, calls.size(), shown));
    }

    @Override public void run() throws Exception {
        Memory m = currentProgram.getMemory();
        MemoryBlock b = m.createInitializedBlock("probe_ram", addr(RAM), new ByteArrayInputStream(new byte[(int) RAM_SIZE]), RAM_SIZE, monitor, false);
        b.setRead(true); b.setWrite(true); b.setExecute(true);
        EmulatorHelper e = new EmulatorHelper(currentProgram);
        try {
            e.registerCallOtherCallback("setISAMode", new BreakCallBack() { @Override public boolean pcodeCallback(PcodeOpRaw op) { return true; } });
            e.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            runCase(e, 1, 1, 0);
            runCase(e, 1, 2, 0);
            runCase(e, 1, 10, 0);
            runCase(e, 5, 3, 0);
            runCase(e, 1, 0, 0);
            runCase(e, 1, 10, 4);
            println("SYNTHETIC: file-system stub 0xbfc16a2c results (success unless failAt); RAM zero-filled");
        } finally { e.dispose(); }
    }
}
