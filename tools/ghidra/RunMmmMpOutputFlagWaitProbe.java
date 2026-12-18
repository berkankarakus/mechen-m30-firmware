import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;

/** Execute mmm_mp.al's near-end poll of MMIO bit 3 with synthetic services. */
public class RunMmmMpOutputFlagWaitProbe extends GhidraScript {
    private static final long ENTRY = 0x68112d00L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc00000L;
    private static final int RAM_SIZE = 0x20000;
    private static final long HANDLE = 0x9fc18000L;
    private static final long COUNTER = 0x9fc13b08L;
    private static final long MMIO = 0xc0160000L;
    private static final int MMIO_SIZE = 0x100;
    private static final long QUERY_STUB = 0xbfc13944L;
    private static final long SLEEP_STUB = 0xbfc1394cL;

    private Address addr(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private void require(boolean condition, String message) throws Exception {
        if (!condition) {
            throw new Exception(message);
        }
    }

    private long reg(EmulatorHelper emulator, String name) throws Exception {
        return emulator.readRegister(name).longValue() & 0xffffffffL;
    }

    private long readWord(EmulatorHelper emulator, long location) throws Exception {
        byte[] bytes = emulator.readMemory(addr(location), 4);
        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    private void writeWord(EmulatorHelper emulator, long location, long value)
        throws Exception {
        emulator.writeMemory(addr(location), new byte[] {
            (byte)value,
            (byte)(value >>> 8),
            (byte)(value >>> 16),
            (byte)(value >>> 24)
        });
    }

    private void returnFromStub(EmulatorHelper emulator) throws Exception {
        long returnAddress = reg(emulator, "ra");
        require((returnAddress & 1L) == 1L,
            String.format("external call lost MIPS16 tag: 0x%08x", returnAddress));
        emulator.writeRegister("v0", 0);
        emulator.writeRegister("pc", returnAddress & ~1L);
    }

    private void runCase(
        String name,
        int queryState,
        int counterBefore,
        int initialMmio,
        int setBitAfterSleeps,
        int expectedSleeps
    ) throws Exception {
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        int[] sleepCalls = {0};
        int[] queryCalls = {0};
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw operation) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"),
                BigInteger.ONE);
            emulator.writeMemory(addr(RAM), new byte[RAM_SIZE]);
            emulator.writeMemory(addr(MMIO), new byte[MMIO_SIZE]);
            writeWord(emulator, HANDLE + 0x160, 1);
            writeWord(emulator, COUNTER, counterBefore);
            writeWord(emulator, MMIO + 0x50, initialMmio);
            emulator.writeRegister("sp", RAM + RAM_SIZE - 0x100L);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", HANDLE);
            emulator.writeRegister("pc", ENTRY);

            boolean returned = false;
            for (int step = 0; step < 2000; step++) {
                long pc = reg(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }

                if (pc == QUERY_STUB) {
                    require(reg(emulator, "a0") == 0 && reg(emulator, "a2") == 0
                            && reg(emulator, "a3") == 0x13,
                        name + ": unexpected state-query arguments");
                    writeWord(emulator, reg(emulator, "a1"), queryState);
                    queryCalls[0]++;
                    returnFromStub(emulator);
                    continue;
                }

                if (pc == SLEEP_STUB) {
                    require(reg(emulator, "a0") == 1 && reg(emulator, "a3") == 0x31,
                        name + ": unexpected sleep arguments");
                    sleepCalls[0]++;
                    if (sleepCalls[0] == setBitAfterSleeps) {
                        writeWord(emulator, MMIO + 0x50, 8);
                    }
                    returnFromStub(emulator);
                    continue;
                }

                if (!emulator.step(monitor)) {
                    throw new Exception(String.format("%s stopped at %08x: %s",
                        name, pc, emulator.getLastError()));
                }
            }

            require(returned, name + " did not return");
            require(sleepCalls[0] == expectedSleeps,
                name + ": sleep count=" + sleepCalls[0]);
            require(queryCalls[0] == 1,
                name + ": expected one state query, got " + queryCalls[0]);
            println(String.format(
                "MMM_MP OUTPUT FLAG CASE name=%s state=%d counter-before=%d mmio-before=%02x sleeps=%d mmio-after=%02x",
                name, queryState, counterBefore, initialMmio, sleepCalls[0],
                readWord(emulator, MMIO + 0x50)));
        } finally {
            emulator.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 0,
            "RunMmmMpOutputFlagWaitProbe.java takes no arguments");
        Memory memory = currentProgram.getMemory();
        memory.createInitializedBlock("output_flag_probe_ram", addr(RAM),
            new ByteArrayInputStream(new byte[RAM_SIZE]), RAM_SIZE, monitor, false)
            .setWrite(true);
        memory.createInitializedBlock("output_flag_probe_mmio", addr(MMIO),
            new ByteArrayInputStream(new byte[MMIO_SIZE]), MMIO_SIZE, monitor, false)
            .setWrite(true);

        runCase("bit-set-immediately", 2, 0x37, 8, -1, 0);
        runCase("bit-arrives-after-three-sleeps", 2, 0x37, 0, 3, 3);
        runCase("bit-remains-clear-timeout", 2, 0x37, 0, -1, 10);
        runCase("state-zero-lower-counter-threshold", 0, 0x32, 8, -1, 0);
        runCase("below-active-state-threshold", 2, 0x36, 0, -1, 0);
        println("MMM_MP OUTPUT FLAG WAIT P-CODE PASS cases=5 synthetic=state-query,sleep,MMIO");
    }
}
