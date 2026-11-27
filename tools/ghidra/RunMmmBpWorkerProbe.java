// Execute the real MMM_BP worker callback through one bounded resident-call cycle.
// Resident operations are captured and returned with synthetic zero/no-effect semantics.
// Callback entry ABI is an explicit assumption: seed a0 with the registered context.
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

public class RunMmmBpWorkerProbe extends GhidraScript {
    private static final long ENTRY = 0xbfc27734L;
    private static final long STOP = 0x700400L;
    private static final long RAM = 0x9fc20000L;
    private static final int RAM_SIZE = 0x8000;
    private static final long CONTEXT = 0x9fc21b08L;
    private static final long HANDLE = 0x9fc25000L;
    private static final long SERVICE_19_1A = 0xbfc21a38L;
    private static final long SERVICE_31 = 0xbfc21a3cL;

    private Address addr(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private void require(boolean condition, String message) throws Exception {
        if (!condition) throw new Exception(message);
    }

    private long reg(EmulatorHelper emulator, String name) throws Exception {
        return emulator.readRegister(name).longValue() & 0xffffffffL;
    }

    private long isaMode(EmulatorHelper emulator, Register isa) {
        RegisterValue value = emulator.getContextRegister().getRegisterValue(isa);
        return value.getUnsignedValueIgnoreMask().longValue() & 1L;
    }

    private long readWord(EmulatorHelper emulator, long address) throws Exception {
        byte[] data = emulator.readMemory(addr(address), 4);
        return (data[0] & 255L) | ((data[1] & 255L) << 8)
            | ((data[2] & 255L) << 16) | ((data[3] & 255L) << 24);
    }

    private void writeWord(EmulatorHelper emulator, long address, long value) throws Exception {
        emulator.writeMemory(addr(address), new byte[] {
            (byte)value, (byte)(value >>> 8), (byte)(value >>> 16), (byte)(value >>> 24)
        });
    }

    private void returnFromMips16(EmulatorHelper emulator) throws Exception {
        long ra = reg(emulator, "ra");
        require((ra & 1L) == 1L,
            String.format("untagged MIPS16 return address 0x%08x", ra));
        emulator.writeRegister("pc", ra & ~1L);
    }

    @Override
    public void run() throws Exception {
        if (getScriptArgs().length != 0)
            throw new Exception("RunMmmBpWorkerProbe.java takes no arguments");

        Memory memory = currentProgram.getMemory();
        MemoryBlock ram = memory.getBlock(addr(RAM));
        if (ram == null) {
            ram = memory.createInitializedBlock("mmm_bp_worker_probe_ram", addr(RAM),
                new ByteArrayInputStream(new byte[RAM_SIZE]), RAM_SIZE, monitor, false);
        }
        require(ram.getStart().equals(addr(RAM)) && ram.getSize() == RAM_SIZE
                && "mmm_bp_worker_probe_ram".equals(ram.getName()),
            "refusing unexpected synthetic RAM block at 0x9fc20000");
        ram.setRead(true);
        ram.setWrite(true);
        ram.setExecute(true);

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        Register isa = currentProgram.getRegister("ISA_MODE");
        require(isa != null, "MIPS ISA_MODE context register was unavailable");
        List<String> calls = new ArrayList<>();
        int[] iterations = {0};
        boolean[] stoppedAtSecondReadRequest = {false};
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override public boolean pcodeCallback(PcodeOpRaw op) { return true; }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"),
                BigInteger.ONE);

            // Only fields needed by the real callback's idle loop are seeded.
            // param[0x10] is a synthetic handle returned in the earlier init probe.
            writeWord(emulator, CONTEXT + 0x40, HANDLE);
            writeWord(emulator, CONTEXT + 0x48, 0); // keep the worker loop active
            writeWord(emulator, CONTEXT + 0x1c, 0); // skip optional buffer path
            writeWord(emulator, CONTEXT + 0x80, 0);

            emulator.writeRegister("sp", RAM + RAM_SIZE - 0x100L);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("s0", 0);
            emulator.writeRegister("s1", 0);
            emulator.writeRegister("a0", CONTEXT);
            emulator.writeRegister("a1", 0);
            emulator.writeRegister("a2", 0);
            emulator.writeRegister("a3", 0);
            emulator.enableMemoryWriteTracking(true);
            emulator.writeRegister("pc", ENTRY);

            boolean returned = false;
            int steps = 0;
            for (; steps < 10000; steps++) {
                long pc = reg(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    require(isaMode(emulator, isa) == 1,
                        "worker return boundary was not in MIPS16 mode");
                    returned = true;
                    break;
                }
                if (pc == SERVICE_19_1A || pc == SERVICE_31) {
                    require(isaMode(emulator, isa) == 1,
                        String.format("resident boundary 0x%08x was not in MIPS16 mode", pc));
                    long a0 = reg(emulator, "a0");
                    long a1 = reg(emulator, "a1");
                    long a2 = reg(emulator, "a2");
                    long a3 = reg(emulator, "a3");
                    String call = String.format("target=%08x args=%08x,%08x,%08x,%08x",
                        pc, a0, a1, a2, a3);

                    if (pc == SERVICE_19_1A) {
                        require((a3 == 0x19 || a3 == 0x1a) && a0 == HANDLE
                                && a1 == 0 && a2 == 0,
                            "unexpected operation-0x19/0x1a buffer/argument tuple: " + call);
                        if (a3 == 0x19) {
                            iterations[0]++;
                            if (iterations[0] == 2) {
                                calls.add(call + " boundary=next-iteration");
                                stoppedAtSecondReadRequest[0] = true;
                                break;
                            }
                        }
                    } else {
                        require(a0 == 2 && a1 == 0 && a2 == 0 && a3 == 0x31,
                            "unexpected operation-0x31 wait tuple: " + call);
                    }

                    calls.add(call);
                    // The service is synthetic: preserve memory and return zero only.
                    emulator.writeRegister("v0", 0);
                    returnFromMips16(emulator);
                    require(isaMode(emulator, isa) == 1,
                        "synthetic resident return did not preserve MIPS16 mode");
                    continue;
                }
                if (!emulator.step(monitor)) {
                    throw new Exception(String.format("stopped at 0x%08x: %s",
                        pc, emulator.getLastError()));
                }
            }

            require(stoppedAtSecondReadRequest[0],
                "worker did not complete one resident-call cycle and loop to operation 0x19");
            require(!returned, "worker unexpectedly returned from its long-lived callback");
            require(calls.size() == 4, "unexpected callback resident-call count " + calls.size());
            require(calls.get(0).contains("args=9fc25000,00000000,00000000,00000019"),
                "first operation 0x19 did not receive context+0x40 handle");
            require(calls.get(1).contains("args=9fc25000,00000000,00000000,0000001a"),
                "operation 0x1a did not reuse context+0x40 handle");
            require(calls.get(2).contains("args=00000002,00000000,00000000,00000031"),
                "operation 0x31 arguments changed");
            require(calls.get(3).contains("boundary=next-iteration"),
                "did not stop at the next operation-0x19 boundary");
            require(readWord(emulator, CONTEXT + 0x40) == HANDLE,
                "synthetic resident responses changed the context handle");

            ghidra.program.model.address.AddressSetView writes =
                emulator.getTrackedMemoryWriteSet();
            require(writes != null, "Ghidra memory-write tracking was unavailable");
            for (String call : calls) println("MMM BP WORKER CALL " + call);
            println(String.format("MMM BP WORKER PCODE PASS entry=0x%08x steps=%d "
                + "cycle=0x19,0x1a,0x31 repeated-0x19=observed "
                + "buffer=ctx+0x40->%08x entry-abi=a0-context-assumed "
                + "resident-effects=no-effect-synthetic "
                + "scheduler=not-modeled tracked-write-bytes=%d",
                ENTRY, steps, HANDLE, writes.getNumAddresses()));
        } finally {
            emulator.dispose();
        }
    }
}
