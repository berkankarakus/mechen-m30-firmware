import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

/**
 * drv_dac.drv operations 1, 2 and 3 in MIPS16 p-code with the I2C write helper recorded.
 * Real: bank-A0 functions FUN_0000915c (op 2), FUN_000091e4 (op 3), FUN_0000926c (op 1).
 * Synthetic: the I2C write helper FUN_00009344 (far call 0x0b009344), which is recorded as
 * (device, byte0, byte1, byte2, count) and returns zero.  Bank far pointers 0x1b00xxxx are
 * resolved to the window address inside the mapped bank.
 */
public class RunDacVolumeOpsProbe extends GhidraScript {
    private static final long STOP = 0x700300L;
    private static final long STACK = 0x9fc17f00L;
    private static final long RAM = 0x9fc17000L;
    private static final int RAM_SIZE = 0x1000;
    private static final long OP2 = 0x915cL;
    private static final long OP3 = 0x91e4L;
    private static final long OP1 = 0x926cL;
    private static final long WRITE_HELPER = 0x0b009344L;

    private Address addr(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private long reg(EmulatorHelper emu, String name) throws Exception {
        return emu.readRegister(name).longValue() & 0xffffffffL;
    }

    private void require(boolean condition, String message) throws Exception {
        if (!condition) throw new Exception(message);
    }

    private static final class Write {
        final int device, b0, b1, b2, count;
        Write(int device, int b0, int b1, int b2, int count) {
            this.device = device; this.b0 = b0; this.b1 = b1; this.b2 = b2; this.count = count;
        }
        @Override public String toString() {
            return String.format("dev=0x%02x bytes=%02x,%02x,%02x n=%d", device, b0, b1, b2, count);
        }
        boolean same(Write o) {
            return device == o.device && b0 == o.b0 && b1 == o.b1 && b2 == o.b2 && count == o.count;
        }
    }

    private long execute(EmulatorHelper emu, long entry, int parameter, List<Write> writes) throws Exception {
        emu.writeRegister("sp", STACK);
        emu.writeRegister("ra", STOP | 1L);
        emu.writeRegister("a0", parameter);
        emu.writeRegister("a1", 0);
        emu.writeRegister("a2", 0);
        emu.writeRegister("a3", 0);
        emu.writeRegister("pc", entry);
        for (int step = 0; step < 20000; step++) {
            long pc = reg(emu, "pc") & ~1L;
            if (pc == STOP) return reg(emu, "v0");
            if (pc == WRITE_HELPER) {
                long sp = reg(emu, "sp");
                byte[] fifth = emu.readMemory(addr(sp + 0x10), 4);
                writes.add(new Write((int) reg(emu, "a0") & 0xff, (int) reg(emu, "a1") & 0xff,
                    (int) reg(emu, "a2") & 0xff, (int) reg(emu, "a3") & 0xff, fifth[0] & 0xff));
                emu.writeRegister("v0", 0);
                emu.writeRegister("pc", reg(emu, "ra") & ~1L);
                emu.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
                continue;
            }
            if ((pc & 0xffff0000L) == 0x1b000000L) {            // bank far pointer: window address
                emu.writeRegister("pc", pc & 0xfffeL);
                emu.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
                continue;
            }
            if (!emu.step(monitor)) {
                throw new Exception(String.format("stopped at 0x%08x: %s", pc, emu.getLastError()));
            }
        }
        throw new Exception("step limit");
    }

    private Write[] expectedOp2(int parameter) {
        int step = parameter < 0x1b ? parameter : ((parameter - 0x1a) >> 1) + 0x1a;
        int value = parameter == 0 ? 0xc0 : step;
        return new Write[] { new Write(0x34, 0x58, 0xea, 0xbd, 2), new Write(0xc0, 2, value, 0, 1) };
    }

    private Write[] expectedOp3(int parameter) {
        if (parameter == 0) return new Write[] { new Write(0x34, 0x56, 0xc0, 0, 2) };
        long scaled = ((long) (parameter * 0x3f) * 0x51eb851fL) >> 0x25;
        int word = (short) (((int) (scaled & 0xff)) * 0x10 - 0x800);
        return new Write[] { new Write(0x34, 0x56, (word >> 8) & 0xff, word & 0xff, 2) };
    }

    private void check(String label, List<Write> actual, Write[] expected) throws Exception {
        require(actual.size() == expected.length, label + ": write count " + actual.size() + " != " + expected.length);
        for (int i = 0; i < expected.length; i++) {
            require(actual.get(i).same(expected[i]),
                label + ": write " + i + " is " + actual.get(i) + ", expected " + expected[i]);
        }
    }

    @Override
    public void run() throws Exception {
        Memory memory = currentProgram.getMemory();
        memory.createInitializedBlock("dac_probe_ram", addr(RAM), new ByteArrayInputStream(new byte[RAM_SIZE]),
            RAM_SIZE, monitor, false).setWrite(true);
        int[] op2Parameters = {0, 1, 5, 26, 27, 28, 31, 40, 255};
        int[] op3Parameters = {0, 1, 50, 81, 100, 101, 255};
        EmulatorHelper emu = new EmulatorHelper(currentProgram);
        try {
            emu.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override public boolean pcodeCallback(PcodeOpRaw op) { return true; }
            });
            emu.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            for (int parameter : op2Parameters) {
                List<Write> writes = new ArrayList<>();
                long result = execute(emu, OP2, parameter, writes);
                require(result == 0, "op 2 returned " + result);
                check("op2(" + parameter + ")", writes, expectedOp2(parameter));
                println(String.format("DAC OP2 param=%d -> %s | %s", parameter, writes.get(0), writes.get(1)));
            }
            for (int parameter : op3Parameters) {
                List<Write> writes = new ArrayList<>();
                long result = execute(emu, OP3, parameter, writes);
                require(result == 0, "op 3 returned " + result);
                check("op3(" + parameter + ")", writes, expectedOp3(parameter));
                println(String.format("DAC OP3 param=%d -> %s", parameter, writes.get(0)));
            }
            int[] op1Parameters = {0, 40, 0x74, 0xaa};
            for (int parameter : op1Parameters) {
                List<Write> writes = new ArrayList<>();
                long result = execute(emu, OP1, parameter, writes);
                require(result == 1, "op 1 returned " + result);
                Write[] expected = new Write[3];
                System.arraycopy(expectedOp2(parameter), 0, expected, 0, 2);
                System.arraycopy(expectedOp3(parameter), 0, expected, 2, 1);
                check("op1(" + parameter + ")", writes, expected);

                if (parameter == 0) {
                    require(writes.get(0).same(new Write(0x34, 0x58, 0xea, 0xbd, 2)),
                        "op1(0) constant codec write changed");
                    require(writes.get(1).same(new Write(0xc0, 2, 0xc0, 0, 1)),
                        "op1(0) amplifier write changed");
                    require(writes.get(2).same(new Write(0x34, 0x56, 0xc0, 0, 2)),
                        "op1(0) codec gain write changed");
                }

                println(String.format(
                    "DAC OP1 param=%d -> %s | %s | %s, returns 1",
                    parameter,
                    writes.get(0),
                    writes.get(1),
                    writes.get(2)
                ));
            }
            println("DAC VOLUME OPS P-CODE PASS op1,op2,op3 i2c-helper=synthetic-recorded far-pointers=window");
        } finally {
            emu.dispose();
        }
    }
}
