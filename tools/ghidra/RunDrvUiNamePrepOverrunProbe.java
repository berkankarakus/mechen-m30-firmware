import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * drv_ui FUN_30009070 (marquee name preparation, UTF-16 branch) on a synthetic 50-byte name slot.
 * Real: the extracted function bytes (flat map 0x30000000). Synthetic: the text buffer (eight
 * 50-byte slots as in the browser's row page), the parameter block, the state structure at
 * 0x9fc0be24 and the copy stub 0xbfc09c00, which only copies eight bytes here.
 * Records which bytes of the slot and of the following slot the function writes for names whose
 * terminator sits at different offsets.
 */
public class RunDrvUiNamePrepOverrunProbe extends GhidraScript {
    private static final long ENTRY = 0x30009070L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc0b000L;
    private static final int RAM_SIZE = 0x2000;
    private static final long PARAM = RAM + 0x100;
    private static final long ITEM = RAM + 0x200;
    private static final long BUFFER = RAM + 0x400;
    private static final long STACK = RAM + 0x1ff0;
    private static final long COPY_STUB = 0xbfc09c00L;
    private static final int SLOT = 50;
    private static final int SLOTS = 8;
    private static final byte SENTINEL = (byte) 0xAA;

    private Address addr(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private long reg(EmulatorHelper emu, String name) throws Exception {
        return emu.readRegister(name).longValue() & 0xffffffffL;
    }

    private void require(boolean condition, String message) throws Exception {
        if (!condition) throw new Exception(message);
    }

    private String hex(byte[] data, int from, int to) {
        StringBuilder sb = new StringBuilder();
        for (int i = from; i < to; i++) sb.append(String.format("%02x", data[i] & 255));
        return sb.toString();
    }

    private byte[] runCase(int terminatorOffset) throws Exception {
        Memory memory = currentProgram.getMemory();
        memory.setBytes(addr(RAM), new byte[RAM_SIZE]);
        byte[] buffer = new byte[SLOT * SLOTS];
        Arrays.fill(buffer, SENTINEL);
        for (int i = 0; i < terminatorOffset; i += 2) {      // name units 'A'..: nonzero
            buffer[i] = (byte) ('A' + (i / 2) % 26);
            buffer[i + 1] = 0;
        }
        if (terminatorOffset >= 0 && terminatorOffset + 1 < buffer.length) {
            buffer[terminatorOffset] = 0;
            buffer[terminatorOffset + 1] = 0;
        }
        // the next slot starts with a visible pattern
        byte[] next = {'N', 0, 'E', 0, 'X', 0, 'T', 0};
        System.arraycopy(next, 0, buffer, SLOT, next.length);
        memory.setBytes(addr(BUFFER), buffer);
        memory.setBytes(addr(PARAM), new byte[] {
            (byte) BUFFER, (byte) (BUFFER >>> 8), (byte) (BUFFER >>> 16), (byte) (BUFFER >>> 24), 0x7f, 0, 0, 0
        });
        EmulatorHelper emu = new EmulatorHelper(currentProgram);
        try {
            emu.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override public boolean pcodeCallback(PcodeOpRaw op) { return true; }
            });
            emu.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            emu.writeRegister("sp", STACK);
            emu.writeRegister("ra", STOP | 1L);
            emu.writeRegister("a0", PARAM);
            emu.writeRegister("a1", ITEM);
            emu.writeRegister("a2", 0x02000001L);   // low half 1, bit 0x2000000 set, upper half 0x0200
            emu.writeRegister("a3", 0);
            emu.writeRegister("pc", ENTRY);
            long result = -1;
            boolean done = false;
            for (int step = 0; step < 20000; step++) {
                long pc = reg(emu, "pc") & ~1L;
                if (pc == STOP) { result = reg(emu, "v0"); done = true; break; }
                if (pc == COPY_STUB) {
                    long destination = reg(emu, "a0"), source = reg(emu, "a1"), length = reg(emu, "a2");
                    emu.writeMemory(addr(destination), emu.readMemory(addr(source), (int) length));
                    emu.writeRegister("v0", 0);
                    emu.writeRegister("pc", reg(emu, "ra") & ~1L);
                    emu.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
                    continue;
                }
                if (!emu.step(monitor)) {
                    throw new Exception(String.format("stopped at 0x%08x: %s", pc, emu.getLastError()));
                }
            }
            require(done, "step limit");
            require(result == 1, "unexpected return value " + result);
            byte[] after = emu.readMemory(addr(BUFFER), buffer.length);
            long textPointer = (emu.readMemory(addr(0x9fc0be24L), 4)[0] & 255L)
                | ((emu.readMemory(addr(0x9fc0be24L), 4)[1] & 255L) << 8);
            println(String.format("  terminator at byte %d: text pointer low=0x%04x", terminatorOffset, textPointer & 0xffff));
            List<Integer> changed = new ArrayList<>();
            for (int i = 0; i < buffer.length; i++) if (after[i] != buffer[i]) changed.add(i);
            println(String.format("  changed bytes: %s", changed));
            println(String.format("  slot tail %d..%d after: %s ; next slot start after: %s",
                SLOT - 8, SLOT, hex(after, SLOT - 8, SLOT), hex(after, SLOT, SLOT + 8)));
            return after;
        } finally {
            emu.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        currentProgram.getMemory().createInitializedBlock("name_prep_ram", addr(RAM),
            new ByteArrayInputStream(new byte[RAM_SIZE]), RAM_SIZE, monitor, false).setWrite(true);
        int[] terminators = {20, 40, 44, 46, 48};
        for (int terminator : terminators) {
            println("CASE terminator offset " + terminator);
            byte[] after = runCase(terminator);
            // decompile contract: ' ' 0 ' ' 0 0 0 at terminator.. terminator+5
            byte[] expected = {0x20, 0, 0x20, 0, 0, 0};
            for (int i = 0; i < expected.length; i++) {
                require(after[terminator + i] == expected[i],
                    String.format("terminator %d: byte +%d is %02x, expected %02x", terminator, i,
                        after[terminator + i] & 255, expected[i]));
            }
            boolean overrun = terminator + expected.length > SLOT;
            boolean touchedNext = !Arrays.equals(Arrays.copyOfRange(after, SLOT, SLOT + 8),
                new byte[] {'N', 0, 'E', 0, 'X', 0, 'T', 0});
            require(overrun == touchedNext, "slot overrun prediction does not match the observation");
            println(String.format("  slot overrun beyond byte %d: %s", SLOT, overrun));
        }
        println("DRV_UI NAME PREP OVERRUN P-CODE PASS terminators=20,40,44,46,48 writes=terminator..+5 next-slot-overrun-when-terminator>44");
    }
}
