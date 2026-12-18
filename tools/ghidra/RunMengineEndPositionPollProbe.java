import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;

/** Execute the stock/community end-position decision in the real resident MIPS16 code. */
public class RunMengineEndPositionPollProbe extends GhidraScript {
    private static final long ENTRY = 0xbfc11504L;
    private static final long COMMAND_DISPATCH = 0xbfc11cc4L;
    private static final long FILE_SWITCH = 0x60191368L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc15000L;
    private static final int RAM_SIZE = 0x7000;
    private static final long STACK = 0x9fc1bff0L;
    private static final long ENGINE_STATE_POINTER = 0x9fc15eccL;
    private static final long ENGINE_STATE = RAM + 0x1000L;
    private static final long SECOND_BLOCK_POINTER = 0x9fc15ec8L;
    private static final long SECOND_BLOCK = RAM + 0x1200L;
    private static final long POSITION_POINTER = 0x9fc15ed0L;
    private static final long POSITION = RAM + 0x1100L;
    private static final long TOTAL_TIME = 0x9fc15c9cL;
    private static final long MMIO = 0xc0160050L;
    private static final int TOTAL = 20000;
    private static final int WINDOW = 5000;
    private static final int STEP = 250;

    private static final class PollCase {
        private final String name;
        private final int engineState;
        private final int position;
        private final int mmioFlags;
        private final int selector;
        private final boolean transitionExpected;
        private final int expectedPosition;

        private PollCase(
            String name,
            int engineState,
            int position,
            int mmioFlags,
            int selector,
            boolean transitionExpected,
            int expectedPosition
        ) {
            this.name = name;
            this.engineState = engineState;
            this.position = position;
            this.mmioFlags = mmioFlags;
            this.selector = selector;
            this.transitionExpected = transitionExpected;
            this.expectedPosition = expectedPosition;
        }
    }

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

    private int readByte(EmulatorHelper emulator, long at) throws Exception {
        return emulator.readMemory(addr(at), 1)[0] & 0xff;
    }

    private long readWord(EmulatorHelper emulator, long at) throws Exception {
        byte[] bytes = emulator.readMemory(addr(at), 4);
        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    private void writeByte(EmulatorHelper emulator, long at, int value) throws Exception {
        emulator.writeMemory(addr(at), new byte[] {(byte)value});
    }

    private void writeWord(EmulatorHelper emulator, long at, long value) throws Exception {
        emulator.writeMemory(addr(at), new byte[] {
            (byte)value,
            (byte)(value >>> 8),
            (byte)(value >>> 16),
            (byte)(value >>> 24)
        });
    }

    private void returnFromCall(EmulatorHelper emulator, int result) throws Exception {
        long returnAddress = reg(emulator, "ra");
        require((returnAddress & 1L) == 1L,
            String.format("MIPS16 return address lost ISA tag: 0x%08x", returnAddress));
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
    }

    private void runCase(String variant, PollCase pollCase) throws Exception {
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        int[] transitionCalls = {0};
        long[] transitionArguments = {-1, -1, -1};
        boolean returned = false;
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);

            emulator.writeMemory(addr(RAM), new byte[RAM_SIZE]);
            writeWord(emulator, ENGINE_STATE_POINTER, ENGINE_STATE);
            writeByte(emulator, ENGINE_STATE, pollCase.engineState);
            writeByte(emulator, ENGINE_STATE + 2, pollCase.selector);
            writeByte(emulator, ENGINE_STATE + 6, 0);
            writeWord(emulator, SECOND_BLOCK_POINTER, SECOND_BLOCK);
            writeByte(emulator, SECOND_BLOCK + 9, 0);
            writeWord(emulator, POSITION_POINTER, POSITION);
            writeWord(emulator, POSITION, pollCase.position);
            writeWord(emulator, TOTAL_TIME, TOTAL);
            writeWord(emulator, MMIO, pollCase.mmioFlags);

            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", 0);
            emulator.writeRegister("a1", 0);
            emulator.writeRegister("a2", 0);
            emulator.writeRegister("a3", 0);
            emulator.writeRegister("pc", ENTRY);

            for (int step = 0; step < 10000; step++) {
                long pc = reg(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }

                if (pc == COMMAND_DISPATCH) {
                    require(reg(emulator, "a1") == 0x1c,
                        pollCase.name + ": unexpected command id " + reg(emulator, "a1"));
                    long output = reg(emulator, "a2");
                    writeWord(emulator, output, 0);
                    writeWord(emulator, output + 4, pollCase.position);
                    returnFromCall(emulator, 0);
                    continue;
                }

                if (pc == FILE_SWITCH) {
                    transitionArguments[0] = reg(emulator, "a0");
                    transitionArguments[1] = reg(emulator, "a1");
                    transitionArguments[2] = reg(emulator, "a2");
                    transitionCalls[0]++;
                    returnFromCall(emulator, 0);
                    continue;
                }

                if (!currentProgram.getMemory().contains(addr(pc))) {
                    throw new Exception(String.format(
                        "%s/%s reached unmapped code at 0x%08x", variant, pollCase.name, pc));
                }
                if (!emulator.step(monitor)) {
                    throw new Exception(String.format("%s/%s stopped at 0x%08x: %s",
                        variant, pollCase.name, pc, emulator.getLastError()));
                }
            }

            require(returned, variant + "/" + pollCase.name + ": poller did not return");
            require(readWord(emulator, POSITION) == pollCase.expectedPosition,
                variant + "/" + pollCase.name + ": position=" + readWord(emulator, POSITION));
            require(transitionCalls[0] == (pollCase.transitionExpected ? 1 : 0),
                variant + "/" + pollCase.name + ": transition calls=" + transitionCalls[0]);
            if (pollCase.transitionExpected) {
                int expectedRequestedMode = pollCase.selector == 0 ? 0
                    : (pollCase.selector == 1 ? 2 : 3);
                int expectedSwitchMode = pollCase.selector <= 1 ? 4 : 3;
                require(transitionArguments[0] == 0
                        && transitionArguments[1] == expectedSwitchMode
                        && transitionArguments[2] == expectedRequestedMode,
                    variant + "/" + pollCase.name + ": unexpected file-switch arguments");
            }

            println(String.format(
                "MENGINE END-POSITION CASE variant=%s name=%s state=%d position=%d mmio=%02x selector=%d result-position=%d transition=%d",
                variant,
                pollCase.name,
                pollCase.engineState,
                pollCase.position,
                pollCase.mmioFlags,
                pollCase.selector,
                readWord(emulator, POSITION),
                transitionCalls[0]));
        } finally {
            emulator.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        if (getScriptArgs().length != 1) {
            throw new Exception("usage: RunMengineEndPositionPollProbe.java stock|community");
        }
        String variant = getScriptArgs()[0];
        require(variant.equals("stock") || variant.equals("community"),
            "variant must be stock or community");

        Memory memory = currentProgram.getMemory();
        MemoryBlock ram = memory.getBlock(addr(RAM));
        if (ram == null) {
            ram = memory.createInitializedBlock("mengine_end_position_probe_ram", addr(RAM),
                new ByteArrayInputStream(new byte[RAM_SIZE]), RAM_SIZE, monitor, false);
            ram.setRead(true);
            ram.setWrite(true);
        }

        MemoryBlock mmio = memory.getBlock(addr(MMIO));
        if (mmio == null) {
            mmio = memory.createInitializedBlock("mengine_end_position_probe_mmio", addr(MMIO),
                new ByteArrayInputStream(new byte[4]), 4, monitor, false);
            mmio.setRead(true);
            mmio.setWrite(true);
        }

        PollCase[] cases = {
            new PollCase("before-window", 2, TOTAL - WINDOW - 1, 0, 0, true,
                TOTAL - WINDOW - 1),
            new PollCase("window-start-state-four", 4, TOTAL - WINDOW, 0, 0, false,
                TOTAL - WINDOW + STEP),
            new PollCase("at-total", 2, TOTAL, 0, 0, variant.equals("stock"),
                variant.equals("stock") ? TOTAL : TOTAL),
            new PollCase("mmio-bit-set", 2, TOTAL - 1000, 8, 0,
                variant.equals("community"),
                variant.equals("community") ? TOTAL - 1000 : TOTAL - 1000 + STEP),
            new PollCase("mmio-other-bit-only", 2, TOTAL - 1000, 0x10, 0,
                false, TOTAL - 1000 + STEP),
            new PollCase("mmio-bit3-plus-other", 2, TOTAL - 1000, 0x18, 0,
                variant.equals("community"),
                variant.equals("community") ? TOTAL - 1000 : TOTAL - 1000 + STEP),
            new PollCase("selector-one", 2, TOTAL - 1000, 0, 1, true, TOTAL - 1000),
            new PollCase("selector-two", 2, TOTAL - 1000, 0, 2, true, TOTAL - 1000),
            new PollCase("selector-three", 2, TOTAL - 1000, 0, 3, true, TOTAL - 1000),
            new PollCase("selector-high-bit", 2, TOTAL - 1000, 0, 0xff, true, TOTAL - 1000)
        };

        for (PollCase pollCase : cases) {
            runCase(variant, pollCase);
        }

        println("MENGINE END-POSITION P-CODE PASS variant=" + variant
            + " cases=" + cases.length + " command=synthetic mmio=synthetic file-switch=recorded");
    }

}
