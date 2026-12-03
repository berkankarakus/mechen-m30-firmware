import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

/** Execute the real music.ap elapsed-time formatter with only UI dispatch stubbed. */
public class RunMusicCounterFormatProbe extends GhidraScript {
    private static final long ENTRY = 0x40114e00L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc14000L;
    private static final int RAM_SIZE = 0x8000;
    private static final long STACK = RAM + RAM_SIZE - 0x100;
    private static final long DURATION = 0x9fc1541cL;
    private static final long ELAPSED = 0x9fc15420L;
    private static final long UI_DISPATCH = 0xbfc16404L;
    private static final int MAX_STEPS = 2000;

    private static final class Dispatch {
        private final int identifier;
        private final long[] arguments;
        private final byte[] payload;

        private Dispatch(int identifier, long[] arguments, byte[] payload) {
            this.identifier = identifier;
            this.arguments = arguments;
            this.payload = payload;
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

    private byte[] read(EmulatorHelper emulator, long address, int size) throws Exception {
        return emulator.readMemory(addr(address), size);
    }

    private long word(EmulatorHelper emulator, long address) throws Exception {
        byte[] bytes = read(emulator, address, 4);
        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    private void putWord(EmulatorHelper emulator, long address, long value) throws Exception {
        emulator.writeMemory(addr(address), new byte[] {
            (byte)value,
            (byte)(value >>> 8),
            (byte)(value >>> 16),
            (byte)(value >>> 24)
        });
    }

    private void mapRam(Memory memory) throws Exception {
        MemoryBlock block = memory.getBlock(addr(RAM));
        if (block == null) {
            block = memory.createInitializedBlock(
                "music_counter_probe_ram",
                addr(RAM),
                new ByteArrayInputStream(new byte[RAM_SIZE]),
                RAM_SIZE,
                monitor,
                false
            );
        }

        block.setRead(true);
        block.setWrite(true);
        block.setExecute(true);
    }

    private List<Dispatch> runCase(
        EmulatorHelper emulator,
        long elapsedMilliseconds,
        long durationMilliseconds,
        int outputMode
    ) throws Exception {
        putWord(emulator, DURATION, durationMilliseconds);
        putWord(emulator, ELAPSED, elapsedMilliseconds);
        putWord(emulator, RAM + 0x100, 0);

        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("s1", 0);
        emulator.writeRegister("a0", 0);
        emulator.writeRegister("a1", RAM + 0x100);
        emulator.writeRegister("a2", outputMode);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("pc", ENTRY);

        List<Dispatch> dispatches = new ArrayList<>();
        for (int step = 0; step < MAX_STEPS; step++) {
            long pc = reg(emulator, "pc") & ~1L;
            if (pc == STOP) {
                int expectedDispatches = outputMode == 0 ? 2 : 1;
                require(dispatches.size() == expectedDispatches,
                    "expected " + expectedDispatches + " UI dispatches, got " + dispatches.size());
                return dispatches;
            }

            if (pc == UI_DISPATCH) {
                long payloadAddress = reg(emulator, "a1");
                int payloadSize = (int)Math.min(reg(emulator, "a3"), 8);
                dispatches.add(new Dispatch(
                    (int)(word(emulator, reg(emulator, "a0")) & 0xffff),
                    new long[] {
                        reg(emulator, "a0"),
                        payloadAddress,
                        reg(emulator, "a2"),
                        reg(emulator, "a3")
                    },
                    read(emulator, payloadAddress, payloadSize)
                ));
                long returnAddress = reg(emulator, "ra");
                require((returnAddress & 1L) == 1L,
                    "UI service return address lost MIPS16 tag");
                emulator.writeRegister("v0", 0);
                emulator.writeRegister("pc", returnAddress & ~1L);
                continue;
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "formatter stopped at 0x%08x: %s",
                    pc,
                    emulator.getLastError()
                ));
            }
        }

        throw new Exception("formatter exceeded the instruction limit");
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 0, "this probe takes no arguments");
        mapRam(currentProgram.getMemory());

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });

            Register isa = currentProgram.getRegister("ISA_MODE");
            emulator.setContextRegister(isa, BigInteger.ONE);

            List<Dispatch> timeDispatches = runCase(emulator, 83_000, 372_300_000, 0);
            Dispatch elapsedTime = timeDispatches.get(0);
            Dispatch durationTime = timeDispatches.get(1);
            require(elapsedTime.identifier == 0x4000,
                "elapsed-time identifier changed: " + elapsedTime.identifier);
            require(durationTime.identifier == 0x4001,
                "duration identifier changed: " + durationTime.identifier);
            require(elapsedTime.arguments[2] == 1 && elapsedTime.arguments[3] == 4,
                "elapsed-time dispatch arguments changed");
            require(durationTime.arguments[2] == 1 && durationTime.arguments[3] == 4,
                "duration dispatch arguments changed");
            require(elapsedTime.payload.length == 4 && durationTime.payload.length == 4,
                "formatted time payload width changed");
            require(matches(elapsedTime.payload, 0, 0, 1, 23),
                "83 seconds formatted unexpectedly: " + toHex(elapsedTime.payload));
            require(matches(durationTime.payload, 103, 0, 25, 0),
                "372300 seconds formatted unexpectedly: " + toHex(durationTime.payload));

            List<Dispatch> maximumTimeDispatches = runCase(emulator, 0xffffffffL, 0xffffffffL, 0);
            Dispatch maximumTime = maximumTimeDispatches.get(0);
            require(matches(maximumTime.payload, 0xa9, 0x04, 2, 47),
                "unsigned 32-bit maximum did not preserve the u16 hour field: "
                    + toHex(maximumTime.payload));

            List<Dispatch> progressDispatches = runCase(emulator, 400_000, 372_300, 1);
            Dispatch pastDuration = progressDispatches.get(0);
            require(pastDuration.identifier == 0x5000,
                "progress dispatch identifier changed: " + pastDuration.identifier);
            require(pastDuration.arguments[2] == 1 && pastDuration.arguments[3] == 6,
                "progress dispatch arguments changed");
            require(pastDuration.payload.length == 6,
                "progress payload width changed: " + pastDuration.payload.length);

            long rawProgress = (pastDuration.payload[0] & 0xffL)
                | ((pastDuration.payload[1] & 0xffL) << 8)
                | ((pastDuration.payload[2] & 0xffL) << 16)
                | ((pastDuration.payload[3] & 0xffL) << 24);
            require(rawProgress == 372,
                String.format("elapsed time was not clamped to duration: %d", rawProgress));

            println(String.format(
                "MUSIC COUNTER FORMAT PASS elapsed-ms=83000 duration-ms=372300000 "
                    + "time-id=0x%04x time-payload=%s overrun-ms=400000 "
                    + "max-ms=4294967295 max-time-payload=%s duration-ms=372300 "
                    + "progress-id=0x%04x progress-seconds=%d "
                    + "ui-dispatch=synthetic firmware-code=real",
                elapsedTime.identifier,
                toHex(elapsedTime.payload),
                toHex(maximumTime.payload),
                pastDuration.identifier,
                rawProgress
            ));
        }
        finally {
            emulator.dispose();
        }
    }

    private String toHex(byte[] bytes) {
        StringBuilder value = new StringBuilder();
        for (byte item : bytes) {
            if (value.length() > 0) {
                value.append(' ');
            }
            value.append(String.format("%02x", item & 0xff));
        }

        return value.toString();
    }

    private boolean matches(byte[] actual, int... expected) {
        if (actual.length != expected.length) {
            return false;
        }

        for (int index = 0; index < actual.length; index++) {
            if ((actual[index] & 0xff) != expected[index]) {
                return false;
            }
        }

        return true;
    }
}
