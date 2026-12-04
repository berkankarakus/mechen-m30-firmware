import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;

/** Execute the real music resident timer callback that advances the EOF counter. */
public class RunMusicEofCounterProbe extends GhidraScript {
    private static final long ENTRY = 0xbfc16818L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc14000L;
    private static final int RAM_SIZE = 0x8000;
    private static final long STACK = RAM + RAM_SIZE - 0x100L;
    private static final long EOF_COUNTER = 0x9fc15414L;
    private static final long STATUS_QUALIFIER = 0x9fc15415L;
    private static final long COUNTER_PHASE = 0x9fc15438L;
    private static final long EVENT_FLAGS = 0x9fc15418L;
    private static final long STATUS_FLAGS = 0x9fc15580L;
    private static final long PLAY_STATUS = 0x9fc156ccL;
    private static final long TIMER_CALLBACK_POINTER = 0x40095080L;
    private static final String EXPECTED_SHA256 =
        "662e379602707a9c4b0dcd6b94b591dd77c2b5f7a557fcb03b8c2a5c9b1baac3";

    private Address address(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private void require(boolean condition, String message) throws Exception {
        if (!condition) {
            throw new Exception(message);
        }
    }

    private long readRegister(EmulatorHelper emulator, String name) throws Exception {
        return emulator.readRegister(name).longValue() & 0xffffffffL;
    }

    private int readByte(EmulatorHelper emulator, long location) throws Exception {
        return emulator.readMemory(address(location), 1)[0] & 0xff;
    }

    private long readWord(EmulatorHelper emulator, long location) throws Exception {
        byte[] bytes = emulator.readMemory(address(location), 4);

        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    private void writeByte(EmulatorHelper emulator, long location, int value)
        throws Exception {
        emulator.writeMemory(address(location), new byte[] {(byte)value});
    }

    private void writeWord(EmulatorHelper emulator, long location, long value)
        throws Exception {
        emulator.writeMemory(address(location), new byte[] {
            (byte)value,
            (byte)(value >>> 8),
            (byte)(value >>> 16),
            (byte)(value >>> 24)
        });
    }

    private long readProgramWord(long location) throws Exception {
        byte[] bytes = new byte[4];
        currentProgram.getMemory().getBytes(address(location), bytes);

        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    private String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder value = new StringBuilder();

        for (byte item : digest) {
            value.append(String.format("%02x", item & 0xff));
        }

        return value.toString();
    }

    private void mapRam(Memory memory) throws Exception {
        MemoryBlock block = memory.getBlock(address(RAM));
        if (block == null) {
            block = memory.createInitializedBlock(
                "music_eof_counter_probe_ram",
                address(RAM),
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

    private void verifyInput() throws Exception {
        require(getScriptArgs().length == 1, "usage: RunMusicEofCounterProbe.java MUSIC.AP");
        Path input = Path.of(getScriptArgs()[0]);
        require(sha256(Files.readAllBytes(input)).equals(EXPECTED_SHA256),
            "music.ap SHA-256 mismatch");

        long[] locations = {
            0xbfc168a0L,
            0xbfc168a4L,
            0xbfc168a8L,
            0xbfc168acL,
            0xbfc168b0L,
            0xbfc168b4L,
            TIMER_CALLBACK_POINTER
        };
        long[] expected = {
            0x9fc15438L,
            0x9fc15418L,
            0x9fc15580L,
            0x9fc156ccL,
            0x9fc15415L,
            EOF_COUNTER,
            ENTRY + 1
        };

        for (int index = 0; index < locations.length; index++) {
            long actual = readProgramWord(locations[index]);
            require(actual == expected[index], String.format(
                "resident timer literal at 0x%08x changed: 0x%08x",
                locations[index],
                actual
            ));
        }
    }

    private void invoke(EmulatorHelper emulator) throws Exception {
        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("s1", 0);
        emulator.writeRegister("pc", ENTRY);

        for (int step = 0; step < 1000; step++) {
            long pc = readRegister(emulator, "pc") & ~1L;
            if (pc == STOP) {
                return;
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "timer callback stopped at 0x%08x: %s",
                    pc,
                    emulator.getLastError()
                ));
            }
        }

        throw new Exception("timer callback exceeded the instruction limit");
    }

    private void initialize(
        EmulatorHelper emulator,
        int status,
        int counter,
        int gate,
        long auxiliaryFlags
    )
        throws Exception {
        writeByte(emulator, EOF_COUNTER, counter);
        writeByte(emulator, STATUS_QUALIFIER, gate);
        writeByte(emulator, COUNTER_PHASE, 0);
        writeByte(emulator, PLAY_STATUS, status);
        writeWord(emulator, EVENT_FLAGS, 0);
        writeWord(emulator, STATUS_FLAGS, auxiliaryFlags);
    }

    private void runCase(
        EmulatorHelper emulator,
        int status,
        int initialCounter,
        int gate,
        long auxiliaryFlags,
        int expectedCounter,
        long expectedStatusFlags
    ) throws Exception {
        initialize(emulator, status, initialCounter, gate, auxiliaryFlags);

        for (int tick = 1; tick <= 3; tick++) {
            invoke(emulator);
            require(readByte(emulator, EOF_COUNTER) == initialCounter,
                "counter changed before the four-callback phase wrapped");
            require(readByte(emulator, COUNTER_PHASE) == tick,
                "timer callback phase did not advance once");
            require((readWord(emulator, EVENT_FLAGS) & 0x200L) != 0,
                "timer callback did not set event flag 0x200");
        }

        invoke(emulator);
        require(readByte(emulator, COUNTER_PHASE) == 0,
            "timer callback phase did not wrap after four callbacks");
        long eventFlags = readWord(emulator, EVENT_FLAGS);
        int actualCounter = readByte(emulator, EOF_COUNTER);
        require(actualCounter == expectedCounter,
            String.format("counter mismatch gate=%d status=%d counter=%d expected=%d "
                + "phase=%d event-flags=%08x status-flags=%08x",
                gate, status, actualCounter, expectedCounter,
                readByte(emulator, COUNTER_PHASE), eventFlags,
                readWord(emulator, STATUS_FLAGS)));

        require((eventFlags & 0x200L) != 0,
            "timer callback did not leave event flag 0x200 set");
        require(readWord(emulator, STATUS_FLAGS) == expectedStatusFlags,
            String.format("unexpected status flags for gate=%d status=%d aux=%08x: %08x",
                gate, status, auxiliaryFlags, readWord(emulator, STATUS_FLAGS)));
    }

    @Override
    public void run() throws Exception {
        verifyInput();
        mapRam(currentProgram.getMemory());

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(
                currentProgram.getRegister("ISA_MODE"),
                BigInteger.ONE
            );

            runCase(emulator, 0, 7, 0, 0, 7, 0x480);
            runCase(emulator, 1, 7, 1, 0, 7, 0x480);
            runCase(emulator, 2, 7, 1, 0, 7, 0x490);
            runCase(emulator, 3, 7, 0, 0, 7, 0x480);
            runCase(emulator, 3, 7, 1, 0, 7, 0x490);
            runCase(emulator, 3, 7, 1, 0x20, 7, 0x4b0);
            runCase(emulator, 4, 7, 0, 0, 8, 0x480);
            runCase(emulator, 4, 0xff, 0, 0, 0, 0x480);

            println("MUSIC EOF COUNTER P-CODE PASS callback=0xbfc16818 "
                + "phase-wrap=4 status4-increments=1 byte-counter-wrap=ff-to-00 "
                + "statuses0-3-increments=0 "
                + "status-flags=0x80|0x400 conditional-flag=0x10 "
                + "timer-period-ms=250 source=music.ap firmware-code=real "
                + "timer-registration=static");
            println("SYNTHETIC timer-service-registration=not-executed global-RAM=initialized");
        }
        finally {
            emulator.dispose();
        }
    }
}
