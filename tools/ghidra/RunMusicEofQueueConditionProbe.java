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

/** Execute the real music loop's counter/progress gate for raising EOF event 0x200. */
public class RunMusicEofQueueConditionProbe extends GhidraScript {
    private static final long ENTRY = 0x4011508cL;
    private static final long CYCLE_CHECK = 0x40115328L;
    private static final long EVENT_POLL = 0xbfc16ae8L;
    private static final long EVENT_DISPATCH = 0x40194fa8L;
    private static final long PLAYBACK_EVENT_HANDLER = 0x400d4edcL;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc14000L;
    private static final int RAM_SIZE = 0x8000;
    private static final long STACK = RAM + RAM_SIZE - 0x100L;
    private static final long PLAY_STATUS = 0x9fc156ccL;
    private static final long EOF_COUNTER = 0x9fc15414L;
    private static final long LAST_PROGRESS = 0x9fc15424L;
    private static final long CURRENT_PROGRESS = 0x9fc15420L;
    private static final long EVENT_FLAGS = 0x9fc15418L;
    private static final long EVENT_FLAG_200 = 0x200L;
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

    private long register(EmulatorHelper emulator, String name) throws Exception {
        return emulator.readRegister(name).longValue() & 0xffffffffL;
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

    private long readWord(EmulatorHelper emulator, long location) throws Exception {
        byte[] bytes = emulator.readMemory(address(location), 4);

        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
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
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

    private void verifyInput() throws Exception {
        require(getScriptArgs().length == 1,
            "usage: RunMusicEofQueueConditionProbe.java MUSIC.AP");
        Path input = Path.of(getScriptArgs()[0]);
        require(EXPECTED_SHA256.equals(sha256(Files.readAllBytes(input))),
            "community music.ap SHA-256 mismatch");

        long[] poolAddresses = {
            0x40115300L,
            0x40115304L,
            0x40115308L,
            0x4011530cL,
            0x4011531cL
        };
        long[] expectedPoolValues = {
            PLAY_STATUS,
            EOF_COUNTER,
            LAST_PROGRESS,
            CURRENT_PROGRESS,
            EVENT_POLL + 1
        };

        for (int index = 0; index < poolAddresses.length; index++) {
            long actual = readProgramWord(poolAddresses[index]);
            require(actual == expectedPoolValues[index], String.format(
                "music.ap pool 0x%08x changed: 0x%08x",
                poolAddresses[index],
                actual
            ));
        }
    }

    private void mapRam(Memory memory) throws Exception {
        MemoryBlock block = memory.createInitializedBlock(
            "music_eof_queue_condition_probe_ram",
            address(RAM),
            new ByteArrayInputStream(new byte[RAM_SIZE]),
            RAM_SIZE,
            monitor,
            false
        );
        block.setRead(true);
        block.setWrite(true);
        block.setExecute(true);
    }

    private void returnFromSyntheticCall(EmulatorHelper emulator, int returnValue)
        throws Exception {
        long returnAddress = register(emulator, "ra");
        require((returnAddress & 1L) == 1L,
            "synthetic-call return address lost the MIPS16 ISA tag");
        emulator.writeRegister("v0", returnValue);
        emulator.writeRegister("pc", returnAddress & ~1L);
    }

    private void runCase(
        EmulatorHelper emulator,
        String label,
        int playStatus,
        int counter,
        long lastProgress,
        long currentProgress,
        boolean expectedQueued,
        long initialEventFlags,
        boolean expectPlaybackEventHandler
    )
        throws Exception {
        emulator.writeMemory(address(RAM), new byte[RAM_SIZE]);
        writeByte(emulator, PLAY_STATUS, playStatus);
        writeByte(emulator, EOF_COUNTER, counter);
        writeWord(emulator, LAST_PROGRESS, lastProgress);
        writeWord(emulator, CURRENT_PROGRESS, currentProgress);
        writeWord(emulator, EVENT_FLAGS, initialEventFlags);

        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", 0);
        emulator.writeRegister("a1", 0);
        emulator.writeRegister("a2", 0);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("pc", ENTRY);

        int cycleCheckCalls = 0;
        int eventPollCalls = 0;
        int eventDispatchCalls = 0;
        int playbackEventHandlerCalls = 0;

        for (int step = 0; step < 10000; step++) {
            long pc = register(emulator, "pc") & ~1L;
            if (pc == STOP) {
                long finalEventFlags = readWord(emulator, EVENT_FLAGS);
                boolean actualQueued = (finalEventFlags & EVENT_FLAG_200) != 0;
                long expectedFinalEventFlags = expectPlaybackEventHandler
                    ? initialEventFlags & ~EVENT_FLAG_200
                    : expectedQueued ? EVENT_FLAG_200 : 0;
                require(actualQueued == expectedQueued,
                    String.format("%s queued=%s expected=%s counter=%d status=%d last=%d current=%d",
                        label, actualQueued, expectedQueued, counter, playStatus,
                        lastProgress, currentProgress));
                require(finalEventFlags == expectedFinalEventFlags,
                    String.format("%s final flags=%08x expected=%08x",
                        label, finalEventFlags, expectedFinalEventFlags));
                int expectedLoopCallbacks = expectPlaybackEventHandler ? 0 : 1;
                int expectedPlaybackEventHandlerCalls = expectPlaybackEventHandler ? 1 : 0;
                require(cycleCheckCalls == expectedLoopCallbacks
                    && eventPollCalls == expectedLoopCallbacks
                    && eventDispatchCalls == expectedLoopCallbacks
                    && playbackEventHandlerCalls == expectedPlaybackEventHandlerCalls,
                    String.format("%s callback counts cycle/poll/dispatch/playback=%d/%d/%d/%d",
                        label, cycleCheckCalls, eventPollCalls, eventDispatchCalls,
                        playbackEventHandlerCalls));
                require((register(emulator, "v0") & 0xffffL) == 0x8616,
                    String.format("%s returned 0x%04x", label,
                        register(emulator, "v0") & 0xffffL));
                println(String.format(
                    "MUSIC EOF LOOP CASE PASS name=%s flag200=%s remaining-flags=%08x "
                        + "counter=%d status=%d last=%d current=%d playback-handler-calls=%d",
                    label, actualQueued, finalEventFlags, counter, playStatus,
                    lastProgress, currentProgress, playbackEventHandlerCalls));

                return;
            }

            if (pc == CYCLE_CHECK) {
                cycleCheckCalls++;
                returnFromSyntheticCall(emulator, 1);
                continue;
            }

            if (pc == EVENT_POLL) {
                eventPollCalls++;
                returnFromSyntheticCall(emulator, 1);
                continue;
            }

            if (pc == EVENT_DISPATCH) {
                eventDispatchCalls++;
                returnFromSyntheticCall(emulator, 0x8616);
                continue;
            }

            if (pc == PLAYBACK_EVENT_HANDLER) {
                playbackEventHandlerCalls++;
                require(expectPlaybackEventHandler && playbackEventHandlerCalls == 1,
                    label + " reached playback event handler unexpectedly");
                require((readWord(emulator, EVENT_FLAGS) & EVENT_FLAG_200) == 0,
                    label + " did not clear event bit 0x200 before dispatch");
                require(readWord(emulator, EVENT_FLAGS)
                    == (initialEventFlags & ~EVENT_FLAG_200),
                    label + " changed unrelated event flag bits");
                require(register(emulator, "a0") == 0,
                    label + " passed an unexpected playback handler context");
                long eventBuffer = register(emulator, "a1");
                require(eventBuffer >= RAM && eventBuffer + 8 <= RAM + RAM_SIZE,
                    label + " passed an event buffer outside synthetic RAM");
                returnFromSyntheticCall(emulator, 0x8616);
                continue;
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "%s stopped at 0x%08x: %s",
                    label,
                    pc,
                    emulator.getLastError()
                ));
            }
        }

        throw new Exception(label + " exceeded the instruction limit");
    }

    @Override
    public void run() throws Exception {
        verifyInput();
        mapRam(currentProgram.getMemory());

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw operation) {
                    return true;
                }
            });
            emulator.setContextRegister(
                currentProgram.getRegister("ISA_MODE"),
                BigInteger.ONE
            );

            runCase(emulator, "count-0-equal-progress", 4, 0, 700, 700,
                true, 0, false);
            runCase(emulator, "count-10-equal-progress", 4, 10, 700, 700,
                true, 0, false);
            runCase(emulator, "count-11-equal-progress", 4, 11, 700, 700,
                false, 0, false);
            runCase(emulator, "count-12-equal-progress", 4, 12, 700, 700,
                false, 0, false);
            runCase(emulator, "count-255-equal-progress", 4, 255, 700, 700,
                false, 0, false);
            runCase(emulator, "count-10-progress-differs", 4, 10, 699, 700,
                false, 0, false);
            runCase(emulator, "count-10-not-playing", 3, 10, 700, 700,
                false, 0, false);
            runCase(emulator, "pending-bit200-dispatches-playback-handler", 4, 10,
                700, 700, false, 0x220, true);

            println("MUSIC EOF QUEUE P-CODE PASS event=0x200 condition=status4-and-counter<11-and-progress-equal");
            println("SYNTHETIC cycle-check=return1 event-poll=return1 "
                + "event-dispatch=forced-return0x8616-to-exit-loop "
                + "playback-event-handler=forced-return0x8616-on-pending-case ram=initialized");
        }
        finally {
            emulator.dispose();
        }
    }
}
