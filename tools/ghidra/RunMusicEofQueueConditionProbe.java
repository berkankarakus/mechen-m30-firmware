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
    private static final long SHARED_SERVICE_ENTRY = 0xbfc16408L;
    private static final long STATUS_INIT_STUB = 0xbfc164b0L;
    private static final long STATUS_SNAPSHOT_STUB = 0xbfc164dcL;
    private static final long MODE4_HANDLER = 0x40494e94L;
    private static final long ADVANCE_UI_HANDLER = 0x405151a0L;
    private static final long END_NOTICE_HANDLER = 0x40394eb4L;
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
        boolean expectPlaybackEventHandler,
        boolean executePlaybackEventHandler
    )
        throws Exception {
        emulator.writeMemory(address(RAM), new byte[RAM_SIZE]);
        writeByte(emulator, PLAY_STATUS, playStatus);
        writeByte(emulator, EOF_COUNTER, counter);
        writeWord(emulator, LAST_PROGRESS, lastProgress);
        writeWord(emulator, CURRENT_PROGRESS, currentProgress);
        writeWord(emulator, EVENT_FLAGS, initialEventFlags);
        writeWord(emulator, 0x9fc1541cL, 10);
        writeByte(emulator, 0x9fc15719L, 4);
        writeByte(emulator, 0x9fc15738L, 2);
        writeByte(emulator, 0x9fc15739L, 3);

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
        int mode4HandlerCalls = 0;
        int advanceUiCalls = 0;
        int endNoticeCalls = 0;
        int statusInitCalls = 0;
        int statusSnapshotCalls = 0;
        int sharedServiceCalls = 0;
        StringBuilder sharedServiceSelectors = new StringBuilder();
        long playbackHandlerReturnPc = 0;

        for (int step = 0; step < 10000; step++) {
            long pc = register(emulator, "pc") & ~1L;
            if (executePlaybackEventHandler
                && playbackHandlerReturnPc != 0
                && pc == playbackHandlerReturnPc) {
                long finalEventFlags = readWord(emulator, EVENT_FLAGS);
                require(finalEventFlags == (initialEventFlags & ~EVENT_FLAG_200),
                    String.format("%s handler return flags=%08x", label, finalEventFlags));
                require(playbackEventHandlerCalls == 1 && mode4HandlerCalls == 1,
                    label + " did not traverse one event handler and one mode-4 callback");
                require(advanceUiCalls + endNoticeCalls == 1,
                    label + " did not take exactly one mode-4 continuation");
                require(sharedServiceCalls == 0,
                    label + " unexpectedly entered a shared-service function");
                println(String.format(
                    "MUSIC EOF EVENT DISPATCH CHAIN PASS event=0x200 handler=0x%08x "
                        + "mode4=0x%08x return=0x%08x flags=%08x advance-ui=%d "
                        + "end-notice=%d status-services=%d/%d shared=%d[%s]",
                    PLAYBACK_EVENT_HANDLER, MODE4_HANDLER, playbackHandlerReturnPc,
                    finalEventFlags, advanceUiCalls, endNoticeCalls,
                    statusInitCalls, statusSnapshotCalls, sharedServiceCalls,
                    sharedServiceSelectors));

                return;
            }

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
                long expectedReturn = 0x8616;
                require((register(emulator, "v0") & 0xffffL) == expectedReturn,
                    String.format("%s returned 0x%04x", label,
                        register(emulator, "v0") & 0xffffL));
                if (executePlaybackEventHandler) {
                    require(mode4HandlerCalls == 1,
                        label + " did not reach the real mode-4 handler entry exactly once");
                    require(advanceUiCalls + endNoticeCalls == 1,
                        label + " did not take exactly one mode-4 continuation");
                }
                println(String.format(
                    "MUSIC EOF LOOP CASE PASS name=%s flag200=%s remaining-flags=%08x "
                        + "counter=%d status=%d last=%d current=%d playback-handler-calls=%d "
                        + "mode4-calls=%d advance-ui=%d end-notice=%d "
                        + "status-service-calls=%d/%d shared-service=%d[%s]",
                    label, actualQueued, finalEventFlags, counter, playStatus,
                    lastProgress, currentProgress, playbackEventHandlerCalls,
                    mode4HandlerCalls, advanceUiCalls, endNoticeCalls,
                    statusInitCalls, statusSnapshotCalls,
                    sharedServiceCalls, sharedServiceSelectors));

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

                if (!executePlaybackEventHandler) {
                    returnFromSyntheticCall(emulator, 0x8616);
                    continue;
                }

                long returnAddress = register(emulator, "ra");
                require((returnAddress & 1L) == 1L,
                    label + " playback-handler return address is not MIPS16-tagged");
                playbackHandlerReturnPc = returnAddress & ~1L;
            }

            if (executePlaybackEventHandler && pc == SHARED_SERVICE_ENTRY) {
                long selector = register(emulator, "a2");
                long a0 = register(emulator, "a0");
                long a1 = register(emulator, "a1");
                long a3 = register(emulator, "a3");
                sharedServiceCalls++;
                if (sharedServiceSelectors.length() > 0) {
                    sharedServiceSelectors.append(',');
                }
                sharedServiceSelectors.append(String.format("%03x", selector));

                if (selector == 0x32d) {
                    require(a0 == 0 && a1 == PLAY_STATUS,
                        String.format("unexpected status query: %08x/%08x", a0, a1));
                }
                else if (selector == 0x32e) {
                    require(a0 == 0 && a1 >= RAM && a1 + 8 <= RAM + RAM_SIZE,
                        String.format("unexpected progress query: %08x/%08x", a0, a1));
                    writeWord(emulator, a1, currentProgress);
                    writeWord(emulator, a1 + 4, 0);
                }
                else {
                    throw new Exception(String.format(
                        "unexpected shared-service selector 0x%03x args=%08x/%08x/%08x",
                        selector, a0, a1, a3
                    ));
                }

                println(String.format(
                    "MUSIC EOF SHARED SERVICE selector=%03x args=%08x/%08x/%08x",
                    selector, a0, a1, a3));
                returnFromSyntheticCall(emulator, 0);
                continue;
            }

            if (executePlaybackEventHandler && pc == STATUS_INIT_STUB) {
                statusInitCalls++;
                returnFromSyntheticCall(emulator, 0);
                continue;
            }

            if (executePlaybackEventHandler && pc == STATUS_SNAPSHOT_STUB) {
                statusSnapshotCalls++;
                writeWord(emulator, register(emulator, "a0"), 100);
                returnFromSyntheticCall(emulator, 0);
                continue;
            }

            if (executePlaybackEventHandler && pc == MODE4_HANDLER) {
                mode4HandlerCalls++;
            }

            if (executePlaybackEventHandler && pc == ADVANCE_UI_HANDLER) {
                advanceUiCalls++;
                returnFromSyntheticCall(emulator, 0);
                continue;
            }

            if (executePlaybackEventHandler && pc == END_NOTICE_HANDLER) {
                endNoticeCalls++;
                returnFromSyntheticCall(emulator, 0);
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
                true, 0, false, false);
            runCase(emulator, "count-10-equal-progress", 4, 10, 700, 700,
                true, 0, false, false);
            runCase(emulator, "count-11-equal-progress", 4, 11, 700, 700,
                false, 0, false, false);
            runCase(emulator, "count-12-equal-progress", 4, 12, 700, 700,
                false, 0, false, false);
            runCase(emulator, "count-255-equal-progress", 4, 255, 700, 700,
                false, 0, false, false);
            runCase(emulator, "count-10-progress-differs", 4, 10, 699, 700,
                false, 0, false, false);
            runCase(emulator, "count-10-not-playing", 3, 10, 700, 700,
                false, 0, false, false);
            runCase(emulator, "pending-bit200-dispatches-playback-handler", 4, 10,
                700, 700, false, 0x220, true, false);
            runCase(emulator, "pending-bit200-executes-playback-handler", 4, 10,
                700, 700, false, 0x4200, true, true);

            println("MUSIC EOF QUEUE P-CODE PASS event=0x200 condition=status4-and-counter<11-and-progress-equal");
            println("SYNTHETIC cycle-check=return1 event-poll=return1 "
                + "event-dispatch=forced-return0x8616-to-exit-loop "
                + "playback-handler=synthetic-on-control-case-real-on-chain-case ram=initialized");
        }
        finally {
            emulator.dispose();
        }
    }
}
