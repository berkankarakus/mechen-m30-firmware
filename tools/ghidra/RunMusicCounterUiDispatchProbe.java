import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.lang.Register;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

/** Run the real music update loop through elapsed-time formatting and UI dispatch. */
public class RunMusicCounterUiDispatchProbe extends GhidraScript {
    private static final long ENTRY = 0x4011508cL;
    private static final long ELAPSED_FORMATTER = 0x40114e00L;
    private static final long CYCLE_CHECK = 0x40115328L;
    private static final long EVENT_POLL = 0xbfc16ae8L;
    private static final long EVENT_DISPATCH = 0x40194fa8L;
    private static final long UI_DISPATCH = 0xbfc16404L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc14000L;
    private static final int RAM_SIZE = 0x8000;
    private static final long STACK = RAM + RAM_SIZE - 0x100L;
    private static final long DURATION = 0x9fc1541cL;
    private static final long ELAPSED = 0x9fc15420L;
    private static final long EVENT_FLAGS = 0x9fc15418L;
    private static final long EOF_COUNTER = 0x9fc15414L;
    private static final long STATUS_FLAGS = 0x9fc15580L;
    private static final long PLAY_STATUS = 0x9fc156ccL;
    private static final String EXPECTED_SHA256 =
        "662e379602707a9c4b0dcd6b94b591dd77c2b5f7a557fcb03b8c2a5c9b1baac3";
    private static final long DURATION_POOL = 0x40114f0cL;
    private static final long ELAPSED_POOL = 0x40114f14L;
    private static final long SCALE_POOL = 0x40114f18L;
    private static final long DISPATCH_POOL = 0x40114f1cL;
    private static final long ELAPSED_CALL = 0x4011522aL;
    private static final long DURATION_CALL = 0x40115254L;
    private static final long DURATION_MILLISECONDS = 372_300_000L;
    private static final long ELAPSED_MILLISECONDS = 83_000L;

    private static final class UiDispatch {
        private final int identifier;
        private final long[] arguments;
        private final byte[] payload;

        private UiDispatch(int identifier, long[] arguments, byte[] payload) {
            this.identifier = identifier;
            this.arguments = arguments;
            this.payload = payload;
        }
    }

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

    private long readWord(EmulatorHelper emulator, long location) throws Exception {
        byte[] bytes = emulator.readMemory(address(location), 4);
        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    private int readHalf(EmulatorHelper emulator, long location) throws Exception {
        byte[] bytes = emulator.readMemory(address(location), 2);
        return (bytes[0] & 0xff) | ((bytes[1] & 0xff) << 8);
    }

    private long readProgramWord(long location) throws Exception {
        byte[] bytes = new byte[4];
        currentProgram.getMemory().getBytes(address(location), bytes);
        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    private byte[] read(EmulatorHelper emulator, long location, int length) throws Exception {
        return emulator.readMemory(address(location), length);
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
            "usage: RunMusicCounterUiDispatchProbe.java MUSIC_AP_PATH");
        Path input = Path.of(getScriptArgs()[0]);
        require(EXPECTED_SHA256.equals(sha256(Files.readAllBytes(input))),
            "community music.ap SHA-256 mismatch");

        require(readProgramWord(DURATION_POOL) == DURATION,
            "duration pointer pool changed");
        require(readProgramWord(ELAPSED_POOL) == ELAPSED,
            "elapsed pointer pool changed");
        require(readProgramWord(SCALE_POOL) == 0x10624dd3L,
            "millisecond conversion scale changed");
        require(readProgramWord(DISPATCH_POOL) == (UI_DISPATCH | 1L),
            "UI dispatcher pointer changed");

        ReferenceManager references = currentProgram.getReferenceManager();
        require(hasCallReference(references, ELAPSED_FORMATTER, ELAPSED_CALL),
            "update loop no longer calls the elapsed-time formatter");
        require(hasCallReference(references, ELAPSED_FORMATTER, DURATION_CALL),
            "update loop no longer calls the duration formatter");
    }

    private boolean hasCallReference(
        ReferenceManager references,
        long targetAddress,
        long sourceAddress
    ) {
        ReferenceIterator iterator = references.getReferencesTo(address(targetAddress));
        while (iterator.hasNext()) {
            Reference reference = iterator.next();
            if (reference.getFromAddress().equals(address(sourceAddress))
                && reference.getReferenceType().isCall()) {
                return true;
            }
        }

        return false;
    }

    private void mapRam(Memory memory) throws Exception {
        MemoryBlock block = memory.getBlock(address(RAM));
        if (block == null) {
            block = memory.createInitializedBlock(
                "music_counter_ui_probe_ram",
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

    private void returnFromCall(EmulatorHelper emulator, int result) throws Exception {
        long returnAddress = register(emulator, "ra");
        require((returnAddress & 1L) == 1L,
            "synthetic call return address lost the MIPS16 ISA tag");
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
    }

    private UiDispatch captureUiDispatch(EmulatorHelper emulator) throws Exception {
        long argumentPointer = register(emulator, "a0");
        long payloadPointer = register(emulator, "a1");
        long payloadLength = register(emulator, "a3");
        require(payloadLength <= 8, "UI dispatch payload exceeds probe buffer");

        return new UiDispatch(
            readHalf(emulator, argumentPointer),
            new long[] {
                argumentPointer,
                payloadPointer,
                register(emulator, "a2"),
                payloadLength
            },
            read(emulator, payloadPointer, (int)payloadLength)
        );
    }

    private void requirePayload(UiDispatch dispatch, int... expected) throws Exception {
        require(dispatch.payload.length == expected.length,
            "UI payload length changed: " + dispatch.payload.length);
        for (int index = 0; index < expected.length; index++) {
            require((dispatch.payload[index] & 0xff) == expected[index],
                String.format("UI payload byte %d is 0x%02x, expected 0x%02x",
                    index, dispatch.payload[index] & 0xff, expected[index]));
        }
    }

    private String describe(UiDispatch dispatch) {
        StringBuilder payload = new StringBuilder();
        for (byte value : dispatch.payload) {
            if (payload.length() > 0) {
                payload.append(' ');
            }
            payload.append(String.format("%02x", value & 0xff));
        }

        return String.format("id=%04x a2=%08x payload=%s",
            dispatch.identifier,
            dispatch.arguments[2],
            payload);
    }

    @Override
    public void run() throws Exception {
        verifyInput();
        mapRam(currentProgram.getMemory());

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        List<String> calls = new ArrayList<>();
        List<UiDispatch> uiDispatches = new ArrayList<>();
        int cycleCheckCalls = 0;
        int eventPollCalls = 0;
        int eventDispatchCalls = 0;

        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw operation) {
                    return true;
                }
            });
            Register isa = currentProgram.getRegister("ISA_MODE");
            emulator.setContextRegister(isa, BigInteger.ONE);

            emulator.writeMemory(address(RAM), new byte[RAM_SIZE]);
            writeWord(emulator, DURATION, DURATION_MILLISECONDS);
            writeWord(emulator, ELAPSED, ELAPSED_MILLISECONDS);
            writeWord(emulator, EVENT_FLAGS, 0);
            writeWord(emulator, STATUS_FLAGS, 0x480);
            writeByte(emulator, PLAY_STATUS, 3);
            writeByte(emulator, EOF_COUNTER, 11);
            writeWord(emulator, 0x9fc15424L, 0);

            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", 0);
            emulator.writeRegister("a1", 0);
            emulator.writeRegister("a2", 0);
            emulator.writeRegister("a3", 0);
            emulator.writeRegister("s1", 0);
            emulator.writeRegister("pc", ENTRY);

            for (int step = 0; step < 10000; step++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    require((register(emulator, "v0") & 0xffffL) == 0x8616,
                        "music update loop returned an unexpected status");
                    require(cycleCheckCalls == 1 && eventPollCalls == 1
                        && eventDispatchCalls == 1,
                        String.format("unexpected service counts cycle/poll/dispatch=%d/%d/%d",
                            cycleCheckCalls, eventPollCalls, eventDispatchCalls));
                    require(uiDispatches.size() == 3,
                        "expected elapsed, duration, and progress UI dispatches, got "
                            + uiDispatches.size());
                    require(calls.equals(List.of(
                            "cycle-check:0",
                            "ui:4000",
                            "ui:4001",
                            "ui:5000",
                            "event-poll:1",
                            "event-dispatch:0x8616")),
                        "update-loop call order changed: " + calls);
                    require(uiDispatches.get(0).identifier == 0x4000
                        && uiDispatches.get(1).identifier == 0x4001
                        && uiDispatches.get(2).identifier == 0x5000,
                        "elapsed/duration UI dispatch identifiers changed");
                    println("MUSIC COUNTER UI DISPATCHES "
                        + describe(uiDispatches.get(0)) + " | "
                        + describe(uiDispatches.get(1)) + " | "
                        + describe(uiDispatches.get(2)));
                    for (int index = 0; index < 2; index++) {
                        UiDispatch dispatch = uiDispatches.get(index);
                        require(dispatch.arguments[2] == 1 && dispatch.arguments[3] == 4,
                            "time UI dispatch arguments changed");
                    }
                    require(uiDispatches.get(2).arguments[2] == 1
                        && uiDispatches.get(2).arguments[3] == 6,
                        "progress UI dispatch arguments changed");
                    requirePayload(uiDispatches.get(0), 0, 0, 1, 23);
                    requirePayload(uiDispatches.get(1), 103, 0, 25, 0);
                    requirePayload(uiDispatches.get(2), 0x53, 0, 0, 0, 0x4c, 0xae);
                    println("MUSIC COUNTER UI DISPATCHES "
                        + describe(uiDispatches.get(0)) + " | "
                        + describe(uiDispatches.get(1)) + " | "
                        + describe(uiDispatches.get(2)));
                    require(readWord(emulator, STATUS_FLAGS) == 0,
                        "elapsed/duration status flags were not cleared");
                    require(readWord(emulator, EVENT_FLAGS) == 0,
                        "counter refresh unexpectedly queued a playback event");

                    println("MUSIC COUNTER UI DISPATCH P-CODE PASS "
                        + "update-loop=0x4011508c formatter=0x40114e00 "
                        + "elapsed=83s duration=103h25m progress-id=0x5000 "
                        + "ids=0x4000,0x4001,0x5000 "
                        + "synthetic=cycle-check,event-poll,event-dispatch,ui-dispatch,ram");
                    return;
                }

                if (pc == CYCLE_CHECK) {
                    cycleCheckCalls++;
                    calls.add("cycle-check:0");
                    returnFromCall(emulator, 0);
                    continue;
                }

                if (pc == UI_DISPATCH) {
                    uiDispatches.add(captureUiDispatch(emulator));
                    calls.add(String.format("ui:%04x", uiDispatches.get(uiDispatches.size() - 1).identifier));
                    returnFromCall(emulator, 0);
                    continue;
                }

                if (pc == EVENT_POLL) {
                    eventPollCalls++;
                    calls.add("event-poll:1");
                    returnFromCall(emulator, 1);
                    continue;
                }

                if (pc == EVENT_DISPATCH) {
                    eventDispatchCalls++;
                    calls.add("event-dispatch:0x8616");
                    returnFromCall(emulator, 0x8616);
                    continue;
                }

                if (!emulator.step(monitor)) {
                    throw new Exception(String.format(
                        "music update loop stopped at 0x%08x: %s",
                        pc,
                        emulator.getLastError()
                    ));
                }
            }

            throw new Exception("music update loop exceeded the instruction limit");
        }
        finally {
            emulator.dispose();
        }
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
}
