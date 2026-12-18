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

/** Run MEngine _play and its real EQ builder, recording the external boundary order. */
public class RunMenginePlayOrderProbe extends GhidraScript {
    private static final long PLAY = 0x60190eecL;
    private static final long PREPARE = 0x60190d58L;
    private static final long MODE_CALLBACK = 0x60b50f18L;
    private static final long COPY = 0xbfc11cc0L;
    private static final long COMMAND = 0xbfc11cc4L;
    private static final long KERNEL = 0xbfc11cc8L;
    private static final long STOP = 0x700300L;
    private static final long STACK = 0x9fc19000L;
    private static final long SETTINGS = 0x9fc15d9cL;
    private static final long LOCAL = 0x9fc15dd4L;
    private static final long SELECTOR = 0x9fc15cc9L;
    private static final long SHM_CELL = 0x9fc15ee4L;
    private static final long SHARED = 0x9fc1a400L;
    private static final long MMM_MP_DISPATCHER = 0x68092d00L;
    private static final long MMM_MP_PLAY_HANDLER = 0x68012da0L;
    private static final long MMM_MP_DSP_START = 0x68312d00L;
    private static final long MMM_MP_CONTEXT = 0x9fc18000L;
    private static final long MMM_MP_SHM_CELL = 0x9fc13b04L;
    private static final long MMM_MP_COPY = 0xbfc13948L;
    private static final long MMM_MP_OPEN = 0xbfc1394cL;
    private static final long MMM_MP_AUDIO_DEVICE = 0xbfc13944L;
    private static final long MMM_MP_DECODER = 0xbfc13940L;
    private static final long RAM_GAP = 0x9fc15fecL;
    private static final int RAM_GAP_SIZE = 0x14;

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

    private void putWord(EmulatorHelper emulator, long at, long value) throws Exception {
        emulator.writeMemory(addr(at), new byte[] {
            (byte)value, (byte)(value >>> 8), (byte)(value >>> 16), (byte)(value >>> 24)
        });
    }

    private void returnFromStub(EmulatorHelper emulator, long value) throws Exception {
        long ra = reg(emulator, "ra");
        require((ra & 1L) == 1L, "return address lost MIPS16 tag");
        emulator.writeRegister("v0", value);
        emulator.writeRegister("pc", ra & ~1L);
    }

    @Override public void run() throws Exception {
        boolean linkedMode = getScriptArgs().length == 1
            && "linked".equals(getScriptArgs()[0]);
        require(getScriptArgs().length == 0 || linkedMode,
            "optional argument must be 'linked'");

        Memory memory = currentProgram.getMemory();
        memory.createInitializedBlock("play_order_ram", addr(0x9fc13000L),
            new ByteArrayInputStream(new byte[0x8000]), 0x8000, monitor, false)
            .setWrite(true);
        memory.createInitializedBlock("play_order_mmio0", addr(0xc0000000L),
            new ByteArrayInputStream(new byte[0x2000]), 0x2000, monitor, false)
            .setWrite(true);
        memory.createInitializedBlock("play_order_mmio1", addr(0xc00b0000L),
            new ByteArrayInputStream(new byte[0x100]), 0x100, monitor, false)
            .setWrite(true);
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        List<String> events = new ArrayList<>();
        List<String> mmmMpOpenedNames = new ArrayList<>();
        byte[] ramGapCanary = new byte[RAM_GAP_SIZE];
        for (int index = 0; index < ramGapCanary.length; index++) {
            ramGapCanary[index] = (byte)(0xa0 + index);
        }
        long modeCallbackReturn = -1;
        long mmmMpReturn = -1;
        boolean modeCallbackReturned = false;
        boolean mmmMpDispatchActive = false;
        boolean mmmMpPlayHandlerEntered = false;
        boolean mmmMpDspStartEntered = false;
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override public boolean pcodeCallback(PcodeOpRaw op) { return true; }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            emulator.writeMemory(addr(RAM_GAP), ramGapCanary);
            putWord(emulator, SHM_CELL, SHARED);
            putWord(emulator, 0x9fc15c0cL, 0x12345678L);
            emulator.writeMemory(addr(0x9fc1a1cdL), new byte[] {(byte)0xa0});
            emulator.writeMemory(addr(SETTINGS + 0x18), new byte[] {1});
            emulator.writeMemory(addr(LOCAL + 2), new byte[] {1});
            emulator.writeMemory(addr(SELECTOR), new byte[] {1});
            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", 0);
            emulator.writeRegister("pc", PLAY);

            boolean returned = false;
            for (int step = 0; step < 500000; step++) {
                long pc = reg(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }
                if (mmmMpDispatchActive && pc == mmmMpReturn) {
                    require(mmmMpDspStartEntered,
                        "mmm_mp command 0x19 returned before DSP start");
                    require(mmmMpOpenedNames.equals(List.of("adWMA.dsp", "adppdrc.dsp")),
                        "unexpected linked DSP opens: " + mmmMpOpenedNames);
                    events.add("mmm_mp-dispatch-return");
                    println(String.format(
                        "MENGINE MMM_MP RETURN opens=%s shared+2=%d",
                        mmmMpOpenedNames,
                        emulator.readMemory(addr(SHARED + 2), 1)[0] & 255));
                    emulator.writeRegister("v0", 0);
                    mmmMpDispatchActive = false;
                    continue;
                }
                if (modeCallbackReturn == pc) {
                    int stateByte = emulator.readMemory(addr(0x9fc1a1cdL), 1)[0] & 0xff;
                    require(stateByte == 0xa3,
                        String.format("mode callback did not preserve high nibble: 0x%02x", stateByte));
                    println(String.format(
                        "MENGINE MODE CALLBACK RETURN ra=0x%08x state+5=0x%02x",
                        modeCallbackReturn,
                        stateByte));
                    modeCallbackReturned = true;
                    modeCallbackReturn = -1;
                }
                if (pc == PREPARE) {
                    events.add("prepare");
                    returnFromStub(emulator, 1);
                    continue;
                }
                if (pc == MODE_CALLBACK) {
                    events.add("mode-callback");
                    require(reg(emulator, "a0") == 1 && reg(emulator, "a1") == 3
                            && reg(emulator, "a2") == 0x60150d79L,
                        "unexpected real mode callback arguments");
                    modeCallbackReturn = reg(emulator, "ra") & ~1L;
                    println(String.format(
                        "MENGINE MODE CALLBACK ENTRY args=%08x,%08x,%08x,%08x return=0x%08x",
                        reg(emulator, "a0"),
                        reg(emulator, "a1"),
                        reg(emulator, "a2"),
                        reg(emulator, "a3"),
                        modeCallbackReturn));
                }
                if (pc == COPY) {
                    long dst = reg(emulator, "a0");
                    long src = reg(emulator, "a1");
                    int length = (int)reg(emulator, "a2");
                    long operation = reg(emulator, "a3");
                    require(length <= 0x400, "unexpected copy/fill size");
                    if (operation == 1) {
                        byte[] fill = new byte[length];
                        java.util.Arrays.fill(fill, (byte)src);
                        emulator.writeMemory(addr(dst), fill);
                    } else {
                        require(operation == 0, "unexpected copy operation");
                        emulator.writeMemory(addr(dst), emulator.readMemory(addr(src), length));
                    }
                    if (dst == SHARED && length == 0xf0) {
                        events.add("shared-copy");
                    }
                    returnFromStub(emulator, 0);
                    continue;
                }
                if (pc == KERNEL) {
                    long id = reg(emulator, "a0");
                    long operation = reg(emulator, "a3");
                    require(operation == 0x49 && id == 3,
                        String.format("unexpected kernel op 0x%x id=%d", operation, id));
                    events.add("attach-id3");
                    if (linkedMode) {
                        putWord(emulator, MMM_MP_SHM_CELL, SHARED);
                    }
                    returnFromStub(emulator, SHARED);
                    continue;
                }
                if (mmmMpDispatchActive && pc == MMM_MP_DSP_START) {
                    require(reg(emulator, "a0") == MMM_MP_CONTEXT,
                        "mmm_mp DSP start received the wrong context");
                    require((emulator.readMemory(addr(SHARED + 2), 1)[0] & 255) == 1,
                        "mmm_mp did not observe MEngine's copied processing flag");
                    events.add("mmm_mp-dsp-start");
                    mmmMpDspStartEntered = true;
                }
                if (mmmMpDispatchActive && pc == MMM_MP_PLAY_HANDLER) {
                    require(reg(emulator, "a0") == MMM_MP_CONTEXT,
                        "mmm_mp PLAY handler received the wrong context");
                    events.add("mmm_mp-play-handler");
                    mmmMpPlayHandlerEntered = true;
                }
                if (mmmMpDispatchActive && pc == MMM_MP_COPY) {
                    long dst = reg(emulator, "a0");
                    long src = reg(emulator, "a1");
                    int length = (int)reg(emulator, "a2");
                    long operation = reg(emulator, "a3");
                    require(src == 0 && length == 0x20 && operation == 1,
                        String.format("unexpected mmm_mp fill: %08x,%08x,%08x,%08x",
                            dst, src, length, operation));
                    emulator.writeMemory(addr(dst), new byte[length]);
                    returnFromStub(emulator, 0);
                    continue;
                }
                if (mmmMpDispatchActive && pc == MMM_MP_OPEN) {
                    long filename = reg(emulator, "a0");
                    long index = reg(emulator, "a1");
                    long operation = reg(emulator, "a3");
                    if (operation == 3) {
                        String openedName = readCString(emulator, filename);
                        require(index == mmmMpOpenedNames.size(),
                            "unexpected mmm_mp DSP open order: " + mmmMpOpenedNames);
                        mmmMpOpenedNames.add(openedName);
                        long handle = 0x1100 + mmmMpOpenedNames.size();
                        println(String.format(
                            "MENGINE MMM_MP OPEN index=%d name=%s synthetic_handle=0x%x",
                            index,
                            openedName,
                            handle));
                        returnFromStub(emulator, handle);
                    } else {
                        require(operation == 0x14 && filename == 0x1d,
                            String.format("unexpected mmm_mp file close: %08x,%08x,%08x",
                                filename, index, operation));
                        returnFromStub(emulator, 0);
                    }
                    continue;
                }
                if (mmmMpDispatchActive
                        && (pc == MMM_MP_AUDIO_DEVICE || pc == MMM_MP_DECODER)) {
                    println(String.format(
                        "MENGINE MMM_MP SERVICE address=0x%08x op=0x%02x synthetic_return=0",
                        pc,
                        reg(emulator, "a3")));
                    returnFromStub(emulator, 0);
                    continue;
                }
                if (pc == COMMAND) {
                    long handle = reg(emulator, "a0");
                    long command = reg(emulator, "a1");
                    if (command == 0x1f) {
                        require((emulator.readMemory(addr(SHARED + 2), 1)[0] & 255) == 1,
                            "EQ command preceded shared-memory update");
                    }
                    events.add(String.format("command-%02x", command));
                    println(String.format("MENGINE PLAY CALL command=0x%02x handle=0x%08x arg=0x%08x",
                        command, handle, reg(emulator, "a2")));
                    if (linkedMode && command == 0x19) {
                        require(!mmmMpDispatchActive, "mmm_mp dispatcher was entered twice");
                        require(handle == 0x12345678L && reg(emulator, "a2") == 0,
                            "unexpected MEngine PLAY command tuple");
                        require((emulator.readMemory(addr(SHARED + 2), 1)[0] & 255) == 1,
                            "MEngine shared copy did not preserve the seeded +2 flag");
                        require((emulator.readMemory(addr(MMM_MP_SHM_CELL), 4)[0] & 255) == 0,
                            "mmm_mp SHM cell was unexpectedly initialized before kernel attach");
                        putWord(emulator, MMM_MP_CONTEXT + 0x80, 2);
                        putWord(emulator, MMM_MP_CONTEXT + 0x84, 1);
                        putWord(emulator, MMM_MP_CONTEXT + 0x8c, 0x30);
                        putWord(emulator, MMM_MP_CONTEXT + 0x90, 44100);
                        putWord(emulator, MMM_MP_CONTEXT + 400, 2);
                        mmmMpReturn = reg(emulator, "ra") & ~1L;
                        mmmMpDispatchActive = true;
                        events.add("mmm_mp-dispatch-19");
                        emulator.writeRegister("a0", MMM_MP_CONTEXT);
                        emulator.writeRegister("a1", 0x19);
                        emulator.writeRegister("a2", 0);
                        emulator.writeRegister("a3", 0);
                        emulator.writeRegister("pc", MMM_MP_DISPATCHER);
                        continue;
                    }
                    returnFromStub(emulator, 0);
                    continue;
                }
                if (!memory.contains(addr(pc))) {
                    throw new Exception(String.format("unmodeled external call at 0x%08x", pc));
                }
                if (!emulator.step(monitor)) {
                    throw new Exception(String.format("stopped at 0x%08x: %s", pc, emulator.getLastError()));
                }
            }
            require(returned, "_play did not return");
            require(modeCallbackReturned, "real mode callback did not return to _play");
            List<String> expectedEvents = new ArrayList<>(List.of("prepare", "mode-callback",
                "shared-copy", "attach-id3", "command-1f", "command-02", "command-19"));
            if (linkedMode) {
                expectedEvents.addAll(List.of(
                    "mmm_mp-dispatch-19",
                    "mmm_mp-play-handler",
                    "mmm_mp-dsp-start",
                    "mmm_mp-dispatch-return"));
            }
            require(events.equals(expectedEvents),
                "unexpected _play event order: " + events);
            byte[] ramGapAfterPlay = emulator.readMemory(addr(RAM_GAP), RAM_GAP_SIZE);
            require(java.util.Arrays.equals(ramGapCanary, ramGapAfterPlay),
                "MEngine _play changed the candidate 20-byte RAM gap");
            println(String.format(
                "MENGINE PLAY RAM GAP CANARY PASS address=0x%08x size=0x%x preserved=yes",
                RAM_GAP,
                RAM_GAP_SIZE));
            println("MENGINE PLAY ORDER P-CODE PASS events=" + events
                + " real=mode-callback"
                + (linkedMode
                    ? ",mmm_mp-dispatch,play-handler,DSP-start"
                    : "")
                + " synthetic=prepare,memcpy,SHM-attach,mmm-command-dispatch");
            if (linkedMode) {
                require(mmmMpPlayHandlerEntered, "mmm_mp PLAY handler was not entered");
                println("MENGINE MMM_MP LINKED P-CODE PASS command=0x19 dispatcher=0x68092d00"
                    + " handler=0x68012da0 dsp_start=0x68312d00 opens=" + mmmMpOpenedNames
                    + " shared_source=synthetic-kernel-attach synthetic=handle-to-context-dispatch,file-open,file-close,device-services,MMIO");
            }
        } finally {
            emulator.dispose();
        }
    }

    private String readCString(EmulatorHelper emulator, long location) throws Exception {
        StringBuilder value = new StringBuilder();
        for (int index = 0; index < 64; index++) {
            int next = emulator.readMemory(addr(location + index), 1)[0] & 255;
            if (next == 0) {
                return value.toString();
            }
            value.append((char)next);
        }

        throw new Exception(String.format("unterminated string at 0x%08x", location));
    }
}
