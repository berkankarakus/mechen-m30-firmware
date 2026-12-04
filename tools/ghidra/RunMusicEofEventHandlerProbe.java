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
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

/** Execute music.ap's event handler through its progress update and EOF branch. */
public class RunMusicEofEventHandlerProbe extends GhidraScript {
    private static final long ENTRY = 0x400d4edcL;
    private static final long STOP = 0x700300L;
    private static final long MODE4_HANDLER = 0x40494e94L;
    private static final long SHARED_SERVICE_STUB = 0xbfc16408L;
    private static final long RAM = 0x9fc14000L;
    private static final int RAM_SIZE = 0x8000;
    private static final long STACK = RAM + RAM_SIZE - 0x100L;
    private static final long PARAMETERS = RAM + 0x100L;
    private static final long STATUS_BLOCK = 0x9fc156ccL;
    private static final long EVENT_FLAGS = 0x9fc15418L;
    private static final long CALLBACK_FLAGS = 0x9fc15580L;
    private static final long CURRENT_TIME = 0x9fc15730L;
    private static final long CURRENT_PROGRESS = 0x9fc15420L;
    private static final long LAST_PROGRESS = 0x9fc15424L;
    private static final String EXPECTED_SHA256 =
        "662e379602707a9c4b0dcd6b94b591dd77c2b5f7a557fcb03b8c2a5c9b1baac3";

    private final List<String> serviceCalls = new ArrayList<>();
    private final List<Long> serviceSelectors = new ArrayList<>();
    private int mode4Calls;
    private long syntheticProgress;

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

    private String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder value = new StringBuilder();

        for (byte item : digest) {
            value.append(String.format("%02x", item & 0xff));
        }

        return value.toString();
    }

    private long programWord(long location) throws Exception {
        byte[] bytes = new byte[4];
        currentProgram.getMemory().getBytes(address(location), bytes);

        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    private void mapRam(Memory memory) throws Exception {
        MemoryBlock block = memory.getBlock(address(RAM));
        if (block == null) {
            block = memory.createInitializedBlock(
                "music_eof_event_probe_ram",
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
        require(getScriptArgs().length == 1,
            "usage: RunMusicEofEventHandlerProbe.java MUSIC.AP");
        byte[] image = Files.readAllBytes(Path.of(getScriptArgs()[0]));
        require(sha256(image).equals(EXPECTED_SHA256), "music.ap SHA-256 mismatch");

        long[] locations = {
            0x400d5078L, 0x400d507cL, 0x400d5080L, 0x400d5084L,
            0x400d5088L, 0x400d508cL, 0x400d5090L, 0x400d5094L,
            0x400d5098L, 0x400d509cL, 0x400d50a0L
        };
        long[] expected = {
            0x9fc15416L, 0x9fc156ccL, 0xbfc164b1L, 0x9fc15580L,
            0x9fc15418L, 0xbfc164ddL, 0x9fc15730L, 0x9fc15420L,
            0x9fc15424L, 0x40494e95L, 0xbfc16459L
        };

        for (int index = 0; index < locations.length; index++) {
            long actual = programWord(locations[index]);
            require(actual == expected[index], String.format(
                "music.ap literal at 0x%08x changed: 0x%08x",
                locations[index], actual));
        }
    }

    private void initialize(EmulatorHelper emulator, long stateFlags, long progress)
        throws Exception {
        emulator.writeMemory(address(RAM), new byte[RAM_SIZE]);
        writeByte(emulator, 0x9fc15416L, 0);
        writeWord(emulator, STATUS_BLOCK, 0);
        writeWord(emulator, EVENT_FLAGS, stateFlags);
        writeWord(emulator, CALLBACK_FLAGS, 0);
        writeWord(emulator, CURRENT_TIME, 1000);
        writeWord(emulator, CURRENT_PROGRESS, 100);
        writeWord(emulator, LAST_PROGRESS, 80);
        writeByte(emulator, STATUS_BLOCK + 3, 0);
        writeWord(emulator, PARAMETERS, 0);
        writeWord(emulator, PARAMETERS + 4, 0);
        syntheticProgress = progress;
        serviceCalls.clear();
        serviceSelectors.clear();
        mode4Calls = 0;
    }

    private void returnFromCall(EmulatorHelper emulator, long result)
        throws Exception {
        long returnAddress = register(emulator, "ra");
        require((returnAddress & 1L) == 1L,
            String.format("MIPS16 callback return address is not tagged: %08x", returnAddress));
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
    }

    private void handleSharedService(EmulatorHelper emulator) throws Exception {
        require(emulator.step(monitor), "shared service selector instruction failed");
        require((register(emulator, "pc") & ~1L) == SHARED_SERVICE_STUB + 2,
            "shared service stub did not advance to its break instruction");

        long a0 = register(emulator, "a0");
        long a1 = register(emulator, "a1");
        long a2 = register(emulator, "a2");
        long a3 = register(emulator, "a3");
        long selector = register(emulator, "v1");
        serviceSelectors.add(selector);

        if (selector == 0x32d) {
            require(a0 == 0 && a1 == STATUS_BLOCK,
                String.format("unexpected status query args: %08x/%08x/%08x/%08x",
                    a0, a1, a2, a3));
            serviceCalls.add(String.format(
                "status-query selector=%08x args=%08x/%08x/%08x/%08x",
                selector, a0, a1, a2, a3));
        }
        else if (selector == 0x32e) {
            require(a0 == 0 && a1 >= RAM && a1 + 8 <= RAM + RAM_SIZE,
                String.format("unexpected progress query args: %08x/%08x/%08x/%08x",
                    a0, a1, a2, a3));
            writeWord(emulator, a1, syntheticProgress);
            writeWord(emulator, a1 + 4, 0);
            serviceCalls.add(String.format(
                "progress-query selector=%08x args=%08x/%08x/%08x/%08x "
                    + "out=%08x value=%08x-synthetic",
                selector, a0, a1, a2, a3, a1, syntheticProgress));
        }
        else {
            throw new Exception(String.format(
                "unexpected shared service selector=%08x args=%08x/%08x/%08x/%08x",
                selector, a0, a1, a2, a3));
        }

        returnFromCall(emulator, 0);
    }

    private void executeCase(String label, long stateFlags, long progress,
        long expectedProgress, boolean expectMode4)
        throws Exception {
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            initialize(emulator, stateFlags, progress);
            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", PARAMETERS);
            emulator.writeRegister("a1", PARAMETERS + 0x20);
            emulator.writeRegister("a2", 0);
            emulator.writeRegister("a3", 0);
            emulator.writeRegister("s0", 0);
            emulator.writeRegister("s1", 0);
            emulator.writeRegister("pc", ENTRY);

            boolean returned = false;
            int steps = 0;
            for (; steps < 30000; steps++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }

                if (pc == SHARED_SERVICE_STUB) {
                    handleSharedService(emulator);
                    continue;
                }

                if (pc == MODE4_HANDLER) {
                    mode4Calls++;
                    returnFromCall(emulator, 0x1234);
                    continue;
                }

                if (!emulator.step(monitor)) {
                    throw new Exception(String.format(
                        "%s stopped at %08x: %s", label, pc, emulator.getLastError()));
                }
            }

            require(returned, label + " did not return within the instruction limit");
            require(serviceCalls.size() == 2,
                label + " did not issue the two expected status/progress queries: " + serviceCalls);
            require(serviceSelectors.equals(List.of(0x32dL, 0x32eL)),
                label + " status/progress selector order changed: " + serviceSelectors);
            require(readWord(emulator, CURRENT_PROGRESS) == expectedProgress,
                String.format("%s progress cell=%08x expected=%08x", label,
                    readWord(emulator, CURRENT_PROGRESS), expectedProgress));
            require(readWord(emulator, LAST_PROGRESS) == expectedProgress,
                String.format("%s last-progress cell=%08x expected=%08x", label,
                    readWord(emulator, LAST_PROGRESS), expectedProgress));
            require((readWord(emulator, CALLBACK_FLAGS) & 0x480L) == 0x480L,
                label + " did not set progress-change flags 0x80|0x400");
            require(mode4Calls == (expectMode4 ? 1 : 0),
                String.format("%s mode-4 continuation calls=%d expected=%d",
                    label, mode4Calls, expectMode4 ? 1 : 0));
            long handlerReturn = register(emulator, "v0");
            long expectedReturn = expectMode4 ? 0x1234 : 0;
            require(handlerReturn == expectedReturn,
                String.format("%s return=%08x expected=%08x",
                    label, handlerReturn, expectedReturn));

            println(String.format(
                "MUSIC EOF EVENT CASE PASS name=%s input-flags=%08x progress=%08x "
                    + "cells=%08x/%08x callback-flags=%08x mode4-calls=%d "
                    + "return=%04x services=%s steps=%d",
                label, stateFlags, progress, readWord(emulator, CURRENT_PROGRESS),
                readWord(emulator, LAST_PROGRESS), readWord(emulator, CALLBACK_FLAGS),
                mode4Calls, handlerReturn & 0xffffL, serviceCalls, steps));
        }
        finally {
            emulator.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        verifyInput();
        mapRam(currentProgram.getMemory());

        executeCase("ordinary-progress", 0, 1200, 1200, false);
        executeCase("mode4-continues", 0x4000, 1200, 200, true);
        println("SYNTHETIC status-and-progress-services=0x32d,0x32e "
            + "mode4-continuation-return=0x1234 timer-registration=not-executed");
    }
}
