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

/** Execute music.ap playback start around its success and failure branches. */
public class RunMusicPlaybackStartCounterResetProbe extends GhidraScript {
    private static final long ENTRY = 0x40095130L;
    private static final long FILE_SETUP = 0x40094dd4L;
    private static final long PLAY_STATE_UPDATE = 0x4011508cL;
    private static final long FINALIZE = 0x400950ecL;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc14000L;
    private static final int RAM_SIZE = 0x8000;
    private static final long STACK = RAM + RAM_SIZE - 0x100L;
    private static final long EOF_COUNTER = 0x9fc15414L;
    private static final long EOF_COUNTER_POOL = 0x400951ccL;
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

    private int readByte(EmulatorHelper emulator, long location) throws Exception {
        return emulator.readMemory(address(location), 1)[0] & 0xff;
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
            "usage: RunMusicPlaybackStartCounterResetProbe.java MUSIC.AP");
        Path input = Path.of(getScriptArgs()[0]);
        require(EXPECTED_SHA256.equals(sha256(Files.readAllBytes(input))),
            "community music.ap SHA-256 mismatch");

        byte[] pool = new byte[4];
        currentProgram.getMemory().getBytes(address(EOF_COUNTER_POOL), pool);
        long poolValue = (pool[0] & 0xffL)
            | ((pool[1] & 0xffL) << 8)
            | ((pool[2] & 0xffL) << 16)
            | ((pool[3] & 0xffL) << 24);
        require(poolValue == EOF_COUNTER,
            String.format("EOF counter pool changed: 0x%08x", poolValue));
    }

    private void mapRam(Memory memory) throws Exception {
        MemoryBlock block = memory.createInitializedBlock(
            "music_playback_start_counter_probe_ram",
            address(RAM),
            new ByteArrayInputStream(new byte[RAM_SIZE]),
            RAM_SIZE,
            monitor,
            false
        );
        block.setRead(true);
        block.setWrite(true);
    }

    private void returnFromSyntheticCall(EmulatorHelper emulator, int returnValue)
        throws Exception {
        long returnAddress = register(emulator, "ra");
        require((returnAddress & 1L) == 1L,
            "synthetic-call return address lost the MIPS16 ISA tag");
        emulator.writeRegister("v0", returnValue);
        emulator.writeRegister("pc", returnAddress & ~1L);
    }

    private void runCase(EmulatorHelper emulator, boolean fileSetupSucceeds)
        throws Exception {
        final int sentinel = 0x7b;
        emulator.writeMemory(address(RAM), new byte[RAM_SIZE]);
        writeByte(emulator, EOF_COUNTER, sentinel);
        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", 0);
        emulator.writeRegister("a1", RAM + 0x200L);
        emulator.writeRegister("a2", 0);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("pc", ENTRY);

        int setupCalls = 0;
        int stateUpdateCalls = 0;
        int finalizeCalls = 0;
        int expectedResult = fileSetupSucceeds ? 0 : 0x8616;

        for (int step = 0; step < 5000; step++) {
            long pc = register(emulator, "pc") & ~1L;
            if (pc == STOP) {
                require((register(emulator, "v0") & 0xffffL) == expectedResult,
                    String.format("return value mismatch: got 0x%04x expected 0x%04x",
                        register(emulator, "v0") & 0xffffL, expectedResult));
                require(setupCalls == 1, "file/setup helper call count changed");

                if (fileSetupSucceeds) {
                    require(stateUpdateCalls == 1 && finalizeCalls == 1,
                        "successful path did not reach both continuation helpers");
                    require(readByte(emulator, EOF_COUNTER) == 0,
                        "successful playback start did not clear the EOF counter");
                }
                else {
                    require(stateUpdateCalls == 0 && finalizeCalls == 0,
                        "failed setup unexpectedly reached the success continuation");
                    require(readByte(emulator, EOF_COUNTER) == sentinel,
                        "failed setup changed the EOF counter");
                }

                println(String.format(
                    "MUSIC PLAYBACK START COUNTER PASS setup=%s eof-counter=%d "
                        + "state-update-calls=%d finalize-calls=%d return=0x%04x",
                    fileSetupSucceeds ? "success" : "failure",
                    readByte(emulator, EOF_COUNTER),
                    stateUpdateCalls,
                    finalizeCalls,
                    expectedResult
                ));

                return;
            }

            if (pc == FILE_SETUP) {
                setupCalls++;
                returnFromSyntheticCall(emulator, fileSetupSucceeds ? 1 : 0);
                continue;
            }

            if (pc == PLAY_STATE_UPDATE) {
                stateUpdateCalls++;
                returnFromSyntheticCall(emulator, 0);
                continue;
            }

            if (pc == FINALIZE) {
                finalizeCalls++;
                returnFromSyntheticCall(emulator, 0);
                continue;
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "playback start stopped at 0x%08x: %s",
                    pc,
                    emulator.getLastError()
                ));
            }
        }

        throw new Exception("playback start exceeded the instruction limit");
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

            runCase(emulator, true);
            runCase(emulator, false);
            println("SYNTHETIC file-setup-result=forced state-update-helper=stubbed "
                + "finalize-helper=stubbed ram=initialized flash-and-device=not-used");
        }
        finally {
            emulator.dispose();
        }
    }
}
