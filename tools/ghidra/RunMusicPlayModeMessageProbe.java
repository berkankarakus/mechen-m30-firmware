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
import java.nio.file.Paths;
import java.security.MessageDigest;

/** Execute music.ap's play-mode byte producer and capture its 0x304 request. */
public class RunMusicPlayModeMessageProbe extends GhidraScript {
    private static final long ENTRY = 0x40614f30L;
    private static final long FLAGS = 0x9fc15418L;
    private static final long SEND_MESSAGE = 0xbfc16408L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc15000L;
    private static final int RAM_SIZE = 0x6000;
    private static final long STACK = 0x9fc1a000L;
    private static final long SENTINEL_RETURN = 0x1234L;
    private static final String EXPECTED_SHA256 =
        "662e379602707a9c4b0dcd6b94b591dd77c2b5f7a557fcb03b8c2a5c9b1baac3";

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

    private int byteAt(EmulatorHelper emulator, long at) throws Exception {
        return emulator.readMemory(addr(at), 1)[0] & 0xff;
    }

    private void putWord(EmulatorHelper emulator, long at, long value) throws Exception {
        emulator.writeMemory(addr(at), new byte[] {
            (byte)value, (byte)(value >>> 8), (byte)(value >>> 16), (byte)(value >>> 24)
        });
    }

    private String sha256(String path) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256")
            .digest(Files.readAllBytes(Paths.get(path)));
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

    private void runCase(EmulatorHelper emulator, int input, int flags) throws Exception {
        putWord(emulator, FLAGS, flags);
        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", input);
        emulator.writeRegister("a1", 0);
        emulator.writeRegister("a2", 0);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("v0", 0);
        emulator.writeRegister("s1", 0);
        emulator.writeRegister("pc", ENTRY);

        int messageCalls = 0;
        int steps = 0;
        for (; steps < 1000; steps++) {
            long pc = reg(emulator, "pc") & ~1L;
            if (pc == STOP) {
                int expectedPayload = input | ((flags & 0x4000) == 0 ? 0 : 0x40);
                require(messageCalls == 1, "play-mode function did not send exactly one message");
                println(String.format(
                    "MUSIC PLAY MODE CASE input=0x%02x flags=0x%04x payload=0x%02x sender-return=0x%08x steps=%d",
                    input, flags, expectedPayload, reg(emulator, "v0"), steps));
                return;
            }

            if (pc == SEND_MESSAGE) {
                long payload = reg(emulator, "a0");
                long destination = reg(emulator, "a1");
                long messageId = reg(emulator, "a2");
                int value = byteAt(emulator, payload);
                int expectedValue = input | ((flags & 0x4000) == 0 ? 0 : 0x40);
                require(destination == 0 && messageId == 0x304 && value == expectedValue,
                    String.format("unexpected message call args=%08x,%08x,%08x payload=%02x expected=%02x",
                        payload, destination, messageId, value, expectedValue));
                long returnAddress = reg(emulator, "ra");
                require((returnAddress & 1L) == 1L,
                    "message sender return address lost MIPS16 tag");
                messageCalls++;
                emulator.writeRegister("v0", SENTINEL_RETURN);
                emulator.writeRegister("pc", returnAddress & ~1L);
                continue;
            }

            if (!currentProgram.getMemory().contains(addr(pc))) {
                throw new Exception(String.format("unmapped play-mode address 0x%08x", pc));
            }
            if (!emulator.step(monitor)) {
                throw new Exception(String.format("stopped at 0x%08x: %s",
                    pc, emulator.getLastError()));
            }
        }

        throw new Exception(String.format("play-mode case exceeded step limit input=0x%02x flags=0x%04x",
            input, flags));
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1, "usage: probe MUSIC_AP_PATH");
        String actualSha256 = sha256(getScriptArgs()[0]);
        require(EXPECTED_SHA256.equals(actualSha256),
            "music.ap SHA-256 mismatch: " + actualSha256);

        Memory memory = currentProgram.getMemory();
        MemoryBlock ram = memory.createInitializedBlock("music_play_mode_probe_ram", addr(RAM),
            new ByteArrayInputStream(new byte[RAM_SIZE]), RAM_SIZE, monitor, false);
        ram.setRead(true);
        ram.setWrite(true);

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);

            int[] inputValues = {0, 1, 0x10, 0x40, 0xff};
            int[] flagValues = {0, 0x20, 0x4000, 0x4020};
            for (int input : inputValues) {
                for (int flags : flagValues) {
                    runCase(emulator, input, flags);
                }
            }
        } finally {
            emulator.dispose();
        }

        println("MUSIC PLAY MODE MESSAGE P-CODE PASS cases=20 message=0x304 synthetic=sender");
    }
}
