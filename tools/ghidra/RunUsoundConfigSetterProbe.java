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
import java.util.Arrays;

/** Execute the real USOUND operation-3 config setter with a synthetic copy service. */
public class RunUsoundConfigSetterProbe extends GhidraScript {
    private static final long ENTRY = 0xbfc31628L;
    private static final long COPY_STUB = 0xbfc326a8L;
    private static final long STOP = 0x700300L;
    private static final long DATA = 0x9fc33c00L;
    private static final long TARGET = 0x9fc33e20L;
    private static final long SOURCE = 0x10001000L;
    private static final long RAM = 0x10000000L;
    private static final int RAM_SIZE = 0x5000;
    private static final long STACK = RAM + RAM_SIZE - 0x100;
    private static final String EXPECTED_SHA256 =
        "e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc";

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

    private int readByte(EmulatorHelper emulator, long location) throws Exception {
        return emulator.readMemory(addr(location), 1)[0] & 0xff;
    }

    private long readWordAt(byte[] bytes, int offset) {
        return (bytes[offset] & 0xffL)
            | ((bytes[offset + 1] & 0xffL) << 8)
            | ((bytes[offset + 2] & 0xffL) << 16)
            | ((bytes[offset + 3] & 0xffL) << 24);
    }

    private String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

    private void createBlock(Memory memory, String name, long start, byte[] bytes)
            throws Exception {
        MemoryBlock block = memory.createInitializedBlock(
            name,
            addr(start),
            new ByteArrayInputStream(bytes),
            bytes.length,
            monitor,
            false
        );
        block.setRead(true);
        block.setWrite(true);
        block.setExecute(true);
    }

    private int runCase(EmulatorHelper emulator, int value) throws Exception {
        emulator.writeMemory(addr(SOURCE), new byte[] {(byte)value});
        emulator.writeMemory(addr(TARGET), new byte[] {0});
        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("s0", 0);
        emulator.writeRegister("s1", 0);
        emulator.writeRegister("a0", 5);
        emulator.writeRegister("a1", SOURCE);
        emulator.writeRegister("a2", 1);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("pc", ENTRY);

        int copyCalls = 0;
        int steps = 0;
        for (; steps < 10000; steps++) {
            long pc = reg(emulator, "pc") & ~1L;
            if (pc == STOP) {
                break;
            }

            if (pc == COPY_STUB) {
                long destination = reg(emulator, "a0");
                long source = reg(emulator, "a1");
                long length = reg(emulator, "a2");
                long copyFlag = reg(emulator, "a3");
                require(destination == TARGET && source == SOURCE
                        && length == 1 && copyFlag == 0,
                    String.format("unexpected copy args %08x,%08x,%08x,%08x",
                        destination, source, length, copyFlag));
                byte[] payload = emulator.readMemory(addr(source), (int)length);
                emulator.writeMemory(addr(destination), payload);
                copyCalls++;
                emulator.writeRegister("v0", 0);
                emulator.writeRegister("pc", reg(emulator, "ra") & ~1L);
                continue;
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format("p-code stopped at 0x%08x: %s",
                    pc, emulator.getLastError()));
            }
        }

        require((reg(emulator, "pc") & ~1L) == STOP,
            "operation-3 wrapper did not return");
        require(copyCalls == 1, "expected one synthetic copy boundary");
        require(readByte(emulator, TARGET) == value,
            String.format("source value %02x was not copied to target", value));
        println(String.format(
            "USOUND OP3 CONFIG P-CODE PASS index=5 target=%08x value=%02x copy-calls=%d steps=%d synthetic-copy=true",
            TARGET, readByte(emulator, TARGET), copyCalls, steps));

        return steps;
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1, "usage: probe USOUND.DRV");
        byte[] driver = Files.readAllBytes(Path.of(getScriptArgs()[0]));
        require(EXPECTED_SHA256.equals(sha256(driver)), "usound.drv SHA-256 mismatch");
        require(readWordAt(driver, 0x2a40) == 0xbfc31629L,
            "operation-3 table entry changed");
        require(readWordAt(driver, 0x1850) == 0xbfc31de9L,
            "operation-3 wrapper target changed");
        require(readWordAt(driver, 0x2080) == TARGET,
            "config index 5 destination changed");
        require(readWordAt(driver, 0x2088) == 0xbfc326a9L,
            "copy boundary pointer changed");

        Memory memory = currentProgram.getMemory();
        require(memory.getBlock(addr(ENTRY)) != null,
            "usound driver code was not loaded at its expected address");
        createBlock(memory, "usound_config_probe_data", DATA, new byte[0x228]);
        createBlock(memory, "usound_config_probe_ram", RAM, new byte[RAM_SIZE]);
        byte[] dataSegment = Arrays.copyOfRange(driver, 0x2900, 0x2a54);
        memory.setBytes(addr(DATA), dataSegment);
        Register isa = currentProgram.getRegister("ISA_MODE");
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);

        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(isa, BigInteger.ONE);

            int zeroSteps = runCase(emulator, 0);
            int oneSteps = runCase(emulator, 1);
            println(String.format(
                "USOUND CONFIG SETTER PROBE PASS driver-sha256=%s values=0,1 steps=%d,%d table-dispatch=inferred copy=synthetic",
                EXPECTED_SHA256, zeroSteps, oneSteps));
        }
        finally {
            emulator.dispose();
        }
    }
}
