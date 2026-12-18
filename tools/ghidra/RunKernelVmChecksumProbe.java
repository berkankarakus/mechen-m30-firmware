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
import java.util.Arrays;

/** Execute the extracted kernel's small-record checksum helper; RAM is synthetic. */
public class RunKernelVmChecksumProbe extends GhidraScript {
    private static final long ENTRY = 0xbfc19b10L;
    private static final long STOP = 0x00700300L;
    private static final long RAM = 0x9fc18000L;
    private static final long SOURCE = RAM + 0x100L;
    private static final long DESTINATION = RAM + 0x200L;
    private static final long STACK = RAM + 0x2f00L;
    private static final int RAM_SIZE = 0x3000;
    private static final String EXPECTED_SHA256 =
        "deaf67edce7eca6397abd1ca91f742ccbe70f451bb4926c75c7e46862e3b2988";
    private static final byte[] PAYLOAD = {
        (byte)0x01, (byte)0x23, (byte)0x45, (byte)0x67, (byte)0x89
    };

    private EmulatorHelper emulator;

    private Address address(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private void require(boolean condition, String message) throws Exception {
        if (!condition) {
            throw new Exception(message);
        }
    }

    private long register(String name) throws Exception {
        return emulator.readRegister(name).longValue() & 0xffffffffL;
    }

    private byte[] expectedRecord() {
        int sum = 0;
        int xor = 0;
        for (byte value : PAYLOAD) {
            int octet = value & 0xff;
            sum = (sum + octet) & 0xff;
            xor ^= octet;
        }

        return new byte[] {
            PAYLOAD[0], PAYLOAD[1], PAYLOAD[2], PAYLOAD[3], PAYLOAD[4],
            (byte)sum, (byte)xor, (byte)(~sum + 0x5a), (byte)(~xor + 0xa5)
        };
    }

    private void invoke(int mode) throws Exception {
        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", SOURCE);
        emulator.writeRegister("a1", DESTINATION);
        emulator.writeRegister("a2", PAYLOAD.length);
        emulator.writeRegister("a3", PAYLOAD.length);
        emulator.writeMemory(address(STACK + 0x10L), new byte[] {
            (byte)mode, 0, 0, 0
        });
        emulator.writeRegister("pc", ENTRY);

        for (int step = 0; step < 2000; step++) {
            long pc = register("pc") & ~1L;
            if (pc == STOP) {
                return;
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "emulator stopped at 0x%08x: %s", pc, emulator.getLastError()));
            }
        }

        throw new Exception(String.format(
            "step limit reached at PC 0x%08x", register("pc") & ~1L));
    }

    private long runCase(int mode, byte[] sourceData, byte[] destinationData)
            throws Exception {
        emulator.writeMemory(address(SOURCE), sourceData);
        emulator.writeMemory(address(DESTINATION), destinationData);
        invoke(mode);
        return register("v0");
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1,
            "usage: RunKernelVmChecksumProbe.java KER_XSYS.BIN");
        byte[] image = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        String digest = java.util.HexFormat.of().formatHex(
            MessageDigest.getInstance("SHA-256").digest(image));
        require(EXPECTED_SHA256.equals(digest), "ker_xsys.bin SHA-256 mismatch: " + digest);
        require(currentProgram.getMemory().getBlock(address(ENTRY)) != null,
            "ker_xsys code is not mapped");

        Memory memory = currentProgram.getMemory();
        MemoryBlock ram = memory.createInitializedBlock(
            "kernel_vm_checksum_probe_ram", address(RAM),
            new ByteArrayInputStream(new byte[RAM_SIZE]), RAM_SIZE, monitor, false);
        ram.setRead(true);
        ram.setWrite(true);

        emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(
                currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);

            byte[] emptyRecord = new byte[PAYLOAD.length + 4];
            long writeResult = runCase(1, PAYLOAD, emptyRecord);
            byte[] expected = expectedRecord();
            byte[] written = emulator.readMemory(address(DESTINATION), expected.length);
            require(writeResult == 0, "checksum writer did not return zero");
            require(Arrays.equals(written, expected), "checksum writer output mismatch");

            byte[] cleanDestination = new byte[expected.length];
            long validResult = runCase(0, expected, cleanDestination);
            require(validResult == 0, "valid checksum was rejected");

            byte[] corruptDestination = expected.clone();
            corruptDestination[PAYLOAD.length] ^= 1;
            long destinationCorruptionResult = runCase(0, expected, corruptDestination);
            require(destinationCorruptionResult == 0,
                "destination checksum affected source validation");

            for (int trailerByte = PAYLOAD.length;
                    trailerByte < expected.length;
                    trailerByte++) {
                byte[] corrupted = expected.clone();
                corrupted[trailerByte] ^= 1;
                long invalidResult = runCase(0, corrupted, expected);
                require(invalidResult == 0xffffffffL,
                    "corrupted checksum byte was accepted at offset " + trailerByte);
            }

            println("KERNEL VM CHECKSUM P-CODE PASS payload=5 trailer=4 corruptions=5 "
                + "synthetic_ram=1 kernel_services=none");
        }
        finally {
            emulator.dispose();
        }
    }
}
