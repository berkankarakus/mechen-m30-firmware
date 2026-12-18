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

/** Execute the resident total-time wrapper and capture its synchronous message request. */
public class RunMusicTotalTimeQueryProbe extends GhidraScript {
    private static final long ENTRY = 0xbfc16484L;
    private static final long SERVICE_HELPER = 0xbfc16408L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc17000L;
    private static final int RAM_SIZE = 0x1000;
    private static final long STACK = RAM + RAM_SIZE - 0x100;
    private static final long OUTPUT = RAM + 0x100;
    private static final int SYNTHETIC_TOTAL = 203_450;
    private static final String EXPECTED_SHA256 =
        "faa6b68a68de78ef45c2a9d9ad664b6b6310a93f21f9a07b29467827abd49193";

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
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

    private void mapRam(Memory memory) throws Exception {
        MemoryBlock block = memory.createInitializedBlock(
            "music_total_time_query_ram",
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

    private void verifyInput() throws Exception {
        require(getScriptArgs().length == 1,
            "usage: RunMusicTotalTimeQueryProbe.java STOCK_MUSIC_AP");
        byte[] image = Files.readAllBytes(Path.of(getScriptArgs()[0]));
        require(EXPECTED_SHA256.equals(sha256(image)), "stock music.ap SHA-256 mismatch");
    }

    @Override
    public void run() throws Exception {
        verifyInput();
        mapRam(currentProgram.getMemory());

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        int serviceCalls = 0;
        long[] serviceArguments = new long[4];

        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw operation) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);

            writeWord(emulator, OUTPUT, 0);
            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", OUTPUT);
            emulator.writeRegister("a1", 0);
            emulator.writeRegister("a2", 0);
            emulator.writeRegister("a3", 0);
            emulator.writeRegister("s1", 0);
            emulator.writeRegister("pc", ENTRY);

            for (int step = 0; step < 1000; step++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    require(serviceCalls == 1,
                        "expected one synchronous status request, got " + serviceCalls);
                    require(serviceArguments[0] == 0
                        && serviceArguments[1] == OUTPUT
                        && serviceArguments[2] == 0x32c,
                        String.format("unexpected helper arguments %08x/%08x/%08x/%08x",
                            serviceArguments[0], serviceArguments[1],
                            serviceArguments[2], serviceArguments[3]));
                    require(readWord(emulator, OUTPUT) == SYNTHETIC_TOTAL,
                        "wrapper did not preserve the service result in output word 0");

                    println(String.format(
                        "MUSIC TOTAL-TIME QUERY P-CODE PASS wrapper=0xbfc16484 "
                            + "service=0xbfc16408 msg=0x%03x output=%08x total=%d "
                            + "synthetic=message-service-response",
                        serviceArguments[2],
                        serviceArguments[1],
                        readWord(emulator, OUTPUT)
                    ));

                    return;
                }

                if (pc == SERVICE_HELPER) {
                    serviceCalls++;
                    serviceArguments[0] = register(emulator, "a0");
                    serviceArguments[1] = register(emulator, "a1");
                    serviceArguments[2] = register(emulator, "a2");
                    serviceArguments[3] = register(emulator, "a3");

                    writeWord(emulator, serviceArguments[1], SYNTHETIC_TOTAL);

                    long returnAddress = register(emulator, "ra");
                    require((returnAddress & 1L) == 1L,
                        "resident helper call lost the MIPS16 ISA tag");
                    emulator.writeRegister("v0", 1);
                    emulator.writeRegister("pc", returnAddress & ~1L);
                    emulator.setContextRegister(
                        currentProgram.getRegister("ISA_MODE"),
                        BigInteger.ONE
                    );
                    continue;
                }

                if (!emulator.step(monitor)) {
                    throw new Exception(String.format(
                        "resident total-time wrapper stopped at 0x%08x "
                            + "args=%08x/%08x/%08x/%08x: %s",
                        pc,
                        register(emulator, "a0"),
                        register(emulator, "a1"),
                        register(emulator, "a2"),
                        register(emulator, "a3"),
                        emulator.getLastError()
                    ));
                }
            }

            throw new Exception("resident total-time wrapper exceeded the instruction limit");
        }
        finally {
            emulator.dispose();
        }
    }
}
