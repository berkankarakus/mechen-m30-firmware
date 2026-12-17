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
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/** Trace aud_dev op 0x0f with USOUND's selector 19 and capture its MMIO writes. */
public class RunAuddevRoute19Probe extends GhidraScript {
    private static final long ENTRY = 0x2c1098a0L;
    private static final long STOP = 0x700300L;
    private static final long ROM_HELPER = 0xbfc09f5cL;
    private static final long STACK = 0x9fc1af00L;
    private static final long RAM = 0x9fc00000L;
    private static final int RAM_SIZE = 0x20000;
    private static final long AUDIO_REGISTERS = 0xc0000000L;
    private static final int AUDIO_REGISTER_SIZE = 0x1100;
    private static final long CONTROL_REGISTERS = 0xc0050000L;
    private static final int CONTROL_REGISTER_SIZE = 0x2100;
    private static final long ROUTE_REGISTERS = 0xc0160000L;
    private static final int ROUTE_REGISTER_SIZE = 0x100;
    private static final long ROUTE19_CONTROL = 0xc0160060L;
    private static final long ROUTE19_ENABLE_MASK = 0x1802L;
    private static final long ROUTE19_CONTROL_VALUE = 0x11e02L;
    private static final String EXPECTED_SHA256 =
        "3349287198faaa90a503353673674d5628e85711db9ee16217db5a803484f09c";

    private final List<String> romCalls = new ArrayList<>();

    private Address address(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace()
            .getAddress(value & 0xffffffffL);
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

    private void mapWritable(Memory memory, long start, int size, String name)
        throws Exception {
        MemoryBlock block = memory.createInitializedBlock(
            name,
            address(start),
            new ByteArrayInputStream(new byte[size]),
            size,
            monitor,
            false
        );
        block.setRead(true);
        block.setWrite(true);
    }

    private String sha256(Path path) throws Exception {
        return HexFormat.of().formatHex(
            MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path))
        );
    }

    private int execute(EmulatorHelper emulator) throws Exception {
        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", 19);
        emulator.writeRegister("a1", 2);
        emulator.writeRegister("a2", 0);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("s0", 0);
        emulator.writeRegister("s1", 0);
        emulator.writeRegister("pc", ENTRY);
        emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);

        for (int step = 0; step < 10000; step++) {
            long pc = register(emulator, "pc") & ~1L;
            if (pc == STOP) {
                return step;
            }

            if (pc == ROM_HELPER) {
                long returnAddress = register(emulator, "ra");
                require((returnAddress & 1L) == 1L,
                    String.format("ROM helper return address is not MIPS16: 0x%08x", returnAddress));
                String call = String.format(
                    "args=(%08x,%08x,%08x,%08x) ra=0x%08x",
                    register(emulator, "a0"),
                    register(emulator, "a1"),
                    register(emulator, "a2"),
                    register(emulator, "a3"),
                    returnAddress
                );
                romCalls.add(call);
                println(String.format(
                    "ROM_HELPER pc=0x%08x %s [synthetic return=0]",
                    pc,
                    call
                ));
                emulator.writeRegister("v0", 0);
                emulator.writeRegister("pc", returnAddress & ~1L);
                emulator.setContextRegister(
                    currentProgram.getRegister("ISA_MODE"),
                    BigInteger.ONE
                );

                continue;
            }

            if (!currentProgram.getMemory().contains(address(pc))) {
                throw new Exception(String.format("unmapped instruction 0x%08x", pc));
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "execution stopped at 0x%08x: %s",
                    pc,
                    emulator.getLastError()
                ));
            }
        }

        throw new Exception("aud_dev selector-19 route operation exceeded step limit");
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1,
            "usage: RunAuddevRoute19Probe.java AUD_DEV.DRV");
        Path driverPath = Path.of(getScriptArgs()[0]);
        require(EXPECTED_SHA256.equals(sha256(driverPath)), "aud_dev.drv SHA-256 mismatch");

        Memory memory = currentProgram.getMemory();
        require(memory.getBlock(address(ENTRY)) != null,
            "bank-B4 was not mapped at the expected far-pointer window");
        require(memory.getBlock(address(0x2c189400L)) != null,
            "bank-B6 helper was not mapped at the expected far-pointer window");
        mapWritable(memory, RAM, RAM_SIZE, "route19_synthetic_ram");
        mapWritable(memory, AUDIO_REGISTERS, AUDIO_REGISTER_SIZE, "route19_audio_registers");
        mapWritable(memory, CONTROL_REGISTERS, CONTROL_REGISTER_SIZE, "route19_control_registers");
        mapWritable(memory, ROUTE_REGISTERS, ROUTE_REGISTER_SIZE, "route19_route_registers");

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw operation) {
                    return true;
                }
            });
            int steps = execute(emulator);
            long routeControl = readWord(emulator, ROUTE19_CONTROL);
            require(register(emulator, "v0") == 0,
                "aud_dev op 0x0f returned a nonzero status");
            require(romCalls.size() == 2,
                "expected two synthetic ROM helper calls: " + romCalls);
            require(routeControl == ROUTE19_CONTROL_VALUE,
                String.format("route-19 control value=0x%08x", routeControl));
            require((routeControl & ROUTE19_ENABLE_MASK) == ROUTE19_ENABLE_MASK,
                "route-19 enable mask was not set in the control word");

            int changedWords = 0;
            for (int offset = 0; offset < ROUTE_REGISTER_SIZE; offset += 4) {
                long value = readWord(emulator, ROUTE_REGISTERS + offset);
                if (value != 0) {
                    println(String.format("MMIO_ROUTE +0x%02x = 0x%08x", offset, value));
                    changedWords++;
                }
            }
            println(String.format(
                "AUDDEV_ROUTE19 ret=0x%08x steps=%d changed_route_words=%d",
                register(emulator, "v0"),
                steps,
                changedWords
            ));
            println(String.format(
                "ROUTE19_CONTROL address=0x%08x value=0x%08x mask=0x%04x set=true [real MIPS16 writes; synthetic ROM return=0, MMIO starts at zero]",
                ROUTE19_CONTROL,
                routeControl,
                ROUTE19_ENABLE_MASK
            ));
            println("SYNTHETIC: ROM helper return=0, RAM, MMIO starting at zero; no hardware behavior inferred");
        }
        finally {
            emulator.dispose();
        }
    }
}
