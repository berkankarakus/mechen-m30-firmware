import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.lang.Register;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.pcode.emulate.BreakCallBack;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/** Trace the real USOUND AP route-initialization function and its aud_dev calls. */
public class RunUsoundRouteInitProbe extends GhidraScript {
    private static final long ENTRY = 0x48714400L;
    private static final long STOP = 0x700300L;
    private static final long MODULE_0C_STUB = 0xbfc16408L;
    private static final long SHARED_RAM = 0x9fc00000L;
    private static final int SHARED_RAM_SIZE = 0x20000;
    private static final long STACK = 0x9fc1f000L;
    private static final long FLAG_POINTER_CELL = 0x48714440L;
    private static final long STATE_POINTER_CELL = 0x48714448L;
    private static final String EXPECTED_AP_SHA256 =
        "e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf";

    private final List<String> calls = new ArrayList<>();

    private Address address(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private long register(EmulatorHelper emulator, String name) throws Exception {
        return emulator.readRegister(name).longValue() & 0xffffffffL;
    }

    private long readProgramWord(long location) throws Exception {
        byte[] bytes = new byte[4];
        currentProgram.getMemory().getBytes(address(location), bytes);

        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    private String sha256(Path path) throws Exception {
        return HexFormat.of().formatHex(
            MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path))
        );
    }

    private void require(boolean condition, String message) throws Exception {
        if (!condition) {
            throw new Exception(message);
        }
    }

    private void ensureRam() throws Exception {
        Memory memory = currentProgram.getMemory();
        if (memory.getBlock(address(SHARED_RAM)) != null) {
            return;
        }

        MemoryBlock block = memory.createInitializedBlock(
            "usound_route_probe_ram",
            address(SHARED_RAM),
            new ByteArrayInputStream(new byte[SHARED_RAM_SIZE]),
            SHARED_RAM_SIZE,
            monitor,
            false
        );
        block.setRead(true);
        block.setWrite(true);
        block.setExecute(true);
    }

    private void returnFromCall(EmulatorHelper emulator, long result) throws Exception {
        long returnAddress = register(emulator, "ra");
        require((returnAddress & 1L) == 1L,
            String.format("MIPS16 return address lost its mode bit: 0x%08x", returnAddress));
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
        emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
    }

    private int execute(EmulatorHelper emulator, long flagAddress, long stateAddress)
        throws Exception {
        emulator.writeMemory(address(flagAddress), new byte[] {0});
        emulator.writeMemory(address(stateAddress + 1), new byte[] {(byte)0x5a});
        emulator.writeMemory(address(stateAddress + 2), new byte[] {(byte)0xa5});
        emulator.writeRegister("sp", STACK + 0x800);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", 0);
        emulator.writeRegister("a1", 0);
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

            if (pc == MODULE_0C_STUB) {
                long a0 = register(emulator, "a0");
                long a1 = register(emulator, "a1");
                long a2 = register(emulator, "a2");
                long a3 = register(emulator, "a3");
                long returnAddress = register(emulator, "ra");
                calls.add(String.format(
                    "module=0x0c a0=0x%08x a1=0x%08x a2=0x%08x op=0x%x ra=0x%08x",
                    a0, a1, a2, a3, returnAddress
                ));
                returnFromCall(emulator, 0);

                continue;
            }

            if (!currentProgram.getMemory().contains(address(pc))) {
                throw new Exception(String.format("unmapped instruction at 0x%08x", pc));
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "execution stopped at 0x%08x: %s",
                    pc,
                    emulator.getLastError()
                ));
            }
        }

        throw new Exception("USOUND route initialization exceeded the instruction limit");
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1, "usage: RunUsoundRouteInitProbe.java USOUND.AP");
        Path apPath = Path.of(getScriptArgs()[0]);
        require(EXPECTED_AP_SHA256.equals(sha256(apPath)), "usound.ap SHA-256 mismatch");
        ensureRam();

        long flagAddress = readProgramWord(FLAG_POINTER_CELL);
        long stateAddress = readProgramWord(STATE_POINTER_CELL);
        require(flagAddress >= SHARED_RAM && flagAddress < SHARED_RAM + SHARED_RAM_SIZE,
            String.format("unexpected flag target 0x%08x", flagAddress));
        require(stateAddress >= SHARED_RAM && stateAddress + 3 < SHARED_RAM + SHARED_RAM_SIZE,
            String.format("unexpected state target 0x%08x", stateAddress));

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            int steps = execute(emulator, flagAddress, stateAddress);
            println(String.format(
                "USOUND_ROUTE_INIT flag=0x%08x state=0x%08x state+1=0x5a state+2=0xa5 steps=%d",
                flagAddress, stateAddress, steps
            ));
            for (int index = 0; index < calls.size(); index++) {
                println(String.format("CALL[%d] %s [synthetic module-0x0c return=0]",
                    index, calls.get(index)));
            }
            require(calls.size() == 3,
                "expected three aud_dev calls from route initialization: " + calls);
            require(calls.get(0).contains("a0=0x00000002")
                && calls.get(0).contains("a1=0x0000005a")
                && calls.get(0).contains("op=0x4"), "aud_dev op-4 call shape changed");
            require(calls.get(1).contains("a0=0x00000013")
                && calls.get(1).contains("a1=0x00000002")
                && calls.get(1).contains("op=0xf"), "aud_dev op-0xf call shape changed");
            require(calls.get(2).contains("a0=0x000000a5")
                && calls.get(2).contains("a1=0x0000005a")
                && calls.get(2).contains("a2=0x00001388")
                && calls.get(2).contains("op=0x11"), "aud_dev op-0x11 call shape changed");
            println("USOUND_ROUTE_INIT PASS order=op4,op0xf,op0x11 selector=19");
        }
        finally {
            emulator.dispose();
        }
    }
}
