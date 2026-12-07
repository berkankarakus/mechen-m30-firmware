import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.HexFormat;

/** Trace the mmm_pp callback pointer passed to kernel operation 0x21. */
public class RunMmmPpCallbackRegistrationProbe extends GhidraScript {
    private static final long ENTRY = 0x68012eb0L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc20000L;
    private static final int RAM_SIZE = 0x4000;
    private static final long STATE = RAM + 0x1000;
    private static final long STACK = RAM + RAM_SIZE - 0x100L;
    private static final long CALLBACK_POINTER_CELL = 0x68012ee4L;
    private static final long MODULE_POINTER_CELL = 0x68012ee8L;
    private static final long KERNEL_STUB = 0xbfc13a64L;
    private static final long EXPECTED_CALLBACK = 0xbfc13599L;
    private static final long EXPECTED_KERNEL_POINTER = KERNEL_STUB + 1;
    private static final long EXPECTED_KERNEL_STUB_WORD = 0xe8056b0fL;
    private static final String EXPECTED_MMM_PP_SHA256 =
        "9a7a6c2215b2594e2ef816b8a3e592968921afff7747f3cadbd6e71bf74047d6";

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

    private long word(EmulatorHelper emulator, long location) throws Exception {
        byte[] bytes = emulator.readMemory(address(location), 4);
        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    private long programWord(long location) throws Exception {
        byte[] bytes = new byte[4];
        currentProgram.getMemory().getBytes(address(location), bytes);
        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    private void writeWord(EmulatorHelper emulator, long location, long value) throws Exception {
        emulator.writeMemory(address(location), new byte[] {
            (byte)value, (byte)(value >>> 8), (byte)(value >>> 16), (byte)(value >>> 24)
        });
    }

    private String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);

        return HexFormat.of().formatHex(digest);
    }

    private void returnFromService(EmulatorHelper emulator, long result) throws Exception {
        long returnAddress = register(emulator, "ra");
        require((returnAddress & 1L) == 1L,
            String.format("module service return address is not MIPS16 tagged: 0x%08x", returnAddress));
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
    }

    private void runCase(int initialGate, boolean expectCall) throws Exception {
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        int[] serviceCalls = {0};
        long[] serviceArguments = new long[5];
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            emulator.writeMemory(address(RAM), new byte[RAM_SIZE]);
            writeWord(emulator, STATE + 0xb0, initialGate);
            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", STATE);
            emulator.writeRegister("a1", 0);
            emulator.writeRegister("a2", 0);
            emulator.writeRegister("a3", 0);
            emulator.writeRegister("v0", 0);
            emulator.writeRegister("v1", 0);
            emulator.writeRegister("gp", 0);
            emulator.writeRegister("pc", ENTRY);

            boolean returned = false;
            for (int steps = 0; steps < 2000; steps++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }

                if (pc == KERNEL_STUB) {
                    require(emulator.step(monitor), "kernel selector instruction failed");
                    require((register(emulator, "pc") & ~1L) == KERNEL_STUB + 2,
                        "kernel stub did not reach its break instruction");
                    require(register(emulator, "v1") == 0x0f,
                        "kernel stub selected an unexpected module");
                    for (int index = 0; index < 4; index++) {
                        serviceArguments[index] = register(emulator, "a" + index);
                    }
                    serviceArguments[4] = register(emulator, "v1");
                    serviceCalls[0]++;
                    returnFromService(emulator, 1);
                    continue;
                }

                require(pc != STOP, "callback registration returned before the service call");
                if (!emulator.step(monitor)) {
                    throw new Exception(String.format("probe stopped at 0x%08x: %s",
                        pc, emulator.getLastError()));
                }
            }

            require(returned, "callback registration did not return before the step limit");
            require(serviceCalls[0] == (expectCall ? 1 : 0),
                "callback registration gate made an unexpected number of service calls");
            String serviceResult = expectCall ? "synthetic-1" : "not-called";
            if (expectCall) {
                    require(serviceArguments[0] == EXPECTED_CALLBACK
                        && serviceArguments[1] == 2
                        && serviceArguments[2] == 0
                        && serviceArguments[3] == 0x21
                            && serviceArguments[4] == 0x0f,
                    String.format("unexpected kernel service tuple: %08x/%08x/%08x/%08x slot=%x",
                        serviceArguments[0], serviceArguments[1], serviceArguments[2],
                        serviceArguments[3], serviceArguments[4]));
                require(word(emulator, STATE + 0xb0) == 1,
                    "synthetic service result was not stored in state+0xb0");
            } else {
                require(word(emulator, STATE + 0xb0) == 0,
                    "closed callback gate unexpectedly changed state+0xb0");
            }

            println(String.format(
                "MMM_PP CALLBACK OP-0x21 PCODE PASS gate=%08x calls=%d callback=%08x "
                    + "kernel-op=0x21 result=%s stored=%08x",
                initialGate,
                serviceCalls[0],
                expectCall ? serviceArguments[0] : 0,
                serviceResult,
                word(emulator, STATE + 0xb0)));
        } finally {
            emulator.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1,
            "usage: RunMmmPpCallbackRegistrationProbe.java MMM_PP.AL");
        byte[] image = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        require(EXPECTED_MMM_PP_SHA256.equals(sha256(image)), "mmm_pp.al SHA-256 mismatch");
        require(programWord(CALLBACK_POINTER_CELL) == EXPECTED_CALLBACK,
            "kernel callback pointer changed");
        require(programWord(MODULE_POINTER_CELL) == EXPECTED_KERNEL_POINTER,
            "kernel service pointer changed");
        require(programWord(KERNEL_STUB) == EXPECTED_KERNEL_STUB_WORD,
            "kernel stub bytes changed");

        Memory memory = currentProgram.getMemory();
        MemoryBlock ram = memory.getBlock(address(RAM));
        if (ram == null) {
            ram = memory.createInitializedBlock("mmm_pp_callback_probe_ram", address(RAM),
                new ByteArrayInputStream(new byte[RAM_SIZE]), RAM_SIZE, monitor, false);
        }
        require(ram.getStart().equals(address(RAM)) && ram.getSize() == RAM_SIZE,
            "unexpected RAM mapping at the synthetic probe address");
        ram.setRead(true);
        ram.setWrite(true);
        ram.setExecute(true);

        runCase(-1, true);
        runCase(0, false);
        println("MMM_PP CALLBACK OP-0x21 P-CODE COMPLETE callback-semantics=UNKNOWN "
            + "kernel-service-effects=synthetic");
    }
}
