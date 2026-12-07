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
import java.util.HexFormat;
import java.util.List;

/** Trace the real manager 0x201 handler to its synthetic application-service boundary. */
public class RunManager201LaunchParameterProbe extends GhidraScript {
    private static final long ENTRY = 0x7f196200L;
    private static final long FIRST_IMPORT = 0xbfc13de0L;
    private static final long LAST_IMPORT = 0xbfc13df0L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc1a000L;
    private static final long MESSAGE = RAM + 0x100L;
    private static final long STACK = RAM + 0x1f00L;
    private static final long MANAGER_STATE_APP_ID = 0x9fc1a1b1L;
    private static final int RAM_SIZE = 0x2000;
    private static final int DEFAULT_APP_ID = 11;
    private static final int DEFAULT_CURRENT_APP_ID = 0;
    private int appId;
    private int currentAppId;
    private int launchParameter;
    private static final String EXPECTED_SHA256 =
        "d94d2406d5e88efee1ffacff2d399ce7d865410ac7458efdb9f185eae359af7a";

    private Address address(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private long register(EmulatorHelper emulator, String name) throws Exception {
        return emulator.readRegister(name).longValue() & 0xffffffffL;
    }

    private void require(boolean condition, String message) throws Exception {
        if (!condition) {
            throw new Exception(message);
        }
    }

    private byte[] read(EmulatorHelper emulator, long location, int length) throws Exception {
        return emulator.readMemory(address(location), length);
    }

    private String cString(EmulatorHelper emulator, long location) throws Exception {
        StringBuilder value = new StringBuilder();
        for (int offset = 0; offset < 32; offset++) {
            int character = read(emulator, location + offset, 1)[0] & 0xff;
            if (character == 0) {
                break;
            }
            value.append((char) character);
        }

        return value.toString();
    }

    private void returnFromService(EmulatorHelper emulator, long result) throws Exception {
        long returnAddress = register(emulator, "ra");
        require((returnAddress & 1L) == 1L,
            String.format("service return address lacks MIPS16 tag: 0x%08x", returnAddress));
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length >= 2 && getScriptArgs().length <= 4,
            "usage: RunManager201LaunchParameterProbe.java MANAGER.AP PARAMETER [APP_ID [CURRENT_APP_ID]]");
        launchParameter = Integer.decode(getScriptArgs()[1]);
        appId = getScriptArgs().length >= 3
            ? Integer.decode(getScriptArgs()[2])
            : DEFAULT_APP_ID;
        currentAppId = getScriptArgs().length >= 4
            ? Integer.decode(getScriptArgs()[3])
            : DEFAULT_CURRENT_APP_ID;
        require(launchParameter >= 0 && launchParameter <= 0xff,
            "launch parameter must fit one byte");
        require(appId >= 0 && appId <= 0x12,
            "target app id must be in the manager table range 0..0x12");
        require(currentAppId >= 0 && currentAppId <= 0x12,
            "current app id must be in the manager table range 0..0x12");
        require(appId != currentAppId,
            "this probe covers the app-change branch, so app ids must differ");
        byte[] image = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        String actualHash = HexFormat.of().formatHex(
            MessageDigest.getInstance("SHA-256").digest(image));
        require(EXPECTED_SHA256.equals(actualHash), "manager.ap SHA-256 mismatch: " + actualHash);

        Memory memory = currentProgram.getMemory();
        MemoryBlock ram = memory.getBlock(address(RAM));
        if (ram == null) {
            ram = memory.createInitializedBlock("manager_201_launch_probe_ram", address(RAM),
                new ByteArrayInputStream(new byte[RAM_SIZE]), RAM_SIZE, monitor, false);
            ram.setRead(true);
            ram.setWrite(true);
            ram.setExecute(true);
        }

        byte[] message = new byte[0x18];
        message[0] = 1;
        message[1] = 2;
        message[4] = (byte) appId;
        message[5] = (byte) launchParameter;
        memory.setBytes(address(MESSAGE), message);
        memory.setBytes(address(MANAGER_STATE_APP_ID), new byte[] {(byte) currentAppId});

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        List<String> calls = new java.util.ArrayList<>();
        boolean sawLaunch = false;
        boolean sawOp4Call = false;
        boolean sawManagerStart = false;
        boolean sawManagerFinish = false;
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", MESSAGE);
            emulator.writeRegister("a1", 0);
            emulator.writeRegister("a2", 0);
            emulator.writeRegister("a3", 0);
            emulator.writeRegister("s0", 0);
            emulator.writeRegister("s1", 0);
            emulator.writeRegister("pc", ENTRY);

            boolean returned = false;
            for (int steps = 0; steps < 10000; steps++) {
                emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    returned = true;
                    break;
                }

                if (pc >= FIRST_IMPORT + 2 && pc < LAST_IMPORT
                        && (pc - FIRST_IMPORT - 2) % 4 == 0) {
                    long module = register(emulator, "v1");
                    long a0 = register(emulator, "a0");
                    long a1 = register(emulator, "a1");
                    long a2 = register(emulator, "a2");
                    long a3 = register(emulator, "a3");
                    String call = String.format("pc=%08x module=%x args=%08x/%08x/%08x/%08x",
                        pc, module, a0, a1, a2, a3);
                    calls.add(call);

                    if (module == 0x10 && a3 == 0 && a2 > 0 && a2 <= 0x100
                            && a0 >= STACK - 0x200L && a0 < STACK) {
                        emulator.writeMemory(address(a0), read(emulator, a1, (int) a2));
                        returnFromService(emulator, 0);
                        continue;
                    }

                    if (a0 == 0x0c && a1 == 7 && a2 == 0 && a3 == 5) {
                        sawManagerStart = true;
                    }
                    else if (a0 >= STACK - 0x100L && a0 < STACK && a1 == 0
                            && a2 == 0 && a3 == 0x0f) {
                        // The resident eligibility query is answered synthetically.
                    }
                    else if (a0 == 0 && a1 == 0 && a2 == 0 && a3 == 4) {
                        sawOp4Call = true;
                        calls.set(calls.size() - 1, call + " sdk_hint=FREE_CODEC");
                    }
                    else if (a0 != 0 && a1 == 0 && a2 == launchParameter && a3 == 0) {
                        String applicationName = cString(emulator, a0);
                        require(!applicationName.isEmpty(), "resolved application name is empty");
                        sawLaunch = true;
                        println(String.format(
                            "MANAGER APP START name=%s parameter=0x%02x message_byte=+5",
                            applicationName, a2));
                    }
                    else if (a0 == 0x0c && a1 == 2 && a2 == 0 && a3 == 5) {
                        sawManagerFinish = true;
                    }
                    else {
                        throw new Exception("unexpected manager-service call: " + call);
                    }

                    returnFromService(emulator, 0);
                    continue;
                }

                if (!emulator.step(monitor)) {
                    throw new Exception(String.format("manager stopped at 0x%08x: %s",
                        pc, emulator.getLastError()));
                }
            }

            require(returned, "manager 0x201 launch path did not return");
            require(sawManagerStart && sawOp4Call && sawLaunch && sawManagerFinish,
                "manager launch service sequence was incomplete: " + calls);
            for (String call : calls) {
                println("  " + call);
            }
            println("MANAGER 0x201 LAUNCH PARAMETER P-CODE PASS "
                + "app-id=0x" + Integer.toHexString(appId)
                + " current-app-id=0x" + Integer.toHexString(currentAppId)
                + " parameter=0x" + Integer.toHexString(launchParameter)
                + " service-result=synthetic calls=" + calls.size()
                + " app-entry-argument=not-observed");
        }
        finally {
            emulator.dispose();
        }
    }
}
