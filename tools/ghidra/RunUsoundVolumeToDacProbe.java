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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Trace USOUND's real volume-change poll, recording both helper branches. */
public class RunUsoundVolumeToDacProbe extends GhidraScript {
    private static final long ENTRY = 0x400950c0L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc00000L;
    private static final int RAM_SIZE = 0x20000;
    private static final long STACK = 0x9fc1b000L;
    private static final long VOLUME_MODE = 0x9fc09f75L;
    private static final long MODULE_5_BREAK = 0xbfc166aeL;
    private static final long MODULE_0B_BREAK = 0xbfc166aaL;
    private static final long MODULE_6_BREAK = 0xbfc166b2L;
    private static final long DRIVER_MODULE_10_BREAK = 0xbfc326a8L;
    private static final long KERNEL_IMPORTS_START = 0xbfc16400L;
    private static final long KERNEL_IMPORTS_END = 0xbfc16420L;
    private static final long KEY_POLL = 0x40094cccL;
    private static final long PRE_POLL_INIT_CALL = 0x400950eaL;
    private static final long VOLUME_SYNC_HELPER_CALL = 0x4009516eL;
    private static final long ALTERNATE_VOLUME_HELPER_ENTRY = 0x486d4600L;
    private static final long SYNTHETIC_CALLBACK = 0x40054d4cL;
    private static final long DRIVER_SET_CUR_ENTRY = 0xbfc303c4L;
    private static final long DRIVER_STATE_SNAPSHOT_ENTRY = 0xbfc3154cL;
    private static final long DRIVER_DATA = 0x9fc33c00L;
    private static final long DRIVER_CODE = 0xbfc30000L;
    private static final long DRIVER_MMIO = 0xc0080000L;
    private static final long DRIVER_SETUP = DRIVER_MMIO + 0x180;
    private static final long DRIVER_EP0_OUT_FIFO = DRIVER_MMIO + 0x140;
    private static final int DRIVER_DATA_FILE_OFFSET = 0x2900;
    private static final int DRIVER_DATA_LENGTH = 0x154;
    private static final int DRIVER_CODE_FILE_OFFSET = 0x200;
    private static final int DRIVER_CODE_LENGTH = 0x26b0;
    private static final int DRIVER_VOLUME_OFFSET = 0x1e0;
    private static final long DAC_BANK_BASE = 0x9000L;
    private static final int DAC_BANK_FILE_OFFSET = 0x0b00;
    private static final int DAC_BANK_LENGTH = 0x400;
    private static final long DAC_OP1_ENTRY = 0x926cL;
    private static final long DAC_WRITE_HELPER = 0x0b009344L;
    private static final long DAC_STOP = 0x700310L;
    private static final String EXPECTED_SHA256 =
        "e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf";
    private static final String EXPECTED_DRIVER_SHA256 =
        "e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc";
    private static final String EXPECTED_DAC_SHA256 =
        "a3d21100a8fd324a77c08aaecf444ddc4f66ace56bd9dfbdc228e508ef956a33";

    private byte[] driverDataSegment;
    private byte[] driverCodeSegment;
    private byte[] dacDriver;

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

    private void writeWord(EmulatorHelper emulator, long location, long value)
            throws Exception {
        emulator.writeMemory(address(location), new byte[] {
            (byte)value,
            (byte)(value >>> 8),
            (byte)(value >>> 16),
            (byte)(value >>> 24)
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

    private void returnFromCall(EmulatorHelper emulator, long value) throws Exception {
        long returnAddress = register(emulator, "ra");
        require((returnAddress & 1L) == 1L,
            String.format("MIPS16 return address lost its mode bit: 0x%08x", returnAddress));
        emulator.writeRegister("v0", value);
        emulator.writeRegister("pc", returnAddress & ~1L);
        emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
    }

    private boolean handleDriverModule10(EmulatorHelper emulator, long pc)
        throws Exception {
        if (pc != DRIVER_MODULE_10_BREAK) {
            return false;
        }

        long destination = register(emulator, "a0");
        long sourceOrValue = register(emulator, "a1");
        int length = (int)register(emulator, "a2");
        long operation = register(emulator, "a3");
        require(length >= 0 && length <= 0x1000,
            String.format("unexpected module-0x10 length %d", length));

        if (operation == 0) {
            byte[] bytes = emulator.readMemory(address(sourceOrValue), length);
            emulator.writeMemory(address(destination), bytes);
        }
        else if (operation == 1) {
            byte[] bytes = new byte[length];
            Arrays.fill(bytes, (byte)sourceOrValue);
            emulator.writeMemory(address(destination), bytes);
        }
        else {
            throw new Exception(String.format(
                "unsupported module-0x10 operation %d",
                operation
            ));
        }

        returnFromCall(emulator, 0);

        return true;
    }

    private void mapDriverSegments(byte[] driver) throws Exception {
        driverCodeSegment = Arrays.copyOfRange(
            driver,
            DRIVER_CODE_FILE_OFFSET,
            DRIVER_CODE_FILE_OFFSET + DRIVER_CODE_LENGTH
        );
        MemoryBlock codeBlock = currentProgram.getMemory().createInitializedBlock(
            "usound_volume_driver_code",
            address(DRIVER_CODE),
            new ByteArrayInputStream(driverCodeSegment),
            driverCodeSegment.length,
            monitor,
            false
        );
        codeBlock.setRead(true);
        codeBlock.setExecute(true);
        currentProgram.getProgramContext().setValue(
            currentProgram.getRegister("ISA_MODE"),
            address(DRIVER_CODE),
            address(DRIVER_CODE + DRIVER_CODE_LENGTH - 1L),
            BigInteger.ONE
        );

        driverDataSegment = Arrays.copyOfRange(
            driver,
            DRIVER_DATA_FILE_OFFSET,
            DRIVER_DATA_FILE_OFFSET + DRIVER_DATA_LENGTH
        );
    }

    private void mapDacBank() throws Exception {
        byte[] bankBytes = Arrays.copyOfRange(
            dacDriver,
            DAC_BANK_FILE_OFFSET,
            DAC_BANK_FILE_OFFSET + DAC_BANK_LENGTH
        );
        MemoryBlock bank = currentProgram.getMemory().createInitializedBlock(
            "usound_volume_dac_bank_a0",
            address(DAC_BANK_BASE),
            new ByteArrayInputStream(bankBytes),
            bankBytes.length,
            monitor,
            false
        );
        bank.setRead(true);
        bank.setWrite(true);
        bank.setExecute(true);
        currentProgram.getProgramContext().setValue(
            currentProgram.getRegister("ISA_MODE"),
            address(DAC_BANK_BASE),
            address(DAC_BANK_BASE + bankBytes.length - 1L),
            BigInteger.ONE
        );
    }

    private void runDacOperationOne(
        EmulatorHelper emulator,
        long value,
        List<String> writes
    ) throws Exception {
        long callerStack = register(emulator, "sp");
        long callerReturn = register(emulator, "ra");
        emulator.writeRegister("sp", STACK - 0x400);
        emulator.writeRegister("ra", DAC_STOP | 1L);
        emulator.writeRegister("a0", value);
        emulator.writeRegister("a1", 0);
        emulator.writeRegister("a2", 0);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("pc", DAC_OP1_ENTRY);

        boolean returned = false;
        for (int step = 0; step < 20000; step++) {
            long pc = register(emulator, "pc") & ~1L;
            if (pc == DAC_STOP) {
                require(register(emulator, "v0") == 1,
                    "drv_dac operation 1 returned an unexpected result");
                returned = true;

                break;
            }

            if (pc == DAC_WRITE_HELPER) {
                long stack = register(emulator, "sp");
                int count = (int)word(emulator, stack + 0x10) & 0xff;
                writes.add(String.format(
                    "dev=0x%02x bytes=%02x,%02x,%02x count=%d",
                    register(emulator, "a0") & 0xff,
                    register(emulator, "a1") & 0xff,
                    register(emulator, "a2") & 0xff,
                    register(emulator, "a3") & 0xff,
                    count
                ));
                returnFromCall(emulator, 0);

                continue;
            }

            if ((pc & 0xffff0000L) == 0x1b000000L) {
                emulator.writeRegister("pc", pc & 0xfffeL);
                emulator.setContextRegister(
                    currentProgram.getRegister("ISA_MODE"),
                    BigInteger.ONE
                );

                continue;
            }

            if (!currentProgram.getMemory().contains(address(pc))) {
                throw new Exception(String.format(
                    "drv_dac operation 1 reached unmapped address 0x%08x",
                    pc
                ));
            }

            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "drv_dac operation 1 stopped at 0x%08x: %s",
                    pc,
                    emulator.getLastError()
                ));
            }
        }

        require(returned, "drv_dac operation 1 exceeded its step limit");
        emulator.writeRegister("sp", callerStack);
        emulator.writeRegister("ra", callerReturn);
        emulator.writeRegister("pc", callerReturn & ~1L);
        emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
    }

    private int runDriverSetCur(EmulatorHelper emulator, int rawVolume) throws Exception {
        byte[] payload = {
            (byte)rawVolume,
            (byte)(rawVolume >>> 8)
        };
        emulator.writeMemory(address(DRIVER_EP0_OUT_FIFO), payload);
        emulator.writeMemory(address(DRIVER_SETUP), new byte[] {
            0x21, 0x01, 0x00, 0x02, 0x00, 0x09, 0x02, 0x00
        });
        emulator.writeRegister("sp", STACK + 0x800);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("s1", 0);
        emulator.writeRegister("pc", DRIVER_SET_CUR_ENTRY);
        emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);

        for (int step = 0; step < 100000; step++) {
            long pc = register(emulator, "pc") & ~1L;
            if (pc == STOP) {
                byte[] stored = emulator.readMemory(address(DRIVER_DATA + DRIVER_VOLUME_OFFSET), 2);
                require((stored[0] & 0xff) == (rawVolume & 0xff)
                        && (stored[1] & 0xff) == ((rawVolume >>> 8) & 0xff),
                    String.format("driver SET_CUR did not store raw volume 0x%04x", rawVolume));
                return step;
            }

            if (handleDriverModule10(emulator, pc)) {
                continue;
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "driver SET_CUR stopped at 0x%08x: %s",
                    pc,
                    emulator.getLastError()
                ));
            }
        }

        throw new Exception("driver SET_CUR did not return within the instruction limit");
    }

    private void initializeVolumePoll(EmulatorHelper emulator, int volumeMode)
        throws Exception {
        emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", 0x9fc14800L);
        emulator.writeRegister("a1", 0);
        emulator.writeRegister("a2", 0);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("s1", RAM + 0x300);
        emulator.writeMemory(address(VOLUME_MODE), new byte[] {(byte)volumeMode});
    }

    private int expectedDacValue(int rawVolume) {
        if (rawVolume == 0xe3a0) {
            return 0xaa;
        }

        if (rawVolume == 0xf1c8) {
            return 0x74;
        }

        if (rawVolume == 0xfff0) {
            return 0x3f;
        }

        if (rawVolume == 0xfff1) {
            return 0;
        }

        throw new IllegalArgumentException("unexpected raw volume case");
    }

    private int expectedVolumeLevel(int rawVolume) {
        if (rawVolume == 0xe3a0) {
            return 0;
        }

        if (rawVolume == 0xf1c8) {
            return 0x10;
        }

        if (rawVolume == 0xfff0) {
            return 0x20;
        }

        if (rawVolume == 0xfff1) {
            return 100;
        }

        throw new IllegalArgumentException("unexpected raw volume case");
    }

    private List<String> expectedDacWrites(int rawVolume) {
        if (rawVolume == 0xe3a0) {
            return List.of(
                "dev=0x34 bytes=58,ea,bd count=2",
                "dev=0xc0 bytes=02,62,00 count=1",
                "dev=0x34 bytes=56,fe,b0 count=2"
            );
        }

        if (rawVolume == 0xf1c8) {
            return List.of(
                "dev=0x34 bytes=58,ea,bd count=2",
                "dev=0xc0 bytes=02,47,00 count=1",
                "dev=0x34 bytes=56,fc,90 count=2"
            );
        }

        if (rawVolume == 0xfff0) {
            return List.of(
                "dev=0x34 bytes=58,ea,bd count=2",
                "dev=0xc0 bytes=02,2c,00 count=1",
                "dev=0x34 bytes=56,fa,70 count=2"
            );
        }

        if (rawVolume == 0xfff1) {
            return List.of(
                "dev=0x34 bytes=58,ea,bd count=2",
                "dev=0xc0 bytes=02,c0,00 count=1",
                "dev=0x34 bytes=56,c0,00 count=2"
            );
        }

        throw new IllegalArgumentException("unexpected raw volume case");
    }

    private void runCase(
        int rawVolume,
        boolean changed,
        int volumeMode,
        boolean useRealDriverState
    ) throws Exception {
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        List<String> dacCalls = new ArrayList<>();
        List<String> dacWrites = new ArrayList<>();
        List<String> moduleCalls = new ArrayList<>();
        List<String> helperCalls = new ArrayList<>();
        List<String> alternateHelperCalls = new ArrayList<>();
        List<Long> helperLevels = new ArrayList<>();
        int stateReads = 0;
        int clearCalls = 0;
        int keyPollCalls = 0;
        int syntheticExternalCalls = 0;
        boolean observedBoundary = false;

        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            initializeVolumePoll(emulator, volumeMode);

            if (useRealDriverState) {
                require(driverDataSegment != null, "real usound.drv data segment was not loaded");
                emulator.writeMemory(address(DRIVER_DATA), driverDataSegment);
                int setCurSteps = runDriverSetCur(emulator, rawVolume);
                println(String.format(
                    "USOUND USB SET_CUR EXECUTED raw=0x%04x steps=%d",
                    rawVolume,
                    setCurSteps
                ));
                initializeVolumePoll(emulator, volumeMode);
            }

            emulator.writeRegister("pc", ENTRY);

            for (int step = 0; step < 20000; step++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    observedBoundary = true;
                    break;
                }

                if (pc == KEY_POLL) {
                    keyPollCalls++;
                    returnFromCall(emulator, 0);
                    continue;
                }

                if (pc >= KERNEL_IMPORTS_START
                    && pc < KERNEL_IMPORTS_END
                    && ((pc - KERNEL_IMPORTS_START) & 3L) == 2L) {
                    syntheticExternalCalls++;
                    returnFromCall(emulator, 0);
                    continue;
                }

                if (pc == PRE_POLL_INIT_CALL) {
                    syntheticExternalCalls++;
                    emulator.writeRegister("pc", pc + 2);
                    emulator.setContextRegister(
                        currentProgram.getRegister("ISA_MODE"),
                        BigInteger.ONE
                    );
                    continue;
                }

                if (pc == VOLUME_SYNC_HELPER_CALL) {
                    long helperMaximum = register(emulator, "a0");
                    long helperLevel = register(emulator, "a1");
                    long helperOperation = register(emulator, "a3");
                    helperCalls.add(String.format(
                        "a0=%08x,a1=%08x,a2=%08x,a3=%08x",
                        helperMaximum,
                        helperLevel,
                        register(emulator, "a2"),
                        helperOperation
                    ));
                    helperLevels.add(helperLevel);
                    require(helperMaximum == 100 && helperOperation == 6,
                        "unexpected call arguments to the mapped volume helper");
                }

                if (pc == ALTERNATE_VOLUME_HELPER_ENTRY) {
                    alternateHelperCalls.add(String.format(
                        "a0=%08x,a1=%08x,a2=%08x,a3=%08x",
                        register(emulator, "a0"),
                        register(emulator, "a1"),
                        register(emulator, "a2"),
                        register(emulator, "a3")
                    ));
                }

                if (pc == SYNTHETIC_CALLBACK) {
                    syntheticExternalCalls++;
                    returnFromCall(emulator, 0);
                    continue;
                }

                if (pc == MODULE_5_BREAK || pc == MODULE_0B_BREAK
                    || pc == MODULE_6_BREAK) {
                    long slot = register(emulator, "v1");
                    long argument0 = register(emulator, "a0");
                    long argument1 = register(emulator, "a1");
                    long argument2 = register(emulator, "a2");
                    long argument3 = register(emulator, "a3");
                    long operation = register(emulator, "a3");
                    moduleCalls.add(String.format("slot=%x op=%x", slot, operation));

                    if (slot == 5 && operation == 0) {
                        stateReads++;
                        if (useRealDriverState) {
                            emulator.writeRegister("pc", DRIVER_STATE_SNAPSHOT_ENTRY);
                            emulator.setContextRegister(
                                currentProgram.getRegister("ISA_MODE"),
                                BigInteger.ONE
                            );
                            continue;
                        }

                        writeWord(emulator, argument0, 1);
                        writeWord(emulator, argument0 + 0x04, 0x11223344L);
                        writeWord(emulator, argument0 + 0x08, 0x55667788L);
                        writeWord(emulator, argument0 + 0x14, changed ? 1 : 0);
                        writeWord(emulator, argument0 + 0x18, rawVolume);
                    } else if (slot == 5 && operation == 6) {
                        clearCalls++;
                    } else if (slot == 0x0b) {
                        require(operation == 1,
                            String.format("unexpected drv_dac operation %d", operation));
                        require(volumeMode == 1,
                            "changed volume reached drv_dac outside the mode-one branch");
                        require(argument0 == expectedDacValue(rawVolume),
                            String.format("unexpected DAC value 0x%02x for raw volume 0x%04x",
                                argument0, rawVolume));
                        require(argument1 == 0 && argument2 == 0 && argument3 == 1,
                            "unexpected remaining drv_dac operation 1 arguments");
                        dacCalls.add(String.format(
                            "op=%d args=%08x,%08x,%08x,%08x",
                            operation,
                            argument0,
                            argument1,
                            argument2,
                            argument3
                        ));

                        if (dacDriver != null) {
                            runDacOperationOne(emulator, argument0, dacWrites);

                            if (useRealDriverState) {
                                observedBoundary = true;

                                break;
                            }
                        }
                        else {
                            observedBoundary = true;

                            break;
                        }
                    } else if (slot == 6 && operation == 2) {
                        syntheticExternalCalls++;
                        writeWord(emulator, argument0, 1);
                    } else {
                        throw new Exception(String.format(
                            "unexpected module call slot=0x%x op=0x%x args=%08x,%08x,%08x",
                            slot,
                            operation,
                            argument0,
                            argument1,
                            argument2
                        ));
                    }

                    returnFromCall(emulator, 0);
                    continue;
                }

                if (handleDriverModule10(emulator, pc)) {
                    syntheticExternalCalls++;

                    continue;
                }

                if (!currentProgram.getMemory().contains(address(pc))) {
                    syntheticExternalCalls++;
                    returnFromCall(emulator, 0);
                    continue;
                }

                if (!emulator.step(monitor)) {
                    throw new Exception(String.format(
                        "execution stopped at 0x%08x: %s",
                        pc,
                        emulator.getLastError()
                    ));
                }
            }

            println("USOUND VOLUME TRACE " + moduleCalls);
            println("USOUND VOLUME HELPER " + helperCalls);
            println("USOUND VOLUME DAC I2C " + dacWrites);
            require(observedBoundary,
                "USOUND volume path did not reach its observation boundary");
            require(stateReads == 1, "expected one module-5 state read");
            require(keyPollCalls == 1, "expected one synthetic key poll");
            require(clearCalls == (changed ? 1 : 0), "unexpected change acknowledgement count");
            require(dacCalls.isEmpty() == !(changed && volumeMode == 1),
                "DAC calls did not follow the synthetic volume-change flag");
            if (dacDriver != null && !dacCalls.isEmpty()) {
                require(!dacWrites.isEmpty(),
                    "real drv_dac operation 1 produced no I2C helper calls");
                require(dacWrites.equals(expectedDacWrites(rawVolume)),
                    "real drv_dac operation 1 emitted unexpected I2C helper arguments: "
                        + dacWrites);
            }
            require(helperLevels.size() == (changed && volumeMode == 1 ? 1 : 0),
                "unexpected mapped volume helper call count");
            require(alternateHelperCalls.size() == (changed && volumeMode != 1 ? 1 : 0),
                "unexpected alternate volume helper call count");
            if (changed && volumeMode == 1) {
                require(helperLevels.get(0) == expectedVolumeLevel(rawVolume),
                    "unexpected converted volume level passed to the mapped helper");
            }

            if (changed && volumeMode != 1) {
                require(helperCalls.isEmpty(), "mode-one helper was called in the alternate mode");
                require(alternateHelperCalls.get(0).startsWith(
                    String.format("a0=%08x,a1=00000000", expectedVolumeLevel(rawVolume))
                ), "unexpected arguments to the alternate volume helper");
            }

            println(String.format(
                "USOUND VOLUME ROUTE raw=0x%04x changed=%d mode=%d state-source=%s state-reads=%d clears=%d helper=%s alternate-helper=%s dac=%s synthetic-unmapped=%d",
                rawVolume,
                changed ? 1 : 0,
                volumeMode,
                useRealDriverState ? "candidate-op0-real-code" : "synthetic",
                stateReads,
                clearCalls,
                helperCalls,
                alternateHelperCalls,
                dacCalls,
                syntheticExternalCalls
            ));
            if (dacDriver != null) {
                println("USOUND VOLUME DAC I2C WRITES " + dacWrites);
            }
        } finally {
            emulator.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1 || getScriptArgs().length == 3,
            "usage: probe USOUND_AP_PATH [USOUND_DRV_PATH DRV_DAC_PATH]");
        String actualSha256 = sha256(getScriptArgs()[0]);
        require(EXPECTED_SHA256.equals(actualSha256),
            "usound.ap SHA-256 mismatch: " + actualSha256);

        if (getScriptArgs().length == 3) {
            byte[] driver = Files.readAllBytes(Paths.get(getScriptArgs()[1]));
            require(EXPECTED_DRIVER_SHA256.equals(sha256(getScriptArgs()[1])),
                "usound.drv SHA-256 mismatch: " + sha256(getScriptArgs()[1]));
            require(DRIVER_CODE_FILE_OFFSET + DRIVER_CODE_LENGTH <= driver.length,
                "usound.drv code segment is truncated");
            require(DRIVER_DATA_FILE_OFFSET + DRIVER_DATA_LENGTH <= driver.length,
                "usound.drv data segment is truncated");
            mapDriverSegments(driver);

            dacDriver = Files.readAllBytes(Paths.get(getScriptArgs()[2]));
            require(EXPECTED_DAC_SHA256.equals(sha256(getScriptArgs()[2])),
                "drv_dac.drv SHA-256 mismatch: " + sha256(getScriptArgs()[2]));
            require(DAC_BANK_FILE_OFFSET + DAC_BANK_LENGTH <= dacDriver.length,
                "drv_dac bank A0 is truncated");
            mapDacBank();

            MemoryBlock driverRam = currentProgram.getMemory().createInitializedBlock(
                "usound_volume_driver_ram",
                address(DRIVER_DATA),
                new ByteArrayInputStream(new byte[0x400]),
                0x400,
                monitor,
                false
            );
            driverRam.setRead(true);
            driverRam.setWrite(true);
            driverRam.setExecute(true);

            MemoryBlock mmio = currentProgram.getMemory().createInitializedBlock(
                "usound_volume_driver_mmio",
                address(DRIVER_MMIO),
                new ByteArrayInputStream(new byte[0x400]),
                0x400,
                monitor,
                false
            );
            mmio.setRead(true);
            mmio.setWrite(true);
        }

        Memory memory = currentProgram.getMemory();
        MemoryBlock ram = memory.createInitializedBlock(
            "usound_volume_route_ram",
            address(RAM),
            new ByteArrayInputStream(new byte[RAM_SIZE]),
            RAM_SIZE,
            monitor,
            false
        );
        ram.setRead(true);
        ram.setWrite(true);

        runCase(0xe3a0, false, 0, false);
        runCase(0xe3a0, true, 1, false);
        runCase(0xf1c8, true, 1, false);
        runCase(0xfff0, true, 1, false);
        runCase(0xfff1, true, 1, false);
        runCase(0xf1c8, true, 0, false);
        if (driverDataSegment != null) {
            runCase(0xf1c8, true, 1, true);
        }
        println(String.format(
            "USOUND VOLUME ROUTE P-CODE PASS baseline-cases=6 total-cases=%d synthetic=pre-poll-init-skip,key-poll,module5-ack,module10-libc,unmapped-externals driver-join=%s dac-code=%s i2c-helper=synthetic",
            driverDataSegment == null ? 6 : 7,
            driverDataSegment == null ? "not-run" : "candidate-op0-real-code",
            dacDriver == null ? "not-run" : "real-drv_dac-op1"
        ));
    }
}
