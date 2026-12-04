import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.lang.Register;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Trace USB sample-rate SET_CUR state through USOUND's application poll. */
public class RunUsoundRateToDacProbe extends GhidraScript {
    private static final long APP_ENTRY = 0x400950c0L;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc00000L;
    private static final int RAM_SIZE = 0x20000;
    private static final long DRIVER_DATA = 0x9fc33c00L;
    private static final long DRIVER_CODE = 0xbfc30000L;
    private static final long DRIVER_SET_CUR_ENTRY = 0xbfc303c4L;
    private static final long DRIVER_STATE_SNAPSHOT_ENTRY = 0xbfc3154cL;
    private static final long DRIVER_CLEAR_CHANGED_ENTRY = 0xbfc31754L;
    private static final long DRIVER_MMIO = 0xc0080000L;
    private static final long DRIVER_SETUP = DRIVER_MMIO + 0x180;
    private static final long DRIVER_EP0_OUT_FIFO = DRIVER_MMIO + 0x140;
    private static final long STACK = 0x9fc1b000L;
    private static final long VOLUME_MODE = 0x9fc09f75L;
    private static final long MODULE_5_BREAK = 0xbfc166aeL;
    private static final long MODULE_0B_BREAK = 0xbfc166aaL;
    private static final long MODULE_6_BREAK = 0xbfc166b2L;
    private static final long KERNEL_IMPORTS_START = 0xbfc16400L;
    private static final long KERNEL_IMPORTS_END = 0xbfc16420L;
    private static final long KEY_POLL = 0x40094cccL;
    private static final long PRE_POLL_INIT_CALL = 0x400950eaL;
    private static final long VOLUME_SYNC_HELPER_CALL = 0x4009516eL;
    private static final long ALTERNATE_VOLUME_HELPER_ENTRY = 0x486d4600L;
    private static final long SYNTHETIC_CALLBACK = 0x40054d4cL;
    private static final String EXPECTED_AP_SHA256 =
        "e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf";
    private static final String EXPECTED_DRIVER_SHA256 =
        "e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc";
    private static final int DRIVER_DATA_FILE_OFFSET = 0x2900;
    private static final int DRIVER_DATA_LENGTH = 0x154;
    private static final long DRIVER_DATA_VOLUME_OFFSET = 0x1e0;
    private static final int DRIVER_CODE_FILE_OFFSET = 0x200;
    private static final int DRIVER_CODE_LENGTH = 0x26b0;
    private static final long DRIVER_DATA_RATE_OFFSET = 0x00;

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

    private String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

    private void mapBlock(
        Memory memory,
        String name,
        long start,
        byte[] contents,
        int size
    ) throws Exception {
        MemoryBlock block = memory.createInitializedBlock(
            name,
            address(start),
            new ByteArrayInputStream(contents),
            size,
            monitor,
            false
        );
        block.setRead(true);
        block.setWrite(true);
        block.setExecute(true);
    }

    private int runFunction(
        EmulatorHelper emulator,
        long entry,
        long argument0,
        long argument1
    ) throws Exception {
        emulator.setContextRegister(
            currentProgram.getRegister("ISA_MODE"),
            BigInteger.ONE
        );
        emulator.writeRegister("sp", STACK + 0x800);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", argument0);
        emulator.writeRegister("a1", argument1);
        emulator.writeRegister("a2", 0);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("s0", 0);
        emulator.writeRegister("s1", 0);
        emulator.writeRegister("s2", 0);
        emulator.writeRegister("s3", 0);
        emulator.writeRegister("s4", 0);
        emulator.writeRegister("s5", 0);
        emulator.writeRegister("s6", 0);
        emulator.writeRegister("s7", 0);
        emulator.writeRegister("pc", entry);

        for (int steps = 0; steps < 100000; steps++) {
            long pc = register(emulator, "pc") & ~1L;
            if (pc == STOP) {
                return steps;
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "function 0x%08x stopped at 0x%08x: %s",
                    entry,
                    pc,
                    emulator.getLastError()
                ));
            }
        }

        throw new Exception(String.format("function 0x%08x exceeded the instruction limit", entry));
    }

    private void returnFromCall(EmulatorHelper emulator, long value) throws Exception {
        long returnAddress = register(emulator, "ra");
        emulator.writeRegister("v0", value);
        emulator.writeRegister("pc", returnAddress & ~1L);
        emulator.setContextRegister(
            currentProgram.getRegister("ISA_MODE"),
            BigInteger.ONE
        );
    }

    private byte[] rateBytes(int sampleRateHz) {
        return new byte[] {
            (byte)sampleRateHz,
            (byte)(sampleRateHz >>> 8),
            (byte)(sampleRateHz >>> 16)
        };
    }

    private List<String> changedBytes(long baseAddress, byte[] before, byte[] after) {
        List<String> changes = new ArrayList<>();
        for (int index = 0; index < before.length; index++) {
            if (before[index] != after[index]) {
                changes.add(String.format(
                    "0x%08x:%02x>%02x",
                    baseAddress + index,
                    before[index] & 0xff,
                    after[index] & 0xff
                ));
            }
        }

        return changes;
    }

    private void runRateCase(byte[] driverData, int sampleRateHz) throws Exception {
        runRateCase(
            driverData,
            sampleRateHz,
            true,
            0xf1c8,
            "op=1 args=00000074,00000000,00000000,00000001"
        );
    }

    private void runRateCase(
        byte[] driverData,
        int sampleRateHz,
        boolean sendRateSetCur,
        int initialRawVolume,
        String expectedDacCall
    ) throws Exception {
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        List<String> dacCalls = new ArrayList<>();
        List<String> driverCalls = new ArrayList<>();
        int stateReads = 0;
        int clearCalls = 0;
        int syntheticCalls = 0;
        int auxiliaryModuleCalls = 0;
        long stateOutput = 0;
        boolean observedDacBoundary = false;
        boolean reachedKeyPoll = false;
        List<String> setCurDataChanges = List.of();
        List<String> setCurMmioChanges = List.of();

        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    return true;
                }
            });
            emulator.setContextRegister(
                currentProgram.getRegister("ISA_MODE"),
                BigInteger.ONE
            );
            emulator.writeMemory(address(DRIVER_DATA), new byte[0x400]);
            emulator.writeMemory(address(DRIVER_DATA), driverData);
            emulator.writeMemory(address(DRIVER_DATA + DRIVER_DATA_VOLUME_OFFSET),
                new byte[] {(byte)initialRawVolume, (byte)(initialRawVolume >>> 8)});
            emulator.writeMemory(address(DRIVER_MMIO), new byte[0x400]);
            emulator.writeMemory(address(STACK), new byte[0x1000]);
            int setCurSteps = 0;
            if (sendRateSetCur) {
                emulator.writeMemory(address(DRIVER_EP0_OUT_FIFO), rateBytes(sampleRateHz));
                emulator.writeMemory(address(DRIVER_SETUP), new byte[] {
                    0x22, 0x01, 0x00, 0x01, 0x01, 0x00, 0x03, 0x00
                });
                byte[] dataBeforeSetCur = emulator.readMemory(
                    address(DRIVER_DATA),
                    DRIVER_DATA_LENGTH
                );
                byte[] mmioBeforeSetCur = emulator.readMemory(
                    address(DRIVER_MMIO),
                    0x400
                );

                setCurSteps = runFunction(emulator, DRIVER_SET_CUR_ENTRY, 0, 0);
                setCurDataChanges = changedBytes(
                    DRIVER_DATA,
                    dataBeforeSetCur,
                    emulator.readMemory(address(DRIVER_DATA), DRIVER_DATA_LENGTH)
                );
                setCurMmioChanges = changedBytes(
                    DRIVER_MMIO,
                    mmioBeforeSetCur,
                    emulator.readMemory(address(DRIVER_MMIO), 0x400)
                );
                byte[] storedRate = emulator.readMemory(
                    address(DRIVER_DATA + DRIVER_DATA_RATE_OFFSET),
                    3
                );
                require(Arrays.equals(storedRate, rateBytes(sampleRateHz)),
                    String.format("driver failed to retain SET_CUR rate %d", sampleRateHz));
            }

            emulator.writeMemory(address(RAM), new byte[RAM_SIZE]);
            emulator.writeMemory(address(VOLUME_MODE), new byte[] {1});
            emulator.setContextRegister(
                currentProgram.getRegister("ISA_MODE"),
                BigInteger.ONE
            );
            emulator.writeRegister("sp", STACK);
            emulator.writeRegister("ra", STOP | 1L);
            emulator.writeRegister("a0", 0x9fc14800L);
            emulator.writeRegister("a1", 0);
            emulator.writeRegister("a2", 0);
            emulator.writeRegister("a3", 0);
            emulator.writeRegister("s0", 0);
            emulator.writeRegister("s1", RAM + 0x300);
            emulator.writeRegister("s2", 0);
            emulator.writeRegister("s3", 0);
            emulator.writeRegister("s4", 0);
            emulator.writeRegister("s5", 0);
            emulator.writeRegister("s6", 0);
            emulator.writeRegister("s7", 0);
            emulator.writeRegister("pc", APP_ENTRY);

            for (int step = 0; step < 30000; step++) {
                long pc = register(emulator, "pc") & ~1L;
                if (pc == STOP) {
                    break;
                }

                if (pc == KEY_POLL) {
                    if (stateReads > 0) {
                        reachedKeyPoll = true;
                        break;
                    }

                    syntheticCalls++;
                    returnFromCall(emulator, 0);
                    continue;
                }

                if (pc >= KERNEL_IMPORTS_START
                    && pc < KERNEL_IMPORTS_END
                    && ((pc - KERNEL_IMPORTS_START) & 3L) == 2L) {
                    syntheticCalls++;
                    returnFromCall(emulator, 0);
                    continue;
                }

                if (pc == PRE_POLL_INIT_CALL || pc == SYNTHETIC_CALLBACK) {
                    syntheticCalls++;
                    if (pc == PRE_POLL_INIT_CALL) {
                        emulator.writeRegister("pc", pc + 2);
                        emulator.setContextRegister(
                            currentProgram.getRegister("ISA_MODE"),
                            BigInteger.ONE
                        );
                    }
                    else {
                        returnFromCall(emulator, 0);
                    }
                    continue;
                }

                if (pc == VOLUME_SYNC_HELPER_CALL || pc == ALTERNATE_VOLUME_HELPER_ENTRY) {
                    driverCalls.add(String.format(
                        "volume-helper pc=0x%08x args=%08x,%08x,%08x,%08x",
                        pc,
                        register(emulator, "a0"),
                        register(emulator, "a1"),
                        register(emulator, "a2"),
                        register(emulator, "a3")
                    ));
                }

                if (pc == MODULE_5_BREAK || pc == MODULE_0B_BREAK || pc == MODULE_6_BREAK) {
                    long slot = register(emulator, "v1");
                    long operation = register(emulator, "a3");
                    long argument0 = register(emulator, "a0");
                    long argument1 = register(emulator, "a1");
                    long argument2 = register(emulator, "a2");
                    long argument3 = register(emulator, "a3");

                    if (slot == 5 && operation == 0) {
                        stateReads++;
                        stateOutput = argument0;
                        driverCalls.add(String.format(
                            "state-snapshot output=0x%08x",
                            argument0
                        ));
                        emulator.setContextRegister(
                            currentProgram.getRegister("ISA_MODE"),
                            BigInteger.ONE
                        );
                        emulator.writeRegister("pc", DRIVER_STATE_SNAPSHOT_ENTRY);
                        continue;
                    }

                    if (slot == 5 && operation == 6) {
                        clearCalls++;
                        driverCalls.add(String.format(
                            "state-clear args=%08x,%08x,%08x,%08x entry=0x%08x",
                            argument0,
                            argument1,
                            argument2,
                            argument3,
                            DRIVER_CLEAR_CHANGED_ENTRY
                        ));
                        emulator.setContextRegister(
                            currentProgram.getRegister("ISA_MODE"),
                            BigInteger.ONE
                        );
                        emulator.writeRegister("pc", DRIVER_CLEAR_CHANGED_ENTRY);
                        continue;
                    }

                    if (slot == 0x0b) {
                        dacCalls.add(String.format(
                            "op=%d args=%08x,%08x,%08x,%08x",
                            operation,
                            argument0,
                            argument1,
                            argument2,
                            argument3
                        ));
                        observedDacBoundary = true;
                        syntheticCalls++;
                        returnFromCall(emulator, 0);
                        continue;
                    }
                    else if (slot == 6 && operation == 2) {
                        auxiliaryModuleCalls++;
                        syntheticCalls++;
                        byte[] success = {1, 0, 0, 0};
                        emulator.writeMemory(address(argument0), success);
                    }
                    else {
                        throw new Exception(String.format(
                            "unexpected module call slot=0x%x op=0x%x",
                            slot,
                            operation
                        ));
                    }

                    returnFromCall(emulator, 0);
                    continue;
                }

                if (!currentProgram.getMemory().contains(address(pc))) {
                    throw new Exception(String.format(
                        "unexpected unmapped control-flow target 0x%08x",
                        pc
                    ));
                }

                if (!emulator.step(monitor)) {
                    throw new Exception(String.format(
                        "application poll stopped at 0x%08x: %s",
                        pc,
                        emulator.getLastError()
                    ));
                }
            }

            require(stateReads == 1, "application poll did not request one driver snapshot");
            require(stateOutput != 0, "driver snapshot output pointer was not captured");
            boolean expectDacCall = expectedDacCall != null;
            require(observedDacBoundary == expectDacCall,
                "unexpected DAC-boundary observation: " + dacCalls);
            require(dacCalls.size() == (expectDacCall ? 1 : 0),
                "unexpected DAC call count: " + dacCalls.size());
            require(reachedKeyPoll,
                "app poll did not reach the next key-poll boundary");
            require(auxiliaryModuleCalls == 0,
                "unexpected auxiliary module dispatch: " + auxiliaryModuleCalls);
            if (sendRateSetCur) {
                require(clearCalls == 1,
                    String.format("expected one real driver op-6 clear, got %d", clearCalls));
                require(driverCalls.size() == 3,
                    "expected snapshot, changed-flag clear, and volume helper in the poll");
                require(driverCalls.get(0).equals("state-snapshot output=0x9fc1afc8"),
                    "unexpected driver snapshot trace: " + driverCalls);
                require(driverCalls.get(1).equals(
                        "state-clear args=00000005,00000000,00000000,00000006 entry=0xbfc31754"),
                    "unexpected driver clear trace: " + driverCalls);
                String expectedHelperMode = initialRawVolume == 0xf1c8 ? "00000010" : "00000000";
                require(driverCalls.get(2).equals(String.format(
                        "volume-helper pc=0x4009516e args=00000064,%s,00000000,00000006",
                        expectedHelperMode)),
                    "unexpected volume-helper trace: " + driverCalls);
            }
            else {
                require(clearCalls == 0,
                    "baseline without SET_CUR unexpectedly cleared a driver change flag");
                require(driverCalls.size() == 1,
                    "expected no driver operation after baseline snapshot: " + driverCalls);
                require(driverCalls.get(0).equals("state-snapshot output=0x9fc1afc8"),
                    "unexpected baseline snapshot trace: " + driverCalls);
                require(reachedKeyPoll,
                    "baseline poll did not reach the next key-poll boundary");
            }

            if (expectDacCall) {
                require(dacCalls.get(0).equals(expectedDacCall),
                    "unexpected first DAC call: " + dacCalls.get(0));
            }

            long exportedRate = readWord(emulator, stateOutput + 8);
            long volumeChanged = readWord(emulator, stateOutput + 0x14);
            long rawVolume = readWord(emulator, stateOutput + 0x18);
            long expectedRate = ((long)sampleRateHz * 0x10624dd3L) >>> 38;
            println("USOUND RATE-TO-DAC TRACE " + driverCalls);
            if (sendRateSetCur) {
                require(exportedRate == expectedRate,
                    String.format("state snapshot rate mismatch: expected=%d actual=%d",
                        expectedRate,
                        exportedRate));
            }
            println(String.format(
                "USOUND RATE-TO-DAC P-CODE PASS rate=%d set-cur=%s exported-rate=%d volume-changed=%d raw-volume=0x%08x set-cur-steps=%d set-cur-data-delta=%s set-cur-mmio-delta=%s state-reads=%d clear-calls=%d auxiliary-module-calls=%d dac-calls=%s driver-trace=%s services=synthetic:%d dac-return=synthetic:0 initial-volume=0x%04x stop=next-key-poll-after-snapshot",
                sampleRateHz,
                sendRateSetCur,
                exportedRate,
                volumeChanged,
                rawVolume,
                setCurSteps,
                setCurDataChanges,
                setCurMmioChanges,
                stateReads,
                clearCalls,
                auxiliaryModuleCalls,
                dacCalls,
                driverCalls,
                syntheticCalls,
                initialRawVolume
            ));
        }
        finally {
            emulator.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 2,
            "usage: RunUsoundRateToDacProbe.java USOUND_AP USOUND_DRV");
        byte[] ap = Files.readAllBytes(Paths.get(getScriptArgs()[0]));
        byte[] driver = Files.readAllBytes(Paths.get(getScriptArgs()[1]));
        require(EXPECTED_AP_SHA256.equals(sha256(ap)), "usound.ap SHA-256 mismatch");
        require(EXPECTED_DRIVER_SHA256.equals(sha256(driver)), "usound.drv SHA-256 mismatch");
        require(DRIVER_CODE_FILE_OFFSET + DRIVER_CODE_LENGTH <= driver.length,
            "driver code segment is truncated");
        require(DRIVER_DATA_FILE_OFFSET + DRIVER_DATA_LENGTH <= driver.length,
            "driver data segment is truncated");
        require(ap.length > 0, "usound.ap input is empty");

        byte[] driverCode = Arrays.copyOfRange(
            driver,
            DRIVER_CODE_FILE_OFFSET,
            DRIVER_CODE_FILE_OFFSET + DRIVER_CODE_LENGTH
        );
        byte[] driverData = Arrays.copyOfRange(
            driver,
            DRIVER_DATA_FILE_OFFSET,
            DRIVER_DATA_FILE_OFFSET + DRIVER_DATA_LENGTH
        );
        Memory memory = currentProgram.getMemory();
        mapBlock(memory, "usound_rate_driver_code", DRIVER_CODE, driverCode, driverCode.length);
        Register isaMode = currentProgram.getRegister("ISA_MODE");
        currentProgram.getProgramContext().setValue(
            isaMode,
            address(DRIVER_CODE),
            address(DRIVER_CODE + driverCode.length - 1),
            BigInteger.ONE
        );
        mapBlock(memory, "usound_rate_app_ram", RAM, new byte[RAM_SIZE], RAM_SIZE);
        mapBlock(memory, "usound_rate_driver_data", DRIVER_DATA, new byte[0x400], 0x400);
        mapBlock(memory, "usound_rate_mmio", DRIVER_MMIO, new byte[0x400], 0x400);

        runRateCase(driverData, 44_100);
        runRateCase(driverData, 48_000);
        runRateCase(driverData, 96_000);
        runRateCase(
            driverData,
            48_000,
            true,
            0,
            "op=1 args=000000aa,00000000,00000000,00000001"
        );
        runRateCase(
            driverData,
            48_000,
            false,
            0,
            null
        );
        println("USOUND RATE-TO-DAC PROBE PASS cases=44100,48000,96000,48000-zero-volume,baseline-no-setcur app=real-mips16 driver=real-mips16 kernel-dispatch-mmio=synthetic");
    }
}
