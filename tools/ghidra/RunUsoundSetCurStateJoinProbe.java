import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.Arrays;

/** Compare the real SET_CUR volume store with the driver's candidate op-0 snapshot. */
public class RunUsoundSetCurStateJoinProbe extends GhidraScript {
    private static final long SET_CUR_ENTRY = 0xbfc303c4L;
    private static final long STATE_SNAPSHOT_ENTRY = 0xbfc3154cL;
    private static final long STOP = 0x700300L;
    private static final long RAM = 0x9fc33c00L;
    private static final int RAM_SIZE = 0x400;
    private static final long MMIO = 0xc0080000L;
    private static final int MMIO_SIZE = 0x400;
    private static final long STACK = 0x9fc35000L;
    private static final long SETUP = MMIO + 0x180;
    private static final long EP0_OUT_FIFO = MMIO + 0x140;
    private static final long OUTPUT = RAM + 0x300;
    private static final int DATA_FILE_OFFSET = 0x2900;
    private static final int DATA_LENGTH = 0x154;
    private static final int CONTROL_VOLUME_OFFSET = 0x1e0;
    private static final int CANDIDATE_OP0_TABLE_OFFSET = 0x2a34;
    private static final long EXPECTED_OP0_POINTER = 0xbfc3154dL;
    private static final String EXPECTED_SHA256 =
        "e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc";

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

    private byte[] read(EmulatorHelper emulator, long location, int length) throws Exception {
        return emulator.readMemory(address(location), length);
    }

    private long readWord(EmulatorHelper emulator, long location) throws Exception {
        byte[] bytes = read(emulator, location, 4);
        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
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

    private int runFrom(EmulatorHelper emulator, long entry, long argument0) throws Exception {
        emulator.writeRegister("sp", STACK + 0x800);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", argument0);
        emulator.writeRegister("a1", 0);
        emulator.writeRegister("a2", 0);
        emulator.writeRegister("a3", 0);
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

        throw new Exception(String.format("function 0x%08x did not return", entry));
    }

    private void runCase(byte[] dataSegment, int requestedVolume) throws Exception {
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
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
            emulator.writeMemory(address(RAM), new byte[RAM_SIZE]);
            emulator.writeMemory(address(RAM), dataSegment);
            emulator.writeMemory(address(MMIO), new byte[MMIO_SIZE]);
            emulator.writeMemory(address(STACK), new byte[0x1000]);

            runFrom(emulator, STATE_SNAPSHOT_ENTRY, OUTPUT);
            long rawBefore = readWord(emulator, OUTPUT + 0x18);
            long changedBefore = readWord(emulator, OUTPUT + 0x14);

            byte[] payload = {
                (byte)requestedVolume,
                (byte)(requestedVolume >>> 8)
            };
            emulator.writeMemory(address(EP0_OUT_FIFO), payload);
            emulator.writeMemory(address(SETUP), new byte[] {
                0x21, 0x01, 0x00, 0x02, 0x00, 0x09, 0x02, 0x00
            });
            int setCurSteps = runFrom(emulator, SET_CUR_ENTRY, 0);

            byte[] storedControl = read(
                emulator,
                RAM + CONTROL_VOLUME_OFFSET,
                payload.length
            );
            require(Arrays.equals(storedControl, payload),
                String.format("SET_CUR failed to store volume 0x%04x", requestedVolume));

            runFrom(emulator, STATE_SNAPSHOT_ENTRY, OUTPUT);
            long rawAfter = readWord(emulator, OUTPUT + 0x18);
            long changedAfter = readWord(emulator, OUTPUT + 0x14);
            boolean joined = rawAfter == requestedVolume && changedAfter == 1;
            require(joined,
                String.format(
                    "candidate state did not reflect SET_CUR 0x%04x: changed=%08x raw=%08x",
                    requestedVolume,
                    changedAfter,
                    rawAfter
                ));

            println(String.format(
                "USOUND SET_CUR STATE JOIN control=0x%04x before=0x%08x/%08x after=0x%08x/%08x joined=%s set-cur-steps=%d",
                requestedVolume,
                changedBefore,
                rawBefore,
                changedAfter,
                rawAfter,
                joined,
                setCurSteps
            ));
        }
        finally {
            emulator.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1, "usage: probe USOUND_DRV_PATH");
        String driverPath = getScriptArgs()[0];
        byte[] driver = Files.readAllBytes(Paths.get(driverPath));
        require(EXPECTED_SHA256.equals(sha256(driverPath)), "usound.drv SHA-256 mismatch");
        require(DATA_FILE_OFFSET + DATA_LENGTH <= driver.length, "driver data segment is truncated");

        long tablePointer = (driver[CANDIDATE_OP0_TABLE_OFFSET] & 0xffL)
            | ((driver[CANDIDATE_OP0_TABLE_OFFSET + 1] & 0xffL) << 8)
            | ((driver[CANDIDATE_OP0_TABLE_OFFSET + 2] & 0xffL) << 16)
            | ((driver[CANDIDATE_OP0_TABLE_OFFSET + 3] & 0xffL) << 24);
        require(tablePointer == EXPECTED_OP0_POINTER,
            String.format("candidate op-0 pointer changed: 0x%08x", tablePointer));

        byte[] dataSegment = Arrays.copyOfRange(
            driver,
            DATA_FILE_OFFSET,
            DATA_FILE_OFFSET + DATA_LENGTH
        );
        Memory memory = currentProgram.getMemory();
        MemoryBlock ramBlock = memory.createInitializedBlock(
            "usound_set_cur_join_ram",
            address(RAM),
            new ByteArrayInputStream(new byte[RAM_SIZE]),
            RAM_SIZE,
            monitor,
            false
        );
        ramBlock.setRead(true);
        ramBlock.setWrite(true);

        MemoryBlock mmioBlock = memory.createInitializedBlock(
            "usound_set_cur_join_mmio",
            address(MMIO),
            new ByteArrayInputStream(new byte[MMIO_SIZE]),
            MMIO_SIZE,
            monitor,
            false
        );
        mmioBlock.setRead(true);
        mmioBlock.setWrite(true);

        MemoryBlock stackBlock = memory.createInitializedBlock(
            "usound_set_cur_join_stack",
            address(STACK),
            new ByteArrayInputStream(new byte[0x1000]),
            0x1000,
            monitor,
            false
        );
        stackBlock.setRead(true);
        stackBlock.setWrite(true);

        runCase(dataSegment, 0x1234);
        runCase(dataSegment, 0xf1c8);
        println("USOUND SET_CUR STATE JOIN PROBE PASS candidate-op0=0xbfc3154c shared-mmio-ram=synthetic");
    }
}
