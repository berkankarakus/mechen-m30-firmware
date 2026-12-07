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
import java.util.HexFormat;

/** Execute aud_dev module-slot operations selected by USOUND's volume dispatch. */
public class RunUsoundAuddevSelectorOpsProbe extends GhidraScript {
    private static final long OP2 = 0x9400L;
    private static final long OP20 = 0x9464L;
    private static final long STOP = 0x700300L;
    private static final long STACK = 0x9fc1af00L;
    private static final long CODE_RAM = 0x9fc1a000L;
    private static final int CODE_RAM_SIZE = 0x2000;
    private static final long MMIO_AUDIO = 0xc0050000L;
    private static final long MMIO_SELECT = 0xc0160000L;
    private static final int MMIO_SIZE = 0x100;
    private static final long EXPECTED_OP2_POINTER = 0x2c0c9401L;
    private static final long EXPECTED_OP20_POINTER = 0x2c0c9465L;
    private static final String EXPECTED_SHA256 =
        "3349287198faaa90a503353673674d5628e85711db9ee16217db5a803484f09c";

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

    private void writeWord(EmulatorHelper emulator, long location, long value)
        throws Exception {
        emulator.writeMemory(address(location), new byte[] {
            (byte)value,
            (byte)(value >>> 8),
            (byte)(value >>> 16),
            (byte)(value >>> 24)
        });
    }

    private long programWord(long location) throws Exception {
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

    private void mapWritableBlock(Memory memory, long start, int size, String name)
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

    private int execute(
        EmulatorHelper emulator,
        long entry,
        long argument0,
        long argument1
    ) throws Exception {
        emulator.writeRegister("sp", STACK);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("s0", 0);
        emulator.writeRegister("s1", 0);
        emulator.writeRegister("a0", argument0);
        emulator.writeRegister("a1", argument1);
        emulator.writeRegister("a2", 0);
        emulator.writeRegister("a3", 0);
        emulator.writeRegister("pc", entry);
        emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);

        for (int step = 0; step < 10000; step++) {
            long pc = register(emulator, "pc") & ~1L;
            if (pc == STOP) {
                return step;
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "aud_dev operation at 0x%08x stopped at 0x%08x: %s",
                    entry,
                    pc,
                    emulator.getLastError()
                ));
            }
        }

        throw new Exception(String.format("aud_dev operation 0x%08x exceeded step limit", entry));
    }

    private void verifyImage(Path imagePath) throws Exception {
        require(EXPECTED_SHA256.equals(sha256(imagePath)), "aud_dev.drv SHA-256 mismatch");
        require(programWord(0x9fc09f08L) == EXPECTED_OP2_POINTER,
            "aud_dev module operation 2 table entry changed");
        require(programWord(0x9fc09f50L) == EXPECTED_OP20_POINTER,
            "aud_dev module operation 0x14 table entry changed");
        require(programWord(0x943cL) == MMIO_AUDIO + 0x24,
            "aud_dev op-2 control-register pointer changed");
        require(programWord(0x9440L) == MMIO_AUDIO + 0x14,
            "aud_dev op-2 first-value pointer changed");
        require(programWord(0x9444L) == MMIO_AUDIO + 0x18,
            "aud_dev op-2 second-value pointer changed");
        require(programWord(0x9490L) == MMIO_SELECT + 0x4c,
            "aud_dev op-0x14 source pointer changed");
        require(programWord(0x9494L) == 0x00ffffffL,
            "aud_dev op-0x14 low-bit mask changed");
        require(programWord(0x9498L) == 0xff000000L,
            "aud_dev op-0x14 high-bit mask changed");
        require(programWord(0x949cL) == MMIO_SELECT + 0x48,
            "aud_dev op-0x14 output pointer changed");
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 1,
            "usage: RunUsoundAuddevSelectorOpsProbe.java AUD_DEV.DRV");
        Memory memory = currentProgram.getMemory();
        verifyImage(Path.of(getScriptArgs()[0]));

        MemoryBlock ram = memory.createInitializedBlock(
            "usound_auddev_selector_ram",
            address(CODE_RAM),
            new ByteArrayInputStream(new byte[CODE_RAM_SIZE]),
            CODE_RAM_SIZE,
            monitor,
            false
        );
        ram.setRead(true);
        ram.setWrite(true);
        ram.setExecute(true);
        mapWritableBlock(memory, MMIO_AUDIO, MMIO_SIZE, "usound_auddev_selector_audio_mmio");
        mapWritableBlock(memory, MMIO_SELECT, MMIO_SIZE, "usound_auddev_selector_mode_mmio");

        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw operation) {
                    return true;
                }
            });
            emulator.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);

            writeWord(emulator, MMIO_AUDIO + 0x24, 0xa5a50040L);
            writeWord(emulator, MMIO_AUDIO + 0x14, 0xdeadbe00L);
            writeWord(emulator, MMIO_AUDIO + 0x18, 0x12345600L);
            int op2Steps = execute(emulator, OP2, 7, 0xbe);
            require(register(emulator, "v0") == 0, "aud_dev op 2 did not return zero");
            require(readWord(emulator, MMIO_AUDIO + 0x24) == 0x1c7,
                "aud_dev op 2 produced an unexpected control-register value");
            require(readWord(emulator, MMIO_AUDIO + 0x14) == 0xdeadbebeL,
                "aud_dev op 2 did not replace the low byte at register +0x14");
            require(readWord(emulator, MMIO_AUDIO + 0x18) == 0x123456beL,
                "aud_dev op 2 did not replace the low byte at register +0x18");
            println(String.format(
                "USOUND AUDDEV OP2 P-CODE args=(7,0xbe) mmio=(0x%08x,0x%08x,0x%08x) steps=%d",
                readWord(emulator, MMIO_AUDIO + 0x24),
                readWord(emulator, MMIO_AUDIO + 0x14),
                readWord(emulator, MMIO_AUDIO + 0x18),
                op2Steps
            ));

            writeWord(emulator, MMIO_SELECT + 0x4c, 0xab100001L);
            writeWord(emulator, MMIO_SELECT + 0x48, 0x55667788L);
            int op20Steps = execute(emulator, OP20, 0x11, 0);
            require(register(emulator, "v0") == 0,
                "aud_dev operation 0x14 did not return zero");
            require(readWord(emulator, MMIO_SELECT + 0x4c) == 0xab020000L,
                "aud_dev operation 0x14 did not preserve high byte and select bit 17");
            require(readWord(emulator, MMIO_SELECT + 0x48) == 0xab020000L,
                "aud_dev operation 0x14 did not publish the selected bitfield");
            println(String.format(
                "USOUND AUDDEV OP14 P-CODE arg=0x11 selected=0x%08x published=0x%08x steps=%d",
                readWord(emulator, MMIO_SELECT + 0x4c),
                readWord(emulator, MMIO_SELECT + 0x48),
                op20Steps
            ));

            writeWord(emulator, MMIO_SELECT + 0x4c, 0xab100001L);
            writeWord(emulator, MMIO_SELECT + 0x48, 0x55667788L);
            execute(emulator, OP20, 0x18, 0);
            require(readWord(emulator, MMIO_SELECT + 0x4c) == 0xab800000L,
                "aud_dev operation 0x14 did not clamp 0x18 to bit 23");
            require(readWord(emulator, MMIO_SELECT + 0x48) == 0xab800000L,
                "aud_dev operation 0x14 did not publish the clamped selection");

            writeWord(emulator, MMIO_SELECT + 0x48, 0x12345678L);
            execute(emulator, OP20, 0x17, 0);
            require(readWord(emulator, MMIO_SELECT + 0x4c) == 0xab800000L,
                "aud_dev operation 0x14 changed an already selected bit");
            require(readWord(emulator, MMIO_SELECT + 0x48) == 0x12345678L,
                "aud_dev operation 0x14 published when the requested bit was already selected");

            println("USOUND AUDDEV SELECTOR OPS P-CODE PASS real_mips16=true "
                + "synthetic=mmio,ram,return-address hardware-effect=unverified");
        }
        finally {
            emulator.dispose();
        }
    }
}
