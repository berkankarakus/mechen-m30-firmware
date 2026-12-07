import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;

/** Execute aud_dev DAE setup and the USOUND producer against one shared RAM image. */
public class RunUsoundAuddevRamOverlapProbe extends GhidraScript {
    private static final long AUDDEV_ENTRY = 0x9400L;
    private static final long USOUND_SETUP = 0xbfc322e4L;
    private static final long USOUND_EVENT_CALLBACK = 0xbfc31115L;
    private static final long STOP = 0x700300L;
    private static final long AUDDEV_COPY_STUB = 0x10003000L;
    private static final long USOUND_MODULE_0F_STUB = 0xbfc326acL;
    private static final long USOUND_MODULE_10_STUB = 0xbfc326a8L;
    private static final long AUDDEV_STATE = 0x9fc34000L;
    private static final long USOUND_DATA = 0x9fc33c00L;
    private static final long USOUND_STAGE = 0x9fc34000L;
    private static final long USOUND_RING = 0x9fc24000L;
    private static final long STACK = 0x9fc35000L;
    private static final long FIFO_PORT = 0xc0080084L;
    private static final long FIFO_STATUS = 0xc008000bL;
    private static final long FIFO_LENGTH = 0xc0080008L;
    private static final long EVENT_STATUS = 0xc0080191L;
    private static final long POLL_STATUS = 0xc008018cL;
    private static final int DAE_STATE_LENGTH = 0x160;
    private static final int USOUND_STAGE_LENGTH = 0x1000;
    private static final int USB_PACKET_LENGTH = 192;
    private static final String AUDDEV_SHA256 =
        "3349287198faaa90a503353673674d5628e85711db9ee16217db5a803484f09c";
    private static final String USOUND_SHA256 =
        "e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc";

    private Memory memory;
    private long fifoStreamPosition;
    private int auddevCopyCalls;
    private int usoundStageFills;
    private int usoundModuleCalls;
    private boolean usoundEventCallbackRegistrationRequested;

    private Address address(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private long register(EmulatorHelper emulator, String name) throws Exception {
        return emulator.readRegister(name).longValue() & 0xffffffffL;
    }

    private String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

    private void require(boolean condition, String message) throws Exception {
        if (!condition) {
            throw new Exception(message);
        }
    }

    private void mapSegment(
        String name,
        byte[] image,
        int fileOffset,
        int length,
        long virtualAddress
    ) throws Exception {
        byte[] contents = Arrays.copyOfRange(image, fileOffset, fileOffset + length);
        MemoryBlock block = memory.createInitializedBlock(
            name,
            address(virtualAddress),
            new ByteArrayInputStream(contents),
            contents.length,
            monitor,
            false
        );
        block.setRead(true);
        block.setWrite(true);
        block.setExecute(true);
        Register isaMode = currentProgram.getProgramContext().getRegister("ISA_MODE");
        currentProgram.getProgramContext().setValue(
            isaMode,
            block.getStart(),
            block.getEnd(),
            BigInteger.ONE
        );
    }

    private void mapWritable(String name, long start, byte[] contents) throws Exception {
        MemoryBlock block = memory.createInitializedBlock(
            name,
            address(start),
            new ByteArrayInputStream(contents),
            contents.length,
            monitor,
            false
        );
        block.setRead(true);
        block.setWrite(true);
    }

    private byte[] littleEndian(long value, int length) {
        byte[] result = new byte[length];
        for (int index = 0; index < length; index++) {
            result[index] = (byte)(value >>> (index * 8));
        }

        return result;
    }

    private void writeWord(long location, long value) throws Exception {
        memory.setBytes(address(location), littleEndian(value, 4));
    }

    private void returnFromCall(EmulatorHelper emulator, long result) throws Exception {
        long returnAddress = register(emulator, "ra");
        emulator.writeRegister("v0", result);
        emulator.writeRegister("pc", returnAddress & ~1L);
    }

    private void handleAuddevCopy(EmulatorHelper emulator) throws Exception {
        long destination = register(emulator, "a0");
        long source = register(emulator, "a1");
        long length = register(emulator, "a2");
        long mode = register(emulator, "a3");
        require(length == 8 && mode == 0, "unexpected aud_dev copy-service arguments");
        emulator.writeMemory(address(destination), emulator.readMemory(address(source), 8));
        auddevCopyCalls++;
        returnFromCall(emulator, 0);
    }

    private void handleUsoundService(EmulatorHelper emulator, long pc) throws Exception {
        long argument0 = register(emulator, "a0");
        long argument1 = register(emulator, "a1");
        long argument2 = register(emulator, "a2");
        long argument3 = register(emulator, "a3");
        long returnAddress = register(emulator, "ra");
        usoundModuleCalls++;

        if (pc == USOUND_MODULE_0F_STUB) {
            if (argument0 == 0x0a && argument2 == 0 && argument3 == 0x14) {
                require(argument1 == USOUND_EVENT_CALLBACK,
                    "USOUND registered an unexpected event callback");
                usoundEventCallbackRegistrationRequested = true;
            }
            returnFromCall(emulator, 0);

            return;
        }

        if (argument3 == 0) {
            require(argument2 <= 0x100, "unexpected USOUND module-0x10 copy length");
            emulator.writeMemory(
                address(argument0),
                emulator.readMemory(address(argument1), (int)argument2)
            );
        }
        else if (argument3 == 1) {
            require(argument1 == 0, "USOUND stage fill value changed");
            require(argument0 == USOUND_STAGE, "USOUND filled an unexpected address");
            require(argument2 == USOUND_STAGE_LENGTH, "USOUND stage fill length changed");
            emulator.writeMemory(address(argument0), new byte[(int)argument2]);
            usoundStageFills++;
            println(String.format(
                "USOUND_STAGE_MEMSET a0=0x%08x length=0x%x value=0x%02x [synthetic libc MEMSET]",
                argument0,
                argument2,
                argument1
            ));
        }
        else {
            throw new Exception(String.format(
                "unsupported module-0x10 call a0=%08x a1=%08x a2=%08x a3=%08x ra=%08x",
                argument0,
                argument1,
                argument2,
                argument3,
                returnAddress
            ));
        }

        returnFromCall(emulator, 0);
    }

    private void execute(
        EmulatorHelper emulator,
        long entry,
        long argument0,
        long argument1,
        long argument2,
        long argument3,
        String label
    ) throws Exception {
        emulator.writeRegister("sp", STACK + 0x800);
        emulator.writeRegister("ra", STOP | 1L);
        emulator.writeRegister("a0", argument0);
        emulator.writeRegister("a1", argument1);
        emulator.writeRegister("a2", argument2);
        emulator.writeRegister("a3", argument3);
        emulator.writeRegister("pc", entry);

        for (int step = 0; step < 500000; step++) {
            long pc = register(emulator, "pc") & ~1L;
            if (pc == STOP) {
                println(String.format("RETURN label=%s v0=0x%08x steps=%d", label,
                    register(emulator, "v0"), step));

                return;
            }

            if (pc == AUDDEV_COPY_STUB) {
                handleAuddevCopy(emulator);

                continue;
            }

            if (pc == USOUND_MODULE_0F_STUB || pc == USOUND_MODULE_10_STUB) {
                handleUsoundService(emulator, pc);

                continue;
            }

            if (pc == 0xbfc3190cL) {
                byte[] fifoWord = new byte[4];
                for (int index = 0; index < fifoWord.length; index++) {
                    fifoWord[index] = (byte)(fifoStreamPosition++ & 0xff);
                }
                emulator.writeMemory(address(FIFO_PORT), fifoWord);
            }

            if (!emulator.step(monitor)) {
                throw new Exception(String.format(
                    "%s stopped at 0x%08x: %s",
                    label,
                    pc,
                    emulator.getLastError()
                ));
            }
        }

        throw new Exception(label + " exceeded the instruction limit");
    }

    private void initializeAuddevInput() throws Exception {
        byte[] configuration = new byte[0xf0];
        configuration[7] = 1;
        configuration[0x0c] = 0;
        configuration[0x0d] = 1;
        for (int band = 0; band < 16; band++) {
            int offset = 0x10 + band * 8;
            configuration[offset] = (byte)(80 + band);
            configuration[offset + 1] = 1;
            configuration[offset + 6] = 1;
        }
        memory.setBytes(address(0x10001000L), configuration);
    }

    private void initializeUsoundData(byte[] image) throws Exception {
        byte[] data = new byte[0x154 + 0xd4];
        System.arraycopy(image, 0x2900, data, 0, 0x154);
        mapWritable("usound_data_bss", USOUND_DATA, data);
        mapWritable("usound_stack", STACK, new byte[0x1000]);
        mapWritable("usb_audio_ring", USOUND_RING, new byte[0x7000]);
        mapWritable("usb_audio_stage_and_auddev_global", USOUND_STAGE,
            new byte[USOUND_STAGE_LENGTH]);
        mapWritable("usb_mmio", 0xc0080000L, new byte[0x5000]);
        mapWritable("audio_mmio", 0xc00c0000L, new byte[0x1000]);
    }

    private byte[] snapshotAuddevState(EmulatorHelper emulator) throws Exception {
        return emulator.readMemory(address(AUDDEV_STATE), DAE_STATE_LENGTH);
    }

    @Override
    public void run() throws Exception {
        require(getScriptArgs().length == 2,
            "usage: RunUsoundAuddevRamOverlapProbe.java AUD_DEV.DRV USOUND.DRV");
        byte[] auddev = Files.readAllBytes(Path.of(getScriptArgs()[0]));
        byte[] usound = Files.readAllBytes(Path.of(getScriptArgs()[1]));
        require(AUDDEV_SHA256.equals(sha256(auddev)), "aud_dev.drv SHA-256 mismatch");
        require(USOUND_SHA256.equals(sha256(usound)), "usound.drv SHA-256 mismatch");

        memory = currentProgram.getMemory();
        mapSegment("auddev_bank5", auddev, 0x1f00, 0x600, AUDDEV_ENTRY);
        mapSegment("usound_resident", usound, 0x200, 0x26b0, 0xbfc30000L);
        initializeUsoundData(usound);
        MemoryBlock auddevInput = memory.createInitializedBlock(
            "auddev_input",
            address(0x10001000L),
            new ByteArrayInputStream(new byte[0xf0]),
            0xf0,
            monitor,
            false
        );
        auddevInput.setRead(true);
        auddevInput.setWrite(true);
        for (MemoryBlock block : memory.getBlocks()) {
            block.setWrite(true);
        }

        require(readWord(null, 0x98f8L) == AUDDEV_STATE,
            "aud_dev bank no longer points its DAE global at 0x9fc34000");
        require(readWord(null, 0xbfc31038L) == USOUND_STAGE,
            "USOUND producer no longer points its staging buffer at 0x9fc34000");
        writeWord(0x98fcL, AUDDEV_COPY_STUB | 1L);

        initializeAuddevInput();
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.registerCallOtherCallback("setISAMode", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw operation) {
                    return true;
                }
            });
            emulator.setContextRegister(
                currentProgram.getRegister("ISA_MODE"),
                BigInteger.ONE
            );
            memory.setBytes(address(AUDDEV_STATE), littleEndian(48000, 4));
            execute(emulator, AUDDEV_ENTRY, 1, 0x10001000L, 0, 0, "aud_dev DAE update");
            require(auddevCopyCalls == 16, "aud_dev did not copy all 16 DAE bands");
            byte[] daeBeforeUsb = snapshotAuddevState(emulator);
            require(!Arrays.equals(daeBeforeUsb, new byte[DAE_STATE_LENGTH]),
                "aud_dev did not populate its fixed DAE global");
            println(String.format(
                "AUDDEV_STATE_BEFORE_USB address=0x%08x length=0x%x nonzero=%d copy_calls=%d",
                AUDDEV_STATE,
                DAE_STATE_LENGTH,
                countNonzero(daeBeforeUsb),
                auddevCopyCalls
            ));

            execute(emulator, USOUND_SETUP, USOUND_DATA + 0x20, 0, 0, 0,
                "USOUND setup");
            require(usoundEventCallbackRegistrationRequested,
                "USOUND setup did not request registration of its event callback");
            println(String.format(
                "USOUND_CALLBACK_REGISTRATION_REQUEST pointer=0x%08x "
                    + "[synthetic module-0x0f service; registration not executed]",
                USOUND_EVENT_CALLBACK
            ));
            byte[] daeAfterSetup = snapshotAuddevState(emulator);
            require(Arrays.equals(daeBeforeUsb, daeAfterSetup),
                "USOUND setup modified the overlapping aud_dev DAE state");
            println(String.format(
                "AUDDEV_STATE_AFTER_SETUP changed_bytes=%d nonzero=%d stage_fills=%d",
                countDifferences(daeBeforeUsb, daeAfterSetup),
                countNonzero(daeAfterSetup),
                usoundStageFills
            ));

            // Model the callback against the exact state left by USOUND setup.
            usoundStageFills = 0;
            fifoStreamPosition = 0;
            emulator.writeMemory(address(EVENT_STATUS), new byte[] { 2 });
            emulator.writeMemory(address(FIFO_STATUS), new byte[] { 2 });
            emulator.writeMemory(address(POLL_STATUS), new byte[] { 0x40 });
            emulator.writeMemory(address(FIFO_LENGTH), new byte[] {
                (byte)USB_PACKET_LENGTH,
                (byte)(USB_PACKET_LENGTH >>> 8)
            });
            emulator.writeMemory(address(0x9fc33e20L), new byte[] { 0 });
            println(String.format(
                "USOUND_CALLBACK_DISPATCH pointer=0x%08x [synthetic direct invocation]",
                USOUND_EVENT_CALLBACK
            ));
            execute(emulator, USOUND_EVENT_CALLBACK & ~1L, 0, 0, 0, 0,
                "USOUND packet callback (manual invocation)");

            byte[] daeAfterUsb = snapshotAuddevState(emulator);
            int changedBytes = countDifferences(daeBeforeUsb, daeAfterUsb);
            require(usoundStageFills == 1,
                "expected one observed USOUND stage-buffer memset");
            require(changedBytes > 0x80,
                "USOUND producer did not materially overwrite the overlapping DAE bytes");
            println(String.format(
                "SHARED_RAM_OVERLAP address=0x%08x dae_length=0x%x usound_stage_length=0x%x "
                    + "changed_dae_bytes=%d packet_length=%d stage_fills=%d",
                AUDDEV_STATE,
                DAE_STATE_LENGTH,
                USOUND_STAGE_LENGTH,
                changedBytes,
                USB_PACKET_LENGTH,
                usoundStageFills
            ));
            println(String.format(
                "AUDDEV_STATE_AFTER_USB nonzero=%d first32=%s",
                countNonzero(daeAfterUsb),
                hex(Arrays.copyOf(daeAfterUsb, 32))
            ));
            println("USOUND/AUDDEV SHARED-RAM P-CODE PASS "
                + "real-mips16=true synthetic=libc-memcpy-memset,kernel-returns,usb-fifo-mmio,"
                + "module0f-registration-and-manual-callback-dispatch");
        }
        finally {
            emulator.dispose();
        }
    }

    private int countNonzero(byte[] bytes) {
        int count = 0;
        for (byte value : bytes) {
            if (value != 0) {
                count++;
            }
        }

        return count;
    }

    private int countDifferences(byte[] before, byte[] after) {
        int count = 0;
        for (int index = 0; index < before.length; index++) {
            if (before[index] != after[index]) {
                count++;
            }
        }

        return count;
    }

    private String hex(byte[] bytes) {
        StringBuilder result = new StringBuilder();
        for (byte value : bytes) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

    private long readWord(EmulatorHelper emulator, long location) throws Exception {
        byte[] bytes = emulator == null
            ? readProgramMemory(location, 4)
            : emulator.readMemory(address(location), 4);
        return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getInt() & 0xffffffffL;
    }

    private byte[] readProgramMemory(long location, int length) throws Exception {
        byte[] bytes = new byte[length];
        memory.getBytes(address(location), bytes);
        return bytes;
    }
}
