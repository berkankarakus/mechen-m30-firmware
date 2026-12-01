import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.Arrays;

/** Map the mmm_mp command and DSP banks into a program that already contains MEngine. */
public class MapMmmMpAlongsideMengine extends GhidraScript {
    private static final String EXPECTED_SHA256 =
        "57b541ad791637e30135db6c114da98d5680b5f0907ffabf74bf57fa4977a199";

    private static final Segment[] SEGMENTS = {
        new Segment("dispatcher", 0x1200, 0x68092d00L, 0x218),
        new Segment("play_handler", 0x0a00, 0x68012d00L, 0x538),
        new Segment("dsp_start", 0x5700, 0x68312d00L, 0x360),
        new Segment("resident", 0x0400, 0xbfc13500L, 0x454)
    };

    private static final class Segment {
        private final String name;
        private final int fileOffset;
        private final long address;
        private final int size;

        private Segment(String name, int fileOffset, long address, int size) {
            this.name = name;
            this.fileOffset = fileOffset;
            this.address = address;
            this.size = size;
        }
    }

    private Address addr(AddressSpace space, long value) {
        return space.getAddress(value);
    }

    private String sha256(byte[] data) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder text = new StringBuilder();
        for (byte value : digest) {
            text.append(String.format("%02x", value & 0xff));
        }
        return text.toString();
    }

    private void require(boolean condition, String message) throws Exception {
        if (!condition) {
            throw new Exception(message);
        }
    }

    private void requireUnmapped(Memory memory, AddressSpace space, Segment segment)
            throws Exception {
        Address start = addr(space, segment.address);
        Address end = start.add(segment.size - 1);
        for (MemoryBlock block : memory.getBlocks()) {
            if (block.getStart().compareTo(end) <= 0 && block.getEnd().compareTo(start) >= 0) {
                throw new Exception(String.format(
                    "refusing overlapping mmm_mp segment %s with block %s",
                    segment.name,
                    block.getName()));
            }
        }
    }

    @Override
    public void run() throws Exception {
        if (getScriptArgs().length != 1) {
            throw new Exception("usage: MapMmmMpAlongsideMengine.java mmm_mp.al");
        }

        Path imagePath = Paths.get(getScriptArgs()[0]);
        byte[] image = Files.readAllBytes(imagePath);
        String actualSha256 = sha256(image);
        require(EXPECTED_SHA256.equals(actualSha256),
            "mmm_mp.al SHA-256 mismatch: " + actualSha256);

        Memory memory = currentProgram.getMemory();
        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        Register isaMode = currentProgram.getRegister("ISA_MODE");
        int mapped = 0;
        for (Segment segment : SEGMENTS) {
            require(segment.fileOffset + segment.size <= image.length,
                "mmm_mp segment exceeds input: " + segment.name);
            requireUnmapped(memory, space, segment);

            byte[] contents = Arrays.copyOfRange(
                image,
                segment.fileOffset,
                segment.fileOffset + segment.size);
            Address start = addr(space, segment.address);
            MemoryBlock block = memory.createInitializedBlock(
                "mmm_mp_" + segment.name,
                start,
                new ByteArrayInputStream(contents),
                contents.length,
                monitor,
                false);
            block.setRead(true);
            block.setExecute(true);
            currentProgram.getProgramContext().setValue(
                isaMode,
                start,
                start.add(contents.length - 1),
                BigInteger.ONE);
            mapped += 1;
            println(String.format(
                "MMM_MP MAP name=%s file=0x%x address=0x%08x size=0x%x",
                segment.name,
                segment.fileOffset,
                segment.address,
                segment.size));
        }

        println(String.format(
            "MMM_MP ADDITIONAL MAP PASS sha256=%s segments=%d",
            actualSha256,
            mapped));
    }
}
