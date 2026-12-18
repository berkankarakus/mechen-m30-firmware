import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import java.math.BigInteger;

/**
 * Stock browser.ap key lookup FUN_485547ec on real MIPS16 p-code with the stock folder-list key table
 * (0x48554644, 9 records) and with a copy that has one more record, menu key 0x80 / mask 0x1000
 * (long press) -> message 0x2707, placed in the zero tail of the same bank at 0x485548a0. The copy
 * exists in emulator memory only. For every key 0..255 and every single type bit and a set of
 * bit pairs the result of both tables is compared; only (0x80, mask 0x1000) may differ.
 */
public class RunLetterJumpKeyTableProbe extends GhidraScript {
    private static final long LOOKUP = 0x485547ecL, STOP = 0x700300L;
    private static final long STOCK_TABLE = 0x48554644L, NEW_TABLE = 0x485548a0L;
    private static final long POOL_TABLE_POINTER = 0x40cd5168L;
    private static final long RAM = 0x9fc14000L, EVENT = RAM + 0x100L, OUT = RAM + 0x120L, STACK = RAM + 0x3f00L;
    private Address addr(long x) { return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(x); }
    private long reg(EmulatorHelper e, String n) throws Exception { return e.readRegister(n).longValue() & 0xffffffffL; }

    private long word(long a) throws Exception {
        byte[] b = new byte[4];
        currentProgram.getMemory().getBytes(addr(a), b);
        return (b[0] & 255L) | ((b[1] & 255L) << 8) | ((b[2] & 255L) << 16) | ((b[3] & 255L) << 24);
    }

    /** returns {result, message} */
    private long[] lookup(EmulatorHelper e, int key, int type, long table) throws Exception {
        e.writeMemory(addr(EVENT), new byte[]{0, 0, (byte) key, 0, (byte) type, (byte) (type >> 8), 0, 0});
        e.writeMemory(addr(OUT), new byte[]{0x55, 0x55});
        e.writeRegister("sp", STACK); e.writeRegister("ra", STOP | 1L); e.writeRegister("pc", LOOKUP);
        e.writeRegister("a0", EVENT); e.writeRegister("a1", OUT); e.writeRegister("a2", table);
        boolean done = false;
        for (int step = 0; step < 4000; step++) {
            long pc = reg(e, "pc") & ~1L;
            if (pc == STOP) { done = true; break; }
            if (!e.step(monitor)) throw new Exception(String.format("key 0x%x type 0x%x stopped at %08x: %s", key, type, pc, e.getLastError()));
        }
        if (!done) throw new Exception("no return");
        byte[] out = e.readMemory(addr(OUT), 2);
        return new long[]{reg(e, "v0") & 0xff, (out[0] & 255L) | ((out[1] & 255L) << 8)};
    }

    @Override public void run() throws Exception {
        // the single wiring point: front-end pool word that holds the table pointer
        println(String.format("KEYTABLE pool 0x%x holds 0x%x", POOL_TABLE_POINTER, word(POOL_TABLE_POINTER)));
        byte[] stock = new byte[9 * 6 + 6];
        currentProgram.getMemory().getBytes(addr(STOCK_TABLE), stock);
        // records 0..8 as in stock, the new record, then the terminator
        byte[] copy = new byte[10 * 6 + 6];
        System.arraycopy(stock, 0, copy, 0, 9 * 6);
        byte[] record = {(byte) 0x80, 0x00, 0x00, 0x10, 0x07, 0x27};
        System.arraycopy(record, 0, copy, 9 * 6, 6);
        EmulatorHelper e = new EmulatorHelper(currentProgram);
        try {
            e.registerCallOtherCallback("setISAMode", new BreakCallBack() { @Override public boolean pcodeCallback(PcodeOpRaw op) { return true; } });
            e.setContextRegister(currentProgram.getRegister("ISA_MODE"), BigInteger.ONE);
            e.writeMemory(addr(RAM), new byte[0x4000]);
            e.writeMemory(addr(NEW_TABLE), copy);
            int[] types = new int[16 + 6];
            for (int bit = 0; bit < 16; bit++) types[bit] = 1 << bit;
            types[16] = 0x1400; types[17] = 0x1800; types[18] = 0x0404; types[19] = 0x3f00; types[20] = 0x1004; types[21] = 0xffff;
            int compared = 0, different = 0;
            String firstDiff = "";
            long longMenu = -1, shortMenu = -1;
            for (int key = 0; key < 256; key++) {
                for (int type : types) {
                    long[] a = lookup(e, key, type, STOCK_TABLE);
                    long[] b = lookup(e, key, type, NEW_TABLE);
                    compared++;
                    if (a[0] != b[0] || a[1] != b[1]) {
                        different++;
                        firstDiff += String.format(" [key=0x%x type=0x%x stock=%d/0x%x new=%d/0x%x]", key, type, a[0], a[1], b[0], b[1]);
                    }
                    if (key == 0x80 && type == 0x1000) longMenu = b[1];
                    if (key == 0x80 && type == 0x0400) shortMenu = b[1];
                }
            }
            println(String.format("KEYTABLE compared=%d different=%d%s", compared, different, firstDiff));
            println(String.format("KEYTABLE menu long press new=0x%x, menu short release new=0x%x", longMenu, shortMenu));
        } finally { e.dispose(); }
    }
}
