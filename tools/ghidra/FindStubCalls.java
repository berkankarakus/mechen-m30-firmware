import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.scalar.Scalar;
import java.util.*;

/**
 * Find calls through a kernel slot stub (`li v1,SLOT; break`) in a loaded AP/AL: locate every stub, then
 * every pc-relative `lw` that loads the stub address, and report the `li a3,N`/`move a3` operation that
 * follows within the next instructions. Argument: SLOT (e.g. 0xb).
 */
public class FindStubCalls extends GhidraScript {
    @Override public void run() throws Exception {
        int slot = Integer.decode(getScriptArgs()[0]);
        Memory mem = currentProgram.getMemory();
        Set<Long> targets = new HashSet<>();
        for (MemoryBlock b : mem.getBlocks()) {
            long start = b.getStart().getOffset(), end = b.getEnd().getOffset();
            for (long a = start; a + 3 <= end; a += 2) {
                int h0 = mem.getShort(toAddr(a)) & 0xffff, h1 = mem.getShort(toAddr(a + 2)) & 0xffff;
                if (h0 == (0x6b00 | slot) && h1 == 0xe805) { targets.add(a); targets.add(a | 1); println(String.format("STUB slot=0x%x at %08x", slot, a)); }
            }
        }
        if (targets.isEmpty()) { println("NOSTUB"); return; }
        Listing l = currentProgram.getListing();
        List<Instruction> all = new ArrayList<>();
        for (Instruction i : l.getInstructions(true)) all.add(i);
        for (int k = 0; k < all.size(); k++) {
            Instruction i = all.get(k);
            if (!i.getMnemonicString().toLowerCase().equals("lw")) continue;
            String t = i.toString();
            if (!t.contains("(pc)")) continue;
            Object[] o = i.getOpObjects(1);
            long off = -1;
            for (Object x : o) if (x instanceof Scalar) off = ((Scalar) x).getUnsignedValue();
            if (off < 0) continue;
            long ea = (i.getAddress().getOffset() & ~3L) + off;
            long val;
            try { val = mem.getInt(toAddr(ea)) & 0xffffffffL; } catch (Exception e) { continue; }
            if (!targets.contains(val)) continue;
            String ops = "";
            for (int j = Math.max(0, k - 8); j < Math.min(all.size(), k + 12); j++) {
                Instruction n = all.get(j);
                String mn = n.getMnemonicString().toLowerCase();
                if (mn.equals("li") || mn.equals("move")) {
                    String r = n.getDefaultOperandRepresentation(0);
                    if (r.equals("a0") || r.equals("a1") || r.equals("a2") || r.equals("a3"))
                        ops += " " + r + "=" + n.getDefaultOperandRepresentation(1) + "@" + (j < k ? "-" + (k - j) : "+" + (j - k));
                }
                if (j > k && mn.startsWith("jalr")) break;
            }
            Function f = getFunctionContaining(i.getAddress());
            println(String.format("CALL %s in %s ops:%s", i.getAddress(), f == null ? "<none>" : f.getName(), ops.isEmpty() ? " (no argument setup found)" : ops));
        }
    }
}
