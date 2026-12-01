import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.util.*;

/** For each direct call to the given function entries, print the argument-register setup that precedes it. */
public class CallSiteArgs extends GhidraScript {
    @Override public void run() throws Exception {
        Listing l = currentProgram.getListing();
        for (String s : getScriptArgs()[0].split(",")) {
            Address t = toAddr(Long.decode(s));
            println("TARGET " + t);
            for (Reference r : getReferencesTo(t)) {
                Address from = r.getFromAddress();
                Instruction ins = l.getInstructionAt(from);
                List<String> ctx = new ArrayList<>();
                Instruction p = ins;
                for (int k = 0; k < 8 && p != null; k++) {
                    p = p.getPrevious();
                    if (p == null) break;
                    String mn = p.getMnemonicString().toLowerCase();
                    if ((mn.equals("li") || mn.equals("move") || mn.equals("lw") || mn.equals("lbu") || mn.equals("lb")) && p.getNumOperands() > 0) {
                        String reg = p.getDefaultOperandRepresentation(0);
                        if (reg.startsWith("a")) ctx.add(0, reg + "=" + p.getDefaultOperandRepresentation(1));
                    }
                }
                Function f = getFunctionContaining(from);
                println(String.format("SITE %s in %s : %s", from, f == null ? "<none>" : f.getName(), ctx));
            }
        }
    }
}
