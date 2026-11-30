import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Find decompiled functions whose literal pools point at a selected RAM address. */
public class ScanPointerUsers extends GhidraScript {
    private static final Pattern POOL = Pattern.compile("_UNK_([0-9a-fA-F]{8})");

    private long readLe32(Address address) throws Exception {
        byte[] bytes = new byte[4];
        currentProgram.getMemory().getBytes(address, bytes);

        return (bytes[0] & 0xffL)
            | ((bytes[1] & 0xffL) << 8)
            | ((bytes[2] & 0xffL) << 16)
            | ((bytes[3] & 0xffL) << 24);
    }

    @Override
    public void run() throws Exception {
        if (getScriptArgs().length != 1) {
            throw new Exception("usage: ScanPointerUsers.java 0x9fc1a1c8");
        }

        long target = Long.decode(getScriptArgs()[0]) & 0xffffffffL;
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        int functions = 0;
        int failures = 0;
        int matchingFunctions = 0;

        try {
            FunctionIterator iterator = currentProgram.getFunctionManager().getFunctions(true);

            while (iterator.hasNext()) {
                Function function = iterator.next();
                functions++;
                DecompileResults result = decompiler.decompileFunction(function, 10, monitor);

                if (!result.decompileCompleted()) {
                    failures++;
                    continue;
                }

                String source = result.getDecompiledFunction().getC();
                String[] lines = source.split("\\R");
                boolean functionMatched = false;

                for (String line : lines) {
                    Matcher matcher = POOL.matcher(line);

                    while (matcher.find()) {
                        long poolAddress = Long.parseLong(matcher.group(1), 16);

                        try {
                            if (readLe32(currentProgram.getAddressFactory()
                                    .getDefaultAddressSpace().getAddress(poolAddress)) == target) {
                                if (!functionMatched) {
                                    println(String.format("POINTER_USER function=0x%s name=%s",
                                        function.getEntryPoint(), function.getName()));
                                    functionMatched = true;
                                    matchingFunctions++;
                                }

                                println("  " + line.trim());
                            }
                        }

                        catch (Exception ignored) {
                            // Most UNKNOWN temporaries are stack or unmapped references.
                        }
                    }
                }
            }

            println(String.format("POINTER_USER_SCAN functions=%d failures=%d matches=%d target=0x%08x",
                functions, failures, matchingFunctions, target));
        }

        finally {
            decompiler.dispose();
        }
    }
}
