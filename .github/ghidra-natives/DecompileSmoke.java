// Decompiles xsec_smoke to prove that the native decompiler works on this machine.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class DecompileSmoke extends GhidraScript {
    @Override
    public void run() throws Exception {
        DecompInterface decompiler = new DecompInterface();
        try {
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException(decompiler.getLastMessage());
            }
            for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
                if (!function.getName().contains("xsec_smoke")) {
                    continue;
                }
                DecompileResults results = decompiler.decompileFunction(function, 60, monitor);
                if (!results.decompileCompleted()) {
                    throw new IllegalStateException(results.getErrorMessage());
                }
                println("XSEC-DECOMPILED " + results.getDecompiledFunction().getC());
                return;
            }
            throw new IllegalStateException("xsec_smoke not found");
        } finally {
            decompiler.dispose();
        }
    }
}
