// Exports decompiled C for every function of the current program.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import java.io.*;
public class ExportDecomp extends GhidraScript {
  public void run() throws Exception {
    String outDir = getScriptArgs()[0];
    File out = new File(outDir, currentProgram.getName() + ".c");
    DecompInterface d = new DecompInterface();
    d.openProgram(currentProgram);
    try (PrintWriter w = new PrintWriter(new FileWriter(out))) {
      w.println("// " + currentProgram.getName() + " decompiled by Ghidra " );
      FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
      int n = 0;
      while (it.hasNext() && !monitor.isCancelled()) {
        Function f = it.next();
        if (f.isExternal() || f.isThunk()) continue;
        DecompileResults r = d.decompileFunction(f, 60, monitor);
        if (r != null && r.decompileCompleted()) {
          w.println("\n// ---- " + f.getName() + " @ " + f.getEntryPoint());
          w.println(r.getDecompiledFunction().getC());
          n++;
        } else {
          w.println("\n// ---- " + f.getName() + " @ " + f.getEntryPoint() + " : decompile failed");
        }
      }
      println("Exported " + n + " functions to " + out);
    }
    d.dispose();
  }
}
