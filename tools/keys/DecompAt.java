import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import java.io.*;
public class DecompAt extends GhidraScript {
  public void run() throws Exception {
    String[] a=getScriptArgs(); PrintWriter out=new PrintWriter(new FileWriter(a[0]));
    DecompInterface di=new DecompInterface(); di.openProgram(currentProgram);
    for(int i=1;i<a.length;i++){
      Address ad=toAddr(a[i]); Function f=getFunctionAt(ad);
      if(f==null){ disassemble(ad); createFunction(ad,null); f=getFunctionAt(ad);}
      if(f==null){out.println("// no func "+a[i]);continue;}
      DecompileResults r=di.decompileFunction(f,60,monitor);
      out.println("\n// ===== "+f.getName()+" callers:"+f.getCallingFunctions(monitor));
      if(r.decompileCompleted()) out.println(r.getDecompiledFunction().getC());
    }
    out.close();
  }
}
