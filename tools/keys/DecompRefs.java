import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.mem.*;
import java.util.*;
import java.io.*;
public class DecompRefs extends GhidraScript {
  public void run() throws Exception {
    String[] args=getScriptArgs();
    PrintWriter out=new PrintWriter(new FileWriter(args[0]));
    DecompInterface di=new DecompInterface(); di.openProgram(currentProgram);
    Set<Function> done=new HashSet<>(); List<Function> todo=new ArrayList<>();
    Memory mem=currentProgram.getMemory();
    for(int i=1;i<args.length;i++){
      byte[] pat=args[i].getBytes("UTF-8");
      Address a=mem.findBytes(currentProgram.getMinAddress(),pat,null,true,monitor);
      while(a!=null){
        out.println("// STRING '"+args[i]+"' @ "+a);
        // refs may point at string start; scan back to string start
        Address st=a; while(true){ byte bb=mem.getByte(st.subtract(1)); if(bb>=0x20 && bb<0x7f) st=st.subtract(1); else break; } out.println("//   start "+st);
        for(Reference r: getReferencesTo(st)){
          Function f=getFunctionContaining(r.getFromAddress());
          if(f==null){ createFunction(r.getFromAddress(),null); f=getFunctionContaining(r.getFromAddress());}
          out.println("//   ref from "+r.getFromAddress()+" in "+(f==null?"?":f.getName()));
          if(f!=null && !done.contains(f)){done.add(f);todo.add(f);}
        }
        a=mem.findBytes(a.add(1),pat,null,true,monitor);
      }
    }
    List<Function> callers=new ArrayList<>();
    for(Function f: todo) for(Function c: f.getCallingFunctions(monitor)) if(!done.contains(c)){done.add(c);callers.add(c);}
    todo.addAll(callers);
    for(Function f: todo){
      DecompileResults r=di.decompileFunction(f,60,monitor);
      out.println("\n// ===== "+f.getName()+" @ "+f.getEntryPoint()+" callers:"+f.getCallingFunctions(monitor));
      if(r.decompileCompleted()) out.println(r.getDecompiledFunction().getC());
    }
    out.close();
  }
}
