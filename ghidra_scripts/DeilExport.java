// Export selected Ghidra functions and symbols for DeIL.
// @category DeIL
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;
import com.google.gson.*;
import java.io.*;
import java.util.*;

public class DeilExport extends GhidraScript {
    private JsonObject sequence(PcodeOp op) {
        JsonObject seq=new JsonObject();
        seq.addProperty("address",op.getSeqnum().getTarget().toString());
        seq.addProperty("time",op.getSeqnum().getTime());
        return seq;
    }
    private JsonObject varnode(Varnode var) {
        if (var==null) return null;
        JsonObject value=new JsonObject();
        if (var instanceof VarnodeAST) value.addProperty("id",((VarnodeAST)var).getUniqueId());
        value.addProperty("address",var.getAddress().toString());
        value.addProperty("space",var.getAddress().getAddressSpace().getName());
        value.addProperty("size",var.getSize());
        value.addProperty("input",var.isInput()); value.addProperty("constant",var.isConstant());
        if (var.isRegister()) {
            Register reg=currentProgram.getRegister(var.getAddress(),var.getSize());
            if (reg!=null) {
                value.addProperty("register_name",reg.getName());
                value.addProperty("register_name_source","ghidra_language_register_lookup");
                value.addProperty("register_size_bytes",reg.getMinimumByteSize());
                value.addProperty("register_exact_match",reg.getAddress().equals(var.getAddress()) && reg.getMinimumByteSize()==var.getSize());
            }
        }
        if (var.getDef()!=null) value.add("definition",sequence(var.getDef()));
        return value;
    }
    private JsonObject highPcode(HighFunction high) throws Exception {
        JsonObject result=new JsonObject(); JsonArray operations=new JsonArray(), blocks=new JsonArray();
        Iterator<PcodeOpAST> it=high.getPcodeOps();
        while(it.hasNext()) {
            monitor.checkCancelled(); PcodeOpAST op=it.next(); JsonObject obj=sequence(op);
            obj.addProperty("opcode",op.getMnemonic());
            if(op.getParent()!=null) obj.addProperty("block",op.getParent().getIndex());
            JsonArray inputs=new JsonArray(); for(Varnode input:op.getInputs()) inputs.add(varnode(input));
            obj.add("inputs",inputs); if(op.getOutput()!=null) obj.add("output",varnode(op.getOutput()));
            operations.add(obj);
        }
        for(PcodeBlockBasic block:high.getBasicBlocks()) {
            JsonObject obj=new JsonObject(); obj.addProperty("id",block.getIndex());
            if(block.getStart()!=null) obj.addProperty("start",block.getStart().toString());
            if(block.getStop()!=null) obj.addProperty("stop",block.getStop().toString());
            JsonArray outgoing=new JsonArray();
            for(int i=0;i<block.getOutSize();i++) outgoing.add(block.getOut(i).getIndex());
            obj.add("successors",outgoing); blocks.add(obj);
        }
        result.addProperty("representation","ghidra_high_pcode");
        result.add("operations",operations); result.add("blocks",blocks); return result;
    }
    private JsonArray rawPcode(Instruction ins) {
        JsonArray operations=new JsonArray();
        for(PcodeOp op:ins.getPcode()) {
            JsonObject obj=sequence(op); obj.addProperty("opcode",op.getMnemonic());
            JsonArray inputs=new JsonArray();
            for(Varnode input:op.getInputs()) inputs.add(varnode(input));
            obj.add("inputs",inputs); if(op.getOutput()!=null) obj.add("output",varnode(op.getOutput()));
            operations.add(obj);
        }
        return operations;
    }
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length == 0) throw new IllegalArgumentException("output.json [addresses...]");
        FunctionManager fm = currentProgram.getFunctionManager();
        ReferenceManager rm = currentProgram.getReferenceManager();
        DecompInterface dec = new DecompInterface();
        dec.openProgram(currentProgram);
        List<Function> selected = new ArrayList<>();
        if (args.length > 1) {
            for (int i=1;i<args.length;i++) {
                Function f=fm.getFunctionContaining(toAddr(args[i]));
                if (f != null && !selected.contains(f)) selected.add(f);
                if (f == null) println("No function contains " + args[i]);
            }
        } else {
            FunctionIterator it=fm.getFunctions(true);
            while(it.hasNext()) selected.add(it.next());
        }
        JsonArray functions=new JsonArray();
        for (Function f:selected) {
            monitor.checkCancelled();
            JsonObject item=new JsonObject(); item.addProperty("address",f.getEntryPoint().toString()); item.addProperty("name",f.getName()); item.addProperty("signature",f.getSignature().toString());
            JsonArray instructions=new JsonArray(), references=new JsonArray();
            InstructionIterator it=currentProgram.getListing().getInstructions(f.getBody(),true);
            while(it.hasNext()) {
                Instruction ins=it.next(); Address addr=ins.getAddress(); JsonObject entry=new JsonObject();
                entry.addProperty("address",addr.toString()); entry.addProperty("text",ins.toString());
                StringBuilder bytes=new StringBuilder(); for(byte b:ins.getBytes()) bytes.append(String.format("%02x",b & 255)); entry.addProperty("bytes",bytes.toString()); instructions.add(entry);
                entry.add("raw_pcode",rawPcode(ins));
                for(Reference ref:rm.getReferencesFrom(addr)) {
                    JsonObject r=new JsonObject(); Function target=fm.getFunctionContaining(ref.getToAddress());
                    r.addProperty("from",addr.toString()); r.addProperty("to",ref.getToAddress().toString()); r.addProperty("type",ref.getReferenceType().toString()); r.addProperty("is_call",ref.getReferenceType().isCall());
                    if(target!=null) {r.addProperty("target_function",target.getEntryPoint().toString()); r.addProperty("target_name",target.getName());}
                    references.add(r);
                }
            }
            item.add("instructions",instructions); item.add("references",references);
            DecompileResults result=dec.decompileFunction(f,60,monitor);
            if(result.getDecompiledFunction()!=null) item.addProperty("decompiled",result.getDecompiledFunction().getC());
            if(!result.decompileCompleted()) item.addProperty("decompile_error",result.getErrorMessage());
            if(result.getHighFunction()!=null) item.add("high_pcode",highPcode(result.getHighFunction()));
            functions.add(item);
        }
        JsonArray symbols=new JsonArray(); SymbolIterator si=currentProgram.getSymbolTable().getAllSymbols(true);
        while(si.hasNext()) { monitor.checkCancelled(); Symbol sym=si.next(); JsonObject entry=new JsonObject(); entry.addProperty("name",sym.getName(true)); entry.addProperty("address",sym.getAddress().toString()); entry.addProperty("type",sym.getSymbolType().toString()); entry.addProperty("source",sym.getSource().toString()); symbols.add(entry); }
        JsonObject program=new JsonObject(); program.addProperty("name",currentProgram.getName()); program.addProperty("language",currentProgram.getLanguageID().toString()); program.addProperty("image_base",currentProgram.getImageBase().toString()); program.addProperty("executable_sha256",currentProgram.getExecutableSHA256());
        JsonObject output=new JsonObject(); output.addProperty("version",Application.getApplicationVersion()); output.add("program",program); output.add("functions",functions); output.add("symbols",symbols);
        JsonArray limits=new JsonArray(); limits.add("Ghidra analysis, function boundaries and decompilation may be incorrect."); limits.add("Only selected functions are exported when addresses are supplied."); output.add("limitations",limits);
        try (Writer writer=new OutputStreamWriter(new FileOutputStream(args[0]),"UTF-8")) { new Gson().toJson(output,writer); }
        dec.dispose();
    }
}
