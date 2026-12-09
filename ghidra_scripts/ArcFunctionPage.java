// Export a bounded page of existing Ghidra functions, instructions, and xrefs.
// @category ARC
import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import com.google.gson.stream.JsonWriter;
import java.io.*;
import java.nio.file.*;

public class ArcFunctionPage extends GhidraScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 4) throw new IllegalArgumentException("output.json offset limit max_instructions");
        int offset = Integer.parseInt(args[1]), limit = Integer.parseInt(args[2]), maxIns = Integer.parseInt(args[3]);
        if (offset < 0 || limit < 1 || limit > 100 || maxIns < 1 || maxIns > 10000)
            throw new IllegalArgumentException("invalid page bounds");
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        int skipped = 0;
        while (skipped < offset && it.hasNext()) { monitor.checkCancelled(); it.next(); skipped++; }
        try (JsonWriter out = new JsonWriter(new OutputStreamWriter(Files.newOutputStream(Paths.get(args[0]), StandardOpenOption.CREATE_NEW), "UTF-8"))) {
            out.beginObject(); out.name("schema").value("arc.ghidra-function-page.v1");
            out.name("version").value(Application.getApplicationVersion());
            out.name("program").beginObject();
            out.name("name").value(currentProgram.getName());
            out.name("language").value(currentProgram.getLanguageID().toString());
            out.name("image_base").value(currentProgram.getImageBase().toString());
            out.name("executable_sha256").value(currentProgram.getExecutableSHA256()); out.endObject();
            out.name("offset").value(offset); out.name("limit").value(limit);
            out.name("max_instructions").value(maxIns); out.name("functions").beginArray();
            int emitted = 0;
            while (emitted < limit && it.hasNext()) {
                monitor.checkCancelled(); Function f=it.next(); emitted++;
                out.beginObject(); out.name("address").value(f.getEntryPoint().toString());
                out.name("name").value(f.getName()); out.name("symbol_source").value(f.getSymbol().getSource().toString());
                out.name("thunk").value(f.isThunk()); out.name("body_ranges").value(f.getBody().getNumAddressRanges());
                out.name("instructions").beginArray();
                InstructionIterator instructions=currentProgram.getListing().getInstructions(f.getBody(),true); int count=0;
                while (count<maxIns && instructions.hasNext()) {
                    monitor.checkCancelled(); Instruction ins=instructions.next(); count++;
                    out.beginObject(); out.name("address").value(ins.getAddress().toString()); out.name("text").value(ins.toString());
                    StringBuilder bytes=new StringBuilder(); for (byte b:ins.getBytes()) bytes.append(String.format("%02x",b&255));
                    out.name("bytes").value(bytes.toString()); out.name("references").beginArray();
                    int referenceCount=0; boolean referencesTruncated=false;
                    for (Reference ref:currentProgram.getReferenceManager().getReferencesFrom(ins.getAddress())) {
                        if (referenceCount >= 100) { referencesTruncated=true; break; }
                        referenceCount++;
                        out.beginObject(); out.name("to").value(ref.getToAddress().toString());
                        out.name("type").value(ref.getReferenceType().toString()); out.name("is_call").value(ref.getReferenceType().isCall()); out.endObject();
                    }
                    out.endArray(); out.name("references_truncated").value(referencesTruncated); out.endObject();
                }
                out.endArray(); out.name("instructions_truncated").value(instructions.hasNext()); out.endObject();
            }
            out.endArray(); out.name("emitted").value(emitted);
            if (it.hasNext()) out.name("next_offset").value(offset+emitted); else out.name("next_offset").nullValue();
            out.name("notice").value("Only existing Ghidra functions are exported. Their boundaries and identity are not verified."); out.endObject();
        }
    }
}
