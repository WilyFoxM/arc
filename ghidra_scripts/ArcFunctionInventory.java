// Export Ghidra's existing functions without creating or changing any functions.
// @category ARC
import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.program.model.listing.*;
import com.google.gson.stream.JsonWriter;
import java.io.*;
import java.nio.file.*;

public class ArcFunctionInventory extends GhidraScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) throw new IllegalArgumentException("output.json");
        try (JsonWriter out = new JsonWriter(new OutputStreamWriter(Files.newOutputStream(Paths.get(args[0]), StandardOpenOption.CREATE_NEW), "UTF-8"))) {
            out.beginObject();
            out.name("version").value(Application.getApplicationVersion());
            out.name("program").beginObject();
            out.name("name").value(currentProgram.getName());
            out.name("language").value(currentProgram.getLanguageID().toString());
            out.name("image_base").value(currentProgram.getImageBase().toString());
            out.name("executable_sha256").value(currentProgram.getExecutableSHA256());
            out.endObject();
            out.name("functions").beginArray();
            FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
            while (it.hasNext()) {
                monitor.checkCancelled();
                Function f = it.next();
                out.beginObject();
                out.name("entry").value(f.getEntryPoint().toString());
                out.name("name").value(f.getName());
                out.name("symbol_source").value(f.getSymbol().getSource().toString());
                out.name("thunk").value(f.isThunk());
                Instruction entryInstruction = currentProgram.getListing().getInstructionAt(f.getEntryPoint());
                out.name("entry_instruction_present").value(entryInstruction != null);
                if (entryInstruction != null) out.name("entry_instruction_length").value(entryInstruction.getLength());
                out.name("body_min").value(f.getBody().getMinAddress().toString());
                out.name("body_max").value(f.getBody().getMaxAddress().toString());
                out.name("body_ranges").value(f.getBody().getNumAddressRanges());
                out.endObject();
            }
            out.endArray();
            out.name("notice").value("Ghidra-discovered functions are analysis observations, not proof of boundaries or method identity.");
            out.endObject();
        }
    }
}
