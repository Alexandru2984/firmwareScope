// FirmwareScope trusted Ghidra headless export script.
// This script is shipped with FirmwareScope, copied into an application-owned scripts directory,
// and runs inside the user's explicitly configured Ghidra installation. It exports structured data
// only; it does not execute analyzed code, patch programs, access network resources or launch shells.

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.CodeBlockIterator;
import ghidra.program.model.block.CodeBlockReference;
import ghidra.program.model.block.CodeBlockReferenceIterator;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public class FirmwareScopeExport extends GhidraScript {

    private static final int MAX_FUNCTIONS = 5000;
    private static final int MAX_INSTRUCTIONS_PER_FUNCTION = 5000;
    private static final int MAX_BLOCKS_PER_FUNCTION = 2000;
    private static final int MAX_REFS_PER_FUNCTION = 500;
    private static final int MAX_XREFS_PER_FUNCTION = 1000;
    private static final int MAX_CONSTANTS_PER_FUNCTION = 256;
    private static final int MAX_SYMBOLS = 20000;
    private static final int MAX_DATATYPES = 5000;
    private static final int MAX_SECTIONS = 512;
    private static final int MAX_DECOMPILED_CHARS = 256 * 1024;

    private String hex(Address address) {
        if (address == null) {
            return "0x0";
        }
        return "0x" + Long.toHexString(address.getOffset()).toUpperCase();
    }

    // Optional Program metadata accessors differ between Ghidra releases; reflection keeps the
    // trusted script compilable without pinning a specific release while still exporting when present.
    private String optionalProgramString(Program program, String methodName) {
        try {
            Method method = program.getClass().getMethod(methodName);
            Object value = method.invoke(program);
            if (value == null) {
                return "";
            }
            if (value instanceof Address) {
                return hex((Address) value);
            }
            return value.toString();
        } catch (Throwable ignored) {
            return "";
        }
    }

    // Ghidra 12 removed Program.getEntryPoint(); external entry points remain available through
    // the symbol table. Keep reflection fallbacks for Ghidra 10.4/11.x compatibility.
    private String programEntryPoint(Program program) {
        String direct = optionalProgramString(program, "getEntryPoint");
        if (direct != null && !direct.isEmpty()) {
            return direct;
        }
        try {
            SymbolIterator entrySymbols = program.getSymbolTable().getSymbols("entry");
            while (entrySymbols.hasNext()) {
                Symbol candidate = entrySymbols.next();
                if (candidate != null && "entry".equals(candidate.getName()) && !candidate.isExternal() && candidate.getAddress() != null) {
                    return hex(candidate.getAddress());
                }
            }
        } catch (Throwable ignored) {
            // Optional platform label only.
        }
        try {
            Method method = program.getSymbolTable().getClass().getMethod("getExternalEntryPointIterator");
            Object result = method.invoke(program.getSymbolTable());
            if (result instanceof Iterator<?>) {
                Iterator<?> iterator = (Iterator<?>) result;
                while (iterator.hasNext()) {
                    Object next = iterator.next();
                    if (!(next instanceof Address)) {
                        continue;
                    }
                    Address candidate = (Address) next;
                    Symbol primary = program.getSymbolTable().getPrimarySymbol(candidate);
                    String symbolName = primary != null ? primary.getName() : "";
                    String lower = symbolName.toLowerCase();
                    if (lower.equals("_start") || lower.equals("entry") || lower.equals("entrypoint") || lower.contains("entry_point")) {
                        return hex(candidate);
                    }
                }
            }
        } catch (Throwable ignored) {
            // Older/newer APIs may not expose external entry points.
        }
        return "";
    }

    private String jsonString(String value) {
        if (value == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder(value.length() + 16);
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20 || c == 0x7f) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                    break;
            }
        }
        sb.append('"');
        return sb.toString();
    }

    private List<String> capsWarning = new ArrayList<>();

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args == null || args.length < 1) {
            throw new IllegalArgumentException("FirmwareScopeExport requires an output JSON path argument");
        }
        File output = new File(args[0]);
        File parent = output.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw new IllegalArgumentException("Cannot create export directory: " + parent.getAbsolutePath());
        }
        Program program = currentProgram;
        if (program == null) {
            throw new IllegalStateException("No program is open in Ghidra");
        }

        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(false);
        decompiler.openProgram(program);

        StringBuilder functionsJson = new StringBuilder();
        int functionCount = 0;
        boolean firstFunction = true;
        FunctionIterator functions = program.getFunctionManager().getFunctions(true);
        BasicBlockModel blockModel = new BasicBlockModel(program);
        while (functions.hasNext() && functionCount < MAX_FUNCTIONS) {
            if (monitor.isCancelled()) {
                break;
            }
            Function fn = functions.next();
            if (fn == null || fn.isExternal()) {
                continue;
            }
            if (functionCount == MAX_FUNCTIONS - 1 && functions.hasNext()) {
                capsWarning.add("Function count reached " + MAX_FUNCTIONS + "; remaining functions were not exported.");
            }
            String functionJson = exportFunction(program, fn, decompiler, blockModel);
            if (!firstFunction) {
                functionsJson.append(",\n");
            }
            firstFunction = false;
            functionsJson.append(functionJson);
            functionCount++;
        }
        decompiler.dispose();

        StringBuilder symbolsJson = new StringBuilder();
        int symbolCount = 0;
        boolean firstSymbol = true;
        SymbolIterator symbols = program.getSymbolTable().getAllSymbols(true);
        while (symbols.hasNext() && symbolCount < MAX_SYMBOLS) {
            if (monitor.isCancelled()) {
                break;
            }
            Symbol sym = symbols.next();
            if (sym == null) {
                continue;
            }
            if (!firstSymbol) {
                symbolsJson.append(',');
            }
            firstSymbol = false;
            symbolsJson.append('{');
            symbolsJson.append("\"name\":").append(jsonString(sym.getName())).append(',');
            symbolsJson.append("\"address\":").append(jsonString(hex(sym.getAddress()))).append(',');
            symbolsJson.append("\"type\":").append(jsonString(sym.getSymbolType().toString())).append(',');
            symbolsJson.append("\"namespace\":").append(jsonString(sym.getParentNamespace() != null ? sym.getParentNamespace().getName() : ""));
            symbolsJson.append('}');
            symbolCount++;
        }
        if (symbols.hasNext()) {
            capsWarning.add("Symbol count reached " + MAX_SYMBOLS + "; remaining symbols were not exported.");
        }

        StringBuilder typesJson = new StringBuilder();
        int typeCount = 0;
        boolean firstType = true;
        try {
            Iterator<DataType> types = program.getDataTypeManager().getAllDataTypes();
            while (types.hasNext() && typeCount < MAX_DATATYPES) {
                if (monitor.isCancelled()) {
                    break;
                }
                DataType dt = types.next();
                if (dt == null) {
                    continue;
                }
                if (!firstType) {
                    typesJson.append(',');
                }
                firstType = false;
                typesJson.append('{');
                typesJson.append("\"name\":").append(jsonString(dt.getName())).append(',');
                typesJson.append("\"path\":").append(jsonString(dt.getPathName()));
                typesJson.append('}');
                typeCount++;
            }
        } catch (Exception e) {
            capsWarning.add("Data type enumeration failed: " + e.getMessage());
        }

        try (PrintWriter writer = new PrintWriter(new OutputStreamWriter(
                new FileOutputStream(output), StandardCharsets.UTF_8))) {
            writer.println("{");
            writer.println("  \"schema\": \"firmwarescope.ghidra.export.v1\",");
            writer.println("  \"generator\": \"FirmwareScopeExport.java\",");
            writer.print("  \"program\": {");
            writer.print("\"name\": " + jsonString(program.getName()) + ", ");
            writer.print("\"language\": " + jsonString(program.getLanguageID().getIdAsString()) + ", ");
            writer.print("\"compiler\": " + jsonString(program.getCompilerSpec().getCompilerSpecID().getIdAsString()) + ", ");
            writer.print("\"executableFormat\": " + jsonString(program.getExecutableFormat()) + ", ");
            writer.print("\"imageBase\": " + jsonString(hex(program.getImageBase())) + ", ");
            String sha256 = optionalProgramString(program, "getExecutableSHA256");
            String md5 = optionalProgramString(program, "getExecutableMD5");
            String entryPoint = programEntryPoint(program);
            writer.print("\"sha256\": " + jsonString(sha256) + ", ");
            writer.print("\"md5\": " + jsonString(md5) + ", ");
            writer.print("\"entryPoint\": " + jsonString(entryPoint));
            writer.println("},");
            writer.print("  \"sections\": [");
            int sectionCount = 0;
            try {
                MemoryBlock[] blocks = program.getMemory().getBlocks();
                for (int i = 0; i < blocks.length && sectionCount < MAX_SECTIONS; i++) {
                    MemoryBlock block = blocks[i];
                    if (block == null) {
                        continue;
                    }
                    if (sectionCount > 0) {
                        writer.print(',');
                    }
                    writer.print("{\"name\": " + jsonString(block.getName()));
                    writer.print(",\"start\": " + jsonString(hex(block.getStart())));
                    writer.print(",\"end\": " + jsonString(hex(block.getEnd())));
                    writer.print(",\"initialized\": " + block.isInitialized());
                    writer.print(",\"readable\": " + block.isRead());
                    writer.print(",\"writable\": " + block.isWrite());
                    writer.print(",\"executable\": " + block.isExecute() + "}");
                    sectionCount++;
                }
                if (blocks.length > MAX_SECTIONS) {
                    capsWarning.add("Memory block count reached " + MAX_SECTIONS + "; remaining sections were not exported.");
                }
            } catch (Throwable e) {
                capsWarning.add("Memory section enumeration failed: " + e.getMessage());
            }
            writer.println("],");
            writer.print("  \"functions\": [\n");
            writer.print(functionsJson);
            writer.println("\n  ],");
            writer.print("  \"symbols\": [");
            writer.print(symbolsJson);
            writer.println("],");
            writer.print("  \"dataTypes\": [");
            writer.print(typesJson);
            writer.println("],");
            writer.print("  \"warnings\": [");
            for (int i = 0; i < capsWarning.size(); i++) {
                if (i > 0) {
                    writer.print(", ");
                }
                writer.print(jsonString(capsWarning.get(i)));
            }
            writer.println("],");
            writer.println("  \"errors\": []");
            writer.println("}");
        }
    }

    private String exportFunction(Program program, Function fn, DecompInterface decompiler, BasicBlockModel blockModel) throws Exception {
        StringBuilder sb = new StringBuilder();
        sb.append("    {");
        sb.append("\"name\": ").append(jsonString(fn.getName())).append(", ");
        sb.append("\"entry\": ").append(jsonString(hex(fn.getEntryPoint()))).append(", ");
        sb.append("\"signature\": ").append(jsonString(safePrototype(fn))).append(", ");
        sb.append("\"callingConvention\": \"\", ");
        sb.append("\"external\": ").append(fn.isExternal()).append(", ");
        sb.append("\"thunk\": ").append(fn.isThunk()).append(", ");
        long bodySize = 0;
        try {
            bodySize = fn.getBody() != null ? fn.getBody().getNumAddresses() : 0;
        } catch (Exception ignored) {
            bodySize = 0;
        }
        sb.append("\"bodySize\": ").append(bodySize).append(", ");

        // Parameters
        sb.append("\"parameters\": [");
        try {
            Parameter[] params = fn.getParameters();
            for (int i = 0; i < params.length && i < 128; i++) {
                if (i > 0) {
                    sb.append(", ");
                }
                Parameter p = params[i];
                String typeName = "";
                try {
                    typeName = p.getDataType() != null ? p.getDataType().getName() : "";
                } catch (Exception ignoredType) {
                    typeName = "";
                }
                sb.append("{\"name\": ").append(jsonString(p.getName()));
                sb.append(", \"type\": ").append(jsonString(typeName)).append('}');
            }
        } catch (Exception e) {
            capsWarning.add("Failed to read parameters for " + fn.getName() + ": " + e.getMessage());
        }
        sb.append("], ");

        // Decompiled C
        String decompiled = "";
        try {
            DecompileResults results = decompiler.decompileFunction(fn, 60, monitor);
            if (results != null && results.decompileCompleted()) {
                DecompiledFunction df = results.getDecompiledFunction();
                if (df != null && df.getC() != null) {
                    decompiled = df.getC();
                }
            }
        } catch (Exception e) {
            capsWarning.add("Decompilation failed for " + fn.getName() + ": " + e.getMessage());
        }
        if (decompiled.length() > MAX_DECOMPILED_CHARS) {
            decompiled = decompiled.substring(0, MAX_DECOMPILED_CHARS);
            capsWarning.add("Decompiled text for " + fn.getName() + " was truncated at " + MAX_DECOMPILED_CHARS + " characters.");
        }
        sb.append("\"decompiled\": ").append(jsonString(decompiled)).append(", ");

        // Instructions and constants
        StringBuilder insns = new StringBuilder();
        Set<String> constants = new LinkedHashSet<>();
        int insnCount = 0;
        try {
            InstructionIterator it = program.getListing().getInstructions(fn.getBody(), true);
            while (it.hasNext() && insnCount < MAX_INSTRUCTIONS_PER_FUNCTION) {
                if (monitor.isCancelled()) {
                    break;
                }
                Instruction insn = it.next();
                if (insn == null) {
                    continue;
                }
                if (insnCount > 0) {
                    insns.append(',');
                }
                String mnemonic = insn.getMnemonicString();
                String fullText = insn.toString();
                String operands = fullText.startsWith(mnemonic) ? fullText.substring(mnemonic.length()).trim() : fullText;
                byte[] bytes = insn.getBytes();
                StringBuilder hexBytes = new StringBuilder();
                if (bytes != null) {
                    for (byte b : bytes) {
                        hexBytes.append(String.format("%02x", b & 0xff));
                    }
                }
                insns.append('{');
                insns.append("\"address\":").append(jsonString(hex(insn.getAddress()))).append(',');
                insns.append("\"mnemonic\":").append(jsonString(mnemonic)).append(',');
                insns.append("\"operands\":").append(jsonString(operands)).append(',');
                insns.append("\"bytes\":").append(jsonString(hexBytes.toString()));
                insns.append('}');
                insnCount++;
                for (int op = 0; op < insn.getNumOperands() && constants.size() < MAX_CONSTANTS_PER_FUNCTION; op++) {
                    Object[] objects = insn.getOpObjects(op);
                    if (objects == null) {
                        continue;
                    }
                    for (Object object : objects) {
                        if (object instanceof ghidra.program.model.scalar.Scalar) {
                            ghidra.program.model.scalar.Scalar scalar = (ghidra.program.model.scalar.Scalar) object;
                            constants.add("0x" + Long.toHexString(scalar.getUnsignedValue()).toUpperCase());
                        }
                    }
                }
            }
            if (it.hasNext()) {
                capsWarning.add("Instructions for " + fn.getName() + " were truncated at " + MAX_INSTRUCTIONS_PER_FUNCTION + ".");
            }
        } catch (Exception e) {
            capsWarning.add("Instruction listing failed for " + fn.getName() + ": " + e.getMessage());
        }
        sb.append("\"instructions\": [").append(insns).append("], ");

        // Basic blocks
        StringBuilder blocks = new StringBuilder();
        int blockCount = 0;
        try {
            CodeBlockIterator bit = blockModel.getCodeBlocksContaining(fn.getBody(), monitor);
            while (bit.hasNext() && blockCount < MAX_BLOCKS_PER_FUNCTION) {
                if (monitor.isCancelled()) {
                    break;
                }
                CodeBlock bb = bit.next();
                if (bb == null) {
                    continue;
                }
                if (blockCount > 0) {
                    blocks.append(',');
                }
                blocks.append('{');
                blocks.append("\"start\":").append(jsonString(hex(bb.getMinAddress()))).append(',');
                blocks.append("\"end\":").append(jsonString(hex(bb.getMaxAddress()))).append(',');
                blocks.append("\"successors\":[");
                CodeBlockReferenceIterator dests = bb.getDestinations(monitor);
                int succCount = 0;
                boolean firstSucc = true;
                while (dests != null && dests.hasNext() && succCount < 64) {
                    CodeBlockReference ref = dests.next();
                    if (ref == null || ref.getDestinationAddress() == null) {
                        continue;
                    }
                    if (!firstSucc) {
                        blocks.append(',');
                    }
                    firstSucc = false;
                    blocks.append(jsonString(hex(ref.getDestinationAddress())));
                    succCount++;
                }
                blocks.append("]}");
                blockCount++;
            }
            if (bit.hasNext()) {
                capsWarning.add("Basic blocks for " + fn.getName() + " were truncated at " + MAX_BLOCKS_PER_FUNCTION + ".");
            }
        } catch (Exception e) {
            capsWarning.add("Basic-block enumeration failed for " + fn.getName() + ": " + e.getMessage());
        }
        sb.append("\"basicBlocks\": [").append(blocks).append("], ");

        // Call relationships
        sb.append("\"callers\": ");
        appendFunctionRefs(sb, fn.getCallingFunctions(monitor));
        sb.append(", \"callees\": ");
        appendFunctionRefs(sb, fn.getCalledFunctions(monitor));
        sb.append(", ");

        // Cross references to the function entry
        sb.append("\"xrefs\": [");
        try {
            ReferenceIterator refs = program.getReferenceManager().getReferencesTo(fn.getEntryPoint());
            int xrefCount = 0;
            boolean firstRef = true;
            while (refs.hasNext() && xrefCount < MAX_XREFS_PER_FUNCTION) {
                Reference ref = refs.next();
                if (ref == null || ref.getFromAddress() == null) {
                    continue;
                }
                if (!firstRef) {
                    sb.append(',');
                }
                firstRef = false;
                sb.append("{\"from\":").append(jsonString(hex(ref.getFromAddress())));
                sb.append(",\"to\":").append(jsonString(hex(fn.getEntryPoint())));
                sb.append(",\"type\":").append(jsonString(ref.getReferenceType().toString())).append('}');
                xrefCount++;
            }
            if (refs.hasNext()) {
                capsWarning.add("Cross references for " + fn.getName() + " were truncated at " + MAX_XREFS_PER_FUNCTION + ".");
            }
        } catch (Exception e) {
            capsWarning.add("Cross-reference enumeration failed for " + fn.getName() + ": " + e.getMessage());
        }
        sb.append("], ");

        // Constants
        sb.append("\"constants\": [");
        int ci = 0;
        for (String c : constants) {
            if (ci++ > 0) {
                sb.append(',');
            }
            sb.append(jsonString(c));
        }
        sb.append("], ");

        // Labels at the entry point (API return shape changed between Ghidra releases; reflect).
        sb.append("\"labels\": [");
        int li = 0;
        try {
            for (String label : symbolNamesAt(program.getSymbolTable(), fn.getEntryPoint(), 64)) {
                if (label == null || label.isEmpty()) {
                    continue;
                }
                if (li++ > 0) {
                    sb.append(',');
                }
                sb.append(jsonString(label));
                if (li >= 64) {
                    break;
                }
            }
        } catch (Exception e) {
            capsWarning.add("Label enumeration failed for " + fn.getName() + ": " + e.getMessage());
        }
        sb.append("]}");
        return sb.toString();
    }

    private List<String> symbolNamesAt(SymbolTable table, Address address, int max) {
        List<String> out = new ArrayList<>();
        try {
            Method method = table.getClass().getMethod("getSymbolsAsIterator", Address.class);
            Object result = method.invoke(table, address);
            appendSymbols(result, out, max);
            return out;
        } catch (Throwable ignoredAsIterator) {
            // Fall back to the array/iterator getSymbols(Address) signature.
        }
        try {
            Method method = table.getClass().getMethod("getSymbols", Address.class);
            Object result = method.invoke(table, address);
            appendSymbols(result, out, max);
        } catch (Throwable ignoredGetSymbols) {
            capsWarning.add("symbolNamesAt reflection fallback failed for " + hex(address));
        }
        return out;
    }

    private void appendSymbols(Object source, List<String> out, int max) {
        if (source == null) {
            return;
        }
        if (source instanceof Object[]) {
            for (Object item : (Object[]) source) {
                if (out.size() >= max) {
                    break;
                }
                if (item instanceof Symbol) {
                    out.add(((Symbol) item).getName());
                }
            }
            return;
        }
        if (source instanceof Iterator<?>) {
            Iterator<?> iterator = (Iterator<?>) source;
            while (iterator.hasNext() && out.size() < max) {
                Object item = iterator.next();
                if (item instanceof Symbol) {
                    out.add(((Symbol) item).getName());
                }
            }
        }
    }

    private String safePrototype(Function fn) {
        try {
            return fn.getPrototypeString(false, false);
        } catch (Exception e) {
            return fn.getName();
        }
    }

    private void appendFunctionRefs(StringBuilder sb, Set<Function> refs) {
        sb.append('[');
        int count = 0;
        if (refs != null) {
            for (Function ref : refs) {
                if (ref == null || count >= MAX_REFS_PER_FUNCTION) {
                    continue;
                }
                if (count > 0) {
                    sb.append(',');
                }
                sb.append("{\"address\":").append(jsonString(hex(ref.getEntryPoint())));
                sb.append(",\"name\":").append(jsonString(ref.getName())).append('}');
                count++;
            }
            if (refs.size() > MAX_REFS_PER_FUNCTION) {
                capsWarning.add("Call references for " + (count > 0 ? "a function" : "an unknown function") + " were truncated at " + MAX_REFS_PER_FUNCTION + ".");
            }
        }
        sb.append(']');
    }
}
