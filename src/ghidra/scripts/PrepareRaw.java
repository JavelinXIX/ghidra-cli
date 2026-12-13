// Validate flat input and record the entry before HeadlessAnalyzer commits it.
// @category Bridge
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;

public class PrepareRaw extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        Address base = currentProgram.getMinAddress();
        long length = Long.parseLong(args[1]);
        if (!"Raw Binary".equals(currentProgram.getExecutableFormat()) ||
                base.getOffset() != Long.parseUnsignedLong(args[0], 16) ||
                currentProgram.getMemory().getNumAddresses() != length ||
                !currentProgram.getLanguageID().getIdAsString().equals(args[2])) {
            throw new IllegalArgumentException("BinaryLoader profile mismatch");
        }
        if (args.length == 4) {
            long offset = Long.parseLong(args[3]);
            if (offset < 0 || offset >= length) throw new IllegalArgumentException("Entry outside file");
            currentProgram.getSymbolTable().addExternalEntryPoint(base.addNoWrap(offset));
        }
        println("GHIDRA_CLI_RAW_VERIFIED");
    }
}
