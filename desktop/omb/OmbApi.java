package omb;

import java.io.IOException;
import java.nio.file.Path;
import java.util.*;

/**
 * Public Programmatic Reverse-Engineering SDK for OhMyBinary Plugins & Headless Automation.
 * Provides clean access to PE/ELF images, functions, XREFs, SSA-C99 / ARM64 decompilation,
 * 100% static Guided Symbolic Deobfuscation, AOB scanning, inline assembly patching, and types.
 */
public final class OmbApi {
    private final Analysis data;

    private OmbApi(Analysis data) {
        this.data = data;
    }

    public static OmbApi open(Path binaryFile) throws IOException {
        return new OmbApi(new Analysis(Image.open(binaryFile)));
    }

    public static OmbApi openRaw(Path binaryFile, long base, int bits, boolean arm64, long entryOffset) throws IOException {
        return new OmbApi(new Analysis(Image.openRaw(binaryFile, base, bits, arm64 ? Image.Isa.ARM64 : Image.Isa.X86, entryOffset)));
    }

    static OmbApi wrap(Analysis data) {
        return new OmbApi(data);
    }

    public String fileName() { return data.image.name(); }
    public String sha256() { return data.image.hash(); }
    public long imageBase() { return data.image.base(); }
    public long entryRva() { return data.image.entry(); }
    public int bits() { return data.image.bits(); }
    public String architecture() { return data.image.isa().name(); }

    public List<Long> functions() {
        return data.ordered.stream()
            .filter(r -> r.isFunction() || r.origin() == Image.Origin.EXAMPLE)
            .map(Image.Range::start).toList();
    }

    public String nameOf(long rva) { return data.symbols.name(rva); }

    public void rename(long rva, String newName) { data.symbols.rename(rva, newName); }

    public void comment(long rva, String text) { data.book.comment(rva, text); }

    public void defineStruct(String cStruct) {
        var sd = data.types.define(cStruct);
        data.book.customStructs.put(sd.name(), sd.source());
    }

    public String decompile(long rva) {
        var r = data.image.at(rva);
        if (r == null) throw new IllegalArgumentException("RVA outside code: 0x" + Long.toHexString(rva));
        var res = data.image.isa() == Image.Isa.ARM64
            ? Arm64Decompiler.emitNamed(data.image, data.listing(r), data.symbols,
                data.book.localsFor(r.start()), data.book.localTypesFor(r.start()))
            : SsaDecompiler.emit(data.image, data.flow(r), data.symbols,
                data.book.localsFor(r.start()), data.book.localTypesFor(r.start()),
                data.book.formats, data.book.comments, data.types, data.book.signatures.get(r.start()));
        var sb = new StringBuilder();
        for (var row : res.rows()) sb.append(row.text()).append('\n');
        return sb.toString();
    }

    public String deobfuscateStatic(long rva, int maxSteps) {
        return SymbolicDevirt.analyze(data.image, data.symbols, rva, maxSteps).summaryText();
    }

    public String devirtualizeVm(long rva, int maxSteps) {
        return VmDevirt.devirtualize(data.image, data.symbols, rva, maxSteps).summaryText();
    }

    public int loadTil(String preset) {
        return data.types.loadTil(preset).structs();
    }

    public void setCallSignature(long callSiteRva, String cPrototype) {
        if (cPrototype == null || cPrototype.isBlank()) data.book.callSignatures.remove(callSiteRva);
        else data.book.callSignatures.put(callSiteRva, cPrototype.strip());
    }

    public List<Long> xrefsTo(long rva) {
        return data.incoming.getOrDefault(rva, data.dataIncoming.getOrDefault(rva, List.of()))
            .stream().map(Analysis.Ref::from).toList();
    }

    public List<Long> searchAob(String idaPattern) {
        return SearchPane.searchAob(data, idaPattern).stream().map(SearchPane.Hit::rva).toList();
    }

    public byte[] assemblePatch(String intelAsm, long atRva, int padTo) throws IOException {
        return InlineAssembler.assemble(intelAsm, atRva, padTo).paddedBytes();
    }

    public String demangle(String mangledSymbol) {
        return Demangler.demangle(mangledSymbol);
    }

    public String binaryDiff(Path otherBinary) throws IOException {
        Analysis other = new Analysis(Image.open(otherBinary));
        return BinaryDiff.compare(data, other).formatSummary(100);
    }

    public int loadFlirtPack(Path sigFile) throws IOException {
        var matcher = new FlirtMatcher();
        int loaded = matcher.loadFromFile(sigFile);
        var hits = matcher.scan(data.image);
        for (var h : hits) data.symbols.identifySoft(h.rva(), h.name(), "FLIRT: " + h.category());
        data.flirtHits = hits;
        return loaded;
    }

    public String runJavaScript(String javaSnippet, int timeoutSeconds) {
        var res = ScriptRunner.runJava(data, javaSnippet, timeoutSeconds);
        return res.ok() ? res.output() : ("ERROR: " + res.error() + "\n" + res.output());
    }
}
