package omb;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.*;

/**
 * Built-in Model Context Protocol (MCP 2024-11-05) JSON-RPC 2.0 Stdio Server for AI-Assisted Reverse Engineering.
 * Launch via: `OhMyBinary.exe --mcp <binary_path>` or `java -cp ... omb.Studio --mcp <binary_path>`.
 *
 * SECURITY: Exposes 100% STATIC analysis & sandboxed emulation tools only (ZERO host execution of target binaries!).
 */
final class McpServer {
    private static final String SERVER_NAME = "ohmybinary-mcp";
    private static final String SERVER_VERSION = "3.0.0";
    private static final String PROTOCOL_VERSION = "2024-11-05";

    private final Analysis data;

    McpServer(Analysis data) {
        this.data = data;
    }

    static void runStdio(Path binaryPath) throws IOException {
        Image img;
        try {
            img = Image.open(binaryPath);
        } catch (IOException ex) {
            img = Image.openRaw(binaryPath, 0L, 64, Image.Isa.X86, -1L);
        }
        Analysis analysis = new Analysis(img);
        var server = new McpServer(analysis);
        server.serve(System.in, System.out);
    }

    void serve(InputStream inStream, OutputStream outStream) throws IOException {
        var reader = new BufferedReader(new InputStreamReader(inStream, StandardCharsets.UTF_8));
        var writer = new BufferedWriter(new OutputStreamWriter(outStream, StandardCharsets.UTF_8));
        String line;
        while ((line = reader.readLine()) != null) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) continue;
            String response = handleRequest(trimmed);
            if (response != null) {
                writer.write(response);
                writer.write('\n');
                writer.flush();
            }
        }
    }

    /** Process one JSON-RPC 2.0 request line and return the JSON response (or null for notifications). */
    String handleRequest(String jsonLine) {
        Map<String, Object> req;
        try {
            req = parseObject(jsonLine);
        } catch (Exception ex) {
            return errorResp("null", -32700, "Parse error: " + ex.getMessage());
        }
        Object idObj = req.get("id");
        String idJson = encodeValue(idObj);
        String method = str(req.get("method"));
        if (method == null) return idObj == null ? null : errorResp(idJson, -32600, "Missing method");
        if (idObj == null && method.startsWith("notifications/")) return null;

        try {
            return switch (method) {
                case "initialize" -> okResp(idJson,
                    "{\"protocolVersion\":" + q(PROTOCOL_VERSION)
                    + ",\"capabilities\":{\"tools\":{\"listChanged\":false}}"
                    + ",\"serverInfo\":{\"name\":" + q(SERVER_NAME) + ",\"version\":" + q(SERVER_VERSION) + "}}");
                case "ping" -> okResp(idJson, "{}");
                case "tools/list" -> okResp(idJson, "{\"tools\":" + toolsSchemaJson() + "}");
                case "tools/call" -> {
                    Map<String, Object> params = asMap(req.get("params"));
                    String tool = str(params.get("name"));
                    Map<String, Object> args = asMap(params.get("arguments"));
                    String resultText = callTool(tool, args);
                    yield okResp(idJson, "{\"content\":[{\"type\":\"text\",\"text\":" + q(resultText) + "}],\"isError\":false}");
                }
                default -> errorResp(idJson, -32601, "Method not found: " + method);
            };
        } catch (Exception ex) {
            if ("tools/call".equals(method)) {
                return okResp(idJson, "{\"content\":[{\"type\":\"text\",\"text\":" + q("Error: " + ex.getMessage()) + "}],\"isError\":true}");
            }
            return errorResp(idJson, -32603, ex.getMessage() != null ? ex.getMessage() : ex.toString());
        }
    }

    private String callTool(String name, Map<String, Object> args) {
        if (name == null) throw new IllegalArgumentException("Missing tool name");
        return switch (name) {
            case "get_binary_info" -> {
                var img = data.image;
                var sb = new StringBuilder();
                sb.append("File: %s\nFormat: %s%d (%s)\nSHA-256: %s\nImageBase: 0x%X\nEntryPoint RVA: 0x%X\n"
                    .formatted(img.name(), img.format(), img.bits(), img.isa(), img.hash(), img.base(), img.entry()));
                sb.append("Functions: %d | Imports: %d | Exports: %d | Strings: %d | Xrefs: %,d%s | RTTI VTables: %d | FLIRT: %d\n\nSections:\n"
                    .formatted(img.ranges().stream().filter(Image.Range::isFunction).count(),
                        data.symbols.pe.imports.size(), data.symbols.pe.exports.size(),
                        data.catalog.strings.size(), data.xrefCount(),
                        data.isDiskBackedXrefs() ? " (exhaustive .ombx)" : "",
                        data.vtables.size(), data.flirtHits.size()));
                for (var s : img.sections()) {
                    sb.append("  %-10s RVA=0x%08X VSize=0x%X Raw=0x%X Perms=%s Entropy=%.2f\n"
                        .formatted(s.name(), s.rva(), s.virtualSize(), s.rawSize(), s.perms(), s.entropy(img.data())));
                }
                yield sb.toString();
            }
            case "list_functions" -> {
                String flt = str(args.get("filter")) == null ? "" : str(args.get("filter")).toLowerCase(Locale.ROOT);
                int limit = intArg(args, "limit", 100);
                var sb = new StringBuilder();
                int n = 0;
                for (var r : data.ordered) {
                    if (!r.isFunction()) continue;
                    String fn = data.symbols.name(r.start());
                    if (!flt.isEmpty() && !fn.toLowerCase(Locale.ROOT).contains(flt)) continue;
                    sb.append("0x%08X  %6d B  %-32s  [%s]\n".formatted(r.start(), r.size(), fn, r.origin()));
                    if (++n >= limit) break;
                }
                yield sb.isEmpty() ? "(no matching functions)" : sb.toString();
            }
            case "disassemble" -> {
                long rva = parseAddr(str(args.get("rva")));
                int limit = intArg(args, "limit", 120);
                var r = data.image.at(rva);
                if (r == null) throw new IllegalArgumentException("RVA outside code ranges: 0x" + Long.toHexString(rva));
                var sb = new StringBuilder();
                int n = 0;
                for (var l : data.listing(r).rows()) {
                    if (l.rva() < rva) continue;
                    sb.append("%08X  %-24s  %-8s %s\n".formatted(l.rva(), l.bytes(), l.op(), data.symbols.operand(l)));
                    if (++n >= limit) break;
                }
                yield sb.toString();
            }
            case "decompile" -> {
                long rva = parseAddr(str(args.get("rva")));
                int startLine = Math.max(1, intArg(args, "start_line", 1));
                int maxLines = Math.clamp(intArg(args, "max_lines", 400), 10, 4000);
                boolean showUnwind = Boolean.TRUE.equals(args.get("show_unwind"))
                    || "true".equalsIgnoreCase(str(args.get("show_unwind")));
                var r = data.image.at(rva);
                if (r == null) throw new IllegalArgumentException("RVA outside code ranges: 0x" + Long.toHexString(rva));
                var flow = data.flow(r);
                FunctionC.Result res;
                if (data.image.isa() == Image.Isa.ARM64) {
                    res = Arm64Decompiler.emitNamed(data.image, data.listing(r), data.symbols,
                        data.book.localsFor(r.start()), data.book.localTypesFor(r.start()));
                } else {
                    res = SsaDecompiler.emit(data.image, flow, data.symbols,
                        data.book.localsFor(r.start()), data.book.localTypesFor(r.start()),
                        data.book.formats, data.book.comments, data.types,
                        data.book.signatures.get(r.start()), data.book.callSignatures);
                }
                List<String> lines = new ArrayList<>();
                if (data.image.format() == Image.Format.PE && data.image.bits() == 64) {
                    var eh = CppEhParser.parseForFunction(data.image, data.symbols, data.vtables, r.start());
                    if (eh != null) lines.addAll(CppEhParser.formatBannerAndDetails(eh, showUnwind));
                }
                for (var row : res.rows()) lines.add(row.text());
                var sb = new StringBuilder();
                int endIdx = Math.min(lines.size(), startLine - 1 + maxLines);
                for (int i = startLine - 1; i < endIdx; i++) sb.append(lines.get(i)).append('\n');
                if (endIdx < lines.size()) {
                    sb.append("// ... truncated: showing lines %d..%d of %d (pass start_line=%d to continue)\n"
                        .formatted(startLine, endIdx, lines.size(), endIdx + 1));
                }
                yield sb.toString();
            }
            case "deobfuscate_symbolic" -> {
                long rva = parseAddr(str(args.get("rva")));
                int steps = intArg(args, "max_steps", 64_000);
                yield SymbolicDevirt.analyze(data.image, data.symbols, rva, steps).summaryText();
            }
            case "xrefs" -> {
                long rva = parseAddr(str(args.get("rva")));
                var in = data.incomingOrDataRefs(rva);
                var out = data.outgoingRefs(rva);
                var sb = new StringBuilder();
                sb.append("Incoming (%d):\n".formatted(in.size()));
                for (var ref : in) sb.append("  <- 0x%08X  %-5s  %s\n".formatted(ref.from(), ref.kind(), data.describe(ref.from())));
                sb.append("Outgoing (%d):\n".formatted(out.size()));
                for (var ref : out) sb.append("  -> 0x%08X  %-5s  %s\n".formatted(ref.to(), ref.kind(), data.describe(ref.to())));
                yield sb.toString();
            }
            case "search_aob" -> {
                String pat = str(args.get("pattern"));
                int limit = intArg(args, "limit", 50);
                var hits = SearchPane.searchAob(data, pat);
                var sb = new StringBuilder("Hits: " + hits.size() + "\n");
                for (int i = 0; i < Math.min(limit, hits.size()); i++) {
                    var h = hits.get(i);
                    sb.append("  0x%08X  %-24s  %s\n".formatted(h.rva(), h.where(), h.detail()));
                }
                yield sb.toString();
            }
            case "list_strings" -> {
                String flt = str(args.get("filter")) == null ? "" : str(args.get("filter")).toLowerCase(Locale.ROOT);
                int limit = intArg(args, "limit", 80);
                var sb = new StringBuilder();
                int n = 0;
                for (var s : data.catalog.strings) {
                    if (!flt.isEmpty() && !s.value().toLowerCase(Locale.ROOT).contains(flt)) continue;
                    sb.append("0x%08X  [%s]  uses=%d  \"%s\"\n".formatted(s.address(), s.kind(), s.uses().size(), s.value()));
                    if (++n >= limit) break;
                }
                yield sb.isEmpty() ? "(no matching strings)" : sb.toString();
            }
            case "triage" -> {
                var list = Triage.scan(data);
                var sb = new StringBuilder("Triage findings: " + list.size() + "\n");
                for (var f : list) {
                    sb.append("  0x%08X  [%-11s]  %-32s  %s\n".formatted(f.rva(), f.category(), f.name(), f.detail()));
                }
                yield sb.toString();
            }
            case "flirt_scan" -> {
                var sb = new StringBuilder("FLIRT matches: " + data.flirtHits.size() + "\n");
                for (var h : data.flirtHits) sb.append("  0x%08X  %-28s  [%s]\n".formatted(h.rva(), h.name(), h.category()));
                yield sb.toString();
            }
            case "emulate_static" -> {
                long rva = parseAddr(str(args.get("rva")));
                int maxSteps = intArg(args, "max_steps", 10_000);
                var emu = new Emulator(data.image);
                applyEmuArg(emu, "rcx", str(args.get("rcx")));
                applyEmuArg(emu, "rdx", str(args.get("rdx")));
                var res = emu.run(rva, maxSteps);
                String probes = emu.envProbeWarnings().isEmpty() ? ""
                    : "\n[ENV_PROBE_WARNINGS] " + String.join(", ", emu.envProbeWarnings());
                yield "Static Emulation (sandboxed, zero host execution): %s in %d steps (%s)\nRAX=0x%X (%d)  RCX=0x%X  RDX=0x%X%s"
                    .formatted(res.returned() ? "RETURNED" : "HALTED", res.steps(), res.reason(),
                        res.rax(), res.rax(), res.regs().get("rcx"), res.regs().get("rdx"), probes);
            }
            case "rename_symbol" -> {
                long rva = parseAddr(str(args.get("rva")));
                String newName = str(args.get("name"));
                data.symbols.rename(rva, newName);
                yield "Renamed 0x%08X -> %s".formatted(rva, newName);
            }
            case "add_comment" -> {
                long rva = parseAddr(str(args.get("rva")));
                String text = str(args.get("text"));
                data.book.comment(rva, text);
                yield "Commented 0x%08X: %s".formatted(rva, text);
            }
            case "import_header" -> {
                String cHeader = str(args.get("header_source"));
                if (cHeader == null || cHeader.isBlank()) throw new IllegalArgumentException("Missing header_source");
                var res = data.types.importHeader(cHeader);
                int prop = TypePropagator.propagateWholeProgram(data);
                yield "Imported C header: structs=%d, enums=%d, typedefs=%d, defines=%d, names=%s (propagated=%d)"
                    .formatted(res.structs(), res.enums(), res.typedefs(), res.defines(), res.names(), prop);
            }
            case "set_signature" -> {
                long rva = parseAddr(str(args.get("rva")));
                String sig = str(args.get("signature"));
                if (sig == null || sig.isBlank()) data.book.signatures.remove(rva);
                else data.book.signatures.put(rva, sig.strip());
                int prop = TypePropagator.propagateWholeProgram(data);
                yield "Set signature at 0x%08X -> %s (whole-program propagated=%d)".formatted(rva, sig, prop);
            }
            case "devirtualize_vm" -> {
                long rva = parseAddr(str(args.get("rva")));
                int steps = intArg(args, "max_steps", 64_000);
                yield VmDevirt.devirtualize(data.image, data.symbols, rva, steps).summaryText();
            }
            case "load_til" -> {
                String preset = str(args.get("preset"));
                var res = data.types.loadTil(preset == null || preset.isBlank() ? "all" : preset);
                yield "Loaded TIL [%s]: structs/unions=%d, enums=%d, names=%s".formatted(
                    preset == null ? "all" : preset, res.structs(), res.enums(), res.names());
            }
            case "set_call_signature" -> {
                long rva = parseAddr(str(args.get("rva")));
                String proto = str(args.get("prototype"));
                if (proto == null || proto.isBlank()) data.book.callSignatures.remove(rva);
                else data.book.callSignatures.put(rva, proto.strip());
                yield "Set call-site prototype at 0x%08X -> %s".formatted(rva, proto);
            }
            case "get_binary_fingerprint" -> {
                // Blazytko Agentic Pipeline Stage 1: low-cost broad binary fingerprint in one call
                var img = data.image;
                var peAnom = img.peHeaderAnomalies();
                var metrics = Triage.analyzeMetrics(data);
                var sb = new StringBuilder();
                sb.append("=== OhMyBinary 2.0 Broad Binary Fingerprint ===\n");
                sb.append("File: %s | %s%d (%s) | SHA-256: %s | Entry=0x%X\n".formatted(
                    img.name(), img.format(), img.bits(), img.isa(), img.hash(), img.entry()));
                sb.append("PE Anomalies: lowAlignRWX=%s rawSecs=%d sizeOfHdrs=0x%X llvmbc=%s\n".formatted(
                    peAnom.lowSectionAlignRwx(), peAnom.rawSectionCount(), peAnom.sizeOfHeaders(), peAnom.hasLlvmBitcode()));
                sb.append("Counts: funcs=%d imports=%d exports=%d strings=%d xrefs=%d rtti=%d flirt=%d cppEh=%d\n".formatted(
                    img.ranges().stream().filter(Image.Range::isFunction).count(),
                    data.symbols.pe.imports.size(), data.symbols.pe.exports.size(),
                    data.catalog.strings.size(), data.count, data.vtables.size(), data.flirtHits.size(),
                    data.cppEh != null ? data.cppEh.size() : 0));
                if (data.goRust != null && (data.goRust.isGo() || data.goRust.isRust())) {
                    sb.append("Runtime: isGo=%s(funcs=%d,types=%d,garble=%s) | isRust=%s(vtables=%d)\n".formatted(
                        data.goRust.isGo(), data.goRust.goFuncs().size(), data.goRust.goTypes().size(),
                        data.goRust.garbleSuspected(), data.goRust.isRust(), data.goRust.rustVTables().size()));
                }
                sb.append("Blazytko 5x: CFF=%d | HighCC=%d | LargeBB=%d | Overlap=%d | Uncommon3Gram=%d | TopAPI=%d | ApiHashPairs=%d\n".formatted(
                    metrics.flattened().size(), metrics.topComplex().size(), metrics.topLargeBb().size(),
                    metrics.overlapping().size(), metrics.uncommonCode().size(), metrics.topApiCallers().size(),
                    metrics.apiHashSuspects().size()));
                yield sb.toString();
            }
            case "analyze_obfuscation_metrics" -> {
                boolean excludeOverlap = Boolean.TRUE.equals(args.get("exclude_overlap"))
                    || "true".equalsIgnoreCase(str(args.get("exclude_overlap")));
                var mr = Triage.analyzeMetrics(data);
                var sb = new StringBuilder("=== Blazytko 5x Obfuscation & API Fan-In Metrics ===\n");
                sb.append("Flattened (score >= 0.90): %d\n".formatted(mr.flattened().size()));
                for (var m : mr.flattened()) sb.append("  0x%08X %-28s flat=%.2f bb=%d cc=%d\n".formatted(m.rva(), m.name(), m.flatteningScore(), m.blocks(), m.cc()));
                sb.append("Top Cyclomatic Complexity:\n");
                for (var m : mr.topComplex()) {
                    if (excludeOverlap && m.hasOverlap()) continue;
                    sb.append("  0x%08X %-28s cc=%d bb=%d avg=%.1f%s\n".formatted(m.rva(), m.name(), m.cc(), m.blocks(), m.avgInsnPerBb(), m.hasOverlap() ? " [OVERLAP]" : ""));
                }
                sb.append("Top Large Basic Blocks:\n");
                for (var m : mr.topLargeBb()) {
                    if (excludeOverlap && m.hasOverlap()) continue;
                    sb.append("  0x%08X %-28s avg=%.1f bb=%d insns=%d exit=%s%s\n".formatted(m.rva(), m.name(), m.avgInsnPerBb(), m.blocks(), m.insns(), m.exitMnemonic(), m.hasOverlap() ? " [OVERLAP]" : ""));
                }
                sb.append("3-Gram Uncommon Code (>= 65%):\n");
                for (var m : mr.uncommonCode()) sb.append("  0x%08X %-28s uncommon=%.0f%% insns=%d exit=%s\n".formatted(m.rva(), m.name(), m.uncommon3Gram() * 100.0, m.insns(), m.exitMnemonic()));
                sb.append("Top Unique-Caller API Candidates:\n");
                for (var m : mr.topApiCallers()) sb.append("  0x%08X %-28s callers=%d insns=%d\n".formatted(m.rva(), m.name(), m.uniqueCallers(), m.insns()));
                if (!mr.apiHashSuspects().isEmpty()) {
                    sb.append("API Hashing Resolver Pair Suspects:\n");
                    for (var s : mr.apiHashSuspects()) sb.append("  ").append(s).append('\n');
                }
                yield sb.toString();
            }
            case "analyze_cpp_eh" -> {
                String rvaStr = str(args.get("rva"));
                if (rvaStr != null && !rvaStr.isBlank()) {
                    long rva = parseAddr(rvaStr);
                    var info = CppEhParser.parseForFunction(data.image, data.symbols, data.vtables, rva);
                    yield info == null ? "No MSVC C++ EH (FH3/FH4) metadata at 0x%08X".formatted(rva)
                        : String.join("\n", CppEhParser.formatBannerAndDetails(info, true));
                }
                var allEh = data.cppEh != null ? data.cppEh : CppEhParser.scanAll(data.image, data.symbols, data.vtables);
                var sb = new StringBuilder("MSVC C++ EH functions: " + allEh.size() + "\n");
                int shown = 0;
                for (var eh : allEh.values()) {
                    sb.append("  0x%08X %-28s FH%d states=%d tries=%d baseVTables=%d\n".formatted(
                        eh.funcRva(), data.symbols.name(eh.funcRva()), eh.version(), eh.maxState(), eh.tryBlocks().size(), eh.baseVtableRvas().size()));
                    if (++shown >= 60) break;
                }
                yield sb.toString();
            }
            case "analyze_go_rust_metadata" -> {
                var rep = data.goRust != null ? data.goRust : GoRustMetadata.scan(data.image, data.symbols, data.vtables);
                yield GoRustMetadata.formatReport(rep);
            }
            case "explore_partial_cfg" -> {
                long rva = parseAddr(str(args.get("rva")));
                int maxBlocks = intArg(args, "max_blocks", 128);
                var pr = VmDevirt.explorePartialCfgWithReprove(data.image, rva, maxBlocks);
                var sb = new StringBuilder();
                sb.append("Partial CFG + Reprove Explorer @ 0x%08X\n".formatted(rva));
                sb.append("Blocks=%d | Edges=%d | BackEdges=%d | ReproveRounds=%d | PhiHeaders=%d\n".formatted(
                    pr.blocksExplored(), pr.edgesFound(), pr.backEdges(), pr.reproveRounds(), pr.phiHeadersCreated()));
                for (var br : pr.slicedBranches()) sb.append("  [slicePc] ").append(br).append('\n');
                for (var e : pr.cfgEdges().entrySet()) {
                    sb.append("  0x%08X -> %s\n".formatted(e.getKey(), e.getValue().stream().map(x -> "0x%08X".formatted(x)).toList()));
                }
                yield sb.toString();
            }
            case "get_call_sites" -> {
                // Blazytko automated string decryption enabler: enumerate all callers and recovered SSA call arguments!
                long targetRva = parseAddr(str(args.get("rva")));
                int limit = Math.clamp(intArg(args, "limit", 50), 1, 200);
                var refs = data.incomingRefs(targetRva);
                Set<Long> uniqueCallers = new LinkedHashSet<>();
                for (var ref : refs) {
                    if ("call".equals(ref.kind())) {
                        var src = data.image.at(ref.from());
                        if (src != null) uniqueCallers.add(src.start());
                    }
                }
                var sb = new StringBuilder("Call sites to %s (0x%08X) across %d unique callers:\n".formatted(
                    data.symbols.name(targetRva), targetRva, uniqueCallers.size()));
                int hits = 0;
                for (long callerRva : uniqueCallers) {
                    if (hits >= limit) break;
                    var r = data.image.at(callerRva);
                    if (r == null || r.size() > 65536) continue;
                    var ssa = FunctionSsa.build(data.image, data.flow(r), data.symbols, data.book.localsFor(callerRva));
                    for (var inst : ssa.all) {
                        if (inst.dead || (inst.kind != FunctionSsa.Kind.CALL && inst.kind != FunctionSsa.Kind.TAIL_CALL)) continue;
                        if (inst.imm != targetRva) continue;
                        List<String> argDesc = new ArrayList<>();
                        for (int a : inst.args) {
                            var n = ssa.all.get(a);
                            if (n.kind == FunctionSsa.Kind.CONST) argDesc.add("0x" + Long.toHexString(n.imm));
                            else if (n.kind == FunctionSsa.Kind.GLOBAL_ADDR) {
                                String hint = data.image.stringPreview(n.imm, 48);
                                argDesc.add("&g_%08X%s".formatted(n.imm, hint != null ? "(" + hint + ")" : ""));
                            } else if (n.kind == FunctionSsa.Kind.STACK_ADDR) argDesc.add("&" + n.text);
                            else argDesc.add("v" + a);
                        }
                        sb.append("  @0x%08X in %-24s : %s(%s)\n".formatted(
                            inst.rva, data.symbols.name(callerRva), data.symbols.name(targetRva), String.join(", ", argDesc)));
                        if (++hits >= limit) break;
                    }
                }
                yield sb.toString();
            }
            case "lookup_api_signature" -> {
                String api = str(args.get("api"));
                String sig = Types.lookupApiSignature(api);
                yield sig != null ? sig : "Unknown API prototype: " + api + " (known: " + Types.knownApiSignatureNames().size() + " APIs)";
            }
            case "simplify_mba_egraph" -> {
                String expr = str(args.get("expr"));
                if (expr == null || expr.isBlank()) throw new IllegalArgumentException("Missing expr parameter");
                int bits = Math.clamp(intArg(args, "bits", 64), 8, 64);
                yield EGraphMba.simplifyExpression(expr, bits);
            }
            case "diff_binaries" -> {
                String otherPath = str(args.get("other_path"));
                if (otherPath == null || otherPath.isBlank()) throw new IllegalArgumentException("Missing other_path parameter");
                int maxRows = Math.clamp(intArg(args, "limit", 60), 1, 500);
                try {
                    Analysis other = new Analysis(Image.open(Path.of(otherPath.strip())));
                    yield BinaryDiff.compare(data, other).formatSummary(maxRows);
                } catch (IOException ex) {
                    throw new IllegalArgumentException("Failed to open other_path: " + ex.getMessage());
                }
            }
            case "demangle_symbol" -> {
                String sym = str(args.get("symbol"));
                if (sym == null || sym.isBlank()) throw new IllegalArgumentException("Missing symbol parameter");
                yield Demangler.demangle(sym.strip());
            }
            case "generate_flirt_pack" -> {
                String inP = str(args.get("input_path"));
                String outP = str(args.get("output_path"));
                if (inP == null || inP.isBlank() || outP == null || outP.isBlank()) {
                    throw new IllegalArgumentException("Missing input_path or output_path");
                }
                try {
                    var res = LibPackGenerator.generateFlirtFromPath(Path.of(inP.strip()), Path.of(outP.strip()));
                    yield "Generated .ombflirt: %d sigs (%d objs, %d skipped, %d dedup/collisions) -> %s"
                        .formatted(res.signaturesGenerated(), res.objectsParsed(), res.skippedShort(), res.duplicatesDropped(), res.outputFile());
                } catch (IOException ex) {
                    throw new IllegalArgumentException("FLIRT generation failed: " + ex.getMessage());
                }
            }
            case "generate_til_pack" -> {
                String inP = str(args.get("input_path"));
                String outP = str(args.get("output_path"));
                if (inP == null || inP.isBlank() || outP == null || outP.isBlank()) {
                    throw new IllegalArgumentException("Missing input_path or output_path");
                }
                try {
                    Path src = Path.of(inP.strip()), dst = Path.of(outP.strip());
                    var res = src.toString().toLowerCase(Locale.ROOT).endsWith(".pdb")
                        ? LibPackGenerator.generateTilFromPdb(src, dst)
                        : LibPackGenerator.generateTilFromHeaders(src, dst);
                    yield "Generated .ombtil: %d structs, %d enums, %d typedefs, %d APIs -> %s"
                        .formatted(res.structs(), res.enums(), res.typedefs(), res.apiPrototypes(), res.outputFile());
                } catch (IOException ex) {
                    throw new IllegalArgumentException("TIL generation failed: " + ex.getMessage());
                }
            }
            default -> throw new IllegalArgumentException("Unknown tool: " + name);
        };
    }

    private void applyEmuArg(Emulator emu, String reg, String val) {
        if (val == null || val.isBlank()) return;
        String t = val.trim();
        if (t.startsWith("\"") && t.endsWith("\"") && t.length() >= 2) {
            emu.setReg(reg, emu.allocString(t.substring(1, t.length() - 1).replace("\\r", "\r").replace("\\n", "\n")));
        } else {
            Long n = DisplayFormat.parseNumber(t);
            if (n != null) emu.setReg(reg, n);
            else emu.setReg(reg, emu.allocString(t));
        }
    }

    private long parseAddr(String raw) {
        if (raw == null || raw.isBlank()) throw new IllegalArgumentException("Missing rva parameter");
        String s = raw.trim();
        long symRva = data.symbols.resolveByName(s);
        if (symRva >= 0) return symRva;
        s = s.replaceFirst("^0[xX]", "");
        long v = Long.parseUnsignedLong(s, 16);
        if (data.image.at(v) == null && data.image.sectionAt(v) == null && v >= data.image.base()) return v - data.image.base();
        return v;
    }

    private static int intArg(Map<String, Object> args, String key, int def) {
        Object v = args.get(key);
        if (v instanceof Number n) return n.intValue();
        if (v instanceof String s && !s.isBlank()) return Integer.parseInt(s.trim());
        return def;
    }

    private static String toolsSchemaJson() {
        return "["
            + toolDef("get_binary_info", "Get PE/ELF metadata, sections, entropy, imports, exports, and stats.", "{}")
            + "," + toolDef("list_functions", "List discovered/unwind functions with optional name filter.",
                "{\"filter\":{\"type\":\"string\"},\"limit\":{\"type\":\"integer\"}}")
            + "," + toolDef("disassemble", "Disassemble instructions at a function name or hex RVA/VA.",
                "{\"rva\":{\"type\":\"string\"},\"limit\":{\"type\":\"integer\"}}", "rva")
            + "," + toolDef("decompile", "Decompile function to SSA-C99 (x64) or ARM64 C with line slicing and optional C++ EH unwind metadata.",
                "{\"rva\":{\"type\":\"string\"},\"start_line\":{\"type\":\"integer\"},\"max_lines\":{\"type\":\"integer\"},\"show_unwind\":{\"type\":\"boolean\"}}", "rva")
            + "," + toolDef("deobfuscate_symbolic", "Run 100% static Guided Symbolic Deobfuscator (MBA/XMM/PUSH+RET/flag stubs).",
                "{\"rva\":{\"type\":\"string\"},\"max_steps\":{\"type\":\"integer\"}}", "rva")
            + "," + toolDef("xrefs", "Get incoming and outgoing code/data cross-references for an RVA or symbol.",
                "{\"rva\":{\"type\":\"string\"}}", "rva")
            + "," + toolDef("search_aob", "Search wildcard AOB byte pattern across the binary (e.g. '80 39 ?? 75').",
                "{\"pattern\":{\"type\":\"string\"},\"limit\":{\"type\":\"integer\"}}", "pattern")
            + "," + toolDef("list_strings", "List extracted ASCII/UTF-16LE strings with optional substring filter.",
                "{\"filter\":{\"type\":\"string\"},\"limit\":{\"type\":\"integer\"}}")
            + "," + toolDef("triage", "Scan for FindCrypt crypto/hash constants, protectors, VM patterns, and anti-analysis.", "{}")
            + "," + toolDef("flirt_scan", "List matched CRT/runtime FLIRT signatures.", "{}")
            + "," + toolDef("emulate_static", "Run 100% static sandboxed x86-64 emulation (zero host execution).",
                "{\"rva\":{\"type\":\"string\"},\"rcx\":{\"type\":\"string\"},\"rdx\":{\"type\":\"string\"},\"max_steps\":{\"type\":\"integer\"}}", "rva")
            + "," + toolDef("rename_symbol", "Rename a function symbol at the given RVA.",
                "{\"rva\":{\"type\":\"string\"},\"name\":{\"type\":\"string\"}}", "rva", "name")
            + "," + toolDef("add_comment", "Add or clear an annotation comment at the given RVA.",
                "{\"rva\":{\"type\":\"string\"},\"text\":{\"type\":\"string\"}}", "rva", "text")
            + "," + toolDef("import_header", "Parse C/C++ header declarations (structs, enums, typedefs, #defines) into Local Types.",
                "{\"header_source\":{\"type\":\"string\"}}", "header_source")
            + "," + toolDef("set_signature", "Set a C function signature at RVA and run whole-program type propagation.",
                "{\"rva\":{\"type\":\"string\"},\"signature\":{\"type\":\"string\"}}", "rva", "signature")
            + "," + toolDef("devirtualize_vm", "Run 100% static Stack/Threaded VM Devirtualizer (Virtual IR + De-NOR + Clang -O2 C99).",
                "{\"rva\":{\"type\":\"string\"},\"max_steps\":{\"type\":\"integer\"}}", "rva")
            + "," + toolDef("load_til", "Load built-in Windows/NT/PE/Network/Crypto Type Library preset (win32_core, ntdll_internals, pe_loader, network_crypto, all).",
                "{\"preset\":{\"type\":\"string\"}}")
            + "," + toolDef("set_call_signature", "Force a C function-pointer prototype on a specific call / indirect-call site RVA.",
                "{\"rva\":{\"type\":\"string\"},\"prototype\":{\"type\":\"string\"}}", "rva", "prototype")
            + "," + toolDef("get_binary_fingerprint", "One-shot broad binary fingerprint (PE spoof anomalies, Blazytko 5x counts, Go/Rust/C++ EH summary).", "{}")
            + "," + toolDef("analyze_obfuscation_metrics", "Run Blazytko 5x obfuscation & API fan-in suite (CFF FlatteningScore, CC, Large BB, Overlap cross-filter, 3-gram Uncommon, API Hashing pairs).",
                "{\"exclude_overlap\":{\"type\":\"boolean\"}}")
            + "," + toolDef("analyze_cpp_eh", "Parse MSVC x64 C++ EH (FH3/FH4) __wind/__unwind metadata, try/catch blocks, and mined destructor/base-VTable info.",
                "{\"rva\":{\"type\":\"string\"}}")
            + "," + toolDef("analyze_go_rust_metadata", "Recover stripped Go pclntab functions/abi.Type (with Garble fallback) and Rust Trait Object VTables.", "{}")
            + "," + toolDef("explore_partial_cfg", "Run Tickling VMP Partial CFG + Reprove Loop-PHI explorer with by-value next-PC slicing.",
                "{\"rva\":{\"type\":\"string\"},\"max_blocks\":{\"type\":\"integer\"}}", "rva")
            + "," + toolDef("get_call_sites", "Enumerate all call sites to a target RVA with SSA-recovered constant/global/string arguments (enables automated string decryption).",
                "{\"rva\":{\"type\":\"string\"},\"limit\":{\"type\":\"integer\"}}", "rva")
            + "," + toolDef("lookup_api_signature", "Lookup built-in Win32/ntdll API C prototype for GetProcAddress/API-hashing indirect call casting.",
                "{\"api\":{\"type\":\"string\"}}", "api")
            + "," + toolDef("simplify_mba_egraph", "Simplify linear, nonlinear, polynomial, cast, or cmov MBA expression via pure-Java E-graph Equality Saturation + msynth oracle.",
                "{\"expr\":{\"type\":\"string\"},\"bits\":{\"type\":\"integer\"}}", "expr")
            + "," + toolDef("diff_binaries", "Whole-binary BinDiff/Diaphora-style function patch diff comparing the loaded binary against another PE/ELF/Mach-O file.",
                "{\"other_path\":{\"type\":\"string\"},\"limit\":{\"type\":\"integer\"}}", "other_path")
            + "," + toolDef("demangle_symbol", "Demangle MSVC C++ (?), Itanium C++ (_Z), or RFC-2603 Rust v0 (_R) symbols.",
                "{\"symbol\":{\"type\":\"string\"}}", "symbol")
            + "," + toolDef("generate_flirt_pack", "Generate relocation-masked .ombflirt signature pack from COFF .lib/.obj or ELF .a/.o archives or directories.",
                "{\"input_path\":{\"type\":\"string\"},\"output_path\":{\"type\":\"string\"}}", "input_path", "output_path")
            + "," + toolDef("generate_til_pack", "Compile C/C++ .h/.hpp header directory or Windows .pdb TPI stream into a reusable .ombtil Type Library.",
                "{\"input_path\":{\"type\":\"string\"},\"output_path\":{\"type\":\"string\"}}", "input_path", "output_path")
            + "]";
    }

    private static String toolDef(String name, String desc, String propsJson, String... required) {
        var req = new StringBuilder("[");
        for (int i = 0; i < required.length; i++) {
            if (i > 0) req.append(',');
            req.append(q(required[i]));
        }
        req.append(']');
        return "{\"name\":" + q(name) + ",\"description\":" + q(desc)
            + ",\"inputSchema\":{\"type\":\"object\",\"properties\":" + propsJson + ",\"required\":" + req + "}}";
    }

    private static String okResp(String idJson, String resultJson) {
        return "{\"jsonrpc\":\"2.0\",\"id\":" + idJson + ",\"result\":" + resultJson + "}";
    }

    private static String errorResp(String idJson, int code, String msg) {
        return "{\"jsonrpc\":\"2.0\",\"id\":" + idJson + ",\"error\":{\"code\":" + code + ",\"message\":" + q(msg) + "}}";
    }

    private static String str(Object o) { return o instanceof String s ? s : null; }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object o) {
        return o instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
    }

    private static String q(String s) {
        if (s == null) return "null";
        var sb = new StringBuilder(s.length() + 8);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) sb.append("\\u%04x".formatted((int) c));
                    else sb.append(c);
                }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    private static String encodeValue(Object v) {
        if (v == null) return "null";
        if (v instanceof String s) return q(s);
        if (v instanceof Number || v instanceof Boolean) return v.toString();
        return q(v.toString());
    }

    // Minimal self-contained RFC 8259 JSON parser (zero external JSON jar dependency!)
    private static Map<String, Object> parseObject(String json) {
        var p = new JsonParser(json);
        Object val = p.readValue();
        if (!(val instanceof Map<?, ?>)) throw new IllegalArgumentException("Expected JSON object");
        return asMap(val);
    }

    private static final class JsonParser {
        private final String s;
        private int i;
        JsonParser(String s) { this.s = s; }

        void ws() { while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++; }

        Object readValue() {
            ws();
            if (i >= s.length()) throw new IllegalArgumentException("Unexpected EOF");
            char c = s.charAt(i);
            return switch (c) {
                case '{' -> readObj();
                case '[' -> readArr();
                case '"' -> readStr();
                case 't' -> { expect("true"); yield Boolean.TRUE; }
                case 'f' -> { expect("false"); yield Boolean.FALSE; }
                case 'n' -> { expect("null"); yield null; }
                default -> readNum();
            };
        }

        Map<String, Object> readObj() {
            i++; ws();
            Map<String, Object> m = new LinkedHashMap<>();
            if (i < s.length() && s.charAt(i) == '}') { i++; return m; }
            while (i < s.length()) {
                ws();
                String k = readStr();
                ws();
                if (i >= s.length() || s.charAt(i) != ':') throw new IllegalArgumentException("Expected ':'");
                i++;
                m.put(k, readValue());
                ws();
                if (i < s.length() && s.charAt(i) == ',') { i++; continue; }
                if (i < s.length() && s.charAt(i) == '}') { i++; return m; }
                throw new IllegalArgumentException("Expected ',' or '}'");
            }
            throw new IllegalArgumentException("Unterminated object");
        }

        List<Object> readArr() {
            i++; ws();
            List<Object> list = new ArrayList<>();
            if (i < s.length() && s.charAt(i) == ']') { i++; return list; }
            while (i < s.length()) {
                list.add(readValue());
                ws();
                if (i < s.length() && s.charAt(i) == ',') { i++; continue; }
                if (i < s.length() && s.charAt(i) == ']') { i++; return list; }
                throw new IllegalArgumentException("Expected ',' or ']'");
            }
            throw new IllegalArgumentException("Unterminated array");
        }

        String readStr() {
            if (s.charAt(i) != '"') throw new IllegalArgumentException("Expected '\"'");
            i++;
            var sb = new StringBuilder();
            while (i < s.length()) {
                char c = s.charAt(i++);
                if (c == '"') return sb.toString();
                if (c == '\\') {
                    if (i >= s.length()) throw new IllegalArgumentException("Bad escape");
                    char e = s.charAt(i++);
                    switch (e) {
                        case '"', '\\', '/' -> sb.append(e);
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                            i += 4;
                        }
                        default -> sb.append(e);
                    }
                } else sb.append(c);
            }
            throw new IllegalArgumentException("Unterminated string");
        }

        Number readNum() {
            int start = i;
            if (i < s.length() && s.charAt(i) == '-') i++;
            while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
            boolean fp = false;
            if (i < s.length() && s.charAt(i) == '.') { fp = true; i++; while (i < s.length() && Character.isDigit(s.charAt(i))) i++; }
            if (i < s.length() && (s.charAt(i) == 'e' || s.charAt(i) == 'E')) {
                fp = true; i++;
                if (i < s.length() && (s.charAt(i) == '+' || s.charAt(i) == '-')) i++;
                while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
            }
            String num = s.substring(start, i);
            return fp ? Double.parseDouble(num) : Long.parseLong(num);
        }

        void expect(String lit) {
            if (!s.startsWith(lit, i)) throw new IllegalArgumentException("Expected " + lit);
            i += lit.length();
        }
    }
}
