package omb;

import com.github.icedland.iced.x86.Instruction;
import com.github.icedland.iced.x86.OpKind;
import com.github.icedland.iced.x86.Register;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;

/**
 * Multi-stage BinDiff / Diaphora-style whole-binary patch diffing engine.
 * Matches functions across two analyzed binaries using:
 *  1. Exact non-generic symbol name matching
 *  2. Exact normalized instruction-stream SHA-256 matching
 *  3. Structural + Call-Graph + Mnemonic 3-Gram Jaccard bipartite matching
 *  4. Unmatched classification (REMOVED / ADDED)
 */
final class BinaryDiff {
    static final int MAX_FUNCTIONS = 25_000;
    static final int MAX_FUNC_SIZE = 65_536;
    private static final double MIN_STAGE3_SIMILARITY = 0.55;
    private static final double STAGE3_MATCHED_THRESHOLD = 0.995;
    private static final double SIZE_RATIO_MIN = 0.40;
    private static final int MAX_SIZE_WINDOW = 48;
    private static final int MAX_CALLEE_BUCKET = 256;
    private static final int MAX_TRIGRAM_BUCKET = 128;
    private static final int MAX_CANDIDATES_PER_FUNC = 96;

    record FuncMatch(long rvaA, String nameA, long rvaB, String nameB,
                     double similarity, String method, String status,
                     int insnsA, int insnsB, int blocksA, int blocksB) {}

    record DiffReport(String fileA, String fileB, int totalA, int totalB,
                      int matched, int modified, int added, int removed,
                      long elapsedMs, List<FuncMatch> matches) {
        String formatSummary(int maxRows) {
            int limit = maxRows <= 0 ? matches.size() : Math.min(maxRows, matches.size());
            double matchPct = totalA > 0 ? (100.0 * matched / totalA) : (totalB == 0 ? 100.0 : 0.0);
            var sb = new StringBuilder();
            sb.append("Binary Patch Diff Report\n");
            sb.append("  A (Base)   : %s (%d functions)\n".formatted(fileA, totalA));
            sb.append("  B (Target) : %s (%d functions)\n".formatted(fileB, totalB));
            sb.append("  Summary    : MATCHED=%d (%.1f%%) | MODIFIED=%d | ADDED=%d | REMOVED=%d | Time=%d ms\n"
                .formatted(matched, matchPct, modified, added, removed, elapsedMs));
            sb.append("--------------------------------------------------------------------------------------------------------------\n");
            sb.append("%-9s %-6s %-16s %-10s %-24s %-10s %-24s %-11s %-9s\n"
                .formatted("STATUS", "SIM", "METHOD", "RVA_A", "NAME_A", "RVA_B", "NAME_B", "INSNS", "BLOCKS"));
            sb.append("--------------------------------------------------------------------------------------------------------------\n");
            for (int i = 0; i < limit; i++) {
                var m = matches.get(i);
                String rvaAStr = m.rvaA() >= 0 ? "%08X".formatted(m.rvaA()) : "-";
                String rvaBStr = m.rvaB() >= 0 ? "%08X".formatted(m.rvaB()) : "-";
                String simStr = m.status().equals("ADDED") || m.status().equals("REMOVED")
                    ? "  -   " : "%5.1f%%".formatted(m.similarity() * 100.0);
                String insStr = m.rvaA() < 0 ? ("+ " + m.insnsB())
                    : (m.rvaB() < 0 ? ("- " + m.insnsA()) : (m.insnsA() + "->" + m.insnsB()));
                String blkStr = m.rvaA() < 0 ? ("+ " + m.blocksB())
                    : (m.rvaB() < 0 ? ("- " + m.blocksA()) : (m.blocksA() + "->" + m.blocksB()));
                sb.append("%-9s %-6s %-16s %-10s %-24s %-10s %-24s %-11s %-9s\n".formatted(
                    m.status(), simStr, m.method(), rvaAStr, truncate(m.nameA(), 24),
                    rvaBStr, truncate(m.nameB(), 24), insStr, blkStr));
            }
            if (matches.size() > limit) {
                sb.append("... (%d additional rows omitted; showing %d of %d)\n"
                    .formatted(matches.size() - limit, limit, matches.size()));
            }
            return sb.toString();
        }
    }

    private record FuncFeature(long rva, String name, boolean namedSymbol, String normHash,
                               int insns, int blocks, int edges, int cc, int callCount,
                               Set<String> calleeNames, Set<String> trigrams) {}

    private record ScoredPair(int idxA, int idxB, double similarity, String method, long rvaDelta) {}

    private BinaryDiff() {}

    static DiffReport compare(Path fileA, Path fileB) throws IOException {
        Objects.requireNonNull(fileA, "fileA");
        Objects.requireNonNull(fileB, "fileB");
        var analysisA = new Analysis(Image.open(fileA));
        var analysisB = new Analysis(Image.open(fileB));
        return compare(analysisA, analysisB);
    }

    static DiffReport compare(Analysis a, Analysis b) {
        Objects.requireNonNull(a, "analysisA");
        Objects.requireNonNull(b, "analysisB");
        long t0 = System.nanoTime();

        List<FuncFeature> featsA = extractFeatures(a);
        List<FuncFeature> featsB = extractFeatures(b);

        int nA = featsA.size();
        int nB = featsB.size();
        boolean[] usedA = new boolean[nA];
        boolean[] usedB = new boolean[nB];
        List<FuncMatch> results = new ArrayList<>(Math.max(nA, nB));

        // Stage 1: Exact non-generic symbol name match
        matchByExactSymbol(featsA, featsB, usedA, usedB, results);

        // Stage 2: Exact normalized SHA-256 hash match
        matchByNormHash(featsA, featsB, usedA, usedB, results);

        // Stage 3: Structural + Call-Graph + 3-Gram Jaccard matching
        matchByStructureAndGrams(featsA, featsB, usedA, usedB, results);

        // Stage 4: Classify remaining unmatched functions as REMOVED / ADDED
        for (int i = 0; i < nA; i++) {
            if (!usedA[i]) {
                var fa = featsA.get(i);
                results.add(new FuncMatch(fa.rva(), fa.name(), -1L, "", 0.0, "Unmatched", "REMOVED",
                    fa.insns(), 0, fa.blocks(), 0));
            }
        }
        for (int j = 0; j < nB; j++) {
            if (!usedB[j]) {
                var fb = featsB.get(j);
                results.add(new FuncMatch(-1L, "", fb.rva(), fb.name(), 0.0, "Unmatched", "ADDED",
                    0, fb.insns(), 0, fb.blocks()));
            }
        }

        // Sort: MODIFIED (lowest similarity first), then ADDED, REMOVED, MATCHED
        results.sort((x, y) -> {
            int rx = statusRank(x.status());
            int ry = statusRank(y.status());
            if (rx != ry) return Integer.compare(rx, ry);
            if ("MODIFIED".equals(x.status())) {
                int c = Double.compare(x.similarity(), y.similarity());
                if (c != 0) return c;
            }
            long ax = x.rvaA() >= 0 ? x.rvaA() : x.rvaB();
            long ay = y.rvaA() >= 0 ? y.rvaA() : y.rvaB();
            return Long.compareUnsigned(ax, ay);
        });

        int matched = 0, modified = 0, added = 0, removed = 0;
        for (var m : results) {
            switch (m.status()) {
                case "MATCHED" -> matched++;
                case "MODIFIED" -> modified++;
                case "ADDED" -> added++;
                case "REMOVED" -> removed++;
                default -> {}
            }
        }

        long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
        return new DiffReport(a.image.name(), b.image.name(), nA, nB,
            matched, modified, added, removed, elapsedMs, List.copyOf(results));
    }

    private static List<FuncFeature> extractFeatures(Analysis data) {
        List<Image.Range> selected = new ArrayList<>();
        for (var r : data.ordered) {
            if ((r.isFunction() || r.origin() == Image.Origin.EXAMPLE) && r.size() > 0 && r.size() <= MAX_FUNC_SIZE) {
                selected.add(r);
                if (selected.size() >= MAX_FUNCTIONS) break;
            }
        }
        selected.sort(Comparator.comparingLong(Image.Range::start));
        return selected.parallelStream()
            .map(r -> extractOne(data, r))
            .toList();
    }

    private static FuncFeature extractOne(Analysis data, Image.Range range) {
        Image img = data.image;
        Symbols syms = data.symbols;
        String name = syms.name(range.start());
        boolean named = isNonGenericSymbol(name);

        Listing listing = Listing.decode(img, range);
        List<Listing.Line> rows = listing.rows();
        Flow flow = Flow.build(listing, img);

        int insns = rows.size();
        int blocks = flow.blocks().size();
        int edges = flow.edgeCount();
        int cc = flow.cyclomaticComplexity();

        var normBuf = new StringBuilder(insns * 20);
        Set<String> callees = new HashSet<>();
        int callCount = 0;

        for (var line : rows) {
            String calleeSym = null;
            if (line.call() || (line.branch() && line.target() != -1 && !range.contains(line.target()))) {
                if (line.call()) callCount++;
                String imp = syms.imported(line);
                if (imp != null && !imp.isBlank()) {
                    calleeSym = Demangler.demangle(imp);
                    callees.add(calleeSym);
                } else if (line.target() != -1) {
                    var dst = img.at(line.target());
                    if (dst != null) {
                        String sym = syms.name(dst.start());
                        if (isNonGenericSymbol(sym)) {
                            calleeSym = sym;
                            callees.add(sym);
                        }
                    }
                }
            }
            appendNormalizedLine(normBuf, line, range, calleeSym);
            normBuf.append('\n');
        }

        String normHash = sha256Hex(normBuf.toString());

        Set<String> trigrams = buildTrigrams(rows);
        return new FuncFeature(range.start(), name, named, normHash, insns, blocks, edges, cc,
            callCount, callees.isEmpty() ? Set.of() : Set.copyOf(callees),
            trigrams.isEmpty() ? Set.of() : Set.copyOf(trigrams));
    }

    private static void appendNormalizedLine(StringBuilder sb, Listing.Line line, Image.Range range, String calleeSym) {
        sb.append(line.op());
        Instruction ins = line.insn();
        if (ins != null) {
            int opCount = ins.getOpCount();
            for (int k = 0; k < opCount; k++) {
                sb.append(',');
                int kind = ins.getOpKind(k);
                switch (kind) {
                    case OpKind.REGISTER -> sb.append('R');
                    case OpKind.NEAR_BRANCH16, OpKind.NEAR_BRANCH32, OpKind.NEAR_BRANCH64,
                         OpKind.FAR_BRANCH16, OpKind.FAR_BRANCH32 -> {
                        if (line.target() != -1 && range.contains(line.target())) {
                            sb.append("LBR");
                        } else if (calleeSym != null) {
                            sb.append("EXT:").append(calleeSym);
                        } else {
                            sb.append("EXT");
                        }
                    }
                    case OpKind.IMMEDIATE8, OpKind.IMMEDIATE16, OpKind.IMMEDIATE32, OpKind.IMMEDIATE64,
                         OpKind.IMMEDIATE8TO16, OpKind.IMMEDIATE8TO32, OpKind.IMMEDIATE8TO64, OpKind.IMMEDIATE32TO64,
                         OpKind.IMMEDIATE8_2ND -> sb.append("IMM");
                    case OpKind.MEMORY -> {
                        if (ins.isIPRelativeMemoryOperand()) {
                            sb.append(calleeSym != null ? "RIP:" + calleeSym : "RIP_MEM");
                        } else {
                            int base = ins.getMemoryBase();
                            boolean stack = base == Register.RSP || base == Register.RBP
                                || base == Register.ESP || base == Register.EBP;
                            sb.append(stack ? "STK_MEM" : "MEM");
                        }
                    }
                    case OpKind.MEMORY_SEG_SI, OpKind.MEMORY_SEG_ESI, OpKind.MEMORY_SEG_RSI,
                         OpKind.MEMORY_SEG_DI, OpKind.MEMORY_SEG_EDI, OpKind.MEMORY_SEG_RDI,
                         OpKind.MEMORY_ESDI, OpKind.MEMORY_ESEDI, OpKind.MEMORY_ESRDI -> sb.append("STR_MEM");
                    default -> sb.append("OP").append(kind);
                }
            }
            return;
        }

        // ARM64 or fallback path where iced-x86 Instruction is null
        if (line.target() != -1) {
            sb.append(',');
            if (range.contains(line.target())) sb.append("LBR");
            else if (calleeSym != null) sb.append("EXT:").append(calleeSym);
            else sb.append("EXT");
            return;
        }
        String args = line.args();
        if (args.isEmpty()) return;
        if (line.relative() != -1) {
            sb.append(calleeSym != null ? ",PC:" + calleeSym : ",PC_REL");
            return;
        }
        int depth = 0;
        int start = 0;
        for (int i = 0; i <= args.length(); i++) {
            char c = i < args.length() ? args.charAt(i) : ',';
            if (c == '[') depth++;
            else if (c == ']' && depth > 0) depth--;
            else if (c == ',' && depth == 0) {
                String tok = args.substring(start, i).trim();
                start = i + 1;
                if (tok.isEmpty()) continue;
                sb.append(',');
                if (tok.startsWith("[") || tok.contains("[")) sb.append("MEM");
                else if (tok.startsWith("#") || tok.startsWith("0x") || tok.startsWith("-0x")
                        || Character.isDigit(tok.charAt(0)) || (tok.charAt(0) == '-' && tok.length() > 1 && Character.isDigit(tok.charAt(1)))) {
                    sb.append("IMM");
                } else {
                    sb.append('R');
                }
            }
        }
    }

    private static Set<String> buildTrigrams(List<Listing.Line> rows) {
        int n = rows.size();
        if (n == 0) return Set.of();
        Set<String> grams = new HashSet<>(Math.min(n, 256));
        if (n == 1) {
            grams.add(rows.get(0).op());
        } else if (n == 2) {
            grams.add(rows.get(0).op() + "|" + rows.get(1).op());
        } else {
            for (int i = 0; i + 2 < n; i++) {
                grams.add(rows.get(i).op() + "|" + rows.get(i + 1).op() + "|" + rows.get(i + 2).op());
            }
        }
        return grams;
    }

    private static void matchByExactSymbol(List<FuncFeature> featsA, List<FuncFeature> featsB,
                                           boolean[] usedA, boolean[] usedB, List<FuncMatch> out) {
        Map<String, List<Integer>> symA = new LinkedHashMap<>();
        Map<String, List<Integer>> symB = new HashMap<>();
        for (int i = 0; i < featsA.size(); i++) {
            var f = featsA.get(i);
            if (f.namedSymbol()) symA.computeIfAbsent(f.name(), k -> new ArrayList<>()).add(i);
        }
        for (int j = 0; j < featsB.size(); j++) {
            var f = featsB.get(j);
            if (f.namedSymbol()) symB.computeIfAbsent(f.name(), k -> new ArrayList<>()).add(j);
        }

        for (var e : symA.entrySet()) {
            List<Integer> listB = symB.get(e.getKey());
            if (listB == null || listB.isEmpty()) continue;
            List<Integer> listA = e.getValue();
            if (listA.size() == 1 && listB.size() == 1) {
                emitSymbolMatch(featsA, featsB, listA.getFirst(), listB.getFirst(), usedA, usedB, out);
                continue;
            }
            // Disambiguate duplicate symbol names by identical hash first, then RVA order
            Map<String, ArrayDeque<Integer>> bByHash = new HashMap<>();
            for (int j : listB) bByHash.computeIfAbsent(featsB.get(j).normHash(), k -> new ArrayDeque<>()).add(j);
            List<Integer> remA = new ArrayList<>();
            for (int i : listA) {
                var q = bByHash.get(featsA.get(i).normHash());
                if (q != null && !q.isEmpty()) {
                    emitSymbolMatch(featsA, featsB, i, q.removeFirst(), usedA, usedB, out);
                } else {
                    remA.add(i);
                }
            }
            List<Integer> remB = new ArrayList<>();
            for (int j : listB) if (!usedB[j]) remB.add(j);
            int pairs = Math.min(remA.size(), remB.size());
            for (int k = 0; k < pairs; k++) {
                emitSymbolMatch(featsA, featsB, remA.get(k), remB.get(k), usedA, usedB, out);
            }
        }
    }

    private static void emitSymbolMatch(List<FuncFeature> featsA, List<FuncFeature> featsB,
                                        int i, int j, boolean[] usedA, boolean[] usedB, List<FuncMatch> out) {
        usedA[i] = true;
        usedB[j] = true;
        var fa = featsA.get(i);
        var fb = featsB.get(j);
        if (fa.normHash().equals(fb.normHash())) {
            out.add(new FuncMatch(fa.rva(), fa.name(), fb.rva(), fb.name(), 1.0,
                "Exact-Symbol", "MATCHED", fa.insns(), fb.insns(), fa.blocks(), fb.blocks()));
        } else {
            double sim = Math.min(0.998, combinedSimilarity(fa, fb));
            out.add(new FuncMatch(fa.rva(), fa.name(), fb.rva(), fb.name(), sim,
                "Exact-Symbol", "MODIFIED", fa.insns(), fb.insns(), fa.blocks(), fb.blocks()));
        }
    }

    private static void matchByNormHash(List<FuncFeature> featsA, List<FuncFeature> featsB,
                                        boolean[] usedA, boolean[] usedB, List<FuncMatch> out) {
        Map<String, List<Integer>> hashA = new LinkedHashMap<>();
        Map<String, List<Integer>> hashB = new HashMap<>();
        for (int i = 0; i < featsA.size(); i++) {
            if (!usedA[i]) hashA.computeIfAbsent(featsA.get(i).normHash(), k -> new ArrayList<>()).add(i);
        }
        for (int j = 0; j < featsB.size(); j++) {
            if (!usedB[j]) hashB.computeIfAbsent(featsB.get(j).normHash(), k -> new ArrayList<>()).add(j);
        }

        for (var e : hashA.entrySet()) {
            List<Integer> listB = hashB.get(e.getKey());
            if (listB == null || listB.isEmpty()) continue;
            List<Integer> listA = e.getValue();
            if (listA.size() == 1 && listB.size() == 1) {
                int i = listA.getFirst(), j = listB.getFirst();
                usedA[i] = true;
                usedB[j] = true;
                var fa = featsA.get(i);
                var fb = featsB.get(j);
                out.add(new FuncMatch(fa.rva(), fa.name(), fb.rva(), fb.name(), 1.0,
                    "Norm-SHA256", "MATCHED", fa.insns(), fb.insns(), fa.blocks(), fb.blocks()));
                continue;
            }
            // Prefer exact RVA match inside duplicate-hash buckets, then pair remaining 1-to-1 in RVA order
            Map<Long, Integer> bByRva = new HashMap<>(listB.size() * 2);
            for (int j : listB) bByRva.putIfAbsent(featsB.get(j).rva(), j);
            List<Integer> remA = new ArrayList<>();
            for (int i : listA) {
                Integer exactJ = bByRva.get(featsA.get(i).rva());
                if (exactJ != null && !usedB[exactJ]) {
                    usedA[i] = true;
                    usedB[exactJ] = true;
                    var fa = featsA.get(i);
                    var fb = featsB.get(exactJ);
                    out.add(new FuncMatch(fa.rva(), fa.name(), fb.rva(), fb.name(), 1.0,
                        "Norm-SHA256", "MATCHED", fa.insns(), fb.insns(), fa.blocks(), fb.blocks()));
                } else {
                    remA.add(i);
                }
            }
            List<Integer> remB = new ArrayList<>();
            for (int j : listB) if (!usedB[j]) remB.add(j);
            int pairs = Math.min(remA.size(), remB.size());
            for (int k = 0; k < pairs; k++) {
                int i = remA.get(k), j = remB.get(k);
                usedA[i] = true;
                usedB[j] = true;
                var fa = featsA.get(i);
                var fb = featsB.get(j);
                out.add(new FuncMatch(fa.rva(), fa.name(), fb.rva(), fb.name(), 1.0,
                    "Norm-SHA256", "MATCHED", fa.insns(), fb.insns(), fa.blocks(), fb.blocks()));
            }
        }
    }

    private static void matchByStructureAndGrams(List<FuncFeature> featsA, List<FuncFeature> featsB,
                                                 boolean[] usedA, boolean[] usedB, List<FuncMatch> out) {
        List<Integer> remA = new ArrayList<>();
        List<Integer> remB = new ArrayList<>();
        for (int i = 0; i < featsA.size(); i++) if (!usedA[i]) remA.add(i);
        for (int j = 0; j < featsB.size(); j++) if (!usedB[j]) remB.add(j);
        if (remA.isEmpty() || remB.isEmpty()) return;

        // Sort unmatched B by (insns, blocks, rva) for O(log N) size-window candidate lookup
        remB.sort(Comparator.comparingInt((Integer j) -> featsB.get(j).insns())
            .thenComparingInt(j -> featsB.get(j).blocks())
            .thenComparingLong(j -> featsB.get(j).rva()));
        int[] bInsns = new int[remB.size()];
        for (int k = 0; k < remB.size(); k++) bInsns[k] = featsB.get(remB.get(k)).insns();

        // Inverted index on non-generic callee names for unmatched B
        Map<String, List<Integer>> calleeIdx = new HashMap<>();
        for (int j : remB) {
            for (String c : featsB.get(j).calleeNames()) {
                var list = calleeIdx.computeIfAbsent(c, k -> new ArrayList<>());
                if (list.size() <= MAX_CALLEE_BUCKET) list.add(j);
            }
        }
        calleeIdx.values().removeIf(list -> list.size() > MAX_CALLEE_BUCKET);

        // Inverted index on rare mnemonic trigrams for unmatched B
        Map<String, List<Integer>> trigramIdx = new HashMap<>();
        for (int j : remB) {
            for (String g : featsB.get(j).trigrams()) {
                var list = trigramIdx.computeIfAbsent(g, k -> new ArrayList<>());
                if (list.size() <= MAX_TRIGRAM_BUCKET) list.add(j);
            }
        }
        trigramIdx.values().removeIf(list -> list.size() > MAX_TRIGRAM_BUCKET);

        // Parallel bounded candidate scoring across unmatched A
        List<ScoredPair> candidates = remA.parallelStream()
            .flatMap(i -> scoreCandidatesFor(i, featsA.get(i), featsB, remB, bInsns, calleeIdx, trigramIdx).stream())
            .sorted((p, q) -> {
                int c = Double.compare(q.similarity(), p.similarity());
                if (c != 0) return c;
                c = Long.compare(p.rvaDelta(), q.rvaDelta());
                if (c != 0) return c;
                c = Integer.compare(p.idxA(), q.idxA());
                return c != 0 ? c : Integer.compare(p.idxB(), q.idxB());
            })
            .toList();

        // Greedy bipartite assignment in descending similarity order
        for (var p : candidates) {
            if (usedA[p.idxA()] || usedB[p.idxB()]) continue;
            usedA[p.idxA()] = true;
            usedB[p.idxB()] = true;
            var fa = featsA.get(p.idxA());
            var fb = featsB.get(p.idxB());
            String status = p.similarity() >= STAGE3_MATCHED_THRESHOLD ? "MATCHED" : "MODIFIED";
            out.add(new FuncMatch(fa.rva(), fa.name(), fb.rva(), fb.name(), p.similarity(),
                p.method(), status, fa.insns(), fb.insns(), fa.blocks(), fb.blocks()));
        }
    }

    private static List<ScoredPair> scoreCandidatesFor(int idxA, FuncFeature fa, List<FuncFeature> featsB,
                                                       List<Integer> remB, int[] bInsns,
                                                       Map<String, List<Integer>> calleeIdx,
                                                       Map<String, List<Integer>> trigramIdx) {
        if (fa.insns() <= 0) return List.of();
        LinkedHashSet<Integer> candSet = new LinkedHashSet<>();

        // 1. Callee-graph neighbors (prioritized so call-graph matches survive even larger size edits)
        if (!fa.calleeNames().isEmpty()) {
            for (String c : fa.calleeNames()) {
                var hits = calleeIdx.get(c);
                if (hits == null) continue;
                for (int j : hits) {
                    if (passesSizeFilter(fa.insns(), featsB.get(j).insns())) {
                        candSet.add(j);
                        if (candSet.size() >= MAX_CANDIDATES_PER_FUNC / 2) break;
                    }
                }
                if (candSet.size() >= MAX_CANDIDATES_PER_FUNC / 2) break;
            }
        }

        // 2. Rare-trigram neighbors (top co-occurring functions in B)
        if (!fa.trigrams().isEmpty() && candSet.size() < MAX_CANDIDATES_PER_FUNC) {
            Map<Integer, Integer> gramHits = new HashMap<>();
            for (String g : fa.trigrams()) {
                var hits = trigramIdx.get(g);
                if (hits == null) continue;
                for (int j : hits) {
                    if (passesSizeFilter(fa.insns(), featsB.get(j).insns())) {
                        gramHits.merge(j, 1, Integer::sum);
                    }
                }
            }
            if (!gramHits.isEmpty()) {
                gramHits.entrySet().stream()
                    .sorted((x, y) -> Integer.compare(y.getValue(), x.getValue()))
                    .limit(24)
                    .forEach(e -> {
                        if (candSet.size() < MAX_CANDIDATES_PER_FUNC) candSet.add(e.getKey());
                    });
            }
        }

        // 3. Structural size/block neighbors via binary search on sorted bInsns
        int minInsn = Math.max(1, (int) Math.ceil(fa.insns() * SIZE_RATIO_MIN));
        int maxInsn = (int) Math.floor(fa.insns() / SIZE_RATIO_MIN);
        int center = lowerBound(bInsns, fa.insns());
        int lo = center - 1;
        int hi = center;
        int checked = 0;
        while ((lo >= 0 || hi < remB.size()) && checked < MAX_SIZE_WINDOW && candSet.size() < MAX_CANDIDATES_PER_FUNC) {
            int pick;
            if (lo < 0) pick = hi++;
            else if (hi >= remB.size()) pick = lo--;
            else {
                int dl = Math.abs(bInsns[lo] - fa.insns());
                int dh = Math.abs(bInsns[hi] - fa.insns());
                pick = dl <= dh ? lo-- : hi++;
            }
            int ins = bInsns[pick];
            if (ins < minInsn && ins > maxInsn) break;
            if (ins < minInsn) { lo = -1; continue; }
            if (ins > maxInsn) { hi = remB.size(); continue; }
            int j = remB.get(pick);
            var fb = featsB.get(j);
            if (passesBlockProximity(fa.blocks(), fb.blocks())) {
                candSet.add(j);
                checked++;
            }
        }

        if (candSet.isEmpty()) return List.of();

        List<ScoredPair> scored = new ArrayList<>();
        for (int j : candSet) {
            var fb = featsB.get(j);
            double triSim = jaccard(fa.trigrams(), fb.trigrams());
            double calSim = calleeSimilarity(fa, fb, triSim);
            double sizeSim = ratio(fa.insns(), fb.insns());
            double cfgSim = cfgSimilarity(fa, fb);
            double sim = 0.50 * triSim + 0.25 * calSim + 0.15 * sizeSim + 0.10 * cfgSim;
            if (sim >= MIN_STAGE3_SIMILARITY) {
                boolean hasSharedCallees = !fa.calleeNames().isEmpty() && !fb.calleeNames().isEmpty()
                    && jaccard(fa.calleeNames(), fb.calleeNames()) >= 0.30;
                String method = hasSharedCallees ? "CallGraph-Struct" : "3Gram-Jaccard";
                scored.add(new ScoredPair(idxA, j, Math.min(1.0, sim), method, Math.abs(fa.rva() - fb.rva())));
            }
        }
        return scored;
    }

    private static double combinedSimilarity(FuncFeature fa, FuncFeature fb) {
        double triSim = jaccard(fa.trigrams(), fb.trigrams());
        double calSim = calleeSimilarity(fa, fb, triSim);
        double sizeSim = ratio(fa.insns(), fb.insns());
        double cfgSim = cfgSimilarity(fa, fb);
        return Math.min(1.0, 0.50 * triSim + 0.25 * calSim + 0.15 * sizeSim + 0.10 * cfgSim);
    }

    private static double calleeSimilarity(FuncFeature fa, FuncFeature fb, double triSim) {
        if (fa.calleeNames().isEmpty() && fb.calleeNames().isEmpty()) {
            // Leaf / unnamed-only functions: avoid false inflation on unrelated leaf functions
            return fa.callCount() == 0 && fb.callCount() == 0
                ? triSim
                : triSim * ratio(fa.callCount(), fb.callCount());
        }
        return jaccard(fa.calleeNames(), fb.calleeNames());
    }

    private static double cfgSimilarity(FuncFeature fa, FuncFeature fb) {
        return (ratio(fa.blocks(), fb.blocks()) + ratio(fa.edges(), fb.edges()) + ratio(fa.cc(), fb.cc())) / 3.0;
    }

    private static boolean passesSizeFilter(int a, int b) {
        if (a <= 0 || b <= 0) return false;
        int min = Math.min(a, b), max = Math.max(a, b);
        return (double) min / max >= SIZE_RATIO_MIN;
    }

    private static boolean passesBlockProximity(int a, int b) {
        if (Math.abs(a - b) <= 3) return true;
        int min = Math.min(a, b), max = Math.max(a, b);
        return max > 0 && (double) min / max >= 0.35;
    }

    private static int lowerBound(int[] arr, int key) {
        int lo = 0, hi = arr.length;
        while (lo < hi) {
            int mid = (lo + hi) >>> 1;
            if (arr[mid] < key) lo = mid + 1;
            else hi = mid;
        }
        return lo;
    }

    private static double jaccard(Set<String> a, Set<String> b) {
        if (a.isEmpty() && b.isEmpty()) return 1.0;
        if (a.isEmpty() || b.isEmpty()) return 0.0;
        Set<String> small = a.size() <= b.size() ? a : b;
        Set<String> large = a.size() <= b.size() ? b : a;
        int inter = 0;
        for (String s : small) if (large.contains(s)) inter++;
        int union = a.size() + b.size() - inter;
        return union == 0 ? 0.0 : (double) inter / union;
    }

    private static double ratio(int a, int b) {
        if (a == 0 && b == 0) return 1.0;
        int max = Math.max(a, b);
        return max <= 0 ? 0.0 : (double) Math.min(a, b) / max;
    }

    private static boolean isNonGenericSymbol(String name) {
        if (name == null || name.isBlank()) return false;
        return !name.startsWith("sub_") && !name.startsWith("loc_") && !name.startsWith("gap_");
    }

    private static int statusRank(String status) {
        return switch (status) {
            case "MODIFIED" -> 0;
            case "ADDED" -> 1;
            case "REMOVED" -> 2;
            case "MATCHED" -> 3;
            default -> 4;
        };
    }

    private static String truncate(String s, int max) {
        if (s == null || s.isEmpty()) return "-";
        return s.length() <= max ? s : s.substring(0, max - 1) + "~";
    }

    private static String sha256Hex(String text) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }
}
