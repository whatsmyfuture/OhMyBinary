package omb;

import java.util.*;

/**
 * Equality Saturation E-Graph MBA Simplifier (Favaro & Blazytko 2022) +
 * Msynth Top-Down Synthesis Oracle (Blazytko 2021) for OhMyBinary v2.0.0.
 *
 * Self-contained pure-Java 25 module providing:
 *  - Compact sealed AST (unary, binary, casts, conditional select)
 *  - Bounded equality saturation e-graph with hash-consing, congruence closure,
 *    all 29 Appendix rewrite rules, incremental 32-vector semantic learning,
 *    constants harvesting, cycle-safe fixed-point extraction, and periodic resets
 *  - Non-linear quadratic/bilinear/modular-inverse affine & Möbius MBA fallback
 *  - Lazily precomputed MsynthOracle with top-down largest-subexpression-first reduction
 *  - Direct FunctionSsa DAG ingestion, C-style expression parsing, and precedence-aware rendering
 */
final class EGraphMba {
    private EGraphMba() {}

    // --- Compact Immutable AST ---

    enum UnOp { NOT, NEG }
    enum BinOp { ADD, SUB, MUL, AND, OR, XOR, SHL, LSHR }
    enum CastOp { ZEXT8, ZEXT16, ZEXT32, SEXT8, SEXT16, SEXT32, TRUNC8, TRUNC16, TRUNC32 }

    sealed interface Expr permits EConst, EVar, EUn, EBin, ECast, ECmov {}
    record EConst(long val) implements Expr {}
    record EVar(int idx, String name) implements Expr {}
    record EUn(UnOp op, Expr a) implements Expr {}
    record EBin(BinOp op, Expr a, Expr b) implements Expr {}
    record ECast(CastOp op, Expr a) implements Expr {}
    record ECmov(Expr cond, Expr t, Expr f) implements Expr {}

    record Result(
        Expr simplified,
        int origCost,
        int newCost,
        int eclassesMerged,
        int constantsHarvested,
        String display,
        List<Integer> leaves
    ) {}

    // --- Budgets & Deterministic 32-Vector SplitMix64 Evaluation Harness ---

    private static final int MAX_VARS = 16;
    private static final int NUM_VECS = 32;
    private static final int DEFAULT_MAX_NODES = 4000;
    private static final int DEFAULT_MAX_ITERS = 12;
    private static final int DEFAULT_MAX_RESETS = 3;
    private static final int MAX_HARVESTED_CONSTS = 32;
    private static final int MAX_CLASS_SCAN = 10;
    private static final int MAX_NODES_PER_CLASS = 32;
    private static final int MAX_NEW_NODES_PER_ITER = 1200;

    /**
     * 32 deterministic 64-bit SplitMix64 test vectors per variable (up to 16 vars).
     * Structural invariants used for O(1) affine/mask/Möbius recovery:
     *  - row 0: all variables == 0L
     *  - rows 0..7: exact {0,1}^3 truth table for (v0, v1, v2)
     *  - row 7: all variables == 1L
     *  - row 8: all variables == -1L (all-ones)
     *  - row 9: 8/16/32/64-bit sign & truncation boundary values
     *  - rows 10..13: isolated zeros per variable slot paired with random SplitMix64 values
     *  - rows 14..31: 18 independent full-width 64-bit SplitMix64 random vectors
     */
    private static final long[][] VECS = new long[MAX_VARS][NUM_VECS];
    static {
        long z = 0x9E3779B97F4A7C15L;
        for (int v = 0; v < MAX_VARS; v++) {
            for (int t = 0; t < NUM_VECS; t++) {
                z += 0x9E3779B97F4A7C15L;
                VECS[v][t] = splitMix64(z);
            }
        }
        long[] boundaries = {
            0x8000000080008080L, 0x7FFFFFFF7FFF7F7FL, 0x0000000000000080L, 0x0000000000008000L,
            0x0000000080000000L, 0x8000000000000000L, 0xFFFFFFFFFFFFFF80L, 0xFFFFFFFFFFFF8000L,
            0xFFFFFFFF80000000L, 0x00000000000000FFL, 0x000000000000FFFFL, 0x00000000FFFFFFFFL,
            0x5555555555555555L, 0xAAAAAAAAAAAAAAAAL, 0x0000000000000002L, 0xFFFFFFFFFFFFFFFEL
        };
        for (int v = 0; v < MAX_VARS; v++) {
            VECS[v][0] = 0L;
            if (v < 3) {
                for (int t = 1; t < 7; t++) {
                    VECS[v][t] = (t >>> v) & 1L;
                }
            } else {
                for (int t = 1; t < 7; t++) {
                    if (((t + v) % 3) == 0) VECS[v][t] = 0L;
                }
            }
            VECS[v][7] = 1L;
            VECS[v][8] = -1L;
            VECS[v][9] = boundaries[v];
            VECS[v][10 + (v & 3)] = 0L;
        }
    }

    private static long splitMix64(long x) {
        x = (x ^ (x >>> 30)) * 0xBF58476D1CE4E5B9L;
        x = (x ^ (x >>> 27)) * 0x94D049BB133111EBL;
        return x ^ (x >>> 31);
    }

    static long mask(long v, int bits) {
        return switch (bits) {
            case 1 -> v & 1L;
            case 8 -> v & 0xFFL;
            case 16 -> v & 0xFFFFL;
            case 32 -> v & 0xFFFFFFFFL;
            case 64 -> v;
            default -> (bits <= 0) ? 0L : (bits >= 64 ? v : (v & ((1L << bits) - 1L)));
        };
    }

    private static long signedVal(long v, int bits) {
        if (bits >= 64) return v;
        if (bits <= 0) return 0L;
        int sh = 64 - bits;
        return (v << sh) >> sh;
    }

    private static long evalUn(UnOp op, long a, int bits) {
        return switch (op) {
            case NOT -> mask(~a, bits);
            case NEG -> mask(-a, bits);
        };
    }

    private static long evalBin(BinOp op, long a, long b, int bits) {
        int shMask = (bits == 64) ? 63 : 31;
        return switch (op) {
            case ADD -> mask(a + b, bits);
            case SUB -> mask(a - b, bits);
            case MUL -> mask(a * b, bits);
            case AND -> mask(a & b, bits);
            case OR -> mask(a | b, bits);
            case XOR -> mask(a ^ b, bits);
            case SHL -> mask(a << (int) (b & shMask), bits);
            case LSHR -> mask(mask(a, bits) >>> (int) (b & shMask), bits);
        };
    }

    private static long evalCast(CastOp op, long a, int bits) {
        return switch (op) {
            case ZEXT8, TRUNC8 -> mask(a & 0xFFL, bits);
            case ZEXT16, TRUNC16 -> mask(a & 0xFFFFL, bits);
            case ZEXT32, TRUNC32 -> mask(a & 0xFFFFFFFFL, bits);
            case SEXT8 -> mask((long) (byte) a, bits);
            case SEXT16 -> mask((long) (short) a, bits);
            case SEXT32 -> mask((long) (int) a, bits);
        };
    }

    static long evalExpr(Expr e, long[] vals, int bits) {
        return switch (e) {
            case EConst(long val) -> mask(val, bits);
            case EVar(int idx, _) -> (idx >= 0 && idx < vals.length) ? mask(vals[idx], bits) : 0L;
            case EUn(UnOp op, Expr a) -> evalUn(op, evalExpr(a, vals, bits), bits);
            case EBin(BinOp op, Expr a, Expr b) -> evalBin(op, evalExpr(a, vals, bits), evalExpr(b, vals, bits), bits);
            case ECast(CastOp op, Expr a) -> evalCast(op, evalExpr(a, vals, bits), bits);
            case ECmov(Expr cond, Expr t, Expr f) ->
                evalExpr(cond, vals, bits) != 0L ? evalExpr(t, vals, bits) : evalExpr(f, vals, bits);
        };
    }

    private static long[] evalVectors(Expr e, int numVars, int bits) {
        long[] out = new long[NUM_VECS];
        long[] row = new long[Math.max(1, numVars)];
        for (int t = 0; t < NUM_VECS; t++) {
            for (int v = 0; v < numVars; v++) row[v] = mask(VECS[v][t], bits);
            out[t] = evalExpr(e, row, bits);
        }
        return out;
    }

    /** Fast 4-point bucket hash (full 32-vector Arrays.equals is always verified on every hit). */
    private static long hashSig(long[] sig) {
        return hashSig4(sig[0], sig[7], sig[14], sig[31]);
    }

    private static long hashSig4(long v0, long v7, long v14, long v31) {
        long h = v0 * 0x9E3779B97F4A7C15L;
        h ^= v7 * 0xBF58476D1CE4E5B9L;
        h = Long.rotateLeft(h, 27) ^ (v14 * 0x94D049BB133111EBL);
        h = Long.rotateLeft(h, 31) ^ v31;
        return splitMix64(h);
    }

    static int astCost(Expr e) {
        return switch (e) {
            case EConst _ -> 1;
            case EVar _ -> 1;
            case EUn(_, Expr a) -> 1 + astCost(a);
            case ECast(_, Expr a) -> 2 + astCost(a);
            case EBin(BinOp op, Expr a, Expr b) -> {
                int opCost = switch (op) {
                    case ADD, SUB, AND, OR, XOR -> 1;
                    case MUL, SHL, LSHR -> 2;
                };
                yield opCost + astCost(a) + astCost(b);
            }
            case ECmov(Expr c, Expr t, Expr f) -> 2 + astCost(c) + astCost(t) + astCost(f);
        };
    }

    static int astSize(Expr e) {
        return switch (e) {
            case EConst _, EVar _ -> 1;
            case EUn(_, Expr a) -> 1 + astSize(a);
            case ECast(_, Expr a) -> 1 + astSize(a);
            case EBin(_, Expr a, Expr b) -> 1 + astSize(a) + astSize(b);
            case ECmov(Expr c, Expr t, Expr f) -> 1 + astSize(c) + astSize(t) + astSize(f);
        };
    }

    /** Multiplicative inverse of odd integer `a` modulo 2^bits (0 if `a` is even). */
    static long modInverse(long a, int bits) {
        if ((a & 1L) == 0L) return 0L;
        long inv = 1L;
        for (int i = 0; i < 6; i++) {
            inv = inv * (2L - a * inv);
        }
        return mask(inv, bits);
    }

    private static int maxVarIdx(Expr e) {
        return switch (e) {
            case EConst _ -> -1;
            case EVar(int idx, _) -> idx;
            case EUn(_, Expr a) -> maxVarIdx(a);
            case ECast(_, Expr a) -> maxVarIdx(a);
            case EBin(_, Expr a, Expr b) -> Math.max(maxVarIdx(a), maxVarIdx(b));
            case ECmov(Expr c, Expr t, Expr f) -> Math.max(maxVarIdx(c), Math.max(maxVarIdx(t), maxVarIdx(f)));
        };
    }

    private static boolean containsCmov(Expr e) {
        return switch (e) {
            case EConst _, EVar _ -> false;
            case EUn(_, Expr a) -> containsCmov(a);
            case ECast(_, Expr a) -> containsCmov(a);
            case EBin(_, Expr a, Expr b) -> containsCmov(a) || containsCmov(b);
            case ECmov _ -> true;
        };
    }

    private static void collectVarNames(Expr e, Map<Integer, String> names) {
        switch (e) {
            case EConst _ -> {}
            case EVar(int idx, String name) -> names.putIfAbsent(idx, (name != null && !name.isEmpty()) ? name : ("v" + idx));
            case EUn(_, Expr a) -> collectVarNames(a, names);
            case ECast(_, Expr a) -> collectVarNames(a, names);
            case EBin(_, Expr a, Expr b) -> { collectVarNames(a, names); collectVarNames(b, names); }
            case ECmov(Expr c, Expr t, Expr f) -> { collectVarNames(c, names); collectVarNames(t, names); collectVarNames(f, names); }
        }
    }

    private static void collectExprConstants(Expr e, int bits, Set<Long> out) {
        if (out.size() >= 16) return;
        switch (e) {
            case EConst(long val) -> out.add(mask(val, bits));
            case EVar _ -> {}
            case EUn(_, Expr a) -> collectExprConstants(a, bits, out);
            case ECast(_, Expr a) -> collectExprConstants(a, bits, out);
            case EBin(_, Expr a, Expr b) -> { collectExprConstants(a, bits, out); collectExprConstants(b, bits, out); }
            case ECmov(Expr c, Expr t, Expr f) -> { collectExprConstants(c, bits, out); collectExprConstants(t, bits, out); collectExprConstants(f, bits, out); }
        }
    }

    /**
     * Build targeted extra probe vectors for expressions containing ECmov so
     * point-discontinuities like `(x - 0x12345678) ? a : b` are never misclassified.
     */
    private static List<long[]> buildCmovProbes(Expr root, int numVars, int bits) {
        if (!containsCmov(root) || numVars <= 0 || numVars > MAX_VARS) return List.of();
        Set<Long> consts = new LinkedHashSet<>();
        collectExprConstants(root, bits, consts);
        if (consts.isEmpty()) return List.of();
        List<Long> probes = new ArrayList<>();
        for (long k : consts) {
            probes.add(k);
            probes.add(mask(-k, bits));
            probes.add(mask(~k, bits));
            if (probes.size() >= 24) break;
        }
        List<long[]> rows = new ArrayList<>();
        long z = 0x243F6A8885A308D3L;
        for (int v = 0; v < numVars && rows.size() < 48; v++) {
            for (long p : probes) {
                long[] row = new long[numVars];
                for (int j = 0; j < numVars; j++) {
                    z += 0x9E3779B97F4A7C15L;
                    row[j] = (j == v) ? mask(p, bits) : mask(splitMix64(z), bits);
                }
                rows.add(row);
                if (rows.size() >= 48) break;
            }
        }
        return rows;
    }

    private static boolean verifyEquivalent(Expr orig, Expr cand, int bits, int numVars, List<long[]> extraProbes) {
        if (orig.equals(cand)) return true;
        if (numVars > MAX_VARS) return false;
        long[] row = new long[Math.max(1, numVars)];
        for (int t = 0; t < NUM_VECS; t++) {
            for (int v = 0; v < numVars; v++) row[v] = mask(VECS[v][t], bits);
            if (evalExpr(orig, row, bits) != evalExpr(cand, row, bits)) return false;
        }
        for (long[] p : extraProbes) {
            if (evalExpr(orig, p, bits) != evalExpr(cand, p, bits)) return false;
        }
        return true;
    }

    private static String[] buildVarNameArray(Expr root, List<String> provided, int numVars) {
        Map<Integer, String> discovered = new HashMap<>();
        collectVarNames(root, discovered);
        String[] arr = new String[Math.max(0, numVars)];
        for (int i = 0; i < numVars; i++) {
            if (provided != null && i < provided.size() && provided.get(i) != null && !provided.get(i).isEmpty()) {
                arr[i] = provided.get(i);
            } else {
                arr[i] = discovered.getOrDefault(i, "v" + i);
            }
        }
        return arr;
    }

    // --- Public / Package Integration APIs ---

    /** Simplify an AST expression at `bits`-bit width using E-Graph saturation + MsynthOracle + polynomial fallback. */
    static Expr simplify(Expr root, int bits) {
        if (root == null) return null;
        int w = normalizeBits(bits);
        return simplifyInternal(root, w, null, null).simplified();
    }

    /** Parse a C-style expression, simplify at 64-bit width, and return the rendered C expression. */
    static String simplifyExpression(String expr) {
        return simplifyExpression(expr, 64);
    }

    /** Parse a C-style expression, simplify at `bits`-bit width, and return the rendered C expression. */
    static String simplifyExpression(String expr, int bits) {
        if (expr == null || expr.isBlank()) throw new IllegalArgumentException("Empty expression");
        int w = normalizeBits(bits);
        List<String> vars = new ArrayList<>();
        ExprParser parser = new ExprParser(expr, vars, w);
        Expr ast = parser.parseTernary();
        if (parser.pos < parser.tokens.size()) {
            throw new IllegalArgumentException("Unexpected token: " + parser.tokens.get(parser.pos));
        }
        Expr simplified = simplifyInternal(ast, w, vars, null).simplified();
        return render(simplified, vars, w);
    }

    /** Run MsynthOracle top-down largest-subexpression-first simplification directly. */
    static Expr simplifyWithOracle(Expr e, int bits) {
        return MsynthOracle.simplifyWithOracle(e, normalizeBits(bits));
    }

    /**
     * Convert an SSA DAG rooted at `rootId` (supporting ADD, SUB, MUL, AND, OR, XOR, NOT, NEG,
     * SHL, LSHR, ZEXT, SEXT, TRUNC, SELECT) into an `EGraphMba.Expr`, populating `outLeaves`
     * with SSA instruction IDs corresponding to `EVar` indices.
     */
    static Expr fromSsa(List<FunctionSsa.Inst> all, int rootId, List<Integer> outLeaves, int maxNodes) {
        if (all == null || rootId < 0 || rootId >= all.size() || maxNodes <= 0) return null;
        var root = all.get(rootId);
        int rootBits = root.bits;
        if (rootBits <= 0 || rootBits > 64 || root.isFloat) return null;

        Map<Integer, Integer> leafIdx = new HashMap<>();
        if (outLeaves != null) {
            for (int i = 0; i < outLeaves.size(); i++) leafIdx.put(outLeaves.get(i), i);
        }
        List<Integer> leaves = (outLeaves != null) ? outLeaves : new ArrayList<>();
        Set<Integer> visiting = new HashSet<>();
        Map<Integer, Expr> memo = new HashMap<>();
        int[] opCount = {0};
        int[] treeBudget = {Math.max(maxNodes * 4, 256)};

        return buildFromSsa(all, rootId, rootBits, rootBits, visiting, memo, leafIdx, leaves, opCount, maxNodes, treeBudget, 0);
    }

    /** Simplify a FunctionSsa expression rooted at `rootId`, returning `null` if no strictly smaller form is found. */
    static Result simplifySsa(List<FunctionSsa.Inst> all, int rootId) {
        if (all == null || rootId < 0 || rootId >= all.size()) return null;
        var root = all.get(rootId);
        if (root.isFloat || root.bits < 8 || root.bits > 64 || !isSsaExprKind(root.kind)) return null;

        List<Integer> leaves = new ArrayList<>();
        Expr expr = fromSsa(all, rootId, leaves, 128);
        if (expr == null) return null;
        int origCost = astCost(expr);
        if (origCost <= 1) return null;

        List<String> varNames = new ArrayList<>(leaves.size());
        for (int i = 0; i < leaves.size(); i++) {
            var li = all.get(leaves.get(i));
            String nm = (li.kind == FunctionSsa.Kind.PARAM && isCleanIdent(li.text)) ? li.text : ("v" + i);
            varNames.add(nm);
        }

        Result res = simplifyInternal(expr, root.bits, varNames, Collections.unmodifiableList(leaves));
        if (res.newCost() >= origCost) return null;
        return res;
    }

    /** Precedence-aware clean C expression renderer. */
    static String render(Expr e, List<String> varNames, int bits) {
        if (e == null) return "";
        int w = normalizeBits(bits);
        var sb = new StringBuilder();
        renderRec(e, varNames, w, 0, sb);
        return sb.toString();
    }

    private static int normalizeBits(int bits) {
        return switch (bits) {
            case 8, 16, 32, 64 -> bits;
            default -> (bits <= 8) ? 8 : (bits <= 16 ? 16 : (bits <= 32 ? 32 : 64));
        };
    }

    private static boolean isCleanIdent(String s) {
        if (s == null || s.isEmpty()) return false;
        char c0 = s.charAt(0);
        if (!Character.isLetter(c0) && c0 != '_') return false;
        for (int i = 1; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!Character.isLetterOrDigit(c) && c != '_') return false;
        }
        return true;
    }

    private static boolean isSsaExprKind(FunctionSsa.Kind k) {
        return switch (k) {
            case ADD, SUB, MUL, AND, OR, XOR, NOT, NEG, SHL, LSHR, ZEXT, SEXT, TRUNC, SELECT -> true;
            default -> false;
        };
    }

    private static boolean isLowBitsPreserving(FunctionSsa.Kind k) {
        return switch (k) {
            case CONST, ADD, SUB, MUL, AND, OR, XOR, NOT, NEG -> true;
            default -> false;
        };
    }

    private static CastOp zextFor(int srcBits) {
        return switch (srcBits) {
            case 8 -> CastOp.ZEXT8;
            case 16 -> CastOp.ZEXT16;
            case 32 -> CastOp.ZEXT32;
            default -> null;
        };
    }

    private static CastOp sextFor(int srcBits) {
        return switch (srcBits) {
            case 8 -> CastOp.SEXT8;
            case 16 -> CastOp.SEXT16;
            case 32 -> CastOp.SEXT32;
            default -> null;
        };
    }

    private static CastOp truncFor(int dstBits) {
        return switch (dstBits) {
            case 8 -> CastOp.TRUNC8;
            case 16 -> CastOp.TRUNC16;
            case 32 -> CastOp.TRUNC32;
            default -> null;
        };
    }

    private static Expr makeSsaLeaf(List<FunctionSsa.Inst> all, int id, Map<Integer, Integer> leafIdx, List<Integer> leaves) {
        Integer idx = leafIdx.get(id);
        if (idx == null) {
            idx = leaves.size();
            leaves.add(id);
            leafIdx.put(id, idx);
        }
        var inst = all.get(id);
        String name = (inst.kind == FunctionSsa.Kind.PARAM && isCleanIdent(inst.text)) ? inst.text : ("v" + idx);
        return new EVar(idx, name);
    }

    private static Expr buildFromSsa(
        List<FunctionSsa.Inst> all,
        int id,
        int expectedBits,
        int rootBits,
        Set<Integer> visiting,
        Map<Integer, Expr> memo,
        Map<Integer, Integer> leafIdx,
        List<Integer> leaves,
        int[] opCount,
        int maxNodes,
        int[] treeBudget,
        int depth
    ) {
        if (id < 0 || id >= all.size() || depth > 48 || treeBudget[0] <= 0) return null;
        if (visiting.contains(id)) return null;

        var inst = all.get(id);
        if (inst.kind == FunctionSsa.Kind.CONST) {
            treeBudget[0]--;
            return new EConst(mask(inst.imm, expectedBits));
        }

        // Memoization key combines id + expectedBits (rarely differs, so check memo when widths match)
        int memoKey = (id << 7) | (expectedBits & 0x7F);
        Expr cached = memo.get(memoKey);
        if (cached != null) {
            int sz = astSize(cached);
            if (treeBudget[0] < sz) return null;
            treeBudget[0] -= sz;
            return cached;
        }

        if (!isSsaExprKind(inst.kind) || inst.bits != expectedBits || opCount[0] >= maxNodes) {
            treeBudget[0]--;
            return makeSsaLeaf(all, id, leafIdx, leaves);
        }

        visiting.add(id);
        opCount[0]++;
        Expr result = null;
        try {
            result = switch (inst.kind) {
                case NOT -> {
                    if (inst.args.length != 1) yield null;
                    Expr a = buildFromSsa(all, inst.args[0], expectedBits, rootBits, visiting, memo, leafIdx, leaves, opCount, maxNodes, treeBudget, depth + 1);
                    yield (a != null) ? new EUn(UnOp.NOT, a) : null;
                }
                case NEG -> {
                    if (inst.args.length != 1) yield null;
                    Expr a = buildFromSsa(all, inst.args[0], expectedBits, rootBits, visiting, memo, leafIdx, leaves, opCount, maxNodes, treeBudget, depth + 1);
                    yield (a != null) ? new EUn(UnOp.NEG, a) : null;
                }
                case ADD, SUB, MUL, AND, OR, XOR, SHL, LSHR -> {
                    if (inst.args.length != 2) yield null;
                    Expr a = buildFromSsa(all, inst.args[0], expectedBits, rootBits, visiting, memo, leafIdx, leaves, opCount, maxNodes, treeBudget, depth + 1);
                    Expr b = buildFromSsa(all, inst.args[1], expectedBits, rootBits, visiting, memo, leafIdx, leaves, opCount, maxNodes, treeBudget, depth + 1);
                    if (a == null || b == null) yield null;
                    if (inst.kind == FunctionSsa.Kind.LSHR && expectedBits < rootBits) {
                        CastOp tr = truncFor(expectedBits);
                        if (tr != null) a = new ECast(tr, a);
                    }
                    BinOp bop = switch (inst.kind) {
                        case ADD -> BinOp.ADD;
                        case SUB -> BinOp.SUB;
                        case MUL -> BinOp.MUL;
                        case AND -> BinOp.AND;
                        case OR -> BinOp.OR;
                        case XOR -> BinOp.XOR;
                        case SHL -> BinOp.SHL;
                        case LSHR -> BinOp.LSHR;
                        default -> null;
                    };
                    yield (bop != null) ? new EBin(bop, a, b) : null;
                }
                case ZEXT -> {
                    if (inst.args.length != 1) yield null;
                    var src = all.get(inst.args[0]);
                    if (src.bits == expectedBits) {
                        yield buildFromSsa(all, src.id, expectedBits, rootBits, visiting, memo, leafIdx, leaves, opCount, maxNodes, treeBudget, depth + 1);
                    }
                    if (src.bits == 1) {
                        if (src.kind == FunctionSsa.Kind.CONST) yield new EConst(src.imm & 1L);
                        Expr leaf = makeSsaLeaf(all, src.id, leafIdx, leaves);
                        yield new EBin(BinOp.AND, leaf, new EConst(1L));
                    }
                    CastOp cop = zextFor(src.bits);
                    if (cop == null || src.bits > rootBits) yield makeSsaLeaf(all, id, leafIdx, leaves);
                    // Avoid double-wrapping `ZEXT(TRUNC(x, 8), 64)` as `ZEXT8(TRUNC8(x))` which would oscillate with emitEGraphExpr!
                    if (src.kind == FunctionSsa.Kind.TRUNC && src.args.length == 1 && all.get(src.args[0]).bits <= rootBits) {
                        var innerSrc = all.get(src.args[0]);
                        Expr a = buildFromSsa(all, innerSrc.id, innerSrc.bits, rootBits, visiting, memo, leafIdx, leaves, opCount, maxNodes, treeBudget, depth + 1);
                        yield (a != null) ? new ECast(cop, a) : null;
                    }
                    Expr a = buildFromSsa(all, src.id, src.bits, rootBits, visiting, memo, leafIdx, leaves, opCount, maxNodes, treeBudget, depth + 1);
                    yield (a != null) ? new ECast(cop, a) : null;
                }
                case SEXT -> {
                    if (inst.args.length != 1) yield null;
                    var src = all.get(inst.args[0]);
                    if (src.bits == expectedBits) {
                        yield buildFromSsa(all, src.id, expectedBits, rootBits, visiting, memo, leafIdx, leaves, opCount, maxNodes, treeBudget, depth + 1);
                    }
                    CastOp cop = sextFor(src.bits);
                    if (cop == null || src.bits > rootBits) yield makeSsaLeaf(all, id, leafIdx, leaves);
                    if (src.kind == FunctionSsa.Kind.TRUNC && src.args.length == 1 && all.get(src.args[0]).bits <= rootBits) {
                        var innerSrc = all.get(src.args[0]);
                        Expr a = buildFromSsa(all, innerSrc.id, innerSrc.bits, rootBits, visiting, memo, leafIdx, leaves, opCount, maxNodes, treeBudget, depth + 1);
                        yield (a != null) ? new ECast(cop, a) : null;
                    }
                    Expr a = buildFromSsa(all, src.id, src.bits, rootBits, visiting, memo, leafIdx, leaves, opCount, maxNodes, treeBudget, depth + 1);
                    yield (a != null) ? new ECast(cop, a) : null;
                }
                case TRUNC -> {
                    if (inst.args.length != 1) yield null;
                    var src = all.get(inst.args[0]);
                    CastOp cop = truncFor(expectedBits);
                    if (cop == null) yield makeSsaLeaf(all, id, leafIdx, leaves);
                    if (src.bits <= rootBits) {
                        Expr a = buildFromSsa(all, src.id, src.bits, rootBits, visiting, memo, leafIdx, leaves, opCount, maxNodes, treeBudget, depth + 1);
                        yield (a != null) ? new ECast(cop, a) : null;
                    }
                    // src is wider than rootBits: safe to descend only into low-bits-preserving ops
                    if (isLowBitsPreserving(src.kind)) {
                        Expr a = buildFromSsaTrunc(all, src.id, expectedBits, visiting, leafIdx, leaves, opCount, maxNodes, treeBudget, depth + 1);
                        yield (a != null) ? a : makeSsaLeaf(all, id, leafIdx, leaves);
                    }
                    yield makeSsaLeaf(all, id, leafIdx, leaves);
                }
                case SELECT -> {
                    if (inst.args.length != 3) yield null;
                    var cInst = all.get(inst.args[0]);
                    Expr cond;
                    if (cInst.bits == 1) {
                        cond = (cInst.kind == FunctionSsa.Kind.CONST)
                            ? new EConst(cInst.imm & 1L)
                            : new EBin(BinOp.AND, makeSsaLeaf(all, cInst.id, leafIdx, leaves), new EConst(1L));
                    } else if (cInst.bits <= rootBits) {
                        cond = buildFromSsa(all, cInst.id, cInst.bits, rootBits, visiting, memo, leafIdx, leaves, opCount, maxNodes, treeBudget, depth + 1);
                        if (cond != null && cInst.bits < rootBits) {
                            CastOp tr = truncFor(cInst.bits);
                            if (tr != null) cond = new ECast(tr, cond);
                        }
                    } else {
                        cond = makeSsaLeaf(all, cInst.id, leafIdx, leaves);
                    }
                    Expr t = buildFromSsa(all, inst.args[1], expectedBits, rootBits, visiting, memo, leafIdx, leaves, opCount, maxNodes, treeBudget, depth + 1);
                    Expr f = buildFromSsa(all, inst.args[2], expectedBits, rootBits, visiting, memo, leafIdx, leaves, opCount, maxNodes, treeBudget, depth + 1);
                    yield (cond != null && t != null && f != null) ? new ECmov(cond, t, f) : null;
                }
                default -> makeSsaLeaf(all, id, leafIdx, leaves);
            };
        } finally {
            visiting.remove(id);
        }

        if (result != null) {
            treeBudget[0]--;
            memo.put(memoKey, result);
        }
        return result;
    }

    private static Expr buildFromSsaTrunc(
        List<FunctionSsa.Inst> all,
        int id,
        int truncBits,
        Set<Integer> visiting,
        Map<Integer, Integer> leafIdx,
        List<Integer> leaves,
        int[] opCount,
        int maxNodes,
        int[] treeBudget,
        int depth
    ) {
        if (id < 0 || id >= all.size() || depth > 48 || treeBudget[0] <= 0 || visiting.contains(id)) return null;
        var inst = all.get(id);
        if (inst.kind == FunctionSsa.Kind.CONST) {
            treeBudget[0]--;
            return new EConst(mask(inst.imm, truncBits));
        }
        if (!isLowBitsPreserving(inst.kind) || opCount[0] >= maxNodes) {
            treeBudget[0]--;
            return makeSsaLeaf(all, id, leafIdx, leaves);
        }
        visiting.add(id);
        opCount[0]++;
        try {
            if (inst.args.length == 1) {
                Expr a = buildFromSsaTrunc(all, inst.args[0], truncBits, visiting, leafIdx, leaves, opCount, maxNodes, treeBudget, depth + 1);
                if (a == null) return null;
                return new EUn(inst.kind == FunctionSsa.Kind.NOT ? UnOp.NOT : UnOp.NEG, a);
            }
            if (inst.args.length == 2) {
                Expr a = buildFromSsaTrunc(all, inst.args[0], truncBits, visiting, leafIdx, leaves, opCount, maxNodes, treeBudget, depth + 1);
                Expr b = buildFromSsaTrunc(all, inst.args[1], truncBits, visiting, leafIdx, leaves, opCount, maxNodes, treeBudget, depth + 1);
                if (a == null || b == null) return null;
                BinOp op = switch (inst.kind) {
                    case ADD -> BinOp.ADD;
                    case SUB -> BinOp.SUB;
                    case MUL -> BinOp.MUL;
                    case AND -> BinOp.AND;
                    case OR -> BinOp.OR;
                    case XOR -> BinOp.XOR;
                    default -> null;
                };
                return (op != null) ? new EBin(op, a, b) : null;
            }
            return null;
        } finally {
            visiting.remove(id);
        }
    }

    // --- Orchestrated Simplification Pipeline ---

    private static Result simplifyInternal(Expr root, int bits, List<String> varNames, List<Integer> leaves) {
        int origCost = astCost(root);
        int numVars = maxVarIdx(root) + 1;
        String[] names = buildVarNameArray(root, varNames, numVars);
        List<long[]> probes = buildCmovProbes(root, numVars, bits);
        long deadlineNanos = System.nanoTime() + 10_000_000L;

        // Provable AST-cost lower bound: any expression with k genuinely active variables has cost >= max(1, 2*k - 1)
        int minPossibleCost = 1;
        if (numVars > 0 && numVars <= MAX_VARS) {
            int activeCount = findActiveVars(root, numVars, bits).size();
            minPossibleCost = Math.max(1, 2 * activeCount - 1);
        }

        Expr best = foldAffineComposition(root, bits);
        if (astCost(best) >= origCost || (numVars <= MAX_VARS && !verifyEquivalent(root, best, bits, numVars, probes))) {
            best = root;
        }
        int bestCost = astCost(best);

        // If AST is very large, run MsynthOracle top-down first so E-Graph starts compact
        if (astSize(best) > 80 && numVars <= MAX_VARS && bestCost > minPossibleCost) {
            Expr pre = MsynthOracle.simplifyWithOracle(best, bits, probes);
            if (astCost(pre) < bestCost && verifyEquivalent(root, pre, bits, numVars, probes)) {
                best = pre;
                bestCost = astCost(best);
            }
        }

        // Phase 1: Equality Saturation E-Graph Round 0
        int totalMerged = 0;
        int totalConstants = 0;
        boolean needMoreRounds = false;
        if (bestCost > minPossibleCost) {
            EGraph eg = new EGraph(bits, numVars, names, DEFAULT_MAX_NODES, minPossibleCost);
            int rootClass = eg.addExpr(best);
            eg.saturate(DEFAULT_MAX_ITERS, rootClass, deadlineNanos);
            totalMerged += eg.eclassesMerged;
            totalConstants += eg.constantsHarvested;
            Expr extracted = eg.extractBest(rootClass);
            int extCost = astCost(extracted);
            if (extCost < bestCost && (numVars > MAX_VARS || verifyEquivalent(root, extracted, bits, numVars, probes))) {
                best = extracted;
                bestCost = extCost;
                needMoreRounds = (bestCost > minPossibleCost) && (eg.hitBudget || eg.hitIterLimit);
            }
        }

        // Phase 2: MsynthOracle Top-Down Largest-Subexpression-First Reduction (fast ~0.15ms)
        if (bestCost > minPossibleCost && numVars <= MAX_VARS) {
            Expr oracleBest = MsynthOracle.simplifyWithOracle(best, bits, probes);
            int oracleCost = astCost(oracleBest);
            if (oracleCost < bestCost && verifyEquivalent(root, oracleBest, bits, numVars, probes)) {
                best = oracleBest;
                bestCost = oracleCost;
                needMoreRounds = bestCost > minPossibleCost;
            }
        }

        // Phase 3: Non-Linear Polynomial / Affine-Composition / Linear-MBA Fallback (fast ~0.05ms)
        if (bestCost > Math.max(2, minPossibleCost) && numVars <= MAX_VARS) {
            Expr poly = tryPolynomialAndMbaFallback(best, bits, numVars, names, probes);
            if (poly != null && astCost(poly) < bestCost && verifyEquivalent(root, poly, bits, numVars, probes)) {
                best = poly;
                bestCost = astCost(best);
            }
        }

        // Phase 4: Periodic Full E-Graph Resets (rounds 1..maxResets-1) when budget/oracle opened new room
        for (int round = 1; round < DEFAULT_MAX_RESETS && needMoreRounds
                && bestCost > minPossibleCost && System.nanoTime() < deadlineNanos; round++) {
            EGraph eg = new EGraph(bits, numVars, names, DEFAULT_MAX_NODES, minPossibleCost);
            int rootClass = eg.addExpr(best);
            eg.saturate(DEFAULT_MAX_ITERS, rootClass, deadlineNanos);
            totalMerged += eg.eclassesMerged;
            totalConstants += eg.constantsHarvested;
            Expr extracted = eg.extractBest(rootClass);
            int extCost = astCost(extracted);
            if (extCost < bestCost && (numVars > MAX_VARS || verifyEquivalent(root, extracted, bits, numVars, probes))) {
                best = extracted;
                bestCost = extCost;
                needMoreRounds = (bestCost > minPossibleCost) && (eg.hitBudget || eg.hitIterLimit);
                if (bestCost > minPossibleCost && numVars <= MAX_VARS) {
                    Expr postOracle = MsynthOracle.simplifyWithOracle(best, bits, probes);
                    if (astCost(postOracle) < bestCost && verifyEquivalent(root, postOracle, bits, numVars, probes)) {
                        best = postOracle;
                        bestCost = astCost(best);
                    }
                }
            } else {
                break;
            }
        }

        // Final cleanup pass for trivial affine composition & constant folding
        Expr cleaned = foldAffineComposition(best, bits);
        if (astCost(cleaned) < bestCost && (numVars > MAX_VARS || verifyEquivalent(root, cleaned, bits, numVars, probes))) {
            best = cleaned;
            bestCost = astCost(best);
        }

        List<String> nameList = Arrays.asList(names);
        String disp = render(best, nameList, bits);
        List<Integer> outLeaves = (leaves != null) ? leaves : List.of();
        return new Result(best, origCost, bestCost, totalMerged, totalConstants, disp, outLeaves);
    }

    // --- Affine Composition Folding (`a1 * (a2 * x + b2) + b1`, modular inverses) ---

    private record AffineView(Expr core, long scale, long offset) {}

    private static AffineView decomposeAffine(Expr e, int bits) {
        return switch (e) {
            case EConst(long v) -> new AffineView(null, 0L, mask(v, bits));
            case EUn(UnOp op, Expr a) -> {
                if (op == UnOp.NEG) {
                    AffineView inner = decomposeAffine(a, bits);
                    yield new AffineView(inner.core, mask(-inner.scale, bits), mask(-inner.offset, bits));
                }
                if (op == UnOp.NOT) {
                    AffineView inner = decomposeAffine(a, bits);
                    if (inner.core != null && (inner.scale != 1L || inner.offset != 0L)) {
                        // ~ (s*x + o) = -(s*x + o) - 1
                        yield new AffineView(inner.core, mask(-inner.scale, bits), mask(-inner.offset - 1L, bits));
                    }
                }
                yield new AffineView(e, 1L, 0L);
            }
            case EBin(BinOp op, Expr a, Expr b) -> switch (op) {
                case ADD -> {
                    if (b instanceof EConst(long k)) {
                        AffineView l = decomposeAffine(a, bits);
                        yield new AffineView(l.core, l.scale, mask(l.offset + k, bits));
                    }
                    if (a instanceof EConst(long k)) {
                        AffineView r = decomposeAffine(b, bits);
                        yield new AffineView(r.core, r.scale, mask(r.offset + k, bits));
                    }
                    yield new AffineView(e, 1L, 0L);
                }
                case SUB -> {
                    if (b instanceof EConst(long k)) {
                        AffineView l = decomposeAffine(a, bits);
                        yield new AffineView(l.core, l.scale, mask(l.offset - k, bits));
                    }
                    if (a instanceof EConst(long k)) {
                        AffineView r = decomposeAffine(b, bits);
                        yield new AffineView(r.core, mask(-r.scale, bits), mask(k - r.offset, bits));
                    }
                    yield new AffineView(e, 1L, 0L);
                }
                case MUL -> {
                    if (b instanceof EConst(long k)) {
                        AffineView l = decomposeAffine(a, bits);
                        yield new AffineView(l.core, mask(l.scale * k, bits), mask(l.offset * k, bits));
                    }
                    if (a instanceof EConst(long k)) {
                        AffineView r = decomposeAffine(b, bits);
                        yield new AffineView(r.core, mask(r.scale * k, bits), mask(r.offset * k, bits));
                    }
                    yield new AffineView(e, 1L, 0L);
                }
                default -> new AffineView(e, 1L, 0L);
            };
            default -> new AffineView(e, 1L, 0L);
        };
    }

    private static Expr buildAffineExpr(Expr core, long scale, long offset, int bits) {
        long s = mask(scale, bits);
        long o = mask(offset, bits);
        if (core == null || s == 0L) return new EConst(o);

        long m1 = mask(-1L, bits);
        Expr scaled;
        if (s == 1L) {
            scaled = core;
        } else if (s == m1) {
            scaled = new EUn(UnOp.NEG, core);
        } else {
            long negS = mask(-s, bits);
            if (negS > 1L && negS <= 0xFFFFL) {
                scaled = new EUn(UnOp.NEG, new EBin(BinOp.MUL, new EConst(negS), core));
            } else {
                scaled = new EBin(BinOp.MUL, new EConst(s), core);
            }
        }
        if (o == 0L) return scaled;
        if (s == m1 && o == m1) return new EUn(UnOp.NOT, core);
        long negO = mask(-o, bits);
        if (negO > 0L && negO <= 0xFFFFL) {
            return new EBin(BinOp.SUB, scaled, new EConst(negO));
        }
        if (s == m1) {
            return new EBin(BinOp.SUB, new EConst(o), core);
        }
        return new EBin(BinOp.ADD, scaled, new EConst(o));
    }

    private static Expr foldAffineComposition(Expr e, int bits) {
        Expr recursed = switch (e) {
            case EConst(long v) -> new EConst(mask(v, bits));
            case EVar _ -> e;
            case EUn(UnOp op, Expr a) -> {
                Expr na = foldAffineComposition(a, bits);
                if (na instanceof EConst(long v)) yield new EConst(evalUn(op, v, bits));
                yield new EUn(op, na);
            }
            case ECast(CastOp op, Expr a) -> {
                Expr na = foldAffineComposition(a, bits);
                if (na instanceof EConst(long v)) yield new EConst(evalCast(op, v, bits));
                yield new ECast(op, na);
            }
            case EBin(BinOp op, Expr a, Expr b) -> {
                Expr na = foldAffineComposition(a, bits);
                Expr nb = foldAffineComposition(b, bits);
                if (na instanceof EConst(long va) && nb instanceof EConst(long vb)) {
                    yield new EConst(evalBin(op, va, vb, bits));
                }
                yield new EBin(op, na, nb);
            }
            case ECmov(Expr c, Expr t, Expr f) -> {
                Expr nc = foldAffineComposition(c, bits);
                Expr nt = foldAffineComposition(t, bits);
                Expr nf = foldAffineComposition(f, bits);
                if (nc instanceof EConst(long vc)) yield (vc != 0L) ? nt : nf;
                if (nt.equals(nf)) yield nt;
                yield new ECmov(nc, nt, nf);
            }
        };

        AffineView av = decomposeAffine(recursed, bits);
        if (av.core == null || !av.core.equals(recursed)) {
            Expr rebuilt = buildAffineExpr(av.core, av.scale, av.offset, bits);
            if (astCost(rebuilt) < astCost(recursed)) return rebuilt;
        }
        return recursed;
    }

    // --- Non-Linear Polynomial & Linear-MBA Fallback ---

    private static Expr tryPolynomialAndMbaFallback(Expr expr, int bits, int numVars, String[] names, List<long[]> probes) {
        if (numVars <= 0 || numVars > MAX_VARS) return null;

        // 1. Check constant across all 32 vectors
        long[] fullObs = evalVectors(expr, numVars, bits);
        boolean allEq = true;
        for (int t = 1; t < NUM_VECS; t++) {
            if (fullObs[t] != fullObs[0]) { allEq = false; break; }
        }
        if (allEq) {
            Expr c = new EConst(fullObs[0]);
            return verifyEquivalent(expr, c, bits, numVars, probes) ? c : null;
        }

        // 2. Active variable pruning via bit-flip sensitivity
        List<Integer> active = findActiveVars(expr, numVars, bits);
        if (active.isEmpty()) {
            Expr c = new EConst(fullObs[0]);
            return verifyEquivalent(expr, c, bits, numVars, probes) ? c : null;
        }
        if (active.size() > 3) return null;

        int ak = active.size();
        int idxA = active.get(0);
        int idxB = ak >= 2 ? active.get(1) : -1;
        int idxC = ak >= 3 ? active.get(2) : -1;
        Expr varA = new EVar(idxA, names[idxA]);
        Expr varB = idxB >= 0 ? new EVar(idxB, names[idxB]) : null;
        Expr varC = idxC >= 0 ? new EVar(idxC, names[idxC]) : null;

        long[] evalRow = new long[numVars];
        if (ak == 1) {
            // 1-var quadratic c2*a^2 + c1*a + c0 (subsumes a*a, affine c1*a+c0, modular-inverse composition)
            long f0 = evalAt1(expr, evalRow, idxA, 0L, bits);
            long f1 = evalAt1(expr, evalRow, idxA, 1L, bits);
            long f2 = evalAt1(expr, evalRow, idxA, 2L, bits);
            Expr quad = solveQuadratic1(varA, f0, f1, f2, bits);
            if (quad != null && verifyEquivalent(expr, quad, bits, numVars, probes)) return quad;
            return null;
        }

        if (ak == 2) {
            // 2-var degree-2 polynomial: c_aa*a^2 + c_bb*b^2 + c_ab*a*b + c_a*a + c_b*b + c0
            // Covers: a*b, (a+b)^2, (a-b)^2, (a+b)*(a-b), c*a*b + c1*a + c2*b + c0, affine c1*a + c2*b + c0
            long f00 = evalAt2(expr, evalRow, idxA, idxB, 0L, 0L, bits);
            long f10 = evalAt2(expr, evalRow, idxA, idxB, 1L, 0L, bits);
            long f20 = evalAt2(expr, evalRow, idxA, idxB, 2L, 0L, bits);
            long f01 = evalAt2(expr, evalRow, idxA, idxB, 0L, 1L, bits);
            long f02 = evalAt2(expr, evalRow, idxA, idxB, 0L, 2L, bits);
            long f11 = evalAt2(expr, evalRow, idxA, idxB, 1L, 1L, bits);

            Expr poly2 = solvePoly2(varA, varB, f00, f10, f20, f01, f02, f11, bits);
            if (poly2 != null && verifyEquivalent(expr, poly2, bits, numVars, probes)) return poly2;

            // 2-var linear MBA (Möbius over {0,1}^2 -> c0 + c1*a + c2*b + c3*(a&b))
            Expr mba2 = solveMobius2(varA, varB, f00, f10, f01, f11, bits);
            if (mba2 != null && verifyEquivalent(expr, mba2, bits, numVars, probes)) return mba2;
            return null;
        }

        // ak == 3: 3-var Möbius linear MBA (a+b+c, a^b^c, a|b|c, a&b&c, affine c1*a + c2*b + c3*c + c0)
        long[] f = new long[8];
        for (int m = 0; m < 8; m++) {
            Arrays.fill(evalRow, 0L);
            evalRow[idxA] = m & 1L;
            evalRow[idxB] = (m >>> 1) & 1L;
            evalRow[idxC] = (m >>> 2) & 1L;
            f[m] = evalExpr(expr, evalRow, bits);
        }
        Expr mba3 = solveMobius3(varA, varB, varC, f, bits);
        if (mba3 != null && verifyEquivalent(expr, mba3, bits, numVars, probes)) return mba3;
        return null;
    }

    private static List<Integer> findActiveVars(Expr expr, int numVars, int bits) {
        List<Integer> active = new ArrayList<>();
        long[] row = new long[Math.max(1, numVars)];
        long[] flipMasks = {~0L, 0x5555555555555555L, 1L, 0x80000001L};
        for (int v = 0; v < numVars; v++) {
            boolean sensitive = false;
            outer:
            for (int t = 0; t < 16; t++) {
                for (int j = 0; j < numVars; j++) row[j] = mask(VECS[j][t], bits);
                long base = evalExpr(expr, row, bits);
                long orig = row[v];
                for (long fm : flipMasks) {
                    row[v] = mask(orig ^ fm, bits);
                    if (evalExpr(expr, row, bits) != base) { sensitive = true; break outer; }
                }
                row[v] = mask(orig + 1L, bits);
                if (evalExpr(expr, row, bits) != base) { sensitive = true; break outer; }
                row[v] = 0L;
                if (evalExpr(expr, row, bits) != base) { sensitive = true; break outer; }
            }
            if (sensitive) active.add(v);
        }
        return active;
    }

    private static long evalAt1(Expr e, long[] row, int idxA, long a, int bits) {
        Arrays.fill(row, 0L);
        row[idxA] = mask(a, bits);
        return evalExpr(e, row, bits);
    }

    private static long evalAt2(Expr e, long[] row, int idxA, int idxB, long a, long b, int bits) {
        Arrays.fill(row, 0L);
        row[idxA] = mask(a, bits);
        row[idxB] = mask(b, bits);
        return evalExpr(e, row, bits);
    }

    private static long[] solveQuadCoeffs(long f0, long f1, long f2, int bits) {
        long d1 = mask(f1 - f0, bits);
        long d2 = mask(f2 - f1, bits);
        long dd = mask(d2 - d1, bits);
        if ((dd & 1L) != 0L) return null;
        long c2A = dd >>> 1;
        long c1A = mask(d1 - c2A, bits);
        long topBit = 1L << (bits - 1);
        long c2B = mask(c2A | topBit, bits);
        long c1B = mask(d1 - c2B, bits);
        // Choose whichever of the two equivalent mod-2^w pairs has cleaner coefficients
        if (coeffScore(c2B, c1B, bits) < coeffScore(c2A, c1A, bits)) {
            return new long[]{c2B, c1B};
        }
        return new long[]{c2A, c1A};
    }

    private static int coeffScore(long c2, long c1, int bits) {
        return singleCoeffScore(c2, bits) + singleCoeffScore(c1, bits);
    }

    private static int singleCoeffScore(long c, int bits) {
        if (c == 0L) return 0;
        if (c == 1L || c == mask(-1L, bits)) return 1;
        long s = signedVal(c, bits);
        if (s > -65536L && s < 65536L) return 2;
        return 4;
    }

    private static Expr solveQuadratic1(Expr a, long f0, long f1, long f2, int bits) {
        long[] cc = solveQuadCoeffs(f0, f1, f2, bits);
        if (cc == null) return null;
        long c2 = cc[0], c1 = cc[1], c0 = f0;
        if (c2 == 0L) {
            return buildAffineExpr(a, c1, c0, bits);
        }
        // Check perfect square (a + k)^2 = a^2 + 2*k*a + k^2
        if (c2 == 1L && (c1 & 1L) == 0L) {
            long kA = c1 >>> 1;
            long kB = mask(kA | (1L << (bits - 1)), bits);
            long k = (mask(kB * kB, bits) == c0 && singleCoeffScore(kB, bits) < singleCoeffScore(kA, bits)) ? kB : kA;
            if (mask(k * k, bits) == c0 && k != 0L) {
                Expr base = buildAffineExpr(a, 1L, k, bits);
                return new EBin(BinOp.MUL, base, base);
            }
        }
        Expr acc = null;
        acc = addPolyTerm(acc, c2, new EBin(BinOp.MUL, a, a), bits);
        acc = addPolyTerm(acc, c1, a, bits);
        acc = addConstTerm(acc, c0, bits);
        return acc;
    }

    private static Expr solvePoly2(
        Expr a, Expr b,
        long f00, long f10, long f20, long f01, long f02, long f11,
        int bits
    ) {
        long[] ca = solveQuadCoeffs(f00, f10, f20, bits);
        long[] cb = solveQuadCoeffs(f00, f01, f02, bits);
        if (ca == null || cb == null) return null;
        long caa = ca[0], c1 = ca[1];
        long cbb = cb[0], c2 = cb[1];
        long cab = mask(f11 - f10 - f01 + f00, bits);
        long c0 = f00;
        long m1 = mask(-1L, bits);
        long two = mask(2L, bits);
        long neg2 = mask(-2L, bits);

        // Factored compact quadratic identities: (a + b)^2, (a - b)^2, (a + b)*(a - b)
        if (c1 == 0L && c2 == 0L && c0 == 0L) {
            if (caa == 1L && cbb == 1L && cab == two) {
                Expr s = new EBin(BinOp.ADD, a, b);
                return new EBin(BinOp.MUL, s, s);
            }
            if (caa == 1L && cbb == 1L && cab == neg2) {
                Expr d = new EBin(BinOp.SUB, a, b);
                return new EBin(BinOp.MUL, d, d);
            }
            if (caa == 1L && cbb == m1 && cab == 0L) {
                return new EBin(BinOp.MUL, new EBin(BinOp.ADD, a, b), new EBin(BinOp.SUB, a, b));
            }
        }
        // Factored bilinear (a + k2)*(b + k1) = a*b + k1*a + k2*b + k1*k2
        if (caa == 0L && cbb == 0L && cab == 1L && c1 != 0L && c2 != 0L && mask(c1 * c2, bits) == c0) {
            Expr fa = buildAffineExpr(a, 1L, c2, bits);
            Expr fb = buildAffineExpr(b, 1L, c1, bits);
            return new EBin(BinOp.MUL, fa, fb);
        }

        Expr acc = null;
        acc = addPolyTerm(acc, caa, new EBin(BinOp.MUL, a, a), bits);
        acc = addPolyTerm(acc, cab, new EBin(BinOp.MUL, a, b), bits);
        acc = addPolyTerm(acc, cbb, new EBin(BinOp.MUL, b, b), bits);
        acc = addPolyTerm(acc, c1, a, bits);
        acc = addPolyTerm(acc, c2, b, bits);
        acc = addConstTerm(acc, c0, bits);
        return acc;
    }

    private static Expr solveMobius2(Expr a, Expr b, long f00, long f10, long f01, long f11, int bits) {
        long c0 = f00;
        long c1 = mask(f10 - f00, bits);
        long c2 = mask(f01 - f00, bits);
        long c3 = mask(f11 - f10 - f01 + f00, bits);
        long m1 = mask(-1L, bits);
        long m2 = mask(-2L, bits);

        if (c3 == 0L) {
            Expr acc = null;
            acc = addPolyTerm(acc, c1, a, bits);
            acc = addPolyTerm(acc, c2, b, bits);
            return addConstTerm(acc, c0, bits);
        }
        // Clean scaled Boolean/XOR/OR/AND forms: k*(a^b)+c0, k*(a|b)+c0, k*(a&b)+c0, a&~b, ~a&b
        if (c1 == c2 && c3 == mask(-2L * c1, bits)) {
            return buildAffineExpr(new EBin(BinOp.XOR, a, b), c1, c0, bits);
        }
        if (c1 == c2 && c3 == mask(-c1, bits)) {
            return buildAffineExpr(new EBin(BinOp.OR, a, b), c1, c0, bits);
        }
        if (c1 == 0L && c2 == 0L) {
            return buildAffineExpr(new EBin(BinOp.AND, a, b), c3, c0, bits);
        }
        if (c2 == 0L && c3 == mask(-c1, bits)) {
            return buildAffineExpr(new EBin(BinOp.AND, a, new EUn(UnOp.NOT, b)), c1, c0, bits);
        }
        if (c1 == 0L && c3 == mask(-c2, bits)) {
            return buildAffineExpr(new EBin(BinOp.AND, new EUn(UnOp.NOT, a), b), c2, c0, bits);
        }
        if (c0 == m1 && c1 == m1 && c2 == m1 && c3 == 1L) {
            return new EUn(UnOp.NOT, new EBin(BinOp.OR, a, b));
        }
        if (c0 == m1 && c1 == 0L && c2 == 0L && c3 == m1) {
            return new EUn(UnOp.NOT, new EBin(BinOp.AND, a, b));
        }
        if (c0 == m1 && c1 == m1 && c2 == m1 && c3 == 2L) {
            return new EUn(UnOp.NOT, new EBin(BinOp.XOR, a, b));
        }
        if (c1 == 1L && c2 == 1L && c3 == m2) {
            return addConstTerm(new EBin(BinOp.XOR, a, b), c0, bits);
        }
        return null;
    }

    private static Expr solveMobius3(Expr a, Expr b, Expr c, long[] f, int bits) {
        long[] coef = f.clone();
        for (int bit = 0; bit < 3; bit++) {
            for (int m = 0; m < 8; m++) {
                if ((m & (1 << bit)) != 0) {
                    coef[m] = mask(coef[m] - coef[m ^ (1 << bit)], bits);
                }
            }
        }
        long m1 = mask(-1L, bits);
        long m2 = mask(-2L, bits);
        if (coef[3] == 0L && coef[5] == 0L && coef[6] == 0L && coef[7] == 0L) {
            Expr acc = null;
            acc = addPolyTerm(acc, coef[1], a, bits);
            acc = addPolyTerm(acc, coef[2], b, bits);
            acc = addPolyTerm(acc, coef[4], c, bits);
            return addConstTerm(acc, coef[0], bits);
        }
        if (coef[1] == 1L && coef[2] == 1L && coef[4] == 1L
            && coef[3] == m2 && coef[5] == m2 && coef[6] == m2 && coef[7] == 4L) {
            return addConstTerm(new EBin(BinOp.XOR, new EBin(BinOp.XOR, a, b), c), coef[0], bits);
        }
        if (coef[1] == 1L && coef[2] == 1L && coef[4] == 1L
            && coef[3] == m1 && coef[5] == m1 && coef[6] == m1 && coef[7] == 1L) {
            return addConstTerm(new EBin(BinOp.OR, new EBin(BinOp.OR, a, b), c), coef[0], bits);
        }
        if (coef[1] == 0L && coef[2] == 0L && coef[4] == 0L
            && coef[3] == 0L && coef[5] == 0L && coef[6] == 0L && coef[7] == 1L) {
            return addConstTerm(new EBin(BinOp.AND, new EBin(BinOp.AND, a, b), c), coef[0], bits);
        }
        return null;
    }

    private static Expr addPolyTerm(Expr acc, long coeff, Expr term, int bits) {
        long c = mask(coeff, bits);
        if (c == 0L) return acc;
        long m1 = mask(-1L, bits);
        if (c == 1L) {
            return (acc == null) ? term : new EBin(BinOp.ADD, acc, term);
        }
        if (c == m1) {
            return (acc == null) ? new EUn(UnOp.NEG, term) : new EBin(BinOp.SUB, acc, term);
        }
        long neg = mask(-c, bits);
        if (acc != null && neg > 0L && neg <= 0xFFFFL) {
            Expr scaled = (neg == 1L) ? term : new EBin(BinOp.MUL, new EConst(neg), term);
            return new EBin(BinOp.SUB, acc, scaled);
        }
        Expr scaled = new EBin(BinOp.MUL, new EConst(c), term);
        return (acc == null) ? scaled : new EBin(BinOp.ADD, acc, scaled);
    }

    private static Expr addConstTerm(Expr acc, long c0, int bits) {
        long c = mask(c0, bits);
        if (acc == null) return new EConst(c);
        if (c == 0L) return acc;
        long neg = mask(-c, bits);
        if (neg > 0L && neg <= 0xFFFFL) {
            return new EBin(BinOp.SUB, acc, new EConst(neg));
        }
        return new EBin(BinOp.ADD, acc, new EConst(c));
    }

    // =========================================================================
    // Engine 1: Equality Saturation E-Graph (Favaro & Blazytko 2022)
    // =========================================================================

    private static final class EGraph {
        private static final byte TAG_CONST = 0;
        private static final byte TAG_VAR   = 1;
        private static final byte TAG_UN    = 2;
        private static final byte TAG_BIN   = 3;
        private static final byte TAG_CAST  = 4;
        private static final byte TAG_CMOV  = 5;

        private static final UnOp[] UN_OPS = UnOp.values();
        private static final BinOp[] BIN_OPS = BinOp.values();
        private static final CastOp[] CAST_OPS = CastOp.values();

        private static final class ENode {
            final byte tag;
            final byte op;
            final long imm;
            final int a;
            final int b;
            final int c;
            final int hash;

            ENode(byte tag, byte op, long imm, int a, int b, int c) {
                this.tag = tag;
                this.op = op;
                this.imm = imm;
                this.a = a;
                this.b = b;
                this.c = c;
                int h = tag * 31 + op;
                h = h * 31 + Long.hashCode(imm);
                h = h * 31 + a;
                h = h * 31 + b;
                h = h * 31 + c;
                this.hash = h;
            }

            @Override
            public int hashCode() { return hash; }

            @Override
            public boolean equals(Object o) {
                if (this == o) return true;
                if (!(o instanceof ENode n)) return false;
                return tag == n.tag && op == n.op && imm == n.imm && a == n.a && b == n.b && c == n.c;
            }

            int opCost() {
                return switch (tag) {
                    case TAG_CONST, TAG_VAR -> 1;
                    case TAG_UN -> 1;
                    case TAG_CAST -> 2;
                    case TAG_CMOV -> 2;
                    case TAG_BIN -> switch (BIN_OPS[op]) {
                        case ADD, SUB, AND, OR, XOR -> 1;
                        case MUL, SHL, LSHR -> 2;
                    };
                    default -> 1;
                };
            }
        }

        private record ParentRef(ENode node, int eclass) {}

        private final int bits;
        private final boolean canEval;
        private final String[] varNames;
        private final int maxNodes;
        private final int minPossibleCost;
        private final long allOnes;

        private int[] parent;
        private int numClasses;
        private int nodesCreated;
        private int iterNodeCap;
        private final ArrayList<ArrayList<ENode>> classNodes = new ArrayList<>();
        private final ArrayList<ArrayList<ParentRef>> classParents = new ArrayList<>();
        private final ArrayList<long[]> classSigs = new ArrayList<>();
        private final ArrayList<Long> classSigHashes = new ArrayList<>();
        private final ArrayList<Boolean> classIsConst = new ArrayList<>();
        private final ArrayList<Long> classConstVal = new ArrayList<>();
        private final ArrayList<Boolean> classIsVar = new ArrayList<>();
        private final ArrayList<Boolean> classCmovUnsampled = new ArrayList<>();
        private final Map<ENode, Integer> hashcons = new HashMap<>(1024);
        private final ArrayDeque<ParentRef> repairQueue = new ArrayDeque<>();
        private final Set<Integer> dirtyClasses = new HashSet<>();
        private final Map<Integer, Integer> varClasses = new HashMap<>();
        private int lastLearnedClasses;

        int eclassesMerged;
        int constantsHarvested;
        boolean hitBudget;
        boolean hitIterLimit;

        EGraph(int bits, int numVars, String[] varNames, int maxNodes, int minPossibleCost) {
            this.bits = bits;
            this.canEval = numVars <= MAX_VARS;
            this.varNames = varNames;
            this.maxNodes = maxNodes;
            this.minPossibleCost = minPossibleCost;
            this.allOnes = mask(-1L, bits);
            this.parent = new int[Math.max(256, maxNodes / 2)];
            this.iterNodeCap = maxNodes;
        }

        private boolean stopAdding() {
            return hitBudget || nodesCreated >= iterNodeCap;
        }

        private static boolean isCommutative(BinOp op) {
            return switch (op) {
                case ADD, MUL, AND, OR, XOR -> true;
                case SUB, SHL, LSHR -> false;
            };
        }

        int find(int id) {
            int r = id;
            while (parent[r] != r) r = parent[r];
            int cur = id;
            while (parent[cur] != r) {
                int nxt = parent[cur];
                parent[cur] = r;
                cur = nxt;
            }
            return r;
        }

        private ENode canonicalize(ENode n) {
            return switch (n.tag) {
                case TAG_CONST, TAG_VAR -> n;
                case TAG_UN, TAG_CAST -> {
                    int ca = find(n.a);
                    yield (ca == n.a) ? n : new ENode(n.tag, n.op, 0L, ca, -1, -1);
                }
                case TAG_BIN -> {
                    int ca = find(n.a);
                    int cb = find(n.b);
                    if (isCommutative(BIN_OPS[n.op]) && ca > cb) {
                        int tmp = ca; ca = cb; cb = tmp;
                    }
                    yield (ca == n.a && cb == n.b) ? n : new ENode(TAG_BIN, n.op, 0L, ca, cb, -1);
                }
                case TAG_CMOV -> {
                    int ca = find(n.a);
                    int cb = find(n.b);
                    int cc = find(n.c);
                    yield (ca == n.a && cb == n.b && cc == n.c) ? n : new ENode(TAG_CMOV, (byte) 0, 0L, ca, cb, cc);
                }
                default -> n;
            };
        }

        private int addNode(ENode raw) {
            ENode n = canonicalize(raw);
            Integer existing = hashcons.get(n);
            if (existing != null) return find(existing);

            int id = numClasses++;
            if (id >= parent.length) {
                parent = Arrays.copyOf(parent, parent.length * 2);
            }
            parent[id] = id;
            var nlist = new ArrayList<ENode>(2);
            nlist.add(n);
            classNodes.add(nlist);
            classParents.add(new ArrayList<>(2));

            long[] sig = null;
            long sh = 0L;
            boolean isC = (n.tag == TAG_CONST);
            long cVal = isC ? n.imm : 0L;
            boolean unsampled = false;

            if (canEval) {
                sig = evalNodeSig(n);
                sh = hashSig(sig);
                if (!isC) {
                    boolean eq = true;
                    long v0 = sig[0];
                    for (int i = 1; i < NUM_VECS; i++) {
                        if (sig[i] != v0) { eq = false; break; }
                    }
                    if (eq) {
                        isC = true;
                        cVal = v0;
                    }
                }
                unsampled = computeCmovUnsampled(n, sig);
            }
            classSigs.add(sig);
            classSigHashes.add(sh);
            classIsConst.add(isC);
            classConstVal.add(cVal);
            classIsVar.add(n.tag == TAG_VAR);
            classCmovUnsampled.add(unsampled);

            hashcons.put(n, id);
            nodesCreated++;
            if (nodesCreated >= maxNodes) hitBudget = true;

            registerParent(n, id);
            if (n.tag == TAG_VAR) varClasses.putIfAbsent((int) n.imm, id);
            return id;
        }

        private boolean computeCmovUnsampled(ENode n, long[] sig) {
            return switch (n.tag) {
                case TAG_CONST, TAG_VAR -> false;
                case TAG_UN, TAG_CAST -> classCmovUnsampled.get(n.a);
                case TAG_BIN -> classCmovUnsampled.get(n.a) || classCmovUnsampled.get(n.b);
                case TAG_CMOV -> {
                    if (classCmovUnsampled.get(n.a) || classCmovUnsampled.get(n.b) || classCmovUnsampled.get(n.c)) {
                        yield true;
                    }
                    if (classIsConst.get(n.a)) yield false;
                    long[] csig = classSigs.get(n.a);
                    boolean hasZero = false;
                    boolean hasNonZero = false;
                    for (int i = 0; i < NUM_VECS; i++) {
                        if (csig[i] == 0L) hasZero = true;
                        else hasNonZero = true;
                    }
                    if (hasZero && hasNonZero) yield false;
                    // Condition was always non-zero (or always zero) without being constant: guard unless branches match
                    yield !Arrays.equals(classSigs.get(n.b), classSigs.get(n.c));
                }
                default -> false;
            };
        }

        private long[] evalNodeSig(ENode n) {
            long[] out = new long[NUM_VECS];
            switch (n.tag) {
                case TAG_CONST -> Arrays.fill(out, n.imm);
                case TAG_VAR -> {
                    int idx = (int) n.imm;
                    for (int i = 0; i < NUM_VECS; i++) out[i] = mask(VECS[idx][i], bits);
                }
                case TAG_UN -> {
                    UnOp op = UN_OPS[n.op];
                    long[] sa = classSigs.get(n.a);
                    for (int i = 0; i < NUM_VECS; i++) out[i] = evalUn(op, sa[i], bits);
                }
                case TAG_CAST -> {
                    CastOp op = CAST_OPS[n.op];
                    long[] sa = classSigs.get(n.a);
                    for (int i = 0; i < NUM_VECS; i++) out[i] = evalCast(op, sa[i], bits);
                }
                case TAG_BIN -> {
                    BinOp op = BIN_OPS[n.op];
                    long[] sa = classSigs.get(n.a);
                    long[] sb = classSigs.get(n.b);
                    for (int i = 0; i < NUM_VECS; i++) out[i] = evalBin(op, sa[i], sb[i], bits);
                }
                case TAG_CMOV -> {
                    long[] sc = classSigs.get(n.a);
                    long[] st = classSigs.get(n.b);
                    long[] sf = classSigs.get(n.c);
                    for (int i = 0; i < NUM_VECS; i++) out[i] = (sc[i] != 0L) ? st[i] : sf[i];
                }
                default -> {}
            }
            return out;
        }

        private void registerParent(ENode n, int eclass) {
            var ref = new ParentRef(n, eclass);
            switch (n.tag) {
                case TAG_UN, TAG_CAST -> classParents.get(n.a).add(ref);
                case TAG_BIN -> {
                    classParents.get(n.a).add(ref);
                    if (n.b != n.a) classParents.get(n.b).add(ref);
                }
                case TAG_CMOV -> {
                    classParents.get(n.a).add(ref);
                    if (n.b != n.a) classParents.get(n.b).add(ref);
                    if (n.c != n.a && n.c != n.b) classParents.get(n.c).add(ref);
                }
                default -> {}
            }
        }

        int addConst(long v) { return addNode(new ENode(TAG_CONST, (byte) 0, mask(v, bits), -1, -1, -1)); }
        int addVar(int idx) { return addNode(new ENode(TAG_VAR, (byte) 0, idx, -1, -1, -1)); }
        int addUn(UnOp op, int a) { return addNode(new ENode(TAG_UN, (byte) op.ordinal(), 0L, a, -1, -1)); }
        int addBin(BinOp op, int a, int b) { return addNode(new ENode(TAG_BIN, (byte) op.ordinal(), 0L, a, b, -1)); }
        int addCast(CastOp op, int a) { return addNode(new ENode(TAG_CAST, (byte) op.ordinal(), 0L, a, -1, -1)); }
        int addCmov(int c, int t, int f) { return addNode(new ENode(TAG_CMOV, (byte) 0, 0L, c, t, f)); }

        int addExpr(Expr e) {
            return switch (e) {
                case EConst(long val) -> addConst(val);
                case EVar(int idx, _) -> addVar(idx);
                case EUn(UnOp op, Expr a) -> addUn(op, addExpr(a));
                case EBin(BinOp op, Expr a, Expr b) -> addBin(op, addExpr(a), addExpr(b));
                case ECast(CastOp op, Expr a) -> addCast(op, addExpr(a));
                case ECmov(Expr c, Expr t, Expr f) -> addCmov(addExpr(c), addExpr(t), addExpr(f));
            };
        }

        int union(int id1, int id2) {
            int r1 = find(id1);
            int r2 = find(id2);
            if (r1 == r2) return r1;
            // Union-by-parent-size so only the smaller class's parents need congruence repair (O(N log N)!)
            if (classParents.get(r1).size() < classParents.get(r2).size()) {
                int tmp = r1; r1 = r2; r2 = tmp;
            }
            parent[r2] = r1;
            classNodes.get(r1).addAll(classNodes.get(r2));
            classNodes.get(r2).clear();

            // Only r2's parents had a child ID change (r2 -> r1); enqueue them for congruence repair!
            var r2Parents = classParents.get(r2);
            if (!r2Parents.isEmpty()) {
                repairQueue.addAll(r2Parents);
                r2Parents.clear();
            }

            if (!classIsConst.get(r1) && classIsConst.get(r2)) {
                classIsConst.set(r1, true);
                classConstVal.set(r1, classConstVal.get(r2));
            }
            if (!classIsVar.get(r1) && classIsVar.get(r2)) {
                classIsVar.set(r1, true);
            }
            if (classCmovUnsampled.get(r1) && !classCmovUnsampled.get(r2)) {
                classCmovUnsampled.set(r1, false);
            }
            eclassesMerged++;
            dirtyClasses.add(r1);
            return r1;
        }

        void rebuild() {
            if (repairQueue.isEmpty() && dirtyClasses.isEmpty()) return;
            while (!repairQueue.isEmpty()) {
                ParentRef pr = repairQueue.poll();
                ENode oldNode = pr.node;
                ENode cn = canonicalize(oldNode);
                int ec = find(pr.eclass);
                if (!oldNode.equals(cn)) {
                    Integer mapped = hashcons.get(oldNode);
                    if (mapped != null && find(mapped) == ec) {
                        hashcons.remove(oldNode);
                    }
                }
                dirtyClasses.add(ec);
                Integer prev = hashcons.get(cn);
                if (prev != null && find(prev) != ec) {
                    ec = union(prev, ec);
                }
                int merged = find(ec);
                hashcons.put(cn, merged);
                // Re-register repaired canonical parent on its canonical children
                registerParent(cn, merged);
            }
            // Canonicalize, prune collapsed const/var classes, and deduplicate dirty live classes
            for (int c : dirtyClasses) {
                int r = find(c);
                var list = classNodes.get(r);
                if (list.isEmpty()) continue;
                if (classIsConst.get(r)) {
                    ENode cn = new ENode(TAG_CONST, (byte) 0, classConstVal.get(r), -1, -1, -1);
                    list.clear();
                    list.add(cn);
                    hashcons.put(cn, r);
                    continue;
                }
                if (classIsVar.get(r)) {
                    ENode vn = null;
                    for (ENode n : list) if (n.tag == TAG_VAR) { vn = n; break; }
                    if (vn != null) {
                        list.clear();
                        list.add(vn);
                        hashcons.put(vn, r);
                        continue;
                    }
                }
                if (list.size() > 1) {
                    Set<ENode> seen = new LinkedHashSet<>(Math.min(list.size(), MAX_NODES_PER_CLASS) * 2);
                    for (ENode n : list) {
                        ENode cn = canonicalize(n);
                        if (seen.size() < MAX_NODES_PER_CLASS || cn.tag <= TAG_UN) {
                            seen.add(cn);
                        }
                        hashcons.put(cn, r);
                    }
                    list.clear();
                    list.addAll(seen);
                } else {
                    ENode cn = canonicalize(list.get(0));
                    list.set(0, cn);
                    hashcons.put(cn, r);
                }
            }
            dirtyClasses.clear();
        }

        private boolean isRootAlreadyOptimal(int rootClass) {
            int r = find(rootClass);
            if (classIsConst.get(r) || classIsVar.get(r)) return true;
            if (minPossibleCost <= 3) {
                for (ENode raw : classNodes.get(r)) {
                    ENode n = canonicalize(raw);
                    if (n.tag == TAG_CONST || n.tag == TAG_VAR) return true;
                    if ((n.tag == TAG_UN || n.tag == TAG_CAST)
                        && (classIsVar.get(n.a) || classIsConst.get(n.a))) return true;
                    if (n.tag == TAG_BIN
                        && (classIsVar.get(n.a) || classIsConst.get(n.a))
                        && (classIsVar.get(n.b) || classIsConst.get(n.b))) {
                        return true;
                    }
                }
                return false;
            }
            // For k >= 3 active vars (minPossibleCost >= 5), check quick bottom-up bound on rootClass
            return computeRootMinCost(r) <= minPossibleCost;
        }

        private int computeRootMinCost(int root) {
            int[] best = new int[numClasses];
            final int INF = 1_000_000_000;
            Arrays.fill(best, INF);
            for (int c = 0; c < numClasses; c++) {
                if (parent[c] != c) continue;
                if (classIsConst.get(c) || classIsVar.get(c)) best[c] = 1;
            }
            for (int pass = 0; pass < 6; pass++) {
                boolean changed = false;
                for (int c = 0; c < numClasses; c++) {
                    if (parent[c] != c) continue;
                    for (ENode n : classNodes.get(c)) {
                        int cost = nodeTotalCost(n, best, INF);
                        if (cost < best[c]) {
                            best[c] = cost;
                            changed = true;
                        }
                    }
                }
                if (!changed || best[root] <= minPossibleCost) break;
            }
            return best[root];
        }

        void saturate(int maxIters, int rootClass, long deadlineNanos) {
            for (int iter = 0; iter < maxIters; iter++) {
                int beforeNodes = nodesCreated;
                int beforeMerged = eclassesMerged;
                iterNodeCap = Math.min(maxNodes, nodesCreated + MAX_NEW_NODES_PER_ITER);

                // Step A: Constant folding, identities, cancellations, MBA collapses
                applySimplifyingRules();
                rebuild();

                // Step B: Incremental Learning + Constants Harvesting
                if (canEval) {
                    runIncrementalLearning();
                    rebuild();
                }

                // Early exit if rootClass has reached provable global minimum cost!
                if (isRootAlreadyOptimal(rootClass)) {
                    return;
                }

                if (iter > 0 && System.nanoTime() >= deadlineNanos) {
                    hitIterLimit = true;
                    return;
                }

                // Step C: All 29 Appendix algebraic/bitwise equality saturation rules (per-iter budgeted)
                if (!stopAdding()) {
                    applySaturationRules();
                    rebuild();
                }

                if (nodesCreated == beforeNodes && eclassesMerged == beforeMerged) {
                    return; // Saturated cleanly!
                }
                if (hitBudget) {
                    if (canEval) {
                        runIncrementalLearning();
                        rebuild();
                    }
                    return;
                }
                if (iter == maxIters - 1) {
                    if (canEval) {
                        runIncrementalLearning();
                        rebuild();
                    }
                    hitIterLimit = true;
                }
            }
        }

        private boolean hasConstVal(int eclass, long val) {
            int r = find(eclass);
            return classIsConst.get(r) && classConstVal.get(r) == mask(val, bits);
        }

        private boolean isConstClass(int eclass) {
            return classIsConst.get(find(eclass));
        }

        private long constVal(int eclass) {
            return classConstVal.get(find(eclass));
        }

        private List<Integer> liveRootsSnapshot() {
            List<Integer> roots = new ArrayList<>();
            for (int c = 0; c < numClasses; c++) {
                if (parent[c] == c && !classNodes.get(c).isEmpty()) roots.add(c);
            }
            return roots;
        }

        /** Step A: Constant folding, identity/annihilation/cancellation, cast & cmov simplification, MBA collapses. */
        private void applySimplifyingRules() {
            List<Integer> roots = liveRootsSnapshot();
            for (int c : roots) {
                int root = find(c);
                if (classIsVar.get(root)) continue;
                var nodeList = classNodes.get(root);
                if (classIsConst.get(root)) {
                    if (nodeList.size() != 1 || nodeList.get(0).tag != TAG_CONST) {
                        union(root, addConst(classConstVal.get(root)));
                    }
                    continue;
                }
                ENode[] snap = nodeList.toArray(ENode[]::new);
                int lim = Math.min(snap.length, MAX_NODES_PER_CLASS);
                for (int i = 0; i < lim; i++) {
                    ENode n = canonicalize(snap[i]);
                    switch (n.tag) {
                        case TAG_UN -> applySimplifyingUn(root, UN_OPS[n.op], n.a);
                        case TAG_CAST -> applySimplifyingCast(root, CAST_OPS[n.op], n.a);
                        case TAG_BIN -> applySimplifyingBin(root, BIN_OPS[n.op], n.a, n.b);
                        case TAG_CMOV -> applySimplifyingCmov(root, n.a, n.b, n.c);
                        default -> {}
                    }
                }
            }
        }

        private void applySimplifyingUn(int root, UnOp op, int a) {
            if (isConstClass(a)) {
                union(root, addConst(evalUn(op, constVal(a), bits)));
                return;
            }
            ENode[] aNodes = classNodes.get(a).toArray(ENode[]::new);
            int lim = Math.min(aNodes.length, MAX_CLASS_SCAN);
            for (int i = 0; i < lim; i++) {
                ENode an = canonicalize(aNodes[i]);
                if (op == UnOp.NOT) {
                    // ~~x -> x
                    if (an.tag == TAG_UN && UN_OPS[an.op] == UnOp.NOT) {
                        union(root, an.a);
                    }
                    // ~(-x - 1) -> x, ~(~x + 1) -> x - 1
                    if (an.tag == TAG_BIN && BIN_OPS[an.op] == BinOp.SUB && hasConstVal(an.b, 1L)) {
                        for (ENode subL : limitedNodes(an.a)) {
                            if (subL.tag == TAG_UN && UN_OPS[subL.op] == UnOp.NEG) {
                                union(root, subL.a);
                            }
                        }
                    }
                    if (an.tag == TAG_BIN && BIN_OPS[an.op] == BinOp.ADD) {
                        if (hasConstVal(an.b, 1L)) {
                            for (ENode addL : limitedNodes(an.a)) {
                                if (addL.tag == TAG_UN && UN_OPS[addL.op] == UnOp.NOT) {
                                    union(root, addBin(BinOp.SUB, addL.a, addConst(1L)));
                                }
                            }
                        } else if (hasConstVal(an.a, 1L)) {
                            for (ENode addR : limitedNodes(an.b)) {
                                if (addR.tag == TAG_UN && UN_OPS[addR.op] == UnOp.NOT) {
                                    union(root, addBin(BinOp.SUB, addR.a, addConst(1L)));
                                }
                            }
                        }
                    }
                } else { // NEG
                    // --x -> x
                    if (an.tag == TAG_UN && UN_OPS[an.op] == UnOp.NEG) {
                        union(root, an.a);
                    }
                    // -(x - y) -> y - x
                    if (an.tag == TAG_BIN && BIN_OPS[an.op] == BinOp.SUB && !hitBudget) {
                        union(root, addBin(BinOp.SUB, an.b, an.a));
                    }
                }
            }
        }

        private void applySimplifyingCast(int root, CastOp op, int a) {
            if (isConstClass(a)) {
                union(root, addConst(evalCast(op, constVal(a), bits)));
                return;
            }
            // No-op cast at current width
            int castWidth = switch (op) {
                case ZEXT8, SEXT8, TRUNC8 -> 8;
                case ZEXT16, SEXT16, TRUNC16 -> 16;
                case ZEXT32, SEXT32, TRUNC32 -> 32;
            };
            if (bits <= castWidth) {
                union(root, a);
                return;
            }
            // Idempotent & redundant-width nested casts: cast_w(cast_w2(x)) -> cast_w(x) whenever w2 >= w
            for (ENode an : limitedNodes(a)) {
                if (an.tag == TAG_CAST) {
                    CastOp inner = CAST_OPS[an.op];
                    if (inner == op) {
                        union(root, a);
                    } else {
                        int innerWidth = switch (inner) {
                            case ZEXT8, SEXT8, TRUNC8 -> 8;
                            case ZEXT16, SEXT16, TRUNC16 -> 16;
                            case ZEXT32, SEXT32, TRUNC32 -> 32;
                        };
                        if (innerWidth >= castWidth && !hitBudget) {
                            union(root, addCast(op, an.a));
                        }
                    }
                }
            }
        }

        private void applySimplifyingCmov(int root, int c, int t, int f) {
            if (isConstClass(c)) {
                union(root, constVal(c) != 0L ? t : f);
                return;
            }
            if (t == f) {
                union(root, t);
                return;
            }
            // cmov(c, cmov(c, t2, x), f) -> cmov(c, t2, f)
            for (ENode tn : limitedNodes(t)) {
                if (tn.tag == TAG_CMOV && tn.a == c && !hitBudget) {
                    union(root, addCmov(c, tn.b, f));
                }
            }
            // cmov(c, t, cmov(c, x, f2)) -> cmov(c, t, f2)
            for (ENode fn : limitedNodes(f)) {
                if (fn.tag == TAG_CMOV && fn.a == c && !hitBudget) {
                    union(root, addCmov(c, t, fn.c));
                }
            }
        }

        private void applySimplifyingBin(int root, BinOp op, int a, int b) {
            if (isConstClass(a) && isConstClass(b)) {
                union(root, addConst(evalBin(op, constVal(a), constVal(b), bits)));
                return;
            }
            switch (op) {
                case ADD -> {
                    if (hasConstVal(a, 0L)) { union(root, b); return; }
                    if (hasConstVal(b, 0L)) { union(root, a); return; }
                    // x + (-x) -> 0, x + (~x) -> ~0, ~x + 1 -> -x, x + (-y) -> x - y, (x - y) + y -> x
                    checkAddSimplifications(root, a, b);
                    if (a != b) checkAddSimplifications(root, b, a);
                    // MBA collapses: (x^y) + 2*(x&y) -> x+y, (x|y) + (x&y) -> x+y, (x&~y) + (~x&y) -> x^y
                    checkAddMbaCollapses(root, a, b);
                    if (a != b) checkAddMbaCollapses(root, b, a);
                }
                case SUB -> {
                    if (hasConstVal(b, 0L)) { union(root, a); return; }
                    if (hasConstVal(a, 0L)) { union(root, addUn(UnOp.NEG, b)); return; }
                    if (a == b) { union(root, addConst(0L)); return; }
                    // -x - 1 -> ~x
                    if (hasConstVal(b, 1L)) {
                        for (ENode an : limitedNodes(a)) {
                            if (an.tag == TAG_UN && UN_OPS[an.op] == UnOp.NEG) {
                                union(root, addUn(UnOp.NOT, an.a));
                            }
                        }
                    }
                    // (x + y) - y -> x, x - (x - y) -> y, (x|y) - (x&y) -> x^y, (x|y) - (x^y) -> x&y
                    for (ENode an : limitedNodes(a)) {
                        if (an.tag == TAG_BIN && BIN_OPS[an.op] == BinOp.ADD) {
                            if (an.a == b) union(root, an.b);
                            else if (an.b == b) union(root, an.a);
                        }
                        if (an.tag == TAG_BIN && BIN_OPS[an.op] == BinOp.OR) {
                            for (ENode bn : limitedNodes(b)) {
                                if (bn.tag == TAG_BIN && bn.a == an.a && bn.b == an.b) {
                                    if (BIN_OPS[bn.op] == BinOp.AND) union(root, addBin(BinOp.XOR, an.a, an.b));
                                    else if (BIN_OPS[bn.op] == BinOp.XOR) union(root, addBin(BinOp.AND, an.a, an.b));
                                }
                            }
                        }
                    }
                    for (ENode bn : limitedNodes(b)) {
                        if (bn.tag == TAG_BIN && BIN_OPS[bn.op] == BinOp.SUB && bn.a == a) {
                            union(root, bn.b);
                        }
                    }
                }
                case MUL -> {
                    if (hasConstVal(a, 0L) || hasConstVal(b, 0L)) { union(root, addConst(0L)); return; }
                    if (hasConstVal(a, 1L)) { union(root, b); return; }
                    if (hasConstVal(b, 1L)) { union(root, a); return; }
                    if (hasConstVal(a, allOnes)) { union(root, addUn(UnOp.NEG, b)); return; }
                    if (hasConstVal(b, allOnes)) { union(root, addUn(UnOp.NEG, a)); return; }
                }
                case AND -> {
                    if (hasConstVal(a, 0L) || hasConstVal(b, 0L)) { union(root, addConst(0L)); return; }
                    if (hasConstVal(a, allOnes)) { union(root, b); return; }
                    if (hasConstVal(b, allOnes)) { union(root, a); return; }
                    if (a == b) { union(root, a); return; }
                    // x & ~x -> 0, (x | y) & x -> x, ~x & ~y -> ~(x | y)
                    checkAndSimplifications(root, a, b);
                    if (a != b) checkAndSimplifications(root, b, a);
                }
                case OR -> {
                    if (hasConstVal(a, 0L)) { union(root, b); return; }
                    if (hasConstVal(b, 0L)) { union(root, a); return; }
                    if (hasConstVal(a, allOnes) || hasConstVal(b, allOnes)) { union(root, addConst(allOnes)); return; }
                    if (a == b) { union(root, a); return; }
                    // x | ~x -> ~0, (x & y) | x -> x, ~x | ~y -> ~(x & y), (x&~y)|(~x&y) -> x^y, (x&y)|~(x|y) -> ~(x^y)
                    checkOrSimplifications(root, a, b);
                    if (a != b) checkOrSimplifications(root, b, a);
                }
                case XOR -> {
                    if (hasConstVal(a, 0L)) { union(root, b); return; }
                    if (hasConstVal(b, 0L)) { union(root, a); return; }
                    if (hasConstVal(a, allOnes)) { union(root, addUn(UnOp.NOT, b)); return; }
                    if (hasConstVal(b, allOnes)) { union(root, addUn(UnOp.NOT, a)); return; }
                    if (a == b) { union(root, addConst(0L)); return; }
                    // (x ^ y) ^ y -> x, x ^ ~x -> ~0, (x|y) ^ (x&y) -> x^y
                    checkXorSimplifications(root, a, b);
                    if (a != b) checkXorSimplifications(root, b, a);
                }
                case SHL -> {
                    if (hasConstVal(b, 0L)) { union(root, a); return; }
                    if (hasConstVal(a, 0L)) { union(root, addConst(0L)); return; }
                }
                case LSHR -> {
                    if (hasConstVal(b, 0L)) { union(root, a); return; }
                    if (hasConstVal(a, 0L)) { union(root, addConst(0L)); return; }
                }
            }
        }

        private void checkAddSimplifications(int root, int a, int b) {
            for (ENode an : limitedNodes(a)) {
                if (an.tag == TAG_UN && UN_OPS[an.op] == UnOp.NEG) {
                    if (an.a == b) union(root, addConst(0L));
                    else if (!hitBudget) union(root, addBin(BinOp.SUB, b, an.a)); // b + (-x) -> b - x
                }
                if (an.tag == TAG_UN && UN_OPS[an.op] == UnOp.NOT) {
                    if (an.a == b) union(root, addConst(allOnes));
                    if (hasConstVal(b, 1L)) union(root, addUn(UnOp.NEG, an.a)); // ~x + 1 -> -x
                }
                if (an.tag == TAG_BIN && BIN_OPS[an.op] == BinOp.SUB && an.b == b) {
                    union(root, an.a); // (x - y) + y -> x
                }
            }
        }

        private void checkAddMbaCollapses(int root, int a, int b) {
            ENode[] aList = limitedNodes(a);
            ENode[] bList = limitedNodes(b);
            for (ENode an : aList) {
                if (an.tag != TAG_BIN) continue;
                BinOp aop = BIN_OPS[an.op];
                // (x | y) + (x & y) -> x + y
                if (aop == BinOp.OR) {
                    for (ENode bn : bList) {
                        if (bn.tag == TAG_BIN && BIN_OPS[bn.op] == BinOp.AND && bn.a == an.a && bn.b == an.b) {
                            union(root, addBin(BinOp.ADD, an.a, an.b));
                        }
                    }
                }
                // (x ^ y) + 2*(x & y) -> x + y  (and (x^y) + ((x&y)<<1), (x^y) + ((x&y)+(x&y)))
                if (aop == BinOp.XOR) {
                    for (ENode bn : bList) {
                        int andClass = matchTwice(bn);
                        if (andClass >= 0) {
                            for (ENode inner : limitedNodes(andClass)) {
                                if (inner.tag == TAG_BIN && BIN_OPS[inner.op] == BinOp.AND
                                    && inner.a == an.a && inner.b == an.b) {
                                    union(root, addBin(BinOp.ADD, an.a, an.b));
                                }
                            }
                        }
                    }
                }
                // (x & ~y) + (~x & y) -> x ^ y
                if (aop == BinOp.AND) {
                    for (ENode bn : bList) {
                        if (bn.tag == TAG_BIN && BIN_OPS[bn.op] == BinOp.AND) {
                            tryCollapseDisjointXor(root, an.a, an.b, bn.a, bn.b);
                        }
                    }
                }
            }
        }

        private int matchTwice(ENode n) {
            if (n.tag != TAG_BIN) return -1;
            return switch (BIN_OPS[n.op]) {
                case MUL -> hasConstVal(n.a, 2L) ? n.b : (hasConstVal(n.b, 2L) ? n.a : -1);
                case ADD -> (n.a == n.b) ? n.a : -1;
                case SHL -> hasConstVal(n.b, 1L) ? n.a : -1;
                default -> -1;
            };
        }

        private void checkAndSimplifications(int root, int a, int b) {
            for (ENode an : limitedNodes(a)) {
                if (an.tag == TAG_UN && UN_OPS[an.op] == UnOp.NOT) {
                    if (an.a == b) union(root, addConst(0L)); // ~x & x -> 0
                    for (ENode bn : limitedNodes(b)) {
                        if (bn.tag == TAG_UN && UN_OPS[bn.op] == UnOp.NOT && !hitBudget) {
                            union(root, addUn(UnOp.NOT, addBin(BinOp.OR, an.a, bn.a))); // ~x & ~y -> ~(x | y)
                        }
                    }
                }
                if (an.tag == TAG_BIN && BIN_OPS[an.op] == BinOp.OR && (an.a == b || an.b == b)) {
                    union(root, b); // (x | y) & x -> x
                }
            }
        }

        private void checkOrSimplifications(int root, int a, int b) {
            for (ENode an : limitedNodes(a)) {
                if (an.tag == TAG_UN && UN_OPS[an.op] == UnOp.NOT) {
                    if (an.a == b) union(root, addConst(allOnes)); // ~x | x -> ~0
                    for (ENode bn : limitedNodes(b)) {
                        if (bn.tag == TAG_UN && UN_OPS[bn.op] == UnOp.NOT && !hitBudget) {
                            union(root, addUn(UnOp.NOT, addBin(BinOp.AND, an.a, bn.a))); // ~x | ~y -> ~(x & y)
                        }
                    }
                    // ~(x | y) | (x & y) -> ~(x ^ y)
                    for (ENode inner : limitedNodes(an.a)) {
                        if (inner.tag == TAG_BIN && BIN_OPS[inner.op] == BinOp.OR) {
                            for (ENode bn : limitedNodes(b)) {
                                if (bn.tag == TAG_BIN && BIN_OPS[bn.op] == BinOp.AND
                                    && bn.a == inner.a && bn.b == inner.b && !hitBudget) {
                                    union(root, addUn(UnOp.NOT, addBin(BinOp.XOR, inner.a, inner.b)));
                                }
                            }
                        }
                    }
                }
                if (an.tag == TAG_BIN && BIN_OPS[an.op] == BinOp.AND) {
                    if (an.a == b || an.b == b) union(root, b); // (x & y) | x -> x
                    for (ENode bn : limitedNodes(b)) {
                        if (bn.tag == TAG_BIN && BIN_OPS[bn.op] == BinOp.AND) {
                            tryCollapseDisjointXor(root, an.a, an.b, bn.a, bn.b);
                        }
                    }
                }
            }
        }

        private void tryCollapseDisjointXor(int root, int a1, int a2, int b1, int b2) {
            // Check if (a1, a2) is (x, ~y) and (b1, b2) is (~x, y) in any commutative order
            if ((isNotOf(a2, b2) && isNotOf(b1, a1)) || (isNotOf(a2, b1) && isNotOf(b2, a1))) {
                int y = isNotOf(a2, b2) ? b2 : b1;
                union(root, addBin(BinOp.XOR, a1, y));
            } else if ((isNotOf(a1, b2) && isNotOf(b1, a2)) || (isNotOf(a1, b1) && isNotOf(b2, a2))) {
                int x = isNotOf(a1, b2) ? b2 : b1;
                union(root, addBin(BinOp.XOR, x, a2));
            }
        }

        private boolean isNotOf(int maybeNotX, int x) {
            int rn = find(maybeNotX);
            int rx = find(x);
            for (ENode n : limitedNodes(rn)) {
                if (n.tag == TAG_UN && UN_OPS[n.op] == UnOp.NOT && n.a == rx) return true;
            }
            return false;
        }

        private void checkXorSimplifications(int root, int a, int b) {
            for (ENode an : limitedNodes(a)) {
                if (an.tag == TAG_BIN && BIN_OPS[an.op] == BinOp.XOR) {
                    if (an.a == b) union(root, an.b);
                    else if (an.b == b) union(root, an.a);
                }
                if (an.tag == TAG_UN && UN_OPS[an.op] == UnOp.NOT) {
                    if (an.a == b) union(root, addConst(allOnes)); // ~x ^ x -> ~0
                    else if (!hitBudget) union(root, addUn(UnOp.NOT, addBin(BinOp.XOR, an.a, b))); // ~x ^ y -> ~(x ^ y)
                }
                if (an.tag == TAG_BIN && BIN_OPS[an.op] == BinOp.OR) {
                    for (ENode bn : limitedNodes(b)) {
                        if (bn.tag == TAG_BIN && BIN_OPS[bn.op] == BinOp.AND && bn.a == an.a && bn.b == an.b) {
                            union(root, addBin(BinOp.XOR, an.a, an.b)); // (x|y) ^ (x&y) -> x^y
                        }
                    }
                }
            }
        }

        private ENode[] limitedNodes(int eclass) {
            var list = classNodes.get(find(eclass));
            int n = Math.min(list.size(), MAX_CLASS_SCAN);
            ENode[] out = new ENode[n];
            for (int i = 0; i < n; i++) out[i] = canonicalize(list.get(i));
            return out;
        }

        /** Step C: All 29 Appendix Rewrite Rules (Favaro & Blazytko 2022). */
        private void applySaturationRules() {
            List<Integer> roots = liveRootsSnapshot();
            for (int c : roots) {
                if (stopAdding()) return;
                int root = find(c);
                // Do not expand classes already collapsed to a constant or bare variable
                if (classIsConst.get(root) || classIsVar.get(root)) continue;
                ENode[] snap = limitedNodes(root);
                for (ENode n : snap) {
                    if (stopAdding()) return;
                    switch (n.tag) {
                        case TAG_UN -> applySatUn(root, UN_OPS[n.op], n.a);
                        case TAG_BIN -> applySatBin(root, BIN_OPS[n.op], n.a, n.b);
                        default -> {}
                    }
                }
            }
        }

        private void applySatUn(int root, UnOp op, int a) {
            if (op == UnOp.NOT) {
                for (ENode an : limitedNodes(a)) {
                    if (stopAdding()) return;
                    if (an.tag != TAG_BIN) continue;
                    int x = an.a, y = an.b;
                    switch (BIN_OPS[an.op]) {
                        // ~(x * y) -> (~x * y) + (y - 1)
                        case MUL -> {
                            int t1 = addBin(BinOp.ADD, addBin(BinOp.MUL, addUn(UnOp.NOT, x), y), addBin(BinOp.SUB, y, addConst(1L)));
                            union(root, t1);
                            if (x != y && !stopAdding()) {
                                int t2 = addBin(BinOp.ADD, addBin(BinOp.MUL, addUn(UnOp.NOT, y), x), addBin(BinOp.SUB, x, addConst(1L)));
                                union(root, t2);
                            }
                        }
                        // ~(x + y) -> ~x + (~y + 1)
                        case ADD -> {
                            int ny1 = addBin(BinOp.ADD, addUn(UnOp.NOT, y), addConst(1L));
                            union(root, addBin(BinOp.ADD, addUn(UnOp.NOT, x), ny1));
                        }
                        // ~(x - y) -> ~x - (~y + 1)
                        case SUB -> {
                            int ny1 = addBin(BinOp.ADD, addUn(UnOp.NOT, y), addConst(1L));
                            union(root, addBin(BinOp.SUB, addUn(UnOp.NOT, x), ny1));
                        }
                        // ~(x & y) -> ~x | ~y
                        case AND -> union(root, addBin(BinOp.OR, addUn(UnOp.NOT, x), addUn(UnOp.NOT, y)));
                        // ~(x | y) -> ~x & ~y
                        case OR -> union(root, addBin(BinOp.AND, addUn(UnOp.NOT, x), addUn(UnOp.NOT, y)));
                        // ~(x ^ y) -> (x & y) | ~(x | y)  AND  ~x ^ y
                        case XOR -> {
                            union(root, addBin(BinOp.OR, addBin(BinOp.AND, x, y), addUn(UnOp.NOT, addBin(BinOp.OR, x, y))));
                            if (!stopAdding()) union(root, addBin(BinOp.XOR, addUn(UnOp.NOT, x), y));
                            if (x != y && !stopAdding()) union(root, addBin(BinOp.XOR, x, addUn(UnOp.NOT, y)));
                        }
                        default -> {}
                    }
                }
            } else { // NEG
                // -x -> ~x + 1
                union(root, addBin(BinOp.ADD, addUn(UnOp.NOT, a), addConst(1L)));
                for (ENode an : limitedNodes(a)) {
                    if (stopAdding()) return;
                    if (an.tag != TAG_BIN) continue;
                    switch (BIN_OPS[an.op]) {
                        // -(x * y) -> (-x) * y
                        case MUL -> {
                            union(root, addBin(BinOp.MUL, addUn(UnOp.NEG, an.a), an.b));
                            if (an.a != an.b && !stopAdding()) union(root, addBin(BinOp.MUL, an.a, addUn(UnOp.NEG, an.b)));
                        }
                        // -(x + y) -> (-x) + (-y)
                        case ADD -> union(root, addBin(BinOp.ADD, addUn(UnOp.NEG, an.a), addUn(UnOp.NEG, an.b)));
                        default -> {}
                    }
                }
            }
        }

        private void applySatBin(int root, BinOp op, int a, int b) {
            // Associativity for ADD, MUL, AND, OR, XOR (both directions via commutative canonicalization)
            if (isCommutative(op)) {
                applyAssociativity(root, op, a, b);
                if (a != b && !stopAdding()) applyAssociativity(root, op, b, a);
            }

            switch (op) {
                case ADD -> {
                    // x + x -> 2 * x
                    if (a == b) union(root, addBin(BinOp.MUL, addConst(2L), a));
                    // (x * y) + y -> (x + 1) * y, (-x) + (-y) -> -(x + y), factoring (x*z)+(y*z) -> (x+y)*z
                    applyAddRules(root, a, b);
                    if (a != b && !stopAdding()) applyAddRules(root, b, a);
                    if (!stopAdding()) applyFactoring(root, BinOp.ADD, a, b);
                }
                case SUB -> {
                    // x - y -> x + (-y)
                    union(root, addBin(BinOp.ADD, a, addUn(UnOp.NEG, b)));
                    // (x * y) - y -> (x - 1) * y, y - (x * y) -> (1 - x) * y
                    for (ENode an : limitedNodes(a)) {
                        if (stopAdding()) return;
                        if (an.tag == TAG_BIN && BIN_OPS[an.op] == BinOp.MUL) {
                            if (an.a == b) union(root, addBin(BinOp.MUL, addBin(BinOp.SUB, an.b, addConst(1L)), b));
                            else if (an.b == b) union(root, addBin(BinOp.MUL, addBin(BinOp.SUB, an.a, addConst(1L)), b));
                        }
                    }
                    for (ENode bn : limitedNodes(b)) {
                        if (stopAdding()) return;
                        if (bn.tag == TAG_BIN && BIN_OPS[bn.op] == BinOp.MUL) {
                            if (bn.a == a) union(root, addBin(BinOp.MUL, addBin(BinOp.SUB, addConst(1L), bn.b), a));
                            else if (bn.b == a) union(root, addBin(BinOp.MUL, addBin(BinOp.SUB, addConst(1L), bn.a), a));
                        }
                    }
                    // Factoring: (x * z) - (y * z) -> (x - y) * z
                    if (!stopAdding()) applyFactoring(root, BinOp.SUB, a, b);
                }
                case MUL -> {
                    // 2 * x -> x + x
                    if (hasConstVal(a, 2L)) union(root, addBin(BinOp.ADD, b, b));
                    if (hasConstVal(b, 2L)) union(root, addBin(BinOp.ADD, a, a));
                    // (-x) * y -> -(x * y), distributivity (x+y)*z -> x*z + y*z, (x-y)*z -> x*z - y*z, (x+1)*y -> x*y + y
                    applyMulRules(root, a, b);
                    if (a != b && !stopAdding()) applyMulRules(root, b, a);
                }
                default -> {}
            }
        }

        private void applyAssociativity(int root, BinOp op, int left, int z) {
            byte opOrd = (byte) op.ordinal();
            for (ENode ln : limitedNodes(left)) {
                if (stopAdding()) return;
                if (ln.tag == TAG_BIN && ln.op == opOrd) {
                    int x = ln.a, y = ln.b;
                    // (x op y) op z -> x op (y op z)  and  y op (x op z)
                    union(root, addBin(op, x, addBin(op, y, z)));
                    if (x != y && !stopAdding()) union(root, addBin(op, y, addBin(op, x, z)));
                }
            }
        }

        private void applyAddRules(int root, int a, int b) {
            for (ENode an : limitedNodes(a)) {
                if (stopAdding()) return;
                // (x * y) + y -> (x + 1) * y
                if (an.tag == TAG_BIN && BIN_OPS[an.op] == BinOp.MUL) {
                    if (an.a == b) union(root, addBin(BinOp.MUL, addBin(BinOp.ADD, an.b, addConst(1L)), b));
                    else if (an.b == b) union(root, addBin(BinOp.MUL, addBin(BinOp.ADD, an.a, addConst(1L)), b));
                }
                // (-x) + (-y) -> -(x + y)
                if (an.tag == TAG_UN && UN_OPS[an.op] == UnOp.NEG) {
                    for (ENode bn : limitedNodes(b)) {
                        if (stopAdding()) return;
                        if (bn.tag == TAG_UN && UN_OPS[bn.op] == UnOp.NEG) {
                            union(root, addUn(UnOp.NEG, addBin(BinOp.ADD, an.a, bn.a)));
                        }
                    }
                }
            }
        }

        private void applyMulRules(int root, int a, int z) {
            for (ENode an : limitedNodes(a)) {
                if (stopAdding()) return;
                // (-x) * z -> -(x * z)
                if (an.tag == TAG_UN && UN_OPS[an.op] == UnOp.NEG) {
                    union(root, addUn(UnOp.NEG, addBin(BinOp.MUL, an.a, z)));
                }
                if (an.tag == TAG_BIN) {
                    BinOp aop = BIN_OPS[an.op];
                    // (x + y) * z -> x*z + y*z  (also covers (x + 1) * z -> x*z + z via x*1)
                    if (aop == BinOp.ADD) {
                        union(root, addBin(BinOp.ADD, addBin(BinOp.MUL, an.a, z), addBin(BinOp.MUL, an.b, z)));
                    } else if (aop == BinOp.SUB) {
                        // (x - y) * z -> x*z - y*z
                        union(root, addBin(BinOp.SUB, addBin(BinOp.MUL, an.a, z), addBin(BinOp.MUL, an.b, z)));
                    }
                }
            }
        }

        private void applyFactoring(int root, BinOp addOrSub, int a, int b) {
            ENode[] aList = limitedNodes(a);
            ENode[] bList = limitedNodes(b);
            for (ENode an : aList) {
                if (stopAdding()) return;
                if (an.tag != TAG_BIN || BIN_OPS[an.op] != BinOp.MUL) continue;
                for (ENode bn : bList) {
                    if (stopAdding()) return;
                    if (bn.tag != TAG_BIN || BIN_OPS[bn.op] != BinOp.MUL) continue;
                    if (an.a == bn.a) {
                        union(root, addBin(BinOp.MUL, addBin(addOrSub, an.b, bn.b), an.a));
                    } else if (an.a == bn.b) {
                        union(root, addBin(BinOp.MUL, addBin(addOrSub, an.b, bn.a), an.a));
                    } else if (an.b == bn.a) {
                        union(root, addBin(BinOp.MUL, addBin(addOrSub, an.a, bn.b), an.b));
                    } else if (an.b == bn.b) {
                        union(root, addBin(BinOp.MUL, addBin(addOrSub, an.a, bn.a), an.b));
                    }
                }
            }
        }

        /**
         * Step B/D: Incremental Learning + Constants Harvesting.
         *  1. Merge any two live e-classes with identical 32-vector I/O signatures (full 32-vector verified).
         *  2. Collapse constant e-classes directly to EConst(val).
         *  3. Synthesize 1-var & 2-var canonical ops when matching an existing e-class signature.
         *  4. Harvest unit-cost constants K (up to 32) and synthesize v+k, v-k, k-v, v^k, v*k, v&k, v|k, k1*v+k2.
         */
        private void runIncrementalLearning() {
            List<Integer> roots = liveRootsSnapshot();
            Map<Long, List<Integer>> byHash = new HashMap<>(roots.size() * 2 + 16);
            Set<Long> harvestedSet = new LinkedHashSet<>();

            // 1 & 2: Group by 32-vector signature hash, merge duplicates, collapse constants, collect K
            for (int c : roots) {
                int r = find(c);
                if (classCmovUnsampled.get(r)) continue;
                long[] sig = classSigs.get(r);
                if (sig == null) continue;

                if (classIsConst.get(r)) {
                    long cv = classConstVal.get(r);
                    if (harvestedSet.size() < MAX_HARVESTED_CONSTS) harvestedSet.add(cv);
                    int kClass = addConst(cv);
                    if (find(kClass) != find(r)) union(r, kClass);
                }

                long h = classSigHashes.get(r);
                List<Integer> bucket = byHash.get(h);
                if (bucket == null) {
                    bucket = new ArrayList<>(2);
                    bucket.add(r);
                    byHash.put(h, bucket);
                } else {
                    boolean merged = false;
                    for (int existing : bucket) {
                        int exRoot = find(existing);
                        if (exRoot == find(r)) { merged = true; break; }
                        if (!classCmovUnsampled.get(exRoot) && Arrays.equals(sig, classSigs.get(exRoot))) {
                            union(exRoot, r);
                            merged = true;
                            break;
                        }
                    }
                    if (!merged) bucket.add(r);
                }
            }

            if (harvestedSet.size() > constantsHarvested) {
                constantsHarvested = harvestedSet.size();
            }

            // Active variable e-classes present in the e-graph
            List<Integer> vars = new ArrayList<>(varClasses.keySet());
            Collections.sort(vars);
            if (vars.isEmpty() || hitBudget) return;

            long[] tmp = new long[NUM_VECS];

            // 3. Match canonical 1-var ops (~v, -v, casts) & O(1) direct 1-var affine/xor/mask against existing e-classes
            for (int v : vars) {
                int vc = find(varClasses.get(v));
                long[] sv = classSigs.get(vc);

                // ~v, -v
                for (UnOp uop : UN_OPS) {
                    for (int i = 0; i < NUM_VECS; i++) tmp[i] = evalUn(uop, sv[i], bits);
                    int hit = lookupSig(byHash, tmp);
                    if (hit >= 0 && find(hit) != vc) union(hit, addUn(uop, vc));
                }
                // v * v
                if (byHash.containsKey(hashSig4(mask(sv[0] * sv[0], bits), mask(sv[7] * sv[7], bits),
                        mask(sv[14] * sv[14], bits), mask(sv[31] * sv[31], bits)))) {
                    for (int i = 0; i < NUM_VECS; i++) tmp[i] = mask(sv[i] * sv[i], bits);
                    int hitSq = lookupSig(byHash, tmp);
                    if (hitSq >= 0) union(hitSq, addBin(BinOp.MUL, vc, vc));
                }
                // Casts
                for (CastOp cop : CAST_OPS) {
                    for (int i = 0; i < NUM_VECS; i++) tmp[i] = evalCast(cop, sv[i], bits);
                    int hit = lookupSig(byHash, tmp);
                    if (hit >= 0 && find(hit) != vc) union(hit, addCast(cop, vc));
                }
            }

            // 3b. Match canonical 2-var ops (u+v, u-v, v-u, u*v, u&v, u|v, u^v, u&~v, ~u&v, ~(u&v), ~(u|v), ~(u^v))
            if (vars.size() <= 8) {
                BinOp[] coreOps = {BinOp.ADD, BinOp.SUB, BinOp.MUL, BinOp.AND, BinOp.OR, BinOp.XOR};
                for (int i = 0; i < vars.size() && !hitBudget; i++) {
                    int vi = vars.get(i), ci = find(varClasses.get(vi));
                    long[] si = classSigs.get(ci);
                    for (int j = i + 1; j < vars.size() && !hitBudget; j++) {
                        int vj = vars.get(j), cj = find(varClasses.get(vj));
                        long[] sj = classSigs.get(cj);
                        for (BinOp bop : coreOps) {
                            for (int t = 0; t < NUM_VECS; t++) tmp[t] = evalBin(bop, si[t], sj[t], bits);
                            int hit = lookupSig(byHash, tmp);
                            if (hit >= 0) union(hit, addBin(bop, ci, cj));
                        }
                        // vj - vi
                        for (int t = 0; t < NUM_VECS; t++) tmp[t] = evalBin(BinOp.SUB, sj[t], si[t], bits);
                        int hitSub = lookupSig(byHash, tmp);
                        if (hitSub >= 0) union(hitSub, addBin(BinOp.SUB, cj, ci));
                        // vi & ~vj
                        for (int t = 0; t < NUM_VECS; t++) tmp[t] = mask(si[t] & ~sj[t], bits);
                        int hitAnb = lookupSig(byHash, tmp);
                        if (hitAnb >= 0) union(hitAnb, addBin(BinOp.AND, ci, addUn(UnOp.NOT, cj)));
                        // ~vi & vj
                        for (int t = 0; t < NUM_VECS; t++) tmp[t] = mask(~si[t] & sj[t], bits);
                        int hitNab = lookupSig(byHash, tmp);
                        if (hitNab >= 0) union(hitNab, addBin(BinOp.AND, addUn(UnOp.NOT, ci), cj));
                        // ~(vi & vj), ~(vi | vj), ~(vi ^ vj)
                        for (BinOp bop : new BinOp[]{BinOp.AND, BinOp.OR, BinOp.XOR}) {
                            for (int t = 0; t < NUM_VECS; t++) tmp[t] = mask(~evalBin(bop, si[t], sj[t], bits), bits);
                            int hitN = lookupSig(byHash, tmp);
                            if (hitN >= 0) union(hitN, addUn(UnOp.NOT, addBin(bop, ci, cj)));
                        }
                    }
                }
            }

            // 4. Constants Harvesting: synthesize 1-var x 1-const (v+k, v-k, k-v, v^k, v*k, v&k, v|k) via fast 4-point hash
            long[] ks = new long[harvestedSet.size()];
            int ki = 0;
            for (long kv : harvestedSet) ks[ki++] = kv;

            for (int v : vars) {
                if (hitBudget) break;
                int vc = find(varClasses.get(v));
                long[] sv = classSigs.get(vc);
                long sv0 = sv[0], sv7 = sv[7], sv14 = sv[14], sv31 = sv[31];
                for (long k : ks) {
                    if (hitBudget) break;
                    // v + k
                    if (byHash.containsKey(hashSig4(mask(sv0 + k, bits), mask(sv7 + k, bits), mask(sv14 + k, bits), mask(sv31 + k, bits)))) {
                        for (int t = 0; t < NUM_VECS; t++) tmp[t] = mask(sv[t] + k, bits);
                        int h1 = lookupSig(byHash, tmp);
                        if (h1 >= 0) union(h1, addBin(BinOp.ADD, vc, addConst(k)));
                    }
                    // v - k
                    if (byHash.containsKey(hashSig4(mask(sv0 - k, bits), mask(sv7 - k, bits), mask(sv14 - k, bits), mask(sv31 - k, bits)))) {
                        for (int t = 0; t < NUM_VECS; t++) tmp[t] = mask(sv[t] - k, bits);
                        int h2 = lookupSig(byHash, tmp);
                        if (h2 >= 0) union(h2, addBin(BinOp.SUB, vc, addConst(k)));
                    }
                    // k - v
                    if (byHash.containsKey(hashSig4(mask(k - sv0, bits), mask(k - sv7, bits), mask(k - sv14, bits), mask(k - sv31, bits)))) {
                        for (int t = 0; t < NUM_VECS; t++) tmp[t] = mask(k - sv[t], bits);
                        int h3 = lookupSig(byHash, tmp);
                        if (h3 >= 0) union(h3, addBin(BinOp.SUB, addConst(k), vc));
                    }
                    // v ^ k
                    if (byHash.containsKey(hashSig4(mask(sv0 ^ k, bits), mask(sv7 ^ k, bits), mask(sv14 ^ k, bits), mask(sv31 ^ k, bits)))) {
                        for (int t = 0; t < NUM_VECS; t++) tmp[t] = mask(sv[t] ^ k, bits);
                        int h4 = lookupSig(byHash, tmp);
                        if (h4 >= 0) union(h4, addBin(BinOp.XOR, vc, addConst(k)));
                    }
                    // v * k
                    if (byHash.containsKey(hashSig4(mask(sv0 * k, bits), mask(sv7 * k, bits), mask(sv14 * k, bits), mask(sv31 * k, bits)))) {
                        for (int t = 0; t < NUM_VECS; t++) tmp[t] = mask(sv[t] * k, bits);
                        int h5 = lookupSig(byHash, tmp);
                        if (h5 >= 0) union(h5, addBin(BinOp.MUL, vc, addConst(k)));
                    }
                    // v & k
                    if (byHash.containsKey(hashSig4(mask(sv0 & k, bits), mask(sv7 & k, bits), mask(sv14 & k, bits), mask(sv31 & k, bits)))) {
                        for (int t = 0; t < NUM_VECS; t++) tmp[t] = mask(sv[t] & k, bits);
                        int h6 = lookupSig(byHash, tmp);
                        if (h6 >= 0) union(h6, addBin(BinOp.AND, vc, addConst(k)));
                    }
                    // v | k
                    if (byHash.containsKey(hashSig4(mask(sv0 | k, bits), mask(sv7 | k, bits), mask(sv14 | k, bits), mask(sv31 | k, bits)))) {
                        for (int t = 0; t < NUM_VECS; t++) tmp[t] = mask(sv[t] | k, bits);
                        int h7 = lookupSig(byHash, tmp);
                        if (h7 >= 0) union(h7, addBin(BinOp.OR, vc, addConst(k)));
                    }
                }
            }

            // 4b. O(1) direct 1-var affine (k1*v + k2) & bitwise constant (v^k, v&k, v|k) discovery on newly added classes
            int startIdx = lastLearnedClasses;
            lastLearnedClasses = numClasses;
            for (int c : roots) {
                if (hitBudget) break;
                if (c < startIdx) continue;
                int r = find(c);
                if (classIsConst.get(r) || classIsVar.get(r) || classCmovUnsampled.get(r)) continue;
                long[] sig = classSigs.get(r);
                if (sig == null) continue;

                for (int v : vars) {
                    int vc = find(varClasses.get(v));
                    long[] sv = classSigs.get(vc);
                    // Affine k1*v + k2: row 0 has v==0 -> k2 = sig[0]; row 7 has v==1 -> k1 = sig[7] - k2
                    long k2 = sig[0];
                    long k1 = mask(sig[7] - k2, bits);
                    if (mask(k1 * sv[14] + k2, bits) == sig[14]) {
                        boolean ok = true;
                        for (int t = 0; t < NUM_VECS; t++) {
                            if (mask(k1 * sv[t] + k2, bits) != sig[t]) { ok = false; break; }
                        }
                        if (ok) {
                            int synth = synthesizeAffine(vc, k1, k2);
                            union(r, synth);
                            break;
                        }
                    }
                    // v ^ k: row 0 has v==0 -> k = sig[0]
                    long kx = sig[0];
                    if (kx != 0L && mask(sv[14] ^ kx, bits) == sig[14]) {
                        boolean ok = true;
                        for (int t = 0; t < NUM_VECS; t++) {
                            if (mask(sv[t] ^ kx, bits) != sig[t]) { ok = false; break; }
                        }
                        if (ok) {
                            union(r, addBin(BinOp.XOR, vc, addConst(kx)));
                            break;
                        }
                    }
                    // v & k: row 8 has v==-1 -> k = sig[8]
                    long ka = sig[8];
                    if (ka != 0L && ka != allOnes && mask(sv[14] & ka, bits) == sig[14]) {
                        boolean ok = true;
                        for (int t = 0; t < NUM_VECS; t++) {
                            if (mask(sv[t] & ka, bits) != sig[t]) { ok = false; break; }
                        }
                        if (ok) {
                            union(r, addBin(BinOp.AND, vc, addConst(ka)));
                            break;
                        }
                    }
                    // v | k: row 0 has v==0 -> k = sig[0]
                    if (kx != 0L && kx != allOnes && mask(sv[14] | kx, bits) == sig[14]) {
                        boolean ok = true;
                        for (int t = 0; t < NUM_VECS; t++) {
                            if (mask(sv[t] | kx, bits) != sig[t]) { ok = false; break; }
                        }
                        if (ok) {
                            union(r, addBin(BinOp.OR, vc, addConst(kx)));
                            break;
                        }
                    }
                }
            }
        }

        private int synthesizeAffine(int vc, long k1, long k2) {
            long c1 = mask(k1, bits);
            long c2 = mask(k2, bits);
            if (c1 == 0L) return addConst(c2);
            if (c1 == allOnes && c2 == allOnes) return addUn(UnOp.NOT, vc);
            int scaled;
            if (c1 == 1L) {
                scaled = vc;
            } else if (c1 == allOnes) {
                scaled = addUn(UnOp.NEG, vc);
            } else {
                scaled = addBin(BinOp.MUL, addConst(c1), vc);
            }
            if (c2 == 0L) return scaled;
            long negC2 = mask(-c2, bits);
            if (negC2 > 0L && negC2 <= 0xFFFFL) {
                return addBin(BinOp.SUB, scaled, addConst(negC2));
            }
            if (c1 == allOnes) {
                return addBin(BinOp.SUB, addConst(c2), vc);
            }
            return addBin(BinOp.ADD, scaled, addConst(c2));
        }

        private int lookupSig(Map<Long, List<Integer>> byHash, long[] sig) {
            List<Integer> bucket = byHash.get(hashSig(sig));
            if (bucket == null) return -1;
            for (int cid : bucket) {
                int r = find(cid);
                if (!classCmovUnsampled.get(r) && Arrays.equals(sig, classSigs.get(r))) {
                    return r;
                }
            }
            return -1;
        }

        /**
         * Cycle-safe Bellman-Ford / fixed-point minimum-AST-cost extraction.
         * Because every non-leaf opCost >= 1 and leaf cost == 1, strict cost improvement
         * guarantees the chosen `bestNode` pointers form a strictly acyclic tree!
         */
        Expr extractBest(int rootId) {
            int root = find(rootId);
            int[] bestCost = new int[numClasses];
            ENode[] bestNode = new ENode[numClasses];
            final int INF = 1_000_000_000;
            Arrays.fill(bestCost, INF);

            List<Integer> roots = liveRootsSnapshot();
            // Fixed-point relaxation
            boolean changed = true;
            int guard = roots.size() + 4;
            while (changed && guard-- > 0) {
                changed = false;
                for (int c : roots) {
                    int r = find(c);
                    for (ENode n : classNodes.get(r)) {
                        int cost = nodeTotalCost(n, bestCost, INF);
                        if (cost < bestCost[r]) {
                            bestCost[r] = cost;
                            bestNode[r] = n;
                            changed = true;
                        }
                    }
                }
            }

            Set<Integer> visiting = new HashSet<>();
            return materialize(root, bestNode, visiting);
        }

        private int nodeTotalCost(ENode n, int[] bestCost, int inf) {
            return switch (n.tag) {
                case TAG_CONST, TAG_VAR -> 1;
                case TAG_UN, TAG_CAST -> {
                    int ca = bestCost[find(n.a)];
                    yield (ca >= inf) ? inf : Math.min(inf, n.opCost() + ca);
                }
                case TAG_BIN -> {
                    int ca = bestCost[find(n.a)];
                    int cb = bestCost[find(n.b)];
                    yield (ca >= inf || cb >= inf) ? inf : Math.min(inf, n.opCost() + ca + cb);
                }
                case TAG_CMOV -> {
                    int ca = bestCost[find(n.a)];
                    int cb = bestCost[find(n.b)];
                    int cc = bestCost[find(n.c)];
                    yield (ca >= inf || cb >= inf || cc >= inf) ? inf : Math.min(inf, n.opCost() + ca + cb + cc);
                }
                default -> inf;
            };
        }

        private Expr materialize(int id, ENode[] bestNode, Set<Integer> visiting) {
            int r = find(id);
            ENode n = bestNode[r];
            if (n == null || !visiting.add(r)) {
                // Fallback if unreachable or cycle guard triggered
                return new EConst(classIsConst.get(r) ? classConstVal.get(r) : 0L);
            }
            try {
                return switch (n.tag) {
                    case TAG_CONST -> new EConst(n.imm);
                    case TAG_VAR -> {
                        int idx = (int) n.imm;
                        String nm = (idx >= 0 && idx < varNames.length) ? varNames[idx] : ("v" + idx);
                        yield new EVar(idx, nm);
                    }
                    case TAG_UN -> new EUn(UN_OPS[n.op], materialize(n.a, bestNode, visiting));
                    case TAG_CAST -> new ECast(CAST_OPS[n.op], materialize(n.a, bestNode, visiting));
                    case TAG_BIN -> {
                        BinOp bop = BIN_OPS[n.op];
                        Expr ea = materialize(n.a, bestNode, visiting);
                        Expr eb = materialize(n.b, bestNode, visiting);
                        if (isCommutative(bop)) {
                            // Prefer source variable order (x + y, x * y, x ^ y) and constants on right (left for MUL)
                            boolean swap = false;
                            if (ea instanceof EVar(int ia, _) && eb instanceof EVar(int ib, _) && ia > ib) {
                                swap = true;
                            } else if (bop == BinOp.MUL && eb instanceof EConst && !(ea instanceof EConst)) {
                                swap = true;
                            } else if (bop != BinOp.MUL && ea instanceof EConst && !(eb instanceof EConst)) {
                                swap = true;
                            }
                            if (swap) { Expr t = ea; ea = eb; eb = t; }
                        }
                        yield new EBin(bop, ea, eb);
                    }
                    case TAG_CMOV -> new ECmov(
                        materialize(n.a, bestNode, visiting),
                        materialize(n.b, bestNode, visiting),
                        materialize(n.c, bestNode, visiting));
                    default -> new EConst(0L);
                };
            } finally {
                visiting.remove(r);
            }
        }
    }

    // =========================================================================
    // Engine 2: MsynthOracle (Blazytko 2021)
    // =========================================================================

    static final class MsynthOracle {
        private MsynthOracle() {}

        private record Entry(Expr template, int cost, long[] sig) {}

        private static final class OracleTable {
            final int bits;
            final Map<Long, List<Entry>> byHash = new HashMap<>(1024);

            OracleTable(int bits) {
                this.bits = bits;
                populate();
            }

            private void register(Expr template) {
                long[] sig = evalVectors(template, 3, bits);
                long h = hashSig(sig);
                int cost = astCost(template);
                List<Entry> bucket = byHash.computeIfAbsent(h, _ -> new ArrayList<>(1));
                for (int i = 0; i < bucket.size(); i++) {
                    Entry ex = bucket.get(i);
                    if (Arrays.equals(ex.sig, sig)) {
                        if (cost < ex.cost) bucket.set(i, new Entry(template, cost, sig));
                        return;
                    }
                }
                bucket.add(new Entry(template, cost, sig));
            }

            private void populate() {
                Expr v0 = new EVar(0, "a");
                Expr v1 = new EVar(1, "b");
                Expr v2 = new EVar(2, "c");
                long[] commonConsts = {0L, 1L, mask(-1L, bits), 2L, 0xFFL, 0xFFFFL, 0xFFFFFFFFL};
                Set<Long> constSet = new LinkedHashSet<>();
                for (long k : commonConsts) constSet.add(mask(k, bits));
                long[] consts = new long[constSet.size()];
                int ci = 0;
                for (long k : constSet) consts[ci++] = k;

                // 1. Constants and Variables (lowest cost first)
                for (long k : consts) register(new EConst(k));
                register(v0);
                register(v1);
                register(v2);

                // 2. Unary operations & Bit-Width Casts (1-var)
                for (Expr v : new Expr[]{v0, v1, v2}) {
                    register(new EUn(UnOp.NOT, v));
                    register(new EUn(UnOp.NEG, v));
                }
                // Register canonical casts (ZEXT/SEXT preferred before TRUNC when identical at this width)
                CastOp[] orderedCasts = {
                    CastOp.SEXT8, CastOp.SEXT16, CastOp.SEXT32,
                    CastOp.ZEXT8, CastOp.ZEXT16, CastOp.ZEXT32,
                    CastOp.TRUNC8, CastOp.TRUNC16, CastOp.TRUNC32
                };
                for (CastOp cop : orderedCasts) {
                    register(new ECast(cop, v0));
                    register(new ECast(cop, v1));
                    register(new EUn(UnOp.NOT, new ECast(cop, v0)));
                    register(new EUn(UnOp.NEG, new ECast(cop, v0)));
                    register(new ECast(cop, new EUn(UnOp.NOT, v0)));
                    register(new ECast(cop, new EUn(UnOp.NEG, v0)));
                }

                // 3. 1-var x common constants & shifts
                for (long k : consts) {
                    Expr ek = new EConst(k);
                    register(new EBin(BinOp.ADD, v0, ek));
                    register(new EBin(BinOp.SUB, v0, ek));
                    register(new EBin(BinOp.SUB, ek, v0));
                    register(new EBin(BinOp.XOR, v0, ek));
                    register(new EBin(BinOp.AND, v0, ek));
                    register(new EBin(BinOp.OR, v0, ek));
                    register(new EBin(BinOp.MUL, ek, v0));
                    register(new EBin(BinOp.ADD, v1, ek));
                    register(new EBin(BinOp.SUB, v1, ek));
                    register(new EBin(BinOp.XOR, v1, ek));
                    register(new EBin(BinOp.AND, v1, ek));
                    register(new EBin(BinOp.OR, v1, ek));
                    register(new EBin(BinOp.MUL, ek, v1));
                }
                int[] shifts = {1, 2, 3, 4, 7, 8, 15, 16, 24, 31, 32, 48, 56, 63};
                for (int s : shifts) {
                    if (s >= bits) continue;
                    Expr es = new EConst(s);
                    register(new EBin(BinOp.SHL, v0, es));
                    register(new EBin(BinOp.LSHR, v0, es));
                    register(new EBin(BinOp.SHL, v1, es));
                    register(new EBin(BinOp.LSHR, v1, es));
                }
                register(new EBin(BinOp.MUL, v0, v0));
                register(new EBin(BinOp.MUL, v1, v1));

                // 4. 2-var canonical binary & 2-op bitwise/arithmetic combinations
                for (BinOp bop : BinOp.values()) {
                    register(new EBin(bop, v0, v1));
                    register(new EBin(bop, v1, v0));
                }
                register(new EBin(BinOp.AND, v0, new EUn(UnOp.NOT, v1)));
                register(new EBin(BinOp.AND, new EUn(UnOp.NOT, v0), v1));
                register(new EBin(BinOp.OR, v0, new EUn(UnOp.NOT, v1)));
                register(new EBin(BinOp.OR, new EUn(UnOp.NOT, v0), v1));
                register(new EUn(UnOp.NOT, new EBin(BinOp.AND, v0, v1)));
                register(new EUn(UnOp.NOT, new EBin(BinOp.OR, v0, v1)));
                register(new EUn(UnOp.NOT, new EBin(BinOp.XOR, v0, v1)));
                register(new EUn(UnOp.NEG, new EBin(BinOp.ADD, v0, v1)));
                register(new EUn(UnOp.NOT, new EBin(BinOp.ADD, v0, v1)));
                register(new EUn(UnOp.NOT, new EBin(BinOp.SUB, v0, v1)));
                register(new EUn(UnOp.NOT, new EBin(BinOp.SUB, v1, v0)));
                Expr sum01 = new EBin(BinOp.ADD, v0, v1);
                Expr dif01 = new EBin(BinOp.SUB, v0, v1);
                register(new EBin(BinOp.MUL, sum01, sum01));
                register(new EBin(BinOp.MUL, dif01, dif01));
                register(new EBin(BinOp.MUL, sum01, dif01));
                for (long k : new long[]{1L, mask(-1L, bits), 2L}) {
                    Expr ek = new EConst(k);
                    register(new EBin(BinOp.ADD, sum01, ek));
                    register(new EBin(BinOp.ADD, new EBin(BinOp.XOR, v0, v1), ek));
                    register(new EBin(BinOp.ADD, new EBin(BinOp.AND, v0, v1), ek));
                    register(new EBin(BinOp.ADD, new EBin(BinOp.OR, v0, v1), ek));
                }

                // 5. 2-var bit-width cast combinations
                CastOp[] mainCasts = {CastOp.ZEXT8, CastOp.ZEXT16, CastOp.ZEXT32, CastOp.SEXT8, CastOp.SEXT16, CastOp.SEXT32};
                BinOp[] castBinOps = {BinOp.ADD, BinOp.SUB, BinOp.XOR, BinOp.AND, BinOp.OR, BinOp.MUL};
                for (CastOp cop : mainCasts) {
                    Expr c0 = new ECast(cop, v0);
                    Expr c1 = new ECast(cop, v1);
                    for (BinOp bop : castBinOps) {
                        register(new ECast(cop, new EBin(bop, v0, v1)));
                        register(new EBin(bop, c0, c1));
                        register(new EBin(bop, v0, c1));
                        register(new EBin(bop, c0, v1));
                    }
                }

                // 6. Conditional Select ECmov (1-var, 2-var, and 3-var OLLVM cmov MBA patterns)
                for (long k1 : consts) {
                    for (long k2 : consts) {
                        if (k1 == k2) continue;
                        register(new ECmov(v0, new EConst(k1), new EConst(k2)));
                    }
                    register(new ECmov(v0, v0, new EConst(k1)));
                    register(new ECmov(v0, new EConst(k1), v0));
                }
                long[] smallConsts = {0L, 1L, mask(-1L, bits), 2L};
                for (long k : smallConsts) {
                    Expr ek = new EConst(k);
                    register(new ECmov(v0, v1, ek));
                    register(new ECmov(v0, ek, v1));
                    register(new ECmov(v1, v0, ek));
                    register(new ECmov(v1, ek, v0));
                }
                register(new ECmov(v0, v0, v1));
                register(new ECmov(v0, v1, v0));
                register(new ECmov(v1, v0, v1));
                register(new ECmov(v1, v1, v0));
                register(new ECmov(v0, new EUn(UnOp.NOT, v1), v1));
                register(new ECmov(v0, v1, new EUn(UnOp.NOT, v1)));
                register(new ECmov(v0, new EUn(UnOp.NEG, v1), v1));
                register(new ECmov(v0, v1, new EUn(UnOp.NEG, v1)));
                register(new ECmov(new EBin(BinOp.AND, v0, new EConst(1L)), v1, new EConst(0L)));
                register(new ECmov(new EBin(BinOp.AND, v0, new EConst(1L)), new EConst(0L), v1));
                register(new ECmov(new EBin(BinOp.SUB, v0, v1), new EConst(1L), new EConst(0L)));
                register(new ECmov(new EBin(BinOp.SUB, v0, v1), new EConst(0L), new EConst(1L)));

                // 7. 3-var canonical & all 6 permutations of cmov(c, t, f)
                register(new ECmov(v0, v1, v2));
                register(new ECmov(v0, v2, v1));
                register(new ECmov(v1, v0, v2));
                register(new ECmov(v1, v2, v0));
                register(new ECmov(v2, v0, v1));
                register(new ECmov(v2, v1, v0));
                Expr[] vs = {v0, v1, v2};
                for (int i = 0; i < 3; i++) {
                    Expr condBit = new EBin(BinOp.AND, vs[i], new EConst(1L));
                    int j = (i + 1) % 3, k = (i + 2) % 3;
                    register(new ECmov(condBit, vs[j], vs[k]));
                    register(new ECmov(condBit, vs[k], vs[j]));
                }
                register(new EBin(BinOp.ADD, new EBin(BinOp.ADD, v0, v1), v2));
                register(new EBin(BinOp.XOR, new EBin(BinOp.XOR, v0, v1), v2));
                register(new EBin(BinOp.OR, new EBin(BinOp.OR, v0, v1), v2));
                register(new EBin(BinOp.AND, new EBin(BinOp.AND, v0, v1), v2));
            }

            Expr lookup(long[] sig) {
                List<Entry> bucket = byHash.get(hashSig(sig));
                if (bucket == null) return null;
                for (Entry e : bucket) {
                    if (Arrays.equals(e.sig, sig)) return e.template;
                }
                return null;
            }
        }

        // Lazy static holder (built once on first access for 32-bit & 64-bit; 8/16-bit on demand)
        private static final class Holder32 { static final OracleTable TABLE = new OracleTable(32); }
        private static final class Holder64 { static final OracleTable TABLE = new OracleTable(64); }
        private static final class Holder16 { static final OracleTable TABLE = new OracleTable(16); }
        private static final class Holder8  { static final OracleTable TABLE = new OracleTable(8); }

        private static OracleTable tableFor(int bits) {
            return switch (bits) {
                case 8 -> Holder8.TABLE;
                case 16 -> Holder16.TABLE;
                case 32 -> Holder32.TABLE;
                default -> Holder64.TABLE;
            };
        }

        /** Top-down largest-subexpression-first oracle simplification loop to fixpoint. */
        static Expr simplifyWithOracle(Expr e, int bits) {
            if (e == null) return null;
            int w = normalizeBits(bits);
            int numVars = maxVarIdx(e) + 1;
            List<long[]> probes = buildCmovProbes(e, numVars, w);
            return simplifyWithOracle(e, w, probes);
        }

        static Expr simplifyWithOracle(Expr e, int bits, List<long[]> probes) {
            if (e == null) return null;
            int w = normalizeBits(bits);
            OracleTable table = tableFor(w);
            Expr cur = e;
            int maxPasses = 32;

            for (int pass = 0; pass < maxPasses; pass++) {
                List<SubNode> subs = new ArrayList<>();
                collectSubexpressions(cur, subs);
                // Largest subexpressions first (top-down!)
                subs.sort((a, b) -> Integer.compare(b.size, a.size));

                boolean replaced = false;
                for (SubNode sn : subs) {
                    if (sn.size <= 1) break;
                    Expr rep = querySubexpression(sn.expr, table, w, probes);
                    if (rep != null && astCost(rep) < astCost(sn.expr)) {
                        Expr next = replaceSubtree(cur, sn.expr, rep);
                        if (!next.equals(cur) && astCost(next) < astCost(cur)) {
                            cur = next;
                            replaced = true;
                            break;
                        }
                    }
                }
                if (!replaced) break;
            }
            return cur;
        }

        private record SubNode(Expr expr, int size) {}

        private static void collectSubexpressions(Expr e, List<SubNode> out) {
            Set<Expr> seen = new LinkedHashSet<>();
            collectRec(e, seen, out);
        }

        private static int collectRec(Expr e, Set<Expr> seen, List<SubNode> out) {
            int sz = switch (e) {
                case EConst _, EVar _ -> 1;
                case EUn(_, Expr a) -> 1 + collectRec(a, seen, out);
                case ECast(_, Expr a) -> 1 + collectRec(a, seen, out);
                case EBin(_, Expr a, Expr b) -> 1 + collectRec(a, seen, out) + collectRec(b, seen, out);
                case ECmov(Expr c, Expr t, Expr f) ->
                    1 + collectRec(c, seen, out) + collectRec(t, seen, out) + collectRec(f, seen, out);
            };
            if (sz > 1 && seen.add(e)) {
                out.add(new SubNode(e, sz));
            }
            return sz;
        }

        private static Expr replaceSubtree(Expr cur, Expr target, Expr replacement) {
            if (cur.equals(target)) return replacement;
            return switch (cur) {
                case EConst _, EVar _ -> cur;
                case EUn(UnOp op, Expr a) -> {
                    Expr na = replaceSubtree(a, target, replacement);
                    yield (na == a) ? cur : new EUn(op, na);
                }
                case ECast(CastOp op, Expr a) -> {
                    Expr na = replaceSubtree(a, target, replacement);
                    yield (na == a) ? cur : new ECast(op, na);
                }
                case EBin(BinOp op, Expr a, Expr b) -> {
                    Expr na = replaceSubtree(a, target, replacement);
                    Expr nb = replaceSubtree(b, target, replacement);
                    yield (na == a && nb == b) ? cur : new EBin(op, na, nb);
                }
                case ECmov(Expr c, Expr t, Expr f) -> {
                    Expr nc = replaceSubtree(c, target, replacement);
                    Expr nt = replaceSubtree(t, target, replacement);
                    Expr nf = replaceSubtree(f, target, replacement);
                    yield (nc == c && nt == t && nf == f) ? cur : new ECmov(nc, nt, nf);
                }
            };
        }

        private static void collectDistinctVars(Expr e, List<EVar> out, Set<Integer> seenIdx) {
            switch (e) {
                case EConst _ -> {}
                case EVar v -> { if (seenIdx.add(v.idx())) out.add(v); }
                case EUn(_, Expr a) -> collectDistinctVars(a, out, seenIdx);
                case ECast(_, Expr a) -> collectDistinctVars(a, out, seenIdx);
                case EBin(_, Expr a, Expr b) -> { collectDistinctVars(a, out, seenIdx); collectDistinctVars(b, out, seenIdx); }
                case ECmov(Expr c, Expr t, Expr f) -> {
                    collectDistinctVars(c, out, seenIdx);
                    collectDistinctVars(t, out, seenIdx);
                    collectDistinctVars(f, out, seenIdx);
                }
            }
        }

        private static Expr substituteVars(Expr template, List<EVar> active) {
            return switch (template) {
                case EConst _ -> template;
                case EVar(int idx, _) -> active.get(idx);
                case EUn(UnOp op, Expr a) -> new EUn(op, substituteVars(a, active));
                case ECast(CastOp op, Expr a) -> new ECast(op, substituteVars(a, active));
                case EBin(BinOp op, Expr a, Expr b) -> new EBin(op, substituteVars(a, active), substituteVars(b, active));
                case ECmov(Expr c, Expr t, Expr f) ->
                    new ECmov(substituteVars(c, active), substituteVars(t, active), substituteVars(f, active));
            };
        }

        private static Expr querySubexpression(Expr sub, OracleTable table, int bits, List<long[]> probes) {
            List<EVar> vars = new ArrayList<>();
            collectDistinctVars(sub, vars, new HashSet<>());
            if (vars.size() > 6) return null;

            int maxIdx = maxVarIdx(sub);
            if (maxIdx >= MAX_VARS) return null;
            int fullVars = maxIdx + 1;

            // Prune dummy/auxiliary variables within sub
            List<EVar> active = new ArrayList<>(vars.size());
            long[] row = new long[Math.max(1, fullVars)];
            long[] flipMasks = {~0L, 0x5555555555555555L, 1L};
            for (EVar v : vars) {
                boolean sens = false;
                outer:
                for (int t = 0; t < 12; t++) {
                    for (int j = 0; j < fullVars; j++) row[j] = mask(VECS[j][t], bits);
                    long base = evalExpr(sub, row, bits);
                    long orig = row[v.idx()];
                    for (long fm : flipMasks) {
                        row[v.idx()] = mask(orig ^ fm, bits);
                        if (evalExpr(sub, row, bits) != base) { sens = true; break outer; }
                    }
                    row[v.idx()] = 0L;
                    if (evalExpr(sub, row, bits) != base) { sens = true; break outer; }
                }
                if (sens) active.add(v);
            }

            if (active.isEmpty()) {
                Arrays.fill(row, 0L);
                Expr c = new EConst(evalExpr(sub, row, bits));
                return verifyEquivalent(sub, c, bits, fullVars, probes) ? c : null;
            }
            if (active.size() > 3) return null;

            // Evaluate sub projected onto canonical oracle slots (VECS[0], VECS[1], VECS[2])
            long[] sig = new long[NUM_VECS];
            for (int t = 0; t < NUM_VECS; t++) {
                Arrays.fill(row, 0L);
                for (int i = 0; i < active.size(); i++) {
                    row[active.get(i).idx()] = mask(VECS[i][t], bits);
                }
                sig[t] = evalExpr(sub, row, bits);
            }

            // 1. Precomputed MsynthOracle table lookup
            Expr tmpl = table.lookup(sig);
            if (tmpl != null) {
                Expr cand = substituteVars(tmpl, active);
                if (astCost(cand) < astCost(sub) && verifyEquivalent(sub, cand, bits, fullVars, probes)) {
                    return cand;
                }
            }

            // 2. Dynamic OLLVM constant/variable cmov synthesis (handles arbitrary 64-bit constants!)
            Expr dynCmov = tryDynamicCmov(sig, active, bits);
            if (dynCmov != null && astCost(dynCmov) < astCost(sub) && verifyEquivalent(sub, dynCmov, bits, fullVars, probes)) {
                return dynCmov;
            }

            // 3. Dynamic 1-var affine / xor / mask for arbitrary constants
            if (active.size() == 1) {
                Expr v0 = active.get(0);
                long k2 = sig[0];
                long k1 = mask(sig[7] - k2, bits);
                boolean okAff = true;
                for (int t = 0; t < NUM_VECS; t++) {
                    if (mask(k1 * mask(VECS[0][t], bits) + k2, bits) != sig[t]) { okAff = false; break; }
                }
                if (okAff) {
                    Expr cand = buildAffineExpr(v0, k1, k2, bits);
                    if (astCost(cand) < astCost(sub) && verifyEquivalent(sub, cand, bits, fullVars, probes)) return cand;
                }
                long kx = sig[0];
                boolean okXor = true;
                for (int t = 0; t < NUM_VECS; t++) {
                    if (mask(mask(VECS[0][t], bits) ^ kx, bits) != sig[t]) { okXor = false; break; }
                }
                if (okXor) {
                    Expr cand = (kx == 0L) ? v0 : new EBin(BinOp.XOR, v0, new EConst(kx));
                    if (astCost(cand) < astCost(sub) && verifyEquivalent(sub, cand, bits, fullVars, probes)) return cand;
                }
            }

            return null;
        }

        /** Detect `cond ? K1 : K2` or `cond ? var : K` / `cond ? K : var` for arbitrary 64-bit constants. */
        private static Expr tryDynamicCmov(long[] sig, List<EVar> active, int bits) {
            int ak = active.size();
            if (ak == 1) {
                long valZero = sig[0];
                long valNonZero = sig[7];
                if (valZero == valNonZero) return new EConst(valZero);
                boolean ok = true;
                for (int t = 0; t < NUM_VECS; t++) {
                    long c = mask(VECS[0][t], bits);
                    long expected = (c != 0L) ? valNonZero : valZero;
                    if (sig[t] != expected) { ok = false; break; }
                }
                if (ok) return new ECmov(active.get(0), new EConst(valNonZero), new EConst(valZero));
                return null;
            }
            if (ak == 2) {
                // Check both orders: active[0] as cond, active[1] as value; and vice versa
                for (int cSlot = 0; cSlot < 2; cSlot++) {
                    int vSlot = 1 - cSlot;
                    // Case A: cond ? val : K
                    boolean hasZero = false;
                    long kZero = 0L;
                    boolean okA = true;
                    for (int t = 0; t < NUM_VECS; t++) {
                        long c = mask(VECS[cSlot][t], bits);
                        long v = mask(VECS[vSlot][t], bits);
                        if (c == 0L) {
                            if (!hasZero) { kZero = sig[t]; hasZero = true; }
                            else if (sig[t] != kZero) { okA = false; break; }
                        } else if (sig[t] != v) {
                            okA = false; break;
                        }
                    }
                    if (okA && hasZero) {
                        return new ECmov(active.get(cSlot), active.get(vSlot), new EConst(kZero));
                    }
                    // Case B: cond ? K : val
                    boolean hasNz = false;
                    long kNz = 0L;
                    boolean okB = true;
                    for (int t = 0; t < NUM_VECS; t++) {
                        long c = mask(VECS[cSlot][t], bits);
                        long v = mask(VECS[vSlot][t], bits);
                        if (c != 0L) {
                            if (!hasNz) { kNz = sig[t]; hasNz = true; }
                            else if (sig[t] != kNz) { okB = false; break; }
                        } else if (sig[t] != v) {
                            okB = false; break;
                        }
                    }
                    if (okB && hasNz) {
                        return new ECmov(active.get(cSlot), new EConst(kNz), active.get(vSlot));
                    }
                }
            }
            return null;
        }
    }

    // =========================================================================
    // Precedence-Aware Clean C Expression Renderer
    // =========================================================================

    private static int precedence(Expr e) {
        return switch (e) {
            case EConst _, EVar _ -> 9;
            case EUn _, ECast _ -> 8;
            case EBin(BinOp op, _, _) -> switch (op) {
                case MUL -> 7;
                case ADD, SUB -> 6;
                case SHL, LSHR -> 5;
                case AND -> 4;
                case XOR -> 3;
                case OR -> 2;
            };
            case ECmov _ -> 1;
        };
    }

    private static String binOpStr(BinOp op) {
        return switch (op) {
            case ADD -> " + ";
            case SUB -> " - ";
            case MUL -> " * ";
            case AND -> " & ";
            case OR -> " | ";
            case XOR -> " ^ ";
            case SHL -> " << ";
            case LSHR -> " >> ";
        };
    }

    private static String castStr(CastOp op) {
        return switch (op) {
            case ZEXT8, TRUNC8 -> "(uint8_t)";
            case ZEXT16, TRUNC16 -> "(uint16_t)";
            case ZEXT32, TRUNC32 -> "(uint32_t)";
            case SEXT8 -> "(int8_t)";
            case SEXT16 -> "(int16_t)";
            case SEXT32 -> "(int32_t)";
        };
    }

    private static String formatConst(long val, int bits) {
        long v = mask(val, bits);
        return (v >= 0L && v <= 9L) ? Long.toString(v) : "0x" + Long.toHexString(v);
    }

    private static void renderRec(Expr e, List<String> varNames, int bits, int parentPrec, StringBuilder sb) {
        int myPrec = precedence(e);
        boolean wrap = myPrec < parentPrec;
        if (wrap) sb.append('(');
        switch (e) {
            case EConst(long val) -> sb.append(formatConst(val, bits));
            case EVar(int idx, String name) -> {
                if (varNames != null && idx >= 0 && idx < varNames.size()
                    && varNames.get(idx) != null && !varNames.get(idx).isEmpty()) {
                    sb.append(varNames.get(idx));
                } else if (name != null && !name.isEmpty()) {
                    sb.append(name);
                } else {
                    sb.append("v").append(idx);
                }
            }
            case EUn(UnOp op, Expr a) -> {
                sb.append(op == UnOp.NOT ? "~" : "-");
                // Guard against emitting "--x" or "~~x"
                boolean needChildParens = (a instanceof EUn(UnOp inner, _) && inner == op);
                if (needChildParens) sb.append('(');
                renderRec(a, varNames, bits, needChildParens ? 0 : myPrec, sb);
                if (needChildParens) sb.append(')');
            }
            case ECast(CastOp op, Expr a) -> {
                sb.append(castStr(op));
                renderRec(a, varNames, bits, myPrec, sb);
            }
            case EBin(BinOp op, Expr a, Expr b) -> {
                renderRec(a, varNames, bits, myPrec, sb);
                sb.append(binOpStr(op));
                boolean nonAssocRight = (op == BinOp.SUB || op == BinOp.SHL || op == BinOp.LSHR);
                renderRec(b, varNames, bits, nonAssocRight ? (myPrec + 1) : myPrec, sb);
            }
            case ECmov(Expr c, Expr t, Expr f) -> {
                renderRec(c, varNames, bits, myPrec + 1, sb);
                sb.append(" ? ");
                renderRec(t, varNames, bits, 0, sb);
                sb.append(" : ");
                renderRec(f, varNames, bits, myPrec, sb);
            }
        }
        if (wrap) sb.append(')');
    }

    // =========================================================================
    // C-Style Expression Parser (supports ~, -, +, *, &, |, ^, <<, >>, ? :, casts)
    // =========================================================================

    private static final class ExprParser {
        final List<String> tokens = new ArrayList<>();
        final List<String> vars;
        final int bits;
        int pos;

        ExprParser(String src, List<String> vars, int bits) {
            this.vars = vars;
            this.bits = bits;
            tokenize(src);
        }

        private void tokenize(String src) {
            int i = 0, len = src.length();
            while (i < len) {
                char c = src.charAt(i);
                if (Character.isWhitespace(c)) { i++; continue; }
                if (c == '<' && i + 1 < len && src.charAt(i + 1) == '<') {
                    tokens.add("<<"); i += 2; continue;
                }
                if (c == '>' && i + 1 < len && src.charAt(i + 1) == '>') {
                    tokens.add(">>"); i += 2; continue;
                }
                if ("+-*&|^~()?:".indexOf(c) >= 0) {
                    tokens.add(String.valueOf(c)); i++; continue;
                }
                if (Character.isLetterOrDigit(c) || c == '_') {
                    int j = i;
                    while (j < len && (Character.isLetterOrDigit(src.charAt(j)) || src.charAt(j) == '_')) j++;
                    tokens.add(src.substring(i, j));
                    i = j;
                    continue;
                }
                throw new IllegalArgumentException("Unexpected character: '" + c + "' at index " + i);
            }
        }

        private boolean peek(String t) { return pos < tokens.size() && tokens.get(pos).equals(t); }
        private String next() {
            if (pos >= tokens.size()) throw new IllegalArgumentException("Unexpected end of expression");
            return tokens.get(pos++);
        }

        private CastOp tryParseCast() {
            if (pos + 2 >= tokens.size()) return null;
            if (!tokens.get(pos).equals("(") || !tokens.get(pos + 2).equals(")")) return null;
            return switch (tokens.get(pos + 1)) {
                case "uint8_t" -> CastOp.ZEXT8;
                case "int8_t" -> CastOp.SEXT8;
                case "uint16_t" -> CastOp.ZEXT16;
                case "int16_t" -> CastOp.SEXT16;
                case "uint32_t" -> CastOp.ZEXT32;
                case "int32_t" -> CastOp.SEXT32;
                default -> null;
            };
        }

        private boolean isNoopCast64() {
            if (pos + 2 >= tokens.size()) return false;
            if (!tokens.get(pos).equals("(") || !tokens.get(pos + 2).equals(")")) return false;
            String ty = tokens.get(pos + 1);
            return ty.equals("uint64_t") || ty.equals("int64_t");
        }

        Expr parseTernary() {
            Expr cond = parseOr();
            if (peek("?")) {
                next();
                Expr t = parseTernary();
                if (!peek(":")) throw new IllegalArgumentException("Expected ':' in ternary expression");
                next();
                Expr f = parseTernary();
                return new ECmov(cond, t, f);
            }
            return cond;
        }

        Expr parseOr() {
            Expr e = parseXor();
            while (peek("|")) { next(); e = new EBin(BinOp.OR, e, parseXor()); }
            return e;
        }

        Expr parseXor() {
            Expr e = parseAnd();
            while (peek("^")) { next(); e = new EBin(BinOp.XOR, e, parseAnd()); }
            return e;
        }

        Expr parseAnd() {
            Expr e = parseShift();
            while (peek("&")) { next(); e = new EBin(BinOp.AND, e, parseShift()); }
            return e;
        }

        Expr parseShift() {
            Expr e = parseAdd();
            while (peek("<<") || peek(">>")) {
                BinOp op = next().equals("<<") ? BinOp.SHL : BinOp.LSHR;
                e = new EBin(op, e, parseAdd());
            }
            return e;
        }

        Expr parseAdd() {
            Expr e = parseMul();
            while (peek("+") || peek("-")) {
                BinOp op = next().equals("+") ? BinOp.ADD : BinOp.SUB;
                e = new EBin(op, e, parseMul());
            }
            return e;
        }

        Expr parseMul() {
            Expr e = parseUnary();
            while (peek("*")) { next(); e = new EBin(BinOp.MUL, e, parseUnary()); }
            return e;
        }

        Expr parseUnary() {
            if (peek("~")) { next(); return new EUn(UnOp.NOT, parseUnary()); }
            if (peek("-")) { next(); return new EUn(UnOp.NEG, parseUnary()); }
            if (peek("+")) { next(); return parseUnary(); }
            CastOp cast = tryParseCast();
            if (cast != null) {
                pos += 3;
                return new ECast(cast, parseUnary());
            }
            if (isNoopCast64()) {
                pos += 3;
                return parseUnary();
            }
            if (peek("(")) {
                next();
                Expr inner = parseTernary();
                if (!peek(")")) throw new IllegalArgumentException("Missing ')'");
                next();
                return inner;
            }
            String tok = next();
            if (Character.isDigit(tok.charAt(0))) {
                return new EConst(parseIntLiteral(tok, bits));
            }
            int idx = vars.indexOf(tok);
            if (idx < 0) {
                idx = vars.size();
                vars.add(tok);
            }
            return new EVar(idx, tok);
        }

        private static long parseIntLiteral(String raw, int bits) {
            String s = raw;
            while (!s.isEmpty()) {
                char last = s.charAt(s.length() - 1);
                if (last == 'u' || last == 'U' || last == 'l' || last == 'L') {
                    s = s.substring(0, s.length() - 1);
                } else {
                    break;
                }
            }
            long val;
            if (s.startsWith("0x") || s.startsWith("0X")) {
                val = Long.parseUnsignedLong(s.substring(2), 16);
            } else if (s.startsWith("0b") || s.startsWith("0B")) {
                val = Long.parseUnsignedLong(s.substring(2), 2);
            } else {
                val = Long.parseUnsignedLong(s, 10);
            }
            return mask(val, bits);
        }
    }
}
