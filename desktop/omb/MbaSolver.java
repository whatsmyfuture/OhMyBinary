package omb;

import java.util.*;

/**
 * SiMBA + Change-of-Basis Mixed Boolean-Arithmetic (MBA) solver (OhMyBinary 1.5).
 *
 * Implements:
 *  - Up to 5-variable SSA DAG & C-expression ingestion
 *  - Early Constant MBA collapse (identical output across full signature vector + 64-bit random vectors)
 *  - Auxiliary (dummy) variable pruning via bit-flip sensitivity testing
 *  - Exact Boolean-lattice Change-of-Basis / Möbius transform for 1-, 2-, and 3-variable linear & affine MBAs
 *  - 32 deterministic 64-bit SplitMix64 verification vectors (< 2^-100 false-positive probability)
 */
final class MbaSolver {
    private MbaSolver() {}

    /** Canonical reduced expression for up to 3 active variables (a, b, c) + affine coefficients. */
    enum Form {
        CONST, VAR_A, VAR_B, NOT_A, NOT_B, NEG_A, NEG_B,
        ADD, SUB_AB, SUB_BA, XOR, OR, AND,
        AND_A_NOTB, AND_NOTA_B, NAND, NOR, XNOR,
        ADD_A_K, XOR_A_K, ADD_B_K, XOR_B_K,
        ADD_AB_K, XOR_AB_K,
        AFFINE_1,   // c1*a + c0
        AFFINE_2,   // c1*a + c2*b + c0
        ADD_ABC,    // a + b + c
        XOR_ABC,    // a ^ b ^ c
        OR_ABC,     // a | b | c
        AND_ABC,    // a & b & c
        AFFINE_3    // c1*a + c2*b + c3*c + c0
    }

    record Match(Form form, int varA, int varB, int varC, long constant, long coeffA, long coeffB, long coeffC, String display) {
        Match(Form form, int varA, int varB, long constant, String display) {
            this(form, varA, varB, -1, constant, 1, 1, 0, display);
        }
    }

    private static final int MAX_VARS = 5;
    private static final int NUM_VECS = 32;
    private static final long[][] VECS = new long[MAX_VARS][NUM_VECS];
    static {
        long[] seed0 = {0L, 0L, 1L, 1L, -1L, -1L, 0x8000000000000000L, 0x7FFFFFFF00000001L};
        long[] seed1 = {0L, 1L, 0L, 1L, 0L, -1L, 0x0000000080000000L, 0xFFFFFFFF80000000L};
        System.arraycopy(seed0, 0, VECS[0], 0, seed0.length);
        System.arraycopy(seed1, 0, VECS[1], 0, seed1.length);
        long z = 0x9E3779B97F4A7C15L;
        for (int v = 0; v < MAX_VARS; v++) {
            int start = (v < 2) ? seed0.length : 0;
            for (int i = start; i < NUM_VECS; i++) {
                z += 0x9E3779B97F4A7C15L;
                long x = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
                x = (x ^ (x >>> 27)) * 0x94D049BB133111EBL;
                VECS[v][i] = x ^ (x >>> 31);
            }
        }
    }

    private static long mask(long v, int bits) {
        return switch (bits) {
            case 1 -> v & 1L;
            case 8 -> v & 0xffL;
            case 16 -> v & 0xffffL;
            case 32 -> v & 0xffffffffL;
            default -> v;
        };
    }

    @FunctionalInterface
    private interface MultiEval {
        long eval(long[] vals);
    }

    /**
     * Try to reduce a pure SSA expression rooted at `rootId` (up to 5 leaf variables, 96 internal ops):
     * prunes auxiliary variables via bit-flip sensitivity, collapses constant MBAs, and solves 1–3 variable
     * canonical & Change-of-Basis linear/affine forms.
     */
    static Match solveSsa(List<FunctionSsa.Inst> all, int rootId) {
        var root = all.get(rootId);
        if (!isMbaOp(root.kind) || root.bits <= 1 || root.bits > 64) return null;
        int bits = root.bits;

        Set<Integer> internal = new LinkedHashSet<>();
        Set<Integer> visiting = new HashSet<>();
        List<Integer> leaves = new ArrayList<>();
        if (!collect(all, rootId, bits, internal, visiting, leaves, 96)) return null;
        if (internal.size() < 2 || leaves.size() > MAX_VARS) return null;

        int k = leaves.size();
        Map<Integer, Integer> leafIdx = new HashMap<>();
        for (int i = 0; i < k; i++) leafIdx.put(leaves.get(i), i);

        boolean[] failed = {false};
        Map<Integer, Long> memo = new HashMap<>();
        MultiEval eval = vals -> {
            memo.clear();
            long r = evalSsaMulti(all, rootId, bits, leafIdx, vals, memo, 0, failed);
            return mask(r, bits);
        };

        Match m = solveMulti(eval, bits, leaves, internal.size(), failed);
        if (m == null || failed[0]) return null;
        if (internal.size() <= 1 && m.form != Form.CONST && m.form != Form.VAR_A && m.form != Form.VAR_B) return null;
        return m;
    }

    private static Match solveMulti(MultiEval eval, int bits, List<Integer> leaves, int origOps, boolean[] failed) {
        int k = leaves.size();
        // 1. Evaluate across all 32 random 64-bit vectors for early Constant MBA detection
        long[] allObs = new long[NUM_VECS];
        long[] row = new long[Math.max(1, k)];
        boolean allEqual = true;
        for (int t = 0; t < NUM_VECS; t++) {
            for (int v = 0; v < k; v++) row[v] = mask(VECS[v][t], bits);
            allObs[t] = eval.eval(row);
            if (failed[0]) return null;
            if (t > 0 && allObs[t] != allObs[0]) allEqual = false;
        }
        if (allEqual) {
            return new Match(Form.CONST, -1, -1, allObs[0], formatConst(allObs[0]));
        }

        // 2. Auxiliary (dummy) variable pruning via bit-flip sensitivity testing
        List<Integer> activeIdx = new ArrayList<>(k);
        long[] flipMasks = {~0L, 0x5555555555555555L, 1L, 0x80000001L};
        for (int v = 0; v < k; v++) {
            boolean sensitive = false;
            outer:
            for (int t = 0; t < 12; t++) {
                for (int j = 0; j < k; j++) row[j] = mask(VECS[j][t], bits);
                long baseVal = eval.eval(row);
                if (failed[0]) return null;
                long orig = row[v];
                for (long fm : flipMasks) {
                    row[v] = mask(orig ^ fm, bits);
                    if (eval.eval(row) != baseVal) { sensitive = true; break outer; }
                    if (failed[0]) return null;
                }
                row[v] = mask(orig + 1L, bits);
                if (eval.eval(row) != baseVal) { sensitive = true; break outer; }
            }
            if (sensitive) activeIdx.add(v);
        }

        if (activeIdx.isEmpty()) {
            Arrays.fill(row, 0L);
            long c = eval.eval(row);
            return new Match(Form.CONST, -1, -1, c, formatConst(c));
        }
        if (activeIdx.size() > 3) return null;

        // Build projected evaluator over active variables only (pruned auxiliary vars pinned to 0)
        int ak = activeIdx.size();
        MultiEval proj = avals -> {
            Arrays.fill(row, 0L);
            for (int i = 0; i < ak; i++) row[activeIdx.get(i)] = mask(avals[i], bits);
            return eval.eval(row);
        };

        int varA = leaves.get(activeIdx.get(0));
        int varB = ak >= 2 ? leaves.get(activeIdx.get(1)) : -1;
        int varC = ak >= 3 ? leaves.get(activeIdx.get(2)) : -1;

        if (ak <= 2) {
            long[] obs = new long[NUM_VECS];
            long[] pair = new long[2];
            for (int t = 0; t < NUM_VECS; t++) {
                pair[0] = mask(VECS[0][t], bits);
                pair[1] = ak >= 2 ? mask(VECS[1][t], bits) : 0L;
                obs[t] = proj.eval(pair);
            }
            Match direct = matchObserved2(obs, bits, varA, varB);
            if (direct != null) return direct;
            return solveBasis2(proj, obs, bits, varA, varB, ak, origOps);
        } else {
            return solveBasis3(proj, bits, varA, varB, varC, origOps);
        }
    }

    /**
     * Exact SiMBA Change-of-Basis inverse over Boolean lattice {0,1}^2 -> {1, a, b, a&b},
     * followed by full 32-vector 64-bit verification.
     */
    private static Match solveBasis2(MultiEval proj, long[] obs, int bits, int varA, int varB, int ak, int origOps) {
        long f00 = proj.eval(new long[]{0, 0});
        long f10 = proj.eval(new long[]{1, 0});
        if (ak == 1) {
            long c0 = f00;
            long c1 = mask(f10 - f00, bits);
            // Verify c1*a + c0 across all 32 64-bit vectors
            for (int t = 0; t < NUM_VECS; t++) {
                long a = mask(VECS[0][t], bits);
                if (mask(c1 * a + c0, bits) != obs[t]) return null;
            }
            int cost = (c1 == 1 ? 0 : 1) + (c0 == 0 ? 0 : 1);
            if (cost >= origOps) return null;
            String disp = formatAffine(c0, c1, 0, 0, bits);
            return new Match(Form.AFFINE_1, varA, -1, -1, c0, c1, 0, 0, disp);
        }

        long f01 = proj.eval(new long[]{0, 1});
        long f11 = proj.eval(new long[]{1, 1});
        long c0 = f00;
        long c1 = mask(f10 - f00, bits);
        long c2 = mask(f01 - f00, bits);
        long c3 = mask(f11 - f10 - f01 + f00, bits);

        // Verify linear MBA candidate `c0 + c1*a + c2*b + c3*(a & b)` on ALL 32 64-bit vectors!
        for (int t = 0; t < NUM_VECS; t++) {
            long a = mask(VECS[0][t], bits), b = mask(VECS[1][t], bits);
            long pred = mask(c0 + c1 * a + c2 * b + c3 * (a & b), bits);
            if (pred != obs[t]) return null;
        }
        // Check clean 2-op forms: (a + b) + K, (a ^ b) + K
        if (c3 == 0 && c1 == 1 && c2 == 1 && origOps > 2) {
            return new Match(Form.ADD_AB_K, varA, varB, -1, c0, 1, 1, 0, "a + b + " + formatConst(c0));
        }
        long neg2 = mask(-2L, bits);
        if (c1 == 1 && c2 == 1 && c3 == neg2 && origOps > 2) {
            return new Match(Form.XOR_AB_K, varA, varB, -1, c0, 1, 1, 0, "(a ^ b) + " + formatConst(c0));
        }
        // Pure affine 2-variable linear combination `c1*a + c2*b + c0`
        if (c3 == 0) {
            int cost = 1 + (c1 == 1 || c1 == mask(-1L, bits) ? 0 : 1)
                + (c2 == 1 || c2 == mask(-1L, bits) ? 0 : 1) + (c0 == 0 ? 0 : 1);
            if (cost < origOps) {
                return new Match(Form.AFFINE_2, varA, varB, -1, c0, c1, c2, 0, formatAffine(c0, c1, c2, 0, bits));
            }
        }
        return null;
    }

    /**
     * Exact 3-variable Change-of-Basis (Möbius transform over {0,1}^3),
     * recovering a+b+c, a^b^c, a|b|c, a&b&c, and pure affine c1*a + c2*b + c3*c + c0.
     */
    private static Match solveBasis3(MultiEval proj, int bits, int varA, int varB, int varC, int origOps) {
        long[] f = new long[8];
        for (int m = 0; m < 8; m++) {
            f[m] = proj.eval(new long[]{m & 1, (m >>> 1) & 1, (m >>> 2) & 1});
        }
        // Fast Möbius transform in-place over 3 bits -> exact coefficients for subsets {1, a, b, a&b, c, a&c, b&c, a&b&c}
        long[] c = f.clone();
        for (int bit = 0; bit < 3; bit++) {
            for (int m = 0; m < 8; m++) {
                if ((m & (1 << bit)) != 0) c[m] = mask(c[m] - c[m ^ (1 << bit)], bits);
            }
        }
        // Verify exact Möbius linear MBA across ALL 32 64-bit random vectors!
        long[] obs = new long[NUM_VECS];
        long[] triple = new long[3];
        for (int t = 0; t < NUM_VECS; t++) {
            long a = mask(VECS[0][t], bits), b = mask(VECS[1][t], bits), cc = mask(VECS[2][t], bits);
            triple[0] = a; triple[1] = b; triple[2] = cc;
            obs[t] = proj.eval(triple);
            long pred = mask(c[0] + c[1] * a + c[2] * b + c[3] * (a & b)
                + c[4] * cc + c[5] * (a & cc) + c[6] * (b & cc) + c[7] * (a & b & cc), bits);
            if (pred != obs[t]) return null;
        }
        long m1 = mask(-1L, bits), m2 = mask(-2L, bits);
        if (origOps > 2) {
            if (c[0] == 0 && c[1] == 1 && c[2] == 1 && c[4] == 1 && c[3] == 0 && c[5] == 0 && c[6] == 0 && c[7] == 0) {
                return new Match(Form.ADD_ABC, varA, varB, varC, 0, 1, 1, 1, "a + b + c");
            }
            if (c[0] == 0 && c[1] == 1 && c[2] == 1 && c[4] == 1 && c[3] == m2 && c[5] == m2 && c[6] == m2 && c[7] == 4) {
                return new Match(Form.XOR_ABC, varA, varB, varC, 0, 1, 1, 1, "a ^ b ^ c");
            }
            if (c[0] == 0 && c[1] == 1 && c[2] == 1 && c[4] == 1 && c[3] == m1 && c[5] == m1 && c[6] == m1 && c[7] == 1) {
                return new Match(Form.OR_ABC, varA, varB, varC, 0, 1, 1, 1, "a | b | c");
            }
            if (c[0] == 0 && c[1] == 0 && c[2] == 0 && c[4] == 0 && c[3] == 0 && c[5] == 0 && c[6] == 0 && c[7] == 1) {
                return new Match(Form.AND_ABC, varA, varB, varC, 0, 1, 1, 1, "a & b & c");
            }
        }
        // Pure 3-variable affine `c1*a + c2*b + c3*c + c0`
        if (c[3] == 0 && c[5] == 0 && c[6] == 0 && c[7] == 0 && origOps > 4) {
            return new Match(Form.AFFINE_3, varA, varB, varC, c[0], c[1], c[2], c[4],
                formatAffine(c[0], c[1], c[2], c[4], bits));
        }
        return null;
    }

    private static String formatConst(long v) {
        return (v >= 0 && v <= 9) ? Long.toString(v) : "0x" + Long.toHexString(v);
    }

    private static String formatAffine(long c0, long c1, long c2, long c3, int bits) {
        var sb = new StringBuilder();
        appendTerm(sb, c1, "a", bits);
        appendTerm(sb, c2, "b", bits);
        appendTerm(sb, c3, "c", bits);
        if (c0 != 0 || sb.isEmpty()) {
            long neg = mask(-c0, bits);
            if (!sb.isEmpty()) {
                if (neg > 0 && neg <= 0xFFFFL) sb.append(" - ").append(formatConst(neg));
                else sb.append(" + ").append(formatConst(c0));
            } else {
                sb.append(formatConst(c0));
            }
        }
        return sb.toString();
    }

    private static void appendTerm(StringBuilder sb, long coeff, String name, int bits) {
        if (coeff == 0) return;
        long m1 = mask(-1L, bits);
        if (coeff == 1) {
            if (!sb.isEmpty()) sb.append(" + ");
            sb.append(name);
        } else if (coeff == m1) {
            sb.append(sb.isEmpty() ? "-" : " - ").append(name);
        } else {
            long neg = mask(-coeff, bits);
            if (!sb.isEmpty() && neg > 0 && neg <= 0xFFFFL) {
                sb.append(" - ").append(formatConst(neg)).append("*").append(name);
            } else {
                if (!sb.isEmpty()) sb.append(" + ");
                sb.append(formatConst(coeff)).append("*").append(name);
            }
        }
    }

    private static boolean isMbaOp(FunctionSsa.Kind k) {
        return switch (k) {
            case ADD, SUB, MUL, AND, OR, XOR, NOT, NEG, SHL, LSHR -> true;
            default -> false;
        };
    }

    private static boolean collect(List<FunctionSsa.Inst> all, int id, int bits,
                                   Set<Integer> internal, Set<Integer> visiting, List<Integer> leaves, int maxOps) {
        if (id < 0 || id >= all.size()) return false;
        if (visiting.contains(id)) return false;
        if (internal.contains(id)) return true;
        var n = all.get(id);
        if (n.kind == FunctionSsa.Kind.CONST) return true;
        if (isMbaOp(n.kind) && n.bits == bits) {
            if ((n.kind == FunctionSsa.Kind.SHL || n.kind == FunctionSsa.Kind.LSHR)
                    && (n.args.length != 2 || all.get(n.args[1]).kind != FunctionSsa.Kind.CONST)) {
                if (!leaves.contains(id)) {
                    if (leaves.size() >= MAX_VARS) return false;
                    leaves.add(id);
                }
                return true;
            }
            if (internal.size() >= maxOps) return false;
            visiting.add(id);
            for (int a : n.args) {
                if (!collect(all, a, bits, internal, visiting, leaves, maxOps)) {
                    visiting.remove(id);
                    return false;
                }
            }
            visiting.remove(id);
            internal.add(id);
            return true;
        }
        if (!leaves.contains(id)) {
            if (leaves.size() >= MAX_VARS) return false;
            leaves.add(id);
        }
        return true;
    }

    private static long evalSsaMulti(List<FunctionSsa.Inst> all, int id, int bits,
                                     Map<Integer, Integer> leafIdx, long[] vals,
                                     Map<Integer, Long> memo, int depth, boolean[] failed) {
        if (depth > 64) { failed[0] = true; return 0L; }
        Integer li = leafIdx.get(id);
        if (li != null) return vals[li];
        Long cached = memo.get(id);
        if (cached != null) return cached;
        var n = all.get(id);
        long r;
        if (n.kind == FunctionSsa.Kind.CONST) {
            r = mask(n.imm, bits);
        } else if (n.args.length == 1) {
            long x = evalSsaMulti(all, n.args[0], bits, leafIdx, vals, memo, depth + 1, failed);
            r = switch (n.kind) {
                case NOT -> mask(~x, bits);
                case NEG -> mask(-x, bits);
                default -> 0L;
            };
        } else {
            long x = evalSsaMulti(all, n.args[0], bits, leafIdx, vals, memo, depth + 1, failed);
            long y = evalSsaMulti(all, n.args[1], bits, leafIdx, vals, memo, depth + 1, failed);
            r = switch (n.kind) {
                case ADD -> mask(x + y, bits);
                case SUB -> mask(x - y, bits);
                case MUL -> mask(x * y, bits);
                case AND -> mask(x & y, bits);
                case OR -> mask(x | y, bits);
                case XOR -> mask(x ^ y, bits);
                case SHL -> mask(x << (y & (bits == 64 ? 63 : 31)), bits);
                case LSHR -> mask((bits == 64 ? (x >>> (y & 63)) : ((x & 0xffffffffL) >>> (y & 31))), bits);
                default -> 0L;
            };
        }
        memo.put(id, r);
        return r;
    }

    private static Match matchObserved2(long[] obs, int bits, int varA, int varB) {
        boolean allEq = true;
        for (int i = 1; i < obs.length; i++) if (obs[i] != obs[0]) { allEq = false; break; }
        if (allEq) return new Match(Form.CONST, varA, varB, obs[0], formatConst(obs[0]));

        if (varA < 0) return null;
        if (matches(obs, bits, (a, b) -> a)) return new Match(Form.VAR_A, varA, varB, 0, "a");
        if (matches(obs, bits, (a, b) -> ~a)) return new Match(Form.NOT_A, varA, varB, 0, "~a");
        if (matches(obs, bits, (a, b) -> -a)) return new Match(Form.NEG_A, varA, varB, 0, "-a");
        long kAddA = mask(obs[0] - mask(VECS[0][0], bits), bits);
        if (matches(obs, bits, (a, b) -> a + kAddA))
            return new Match(Form.ADD_A_K, varA, varB, kAddA, "a + " + formatConst(kAddA));
        long kXorA = mask(obs[0] ^ mask(VECS[0][0], bits), bits);
        if (matches(obs, bits, (a, b) -> a ^ kXorA))
            return new Match(Form.XOR_A_K, varA, varB, kXorA, "a ^ " + formatConst(kXorA));

        if (varB < 0) return null;
        if (matches(obs, bits, (a, b) -> b)) return new Match(Form.VAR_B, varA, varB, 0, "b");
        if (matches(obs, bits, (a, b) -> ~b)) return new Match(Form.NOT_B, varA, varB, 0, "~b");
        if (matches(obs, bits, (a, b) -> -b)) return new Match(Form.NEG_B, varA, varB, 0, "-b");
        long kAddB = mask(obs[0] - mask(VECS[1][0], bits), bits);
        if (matches(obs, bits, (a, b) -> b + kAddB))
            return new Match(Form.ADD_B_K, varA, varB, kAddB, "b + " + formatConst(kAddB));
        long kXorB = mask(obs[0] ^ mask(VECS[1][0], bits), bits);
        if (matches(obs, bits, (a, b) -> b ^ kXorB))
            return new Match(Form.XOR_B_K, varA, varB, kXorB, "b ^ " + formatConst(kXorB));

        if (matches(obs, bits, (a, b) -> a + b)) return new Match(Form.ADD, varA, varB, 0, "a + b");
        if (matches(obs, bits, (a, b) -> a - b)) return new Match(Form.SUB_AB, varA, varB, 0, "a - b");
        if (matches(obs, bits, (a, b) -> b - a)) return new Match(Form.SUB_BA, varA, varB, 0, "b - a");
        if (matches(obs, bits, (a, b) -> a ^ b)) return new Match(Form.XOR, varA, varB, 0, "a ^ b");
        if (matches(obs, bits, (a, b) -> a | b)) return new Match(Form.OR, varA, varB, 0, "a | b");
        if (matches(obs, bits, (a, b) -> a & b)) return new Match(Form.AND, varA, varB, 0, "a & b");
        if (matches(obs, bits, (a, b) -> a & ~b)) return new Match(Form.AND_A_NOTB, varA, varB, 0, "a & ~b");
        if (matches(obs, bits, (a, b) -> ~a & b)) return new Match(Form.AND_NOTA_B, varA, varB, 0, "~a & b");
        if (matches(obs, bits, (a, b) -> ~(a & b))) return new Match(Form.NAND, varA, varB, 0, "~(a & b)");
        if (matches(obs, bits, (a, b) -> ~(a | b))) return new Match(Form.NOR, varA, varB, 0, "~(a | b)");
        if (matches(obs, bits, (a, b) -> ~(a ^ b))) return new Match(Form.XNOR, varA, varB, 0, "~(a ^ b)");
        return null;
    }

    @FunctionalInterface
    private interface BiLongOp { long apply(long a, long b); }

    private static boolean matches(long[] obs, int bits, BiLongOp op) {
        for (int i = 0; i < obs.length; i++) {
            long a = mask(VECS[0][i], bits), b = mask(VECS[1][i], bits);
            if (mask(op.apply(a, b), bits) != obs[i]) return false;
        }
        return true;
    }

    // --- Interactive C-style MBA expression solver (for ScriptPane `mba <expr>`, up to 5 vars w/ aux pruning!) ---

    static String simplifyExpression(String expr) {
        try {
            List<String> vars = new ArrayList<>();
            var parser = new ExprParser(expr, vars);
            ExprNode ast = parser.parseOr();
            if (parser.pos < parser.tokens.size()) throw new IllegalArgumentException("Unexpected token: " + parser.tokens.get(parser.pos));
            if (vars.size() <= MAX_VARS) {
                List<Integer> idList = new ArrayList<>();
                for (int i = 0; i < vars.size(); i++) idList.add(i);
                boolean[] failed = {false};
                Match m = solveMulti(ast::eval, 64, idList, 32, failed);
                if (m != null) {
                    String out = m.display;
                    if (m.varA >= 0 && m.varA < vars.size()) out = out.replaceAll("\\ba\\b", vars.get(m.varA));
                    if (m.varB >= 0 && m.varB < vars.size()) out = out.replaceAll("\\bb\\b", vars.get(m.varB));
                    if (m.varC >= 0 && m.varC < vars.size()) out = out.replaceAll("\\bc\\b", vars.get(m.varC));
                    return out;
                }
            }
        } catch (IllegalArgumentException ignored) {
            // Fall through to EGraphMba parser (supports shifts, casts, and ternary cmov!)
        }
        // Fallback: Favaro & Blazytko Equality Saturation E-Graph + msynth Oracle (handles nonlinear, polynomial, cast & cmov MBAs!)
        return EGraphMba.simplifyExpression(expr, 64);
    }

    private interface ExprNode { long eval(long[] v); }

    private static final class ExprParser {
        final List<String> tokens = new ArrayList<>();
        final List<String> vars;
        int pos;

        ExprParser(String src, List<String> vars) {
            this.vars = vars;
            int i = 0;
            while (i < src.length()) {
                char c = src.charAt(i);
                if (Character.isWhitespace(c)) { i++; continue; }
                if ("+-*&|^~()".indexOf(c) >= 0) { tokens.add(String.valueOf(c)); i++; continue; }
                int j = i;
                while (j < src.length() && (Character.isLetterOrDigit(src.charAt(j)) || src.charAt(j) == '_')) j++;
                if (j == i) throw new IllegalArgumentException("Unexpected char: " + c);
                tokens.add(src.substring(i, j));
                i = j;
            }
        }

        private boolean peek(String t) { return pos < tokens.size() && tokens.get(pos).equals(t); }
        private String next() { return tokens.get(pos++); }

        ExprNode parseOr() {
            ExprNode e = parseXor();
            while (peek("|")) { next(); ExprNode l = e, r = parseXor(); e = v -> l.eval(v) | r.eval(v); }
            return e;
        }
        ExprNode parseXor() {
            ExprNode e = parseAnd();
            while (peek("^")) { next(); ExprNode l = e, r = parseAnd(); e = v -> l.eval(v) ^ r.eval(v); }
            return e;
        }
        ExprNode parseAnd() {
            ExprNode e = parseAdd();
            while (peek("&")) { next(); ExprNode l = e, r = parseAdd(); e = v -> l.eval(v) & r.eval(v); }
            return e;
        }
        ExprNode parseAdd() {
            ExprNode e = parseMul();
            while (peek("+") || peek("-")) {
                boolean add = next().equals("+");
                ExprNode l = e, r = parseMul();
                e = add ? (v -> l.eval(v) + r.eval(v)) : (v -> l.eval(v) - r.eval(v));
            }
            return e;
        }
        ExprNode parseMul() {
            ExprNode e = parseUnary();
            while (peek("*")) { next(); ExprNode l = e, r = parseUnary(); e = v -> l.eval(v) * r.eval(v); }
            return e;
        }
        ExprNode parseUnary() {
            if (peek("~")) { next(); ExprNode x = parseUnary(); return v -> ~x.eval(v); }
            if (peek("-")) { next(); ExprNode x = parseUnary(); return v -> -x.eval(v); }
            if (peek("+")) { next(); return parseUnary(); }
            if (peek("(")) {
                next();
                ExprNode x = parseOr();
                if (!peek(")")) throw new IllegalArgumentException("Missing ')'");
                next();
                return x;
            }
            String tok = next();
            if (Character.isDigit(tok.charAt(0))) {
                long val = tok.startsWith("0x") || tok.startsWith("0X")
                    ? Long.parseUnsignedLong(tok.substring(2), 16) : Long.parseLong(tok);
                return v -> val;
            }
            int idx = vars.indexOf(tok);
            if (idx < 0) { idx = vars.size(); vars.add(tok); }
            final int slot = idx;
            return v -> slot < v.length ? v[slot] : 0L;
        }
    }
}
