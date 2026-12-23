package omb;

import com.github.icedland.iced.x86.FlowControl;
import java.util.*;

/**
 * Structured C pseudocode recovery with recursive post-dominator structuring (multi-block if/else/while/do-while/switch),
 * clean condition negation, cross-block flag propagation, Y type propagation, and local variable naming.
 */
final class FunctionC {
    record Row(long address, String text, boolean raw) {}
    record Result(List<Row> rows, int missing, int total, int slots, List<String> slotNames) {}

    private final Image image;
    private final Flow flow;
    private final Effects state;
    private final Symbols symbols;
    private final Map<String, String> localNames;
    private final String userSignature;
    private final boolean returnsVoid;
    private final List<Row> body = new ArrayList<>();
    private final int[] predecessors;
    private final List<List<Integer>> predLists;
    private final int[] idom;
    private final int[] ipdom;
    private final Map<Integer, BitSet> loops;
    private final Long[] depths;
    private final Long[] frames;
    private final Listing.Line[] outFlags;
    private final BitSet emitted = new BitSet();
    private final BitSet usedLabels = new BitSet();
    private final Map<Integer, Integer> blockHeaderIndex = new HashMap<>();
    private int missing;

    FunctionC(Flow flow, Symbols symbols) {
        this(null, flow, symbols, Map.of(), Map.of(), Map.of(), Map.of(), null, null);
    }

    FunctionC(Flow flow, Symbols symbols, Map<String, String> localNames, Map<Long, String> formats) {
        this(null, flow, symbols, localNames, formats, Map.of(), Map.of(), null, null);
    }

    FunctionC(Flow flow, Symbols symbols, Map<String, String> localNames, Map<Long, String> formats,
              Map<Long, String> structOffsets, Map<Long, String> comments, Types types) {
        this(null, flow, symbols, localNames, formats, structOffsets, comments, types, null);
    }

    FunctionC(Flow flow, Symbols symbols, Map<String, String> localNames, Map<Long, String> formats,
              Map<Long, String> structOffsets, Map<Long, String> comments, Types types, String signature) {
        this(null, flow, symbols, localNames, formats, structOffsets, comments, types, signature);
    }

    FunctionC(Image image, Flow flow, Symbols symbols, Map<String, String> localNames, Map<Long, String> formats,
              Map<Long, String> structOffsets, Map<Long, String> comments, Types types, String signature) {
        this.image = image;
        this.flow = flow;
        this.symbols = symbols;
        this.localNames = localNames == null ? Map.of() : localNames;
        this.userSignature = signature;
        long entry = flow.blocks().isEmpty() ? 0 : flow.blocks().getFirst().start();
        var selfAbi = image != null ? AbiAnalyzer.analyze(image, entry) : null;
        this.returnsVoid = selfAbi != null && selfAbi.known() && selfAbi.isVoid();
        this.state = new Effects(image, symbols, this.localNames, formats, structOffsets, comments, types, parseSignatureParams(signature));
        int n = flow.blocks().size();
        this.predLists = flow.predecessors();
        this.predecessors = new int[n];
        for (int i = 0; i < n; i++) predecessors[i] = predLists.get(i).size();
        this.idom = flow.dominators();
        this.ipdom = flow.postDominators();
        this.loops = flow.naturalLoops(idom);
        this.depths = new Long[n];
        this.frames = new Long[n];
        this.outFlags = new Listing.Line[n];
        computeStack();
    }

    static List<Effects.ParamSpec> parseSignatureParams(String sig) {
        if (sig == null || sig.indexOf('(')<0 || sig.lastIndexOf(')')<=sig.indexOf('(')) return List.of();
        String inside = sig.substring(sig.indexOf('(') + 1, sig.lastIndexOf(')')).trim();
        if (inside.isEmpty() || inside.equals("void")) return List.of();
        String[] argRegs = {"rcx", "rdx", "r8", "r9"};
        String[] parts = inside.split(",");
        List<Effects.ParamSpec> out = new ArrayList<>();
        for (int i = 0; i < Math.min(parts.length, argRegs.length); i++) {
            String p = parts[i].trim();
            if (p.isEmpty()) continue;
            var m = java.util.regex.Pattern.compile("^(.*?)([A-Za-z_]\\w*)$").matcher(p);
            if (m.matches() && !m.group(1).isBlank()) {
                out.add(new Effects.ParamSpec(argRegs[i], m.group(1).trim(), m.group(2).trim()));
            }
        }
        return out;
    }

    private void computeStack() {
        if (depths.length == 0) return;
        ArrayDeque<Integer> work = new ArrayDeque<>();
        boolean[] seen = new boolean[depths.length];
        seen[0] = true;
        depths[0] = 0L;
        frames[0] = null;
        work.add(0);
        while (!work.isEmpty()) {
            int i = work.removeFirst();
            var b = flow.blocks().get(i);
            Long value = depths[i];
            Long fpVal = frames[i];
            for (var l : b.lines()) {
                fpVal = Effects.advanceFp(value, fpVal, l);
                value = Effects.advance(value, l);
            }
            for (int j : flow.successors(i)) {
                if (j < 0 || j >= depths.length) continue;
                boolean changed = false;
                if (!seen[j]) {
                    depths[j] = value;
                    frames[j] = fpVal;
                    seen[j] = true;
                    changed = true;
                } else {
                    if (depths[j] != null && !depths[j].equals(value)) { depths[j] = null; changed = true; }
                    if (frames[j] != null && !frames[j].equals(fpVal)) { frames[j] = null; changed = true; }
                }
                if (changed) work.add(j);
            }
        }
    }

    private Flow.Block block(int i) { return flow.blocks().get(i); }
    private void add(long at, String code) { body.add(new Row(at, code, false)); }
    private void raw(Listing.Line l, String indent) {
        missing++;
        body.add(new Row(l.rva(), indent + "__asm { " + l.asm() + " }", true));
    }
    private String label(int i) { return "loc_%08X".formatted(block(i).start()); }

    private Listing.Line incomingFlags(int i) {
        var ps = predLists.get(i);
        if (ps.size() == 1) return outFlags[ps.getFirst()];
        return null;
    }

    private void statements(int i, String pad, int skipTail) {
        var rows = block(i).lines();
        state.start(depths[i], frames[i], incomingFlags(i));
        for (int j = 0; j < rows.size() - skipTail; j++) {
            var l = rows.get(j);
            String line = state.emit(l);
            if (line == null) raw(l, pad);
            else if (!line.equals("/* nop */") && !line.equals("/* vzeroupper */")) add(l.rva(), pad + line);
        }
        outFlags[i] = state.lastFlags();
    }

    private record PredInfo(String expr, int skipCount) {}

    private PredInfo predicateInfo(int i) {
        var b = block(i);
        var lines = b.lines();
        if (!b.conditional()) return null;
        state.start(depths[i], frames[i], incomingFlags(i));
        for (int j = 0; j < lines.size() - 1; j++) state.emit(lines.get(j));
        var flagLine = state.lastFlags();
        String cond = flagLine != null ? state.condition(flagLine, b.tail().op()) : Effects.flagFallbackCond(b.tail().op());
        if (cond == null) return null;
        boolean skipFlagLine = lines.size() >= 2 && flagLine == lines.get(lines.size() - 2)
            && (flagLine.op().equals("cmp") || flagLine.op().equals("test")
                || flagLine.op().equals("ucomiss") || flagLine.op().equals("ucomisd"));
        return new PredInfo(cond, skipFlagLine ? 2 : 1);
    }

    /** Clean logical negation: unwraps redundant parens and flips comparisons (`a == b` -> `a != b`, `a <= b` -> `a > b`). */
    static String negateCond(String expr) {
        String e = stripOuterParens(expr.trim());
        if (e.startsWith("!(") && e.endsWith(")") && isBalancedParens(e.substring(1))) {
            return stripOuterParens(e.substring(2, e.length() - 1));
        }
        if (e.startsWith("!") && !e.contains("&&") && !e.contains("||")) return stripOuterParens(e.substring(1));
        if (!e.contains("&&") && !e.contains("||")) {
            String[][] pairs = {
                {" == ", " != "}, {" != ", " == "},
                {" <= ", " > "}, {" >= ", " < "},
                {" < ", " >= "}, {" > ", " <= "}
            };
            for (var p : pairs) {
                int idx = topLevelIndexOf(e, p[0]);
                if (idx > 0) return e.substring(0, idx) + p[1] + e.substring(idx + p[0].length());
            }
        }
        return "!(" + e + ")";
    }

    static String stripOuterParens(String s) {
        String cur = s.trim();
        while (cur.length() >= 2 && cur.charAt(0) == '(' && cur.charAt(cur.length() - 1) == ')' && isBalancedParens(cur)) {
            cur = cur.substring(1, cur.length() - 1).trim();
        }
        return cur;
    }

    private static boolean isBalancedParens(String s) {
        int depth = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '(') depth++;
            else if (c == ')') {
                depth--;
                if (depth == 0 && i < s.length() - 1) return false;
            }
        }
        return depth == 0;
    }

    private static int topLevelIndexOf(String s, String op) {
        int depth = 0;
        for (int i = 0; i <= s.length() - op.length(); i++) {
            char c = s.charAt(i);
            if (c == '(') depth++;
            else if (c == ')') depth--;
            else if (depth == 0 && s.startsWith(op, i)) return i;
        }
        return -1;
    }

    private String simpleReturnExpr(int targetIdx) {
        var tb = block(targetIdx);
        var ls = tb.lines();
        if (ls.size() == 2 && ls.get(1).flow() == FlowControl.RETURN && ls.get(1).args().isEmpty()) {
            var m = ls.get(0);
            if (m.op().equals("mov") && (m.args().startsWith("eax, ") || m.args().startsWith("rax, "))) {
                String rhs = m.args().substring(5).strip();
                if (DisplayFormat.parseNumber(rhs) != null) return "return " + rhs + ";";
            }
            if (m.op().equals("xor") && (m.args().equals("eax, eax") || m.args().equals("rax, rax"))) {
                return "return 0;";
            }
        }
        return null;
    }

    /** Recursively emit structured C for region starting at `start` up to (not including) `stop`. */
    private void emitRegion(int start, int stop, String pad, int loopHead, int loopExit, int depth) {
        int cur = start;
        int guard = flow.blocks().size() + 4;
        while (cur >= 0 && cur < flow.blocks().size() && cur != stop && !emitted.get(cur) && guard-- > 0) {
            cur = emitNode(cur, stop, pad, loopHead, loopExit, depth);
        }
    }

    private int emitNode(int i, int stop, String pad, int loopHead, int loopExit, int depth) {
        if (emitted.get(i)) {
            emitJump(i, block(i).start(), pad, loopHead, loopExit);
            return -1;
        }
        var b = block(i);
        long at = b.tail().rva();
        var pi = predicateInfo(i);

        // 1. Self-loop (`do { ... } while (cond);`)
        if (pi != null && b.taken() == i) {
            emitted.set(i);
            blockHeaderIndex.put(i, body.size());
            add(b.start(), pad + "do {");
            statements(i, pad + "    ", pi.skipCount);
            add(at, pad + "} while (" + pi.expr + ");");
            return b.next();
        }

        // 2. Natural multi-block loop where `i` is loop header (not already inside this loop)
        BitSet loopBody = (i != loopHead && depth < 14) ? loops.get(i) : null;
        if (loopBody != null && pi != null && b.taken() >= 0 && b.next() >= 0) {
            boolean takenIn = loopBody.get(b.taken());
            boolean nextIn = loopBody.get(b.next());
            if (takenIn ^ nextIn) {
                int bodyStart = takenIn ? b.taken() : b.next();
                int exitBlk = takenIn ? b.next() : b.taken();
                String cond = takenIn ? pi.expr : negateCond(pi.expr);
                emitted.set(i);
                blockHeaderIndex.put(i, body.size());
                boolean pureHeader = b.lines().size() <= pi.skipCount;
                if (pureHeader) {
                    add(at, pad + "while (" + cond + ") {");
                } else {
                    add(b.start(), pad + "while (true) {");
                    statements(i, pad + "    ", pi.skipCount);
                    add(at, pad + "    if (" + negateCond(cond) + ") break;");
                }
                emitRegion(bodyStart, exitBlk, pad + "    ", i, exitBlk, depth + 1);
                // Emit any remaining loop-body blocks that were reachable via internal branches
                for (int lb = loopBody.nextSetBit(0); lb >= 0; lb = loopBody.nextSetBit(lb + 1)) {
                    if (!emitted.get(lb)) {
                        emitRegion(lb, exitBlk, pad + "    ", i, exitBlk, depth + 1);
                    }
                }
                add(at, pad + "}");
                return exitBlk;
            }
        }

        // 3. Switch statement with exclusive case bodies
        if (b.isSwitch()) {
            emitted.set(i);
            blockHeaderIndex.put(i, body.size());
            statements(i, pad, 1);
            int merge = ipdom[i] < flow.blocks().size() ? ipdom[i] : stop;
            add(at, pad + "switch (" + b.tail().args() + ") {");
            Set<Integer> doneTargets = new LinkedHashSet<>();
            var preSwitchDef = state.saveDefined();
            for (int c = 0; c < b.switchTargets().length; c++) {
                int tgt = b.switchTargets()[c];
                if (tgt < 0 || tgt >= flow.blocks().size()) continue;
                add(at, pad + "    case " + c + ":");
                if (!emitted.get(tgt) && predecessors[tgt] == 1 && tgt != merge && depth < 12 && doneTargets.add(tgt)) {
                    state.restoreDefined(preSwitchDef);
                    emitRegion(tgt, merge, pad + "        ", loopHead, loopExit, depth + 1);
                    String lastLine = body.isEmpty() ? "" : body.getLast().text().trim();
                    if (!lastLine.startsWith("return ") && !lastLine.equals("return;")) {
                        add(block(tgt).tail().rva(), pad + "        break;");
                    }
                } else {
                    usedLabels.set(tgt);
                    add(at, pad + "        goto " + label(tgt) + ";");
                }
            }
            state.restoreDefined(preSwitchDef);
            add(at, pad + "}");
            return merge;
        }

        // 4. Structured conditional (`if` / `if-else`) using immediate post-dominator `ipdom[i]`
        if (pi != null && b.taken() >= 0 && b.next() >= 0 && depth < 14) {
            int taken = b.taken(), fall = b.next();
            int merge = (ipdom[i] >= 0 && ipdom[i] < flow.blocks().size()) ? ipdom[i] : stop;
            if (merge == i) merge = stop;

            boolean canInlineTaken = taken != merge && taken != stop && !emitted.get(taken) && predecessors[taken] == 1
                && (loopBody == null || loopBody.get(taken));
            boolean canInlineFall = fall != merge && fall != stop && !emitted.get(fall) && predecessors[fall] == 1
                && (loopBody == null || loopBody.get(fall));

            // 4a. Clean early-return guard (`if (cond) return 0;`)
            String quickRet = simpleReturnExpr(taken);
            if (quickRet != null && !canInlineTaken) {
                emitted.set(i);
                blockHeaderIndex.put(i, body.size());
                statements(i, pad, pi.skipCount);
                add(at, pad + "if (" + pi.expr + ") " + quickRet);
                return fall;
            }

            // 4b. Classic if-else diamond (both branches exclusive)
            if (canInlineTaken && canInlineFall) {
                emitted.set(i);
                blockHeaderIndex.put(i, body.size());
                statements(i, pad, pi.skipCount);
                var preBranchDef = state.saveDefined();
                add(at, pad + "if (" + pi.expr + ") {");
                emitRegion(taken, merge, pad + "    ", loopHead, loopExit, depth + 1);
                var afterTakenDef = state.saveDefined();
                state.restoreDefined(preBranchDef);
                add(block(fall).start(), pad + "} else {");
                emitRegion(fall, merge, pad + "    ", loopHead, loopExit, depth + 1);
                var afterFallDef = state.saveDefined();
                afterTakenDef.retainAll(afterFallDef);
                state.restoreDefined(afterTakenDef);
                add(at, pad + "}");
                return merge;
            }

            // 4c. Single-arm `if (negated) { fall-arm }` (when taken jumps straight to merge)
            if (canInlineFall && taken == merge) {
                emitted.set(i);
                blockHeaderIndex.put(i, body.size());
                statements(i, pad, pi.skipCount);
                var preBranchDef = state.saveDefined();
                add(at, pad + "if (" + negateCond(pi.expr) + ") {");
                emitRegion(fall, merge, pad + "    ", loopHead, loopExit, depth + 1);
                state.restoreDefined(preBranchDef);
                add(at, pad + "}");
                return merge;
            }

            // 4d. Single-arm `if (cond) { taken-arm }` (when fall continues straight to merge)
            if (canInlineTaken && fall == merge) {
                emitted.set(i);
                blockHeaderIndex.put(i, body.size());
                statements(i, pad, pi.skipCount);
                var preBranchDef = state.saveDefined();
                add(at, pad + "if (" + pi.expr + ") {");
                emitRegion(taken, merge, pad + "    ", loopHead, loopExit, depth + 1);
                state.restoreDefined(preBranchDef);
                add(at, pad + "}");
                return merge;
            }

            // 4e. Fall arm returns/traps while taken continues (clean guard block)
            if (canInlineFall && isTerminatingSubgraph(fall, stop)) {
                emitted.set(i);
                blockHeaderIndex.put(i, body.size());
                statements(i, pad, pi.skipCount);
                add(at, pad + "if (" + negateCond(pi.expr) + ") {");
                emitRegion(fall, merge, pad + "    ", loopHead, loopExit, depth + 1);
                add(at, pad + "}");
                return taken;
            }
        }

        // 5. Plain block emission with clean break/continue/return/goto
        emitted.set(i);
        blockHeaderIndex.put(i, body.size());
        return emitPlain(i, stop, pad, loopHead, loopExit);
    }

    private boolean isTerminatingSubgraph(int blk, int stop) {
        var b = block(blk);
        var fc = b.tail().flow();
        return (fc == FlowControl.RETURN || fc == FlowControl.EXCEPTION || fc == FlowControl.INTERRUPT)
            && b.next() < 0 && b.taken() < 0;
    }

    private int emitPlain(int i, int stop, String pad, int loopHead, int loopExit) {
        var b = block(i);
        var tail = b.tail();
        if (!tail.branch()) {
            statements(i, pad, 0);
            if (b.next() >= 0 && b.next() == loopHead) {
                add(tail.rva(), pad + "continue;");
                return -1;
            }
            if (b.next() >= 0 && b.next() == loopExit) {
                add(tail.rva(), pad + "break;");
                return -1;
            }
            if (b.next() >= 0 && emitted.get(b.next()) && b.next() != stop) {
                usedLabels.set(b.next());
                add(tail.rva(), pad + "goto " + label(b.next()) + ";");
                return -1;
            }
            return b.next();
        }

        // Unconditional jump
        if (!b.conditional()) {
            statements(i, pad, 1);
            if (b.taken() >= 0) {
                if (b.taken() == stop) return -1;
                if (b.taken() == loopHead) { add(tail.rva(), pad + "continue;"); return -1; }
                if (b.taken() == loopExit) { add(tail.rva(), pad + "break;"); return -1; }
                if (!emitted.get(b.taken()) && predecessors[b.taken()] == 1) return b.taken();
                if (!emitted.get(b.taken()) && b.taken() == i + 1) return b.taken();
                usedLabels.set(b.taken());
                add(tail.rva(), pad + "goto " + label(b.taken()) + ";");
                return -1;
            }
            if (tail.target() == -1 && symbols.imported(tail) == null) {
                raw(tail, pad);
                return -1;
            }
            if (symbols.imported(tail) != null || symbols.isFunction(tail.target())) {
                add(tail.rva(), pad + "return " + state.transfer(tail) + "(/* tail args? */);");
            } else {
                add(tail.rva(), pad + "goto_external(0x" + Long.toHexString(tail.target()) + ");");
            }
            return -1;
        }

        // Conditional jump
        var pi = predicateInfo(i);
        statements(i, pad, pi == null ? 1 : pi.skipCount);
        if (pi == null) { raw(tail, pad); return b.next(); }
        String end;
        if (b.taken() >= 0) {
            String quickRet = simpleReturnExpr(b.taken());
            if (quickRet != null) end = quickRet;
            else if (b.taken() == loopHead) end = "continue;";
            else if (b.taken() == loopExit) end = "break;";
            else {
                usedLabels.set(b.taken());
                end = "goto " + label(b.taken()) + ";";
            }
        } else if (symbols.imported(tail) != null || symbols.isFunction(tail.target())) {
            end = "return " + state.transfer(tail) + "(/* tail args? */);";
        } else {
            end = "goto_external(0x" + Long.toHexString(tail.target()) + ");";
        }
        add(tail.rva(), pad + "if (" + pi.expr + ") " + end);
        if (b.next() >= 0 && b.next() == loopHead) { add(tail.rva(), pad + "continue;"); return -1; }
        if (b.next() >= 0 && b.next() == loopExit) { add(tail.rva(), pad + "break;"); return -1; }
        if (b.next() >= 0 && emitted.get(b.next()) && b.next() != stop) {
            usedLabels.set(b.next());
            add(tail.rva(), pad + "goto " + label(b.next()) + ";");
            return -1;
        }
        return b.next();
    }

    private void emitJump(int target, long at, String pad, int loopHead, int loopExit) {
        if (target == loopHead) add(at, pad + "continue;");
        else if (target == loopExit) add(at, pad + "break;");
        else {
            usedLabels.set(target);
            add(at, pad + "goto " + label(target) + ";");
        }
    }

    Result emit() {
        long entry = block(0).start();
        int total = flow.blocks().stream().mapToInt(b -> b.lines().size()).sum();

        // Recursively structure from entry block, then pick up any unvisited blocks (e.g. jump targets or exception handlers)
        emitRegion(0, -1, "    ", -1, -1, 0);
        for (int i = 0; i < flow.blocks().size(); i++) {
            if (!emitted.get(i)) {
                emitRegion(i, -1, "    ", -1, -1, 0);
            }
        }

        // Splice only referenced labels right before their block statements.
        List<Row> labeledBody = new ArrayList<>(body.size() + usedLabels.cardinality());
        Map<Integer, List<Integer>> insertAt = new HashMap<>();
        for (int i = usedLabels.nextSetBit(0); i >= 0; i = usedLabels.nextSetBit(i + 1)) {
            Integer pos = blockHeaderIndex.get(i);
            if (pos != null) insertAt.computeIfAbsent(pos, k -> new ArrayList<>()).add(i);
        }
        for (int idx = 0; idx < body.size(); idx++) {
            var lbls = insertAt.get(idx);
            if (lbls != null) {
                for (int bi : lbls) labeledBody.add(new Row(block(bi).start(), label(bi) + ":", false));
            }
            labeledBody.add(body.get(idx));
        }

        // Assemble final function signature, local declarations, and body.
        List<Row> out = new ArrayList<>();
        out.add(new Row(entry, "// [Direct Lift] Observed instructions (" + total + " rows); inferred ABI/stack objects marked in comments", false));
        if (userSignature != null && !userSignature.isBlank()) {
            out.add(new Row(entry, userSignature.strip().replaceFirst("\\s*\\{?$", "") + " {", false));
        } else {
            var live = state.liveIns();
            String params = live.isEmpty()
                ? (returnsVoid ? "void" : "/* Win64, inferred */")
                : String.join(", ", live.stream().map(r -> state.liveInType(r) + " " + r).toList());
            String retPrefix = returnsVoid ? "void " : "auto ";
            out.add(new Row(entry, retPrefix + Effects.safe(symbols.name(entry)) + "(" + params + ") {", false));
        }

        var simplified = CallFold.simplify(labeledBody, image, localNames);
        if (returnsVoid) {
            simplified = simplified.stream().map(r -> {
                String t = r.text().trim();
                if (t.equals("return rax;")) return new Row(r.address(), r.text().replace("return rax;", "return;"), false);
                if (t.equals("return; /* RAX: possible result */"))
                    return new Row(r.address(), r.text().replace("return; /* RAX: possible result */", "return;"), false);
                return r;
            }).toList();
        }

        // Emit clean C local declarations for referenced stack slots (matching exact folded array sizes!)
        String joinedBody = String.join("\n", simplified.stream().map(Row::text).toList());
        Map<Long, Integer> foldedArrays = new HashMap<>();
        Set<Long> coveredByArray = new HashSet<>();
        var arrPat = java.util.regex.Pattern.compile("memcpy\\((local_[0-9a-f]+), k_\\1, (\\d+)\\);");
        var am = arrPat.matcher(joinedBody);
        while (am.find()) {
            long basePos = -Long.parseLong(am.group(1).substring(6), 16);
            int len = Integer.parseInt(am.group(2));
            foldedArrays.put(basePos, len);
            for (int k = 1; k < len; k++) coveredByArray.add(basePos + k);
        }
        List<String> slotNames = new ArrayList<>();
        List<Row> decls = new ArrayList<>();
        var rawSlots = new TreeSet<>(state.slots());
        for (long pos : rawSlots) {
            String canonical = Effects.slotName(pos);
            slotNames.add(canonical);
            if (coveredByArray.contains(pos)) continue;
            String disp = localNames.getOrDefault(canonical, canonical);
            if (!joinedBody.contains(disp)) continue;
            if (foldedArrays.containsKey(pos)) {
                decls.add(new Row(entry, "    uint8_t " + disp + "[" + foldedArrays.get(pos) + "];", false));
            } else {
                String ty = state.slotTypes().get(pos);
                if (ty != null) {
                    decls.add(new Row(entry, "    " + ty + " " + disp + ";", false));
                } else {
                    Long next = rawSlots.higher(pos);
                    long sz = (next != null && next - pos > 0 && next - pos <= 0x100) ? (next - pos) : 0x18;
                    decls.add(new Row(entry, "    uint8_t " + disp + "[0x" + Long.toHexString(sz) + "]; /* stack object */", false));
                }
            }
        }
        if (!decls.isEmpty()) {
            out.addAll(decls);
            out.add(new Row(entry, "", false));
        }
        out.addAll(simplified);
        out.add(new Row(block(flow.blocks().size() - 1).tail().rva(), "}", false));
        return new Result(List.copyOf(out), missing, total, state.slots().size(), List.copyOf(slotNames));
    }
}
