package omb;

import com.github.icedland.iced.x86.FlowControl;
import com.github.icedland.iced.x86.Instruction;
import com.github.icedland.iced.x86.MemorySize;
import com.github.icedland.iced.x86.Mnemonic;
import com.github.icedland.iced.x86.OpKind;
import com.github.icedland.iced.x86.Register;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

/** Split only on actual instruction boundaries with dominator, predecessor, and switch-table recovery helpers. */
record Flow(List<Block> blocks, Map<Long, Integer> starts, Map<Integer, SwitchMeta> switchMeta) {
    Flow(List<Block> blocks, Map<Long, Integer> starts) {
        this(blocks, starts, Map.of());
    }

    record SwitchMeta(long jmpRva, long caseBase, int[] caseValues, int[] targetBlocks, int defaultBlock, String pattern) {}

    record Block(List<Listing.Line> lines, int taken, int next, int[] switchTargets) {
        Block(List<Listing.Line> lines, int taken, int next) { this(lines, taken, next, new int[0]); }
        long start() { return lines.getFirst().rva(); }
        Listing.Line tail() { return lines.getLast(); }
        boolean conditional() { return tail().flow() == FlowControl.CONDITIONAL_BRANCH; }
        boolean isSwitch() { return switchTargets.length > 0; }
        boolean isTrivialJump() {
            return lines.size() == 1 && tail().flow() == FlowControl.UNCONDITIONAL_BRANCH && taken >= 0;
        }
    }

    static boolean terminal(Listing.Line l) {
        return l.branch() || l.flow() == FlowControl.RETURN || l.flow() == FlowControl.EXCEPTION ||
            l.flow() == FlowControl.INTERRUPT || l.op().equals(".byte");
    }

    List<List<Integer>> predecessors() {
        int n = blocks.size();
        List<List<Integer>> preds = new ArrayList<>(n);
        for (int i = 0; i < n; i++) preds.add(new ArrayList<>());
        for (int i = 0; i < n; i++) {
            var b = blocks.get(i);
            if (b.taken() >= 0 && b.taken() < n) preds.get(b.taken()).add(i);
            if (b.next() >= 0 && b.next() < n && b.next() != b.taken()) preds.get(b.next()).add(i);
            for (int sw : b.switchTargets()) {
                if (sw >= 0 && sw < n && !preds.get(sw).contains(i)) preds.get(sw).add(i);
            }
        }
        return preds;
    }

    int[] successors(int i) {
        var b = blocks.get(i);
        if (b.isSwitch()) return b.switchTargets();
        if (b.taken() >= 0 && b.next() >= 0 && b.taken() != b.next()) return new int[]{b.taken(), b.next()};
        if (b.taken() >= 0) return new int[]{b.taken()};
        if (b.next() >= 0) return new int[]{b.next()};
        return new int[0];
    }

    /** Total directed CFG edges `|E|`. */
    int edgeCount() {
        int e = 0;
        for (int i = 0; i < blocks.size(); i++) e += successors(i).length;
        return e;
    }

    /** McCabe Cyclomatic Complexity `CC = |E| - |V| + 2` (Blazytko obfuscation detection metric). */
    int cyclomaticComplexity() {
        int v = blocks.size();
        if (v == 0) return 0;
        return Math.max(1, edgeCount() - v + 2);
    }

    /** Average instructions per basic block across the function (detects unrolled crypto, MBA, and VM handlers). */
    double avgInsnsPerBlock() {
        int v = blocks.size();
        if (v == 0) return 0.0;
        int total = 0;
        for (var b : blocks) total += b.lines().size();
        return (double) total / v;
    }

    /**
     * Blazytko Control-Flow Flattening Score (2021):
     * `max_{x in BB(f) with back-edge u -> x where u in dominated(x)} |dominated(x)| / |BB(f)|`.
     * Scores >= 0.9 with >= 4 blocks strongly indicate a CFF dispatcher or central command state machine.
     */
    double flatteningScore() {
        int n = blocks.size();
        if (n < 2) return 0.0;
        int[] idom = dominators();
        var preds = predecessors();
        // Build dominator tree children lists
        List<List<Integer>> domTree = new ArrayList<>(n);
        for (int i = 0; i < n; i++) domTree.add(new ArrayList<>());
        for (int i = 1; i < n; i++) {
            if (idom[i] >= 0 && idom[i] < n && idom[i] != i) domTree.get(idom[i]).add(i);
        }
        double best = 0.0;
        BitSet domSet = new BitSet(n);
        ArrayDeque<Integer> stack = new ArrayDeque<>();
        for (int x = 0; x < n; x++) {
            if (idom[x] < 0) continue;
            domSet.clear();
            stack.clear();
            domSet.set(x);
            stack.push(x);
            while (!stack.isEmpty()) {
                int u = stack.pop();
                for (int c : domTree.get(u)) {
                    if (!domSet.get(c)) { domSet.set(c); stack.push(c); }
                }
            }
            boolean hasBackEdge = false;
            for (int p : preds.get(x)) {
                if (domSet.get(p)) { hasBackEdge = true; break; }
            }
            if (hasBackEdge) {
                double score = (double) domSet.cardinality() / n;
                if (score > best) best = score;
            }
        }
        return best;
    }

    /** Compute immediate post-dominators (exit node = blocks.size()). Blocks with no path to exit get -1. */
    int[] postDominators() {
        int n = blocks.size();
        int exit = n;
        int[] ipdom = new int[n + 1];
        Arrays.fill(ipdom, -1);
        if (n == 0) return ipdom;

        List<List<Integer>> revSuccs = new ArrayList<>(n + 1);
        List<List<Integer>> revPreds = new ArrayList<>(n + 1);
        for (int i = 0; i <= n; i++) { revSuccs.add(new ArrayList<>()); revPreds.add(new ArrayList<>()); }
        for (int i = 0; i < n; i++) {
            int[] sc = successors(i);
            if (sc.length == 0) {
                revSuccs.get(exit).add(i);
                revPreds.get(i).add(exit);
            } else {
                for (int s : sc) {
                    if (s >= 0 && s < n) {
                        revSuccs.get(s).add(i);
                        revPreds.get(i).add(s);
                    }
                }
            }
        }

        // Iterative post-order DFS on reversed CFG from virtual exit
        boolean[] visited = new boolean[n + 1];
        List<Integer> post = new ArrayList<>(n + 1);
        ArrayDeque<int[]> stack = new ArrayDeque<>();
        visited[exit] = true;
        stack.push(new int[]{exit, 0});
        while (!stack.isEmpty()) {
            int[] top = stack.peek();
            int u = top[0], idx = top[1]++;
            var children = revSuccs.get(u);
            if (idx < children.size()) {
                int c = children.get(idx);
                if (!visited[c]) { visited[c] = true; stack.push(new int[]{c, 0}); }
            } else {
                stack.pop();
                post.add(u);
            }
        }
        Collections.reverse(post);
        int[] rpoIdx = new int[n + 1];
        Arrays.fill(rpoIdx, -1);
        for (int i = 0; i < post.size(); i++) rpoIdx[post.get(i)] = i;

        ipdom[exit] = exit;
        boolean changed = true;
        while (changed) {
            changed = false;
            for (int b : post) {
                if (b == exit) continue;
                int newIpdom = -1;
                for (int p : revPreds.get(b)) {
                    if (ipdom[p] != -1) {
                        newIpdom = newIpdom == -1 ? p : intersect(ipdom, rpoIdx, p, newIpdom);
                    }
                }
                if (newIpdom != -1 && ipdom[b] != newIpdom) {
                    ipdom[b] = newIpdom;
                    changed = true;
                }
            }
        }
        return ipdom;
    }

    /** Detect natural loops via dominator back-edges: map header block -> set of blocks inside that loop. */
    Map<Integer, BitSet> naturalLoops(int[] idom) {
        int n = blocks.size();
        Map<Integer, BitSet> loops = new HashMap<>();
        var preds = predecessors();
        for (int tail = 0; tail < n; tail++) {
            for (int head : successors(tail)) {
                if (head >= 0 && head < n && dominates(idom, head, tail)) {
                    BitSet body = loops.computeIfAbsent(head, k -> new BitSet(n));
                    body.set(head);
                    if (!body.get(tail)) {
                        ArrayDeque<Integer> work = new ArrayDeque<>();
                        body.set(tail);
                        work.add(tail);
                        while (!work.isEmpty()) {
                            int cur = work.removeFirst();
                            for (int p : preds.get(cur)) {
                                if (!body.get(p)) { body.set(p); work.add(p); }
                            }
                        }
                    }
                }
            }
        }
        return loops;
    }

    /** Return reachable blocks in Reverse Post-Order (RPO) from block 0, followed by any unreachable blocks. */
    List<Integer> rpoOrder() {
        int n = blocks.size();
        boolean[] visited = new boolean[n];
        List<Integer> post = new ArrayList<>(n);
        if (n > 0) dfsPostOrder(0, visited, post);
        Collections.reverse(post);
        for (int i = 0; i < n; i++) if (!visited[i]) post.add(i);
        return post;
    }

    /** Compute immediate dominators using Cooper-Harvey-Kennedy iterative algorithm. Unreachable blocks get -1. */
    int[] dominators() {
        int n = blocks.size();
        int[] idom = new int[n];
        Arrays.fill(idom, -1);
        if (n == 0) return idom;
        var preds = predecessors();

        // Compute RPO order from block 0.
        boolean[] visited = new boolean[n];
        List<Integer> post = new ArrayList<>(n);
        dfsPostOrder(0, visited, post);
        Collections.reverse(post);
        int[] rpoIdx = new int[n];
        Arrays.fill(rpoIdx, -1);
        for (int i = 0; i < post.size(); i++) rpoIdx[post.get(i)] = i;

        idom[0] = 0;
        boolean changed = true;
        while (changed) {
            changed = false;
            for (int b : post) {
                if (b == 0) continue;
                int newIdom = -1;
                for (int p : preds.get(b)) {
                    if (idom[p] != -1) {
                        newIdom = newIdom == -1 ? p : intersect(idom, rpoIdx, p, newIdom);
                    }
                }
                if (newIdom != -1 && idom[b] != newIdom) {
                    idom[b] = newIdom;
                    changed = true;
                }
            }
        }
        return idom;
    }

    boolean dominates(int[] idom, int a, int b) {
        if (a < 0 || b < 0 || idom[b] == -1) return false;
        int cur = b;
        int guard = blocks.size() + 1;
        while (cur != a && cur != 0 && cur != -1 && guard-- > 0) cur = idom[cur];
        return cur == a;
    }

    private void dfsPostOrder(int start, boolean[] visited, List<Integer> post) {
        // Iterative DFS to avoid stack overflow on large functions.
        ArrayDeque<int[]> stack = new ArrayDeque<>();
        visited[start] = true;
        stack.push(new int[]{start, 0});
        while (!stack.isEmpty()) {
            int[] top = stack.peek();
            int u = top[0], step = top[1]++;
            int[] sc = successors(u);
            if (step < sc.length) {
                int child = sc[step];
                if (child >= 0 && child < blocks.size() && !visited[child]) {
                    visited[child] = true;
                    stack.push(new int[]{child, 0});
                }
            } else {
                stack.pop();
                post.add(u);
            }
        }
    }

    private static int intersect(int[] idom, int[] rpoIdx, int b1, int b2) {
        int f1 = b1, f2 = b2;
        int guard = idom.length * 2 + 2;
        while (f1 != f2 && guard-- > 0) {
            while (rpoIdx[f1] > rpoIdx[f2] && guard-- > 0) f1 = idom[f1];
            while (rpoIdx[f2] > rpoIdx[f1] && guard-- > 0) f2 = idom[f2];
        }
        return f1;
    }

    static Flow build(Listing listing) {
        return build(listing, null);
    }

    static Flow build(Listing listing, Image image) {
        var lines = listing.rows();
        if (lines.isEmpty()) return new Flow(List.of(), Map.of(), Map.of());
        Set<Long> leaders = new HashSet<>();
        leaders.add(lines.getFirst().rva());
        Map<Long, RecoveredSwitch> recoveredSwitches = new HashMap<>();
        Map<Long, IndirectResolver.BranchResolution> resolvedIndirect = new HashMap<>();

        if (image != null && image.isa() == Image.Isa.X86) {
            var resolver = new IndirectResolver(image.base());
            for (int i = 0; i < lines.size(); i++) {
                var line = lines.get(i);
                if (leaders.contains(line.rva()) && i > 0) resolver.reset();
                if (line.insn() != null && (line.flow() == FlowControl.INDIRECT_BRANCH || line.flow() == FlowControl.RETURN)) {
                    var br = resolver.resolveIndirectJump(line.insn());
                    if (br != null) {
                        resolvedIndirect.put(line.rva(), br);
                        if (br.takenRva() >= 0) leaders.add(br.takenRva());
                        if (!br.unconditional() && br.fallRva() >= 0) leaders.add(br.fallRva());
                    }
                }
                if (line.insn() != null) resolver.step(line.insn());
            }
        }

        for (int i = 0; i < lines.size(); i++) {
            var line = lines.get(i);
            if (line.branch() && line.target() != -1) leaders.add(line.target());
            if (image != null && line.flow() == FlowControl.INDIRECT_BRANCH && !resolvedIndirect.containsKey(line.rva())) {
                var sw = recoverJumpTable(image, listing, i);
                if (sw != null && !sw.targetRvas().isEmpty()) {
                    recoveredSwitches.put(line.rva(), sw);
                    leaders.addAll(sw.targetRvas());
                    if (sw.defaultRva() >= 0 && listing.range().contains(sw.defaultRva())) {
                        leaders.add(sw.defaultRva());
                    }
                }
            }
            if (terminal(line) && i + 1 < lines.size()) leaders.add(lines.get(i + 1).rva());
        }
        List<Integer> indices = new ArrayList<>();
        Map<Long, Integer> ids = new HashMap<>();
        for (int i = 0; i < lines.size(); i++) {
            long addr = lines.get(i).rva();
            if (!leaders.contains(addr)) continue;
            ids.put(addr, indices.size());
            indices.add(i);
        }
        List<Block> result = new ArrayList<>();
        Map<Integer, SwitchMeta> swMetaMap = new LinkedHashMap<>();
        for (int i = 0; i < indices.size(); i++) {
            var part = lines.subList(indices.get(i), i + 1 < indices.size() ? indices.get(i + 1) : lines.size());
            var tail = part.getLast();
            var indBr = resolvedIndirect.get(tail.rva());
            int taken = indBr != null ? ids.getOrDefault(indBr.takenRva(), -1)
                : (tail.branch() ? ids.getOrDefault(tail.target(), -1) : -1);
            int next;
            if (indBr != null) {
                next = indBr.unconditional() ? -1 : ids.getOrDefault(indBr.fallRva(), -1);
            } else {
                boolean falls = !terminal(tail) || tail.flow() == FlowControl.CONDITIONAL_BRANCH;
                next = falls && i + 1 < indices.size() ? i + 1 : -1;
            }
            var swRec = recoveredSwitches.get(tail.rva());
            int[] swTargets;
            if (swRec == null) {
                swTargets = new int[0];
            } else {
                List<Integer> caseVals = new ArrayList<>();
                List<Integer> tgtBlks = new ArrayList<>();
                Set<Integer> uniqTgts = new LinkedHashSet<>();
                for (int c = 0; c < swRec.targetRvas().size(); c++) {
                    int bid = ids.getOrDefault(swRec.targetRvas().get(c), -1);
                    if (bid >= 0) {
                        caseVals.add(swRec.caseValues().get(c));
                        tgtBlks.add(bid);
                        uniqTgts.add(bid);
                    }
                }
                swTargets = uniqTgts.stream().mapToInt(Integer::intValue).toArray();
                if (!tgtBlks.isEmpty()) {
                    int defBlk = swRec.defaultRva() >= 0 ? ids.getOrDefault(swRec.defaultRva(), -1) : -1;
                    swMetaMap.put(i, new SwitchMeta(
                        tail.rva(),
                        swRec.caseBase(),
                        caseVals.stream().mapToInt(Integer::intValue).toArray(),
                        tgtBlks.stream().mapToInt(Integer::intValue).toArray(),
                        defBlk,
                        swRec.pattern()));
                }
            }
            result.add(new Block(part, taken, next, swTargets));
        }
        return new Flow(List.copyOf(result), Map.copyOf(ids), Map.copyOf(swMetaMap));
    }

    private static final int MAX_SWITCH_CASES = 512;
    private static final int SWITCH_LOOKBACK = 28;

    private record RecoveredSwitch(long jmpRva, long caseBase, List<Integer> caseValues,
                                   List<Long> targetRvas, long defaultRva, String pattern) {}

    private record MemTableRef(long tableRva, String indexReg) {}

    /**
     * IDA/Hex-Rays-grade jump-table recovery across x86-64, x86-32, and AArch64:
     *  - Direct 64-bit / 32-bit VA tables (`jmp [table + idx*8]`, `mov r, [table + idx*8]; jmp r`)
     *  - MSVC x64 ImageBase-relative 32-bit RVA tables (`lea r12, [rip+__ImageBase]; mov eax, [r12 + idx*4 + tbl]; add rax, r12; jmp rax`)
     *  - Clang/GCC PIC signed-delta 32-bit tables (`lea rcx, [rip+tbl]; movsxd rax, [rcx + idx*4]; add rax, rcx; jmp rax`)
     *  - Two-level compressed byte/word index-table switches (MSVC/LLVM dense-sparse)
     *  - Subtracted-bias case bases (`sub`, `add -minCase`, `lea [src - minCase]`) + guard `defaultBlock`
     *  - AArch64 `adrp+add` + `ldrb`/`ldrh`/`ldrsw` + `adr` + `add x, x, w, sxtw #2` + `br x`
     */
    private static RecoveredSwitch recoverJumpTable(Image image, Listing listing, int jmpIdx) {
        if (image.isa() == Image.Isa.ARM64) {
            return recoverArm64JumpTable(image, listing, jmpIdx);
        }
        return recoverX86JumpTable(image, listing, jmpIdx);
    }

    private static RecoveredSwitch recoverX86JumpTable(Image image, Listing listing, int jmpIdx) {
        var rows = listing.rows();
        var range = listing.range();
        var jmpLine = rows.get(jmpIdx);
        Instruction jmpIns = jmpLine.insn();
        if (jmpIns == null || jmpIns.getOpCount() != 1) return null;

        // 1. Determine backward lookback window up to 28 insns across the current block + immediate guard block
        int minIdx = Math.max(0, jmpIdx - SWITCH_LOOKBACK);
        int winStart = jmpIdx;
        int condCrossed = 0;
        long invertedDefaultRva = -1L;
        int invertedGuardIdx = -1;
        for (int k = jmpIdx - 1; k >= minIdx; k--) {
            var l = rows.get(k);
            int fc = l.flow();
            if (fc == FlowControl.UNCONDITIONAL_BRANCH && condCrossed == 0
                    && k - 1 >= minIdx && rows.get(k - 1).flow() == FlowControl.CONDITIONAL_BRANCH) {
                long dispatchRva = rows.get(winStart).rva();
                var prev = rows.get(k - 1);
                if (prev.target() == dispatchRva && l.target() >= 0) {
                    invertedDefaultRva = l.target();
                    invertedGuardIdx = k - 1;
                    condCrossed++;
                    winStart = k - 1;
                    k--;
                    continue;
                }
            }
            if (fc == FlowControl.RETURN || fc == FlowControl.UNCONDITIONAL_BRANCH
                    || fc == FlowControl.INDIRECT_BRANCH || fc == FlowControl.EXCEPTION
                    || fc == FlowControl.INTERRUPT || l.op().equals(".byte")) {
                break;
            }
            if (fc == FlowControl.CONDITIONAL_BRANCH) {
                condCrossed++;
                if (condCrossed > 2) break;
            }
            winStart = k;
        }

        // 2. Seed prologue-hoisted callee-saved base registers (e.g. MSVC `lea r12, [rip + __ImageBase]` in block 0)
        boolean sysV64 = FunctionSsa.isSysV64(image);
        Map<String, Long> prologueBases = new HashMap<>();
        int proLimit = Math.min(winStart, 48);
        for (int k = 0; k < proLimit; k++) {
            var l = rows.get(k);
            Instruction ins = l.insn();
            if (ins == null) continue;
            if (l.flow() == FlowControl.RETURN || l.flow() == FlowControl.INDIRECT_BRANCH) break;
            int m = ins.getMnemonic();
            if (m == Mnemonic.LEA && ins.getOpCount() == 2 && ins.getOp0Kind() == OpKind.REGISTER
                    && ins.isIPRelativeMemoryOperand()) {
                String dst = FunctionSsa.canonicalReg(ins.getOp0Register());
                if (FunctionSsa.isCalleeSaved(dst, sysV64)) {
                    long rel = ins.ipRelativeMemoryAddress() - image.base();
                    if (rel == 0 || image.sectionAt(rel) != null) prologueBases.put(dst, rel);
                }
            } else if (ins.getOpCount() > 0 && ins.getOpKind(0) == OpKind.REGISTER
                    && m != Mnemonic.CMP && m != Mnemonic.TEST && m != Mnemonic.PUSH) {
                prologueBases.remove(FunctionSsa.canonicalReg(ins.getOp0Register()));
            }
        }

        // 3. Forward register-base propagation across [winStart .. jmpIdx]
        int winLen = jmpIdx - winStart + 1;
        List<Map<String, Long>> baseBefore = new ArrayList<>(winLen);
        Map<String, Long> curBases = new HashMap<>(prologueBases);
        for (int k = winStart; k <= jmpIdx; k++) {
            baseBefore.add(new HashMap<>(curBases));
            var l = rows.get(k);
            Instruction ins = l.insn();
            if (ins == null) continue;
            int m = ins.getMnemonic();
            if (m == Mnemonic.LEA && ins.getOpCount() == 2 && ins.getOp0Kind() == OpKind.REGISTER) {
                String dst = FunctionSsa.canonicalReg(ins.getOp0Register());
                if (ins.isIPRelativeMemoryOperand()) {
                    long rel = ins.ipRelativeMemoryAddress() - image.base();
                    if (rel == 0 || image.sectionAt(rel) != null) curBases.put(dst, rel);
                    else curBases.remove(dst);
                } else if (ins.getMemoryBase() != Register.NONE && ins.getMemoryIndex() == Register.NONE) {
                    String b = FunctionSsa.canonicalReg(ins.getMemoryBase());
                    Long bv = curBases.get(b);
                    if (bv != null) curBases.put(dst, bv + signedDisp(ins, image.bits()));
                    else curBases.remove(dst);
                } else {
                    curBases.remove(dst);
                }
            } else if (m == Mnemonic.MOV && ins.getOpCount() == 2 && ins.getOp0Kind() == OpKind.REGISTER) {
                String dst = FunctionSsa.canonicalReg(ins.getOp0Register());
                int k1 = ins.getOp1Kind();
                if (k1 == OpKind.REGISTER) {
                    String src = FunctionSsa.canonicalReg(ins.getOp1Register());
                    if (curBases.containsKey(src)) curBases.put(dst, curBases.get(src));
                    else curBases.remove(dst);
                } else if (isImmOp(k1)) {
                    long imm = unsignedImm(ins, 1);
                    long rva = (image.base() != 0 && imm >= image.base()) ? (imm - image.base()) : imm;
                    if ((image.base() != 0 && imm == image.base()) || image.sectionAt(rva) != null) {
                        curBases.put(dst, rva);
                    } else {
                        curBases.remove(dst);
                    }
                } else {
                    curBases.remove(dst);
                }
            } else if ((m == Mnemonic.ADD || m == Mnemonic.SUB) && ins.getOpCount() == 2
                    && ins.getOp0Kind() == OpKind.REGISTER && isImmOp(ins.getOp1Kind())) {
                String dst = FunctionSsa.canonicalReg(ins.getOp0Register());
                if (curBases.containsKey(dst)) {
                    long d = signedImm(ins, 1);
                    curBases.put(dst, m == Mnemonic.ADD ? curBases.get(dst) + d : curBases.get(dst) - d);
                }
            } else if (l.call()) {
                for (String vol : new String[]{"rax", "rcx", "rdx", "r8", "r9", "r10", "r11"}) curBases.remove(vol);
                if (sysV64) { curBases.remove("rdi"); curBases.remove("rsi"); }
            } else if (ins.getOpCount() > 0 && ins.getOpKind(0) == OpKind.REGISTER
                    && m != Mnemonic.CMP && m != Mnemonic.TEST && m != Mnemonic.PUSH) {
                curBases.remove(FunctionSsa.canonicalReg(ins.getOp0Register()));
            }
        }

        // 4. Backward trace from jmpIdx to recover jump table address, entry size, add-base, and index register
        long jmpTableRva = -1L;
        int jmpEntrySize = 0;
        boolean jmpEntrySigned = false;
        boolean jmpHasAdd = false;
        long addBaseRva = 0L;
        String idxReg = null;
        int jmpLoadIdx = -1;

        if (jmpIns.getOp0Kind() == OpKind.MEMORY) {
            // Direct `jmp qword/dword ptr [table + idx*scale]` (must not be RIP-relative IAT thunk!)
            if (jmpIns.isIPRelativeMemoryOperand()) return null;
            var ref = resolveMemTable(jmpIns, baseBefore.get(jmpIdx - winStart), image);
            if (ref == null) return null;
            jmpTableRva = ref.tableRva();
            idxReg = ref.indexReg();
            int defSz = image.bits() == 32 ? 4 : 8;
            jmpEntrySize = memSizeBytes(jmpIns.getMemorySize(), defSz);
            jmpLoadIdx = jmpIdx;
        } else if (jmpIns.getOp0Kind() == OpKind.REGISTER) {
            String curReg = FunctionSsa.canonicalReg(jmpIns.getOp0Register());
            for (int k = jmpIdx - 1; k >= winStart; k--) {
                var l = rows.get(k);
                if (l.flow() == FlowControl.CONDITIONAL_BRANCH) break;
                Instruction ins = l.insn();
                if (ins == null) continue;
                int m = ins.getMnemonic();
                if (m == Mnemonic.CDQE && curReg.equals("rax")) continue;
                if (ins.getOpCount() < 1 || ins.getOp0Kind() != OpKind.REGISTER) continue;
                if (m == Mnemonic.CMP || m == Mnemonic.TEST || m == Mnemonic.PUSH) continue;
                if (!FunctionSsa.canonicalReg(ins.getOp0Register()).equals(curReg)) continue;

                var st = baseBefore.get(k - winStart);
                if (m == Mnemonic.MOV && ins.getOpCount() == 2 && ins.getOp1Kind() == OpKind.REGISTER) {
                    curReg = FunctionSsa.canonicalReg(ins.getOp1Register());
                } else if ((m == Mnemonic.MOVSXD || m == Mnemonic.MOVSX || m == Mnemonic.MOVZX)
                        && ins.getOpCount() == 2 && ins.getOp1Kind() == OpKind.REGISTER) {
                    curReg = FunctionSsa.canonicalReg(ins.getOp1Register());
                } else if (m == Mnemonic.ADD && ins.getOpCount() == 2 && ins.getOp1Kind() == OpKind.REGISTER && !jmpHasAdd) {
                    String rA = curReg;
                    String rB = FunctionSsa.canonicalReg(ins.getOp1Register());
                    if (st.containsKey(rB)) {
                        jmpHasAdd = true;
                        addBaseRva = st.get(rB);
                    } else if (st.containsKey(rA)) {
                        jmpHasAdd = true;
                        addBaseRva = st.get(rA);
                        curReg = rB;
                    } else {
                        break;
                    }
                } else if (m == Mnemonic.LEA && ins.getOpCount() == 2 && ins.getOp1Kind() == OpKind.MEMORY
                        && !jmpHasAdd && ins.getMemoryBase() != Register.NONE && ins.getMemoryIndex() != Register.NONE
                        && ins.getMemoryIndexScale() == 1 && ins.getMemoryDisplacement64() == 0) {
                    String rA = FunctionSsa.canonicalReg(ins.getMemoryBase());
                    String rB = FunctionSsa.canonicalReg(ins.getMemoryIndex());
                    if (st.containsKey(rA)) {
                        jmpHasAdd = true;
                        addBaseRva = st.get(rA);
                        curReg = rB;
                    } else if (st.containsKey(rB)) {
                        jmpHasAdd = true;
                        addBaseRva = st.get(rB);
                        curReg = rA;
                    } else {
                        break;
                    }
                } else if ((m == Mnemonic.MOV || m == Mnemonic.MOVSXD || m == Mnemonic.MOVSX || m == Mnemonic.MOVZX)
                        && ins.getOpCount() == 2 && ins.getOp1Kind() == OpKind.MEMORY) {
                    var ref = resolveMemTable(ins, st, image);
                    if (ref == null) break;
                    jmpTableRva = ref.tableRva();
                    idxReg = ref.indexReg();
                    int fallbackSz = ins.getMemoryIndexScale() > 1 ? ins.getMemoryIndexScale()
                        : (m == Mnemonic.MOVSXD ? 4 : (FunctionSsa.regBits(ins.getOp0Register()) / 8));
                    jmpEntrySize = memSizeBytes(ins.getMemorySize(), fallbackSz);
                    jmpEntrySigned = (m == Mnemonic.MOVSXD || m == Mnemonic.MOVSX);
                    jmpLoadIdx = k;
                    break;
                } else {
                    break;
                }
            }
        }
        if (jmpTableRva < 0 || idxReg == null || jmpEntrySize <= 0) return null;
        int jmpRawOff = image.rawOffset(jmpTableRva, jmpEntrySize);
        if (jmpRawOff < 0) return null;
        var jmpSec = image.sectionAt(jmpTableRva);
        int jmpSecEnd = jmpSec != null ? Math.min(image.data().length, jmpSec.rawOffset() + jmpSec.rawSize()) : image.data().length;

        // 5. Check for two-level compressed byte/word index table feeding idxReg
        boolean twoLevel = false;
        long idxTableRva = -1L;
        int idxEntrySize = 0;
        int idxRawOff = -1;
        int idxSecEnd = 0;
        int idxLoadIdx = -1;
        String trackIdx = idxReg;

        for (int k = jmpLoadIdx - 1; k >= winStart; k--) {
            var l = rows.get(k);
            if (l.flow() == FlowControl.CONDITIONAL_BRANCH) break;
            Instruction ins = l.insn();
            if (ins == null) continue;
            int m = ins.getMnemonic();
            if (m == Mnemonic.CDQE && trackIdx.equals("rax")) continue;
            if (ins.getOpCount() < 1 || ins.getOp0Kind() != OpKind.REGISTER) continue;
            if (m == Mnemonic.CMP || m == Mnemonic.TEST || m == Mnemonic.PUSH) continue;
            if (!FunctionSsa.canonicalReg(ins.getOp0Register()).equals(trackIdx)) continue;

            if ((m == Mnemonic.MOV || m == Mnemonic.MOVZX || m == Mnemonic.MOVSX || m == Mnemonic.MOVSXD)
                    && ins.getOpCount() == 2) {
                if (ins.getOp1Kind() == OpKind.REGISTER) {
                    trackIdx = FunctionSsa.canonicalReg(ins.getOp1Register());
                } else if (ins.getOp1Kind() == OpKind.MEMORY) {
                    int sz = memSizeBytes(ins.getMemorySize(), 0);
                    if (sz == 1 || sz == 2) {
                        var ref = resolveMemTable(ins, baseBefore.get(k - winStart), image);
                        if (ref != null) {
                            int ro = image.rawOffset(ref.tableRva(), sz * 2);
                            if (ro >= 0) {
                                twoLevel = true;
                                idxTableRva = ref.tableRva();
                                idxEntrySize = sz;
                                idxRawOff = ro;
                                var idxSec = image.sectionAt(idxTableRva);
                                idxSecEnd = idxSec != null
                                    ? Math.min(image.data().length, idxSec.rawOffset() + idxSec.rawSize())
                                    : image.data().length;
                                trackIdx = ref.indexReg();
                                idxLoadIdx = k;
                            }
                        }
                    }
                    break;
                } else {
                    break;
                }
            } else if (m == Mnemonic.SHL || m == Mnemonic.AND) {
                // Pre-scale or bitmask on index register — keep tracing back
                continue;
            } else {
                break;
            }
        }

        // 6. Recover bounds (`cmp` / `and`), `defaultRva` (guard branch), and subtracted-bias `caseBase`
        long defaultRva = invertedDefaultRva;
        int bound = -1;
        boolean boundStrict = true;
        int cmpIdx = -1;
        String cmpReg = trackIdx;
        long caseBase = 0L;
        boolean caseBaseFound = false;

        int searchFrom = twoLevel ? idxLoadIdx - 1 : jmpLoadIdx - 1;
        for (int k = searchFrom; k >= winStart; k--) {
            var l = rows.get(k);
            Instruction ins = l.insn();
            if (ins == null) continue;
            int m = ins.getMnemonic();

            if (cmpIdx < 0) {
                if (l.flow() == FlowControl.CONDITIONAL_BRANCH) {
                    if (k == invertedGuardIdx) {
                        if (m == Mnemonic.JBE || m == Mnemonic.JLE) boundStrict = true;
                        else if (m == Mnemonic.JB || m == Mnemonic.JL) boundStrict = false;
                    } else if (defaultRva < 0) {
                        if (m == Mnemonic.JA || m == Mnemonic.JG) {
                            defaultRva = l.target();
                            boundStrict = true;
                        } else if (m == Mnemonic.JAE || m == Mnemonic.JGE) {
                            defaultRva = l.target();
                            boundStrict = false;
                        }
                    }
                    continue;
                }
                if (m == Mnemonic.CMP && ins.getOpCount() == 2 && isImmOp(ins.getOp1Kind())) {
                    long imm = unsignedImm(ins, 1);
                    int cand = boundStrict ? (int) imm + 1 : (int) imm;
                    if (imm >= 1 && cand >= 2 && cand <= MAX_SWITCH_CASES) {
                        bound = cand;
                        cmpIdx = k;
                        if (ins.getOp0Kind() == OpKind.REGISTER) {
                            cmpReg = FunctionSsa.canonicalReg(ins.getOp0Register());
                        }
                    }
                    continue;
                }
                if (m == Mnemonic.AND && ins.getOpCount() == 2 && isImmOp(ins.getOp1Kind())) {
                    long mask = unsignedImm(ins, 1);
                    if (mask >= 1 && mask < MAX_SWITCH_CASES && (mask & (mask + 1)) == 0) {
                        bound = (int) mask + 1;
                        cmpIdx = k;
                        if (ins.getOp0Kind() == OpKind.REGISTER) {
                            cmpReg = FunctionSsa.canonicalReg(ins.getOp0Register());
                        }
                    }
                    continue;
                }
                if ((m == Mnemonic.MOV || m == Mnemonic.MOVZX || m == Mnemonic.MOVSX || m == Mnemonic.MOVSXD)
                        && ins.getOpCount() == 2 && ins.getOp0Kind() == OpKind.REGISTER
                        && ins.getOp1Kind() == OpKind.REGISTER
                        && FunctionSsa.canonicalReg(ins.getOp0Register()).equals(cmpReg)) {
                    cmpReg = FunctionSsa.canonicalReg(ins.getOp1Register());
                }
            } else if (!caseBaseFound && cmpReg != null && ins.getOpCount() >= 2
                    && ins.getOp0Kind() == OpKind.REGISTER
                    && FunctionSsa.canonicalReg(ins.getOp0Register()).equals(cmpReg)) {
                if (m == Mnemonic.SUB && isImmOp(ins.getOp1Kind())) {
                    caseBase = signedImm(ins, 1);
                    caseBaseFound = true;
                } else if (m == Mnemonic.ADD && isImmOp(ins.getOp1Kind())) {
                    caseBase = -signedImm(ins, 1);
                    caseBaseFound = true;
                } else if (m == Mnemonic.LEA && ins.getOp1Kind() == OpKind.MEMORY
                        && ins.getMemoryBase() != Register.NONE && ins.getMemoryIndex() == Register.NONE) {
                    int mb = ins.getMemoryBase();
                    if (mb != Register.RIP && mb != Register.EIP
                            && mb != Register.RSP && mb != Register.ESP
                            && mb != Register.RBP && mb != Register.EBP) {
                        long d = signedDisp(ins, image.bits());
                        if (d != 0) {
                            caseBase = -d;
                            caseBaseFound = true;
                        }
                    }
                } else if ((m == Mnemonic.MOV || m == Mnemonic.MOVZX || m == Mnemonic.MOVSX || m == Mnemonic.MOVSXD)
                        && ins.getOp1Kind() == OpKind.REGISTER) {
                    cmpReg = FunctionSsa.canonicalReg(ins.getOp1Register());
                } else if (m != Mnemonic.CMP && m != Mnemonic.TEST) {
                    cmpReg = null;
                }
            }
        }

        // 7. Read table entries (up to bound / MAX_SWITCH_CASES)
        int limit = bound > 0 ? Math.min(MAX_SWITCH_CASES, bound) : (twoLevel ? 64 : MAX_SWITCH_CASES);
        byte[] data = image.data();
        var buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        List<Integer> caseValues = new ArrayList<>();
        List<Long> targetRvas = new ArrayList<>();

        for (int i = 0; i < limit; i++) {
            int entryIdx;
            if (twoLevel) {
                int ipos = idxRawOff + i * idxEntrySize;
                if (ipos < 0 || ipos + idxEntrySize > idxSecEnd || ipos + idxEntrySize > data.length) break;
                entryIdx = idxEntrySize == 1 ? (data[ipos] & 0xFF) : (buf.getShort(ipos) & 0xFFFF);
            } else {
                entryIdx = i;
            }
            long tgt = readX86JumpEntry(buf, data, jmpRawOff, jmpSecEnd, entryIdx, jmpEntrySize,
                jmpEntrySigned, jmpHasAdd, addBaseRva, jmpTableRva, image, range);
            if (tgt < 0) break;
            caseValues.add((int) (caseBase + i));
            targetRvas.add(tgt);
        }
        if (targetRvas.size() < 2) return null;

        String pattern;
        if (twoLevel) {
            pattern = !jmpHasAdd ? "x64-two-level-va"
                : (addBaseRva == 0 ? "x64-two-level-rva" : "x64-two-level-pic");
        } else if (!jmpHasAdd) {
            pattern = image.bits() == 32 ? "x86-direct-va" : "x64-direct-va";
        } else if (addBaseRva == 0) {
            pattern = "x64-msvc-rva";
        } else {
            pattern = "x64-pic-delta";
        }
        return new RecoveredSwitch(jmpLine.rva(), caseBase, List.copyOf(caseValues), List.copyOf(targetRvas), defaultRva, pattern);
    }

    private static long readX86JumpEntry(ByteBuffer buf, byte[] data, int jmpRawOff, int jmpSecEnd, int entryIdx,
                                         int entrySize, boolean signed, boolean hasAdd, long addBaseRva,
                                         long jmpTableRva, Image image, Image.Range range) {
        long byteOff = (long) entryIdx * entrySize;
        if (byteOff < 0 || byteOff > jmpSecEnd - jmpRawOff) return -1L;
        int pos = jmpRawOff + (int) byteOff;
        if (pos < 0 || pos + entrySize > jmpSecEnd || pos + entrySize > data.length) return -1L;

        if (!hasAdd) {
            if (entrySize == 8) {
                long va = buf.getLong(pos);
                long rva = va - image.base();
                if (range.contains(rva)) return rva;
                if (image.base() == 0 && range.contains(va)) return va;
                return -1L;
            }
            if (entrySize == 4) {
                long va = Integer.toUnsignedLong(buf.getInt(pos));
                long rva = (image.base() != 0 && va >= image.base()) ? (va - image.base()) : va;
                if (range.contains(rva)) return rva;
                if (range.contains(va)) return va;
                return -1L;
            }
            return -1L;
        }
        if (entrySize == 4) {
            int e = buf.getInt(pos);
            if (addBaseRva == 0) {
                long asRva = Integer.toUnsignedLong(e);
                if (range.contains(asRva)) return asRva;
                long asDelta = jmpTableRva + e;
                return range.contains(asDelta) ? asDelta : -1L;
            } else {
                long asDelta = addBaseRva + e;
                if (range.contains(asDelta)) return asDelta;
                long asRva = Integer.toUnsignedLong(e);
                return range.contains(asRva) ? asRva : -1L;
            }
        }
        if (entrySize == 2) {
            int e = signed ? buf.getShort(pos) : (buf.getShort(pos) & 0xFFFF);
            long t = addBaseRva + e;
            return range.contains(t) ? t : -1L;
        }
        if (entrySize == 1) {
            int e = signed ? data[pos] : (data[pos] & 0xFF);
            long t = addBaseRva + e;
            return range.contains(t) ? t : -1L;
        }
        if (entrySize == 8) {
            long t = addBaseRva + buf.getLong(pos);
            return range.contains(t) ? t : -1L;
        }
        return -1L;
    }

    private static MemTableRef resolveMemTable(Instruction ins, Map<String, Long> bases, Image image) {
        int base = ins.getMemoryBase();
        int idx = ins.getMemoryIndex();
        int scale = ins.getMemoryIndexScale();
        if (base == Register.NONE && idx != Register.NONE) {
            long disp = unsignedDisp(ins, image.bits());
            long rva = (image.base() != 0 && disp >= image.base()) ? (disp - image.base()) : disp;
            if (rva >= 0 && image.sectionAt(rva) != null) {
                return new MemTableRef(rva, FunctionSsa.canonicalReg(idx));
            }
            return null;
        }
        if (base != Register.NONE && idx != Register.NONE) {
            String cb = FunctionSsa.canonicalReg(base);
            String ci = FunctionSsa.canonicalReg(idx);
            if (bases.containsKey(cb)) {
                long rva = bases.get(cb) + signedDisp(ins, image.bits());
                if (rva >= 0 && image.sectionAt(rva) != null) return new MemTableRef(rva, ci);
            }
            if (scale == 1 && bases.containsKey(ci)) {
                long rva = bases.get(ci) + signedDisp(ins, image.bits());
                if (rva >= 0 && image.sectionAt(rva) != null) return new MemTableRef(rva, cb);
            }
            return null;
        }
        if (base != Register.NONE && idx == Register.NONE
                && base != Register.RIP && base != Register.EIP
                && base != Register.RSP && base != Register.ESP
                && base != Register.RBP && base != Register.EBP) {
            String cb = FunctionSsa.canonicalReg(base);
            if (!bases.containsKey(cb)) {
                long disp = unsignedDisp(ins, image.bits());
                long rva = (image.base() != 0 && disp >= image.base()) ? (disp - image.base()) : disp;
                if (rva > 0 && image.sectionAt(rva) != null) {
                    return new MemTableRef(rva, cb);
                }
            }
        }
        return null;
    }

    private static boolean isImmOp(int opKind) {
        return opKind >= OpKind.IMMEDIATE8 && opKind <= OpKind.IMMEDIATE32TO64;
    }

    private static long signedImm(Instruction ins, int op) {
        return switch (ins.getOpKind(op)) {
            case OpKind.IMMEDIATE8 -> ins.getImmediate8();
            case OpKind.IMMEDIATE8_2ND -> ins.getImmediate8_2nd();
            case OpKind.IMMEDIATE16 -> ins.getImmediate16();
            case OpKind.IMMEDIATE32 -> ins.getImmediate32();
            case OpKind.IMMEDIATE64 -> ins.getImmediate64();
            case OpKind.IMMEDIATE8TO16 -> ins.getImmediate8to16();
            case OpKind.IMMEDIATE8TO32 -> ins.getImmediate8to32();
            case OpKind.IMMEDIATE8TO64 -> ins.getImmediate8to64();
            case OpKind.IMMEDIATE32TO64 -> ins.getImmediate32to64();
            default -> ins.getImmediate(op);
        };
    }

    private static long unsignedImm(Instruction ins, int op) {
        return switch (ins.getOpKind(op)) {
            case OpKind.IMMEDIATE8 -> ins.getImmediate8() & 0xFFL;
            case OpKind.IMMEDIATE8_2ND -> ins.getImmediate8_2nd() & 0xFFL;
            case OpKind.IMMEDIATE16 -> ins.getImmediate16() & 0xFFFFL;
            case OpKind.IMMEDIATE32 -> Integer.toUnsignedLong(ins.getImmediate32());
            case OpKind.IMMEDIATE64 -> ins.getImmediate64();
            case OpKind.IMMEDIATE8TO16 -> ins.getImmediate8to16() & 0xFFFFL;
            case OpKind.IMMEDIATE8TO32 -> Integer.toUnsignedLong(ins.getImmediate8to32());
            case OpKind.IMMEDIATE8TO64 -> ins.getImmediate8to64();
            case OpKind.IMMEDIATE32TO64 -> ins.getImmediate32to64();
            default -> ins.getImmediate(op);
        };
    }

    private static long signedDisp(Instruction ins, int bits) {
        long d = ins.getMemoryDisplacement64();
        if (bits == 32) return (int) d;
        if ((d & 0xFFFFFFFF00000000L) == 0 && (d & 0x80000000L) != 0) return (int) d;
        return d;
    }

    private static long unsignedDisp(Instruction ins, int bits) {
        long d = ins.getMemoryDisplacement64();
        return bits == 32 ? (d & 0xFFFFFFFFL) : d;
    }

    private static int memSizeBytes(int memSize, int fallback) {
        return switch (memSize) {
            case MemorySize.UINT8, MemorySize.INT8 -> 1;
            case MemorySize.UINT16, MemorySize.INT16 -> 2;
            case MemorySize.UINT32, MemorySize.INT32 -> 4;
            case MemorySize.UINT64, MemorySize.INT64 -> 8;
            default -> fallback;
        };
    }

    /**
     * AArch64 switch jump-table recovery using raw 32-bit ARMv8 instruction words:
     * detects `adrp+add` table base + `ldrb`/`ldrh`/`ldrsb`/`ldrsh`/`ldrsw`/`ldr` + `adr`
     * + `add x, x, w, sxtw/uxtb/sxth #2` (or shifted reg `lsl #2`) + `br x`, plus guard `cmp`/`b.hi` & `sub` bias.
     */
    private static RecoveredSwitch recoverArm64JumpTable(Image image, Listing listing, int jmpIdx) {
        var rows = listing.rows();
        var range = listing.range();
        var jmpLine = rows.get(jmpIdx);
        byte[] data = image.data();
        var buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);

        int jmpOff = image.rawOffset(jmpLine.rva(), 4);
        if (jmpOff < 0) return null;
        int jmpW = buf.getInt(jmpOff);
        if ((jmpW & 0xFFFFFC1F) != 0xD61F0000) return null; // must be `br Xn`
        int jmpReg = (jmpW >>> 5) & 31;

        int minIdx = Math.max(0, jmpIdx - SWITCH_LOOKBACK);
        int winStart = jmpIdx;
        int condCrossed = 0;
        for (int k = jmpIdx - 1; k >= minIdx; k--) {
            var l = rows.get(k);
            int fc = l.flow();
            if (fc == FlowControl.RETURN || fc == FlowControl.UNCONDITIONAL_BRANCH
                    || fc == FlowControl.INDIRECT_BRANCH || fc == FlowControl.EXCEPTION
                    || fc == FlowControl.INTERRUPT) {
                break;
            }
            if (fc == FlowControl.CONDITIONAL_BRANCH) {
                condCrossed++;
                if (condCrossed > 2) break;
            }
            winStart = k;
        }

        int winLen = jmpIdx - winStart + 1;
        int[] words = new int[winLen];
        long[][] addrBefore = new long[winLen][32];
        long[] curAddr = new long[32];
        Arrays.fill(curAddr, -1L);

        // Forward PC-relative address tracking (`adr`, `adrp`, `add imm`, `mov reg`)
        for (int idx = 0; idx < winLen; idx++) {
            System.arraycopy(curAddr, 0, addrBefore[idx], 0, 32);
            var l = rows.get(winStart + idx);
            int off = image.rawOffset(l.rva(), 4);
            if (off < 0) continue;
            int w = buf.getInt(off);
            words[idx] = w;
            if ((w & 0x1F000000) == 0x10000000) { // ADR / ADRP
                boolean page = w < 0;
                int immlo = (w >>> 29) & 3;
                int immhi = (w >>> 5) & 0x7FFFF;
                long imm = arm64Sext(((long) immhi << 2) | immlo, 21);
                int rd = w & 31;
                if (rd < 31) curAddr[rd] = page ? ((l.rva() & ~0xFFFL) + (imm << 12)) : (l.rva() + imm);
            } else if ((w & 0x7F000000) == 0x11000000 && ((w >>> 29) & 3) == 0) { // ADD imm (sub=0, s=0)
                int rn = (w >>> 5) & 31, rd = w & 31;
                int shift = ((w >>> 22) & 3) == 1 ? 12 : 0;
                long imm = ((w >>> 10) & 0xFFFL) << shift;
                if (rd < 31) curAddr[rd] = (rn < 31 && curAddr[rn] >= 0) ? (curAddr[rn] + imm) : -1L;
            } else if ((w & 0x7FE0FFE0) == 0x2A0003E0) { // MOV rd, rm (ORR with rn=31, imm6=0)
                int rm = (w >>> 16) & 31, rd = w & 31;
                if (rd < 31) curAddr[rd] = rm < 31 ? curAddr[rm] : -1L;
            } else if (l.flow() == FlowControl.CALL || l.flow() == FlowControl.INDIRECT_CALL) {
                for (int r = 0; r <= 18; r++) curAddr[r] = -1L;
            } else if (l.flow() == FlowControl.NEXT && (w & 0x3B000000) != 0x39000000) {
                int rd = w & 31;
                if (rd < 31 && !l.op().startsWith("str") && !l.op().equals("stp") && !l.op().equals("cmp")) {
                    curAddr[rd] = -1L;
                }
            }
        }

        // Backward trace from `br Xn`
        int curReg = jmpReg;
        boolean hasAdd = false;
        long anchorRva = -1L;
        int entryShift = 0;
        boolean extSigned = false;
        long jmpTableRva = -1L;
        int jmpEntrySize = 0;
        boolean jmpEntrySigned = false;
        int idxReg = -1;
        int jmpLoadRel = -1;

        for (int rel = winLen - 2; rel >= 0; rel--) {
            var l = rows.get(winStart + rel);
            if (l.flow() == FlowControl.CONDITIONAL_BRANCH) break;
            int w = words[rel];
            if (w == 0) continue;

            // ADD (extended register): `add xD, xN, wM, sxtw/uxtb/sxth #imm3`
            if (!hasAdd && (w & 0x7FE00000) == 0x0B200000 && (w & 31) == curReg) {
                int rn = (w >>> 5) & 31, rm = (w >>> 16) & 31;
                int option = (w >>> 13) & 7;
                int imm3 = (w >>> 10) & 7;
                if (rn < 31 && addrBefore[rel][rn] >= 0) {
                    hasAdd = true;
                    anchorRva = addrBefore[rel][rn];
                    entryShift = imm3;
                    extSigned = (option & 4) != 0;
                    curReg = rm;
                    continue;
                }
            }
            // ADD (shifted register): `add xD, xN, xM [, lsl #imm6]`
            if (!hasAdd && (w & 0x7F200000) == 0x0B000000 && (w & 31) == curReg) {
                int rn = (w >>> 5) & 31, rm = (w >>> 16) & 31;
                int shiftType = (w >>> 22) & 3;
                int imm6 = (w >>> 10) & 63;
                if (shiftType == 0 && rn < 31 && addrBefore[rel][rn] >= 0) {
                    hasAdd = true;
                    anchorRva = addrBefore[rel][rn];
                    entryShift = imm6;
                    curReg = rm;
                    continue;
                }
                if (shiftType == 0 && imm6 == 0 && rm < 31 && addrBefore[rel][rm] >= 0) {
                    hasAdd = true;
                    anchorRva = addrBefore[rel][rm];
                    entryShift = 0;
                    curReg = rn;
                    continue;
                }
            }
            // LSL / SXTW / UXTW on entry register before ADD
            if ((w & 0x1F800000) == 0x13000000 && (w & 31) == curReg) {
                int opc = (w >>> 29) & 3;
                int immr = (w >>> 16) & 63, imms = (w >>> 10) & 63;
                int rn = (w >>> 5) & 31;
                boolean sf = w < 0;
                int width = sf ? 64 : 32;
                if (opc == 2 && imms + 1 == immr) { // LSL
                    entryShift += (width - immr);
                    curReg = rn;
                    continue;
                }
                if (opc == 0 && immr == 0 && (imms == 7 || imms == 15 || imms == 31)) {
                    extSigned = true;
                    curReg = rn;
                    continue;
                }
            }
            // LDR[B|H|SB|SH|SW] (register offset): `(w & 0x3B200C00) == 0x38200800`
            if ((w & 0x3B200C00) == 0x38200800 && (w & 31) == curReg) {
                int size = (w >>> 30) & 3;
                int opc = (w >>> 22) & 3;
                boolean validLoad = (opc == 1) || (opc == 2 && size <= 2) || (opc == 3 && size <= 1);
                int rn = (w >>> 5) & 31, rm = (w >>> 16) & 31;
                if (validLoad && rn < 31 && addrBefore[rel][rn] >= 0) {
                    jmpTableRva = addrBefore[rel][rn];
                    jmpEntrySize = 1 << size;
                    jmpEntrySigned = (opc >= 2) || extSigned;
                    idxReg = rm;
                    jmpLoadRel = rel;
                    break;
                }
            }
        }
        if (jmpTableRva < 0 || idxReg < 0 || jmpEntrySize <= 0) return null;
        int jmpRawOff = image.rawOffset(jmpTableRva, jmpEntrySize);
        if (jmpRawOff < 0) return null;
        var jmpSec = image.sectionAt(jmpTableRva);
        int jmpSecEnd = jmpSec != null ? Math.min(data.length, jmpSec.rawOffset() + jmpSec.rawSize()) : data.length;

        // Check for optional two-level ARM64 byte/halfword index table on idxReg
        boolean twoLevel = false;
        int idxEntrySize = 0, idxRawOff = -1, idxSecEnd = 0;
        int trackIdx = idxReg;
        int searchFrom = jmpLoadRel - 1;
        for (int rel = jmpLoadRel - 1; rel >= 0; rel--) {
            var l = rows.get(winStart + rel);
            if (l.flow() == FlowControl.CONDITIONAL_BRANCH) break;
            int w = words[rel];
            if ((w & 0x3B200C00) == 0x38200800 && (w & 31) == trackIdx) {
                int size = (w >>> 30) & 3, opc = (w >>> 22) & 3;
                int rn = (w >>> 5) & 31, rm = (w >>> 16) & 31;
                if (opc == 1 && (size == 0 || size == 1) && rn < 31 && addrBefore[rel][rn] >= 0) {
                    long tbl = addrBefore[rel][rn];
                    int sz = 1 << size;
                    int ro = image.rawOffset(tbl, sz * 2);
                    if (ro >= 0) {
                        twoLevel = true;
                        idxEntrySize = sz;
                        idxRawOff = ro;
                        var isec = image.sectionAt(tbl);
                        idxSecEnd = isec != null ? Math.min(data.length, isec.rawOffset() + isec.rawSize()) : data.length;
                        trackIdx = rm;
                        searchFrom = rel - 1;
                    }
                }
                break;
            }
        }

        // Guard (`b.hi` / `b.hs` / `b.gt` / `b.ge`), `cmp`, and `sub`/`add` caseBase
        long defaultRva = -1L;
        int bound = -1;
        boolean boundStrict = true;
        int cmpRel = -1;
        int cmpReg = trackIdx;
        long caseBase = 0L;
        boolean caseBaseFound = false;

        for (int rel = searchFrom; rel >= 0; rel--) {
            var l = rows.get(winStart + rel);
            int w = words[rel];
            if (cmpRel < 0) {
                if ((w & 0xFF000010) == 0x54000000) { // B.cond
                    int cond = w & 0xF;
                    if (defaultRva < 0 && (cond == 8 || cond == 12)) { // hi / gt
                        defaultRva = l.target();
                        boundStrict = true;
                    } else if (defaultRva < 0 && (cond == 2 || cond == 10)) { // hs(cs) / ge
                        defaultRva = l.target();
                        boundStrict = false;
                    }
                    continue;
                }
                // CMP imm (`SUBS rd=31, rn, #imm`)
                if ((w & 0x7F00001F) == 0x7100001F) {
                    int shift = ((w >>> 22) & 3) == 1 ? 12 : 0;
                    long imm = ((w >>> 10) & 0xFFFL) << shift;
                    int cand = boundStrict ? (int) imm + 1 : (int) imm;
                    if (imm >= 1 && cand >= 2 && cand <= MAX_SWITCH_CASES) {
                        bound = cand;
                        cmpRel = rel;
                        cmpReg = (w >>> 5) & 31;
                    }
                    continue;
                }
            } else if (!caseBaseFound && cmpReg >= 0 && (w & 31) == cmpReg) {
                // SUB / SUBS imm
                if ((w & 0x5F000000) == 0x51000000) {
                    int shift = ((w >>> 22) & 3) == 1 ? 12 : 0;
                    caseBase = ((w >>> 10) & 0xFFFL) << shift;
                    caseBaseFound = true;
                } else if ((w & 0x5F000000) == 0x11000000) { // ADD / ADDS imm
                    int rn = (w >>> 5) & 31;
                    if (rn < 31 && addrBefore[rel][rn] < 0) {
                        int shift = ((w >>> 22) & 3) == 1 ? 12 : 0;
                        caseBase = -(((w >>> 10) & 0xFFFL) << shift);
                        caseBaseFound = true;
                    }
                }
            }
        }

        int limit = bound > 0 ? Math.min(MAX_SWITCH_CASES, bound) : (twoLevel ? 64 : MAX_SWITCH_CASES);
        List<Integer> caseValues = new ArrayList<>();
        List<Long> targetRvas = new ArrayList<>();

        for (int i = 0; i < limit; i++) {
            int entryIdx;
            if (twoLevel) {
                int ipos = idxRawOff + i * idxEntrySize;
                if (ipos < 0 || ipos + idxEntrySize > idxSecEnd || ipos + idxEntrySize > data.length) break;
                entryIdx = idxEntrySize == 1 ? (data[ipos] & 0xFF) : (buf.getShort(ipos) & 0xFFFF);
            } else {
                entryIdx = i;
            }
            int pos = jmpRawOff + entryIdx * jmpEntrySize;
            if (pos < 0 || pos + jmpEntrySize > jmpSecEnd || pos + jmpEntrySize > data.length) break;
            long val = switch (jmpEntrySize) {
                case 1 -> jmpEntrySigned ? (long) data[pos] : (data[pos] & 0xFFL);
                case 2 -> jmpEntrySigned ? (long) buf.getShort(pos) : (buf.getShort(pos) & 0xFFFFL);
                case 4 -> jmpEntrySigned ? (long) buf.getInt(pos) : Integer.toUnsignedLong(buf.getInt(pos));
                case 8 -> buf.getLong(pos);
                default -> 0L;
            };
            long targetRva;
            if (hasAdd) {
                targetRva = anchorRva + (val << entryShift);
            } else if (jmpEntrySize == 8) {
                targetRva = (image.base() != 0 && val >= image.base()) ? (val - image.base()) : val;
            } else {
                break;
            }
            if (!range.contains(targetRva) || (targetRva & 3L) != 0) break;
            caseValues.add((int) (caseBase + i));
            targetRvas.add(targetRva);
        }
        if (targetRvas.size() < 2) return null;
        return new RecoveredSwitch(jmpLine.rva(), caseBase, List.copyOf(caseValues), List.copyOf(targetRvas),
            defaultRva, twoLevel ? "arm64-two-level" : "arm64-br-table");
    }

    private static long arm64Sext(long v, int bits) {
        int s = 64 - bits;
        return (v << s) >> s;
    }
}
