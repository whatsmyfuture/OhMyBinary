package omb;

import com.github.icedland.iced.x86.FlowControl;
import java.util.*;

/** Split only on actual instruction boundaries with dominator and predecessor helpers. */
record Flow(List<Block> blocks, Map<Long, Integer> starts) {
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
        if (lines.isEmpty()) return new Flow(List.of(), Map.of());
        Set<Long> leaders = new HashSet<>();
        leaders.add(lines.getFirst().rva());
        Map<Long, List<Long>> recoveredSwitches = new HashMap<>();
        Map<Long, IndirectResolver.BranchResolution> resolvedIndirect = new HashMap<>();

        if (image != null) {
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
                var targets = recoverJumpTable(image, listing, i);
                if (!targets.isEmpty()) {
                    recoveredSwitches.put(line.rva(), targets);
                    leaders.addAll(targets);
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
            var swList = recoveredSwitches.get(tail.rva());
            int[] swTargets = swList == null ? new int[0]
                : swList.stream().mapToInt(r -> ids.getOrDefault(r, -1)).filter(id -> id >= 0).distinct().toArray();
            result.add(new Block(part, taken, next, swTargets));
        }
        return new Flow(List.copyOf(result), Map.copyOf(ids));
    }

    /**
     * Recover MSVC / Clang x64 relative or absolute jump tables for `jmp reg`:
     * looks back in the same block for a table base (`lea reg, [rip+table]`) and optional bounds (`cmp reg, N`).
     */
    private static List<Long> recoverJumpTable(Image image, Listing listing, int jmpIdx) {
        var rows = listing.rows();
        var range = listing.range();
        long tableRva = -1;
        int stride = 4;
        int bound = 64;
        for (int k = jmpIdx - 1; k >= Math.max(0, jmpIdx - 14); k--) {
            var l = rows.get(k);
            if (l.flow() == FlowControl.RETURN || l.flow() == FlowControl.UNCONDITIONAL_BRANCH
                    || l.flow() == FlowControl.INDIRECT_BRANCH) break;
            if (l.op().equals("cmp") && l.insn() != null && l.insn().getOpCount() == 2) {
                int kind = l.insn().getOp1Kind();
                if (kind >= com.github.icedland.iced.x86.OpKind.IMMEDIATE8
                        && kind <= com.github.icedland.iced.x86.OpKind.IMMEDIATE32TO64) {
                    long imm = l.insn().getImmediate(1);
                    if (imm >= 1 && imm <= 255) bound = Math.min(bound, (int) imm + 1);
                }
            }
            if (l.op().equals("and") && l.insn() != null && l.insn().getOpCount() == 2) {
                int kind = l.insn().getOp1Kind();
                if (kind >= com.github.icedland.iced.x86.OpKind.IMMEDIATE8
                        && kind <= com.github.icedland.iced.x86.OpKind.IMMEDIATE32TO64) {
                    long mask = l.insn().getImmediate(1);
                    if (mask >= 1 && mask <= 255 && (mask & (mask + 1)) == 0) bound = Math.min(bound, (int) mask + 1);
                }
            }
            if (tableRva < 0 && l.op().equals("lea") && l.relative() != -1 && image.sectionAt(l.relative()) != null) {
                tableRva = l.relative();
            }
            if (tableRva < 0 && (l.op().equals("mov") || l.op().equals("movsxd")) && l.args().contains("*8")) stride = 8;
        }
        if (tableRva < 0) return List.of();
        int rawOff = image.rawOffset(tableRva, stride * 2);
        if (rawOff < 0) return List.of();
        var buf = java.nio.ByteBuffer.wrap(image.data()).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        List<Long> targets = new ArrayList<>();
        for (int i = 0; i < bound; i++) {
            int pos = rawOff + i * stride;
            if (pos + stride > image.data().length) break;
            long targetRva;
            if (stride == 4) {
                int entry = buf.getInt(pos);
                // MSVC x64 stores RVA offsets from imageBase; Clang/LLVM stores signed deltas from tableRva
                long asRva = Integer.toUnsignedLong(entry);
                long asDelta = tableRva + entry;
                if (range.contains(asRva)) targetRva = asRva;
                else if (range.contains(asDelta)) targetRva = asDelta;
                else break;
            } else {
                long va = buf.getLong(pos);
                targetRva = va - image.base();
                if (!range.contains(targetRva)) break;
            }
            targets.add(targetRva);
        }
        return targets.size() >= 2 ? targets : List.of();
    }
}
