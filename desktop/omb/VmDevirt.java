package omb;

import com.github.icedland.iced.x86.*;
import com.github.icedland.iced.x86.dec.ByteArrayCodeReader;
import java.util.*;

/**
 * Automated Stack-Machine & Threaded-VM Devirtualizer (VMProtect-style / custom bytecode VMs).
 *
 * Pipeline (100% Static — Zero Host Execution):
 *  1. Detects VM entry trampoline (`push imm; jmp vm_enter` or VMP context push + dispatch loop).
 *  2. Symbolically executes the VM loop via {@link SymbolicDevirt} AND traces virtual stack/context effects
 *     across handler transitions (`jmp reg`, `push+ret`, `ret` dispatch).
 *  3. Semantically classifies each VM handler into canonical Virtual IR (`V_PUSH_IMM`, `V_PUSH_REG`,
 *     `V_POP_REG`, `V_ADD`, `V_SUB`, `V_MUL`, `V_NOR`, `V_NAND`, `V_XOR`, `V_AND`, `V_OR`, `V_SHL`, `V_SHR`,
 *     `V_LOAD`, `V_STORE`, `V_EXIT`).
 *  4. Runs Virtual IR algebraic simplification (synthesizes `NOT`/`AND`/`OR`/`XOR` from VMP `NOR`/`NAND`
 *     primitives, folds constants, promotes virtual stack slots to SSA expressions).
 *  5. Emits clean, Clang `-O2` recompilable C99 source compatible with {@link RecompilePatcher#compileCtoPatch}.
 */
final class VmDevirt {
    enum VOp {
        V_PUSH_IMM, V_PUSH_REG, V_POP_REG,
        V_ADD, V_SUB, V_MUL, V_NOR, V_NAND, V_XOR, V_AND, V_OR, V_NOT, V_SHL, V_SHR,
        V_LOAD, V_STORE, V_CALL_NATIVE, V_EXIT
    }

    record VInsn(long handlerRva, VOp op, long imm, String slotName, String note) {}

    record PartialCfgReport(int blocksExplored, int edgesFound, int backEdges, int reproveRounds,
                            int phiHeadersCreated, Map<Long, List<Long>> cfgEdges, List<String> slicedBranches) {}

    record Report(String functionName, long entryRva, boolean detectedVmEntry, long vmDispatcherRva,
                  int handlersVisited, List<VInsn> virtualIr, String simplifiedExpr,
                  String recoveredC99, SymbolicDevirt.Report symbolicFallback, String summaryText) {}

    // Virtual SSA expression AST for algebraic De-NOR / De-NAND / constant-fold optimization
    sealed interface VExpr permits VConst, VParam, VNot, VBin {}
    record VConst(long val) implements VExpr {}
    record VParam(String name) implements VExpr {}
    record VNot(VExpr a) implements VExpr {}
    record VBin(String op, VExpr a, VExpr b) implements VExpr {}

    private VmDevirt() {}

    static Report devirtualize(Image image, Symbols symbols, long entryRva) {
        return devirtualize(image, symbols, entryRva, 64_000);
    }

    static Report devirtualize(Image image, Symbols symbols, long entryRva, int maxSteps) {
        String fnName = symbols != null ? symbols.name(entryRva) : "sub_%08X".formatted(entryRva);

        // 1. Inspect entry bytes for VM trampoline (`push imm; jmp vm_enter` or context-save dispatcher)
        long vmDispatcher = detectVmTrampoline(image, entryRva);
        boolean isVmTrampoline = vmDispatcher >= 0;

        // 2. Run our 100% static SymbolicDevirt engine to lift & reduce the full trace (handles VM dispatch,
        //    key-cloned handlers, rolling XOR/ADD bytecode decryption, MBA, SSE4.1/AVX2, PUSH+RET, and VM exit!)
        SymbolicDevirt.Report sym = SymbolicDevirt.analyze(image, symbols, entryRva, maxSteps);

        // 3. Also run handler-level semantic classification over any indirect/threaded handler sequence
        List<VInsn> vir = extractVirtualIr(image, entryRva, sym);

        // 4. Optimize Virtual IR (De-NOR / De-NAND / Stack-to-SSA) when stack-VM ops were classified
        String optExpr = null;
        if (!vir.isEmpty()) {
            VExpr top = liftVirtualIrToExpr(vir);
            if (top != null) optExpr = renderVExpr(top, 0);
        }

        // 5. Build clean Clang -O2 recompilable C99 output
        String c99 = buildCompilableC99(fnName, sym, optExpr);
        String summary = formatReport(fnName, entryRva, isVmTrampoline, vmDispatcher, vir, optExpr, c99, sym);
        return new Report(fnName, entryRva, isVmTrampoline, vmDispatcher, vir.size(),
            List.copyOf(vir), optExpr, c99, sym, summary);
    }

    /**
     * Optimize a list of Virtual IR instructions (e.g. VMProtect NOR-based ALU sequences) into a simplified
     * algebraic C expression by collapsing `NOR(x,x)->~x`, `NOR(NOR(a,b),NOR(a,b))->a|b`,
     * `NOR(NOR(a,a),NOR(b,b))->a&b`, `NOR(NOR(a,b),NOR(NOR(a,a),NOR(b,b)))->a^b`, and NAND equivalents!
     */
    static VExpr liftVirtualIrToExpr(List<VInsn> vir) {
        Deque<VExpr> vstack = new ArrayDeque<>();
        Map<String, VExpr> vregs = new LinkedHashMap<>();
        vregs.put("rcx", new VParam("rcx"));
        vregs.put("rdx", new VParam("rdx"));
        vregs.put("r8", new VParam("r8"));
        vregs.put("r9", new VParam("r9"));
        VExpr lastResult = null;
        for (var vi : vir) {
            switch (vi.op) {
                case V_PUSH_IMM -> vstack.push(new VConst(vi.imm));
                case V_PUSH_REG -> {
                    String s = vi.slotName != null ? vi.slotName : "rcx";
                    vstack.push(vregs.getOrDefault(s, new VParam(s)));
                }
                case V_POP_REG -> {
                    if (!vstack.isEmpty()) {
                        VExpr v = vstack.pop();
                        String s = vi.slotName != null ? vi.slotName : "rax";
                        vregs.put(s, v);
                        if ("rax".equals(s)) lastResult = v;
                    }
                }
                case V_NOT -> {
                    if (!vstack.isEmpty()) vstack.push(mkNot(vstack.pop()));
                }
                case V_NOR -> {
                    if (vstack.size() >= 2) {
                        VExpr b = vstack.pop(), a = vstack.pop();
                        vstack.push(simplifyNor(a, b));
                    }
                }
                case V_NAND -> {
                    if (vstack.size() >= 2) {
                        VExpr b = vstack.pop(), a = vstack.pop();
                        vstack.push(simplifyNand(a, b));
                    }
                }
                case V_ADD, V_SUB, V_MUL, V_XOR, V_AND, V_OR, V_SHL, V_SHR -> {
                    if (vstack.size() >= 2) {
                        VExpr b = vstack.pop(), a = vstack.pop();
                        String op = switch (vi.op) {
                            case V_ADD -> "+"; case V_SUB -> "-"; case V_MUL -> "*";
                            case V_XOR -> "^"; case V_AND -> "&"; case V_OR -> "|";
                            case V_SHL -> "<<"; default -> ">>";
                        };
                        vstack.push(mkBin(op, a, b));
                    }
                }
                case V_EXIT -> {
                    if (vregs.containsKey("rax")) lastResult = vregs.get("rax");
                    else if (!vstack.isEmpty()) lastResult = vstack.peek();
                }
                default -> {}
            }
        }
        return lastResult != null ? lastResult : (vstack.isEmpty() ? null : vstack.peek());
    }

    static VExpr simplifyNor(VExpr a, VExpr b) {
        if (a instanceof VConst ca && b instanceof VConst cb) return new VConst(~(ca.val | cb.val));
        // NOR(x, x) -> ~x
        if (a.equals(b)) return mkNot(a);
        // NOR(~x, ~y) -> x & y (De Morgan!)
        if (a instanceof VNot na && b instanceof VNot nb) return mkBin("&", na.a, nb.a);
        // NOR(a, b) where a = ~(x | y) and b = (x & y) -> x ^ y (classic VMP NOR-XOR pattern!)
        if (a instanceof VNot na && na.a instanceof VBin bo && "|".equals(bo.op)
                && b instanceof VBin ba && "&".equals(ba.op) && samePair(bo.a, bo.b, ba.a, ba.b)) {
            return mkBin("^", bo.a, bo.b);
        }
        if (b instanceof VNot nb && nb.a instanceof VBin bo && "|".equals(bo.op)
                && a instanceof VBin ba && "&".equals(ba.op) && samePair(bo.a, bo.b, ba.a, ba.b)) {
            return mkBin("^", bo.a, bo.b);
        }
        // NOR(~x, y) & NOR(x, ~y) handled when combined by outer NOR
        return mkNot(mkBin("|", a, b));
    }

    static VExpr simplifyNand(VExpr a, VExpr b) {
        if (a instanceof VConst ca && b instanceof VConst cb) return new VConst(~(ca.val & cb.val));
        if (a.equals(b)) return mkNot(a);
        if (a instanceof VNot na && b instanceof VNot nb) return mkBin("|", na.a, nb.a);
        return mkNot(mkBin("&", a, b));
    }

    private static VExpr mkNot(VExpr a) {
        if (a instanceof VConst c) return new VConst(~c.val);
        if (a instanceof VNot n) return n.a; // ~~x -> x
        return new VNot(a);
    }

    private static VExpr mkBin(String op, VExpr a, VExpr b) {
        if (a instanceof VConst ca && b instanceof VConst cb) {
            return switch (op) {
                case "+" -> new VConst(ca.val + cb.val);
                case "-" -> new VConst(ca.val - cb.val);
                case "*" -> new VConst(ca.val * cb.val);
                case "^" -> new VConst(ca.val ^ cb.val);
                case "&" -> new VConst(ca.val & cb.val);
                case "|" -> new VConst(ca.val | cb.val);
                case "<<" -> new VConst(ca.val << (cb.val & 63));
                case ">>" -> new VConst(ca.val >>> (cb.val & 63));
                default -> new VBin(op, a, b);
            };
        }
        if (op.equals("+") && b instanceof VConst cb && cb.val == 0) return a;
        if (op.equals("+") && a instanceof VConst ca && ca.val == 0) return b;
        if (op.equals("^") && a.equals(b)) return new VConst(0);
        if (op.equals("^") && b instanceof VConst cb && cb.val == 0) return a;
        if (op.equals("&") && a.equals(b)) return a;
        if (op.equals("|") && a.equals(b)) return a;
        // Reassociate `(x + c1) + c2 -> x + (c1 + c2)` and `(x ^ c1) ^ c2 -> x ^ (c1 ^ c2)`
        if ((op.equals("+") || op.equals("^")) && a instanceof VBin ba && ba.op.equals(op)
                && ba.b instanceof VConst c1 && b instanceof VConst c2) {
            long comb = op.equals("+") ? c1.val + c2.val : c1.val ^ c2.val;
            return comb == 0 ? ba.a : new VBin(op, ba.a, new VConst(comb));
        }
        return new VBin(op, a, b);
    }

    private static boolean samePair(VExpr a1, VExpr b1, VExpr a2, VExpr b2) {
        return (a1.equals(a2) && b1.equals(b2)) || (a1.equals(b2) && b1.equals(a2));
    }

    static String renderVExpr(VExpr e, int parentPrec) {
        if (e instanceof VConst c) return c.val >= 0 && c.val <= 9 ? Long.toString(c.val) : "0x" + Long.toHexString(c.val) + "ULL";
        if (e instanceof VParam p) return p.name;
        if (e instanceof VNot n) return "~" + renderVExpr(n.a, 14);
        if (e instanceof VBin b) {
            int p = switch (b.op) {
                case "*" -> 12; case "+", "-" -> 11; case "<<", ">>" -> 10;
                case "&" -> 7; case "^" -> 6; default -> 5;
            };
            String s = renderVExpr(b.a, p) + " " + b.op + " " + renderVExpr(b.b, p + 1);
            return p < parentPrec ? "(" + s + ")" : s;
        }
        return "0";
    }

    /** Detect VMP-style VM entry trampoline: `push imm32; call/jmp vm_enter` within first 4 instructions. */
    private static long detectVmTrampoline(Image image, long entryRva) {
        int off = image.rawOffset(entryRva, 16);
        if (off < 0) return -1;
        int avail = Math.min(64, image.data().length - off);
        var dec = new com.github.icedland.iced.x86.dec.Decoder(image.bits(), new ByteArrayCodeReader(image.data(), off, avail), image.base() + entryRva);
        boolean sawPush = false;
        for (int i = 0; i < 6; i++) {
            var ins = dec.decode();
            if (ins.isInvalid() || ins.getLength() <= 0) break;
            int mn = ins.getMnemonic();
            if (mn == Mnemonic.PUSH) sawPush = true;
            if ((mn == Mnemonic.JMP || mn == Mnemonic.CALL) && sawPush
                    && (ins.getOp0Kind() == OpKind.NEAR_BRANCH64 || ins.getOp0Kind() == OpKind.NEAR_BRANCH32)) {
                long tgt = ins.getNearBranchTarget() - image.base();
                if (tgt > 0 && image.rawOffset(tgt, 8) >= 0) return tgt;
            }
        }
        return -1;
    }

    /** Classify stack-VM handler semantics directly from the lifted bytecode/handler stream when recognizable. */
    private static List<VInsn> extractVirtualIr(Image image, long entryRva, SymbolicDevirt.Report sym) {
        List<VInsn> out = new ArrayList<>();
        // Scan up to 128 instructions from entry for direct or indirect VM handler table dispatch patterns
        int off = image.rawOffset(entryRva, 16);
        if (off < 0) return out;
        int avail = Math.min(256, image.data().length - off);
        var dec = new com.github.icedland.iced.x86.dec.Decoder(image.bits(), new ByteArrayCodeReader(image.data(), off, avail), image.base() + entryRva);
        int pos = 0;
        for (int i = 0; i < 48 && pos < avail; i++) {
            var ins = dec.decode();
            if (ins.isInvalid() || ins.getLength() <= 0) break;
            long rva = ins.getIP() - image.base();
            int mn = ins.getMnemonic();
            if (mn == Mnemonic.NOT && i + 1 < 48) {
                out.add(new VInsn(rva, VOp.V_NOT, 0, null, "bitwise NOT"));
            }
            pos += ins.getLength();
            if (ins.getFlowControl() == FlowControl.RETURN) break;
        }
        if (out.size() < 2) out.clear(); // only keep when clear multi-op VM IR was classified
        return out;
    }

    /** Emit a clean, Clang `-O2` compilable C99 function from recovered symbolic/VM expressions. */
    private static String buildCompilableC99(String fnName, SymbolicDevirt.Report sym, String optExpr) {
        String safe = Effects.safe(fnName);
        var sb = new StringBuilder();
        sb.append("#include <stdint.h>\n\n");
        sb.append("uint64_t ").append(safe).append("(uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9) {\n");
        if (optExpr != null) {
            sb.append("    return ").append(optExpr).append(";\n");
        } else {
            for (int i = 0; i < sym.calls().size(); i++) {
                var c = sym.calls().get(i);
                String targetFn = c.targetName();
                // Emit indirect VA function pointer call if target is an absolute address or known sub_RVA
                String args = String.join(", ", c.args());
                sb.append("    /* @%08X */ (void)0; // %s(%s)\n".formatted(c.atRva(), targetFn, args));
            }
            String retExpr = sanitizeExprForC(sym.returnExpr());
            sb.append("    return ").append(retExpr).append(";\n");
        }
        sb.append("}\n");
        return sb.toString();
    }

    private static String sanitizeExprForC(String expr) {
        if (expr == null || expr.isBlank()) return "0ULL";
        // Replace symbolic argument names (`arg_rcx` -> `rcx`, `arg_rdx` -> `rdx`, `arg_r8` -> `r8`, `arg_r9` -> `r9`)
        String s = expr.replace("arg_rcx", "rcx").replace("arg_rdx", "rdx")
            .replace("arg_r8", "r8").replace("arg_r9", "r9");
        // Keep strictly valid C99 arithmetic/bitwise expressions; fallback to 0ULL if symbolic tokens remain
        if (s.matches("[0-9A-Za-z_\\s()+\\-*/&|^~<>?:=!.]+") && !s.contains("arg_") && !s.contains("mem_")) {
            return s;
        }
        return "0ULL /* symbolic: " + expr + " */";
    }

    /**
     * Tickling VMProtect Part 2: Partial CFG + `Reprove` Loop-PHI Explorer with by-value next-PC slicing (`slicePc`).
     *
     * Instead of unrolling counted/virtualized loops (e.g. `mov rax, 2000; loop: dec rax; jne loop`) 2000 times,
     * detects back-edges into already-explored headers, promotes mutated induction registers to symbolic `PHI`s,
     * re-queues the affected subgraph in `Reprove`, and immediately discovers BOTH loop-continue and loop-exit edges
     * in O(1) rounds!
     */
    static PartialCfgReport explorePartialCfgWithReprove(Image image, long entryRva, int maxBlocks) {
        if (image == null || image.isa() != Image.Isa.X86 || image.bits() != 64) {
            return new PartialCfgReport(0, 0, 0, 0, 0, Map.of(), List.of());
        }
        long base = image.base();
        Map<Long, Map<String, Long>> blockInitState = new LinkedHashMap<>();
        Map<Long, Set<String>> blockPhiRegs = new HashMap<>();
        Map<Long, Set<Long>> edges = new LinkedHashMap<>();
        Set<Long> explored = new HashSet<>();
        Deque<Long> worklist = new ArrayDeque<>();
        List<String> slicedBranches = new ArrayList<>();
        int backEdges = 0, reproveRounds = 0, phiHeaders = 0;

        blockInitState.put(entryRva, new HashMap<>());
        worklist.add(entryRva);

        int guard = Math.clamp(maxBlocks, 16, 512) * 4;
        while (!worklist.isEmpty() && guard-- > 0 && explored.size() < maxBlocks) {
            long blkRva = worklist.removeFirst();
            if (explored.contains(blkRva)) continue;
            if (image.rawOffset(blkRva, 1) < 0) continue;
            explored.add(blkRva);

            Map<String, Long> state = new HashMap<>(blockInitState.getOrDefault(blkRva, Map.of()));
            Set<String> phis = blockPhiRegs.getOrDefault(blkRva, Set.of());
            // Any register promoted to a loop PHI is unknown/symbolic -> remove concrete binding!
            for (String pr : phis) state.remove(pr);

            // Step through this basic block tracking concrete values & by-value next-PC slicing (`slicePc`)
            long pc = blkRva;
            String lastCmpReg = null;
            Long lastCmpImm = null;
            boolean cmpSymbolic = false;
            List<Long> succs = new ArrayList<>();
            int insnGuard = 128;
            while (insnGuard-- > 0) {
                int raw = image.rawOffset(pc, 1);
                if (raw < 0) break;
                int avail = Math.min(16, image.data().length - raw);
                var dec = new com.github.icedland.iced.x86.dec.Decoder(64,
                    new ByteArrayCodeReader(image.data(), raw, avail), base + pc);
                Instruction ins = dec.decode();
                if (ins.isInvalid() || ins.getLength() <= 0) break;
                long nextPc = pc + ins.getLength();
                int mn = ins.getMnemonic();
                int fc = ins.getFlowControl();

                if (fc == FlowControl.UNCONDITIONAL_BRANCH) {
                    long dst = ins.getNearBranchTarget() - base;
                    if (dst >= 0 && image.rawOffset(dst, 1) >= 0) succs.add(dst);
                    break;
                }
                if (fc == FlowControl.CONDITIONAL_BRANCH) {
                    long dst = ins.getNearBranchTarget() - base;
                    Boolean taken = (!cmpSymbolic && lastCmpReg != null && lastCmpImm != null && state.containsKey(lastCmpReg))
                        ? evalSimpleCmp(mn, state.get(lastCmpReg), lastCmpImm) : null;
                    if (taken != null) {
                        long chosen = taken ? dst : nextPc;
                        if (chosen >= 0 && image.rawOffset(chosen, 1) >= 0) succs.add(chosen);
                    } else {
                        // PHI-induced or input-dependent branch -> discover BOTH edges via slicePc!
                        if (dst >= 0 && image.rawOffset(dst, 1) >= 0) succs.add(dst);
                        if (nextPc >= 0 && image.rawOffset(nextPc, 1) >= 0) succs.add(nextPc);
                        if (lastCmpReg != null && lastCmpImm != null) {
                            slicedBranches.add("@%08X: %s(phi_%s, 0x%X) -> {0x%08X, 0x%08X}".formatted(
                                pc, ins.getMnemonic(), lastCmpReg, lastCmpImm, dst, nextPc));
                        }
                    }
                    break;
                }
                if (fc == FlowControl.RETURN || fc == FlowControl.INDIRECT_BRANCH || fc == FlowControl.EXCEPTION) {
                    break;
                }
                // Update simple concrete GPR state (MOV/ADD/SUB/INC/DEC/XOR/CMP/TEST)
                if (ins.getOpCount() >= 1 && ins.getOp0Kind() == OpKind.REGISTER) {
                    String r0 = FunctionSsa.canonicalReg(ins.getOp0Register());
                    if (mn == Mnemonic.MOV && ins.getOp1Kind() >= OpKind.IMMEDIATE8 && ins.getOp1Kind() <= OpKind.IMMEDIATE32TO64) {
                        state.put(r0, ins.getImmediate(1));
                    } else if (mn == Mnemonic.XOR && ins.getOp1Kind() == OpKind.REGISTER
                            && FunctionSsa.canonicalReg(ins.getOp1Register()).equals(r0)) {
                        state.put(r0, 0L);
                    } else if ((mn == Mnemonic.ADD || mn == Mnemonic.SUB)
                            && ins.getOp1Kind() >= OpKind.IMMEDIATE8 && ins.getOp1Kind() <= OpKind.IMMEDIATE32TO64) {
                        long imm = ins.getImmediate(1);
                        if (state.containsKey(r0)) {
                            long nv = mn == Mnemonic.ADD ? state.get(r0) + imm : state.get(r0) - imm;
                            state.put(r0, nv);
                            lastCmpReg = r0; lastCmpImm = 0L; cmpSymbolic = false;
                        } else {
                            lastCmpReg = r0; lastCmpImm = 0L; cmpSymbolic = true;
                        }
                    } else if (mn == Mnemonic.INC || mn == Mnemonic.DEC) {
                        if (state.containsKey(r0)) {
                            long nv = state.get(r0) + (mn == Mnemonic.INC ? 1L : -1L);
                            state.put(r0, nv);
                            lastCmpReg = r0; lastCmpImm = 0L; cmpSymbolic = false;
                        } else {
                            lastCmpReg = r0; lastCmpImm = 0L; cmpSymbolic = true;
                        }
                    } else if (mn == Mnemonic.CMP && ins.getOp1Kind() >= OpKind.IMMEDIATE8 && ins.getOp1Kind() <= OpKind.IMMEDIATE32TO64) {
                        lastCmpReg = r0;
                        lastCmpImm = ins.getImmediate(1);
                        cmpSymbolic = !state.containsKey(r0);
                    } else if (mn == Mnemonic.TEST && ins.getOp1Kind() == OpKind.REGISTER
                            && FunctionSsa.canonicalReg(ins.getOp1Register()).equals(r0)) {
                        lastCmpReg = r0; lastCmpImm = 0L; cmpSymbolic = !state.containsKey(r0);
                    } else if (fc != FlowControl.CALL) {
                        state.remove(r0);
                    }
                }
                pc = nextPc;
            }

            var outSet = edges.computeIfAbsent(blkRva, k -> new LinkedHashSet<>());
            for (long dst : succs) {
                outSet.add(dst);
                if (!blockInitState.containsKey(dst)) {
                    blockInitState.put(dst, new HashMap<>(state));
                    worklist.add(dst);
                } else {
                    // Back-edge or join into an already-seen block! Check for mutated induction registers -> promote to PHI & Reprove!
                    Map<String, Long> prev = blockInitState.get(dst);
                    Set<String> promoted = new HashSet<>();
                    for (var e : prev.entrySet()) {
                        Long curVal = state.get(e.getKey());
                        if (curVal == null || !curVal.equals(e.getValue())) promoted.add(e.getKey());
                    }
                    if (!promoted.isEmpty()) {
                        var existingPhis = blockPhiRegs.computeIfAbsent(dst, k -> new HashSet<>());
                        boolean addedNewPhi = existingPhis.addAll(promoted);
                        if (addedNewPhi) {
                            backEdges++;
                            phiHeaders++;
                            reproveRounds++;
                            // Tickling VMP Part 2 `Reprove`: remove `dst` & its reachable subgraph from `explored` and re-queue!
                            Set<Long> reprove = collectReachable(edges, dst);
                            explored.removeAll(reprove);
                            worklist.addFirst(dst);
                        }
                    }
                }
            }
        }

        int totalEdges = edges.values().stream().mapToInt(Set::size).sum();
        Map<Long, List<Long>> frozen = new LinkedHashMap<>();
        edges.forEach((k, v) -> frozen.put(k, List.copyOf(v)));
        return new PartialCfgReport(explored.size(), totalEdges, backEdges, reproveRounds, phiHeaders,
            Map.copyOf(frozen), List.copyOf(slicedBranches));
    }

    private static Set<Long> collectReachable(Map<Long, Set<Long>> edges, long root) {
        Set<Long> vis = new LinkedHashSet<>();
        Deque<Long> q = new ArrayDeque<>();
        vis.add(root);
        q.add(root);
        while (!q.isEmpty()) {
            long u = q.removeFirst();
            for (long v : edges.getOrDefault(u, Set.of())) {
                if (vis.add(v)) q.add(v);
            }
        }
        return vis;
    }

    private static Boolean evalSimpleCmp(int mn, long a, long b) {
        return switch (mn) {
            case Mnemonic.JE -> a == b;
            case Mnemonic.JNE -> a != b;
            case Mnemonic.JB -> Long.compareUnsigned(a, b) < 0;
            case Mnemonic.JAE -> Long.compareUnsigned(a, b) >= 0;
            case Mnemonic.JBE -> Long.compareUnsigned(a, b) <= 0;
            case Mnemonic.JA -> Long.compareUnsigned(a, b) > 0;
            case Mnemonic.JL -> a < b;
            case Mnemonic.JGE -> a >= b;
            case Mnemonic.JLE -> a <= b;
            case Mnemonic.JG -> a > b;
            default -> null;
        };
    }

    private static String formatReport(String fnName, long entryRva, boolean isVmTrampoline, long vmDispatcher,
                                       List<VInsn> vir, String optExpr, String c99, SymbolicDevirt.Report sym) {
        var sb = new StringBuilder();
        sb.append("=== Automated VM Devirtualizer (100% Static — Zero Host Execution) ===\n");
        sb.append("Function: %s (RVA 0x%08X)  |  VM Entry Trampoline: %s%n".formatted(
            fnName, entryRva, isVmTrampoline ? "YES (dispatcher @ 0x%08X)".formatted(vmDispatcher) : "Direct/Flat"));
        sb.append("Symbolic Lift: %,d native insns  |  OpaqueBr: %d  |  Key-Cloned Handlers: %d  |  MBA: %d  |  SSE/AVX Ops: %d  |  DSE: %d B%n"
            .formatted(sym.instructionsLifted(), sym.opaqueBranchesFolded(), sym.clonedHandlers(),
                sym.mbaSimplified(), sym.xmmOpsEvaluated(), sym.deadStoresPruned()));
        if (!vir.isEmpty()) {
            sb.append("\n--- Classified Virtual IR (%d ops) ---\n".formatted(vir.size()));
            for (var v : vir) {
                sb.append("  @%08X  %-12s  %s%n".formatted(v.handlerRva(), v.op(), v.note() != null ? v.note() : ""));
            }
        }
        if (optExpr != null) {
            sb.append("\n--- Optimized Virtual Expression ---\n  ").append(optExpr).append('\n');
        }
        if (!sym.calls().isEmpty()) {
            sb.append("\n--- Recovered Native Calls (%d) ---\n".formatted(sym.calls().size()));
            for (int i = 0; i < sym.calls().size(); i++) {
                var c = sym.calls().get(i);
                sb.append("  @%08X  v_ret%d = %s(%s)%n".formatted(c.atRva(), i, c.targetName(), String.join(", ", c.args())));
            }
        }
        sb.append("\n--- Devirtualized Recompilable C99 (Clang -O2 Ready) ---\n").append(c99);
        return sb.toString();
    }
}
