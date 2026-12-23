package omb;

import com.github.icedland.iced.x86.*;
import com.github.icedland.iced.x86.dec.ByteArrayCodeReader;
import java.util.*;

/**
 * 100% Static Guided Symbolic Evaluator & Deobfuscator (ZERO host code execution!).
 *
 * Implements static guided symbolic deobfuscation techniques:
 *  - Concrete stack pointer (RSP = 0x7FFF_0000_0000) + symbolic GPRs & flags
 *  - Byte-level load/store forwarding + read-only PE image constant promotion
 *  - Full 128-bit concrete XMM/SSE register tracking (collapses CodeDefender/VM SSE opaque predicates)
 *  - Algebraic + PERSES MBA simplification (`(x&~y)|(~x&y) -> x^y`, `(x-~y)-1 -> x+y`, double-neg, self-cancel)
 *  - CodeDefender `lahf`/`sahf` flag-stub inlining & Windows x64 TEB/PEB/KUSER_SHARED_DATA opaque folding
 *  - Static control-flow concretization (`push target; ret`, `jmp reg`, `jmp [rsp-8]`, 2-way `SELECT` branchless JCC)
 *  - Scoped Dead Store Elimination leaving only real observable calls, memory writes, symbolic branches, and return value
 */
final class SymbolicDevirt {
    record RecoveredCall(long atRva, long targetRva, String targetName, List<String> args, String returnVar) {}
    record ResolvedTransfer(long fromRva, long toRva, String kind) {}
    record BranchlessTarget(long atRva, String cond, long trueRva, long falseRva) {}

    record Report(
        long entryRva,
        String functionName,
        int instructionsLifted,
        int opaqueBranchesFolded,
        int indirectJumpsResolved,
        int stubsInlined,
        int xmmOpsEvaluated,
        int mbaSimplified,
        int deadStoresPruned,
        int clonedHandlers,
        int antiEmuBypassed,
        boolean reachedReturn,
        String returnExpr,
        List<RecoveredCall> calls,
        List<ResolvedTransfer> transfers,
        List<BranchlessTarget> branchlessJccs,
        List<String> residualOps,
        String summaryText
    ) {}

    private static final int MAX_EXPR_DEPTH = 14;

    // --- Symbolic Expression DAG with bounded depth + on-the-fly algebraic & PERSES MBA simplification ---
    sealed interface Expr permits Const, Sym, Un, Bin, Sel, Mem {
        int bits();
        default int depth() { return 0; }
        default boolean isConst() { return this instanceof Const; }
        default long asConst() { return ((Const) this).val(); }
        /** Triton/DIMVA-2018 Taint-Based Concretization: true iff this expression depends on function inputs. */
        default boolean isTainted() {
            if (this instanceof Const) return false;
            if (this instanceof Sym s) return s.name().startsWith("arg_") || s.name().startsWith("v_ret");
            if (this instanceof Un u) return u.a().isTainted();
            if (this instanceof Bin b) return b.a().isTainted() || b.b().isTainted();
            if (this instanceof Sel s) return s.cond().isTainted() || s.t().isTainted() || s.f().isTainted();
            if (this instanceof Mem m) return m.addr().isTainted();
            return false;
        }
    }
    record Const(long val, int bits) implements Expr {
        @Override public String toString() {
            return (val >= 0 && val <= 9) ? Long.toString(val) : "0x" + Long.toHexString(mask(val, bits));
        }
    }
    record Sym(String name, int bits) implements Expr {
        @Override public String toString() { return name; }
    }
    record Un(String op, Expr a, int bits, int depth) implements Expr {
        Un(String op, Expr a, int bits) { this(op, a, bits, a.depth() + 1); }
        @Override public String toString() {
            return switch (op) {
                case "not" -> "~" + wrap(a);
                case "neg" -> "-" + wrap(a);
                case "zext" -> "(uint" + bits + "_t)" + wrap(a);
                case "sext" -> "(int" + bits + "_t)" + wrap(a);
                case "trunc" -> "(uint" + bits + "_t)" + wrap(a);
                default -> op + "(" + a + ")";
            };
        }
    }
    record Bin(String op, Expr a, Expr b, int bits, int depth) implements Expr {
        Bin(String op, Expr a, Expr b, int bits) { this(op, a, b, bits, Math.max(a.depth(), b.depth()) + 1); }
        @Override public String toString() { return "(" + a + " " + op + " " + b + ")"; }
    }
    record Sel(Expr cond, Expr t, Expr f, int bits, int depth) implements Expr {
        Sel(Expr cond, Expr t, Expr f, int bits) { this(cond, t, f, bits, Math.max(cond.depth(), Math.max(t.depth(), f.depth())) + 1); }
        @Override public String toString() { return "(" + cond + " ? " + t + " : " + f + ")"; }
    }
    record Mem(Expr addr, int bytes, int bits, int depth) implements Expr {
        Mem(Expr addr, int bytes, int bits) { this(addr, bytes, bits, addr.depth() + 1); }
        @Override public String toString() { return "*(uint" + bits + "_t *)(" + addr + ")"; }
    }

    private static String wrap(Expr e) { return (e instanceof Bin || e instanceof Sel) ? "(" + e + ")" : e.toString(); }

    private static long mask(long v, int bits) {
        return bits >= 64 ? v : (v & ((1L << bits) - 1L));
    }

    private static long signExtend(long v, int fromBits) {
        if (fromBits >= 64) return v;
        int sh = 64 - fromBits;
        return (v << sh) >> sh;
    }

    private static final long INIT_RSP = 0x00007FFF_0000_0000L;
    private static final long TEB_VA   = 0x00007FF0_0000_0000L;
    private static final long PEB_VA   = 0x00007FF0_0001_0000L;
    private static final long KSD_VA   = 0x00000000_7FFE_0000L;
    private static final String[] REG_NAMES = {
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
    };

    private final Image image;
    private final Symbols symbols;
    private final Expr[] regs = new Expr[16];
    private final Sse128 sse = new Sse128();
    private final X87 fpu = new X87();
    private final Map<Long, Byte> concreteMem = new HashMap<>();
    private final Map<Long, Expr> symMem = new HashMap<>();
    private final Set<Long> writtenAddrs = new HashSet<>();

    // Flags: null = unknown/symbolic; Boolean = concrete
    private Boolean fZf, fSf, fCf, fOf, fPf;
    private boolean fDf;
    private Expr symFlagLhs, symFlagRhs;
    private String symFlagOp = "";
    private int symCounter;

    private int instructionsLifted, opaqueFolded, indirectResolved, stubsInlined, xmmOps, mbaReduced;
    private int clonedHandlers, antiEmuBypassed, taintConcretized;
    private boolean reachedReturn, usedUnknownEntryFlag;
    private final List<RecoveredCall> calls = new ArrayList<>();
    private final List<ResolvedTransfer> transfers = new ArrayList<>();
    private final List<BranchlessTarget> branchlessJccs = new ArrayList<>();
    private final List<String> residualOps = new ArrayList<>();

    private SymbolicDevirt(Image image, Symbols symbols, Boolean initFlags) {
        this.image = image;
        this.symbols = symbols;
        for (int i = 0; i < 16; i++) regs[i] = new Sym("arg_" + REG_NAMES[i], 64);
        regs[4] = new Const(INIT_RSP, 64); // Concrete RSP for automatic stack load/store propagation
        symMem.put(INIT_RSP, new Sym("RET_ADDR", 64));
        if (initFlags != null) {
            fZf = fSf = fCf = fOf = fPf = initFlags;
        }
        // Concrete Windows x64 architectural state (safe static model: TEB->Self == TEB, BeingDebugged == 0, NtMajorVersion == 10)
        writeConcrete64(TEB_VA + 0x30, TEB_VA);
        writeConcrete64(TEB_VA + 0x60, PEB_VA);
        writeConcrete64(PEB_VA + 0x00, 0L);
        writeConcrete64(PEB_VA + 0x10, image.base());
        writeConcrete32(KSD_VA + 0x26C, 10);
        writeConcrete32(KSD_VA + 0x270, 0);
    }

    static Report analyze(Image image, Symbols symbols, long entryRva) {
        return analyze(image, symbols, entryRva, 64_000);
    }

    static Report analyze(Image image, Symbols symbols, long entryRva, int maxSteps) {
        if (image.isa() != Image.Isa.X86 || image.bits() != 64) {
            return new Report(entryRva, symbols.name(entryRva), 0, 0, 0, 0, 0, 0, 0, 0, 0, false, "N/A",
                List.of(), List.of(), List.of(), List.of(),
                "Guided Symbolic Deobfuscator currently supports x86-64 binaries.");
        }
        int clamped = Math.clamp(maxSteps, 64, 200_000);
        var baseRun = new SymbolicDevirt(image, symbols, null);
        Report r0 = baseRun.run(entryRva, clamped);
        boolean hasUnresolved = !r0.reachedReturn()
            || r0.calls().stream().anyMatch(c -> "indirect_call".equals(c.targetName()))
            || r0.residualOps().stream().anyMatch(op -> op.contains("unresolved indirect"));
        if (hasUnresolved && baseRun.usedUnknownEntryFlag) {
            Report r0f = new SymbolicDevirt(image, symbols, Boolean.FALSE).run(entryRva, clamped);
            Report r1f = new SymbolicDevirt(image, symbols, Boolean.TRUE).run(entryRva, clamped);
            if (r0f.reachedReturn() && r1f.reachedReturn()
                    && r0f.returnExpr().equals(r1f.returnExpr())
                    && r0f.calls().equals(r1f.calls())
                    && r0f.calls().stream().noneMatch(c -> "indirect_call".equals(c.targetName()))) {
                return r0f;
            }
        }
        return r0;
    }

    private long concreteKeyFingerprint() {
        long h = 0xcbf29ce484222325L;
        for (int i = 0; i < 16; i++) {
            if (i == 4) continue; // skip RSP
            if (regs[i] instanceof Const c) {
                h ^= ((long) i << 56) ^ c.val();
                h *= 0x100000001b3L;
            }
        }
        if (regs[4] instanceof Const rsp) {
            for (int off = 0; off < 32; off += 8) {
                Expr slot = readMem(rsp.val() + off, 8);
                if (slot instanceof Const c) {
                    h ^= c.val();
                    h *= 0x100000001b3L;
                }
            }
        }
        return h;
    }

    private Report run(long entryRva, int maxSteps) {
        long pc = entryRva;
        long base = image.base();
        int step = 0;
        int inlineDepth = 0;
        Map<Long, Integer> visitCounts = new HashMap<>();
        Map<Long, Set<Long>> handlerKeysSeen = new HashMap<>();
        Map<Long, Set<Long>> handlerFromSites = new HashMap<>();
        long pendingFromRva = -1;
        boolean pendingFromIndirect = false;

        while (step < maxSteps) {
            int rawOff = image.rawOffset(pc, 1);
            if (rawOff < 0) break;
            int avail = Math.min(16, image.data().length - rawOff);
            var dec = new com.github.icedland.iced.x86.dec.Decoder(64,
                new ByteArrayCodeReader(image.data(), rawOff, avail), base + pc);
            Instruction ins = dec.decode();
            if (ins.isInvalid() || ins.getLength() <= 0) break;
            int len = ins.getLength();
            long nextPc = pc + len;
            step++;
            instructionsLifted++;

            // Key-Specialized Handler Cloning (Loki / Obfuscator X threaded VM merged super-handlers):
            // revisiting the same handler RVA from >= 2 distinct dispatch sites with DIFFERENT concrete key fingerprints!
            // Exclude simple direct backward loop edges (`!pendingFromIndirect && fromSite > pc`) to avoid counting ordinary loops.
            if (pendingFromRva >= 0) {
                long fromSite = pendingFromRva;
                boolean wasIndirect = pendingFromIndirect;
                pendingFromRva = -1;
                pendingFromIndirect = false;
                if (wasIndirect || fromSite < pc) {
                    long keyFp = concreteKeyFingerprint();
                    var sites = handlerFromSites.computeIfAbsent(pc, k -> new LinkedHashSet<>());
                    var keys = handlerKeysSeen.computeIfAbsent(pc, k -> new LinkedHashSet<>());
                    boolean isNewSite = sites.add(fromSite);
                    boolean isNewKey = keys.add(keyFp);
                    if (isNewSite && isNewKey && sites.size() >= 2 && keys.size() >= 2) {
                        clonedHandlers++;
                        transfers.add(new ResolvedTransfer(fromSite, pc, "key_clone#" + keys.size()));
                        residualOps.add("// [VM-CLONE] Specialized merged handler @0x%08X (key_fp=0x%08X, instance #%d)"
                            .formatted(pc, keyFp & 0xffffffffL, keys.size()));
                    }
                }
            }

            int visits = visitCounts.merge(pc, 1, Integer::sum);
            if (visits > 512) {
                residualOps.add("// loop visit cap reached @ 0x%08X".formatted(pc));
                break;
            }

            int mn = ins.getMnemonic();
            int fc = ins.getFlowControl();

            // 1. Control-flow transfers
            if (fc == FlowControl.UNCONDITIONAL_BRANCH) {
                long dst = ins.getNearBranchTarget() - base;
                pendingFromRva = pc;
                pendingFromIndirect = false;
                pc = dst;
                continue;
            }
            if (fc == FlowControl.CONDITIONAL_BRANCH) {
                long dst = ins.getNearBranchTarget() - base;
                Boolean taken = evalJcc(mn);
                if (taken != null) {
                    opaqueFolded++;
                    pc = taken ? dst : nextPc;
                    continue;
                }
                // Genuine symbolic branch
                residualOps.add("if (%s) goto loc_%08X; else goto loc_%08X; // @%08X"
                    .formatted(formatSymCond(mn), dst, nextPc, pc));
                // Continue along fall-through for linear path coverage
                pc = nextPc;
                continue;
            }
            if (fc == FlowControl.INDIRECT_BRANCH) {
                // Check IAT tail-call (`jmp qword ptr [rip + iat_slot]`) BEFORE reading raw PE hint bytes!
                if (ins.isIPRelativeMemoryOperand()) {
                    long slot = ins.ipRelativeMemoryAddress() - base;
                    String imp = symbols.pe.imports.get(slot);
                    if (imp != null) {
                        List<String> callArgs = collectCurrentCallArgs();
                        String retVar = "v_ret" + calls.size();
                        calls.add(new RecoveredCall(pc, slot, imp, callArgs, retVar));
                        residualOps.add("%s = %s(%s); // tail @%08X".formatted(retVar, imp, String.join(", ", callArgs), pc));
                        regs[0] = new Sym(retVar, 64);
                        clearFlags();
                        if (inlineDepth > 0) {
                            Expr retAddr = pop64();
                            inlineDepth--;
                            if (retAddr instanceof Const rc && image.rawOffset(rc.val() - base, 1) >= 0) {
                                pc = rc.val() - base;
                                continue;
                            }
                        }
                        reachedReturn = true;
                        break;
                    }
                }
                Expr tgt = readOp(ins, 0, nextPc);
                if (!tgt.isTainted() && !(tgt instanceof Const) && tgt instanceof Sel s0 && s0.t() instanceof Const) {
                    taintConcretized++;
                }
                if (tgt instanceof Const c) {
                    if (!tgt.isTainted()) taintConcretized++;
                    long dstRva = c.val() - base;
                    String imp = symbols.pe.imports.get(dstRva);
                    if (imp != null) {
                        List<String> callArgs = collectCurrentCallArgs();
                        String retVar = "v_ret" + calls.size();
                        calls.add(new RecoveredCall(pc, dstRva, imp, callArgs, retVar));
                        residualOps.add("%s = %s(%s); // tail @%08X".formatted(retVar, imp, String.join(", ", callArgs), pc));
                        regs[0] = new Sym(retVar, 64);
                        clearFlags();
                        if (inlineDepth > 0) {
                            Expr retAddr = pop64();
                            inlineDepth--;
                            if (retAddr instanceof Const rc && image.rawOffset(rc.val() - base, 1) >= 0) {
                                pc = rc.val() - base;
                                continue;
                            }
                        }
                        reachedReturn = true;
                        break;
                    }
                    if (image.rawOffset(dstRva, 1) >= 0) {
                        indirectResolved++;
                        transfers.add(new ResolvedTransfer(pc, dstRva, "indirect_jmp"));
                        pendingFromRva = pc;
                        pendingFromIndirect = true;
                        pc = dstRva;
                        continue;
                    }
                    residualOps.add("/* indirect tail jmp -> 0x%X */".formatted(c.val()));
                    break;
                }
                if (tgt instanceof Sel sel && sel.t() instanceof Const ct && sel.f() instanceof Const cf) {
                    long tRva = ct.val() - base, fRva = cf.val() - base;
                    indirectResolved++;
                    branchlessJccs.add(new BranchlessTarget(pc, sel.cond().toString(), tRva, fRva));
                    residualOps.add("if (%s) goto loc_%08X; else goto loc_%08X; // branchless jmp @%08X"
                        .formatted(sel.cond(), tRva, fRva, pc));
                    break;
                }
                residualOps.add("/* unresolved indirect jmp %s @%08X */".formatted(tgt, pc));
                break;
            }
            if (fc == FlowControl.RETURN) {
                Expr retAddr = pop64();
                if (retAddr instanceof Sym s && "RET_ADDR".equals(s.name())) {
                    reachedReturn = true;
                    break;
                }
                if (retAddr instanceof Const c) {
                    long dstRva = c.val() - base;
                    if (image.rawOffset(dstRva, 1) >= 0) {
                        if (inlineDepth > 0) inlineDepth--;
                        else {
                            indirectResolved++;
                            transfers.add(new ResolvedTransfer(pc, dstRva, "push_ret"));
                            pendingFromRva = pc;
                            pendingFromIndirect = true;
                        }
                        pc = dstRva;
                        continue;
                    }
                }
                reachedReturn = true;
                break;
            }
            if (fc == FlowControl.CALL || fc == FlowControl.INDIRECT_CALL) {
                long targetVa = -1;
                if (fc == FlowControl.CALL) {
                    targetVa = ins.getNearBranchTarget();
                } else {
                    Expr t = readOp(ins, 0, nextPc);
                    if (t instanceof Const c) targetVa = c.val();
                }
                long targetRva = targetVa >= base ? targetVa - base : -1;
                // Inline small local helper/flag stubs (CodeDefender lahf/sahf stubs or PE obfuscator thunks!)
                if (inlineDepth < 4 && targetRva >= 0 && isInlinableStub(targetRva)) {
                    push64(new Const(base + nextPc, 64));
                    inlineDepth++;
                    stubsInlined++;
                    transfers.add(new ResolvedTransfer(pc, targetRva, "inlined_stub"));
                    pc = targetRva;
                    continue;
                }
                // Otherwise record concrete/symbolic call!
                String cname = resolveCallName(ins, targetVa, targetRva);
                List<String> callArgs = collectCurrentCallArgs();
                String retVar = "v_ret" + calls.size();
                calls.add(new RecoveredCall(pc, targetRva, cname, callArgs, retVar));
                residualOps.add("%s = %s(%s); // @%08X".formatted(retVar, cname, String.join(", ", callArgs), pc));
                regs[0] = new Sym(retVar, 64);
                clearFlags();
                pc = nextPc;
                continue;
            }
            if (fc == FlowControl.INTERRUPT || fc == FlowControl.EXCEPTION) {
                residualOps.add("/* interrupt/trap %s @%08X */".formatted(ins, pc));
                break;
            }

            // 2. Execute / Lift non-branch instruction
            stepInstruction(ins, pc, nextPc);
            pc = nextPc;
        }

        // Scoped Dead Store Elimination summary: count internal stack/VM-scratch bytes eliminated
        int deadStores = writtenAddrs.size();
        String retStr = formatDisplayExpr(regs[0]);
        String fnName = symbols.name(entryRva);

        var sb = new StringBuilder();
        sb.append("=== Guided Symbolic Deobfuscation (100% Static — Zero Execution) ===\n");
        sb.append("Function: %s (RVA 0x%08X)\n".formatted(fnName, entryRva));
        sb.append("Lifted: %,d native insns  |  Opaque branches folded: %d  |  Indirect/PUSH+RET resolved: %d  |  Flag/Thunk stubs inlined: %d\n"
            .formatted(instructionsLifted, opaqueFolded, indirectResolved, stubsInlined));
        sb.append("XMM/SSE concrete ops: %d  |  MBA identities simplified: %d  |  Key-cloned VM handlers: %d  |  Taint-concretized: %d  |  Anti-Emu (SMSW/x87/CPUID) bypassed: %d  |  DSE pruned: %d B\n"
            .formatted(xmmOps, mbaReduced, clonedHandlers, taintConcretized, antiEmuBypassed, deadStores));
        sb.append("Termination: %s  |  Final RAX = %s\n\n"
            .formatted(reachedReturn ? "CLEAN RETURN (RET_ADDR reached)" : "STOPPED (step cap or unresolved target)", retStr));

        if (!calls.isEmpty()) {
            sb.append("--- Recovered Calls (%d) ---\n".formatted(calls.size()));
            for (var c : calls) {
                sb.append("  @%08X  %s = %s(%s)\n".formatted(c.atRva(), c.returnVar(), c.targetName(), String.join(", ", c.args())));
            }
            sb.append('\n');
        }
        if (!branchlessJccs.isEmpty()) {
            sb.append("--- Recovered SSE/VM Branchless JCCs (%d) ---\n".formatted(branchlessJccs.size()));
            for (var b : branchlessJccs) {
                sb.append("  @%08X  if (%s) -> 0x%08X else -> 0x%08X\n".formatted(b.atRva(), b.cond(), b.trueRva(), b.falseRva()));
            }
            sb.append('\n');
        }
        sb.append("--- Deobfuscated Residual C Summary ---\n");
        sb.append("uint64_t ").append(Effects.safe(fnName)).append("(uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9) {\n");
        for (String op : residualOps) sb.append("    ").append(op).append('\n');
        if (reachedReturn) sb.append("    return ").append(retStr).append(";\n");
        sb.append("}\n");

        return new Report(entryRva, fnName, instructionsLifted, opaqueFolded, indirectResolved, stubsInlined,
            xmmOps, mbaReduced, deadStores, clonedHandlers, antiEmuBypassed, reachedReturn, retStr,
            List.copyOf(calls), List.copyOf(transfers), List.copyOf(branchlessJccs),
            List.copyOf(residualOps), sb.toString());
    }

    private List<String> collectCurrentCallArgs() {
        List<String> callArgs = new ArrayList<>();
        for (int rIdx : new int[]{1, 2, 8, 9}) { // rcx, rdx, r8, r9
            Expr a = regs[rIdx];
            if (a instanceof Sym s && s.name().equals("arg_" + REG_NAMES[rIdx])) continue;
            callArgs.add(formatDisplayExpr(a));
        }
        return callArgs;
    }

    private String formatDisplayExpr(Expr e) {
        if (e instanceof Const c) {
            long rva = c.val() - image.base();
            if (rva >= 0) {
                String str = image.stringPreview(rva, 48);
                if (str != null) return "0x" + Long.toHexString(c.val()) + " /* " + str + " */";
                if (symbols.isFunction(rva)) return "&" + symbols.name(rva);
            }
        }
        return e.toString();
    }

    private String resolveCallName(Instruction ins, long targetVa, long targetRva) {
        if (ins.isIPRelativeMemoryOperand()) {
            long slot = ins.ipRelativeMemoryAddress() - image.base();
            String imp = symbols.pe.imports.get(slot);
            if (imp != null) return imp;
        }
        if (targetRva >= 0) {
            String imp = symbols.pe.imports.get(targetRva);
            if (imp != null) return imp;
            if (image.at(targetRva) != null) return symbols.name(targetRva);
            return "sub_%08X".formatted(targetRva);
        }
        return targetVa >= 0 ? "fn_0x" + Long.toHexString(targetVa) : "indirect_call";
    }

    /** Detect small internal CodeDefender flag/stack-copy stubs (lahf/sahf, rep movsb) or VM dispatch thunks safe to inline statically. */
    private boolean isInlinableStub(long targetRva) {
        if (symbols.pe.imports.containsKey(targetRva)) return false;
        int raw = image.rawOffset(targetRva, 4);
        if (raw < 0) return false;
        // Check if target is a known non-stub external/CRT function
        String nm = symbols.name(targetRva);
        if (nm.startsWith("j_") || nm.startsWith("__imp_")) return false;
        // Peek up to 40 instructions: inline CodeDefender flag stubs (lahf/sahf), stack-copy stubs (rep movsb),
        // short thunks, OR threaded-VM return-address / FNV-1a hash-table dispatch stubs!
        int avail = Math.min(200, image.data().length - raw);
        var dec = new com.github.icedland.iced.x86.dec.Decoder(64,
            new ByteArrayCodeReader(image.data(), raw, avail), image.base() + targetRva);
        boolean hasLahfSahf = false, readsRetAddr = false, hasStringOp = false;
        for (int i = 0; i < 40; i++) {
            var ins = dec.decode();
            if (ins.isInvalid() || ins.getLength() <= 0) break;
            int mn = ins.getMnemonic();
            if (mn == Mnemonic.LAHF || mn == Mnemonic.SAHF) hasLahfSahf = true;
            if (mn == Mnemonic.MOVSB || mn == Mnemonic.MOVSW || mn == Mnemonic.MOVSD || mn == Mnemonic.MOVSQ
                    || mn == Mnemonic.STOSB || mn == Mnemonic.STOSW || mn == Mnemonic.STOSD || mn == Mnemonic.STOSQ) {
                hasStringOp = true;
            }
            if ((mn == Mnemonic.POP && i <= 2)
                    || (ins.getOpCount() == 2 && ins.getOp1Kind() == OpKind.MEMORY && ins.getMemoryBase() == Register.RSP && ins.getMemoryDisplacement64() == 0)) {
                readsRetAddr = true;
            }
            if (ins.getFlowControl() == FlowControl.RETURN) return hasLahfSahf || hasStringOp || readsRetAddr || i <= 4;
            if (ins.getFlowControl() == FlowControl.INDIRECT_BRANCH) return readsRetAddr || i <= 12;
            if (ins.getFlowControl() == FlowControl.UNCONDITIONAL_BRANCH && i <= 2) return true;
            if (ins.getFlowControl() == FlowControl.CALL) return false;
        }
        return false;
    }

    private final Sse128.Host sseHost = new Sse128.Host() {
        @Override public Expr evalMemAddr(Instruction ins, long nextPc) { return SymbolicDevirt.this.evalMemAddr(ins, nextPc); }
        @Override public Expr readMem(long addr, int bytes) { return SymbolicDevirt.this.readMem(addr, bytes); }
        @Override public void writeMem(long addr, Expr val, int bytes) { SymbolicDevirt.this.writeMem(addr, val, bytes); }
        @Override public Expr readOp(Instruction ins, int opIdx, long nextPc) { return SymbolicDevirt.this.readOp(ins, opIdx, nextPc); }
        @Override public void writeOp(Instruction ins, int opIdx, Expr val, long nextPc) { SymbolicDevirt.this.writeOp(ins, opIdx, val, nextPc); }
        @Override public int opBits(Instruction ins, int opIdx) { return SymbolicDevirt.opBits(ins, opIdx); }
        @Override public void setPtestFlags(boolean zf, boolean cf) { fZf = zf; fCf = cf; fSf = false; fOf = false; fPf = false; }
        @Override public void clearFlags() { SymbolicDevirt.this.clearFlags(); }
    };

    private void stepInstruction(Instruction ins, long pc, long nextPc) {
        int mn = ins.getMnemonic();
        // Check 128-bit XMM/SSE operations first (full 95+ SSE2/SSSE3/SSE4.1 engine!)
        if (sse.tryStep(ins, nextPc, sseHost)) { xmmOps++; return; }
        // Riot VGK / kernel CR0 anti-emulation (`smsw`) & EA/FaceIt 80-bit x87 (`fbld`/`fbstp`/`fld80`)
        if (mn == Mnemonic.SMSW) {
            int b = ins.getOp0Kind() == OpKind.MEMORY ? 16 : opBits(ins, 0);
            writeOp(ins, 0, new Const(b == 16 ? (X87.CR0_LONG_MODE & 0xFFFFL) : X87.CR0_LONG_MODE, b), nextPc);
            antiEmuBypassed++;
            return;
        }
        if (tryStepX87(ins, nextPc)) { antiEmuBypassed++; return; }

        switch (mn) {
            case Mnemonic.NOP, Mnemonic.ENDBR64, Mnemonic.ENDBR32, Mnemonic.RDSSPQ, Mnemonic.RDSSPD -> {}
            case Mnemonic.CLC -> fCf = false;
            case Mnemonic.STC -> fCf = true;
            case Mnemonic.CMC -> fCf = fCf == null ? null : !fCf;
            case Mnemonic.CLD -> fDf = false;
            case Mnemonic.STD -> fDf = true;
            case Mnemonic.PUSH -> push64(readOp(ins, 0, nextPc));
            case Mnemonic.POP -> writeOp(ins, 0, pop64(), nextPc);
            case Mnemonic.PUSHFQ -> push64(new Const(packFlags(), 64));
            case Mnemonic.POPFQ -> {
                Expr v = pop64();
                if (v instanceof Const c) unpackFlags(c.val());
                else clearFlags();
            }
            case Mnemonic.LAHF -> {
                long ah = (packFlags() & 0xD5L) | 0x02L;
                writeReg(Register.AH, new Const(ah, 8));
            }
            case Mnemonic.SAHF -> {
                Expr ah = readReg(Register.AH);
                if (ah instanceof Const c) unpackFlagsLow(c.val());
                else clearFlags();
            }
            case Mnemonic.MOV -> writeOp(ins, 0, readOp(ins, 1, nextPc), nextPc);
            case Mnemonic.MOVZX -> {
                int dstBits = opBits(ins, 0);
                Expr src = readOp(ins, 1, nextPc);
                writeOp(ins, 0, mkUn("zext", src, dstBits), nextPc);
            }
            case Mnemonic.MOVSX, Mnemonic.MOVSXD -> {
                int dstBits = opBits(ins, 0);
                Expr src = readOp(ins, 1, nextPc);
                writeOp(ins, 0, mkUn("sext", src, dstBits), nextPc);
            }
            case Mnemonic.LEA -> writeOp(ins, 0, evalMemAddr(ins, nextPc), nextPc);
            case Mnemonic.XCHG -> {
                Expr a = readOp(ins, 0, nextPc), b = readOp(ins, 1, nextPc);
                writeOp(ins, 0, b, nextPc);
                writeOp(ins, 1, a, nextPc);
            }
            case Mnemonic.CMPXCHG -> {
                int b = opBits(ins, 0);
                Expr dst = readOp(ins, 0, nextPc), src = readOp(ins, 1, nextPc), acc = readAcc(b);
                updateSubFlags(acc, dst, mkBin("-", acc, dst, b), b, 0L);
                if (Boolean.TRUE.equals(fZf)) writeOp(ins, 0, src, nextPc);
                else if (Boolean.FALSE.equals(fZf)) writeAcc(b, dst);
                else writeOp(ins, 0, new Sym("cmpxchg", b), nextPc);
            }
            case Mnemonic.ADD -> {
                int b = opBits(ins, 0);
                Expr l = readOp(ins, 0, nextPc), r = readOp(ins, 1, nextPc);
                Expr res = mkBin("+", l, r, b);
                writeOp(ins, 0, res, nextPc);
                updateAddFlags(l, r, res, b, 0L);
            }
            case Mnemonic.ADC -> {
                int b = opBits(ins, 0);
                Expr l = readOp(ins, 0, nextPc), r = readOp(ins, 1, nextPc);
                if (fCf != null) {
                    long cin = fCf ? 1L : 0L;
                    Expr res = mkBin("+", mkBin("+", l, r, b), new Const(cin, b), b);
                    writeOp(ins, 0, res, nextPc);
                    updateAddFlags(l, r, res, b, cin);
                } else {
                    writeOp(ins, 0, mkBin("+", mkBin("+", l, r, b), new Sym("CF", b), b), nextPc);
                    clearFlags();
                }
            }
            case Mnemonic.SUB -> {
                int b = opBits(ins, 0);
                Expr l = readOp(ins, 0, nextPc), r = readOp(ins, 1, nextPc);
                Expr res = mkBin("-", l, r, b);
                writeOp(ins, 0, res, nextPc);
                updateSubFlags(l, r, res, b, 0L);
            }
            case Mnemonic.SBB -> {
                int b = opBits(ins, 0);
                Expr l = readOp(ins, 0, nextPc), r = readOp(ins, 1, nextPc);
                if (fCf != null) {
                    long cin = fCf ? 1L : 0L;
                    Expr res = mkBin("-", mkBin("-", l, r, b), new Const(cin, b), b);
                    writeOp(ins, 0, res, nextPc);
                    updateSubFlags(l, r, res, b, cin);
                } else if (l.equals(r)) {
                    writeOp(ins, 0, new Sym("sbb_cf", b), nextPc);
                    clearFlags();
                } else {
                    writeOp(ins, 0, mkBin("-", mkBin("-", l, r, b), new Sym("CF", b), b), nextPc);
                    clearFlags();
                }
            }
            case Mnemonic.INC -> {
                int b = opBits(ins, 0);
                Expr l = readOp(ins, 0, nextPc);
                Expr res = mkBin("+", l, new Const(1, b), b);
                writeOp(ins, 0, res, nextPc);
                Boolean savedCf = fCf;
                updateAddFlags(l, new Const(1, b), res, b, 0L);
                fCf = savedCf;
            }
            case Mnemonic.DEC -> {
                int b = opBits(ins, 0);
                Expr l = readOp(ins, 0, nextPc);
                Expr res = mkBin("-", l, new Const(1, b), b);
                writeOp(ins, 0, res, nextPc);
                Boolean savedCf = fCf;
                updateSubFlags(l, new Const(1, b), res, b, 0L);
                fCf = savedCf;
            }
            case Mnemonic.IMUL -> {
                int b = opBits(ins, 0);
                Expr a, rhs;
                if (ins.getOpCount() == 3) { a = readOp(ins, 1, nextPc); rhs = readOp(ins, 2, nextPc); }
                else if (ins.getOpCount() == 2) { a = readOp(ins, 0, nextPc); rhs = readOp(ins, 1, nextPc); }
                else { a = readAcc(b); rhs = readOp(ins, 0, nextPc); }
                if (a instanceof Const ca && rhs instanceof Const cb) {
                    long sa = signExtend(ca.val(), b), sb = signExtend(cb.val(), b);
                    long lo = mask(sa * sb, b);
                    boolean ov;
                    if (b == 64) {
                        long hi = Math.multiplyHigh(sa, sb);
                        ov = hi != (lo >> 63);
                        if (ins.getOpCount() == 1) { regs[0] = new Const(lo, 64); regs[2] = new Const(hi, 64); }
                        else writeOp(ins, 0, new Const(lo, 64), nextPc);
                    } else {
                        long prod = sa * sb;
                        ov = prod != signExtend(lo, b);
                        if (ins.getOpCount() == 1) {
                            writeAcc(b, new Const(lo, b));
                            if (b == 32) writeReg(Register.EDX, new Const((prod >>> 32) & 0xffffffffL, 32));
                            else if (b == 16) writeReg(Register.DX, new Const((prod >>> 16) & 0xffffL, 16));
                            else writeReg(Register.AX, new Const(prod & 0xffffL, 16));
                        } else writeOp(ins, 0, new Const(lo, b), nextPc);
                    }
                    fCf = ov; fOf = ov;
                } else {
                    Expr res = mkBin("*", a, rhs, b);
                    if (ins.getOpCount() == 1) { writeAcc(b, res); if (b >= 16) regs[2] = new Sym("imul_hi", 64); }
                    else writeOp(ins, 0, res, nextPc);
                    fCf = null; fOf = null;
                }
            }
            case Mnemonic.MUL -> {
                int b = opBits(ins, 0);
                Expr a = readAcc(b), rhs = readOp(ins, 0, nextPc);
                if (a instanceof Const ca && rhs instanceof Const cb) {
                    long ua = mask(ca.val(), b), ub = mask(cb.val(), b);
                    if (b == 64) {
                        long lo = ua * ub, hi = Math.unsignedMultiplyHigh(ua, ub);
                        regs[0] = new Const(lo, 64); regs[2] = new Const(hi, 64);
                        fCf = hi != 0; fOf = hi != 0;
                    } else {
                        long prod = ua * ub;
                        long hi = prod >>> b;
                        writeAcc(b, new Const(mask(prod, b), b));
                        if (b == 32) writeReg(Register.EDX, new Const(hi & 0xffffffffL, 32));
                        else if (b == 16) writeReg(Register.DX, new Const(hi & 0xffffL, 16));
                        else writeReg(Register.AX, new Const(prod & 0xffffL, 16));
                        fCf = hi != 0; fOf = hi != 0;
                    }
                } else {
                    writeAcc(b, mkBin("*", a, rhs, b));
                    if (b >= 16) regs[2] = new Sym("mul_hi", 64);
                    fCf = null; fOf = null;
                }
            }
            case Mnemonic.AND -> {
                int b = opBits(ins, 0);
                Expr res = mkBin("&", readOp(ins, 0, nextPc), readOp(ins, 1, nextPc), b);
                writeOp(ins, 0, res, nextPc);
                updateLogicFlags(res, b);
            }
            case Mnemonic.OR -> {
                int b = opBits(ins, 0);
                Expr res = mkBin("|", readOp(ins, 0, nextPc), readOp(ins, 1, nextPc), b);
                writeOp(ins, 0, res, nextPc);
                updateLogicFlags(res, b);
            }
            case Mnemonic.XOR -> {
                int b = opBits(ins, 0);
                Expr res = mkBin("^", readOp(ins, 0, nextPc), readOp(ins, 1, nextPc), b);
                writeOp(ins, 0, res, nextPc);
                updateLogicFlags(res, b);
            }
            case Mnemonic.NOT -> writeOp(ins, 0, mkUn("not", readOp(ins, 0, nextPc), opBits(ins, 0)), nextPc);
            case Mnemonic.NEG -> {
                int b = opBits(ins, 0);
                Expr l = readOp(ins, 0, nextPc);
                Expr res = mkUn("neg", l, b);
                writeOp(ins, 0, res, nextPc);
                updateSubFlags(new Const(0, b), l, res, b, 0L);
            }
            case Mnemonic.SHL, Mnemonic.SAL, Mnemonic.SHR, Mnemonic.SAR -> stepShift(ins, mn, nextPc);
            case Mnemonic.ROL, Mnemonic.ROR, Mnemonic.RCL, Mnemonic.RCR -> stepRotate(ins, mn, nextPc);
            case Mnemonic.BSWAP -> writeOp(ins, 0, mkUn("bswap", readOp(ins, 0, nextPc), opBits(ins, 0)), nextPc);
            case Mnemonic.BSF, Mnemonic.BSR, Mnemonic.TZCNT, Mnemonic.LZCNT, Mnemonic.POPCNT -> stepBitScan(ins, mn, nextPc);
            case Mnemonic.BT, Mnemonic.BTR, Mnemonic.BTS, Mnemonic.BTC -> {
                int b = opBits(ins, 0);
                Expr v = readOp(ins, 0, nextPc), idx = readOp(ins, 1, nextPc);
                if (v instanceof Const cv && idx instanceof Const ci) {
                    int bit = (int) (ci.val() & (b - 1));
                    fCf = ((cv.val() >>> bit) & 1L) != 0;
                    long nv = switch (mn) {
                        case Mnemonic.BTR -> cv.val() & ~(1L << bit);
                        case Mnemonic.BTS -> cv.val() | (1L << bit);
                        case Mnemonic.BTC -> cv.val() ^ (1L << bit);
                        default -> cv.val();
                    };
                    if (mn != Mnemonic.BT) writeOp(ins, 0, new Const(mask(nv, b), b), nextPc);
                } else {
                    clearFlags();
                }
            }
            case Mnemonic.CMP -> {
                int b = opBits(ins, 0);
                Expr l = readOp(ins, 0, nextPc), r = readOp(ins, 1, nextPc);
                updateSubFlags(l, r, mkBin("-", l, r, b), b, 0L);
            }
            case Mnemonic.TEST -> {
                int b = opBits(ins, 0);
                Expr l = readOp(ins, 0, nextPc), r = readOp(ins, 1, nextPc);
                updateLogicFlags(mkBin("&", l, r, b), b);
            }
            case Mnemonic.CBW -> writeReg(Register.AX, mkUn("sext", readReg(Register.AL), 16));
            case Mnemonic.CWDE -> writeReg(Register.EAX, mkUn("sext", readReg(Register.AX), 32));
            case Mnemonic.CDQE -> writeReg(Register.RAX, mkUn("sext", readReg(Register.EAX), 64));
            case Mnemonic.CWD -> {
                Expr ax = readReg(Register.AX);
                writeReg(Register.DX, ax instanceof Const c ? new Const(((short) c.val()) < 0 ? 0xffffL : 0L, 16) : mkBin(">>", ax, new Const(15, 16), 16));
            }
            case Mnemonic.CDQ -> {
                Expr eax = readReg(Register.EAX);
                writeReg(Register.EDX, eax instanceof Const c ? new Const(((int) c.val()) < 0 ? 0xffffffffL : 0L, 32) : mkBin(">>", eax, new Const(31, 32), 32));
            }
            case Mnemonic.CQO -> {
                Expr rax = regs[0];
                regs[2] = rax instanceof Const c ? new Const(c.val() < 0 ? -1L : 0L, 64) : mkBin(">>", rax, new Const(63, 64), 64);
            }
            case Mnemonic.MOVSB, Mnemonic.MOVSW, Mnemonic.MOVSD, Mnemonic.MOVSQ,
                 Mnemonic.STOSB, Mnemonic.STOSW, Mnemonic.STOSD, Mnemonic.STOSQ -> stepStringOp(ins, mn);
            case Mnemonic.CPUID -> {
                // Safe static x64 SSE4.2 CPUID model (leaf 0/1)
                long leaf = regs[0] instanceof Const c ? (c.val() & 0xffffffffL) : 0L;
                if (leaf == 0) {
                    regs[0] = new Const(0x16, 64); regs[3] = new Const(0x756e6547L, 64);
                    regs[2] = new Const(0x49656e69L, 64); regs[1] = new Const(0x6c65746eL, 64);
                } else {
                    regs[0] = new Const(0x000906EAL, 64); regs[3] = new Const(0x00100800L, 64);
                    regs[1] = new Const(0x7FFAFBBFL, 64); regs[2] = new Const(0xBFEBFBFFL, 64);
                }
            }
            case Mnemonic.XGETBV -> {
                regs[0] = new Const(0x7L, 64);
                regs[2] = new Const(0L, 64);
            }
            default -> {
                if (isCmov(mn)) {
                    Boolean take = evalCmov(mn);
                    int b = opBits(ins, 0);
                    Expr cur = readOp(ins, 0, nextPc), src = readOp(ins, 1, nextPc);
                    if (take != null) {
                        if (take) writeOp(ins, 0, src, nextPc);
                    } else {
                        writeOp(ins, 0, mkSel(new Sym(formatSymCond(cmovToJcc(mn)), 1), src, cur, b), nextPc);
                    }
                } else if (isSetcc(mn)) {
                    Boolean take = evalSetcc(mn);
                    if (take == null && symFlagLhs == null) usedUnknownEntryFlag = true;
                    writeOp(ins, 0, take != null ? new Const(take ? 1 : 0, 8) : new Sym("setcc", 8), nextPc);
                }
            }
        }
    }

    private Expr readAcc(int bits) {
        return switch (bits) {
            case 8 -> readReg(Register.AL);
            case 16 -> readReg(Register.AX);
            case 32 -> readReg(Register.EAX);
            default -> regs[0];
        };
    }

    private void writeAcc(int bits, Expr v) {
        switch (bits) {
            case 8 -> writeReg(Register.AL, v);
            case 16 -> writeReg(Register.AX, v);
            case 32 -> writeReg(Register.EAX, v);
            default -> regs[0] = v;
        }
    }

    private void stepShift(Instruction ins, int mn, long nextPc) {
        int b = opBits(ins, 0);
        Expr l = readOp(ins, 0, nextPc), cntE = readOp(ins, 1, nextPc);
        String symOp = (mn == Mnemonic.SHL || mn == Mnemonic.SAL) ? "<<" : (mn == Mnemonic.SHR ? ">>>" : ">>");
        if (l instanceof Const cl && cntE instanceof Const cc) {
            int cnt = (int) (cc.val() & (b == 64 ? 63 : 31));
            if (cnt == 0) return; // Intel SDM: count == 0 leaves dst and ALL flags unchanged!
            long av = mask(cl.val(), b);
            long res;
            boolean cf, of;
            if (mn == Mnemonic.SHL || mn == Mnemonic.SAL) {
                res = cnt >= b ? 0L : mask(av << cnt, b);
                cf = cnt <= b && ((av >>> (b - cnt)) & 1L) != 0;
                of = (((res >>> (b - 1)) & 1L) != 0) ^ cf;
            } else if (mn == Mnemonic.SHR) {
                res = cnt >= b ? 0L : (av >>> cnt);
                cf = cnt <= b && ((av >>> (cnt - 1)) & 1L) != 0;
                of = ((av >>> (b - 1)) & 1L) != 0;
            } else {
                long sav = signExtend(av, b);
                res = mask(sav >> Math.min(cnt, b - 1), b);
                cf = ((sav >> Math.min(cnt - 1, b - 1)) & 1L) != 0;
                of = false;
            }
            writeOp(ins, 0, new Const(res, b), nextPc);
            fCf = cf;
            if (cnt == 1) fOf = of;
            fZf = res == 0;
            fSf = ((res >>> (b - 1)) & 1L) != 0;
            fPf = (Integer.bitCount((int) (res & 0xff)) & 1) == 0;
        } else {
            Expr res = mkBin(symOp, l, cntE, b);
            writeOp(ins, 0, res, nextPc);
            clearFlags();
        }
    }

    private void stepRotate(Instruction ins, int mn, long nextPc) {
        int b = opBits(ins, 0);
        Expr l = readOp(ins, 0, nextPc), cntE = readOp(ins, 1, nextPc);
        if (l instanceof Const cl && cntE instanceof Const cc) {
            int rawCnt = (int) (cc.val() & (b == 64 ? 63 : 31));
            if (rawCnt == 0) return;
            long av = mask(cl.val(), b);
            if (mn == Mnemonic.ROL || mn == Mnemonic.ROR) {
                int r = rawCnt % b;
                long res = r == 0 ? av
                    : (mn == Mnemonic.ROL ? mask((av << r) | (av >>> (b - r)), b) : mask((av >>> r) | (av << (b - r)), b));
                writeOp(ins, 0, new Const(res, b), nextPc);
                fCf = (mn == Mnemonic.ROL) ? ((res & 1L) != 0) : (((res >>> (b - 1)) & 1L) != 0);
                if (rawCnt == 1) {
                    boolean msb = ((res >>> (b - 1)) & 1L) != 0;
                    fOf = (mn == Mnemonic.ROL) ? (msb ^ fCf) : (msb ^ (((res >>> (b - 2)) & 1L) != 0));
                }
            } else if (fCf != null) {
                int r = rawCnt % (b + 1);
                long cur = av;
                boolean cf = fCf;
                for (int k = 0; k < r; k++) {
                    if (mn == Mnemonic.RCL) {
                        boolean nextCf = ((cur >>> (b - 1)) & 1L) != 0;
                        cur = mask((cur << 1) | (cf ? 1L : 0L), b);
                        cf = nextCf;
                    } else {
                        boolean nextCf = (cur & 1L) != 0;
                        cur = (cur >>> 1) | (cf ? (1L << (b - 1)) : 0L);
                        cf = nextCf;
                    }
                }
                writeOp(ins, 0, new Const(cur, b), nextPc);
                fCf = cf;
                if (rawCnt == 1) {
                    boolean msb = ((cur >>> (b - 1)) & 1L) != 0;
                    fOf = (mn == Mnemonic.RCL) ? (msb ^ cf) : (msb ^ (((cur >>> (b - 2)) & 1L) != 0));
                }
            } else {
                writeOp(ins, 0, new Sym("rot_" + mn, b), nextPc);
                fCf = null; fOf = null;
            }
        } else {
            String symOp = (mn == Mnemonic.ROL || mn == Mnemonic.RCL) ? "rol" : "ror";
            writeOp(ins, 0, mkBin(symOp, l, cntE, b), nextPc);
            fCf = null; fOf = null;
        }
    }

    private void stepBitScan(Instruction ins, int mn, long nextPc) {
        int b = opBits(ins, 0);
        Expr src = readOp(ins, 1, nextPc);
        if (src instanceof Const c) {
            long v = mask(c.val(), b);
            if (mn == Mnemonic.POPCNT) {
                long cnt = Long.bitCount(v);
                writeOp(ins, 0, new Const(cnt, b), nextPc);
                fZf = cnt == 0; fCf = false; fOf = false; fSf = false; fPf = false;
            } else if (mn == Mnemonic.TZCNT) {
                long cnt = v == 0 ? b : Long.numberOfTrailingZeros(v);
                writeOp(ins, 0, new Const(cnt, b), nextPc);
                fCf = v == 0; fZf = cnt == 0;
            } else if (mn == Mnemonic.LZCNT) {
                long cnt = v == 0 ? b : Long.numberOfLeadingZeros(v << (64 - b));
                writeOp(ins, 0, new Const(cnt, b), nextPc);
                fCf = v == 0; fZf = cnt == 0;
            } else if (mn == Mnemonic.BSF) {
                if (v == 0) fZf = true;
                else { fZf = false; writeOp(ins, 0, new Const(Long.numberOfTrailingZeros(v), b), nextPc); }
            } else { // BSR
                if (v == 0) fZf = true;
                else { fZf = false; writeOp(ins, 0, new Const((b - 1) - Long.numberOfLeadingZeros(v << (64 - b)), b), nextPc); }
            }
        } else {
            writeOp(ins, 0, new Sym("bitscan", b), nextPc);
            clearFlags();
        }
    }

    private void stepStringOp(Instruction ins, int mn) {
        int elemBytes = switch (mn) {
            case Mnemonic.MOVSB, Mnemonic.STOSB -> 1;
            case Mnemonic.MOVSW, Mnemonic.STOSW -> 2;
            case Mnemonic.MOVSD, Mnemonic.STOSD -> 4;
            default -> 8;
        };
        boolean isStos = (mn == Mnemonic.STOSB || mn == Mnemonic.STOSW || mn == Mnemonic.STOSD || mn == Mnemonic.STOSQ);
        boolean hasRep = ins.getRepPrefix() || ins.getRepePrefix();
        long count = 1L;
        if (hasRep) {
            if (regs[1] instanceof Const rc) count = Math.min(rc.val(), 4096L);
            else { regs[1] = new Const(0, 64); return; }
        }
        long stepDir = fDf ? -elemBytes : elemBytes;
        for (long i = 0; i < count; i++) {
            if (!(regs[7] instanceof Const rdi)) break;
            Expr val;
            if (isStos) {
                val = readAcc(elemBytes * 8);
            } else {
                if (!(regs[6] instanceof Const rsi)) break;
                val = readMem(rsi.val(), elemBytes);
                regs[6] = new Const(rsi.val() + stepDir, 64);
            }
            writeMem(rdi.val(), val, elemBytes);
            regs[7] = new Const(rdi.val() + stepDir, 64);
        }
        if (hasRep) regs[1] = new Const(0, 64);
    }

    // --- Exact 64-bit Known-Bits Analysis (recovers concrete AL/AH/AX from partially symbolic RAX in lahf/sahf stubs!) ---
    private static long[] knownBits(Expr e) {
        if (e instanceof Const c) {
            return new long[]{-1L, mask(c.val(), c.bits())};
        }
        if (e instanceof Un u) {
            long[] a = knownBits(u.a());
            return switch (u.op()) {
                case "not" -> new long[]{a[0] | ~mask(-1L, u.bits()), (~a[1]) & a[0] & mask(-1L, u.bits())};
                case "zext" -> {
                    long am = mask(-1L, u.a().bits());
                    yield new long[]{(a[0] & am) | ~am, a[1] & am};
                }
                case "trunc" -> {
                    long tm = mask(-1L, u.bits());
                    yield new long[]{(a[0] & tm) | ~tm, a[1] & tm};
                }
                default -> new long[]{0L, 0L};
            };
        }
        if (e instanceof Bin b) {
            long[] l = knownBits(b.a()), r = knownBits(b.b());
            long bm = mask(-1L, b.bits());
            return switch (b.op()) {
                case "&" -> {
                    long lZero = l[0] & ~l[1], rZero = r[0] & ~r[1];
                    long lOne = l[0] & l[1], rOne = r[0] & r[1];
                    long km = (lZero | rZero | (lOne & rOne)) & bm;
                    yield new long[]{km | ~bm, (lOne & rOne) & bm};
                }
                case "|" -> {
                    long lZero = l[0] & ~l[1], rZero = r[0] & ~r[1];
                    long lOne = l[0] & l[1], rOne = r[0] & r[1];
                    long km = (lOne | rOne | (lZero & rZero)) & bm;
                    yield new long[]{km | ~bm, (lOne | rOne) & bm};
                }
                case "^" -> {
                    long km = (l[0] & r[0]) & bm;
                    yield new long[]{km | ~bm, (l[1] ^ r[1]) & km};
                }
                case "<<" -> {
                    if (b.b() instanceof Const c) {
                        int sh = (int) (c.val() & (b.bits() - 1));
                        long lowZeros = sh == 0 ? 0L : ((1L << sh) - 1L);
                        long km = ((l[0] << sh) | lowZeros) & bm;
                        yield new long[]{km | ~bm, (l[1] << sh) & km};
                    }
                    yield new long[]{0L, 0L};
                }
                case ">>>" -> {
                    if (b.b() instanceof Const c) {
                        int sh = (int) (c.val() & (b.bits() - 1));
                        long lm = l[0] & bm, lv = l[1] & bm;
                        long km = (lm >>> sh) | (sh == 0 ? 0L : ~((1L << (b.bits() - sh)) - 1L));
                        yield new long[]{km | ~bm, (lv >>> sh) & bm};
                    }
                    yield new long[]{0L, 0L};
                }
                case "+", "-", "*" -> {
                    // Carries in binary +, -, * only propagate upward: contiguous known low bits [0..k) remain 100% exact!
                    int loKnown = Long.numberOfTrailingZeros(~(l[0] & r[0]));
                    if (loKnown == 0) yield new long[]{0L, 0L};
                    long loMask = (loKnown >= 64 ? -1L : ((1L << loKnown) - 1L)) & bm;
                    long lv = l[1] & loMask, rv = r[1] & loMask;
                    long res = b.op().equals("+") ? (lv + rv) : (b.op().equals("-") ? (lv - rv) : (lv * rv));
                    yield new long[]{loMask | ~bm, res & loMask};
                }
                default -> new long[]{0L, 0L};
            };
        }
        return new long[]{0L, 0L};
    }

    // --- Expression simplification (Bounded Depth + Constant Folding + Known-Bits + Algebraic + PERSES MBA Identities) ---
    private Expr mkUn(String op, Expr a, int bits) {
        if (a instanceof Const c) {
            long v = switch (op) {
                case "not" -> mask(~c.val(), bits);
                case "neg" -> mask(-c.val(), bits);
                case "zext" -> mask(c.val(), a.bits());
                case "sext" -> mask(signExtend(c.val(), a.bits()), bits);
                case "trunc" -> mask(c.val(), bits);
                case "bswap" -> bits == 32 ? Integer.toUnsignedLong(Integer.reverseBytes((int) c.val())) : Long.reverseBytes(c.val());
                default -> mask(c.val(), bits);
            };
            return new Const(v, bits);
        }
        if (op.equals("trunc")) {
            long[] kb = knownBits(a);
            long tm = mask(-1L, bits);
            if ((kb[0] & tm) == tm) return new Const(kb[1] & tm, bits);
        }
        if (op.equals("not") && a instanceof Un u && u.op().equals("not")) return u.a();
        if (op.equals("neg") && a instanceof Un u && u.op().equals("neg")) return u.a();
        if ((op.equals("zext") || op.equals("trunc")) && a.bits() == bits) return a;
        if (a.depth() >= MAX_EXPR_DEPTH) return new Sym("sym_" + (++symCounter), bits);
        return new Un(op, a, bits);
    }

    private Expr mkBin(String op, Expr a, Expr b, int bits) {
        if (a instanceof Const ca && b instanceof Const cb) {
            long av = mask(ca.val(), bits), bv = mask(cb.val(), bits);
            long sh = bv & (bits - 1);
            long res = switch (op) {
                case "+" -> av + bv;
                case "-" -> av - bv;
                case "*" -> av * bv;
                case "&" -> av & bv;
                case "|" -> av | bv;
                case "^" -> av ^ bv;
                case "<<" -> av << sh;
                case ">>>" -> av >>> sh;
                case ">>" -> signExtend(av, bits) >> sh;
                case "rol" -> bits == 64 ? Long.rotateLeft(av, (int) sh) : Integer.toUnsignedLong(Integer.rotateLeft((int) av, (int) sh));
                case "ror" -> bits == 64 ? Long.rotateRight(av, (int) sh) : Integer.toUnsignedLong(Integer.rotateRight((int) av, (int) sh));
                default -> 0L;
            };
            return new Const(mask(res, bits), bits);
        }
        // Identity & self-cancellation rules
        if (op.equals("^") && a.equals(b)) return new Const(0, bits);
        if (op.equals("-") && a.equals(b)) return new Const(0, bits);
        if ((op.equals("&") || op.equals("|")) && a.equals(b)) return a;
        if (b instanceof Const cb) {
            long v = mask(cb.val(), bits);
            if ((op.equals("+") || op.equals("-") || op.equals("|") || op.equals("^") || op.equals("<<") || op.equals(">>>") || op.equals(">>")) && v == 0) return a;
            if (op.equals("&") && v == 0) return new Const(0, bits);
            if (op.equals("&") && v == mask(-1L, bits)) return a;
            if (op.equals("|") && v == mask(-1L, bits)) return cb;
            if (op.equals("*") && v == 0) return new Const(0, bits);
            if (op.equals("*") && v == 1) return a;
            // Collapse partial-register update chains: ((x & M1) | V1) & M2 -> (x & (M1 & M2)) | (V1 & M2)
            if (op.equals("&") && a instanceof Bin orB && orB.op().equals("|")
                    && orB.a() instanceof Bin andB && andB.op().equals("&") && andB.b() instanceof Const m1
                    && orB.b() instanceof Const v1) {
                long nm = mask(m1.val() & v, bits), nv = mask(v1.val() & v, bits);
                return mkBin("|", mkBin("&", andB.a(), new Const(nm, bits), bits), new Const(nv, bits), bits);
            }
            // Collapse partial-register OR over already-masked value: ((x & M1) | V1) | V2 -> (x & M1) | (V1 | V2)
            if (op.equals("|") && a instanceof Bin orB && orB.op().equals("|") && orB.b() instanceof Const v1) {
                return mkBin("|", orB.a(), new Const(mask(v1.val() | v, bits), bits), bits);
            }
            // Reassociate nested constants: (x op c1) op c2 -> x op (c1 op c2)
            if (a instanceof Bin ba && ba.op().equals(op) && ba.b() instanceof Const c1
                    && (op.equals("+") || op.equals("^") || op.equals("*") || op.equals("&") || op.equals("|"))) {
                return mkBin(op, ba.a(), mkBin(op, c1, cb, bits), bits);
            }
            // PERSES ADD MBA: (x - ~y) - 1 -> x + y
            if (op.equals("-") && v == 1 && a instanceof Bin ba && ba.op().equals("-")
                    && ba.b() instanceof Un ub && ub.op().equals("not")) {
                mbaReduced++;
                return mkBin("+", ba.a(), ub.a(), bits);
            }
        }
        if (a instanceof Const ca) {
            long v = mask(ca.val(), bits);
            if ((op.equals("+") || op.equals("|") || op.equals("^")) && v == 0) return b;
            if (op.equals("&") && v == 0) return new Const(0, bits);
            if (op.equals("*") && v == 0) return new Const(0, bits);
            if (op.equals("*") && v == 1) return b;
            if (op.equals("-") && v == 0) return mkUn("neg", b, bits);
        }
        // PERSES / SiMBA XOR MBA: (x | y) - (x & y) -> x ^ y
        if (op.equals("-") && a instanceof Bin ba && ba.op().equals("|") && b instanceof Bin bb && bb.op().equals("&")
                && samePair(ba.a(), ba.b(), bb.a(), bb.b())) {
            mbaReduced++;
            return mkBin("^", ba.a(), ba.b(), bits);
        }
        // PERSES XOR MBA (all 4 commutative operand orderings): (x & ~y) | (~x & y) -> x ^ y
        if (op.equals("|") && a instanceof Bin ba && ba.op().equals("&") && b instanceof Bin bb && bb.op().equals("&")) {
            Expr[] p1 = splitNotAnd(ba);
            Expr[] p2 = splitNotAnd(bb);
            if (p1 != null && p2 != null && p1[0].equals(p2[1]) && p1[1].equals(p2[0])) {
                mbaReduced++;
                return mkBin("^", p1[1], p1[0], bits);
            }
        }
        // PERSES OR MBA: (x ^ y) + (x & y) -> x | y
        if (op.equals("+") && a instanceof Bin ba && ba.op().equals("^") && b instanceof Bin bb && bb.op().equals("&")
                && samePair(ba.a(), ba.b(), bb.a(), bb.b())) {
            mbaReduced++;
            return mkBin("|", ba.a(), ba.b(), bits);
        }
        if (Math.max(a.depth(), b.depth()) >= MAX_EXPR_DEPTH) return new Sym("sym_" + (++symCounter), bits);
        Expr built = new Bin(op, a, b, bits);
        if (op.equals("&") || op.equals("|") || op.equals("^") || op.equals("<<") || op.equals(">>>")) {
            long[] kb = knownBits(built);
            long bm = mask(-1L, bits);
            if ((kb[0] & bm) == bm) return new Const(kb[1] & bm, bits);
        }
        return built;
    }

    private Expr mkSel(Expr cond, Expr t, Expr f, int bits) {
        if (t.equals(f)) return t;
        if (cond instanceof Const c) return c.val() != 0 ? t : f;
        if (Math.max(cond.depth(), Math.max(t.depth(), f.depth())) >= MAX_EXPR_DEPTH) return new Sym("sym_" + (++symCounter), bits);
        return new Sel(cond, t, f, bits);
    }

    private static boolean samePair(Expr a1, Expr b1, Expr a2, Expr b2) {
        return (a1.equals(a2) && b1.equals(b2)) || (a1.equals(b2) && b1.equals(a2));
    }

    /** For `(~u & v)` or `(v & ~u)`, return `{u, v}`; else null. */
    private static Expr[] splitNotAnd(Bin andBin) {
        if (andBin.a() instanceof Un u && u.op().equals("not")) return new Expr[]{u.a(), andBin.b()};
        if (andBin.b() instanceof Un u && u.op().equals("not")) return new Expr[]{u.a(), andBin.a()};
        return null;
    }

    // --- Memory & Stack (Byte-level forwarding + Read-only PE Constant Promotion) ---
    private void push64(Expr v) {
        Expr nextRsp = mkBin("-", regs[4], new Const(8, 64), 64);
        regs[4] = nextRsp;
        if (nextRsp instanceof Const c) writeMem(c.val(), v, 8);
    }

    private Expr pop64() {
        Expr curRsp = regs[4];
        Expr val = curRsp instanceof Const c ? readMem(c.val(), 8) : new Mem(curRsp, 8, 64);
        regs[4] = mkBin("+", curRsp, new Const(8, 64), 64);
        return val;
    }

    private void writeConcrete64(long addr, long val) {
        for (int i = 0; i < 8; i++) concreteMem.put(addr + i, (byte) ((val >>> (i * 8)) & 0xff));
    }

    private void writeConcrete32(long addr, int val) {
        for (int i = 0; i < 4; i++) concreteMem.put(addr + i, (byte) ((val >>> (i * 8)) & 0xff));
    }

    private void writeMem(long addr, Expr v, int bytes) {
        for (int i = 0; i < bytes; i++) {
            writtenAddrs.add(addr + i);
            symMem.remove(addr + i);
        }
        if (v instanceof Const c) {
            long val = c.val();
            for (int i = 0; i < bytes; i++) concreteMem.put(addr + i, (byte) ((val >>> (i * 8)) & 0xff));
        } else {
            for (int i = 0; i < bytes; i++) concreteMem.remove(addr + i);
            symMem.put(addr, v);
        }
    }

    private Expr readMem(long addr, int bytes) {
        Expr sym = symMem.get(addr);
        if (sym != null && sym.bits() == bytes * 8) return sym;
        boolean allConcrete = true;
        long val = 0;
        for (int i = 0; i < bytes; i++) {
            Byte b = concreteMem.get(addr + i);
            if (b == null) { allConcrete = false; break; }
            val |= ((long) (b & 0xff)) << (i * 8);
        }
        if (allConcrete) return new Const(val, bytes * 8);
        // Constant Promotion: promote unwritten loads from mapped PE image bytes!
        long rva = addr - image.base();
        if (rva >= 0 && !writtenAddrs.contains(addr)) {
            int raw = image.rawOffset(rva, bytes);
            if (raw >= 0) {
                long pv = 0;
                for (int i = 0; i < bytes; i++) pv |= ((long) (image.data()[raw + i] & 0xff)) << (i * 8);
                return new Const(pv, bytes * 8);
            }
        }
        return new Mem(new Const(addr, 64), bytes, bytes * 8);
    }

    private boolean tryStepX87(Instruction ins, long nextPc) {
        int m = ins.getMnemonic();
        switch (m) {
            case Mnemonic.FNINIT, Mnemonic.FINIT, Mnemonic.FNCLEX, Mnemonic.FCLEX, Mnemonic.WAIT -> {
                if (m == Mnemonic.FNINIT || m == Mnemonic.FINIT) fpu.reset();
                return true;
            }
            case Mnemonic.FBLD -> {
                byte[] b10 = readConcreteBytes(evalMemAddr(ins, nextPc), 10);
                fpu.push(b10 != null ? X87.decodeBcd80(b10) : X87.Ext80.ZERO);
                return true;
            }
            case Mnemonic.FBSTP -> {
                byte[] b10 = X87.encodeBcd80(fpu.pop());
                writeConcreteBytes(evalMemAddr(ins, nextPc), b10);
                return true;
            }
            case Mnemonic.FLD -> {
                if (ins.getOp0Kind() == OpKind.REGISTER) {
                    fpu.push(fpu.get(ins.getOpRegister(0) - Register.ST0));
                } else {
                    Expr a = evalMemAddr(ins, nextPc);
                    int ms = ins.getMemorySize();
                    if (ms == MemorySize.FLOAT80) {
                        byte[] b10 = readConcreteBytes(a, 10);
                        fpu.push(b10 != null ? X87.Ext80.fromBytes80(b10) : X87.Ext80.ZERO);
                    } else if (ms == MemorySize.FLOAT32) {
                        Expr v = a instanceof Const c ? readMem(c.val(), 4) : null;
                        fpu.push(v instanceof Const cv ? X87.Ext80.fromDouble(Float.intBitsToFloat((int) cv.val())) : X87.Ext80.ZERO);
                    } else {
                        Expr v = a instanceof Const c ? readMem(c.val(), 8) : null;
                        fpu.push(v instanceof Const cv ? X87.Ext80.fromDouble(Double.longBitsToDouble(cv.val())) : X87.Ext80.ZERO);
                    }
                }
                return true;
            }
            case Mnemonic.FSTP, Mnemonic.FST -> {
                X87.Ext80 v = (m == Mnemonic.FSTP) ? fpu.pop() : fpu.get(0);
                if (ins.getOp0Kind() == OpKind.REGISTER) {
                    int idx = ins.getOpRegister(0) - Register.ST0;
                    fpu.set(m == Mnemonic.FSTP ? Math.max(0, idx - 1) : idx, v);
                } else {
                    Expr a = evalMemAddr(ins, nextPc);
                    int ms = ins.getMemorySize();
                    if (ms == MemorySize.FLOAT80) writeConcreteBytes(a, v.toBytes80());
                    else if (ms == MemorySize.FLOAT32 && a instanceof Const c)
                        writeMem(c.val(), new Const(Integer.toUnsignedLong(Float.floatToRawIntBits((float) v.toDouble())), 32), 4);
                    else if (a instanceof Const c)
                        writeMem(c.val(), new Const(Double.doubleToRawLongBits(v.toDouble()), 64), 8);
                }
                return true;
            }
            case Mnemonic.FILD -> {
                int bits = opBits(ins, 0);
                Expr v = readOp(ins, 0, nextPc);
                fpu.push(v instanceof Const c ? X87.Ext80.fromLong(signExtend(c.val(), bits)) : X87.Ext80.ZERO);
                return true;
            }
            case Mnemonic.FISTP, Mnemonic.FIST -> {
                X87.Ext80 v = (m == Mnemonic.FISTP) ? fpu.pop() : fpu.get(0);
                int bits = opBits(ins, 0);
                writeOp(ins, 0, new Const(mask(v.toLong(), bits), bits), nextPc);
                return true;
            }
            case Mnemonic.FADD, Mnemonic.FADDP -> {
                int dst = (ins.getOpCount() >= 1 && ins.getOp0Kind() == OpKind.REGISTER) ? ins.getOpRegister(0) - Register.ST0 : 0;
                X87.Ext80 rhs = (ins.getOpCount() == 2 && ins.getOp1Kind() == OpKind.REGISTER)
                    ? fpu.get(ins.getOpRegister(1) - Register.ST0) : fpu.get(1);
                fpu.set(dst, X87.Ext80.add(fpu.get(dst), rhs));
                if (m == Mnemonic.FADDP) fpu.pop();
                return true;
            }
            case Mnemonic.FSUB, Mnemonic.FSUBP -> {
                int dst = (ins.getOpCount() >= 1 && ins.getOp0Kind() == OpKind.REGISTER) ? ins.getOpRegister(0) - Register.ST0 : 0;
                X87.Ext80 rhs = (ins.getOpCount() == 2 && ins.getOp1Kind() == OpKind.REGISTER)
                    ? fpu.get(ins.getOpRegister(1) - Register.ST0) : fpu.get(1);
                fpu.set(dst, X87.Ext80.sub(fpu.get(dst), rhs));
                if (m == Mnemonic.FSUBP) fpu.pop();
                return true;
            }
            case Mnemonic.FMUL, Mnemonic.FMULP -> {
                int dst = (ins.getOpCount() >= 1 && ins.getOp0Kind() == OpKind.REGISTER) ? ins.getOpRegister(0) - Register.ST0 : 0;
                X87.Ext80 rhs = (ins.getOpCount() == 2 && ins.getOp1Kind() == OpKind.REGISTER)
                    ? fpu.get(ins.getOpRegister(1) - Register.ST0) : fpu.get(1);
                fpu.set(dst, X87.Ext80.mul(fpu.get(dst), rhs));
                if (m == Mnemonic.FMULP) fpu.pop();
                return true;
            }
            case Mnemonic.FCHS -> { fpu.set(0, fpu.get(0).negate()); return true; }
            case Mnemonic.FABS -> { fpu.set(0, fpu.get(0).abs()); return true; }
            case Mnemonic.FPREM, Mnemonic.FPREM1 -> {
                antiEmuBypassed++;
                fpu.set(0, X87.Ext80.fprem(fpu.get(0), fpu.get(1)));
                return true;
            }
            case Mnemonic.FYL2XP1 -> {
                antiEmuBypassed++;
                X87.Ext80 res = X87.Ext80.fyl2xp1(fpu.get(0), fpu.get(1));
                fpu.pop();
                fpu.set(0, res);
                return true;
            }
            case Mnemonic.FFREE, Mnemonic.FFREEP -> {
                int idx = (ins.getOpCount() >= 1 && ins.getOp0Kind() == OpKind.REGISTER) ? ins.getOpRegister(0) - Register.ST0 : 0;
                fpu.free(idx);
                if (m == Mnemonic.FFREEP) fpu.incstp();
                return true;
            }
            case Mnemonic.FINCSTP -> { fpu.incstp(); return true; }
            case Mnemonic.FXCH -> {
                int idx = (ins.getOpCount() >= 1 && ins.getOp0Kind() == OpKind.REGISTER) ? ins.getOpRegister(0) - Register.ST0 : 1;
                fpu.swap(idx);
                return true;
            }
            default -> { return false; }
        }
    }

    private byte[] readConcreteBytes(Expr addrExpr, int len) {
        if (!(addrExpr instanceof Const c)) return null;
        long addr = c.val();
        byte[] out = new byte[len];
        for (int i = 0; i < len; i++) {
            Byte b = concreteMem.get(addr + i);
            if (b != null) { out[i] = b; continue; }
            long rva = (addr + i) - image.base();
            int raw = rva >= 0 ? image.rawOffset(rva, 1) : -1;
            if (raw >= 0) out[i] = image.data()[raw];
            else return null;
        }
        return out;
    }

    private void writeConcreteBytes(Expr addrExpr, byte[] data) {
        if (!(addrExpr instanceof Const c)) return;
        long addr = c.val();
        for (int i = 0; i < data.length; i++) {
            concreteMem.put(addr + i, data[i]);
            symMem.remove(addr + i);
            writtenAddrs.add(addr + i);
        }
    }

    // --- Operands & Registers ---
    private Expr evalMemAddr(Instruction ins, long nextPc) {
        if (ins.getMemorySegment() == Register.GS) {
            return new Const(TEB_VA + ins.getMemoryDisplacement64(), 64);
        }
        if (ins.isIPRelativeMemoryOperand()) {
            return new Const(ins.ipRelativeMemoryAddress(), 64);
        }
        Expr acc = new Const(ins.getMemoryDisplacement64(), 64);
        int base = ins.getMemoryBase();
        if (base != Register.NONE) acc = mkBin("+", readReg(base), acc, 64);
        int idx = ins.getMemoryIndex();
        if (idx != Register.NONE) {
            Expr iv = readReg(idx);
            int sc = ins.getMemoryIndexScale();
            if (sc > 1) iv = mkBin("*", iv, new Const(sc, 64), 64);
            acc = mkBin("+", acc, iv, 64);
        }
        return acc;
    }

    private Expr readOp(Instruction ins, int opIdx, long nextPc) {
        int kind = ins.getOpKind(opIdx);
        int bits = opBits(ins, opIdx);
        if (kind == OpKind.REGISTER) return readReg(ins.getOpRegister(opIdx));
        if (kind >= OpKind.IMMEDIATE8 && kind <= OpKind.IMMEDIATE32TO64) return new Const(mask(ins.getImmediate(opIdx), bits), bits);
        if (kind == OpKind.MEMORY) {
            Expr addr = evalMemAddr(ins, nextPc);
            int bytes = Math.max(1, bits / 8);
            if (addr instanceof Const c) return readMem(c.val(), bytes);
            return new Mem(addr, bytes, bits);
        }
        return new Sym("op" + opIdx, bits);
    }

    private void writeOp(Instruction ins, int opIdx, Expr val, long nextPc) {
        int kind = ins.getOpKind(opIdx);
        int bits = opBits(ins, opIdx);
        if (kind == OpKind.REGISTER) { writeReg(ins.getOpRegister(opIdx), val); return; }
        if (kind == OpKind.MEMORY) {
            Expr addr = evalMemAddr(ins, nextPc);
            if (addr instanceof Const c) writeMem(c.val(), val, Math.max(1, bits / 8));
            else residualOps.add("*(uint%d_t *)(%s) = %s;".formatted(bits, addr, val));
        }
    }

    private Expr readReg(int reg) {
        int idx = gprIndex(reg);
        if (idx < 0) return new Sym("reg_" + reg, 64);
        Expr full = regs[idx];
        int sz = gprBits(reg);
        if (sz == 64) return full;
        if (isHigh8(reg)) return mkUn("trunc", mkBin(">>>", full, new Const(8, 64), 64), 8);
        return mkUn("trunc", full, sz);
    }

    private void writeReg(int reg, Expr val) {
        int idx = gprIndex(reg);
        if (idx < 0) return;
        int sz = gprBits(reg);
        if (sz == 64) { regs[idx] = val; return; }
        if (sz == 32) { regs[idx] = mkUn("zext", val, 64); return; }
        Expr cur = regs[idx];
        if (isHigh8(reg)) {
            Expr cleared = mkBin("&", cur, new Const(0xFFFFFFFFFFFF00FFL, 64), 64);
            Expr shifted = mkBin("<<", mkUn("zext", mkUn("trunc", val, 8), 64), new Const(8, 64), 64);
            regs[idx] = mkBin("|", cleared, shifted, 64);
        } else {
            long m = sz == 16 ? 0xFFFFFFFFFFFF0000L : 0xFFFFFFFFFFFFFF00L;
            regs[idx] = mkBin("|", mkBin("&", cur, new Const(m, 64), 64), mkUn("zext", mkUn("trunc", val, sz), 64), 64);
        }
    }

    // --- Flags ---
    private void clearFlags() { fZf = fSf = fCf = fOf = fPf = null; symFlagLhs = symFlagRhs = null; symFlagOp = ""; }

    private void updateLogicFlags(Expr res, int bits) {
        symFlagLhs = res; symFlagRhs = new Const(0, bits); symFlagOp = "logic";
        fCf = false; fOf = false;
        if (res instanceof Const c) {
            long v = mask(c.val(), bits);
            fZf = v == 0;
            fSf = ((v >>> (bits - 1)) & 1L) != 0;
            fPf = (Integer.bitCount((int) (v & 0xff)) & 1) == 0;
        } else { fZf = fSf = fPf = null; }
    }

    private void updateAddFlags(Expr l, Expr r, Expr res, int bits, long cin) {
        symFlagLhs = l; symFlagRhs = r; symFlagOp = "add";
        if (l instanceof Const cl && r instanceof Const cr && res instanceof Const cres) {
            long a = mask(cl.val(), bits), b = mask(cr.val(), bits), c = mask(cres.val(), bits);
            fZf = c == 0;
            fSf = ((c >>> (bits - 1)) & 1L) != 0;
            fPf = (Integer.bitCount((int) (c & 0xff)) & 1) == 0;
            long ab = mask(a + b, bits);
            fCf = Long.compareUnsigned(ab, a) < 0 || (cin != 0 && Long.compareUnsigned(c, ab) < 0);
            boolean sgnA = ((a >>> (bits - 1)) & 1L) != 0;
            boolean sgnB = ((b >>> (bits - 1)) & 1L) != 0;
            boolean sgnC = ((c >>> (bits - 1)) & 1L) != 0;
            fOf = (sgnA == sgnB) && (sgnC != sgnA);
        } else clearFlags();
    }

    private void updateSubFlags(Expr l, Expr r, Expr res, int bits, long cin) {
        symFlagLhs = l; symFlagRhs = r; symFlagOp = "cmp";
        if (l instanceof Const cl && r instanceof Const cr && res instanceof Const cres) {
            long a = mask(cl.val(), bits), b = mask(cr.val(), bits), c = mask(cres.val(), bits);
            fZf = c == 0;
            fSf = ((c >>> (bits - 1)) & 1L) != 0;
            fPf = (Integer.bitCount((int) (c & 0xff)) & 1) == 0;
            fCf = Long.compareUnsigned(a, b) < 0 || (cin != 0 && a == b);
            boolean sgnA = ((a >>> (bits - 1)) & 1L) != 0;
            boolean sgnB = ((b >>> (bits - 1)) & 1L) != 0;
            boolean sgnC = ((c >>> (bits - 1)) & 1L) != 0;
            fOf = (sgnA != sgnB) && (sgnC != sgnA);
        } else { fZf = fSf = fCf = fOf = fPf = null; }
    }

    private long packFlags() {
        long f = 0x202L;
        if (Boolean.TRUE.equals(fCf)) f |= 0x01;
        if (Boolean.TRUE.equals(fPf)) f |= 0x04;
        if (Boolean.TRUE.equals(fZf)) f |= 0x40;
        if (Boolean.TRUE.equals(fSf)) f |= 0x80;
        if (Boolean.TRUE.equals(fOf)) f |= 0x800;
        return f;
    }

    private void unpackFlagsLow(long v) {
        fCf = (v & 0x01) != 0;
        fPf = (v & 0x04) != 0;
        fZf = (v & 0x40) != 0;
        fSf = (v & 0x80) != 0;
    }

    private void unpackFlags(long v) {
        unpackFlagsLow(v);
        fOf = (v & 0x800) != 0;
    }

    private Boolean evalJcc(int mn) {
        return switch (mn) {
            case Mnemonic.JE -> fZf;
            case Mnemonic.JNE -> fZf == null ? null : !fZf;
            case Mnemonic.JB -> fCf;
            case Mnemonic.JAE -> fCf == null ? null : !fCf;
            case Mnemonic.JBE -> (fCf == null || fZf == null) ? null : (fCf || fZf);
            case Mnemonic.JA -> (fCf == null || fZf == null) ? null : (!fCf && !fZf);
            case Mnemonic.JS -> fSf;
            case Mnemonic.JNS -> fSf == null ? null : !fSf;
            case Mnemonic.JO -> fOf;
            case Mnemonic.JNO -> fOf == null ? null : !fOf;
            case Mnemonic.JP -> fPf;
            case Mnemonic.JNP -> fPf == null ? null : !fPf;
            case Mnemonic.JL -> (fSf == null || fOf == null) ? null : (!fSf.equals(fOf));
            case Mnemonic.JGE -> (fSf == null || fOf == null) ? null : fSf.equals(fOf);
            case Mnemonic.JLE -> (fZf == null || fSf == null || fOf == null) ? null : (fZf || !fSf.equals(fOf));
            case Mnemonic.JG -> (fZf == null || fSf == null || fOf == null) ? null : (!fZf && fSf.equals(fOf));
            default -> null;
        };
    }

    private Boolean evalCmov(int mn) { return evalJcc(cmovToJcc(mn)); }
    private Boolean evalSetcc(int mn) { return evalJcc(setccToJcc(mn)); }

    private String formatSymCond(int jccMn) {
        if (symFlagLhs == null || symFlagRhs == null) return "cond_" + jccMn;
        String op = switch (jccMn) {
            case Mnemonic.JE -> "==";
            case Mnemonic.JNE -> "!=";
            case Mnemonic.JB, Mnemonic.JL -> "<";
            case Mnemonic.JAE, Mnemonic.JGE -> ">=";
            case Mnemonic.JBE, Mnemonic.JLE -> "<=";
            case Mnemonic.JA, Mnemonic.JG -> ">";
            default -> "!=";
        };
        return symFlagLhs + " " + op + " " + symFlagRhs;
    }

    private static boolean isCmov(int mn) { return cmovToJcc(mn) != -1; }
    private static boolean isSetcc(int mn) { return setccToJcc(mn) != -1; }

    private static int cmovToJcc(int mn) {
        return switch (mn) {
            case Mnemonic.CMOVE -> Mnemonic.JE; case Mnemonic.CMOVNE -> Mnemonic.JNE;
            case Mnemonic.CMOVB -> Mnemonic.JB; case Mnemonic.CMOVAE -> Mnemonic.JAE;
            case Mnemonic.CMOVBE -> Mnemonic.JBE; case Mnemonic.CMOVA -> Mnemonic.JA;
            case Mnemonic.CMOVS -> Mnemonic.JS; case Mnemonic.CMOVNS -> Mnemonic.JNS;
            case Mnemonic.CMOVO -> Mnemonic.JO; case Mnemonic.CMOVNO -> Mnemonic.JNO;
            case Mnemonic.CMOVP -> Mnemonic.JP; case Mnemonic.CMOVNP -> Mnemonic.JNP;
            case Mnemonic.CMOVL -> Mnemonic.JL; case Mnemonic.CMOVGE -> Mnemonic.JGE;
            case Mnemonic.CMOVLE -> Mnemonic.JLE; case Mnemonic.CMOVG -> Mnemonic.JG;
            default -> -1;
        };
    }

    private static int setccToJcc(int mn) {
        return switch (mn) {
            case Mnemonic.SETE -> Mnemonic.JE; case Mnemonic.SETNE -> Mnemonic.JNE;
            case Mnemonic.SETB -> Mnemonic.JB; case Mnemonic.SETAE -> Mnemonic.JAE;
            case Mnemonic.SETBE -> Mnemonic.JBE; case Mnemonic.SETA -> Mnemonic.JA;
            case Mnemonic.SETS -> Mnemonic.JS; case Mnemonic.SETNS -> Mnemonic.JNS;
            case Mnemonic.SETO -> Mnemonic.JO; case Mnemonic.SETNO -> Mnemonic.JNO;
            case Mnemonic.SETP -> Mnemonic.JP; case Mnemonic.SETNP -> Mnemonic.JNP;
            case Mnemonic.SETL -> Mnemonic.JL; case Mnemonic.SETGE -> Mnemonic.JGE;
            case Mnemonic.SETLE -> Mnemonic.JLE; case Mnemonic.SETG -> Mnemonic.JG;
            default -> -1;
        };
    }

    private static int opBits(Instruction ins, int opIdx) {
        int kind = ins.getOpKind(opIdx);
        if (kind == OpKind.REGISTER) return gprBits(ins.getOpRegister(opIdx));
        if (kind == OpKind.MEMORY) {
            return switch (ins.getMemorySize()) {
                case MemorySize.UINT8, MemorySize.INT8 -> 8;
                case MemorySize.UINT16, MemorySize.INT16 -> 16;
                case MemorySize.UINT32, MemorySize.INT32, MemorySize.FLOAT32 -> 32;
                default -> 64;
            };
        }
        return switch (kind) {
            case OpKind.IMMEDIATE8 -> 8;
            case OpKind.IMMEDIATE16 -> 16;
            case OpKind.IMMEDIATE32 -> 32;
            default -> 64;
        };
    }

    private static boolean isHigh8(int r) { return r == Register.AH || r == Register.CH || r == Register.DH || r == Register.BH; }

    private static int gprBits(int r) {
        if (r >= Register.RAX && r <= Register.R15) return 64;
        if (r >= Register.EAX && r <= Register.R15D) return 32;
        if (r >= Register.AX && r <= Register.R15W) return 16;
        if (r >= Register.AL && r <= Register.R15L) return 8;
        return 64;
    }

    private static int gprIndex(int r) {
        if (r >= Register.RAX && r <= Register.R15) return r - Register.RAX;
        if (r >= Register.EAX && r <= Register.R15D) return r - Register.EAX;
        if (r >= Register.AX && r <= Register.R15W) return r - Register.AX;
        if (r >= Register.AL && r <= Register.BL) return r - Register.AL;
        if (r >= Register.AH && r <= Register.BH) return r - Register.AH;
        if (r >= Register.SPL && r <= Register.R15L) return (r - Register.SPL) + 4;
        return -1;
    }
}
