package omb;

import com.github.icedland.iced.x86.FlowControl;
import com.github.icedland.iced.x86.Instruction;
import com.github.icedland.iced.x86.MemorySize;
import com.github.icedland.iced.x86.Mnemonic;
import com.github.icedland.iced.x86.OpKind;
import com.github.icedland.iced.x86.Register;
import java.math.BigInteger;
import java.util.*;

/**
 * Multi-block CFG + SSA intermediate representation, optimization pipeline, and LLVM IR backend
 * for real x86/AMD64 functions lifted directly from structured iced-x86 instructions.
 */
final class FunctionSsa {
    enum Kind {
        PARAM, CONST, FCONST,
        ADD, SUB, MUL, MULHI_U, MULHI_S, UDIV, SDIV, UREM, SREM,
        FADD, FSUB, FMUL, FDIV, FSQRT, FABS, FMIN, FMAX, FNEG,
        AND, OR, XOR, NOT, NEG, BSWAP, BSR, BSF, POPCNT, TZCNT, LZCNT, SHL, LSHR, ASHR, ROL, ROR,
        ZEXT, SEXT, TRUNC, I2F, F2I, F2F,
        EQ, NE, ULT, ULE, UGT, UGE, SLT, SLE, SGT, SGE,
        FEQ, FNE, FLT, FLE, FGT, FGE,
        SELECT, LOAD, GS_LOAD, CARRY, STORE, UNDEF_CLOBBER, STACK_ADDR, GLOBAL_ADDR, CALL, CALL_RET2, PHI, ASM,
        BR, COND_BR, SWITCH, RET, TAIL_CALL, TRAP
    }

    static final class Inst {
        final int id;
        final int block;
        final long rva;
        final Kind kind;
        final int bits;
        long imm;
        String text;
        int[] args;
        int[] phiBlocks;
        int[] switchTargets;
        int targetTrue = -1, targetFalse = -1;
        int callTargetId = -1;
        long vtableSlotOff = -1;
        String vtableThisReg;
        String displayText;
        boolean isFloat;
        boolean dead;

        Inst(int id, int block, long rva, Kind kind, int bits, long imm, String text, int... args) {
            this.id = id;
            this.block = block;
            this.rva = rva;
            this.kind = kind;
            this.bits = bits;
            this.imm = imm;
            this.text = text;
            this.args = args;
            this.isFloat = isFloatKind(kind);
        }

        private static boolean isFloatKind(Kind k) {
            return switch (k) {
                case FCONST, FADD, FSUB, FMUL, FDIV, FSQRT, FABS, FMIN, FMAX, FNEG, I2F, F2F -> true;
                default -> false;
            };
        }

        boolean hasSideEffect() {
            return switch (kind) {
                case STORE, UNDEF_CLOBBER, CALL, ASM, BR, COND_BR, SWITCH, RET, TAIL_CALL, TRAP -> true;
                default -> false;
            };
        }

        boolean isPure() { return !hasSideEffect() && kind != Kind.PHI && kind != Kind.PARAM && kind != Kind.CALL_RET2; }
        boolean producesValue() {
            return switch (kind) {
                case STORE, UNDEF_CLOBBER, BR, COND_BR, SWITCH, RET, TAIL_CALL, TRAP -> false;
                default -> true;
            };
        }
    }

    static final class BlockIR {
        final int id;
        final long startRva;
        final List<Inst> phis = new ArrayList<>();
        final List<Inst> insts = new ArrayList<>();
        BlockIR(int id, long startRva) { this.id = id; this.startRva = startRva; }
    }

    final String functionName;
    final long entryRva;
    final int ptrBits;
    final boolean sysV64;
    final List<BlockIR> blocks = new ArrayList<>();
    final List<Inst> all = new ArrayList<>();
    final List<String> passLog = new ArrayList<>();
    final Set<Long> stackSlots = new TreeSet<>();
    final List<String> liveInRegs = new ArrayList<>();
    final List<String> detectedNotes = new ArrayList<>();
    final long stackHighWaterMark;
    final AbiAnalyzer.AbiInfo selfAbi;
    AbiAnalyzer.RetKind returnKind;
    boolean returnsVoid;
    final String beforeDump;
    final String afterDump;
    final String llvmIr;
    final int beforeCount, afterCount;

    private int fpuCmpLhs = -1, fpuCmpRhs = -1;

    private final Image image;
    private final Symbols symbols;
    private final Map<String, String> localNames;
    private final Flow flow;
    private final Long[] entrySp;
    private final Long[] entryFp;
    private final Set<String> savedPrologueRegs = new HashSet<>();
    private final Set<Long> savedXmmRvas = new HashSet<>();
    private final Set<Integer> outgoingArgStoreIds = new HashSet<>();
    private final Set<Long> writtenStackBytes = new HashSet<>();
    private long[] knownZero = new long[0];
    private long[] knownOne = new long[0];

    private record FlagState(Kind sourceOp, int lhs, int rhs, int bits, int resultId) {
        FlagState(Kind sourceOp, int lhs, int rhs, int bits) {
            this(sourceOp, lhs, rhs, bits, -1);
        }
    }

    private FunctionSsa(Image image, Flow flow, Symbols symbols, Map<String, String> localNames, boolean buildDumps) {
        this.image = image;
        this.flow = flow;
        this.symbols = symbols;
        this.localNames = localNames == null ? Map.of() : localNames;
        this.ptrBits = image.bits();
        this.sysV64 = isSysV64(image);
        this.entryRva = flow.blocks().isEmpty() ? 0 : flow.blocks().getFirst().start();
        this.functionName = Effects.safe(symbols.name(entryRva));
        this.selfAbi = AbiAnalyzer.analyze(image, entryRva);
        this.returnKind = selfAbi.known() ? selfAbi.retKind() : AbiAnalyzer.RetKind.INT64;
        this.returnsVoid = selfAbi.known() && selfAbi.isVoid();
        detectPrologueSavedRegs();
        int n = flow.blocks().size();
        this.entrySp = new Long[n];
        this.entryFp = new Long[n];
        computeStackAndFrame(flow, entrySp, entryFp);
        detectPrologueSavedXmm();

        for (int i = 0; i < flow.blocks().size(); i++) {
            blocks.add(new BlockIR(i, flow.blocks().get(i).start()));
        }

        liftAllBlocks();
        this.stackHighWaterMark = computeHighWaterMark();
        this.beforeCount = countLive();
        this.beforeDump = buildDumps ? formatSsa() : "";

        promoteNonEscapedStackSlots();
        optimize();
        detectStackByteBuffers();

        this.afterCount = countLive();
        this.afterDump = buildDumps ? formatSsa() : "";
        this.llvmIr = buildDumps ? emitLlvm() : "";
    }

    static boolean isSysV64(Image image) {
        return image != null && image.bits() == 64 && image.isa() == Image.Isa.X86
            && (image.format() == Image.Format.ELF || image.format() == Image.Format.MACHO);
    }

    private void detectPrologueSavedRegs() {
        if (flow.blocks().isEmpty()) return;
        Set<String> pushed = new HashSet<>();
        for (var l : flow.blocks().getFirst().lines()) {
            Instruction ins = l.insn();
            if (ins == null) break;
            int m = ins.getMnemonic();
            if (m == Mnemonic.ENDBR64 || m == Mnemonic.ENDBR32 || m == Mnemonic.NOP) continue;
            if (m == Mnemonic.PUSH && ins.getOp0Kind() == OpKind.REGISTER) {
                String c = canonicalReg(ins.getOp0Register());
                if (isCalleeSaved(c, sysV64)) pushed.add(c);
            } else if (m == Mnemonic.SUB && ins.getOp0Kind() == OpKind.REGISTER
                    && isSpReg(ins.getOp0Register())) {
                break;
            } else if (m != Mnemonic.MOV && m != Mnemonic.LEA) {
                break;
            }
        }
        if (!pushed.isEmpty()) {
            for (var b : flow.blocks()) {
                for (var l : b.lines()) {
                    Instruction ins = l.insn();
                    if (ins == null) continue;
                    if (ins.getMnemonic() == Mnemonic.POP && ins.getOp0Kind() == OpKind.REGISTER) {
                        String c = canonicalReg(ins.getOp0Register());
                        if (pushed.contains(c)) savedPrologueRegs.add(c);
                    } else if (ins.getMnemonic() == Mnemonic.LEAVE && pushed.contains("rbp")) {
                        savedPrologueRegs.add("rbp");
                    }
                }
            }
        }
    }

    private static boolean isXmmFullMove(int m) {
        return m == Mnemonic.MOVDQU || m == Mnemonic.MOVDQA || m == Mnemonic.MOVAPS
            || m == Mnemonic.MOVUPS || m == Mnemonic.MOVAPD || m == Mnemonic.MOVUPD
            || m == Mnemonic.VMOVDQU || m == Mnemonic.VMOVDQA || m == Mnemonic.VMOVAPS
            || m == Mnemonic.VMOVUPS || m == Mnemonic.VMOVAPD || m == Mnemonic.VMOVUPD;
    }

    /**
     * Detect pure prologue-save / epilogue-restore stack slots for BOTH 128-bit XMM registers AND
     * MSVC-style callee-saved GPR spills (`mov rax, rsp; mov [rax+8], rbx; ...; mov rbx, [rsp+0xb0]`).
     */
    private void detectPrologueSavedXmm() {
        if (flow.blocks().isEmpty()) return;
        Map<Long, String> savedSlotReg = new HashMap<>();
        Map<Long, Long> savedSlotRva = new HashMap<>();
        Set<String> touchedReg = new HashSet<>();
        Map<String, Long> spAliases = new HashMap<>();
        Long sp = entrySp[0], fp = entryFp[0];
        for (var l : flow.blocks().getFirst().lines()) {
            Instruction ins = l.insn();
            if (ins == null) break;
            if (l.call()) break;
            int m = ins.getMnemonic();
            if (m == Mnemonic.MOV && ins.getOpCount() == 2 && ins.getOp0Kind() == OpKind.REGISTER && ins.getOp1Kind() == OpKind.REGISTER) {
                String dst = canonicalReg(ins.getOp0Register()), src = canonicalReg(ins.getOp1Register());
                if (isSpReg(ins.getOp1Register()) && sp != null) spAliases.put(dst, sp);
                else if (spAliases.containsKey(src)) spAliases.put(dst, spAliases.get(src));
                else spAliases.remove(dst);
            } else if (m == Mnemonic.LEA && ins.getOpCount() == 2 && ins.getOp0Kind() == OpKind.REGISTER
                    && ins.getOp1Kind() == OpKind.MEMORY && ins.getMemoryIndex() == Register.NONE) {
                String dst = canonicalReg(ins.getOp0Register());
                Long baseOff = resolveStackAlias(ins.getMemoryBase(), sp, fp, spAliases);
                if (baseOff != null) spAliases.put(dst, baseOff + ins.getMemoryDisplacement64());
                else spAliases.remove(dst);
            }
            boolean xmmSave = isXmmFullMove(m) && ins.getOpCount() == 2
                && ins.getOp0Kind() == OpKind.MEMORY && ins.getOp1Kind() == OpKind.REGISTER
                && ins.getOpRegister(1) >= Register.XMM0 && ins.getOpRegister(1) <= Register.XMM15;
            boolean gprSave = m == Mnemonic.MOV && ptrBits == 64 && ins.getOpCount() == 2
                && ins.getOp0Kind() == OpKind.MEMORY && ins.getOp1Kind() == OpKind.REGISTER
                && regBits(ins.getOpRegister(1)) == 64 && isCalleeSaved(canonicalReg(ins.getOpRegister(1)), sysV64);
            if (xmmSave || gprSave) {
                String canon = canonicalReg(ins.getOpRegister(1));
                Long slot = stackSlotOfWithAlias(ins, sp, fp, spAliases);
                if (slot != null && !touchedReg.contains(canon) && !savedSlotReg.containsKey(slot)) {
                    savedSlotReg.put(slot, canon);
                    savedSlotRva.put(slot, l.rva());
                    touchedReg.add(canon);
                }
            } else {
                for (int op = 0; op < ins.getOpCount(); op++) {
                    if (ins.getOpKind(op) == OpKind.REGISTER) {
                        int r = ins.getOpRegister(op);
                        String c = canonicalReg(r);
                        if ((r >= Register.XMM0 && r <= Register.XMM15) || isCalleeSaved(c, sysV64)) touchedReg.add(c);
                    }
                }
            }
            fp = Effects.advanceFp(sp, fp, l);
            sp = Effects.advance(sp, l);
            if (fp != null) spAliases.put("rbp", fp);
        }
        if (savedSlotReg.isEmpty()) return;
        Long rbpFixed = spAliases.get("rbp");

        Map<Long, List<Long>> restoreRvas = new HashMap<>();
        Set<Long> disqualified = new HashSet<>();
        for (int bi = 0; bi < flow.blocks().size(); bi++) {
            Long bsp = entrySp[bi], bfp = entryFp[bi] != null ? entryFp[bi] : rbpFixed;
            Map<String, Long> bAliases = new HashMap<>();
            if (bfp != null) bAliases.put("rbp", bfp);
            for (var l : flow.blocks().get(bi).lines()) {
                Instruction ins = l.insn();
                if (ins == null) continue;
                int m = ins.getMnemonic();
                if (m == Mnemonic.MOV && ins.getOpCount() == 2 && ins.getOp0Kind() == OpKind.REGISTER
                        && ins.getOp1Kind() == OpKind.REGISTER && isSpReg(ins.getOp1Register()) && bsp != null) {
                    bAliases.put(canonicalReg(ins.getOp0Register()), bsp);
                }
                boolean hasMem = false;
                for (int op = 0; op < ins.getOpCount(); op++) if (ins.getOpKind(op) == OpKind.MEMORY) { hasMem = true; break; }
                if (hasMem) {
                    Long slot = stackSlotOfWithAlias(ins, bsp, bfp, bAliases);
                    if (slot != null && savedSlotReg.containsKey(slot)) {
                        long saveRva = savedSlotRva.get(slot);
                        if (l.rva() != saveRva) {
                            String expectReg = savedSlotReg.get(slot);
                            boolean isRestore = (expectReg.startsWith("xmm") ? isXmmFullMove(m) : m == Mnemonic.MOV)
                                && ins.getOpCount() == 2 && ins.getOp0Kind() == OpKind.REGISTER
                                && ins.getOp1Kind() == OpKind.MEMORY
                                && canonicalReg(ins.getOpRegister(0)).equals(expectReg);
                            if (isRestore) {
                                restoreRvas.computeIfAbsent(slot, k -> new ArrayList<>()).add(l.rva());
                            } else {
                                disqualified.add(slot);
                            }
                        }
                    }
                }
                bfp = Effects.advanceFp(bsp, bfp, l);
                bsp = Effects.advance(bsp, l);
                if (bfp != null) bAliases.put("rbp", bfp);
            }
        }
        for (var e : savedSlotReg.entrySet()) {
            long slot = e.getKey();
            var restores = restoreRvas.get(slot);
            if (!disqualified.contains(slot) && restores != null && !restores.isEmpty()) {
                savedXmmRvas.add(savedSlotRva.get(slot));
                savedXmmRvas.addAll(restores);
            }
        }
    }

    private static Long resolveStackAlias(int baseReg, Long sp, Long fp, Map<String, Long> aliases) {
        if (baseReg == Register.RSP || baseReg == Register.ESP) return sp;
        if (baseReg == Register.RBP || baseReg == Register.EBP) return fp != null ? fp : aliases.get("rbp");
        return aliases.get(canonicalReg(baseReg));
    }

    private static Long stackSlotOfWithAlias(Instruction ins, Long sp, Long fp, Map<String, Long> aliases) {
        if (ins.getMemoryIndex() != Register.NONE) return null;
        Long base = resolveStackAlias(ins.getMemoryBase(), sp, fp, aliases);
        return base != null ? base + ins.getMemoryDisplacement64() : null;
    }

    private static Long stackSlotOf(Instruction ins, Long sp, Long fp) {
        if (ins.getMemoryIndex() != Register.NONE) return null;
        int base = ins.getMemoryBase();
        if ((base == Register.RSP || base == Register.ESP) && sp != null) return sp + ins.getMemoryDisplacement64();
        if ((base == Register.RBP || base == Register.EBP) && fp != null) return fp + ins.getMemoryDisplacement64();
        return null;
    }

    private static boolean isSpReg(int r) { return r == Register.RSP || r == Register.ESP; }
    private static boolean isBpReg(int r) { return r == Register.RBP || r == Register.EBP; }

    static boolean isCalleeSaved(String canon) {
        return isCalleeSaved(canon, false);
    }

    static boolean isCalleeSaved(String canon, boolean sysV64) {
        if (sysV64) {
            return switch (canon) {
                case "rbp", "rbx", "r12", "r13", "r14", "r15" -> true;
                default -> false;
            };
        }
        return switch (canon) {
            case "rbp", "rbx", "rsi", "rdi", "r12", "r13", "r14", "r15" -> true;
            default -> false;
        };
    }

    private long computeHighWaterMark() {
        long minSp = 0;
        for (var sp : entrySp) if (sp != null && sp < minSp) minSp = sp;
        for (long slot : stackSlots) if (slot < minSp) minSp = slot;
        return Math.abs(minSp);
    }

    static FunctionSsa build(Image image, Flow flow, Symbols symbols, Map<String, String> localNames) {
        return new FunctionSsa(image, flow, symbols, localNames, true);
    }

    static FunctionSsa buildForDecompile(Image image, Flow flow, Symbols symbols, Map<String, String> localNames) {
        return new FunctionSsa(image, flow, symbols, localNames, false);
    }

    private Inst emit(int blk, long rva, Kind kind, int bits, long imm, String text, int... args) {
        var inst = new Inst(all.size(), blk, rva, kind, bits, imm, text, args);
        all.add(inst);
        if (kind == Kind.PHI) blocks.get(blk).phis.add(inst);
        else blocks.get(blk).insts.add(inst);
        return inst;
    }

    private Inst emitConst(int blk, long rva, int bits, long val) {
        long masked = maskBits(val, bits);
        return emit(blk, rva, Kind.CONST, bits, masked, null);
    }

    private static long maskBits(long v, int bits) {
        return switch (bits) {
            case 1 -> v & 1L;
            case 8 -> v & 0xffL;
            case 16 -> v & 0xffffL;
            case 32 -> v & 0xffffffffL;
            default -> v;
        };
    }

    private static void computeStackAndFrame(Flow flow, Long[] depths, Long[] frames) {
        int n = flow.blocks().size();
        if (n == 0) return;
        boolean[] seen = new boolean[n];
        ArrayDeque<Integer> work = new ArrayDeque<>();
        seen[0] = true;
        depths[0] = 0L;
        frames[0] = null;
        work.add(0);
        while (!work.isEmpty()) {
            int i = work.removeFirst();
            var b = flow.blocks().get(i);
            Long sp = depths[i], fp = frames[i];
            for (var l : b.lines()) {
                fp = Effects.advanceFp(sp, fp, l);
                sp = Effects.advance(sp, l);
            }
            for (int j : flow.successors(i)) {
                if (j < 0 || j >= n) continue;
                boolean changed = false;
                if (!seen[j]) { depths[j] = sp; frames[j] = fp; seen[j] = true; changed = true; }
                else {
                    if (depths[j] != null && !depths[j].equals(sp)) { depths[j] = null; changed = true; }
                    if (frames[j] != null && !frames[j].equals(fp)) { frames[j] = null; changed = true; }
                }
                if (changed) work.add(j);
            }
        }
    }

    private void liftAllBlocks() {
        int n = flow.blocks().size();
        if (n == 0) return;

        // Per-block outgoing register state maps canonical reg name -> SSA value id.
        List<Map<String, Integer>> outState = new ArrayList<>(n);
        for (int i = 0; i < n; i++) outState.add(new LinkedHashMap<>());

        // Entry parameter SSA values (created on demand when a register is read before written in block 0).
        Map<String, Integer> entryParams = new LinkedHashMap<>();
        var preds = flow.predecessors();
        var idom = flow.dominators();
        var loops = flow.naturalLoops(idom);

        // Pre-scan modified registers inside each natural loop for sound proactive loop-header PHI placement!
        Map<Integer, Set<String>> loopModRegs = new HashMap<>();
        for (var e : loops.entrySet()) {
            Set<String> mods = new LinkedHashSet<>();
            BitSet body = e.getValue();
            for (int b = body.nextSetBit(0); b >= 0; b = body.nextSetBit(b + 1)) {
                for (var l : flow.blocks().get(b).lines()) {
                    Instruction ins = l.insn();
                    if (ins == null) continue;
                    if (ins.getOpCount() > 0 && ins.getOpKind(0) == OpKind.REGISTER) {
                        int m = ins.getMnemonic();
                        if (m != Mnemonic.CMP && m != Mnemonic.TEST && m != Mnemonic.PUSH
                                && m != Mnemonic.UCOMISD && m != Mnemonic.UCOMISS) {
                            String c = canonicalReg(ins.getOpRegister(0));
                            if (!c.equals("rsp") && !c.equals("rbp")) mods.add(c);
                        }
                    }
                    if (l.call()) { mods.add("rax"); mods.add("rdx"); }
                }
            }
            loopModRegs.put(e.getKey(), mods);
        }

        // Keep track of placeholder PHIs to backfill if a back-edge populates outState later.
        List<Map<String, Inst>> blockPhis = new ArrayList<>(n);
        for (int i = 0; i < n; i++) blockPhis.add(new LinkedHashMap<>());
        FlagState[] outFlags = new FlagState[n];

        // Lift blocks in true Reverse Post-Order (RPO) so dominators & pre-headers always precede latches/merges!
        List<Integer> rpo = flow.rpoOrder();
        int[] rpoPos = new int[n];
        for (int idx = 0; idx < rpo.size(); idx++) rpoPos[rpo.get(idx)] = idx;

        for (int bi : rpo) {
            var blk = flow.blocks().get(bi);
            Map<String, Integer> env = new LinkedHashMap<>();
            // Merge incoming predecessor register values + proactive loop-header PHIs.
            var ps = preds.get(bi);
            Set<String> loopMods = loopModRegs.getOrDefault(bi, Set.of());
            if ((bi > 0 && !ps.isEmpty()) || !loopMods.isEmpty()) {
                Set<String> allRegs = new LinkedHashSet<>();
                for (int p : ps) allRegs.addAll(outState.get(p).keySet());
                allRegs.addAll(loopMods);
                for (String reg : allRegs) {
                    if (ps.size() == 1 && !loopMods.contains(reg)) {
                        Integer v = outState.get(ps.getFirst()).get(reg);
                        if (v != null) env.put(reg, v);
                    } else if (ps.size() >= 1) {
                        List<Integer> vals = new ArrayList<>();
                        List<Integer> blks = new ArrayList<>();
                        for (int p : ps) {
                            Integer v = outState.get(p).get(reg);
                            if (v != null) { vals.add(v); blks.add(p); }
                        }
                        if (!vals.isEmpty() || loopMods.contains(reg)) {
                            Set<Integer> uniq = new HashSet<>(vals);
                            if (!loopMods.contains(reg) && uniq.size() == 1 && vals.size() == ps.size()) {
                                env.put(reg, vals.getFirst());
                            } else {
                                boolean isXmm = reg.startsWith("xmm") || reg.startsWith("st");
                                int phiBits = isXmm ? 64 : ptrBits;
                                Inst phi = emit(bi, blk.start(), Kind.PHI, phiBits, 0, reg,
                                    vals.stream().mapToInt(Integer::intValue).toArray());
                                phi.isFloat = isXmm;
                                phi.phiBlocks = blks.stream().mapToInt(Integer::intValue).toArray();
                                blockPhis.get(bi).put(reg, phi);
                                env.put(reg, phi.id);
                            }
                        }
                    }
                }
            }

            Long sp = entrySp[bi];
            Long fp = entryFp[bi];
            FlagState flags = (ps.size() == 1 && rpoPos[ps.getFirst()] < rpoPos[bi]) ? outFlags[ps.getFirst()] : null;
            int[] lastSwitchIdx = {-1};
            Map<Long, Integer> stackCache = new HashMap<>();
            Set<String> writtenSinceCall = new HashSet<>();
            Map<String, Long> regSpAlias = new HashMap<>();
            Map<Long, Integer> outgoingStackArgs = new TreeMap<>();
            Map<Long, Integer> outgoingStoreIds = new HashMap<>();

            var lines = blk.lines();
            for (int li = 0; li < lines.size(); li++) {
                var line = lines.get(li);
                Instruction ins = line.insn();
                boolean isLast = (li == lines.size() - 1);

                // Update frame pointer tracking (lea rbp/ebp, [rsp/esp+imm] or mov rbp/ebp, rsp/esp).
                if (ins != null) {
                    if (ins.getMnemonic() == Mnemonic.LEA && isBpReg(ins.getOp0Register())
                            && ins.getOp1Kind() == OpKind.MEMORY && isSpReg(ins.getMemoryBase()) && sp != null) {
                        fp = sp + ins.getMemoryDisplacement64();
                    } else if (ins.getMnemonic() == Mnemonic.MOV && isBpReg(ins.getOp0Register())
                            && ins.getOp1Kind() == OpKind.REGISTER && isSpReg(ins.getOp1Register())) {
                        fp = sp;
                    } else if ((ins.getMnemonic() == Mnemonic.POP && isBpReg(ins.getOp0Register()))
                            || ins.getMnemonic() == Mnemonic.LEAVE) {
                        fp = null;
                    }
                    // Track temporary RSP/ESP aliases (e.g. `mov rax, rsp; mov [rax+0x20], r8`)
                    if (ins.getMnemonic() == Mnemonic.MOV && ins.getOp0Kind() == OpKind.REGISTER
                            && ins.getOp1Kind() == OpKind.REGISTER && isSpReg(ins.getOp1Register()) && sp != null) {
                        regSpAlias.put(canonicalReg(ins.getOp0Register()), sp);
                    } else if (ins.getMnemonic() == Mnemonic.LEA && ins.getOp0Kind() == OpKind.REGISTER
                            && ins.getOp1Kind() == OpKind.MEMORY && isSpReg(ins.getMemoryBase())
                            && ins.getMemoryIndex() == Register.NONE && sp != null) {
                        regSpAlias.put(canonicalReg(ins.getOp0Register()), sp + ins.getMemoryDisplacement64());
                    } else if (ins.getOpCount() > 0 && ins.getOpKind(0) == OpKind.REGISTER
                            && ins.getMnemonic() != Mnemonic.CMP && ins.getMnemonic() != Mnemonic.TEST
                            && ins.getMnemonic() != Mnemonic.PUSH) {
                        regSpAlias.remove(canonicalReg(ins.getOp0Register()));
                    }
                }

                if (ins == null) {
                    emit(bi, line.rva(), Kind.ASM, 0, 0, line.asm());
                    sp = Effects.advance(sp, line);
                    continue;
                }

                // Capture switch table index value right before `mov/movsxd dst, [base + idx*4]` overwrites dst
                if (blk.isSwitch() && (ins.getMnemonic() == Mnemonic.MOV || ins.getMnemonic() == Mnemonic.MOVSXD)
                        && ins.getOpCount() == 2 && ins.getOp1Kind() == OpKind.MEMORY
                        && ins.getMemoryIndex() != Register.NONE) {
                    Integer iv = env.get(canonicalReg(ins.getMemoryIndex()));
                    if (iv != null) lastSwitchIdx[0] = iv;
                }

                flags = liftInstruction(bi, blk, line, ins, env, entryParams, stackCache,
                    writtenSinceCall, regSpAlias, outgoingStackArgs, outgoingStoreIds, lastSwitchIdx, sp, fp, flags, isLast);
                sp = Effects.advance(sp, line);
            }

            // Ensure explicit terminator for fallthrough blocks.
            var lastIr = blocks.get(bi).insts.isEmpty() ? null : blocks.get(bi).insts.getLast();
            if (lastIr == null || !isTerminator(lastIr.kind)) {
                if (blk.next() >= 0) {
                    Inst br = emit(bi, blk.tail().rva(), Kind.BR, 0, 0, null);
                    br.targetTrue = blk.next();
                }
            }
            outFlags[bi] = flags;
            outState.set(bi, env);
        }

        // Backfill PHIs for back-edges (loops) and multi-predecessor merges.
        for (int bi = 0; bi < n; bi++) {
            var ps = preds.get(bi);
            if (ps.isEmpty()) continue;
            for (var e : blockPhis.get(bi).entrySet()) {
                String reg = e.getKey();
                Inst phi = e.getValue();
                List<Integer> vals = new ArrayList<>();
                List<Integer> blks = new ArrayList<>();
                boolean anyFloat = phi.isFloat;
                for (int p : ps) {
                    Integer v = outState.get(p).get(reg);
                    if (v == null && rpoPos[p] < rpoPos[bi] && !"rsp".equals(reg)) {
                        // Incoming from pre-header where entry register wasn't written yet (ABI arg OR custom register like r13!)
                        v = entryParams.computeIfAbsent(reg, k -> {
                            if (!"rbp".equals(k)) liveInRegs.add(k);
                            boolean isXmm = k.startsWith("xmm");
                            int b = isXmm ? xmmParamBits(k) : ptrBits;
                            Inst param = emit(0, entryRva, Kind.PARAM, b, 0, k);
                            param.isFloat = isXmm && isXmmFloatParam(k);
                            return param.id;
                        });
                    }
                    if (v != null) {
                        vals.add(v);
                        blks.add(p);
                        if (all.get(v).isFloat) anyFloat = true;
                    }
                }
                phi.isFloat = anyFloat;
                phi.args = vals.stream().mapToInt(Integer::intValue).toArray();
                phi.phiBlocks = blks.stream().mapToInt(Integer::intValue).toArray();
            }
        }
    }

    private boolean isXmmFloatParam(String reg) {
        if (reg.startsWith("xmm") && reg.length() == 4) {
            int idx = reg.charAt(3) - '0';
            int maxXmm = sysV64 ? 8 : 4;
            return idx >= 0 && idx < maxXmm && selfAbi.known() && idx < selfAbi.xmmArgSlots().length && selfAbi.xmmArgSlots()[idx];
        }
        return false;
    }

    private int xmmParamBits(String reg) {
        if (reg.startsWith("xmm") && reg.length() == 4) {
            int idx = reg.charAt(3) - '0';
            int maxXmm = sysV64 ? 8 : 4;
            if (idx >= 0 && idx < maxXmm && selfAbi.known() && idx < selfAbi.xmmArgSlots().length && selfAbi.xmmArgSlots()[idx]) {
                return selfAbi.xmmArgIsDouble()[idx] ? 64 : 32;
            }
        }
        return 128;
    }

    private int readReg(int bi, long rva, int reg, Map<String, Integer> env, Map<String, Integer> entryParams) {
        String canon = canonicalReg(reg);
        int width = regBits(reg);
        boolean highByte = (reg == Register.AH || reg == Register.BH || reg == Register.CH || reg == Register.DH);
        Integer cur = env.get(canon);
        if (cur == null) {
            cur = entryParams.computeIfAbsent(canon, k -> {
                if (!k.equals("rsp") && !k.equals("rbp")) liveInRegs.add(k);
                return emit(0, entryRva, Kind.PARAM, regCanonBits(reg), 0, k).id;
            });
            env.put(canon, cur);
        }
        int curBits = all.get(cur).bits;
        if (highByte) {
            int shifted = emit(bi, rva, Kind.LSHR, Math.max(16, curBits), 0, null,
                cur, emitConst(bi, rva, Math.max(16, curBits), 8).id).id;
            return emit(bi, rva, Kind.TRUNC, 8, 0, null, shifted).id;
        }
        if (width < curBits) {
            return emit(bi, rva, Kind.TRUNC, width, 0, null, cur).id;
        }
        if (width > curBits) {
            return emit(bi, rva, Kind.ZEXT, width, 0, null, cur).id;
        }
        return cur;
    }

    private void writeReg(int bi, long rva, int reg, int valId, Map<String, Integer> env, Map<String, Integer> entryParams) {
        String canon = canonicalReg(reg);
        int width = regBits(reg);
        int fullBits = regCanonBits(reg);
        int v = coerceBits(bi, rva, valId, width);
        if (width == 32 && fullBits == 64) {
            // x86-64 rule: writing a 32-bit GPR zero-extends to 64-bit parent register!
            v = emit(bi, rva, Kind.ZEXT, 64, 0, null, v).id;
        } else if (width < fullBits && fullBits <= 64) {
            // Partial 8/16-bit write on x86-64 ALWAYS preserves unmodified upper (and low for AH/BH/CH/DH) bits!
            Integer prev = env.get(canon);
            if (prev == null) {
                prev = entryParams.computeIfAbsent(canon, k -> {
                    if (!k.equals("rsp") && !k.equals("rbp")) liveInRegs.add(k);
                    return emit(0, entryRva, Kind.PARAM, fullBits, 0, k).id;
                });
            }
            if (all.get(prev).bits == fullBits) {
                boolean highByte = (reg == Register.AH || reg == Register.BH || reg == Register.CH || reg == Register.DH);
                long keepMask = highByte ? ~0xff00L : ~maskBits(-1L, width);
                int cleared = emit(bi, rva, Kind.AND, fullBits, 0, null, prev, emitConst(bi, rva, fullBits, keepMask).id).id;
                int widened = emit(bi, rva, Kind.ZEXT, fullBits, 0, null, v).id;
                if (highByte) widened = emit(bi, rva, Kind.SHL, fullBits, 0, null, widened, emitConst(bi, rva, fullBits, 8).id).id;
                v = emit(bi, rva, Kind.OR, fullBits, 0, null, cleared, widened).id;
            } else {
                v = emit(bi, rva, Kind.ZEXT, fullBits, 0, null, v).id;
            }
        }
        env.put(canon, v);
    }

    private static boolean intervalsOverlap(long a0, int aBytes, long b0, int bBytes) {
        return a0 < b0 + bBytes && b0 < a0 + aBytes;
    }

    private void putStackCache(Map<Long, Integer> stackCache, long slot, int valId, int bits) {
        int wBytes = Math.max(1, bits / 8);
        stackCache.entrySet().removeIf(e -> intervalsOverlap(
            e.getKey(), Math.max(1, all.get(e.getValue()).bits / 8), slot, wBytes));
        stackCache.put(slot, valId);
        for (int i = 0; i < wBytes; i++) writtenStackBytes.add(slot + i);
    }

    private boolean isAnyByteWritten(long slot, int bits) {
        int nBytes = Math.max(1, bits / 8);
        for (int i = 0; i < nBytes; i++) {
            if (writtenStackBytes.contains(slot + i)) return true;
        }
        return false;
    }

    private int coerceBits(int bi, long rva, int valId, int targetBits) {
        int curBits = all.get(valId).bits;
        if (curBits == targetBits || targetBits <= 0 || curBits <= 0) return valId;
        if (curBits > targetBits) return emit(bi, rva, Kind.TRUNC, targetBits, 0, null, valId).id;
        return emit(bi, rva, Kind.ZEXT, targetBits, 0, null, valId).id;
    }

    private Long resolveStackSlot(Instruction ins, Long sp, Long fp, Map<String, Long> regSpAlias) {
        int base = ins.getMemoryBase();
        int idx = ins.getMemoryIndex();
        if (idx != Register.NONE) return null;
        if (isSpReg(base) && sp != null) return sp + ins.getMemoryDisplacement64();
        if (isBpReg(base) && fp != null) return fp + ins.getMemoryDisplacement64();
        if (base != Register.NONE && regSpAlias != null) {
            Long aliasSp = regSpAlias.get(canonicalReg(base));
            if (aliasSp != null) return aliasSp + ins.getMemoryDisplacement64();
        }
        return null;
    }

    private int liftMemAddr(int bi, Listing.Line line, Instruction ins,
                            Map<String, Integer> env, Map<String, Integer> entryParams,
                            Map<String, Long> regSpAlias, Long sp, Long fp) {
        Long slot = resolveStackSlot(ins, sp, fp, regSpAlias);
        if (slot != null) {
            stackSlots.add(slot);
            String slotKey = Effects.slotName(slot);
            String dispName = localNames.getOrDefault(slotKey, slotKey);
            return emit(bi, line.rva(), Kind.STACK_ADDR, ptrBits, slot, dispName).id;
        }
        if (line.relative() != -1) {
            String sym = symbols.name(line.relative());
            String safe = Effects.safe(sym);
            Inst g = emit(bi, line.rva(), Kind.GLOBAL_ADDR, ptrBits, line.relative(), safe);
            if (!safe.equals(sym)) g.displayText = sym;
            return g.id;
        }
        int base = ins.getMemoryBase();
        int idx = ins.getMemoryIndex();
        int scale = ins.getMemoryIndexScale();
        long disp = ins.getMemoryDisplacement64();

        int addr = -1;
        if (base != Register.NONE) {
            addr = coerceBits(bi, line.rva(), readReg(bi, line.rva(), base, env, entryParams), ptrBits);
        }
        if (idx != Register.NONE) {
            int iv = coerceBits(bi, line.rva(), readReg(bi, line.rva(), idx, env, entryParams), ptrBits);
            if (scale > 1) iv = emit(bi, line.rva(), Kind.MUL, ptrBits, 0, null, iv, emitConst(bi, line.rva(), ptrBits, scale).id).id;
            addr = addr < 0 ? iv : emit(bi, line.rva(), Kind.ADD, ptrBits, 0, null, addr, iv).id;
        }
        if (disp != 0 || addr < 0) {
            int dv = emitConst(bi, line.rva(), ptrBits, disp).id;
            addr = addr < 0 ? dv : emit(bi, line.rva(), Kind.ADD, ptrBits, 0, null, addr, dv).id;
        }
        return addr;
    }

    private int liftReadOperand(int bi, Listing.Line line, Instruction ins, int opIndex, int expectedBits,
                                Map<String, Integer> env, Map<String, Integer> entryParams,
                                Map<Long, Integer> stackCache, Map<String, Long> regSpAlias, Long sp, Long fp) {
        int kind = ins.getOpKind(opIndex);
        if (kind == OpKind.REGISTER) {
            return readReg(bi, line.rva(), ins.getOpRegister(opIndex), env, entryParams);
        }
        if (kind == OpKind.MEMORY) {
            int memBits = memSizeBits(ins.getMemorySize(), expectedBits);
            int seg = ins.getSegmentPrefix();
            if ((seg == Register.GS || seg == Register.FS) && ins.getMemoryBase() == Register.NONE
                    && ins.getMemoryIndex() == Register.NONE) {
                return emit(bi, line.rva(), Kind.GS_LOAD, memBits, ins.getMemoryDisplacement64(),
                    seg == Register.FS ? "fs" : "gs").id;
            }
            Long slot = resolveStackSlot(ins, sp, fp, regSpAlias);
            if (slot != null && stackCache.containsKey(slot)) {
                int cached = stackCache.get(slot);
                if (all.get(cached).bits == memBits) return cached;
            }
            // Incoming stack parameters: Win64 [entry_rsp + 0x28..0x48] (arg5..arg9); SysV AMD64 [entry_rsp + 0x08..0x28] (arg7..arg11)
            long stkArgBase = sysV64 ? 0x08L : 0x28L;
            int stkArgFirstNum = sysV64 ? 7 : 5;
            if (ptrBits == 64 && slot != null && slot >= stkArgBase && slot <= stkArgBase + 0x20 && (slot & 7) == 0
                    && !stackCache.containsKey(slot) && !isAnyByteWritten(slot, memBits)) {
                int argNum = (int) ((slot - stkArgBase) / 8) + stkArgFirstNum;
                String pName = "arg" + argNum;
                int pId = entryParams.computeIfAbsent(pName, k -> {
                    liveInRegs.add(k);
                    return emit(0, entryRva, Kind.PARAM, ptrBits, 0, k).id;
                });
                return coerceBits(bi, line.rva(), pId, memBits);
            }
            // x86-32 incoming stack parameters [entry_esp + 4 .. +0x24] (arg1..arg9, cdecl/stdcall)
            if (ptrBits == 32 && slot != null && slot >= 4 && slot <= 0x24 && (slot & 3) == 0
                    && !stackCache.containsKey(slot) && !isAnyByteWritten(slot, memBits)) {
                int argNum = (int) (slot / 4);
                String pName = "arg" + argNum;
                int pId = entryParams.computeIfAbsent(pName, k -> {
                    liveInRegs.add(k);
                    return emit(0, entryRva, Kind.PARAM, ptrBits, 0, k).id;
                });
                return coerceBits(bi, line.rva(), pId, memBits);
            }
            int addr = liftMemAddr(bi, line, ins, env, entryParams, regSpAlias, sp, fp);
            return emit(bi, line.rva(), Kind.LOAD, memBits, 0, null, addr).id;
        }
        // Immediate
        long imm = ins.getImmediate(opIndex);
        int b = expectedBits > 0 ? expectedBits : ptrBits;
        return emitConst(bi, line.rva(), b, imm).id;
    }

    private void liftWriteOperand(int bi, Listing.Line line, Instruction ins, int opIndex, int valId,
                                  Map<String, Integer> env, Map<String, Integer> entryParams,
                                  Map<Long, Integer> stackCache, Set<String> writtenSinceCall,
                                  Map<String, Long> regSpAlias, Map<Long, Integer> outgoingStackArgs,
                                  Map<Long, Integer> outgoingStoreIds, Long sp, Long fp) {
        int kind = ins.getOpKind(opIndex);
        if (kind == OpKind.REGISTER) {
            int reg = ins.getOpRegister(opIndex);
            writeReg(bi, line.rva(), reg, valId, env, entryParams);
            writtenSinceCall.add(canonicalReg(reg));
        } else if (kind == OpKind.MEMORY) {
            int memBits = memSizeBits(ins.getMemorySize(), all.get(valId).bits);
            int coerced = coerceBits(bi, line.rva(), valId, memBits);
            int addr = liftMemAddr(bi, line, ins, env, entryParams, regSpAlias, sp, fp);
            Inst st = emit(bi, line.rva(), Kind.STORE, memBits, 0, null, addr, coerced);
            Long slot = resolveStackSlot(ins, sp, fp, regSpAlias);
            if (slot != null) {
                putStackCache(stackCache, slot, coerced, memBits);
                if (sp != null) {
                    if (ptrBits == 64) {
                        long spRel = slot - sp;
                        if (spRel >= 0x20 && spRel <= 0x58 && (spRel & 7) == 0) {
                            outgoingStackArgs.put(spRel, coerced);
                            outgoingStoreIds.put(spRel, st.id);
                        }
                    } else if (ptrBits == 32) {
                        long spRel = slot - sp;
                        if (spRel >= 0 && spRel <= 0x38 && (spRel & 3) == 0) {
                            outgoingStackArgs.put(slot, coerced);
                            outgoingStoreIds.put(slot, st.id);
                        }
                    }
                }
            } else {
                stackCache.clear();
            }
        }
    }

    private FlagState liftInstruction(
            int bi, Flow.Block blk, Listing.Line line, Instruction ins,
            Map<String, Integer> env, Map<String, Integer> entryParams,
            Map<Long, Integer> stackCache, Set<String> writtenSinceCall,
            Map<String, Long> regSpAlias, Map<Long, Integer> outgoingStackArgs,
            Map<Long, Integer> outgoingStoreIds, int[] lastSwitchIdx, Long sp, Long fp, FlagState flags, boolean isLast) {
        int m = ins.getMnemonic();
        long rva = line.rva();

        // Control flow
        if (m == Mnemonic.NOP || m == Mnemonic.ENDBR64 || m == Mnemonic.ENDBR32 || m == Mnemonic.LEAVE) return flags;
        if (m == Mnemonic.UD2 || m == Mnemonic.INT3) {
            emit(bi, rva, Kind.TRAP, 0, 0, line.op());
            return flags;
        }
        if (ins.getFlowControl() == FlowControl.RETURN) {
            if (returnKind == AbiAnalyzer.RetKind.FLOAT32 || returnKind == AbiAnalyzer.RetKind.FLOAT64) {
                Integer fv = env.get("xmm0");
                if (fv != null) {
                    int fb = returnKind == AbiAnalyzer.RetKind.FLOAT64 ? 64 : 32;
                    Inst r = emit(bi, rva, Kind.RET, fb, 0, null, fv);
                    r.isFloat = true;
                    return flags;
                }
            }
            if (returnKind == AbiAnalyzer.RetKind.INT8 && env.containsKey("rax")) {
                int al = readReg(bi, rva, Register.AL, env, entryParams);
                emit(bi, rva, Kind.RET, 8, 0, null, al);
                return flags;
            }
            // x87 FPU ST(0) return (common in x86-32 / legacy x64 floating-point functions)
            Integer st0 = env.get("st0");
            if (st0 != null && (returnsVoid || (!env.containsKey("rax") && !env.containsKey("xmm0")))) {
                returnKind = AbiAnalyzer.RetKind.FLOAT64;
                returnsVoid = false;
                Inst r = emit(bi, rva, Kind.RET, 64, 0, null, st0);
                r.isFloat = true;
                return flags;
            }
            Integer retVal = returnsVoid ? null : env.get("rax");
            if (retVal != null) emit(bi, rva, Kind.RET, all.get(retVal).bits, 0, null, retVal);
            else emit(bi, rva, Kind.RET, 0, 0, null);
            return flags;
        }
        if (m == Mnemonic.ENDBR64 || m == Mnemonic.ENDBR32) return flags;
        if (m == Mnemonic.SYSCALL || m == Mnemonic.SYSENTER) {
            emit(bi, rva, Kind.ASM, 0, 0, line.asm());
            return flags;
        }
        if (line.call()) {
            String target = resolveCallName(line);
            String impName = symbols.imported(line);
            String displayCall = resolveCallDisplayName(line, target);
            AbiAnalyzer.ImportProto impProto = impName != null ? AbiAnalyzer.protoForImport(impName) : null;
            AbiAnalyzer.AbiInfo abi = impName != null ? AbiAnalyzer.forImport(impName, ptrBits, sysV64)
                : (line.target() != -1 ? AbiAnalyzer.analyze(image, line.target()) : null);
            List<Integer> callArgs = new ArrayList<>();
            if (ptrBits == 32) {
                callArgs.addAll(collectCallArgs32(bi, rva, abi, env, entryParams, writtenSinceCall, outgoingStackArgs, outgoingStoreIds, sp));
            } else if (ptrBits == 64) {
                String[] argRegs = sysV64
                    ? new String[]{"rdi", "rsi", "rdx", "rcx", "r8", "r9"}
                    : new String[]{"rcx", "rdx", "r8", "r9"};
                String[] xRegs = sysV64
                    ? new String[]{"xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7"}
                    : new String[]{"xmm0", "xmm1", "xmm2", "xmm3"};
                int maxRegs = argRegs.length;
                long outStkBase = sysV64 ? 0x0L : 0x20L;
                if (abi != null && abi.known()) {
                    int mask = abi.argRegMask();
                    for (int k = 0; k < maxRegs; k++) {
                        if ((mask & (1 << k)) == 0) continue;
                        boolean useXmm = k < abi.xmmArgSlots().length && abi.xmmArgSlots()[k];
                        String regName = useXmm ? xRegs[k] : argRegs[k];
                        Integer v = env.get(regName);
                        if (v == null && writtenSinceCall.isEmpty() && bi == 0) {
                            v = readReg(bi, rva, regCodeFor(regName), env, entryParams);
                        }
                        if (v != null) callArgs.add(v);
                    }
                    for (int s = 0; s < abi.stackArgs(); s++) {
                        long off = outStkBase + s * 8L;
                        Integer sv = outgoingStackArgs.get(off);
                        if (sv != null) {
                            callArgs.add(sv);
                            Integer stId = outgoingStoreIds.get(off);
                            if (stId != null) outgoingArgStoreIds.add(stId);
                        }
                    }
                    // Custom non-ABI register arguments for hand-written packer/shellcode internal callees (e.g. r12/r13/r14/r15)
                    if (impName == null && !abi.customRegArgs().isEmpty()) {
                        for (String cr : abi.customRegArgs()) {
                            Integer v = env.get(cr);
                            if (v == null) v = readReg(bi, rva, regCodeFor(cr), env, entryParams);
                            callArgs.add(v);
                        }
                    }
                    // Variadic format-string argument recovery (`printf`, `sprintf`, `snprintf`, `fprintf`, `scanf`, ...)
                    if (impProto != null && impProto.isVariadic() && impProto.variadicFmtIdx() < callArgs.size()) {
                        List<Boolean> extraIsFloat = parseVariadicFormatArgs(callArgs.get(impProto.variadicFmtIdx()));
                        int baseCount = callArgs.size();
                        int nextXmm = 0, nextInt = baseCount;
                        for (int ex = 0; ex < extraIsFloat.size(); ex++) {
                            boolean flt = extraIsFloat.get(ex);
                            if (sysV64) {
                                if (flt && nextXmm < xRegs.length) {
                                    Integer v = env.get(xRegs[nextXmm++]);
                                    if (v != null) callArgs.add(v);
                                } else if (!flt && nextInt < argRegs.length) {
                                    Integer v = env.get(argRegs[nextInt++]);
                                    if (v != null) callArgs.add(v);
                                }
                            } else {
                                int slotIdx = baseCount + ex;
                                if (slotIdx < 4) {
                                    String rName = flt ? xRegs[slotIdx] : argRegs[slotIdx];
                                    Integer v = env.get(rName);
                                    if (v == null && flt) v = env.get(argRegs[slotIdx]);
                                    if (v != null) callArgs.add(v);
                                } else {
                                    long off = 0x20L + (slotIdx - 4) * 8L;
                                    Integer sv = outgoingStackArgs.get(off);
                                    if (sv != null) {
                                        callArgs.add(sv);
                                        Integer stId = outgoingStoreIds.get(off);
                                        if (stId != null) outgoingArgStoreIds.add(stId);
                                    }
                                }
                            }
                        }
                    }
                } else {
                    // Unknown indirect/external callee: ONLY pass registers written since previous call!
                    for (int k = 0; k < maxRegs; k++) {
                        if (writtenSinceCall.contains(argRegs[k]) && env.containsKey(argRegs[k])) {
                            callArgs.add(env.get(argRegs[k]));
                        } else if (k < xRegs.length && writtenSinceCall.contains(xRegs[k]) && env.containsKey(xRegs[k])) {
                            callArgs.add(env.get(xRegs[k]));
                        } else {
                            break;
                        }
                    }
                }
            }
            boolean calleeVoid = abi != null && abi.known() && abi.isVoid();
            boolean calleeXmm = abi != null && abi.known() && abi.returnsXmm();
            int callBits = calleeVoid ? 0 : (calleeXmm ? (abi.retKind() == AbiAnalyzer.RetKind.FLOAT64 ? 64 : 32) : ptrBits);
            int indirectTargetId = (ins.getFlowControl() == FlowControl.INDIRECT_CALL && impName == null && line.target() == -1)
                ? liftReadOperand(bi, line, ins, 0, ptrBits, env, entryParams, stackCache, regSpAlias, sp, fp) : -1;
            Inst call = emit(bi, rva, Kind.CALL, callBits, line.target(), target,
                callArgs.stream().mapToInt(Integer::intValue).toArray());
            call.isFloat = calleeXmm;
            call.callTargetId = indirectTargetId;
            if (displayCall != null && !displayCall.equals(target)) call.displayText = displayCall;
            // Detect C++ indirect vtable call (`mov rax, [rcx]; call [rax + slotOff]` or `mov rax, [rax + slotOff]; call rax`)
            if (ins.getFlowControl() == FlowControl.INDIRECT_CALL && impName == null && line.target() == -1) {
                detectVTableCall(ins, env, call);
            }

            // ABI volatile register clobbering + 128-bit {RAX, RDX} & XMM0 return modeling!
            env.remove("rcx"); env.remove("r8"); env.remove("r9"); env.remove("r10"); env.remove("r11");
            if (sysV64) {
                env.remove("rdi"); env.remove("rsi");
                for (int k = 0; k < 16; k++) env.remove("xmm" + k);
                regSpAlias.remove("rdi"); regSpAlias.remove("rsi");
            } else {
                for (int k = 0; k < 6; k++) env.remove("xmm" + k);
            }
            regSpAlias.remove("rax"); regSpAlias.remove("rcx"); regSpAlias.remove("rdx");
            regSpAlias.remove("r8"); regSpAlias.remove("r9"); regSpAlias.remove("r10"); regSpAlias.remove("r11");
            writtenSinceCall.clear();
            outgoingStackArgs.clear();
            outgoingStoreIds.clear();

            if (calleeXmm) {
                env.put("xmm0", call.id);
                env.remove("rax");
                env.remove("rdx");
            } else if (abi == null || !abi.known() || abi.returnsRax()) {
                env.put("rax", call.id);
                Inst ret2 = emit(bi, rva, Kind.CALL_RET2, ptrBits, 0, target + ".rdx", call.id);
                env.put("rdx", ret2.id);
            } else {
                env.remove("rax");
                env.remove("rdx");
            }
            stackCache.clear();
            return null;
        }
        if (ins.getFlowControl() == FlowControl.UNCONDITIONAL_BRANCH) {
            if (blk.taken() >= 0) {
                Inst br = emit(bi, rva, Kind.BR, 0, 0, null);
                br.targetTrue = blk.taken();
            } else if (symbols.imported(line) != null || (line.target() != -1 && symbols.isFunction(line.target()))) {
                String target = resolveCallName(line);
                String impName = symbols.imported(line);
                String displayCall = resolveCallDisplayName(line, target);
                AbiAnalyzer.AbiInfo abi = impName != null ? AbiAnalyzer.forImport(impName, ptrBits, sysV64)
                    : (line.target() != -1 ? AbiAnalyzer.analyze(image, line.target()) : null);
                List<Integer> tailArgs = ptrBits == 32
                    ? collectCallArgs32(bi, rva, abi, env, entryParams, writtenSinceCall, outgoingStackArgs, outgoingStoreIds, sp)
                    : collectCallArgs(bi, rva, abi, impName == null, env, entryParams, writtenSinceCall, outgoingStackArgs, outgoingStoreIds);
                boolean calleeVoid = abi != null && abi.known() && abi.isVoid();
                boolean calleeXmm = abi != null && abi.known() && abi.returnsXmm();
                int callBits = calleeVoid ? 0 : (calleeXmm ? (abi.retKind() == AbiAnalyzer.RetKind.FLOAT64 ? 64 : 32) : ptrBits);
                Inst tc = emit(bi, rva, Kind.TAIL_CALL, callBits, line.target(), target,
                    tailArgs.stream().mapToInt(Integer::intValue).toArray());
                tc.isFloat = calleeXmm;
                if (displayCall != null && !displayCall.equals(target)) tc.displayText = displayCall;
            } else {
                emit(bi, rva, Kind.ASM, 0, 0, line.asm());
            }
            return flags;
        }
        if (ins.getFlowControl() == FlowControl.CONDITIONAL_BRANCH) {
            // Eliminate zero-offset / same-target dead conditional jumps (`jle +0`, `jno +0`, `ja +0` in VMP/obfuscators!)
            if (blk.taken() >= 0 && blk.taken() == blk.next()) {
                Inst br = emit(bi, rva, Kind.BR, 0, 0, null);
                br.targetTrue = blk.next();
                return flags;
            }
            int predId = buildCondition(bi, rva, line.op(), flags);
            if (predId < 0 && blk.taken() >= 0) {
                predId = buildEflagsFallback(bi, rva, line.op());
            }
            if (predId >= 0 && blk.taken() >= 0) {
                Inst cbr = emit(bi, rva, Kind.COND_BR, 1, 0, line.op(), predId);
                cbr.targetTrue = blk.taken();
                cbr.targetFalse = blk.next();
            } else if (predId >= 0 && line.target() != -1) {
                Inst cbr = emit(bi, rva, Kind.COND_BR, 1, line.target(), resolveCallName(line), predId);
                cbr.targetTrue = -1;
                cbr.targetFalse = blk.next();
            } else {
                emit(bi, rva, Kind.ASM, 0, 0, line.asm());
            }
            return flags;
        }
        if (ins.getFlowControl() == FlowControl.INDIRECT_BRANCH) {
            if (blk.isSwitch()) {
                int swIdx = lastSwitchIdx[0] >= 0 ? lastSwitchIdx[0] : inferSwitchIndex(blk, env);
                Inst sw = swIdx >= 0 ? emit(bi, rva, Kind.SWITCH, all.get(swIdx).bits, 0, line.args(), swIdx)
                    : emit(bi, rva, Kind.SWITCH, ptrBits, 0, line.args());
                sw.switchTargets = blk.switchTargets();
                return flags;
            }
            if (symbols.imported(line) != null) {
                String impName = symbols.imported(line);
                String target = Effects.safe(impName);
                String displayCall = Demangler.demangle(impName);
                AbiAnalyzer.AbiInfo abi = AbiAnalyzer.forImport(impName, ptrBits, sysV64);
                List<Integer> tailArgs = ptrBits == 32
                    ? collectCallArgs32(bi, rva, abi, env, entryParams, writtenSinceCall, outgoingStackArgs, outgoingStoreIds, sp)
                    : collectCallArgs(bi, rva, abi, false, env, entryParams, writtenSinceCall, outgoingStackArgs, outgoingStoreIds);
                boolean calleeVoid = abi != null && abi.known() && abi.isVoid();
                boolean calleeXmm = abi != null && abi.known() && abi.returnsXmm();
                int callBits = calleeVoid ? 0 : (calleeXmm ? (abi.retKind() == AbiAnalyzer.RetKind.FLOAT64 ? 64 : 32) : ptrBits);
                Inst tc = emit(bi, rva, Kind.TAIL_CALL, callBits, line.relative(), target,
                    tailArgs.stream().mapToInt(Integer::intValue).toArray());
                tc.isFloat = calleeXmm;
                if (displayCall != null && !displayCall.equals(target)) tc.displayText = displayCall;
                return flags;
            }
            if (blk.taken() >= 0 && blk.next() < 0) {
                Inst br = emit(bi, rva, Kind.BR, 0, 0, null);
                br.targetTrue = blk.taken();
                return flags;
            }
            if (blk.taken() >= 0 && blk.next() >= 0) {
                int predId = buildCondition(bi, rva, "jne", flags);
                if (predId >= 0) {
                    Inst cbr = emit(bi, rva, Kind.COND_BR, 1, 0, "cmov", predId);
                    cbr.targetTrue = blk.taken();
                    cbr.targetFalse = blk.next();
                    return flags;
                }
            }
            // Indirect tail jump (`jmp r11`, packer OEP jump, tail call via fn ptr): keep target expression live!
            if (ins.getOpCount() == 1 && blk.taken() < 0 && blk.next() < 0) {
                int jumpTargetId = liftReadOperand(bi, line, ins, 0, ptrBits, env, entryParams, stackCache, regSpAlias, sp, fp);
                Inst tc = emit(bi, rva, Kind.TAIL_CALL, 0, -1, "indirect_jmp");
                tc.callTargetId = jumpTargetId;
                return flags;
            }
            emit(bi, rva, Kind.ASM, 0, 0, line.asm());
            return flags;
        }

        // Stack push / pop (skip balanced callee-saved prologue/epilogue saves!)
        if (m == Mnemonic.PUSH) {
            if (bi == 0 && ins.getOp0Kind() == OpKind.REGISTER
                    && savedPrologueRegs.contains(canonicalReg(ins.getOp0Register()))) {
                return flags;
            }
            int v = liftReadOperand(bi, line, ins, 0, ptrBits, env, entryParams, stackCache, regSpAlias, sp, fp);
            if (sp != null) {
                long nextSp = sp - (ptrBits / 8);
                stackSlots.add(nextSp);
                int addr = emit(bi, rva, Kind.STACK_ADDR, ptrBits, nextSp,
                    localNames.getOrDefault(Effects.slotName(nextSp), Effects.slotName(nextSp))).id;
                int coerced = coerceBits(bi, rva, v, ptrBits);
                Inst st = emit(bi, rva, Kind.STORE, ptrBits, 0, null, addr, coerced);
                putStackCache(stackCache, nextSp, coerced, ptrBits);
                if (ptrBits == 32) {
                    outgoingStackArgs.put(nextSp, coerced);
                    outgoingStoreIds.put(nextSp, st.id);
                }
            }
            return flags;
        }
        if (m == Mnemonic.POP) {
            if (ins.getOp0Kind() == OpKind.REGISTER
                    && savedPrologueRegs.contains(canonicalReg(ins.getOp0Register()))) {
                return flags;
            }
            if (sp != null) {
                Integer cached = stackCache.get(sp);
                int v;
                if (cached != null && all.get(cached).bits == ptrBits) {
                    v = cached;
                } else {
                    int addr = emit(bi, rva, Kind.STACK_ADDR, ptrBits, sp,
                        localNames.getOrDefault(Effects.slotName(sp), Effects.slotName(sp))).id;
                    v = emit(bi, rva, Kind.LOAD, ptrBits, 0, null, addr).id;
                }
                liftWriteOperand(bi, line, ins, 0, v, env, entryParams, stackCache, writtenSinceCall,
                    regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            }
            return flags;
        }

        // LEA
        if (m == Mnemonic.LEA && ins.getOpCount() == 2 && ins.getOp1Kind() == OpKind.MEMORY) {
            // Skip frame pointer setup `lea rbp/ebp, [rsp/esp+imm]` when rbp/ebp is a saved frame pointer
            if (ins.getOp0Kind() == OpKind.REGISTER && isBpReg(ins.getOp0Register())
                    && savedPrologueRegs.contains("rbp") && isSpReg(ins.getMemoryBase())) {
                return flags;
            }
            int addr = liftMemAddr(bi, line, ins, env, entryParams, regSpAlias, sp, fp);
            liftWriteOperand(bi, line, ins, 0, addr, env, entryParams, stackCache, writtenSinceCall,
                regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            return flags;
        }

        // Skip balanced prologue/epilogue XMM callee-save / scratch preservation moves & VEX state clears
        if (savedXmmRvas.contains(rva) || m == Mnemonic.VZEROUPPER || m == Mnemonic.VZEROALL) return flags;

        // Scalar Floating-Point Moves (MOVSS / MOVSD / VMOVSS / VMOVSD)
        int floatBits = AbiAnalyzer.scalarFloatBits(m);
        if (m == Mnemonic.MOVSD || m == Mnemonic.MOVSS || m == Mnemonic.VMOVSD || m == Mnemonic.VMOVSS) {
            int fb = (m == Mnemonic.MOVSS || m == Mnemonic.VMOVSS) ? 32 : 64;
            int srcOp = ins.getOpCount() == 3 ? 2 : 1;
            int src = liftFloatRead(bi, line, ins, srcOp, fb, env, entryParams, stackCache, regSpAlias, sp, fp);
            liftFloatWrite(bi, line, ins, 0, src, fb, env, entryParams, stackCache, writtenSinceCall,
                regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            return flags;
        }
        // 128-bit Vector Moves (MOVAPS / MOVUPS / MOVAPD / MOVUPD / MOVDQA / MOVDQU + VEX):
        // Preserve scalar float when reg->reg copies an active scalar float, but keep 128-bit raw bytes for memory copies/zeros!
        if (isXmmFullMove(m) && ins.getOpCount() == 2) {
            int k0 = ins.getOp0Kind(), k1 = ins.getOp1Kind();
            if (k0 == OpKind.REGISTER && k1 == OpKind.REGISTER) {
                String dst = canonicalReg(ins.getOp0Register());
                String src = canonicalReg(ins.getOp1Register());
                Integer sv = env.get(src);
                if (sv == null) {
                    sv = entryParams.computeIfAbsent(src, k -> {
                        liveInRegs.add(k);
                        int pb = xmmParamBits(k);
                        Inst p = emit(0, entryRva, Kind.PARAM, pb, 0, k);
                        p.isFloat = isXmmFloatParam(k);
                        return p.id;
                    });
                    env.put(src, sv);
                }
                env.put(dst, sv);
                writtenSinceCall.add(dst);
                return flags;
            } else if (k0 == OpKind.REGISTER && k1 == OpKind.MEMORY) {
                String dst = canonicalReg(ins.getOp0Register());
                int addr = liftMemAddr(bi, line, ins, env, entryParams, regSpAlias, sp, fp);
                int ld = emit(bi, rva, Kind.LOAD, 128, 0, null, addr).id;
                env.put(dst, ld);
                writtenSinceCall.add(dst);
                return flags;
            } else if (k0 == OpKind.MEMORY && k1 == OpKind.REGISTER) {
                String src = canonicalReg(ins.getOp1Register());
                Integer sv = env.get(src);
                if (sv == null) {
                    sv = entryParams.computeIfAbsent(src, k -> {
                        liveInRegs.add(k);
                        return emit(0, entryRva, Kind.PARAM, 128, 0, k).id;
                    });
                    env.put(src, sv);
                }
                int addr = liftMemAddr(bi, line, ins, env, entryParams, regSpAlias, sp, fp);
                int storeVal = sv;
                if (all.get(sv).kind == Kind.FCONST && all.get(sv).imm == 0L) {
                    storeVal = emitConst(bi, rva, 128, 0L).id;
                }
                emit(bi, rva, Kind.STORE, 128, 0, null, addr, storeVal);
                Long slot = resolveStackSlot(ins, sp, fp, regSpAlias);
                if (slot != null) putStackCache(stackCache, slot, storeVal, 128);
                else stackCache.clear();
                return flags;
            }
        }
        if (m == Mnemonic.XORPD || m == Mnemonic.XORPS || m == Mnemonic.VXORPD || m == Mnemonic.VXORPS) {
            int fb = (m == Mnemonic.XORPS || m == Mnemonic.VXORPS) ? 32 : 64;
            int opA = ins.getOpCount() == 3 ? 1 : 0;
            int opB = ins.getOpCount() == 3 ? 2 : 1;
            if (ins.getOpKind(opA) == OpKind.REGISTER && ins.getOpKind(opB) == OpKind.REGISTER
                    && ins.getOpRegister(opA) == ins.getOpRegister(opB)) {
                int z = emitConst(bi, rva, 128, 0L).id;
                String dst = canonicalReg(ins.getOpRegister(0));
                env.put(dst, z);
                writtenSinceCall.add(dst);
                return flags;
            }
            int a = liftFloatRead(bi, line, ins, opA, fb, env, entryParams, stackCache, regSpAlias, sp, fp);
            int neg = emit(bi, rva, Kind.FNEG, fb, 0, null, a).id;
            liftFloatWrite(bi, line, ins, 0, neg, fb, env, entryParams, stackCache, writtenSinceCall,
                regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            return flags;
        }
        Kind floatBin = switch (m) {
            case Mnemonic.ADDSD, Mnemonic.ADDSS, Mnemonic.VADDSD, Mnemonic.VADDSS -> Kind.FADD;
            case Mnemonic.SUBSD, Mnemonic.SUBSS, Mnemonic.VSUBSD, Mnemonic.VSUBSS -> Kind.FSUB;
            case Mnemonic.MULSD, Mnemonic.MULSS, Mnemonic.VMULSD, Mnemonic.VMULSS -> Kind.FMUL;
            case Mnemonic.DIVSD, Mnemonic.DIVSS, Mnemonic.VDIVSD, Mnemonic.VDIVSS -> Kind.FDIV;
            case Mnemonic.MINSD, Mnemonic.MINSS, Mnemonic.VMINSD, Mnemonic.VMINSS -> Kind.FMIN;
            case Mnemonic.MAXSD, Mnemonic.MAXSS, Mnemonic.VMAXSD, Mnemonic.VMAXSS -> Kind.FMAX;
            default -> null;
        };
        if (floatBin != null && (ins.getOpCount() == 2 || ins.getOpCount() == 3)) {
            int fb = floatBits > 0 ? floatBits : 64;
            int opA = ins.getOpCount() == 3 ? 1 : 0;
            int opB = ins.getOpCount() == 3 ? 2 : 1;
            int a = liftFloatRead(bi, line, ins, opA, fb, env, entryParams, stackCache, regSpAlias, sp, fp);
            int b = liftFloatRead(bi, line, ins, opB, fb, env, entryParams, stackCache, regSpAlias, sp, fp);
            int res = emit(bi, rva, floatBin, fb, 0, null, a, b).id;
            liftFloatWrite(bi, line, ins, 0, res, fb, env, entryParams, stackCache, writtenSinceCall,
                regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            return flags;
        }
        if ((m == Mnemonic.SQRTSD || m == Mnemonic.SQRTSS || m == Mnemonic.VSQRTSD || m == Mnemonic.VSQRTSS)
                && (ins.getOpCount() == 2 || ins.getOpCount() == 3)) {
            int fb = (m == Mnemonic.SQRTSS || m == Mnemonic.VSQRTSS) ? 32 : 64;
            int srcOp = ins.getOpCount() == 3 ? 2 : 1;
            int src = liftFloatRead(bi, line, ins, srcOp, fb, env, entryParams, stackCache, regSpAlias, sp, fp);
            int res = emit(bi, rva, Kind.FSQRT, fb, 0, null, src).id;
            liftFloatWrite(bi, line, ins, 0, res, fb, env, entryParams, stackCache, writtenSinceCall,
                regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            return flags;
        }
        if ((m == Mnemonic.CVTSI2SD || m == Mnemonic.CVTSI2SS || m == Mnemonic.VCVTSI2SD || m == Mnemonic.VCVTSI2SS)
                && (ins.getOpCount() == 2 || ins.getOpCount() == 3)) {
            int fb = (m == Mnemonic.CVTSI2SS || m == Mnemonic.VCVTSI2SS) ? 32 : 64;
            int srcOp = ins.getOpCount() == 3 ? 2 : 1;
            int src = liftReadOperand(bi, line, ins, srcOp, opBits(ins, srcOp, 32), env, entryParams, stackCache, regSpAlias, sp, fp);
            int res = emit(bi, rva, Kind.I2F, fb, 0, null, src).id;
            liftFloatWrite(bi, line, ins, 0, res, fb, env, entryParams, stackCache, writtenSinceCall,
                regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            return flags;
        }
        if ((m == Mnemonic.CVTTSD2SI || m == Mnemonic.CVTTSS2SI || m == Mnemonic.CVTSD2SI || m == Mnemonic.CVTSS2SI
                || m == Mnemonic.VCVTTSD2SI || m == Mnemonic.VCVTTSS2SI || m == Mnemonic.VCVTSD2SI || m == Mnemonic.VCVTSS2SI)
                && ins.getOpCount() == 2) {
            int fb = (m == Mnemonic.CVTTSS2SI || m == Mnemonic.CVTSS2SI || m == Mnemonic.VCVTTSS2SI || m == Mnemonic.VCVTSS2SI) ? 32 : 64;
            int dstBits = opBits(ins, 0, 32);
            int src = liftFloatRead(bi, line, ins, 1, fb, env, entryParams, stackCache, regSpAlias, sp, fp);
            int res = emit(bi, rva, Kind.F2I, dstBits, 0, null, src).id;
            liftWriteOperand(bi, line, ins, 0, res, env, entryParams, stackCache, writtenSinceCall,
                regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            return flags;
        }
        if ((m == Mnemonic.CVTSS2SD || m == Mnemonic.CVTSD2SS || m == Mnemonic.VCVTSS2SD || m == Mnemonic.VCVTSD2SS)
                && (ins.getOpCount() == 2 || ins.getOpCount() == 3)) {
            boolean s2d = (m == Mnemonic.CVTSS2SD || m == Mnemonic.VCVTSS2SD);
            int srcFb = s2d ? 32 : 64;
            int dstFb = s2d ? 64 : 32;
            int srcOp = ins.getOpCount() == 3 ? 2 : 1;
            int src = liftFloatRead(bi, line, ins, srcOp, srcFb, env, entryParams, stackCache, regSpAlias, sp, fp);
            int res = emit(bi, rva, Kind.F2F, dstFb, 0, null, src).id;
            liftFloatWrite(bi, line, ins, 0, res, dstFb, env, entryParams, stackCache, writtenSinceCall,
                regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            return flags;
        }
        if ((m == Mnemonic.UCOMISD || m == Mnemonic.UCOMISS || m == Mnemonic.COMISD || m == Mnemonic.COMISS
                || m == Mnemonic.VUCOMISD || m == Mnemonic.VUCOMISS || m == Mnemonic.VCOMISD || m == Mnemonic.VCOMISS)
                && ins.getOpCount() == 2) {
            int fb = (m == Mnemonic.UCOMISS || m == Mnemonic.COMISS || m == Mnemonic.VUCOMISS || m == Mnemonic.VCOMISS) ? 32 : 64;
            int a = liftFloatRead(bi, line, ins, 0, fb, env, entryParams, stackCache, regSpAlias, sp, fp);
            int b = liftFloatRead(bi, line, ins, 1, fb, env, entryParams, stackCache, regSpAlias, sp, fp);
            return new FlagState(Kind.FSUB, a, b, fb);
        }

        // x87 Floating-Point Stack (ST0..ST7) SSA lifting -> clean double C99
        FlagState[] x87Flags = {flags};
        if (tryLiftX87(bi, line, ins, m, env, entryParams, stackCache, regSpAlias, sp, fp, x87Flags)) {
            return x87Flags[0];
        }

        // MOV / MOVZX / MOVSX / MOVSXD / MOVD / MOVQ / XMM+YMM integer moves
        if (m == Mnemonic.MOV || m == Mnemonic.MOVDQA || m == Mnemonic.MOVDQU || m == Mnemonic.MOVD || m == Mnemonic.MOVQ
                || m == Mnemonic.VMOVDQA || m == Mnemonic.VMOVDQU || m == Mnemonic.VMOVD || m == Mnemonic.VMOVQ) {
            if (m == Mnemonic.MOV && ins.getOp0Kind() == OpKind.REGISTER && ins.getOp1Kind() == OpKind.REGISTER
                    && isBpReg(ins.getOp0Register()) && isSpReg(ins.getOp1Register())
                    && savedPrologueRegs.contains("rbp")) {
                return flags;
            }
            // GCC/Clang stack-object address capture `mov r15, rsp`: emit exact `STACK_ADDR(sp)` so escaped local objects are tracked!
            if (m == Mnemonic.MOV && ins.getOp0Kind() == OpKind.REGISTER && ins.getOp1Kind() == OpKind.REGISTER
                    && isSpReg(ins.getOp1Register()) && !isSpReg(ins.getOp0Register()) && !isBpReg(ins.getOp0Register())
                    && sp != null && sp < 0) {
                stackSlots.add(sp);
                String slotKey = Effects.slotName(sp);
                String dispName = localNames.getOrDefault(slotKey, slotKey);
                int sa = emit(bi, rva, Kind.STACK_ADDR, ptrBits, sp, dispName).id;
                liftWriteOperand(bi, line, ins, 0, sa, env, entryParams, stackCache, writtenSinceCall,
                    regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
                return flags;
            }
            int dstBits = opBits(ins, 0, ptrBits);
            int src = liftReadOperand(bi, line, ins, 1, dstBits, env, entryParams, stackCache, regSpAlias, sp, fp);
            liftWriteOperand(bi, line, ins, 0, src, env, entryParams, stackCache, writtenSinceCall,
                regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            return flags;
        }
        if (m == Mnemonic.MOVZX) {
            int dstBits = opBits(ins, 0, ptrBits);
            int src = liftReadOperand(bi, line, ins, 1, 0, env, entryParams, stackCache, regSpAlias, sp, fp);
            int ext = emit(bi, rva, Kind.ZEXT, dstBits, 0, null, src).id;
            liftWriteOperand(bi, line, ins, 0, ext, env, entryParams, stackCache, writtenSinceCall,
                regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            return flags;
        }
        if (m == Mnemonic.MOVSX || m == Mnemonic.MOVSXD) {
            int dstBits = opBits(ins, 0, ptrBits);
            int src = liftReadOperand(bi, line, ins, 1, 0, env, entryParams, stackCache, regSpAlias, sp, fp);
            int ext = emit(bi, rva, Kind.SEXT, dstBits, 0, null, src).id;
            liftWriteOperand(bi, line, ins, 0, ext, env, entryParams, stackCache, writtenSinceCall,
                regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            return flags;
        }
        if (m == Mnemonic.CDQE) {
            int eax = readReg(bi, rva, Register.EAX, env, entryParams);
            writeReg(bi, rva, Register.RAX, emit(bi, rva, Kind.SEXT, 64, 0, null, eax).id, env, entryParams);
            writtenSinceCall.add("rax");
            return flags;
        }
        if (m == Mnemonic.CWDE) {
            int ax = readReg(bi, rva, Register.AX, env, entryParams);
            writeReg(bi, rva, Register.EAX, emit(bi, rva, Kind.SEXT, 32, 0, null, ax).id, env, entryParams);
            writtenSinceCall.add("rax");
            return flags;
        }
        if (m == Mnemonic.CBW) {
            int al = readReg(bi, rva, Register.AL, env, entryParams);
            writeReg(bi, rva, Register.AX, emit(bi, rva, Kind.SEXT, 16, 0, null, al).id, env, entryParams);
            writtenSinceCall.add("rax");
            return flags;
        }
        if (m == Mnemonic.CWD) {
            int ax = readReg(bi, rva, Register.AX, env, entryParams);
            int sign = emit(bi, rva, Kind.ASHR, 16, 0, null, ax, emitConst(bi, rva, 16, 15).id).id;
            writeReg(bi, rva, Register.DX, sign, env, entryParams);
            writtenSinceCall.add("rdx");
            return flags;
        }
        if (m == Mnemonic.CDQ) {
            int eax = readReg(bi, rva, Register.EAX, env, entryParams);
            int sign = emit(bi, rva, Kind.ASHR, 32, 0, null, eax, emitConst(bi, rva, 32, 31).id).id;
            writeReg(bi, rva, Register.EDX, sign, env, entryParams);
            writtenSinceCall.add("rdx");
            return flags;
        }
        if (m == Mnemonic.CQO) {
            int rax = readReg(bi, rva, Register.RAX, env, entryParams);
            int sign = emit(bi, rva, Kind.ASHR, 64, 0, null, rax, emitConst(bi, rva, 64, 63).id).id;
            writeReg(bi, rva, Register.RDX, sign, env, entryParams);
            writtenSinceCall.add("rdx");
            return flags;
        }

        // CMP / TEST
        if (m == Mnemonic.CMP) {
            int bits = opBits(ins, 0, ptrBits);
            int a = liftReadOperand(bi, line, ins, 0, bits, env, entryParams, stackCache, regSpAlias, sp, fp);
            int b = coerceBits(bi, rva, liftReadOperand(bi, line, ins, 1, bits, env, entryParams, stackCache, regSpAlias, sp, fp), bits);
            return new FlagState(Kind.SUB, a, b, bits);
        }
        if (m == Mnemonic.TEST) {
            int bits = opBits(ins, 0, ptrBits);
            int a = liftReadOperand(bi, line, ins, 0, bits, env, entryParams, stackCache, regSpAlias, sp, fp);
            int b = coerceBits(bi, rva, liftReadOperand(bi, line, ins, 1, bits, env, entryParams, stackCache, regSpAlias, sp, fp), bits);
            int masked = (a == b) ? a : emit(bi, rva, Kind.AND, bits, 0, null, a, b).id;
            return new FlagState(Kind.AND, masked, emitConst(bi, rva, bits, 0).id, bits);
        }

        // SETcc / CMOVcc
        String opName = line.op();
        if (opName.startsWith("set") && ins.getOpCount() == 1) {
            int cond = buildCondition(bi, rva, "j" + opName.substring(3), flags);
            int val = cond >= 0 ? emit(bi, rva, Kind.ZEXT, 8, 0, null, cond).id
                : ((opName.equals("setb") || opName.equals("setc") || opName.equals("setnae"))
                    ? emit(bi, rva, Kind.CARRY, 8, 0, "CF").id
                    : ((opName.equals("setnb") || opName.equals("setae") || opName.equals("setnc"))
                        ? emit(bi, rva, Kind.XOR, 8, 0, null, emit(bi, rva, Kind.CARRY, 8, 0, "CF").id, emitConst(bi, rva, 8, 1).id).id
                        : -1));
            if (val >= 0) {
                liftWriteOperand(bi, line, ins, 0, val, env, entryParams, stackCache, writtenSinceCall,
                    regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
                return flags;
            }
        }
        if (opName.startsWith("cmov") && ins.getOpCount() == 2) {
            int cond = buildCondition(bi, rva, "j" + opName.substring(4), flags);
            if (cond >= 0) {
                int bits = opBits(ins, 0, ptrBits);
                int cur = liftReadOperand(bi, line, ins, 0, bits, env, entryParams, stackCache, regSpAlias, sp, fp);
                int src = coerceBits(bi, rva, liftReadOperand(bi, line, ins, 1, bits, env, entryParams, stackCache, regSpAlias, sp, fp), bits);
                int sel = emit(bi, rva, Kind.SELECT, bits, 0, null, cond, src, cur).id;
                liftWriteOperand(bi, line, ins, 0, sel, env, entryParams, stackCache, writtenSinceCall,
                    regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
                return flags;
            }
        }

        // Unary ops
        if (m == Mnemonic.INC || m == Mnemonic.DEC) {
            int bits = opBits(ins, 0, ptrBits);
            int a = liftReadOperand(bi, line, ins, 0, bits, env, entryParams, stackCache, regSpAlias, sp, fp);
            int one = emitConst(bi, rva, bits, 1).id;
            int res = emit(bi, rva, m == Mnemonic.INC ? Kind.ADD : Kind.SUB, bits, 0, null, a, one).id;
            liftWriteOperand(bi, line, ins, 0, res, env, entryParams, stackCache, writtenSinceCall,
                regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            return new FlagState(Kind.AND, res, emitConst(bi, rva, bits, 0).id, bits);
        }
        if (m == Mnemonic.NOT || m == Mnemonic.NEG || m == Mnemonic.BSWAP) {
            int bits = opBits(ins, 0, ptrBits);
            int a = liftReadOperand(bi, line, ins, 0, bits, env, entryParams, stackCache, regSpAlias, sp, fp);
            Kind k = m == Mnemonic.NOT ? Kind.NOT : (m == Mnemonic.NEG ? Kind.NEG : Kind.BSWAP);
            int res = emit(bi, rva, k, bits, 0, null, a).id;
            liftWriteOperand(bi, line, ins, 0, res, env, entryParams, stackCache, writtenSinceCall,
                regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            return m == Mnemonic.NEG ? new FlagState(Kind.SUB, emitConst(bi, rva, bits, 0).id, a, bits) : flags;
        }
        // Integer DIV / IDIV / 1-op MUL & IMUL
        if ((m == Mnemonic.DIV || m == Mnemonic.IDIV) && ins.getOpCount() == 1) {
            int bits = opBits(ins, 0, 32);
            int regA = bits == 64 ? Register.RAX : (bits == 32 ? Register.EAX : Register.AX);
            int regD = bits == 64 ? Register.RDX : (bits == 32 ? Register.EDX : Register.DX);
            int dividend = readReg(bi, rva, regA, env, entryParams);
            int divisor = coerceBits(bi, rva, liftReadOperand(bi, line, ins, 0, bits, env, entryParams, stackCache, regSpAlias, sp, fp), bits);
            int q = emit(bi, rva, m == Mnemonic.IDIV ? Kind.SDIV : Kind.UDIV, bits, 0, null, dividend, divisor).id;
            int rem = emit(bi, rva, m == Mnemonic.IDIV ? Kind.SREM : Kind.UREM, bits, 0, null, dividend, divisor).id;
            writeReg(bi, rva, regA, q, env, entryParams);
            writeReg(bi, rva, regD, rem, env, entryParams);
            writtenSinceCall.add("rax"); writtenSinceCall.add("rdx");
            return null;
        }
        if ((m == Mnemonic.MUL || m == Mnemonic.IMUL) && ins.getOpCount() == 1) {
            int bits = opBits(ins, 0, 32);
            int regA = bits == 64 ? Register.RAX : (bits == 32 ? Register.EAX : Register.AX);
            int regD = bits == 64 ? Register.RDX : (bits == 32 ? Register.EDX : Register.DX);
            int a = readReg(bi, rva, regA, env, entryParams);
            int b = coerceBits(bi, rva, liftReadOperand(bi, line, ins, 0, bits, env, entryParams, stackCache, regSpAlias, sp, fp), bits);
            int prod = emit(bi, rva, Kind.MUL, bits, 0, null, a, b).id;
            int hi = emit(bi, rva, m == Mnemonic.IMUL ? Kind.MULHI_S : Kind.MULHI_U, bits, 0, null, a, b).id;
            writeReg(bi, rva, regA, prod, env, entryParams);
            writeReg(bi, rva, regD, hi, env, entryParams);
            writtenSinceCall.add("rax");
            writtenSinceCall.add("rdx");
            return null;
        }
        // Bit test & modify (BT, BTS, BTR, BTC — heavy in VMProtect / Themida mutation!)
        if ((m == Mnemonic.BT || m == Mnemonic.BTS || m == Mnemonic.BTR || m == Mnemonic.BTC) && ins.getOpCount() == 2) {
            int bits = opBits(ins, 0, ptrBits);
            int a = liftReadOperand(bi, line, ins, 0, bits, env, entryParams, stackCache, regSpAlias, sp, fp);
            int b = coerceBits(bi, rva, liftReadOperand(bi, line, ins, 1, bits, env, entryParams, stackCache, regSpAlias, sp, fp), bits);
            int bMask = emitConst(bi, rva, bits, bits - 1L).id;
            int idx = emit(bi, rva, Kind.AND, bits, 0, null, b, bMask).id;
            int one = emitConst(bi, rva, bits, 1).id;
            int bitMask = emit(bi, rva, Kind.SHL, bits, 0, null, one, idx).id;
            if (m != Mnemonic.BT) {
                int res = switch (m) {
                    case Mnemonic.BTS -> emit(bi, rva, Kind.OR, bits, 0, null, a, bitMask).id;
                    case Mnemonic.BTR -> emit(bi, rva, Kind.AND, bits, 0, null, a, emit(bi, rva, Kind.NOT, bits, 0, null, bitMask).id).id;
                    default -> emit(bi, rva, Kind.XOR, bits, 0, null, a, bitMask).id;
                };
                liftWriteOperand(bi, line, ins, 0, res, env, entryParams, stackCache, writtenSinceCall,
                    regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            }
            int sh = emit(bi, rva, Kind.LSHR, bits, 0, null, a, idx).id;
            int bit = emit(bi, rva, Kind.AND, bits, 0, null, sh, one).id;
            return new FlagState(Kind.AND, bit, emitConst(bi, rva, bits, 0).id, bits);
        }
        // Carry-flag arithmetic (ADC / SBB) — pure SSA so dead VMP mutation junk is pruned by DCE!
        if ((m == Mnemonic.ADC || m == Mnemonic.SBB) && ins.getOpCount() == 2) {
            int bits = opBits(ins, 0, ptrBits);
            int a = liftReadOperand(bi, line, ins, 0, bits, env, entryParams, stackCache, regSpAlias, sp, fp);
            int b = coerceBits(bi, rva, liftReadOperand(bi, line, ins, 1, bits, env, entryParams, stackCache, regSpAlias, sp, fp), bits);
            int cf = emit(bi, rva, Kind.CARRY, bits, 0, "CF").id;
            Kind op = m == Mnemonic.ADC ? Kind.ADD : Kind.SUB;
            int t = emit(bi, rva, op, bits, 0, null, a, b).id;
            int res = emit(bi, rva, op, bits, 0, null, t, cf).id;
            liftWriteOperand(bi, line, ins, 0, res, env, entryParams, stackCache, writtenSinceCall,
                regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            return new FlagState(Kind.AND, res, emitConst(bi, rva, bits, 0).id, bits);
        }
        // Flag / CPU / FPU intrinsics (CLC/STC/CMC/CLD/STD/PAUSE/STMXCSR/LDMXCSR/RDTSC)
        if (m == Mnemonic.CLC || m == Mnemonic.STC || m == Mnemonic.CMC || m == Mnemonic.CLD || m == Mnemonic.STD || m == Mnemonic.PAUSE) {
            return flags;
        }
        if (m == Mnemonic.STMXCSR && ins.getOpCount() == 1) {
            int csr = emit(bi, rva, Kind.CALL, 32, -1, "_mm_getcsr").id;
            liftWriteOperand(bi, line, ins, 0, csr, env, entryParams, stackCache, writtenSinceCall,
                regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            return flags;
        }
        if (m == Mnemonic.LDMXCSR && ins.getOpCount() == 1) {
            int val = liftReadOperand(bi, line, ins, 0, 32, env, entryParams, stackCache, regSpAlias, sp, fp);
            emit(bi, rva, Kind.CALL, 0, -1, "_mm_setcsr", val);
            return flags;
        }
        if (m == Mnemonic.RDTSC || m == Mnemonic.RDTSCP) {
            int ts = emit(bi, rva, Kind.CALL, 64, -1, "__rdtsc").id;
            int lo = emit(bi, rva, Kind.TRUNC, 32, 0, null, ts).id;
            int hi = emit(bi, rva, Kind.TRUNC, 32, 0, null,
                emit(bi, rva, Kind.LSHR, 64, 0, null, ts, emitConst(bi, rva, 64, 32).id).id).id;
            writeReg(bi, rva, Register.EAX, lo, env, entryParams);
            writeReg(bi, rva, Register.EDX, hi, env, entryParams);
            writtenSinceCall.add("rax"); writtenSinceCall.add("rdx");
            return flags;
        }

        if ((m == Mnemonic.BSR || m == Mnemonic.BSF || m == Mnemonic.POPCNT || m == Mnemonic.TZCNT || m == Mnemonic.LZCNT)
                && ins.getOpCount() == 2) {
            int bits = opBits(ins, 0, 32);
            int src = liftReadOperand(bi, line, ins, 1, bits, env, entryParams, stackCache, regSpAlias, sp, fp);
            Kind k = switch (m) {
                case Mnemonic.BSR -> Kind.BSR;
                case Mnemonic.BSF -> Kind.BSF;
                case Mnemonic.POPCNT -> Kind.POPCNT;
                case Mnemonic.TZCNT -> Kind.TZCNT;
                default -> Kind.LZCNT;
            };
            int res = emit(bi, rva, k, bits, 0, null, src).id;
            liftWriteOperand(bi, line, ins, 0, res, env, entryParams, stackCache, writtenSinceCall,
                regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            return new FlagState(Kind.AND, src, emitConst(bi, rva, bits, 0).id, bits);
        }
        // Binary ALU / Shift / Rotate / IMUL / VEX VPXOR
        if (m == Mnemonic.VPXOR && ins.getOpCount() == 3) {
            int bits = opBits(ins, 0, 128);
            if (ins.getOpKind(1) == OpKind.REGISTER && ins.getOpKind(2) == OpKind.REGISTER
                    && ins.getOpRegister(1) == ins.getOpRegister(2)) {
                int z = emitConst(bi, rva, Math.min(bits, 64), 0).id;
                liftWriteOperand(bi, line, ins, 0, z, env, entryParams, stackCache, writtenSinceCall,
                    regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
                return flags;
            }
            int a = liftReadOperand(bi, line, ins, 1, Math.min(bits, 64), env, entryParams, stackCache, regSpAlias, sp, fp);
            int b = liftReadOperand(bi, line, ins, 2, Math.min(bits, 64), env, entryParams, stackCache, regSpAlias, sp, fp);
            int res = emit(bi, rva, Kind.XOR, Math.min(bits, 64), 0, null, a, b).id;
            liftWriteOperand(bi, line, ins, 0, res, env, entryParams, stackCache, writtenSinceCall,
                regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            return flags;
        }
        Kind binKind = switch (m) {
            case Mnemonic.ADD -> Kind.ADD;
            case Mnemonic.SUB -> Kind.SUB;
            case Mnemonic.AND -> Kind.AND;
            case Mnemonic.OR -> Kind.OR;
            case Mnemonic.XOR, Mnemonic.PXOR, Mnemonic.XORPS, Mnemonic.XORPD -> Kind.XOR;
            case Mnemonic.SHL, Mnemonic.SAL -> Kind.SHL;
            case Mnemonic.SHR -> Kind.LSHR;
            case Mnemonic.SAR -> Kind.ASHR;
            case Mnemonic.ROL -> Kind.ROL;
            case Mnemonic.ROR -> Kind.ROR;
            case Mnemonic.IMUL -> Kind.MUL;
            default -> null;
        };
        if (binKind != null) {
            // Skip pure stack frame allocation/deallocation `sub rsp/esp, imm` / `add rsp/esp, imm`
            if ((binKind == Kind.SUB || binKind == Kind.ADD) && ins.getOpCount() == 2
                    && ins.getOp0Kind() == OpKind.REGISTER && isSpReg(ins.getOp0Register())
                    && ins.getOp1Kind() != OpKind.REGISTER && ins.getOp1Kind() != OpKind.MEMORY) {
                return flags;
            }
            int bits = opBits(ins, 0, ptrBits);
            if (binKind == Kind.XOR && ins.getOpCount() == 2
                    && ins.getOp0Kind() == OpKind.REGISTER && ins.getOp1Kind() == OpKind.REGISTER
                    && ins.getOp0Register() == ins.getOp1Register()) {
                int z = emitConst(bi, rva, bits, 0).id;
                liftWriteOperand(bi, line, ins, 0, z, env, entryParams, stackCache, writtenSinceCall,
                    regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
                return new FlagState(Kind.AND, z, z, bits);
            }
            if (m == Mnemonic.IMUL && ins.getOpCount() == 3) {
                int a = coerceBits(bi, rva, liftReadOperand(bi, line, ins, 1, bits, env, entryParams, stackCache, regSpAlias, sp, fp), bits);
                int b = coerceBits(bi, rva, liftReadOperand(bi, line, ins, 2, bits, env, entryParams, stackCache, regSpAlias, sp, fp), bits);
                int res = emit(bi, rva, Kind.MUL, bits, 0, null, a, b).id;
                liftWriteOperand(bi, line, ins, 0, res, env, entryParams, stackCache, writtenSinceCall,
                    regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
                return null;
            }
            if (ins.getOpCount() == 2) {
                int a = liftReadOperand(bi, line, ins, 0, bits, env, entryParams, stackCache, regSpAlias, sp, fp);
                int b = coerceBits(bi, rva, liftReadOperand(bi, line, ins, 1, bits, env, entryParams, stackCache, regSpAlias, sp, fp), bits);
                // Enforce exact x86-64 shift/rotate count masking on constants (fixes VMP `<< 0x64` / `>> 0x44`!)
                if ((binKind == Kind.SHL || binKind == Kind.LSHR || binKind == Kind.ASHR
                        || binKind == Kind.ROL || binKind == Kind.ROR) && all.get(b).kind == Kind.CONST) {
                    long cntMask = (binKind == Kind.ROL || binKind == Kind.ROR)
                        ? (bits - 1L) : (bits == 64 ? 63L : 31L);
                    b = emitConst(bi, rva, bits, all.get(b).imm & cntMask).id;
                }
                int res = emit(bi, rva, binKind, bits, 0, null, a, b).id;
                liftWriteOperand(bi, line, ins, 0, res, env, entryParams, stackCache, writtenSinceCall,
                    regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
                if (binKind == Kind.SUB) return new FlagState(Kind.SUB, a, b, bits, res);
                if (binKind == Kind.ADD || binKind == Kind.AND || binKind == Kind.OR || binKind == Kind.XOR) {
                    return new FlagState(Kind.AND, res, emitConst(bi, rva, bits, 0).id, bits);
                }
                return null;
            }
        }

        // XCHG / XADD / CMPXCHG (atomic lock-prefixed & scalar exchange instructions)
        if (m == Mnemonic.XCHG && ins.getOpCount() == 2) {
            int bits = opBits(ins, 0, ptrBits);
            int a = liftReadOperand(bi, line, ins, 0, bits, env, entryParams, stackCache, regSpAlias, sp, fp);
            int b = liftReadOperand(bi, line, ins, 1, bits, env, entryParams, stackCache, regSpAlias, sp, fp);
            liftWriteOperand(bi, line, ins, 0, b, env, entryParams, stackCache, writtenSinceCall,
                regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            liftWriteOperand(bi, line, ins, 1, a, env, entryParams, stackCache, writtenSinceCall,
                regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            return flags;
        }
        if (m == Mnemonic.XADD && ins.getOpCount() == 2) {
            int bits = opBits(ins, 0, ptrBits);
            int oldDst = liftReadOperand(bi, line, ins, 0, bits, env, entryParams, stackCache, regSpAlias, sp, fp);
            int src = coerceBits(bi, rva, liftReadOperand(bi, line, ins, 1, bits, env, entryParams, stackCache, regSpAlias, sp, fp), bits);
            int sum = emit(bi, rva, Kind.ADD, bits, 0, null, oldDst, src).id;
            liftWriteOperand(bi, line, ins, 0, sum, env, entryParams, stackCache, writtenSinceCall,
                regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            liftWriteOperand(bi, line, ins, 1, oldDst, env, entryParams, stackCache, writtenSinceCall,
                regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            return new FlagState(Kind.AND, sum, emitConst(bi, rva, bits, 0).id, bits);
        }
        if (m == Mnemonic.CMPXCHG && ins.getOpCount() == 2) {
            int bits = opBits(ins, 0, ptrBits);
            int accReg = bits == 64 ? Register.RAX : (bits == 32 ? Register.EAX : (bits == 16 ? Register.AX : Register.AL));
            int acc = readReg(bi, rva, accReg, env, entryParams);
            int oldDst = liftReadOperand(bi, line, ins, 0, bits, env, entryParams, stackCache, regSpAlias, sp, fp);
            int src = coerceBits(bi, rva, liftReadOperand(bi, line, ins, 1, bits, env, entryParams, stackCache, regSpAlias, sp, fp), bits);
            int eq = emit(bi, rva, Kind.EQ, 1, 0, null, acc, oldDst).id;
            int nextDst = emit(bi, rva, Kind.SELECT, bits, 0, null, eq, src, oldDst).id;
            int nextAcc = emit(bi, rva, Kind.SELECT, bits, 0, null, eq, acc, oldDst).id;
            liftWriteOperand(bi, line, ins, 0, nextDst, env, entryParams, stackCache, writtenSinceCall,
                regSpAlias, outgoingStackArgs, outgoingStoreIds, sp, fp);
            writeReg(bi, rva, accReg, nextAcc, env, entryParams);
            writtenSinceCall.add("rax");
            return new FlagState(Kind.SUB, acc, oldDst, bits);
        }

        // Fallback: preserve exact assembly as an explicit ASM SSA node.
        emit(bi, rva, Kind.ASM, 0, 0, line.asm());
        stackCache.clear();
        return null;
    }

    private static int stIndex(int reg) {
        return (reg >= Register.ST0 && reg <= Register.ST7) ? (reg - Register.ST0) : -1;
    }

    private void fpuPush(Map<String, Integer> env, int valId) {
        for (int i = 7; i >= 1; i--) {
            Integer prev = env.get("st" + (i - 1));
            if (prev != null) env.put("st" + i, prev);
            else env.remove("st" + i);
        }
        env.put("st0", valId);
    }

    private void fpuPop(Map<String, Integer> env) {
        for (int i = 0; i < 7; i++) {
            Integer next = env.get("st" + (i + 1));
            if (next != null) env.put("st" + i, next);
            else env.remove("st" + i);
        }
        env.remove("st7");
    }

    private int fpuRead(int bi, long rva, int idx, Map<String, Integer> env, Map<String, Integer> entryParams) {
        String key = "st" + Math.clamp(idx, 0, 7);
        Integer v = env.get(key);
        if (v != null) return v;
        int p = entryParams.computeIfAbsent(key, k -> {
            liveInRegs.add(k);
            Inst node = emit(0, entryRva, Kind.PARAM, 64, 0, k);
            node.isFloat = true;
            return node.id;
        });
        env.put(key, p);
        return p;
    }

    private int liftX87MemFloatRead(int bi, Listing.Line line, Instruction ins, int opIdx,
                                    Map<String, Integer> env, Map<String, Integer> entryParams,
                                    Map<Long, Integer> stackCache, Map<String, Long> regSpAlias, Long sp, Long fp) {
        int memB = memSizeBits(ins.getMemorySize(), 64);
        int fb = (memB == 32) ? 32 : 64;
        int v = liftFloatRead(bi, line, ins, opIdx, fb, env, entryParams, stackCache, regSpAlias, sp, fp);
        return fb == 32 ? emit(bi, line.rva(), Kind.F2F, 64, 0, null, v).id : v;
    }

    private int liftX87MemIntRead(int bi, Listing.Line line, Instruction ins, int opIdx,
                                  Map<String, Integer> env, Map<String, Integer> entryParams,
                                  Map<Long, Integer> stackCache, Map<String, Long> regSpAlias, Long sp, Long fp) {
        int mb = Math.max(16, Math.min(64, memSizeBits(ins.getMemorySize(), 32)));
        int iv = liftReadOperand(bi, line, ins, opIdx, mb, env, entryParams, stackCache, regSpAlias, sp, fp);
        return emit(bi, line.rva(), Kind.I2F, 64, 0, null, iv).id;
    }

    private boolean tryLiftX87(int bi, Listing.Line line, Instruction ins, int m,
                               Map<String, Integer> env, Map<String, Integer> entryParams,
                               Map<Long, Integer> stackCache, Map<String, Long> regSpAlias,
                               Long sp, Long fp, FlagState[] flagsOut) {
        long rva = line.rva();
        switch (m) {
            case Mnemonic.FNOP, Mnemonic.WAIT, Mnemonic.FNCLEX, Mnemonic.FCLEX -> { return true; }
            case Mnemonic.FINCSTP -> { fpuPop(env); return true; }
            case Mnemonic.FDECSTP -> { fpuPush(env, emit(bi, rva, Kind.FCONST, 64, 0L, null).id); return true; }
            case Mnemonic.FFREE -> {
                int si = ins.getOpCount() >= 1 && ins.getOp0Kind() == OpKind.REGISTER ? stIndex(ins.getOp0Register()) : 0;
                if (si >= 0) env.remove("st" + si);
                return true;
            }
            case Mnemonic.FLDZ -> { fpuPush(env, emit(bi, rva, Kind.FCONST, 64, Double.doubleToRawLongBits(0.0), null).id); return true; }
            case Mnemonic.FLD1 -> { fpuPush(env, emit(bi, rva, Kind.FCONST, 64, Double.doubleToRawLongBits(1.0), null).id); return true; }
            case Mnemonic.FLDPI -> { fpuPush(env, emit(bi, rva, Kind.FCONST, 64, Double.doubleToRawLongBits(Math.PI), null).id); return true; }
            case Mnemonic.FLDL2E -> { fpuPush(env, emit(bi, rva, Kind.FCONST, 64, Double.doubleToRawLongBits(1.4426950408889634), null).id); return true; }
            case Mnemonic.FLDL2T -> { fpuPush(env, emit(bi, rva, Kind.FCONST, 64, Double.doubleToRawLongBits(3.321928094887362), null).id); return true; }
            case Mnemonic.FLDLG2 -> { fpuPush(env, emit(bi, rva, Kind.FCONST, 64, Double.doubleToRawLongBits(0.3010299956639812), null).id); return true; }
            case Mnemonic.FLDLN2 -> { fpuPush(env, emit(bi, rva, Kind.FCONST, 64, Double.doubleToRawLongBits(0.6931471805599453), null).id); return true; }
            case Mnemonic.FLD -> {
                if (ins.getOpCount() != 1) return false;
                int v = ins.getOp0Kind() == OpKind.REGISTER
                    ? fpuRead(bi, rva, Math.max(0, stIndex(ins.getOp0Register())), env, entryParams)
                    : liftX87MemFloatRead(bi, line, ins, 0, env, entryParams, stackCache, regSpAlias, sp, fp);
                fpuPush(env, v);
                return true;
            }
            case Mnemonic.FILD -> {
                if (ins.getOpCount() != 1 || ins.getOp0Kind() != OpKind.MEMORY) return false;
                fpuPush(env, liftX87MemIntRead(bi, line, ins, 0, env, entryParams, stackCache, regSpAlias, sp, fp));
                return true;
            }
            case Mnemonic.FST, Mnemonic.FSTP -> {
                if (ins.getOpCount() != 1) return false;
                int top = fpuRead(bi, rva, 0, env, entryParams);
                if (ins.getOp0Kind() == OpKind.REGISTER) {
                    int di = stIndex(ins.getOp0Register());
                    if (di >= 0) env.put("st" + di, top);
                } else if (ins.getOp0Kind() == OpKind.MEMORY) {
                    int fb = memSizeBits(ins.getMemorySize(), 64) == 32 ? 32 : 64;
                    int storeVal = fb == 32 ? emit(bi, rva, Kind.F2F, 32, 0, null, top).id : top;
                    int addr = liftMemAddr(bi, line, ins, env, entryParams, regSpAlias, sp, fp);
                    emit(bi, rva, Kind.STORE, fb, 0, null, addr, storeVal);
                    Long slot = resolveStackSlot(ins, sp, fp, regSpAlias);
                    if (slot != null) putStackCache(stackCache, slot, storeVal, fb);
                    else stackCache.clear();
                }
                if (m == Mnemonic.FSTP) fpuPop(env);
                return true;
            }
            case Mnemonic.FIST, Mnemonic.FISTP, Mnemonic.FISTTP -> {
                if (ins.getOpCount() != 1 || ins.getOp0Kind() != OpKind.MEMORY) return false;
                int top = fpuRead(bi, rva, 0, env, entryParams);
                int ib = Math.max(16, Math.min(64, memSizeBits(ins.getMemorySize(), 32)));
                int iv = emit(bi, rva, Kind.F2I, ib, 0, null, top).id;
                int addr = liftMemAddr(bi, line, ins, env, entryParams, regSpAlias, sp, fp);
                emit(bi, rva, Kind.STORE, ib, 0, null, addr, iv);
                Long slot = resolveStackSlot(ins, sp, fp, regSpAlias);
                if (slot != null) putStackCache(stackCache, slot, iv, ib);
                else stackCache.clear();
                if (m != Mnemonic.FIST) fpuPop(env);
                return true;
            }
            case Mnemonic.FCHS -> {
                int top = fpuRead(bi, rva, 0, env, entryParams);
                env.put("st0", emit(bi, rva, Kind.FNEG, 64, 0, null, top).id);
                return true;
            }
            case Mnemonic.FABS -> {
                int top = fpuRead(bi, rva, 0, env, entryParams);
                env.put("st0", emit(bi, rva, Kind.FABS, 64, 0, null, top).id);
                return true;
            }
            case Mnemonic.FSQRT -> {
                int top = fpuRead(bi, rva, 0, env, entryParams);
                env.put("st0", emit(bi, rva, Kind.FSQRT, 64, 0, null, top).id);
                return true;
            }
            case Mnemonic.FXCH -> {
                int di = ins.getOpCount() >= 1 && ins.getOp0Kind() == OpKind.REGISTER ? Math.max(1, stIndex(ins.getOp0Register())) : 1;
                int a = fpuRead(bi, rva, 0, env, entryParams);
                int b = fpuRead(bi, rva, di, env, entryParams);
                env.put("st0", b);
                env.put("st" + di, a);
                return true;
            }
            case Mnemonic.FADD, Mnemonic.FADDP, Mnemonic.FIADD,
                 Mnemonic.FSUB, Mnemonic.FSUBP, Mnemonic.FSUBR, Mnemonic.FSUBRP, Mnemonic.FISUB, Mnemonic.FISUBR,
                 Mnemonic.FMUL, Mnemonic.FMULP, Mnemonic.FIMUL,
                 Mnemonic.FDIV, Mnemonic.FDIVP, Mnemonic.FDIVR, Mnemonic.FDIVRP, Mnemonic.FIDIV, Mnemonic.FIDIVR -> {
                Kind op = switch (m) {
                    case Mnemonic.FADD, Mnemonic.FADDP, Mnemonic.FIADD -> Kind.FADD;
                    case Mnemonic.FMUL, Mnemonic.FMULP, Mnemonic.FIMUL -> Kind.FMUL;
                    case Mnemonic.FDIV, Mnemonic.FDIVP, Mnemonic.FDIVR, Mnemonic.FDIVRP, Mnemonic.FIDIV, Mnemonic.FIDIVR -> Kind.FDIV;
                    default -> Kind.FSUB;
                };
                boolean rev = m == Mnemonic.FSUBR || m == Mnemonic.FSUBRP || m == Mnemonic.FISUBR
                    || m == Mnemonic.FDIVR || m == Mnemonic.FDIVRP || m == Mnemonic.FIDIVR;
                boolean pop = m == Mnemonic.FADDP || m == Mnemonic.FSUBP || m == Mnemonic.FSUBRP
                    || m == Mnemonic.FMULP || m == Mnemonic.FDIVP || m == Mnemonic.FDIVRP;
                boolean intMem = m == Mnemonic.FIADD || m == Mnemonic.FISUB || m == Mnemonic.FISUBR
                    || m == Mnemonic.FIMUL || m == Mnemonic.FIDIV || m == Mnemonic.FIDIVR;
                int dstIdx = 0, lhs, rhs;
                if (ins.getOpCount() == 1 && ins.getOp0Kind() == OpKind.MEMORY) {
                    lhs = fpuRead(bi, rva, 0, env, entryParams);
                    rhs = intMem
                        ? liftX87MemIntRead(bi, line, ins, 0, env, entryParams, stackCache, regSpAlias, sp, fp)
                        : liftX87MemFloatRead(bi, line, ins, 0, env, entryParams, stackCache, regSpAlias, sp, fp);
                } else if (ins.getOpCount() == 2 && ins.getOp0Kind() == OpKind.REGISTER && ins.getOp1Kind() == OpKind.REGISTER) {
                    dstIdx = Math.max(0, stIndex(ins.getOp0Register()));
                    int srcIdx = Math.max(0, stIndex(ins.getOp1Register()));
                    lhs = fpuRead(bi, rva, dstIdx, env, entryParams);
                    rhs = fpuRead(bi, rva, srcIdx, env, entryParams);
                } else {
                    dstIdx = pop ? 1 : 0;
                    lhs = fpuRead(bi, rva, dstIdx, env, entryParams);
                    rhs = fpuRead(bi, rva, pop ? 0 : 1, env, entryParams);
                }
                int res = rev ? emit(bi, rva, op, 64, 0, null, rhs, lhs).id
                    : emit(bi, rva, op, 64, 0, null, lhs, rhs).id;
                env.put("st" + dstIdx, res);
                if (pop) fpuPop(env);
                return true;
            }
            case Mnemonic.FCOMI, Mnemonic.FCOMIP, Mnemonic.FUCOMI, Mnemonic.FUCOMIP -> {
                int rhsIdx = ins.getOpCount() >= 2 ? Math.max(0, stIndex(ins.getOp1Register()))
                    : (ins.getOpCount() == 1 ? Math.max(0, stIndex(ins.getOp0Register())) : 1);
                int lhs = fpuRead(bi, rva, 0, env, entryParams);
                int rhs = fpuRead(bi, rva, rhsIdx, env, entryParams);
                flagsOut[0] = new FlagState(Kind.FSUB, lhs, rhs, 64);
                if (m == Mnemonic.FCOMIP || m == Mnemonic.FUCOMIP) fpuPop(env);
                return true;
            }
            case Mnemonic.FCOM, Mnemonic.FCOMP, Mnemonic.FCOMPP, Mnemonic.FUCOM, Mnemonic.FUCOMP, Mnemonic.FUCOMPP -> {
                int lhs = fpuRead(bi, rva, 0, env, entryParams);
                int rhs;
                if (ins.getOpCount() >= 1 && ins.getOp0Kind() == OpKind.MEMORY) {
                    rhs = liftX87MemFloatRead(bi, line, ins, 0, env, entryParams, stackCache, regSpAlias, sp, fp);
                } else if (ins.getOpCount() >= 1 && ins.getOp0Kind() == OpKind.REGISTER) {
                    rhs = fpuRead(bi, rva, Math.max(0, stIndex(ins.getOp0Register())), env, entryParams);
                } else {
                    rhs = fpuRead(bi, rva, 1, env, entryParams);
                }
                fpuCmpLhs = lhs;
                fpuCmpRhs = rhs;
                if (m == Mnemonic.FCOMP || m == Mnemonic.FUCOMP) fpuPop(env);
                else if (m == Mnemonic.FCOMPP || m == Mnemonic.FUCOMPP) { fpuPop(env); fpuPop(env); }
                return true;
            }
            case Mnemonic.FNSTSW, Mnemonic.FSTSW -> { return true; }
            case Mnemonic.SAHF -> {
                if (fpuCmpLhs >= 0 && fpuCmpRhs >= 0) {
                    flagsOut[0] = new FlagState(Kind.FSUB, fpuCmpLhs, fpuCmpRhs, 64);
                    return true;
                }
                return false;
            }
            default -> { return false; }
        }
    }

    private int liftFloatRead(int bi, Listing.Line line, Instruction ins, int opIndex, int floatBits,
                              Map<String, Integer> env, Map<String, Integer> entryParams,
                              Map<Long, Integer> stackCache, Map<String, Long> regSpAlias, Long sp, Long fp) {
        int kind = ins.getOpKind(opIndex);
        if (kind == OpKind.REGISTER) {
            int reg = ins.getOpRegister(opIndex);
            String canon = canonicalReg(reg);
            Integer cur = env.get(canon);
            if (cur == null) {
                cur = entryParams.computeIfAbsent(canon, k -> {
                    liveInRegs.add(k);
                    Inst p = emit(0, entryRva, Kind.PARAM, floatBits, 0, k);
                    p.isFloat = true;
                    return p.id;
                });
                env.put(canon, cur);
            }
            Inst curNode = all.get(cur);
            if (curNode.kind == Kind.CONST && curNode.imm == 0L) {
                return emit(bi, line.rva(), Kind.FCONST, floatBits, 0L, null).id;
            }
            if (curNode.kind == Kind.LOAD && curNode.bits == 128 && curNode.args.length == 1) {
                Inst ga = all.get(curNode.args[0]);
                if (ga.kind == Kind.GLOBAL_ADDR) {
                    var sec = image.sectionAt(ga.imm);
                    if (sec != null && !sec.executable() && !sec.writable()) {
                        int raw = image.rawOffset(ga.imm, floatBits / 8);
                        if (raw >= 0) {
                            var bb = java.nio.ByteBuffer.wrap(image.data()).order(java.nio.ByteOrder.LITTLE_ENDIAN);
                            long bits = floatBits == 32 ? Integer.toUnsignedLong(bb.getInt(raw)) : bb.getLong(raw);
                            return emit(bi, line.rva(), Kind.FCONST, floatBits, bits, null).id;
                        }
                    }
                }
            }
            curNode.isFloat = true;
            return cur;
        }
        if (kind == OpKind.MEMORY) {
            // Read constant float/double directly from .rdata when RIP-relative!
            if (line.relative() != -1) {
                var sec = image.sectionAt(line.relative());
                if (sec != null && !sec.executable() && !sec.writable()) {
                    int raw = image.rawOffset(line.relative(), floatBits / 8);
                    if (raw >= 0) {
                        var bb = java.nio.ByteBuffer.wrap(image.data()).order(java.nio.ByteOrder.LITTLE_ENDIAN);
                        long bits = floatBits == 32 ? Integer.toUnsignedLong(bb.getInt(raw)) : bb.getLong(raw);
                        return emit(bi, line.rva(), Kind.FCONST, floatBits, bits, null).id;
                    }
                }
            }
            Long slot = resolveStackSlot(ins, sp, fp, regSpAlias);
            if (slot != null && stackCache.containsKey(slot)) {
                int cached = stackCache.get(slot);
                if (all.get(cached).bits == floatBits && all.get(cached).isFloat) return cached;
            }
            if (ptrBits == 64 && slot != null && slot >= 0x28 && slot <= 0x48 && (slot & 7) == 0
                    && !stackCache.containsKey(slot) && !isAnyByteWritten(slot, floatBits)) {
                int argNum = (int) ((slot - 0x28) / 8) + 5;
                String pName = "arg" + argNum;
                return entryParams.computeIfAbsent(pName, k -> {
                    liveInRegs.add(k);
                    Inst p = emit(0, entryRva, Kind.PARAM, floatBits, 0, k);
                    p.isFloat = true;
                    return p.id;
                });
            }
            int addr = liftMemAddr(bi, line, ins, env, entryParams, regSpAlias, sp, fp);
            Inst ld = emit(bi, line.rva(), Kind.LOAD, floatBits, 0, null, addr);
            ld.isFloat = true;
            return ld.id;
        }
        return emit(bi, line.rva(), Kind.FCONST, floatBits, 0L, null).id;
    }

    private void liftFloatWrite(int bi, Listing.Line line, Instruction ins, int opIndex, int valId, int floatBits,
                                Map<String, Integer> env, Map<String, Integer> entryParams,
                                Map<Long, Integer> stackCache, Set<String> writtenSinceCall,
                                Map<String, Long> regSpAlias, Map<Long, Integer> outgoingStackArgs,
                                Map<Long, Integer> outgoingStoreIds, Long sp, Long fp) {
        all.get(valId).isFloat = true;
        int kind = ins.getOpKind(opIndex);
        if (kind == OpKind.REGISTER) {
            String canon = canonicalReg(ins.getOpRegister(opIndex));
            env.put(canon, valId);
            writtenSinceCall.add(canon);
        } else if (kind == OpKind.MEMORY) {
            int addr = liftMemAddr(bi, line, ins, env, entryParams, regSpAlias, sp, fp);
            Inst st = emit(bi, line.rva(), Kind.STORE, floatBits, 0, null, addr, valId);
            st.isFloat = true;
            Long slot = resolveStackSlot(ins, sp, fp, regSpAlias);
            if (slot != null) putStackCache(stackCache, slot, valId, floatBits);
            else stackCache.clear();
        }
    }

    private void detectVTableCall(Instruction ins, Map<String, Integer> env, Inst call) {
        if (ins.getOpCount() < 1) return;
        if (ins.getOp0Kind() == OpKind.MEMORY && ins.getMemoryBase() != Register.NONE && ins.getMemoryIndex() == Register.NONE) {
            Integer vtId = env.get(canonicalReg(ins.getMemoryBase()));
            if (vtId != null && vtId >= 0 && vtId < all.size()) {
                Inst vt = all.get(vtId);
                if (vt.kind == Kind.LOAD && vt.args.length == 1) {
                    Inst obj = all.get(vt.args[0]);
                    call.vtableSlotOff = ins.getMemoryDisplacement64();
                    if (obj.kind == Kind.PARAM) call.vtableThisReg = obj.text;
                }
            }
        } else if (ins.getOp0Kind() == OpKind.REGISTER) {
            Integer fnId = env.get(canonicalReg(ins.getOp0Register()));
            if (fnId != null && fnId >= 0 && fnId < all.size()) {
                Inst fn = all.get(fnId);
                if (fn.kind == Kind.LOAD && fn.args.length == 1) {
                    Inst addr = all.get(fn.args[0]);
                    int vtId = -1;
                    long off = 0;
                    if (addr.kind == Kind.LOAD) {
                        vtId = addr.id;
                    } else if (addr.kind == Kind.ADD && addr.args.length == 2) {
                        Inst l = all.get(addr.args[0]), r = all.get(addr.args[1]);
                        if (l.kind == Kind.LOAD && r.kind == Kind.CONST) { vtId = l.id; off = r.imm; }
                    }
                    if (vtId >= 0) {
                        Inst vt = all.get(vtId);
                        if (vt.args.length == 1) {
                            Inst obj = all.get(vt.args[0]);
                            call.vtableSlotOff = off;
                            if (obj.kind == Kind.PARAM) call.vtableThisReg = obj.text;
                        }
                    }
                }
            }
        }
    }

    private List<Integer> collectCallArgs32(int bi, long rva, AbiAnalyzer.AbiInfo abi,
                                            Map<String, Integer> env, Map<String, Integer> entryParams,
                                            Set<String> writtenSinceCall, Map<Long, Integer> outgoingStackArgs,
                                            Map<Long, Integer> outgoingStoreIds, Long sp) {
        List<Integer> callArgs = new ArrayList<>();
        if (abi != null && abi.known()) {
            int mask = abi.argRegMask();
            if ((mask & 1) != 0) {
                Integer v = env.get("rcx");
                if (v == null && bi == 0) v = readReg(bi, rva, Register.ECX, env, entryParams);
                if (v != null) callArgs.add(v);
            }
            if ((mask & 2) != 0) {
                Integer v = env.get("rdx");
                if (v == null && bi == 0) v = readReg(bi, rva, Register.EDX, env, entryParams);
                if (v != null) callArgs.add(v);
            }
            if (sp != null) {
                for (int s = 0; s < abi.stackArgs(); s++) {
                    long slot = sp + s * 4L;
                    Integer sv = outgoingStackArgs.get(slot);
                    if (sv != null) {
                        callArgs.add(sv);
                        Integer stId = outgoingStoreIds.get(slot);
                        if (stId != null) outgoingArgStoreIds.add(stId);
                    }
                }
            }
        } else if (sp != null) {
            for (int s = 0; s < 6; s++) {
                long slot = sp + s * 4L;
                Integer sv = outgoingStackArgs.get(slot);
                if (sv == null) break;
                callArgs.add(sv);
                Integer stId = outgoingStoreIds.get(slot);
                if (stId != null) outgoingArgStoreIds.add(stId);
            }
        }
        return callArgs;
    }

    private List<Integer> collectCallArgs(int bi, long rva, AbiAnalyzer.AbiInfo abi, boolean isInternal,
                                          Map<String, Integer> env, Map<String, Integer> entryParams,
                                          Set<String> writtenSinceCall, Map<Long, Integer> outgoingStackArgs,
                                          Map<Long, Integer> outgoingStoreIds) {
        List<Integer> callArgs = new ArrayList<>();
        if (ptrBits != 64) return callArgs;
        String[] argRegs = sysV64
            ? new String[]{"rdi", "rsi", "rdx", "rcx", "r8", "r9"}
            : new String[]{"rcx", "rdx", "r8", "r9"};
        String[] xRegs = sysV64
            ? new String[]{"xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7"}
            : new String[]{"xmm0", "xmm1", "xmm2", "xmm3"};
        long outStkBase = sysV64 ? 0x0L : 0x20L;
        if (abi != null && abi.known()) {
            int mask = abi.argRegMask();
            for (int k = 0; k < argRegs.length; k++) {
                if ((mask & (1 << k)) == 0) continue;
                boolean useXmm = k < abi.xmmArgSlots().length && abi.xmmArgSlots()[k];
                String regName = useXmm ? xRegs[k] : argRegs[k];
                Integer v = env.get(regName);
                if (v == null) v = readReg(bi, rva, regCodeFor(regName), env, entryParams);
                callArgs.add(v);
            }
            for (int s = 0; s < abi.stackArgs(); s++) {
                long off = outStkBase + s * 8L;
                Integer sv = outgoingStackArgs.get(off);
                if (sv != null) {
                    callArgs.add(sv);
                    Integer stId = outgoingStoreIds.get(off);
                    if (stId != null) outgoingArgStoreIds.add(stId);
                }
            }
            if (isInternal && !abi.customRegArgs().isEmpty()) {
                for (String cr : abi.customRegArgs()) {
                    Integer v = env.get(cr);
                    if (v == null) v = readReg(bi, rva, regCodeFor(cr), env, entryParams);
                    callArgs.add(v);
                }
            }
        } else {
            for (int k = 0; k < argRegs.length; k++) {
                if (writtenSinceCall.contains(argRegs[k]) && env.containsKey(argRegs[k])) {
                    callArgs.add(env.get(argRegs[k]));
                } else if (k < xRegs.length && writtenSinceCall.contains(xRegs[k]) && env.containsKey(xRegs[k])) {
                    callArgs.add(env.get(xRegs[k]));
                } else {
                    break;
                }
            }
        }
        return callArgs;
    }

    private int inferSwitchIndex(Flow.Block blk, Map<String, Integer> env) {
        var rows = blk.lines();
        for (int i = rows.size() - 2; i >= 0; i--) {
            Instruction ins = rows.get(i).insn();
            if (ins == null) continue;
            if ((ins.getMnemonic() == Mnemonic.MOV || ins.getMnemonic() == Mnemonic.MOVSXD)
                    && ins.getOpCount() == 2 && ins.getOp1Kind() == OpKind.MEMORY
                    && ins.getMemoryIndex() != Register.NONE) {
                Integer v = env.get(canonicalReg(ins.getMemoryIndex()));
                if (v != null) return v;
            }
        }
        return -1;
    }

    private static int regCodeFor(String canon) {
        return switch (canon) {
            case "rdi" -> Register.RDI;
            case "rsi" -> Register.RSI;
            case "rcx" -> Register.RCX;
            case "rdx" -> Register.RDX;
            case "r8" -> Register.R8;
            case "r9" -> Register.R9;
            case "rbx" -> Register.RBX;
            case "rbp" -> Register.RBP;
            case "r12" -> Register.R12;
            case "r13" -> Register.R13;
            case "r14" -> Register.R14;
            case "r15" -> Register.R15;
            case "xmm0" -> Register.XMM0;
            case "xmm1" -> Register.XMM1;
            case "xmm2" -> Register.XMM2;
            case "xmm3" -> Register.XMM3;
            case "xmm4" -> Register.XMM4;
            case "xmm5" -> Register.XMM5;
            case "xmm6" -> Register.XMM6;
            case "xmm7" -> Register.XMM7;
            default -> Register.RAX;
        };
    }

    /**
     * Sound mem2reg pass: forward stores to loads and eliminate dead spills for non-escaped stack temporaries
     * (slots whose address is never passed to calls or escaped into pointer arithmetic, and not inside escaped structs).
     */
    private void promoteNonEscapedStackSlots() {
        // 1. Prune outgoing stack-arg stores that were already folded directly into CALL args!
        for (int stId : outgoingArgStoreIds) {
            if (stId >= 0 && stId < all.size()) all.get(stId).dead = true;
        }

        // 2. Find all escaped stack slots (used by anything other than direct LOAD/STORE arg[0]).
        TreeSet<Long> escapedBases = new TreeSet<>();
        TreeSet<Long> frameBoundaries = new TreeSet<>();
        frameBoundaries.add(0L);
        for (var inst : all) {
            if (inst.dead) continue;
            for (int k = 0; k < inst.args.length; k++) {
                int a = inst.args[k];
                if (a < 0 || a >= all.size()) continue;
                var node = all.get(a);
                if (node.kind == Kind.STACK_ADDR) {
                    boolean directMem = (inst.kind == Kind.LOAD || inst.kind == Kind.STORE) && k == 0;
                    if (!directMem) {
                        escapedBases.add(node.imm);
                        frameBoundaries.add(node.imm);
                    }
                }
            }
            // Stack cookie slots (MSVC /GS `g_cookie ^ rsp` or Linux `fs:[0x28]`) delimit local struct objects below them
            if (inst.kind == Kind.STORE && inst.args.length == 2) {
                var addr = all.get(inst.args[0]);
                var val = all.get(inst.args[1]);
                if (addr.kind == Kind.STACK_ADDR && (val.kind == Kind.GS_LOAD
                        || (val.kind == Kind.XOR && val.args.length == 2
                            && ("rsp".equals(all.get(val.args[0]).text) || "rsp".equals(all.get(val.args[1]).text))))) {
                    frameBoundaries.add(addr.imm);
                }
            }
        }
        // Protect each escaped base + its full object span [eb, nextBoundary) (e.g. 32B MSVC std::string, structs, arrays)
        Set<Long> protectedSlots = new HashSet<>(escapedBases);
        for (long eb : escapedBases) {
            long p = eb;
            while (stackSlots.contains(p)) { protectedSlots.add(p); p++; }
            Long nextB = frameBoundaries.higher(eb);
            long upper = nextB != null ? Math.min(eb + 0x200L, nextB) : (eb + 0x40L);
            for (long slot : stackSlots) {
                if (slot >= eb && slot < upper) protectedSlots.add(slot);
            }
        }
        long minEscaped = escapedBases.isEmpty() ? Long.MAX_VALUE : escapedBases.first();

        // 3. Forward stores to loads across blocks (single-predecessor propagation) for non-protected slots
        List<Integer> replace = new ArrayList<>(all.size());
        for (int i = 0; i < all.size(); i++) replace.add(i);
        var preds = flow.predecessors();
        List<Map<Long, Integer>> outSlots = new ArrayList<>(blocks.size());
        for (int i = 0; i < blocks.size(); i++) outSlots.add(new HashMap<>());

        List<long[]> remainingLoadedIntervals = new ArrayList<>();
        for (int bi = 0; bi < blocks.size(); bi++) {
            Map<Long, Integer> cur = new HashMap<>();
            var ps = preds.get(bi);
            if (ps.size() == 1 && ps.getFirst() < bi) cur.putAll(outSlots.get(ps.getFirst()));
            for (var inst : blocks.get(bi).insts) {
                if (inst.dead) continue;
                for (int k = 0; k < inst.args.length; k++) inst.args[k] = resolve(replace, inst.args[k]);
                if (inst.callTargetId >= 0) inst.callTargetId = resolve(replace, inst.callTargetId);
                if (inst.kind == Kind.STORE && inst.args.length == 2) {
                    var addr = all.get(inst.args[0]);
                    if (addr.kind == Kind.STACK_ADDR) {
                        int wBytes = Math.max(1, inst.bits / 8);
                        cur.entrySet().removeIf(e -> intervalsOverlap(
                            e.getKey(), Math.max(1, all.get(e.getValue()).bits / 8), addr.imm, wBytes));
                        if (!protectedSlots.contains(addr.imm)) {
                            cur.put(addr.imm, inst.args[1]);
                        }
                    } else {
                        cur.clear();
                    }
                } else if (inst.kind == Kind.CALL || inst.kind == Kind.TAIL_CALL) {
                    // Soundness barrier: a callee can mutate any stack object at or above any escaped stack address!
                    if (minEscaped != Long.MAX_VALUE) {
                        cur.entrySet().removeIf(e -> e.getKey() >= minEscaped);
                    }
                } else if (inst.kind == Kind.ASM) {
                    cur.clear();
                } else if (inst.kind == Kind.LOAD && inst.args.length == 1) {
                    var addr = all.get(inst.args[0]);
                    if (addr.kind == Kind.STACK_ADDR) {
                        int lBytes = Math.max(1, inst.bits / 8);
                        Integer v = !protectedSlots.contains(addr.imm) ? cur.get(addr.imm) : null;
                        if (v != null && all.get(v).bits == inst.bits && setReplace(replace, inst.id, v)) {
                            inst.dead = true;
                        } else {
                            remainingLoadedIntervals.add(new long[]{addr.imm, lBytes});
                        }
                    }
                }
            }
            outSlots.set(bi, cur);
        }

        // Apply load replacements everywhere (including PHIs)
        for (var inst : all) {
            if (inst.dead) continue;
            for (int k = 0; k < inst.args.length; k++) inst.args[k] = resolve(replace, inst.args[k]);
            if (inst.callTargetId >= 0) inst.callTargetId = resolve(replace, inst.callTargetId);
        }

        // 4. Partial-Overlap Dead Store Elimination (Tickling VMP Part 3) + Intra-Block Memory Coalescing
        runMemoryCoalescingAndPartialDse(protectedSlots, remainingLoadedIntervals);

        // 5. Eliminate dead stores to non-escaped slots whose byte interval overlaps ZERO remaining loads (and aren't user-renamed or SEH -2)
        for (var inst : all) {
            if (inst.dead || inst.kind != Kind.STORE || inst.args.length != 2) continue;
            var addr = all.get(inst.args[0]);
            if (addr.kind != Kind.STACK_ADDR) continue;
            int wBytes = Math.max(1, inst.bits / 8);
            boolean liveStore = protectedSlots.contains(addr.imm);
            if (!liveStore) {
                for (long[] li : remainingLoadedIntervals) {
                    if (intervalsOverlap(addr.imm, wBytes, li[0], (int) li[1])) { liveStore = true; break; }
                }
            }
            if (liveStore) continue;
            if (localNames.containsKey(Effects.slotName(addr.imm))) continue;
            var val = all.get(inst.args[1]);
            if (val.kind == Kind.CONST && val.imm == -2L) continue; // Keep MSVC/Rust SEH unwind sentinel
            inst.dead = true;
        }
    }

    /**
     * Tickling VMProtect Part 3:
     *  (a) Intra-block MemoryCoalescing: synthesizes 32/64-bit LOADs covered byte-for-byte by smaller preceding stack STOREs
     *      into direct shift/OR register values (collapsing stack byte shuffles & `bswap` patterns).
     *  (b) Intra-block PartialOverlapDSE: eliminates any earlier STORE to a non-escaped stack slot whose entire byte interval
     *      `[slot .. slot+size)` is covered by the UNION of subsequent partial overlapping STOREs or `UNDEF_CLOBBER` barriers!
     */
    private void runMemoryCoalescingAndPartialDse(Set<Long> protectedSlots, List<long[]> remainingLoadedIntervals) {
        // (a) Intra-block MemoryCoalescing for exact small-store -> wider-load reconstruction
        List<Integer> replace = new ArrayList<>(all.size() + 32);
        for (int i = 0; i < all.size(); i++) replace.add(i);
        boolean coalescedAny = false;
        for (var blk : blocks) {
            // Map stack byte offset -> (valInstId, byteOffsetWithinVal, valBits)
            Map<Long, int[]> byteSrc = new HashMap<>();
            List<Inst> snap = new ArrayList<>(blk.insts);
            for (var inst : snap) {
                if (inst.dead) continue;
                if (inst.kind == Kind.STORE && inst.args.length == 2) {
                    var addr = all.get(inst.args[0]);
                    if (addr.kind == Kind.STACK_ADDR) {
                        int sz = Math.max(1, inst.bits / 8);
                        if (!protectedSlots.contains(addr.imm) && sz <= 8) {
                            for (int b = 0; b < sz; b++) {
                                byteSrc.put(addr.imm + b, new int[]{inst.args[1], b, inst.bits});
                            }
                        } else {
                            for (int b = 0; b < sz; b++) byteSrc.remove(addr.imm + b);
                        }
                    } else {
                        byteSrc.clear();
                    }
                } else if (inst.kind == Kind.CALL || inst.kind == Kind.TAIL_CALL || inst.kind == Kind.ASM) {
                    byteSrc.clear();
                } else if (inst.kind == Kind.LOAD && inst.args.length == 1 && (inst.bits == 32 || inst.bits == 64) && !inst.isFloat) {
                    var addr = all.get(inst.args[0]);
                    if (addr.kind == Kind.STACK_ADDR && !protectedSlots.contains(addr.imm)) {
                        int sz = inst.bits / 8;
                        boolean fullCover = true;
                        boolean hasSubStores = false;
                        for (int b = 0; b < sz; b++) {
                            int[] src = byteSrc.get(addr.imm + b);
                            if (src == null) { fullCover = false; break; }
                            if (src[2] < inst.bits) hasSubStores = true;
                        }
                        if (fullCover && hasSubStores) {
                            // Reconstruct multi-byte value directly from covering stores, grouping in-place bytes (srcOff == b)
                            // into one masked slice per source value so partial overwrites emit `rcx & 0xffffffffffff00ff | (dl << 8)` cleanly!
                            Map<Integer, Long> inPlaceMasks = new LinkedHashMap<>();
                            Map<Integer, Integer> inPlaceBits = new HashMap<>();
                            boolean[] consumed = new boolean[sz];
                            for (int b = 0; b < sz; b++) {
                                int[] src = byteSrc.get(addr.imm + b);
                                if (src[1] == b) {
                                    inPlaceMasks.merge(src[0], 0xFFL << (b * 8), (m1, m2) -> m1 | m2);
                                    inPlaceBits.put(src[0], src[2]);
                                    consumed[b] = true;
                                }
                            }
                            int acc = -1;
                            for (var entry : inPlaceMasks.entrySet()) {
                                int srcId = entry.getKey();
                                long keepMask = maskBits(entry.getValue(), inst.bits);
                                int valId = srcId;
                                int sBits = all.get(valId).bits;
                                if (sBits < inst.bits) {
                                    valId = emit(blk.id, inst.rva, Kind.ZEXT, inst.bits, 0, null, valId).id;
                                } else if (sBits > inst.bits) {
                                    valId = emit(blk.id, inst.rva, Kind.TRUNC, inst.bits, 0, null, valId).id;
                                }
                                long srcNaturalMask = maskBits(-1L, Math.min(sBits, inst.bits));
                                if ((keepMask & srcNaturalMask) != srcNaturalMask) {
                                    valId = emit(blk.id, inst.rva, Kind.AND, inst.bits, 0, null,
                                        valId, emitConst(blk.id, inst.rva, inst.bits, keepMask).id).id;
                                }
                                acc = acc < 0 ? valId : emit(blk.id, inst.rva, Kind.OR, inst.bits, 0, null, acc, valId).id;
                            }
                            int b = 0;
                            while (b < sz) {
                                if (consumed[b]) { b++; continue; }
                                int[] src = byteSrc.get(addr.imm + b);
                                int srcId = src[0], srcOff = src[1], srcBits = src[2];
                                int pieceBytes = (srcOff == 0 && b + (srcBits / 8) <= sz) ? (srcBits / 8) : 1;
                                if (pieceBytes > 1) {
                                    for (int k = 1; k < pieceBytes; k++) {
                                        int[] s2 = byteSrc.get(addr.imm + b + k);
                                        if (consumed[b + k] || s2 == null || s2[0] != srcId || s2[1] != k) { pieceBytes = 1; break; }
                                    }
                                }
                                int valId = srcId;
                                if (pieceBytes == 1) {
                                    if (srcOff > 0) {
                                        valId = emit(blk.id, inst.rva, Kind.LSHR, srcBits, 0, null,
                                            valId, emitConst(blk.id, inst.rva, srcBits, srcOff * 8L).id).id;
                                    }
                                    if (srcBits > 8) {
                                        valId = emit(blk.id, inst.rva, Kind.AND, srcBits, 0, null,
                                            valId, emitConst(blk.id, inst.rva, srcBits, 0xFFL).id).id;
                                    }
                                }
                                if (all.get(valId).bits < inst.bits) {
                                    valId = emit(blk.id, inst.rva, Kind.ZEXT, inst.bits, 0, null, valId).id;
                                } else if (all.get(valId).bits > inst.bits) {
                                    valId = emit(blk.id, inst.rva, Kind.TRUNC, inst.bits, 0, null, valId).id;
                                }
                                if (b > 0) {
                                    valId = emit(blk.id, inst.rva, Kind.SHL, inst.bits, 0, null,
                                        valId, emitConst(blk.id, inst.rva, inst.bits, b * 8L).id).id;
                                }
                                acc = acc < 0 ? valId : emit(blk.id, inst.rva, Kind.OR, inst.bits, 0, null, acc, valId).id;
                                b += pieceBytes;
                            }
                            syncReplace(replace);
                            if (acc >= 0 && setReplace(replace, inst.id, acc)) {
                                inst.dead = true;
                                coalescedAny = true;
                            }
                        }
                    }
                }
            }
        }
        if (coalescedAny) {
            syncReplace(replace);
            for (var inst : all) {
                if (inst.dead) continue;
                for (int k = 0; k < inst.args.length; k++) inst.args[k] = resolve(replace, inst.args[k]);
                if (inst.callTargetId >= 0) inst.callTargetId = resolve(replace, inst.callTargetId);
            }
            // Refresh remainingLoadedIntervals since coalesced loads are now dead
            remainingLoadedIntervals.clear();
            for (var inst : all) {
                if (!inst.dead && inst.kind == Kind.LOAD && inst.args.length == 1) {
                    var a = all.get(inst.args[0]);
                    if (a.kind == Kind.STACK_ADDR) remainingLoadedIntervals.add(new long[]{a.imm, Math.max(1, inst.bits / 8)});
                }
            }
        }

        // (b) Backward Intra-Block PartialOverlapDSE (Tickling VMP Part 3 + Part 1 UNDEF_CLOBBER barriers)
        for (var blk : blocks) {
            Set<Long> overwrittenBytes = new HashSet<>();
            for (int i = blk.insts.size() - 1; i >= 0; i--) {
                var inst = blk.insts.get(i);
                if (inst.dead) continue;
                if (inst.kind == Kind.CALL || inst.kind == Kind.TAIL_CALL || inst.kind == Kind.ASM) {
                    overwrittenBytes.clear();
                } else if (inst.kind == Kind.LOAD && inst.args.length == 1) {
                    var a = all.get(inst.args[0]);
                    if (a.kind == Kind.STACK_ADDR) {
                        int sz = Math.max(1, inst.bits / 8);
                        for (int b = 0; b < sz; b++) overwrittenBytes.remove(a.imm + b);
                    } else {
                        overwrittenBytes.clear();
                    }
                } else if (inst.kind == Kind.UNDEF_CLOBBER && inst.args.length == 1) {
                    var a = all.get(inst.args[0]);
                    if (a.kind == Kind.STACK_ADDR && !protectedSlots.contains(a.imm)) {
                        int sz = Math.max(1, inst.bits / 8);
                        for (int b = 0; b < sz; b++) overwrittenBytes.add(a.imm + b);
                    }
                } else if (inst.kind == Kind.STORE && inst.args.length == 2) {
                    var a = all.get(inst.args[0]);
                    if (a.kind == Kind.STACK_ADDR) {
                        int sz = Math.max(1, inst.bits / 8);
                        boolean fullyKilled = !protectedSlots.contains(a.imm)
                            && !localNames.containsKey(Effects.slotName(a.imm));
                        if (fullyKilled) {
                            var val = all.get(inst.args[1]);
                            if (val.kind == Kind.CONST && val.imm == -2L) fullyKilled = false;
                        }
                        if (fullyKilled) {
                            for (int b = 0; b < sz; b++) {
                                if (!overwrittenBytes.contains(a.imm + b)) { fullyKilled = false; break; }
                            }
                        }
                        if (fullyKilled) {
                            inst.dead = true;
                        } else {
                            for (int b = 0; b < sz; b++) overwrittenBytes.add(a.imm + b);
                        }
                    }
                }
            }
        }
    }

    private int buildCondition(int bi, long rva, String branchOp, FlagState flags) {
        if (flags == null) return -1;
        if (flags.sourceOp == Kind.FSUB) {
            if (branchOp.equals("jp") || branchOp.equals("jpe")) {
                int na = emit(bi, rva, Kind.FNE, 1, 0, null, flags.lhs, flags.lhs).id;
                int nb = emit(bi, rva, Kind.FNE, 1, 0, null, flags.rhs, flags.rhs).id;
                return emit(bi, rva, Kind.OR, 1, 0, null, na, nb).id;
            }
            if (branchOp.equals("jnp") || branchOp.equals("jpo")) {
                int oa = emit(bi, rva, Kind.FEQ, 1, 0, null, flags.lhs, flags.lhs).id;
                int ob = emit(bi, rva, Kind.FEQ, 1, 0, null, flags.rhs, flags.rhs).id;
                return emit(bi, rva, Kind.AND, 1, 0, null, oa, ob).id;
            }
            Kind fcmp = switch (branchOp) {
                case "je", "jz" -> Kind.FEQ;
                case "jne", "jnz" -> Kind.FNE;
                case "jb", "jc", "jnae", "jl" -> Kind.FLT;
                case "jbe", "jna", "jle" -> Kind.FLE;
                case "ja", "jnbe", "jg" -> Kind.FGT;
                case "jae", "jnb", "jnc", "jge" -> Kind.FGE;
                default -> null;
            };
            if (fcmp != null) return emit(bi, rva, fcmp, 1, 0, null, flags.lhs, flags.rhs).id;
        }
        if (branchOp.equals("jp") || branchOp.equals("jpe") || branchOp.equals("jnp") || branchOp.equals("jpo")) {
            int low = emit(bi, rva, Kind.AND, flags.bits, 0, null,
                flags.resultId >= 0 ? flags.resultId : flags.lhs, emitConst(bi, rva, flags.bits, 0xffL).id).id;
            int pc = emit(bi, rva, Kind.POPCNT, flags.bits, 0, null, low).id;
            int bit0 = emit(bi, rva, Kind.AND, flags.bits, 0, null, pc, emitConst(bi, rva, flags.bits, 1L).id).id;
            Kind cmpP = (branchOp.equals("jp") || branchOp.equals("jpe")) ? Kind.EQ : Kind.NE;
            return emit(bi, rva, cmpP, 1, 0, null, bit0, emitConst(bi, rva, flags.bits, 0L).id).id;
        }
        Kind cmp = switch (branchOp) {
            case "je", "jz" -> Kind.EQ;
            case "jne", "jnz" -> Kind.NE;
            case "jb", "jc", "jnae" -> Kind.ULT;
            case "jbe", "jna" -> Kind.ULE;
            case "ja", "jnbe" -> Kind.UGT;
            case "jae", "jnb", "jnc" -> Kind.UGE;
            case "jl", "jnge" -> Kind.SLT;
            case "jle", "jng" -> Kind.SLE;
            case "jg", "jnle" -> Kind.SGT;
            case "jge", "jnl" -> Kind.SGE;
            case "js" -> Kind.SLT;
            case "jns" -> Kind.SGE;
            default -> null;
        };
        if (cmp == null) return -1;
        // TEST/AND/OR/XOR clear OF=0 on x86-64, so signed <=0, <0, >0, >=0 (jle, jl, jg, jge, cmovle...) ARE valid!
        if (flags.sourceOp == Kind.AND && (cmp == Kind.ULT || cmp == Kind.ULE || cmp == Kind.UGT || cmp == Kind.UGE)) {
            return -1;
        }
        // For SUB with a live result (`sub rax, 1; jne`), ZF == (result == 0): emit `result != 0` instead of `old_a != 1`
        // so Out-of-SSA PHI coalescing (`v--; } while (v != 0);`) never suffers an off-by-one pre-decrement condition!
        if (flags.sourceOp == Kind.SUB && flags.resultId >= 0 && (cmp == Kind.EQ || cmp == Kind.NE)) {
            return emit(bi, rva, cmp, 1, 0, null, flags.resultId, emitConst(bi, rva, flags.bits, 0).id).id;
        }
        return emit(bi, rva, cmp, 1, 0, null, flags.lhs, flags.rhs).id;
    }

    /** Synthesize a clean EFLAGS boolean predicate when a JCC follows a call or opaque flag stub without a local CMP/TEST. */
    private int buildEflagsFallback(int bi, long rva, String branchOp) {
        int zero = emitConst(bi, rva, 8, 0).id;
        return switch (branchOp) {
            case "je", "jz" -> emit(bi, rva, Kind.NE, 1, 0, null, emit(bi, rva, Kind.CARRY, 8, 0, "ZF").id, zero).id;
            case "jne", "jnz" -> emit(bi, rva, Kind.EQ, 1, 0, null, emit(bi, rva, Kind.CARRY, 8, 0, "ZF").id, zero).id;
            case "jb", "jc", "jnae" -> emit(bi, rva, Kind.NE, 1, 0, null, emit(bi, rva, Kind.CARRY, 8, 0, "CF").id, zero).id;
            case "jae", "jnb", "jnc" -> emit(bi, rva, Kind.EQ, 1, 0, null, emit(bi, rva, Kind.CARRY, 8, 0, "CF").id, zero).id;
            case "js" -> emit(bi, rva, Kind.NE, 1, 0, null, emit(bi, rva, Kind.CARRY, 8, 0, "SF").id, zero).id;
            case "jns" -> emit(bi, rva, Kind.EQ, 1, 0, null, emit(bi, rva, Kind.CARRY, 8, 0, "SF").id, zero).id;
            case "jo" -> emit(bi, rva, Kind.NE, 1, 0, null, emit(bi, rva, Kind.CARRY, 8, 0, "OF").id, zero).id;
            case "jno" -> emit(bi, rva, Kind.EQ, 1, 0, null, emit(bi, rva, Kind.CARRY, 8, 0, "OF").id, zero).id;
            case "jp", "jpe" -> emit(bi, rva, Kind.NE, 1, 0, null, emit(bi, rva, Kind.CARRY, 8, 0, "PF").id, zero).id;
            case "jnp", "jpo" -> emit(bi, rva, Kind.EQ, 1, 0, null, emit(bi, rva, Kind.CARRY, 8, 0, "PF").id, zero).id;
            case "jbe", "jna" -> emit(bi, rva, Kind.NE, 1, 0, null,
                emit(bi, rva, Kind.OR, 8, 0, null, emit(bi, rva, Kind.CARRY, 8, 0, "CF").id, emit(bi, rva, Kind.CARRY, 8, 0, "ZF").id).id, zero).id;
            case "ja", "jnbe" -> emit(bi, rva, Kind.EQ, 1, 0, null,
                emit(bi, rva, Kind.OR, 8, 0, null, emit(bi, rva, Kind.CARRY, 8, 0, "CF").id, emit(bi, rva, Kind.CARRY, 8, 0, "ZF").id).id, zero).id;
            case "jl", "jnge" -> emit(bi, rva, Kind.NE, 1, 0, null, emit(bi, rva, Kind.CARRY, 8, 0, "SF").id, emit(bi, rva, Kind.CARRY, 8, 0, "OF").id).id;
            case "jge", "jnl" -> emit(bi, rva, Kind.EQ, 1, 0, null, emit(bi, rva, Kind.CARRY, 8, 0, "SF").id, emit(bi, rva, Kind.CARRY, 8, 0, "OF").id).id;
            case "jle", "jng" -> emit(bi, rva, Kind.NE, 1, 0, null,
                emit(bi, rva, Kind.OR, 8, 0, null, emit(bi, rva, Kind.CARRY, 8, 0, "ZF").id,
                    emit(bi, rva, Kind.XOR, 8, 0, null, emit(bi, rva, Kind.CARRY, 8, 0, "SF").id, emit(bi, rva, Kind.CARRY, 8, 0, "OF").id).id).id, zero).id;
            case "jg", "jnle" -> emit(bi, rva, Kind.EQ, 1, 0, null,
                emit(bi, rva, Kind.OR, 8, 0, null, emit(bi, rva, Kind.CARRY, 8, 0, "ZF").id,
                    emit(bi, rva, Kind.XOR, 8, 0, null, emit(bi, rva, Kind.CARRY, 8, 0, "SF").id, emit(bi, rva, Kind.CARRY, 8, 0, "OF").id).id).id, zero).id;
            default -> -1;
        };
    }

    private String resolveCallName(Listing.Line line) {
        String imp = symbols.imported(line);
        if (imp != null) return Effects.safe(imp);
        if (line.target() != -1) return Effects.safe(symbols.name(line.target()));
        return "indirect_call";
    }

    private String resolveCallDisplayName(Listing.Line line, String safeFallback) {
        String imp = symbols.imported(line);
        if (imp != null) {
            String dem = Demangler.demangle(imp);
            return dem.equals(imp) ? safeFallback : dem;
        }
        if (line.target() != -1) {
            String nm = symbols.name(line.target());
            if (nm.endsWith("@plt")) nm = nm.substring(0, nm.length() - 4);
            return nm;
        }
        return safeFallback;
    }

    // --- Optimization pipeline ---

    private void optimize() {
        List<Integer> replace = new ArrayList<>(all.size() + 64);
        for (int i = 0; i < all.size(); i++) replace.add(i);

        int folded = 0, mbaReduced = 0, xorCancelled = 0, trivialPhis = 0, opaqueBranches = 0;
        int knownIdxSplits = 0, roConcretized = 0, flagsSynthesized = 0;
        Set<Integer> egraphDone = new HashSet<>();
        Map<Integer, Integer> mbaArgHash = new HashMap<>();
        for (int pass = 0; pass < 12; pass++) {
            int passChanges = 0;
            // 1. Trivial PHI elimination
            for (var b : blocks) {
                for (var phi : b.phis) {
                    if (phi.dead) continue;
                    int unique = -1;
                    boolean mixed = false;
                    for (int a : phi.args) {
                        int ra = resolve(replace, a);
                        if (ra == phi.id) continue;
                        if (unique == -1) unique = ra;
                        else if (unique != ra) { mixed = true; break; }
                    }
                    if (!mixed && unique != -1 && setReplace(replace, phi.id, unique)) {
                        phi.dead = true;
                        trivialPhis++;
                        passChanges++;
                    }
                }
            }

            // 2. Constant folding, known-bits analysis, cast simplification, intra-block CSE (GVN), MBA rules, XOR parity, opaque branches
            computeKnownBits(replace);
            Map<String, Integer> gvn = new HashMap<>();
            int memEpoch = 0;
            int limit = all.size();
            for (int idx = 0; idx < limit; idx++) {
                var inst = all.get(idx);
                if (inst.dead) continue;
                for (int k = 0; k < inst.args.length; k++) inst.args[k] = resolve(replace, inst.args[k]);
                if (inst.callTargetId >= 0) inst.callTargetId = resolve(replace, inst.callTargetId);

                if (inst.kind == Kind.STORE || inst.kind == Kind.CALL || inst.kind == Kind.TAIL_CALL || inst.kind == Kind.ASM) {
                    memEpoch++;
                }

                // Intra-block GVN / CSE for pure SSA nodes (with memory-epoch barrier so LOAD never aliases across STORE/CALL!)
                if (inst.isPure()) {
                    String key = gvnKey(inst, memEpoch);
                    Integer existing = gvn.putIfAbsent(key, inst.id);
                    if (existing != null && existing != inst.id && setReplace(replace, inst.id, existing)) {
                        inst.dead = true;
                        folded++;
                        passChanges++;
                        continue;
                    }
                }

                // Windows x64 architectural opaque-predicate folding (TEB->Self, TEB->PEB, KUSER_SHARED_DATA.NtMajorVersion, PEB->ImageBase)
                int archOpaque = foldWindowsOpaquePredicate(inst);
                syncReplace(replace);
                if (archOpaque >= 0 && setReplace(replace, inst.id, archOpaque)) {
                    inst.dead = true;
                    folded++;
                    passChanges++;
                    continue;
                }

                // Opaque constant branch folding: cond_br %const -> unconditional br (and same-target cond_br -> br!)
                if (inst.kind == Kind.COND_BR && inst.targetTrue >= 0 && inst.targetTrue == inst.targetFalse) {
                    inst.dead = true;
                    Inst br = emit(inst.block, inst.rva, Kind.BR, 0, 0, null);
                    br.targetTrue = inst.targetTrue;
                    syncReplace(replace);
                    opaqueBranches++;
                    passChanges++;
                    continue;
                }
                if (inst.kind == Kind.COND_BR && inst.args.length == 1) {
                    Inst cond = all.get(inst.args[0]);
                    if (cond.kind == Kind.CONST) {
                        int chosen = cond.imm != 0 ? inst.targetTrue : inst.targetFalse;
                        if (chosen >= 0) {
                            inst.dead = true;
                            Inst br = emit(inst.block, inst.rva, Kind.BR, 0, 0, null);
                            br.targetTrue = chosen;
                            syncReplace(replace);
                            opaqueBranches++;
                            passChanges++;
                            continue;
                        }
                    }
                }

                // Tickling VMP Part 3: KnownIndexSelect (2-value KnownBits indexed load -> SELECT of 2 constant-offset loads)
                // and ConstantConcretization (read-only .rdata constant/bounded-table load folding!)
                if (inst.kind == Kind.LOAD && inst.args.length == 1 && !inst.isFloat && inst.bits <= 64) {
                    int ro = tryConstantConcretizeLoad(inst);
                    syncReplace(replace);
                    if (ro >= 0 && ro != inst.id && setReplace(replace, inst.id, ro)) {
                        inst.dead = true;
                        roConcretized++;
                        folded++;
                        passChanges++;
                        continue;
                    }
                    int ks = tryKnownIndexSelect(inst);
                    syncReplace(replace);
                    if (ks >= 0 && ks != inst.id && setReplace(replace, inst.id, ks)) {
                        inst.dead = true;
                        knownIdxSplits++;
                        folded++;
                        passChanges++;
                        continue;
                    }
                }

                // Tickling VMP Part 3: Lightweight 13-op SynthesizeFlags on obfuscated branch/select predicates
                if ((inst.kind == Kind.COND_BR || inst.kind == Kind.SELECT) && inst.args.length >= 1) {
                    int syn = trySynthesizeFlagCond(inst.block, inst.rva, inst.args[0]);
                    syncReplace(replace);
                    if (syn >= 0 && syn != inst.args[0]) {
                        inst.args[0] = syn;
                        flagsSynthesized++;
                        passChanges++;
                    }
                }

                // Run cheap algebraic/constant/address folds first before heavier MBA solvers
                int simp = simplifyInst(inst);
                syncReplace(replace);
                if (simp >= 0 && simp != inst.id && setReplace(replace, inst.id, simp)) {
                    inst.dead = true;
                    folded++;
                    passChanges++;
                    continue;
                }

                // MBA identity rule reduction + memoized SiMBA truth-table solver + E-Graph equality saturation
                int mba = simplifyMba(inst);
                if (mba < 0) mba = simplifyMbaSolver(inst, egraphDone, mbaArgHash);
                syncReplace(replace);
                if (mba >= 0 && mba != inst.id && setReplace(replace, inst.id, mba)) {
                    inst.dead = true;
                    mbaReduced++;
                    passChanges++;
                    continue;
                }

                if (inst.kind == Kind.XOR && inst.args.length == 2) {
                    int simplified = simplifyXor(inst, replace);
                    syncReplace(replace);
                    if (simplified >= 0 && simplified != inst.id && setReplace(replace, inst.id, simplified)) {
                        inst.dead = true;
                        xorCancelled++;
                        passChanges++;
                        continue;
                    }
                }
            }
            if (passChanges == 0) break;
        }

        // Finalize operand rewrites & repair intra-block schedule so optimization-emitted pure defs always precede uses!
        syncReplace(replace);
        for (int idx = 0; idx < all.size(); idx++) {
            var inst = all.get(idx);
            if (inst.dead) continue;
            for (int k = 0; k < inst.args.length; k++) inst.args[k] = resolve(replace, inst.args[k]);
            if (inst.callTargetId >= 0) inst.callTargetId = resolve(replace, inst.callTargetId);
        }
        repairBlockSchedules();

        // 3. Dead Code Elimination (mark-and-sweep from side-effecting roots)
        BitSet live = new BitSet(all.size());
        ArrayDeque<Integer> work = new ArrayDeque<>();
        for (var inst : all) {
            if (!inst.dead && inst.hasSideEffect()) {
                live.set(inst.id);
                work.add(inst.id);
            }
        }
        while (!work.isEmpty()) {
            int id = work.removeFirst();
            Inst cur = all.get(id);
            for (int a : cur.args) {
                if (a >= 0 && a < all.size() && !live.get(a)) {
                    live.set(a);
                    work.add(a);
                }
            }
            if (cur.callTargetId >= 0 && cur.callTargetId < all.size() && !live.get(cur.callTargetId)) {
                live.set(cur.callTargetId);
                work.add(cur.callTargetId);
            }
        }
        // Stage 2 of Tickling VMP `@__undef` pop-clobber: eliminate all UNDEF_CLOBBER markers before final DCE/output
        for (var inst : all) {
            if (inst.kind == Kind.UNDEF_CLOBBER) inst.dead = true;
        }
        int pruned = 0;
        for (var inst : all) {
            if (!inst.dead && !live.get(inst.id) && inst.kind != Kind.PARAM) {
                inst.dead = true;
                pruned++;
            }
        }

        passLog.add("SSA nodes: %d -> %d | Frame HWM: 0x%x B".formatted(beforeCount, countLive(), stackHighWaterMark));
        passLog.add("MBA: %d | Folded: %d | XOR: %d | OpaqueBr: %d | PHIs: %d | Pruned: %d%s"
            .formatted(mbaReduced, folded, xorCancelled, opaqueBranches, trivialPhis, pruned,
                (knownIdxSplits + roConcretized + flagsSynthesized > 0)
                    ? " | VMP(KIdx:%d RO:%d Flg:%d)".formatted(knownIdxSplits, roConcretized, flagsSynthesized) : ""));
    }

    /**
     * Tickling VMP Part 3 `ConstantConcretization`:
     *  (1) Direct load from a read-only non-writable image section -> concrete `CONST`.
     *  (2) Bounded indexed load `GLOBAL_ADDR(base) + (idx << sh)` where `idx` has <= 3 unknown bits (<= 8 possible indices)
     *      into a read-only image section -> exact `SELECT` cascade (recovers virtualized jump/constant tables!).
     */
    private int tryConstantConcretizeLoad(Inst load) {
        if (image == null || load.bits <= 0 || load.bits > 64) return -1;
        int bytes = Math.max(1, load.bits / 8);
        Inst addr = all.get(load.args[0]);
        if (addr.kind == Kind.GLOBAL_ADDR) {
            long val = readReadOnlyImageValue(addr.imm, bytes);
            if (val != Long.MIN_VALUE) return emitConst(load.block, load.rva, load.bits, val).id;
            return -1;
        }
        if (addr.kind == Kind.ADD && addr.args.length == 2) {
            Inst a = all.get(addr.args[0]), b = all.get(addr.args[1]);
            Inst gBase = a.kind == Kind.GLOBAL_ADDR ? a : (b.kind == Kind.GLOBAL_ADDR ? b : null);
            Inst idxExpr = gBase == a ? b : a;
            if (gBase == null) return -1;
            long scale = 1L;
            if (idxExpr.kind == Kind.SHL && idxExpr.args.length == 2 && all.get(idxExpr.args[1]).kind == Kind.CONST) {
                long sh = all.get(idxExpr.args[1]).imm;
                if (sh >= 0 && sh <= 4) { scale = 1L << sh; idxExpr = all.get(idxExpr.args[0]); }
            } else if (idxExpr.kind == Kind.MUL && idxExpr.args.length == 2) {
                Inst m0 = all.get(idxExpr.args[0]), m1 = all.get(idxExpr.args[1]);
                if (m1.kind == Kind.CONST && m1.imm >= 1 && m1.imm <= 64) { scale = m1.imm; idxExpr = m0; }
                else if (m0.kind == Kind.CONST && m0.imm >= 1 && m0.imm <= 64) { scale = m0.imm; idxExpr = m1; }
            }
            if (idxExpr.bits <= 0 || idxExpr.bits > 64) return -1;
            long wm = maskBits(-1L, idxExpr.bits);
            long unk = ~(knownZeroOf(idxExpr.id) | knownOneOf(idxExpr.id)) & wm;
            int unkBits = Long.bitCount(unk);
            if (unkBits == 0) {
                long idxVal = knownOneOf(idxExpr.id) & wm;
                long val = readReadOnlyImageValue(gBase.imm + idxVal * scale, bytes);
                if (val != Long.MIN_VALUE) return emitConst(load.block, load.rva, load.bits, val).id;
            } else if (unkBits == 1) {
                int count = 2;
                long[] bitPos = new long[unkBits];
                long tmp = unk;
                for (int p = 0; p < unkBits; p++) { bitPos[p] = Long.lowestOneBit(tmp); tmp ^= bitPos[p]; }
                long baseVal = knownOneOf(idxExpr.id) & wm;
                long[] idxs = new long[count];
                long[] vals = new long[count];
                for (int m = 0; m < count; m++) {
                    long iv = baseVal;
                    for (int p = 0; p < unkBits; p++) if ((m & (1 << p)) != 0) iv |= bitPos[p];
                    long rv = readReadOnlyImageValue(gBase.imm + iv * scale, bytes);
                    if (rv == Long.MIN_VALUE) return -1;
                    idxs[m] = iv;
                    vals[m] = rv;
                }
                int res = emitConst(load.block, load.rva, load.bits, vals[count - 1]).id;
                for (int m = count - 2; m >= 0; m--) {
                    int eq = emit(load.block, load.rva, Kind.EQ, 1, 0, null,
                        idxExpr.id, emitConst(load.block, load.rva, idxExpr.bits, idxs[m]).id).id;
                    res = emit(load.block, load.rva, Kind.SELECT, load.bits, 0, null,
                        eq, emitConst(load.block, load.rva, load.bits, vals[m]).id, res).id;
                }
                return res;
            }
        }
        return -1;
    }

    private long readReadOnlyImageValue(long rva, int bytes) {
        if (image == null || rva < 0 || bytes <= 0 || bytes > 8) return Long.MIN_VALUE;
        var sec = image.sectionAt(rva);
        if (sec == null || sec.writable() || sec.executable()) return Long.MIN_VALUE;
        int raw = image.rawOffset(rva, bytes);
        if (raw < 0) return Long.MIN_VALUE;
        long val = 0L;
        byte[] d = image.data();
        for (int i = 0; i < bytes; i++) val |= ((long) (d[raw + i] & 0xff)) << (i * 8);
        return val;
    }

    /**
     * Tickling VMP Part 3 `KnownIndexSelect`:
     * When `LOAD(base + idx)` (or `base + (idx << sh)`) has an index with EXACTLY 1 unknown bit (`bitCount(unk) == 1`),
     * rewrite to `SELECT(EQ(idx, v0), LOAD(base + off0), LOAD(base + off1))` so VMP 3.x conditional stack branches collapse!
     */
    private int tryKnownIndexSelect(Inst load) {
        Inst addr = all.get(load.args[0]);
        if (addr.kind != Kind.ADD || addr.args.length != 2) return -1;
        Inst a = all.get(addr.args[0]), b = all.get(addr.args[1]);
        boolean aBase = a.kind == Kind.STACK_ADDR || a.kind == Kind.GLOBAL_ADDR || a.kind == Kind.PARAM;
        boolean bBase = b.kind == Kind.STACK_ADDR || b.kind == Kind.GLOBAL_ADDR || b.kind == Kind.PARAM;
        if (!aBase && !bBase) return -1;
        Inst base = aBase ? a : b;
        Inst idxExpr = aBase ? b : a;
        long scale = 1L;
        if (idxExpr.kind == Kind.SHL && idxExpr.args.length == 2 && all.get(idxExpr.args[1]).kind == Kind.CONST) {
            long sh = all.get(idxExpr.args[1]).imm;
            if (sh >= 0 && sh <= 4) { scale = 1L << sh; idxExpr = all.get(idxExpr.args[0]); }
        } else if (idxExpr.kind == Kind.MUL && idxExpr.args.length == 2) {
            Inst m0 = all.get(idxExpr.args[0]), m1 = all.get(idxExpr.args[1]);
            if (m1.kind == Kind.CONST && m1.imm >= 1 && m1.imm <= 64) { scale = m1.imm; idxExpr = m0; }
            else if (m0.kind == Kind.CONST && m0.imm >= 1 && m0.imm <= 64) { scale = m0.imm; idxExpr = m1; }
        }
        if (idxExpr.bits <= 0 || idxExpr.bits > 64) return -1;
        long wm = maskBits(-1L, idxExpr.bits);
        long unk = ~(knownZeroOf(idxExpr.id) | knownOneOf(idxExpr.id)) & wm;
        if (Long.bitCount(unk) != 1) return -1;
        long v0 = knownOneOf(idxExpr.id) & wm;
        long v1 = v0 | unk;
        long off0 = v0 * scale, off1 = v1 * scale;
        if (Math.abs(off0) > 0x10000L || Math.abs(off1) > 0x10000L) return -1;

        int addr0 = base.kind == Kind.STACK_ADDR
            ? emit(load.block, load.rva, Kind.STACK_ADDR, ptrBits, base.imm + off0, Effects.slotName(base.imm + off0)).id
            : emit(load.block, load.rva, Kind.ADD, ptrBits, 0, null, base.id, emitConst(load.block, load.rva, ptrBits, off0).id).id;
        int addr1 = base.kind == Kind.STACK_ADDR
            ? emit(load.block, load.rva, Kind.STACK_ADDR, ptrBits, base.imm + off1, Effects.slotName(base.imm + off1)).id
            : emit(load.block, load.rva, Kind.ADD, ptrBits, 0, null, base.id, emitConst(load.block, load.rva, ptrBits, off1).id).id;
        int ld0 = emit(load.block, load.rva, Kind.LOAD, load.bits, 0, null, addr0).id;
        int ld1 = emit(load.block, load.rva, Kind.LOAD, load.bits, 0, null, addr1).id;
        int eq = emit(load.block, load.rva, Kind.EQ, 1, 0, null, idxExpr.id, emitConst(load.block, load.rva, idxExpr.bits, v0).id).id;
        return emit(load.block, load.rva, Kind.SELECT, load.bits, 0, null, eq, ld0, ld1).id;
    }

    /**
     * Tickling VMP Part 3 Lightweight `SynthesizeFlags`:
     * Matches multi-op 1-bit flag-computation trees (e.g. obfuscated EFLAGS bit extraction) against the canonical
     * 1-op comparisons (`EQ, NE, ULT, ULE, UGT, UGE, SLT, SLE, SGT, SGE`) across 24 64-bit SplitMix64 vectors.
     */
    private int trySynthesizeFlagCond(int block, long rva, int condId) {
        if (condId < 0 || condId >= all.size()) return -1;
        Inst root = all.get(condId);
        // Skip already-simple comparisons
        if (root.kind == Kind.EQ || root.kind == Kind.NE || root.kind == Kind.ULT || root.kind == Kind.ULE
                || root.kind == Kind.UGT || root.kind == Kind.UGE || root.kind == Kind.SLT || root.kind == Kind.SLE
                || root.kind == Kind.SGT || root.kind == Kind.SGE || root.kind == Kind.CONST) {
            // Only inspect `NE(complexExpr, 0)` / `EQ(complexExpr, 0)` wrappers over obfuscated arithmetic!
            if ((root.kind == Kind.NE || root.kind == Kind.EQ) && root.args.length == 2
                    && all.get(root.args[1]).kind == Kind.CONST && all.get(root.args[1]).imm == 0) {
                Inst inner = all.get(root.args[0]);
                if (!inner.isPure() || inner.kind == Kind.LOAD || inner.kind == Kind.PARAM) return -1;
            } else {
                return -1;
            }
        }
        Set<Integer> internal = new HashSet<>();
        List<Integer> leaves = new ArrayList<>();
        if (!collectFlagTree(condId, internal, new HashSet<>(), leaves, 24) || internal.size() < 3 || leaves.size() != 2) {
            return -1;
        }
        int va = leaves.get(0), vb = leaves.get(1);
        int w = all.get(va).bits;
        if (w != all.get(vb).bits || (w != 32 && w != 64)) return -1;
        long[] sampleA = {0, 0, 1, 1, -1, -1, 5, 10, 10, 5, Long.MIN_VALUE, Long.MAX_VALUE, 0x12345678L, 0x87654321L, 0x7fffffffL, 0x80000000L};
        long[] sampleB = {0, 1, 0, 1, 0, -1, 10, 5, 10, 5, Long.MAX_VALUE, Long.MIN_VALUE, 0x12345678L, 0x12345678L, 0x80000000L, 0x7fffffffL};
        boolean[] obs = new boolean[sampleA.length];
        boolean[] fail = {false};
        for (int t = 0; t < sampleA.length; t++) {
            long v = evalFlagTree(condId, va, maskBits(sampleA[t], w), vb, maskBits(sampleB[t], w), 0, fail);
            if (fail[0]) return -1;
            obs[t] = (v & 1L) != 0;
        }
        Kind[] cands = {Kind.EQ, Kind.NE, Kind.ULT, Kind.ULE, Kind.UGT, Kind.UGE, Kind.SLT, Kind.SLE, Kind.SGT, Kind.SGE};
        for (Kind ck : cands) {
            boolean ok = true;
            for (int t = 0; t < sampleA.length; t++) {
                long a = maskBits(sampleA[t], w), b = maskBits(sampleB[t], w);
                long sa = signExtend(a, w), sb = signExtend(b, w);
                boolean pred = switch (ck) {
                    case EQ -> a == b; case NE -> a != b;
                    case ULT -> Long.compareUnsigned(a, b) < 0; case ULE -> Long.compareUnsigned(a, b) <= 0;
                    case UGT -> Long.compareUnsigned(a, b) > 0; case UGE -> Long.compareUnsigned(a, b) >= 0;
                    case SLT -> sa < sb; case SLE -> sa <= sb;
                    case SGT -> sa > sb; case SGE -> sa >= sb;
                    default -> false;
                };
                if (pred != obs[t]) { ok = false; break; }
            }
            if (ok) return emit(block, rva, ck, 1, 0, null, va, vb).id;
        }
        return -1;
    }

    private boolean collectFlagTree(int id, Set<Integer> internal, Set<Integer> vis, List<Integer> leaves, int cap) {
        if (id < 0 || id >= all.size() || vis.contains(id)) return false;
        if (internal.contains(id)) return true;
        Inst n = all.get(id);
        if (n.kind == Kind.CONST) return true;
        boolean okOp = switch (n.kind) {
            case ADD, SUB, AND, OR, XOR, NOT, NEG, SHL, LSHR, ASHR, TRUNC, ZEXT, SEXT, EQ, NE -> true;
            default -> false;
        };
        if (okOp && internal.size() < cap) {
            vis.add(id);
            for (int a : n.args) if (!collectFlagTree(a, internal, vis, leaves, cap)) { vis.remove(id); return false; }
            vis.remove(id);
            internal.add(id);
            return true;
        }
        if (!leaves.contains(id)) {
            if (leaves.size() >= 2) return false;
            leaves.add(id);
        }
        return true;
    }

    private long evalFlagTree(int id, int va, long valA, int vb, long valB, int depth, boolean[] fail) {
        if (depth > 32) { fail[0] = true; return 0L; }
        if (id == va) return valA;
        if (id == vb) return valB;
        Inst n = all.get(id);
        if (n.kind == Kind.CONST) return maskBits(n.imm, n.bits);
        if (n.args.length == 1) {
            long x = evalFlagTree(n.args[0], va, valA, vb, valB, depth + 1, fail);
            int sb = all.get(n.args[0]).bits;
            return switch (n.kind) {
                case NOT -> maskBits(~x, n.bits);
                case NEG -> maskBits(-x, n.bits);
                case TRUNC, ZEXT -> maskBits(x, n.bits);
                case SEXT -> maskBits(signExtend(x, sb), n.bits);
                default -> { fail[0] = true; yield 0L; }
            };
        }
        long x = evalFlagTree(n.args[0], va, valA, vb, valB, depth + 1, fail);
        long y = evalFlagTree(n.args[1], va, valA, vb, valB, depth + 1, fail);
        return switch (n.kind) {
            case ADD -> maskBits(x + y, n.bits);
            case SUB -> maskBits(x - y, n.bits);
            case AND -> maskBits(x & y, n.bits);
            case OR -> maskBits(x | y, n.bits);
            case XOR -> maskBits(x ^ y, n.bits);
            case SHL -> maskBits(x << (y & 63), n.bits);
            case LSHR -> maskBits(x >>> (y & 63), n.bits);
            case ASHR -> maskBits(signExtend(x, n.bits) >> (y & 63), n.bits);
            case EQ -> (x == y) ? 1L : 0L;
            case NE -> (x != y) ? 1L : 0L;
            default -> { fail[0] = true; yield 0L; }
        };
    }

    /** Fold proven Windows x64 architectural invariants used as opaque predicates (TEB/PEB/KUSER_SHARED_DATA). */
    private int foldWindowsOpaquePredicate(Inst inst) {
        if (inst.args.length != 2) return -1;
        Inst a = all.get(inst.args[0]);
        Inst b = all.get(inst.args[1]);
        // 1. TEB->Self ^ TEB == 0  and  TEB->PEB ^ PEB == 0
        if (inst.kind == Kind.XOR) {
            if (isTebSelfXor(a, b) || isTebSelfXor(b, a) || isTebPebXor(a, b) || isTebPebXor(b, a)) {
                return emitConst(inst.block, inst.rva, inst.bits, 0).id;
            }
        }
        // 2. (KUSER_SHARED_DATA.NtMajorVersion & 0xffffff00) == 0  and  (PEB->ImageBaseAddress & 0xfff) == 0
        if (inst.kind == Kind.AND && b.kind == Kind.CONST) {
            long mask = b.imm & 0xffffffffL;
            if (mask == 0xffffff00L && isLoadOfConstAddr(a, 0x7ffe026cL)) {
                return emitConst(inst.block, inst.rva, inst.bits, 0).id;
            }
            if ((mask == 0xfffL || mask == 0xffffL) && isLoadOfGsPlus(a, 0x60L, 0x10L)) {
                return emitConst(inst.block, inst.rva, inst.bits, 0).id;
            }
        }
        return -1;
    }

    private boolean isTebSelfXor(Inst gs, Inst ld) {
        return gs.kind == Kind.GS_LOAD && gs.imm == 0x30L && isLoadOfGsPlus(ld, 0x30L, 0x30L);
    }

    private boolean isTebPebXor(Inst gs, Inst ld) {
        return gs.kind == Kind.GS_LOAD && gs.imm == 0x60L && isLoadOfGsPlus(ld, 0x30L, 0x60L);
    }

    private boolean isLoadOfConstAddr(Inst n, long targetAddr) {
        if (n.kind == Kind.TRUNC || n.kind == Kind.ZEXT) return n.args.length == 1 && isLoadOfConstAddr(all.get(n.args[0]), targetAddr);
        if (n.kind != Kind.LOAD || n.args.length != 1) return false;
        Inst addr = all.get(n.args[0]);
        if (addr.kind == Kind.ZEXT && addr.args.length == 1) addr = all.get(addr.args[0]);
        return addr.kind == Kind.CONST && (addr.imm & 0xffffffffL) == targetAddr;
    }

    private boolean isLoadOfGsPlus(Inst n, long gsOff, long disp) {
        if (n.kind == Kind.TRUNC || n.kind == Kind.ZEXT) return n.args.length == 1 && isLoadOfGsPlus(all.get(n.args[0]), gsOff, disp);
        if (n.kind != Kind.LOAD || n.args.length != 1) return false;
        Inst addr = all.get(n.args[0]);
        if (addr.kind != Kind.ADD || addr.args.length != 2) return false;
        Inst p0 = all.get(addr.args[0]), p1 = all.get(addr.args[1]);
        return (p0.kind == Kind.GS_LOAD && p0.imm == gsOff && p1.kind == Kind.CONST && p1.imm == disp)
            || (p1.kind == Kind.GS_LOAD && p1.imm == gsOff && p0.kind == Kind.CONST && p0.imm == disp);
    }

    private boolean samePair(Inst x, Inst y) {
        return x.args.length == 2 && y.args.length == 2 &&
            ((x.args[0] == y.args[0] && x.args[1] == y.args[1]) ||
             (x.args[0] == y.args[1] && x.args[1] == y.args[0]));
    }

    private int invertOf(int id) {
        Inst n = all.get(id);
        if (n.kind == Kind.NOT && n.args.length == 1) return n.args[0];
        if (n.kind == Kind.XOR && n.args.length == 2) {
            Inst b = all.get(n.args[1]);
            if (b.kind == Kind.CONST && maskBits(b.imm, n.bits) == maskBits(-1L, n.bits)) return n.args[0];
        }
        return -1;
    }

    /** Fixed-point MBA identity rule reduction (Tencent VM / CodeDefender / D-810 ruleset). */
    private int simplifyMba(Inst inst) {
        if (!inst.isPure()) return -1;
        // Unary: ~~A -> A, --A -> A, ~(-A) -> A-1, -(~A) -> A+1, De Morgan ~(~A|~B) -> A&B, ~(~A&~B) -> A|B
        if (inst.args.length == 1) {
            Inst inner = all.get(inst.args[0]);
            if (inst.kind == Kind.NOT) {
                if (inner.kind == Kind.NOT && inner.args.length == 1) return inner.args[0];
                if (inner.kind == Kind.NEG && inner.args.length == 1) {
                    return emit(inst.block, inst.rva, Kind.SUB, inst.bits, 0, null,
                        inner.args[0], emitConst(inst.block, inst.rva, inst.bits, 1).id).id;
                }
                // Quarkslab LLVM 19 `getFreelyInvertedImpl` recursive De Morgan NOT pushdown!
                // ~((-x) - 1) -> x  and  ~((~x) + 1) -> x - 1  and  ~(x ^ K) -> x ^ ~K
                if (inner.kind == Kind.SUB && inner.args.length == 2
                        && all.get(inner.args[1]).kind == Kind.CONST && all.get(inner.args[1]).imm == 1L) {
                    Inst subL = all.get(inner.args[0]);
                    if (subL.kind == Kind.NEG && subL.args.length == 1) return subL.args[0];
                    if (subL.kind == Kind.SUB && subL.args.length == 2
                            && all.get(subL.args[0]).kind == Kind.CONST && subL.args[0] >= 0 && all.get(subL.args[0]).imm == 0L) {
                        return subL.args[1];
                    }
                }
                if (inner.kind == Kind.XOR && inner.args.length == 2 && all.get(inner.args[1]).kind == Kind.CONST) {
                    long invK = maskBits(~all.get(inner.args[1]).imm, inst.bits);
                    return emit(inst.block, inst.rva, Kind.XOR, inst.bits, 0, null,
                        inner.args[0], emitConst(inst.block, inst.rva, inst.bits, invK).id).id;
                }
                if ((inner.kind == Kind.OR || inner.kind == Kind.AND) && inner.args.length == 2) {
                    int na = invertOf(inner.args[0]), nb = invertOf(inner.args[1]);
                    if (na >= 0 && nb >= 0) {
                        return emit(inst.block, inst.rva, inner.kind == Kind.OR ? Kind.AND : Kind.OR,
                            inst.bits, 0, null, na, nb).id;
                    }
                    // Free inversion when at least one operand is CONST or freely invertible (LLVM 19 De Morgan!)
                    boolean aFree = na >= 0 || all.get(inner.args[0]).kind == Kind.CONST;
                    boolean bFree = nb >= 0 || all.get(inner.args[1]).kind == Kind.CONST;
                    if (aFree || bFree) {
                        int invA = na >= 0 ? na
                            : (all.get(inner.args[0]).kind == Kind.CONST
                                ? emitConst(inst.block, inst.rva, inst.bits, maskBits(~all.get(inner.args[0]).imm, inst.bits)).id
                                : emit(inst.block, inst.rva, Kind.NOT, inst.bits, 0, null, inner.args[0]).id);
                        int invB = nb >= 0 ? nb
                            : (all.get(inner.args[1]).kind == Kind.CONST
                                ? emitConst(inst.block, inst.rva, inst.bits, maskBits(~all.get(inner.args[1]).imm, inst.bits)).id
                                : emit(inst.block, inst.rva, Kind.NOT, inst.bits, 0, null, inner.args[1]).id);
                        return emit(inst.block, inst.rva, inner.kind == Kind.OR ? Kind.AND : Kind.OR,
                            inst.bits, 0, null, invA, invB).id;
                    }
                }
            }
            if (inst.kind == Kind.NEG) {
                if (inner.kind == Kind.NEG && inner.args.length == 1) return inner.args[0];
                if (inner.kind == Kind.NOT && inner.args.length == 1) {
                    return emit(inst.block, inst.rva, Kind.ADD, inst.bits, 0, null,
                        inner.args[0], emitConst(inst.block, inst.rva, inst.bits, 1).id).id;
                }
            }
            return -1;
        }
        if (inst.args.length != 2) return -1;
        Inst lhs = all.get(inst.args[0]), rhs = all.get(inst.args[1]);
        if (inst.kind == Kind.ADD) {
            // (A|B) + (A&B) = A + B
            if ((lhs.kind == Kind.OR && rhs.kind == Kind.AND || lhs.kind == Kind.AND && rhs.kind == Kind.OR) && samePair(lhs, rhs)) {
                return emit(inst.block, inst.rva, Kind.ADD, inst.bits, 0, null, lhs.args[0], lhs.args[1]).id;
            }
            // (A^B) + (A&B) = A | B
            if ((lhs.kind == Kind.XOR && rhs.kind == Kind.AND || lhs.kind == Kind.AND && rhs.kind == Kind.XOR) && samePair(lhs, rhs)) {
                return emit(inst.block, inst.rva, Kind.OR, inst.bits, 0, null, lhs.args[0], lhs.args[1]).id;
            }
            // ((A|B)^A) + A = A | B
            if (lhs.kind == Kind.XOR && lhs.args.length == 2) {
                int r = matchOrXorAdd(lhs, inst.args[1]);
                if (r >= 0) return r;
            }
            if (rhs.kind == Kind.XOR && rhs.args.length == 2) {
                int r = matchOrXorAdd(rhs, inst.args[0]);
                if (r >= 0) return r;
            }
        } else if (inst.kind == Kind.SUB) {
            // (A|B) - (A&B) = A ^ B (CodeDefender SplitMix64!)
            if (lhs.kind == Kind.OR && rhs.kind == Kind.AND && samePair(lhs, rhs)) {
                return emit(inst.block, inst.rva, Kind.XOR, inst.bits, 0, null, lhs.args[0], lhs.args[1]).id;
            }
            // A - (A - X) = X
            if (rhs.kind == Kind.SUB && rhs.args.length == 2 && rhs.args[0] == inst.args[0]) {
                return rhs.args[1];
            }
        } else if (inst.kind == Kind.AND) {
            // Absorption: (A|B) & A = A
            if (lhs.kind == Kind.OR && lhs.args.length == 2 && (lhs.args[0] == inst.args[1] || lhs.args[1] == inst.args[1])) return inst.args[1];
            if (rhs.kind == Kind.OR && rhs.args.length == 2 && (rhs.args[0] == inst.args[0] || rhs.args[1] == inst.args[0])) return inst.args[0];
        } else if (inst.kind == Kind.OR) {
            // Absorption: (A&B) | A = A ; ((A^B)|B) = A | B
            if (lhs.kind == Kind.AND && lhs.args.length == 2 && (lhs.args[0] == inst.args[1] || lhs.args[1] == inst.args[1])) return inst.args[1];
            if (rhs.kind == Kind.AND && rhs.args.length == 2 && (rhs.args[0] == inst.args[0] || rhs.args[1] == inst.args[0])) return inst.args[0];
            if (lhs.kind == Kind.XOR && lhs.args.length == 2 && (lhs.args[0] == inst.args[1] || lhs.args[1] == inst.args[1])) {
                return emit(inst.block, inst.rva, Kind.OR, inst.bits, 0, null, lhs.args[0], lhs.args[1]).id;
            }
            if (rhs.kind == Kind.XOR && rhs.args.length == 2 && (rhs.args[0] == inst.args[0] || rhs.args[1] == inst.args[0])) {
                return emit(inst.block, inst.rva, Kind.OR, inst.bits, 0, null, rhs.args[0], rhs.args[1]).id;
            }
        } else if (inst.kind == Kind.XOR) {
            // (A|B) ^ (A&B) = A ^ B
            if ((lhs.kind == Kind.OR && rhs.kind == Kind.AND || lhs.kind == Kind.AND && rhs.kind == Kind.OR) && samePair(lhs, rhs)) {
                return emit(inst.block, inst.rva, Kind.XOR, inst.bits, 0, null, lhs.args[0], lhs.args[1]).id;
            }
        }
        return -1;
    }

    private int matchOrXorAdd(Inst xorNode, int other) {
        if (xorNode.args[1] == other && all.get(xorNode.args[0]).kind == Kind.OR) {
            Inst orN = all.get(xorNode.args[0]);
            if (orN.args.length == 2 && (orN.args[0] == other || orN.args[1] == other)) return orN.id;
        }
        if (xorNode.args[0] == other && all.get(xorNode.args[1]).kind == Kind.OR) {
            Inst orN = all.get(xorNode.args[1]);
            if (orN.args.length == 2 && (orN.args[0] == other || orN.args[1] == other)) return orN.id;
        }
        return -1;
    }

    /** Fallback truth-table, Möbius Change-of-Basis, and E-Graph Equality Saturation + msynth MBA solver. */
    private int simplifyMbaSolver(Inst inst, Set<Integer> egraphDone, Map<Integer, Integer> mbaArgHash) {
        if (!inst.isPure() || inst.args.length == 0) return -1;
        int argHash = Arrays.hashCode(inst.args);
        if (Integer.valueOf(argHash).equals(mbaArgHash.get(inst.id))) return -1;
        mbaArgHash.put(inst.id, argHash);
        var match = MbaSolver.solveSsa(all, inst.id);
        if (match == null) {
            // Escalate non-linear / polynomial / scattered-term / cast / cmov MBAs to EGraphMba (guarded against oscillation!)
            if (inst.bits >= 8 && inst.bits <= 64 && !inst.isFloat && !egraphDone.contains(inst.id) && isEGraphCandidate(inst)) {
                egraphDone.add(inst.id);
                var eg = EGraphMba.simplifySsa(all, inst.id);
                if (eg != null && eg.newCost() < eg.origCost()) {
                    int out = emitEGraphExpr(inst.block, inst.rva, inst.bits, eg.simplified(), eg.leaves());
                    if (out >= 0) egraphDone.add(out);
                    return out;
                }
            }
            return -1;
        }
        int b = inst.block, w = inst.bits, a = match.varA(), c = match.varB();
        long rva = inst.rva;
        return switch (match.form()) {
            case CONST -> emitConst(b, rva, w, match.constant()).id;
            case VAR_A -> a;
            case VAR_B -> c;
            case NOT_A -> emit(b, rva, Kind.NOT, w, 0, null, a).id;
            case NOT_B -> emit(b, rva, Kind.NOT, w, 0, null, c).id;
            case NEG_A -> emit(b, rva, Kind.NEG, w, 0, null, a).id;
            case NEG_B -> emit(b, rva, Kind.NEG, w, 0, null, c).id;
            case ADD -> emit(b, rva, Kind.ADD, w, 0, null, a, c).id;
            case SUB_AB -> emit(b, rva, Kind.SUB, w, 0, null, a, c).id;
            case SUB_BA -> emit(b, rva, Kind.SUB, w, 0, null, c, a).id;
            case XOR -> emit(b, rva, Kind.XOR, w, 0, null, a, c).id;
            case OR -> emit(b, rva, Kind.OR, w, 0, null, a, c).id;
            case AND -> emit(b, rva, Kind.AND, w, 0, null, a, c).id;
            case AND_A_NOTB -> emit(b, rva, Kind.AND, w, 0, null, a, emit(b, rva, Kind.NOT, w, 0, null, c).id).id;
            case AND_NOTA_B -> emit(b, rva, Kind.AND, w, 0, null, emit(b, rva, Kind.NOT, w, 0, null, a).id, c).id;
            case NAND -> emit(b, rva, Kind.NOT, w, 0, null, emit(b, rva, Kind.AND, w, 0, null, a, c).id).id;
            case NOR -> emit(b, rva, Kind.NOT, w, 0, null, emit(b, rva, Kind.OR, w, 0, null, a, c).id).id;
            case XNOR -> emit(b, rva, Kind.NOT, w, 0, null, emit(b, rva, Kind.XOR, w, 0, null, a, c).id).id;
            case ADD_A_K -> emit(b, rva, Kind.ADD, w, 0, null, a, emitConst(b, rva, w, match.constant()).id).id;
            case XOR_A_K -> emit(b, rva, Kind.XOR, w, 0, null, a, emitConst(b, rva, w, match.constant()).id).id;
            case ADD_B_K -> emit(b, rva, Kind.ADD, w, 0, null, c, emitConst(b, rva, w, match.constant()).id).id;
            case XOR_B_K -> emit(b, rva, Kind.XOR, w, 0, null, c, emitConst(b, rva, w, match.constant()).id).id;
            case ADD_AB_K -> emit(b, rva, Kind.ADD, w, 0, null,
                emit(b, rva, Kind.ADD, w, 0, null, a, c).id, emitConst(b, rva, w, match.constant()).id).id;
            case XOR_AB_K -> emit(b, rva, Kind.ADD, w, 0, null,
                emit(b, rva, Kind.XOR, w, 0, null, a, c).id, emitConst(b, rva, w, match.constant()).id).id;
            case AFFINE_1 -> emitAffineSsa(b, rva, w, match.constant(), a, match.coeffA(), -1, 0, -1, 0);
            case AFFINE_2 -> emitAffineSsa(b, rva, w, match.constant(), a, match.coeffA(), c, match.coeffB(), -1, 0);
            case ADD_ABC -> emit(b, rva, Kind.ADD, w, 0, null, emit(b, rva, Kind.ADD, w, 0, null, a, c).id, match.varC()).id;
            case XOR_ABC -> emit(b, rva, Kind.XOR, w, 0, null, emit(b, rva, Kind.XOR, w, 0, null, a, c).id, match.varC()).id;
            case OR_ABC -> emit(b, rva, Kind.OR, w, 0, null, emit(b, rva, Kind.OR, w, 0, null, a, c).id, match.varC()).id;
            case AND_ABC -> emit(b, rva, Kind.AND, w, 0, null, emit(b, rva, Kind.AND, w, 0, null, a, c).id, match.varC()).id;
            case AFFINE_3 -> emitAffineSsa(b, rva, w, match.constant(), a, match.coeffA(), c, match.coeffB(), match.varC(), match.coeffC());
        };
    }

    private int emitAffineSsa(int b, long rva, int w, long c0, int v1, long k1, int v2, long k2, int v3, long k3) {
        int acc = -1;
        int[] vs = {v1, v2, v3};
        long[] ks = {k1, k2, k3};
        for (int i = 0; i < 3; i++) {
            if (vs[i] < 0 || ks[i] == 0) continue;
            int term = ks[i] == 1 ? vs[i]
                : (ks[i] == maskBits(-1L, w) ? emit(b, rva, Kind.NEG, w, 0, null, vs[i]).id
                    : emit(b, rva, Kind.MUL, w, 0, null, vs[i], emitConst(b, rva, w, ks[i]).id).id);
            acc = acc < 0 ? term : emit(b, rva, Kind.ADD, w, 0, null, acc, term).id;
        }
        if (c0 != 0 || acc < 0) {
            int k = emitConst(b, rva, w, c0).id;
            acc = acc < 0 ? k : emit(b, rva, Kind.ADD, w, 0, null, acc, k).id;
        }
        return acc;
    }

    private boolean isEGraphCandidate(Inst inst) {
        boolean ok = switch (inst.kind) {
            case ADD, SUB, MUL, AND, OR, XOR, NOT, NEG, SELECT -> true;
            default -> false;
        };
        if (!ok) return false;
        // Smart MBA gate: avoid invoking expensive E-Graph saturation on simple compiler address/index math
        // (e.g. `base + idx * 8` or `a + 4 + 8` in Chromium), while always triggering on mixed arithmetic+bitwise,
        // NOT/NEG-composed expressions, >= 4-op trees, or complex SELECTs.
        boolean hasArith = false, hasBit = false, hasUnaryComp = false;
        int pureOps = 0;
        ArrayDeque<Integer> q = new ArrayDeque<>(12);
        Set<Integer> seen = new HashSet<>(16);
        q.add(inst.id);
        seen.add(inst.id);
        int depthCap = 12;
        while (!q.isEmpty() && depthCap-- > 0) {
            int id = q.removeFirst();
            if (id < 0 || id >= all.size()) continue;
            Inst n = all.get(id);
            switch (n.kind) {
                case ADD, SUB, MUL, NEG -> {
                    hasArith = true;
                    pureOps++;
                    if (n.kind == Kind.NEG && n.args.length == 1 && isPureMbaOp(all.get(n.args[0]).kind)) hasUnaryComp = true;
                }
                case AND, OR, XOR, NOT -> {
                    hasBit = true;
                    pureOps++;
                    if (n.kind == Kind.NOT && n.args.length == 1 && isPureMbaOp(all.get(n.args[0]).kind)) hasUnaryComp = true;
                }
                case SELECT -> {
                    pureOps++;
                    if (n.args.length >= 3 && (isPureMbaOp(all.get(n.args[1]).kind) || isPureMbaOp(all.get(n.args[2]).kind))) {
                        return true;
                    }
                }
                default -> { continue; }
            }
            if ((hasArith && hasBit) || hasUnaryComp || (hasBit && pureOps >= 4) || pureOps >= 7) return true;
            for (int a : n.args) {
                if (a >= 0 && a < all.size() && seen.add(a)) q.add(a);
            }
        }
        return false;
    }

    private static boolean isPureMbaOp(Kind k) {
        return switch (k) {
            case ADD, SUB, MUL, AND, OR, XOR, NOT, NEG, SELECT -> true;
            default -> false;
        };
    }

    private int emitEGraphExpr(int b, long rva, int w, EGraphMba.Expr e, List<Integer> leaves) {
        if (e instanceof EGraphMba.EConst c) return emitConst(b, rva, w, c.val()).id;
        if (e instanceof EGraphMba.EVar v) {
            int leafId = (v.idx() >= 0 && v.idx() < leaves.size()) ? leaves.get(v.idx()) : -1;
            if (leafId < 0) return emitConst(b, rva, w, 0L).id;
            int lb = all.get(leafId).bits;
            if (lb == w) return leafId;
            return lb < w ? emit(b, rva, Kind.ZEXT, w, 0, null, leafId).id : emit(b, rva, Kind.TRUNC, w, 0, null, leafId).id;
        }
        if (e instanceof EGraphMba.EUn u) {
            int a = emitEGraphExpr(b, rva, w, u.a(), leaves);
            return emit(b, rva, u.op() == EGraphMba.UnOp.NOT ? Kind.NOT : Kind.NEG, w, 0, null, a).id;
        }
        if (e instanceof EGraphMba.EBin bin) {
            int a = emitEGraphExpr(b, rva, w, bin.a(), leaves);
            int c = emitEGraphExpr(b, rva, w, bin.b(), leaves);
            Kind k = switch (bin.op()) {
                case ADD -> Kind.ADD; case SUB -> Kind.SUB; case MUL -> Kind.MUL;
                case AND -> Kind.AND; case OR -> Kind.OR; case XOR -> Kind.XOR;
                case SHL -> Kind.SHL; case LSHR -> Kind.LSHR;
            };
            return emit(b, rva, k, w, 0, null, a, c).id;
        }
        if (e instanceof EGraphMba.ECast cast) {
            int a = emitEGraphExpr(b, rva, w, cast.a(), leaves);
            int subBits = switch (cast.op()) {
                case ZEXT8, SEXT8, TRUNC8 -> 8;
                case ZEXT16, SEXT16, TRUNC16 -> 16;
                case ZEXT32, SEXT32, TRUNC32 -> 32;
            };
            boolean sext = cast.op() == EGraphMba.CastOp.SEXT8 || cast.op() == EGraphMba.CastOp.SEXT16 || cast.op() == EGraphMba.CastOp.SEXT32;
            if (subBits >= w) return a;
            int tr = emit(b, rva, Kind.TRUNC, subBits, 0, null, a).id;
            return emit(b, rva, sext ? Kind.SEXT : Kind.ZEXT, w, 0, null, tr).id;
        }
        if (e instanceof EGraphMba.ECmov cm) {
            int condVal = emitEGraphExpr(b, rva, w, cm.cond(), leaves);
            int cond1 = all.get(condVal).bits == 1 ? condVal
                : emit(b, rva, Kind.NE, 1, 0, null, condVal, emitConst(b, rva, w, 0L).id).id;
            int tv = emitEGraphExpr(b, rva, w, cm.t(), leaves);
            int fv = emitEGraphExpr(b, rva, w, cm.f(), leaves);
            return emit(b, rva, Kind.SELECT, w, 0, null, cond1, tv, fv).id;
        }
        return -1;
    }

    private static String gvnKey(Inst i, int memEpoch) {
        if (i.kind == Kind.CONST) return i.block + ":C:" + i.bits + ":" + i.imm;
        if (i.kind == Kind.STACK_ADDR) return i.block + ":S:" + i.imm;
        if (i.kind == Kind.GLOBAL_ADDR) return i.block + ":G:" + i.imm;
        if (i.kind == Kind.LOAD) return i.block + ":L@M" + memEpoch + ":" + i.bits + ":" + (i.args.length > 0 ? i.args[0] : -1);
        if (i.kind == Kind.GS_LOAD) return i.block + ":GS:" + i.bits + ":" + i.imm;
        if (i.kind == Kind.CARRY) return i.block + ":CF:" + i.bits + ":" + i.id;
        if (i.args.length == 1) return i.block + ":" + i.kind + ":" + i.bits + ":" + i.args[0];
        if (i.args.length == 2) {
            int a = i.args[0], b = i.args[1];
            boolean comm = i.kind == Kind.ADD || i.kind == Kind.MUL || i.kind == Kind.AND
                || i.kind == Kind.OR || i.kind == Kind.XOR || i.kind == Kind.EQ || i.kind == Kind.NE;
            if (comm && a > b) { int t = a; a = b; b = t; }
            return i.block + ":" + i.kind + ":" + i.bits + ":" + a + "," + b;
        }
        return i.block + ":" + i.id;
    }

    private void syncReplace(List<Integer> replace) {
        while (replace.size() < all.size()) replace.add(replace.size());
    }

    private int simplifyXor(Inst inst, List<Integer> replace) {
        int a = inst.args[0], b = inst.args[1];
        if (a == b) {
            return emitConst(inst.block, inst.rva, inst.bits, 0).id;
        }
        // Flatten XOR tree within same width to cancel pairs & fold masks (XOR parity simplification)
        BitSet odd = new BitSet();
        long mask = 0;
        int constCount = 0;
        int pairs = 0;
        ArrayDeque<Integer> stack = new ArrayDeque<>();
        stack.push(a);
        stack.push(b);
        int guard = 64;
        while (!stack.isEmpty() && guard-- > 0) {
            int id = resolve(replace, stack.pop());
            Inst n = all.get(id);
            if (n.kind == Kind.CONST) {
                mask ^= maskBits(n.imm, inst.bits);
                constCount++;
            } else if (n.kind == Kind.XOR && n.bits == inst.bits && n.args.length == 2) {
                stack.push(n.args[0]);
                stack.push(n.args[1]);
            } else {
                if (odd.get(id)) { odd.clear(id); pairs++; }
                else odd.set(id);
            }
        }
        if (pairs > 0 || constCount > 1 || (constCount == 1 && mask == 0)) {
            int cur = -1;
            for (int i = odd.nextSetBit(0); i >= 0; i = odd.nextSetBit(i + 1)) {
                cur = cur < 0 ? i : emit(inst.block, inst.rva, Kind.XOR, inst.bits, 0, null, cur, i).id;
            }
            if (cur < 0) return emitConst(inst.block, inst.rva, inst.bits, mask).id;
            if (mask == 0) return cur;
            return emit(inst.block, inst.rva, Kind.XOR, inst.bits, 0, null, cur,
                emitConst(inst.block, inst.rva, inst.bits, mask).id).id;
        }
        return -1;
    }

    private int simplifyInst(Inst inst) {
        if (!inst.isPure()) return -1;
        long wMask = maskBits(-1L, inst.bits);
        if (inst.kind != Kind.CONST && inst.kind != Kind.FCONST && inst.bits > 0 && inst.bits <= 64
                && inst.id < knownZero.length) {
            long kz = knownZero[inst.id] & wMask;
            long ko = knownOne[inst.id] & wMask;
            if ((kz | ko) == wMask && (kz & ko) == 0) {
                return emitConst(inst.block, inst.rva, inst.bits, ko).id;
            }
        }
        if (inst.args.length == 1) {
            Inst x = all.get(inst.args[0]);
            if (x.kind == Kind.CONST) {
                long v = x.imm;
                long out = switch (inst.kind) {
                    case NOT -> maskBits(~v, inst.bits);
                    case NEG -> maskBits(-v, inst.bits);
                    case BSWAP -> evalBswap(v, inst.bits);
                    case POPCNT -> Long.bitCount(maskBits(v, inst.bits));
                    case TZCNT -> maskBits(v, inst.bits) == 0L ? inst.bits : Long.numberOfTrailingZeros(maskBits(v, inst.bits));
                    case LZCNT -> {
                        long mv = maskBits(v, inst.bits);
                        yield mv == 0L ? inst.bits : (Long.numberOfLeadingZeros(mv) - (64 - inst.bits));
                    }
                    case ZEXT, TRUNC -> maskBits(v, inst.bits);
                    case SEXT -> maskBits(signExtend(v, x.bits), inst.bits);
                    default -> Long.MIN_VALUE;
                };
                if (out != Long.MIN_VALUE) {
                    return emitConst(inst.block, inst.rva, inst.bits, out).id;
                }
            }
            if ((inst.kind == Kind.ZEXT || inst.kind == Kind.TRUNC || inst.kind == Kind.SEXT) && x.bits == inst.bits) {
                return x.id;
            }
            // Collapse x86-64 trunc(zext(v)) / trunc(sext(v)) when returning to original width
            if (inst.kind == Kind.TRUNC && (x.kind == Kind.ZEXT || x.kind == Kind.SEXT) && x.args.length == 1) {
                Inst inner = all.get(x.args[0]);
                if (inner.bits == inst.bits) return inner.id;
                if (inner.bits > inst.bits) return emit(inst.block, inst.rva, Kind.TRUNC, inst.bits, 0, null, inner.id).id;
            }
            // Canonicalize Clang/GCC x64 widened 32-bit high-multiply:
            // `TRUNC(LSHR/ASHR(MUL(ZEXT/SEXT(x32, 64), M), 32), 32)` -> `MULHI_U/MULHI_S(x32, M)`
            if (inst.kind == Kind.TRUNC && inst.bits == 32 && (x.kind == Kind.LSHR || x.kind == Kind.ASHR)
                    && x.bits == 64 && x.args.length == 2 && all.get(x.args[1]).kind == Kind.CONST
                    && (all.get(x.args[1]).imm & 63) == 32) {
                Inst prod = all.get(x.args[0]);
                if (prod.kind == Kind.MUL && prod.bits == 64 && prod.args.length == 2) {
                    Inst p0 = all.get(prod.args[0]), p1 = all.get(prod.args[1]);
                    Inst xExt = p1.kind == Kind.CONST ? p0 : (p0.kind == Kind.CONST ? p1 : null);
                    Inst mNode = xExt == p0 ? p1 : p0;
                    if (xExt != null && mNode.kind == Kind.CONST) {
                        long mv = mNode.imm;
                        if (xExt.kind == Kind.ZEXT && xExt.args.length == 1 && all.get(xExt.args[0]).bits == 32
                                && (mv >>> 32) == 0) {
                            return emit(inst.block, inst.rva, Kind.MULHI_U, 32, 0, null,
                                xExt.args[0], emitConst(inst.block, inst.rva, 32, mv & 0xffffffffL).id).id;
                        }
                        if (xExt.kind == Kind.SEXT && xExt.args.length == 1 && all.get(xExt.args[0]).bits == 32
                                && mv >= Integer.MIN_VALUE && mv <= Integer.MAX_VALUE) {
                            return emit(inst.block, inst.rva, Kind.MULHI_S, 32, 0, null,
                                xExt.args[0], emitConst(inst.block, inst.rva, 32, mv & 0xffffffffL).id).id;
                        }
                    }
                }
            }
            if (inst.kind == Kind.TRUNC && x.kind == Kind.TRUNC && x.args.length == 1) {
                return emit(inst.block, inst.rva, Kind.TRUNC, inst.bits, 0, null, x.args[0]).id;
            }
            // Bit-level partial-register write elimination:
            // trunc_N((prev & ~mask_N) | zext(v_N)) -> trunc_N(zext(v_N)) -> v_N
            if (inst.kind == Kind.TRUNC && x.kind == Kind.OR && x.args.length == 2) {
                long lowMask = maskBits(-1L, inst.bits);
                Inst o0 = all.get(x.args[0]), o1 = all.get(x.args[1]);
                if ((knownZeroOf(o0.id) & lowMask) == lowMask) {
                    return emit(inst.block, inst.rva, Kind.TRUNC, inst.bits, 0, null, x.args[1]).id;
                }
                if ((knownZeroOf(o1.id) & lowMask) == lowMask) {
                    return emit(inst.block, inst.rva, Kind.TRUNC, inst.bits, 0, null, x.args[0]).id;
                }
            }
            // High-byte partial-register read elimination:
            // trunc_N(lshr((prev & ~0xff00) | (zext(v) << 8), 8)) -> trunc_N(v)
            if (inst.kind == Kind.TRUNC && x.kind == Kind.LSHR && x.args.length == 2 && all.get(x.args[1]).kind == Kind.CONST) {
                long sh = all.get(x.args[1]).imm;
                if (sh > 0 && sh < x.bits) {
                    Inst src = all.get(x.args[0]);
                    long lowMask = maskBits(-1L, inst.bits);
                    long shiftedMask = lowMask << sh;
                    if (src.kind == Kind.OR && src.args.length == 2) {
                        if ((knownZeroOf(src.args[0]) & shiftedMask) == shiftedMask) {
                            int lsh = emit(inst.block, inst.rva, Kind.LSHR, x.bits, 0, null, src.args[1], x.args[1]).id;
                            return emit(inst.block, inst.rva, Kind.TRUNC, inst.bits, 0, null, lsh).id;
                        }
                        if ((knownZeroOf(src.args[1]) & shiftedMask) == shiftedMask) {
                            int lsh = emit(inst.block, inst.rva, Kind.LSHR, x.bits, 0, null, src.args[0], x.args[1]).id;
                            return emit(inst.block, inst.rva, Kind.TRUNC, inst.bits, 0, null, lsh).id;
                        }
                    }
                    if (src.kind == Kind.SHL && src.args.length == 2 && all.get(src.args[1]).kind == Kind.CONST
                            && all.get(src.args[1]).imm == sh && inst.bits <= x.bits - sh) {
                        return emit(inst.block, inst.rva, Kind.TRUNC, inst.bits, 0, null, src.args[0]).id;
                    }
                }
            }
            if (inst.kind == Kind.TRUNC && x.kind == Kind.AND && x.args.length == 2 && all.get(x.args[1]).kind == Kind.CONST) {
                long lowMask = maskBits(-1L, inst.bits);
                long k = all.get(x.args[1]).imm & lowMask;
                if (k == 0) return emitConst(inst.block, inst.rva, inst.bits, 0).id;
                if (k == lowMask) return emit(inst.block, inst.rva, Kind.TRUNC, inst.bits, 0, null, x.args[0]).id;
            }
        } else if (inst.args.length == 2) {
            Inst a = all.get(inst.args[0]), b = all.get(inst.args[1]);
            if (a.kind == Kind.CONST && b.kind == Kind.CONST) {
                Long eval = evalConstBinary(inst.kind, a.imm, b.imm, inst.bits);
                if (eval != null) return emitConst(inst.block, inst.rva, inst.bits, eval).id;
            }
            if (a.kind == Kind.CONST) {
                long k = maskBits(a.imm, inst.bits);
                if (k == 0 && (inst.kind == Kind.ADD || inst.kind == Kind.OR || inst.kind == Kind.XOR)) return b.id;
                if (k == 0 && (inst.kind == Kind.AND || inst.kind == Kind.MUL)) return a.id;
                if (k == 1 && inst.kind == Kind.MUL) return b.id;
            }
            if (b.kind == Kind.CONST) {
                long k = maskBits(b.imm, inst.bits);
                if (k == 0 && (inst.kind == Kind.ADD || inst.kind == Kind.SUB || inst.kind == Kind.OR
                        || inst.kind == Kind.XOR || inst.kind == Kind.SHL || inst.kind == Kind.LSHR || inst.kind == Kind.ASHR)) {
                    return a.id;
                }
                if (k == 0 && (inst.kind == Kind.AND || inst.kind == Kind.MUL)) return b.id;
                if (k == 1 && inst.kind == Kind.MUL) return a.id;
                // Known-bits mask elimination: `x & M` when all kept bits are 0 -> 0; when all cleared bits are 0 -> x!
                if (inst.kind == Kind.AND) {
                    long aZero = knownZeroOf(a.id);
                    if ((k & ~aZero) == 0) return emitConst(inst.block, inst.rva, inst.bits, 0).id;
                    if (((~k & wMask) & ~aZero) == 0) return a.id;
                    if (a.kind == Kind.AND && a.args.length == 2 && all.get(a.args[1]).kind == Kind.CONST) {
                        long combined = maskBits(all.get(a.args[1]).imm & k, inst.bits);
                        return emit(inst.block, inst.rva, Kind.AND, inst.bits, 0, null,
                            a.args[0], emitConst(inst.block, inst.rva, inst.bits, combined).id).id;
                    }
                    if (a.kind == Kind.OR && a.args.length == 2) {
                        if ((k & ~knownZeroOf(a.args[0])) == 0) {
                            return emit(inst.block, inst.rva, Kind.AND, inst.bits, 0, null, a.args[1], b.id).id;
                        }
                        if ((k & ~knownZeroOf(a.args[1])) == 0) {
                            return emit(inst.block, inst.rva, Kind.AND, inst.bits, 0, null, a.args[0], b.id).id;
                        }
                    }
                }
                if (inst.kind == Kind.OR) {
                    long aOne = knownOneOf(a.id);
                    if ((k & ~aOne) == 0) return a.id;
                    if (a.kind == Kind.OR && a.args.length == 2 && all.get(a.args[1]).kind == Kind.CONST) {
                        long combined = maskBits(all.get(a.args[1]).imm | k, inst.bits);
                        return emit(inst.block, inst.rva, Kind.OR, inst.bits, 0, null,
                            a.args[0], emitConst(inst.block, inst.rva, inst.bits, combined).id).id;
                    }
                }
                // Bitfield extraction folding: `((x << shL) >>> shR)` -> `(x >>> (shR - shL)) & mask(bits - shR)`
                if (inst.kind == Kind.LSHR && a.kind == Kind.SHL && a.args.length == 2 && a.bits == inst.bits
                        && all.get(a.args[1]).kind == Kind.CONST) {
                    long shL = all.get(a.args[1]).imm & (inst.bits == 64 ? 63L : 31L);
                    long shR = k & (inst.bits == 64 ? 63L : 31L);
                    if (shL > 0 && shR >= shL && shR < inst.bits) {
                        int fieldBits = (int) (inst.bits - shR);
                        long fieldMask = maskBits(-1L, fieldBits);
                        int shifted = (shR == shL) ? a.args[0]
                            : emit(inst.block, inst.rva, Kind.LSHR, inst.bits, 0, null,
                                a.args[0], emitConst(inst.block, inst.rva, inst.bits, shR - shL).id).id;
                        return emit(inst.block, inst.rva, Kind.AND, inst.bits, 0, null,
                            shifted, emitConst(inst.block, inst.rva, inst.bits, fieldMask).id).id;
                    }
                }
                // Fold `STACK_ADDR(s) + c` / `STACK_ADDR(s) - c` -> `STACK_ADDR(s ± c)` (eliminates shifted-rbp `&local_47 - 0x21`!)
                if ((inst.kind == Kind.ADD || inst.kind == Kind.SUB) && a.kind == Kind.STACK_ADDR && inst.bits == ptrBits) {
                    long delta = inst.kind == Kind.ADD ? b.imm : -b.imm;
                    long newOff = a.imm + delta;
                    if (newOff >= -0x100000L && newOff <= 0x10000L) {
                        stackSlots.add(newOff);
                        return emit(inst.block, inst.rva, Kind.STACK_ADDR, ptrBits, newOff, Effects.slotName(newOff)).id;
                    }
                }
                // Fold `GLOBAL_ADDR(g) ± CONST(c)` -> `GLOBAL_ADDR(g ± c)` (resolves image-base-relative `&loc_00000000 + 0x213e0` -> `&g_000213E0`!)
                if ((inst.kind == Kind.ADD || inst.kind == Kind.SUB) && a.kind == Kind.GLOBAL_ADDR && inst.bits == ptrBits) {
                    long delta = inst.kind == Kind.ADD ? b.imm : -b.imm;
                    long newRva = a.imm + delta;
                    if (image != null && newRva > 0 && (image.sectionAt(newRva) != null || image.at(newRva) != null)) {
                        String rawName = symbols.name(newRva);
                        String safe = Effects.safe(rawName);
                        Inst g = emit(inst.block, inst.rva, Kind.GLOBAL_ADDR, ptrBits, newRva, safe);
                        String disp = Demangler.demangle(rawName);
                        if (disp != null && !disp.equals(safe)) g.displayText = disp;
                        return g.id;
                    }
                }
                // Fold `(STACK_ADDR(s) + x) + c` -> `STACK_ADDR(s + c) + x`
                if (inst.kind == Kind.ADD && a.kind == Kind.ADD && a.args.length == 2 && a.bits == ptrBits && inst.bits == ptrBits) {
                    Inst aa0 = all.get(a.args[0]), aa1 = all.get(a.args[1]);
                    if (aa0.kind == Kind.STACK_ADDR) {
                        long newOff = aa0.imm + b.imm;
                        if (newOff >= -0x100000L && newOff <= 0x10000L) {
                            stackSlots.add(newOff);
                            int sa = emit(inst.block, inst.rva, Kind.STACK_ADDR, ptrBits, newOff, Effects.slotName(newOff)).id;
                            return emit(inst.block, inst.rva, Kind.ADD, ptrBits, 0, null, sa, aa1.id).id;
                        }
                    }
                }
                // Reassociate `(x + c1) + c2 -> x + (c1 + c2)` (cancels VMP/obfuscator split-offset pairs like +0x234c - 0x234c!)
                if (inst.kind == Kind.ADD && a.kind == Kind.ADD && a.args.length == 2 && a.bits == inst.bits) {
                    Inst a1 = all.get(a.args[1]);
                    if (a1.kind == Kind.CONST) {
                        long sum = maskBits(a1.imm + b.imm, inst.bits);
                        if (sum == 0) return a.args[0];
                        return emit(inst.block, inst.rva, Kind.ADD, inst.bits, 0, null,
                            a.args[0], emitConst(inst.block, inst.rva, inst.bits, sum).id).id;
                    }
                }
            }
            if (a.id == b.id) {
                if (inst.kind == Kind.SUB || inst.kind == Kind.XOR) return emitConst(inst.block, inst.rva, inst.bits, 0).id;
                if (inst.kind == Kind.AND || inst.kind == Kind.OR) return a.id;
            }
            // Bitwise mask union: `(X & M1) | (X & M2)` or `(X & M1) | zext(trunc(X) & M2)` -> `X & (M1 | M2)`
            if (inst.kind == Kind.OR && a.kind == Kind.AND && a.args.length == 2 && all.get(a.args[1]).kind == Kind.CONST) {
                int xId = a.args[0];
                long m1 = all.get(a.args[1]).imm;
                Long m2 = matchMaskedSameBase(b, xId);
                if (m2 != null) {
                    long union = maskBits(m1 | m2, inst.bits);
                    if (union == maskBits(-1L, inst.bits)) return xId;
                    return emit(inst.block, inst.rva, Kind.AND, inst.bits, 0, null,
                        xId, emitConst(inst.block, inst.rva, inst.bits, union).id).id;
                }
            }
            // Constant reassociation across `(x + c1) + (y + c2) -> (x + y) + (c1 + c2)`
            if (inst.kind == Kind.ADD && a.kind == Kind.ADD && b.kind == Kind.ADD
                    && a.args.length == 2 && b.args.length == 2 && a.bits == inst.bits && b.bits == inst.bits) {
                Inst ac = all.get(a.args[1]), bc = all.get(b.args[1]);
                if (ac.kind == Kind.CONST && bc.kind == Kind.CONST) {
                    long sum = maskBits(ac.imm + bc.imm, inst.bits);
                    int xy = emit(inst.block, inst.rva, Kind.ADD, inst.bits, 0, null, a.args[0], b.args[0]).id;
                    if (sum == 0) return xy;
                    return emit(inst.block, inst.rva, Kind.ADD, inst.bits, 0, null,
                        xy, emitConst(inst.block, inst.rva, inst.bits, sum).id).id;
                }
            }
            // Granlund-Montgomery Magic-Number Division & Linear-Scale Modulo Recovery (32-bit & 64-bit, exact proof guard)
            int magicDiv = tryRewriteMagicDiv(inst, a, b);
            if (magicDiv >= 0) return magicDiv;
            int modRes = tryRewriteModulo(inst, a, b);
            if (modRes >= 0) return modRes;
        }
        return -1;
    }

    /** Parse printf-family format string (`%d`, `%s`, `%llx`, `%f`, `%*d`, skipping `%%`) -> list of extra args (true = float/double). */
    private List<Boolean> parseVariadicFormatArgs(int fmtArgId) {
        if (fmtArgId < 0 || fmtArgId >= all.size()) return List.of();
        Inst fmtNode = all.get(fmtArgId);
        String lit = null;
        if (fmtNode.kind == Kind.GLOBAL_ADDR) {
            lit = image.stringPreview(fmtNode.imm, 256);
        }
        if (lit == null || lit.length() < 2) return List.of();
        if (lit.startsWith("L\"") && lit.endsWith("\"")) lit = lit.substring(2, lit.length() - 1);
        else if (lit.startsWith("\"") && lit.endsWith("\"")) lit = lit.substring(1, lit.length() - 1);
        List<Boolean> out = new ArrayList<>();
        int n = lit.length();
        for (int i = 0; i < n && out.size() < 12; i++) {
            if (lit.charAt(i) != '%') continue;
            if (i + 1 < n && lit.charAt(i + 1) == '%') { i++; continue; }
            int p = i + 1;
            // Flags
            while (p < n && "-+ #0".indexOf(lit.charAt(p)) >= 0) p++;
            // Width (`*` consumes an extra int arg)
            if (p < n && lit.charAt(p) == '*') { out.add(false); p++; }
            else while (p < n && Character.isDigit(lit.charAt(p))) p++;
            // Precision
            if (p < n && lit.charAt(p) == '.') {
                p++;
                if (p < n && lit.charAt(p) == '*') { out.add(false); p++; }
                else while (p < n && Character.isDigit(lit.charAt(p))) p++;
            }
            // Length modifiers (hh, h, l, ll, z, j, t, I64, I32, L)
            if (p + 2 < n && lit.charAt(p) == 'I' && ((lit.charAt(p + 1) == '6' && lit.charAt(p + 2) == '4')
                    || (lit.charAt(p + 1) == '3' && lit.charAt(p + 2) == '2'))) {
                p += 3;
            } else {
                while (p < n && "hlzjtL".indexOf(lit.charAt(p)) >= 0) p++;
            }
            if (p >= n) break;
            char conv = lit.charAt(p);
            if ("diuoxXcsSpn".indexOf(conv) >= 0) {
                out.add(false);
                i = p;
            } else if ("fFeEgGaA".indexOf(conv) >= 0) {
                out.add(true);
                i = p;
            }
        }
        return out;
    }

    /** Mathematically verified Granlund-Montgomery magic-number division rewriter (signed & unsigned, 32-bit & 64-bit). */
    private int tryRewriteMagicDiv(Inst inst, Inst a, Inst b) {
        int w = inst.bits;
        if (w != 32 && w != 64) return -1;

        // 1. Unsigned direct `MULHI_U(x, M)` (shift = 0) or `LSHR(MULHI_U(x, M), s)`
        if (inst.kind == Kind.MULHI_U) {
            int r = tryUnsignedMagicDiv(inst, a, b, 0, false);
            if (r >= 0) return r;
        }
        if (inst.kind == Kind.LSHR && b.kind == Kind.CONST) {
            int s = (int) (b.imm & 63);
            if (a.kind == Kind.MULHI_U && a.bits == w && a.args.length == 2) {
                int r = tryUnsignedMagicDiv(inst, all.get(a.args[0]), all.get(a.args[1]), s, false);
                if (r >= 0) return r;
            }
            // 1b. Unsigned add-shift form (`M >= 2^W`, e.g. `x / 7`): `LSHR(ADD(LSHR(SUB(x, h), 1), h), s)` where `h = MULHI_U(x, M_lo)`
            if (a.kind == Kind.ADD && a.bits == w && a.args.length == 2) {
                int r = tryUnsignedAddShiftDiv(inst, all.get(a.args[0]), all.get(a.args[1]), s);
                if (r >= 0) return r;
            }
            // 1c. Clang/GCC x64 widened 32-bit unsigned magic div: `LSHR(MUL(ZEXT(x32, 64), M), 32 + s)`
            if (w == 64 && s >= 32 && s < 64 && a.kind == Kind.MUL && a.bits == 64 && a.args.length == 2) {
                int r = tryWidened32UnsignedMagicDiv(inst, all.get(a.args[0]), all.get(a.args[1]), s - 32);
                if (r >= 0) return r;
            }
        }

        // 2. Signed magic division: `ADD(ASHR(h, s), LSHR(x_or_h, W-1))` or `SUB(ASHR(h, s), ASHR(x_or_h, W-1))`
        if ((inst.kind == Kind.ADD || inst.kind == Kind.SUB) && a.bits == w && b.bits == w) {
            int r = trySignedMagicDiv(inst, a, b);
            if (r >= 0) return r;
            if (inst.kind == Kind.ADD) {
                r = trySignedMagicDiv(inst, b, a);
                if (r >= 0) return r;
            }
        }

        // 3. Signed power-of-2 division:
        //    Form A/B: `ASHR(ADD(x, AND(ASHR(x, W-1), (1<<k)-1)), k)` / `ASHR(ADD(x, LSHR(ASHR(x, W-1), W-k)), k)`
        //    Form C (Clang/GCC cmov): `ASHR(SELECT(SGE(x, 0), x, x + ((1<<k)-1)), k)` or `SELECT(SLT(x, 0), x + ((1<<k)-1), x)`
        if (inst.kind == Kind.ASHR && b.kind == Kind.CONST) {
            int k = (int) (b.imm & (w - 1));
            if (k >= 1 && k < w - 1) {
                long biasMask = (1L << k) - 1L;
                if (a.kind == Kind.ADD && a.bits == w && a.args.length == 2) {
                    int xId = matchSignedPow2Bias(all.get(a.args[0]), all.get(a.args[1]), w, k, biasMask);
                    if (xId < 0) xId = matchSignedPow2Bias(all.get(a.args[1]), all.get(a.args[0]), w, k, biasMask);
                    if (xId >= 0) {
                        return emit(inst.block, inst.rva, Kind.SDIV, w, 0, null,
                            xId, emitConst(inst.block, inst.rva, w, 1L << k).id).id;
                    }
                } else if (a.kind == Kind.SELECT && a.bits == w && a.args.length == 3) {
                    Inst cond = all.get(a.args[0]);
                    if ((cond.kind == Kind.SGE || cond.kind == Kind.SLT) && cond.args.length == 2
                            && all.get(cond.args[1]).kind == Kind.CONST && all.get(cond.args[1]).imm == 0) {
                        int xId = cond.args[0];
                        int posBranch = cond.kind == Kind.SGE ? a.args[1] : a.args[2];
                        int negBranch = cond.kind == Kind.SGE ? a.args[2] : a.args[1];
                        if (posBranch == xId && isAddConstSameBase(all.get(negBranch), xId, biasMask, w)) {
                            return emit(inst.block, inst.rva, Kind.SDIV, w, 0, null,
                                xId, emitConst(inst.block, inst.rva, w, 1L << k).id).id;
                        }
                    }
                }
            }
        }
        return -1;
    }

    private boolean isAddConstSameBase(Inst cand, int xId, long cVal, int w) {
        Inst n = cand;
        if (n.kind == Kind.TRUNC && n.args.length == 1) n = all.get(n.args[0]);
        if (n.kind != Kind.ADD || n.args.length != 2) return false;
        Inst a0 = all.get(n.args[0]), a1 = all.get(n.args[1]);
        Inst base = a1.kind == Kind.CONST && maskBits(a1.imm, w) == cVal ? a0
            : (a0.kind == Kind.CONST && maskBits(a0.imm, w) == cVal ? a1 : null);
        if (base == null) return false;
        if (base.id == xId) return true;
        Inst xNode = all.get(xId);
        return xNode.kind == Kind.TRUNC && xNode.args.length == 1 && xNode.args[0] == base.id;
    }

    private int matchSignedPow2Bias(Inst xCand, Inst biasCand, int w, int k, long biasMask) {
        // Form A: `AND(ASHR(x, W-1), (1<<k)-1)`
        if (biasCand.kind == Kind.AND && biasCand.args.length == 2) {
            Inst b0 = all.get(biasCand.args[0]), b1 = all.get(biasCand.args[1]);
            if (b1.kind == Kind.CONST && maskBits(b1.imm, w) == biasMask && isSignMaskOf(b0, xCand.id, w, true)) return xCand.id;
            if (b0.kind == Kind.CONST && maskBits(b0.imm, w) == biasMask && isSignMaskOf(b1, xCand.id, w, true)) return xCand.id;
        }
        // Form B: `LSHR(ASHR(x, W-1), W-k)` (and for k==1, simply `LSHR(x, W-1)`!)
        if (biasCand.kind == Kind.LSHR && biasCand.args.length == 2 && all.get(biasCand.args[1]).kind == Kind.CONST) {
            int sh = (int) (all.get(biasCand.args[1]).imm & 63);
            if (k == 1 && sh == w - 1 && biasCand.args[0] == xCand.id) return xCand.id;
            if (sh == w - k && isSignMaskOf(all.get(biasCand.args[0]), xCand.id, w, true)) return xCand.id;
        }
        return -1;
    }

    private boolean isSignMaskOf(Inst n, int xId, int w, boolean arith) {
        if (n.kind != (arith ? Kind.ASHR : Kind.LSHR) || n.args.length != 2 || n.bits != w) return false;
        return n.args[0] == xId && all.get(n.args[1]).kind == Kind.CONST && (all.get(n.args[1]).imm & 63) == w - 1;
    }

    private int tryUnsignedMagicDiv(Inst inst, Inst op0, Inst op1, int s, boolean addForm) {
        int w = inst.bits;
        int xId; long mVal;
        if (op1.kind == Kind.CONST && op0.kind != Kind.CONST) { xId = op0.id; mVal = maskBits(op1.imm, w); }
        else if (op0.kind == Kind.CONST && op1.kind != Kind.CONST) { xId = op1.id; mVal = maskBits(op0.imm, w); }
        else return -1;
        Long d = solveUnsignedMagicDivisor(w, mVal, s, addForm);
        if (d == null) return -1;
        return emit(inst.block, inst.rva, Kind.UDIV, w, 0, null,
            xId, emitConst(inst.block, inst.rva, w, d).id).id;
    }

    private int tryUnsignedAddShiftDiv(Inst inst, Inst a0, Inst a1, int s) {
        int w = inst.bits;
        // One side is `h = MULHI_U(x, M_lo)`, other side is `LSHR(SUB(x, h), 1)`
        Inst hNode = a0.kind == Kind.MULHI_U ? a0 : (a1.kind == Kind.MULHI_U ? a1 : null);
        Inst shNode = hNode == a0 ? a1 : a0;
        if (hNode == null || shNode.kind != Kind.LSHR || shNode.args.length != 2) return -1;
        if (all.get(shNode.args[1]).kind != Kind.CONST || all.get(shNode.args[1]).imm != 1L) return -1;
        Inst subNode = all.get(shNode.args[0]);
        if (subNode.kind != Kind.SUB || subNode.args.length != 2 || subNode.args[1] != hNode.id) return -1;
        int xId = subNode.args[0];
        Inst mNode = hNode.args[0] == xId ? all.get(hNode.args[1])
            : (hNode.args[1] == xId ? all.get(hNode.args[0]) : null);
        if (mNode == null || mNode.kind != Kind.CONST) return -1;
        Long d = solveUnsignedMagicDivisor(w, maskBits(mNode.imm, w), s, true);
        if (d == null) return -1;
        return emit(inst.block, inst.rva, Kind.UDIV, w, 0, null,
            xId, emitConst(inst.block, inst.rva, w, d).id).id;
    }

    private int tryWidened32UnsignedMagicDiv(Inst inst, Inst op0, Inst op1, int s) {
        Inst xNode = op1.kind == Kind.CONST ? op0 : (op0.kind == Kind.CONST ? op1 : null);
        Inst mNode = xNode == op0 ? op1 : op0;
        if (xNode == null || mNode.kind != Kind.CONST) return -1;
        // Confirm xNode is zero-extended 32-bit (`ZEXT(x32, 64)` or known upper 32 bits are 0)
        int x32Id = -1;
        if (xNode.kind == Kind.ZEXT && xNode.args.length == 1 && all.get(xNode.args[0]).bits == 32) {
            x32Id = xNode.args[0];
        } else if ((knownZeroOf(xNode.id) & 0xffffffff00000000L) == 0xffffffff00000000L) {
            x32Id = emit(inst.block, inst.rva, Kind.TRUNC, 32, 0, null, xNode.id).id;
        }
        if (x32Id < 0) return -1;
        long mVal = mNode.imm;
        if (mVal <= 0 || (mVal >>> 32) > 1) return -1;
        boolean addForm = (mVal >>> 32) == 1;
        Long d = solveUnsignedMagicDivisor(32, mVal & 0xffffffffL, addForm ? s - 1 : s, addForm);
        if (d == null) return -1;
        int q32 = emit(inst.block, inst.rva, Kind.UDIV, 32, 0, null,
            x32Id, emitConst(inst.block, inst.rva, 32, d).id).id;
        return emit(inst.block, inst.rva, Kind.ZEXT, 64, 0, null, q32).id;
    }

    /** Exact Granlund-Montgomery theorem check for unsigned division of width W in {32, 64}. */
    static Long solveUnsignedMagicDivisor(int w, long mRaw, int s, boolean addForm) {
        if (s < 0 || s >= w) return null;
        BigInteger twoW = BigInteger.ONE.shiftLeft(w);
        BigInteger m = BigInteger.valueOf(mRaw).and(twoW.subtract(BigInteger.ONE));
        if (addForm) m = m.add(twoW);
        if (m.signum() <= 0) return null;
        int totalShift = w + s + (addForm ? 1 : 0);
        BigInteger denom = BigInteger.ONE.shiftLeft(totalShift);
        BigInteger dBig = denom.add(m).subtract(BigInteger.ONE).divide(m);
        if (dBig.compareTo(BigInteger.valueOf(3)) < 0 || dBig.compareTo(twoW) >= 0) return null;
        if (dBig.bitCount() == 1) return null; // power-of-2 uses shift, not magic multiply
        BigInteger maxX = twoW.subtract(BigInteger.ONE);
        // Necessary & sufficient check: exact at x = d-1, x = d, max x ≡ d-1 (mod d) <= maxX, and x = maxX
        BigInteger[] probes = {
            dBig.subtract(BigInteger.ONE),
            dBig,
            maxX.subtract(dBig).compareTo(BigInteger.ZERO) >= 0
                ? maxX.subtract(dBig).divide(dBig).multiply(dBig).add(dBig.subtract(BigInteger.ONE))
                : dBig.subtract(BigInteger.ONE),
            maxX
        };
        for (BigInteger x : probes) {
            if (x.signum() < 0 || x.compareTo(maxX) > 0) continue;
            BigInteger expected = x.divide(dBig);
            BigInteger actual;
            if (!addForm) {
                actual = x.multiply(m).shiftRight(totalShift);
            } else {
                BigInteger mLo = m.subtract(twoW);
                BigInteger h = x.multiply(mLo).shiftRight(w);
                actual = x.subtract(h).shiftRight(1).add(h).shiftRight(s);
            }
            if (!actual.equals(expected)) return null;
        }
        return dBig.longValue();
    }

    private int trySignedMagicDiv(Inst inst, Inst mainTerm, Inst signTerm) {
        int w = inst.bits;
        boolean isSub = inst.kind == Kind.SUB;
        if (w == 32) {
            int wid = tryWidened32SignedMagicDiv(inst, mainTerm, signTerm, isSub);
            if (wid >= 0) return wid;
        }
        // signTerm must be `LSHR(base, W-1)` (for ADD) or `ASHR(base, W-1)` (for SUB)
        if (!((!isSub && signTerm.kind == Kind.LSHR) || (isSub && signTerm.kind == Kind.ASHR))) return -1;
        if (signTerm.args.length != 2 || all.get(signTerm.args[1]).kind != Kind.CONST
                || (all.get(signTerm.args[1]).imm & 63) != w - 1) return -1;
        int signBaseId = signTerm.args[0];

        // mainTerm is either `ASHR(core, s)` or `core` directly (s = 0)
        int s = 0;
        Inst core = mainTerm;
        if (mainTerm.kind == Kind.ASHR && mainTerm.args.length == 2 && all.get(mainTerm.args[1]).kind == Kind.CONST) {
            s = (int) (all.get(mainTerm.args[1]).imm & 63);
            core = all.get(mainTerm.args[0]);
        }

        // Case 1: core = `MULHI_S(x, M)` (direct) OR `ADD(MULHI_S(x, M), x)` (addForm for M >= 2^(W-1))
        int xId = -1;
        long mSigned = 0;
        boolean addForm = false;
        if (core.kind == Kind.MULHI_S && core.bits == w && core.args.length == 2) {
            Inst c0 = all.get(core.args[0]), c1 = all.get(core.args[1]);
            if (c1.kind == Kind.CONST && c0.kind != Kind.CONST) { xId = c0.id; mSigned = signExtend(c1.imm, w); }
            else if (c0.kind == Kind.CONST && c1.kind != Kind.CONST) { xId = c1.id; mSigned = signExtend(c0.imm, w); }
        } else if (core.kind == Kind.ADD && core.bits == w && core.args.length == 2) {
            Inst c0 = all.get(core.args[0]), c1 = all.get(core.args[1]);
            Inst mulH = c0.kind == Kind.MULHI_S ? c0 : (c1.kind == Kind.MULHI_S ? c1 : null);
            Inst other = mulH == c0 ? c1 : c0;
            if (mulH != null && mulH.bits == w && mulH.args.length == 2) {
                if (mulH.args[0] == other.id && all.get(mulH.args[1]).kind == Kind.CONST) {
                    xId = other.id; mSigned = signExtend(all.get(mulH.args[1]).imm, w); addForm = true;
                } else if (mulH.args[1] == other.id && all.get(mulH.args[0]).kind == Kind.CONST) {
                    xId = other.id; mSigned = signExtend(all.get(mulH.args[0]).imm, w); addForm = true;
                }
            }
        }
        // Case 2: Clang/GCC x64 widened 32-bit signed magic div:
        // `TRUNC(ASHR/LSHR(MUL(SEXT(x32, 64), M), 32 + s), 32)` + `TRUNC(LSHR(MUL(...), 63), 32)` (or `LSHR(x32, 31)`)
        if (w == 32 && xId < 0) {
            int wid = tryWidened32SignedMagicDiv(inst, mainTerm, signTerm, isSub);
            if (wid >= 0) return wid;
        }
        if (xId < 0) return -1;
        // signBase must match xId OR core.id OR mainTerm.id (for positive effective M, sign(core) == sign(x)!)
        if (signBaseId != xId && signBaseId != core.id && signBaseId != mainTerm.id) return -1;

        Long d = solveSignedMagicDivisor(w, mSigned, s, addForm);
        if (d == null) return -1;
        return emit(inst.block, inst.rva, Kind.SDIV, w, 0, null,
            xId, emitConst(inst.block, inst.rva, w, d).id).id;
    }

    private int tryWidened32SignedMagicDiv(Inst inst, Inst mainTerm, Inst signTerm, boolean isSub) {
        Inst mt = mainTerm.kind == Kind.TRUNC && mainTerm.args.length == 1 ? all.get(mainTerm.args[0]) : mainTerm;
        if ((mt.kind != Kind.ASHR && mt.kind != Kind.LSHR) || mt.bits != 64 || mt.args.length != 2) return -1;
        if (all.get(mt.args[1]).kind != Kind.CONST) return -1;
        int sh = (int) (all.get(mt.args[1]).imm & 63);
        if (sh < 32 || sh >= 64) return -1;
        int s = sh - 32;
        Inst prod = all.get(mt.args[0]);
        if (prod.kind != Kind.MUL || prod.bits != 64 || prod.args.length != 2) return -1;
        Inst p0 = all.get(prod.args[0]), p1 = all.get(prod.args[1]);
        Inst xExt = p1.kind == Kind.CONST ? p0 : (p0.kind == Kind.CONST ? p1 : null);
        Inst mNode = xExt == p0 ? p1 : p0;
        if (xExt == null || mNode.kind != Kind.CONST) return -1;
        if (xExt.kind != Kind.SEXT || xExt.args.length != 1 || all.get(xExt.args[0]).bits != 32) return -1;
        int x32Id = xExt.args[0];
        // Verify signTerm extracts bit 31 of x32 or bit 63 of prod / mt
        Inst st = signTerm.kind == Kind.TRUNC && signTerm.args.length == 1 ? all.get(signTerm.args[0]) : signTerm;
        boolean signOk = false;
        if (((!isSub && st.kind == Kind.LSHR) || (isSub && st.kind == Kind.ASHR)) && st.args.length == 2
                && all.get(st.args[1]).kind == Kind.CONST) {
            int sb = (int) (all.get(st.args[1]).imm & 63);
            if (st.bits == 32 && sb == 31 && (st.args[0] == x32Id || st.args[0] == mainTerm.id)) signOk = true;
            if (st.bits == 64 && sb == 63 && (st.args[0] == prod.id || st.args[0] == mt.id || st.args[0] == xExt.id)) signOk = true;
        }
        if (!signOk) return -1;
        long mRaw = mNode.imm;
        boolean addForm = mRaw >= 0x80000000L && mRaw <= 0xffffffffL;
        long mSigned = addForm ? (int) mRaw : mRaw;
        Long d = solveSignedMagicDivisor(32, mSigned, s, addForm);
        if (d == null) return -1;
        return emit(inst.block, inst.rva, Kind.SDIV, 32, 0, null,
            x32Id, emitConst(inst.block, inst.rva, 32, d).id).id;
    }

    static Long solveSignedMagicDivisor(int w, long mSigned, int s, boolean addForm) {
        if (s < 0 || s >= w) return null;
        BigInteger twoW = BigInteger.ONE.shiftLeft(w);
        BigInteger mEff = BigInteger.valueOf(mSigned);
        if (addForm) mEff = mEff.add(twoW);
        if (mEff.signum() <= 0) return null; // positive divisors (standard signed div by positive d)
        int totalShift = w + s;
        BigInteger denom = BigInteger.ONE.shiftLeft(totalShift);
        BigInteger dBig = denom.add(mEff).subtract(BigInteger.ONE).divide(mEff);
        if (dBig.compareTo(BigInteger.valueOf(3)) < 0 || dBig.compareTo(BigInteger.ONE.shiftLeft(w - 1)) >= 0) return null;
        if (dBig.bitCount() == 1) return null;
        BigInteger maxPos = BigInteger.ONE.shiftLeft(w - 1).subtract(BigInteger.ONE);
        BigInteger minNeg = BigInteger.ONE.shiftLeft(w - 1).negate();
        BigInteger[] probes = {
            BigInteger.ZERO, BigInteger.ONE, BigInteger.valueOf(-1),
            dBig.subtract(BigInteger.ONE), dBig, dBig.negate(), dBig.subtract(BigInteger.ONE).negate(),
            maxPos, minNeg,
            maxPos.divide(dBig).multiply(dBig).subtract(BigInteger.ONE),
            minNeg.divide(dBig).multiply(dBig).add(BigInteger.ONE)
        };
        for (BigInteger x : probes) {
            if (x.compareTo(minNeg) < 0 || x.compareTo(maxPos) > 0) continue;
            BigInteger expected = x.divide(dBig);
            BigInteger h = x.multiply(BigInteger.valueOf(mSigned)).shiftRight(w);
            if (addForm) h = h.add(x);
            BigInteger q = h.shiftRight(s);
            if (x.signum() < 0) q = q.add(BigInteger.ONE);
            if (!q.equals(expected)) return null;
        }
        return dBig.longValue();
    }

    /** Collapse `x - linearScale(UDIV/SDIV(x, d), d)` -> `UREM/SREM(x, d)` (handles `lea [q+q*4]; add; sub` for `% 10`!). */
    private int tryRewriteModulo(Inst inst, Inst a, Inst b) {
        if (inst.kind != Kind.SUB || a.bits != b.bits || (inst.bits != 32 && inst.bits != 64)) return -1;
        // Find candidate UDIV/SDIV inside `b` whose dividend is `a.id`
        Inst divNode = findNestedDivOf(b, a.id, 0);
        if (divNode == null || divNode.bits != inst.bits || divNode.args.length != 2) return -1;
        Inst dConst = all.get(divNode.args[1]);
        if (dConst.kind != Kind.CONST || dConst.imm == 0) return -1;
        Long scale = evalLinearScale(b, divNode.id, inst.bits, 0);
        if (scale == null || maskBits(scale, inst.bits) != maskBits(dConst.imm, inst.bits)) return -1;
        Kind remKind = divNode.kind == Kind.SDIV ? Kind.SREM : Kind.UREM;
        return emit(inst.block, inst.rva, remKind, inst.bits, 0, null, a.id, dConst.id).id;
    }

    private Inst findNestedDivOf(Inst n, int dividendId, int depth) {
        if (depth > 6) return null;
        if ((n.kind == Kind.UDIV || n.kind == Kind.SDIV) && n.args.length == 2 && n.args[0] == dividendId) return n;
        if (n.kind == Kind.TRUNC || n.kind == Kind.ZEXT || n.kind == Kind.SEXT) {
            return n.args.length == 1 ? findNestedDivOf(all.get(n.args[0]), dividendId, depth + 1) : null;
        }
        if (n.kind == Kind.MUL || n.kind == Kind.SHL || n.kind == Kind.ADD || n.kind == Kind.SUB) {
            for (int arg : n.args) {
                Inst found = findNestedDivOf(all.get(arg), dividendId, depth + 1);
                if (found != null) return found;
            }
        }
        return null;
    }

    private Long evalLinearScale(Inst n, int baseId, int bits, int depth) {
        if (depth > 6) return null;
        if (n.id == baseId) return 1L;
        if (n.kind == Kind.TRUNC || n.kind == Kind.ZEXT || n.kind == Kind.SEXT) {
            if (n.args.length != 1) return null;
            Long s = evalLinearScale(all.get(n.args[0]), baseId, bits, depth + 1);
            return s != null ? maskBits(s, bits) : null;
        }
        if (n.kind == Kind.MUL && n.args.length == 2) {
            Inst x = all.get(n.args[0]), y = all.get(n.args[1]);
            if (y.kind == Kind.CONST) {
                Long s = evalLinearScale(x, baseId, bits, depth + 1);
                return s != null ? maskBits(s * y.imm, bits) : null;
            }
            if (x.kind == Kind.CONST) {
                Long s = evalLinearScale(y, baseId, bits, depth + 1);
                return s != null ? maskBits(x.imm * s, bits) : null;
            }
        }
        if (n.kind == Kind.SHL && n.args.length == 2 && all.get(n.args[1]).kind == Kind.CONST) {
            int sh = (int) (all.get(n.args[1]).imm & 63);
            if (sh >= 0 && sh < bits) {
                Long s = evalLinearScale(all.get(n.args[0]), baseId, bits, depth + 1);
                return s != null ? maskBits(s << sh, bits) : null;
            }
        }
        if ((n.kind == Kind.ADD || n.kind == Kind.SUB) && n.args.length == 2) {
            Long s0 = evalLinearScale(all.get(n.args[0]), baseId, bits, depth + 1);
            Long s1 = evalLinearScale(all.get(n.args[1]), baseId, bits, depth + 1);
            if (s0 != null && s1 != null) return maskBits(n.kind == Kind.ADD ? s0 + s1 : s0 - s1, bits);
        }
        return null;
    }

    /** Detect contiguous constant stack byte arrays (like Rust stack-constructed encrypted buffers). */
    private void detectStackByteBuffers() {
        TreeMap<Long, Byte> byteStores = new TreeMap<>();
        for (var inst : all) {
            if (inst.dead || inst.kind != Kind.STORE || inst.bits != 8) continue;
            Inst addr = all.get(inst.args[0]), val = all.get(inst.args[1]);
            if (addr.kind == Kind.STACK_ADDR && val.kind == Kind.CONST) {
                byteStores.put(addr.imm, (byte) (val.imm & 0xff));
            }
        }
        if (byteStores.size() < 4) return;
        // Find contiguous runs of >= 6 bytes
        List<Long> keys = new ArrayList<>(byteStores.keySet());
        int i = 0;
        while (i < keys.size()) {
            int j = i + 1;
            while (j < keys.size() && keys.get(j) == keys.get(j - 1) + 1) j++;
            int len = j - i;
            if (len >= 6) {
                byte[] buf = new byte[len];
                for (int k = 0; k < len; k++) buf[k] = byteStores.get(keys.get(i + k));
                String hex = HexFormat.ofDelimiter(" ").formatHex(buf);
                String plain = formatPrintableStackString(buf);
                if (plain != null) {
                    detectedNotes.add("Stack string [%s..+%dB]: \"%s\""
                        .formatted(Effects.slotName(keys.get(i)), len, plain));
                } else {
                    detectedNotes.add("Stack byte array [%s..+%dB]: %s"
                        .formatted(Effects.slotName(keys.get(i)), len, hex));
                    // Try single-byte XOR key recovery if last byte produces full printable ASCII
                    int lastKey = buf[len - 1] & 0xff;
                    if (len >= 7) {
                        String decoded = tryXorAscii(buf, len - 1, lastKey);
                        if (decoded != null) {
                            detectedNotes.add("  -> XOR key 0x%02x (trailing byte) decodes to: \"%s\"".formatted(lastKey, decoded));
                        }
                    }
                }
            }
            i = j;
        }
    }

    static String formatPrintableStackString(byte[] buf) {
        if (buf.length < 4 || buf[buf.length - 1] != 0) return null;
        int n = buf.length - 1;
        int printable = 0;
        var sb = new StringBuilder(n + 4);
        for (int i = 0; i < n; i++) {
            int c = buf[i] & 0xff;
            if (c == 0) {
                // Allow two adjacent NUL-terminated strings only if preceded & followed by printable chars
                if (i == 0 || i == n - 1 || (buf[i - 1] & 0xff) == 0) return null;
                sb.append("\\0");
                continue;
            }
            if (c == '\n') { sb.append("\\n"); printable++; continue; }
            if (c == '\r') { sb.append("\\r"); printable++; continue; }
            if (c == '\t') { sb.append("\\t"); printable++; continue; }
            if (c < 0x20 || c >= 0x7f) return null;
            if (c == '"' || c == '\\') sb.append('\\');
            sb.append((char) c);
            printable++;
        }
        return printable >= 3 ? sb.toString() : null;
    }

    private static String tryXorAscii(byte[] buf, int len, int key) {
        if (key == 0) return null;
        var sb = new StringBuilder(len);
        for (int i = 0; i < len; i++) {
            int c = (buf[i] & 0xff) ^ key;
            if (c < 32 || c >= 127) return null;
            sb.append((char) c);
        }
        return sb.toString();
    }

    private static long signExtend(long v, int fromBits) {
        if (fromBits >= 64) return v;
        int shift = 64 - fromBits;
        return (v << shift) >> shift;
    }

    private long knownZeroOf(int id) {
        return (id >= 0 && id < knownZero.length) ? knownZero[id] : 0L;
    }

    private long knownOneOf(int id) {
        return (id >= 0 && id < knownOne.length) ? knownOne[id] : 0L;
    }

    /** Compute sound per-bit known-zero / known-one masks across SSA nodes (LLVM InstCombine-style KnownBits). */
    private void computeKnownBits(List<Integer> replace) {
        int n = all.size();
        knownZero = new long[n];
        knownOne = new long[n];
        for (int iter = 0; iter < 3; iter++) {
            boolean changed = false;
            for (int id = 0; id < n; id++) {
                Inst inst = all.get(id);
                if (inst.dead || inst.bits <= 0 || inst.bits > 64) continue;
                long wMask = maskBits(-1L, inst.bits);
                long kz = 0L, ko = 0L;
                switch (inst.kind) {
                    case CONST -> {
                        ko = inst.imm & wMask;
                        kz = (~inst.imm) & wMask;
                    }
                    case ZEXT -> {
                        if (inst.args.length == 1) {
                            int a = resolve(replace, inst.args[0]);
                            long srcMask = maskBits(-1L, all.get(a).bits);
                            kz = ((a < n ? knownZero[a] : 0L) & srcMask) | ((~srcMask) & wMask);
                            ko = (a < n ? knownOne[a] : 0L) & srcMask;
                        }
                    }
                    case TRUNC -> {
                        if (inst.args.length == 1) {
                            int a = resolve(replace, inst.args[0]);
                            kz = (a < n ? knownZero[a] : 0L) & wMask;
                            ko = (a < n ? knownOne[a] : 0L) & wMask;
                        }
                    }
                    case NOT -> {
                        if (inst.args.length == 1) {
                            int a = resolve(replace, inst.args[0]);
                            kz = (a < n ? knownOne[a] : 0L) & wMask;
                            ko = (a < n ? knownZero[a] : 0L) & wMask;
                        }
                    }
                    case AND -> {
                        if (inst.args.length == 2) {
                            int a = resolve(replace, inst.args[0]), b = resolve(replace, inst.args[1]);
                            kz = ((a < n ? knownZero[a] : 0L) | (b < n ? knownZero[b] : 0L)) & wMask;
                            ko = ((a < n ? knownOne[a] : 0L) & (b < n ? knownOne[b] : 0L)) & wMask;
                        }
                    }
                    case OR -> {
                        if (inst.args.length == 2) {
                            int a = resolve(replace, inst.args[0]), b = resolve(replace, inst.args[1]);
                            kz = ((a < n ? knownZero[a] : 0L) & (b < n ? knownZero[b] : 0L)) & wMask;
                            ko = ((a < n ? knownOne[a] : 0L) | (b < n ? knownOne[b] : 0L)) & wMask;
                        }
                    }
                    case XOR -> {
                        if (inst.args.length == 2) {
                            int a = resolve(replace, inst.args[0]), b = resolve(replace, inst.args[1]);
                            long az = a < n ? knownZero[a] : 0L, ao = a < n ? knownOne[a] : 0L;
                            long bz = b < n ? knownZero[b] : 0L, bo = b < n ? knownOne[b] : 0L;
                            kz = ((az & bz) | (ao & bo)) & wMask;
                            ko = ((az & bo) | (ao & bz)) & wMask;
                        }
                    }
                    case SHL -> {
                        if (inst.args.length == 2) {
                            int a = resolve(replace, inst.args[0]), b = resolve(replace, inst.args[1]);
                            if (all.get(b).kind == Kind.CONST) {
                                int sh = (int) (all.get(b).imm & 63);
                                if (sh >= 0 && sh < inst.bits) {
                                    long lowZ = sh == 0 ? 0L : ((1L << sh) - 1L);
                                    kz = (((a < n ? knownZero[a] : 0L) << sh) | lowZ) & wMask;
                                    ko = ((a < n ? knownOne[a] : 0L) << sh) & wMask;
                                }
                            }
                        }
                    }
                    case LSHR -> {
                        if (inst.args.length == 2) {
                            int a = resolve(replace, inst.args[0]), b = resolve(replace, inst.args[1]);
                            if (all.get(b).kind == Kind.CONST) {
                                int sh = (int) (all.get(b).imm & 63);
                                if (sh >= 0 && sh < inst.bits) {
                                    long hiZ = sh == 0 ? 0L : (~(wMask >>> sh)) & wMask;
                                    kz = (((a < n ? knownZero[a] : 0L) >>> sh) | hiZ) & wMask;
                                    ko = ((a < n ? knownOne[a] : 0L) >>> sh) & wMask;
                                }
                            }
                        }
                    }
                    default -> {
                        kz = (~wMask) & wMask;
                    }
                }
                if (kz != knownZero[id] || ko != knownOne[id]) {
                    knownZero[id] = kz;
                    knownOne[id] = ko;
                    changed = true;
                }
            }
            if (!changed) break;
        }
    }

    private Long matchMaskedSameBase(Inst n, int baseId) {
        if (n.kind == Kind.ZEXT && n.args.length == 1) {
            Inst inner = all.get(n.args[0]);
            if (inner.kind == Kind.AND && inner.args.length == 2 && all.get(inner.args[1]).kind == Kind.CONST) {
                Inst lhs = all.get(inner.args[0]);
                if (lhs.kind == Kind.TRUNC && lhs.args.length == 1 && lhs.args[0] == baseId) {
                    return maskBits(all.get(inner.args[1]).imm, inner.bits);
                }
            }
        }
        if (n.kind == Kind.AND && n.args.length == 2 && n.args[0] == baseId && all.get(n.args[1]).kind == Kind.CONST) {
            return maskBits(all.get(n.args[1]).imm, n.bits);
        }
        return null;
    }

    /** Ensure every optimization-synthesized pure node in a block is scheduled before its first consumer while preserving original block order. */
    private void repairBlockSchedules() {
        for (var blk : blocks) {
            List<Inst> ordered = new ArrayList<>(blk.insts.size());
            Set<Integer> placed = new HashSet<>();
            Set<Integer> inBlock = new HashSet<>();
            for (var inst : blk.insts) if (!inst.dead) inBlock.add(inst.id);
            List<Inst> terminators = new ArrayList<>(2);
            Set<Integer> visiting = new HashSet<>();
            for (var inst : blk.insts) {
                if (inst.dead) continue;
                if (isTerminator(inst.kind)) {
                    terminators.add(inst);
                    continue;
                }
                if (placed.contains(inst.id)) continue;
                visiting.clear();
                placePureDeps(inst, inBlock, placed, visiting, ordered, 0);
                if (placed.add(inst.id)) ordered.add(inst);
            }
            for (var term : terminators) {
                if (placed.contains(term.id)) continue;
                visiting.clear();
                placePureDeps(term, inBlock, placed, visiting, ordered, 0);
                if (placed.add(term.id)) ordered.add(term);
            }
            blk.insts.clear();
            blk.insts.addAll(ordered);
        }
    }

    private void placePureDeps(Inst inst, Set<Integer> inBlock, Set<Integer> placed, Set<Integer> visiting, List<Inst> out, int depth) {
        if (depth > 256 || !visiting.add(inst.id)) return;
        for (int a : inst.args) {
            if (a < 0 || a >= all.size() || !inBlock.contains(a) || placed.contains(a) || visiting.contains(a)) continue;
            Inst dep = all.get(a);
            if (dep.dead || dep.hasSideEffect() || dep.kind == Kind.PHI || dep.kind == Kind.LOAD || dep.kind == Kind.CALL_RET2 || dep.kind == Kind.PARAM) continue;
            placePureDeps(dep, inBlock, placed, visiting, out, depth + 1);
            if (placed.add(dep.id)) out.add(dep);
        }
        if (inst.callTargetId >= 0 && inst.callTargetId < all.size() && inBlock.contains(inst.callTargetId)
                && !placed.contains(inst.callTargetId) && !visiting.contains(inst.callTargetId)) {
            Inst dep = all.get(inst.callTargetId);
            if (!dep.dead && !dep.hasSideEffect() && dep.kind != Kind.PHI && dep.kind != Kind.LOAD
                    && dep.kind != Kind.CALL_RET2 && dep.kind != Kind.PARAM) {
                placePureDeps(dep, inBlock, placed, visiting, out, depth + 1);
                if (placed.add(dep.id)) out.add(dep);
            }
        }
        visiting.remove(inst.id);
    }

    private static long evalBswap(long v, int bits) {
        return switch (bits) {
            case 16 -> Short.toUnsignedLong(Short.reverseBytes((short) v));
            case 32 -> Integer.toUnsignedLong(Integer.reverseBytes((int) v));
            case 64 -> Long.reverseBytes(v);
            default -> maskBits(v, bits);
        };
    }

    private static long evalRot(long v, long shift, int bits, boolean left) {
        int w = Math.max(8, Math.min(64, bits));
        int s = (int) (shift & (w - 1));
        long mv = maskBits(v, w);
        if (s == 0) return mv;
        return left ? maskBits((mv << s) | (mv >>> (w - s)), w) : maskBits((mv >>> s) | (mv << (w - s)), w);
    }

    private static Long evalConstBinary(Kind k, long a, long b, int bits) {
        long ma = maskBits(a, bits), mb = maskBits(b, bits);
        return switch (k) {
            case ADD -> maskBits(ma + mb, bits);
            case SUB -> maskBits(ma - mb, bits);
            case MUL -> maskBits(ma * mb, bits);
            case MULHI_U -> bits == 64 ? Math.unsignedMultiplyHigh(ma, mb)
                : maskBits((ma * mb) >>> bits, bits);
            case MULHI_S -> bits == 64 ? Math.multiplyHigh(ma, mb)
                : maskBits((signExtend(ma, bits) * signExtend(mb, bits)) >>> bits, bits);
            case AND -> maskBits(ma & mb, bits);
            case OR -> maskBits(ma | mb, bits);
            case XOR -> maskBits(ma ^ mb, bits);
            case SHL -> maskBits(ma << (mb & (bits == 64 ? 63 : 31)), bits);
            case LSHR -> maskBits(ma >>> (mb & (bits == 64 ? 63 : 31)), bits);
            case ASHR -> maskBits(signExtend(ma, bits) >> (mb & (bits == 64 ? 63 : 31)), bits);
            case ROL -> evalRot(ma, mb, bits, true);
            case ROR -> evalRot(ma, mb, bits, false);
            case EQ -> ma == mb ? 1L : 0L;
            case NE -> ma != mb ? 1L : 0L;
            case ULT -> Long.compareUnsigned(ma, mb) < 0 ? 1L : 0L;
            case ULE -> Long.compareUnsigned(ma, mb) <= 0 ? 1L : 0L;
            case UGT -> Long.compareUnsigned(ma, mb) > 0 ? 1L : 0L;
            case UGE -> Long.compareUnsigned(ma, mb) >= 0 ? 1L : 0L;
            case SLT -> signExtend(ma, bits) < signExtend(mb, bits) ? 1L : 0L;
            case SLE -> signExtend(ma, bits) <= signExtend(mb, bits) ? 1L : 0L;
            case SGT -> signExtend(ma, bits) > signExtend(mb, bits) ? 1L : 0L;
            case SGE -> signExtend(ma, bits) >= signExtend(mb, bits) ? 1L : 0L;
            default -> null;
        };
    }

    private static boolean setReplace(List<Integer> replace, int from, int to) {
        if (from < 0 || from >= replace.size() || to < 0 || to >= replace.size()) return false;
        int root = resolve(replace, to);
        if (root == from) return false;
        replace.set(from, root);
        return true;
    }

    private static int resolve(List<Integer> replace, int id) {
        int cur = id;
        int steps = 0;
        while (cur >= 0 && cur < replace.size()) {
            int next = replace.get(cur);
            if (next == cur || ++steps > 1024) break;
            cur = next;
        }
        return cur;
    }

    private int countLive() {
        int c = 0;
        for (var i : all) if (!i.dead) c++;
        return c;
    }

    private static boolean isTerminator(Kind k) {
        return k == Kind.BR || k == Kind.COND_BR || k == Kind.SWITCH || k == Kind.RET || k == Kind.TAIL_CALL || k == Kind.TRAP;
    }

    /** Return live instructions in block `b` in valid SSA def-before-use order with terminator strictly last. */
    private List<Inst> orderedBlockInsts(BlockIR b) {
        Set<Integer> inBlock = new HashSet<>();
        List<Inst> nonTerms = new ArrayList<>();
        List<Inst> terms = new ArrayList<>();
        for (var inst : b.insts) {
            if (inst.dead) continue;
            if (isTerminator(inst.kind)) terms.add(inst);
            else { nonTerms.add(inst); inBlock.add(inst.id); }
        }
        List<Inst> ordered = new ArrayList<>(nonTerms.size() + terms.size());
        Set<Integer> placed = new HashSet<>();
        for (var inst : nonTerms) visitTopo(inst, inBlock, placed, ordered);
        ordered.addAll(terms);
        return ordered;
    }

    private void visitTopo(Inst inst, Set<Integer> inBlock, Set<Integer> placed, List<Inst> out) {
        if (!placed.add(inst.id)) return;
        for (int a : inst.args) {
            if (inBlock.contains(a) && !placed.contains(a)) {
                visitTopo(all.get(a), inBlock, placed, out);
            }
        }
        if (inst.callTargetId >= 0 && inBlock.contains(inst.callTargetId) && !placed.contains(inst.callTargetId)) {
            visitTopo(all.get(inst.callTargetId), inBlock, placed, out);
        }
        out.add(inst);
    }

    private String formatSsa() {
        var sb = new StringBuilder();
        for (var b : blocks) {
            sb.append("bb_%d (0x%08X):%n".formatted(b.id, b.startRva));
            for (var phi : b.phis) {
                if (phi.dead) continue;
                sb.append("  %%v%d : i%d = phi %s [".formatted(phi.id, phi.bits, phi.text));
                for (int k = 0; k < phi.args.length; k++) {
                    if (k > 0) sb.append(", ");
                    sb.append("bb_%d:%%v%d".formatted(phi.phiBlocks[k], phi.args[k]));
                }
                sb.append("]\n");
            }
            for (var inst : orderedBlockInsts(b)) {
                sb.append("  ");
                if (inst.producesValue()) sb.append("%%v%d : i%d = ".formatted(inst.id, inst.bits));
                sb.append(inst.kind.name().toLowerCase(Locale.ROOT));
                switch (inst.kind) {
                    case PARAM -> sb.append(" ").append(inst.text);
                    case CONST -> sb.append(" 0x").append(Long.toHexString(inst.imm));
                    case FCONST -> sb.append(" ").append(formatFloatBits(inst.imm, inst.bits));
                    case STACK_ADDR -> sb.append(" &").append(inst.text).append(" (sp%+d)".formatted(inst.imm));
                    case GLOBAL_ADDR -> {
                        sb.append(" &").append(inst.text).append(" (0x").append(Long.toHexString(inst.imm)).append(')');
                        String s = symbols.stringHint(inst.imm);
                        if (s != null) sb.append(" ; ").append(s);
                    }
                    case CALL, TAIL_CALL -> {
                        sb.append(" @").append(inst.text).append('(');
                        for (int k = 0; k < inst.args.length; k++) {
                            if (k > 0) sb.append(", ");
                            sb.append("%v").append(inst.args[k]);
                        }
                        sb.append(')');
                    }
                    case BR -> sb.append(" bb_").append(inst.targetTrue);
                    case COND_BR -> sb.append(" %v").append(inst.args[0])
                        .append(", bb_").append(inst.targetTrue).append(", bb_").append(inst.targetFalse);
                    case SWITCH -> {
                        sb.append(inst.args.length > 0 ? " %v" + inst.args[0] : " " + inst.text).append(" [");
                        if (inst.switchTargets != null) {
                            for (int c = 0; c < inst.switchTargets.length; c++) {
                                if (c > 0) sb.append(", ");
                                sb.append(c).append("->bb_").append(inst.switchTargets[c]);
                            }
                        }
                        sb.append(']');
                    }
                    case ASM, TRAP -> sb.append(" \"").append(inst.text).append('"');
                    default -> {
                        for (int a : inst.args) sb.append(" %v").append(a);
                    }
                }
                sb.append("    ; @%08X%n".formatted(inst.rva));
            }
        }
        return sb.toString();
    }

    static String formatFloatBits(long imm, int bits) {
        if (bits == 32) {
            float f = Float.intBitsToFloat((int) imm);
            return Float.isFinite(f) ? Float.toString(f) + "f" : "0x" + Integer.toHexString((int) imm);
        }
        double d = Double.longBitsToDouble(imm);
        return Double.isFinite(d) ? Double.toString(d) : "0x" + Long.toHexString(imm);
    }

    private static String llvmType(Inst i) {
        if (i.isFloat) return i.bits == 32 ? "float" : "double";
        return "i" + i.bits;
    }

    private String emitLlvm() {
        var sb = new StringBuilder();
        sb.append("; OhMyBinary lifted LLVM IR  —  ").append(functionName)
          .append(" @ 0x%08X (%d-bit)  |  Stack Frame HWM: 0x%x B%n".formatted(entryRva, ptrBits, stackHighWaterMark));
        for (var note : detectedNotes) sb.append("; [ANALYSIS] ").append(note).append('\n');
        String retLlvm = switch (returnKind) {
            case VOID -> "void";
            case FLOAT32 -> "float";
            case FLOAT64 -> "double";
            default -> "i" + ptrBits;
        };
        sb.append("define ").append(retLlvm).append(" @").append(functionName).append("(");
        List<Inst> params = all.stream().filter(i -> !i.dead && i.kind == Kind.PARAM).toList();
        for (int i = 0; i < params.size(); i++) {
            if (i > 0) sb.append(", ");
            sb.append(llvmType(params.get(i))).append(" %").append(params.get(i).text);
        }
        sb.append(") {\n");
        for (var b : blocks) {
            sb.append("bb_").append(b.id).append(":  ; @%08X%n".formatted(b.startRva));
            for (var phi : b.phis) {
                if (phi.dead) continue;
                sb.append("  %%v%d = phi %s ".formatted(phi.id, llvmType(phi)));
                for (int k = 0; k < phi.args.length; k++) {
                    if (k > 0) sb.append(", ");
                    sb.append("[ %s, %%bb_%d ]".formatted(llvmRef(phi.args[k]), phi.phiBlocks[k]));
                }
                sb.append('\n');
            }
            boolean hasTerm = false;
            for (var inst : orderedBlockInsts(b)) {
                if (inst.dead || inst.kind == Kind.PARAM || inst.kind == Kind.CONST || inst.kind == Kind.FCONST) continue;
                if (hasTerm) break;
                sb.append("  ");
                switch (inst.kind) {
                    case ADD, SUB, MUL, UDIV, SDIV, UREM, SREM, AND, OR, XOR, SHL, LSHR, ASHR -> sb.append(
                        "%%v%d = %s i%d %s, %s".formatted(inst.id, inst.kind.name().toLowerCase(Locale.ROOT),
                            inst.bits, llvmRef(inst.args[0]), llvmRef(inst.args[1])));
                    case MULHI_U, MULHI_S -> {
                        int w2 = inst.bits * 2;
                        String ext = inst.kind == Kind.MULHI_S ? "sext" : "zext";
                        sb.append("%%v%d_a = %s i%d %s to i%d\n  %%v%d_b = %s i%d %s to i%d\n  %%v%d_p = mul i%d %%v%d_a, %%v%d_b\n  %%v%d_s = lshr i%d %%v%d_p, %d\n  %%v%d = trunc i%d %%v%d_s to i%d"
                            .formatted(inst.id, ext, inst.bits, llvmRef(inst.args[0]), w2,
                                inst.id, ext, inst.bits, llvmRef(inst.args[1]), w2,
                                inst.id, w2, inst.id, inst.id,
                                inst.id, w2, inst.id, inst.bits,
                                inst.id, w2, inst.id, inst.bits));
                    }
                    case FADD, FSUB, FMUL, FDIV -> sb.append(
                        "%%v%d = %s %s %s, %s".formatted(inst.id, inst.kind.name().toLowerCase(Locale.ROOT),
                            llvmType(inst), llvmRef(inst.args[0]), llvmRef(inst.args[1])));
                    case FSQRT -> sb.append("%%v%d = call %s @llvm.sqrt.%s(%s %s)".formatted(
                        inst.id, llvmType(inst), inst.bits == 32 ? "f32" : "f64", llvmType(inst), llvmRef(inst.args[0])));
                    case FABS -> sb.append("%%v%d = call %s @llvm.fabs.%s(%s %s)".formatted(
                        inst.id, llvmType(inst), inst.bits == 32 ? "f32" : "f64", llvmType(inst), llvmRef(inst.args[0])));
                    case FNEG -> sb.append("%%v%d = fneg %s %s".formatted(inst.id, llvmType(inst), llvmRef(inst.args[0])));
                    case I2F -> sb.append("%%v%d = sitofp i%d %s to %s".formatted(inst.id, all.get(inst.args[0]).bits, llvmRef(inst.args[0]), llvmType(inst)));
                    case F2I -> sb.append("%%v%d = fptosi %s %s to i%d".formatted(inst.id, llvmType(all.get(inst.args[0])), llvmRef(inst.args[0]), inst.bits));
                    case F2F -> sb.append("%%v%d = %s %s %s to %s".formatted(
                        inst.id, inst.bits > all.get(inst.args[0]).bits ? "fpext" : "fptrunc",
                        llvmType(all.get(inst.args[0])), llvmRef(inst.args[0]), llvmType(inst)));
                    case FEQ, FNE, FLT, FLE, FGT, FGE -> {
                        String pred = switch (inst.kind) {
                            case FEQ -> "oeq"; case FNE -> "une"; case FLT -> "olt";
                            case FLE -> "ole"; case FGT -> "ogt"; default -> "oge";
                        };
                        sb.append("%%v%d = fcmp %s %s %s, %s".formatted(inst.id, pred,
                            llvmType(all.get(inst.args[0])), llvmRef(inst.args[0]), llvmRef(inst.args[1])));
                    }
                    case NOT -> sb.append("%%v%d = xor i%d %s, -1".formatted(inst.id, inst.bits, llvmRef(inst.args[0])));
                    case NEG -> sb.append("%%v%d = sub i%d 0, %s".formatted(inst.id, inst.bits, llvmRef(inst.args[0])));
                    case BSWAP -> sb.append("%%v%d = call i%d @llvm.bswap.i%d(i%d %s)".formatted(
                        inst.id, inst.bits, inst.bits, inst.bits, llvmRef(inst.args[0])));
                    case POPCNT -> sb.append("%%v%d = call i%d @llvm.ctpop.i%d(i%d %s)".formatted(
                        inst.id, inst.bits, inst.bits, inst.bits, llvmRef(inst.args[0])));
                    case TZCNT, BSF -> sb.append("%%v%d = call i%d @llvm.cttz.i%d(i%d %s, i1 false)".formatted(
                        inst.id, inst.bits, inst.bits, inst.bits, llvmRef(inst.args[0])));
                    case LZCNT, BSR -> sb.append("%%v%d = call i%d @llvm.ctlz.i%d(i%d %s, i1 false)".formatted(
                        inst.id, inst.bits, inst.bits, inst.bits, llvmRef(inst.args[0])));
                    case ZEXT, SEXT, TRUNC -> sb.append("%%v%d = %s i%d %s to i%d".formatted(
                        inst.id, inst.kind.name().toLowerCase(Locale.ROOT),
                        all.get(inst.args[0]).bits, llvmRef(inst.args[0]), inst.bits));
                    case EQ, NE, ULT, ULE, UGT, UGE, SLT, SLE, SGT, SGE -> sb.append(
                        "%%v%d = icmp %s i%d %s, %s".formatted(inst.id, inst.kind.name().toLowerCase(Locale.ROOT),
                            all.get(inst.args[0]).bits, llvmRef(inst.args[0]), llvmRef(inst.args[1])));
                    case SELECT -> sb.append("%%v%d = select i1 %s, %s %s, %s %s".formatted(
                        inst.id, llvmRef(inst.args[0]), llvmType(inst), llvmRef(inst.args[1]), llvmType(inst), llvmRef(inst.args[2])));
                    case STACK_ADDR -> sb.append("%%v%d = inttoptr i%d %d to ptr ; &%s".formatted(
                        inst.id, ptrBits, inst.imm, inst.text));
                    case GLOBAL_ADDR -> {
                        String hint = symbols.stringHint(inst.imm);
                        sb.append("%%v%d = inttoptr i%d 0x%x to ptr ; @%s%s".formatted(
                            inst.id, ptrBits, image.base() + inst.imm, inst.text, hint == null ? "" : " " + hint));
                    }
                    case LOAD -> sb.append("%%v%d = load %s, ptr %s".formatted(inst.id, llvmType(inst), llvmRef(inst.args[0])));
                    case GS_LOAD -> sb.append("%%v%d = load %s, ptr addrspace(256) inttoptr (i64 0x%x to ptr addrspace(256))".formatted(inst.id, llvmType(inst), inst.imm));
                    case CARRY -> sb.append("%%v%d = zext i1 false to %s ; CF".formatted(inst.id, llvmType(inst)));
                    case STORE -> sb.append("store %s %s, ptr %s".formatted(llvmType(all.get(inst.args[1])), llvmRef(inst.args[1]), llvmRef(inst.args[0])));
                    case CALL -> {
                        if (inst.bits == 0) {
                            sb.append("call void @%s(".formatted(inst.text));
                        } else {
                            sb.append("%%v%d = call %s @%s(".formatted(inst.id, llvmType(inst), inst.text));
                        }
                        for (int k = 0; k < inst.args.length; k++) {
                            if (k > 0) sb.append(", ");
                            sb.append(llvmType(all.get(inst.args[k]))).append(' ').append(llvmRef(inst.args[k]));
                        }
                        sb.append(')');
                    }
                    case CALL_RET2 -> sb.append("%%v%d = add i%d 0, 0 ; rdx return of %s".formatted(inst.id, inst.bits, llvmRef(inst.args[0])));
                    case TAIL_CALL -> { hasTerm = true; sb.append("ret %s 0 ; tail @%s".formatted(retLlvm, inst.text)); }
                    case BR -> { hasTerm = true; sb.append("br label %bb_").append(inst.targetTrue); }
                    case COND_BR -> {
                        hasTerm = true;
                        sb.append("br i1 %s, label %%bb_%d, label %%bb_%d".formatted(
                            llvmRef(inst.args[0]), inst.targetTrue, inst.targetFalse));
                    }
                    case SWITCH -> {
                        hasTerm = true;
                        sb.append("switch i64 ").append(inst.args.length > 0 ? llvmRef(inst.args[0]) : "0")
                          .append(", label %bb_").append(inst.switchTargets != null && inst.switchTargets.length > 0 ? inst.switchTargets[0] : 0)
                          .append(" [ ");
                        if (inst.switchTargets != null) {
                            for (int c = 0; c < inst.switchTargets.length; c++) {
                                sb.append("i64 ").append(c).append(", label %bb_").append(inst.switchTargets[c]).append(' ');
                            }
                        }
                        sb.append(']');
                    }
                    case RET -> {
                        hasTerm = true;
                        if (returnsVoid) sb.append("ret void");
                        else if (inst.args.length == 1) sb.append("ret %s %s".formatted(retLlvm, llvmRef(inst.args[0])));
                        else sb.append("ret ").append(retLlvm).append(returnKind == AbiAnalyzer.RetKind.FLOAT32 || returnKind == AbiAnalyzer.RetKind.FLOAT64 ? " 0.0" : " 0");
                    }
                    case TRAP -> { hasTerm = true; sb.append("unreachable ; trap ").append(inst.text); }
                    default -> sb.append("; asm: ").append(inst.text);
                }
                sb.append("  ; @%08X%n".formatted(inst.rva));
            }
            if (!hasTerm) sb.append("  unreachable\n");
        }
        sb.append("}\n");
        return sb.toString();
    }

    private String llvmRef(int id) {
        Inst n = all.get(id);
        if (n.kind == Kind.PARAM) return "%" + n.text;
        if (n.kind == Kind.CONST) return Long.toString(n.imm);
        if (n.kind == Kind.FCONST) return formatFloatBits(n.imm, n.bits).replace("f", "");
        return "%v" + id;
    }

    // --- Register & operand helpers ---

    private static int opBits(Instruction ins, int opIndex, int fallback) {
        int kind = ins.getOpKind(opIndex);
        if (kind == OpKind.REGISTER) return regBits(ins.getOpRegister(opIndex));
        if (kind == OpKind.MEMORY) return memSizeBits(ins.getMemorySize(), fallback);
        return fallback;
    }

    private static int memSizeBits(int memSize, int fallback) {
        return switch (memSize) {
            case MemorySize.UINT8, MemorySize.INT8 -> 8;
            case MemorySize.UINT16, MemorySize.INT16 -> 16;
            case MemorySize.UINT32, MemorySize.INT32, MemorySize.FLOAT32 -> 32;
            case MemorySize.UINT64, MemorySize.INT64, MemorySize.FLOAT64 -> 64;
            case MemorySize.UINT128, MemorySize.INT128, MemorySize.PACKED128_UINT8, MemorySize.PACKED128_UINT16,
                 MemorySize.PACKED128_UINT32, MemorySize.PACKED128_UINT64, MemorySize.PACKED128_FLOAT32,
                 MemorySize.PACKED128_FLOAT64 -> 128;
            default -> fallback > 0 ? fallback : 64;
        };
    }

    static int regBits(int r) {
        if (r >= Register.AL && r <= Register.R15L) return 8;
        if (r >= Register.AX && r <= Register.R15W) return 16;
        if (r >= Register.EAX && r <= Register.R15D) return 32;
        if (r >= Register.RAX && r <= Register.R15) return 64;
        if (r >= Register.XMM0 && r <= Register.XMM31) return 128;
        if (r >= Register.YMM0 && r <= Register.YMM31) return 256;
        return 64;
    }

    static int regCanonBits(int r) {
        if (r >= Register.XMM0 && r <= Register.XMM31) return 128;
        if (r >= Register.YMM0 && r <= Register.YMM31) return 256;
        return 64;
    }

    static String canonicalReg(int r) {
        return switch (r) {
            case Register.AL, Register.AH, Register.AX, Register.EAX, Register.RAX -> "rax";
            case Register.CL, Register.CH, Register.CX, Register.ECX, Register.RCX -> "rcx";
            case Register.DL, Register.DH, Register.DX, Register.EDX, Register.RDX -> "rdx";
            case Register.BL, Register.BH, Register.BX, Register.EBX, Register.RBX -> "rbx";
            case Register.SPL, Register.SP, Register.ESP, Register.RSP -> "rsp";
            case Register.BPL, Register.BP, Register.EBP, Register.RBP -> "rbp";
            case Register.SIL, Register.SI, Register.ESI, Register.RSI -> "rsi";
            case Register.DIL, Register.DI, Register.EDI, Register.RDI -> "rdi";
            case Register.R8L, Register.R8W, Register.R8D, Register.R8 -> "r8";
            case Register.R9L, Register.R9W, Register.R9D, Register.R9 -> "r9";
            case Register.R10L, Register.R10W, Register.R10D, Register.R10 -> "r10";
            case Register.R11L, Register.R11W, Register.R11D, Register.R11 -> "r11";
            case Register.R12L, Register.R12W, Register.R12D, Register.R12 -> "r12";
            case Register.R13L, Register.R13W, Register.R13D, Register.R13 -> "r13";
            case Register.R14L, Register.R14W, Register.R14D, Register.R14 -> "r14";
            case Register.R15L, Register.R15W, Register.R15D, Register.R15 -> "r15";
            default -> {
                if (r >= Register.XMM0 && r <= Register.XMM15) yield "xmm" + (r - Register.XMM0);
                if (r >= Register.YMM0 && r <= Register.YMM15) yield "xmm" + (r - Register.YMM0);
                yield "reg_" + r;
            }
        };
    }
}
