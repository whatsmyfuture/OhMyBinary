package omb;

import com.github.icedland.iced.x86.FlowControl;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * CFG + Braun SSA IR builder, AArch64 instruction lifter, constant/ADRP/MOVZ-MOVK folder,
 * stack-frame promoter, flag fuser, AAPCS64/Win64 ARM64 ABI analyzer, and DCE optimizer.
 */
final class Arm64Ssa {
    enum Kind {
        PARAM,
        CONST,
        GLOBAL_ADDR,
        GLOBAL_LOAD,
        STACK_ADDR,
        LOCAL_LOAD,
        LOCAL_STORE,
        LOAD,
        STORE,
        ADD, SUB, MUL, UDIV, SDIV,
        AND, OR, XOR, BIC, ORN, EON,
        SHL, LSHR, ASHR, ROR,
        NOT, NEG,
        ZEXT, SEXT, TRUNC,
        UBFX, SBFX,
        CLZ, RBIT, BSWAP,
        CMP,
        SELECT,
        PHI,
        CALL,
        TAIL_CALL,
        BR,
        COND_BR,
        RET,
        TRAP,
        ASM
    }

    enum FlagOp { SUB, ADD, AND }

    static final class Inst {
        final int id;
        final int block;
        final long rva;
        Kind kind;
        int bits;             // 8, 16, 32, 64
        int srcBits;          // for ZEXT/SEXT/UBFX/SBFX
        boolean signed;       // signed load/extend
        int[] args;           // operand SSA IDs
        int[] phiPreds;       // aligned predecessor block IDs for PHI
        long imm;             // constant / stack slot offset / global RVA / bitfield param
        long imm2;            // secondary imm (e.g. UBFX width)
        String text;          // cc / string literal / symbol name / asm text
        String callName;      // resolved callee name
        long callTargetRva = -1;
        int callTargetId = -1;
        boolean retVoid;
        AbiAnalyzer.ImportProto importProto;
        FlagOp flagOp = FlagOp.SUB;
        int regNum = -1;      // architectural register origin (0..30) for PARAM/PHI
        int targetTrue = -1;
        int targetFalse = -1;
        boolean dead;
        boolean isPageBase;   // true on ADRP before paired ADD/LDR

        Inst(int id, int block, long rva, Kind kind, int bits, int... args) {
            this.id = id;
            this.block = block;
            this.rva = rva;
            this.kind = kind;
            this.bits = bits;
            this.args = args;
        }
    }

    static final class Block {
        final int id;
        final long startRva;
        final List<Inst> phis = new ArrayList<>();
        final List<Inst> insts = new ArrayList<>();

        Block(int id, long startRva) {
            this.id = id;
            this.startRva = startRva;
        }
    }

    record CalleeAbi(int argCount, boolean returnsValue, boolean known) {}

    private record FlagState(int lhsId, int rhsId, int bits, FlagOp op) {}

    private record StackState(Long sp, Long fp) {}

    private static final String[] COND_NAMES = {
        "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
        "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"
    };

    private static final Map<String, CalleeAbi> CALLEE_ABI_CACHE = new ConcurrentHashMap<>();

    final Image image;
    final Listing listing;
    final Flow flow;
    final Symbols symbols;
    final long entryRva;
    final List<Block> blocks;
    final List<Inst> all = new ArrayList<>();
    final TreeMap<Integer, Integer> paramsByReg = new TreeMap<>();
    final List<Integer> paramIds = new ArrayList<>();
    final Set<Long> escapedSlots = new HashSet<>();
    final Set<Long> liveSlots = new TreeSet<>();
    final boolean returnsVoid;
    final int returnBits;
    final int rawSsaOps;
    final int liveSsaOps;
    final int prunedOps;
    final int missingInsns;
    final int totalInsns;

    // Builder transient state
    private final List<List<Integer>> predLists;
    private final StackState[] blockEntryStack;
    private final Set<Integer> savedCalleeRegs = new HashSet<>();
    private final Set<Long> savedCalleeSlots = new HashSet<>();
    private final List<Map<Integer, Integer>> currentDef;
    private final boolean[] sealed;
    private final List<Map<Integer, Inst>> incompletePhis;
    private final FlagState[] blockOutFlags;
    private final BitSet blockWrittenArgRegs; // tracks regs written in current block since last call
    private final Map<Integer, Integer> paramCache = new HashMap<>();
    private final List<Inst> retInsts = new ArrayList<>();
    private final int[] idom;
    private final boolean[] reachable;

    private Long curSp;
    private Long curFp;
    private FlagState curFlags;
    private int missingCounter;

    private Arm64Ssa(Image image, Listing listing, Flow flow, Symbols symbols) {
        this.image = image;
        this.listing = listing;
        this.flow = flow;
        this.symbols = symbols;
        this.totalInsns = listing.rows().size();
        this.entryRva = listing.rows().isEmpty() ? listing.range().start() : listing.rows().getFirst().rva();
        int n = flow.blocks().size();
        this.blocks = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            this.blocks.add(new Block(i, flow.blocks().get(i).start()));
        }
        this.predLists = flow.predecessors();
        this.idom = flow.dominators();
        this.reachable = new boolean[n];
        for (int i = 0; i < n; i++) this.reachable[i] = (n > 0 && idom[i] != -1);

        this.currentDef = new ArrayList<>(n);
        this.incompletePhis = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            this.currentDef.add(new HashMap<>());
            this.incompletePhis.add(new HashMap<>());
        }
        this.sealed = new boolean[n];
        this.blockOutFlags = new FlagState[n];
        this.blockWrittenArgRegs = new BitSet(8);
        this.blockEntryStack = computeStackFrames();

        if (n > 0) {
            detectPrologueCalleeSaves();
            liftAllBlocks();
            finalizeReturnValues();
            optimizeFixpoint();
            promoteHomeAndLocalSpills();
            optimizeFixpoint();
            runDce();
            collectLiveSlots();
        }

        // Compute final return convention & metrics
        boolean anyRetVal = false;
        int retW = 32;
        for (var r : retInsts) {
            if (!r.dead && r.args.length == 1) {
                anyRetVal = true;
                Inst v = all.get(r.args[0]);
                if (v.bits == 64 || v.kind == Kind.GLOBAL_ADDR || v.kind == Kind.STACK_ADDR || v.kind == Kind.PARAM) {
                    retW = 64;
                }
            }
        }
        this.returnsVoid = !retInsts.isEmpty() && !anyRetVal;
        this.returnBits = anyRetVal ? retW : 0;

        for (var e : paramsByReg.entrySet()) {
            int pid = e.getValue();
            if (!all.get(pid).dead) paramIds.add(pid);
        }

        int rawOps = 0, live = 0;
        for (var inst : all) {
            if (inst.kind == Kind.PARAM || inst.kind == Kind.PHI || inst.kind == Kind.BR) continue;
            rawOps++;
            if (!inst.dead) live++;
        }
        this.rawSsaOps = rawOps;
        this.liveSsaOps = live;
        this.prunedOps = Math.max(0, rawOps - live);
        this.missingInsns = missingCounter;
    }

    static Arm64Ssa build(Image image, Listing listing, Symbols symbols) {
        Flow flow = Flow.build(listing, image);
        return new Arm64Ssa(image, listing, flow, symbols);
    }

    // -------------------------------------------------------------------------
    // 1. Stack Frame & Callee-Save Prologue/Epilogue Tracking
    // -------------------------------------------------------------------------

    private StackState[] computeStackFrames() {
        int n = flow.blocks().size();
        StackState[] entry = new StackState[n];
        if (n == 0) return entry;
        entry[0] = new StackState(0L, null);
        ArrayDeque<Integer> work = new ArrayDeque<>();
        work.add(0);
        while (!work.isEmpty()) {
            int bi = work.removeFirst();
            StackState st = entry[bi];
            Long sp = st.sp();
            Long fp = st.fp();
            var blk = flow.blocks().get(bi);
            for (var line : blk.lines()) {
                StackState next = advanceStack(sp, fp, line);
                sp = next.sp();
                fp = next.fp();
            }
            for (int succ : flow.successors(bi)) {
                if (succ >= 0 && succ < n && entry[succ] == null) {
                    entry[succ] = new StackState(sp, fp);
                    work.add(succ);
                }
            }
        }
        for (int i = 0; i < n; i++) {
            if (entry[i] == null) entry[i] = new StackState(0L, null);
        }
        return entry;
    }

    private StackState advanceStack(Long sp, Long fp, Listing.Line line) {
        String op = line.op().toLowerCase(Locale.ROOT);
        int w = parseRawWord(line.bytes());
        if (op.equals("stp") || op.equals("ldp")) {
            if (w != 0 && (w & 0x3A000000) == 0x28000000) {
                int rn = (w >>> 5) & 31;
                int mode = (w >>> 23) & 3; // 1 = post-index, 2 = signed offset, 3 = pre-index
                if (rn == 31 && (mode == 1 || mode == 3) && sp != null) {
                    boolean sf = w < 0;
                    int scale = sf ? 8 : 4;
                    long imm = sext((w >>> 15) & 0x7FL, 7) * scale;
                    return new StackState(sp + imm, fp);
                }
            }
            return new StackState(sp, fp);
        }
        if (op.equals("sub") || op.equals("add")) {
            String[] ops = splitOps(line.args());
            if (ops.length == 3 && ops[0].equals("sp") && ops[1].equals("sp") && sp != null) {
                Long imm = parseImm(ops[2]);
                if (imm != null) return new StackState(op.equals("sub") ? sp - imm : sp + imm, fp);
                return new StackState(null, fp);
            }
            if (ops.length == 3 && ops[0].equals("x29") && ops[1].equals("sp") && sp != null) {
                Long imm = parseImm(ops[2]);
                if (imm != null) return new StackState(sp, op.equals("sub") ? sp - imm : sp + imm);
            }
            if (ops.length == 3 && ops[0].equals("sp") && ops[1].equals("x29") && fp != null) {
                Long imm = parseImm(ops[2]);
                if (imm != null) return new StackState(op.equals("sub") ? fp - imm : fp + imm, fp);
            }
        }
        if (op.equals("mov")) {
            String[] ops = splitOps(line.args());
            if (ops.length == 2) {
                if (ops[0].equals("x29") && ops[1].equals("sp")) return new StackState(sp, sp);
                if (ops[0].equals("sp") && ops[1].equals("x29")) return new StackState(fp, fp);
            }
        }
        if (op.equals("bl") && line.target() != -1 && sp != null) {
            int cookieDelta = securityCookieStackDelta(image, line.target());
            if (cookieDelta != 0) return new StackState(sp + cookieDelta, fp);
        }
        if (op.equals(".word") && w != 0 && (w & 0x3B200400) == 0x38000400) {
            // LDR/STR pre-index or post-index on SP
            int rn = (w >>> 5) & 31;
            if (rn == 31 && sp != null) {
                long imm9 = sext((w >>> 12) & 0x1FFL, 9);
                return new StackState(sp + imm9, fp);
            }
        }
        return new StackState(sp, fp);
    }

    private void detectPrologueCalleeSaves() {
        var b0 = flow.blocks().getFirst();
        Long sp = 0L;
        Long fp = null;
        int limit = Math.min(b0.lines().size(), 14);
        for (int i = 0; i < limit; i++) {
            var line = b0.lines().get(i);
            String op = line.op().toLowerCase(Locale.ROOT);
            int w = parseRawWord(line.bytes());
            if (op.equals("stp") && w != 0 && (w & 0x3A000000) == 0x28000000) {
                int rn = (w >>> 5) & 31;
                int rt = w & 31;
                int rt2 = (w >>> 10) & 31;
                int mode = (w >>> 23) & 3;
                boolean sf = w < 0;
                int scale = sf ? 8 : 4;
                long imm = sext((w >>> 15) & 0x7FL, 7) * scale;
                if (isCalleeSavedOrFrame(rt) && isCalleeSavedOrFrame(rt2) && (rn == 31 || rn == 29)) {
                    Long base = (rn == 31) ? sp : fp;
                    if (base != null) {
                        long addr = (mode == 1) ? base : (base + imm);
                        savedCalleeRegs.add(rt);
                        savedCalleeRegs.add(rt2);
                        savedCalleeSlots.add(addr);
                        savedCalleeSlots.add(addr + scale);
                    }
                }
            } else if ((op.equals("str") || op.equals("stur")) && sp != null) {
                String[] ops = splitOps(line.args());
                if (ops.length == 2) {
                    int rt = regNum(ops[0]);
                    if (isCalleeSavedOrFrame(rt)) {
                        Long slot = resolveStackMemSlot(ops[1], sp, fp);
                        if (slot != null) {
                            savedCalleeRegs.add(rt);
                            savedCalleeSlots.add(slot);
                        }
                    }
                }
            }
            StackState next = advanceStack(sp, fp, line);
            sp = next.sp();
            fp = next.fp();
        }
    }

    private static boolean isCalleeSavedOrFrame(int reg) {
        return reg >= 19 && reg <= 30;
    }

    // -------------------------------------------------------------------------
    // 2. Braun SSA Construction & AArch64 Lifting
    // -------------------------------------------------------------------------

    private void liftAllBlocks() {
        List<Integer> rpo = flow.rpoOrder();
        Set<Integer> lifted = new HashSet<>();
        for (int bi : rpo) {
            if (!reachable[bi]) continue;
            // Seal block if all reachable predecessors are already lifted
            if (allReachablePredsLifted(bi, lifted)) {
                sealed[bi] = true;
            }
            liftBlock(bi);
            lifted.add(bi);
            // Seal any successor whose reachable predecessors are now all lifted
            for (int succ : flow.successors(bi)) {
                if (succ >= 0 && succ < blocks.size() && reachable[succ] && !sealed[succ]
                        && allReachablePredsLifted(succ, lifted)) {
                    sealBlock(succ);
                }
            }
        }
        // Final seal pass for any remaining unsealed blocks (loop headers / irreducible regions)
        for (int bi : rpo) {
            if (reachable[bi] && !sealed[bi]) sealBlock(bi);
        }
    }

    private boolean allReachablePredsLifted(int bi, Set<Integer> lifted) {
        for (int p : predLists.get(bi)) {
            if (reachable[p] && !lifted.contains(p)) return false;
        }
        return true;
    }

    private void sealBlock(int bi) {
        if (sealed[bi]) return;
        for (var e : incompletePhis.get(bi).entrySet()) {
            addPhiOperands(bi, e.getKey(), e.getValue());
        }
        incompletePhis.get(bi).clear();
        sealed[bi] = true;
    }

    private void writeReg(int bi, int reg, int valId) {
        if (reg < 0 || reg > 30) return;
        currentDef.get(bi).put(reg, valId);
        if (reg <= 7) {
            blockWrittenArgRegs.set(reg);
        }
    }

    private int readReg(int bi, int reg, int bits, long rva) {
        if (reg == 31) return emitConst(bi, rva, 0L, bits);
        if (reg < 0 || reg > 30) return emitConst(bi, rva, 0L, bits);
        int id = readRegRaw(bi, reg);
        return coerceWidth(bi, rva, id, bits);
    }

    private int readRegRaw(int bi, int reg) {
        Integer def = currentDef.get(bi).get(reg);
        if (def != null) return def;
        return readRegRecursive(bi, reg);
    }

    private int readRegRecursive(int bi, int reg) {
        List<Integer> rPreds = reachablePreds(bi);
        if (rPreds.isEmpty()) {
            // Entry block (block 0): live-in parameter!
            return getOrCreateParam(reg);
        }
        int val;
        if (!sealed[bi]) {
            Inst phi = createPhi(bi, reg);
            incompletePhis.get(bi).put(reg, phi);
            val = phi.id;
        } else if (rPreds.size() == 1) {
            val = readRegRaw(rPreds.getFirst(), reg);
        } else {
            Inst phi = createPhi(bi, reg);
            writeRegSilent(bi, reg, phi.id);
            val = addPhiOperands(bi, reg, phi);
        }
        writeRegSilent(bi, reg, val);
        return val;
    }

    private void writeRegSilent(int bi, int reg, int valId) {
        currentDef.get(bi).put(reg, valId);
    }

    private Inst createPhi(int bi, int reg) {
        Inst phi = new Inst(all.size(), bi, blocks.get(bi).startRva, Kind.PHI, 64);
        phi.regNum = reg;
        phi.phiPreds = new int[0];
        all.add(phi);
        blocks.get(bi).phis.add(phi);
        return phi;
    }

    private int addPhiOperands(int bi, int reg, Inst phi) {
        List<Integer> rPreds = reachablePreds(bi);
        int[] ops = new int[rPreds.size()];
        int[] preds = new int[rPreds.size()];
        int maxBits = 32;
        for (int i = 0; i < rPreds.size(); i++) {
            int p = rPreds.get(i);
            preds[i] = p;
            ops[i] = readRegRaw(p, reg);
            if (all.get(ops[i]).bits == 64) maxBits = 64;
        }
        phi.args = ops;
        phi.phiPreds = preds;
        phi.bits = maxBits;
        return tryRemoveTrivialPhi(phi);
    }

    private int tryRemoveTrivialPhi(Inst phi) {
        int same = -1;
        for (int op : phi.args) {
            if (op == same || op == phi.id) continue;
            if (same != -1) return phi.id; // non-trivial
            same = op;
        }
        if (same == -1) return phi.id;
        phi.dead = true;
        replaceAllUses(phi.id, same);
        // Update currentDef maps
        for (var m : currentDef) {
            for (var e : m.entrySet()) {
                if (e.getValue() == phi.id) e.setValue(same);
            }
        }
        return same;
    }

    private void replaceAllUses(int oldId, int newId) {
        if (oldId == newId) return;
        for (var inst : all) {
            if (inst.dead) continue;
            for (int i = 0; i < inst.args.length; i++) {
                if (inst.args[i] == oldId) inst.args[i] = newId;
            }
            if (inst.callTargetId == oldId) inst.callTargetId = newId;
        }
    }

    private int getOrCreateParam(int reg) {
        Integer existing = paramCache.get(reg);
        if (existing != null) return existing;
        Inst p = new Inst(all.size(), 0, entryRva, Kind.PARAM, 64);
        p.regNum = reg;
        p.text = "x" + reg;
        all.add(p);
        paramCache.put(reg, p.id);
        if (reg >= 0 && reg <= 7) paramsByReg.put(reg, p.id);
        return p.id;
    }

    private List<Integer> reachablePreds(int bi) {
        List<Integer> out = new ArrayList<>();
        for (int p : predLists.get(bi)) {
            if (reachable[p]) out.add(p);
        }
        return out;
    }

    private Inst addInst(int bi, long rva, Kind kind, int bits, int... args) {
        Inst inst = new Inst(all.size(), bi, rva, kind, bits, args);
        all.add(inst);
        blocks.get(bi).insts.add(inst);
        return inst;
    }

    private int emitConst(int bi, long rva, long value, int bits) {
        long masked = (bits == 32) ? (value & 0xFFFFFFFFL) : value;
        Inst c = new Inst(all.size(), bi, rva, Kind.CONST, bits);
        c.imm = masked;
        all.add(c);
        blocks.get(bi).insts.add(c);
        return c.id;
    }

    private int coerceWidth(int bi, long rva, int id, int targetBits) {
        Inst v = all.get(id);
        if (v.bits == targetBits) return id;
        if (v.kind == Kind.CONST) {
            return emitConst(bi, rva, v.imm, targetBits);
        }
        if (targetBits == 64 && v.bits == 32) {
            // In AArch64, every 32-bit register write already zero-extends into 64-bit xN!
            return id;
        }
        if (targetBits == 32 && v.bits == 64) {
            if (v.kind == Kind.PARAM) {
                Inst t = addInst(bi, rva, Kind.TRUNC, 32, id);
                return t.id;
            }
            if (v.kind == Kind.LOCAL_LOAD && v.bits == 32) return id;
            Inst t = addInst(bi, rva, Kind.TRUNC, 32, id);
            return t.id;
        }
        return id;
    }

    // -------------------------------------------------------------------------
    // 3. Per-Block Lifting
    // -------------------------------------------------------------------------

    private void liftBlock(int bi) {
        curSp = blockEntryStack[bi].sp();
        curFp = blockEntryStack[bi].fp();
        blockWrittenArgRegs.clear();

        // Propagate incoming flags if unique predecessor defined them
        List<Integer> rPreds = reachablePreds(bi);
        curFlags = (rPreds.size() == 1) ? blockOutFlags[rPreds.getFirst()] : null;

        var fblk = flow.blocks().get(bi);
        boolean terminated = false;
        for (int li = 0; li < fblk.lines().size(); li++) {
            var line = fblk.lines().get(li);
            terminated = liftLine(bi, fblk, line);
            StackState next = advanceStack(curSp, curFp, line);
            curSp = next.sp();
            curFp = next.fp();
            if (terminated) break;
        }
        blockOutFlags[bi] = curFlags;
        if (!terminated) {
            if (fblk.next() >= 0) {
                Inst br = addInst(bi, fblk.tail().rva(), Kind.BR, 0);
                br.targetTrue = fblk.next();
            } else if (fblk.taken() >= 0) {
                Inst br = addInst(bi, fblk.tail().rva(), Kind.BR, 0);
                br.targetTrue = fblk.taken();
            }
        }
    }

    private boolean liftLine(int bi, Flow.Block fblk, Listing.Line line) {
        String op = line.op().toLowerCase(Locale.ROOT);
        String[] ops = splitOps(line.args());
        long rva = line.rva();
        int w = parseRawWord(line.bytes());

        // Handle .word extra AArch64 encodings (PAC/BTI hints, udiv/sdiv, csinv/csneg, add/sub ext, ldr lit, etc.)
        if (op.equals(".word")) {
            return liftExtraWord(bi, rva, w, line);
        }

        switch (op) {
            case "nop" -> { return false; }

            case "ret" -> {
                Inst ret = addInst(bi, rva, Kind.RET, 0);
                retInsts.add(ret);
                return true;
            }

            case "brk", "svc" -> {
                Inst trap = addInst(bi, rva, Kind.TRAP, 0);
                trap.text = line.asm();
                return op.equals("brk");
            }

            case "b" -> {
                if (fblk.taken() >= 0) {
                    Inst br = addInst(bi, rva, Kind.BR, 0);
                    br.targetTrue = fblk.taken();
                    return true;
                }
                // Tail call outside function bounds!
                long tgt = line.target();
                if (tgt != -1) {
                    emitCallOrTail(bi, rva, tgt, -1, null, true);
                    return true;
                }
                emitAsmFallback(bi, rva, line);
                return true;
            }

            case "br" -> {
                if (ops.length == 1) {
                    int rn = regNum(ops[0]);
                    int targetId = readReg(bi, rn, 64, rva);
                    Inst tv = all.get(targetId);
                    if (tv.kind == Kind.GLOBAL_LOAD && tv.callName != null) {
                        emitCallOrTail(bi, rva, tv.imm, -1, tv.callName, true);
                        return true;
                    }
                    if (tv.kind == Kind.GLOBAL_ADDR) {
                        emitCallOrTail(bi, rva, tv.imm, -1, null, true);
                        return true;
                    }
                    emitCallOrTail(bi, rva, -1, targetId, null, true);
                    return true;
                }
                emitAsmFallback(bi, rva, line);
                return true;
            }

            case "bl" -> {
                long tgt = line.target();
                // Strip MSVC ARM64 __security_push_cookie / __security_pop_cookie boilerplate!
                if (tgt != -1 && securityCookieStackDelta(image, tgt) != 0) {
                    return false;
                }
                emitCallOrTail(bi, rva, tgt, -1, null, false);
                return false;
            }

            case "blr" -> {
                if (ops.length == 1) {
                    int rn = regNum(ops[0]);
                    int targetId = readReg(bi, rn, 64, rva);
                    Inst tv = all.get(targetId);
                    if (tv.kind == Kind.GLOBAL_LOAD && tv.callName != null) {
                        emitCallOrTail(bi, rva, tv.imm, -1, tv.callName, false);
                        return false;
                    }
                    if (tv.kind == Kind.GLOBAL_ADDR) {
                        emitCallOrTail(bi, rva, tv.imm, -1, null, false);
                        return false;
                    }
                    emitCallOrTail(bi, rva, -1, targetId, null, false);
                    return false;
                }
                emitAsmFallback(bi, rva, line);
                return false;
            }

            case "cbz", "cbnz" -> {
                if (ops.length >= 2) {
                    int bits = regBits(ops[0]);
                    int vId = readReg(bi, regNum(ops[0]), bits, rva);
                    int zId = emitConst(bi, rva, 0L, bits);
                    Inst cmp = addInst(bi, rva, Kind.CMP, 1, vId, zId);
                    cmp.text = op.equals("cbz") ? "eq" : "ne";
                    cmp.flagOp = FlagOp.SUB;
                    emitCondBranch(bi, fblk, rva, cmp.id, line);
                    return true;
                }
                emitAsmFallback(bi, rva, line);
                return true;
            }

            case "tbz", "tbnz" -> {
                if (ops.length >= 3) {
                    int bits = regBits(ops[0]);
                    Long bit = parseImm(ops[1]);
                    if (bit != null) {
                        int vId = readReg(bi, regNum(ops[0]), bits, rva);
                        int mId = emitConst(bi, rva, 1L << bit, bits);
                        int zId = emitConst(bi, rva, 0L, bits);
                        Inst and = addInst(bi, rva, Kind.AND, bits, vId, mId);
                        Inst cmp = addInst(bi, rva, Kind.CMP, 1, and.id, zId);
                        cmp.text = op.equals("tbz") ? "eq" : "ne";
                        cmp.flagOp = FlagOp.SUB;
                        emitCondBranch(bi, fblk, rva, cmp.id, line);
                        return true;
                    }
                }
                emitAsmFallback(bi, rva, line);
                return true;
            }

            case "adrp", "adr" -> {
                if (ops.length == 2) {
                    int rd = regNum(ops[0]);
                    Long addr = line.relative() != -1 ? line.relative() : parseHexOrDec(ops[1]);
                    if (addr != null) {
                        Inst ga = makeGlobalAddr(bi, rva, addr, op.equals("adrp"));
                        writeReg(bi, rd, ga.id);
                        return false;
                    }
                }
                emitAsmFallback(bi, rva, line);
                return false;
            }

            case "mov" -> {
                if (ops.length == 2) {
                    if (ops[0].equals("x29") && ops[1].equals("sp")) return false; // prologue FP setup
                    if (ops[0].equals("sp") && ops[1].equals("x29")) return false; // epilogue SP restore
                    int rd = regNum(ops[0]);
                    int bits = regBits(ops[0]);
                    if (ops[1].startsWith("#")) {
                        Long imm = parseImm(ops[1]);
                        if (imm != null) {
                            writeReg(bi, rd, emitConst(bi, rva, imm, bits));
                            return false;
                        }
                    } else if (ops[1].equals("sp") && curSp != null) {
                        Inst sa = addInst(bi, rva, Kind.STACK_ADDR, 64);
                        sa.imm = curSp;
                        writeReg(bi, rd, sa.id);
                        return false;
                    } else if (ops[1].equals("x29") && curFp != null) {
                        Inst sa = addInst(bi, rva, Kind.STACK_ADDR, 64);
                        sa.imm = curFp;
                        writeReg(bi, rd, sa.id);
                        return false;
                    } else {
                        int rm = regNum(ops[1]);
                        int val = readReg(bi, rm, bits, rva);
                        writeReg(bi, rd, val);
                        return false;
                    }
                }
                emitAsmFallback(bi, rva, line);
                return false;
            }

            case "movz", "movn", "movk" -> {
                if (ops.length >= 2) {
                    int rd = regNum(ops[0]);
                    int bits = regBits(ops[0]);
                    Long imm16 = parseImm(ops[1]);
                    int shift = 0;
                    if (ops.length >= 3 && ops[2].toLowerCase(Locale.ROOT).startsWith("lsl")) {
                        Long s = parseImm(ops[2].substring(3).trim());
                        if (s != null) shift = s.intValue();
                    }
                    if (imm16 != null) {
                        long shifted = (imm16 & 0xFFFFL) << shift;
                        long mask = bits == 32 ? 0xFFFFFFFFL : -1L;
                        if (op.equals("movz")) {
                            writeReg(bi, rd, emitConst(bi, rva, shifted & mask, bits));
                        } else if (op.equals("movn")) {
                            writeReg(bi, rd, emitConst(bi, rva, (~shifted) & mask, bits));
                        } else {
                            // movk: merge 16-bit lane into existing value (folds into single CONST if prev is CONST!)
                            int prevId = readReg(bi, rd, bits, rva);
                            Inst prev = all.get(prevId);
                            long laneMask = ~(0xFFFFL << shift);
                            if (prev.kind == Kind.CONST) {
                                long combined = ((prev.imm & laneMask) | shifted) & mask;
                                writeReg(bi, rd, emitConst(bi, rva, combined, bits));
                            } else {
                                int cleared = addInst(bi, rva, Kind.AND, bits, prevId, emitConst(bi, rva, laneMask & mask, bits)).id;
                                int merged = addInst(bi, rva, Kind.OR, bits, cleared, emitConst(bi, rva, shifted & mask, bits)).id;
                                writeReg(bi, rd, merged);
                            }
                        }
                        return false;
                    }
                }
                emitAsmFallback(bi, rva, line);
                return false;
            }

            case "add", "adds", "sub", "subs" -> {
                if (ops.length >= 3) {
                    boolean isSub = op.startsWith("sub");
                    boolean setFlags = op.endsWith("s");
                    if (ops[0].equals("sp") && ops[1].equals("sp")) return false; // stack alloc/dealloc

                    int rd = regNum(ops[0]);
                    int bits = regBits(ops[0]);

                    // Check stack address computation: add/sub rd, sp/x29, #imm
                    if ((ops[1].equals("sp") || ops[1].equals("x29")) && ops[2].startsWith("#")) {
                        Long base = ops[1].equals("sp") ? curSp : curFp;
                        Long imm = parseImm(ops[2]);
                        if (base != null && imm != null) {
                            Inst sa = addInst(bi, rva, Kind.STACK_ADDR, 64);
                            sa.imm = isSub ? (base - imm) : (base + imm);
                            writeReg(bi, rd, sa.id);
                            return false;
                        }
                    }

                    int rn = regNum(ops[1]);
                    int lhsId = readReg(bi, rn, bits, rva);
                    int rhsId = readOperandVal(bi, rva, ops, 2, bits, w);

                    // ADRP + ADD folding (or line.relative() resolution)!
                    if (!isSub && !setFlags && ops[2].startsWith("#")) {
                        Inst lhsInst = all.get(lhsId);
                        Long imm = parseImm(ops[2]);
                        if (lhsInst.kind == Kind.GLOBAL_ADDR && imm != null) {
                            long resolved = lhsInst.imm + imm;
                            Inst ga = makeGlobalAddr(bi, rva, resolved, false);
                            writeReg(bi, rd, ga.id);
                            return false;
                        }
                        if (line.relative() != -1 && imm != null) {
                            Inst ga = makeGlobalAddr(bi, rva, line.relative(), false);
                            writeReg(bi, rd, ga.id);
                            return false;
                        }
                        if (lhsInst.kind == Kind.STACK_ADDR && imm != null) {
                            Inst sa = addInst(bi, rva, Kind.STACK_ADDR, 64);
                            sa.imm = lhsInst.imm + imm;
                            writeReg(bi, rd, sa.id);
                            return false;
                        }
                    }

                    Inst res = addInst(bi, rva, isSub ? Kind.SUB : Kind.ADD, bits, lhsId, rhsId);
                    if (rd != 31) writeReg(bi, rd, res.id);
                    if (setFlags) {
                        curFlags = new FlagState(lhsId, rhsId, bits, isSub ? FlagOp.SUB : FlagOp.ADD);
                    }
                    return false;
                }
                emitAsmFallback(bi, rva, line);
                return false;
            }

            case "cmp", "cmn" -> {
                if (ops.length >= 2) {
                    int bits = regBits(ops[0]);
                    int lhsId = readReg(bi, regNum(ops[0]), bits, rva);
                    int rhsId = readOperandVal(bi, rva, ops, 1, bits, w);
                    curFlags = new FlagState(lhsId, rhsId, bits, op.equals("cmp") ? FlagOp.SUB : FlagOp.ADD);
                    return false;
                }
                emitAsmFallback(bi, rva, line);
                return false;
            }

            case "tst" -> {
                if (ops.length >= 2) {
                    int bits = regBits(ops[0]);
                    int lhsId = readReg(bi, regNum(ops[0]), bits, rva);
                    int rhsId = readOperandVal(bi, rva, ops, 1, bits, w);
                    curFlags = new FlagState(lhsId, rhsId, bits, FlagOp.AND);
                    return false;
                }
                emitAsmFallback(bi, rva, line);
                return false;
            }

            case "mul" -> {
                if (ops.length == 3) {
                    int rd = regNum(ops[0]), bits = regBits(ops[0]);
                    int a = readReg(bi, regNum(ops[1]), bits, rva);
                    int b = readReg(bi, regNum(ops[2]), bits, rva);
                    writeReg(bi, rd, addInst(bi, rva, Kind.MUL, bits, a, b).id);
                    return false;
                }
                emitAsmFallback(bi, rva, line);
                return false;
            }

            case "madd", "msub" -> {
                if (ops.length == 4) {
                    int rd = regNum(ops[0]), bits = regBits(ops[0]);
                    int rn = readReg(bi, regNum(ops[1]), bits, rva);
                    int rm = readReg(bi, regNum(ops[2]), bits, rva);
                    int raReg = regNum(ops[3]);
                    int prod = addInst(bi, rva, Kind.MUL, bits, rn, rm).id;
                    if (raReg == 31) {
                        int val = op.equals("msub") ? addInst(bi, rva, Kind.NEG, bits, prod).id : prod;
                        writeReg(bi, rd, val);
                    } else {
                        int ra = readReg(bi, raReg, bits, rva);
                        int val = addInst(bi, rva, op.equals("msub") ? Kind.SUB : Kind.ADD, bits, ra, prod).id;
                        writeReg(bi, rd, val);
                    }
                    return false;
                }
                emitAsmFallback(bi, rva, line);
                return false;
            }

            case "udiv", "sdiv" -> {
                if (ops.length == 3) {
                    int rd = regNum(ops[0]), bits = regBits(ops[0]);
                    int a = readReg(bi, regNum(ops[1]), bits, rva);
                    int b = readReg(bi, regNum(ops[2]), bits, rva);
                    writeReg(bi, rd, addInst(bi, rva, op.equals("sdiv") ? Kind.SDIV : Kind.UDIV, bits, a, b).id);
                    return false;
                }
                emitAsmFallback(bi, rva, line);
                return false;
            }

            case "and", "ands", "orr", "eor", "bic", "bics", "orn", "eon" -> {
                if (ops.length >= 3) {
                    int rd = regNum(ops[0]), bits = regBits(ops[0]);
                    boolean setFlags = op.endsWith("s");
                    int rnReg = regNum(ops[1]);
                    int rhsId = readOperandVal(bi, rva, ops, 2, bits, w);
                    // `orn rd, xzr, rm` == `mvn rd, rm` (`~rm`)!
                    if (op.equals("orn") && rnReg == 31) {
                        writeReg(bi, rd, addInst(bi, rva, Kind.NOT, bits, rhsId).id);
                        return false;
                    }
                    int lhsId = readReg(bi, rnReg, bits, rva);
                    Kind k = switch (op) {
                        case "and", "ands" -> Kind.AND;
                        case "orr" -> Kind.OR;
                        case "eor" -> Kind.XOR;
                        case "bic", "bics" -> Kind.BIC;
                        case "orn" -> Kind.ORN;
                        default -> Kind.EON;
                    };
                    Inst res = addInst(bi, rva, k, bits, lhsId, rhsId);
                    if (rd != 31) writeReg(bi, rd, res.id);
                    if (setFlags) {
                        if (op.equals("ands") && rd == 31) {
                            curFlags = new FlagState(lhsId, rhsId, bits, FlagOp.AND);
                        } else {
                            curFlags = new FlagState(res.id, emitConst(bi, rva, 0L, bits), bits, FlagOp.SUB);
                        }
                    }
                    return false;
                }
                emitAsmFallback(bi, rva, line);
                return false;
            }

            case "mvn" -> {
                if (ops.length == 2) {
                    int rd = regNum(ops[0]), bits = regBits(ops[0]);
                    int rm = readReg(bi, regNum(ops[1]), bits, rva);
                    writeReg(bi, rd, addInst(bi, rva, Kind.NOT, bits, rm).id);
                    return false;
                }
                emitAsmFallback(bi, rva, line);
                return false;
            }

            case "lsl", "lsr", "asr", "ror" -> {
                if (ops.length == 3) {
                    int rd = regNum(ops[0]), bits = regBits(ops[0]);
                    int lhsId = readReg(bi, regNum(ops[1]), bits, rva);
                    int rhsId = readOperandVal(bi, rva, ops, 2, bits, w);
                    Kind k = switch (op) {
                        case "lsl" -> Kind.SHL;
                        case "lsr" -> Kind.LSHR;
                        case "asr" -> Kind.ASHR;
                        default -> Kind.ROR;
                    };
                    writeReg(bi, rd, addInst(bi, rva, k, bits, lhsId, rhsId).id);
                    return false;
                }
                emitAsmFallback(bi, rva, line);
                return false;
            }

            case "uxtb", "uxth", "sxtb", "sxth", "sxtw" -> {
                if (ops.length == 2) {
                    int rd = regNum(ops[0]), bits = regBits(ops[0]);
                    int src = readReg(bi, regNum(ops[1]), regBits(ops[1]), rva);
                    boolean isSigned = op.startsWith("s");
                    int srcW = op.endsWith("b") ? 8 : op.endsWith("h") ? 16 : 32;
                    Inst ext = addInst(bi, rva, isSigned ? Kind.SEXT : Kind.ZEXT, bits, src);
                    ext.srcBits = srcW;
                    ext.signed = isSigned;
                    writeReg(bi, rd, ext.id);
                    return false;
                }
                emitAsmFallback(bi, rva, line);
                return false;
            }

            case "ubfm", "sbfm" -> {
                if (ops.length == 4) {
                    int rd = regNum(ops[0]), bits = regBits(ops[0]);
                    int src = readReg(bi, regNum(ops[1]), bits, rva);
                    Long immr = parseImm(ops[2]);
                    Long imms = parseImm(ops[3]);
                    if (immr != null && imms != null) {
                        boolean isSigned = op.equals("sbfm");
                        int r = immr.intValue(), s = imms.intValue();
                        if (s >= r) {
                            // UBFX / SBFX: extract (s - r + 1) bits starting at bit r
                            int width = s - r + 1;
                            if (!isSigned && r == 0 && width < bits) {
                                long mask = (1L << width) - 1L;
                                writeReg(bi, rd, addInst(bi, rva, Kind.AND, bits, src, emitConst(bi, rva, mask, bits)).id);
                            } else {
                                Inst bf = addInst(bi, rva, isSigned ? Kind.SBFX : Kind.UBFX, bits, src);
                                bf.imm = r;
                                bf.imm2 = width;
                                bf.signed = isSigned;
                                writeReg(bi, rd, bf.id);
                            }
                        } else {
                            // UBFIZ / SBFIZ: extract low (s + 1) bits, then shift left by (bits - r)
                            int width = s + 1;
                            int shift = bits - r;
                            int extracted;
                            if (!isSigned) {
                                long mask = (1L << width) - 1L;
                                extracted = addInst(bi, rva, Kind.AND, bits, src, emitConst(bi, rva, mask, bits)).id;
                            } else {
                                Inst bf = addInst(bi, rva, Kind.SBFX, bits, src);
                                bf.imm = 0;
                                bf.imm2 = width;
                                bf.signed = true;
                                extracted = bf.id;
                            }
                            int sh = addInst(bi, rva, Kind.SHL, bits, extracted, emitConst(bi, rva, shift, bits)).id;
                            writeReg(bi, rd, sh);
                        }
                        return false;
                    }
                }
                emitAsmFallback(bi, rva, line);
                return false;
            }

            case "cset", "csetm" -> {
                if (ops.length == 2) {
                    int rd = regNum(ops[0]), bits = regBits(ops[0]);
                    int condId = buildFlagCond(bi, rva, ops[1]);
                    int tVal = emitConst(bi, rva, op.equals("csetm") ? -1L : 1L, bits);
                    int fVal = emitConst(bi, rva, 0L, bits);
                    writeReg(bi, rd, addInst(bi, rva, Kind.SELECT, bits, condId, tVal, fVal).id);
                    return false;
                }
                emitAsmFallback(bi, rva, line);
                return false;
            }

            case "csel", "csinc", "csinv", "csneg" -> {
                if (ops.length == 4) {
                    int rd = regNum(ops[0]), bits = regBits(ops[0]);
                    int rn = readReg(bi, regNum(ops[1]), bits, rva);
                    int rm = readReg(bi, regNum(ops[2]), bits, rva);
                    int condId = buildFlagCond(bi, rva, ops[3]);
                    int falseVal = switch (op) {
                        case "csinc" -> addInst(bi, rva, Kind.ADD, bits, rm, emitConst(bi, rva, 1L, bits)).id;
                        case "csinv" -> addInst(bi, rva, Kind.NOT, bits, rm).id;
                        case "csneg" -> addInst(bi, rva, Kind.NEG, bits, rm).id;
                        default -> rm;
                    };
                    writeReg(bi, rd, addInst(bi, rva, Kind.SELECT, bits, condId, rn, falseVal).id);
                    return false;
                }
                emitAsmFallback(bi, rva, line);
                return false;
            }

            case "ldr", "ldrb", "ldrh", "ldrsw", "ldrsb", "ldrsh", "ldur", "ldurb", "ldurh" -> {
                liftLoad(bi, rva, op, ops, line, w);
                return false;
            }

            case "str", "strb", "strh", "stur", "sturb", "sturh" -> {
                liftStore(bi, rva, op, ops, line, w);
                return false;
            }

            case "stp", "ldp" -> {
                liftPairMem(bi, rva, op, ops, w);
                return false;
            }

            default -> {
                if (op.startsWith("b.")) {
                    String cc = op.substring(2);
                    int condId = buildFlagCond(bi, rva, cc);
                    emitCondBranch(bi, fblk, rva, condId, line);
                    return true;
                }
                emitAsmFallback(bi, rva, line);
                return false;
            }
        }
    }

    /** Decode common AArch64 instructions that Arm64Disasm leaves as `.word` (PAC/BTI, udiv/sdiv, csinv/csneg, add/sub ext, ldr lit, pre/post-idx). */
    private boolean liftExtraWord(int bi, long rva, int w, Listing.Line line) {
        if (w == 0) {
            emitAsmFallback(bi, rva, line);
            return false;
        }
        // Architectural HINT / PAC / BTI instructions (`0xD503201F..0xD5032FFF`) -> NOP
        if ((w & 0xFFFFF01F) == 0xD503201F) {
            return false;
        }
        // Data-processing (2 source): UDIV / SDIV / LSLV / LSRV / ASRV / RORV
        if ((w & 0x5FE00000) == 0x1AC00000) {
            boolean sf = w < 0;
            int bits = sf ? 64 : 32;
            int opcode = (w >>> 10) & 0x3F;
            int rm = (w >>> 16) & 31, rn = (w >>> 5) & 31, rd = w & 31;
            Kind k = switch (opcode) {
                case 2 -> Kind.UDIV;
                case 3 -> Kind.SDIV;
                case 8 -> Kind.SHL;
                case 9 -> Kind.LSHR;
                case 10 -> Kind.ASHR;
                case 11 -> Kind.ROR;
                default -> null;
            };
            if (k != null) {
                int a = readReg(bi, rn, bits, rva);
                int b = readReg(bi, rm, bits, rva);
                writeReg(bi, rd, addInst(bi, rva, k, bits, a, b).id);
                return false;
            }
        }
        // Data-processing (1 source): RBIT / REV16 / REV32 / REV / CLZ
        if ((w & 0x5FFFF000) == 0x5AC00000) {
            boolean sf = w < 0;
            int bits = sf ? 64 : 32;
            int opcode = (w >>> 10) & 0x3F;
            int rn = (w >>> 5) & 31, rd = w & 31;
            Kind k = switch (opcode) {
                case 0 -> Kind.RBIT;
                case 1, 2, 3 -> Kind.BSWAP;
                case 4 -> Kind.CLZ;
                default -> null;
            };
            if (k != null) {
                int a = readReg(bi, rn, bits, rva);
                writeReg(bi, rd, addInst(bi, rva, k, bits, a).id);
                return false;
            }
        }
        // ADD / ADDS / SUB / SUBS (extended register), e.g. `sub x17, sp, x17` / `cmp x0, w1, sxtw`
        if ((w & 0x1FE00000) == 0x0B200000) {
            boolean sf = w < 0;
            int bits = sf ? 64 : 32;
            boolean isSub = ((w >>> 30) & 1) != 0;
            boolean setFlags = ((w >>> 29) & 1) != 0;
            int rm = (w >>> 16) & 31, option = (w >>> 13) & 7, imm3 = (w >>> 10) & 7;
            int rn = (w >>> 5) & 31, rd = w & 31;
            int lhsId;
            if (rn == 31 && curSp != null) {
                Inst sa = addInst(bi, rva, Kind.STACK_ADDR, 64);
                sa.imm = curSp;
                lhsId = sa.id;
            } else {
                lhsId = readReg(bi, rn, bits, rva);
            }
            int rhsId = readExtendedReg(bi, rva, rm, option, imm3, bits);
            if (setFlags && rd == 31) {
                curFlags = new FlagState(lhsId, rhsId, bits, isSub ? FlagOp.SUB : FlagOp.ADD);
            } else {
                Inst res = addInst(bi, rva, isSub ? Kind.SUB : Kind.ADD, bits, lhsId, rhsId);
                if (rd != 31) writeReg(bi, rd, res.id);
                if (setFlags) curFlags = new FlagState(lhsId, rhsId, bits, isSub ? FlagOp.SUB : FlagOp.ADD);
            }
            return false;
        }
        // CSEL / CSINC / CSET / CSINV / CSNEG / CSETM (covers both op=0,op2=1 CSINC/CSET and op=1 CSINV/CSNEG!)
        if ((w & 0x1FE00800) == 0x1A800000) {
            boolean sf = w < 0;
            int bits = sf ? 64 : 32;
            boolean op1 = ((w >>> 30) & 1) != 0;
            boolean op2 = ((w >>> 10) & 1) != 0;
            int rm = (w >>> 16) & 31, cond = (w >>> 12) & 15, rn = (w >>> 5) & 31, rd = w & 31;
            if (!op1 && op2 && rn == 31 && rm == 31) {
                // CSET rd, invert(cond)
                int condId = buildFlagCond(bi, rva, COND_NAMES[cond ^ 1]);
                writeReg(bi, rd, addInst(bi, rva, Kind.SELECT, bits, condId,
                    emitConst(bi, rva, 1L, bits), emitConst(bi, rva, 0L, bits)).id);
                return false;
            }
            if (op1 && !op2 && rn == 31 && rm == 31) {
                // CSETM rd, invert(cond)
                int condId = buildFlagCond(bi, rva, COND_NAMES[cond ^ 1]);
                writeReg(bi, rd, addInst(bi, rva, Kind.SELECT, bits, condId,
                    emitConst(bi, rva, -1L, bits), emitConst(bi, rva, 0L, bits)).id);
                return false;
            }
            int condId = buildFlagCond(bi, rva, COND_NAMES[cond]);
            int rnVal = readReg(bi, rn, bits, rva);
            int rmVal = readReg(bi, rm, bits, rva);
            int falseVal;
            if (!op1 && !op2) falseVal = rmVal;
            else if (!op1) falseVal = addInst(bi, rva, Kind.ADD, bits, rmVal, emitConst(bi, rva, 1L, bits)).id;
            else if (!op2) falseVal = addInst(bi, rva, Kind.NOT, bits, rmVal).id;
            else falseVal = addInst(bi, rva, Kind.NEG, bits, rmVal).id;
            writeReg(bi, rd, addInst(bi, rva, Kind.SELECT, bits, condId, rnVal, falseVal).id);
            return false;
        }
        // EXTR / ROR (immediate)
        if ((w & 0x1FA00000) == 0x13800000) {
            boolean sf = w < 0;
            int bits = sf ? 64 : 32;
            int rm = (w >>> 16) & 31, imms = (w >>> 10) & 63, rn = (w >>> 5) & 31, rd = w & 31;
            if (rn == rm) {
                int v = readReg(bi, rn, bits, rva);
                writeReg(bi, rd, addInst(bi, rva, Kind.ROR, bits, v, emitConst(bi, rva, imms, bits)).id);
                return false;
            }
        }
        // LDR (literal, PC-relative): `ldr wt/xt, label` / `ldrsw xt, label`
        if ((w & 0x3B000000) == 0x18000000) {
            int opc = (w >>> 30) & 3;
            if (opc <= 2) {
                long imm19 = sext((w >>> 5) & 0x7FFFFL, 19) << 2;
                long target = rva + imm19;
                int rt = w & 31;
                int bits = (opc == 0) ? 32 : 64;
                boolean signed = (opc == 2);
                Inst gl = makeGlobalLoad(bi, rva, target, opc == 2 ? 32 : bits, signed);
                writeReg(bi, rt, gl.id);
                return false;
            }
        }
        // LDR / STR pre-index & post-index immediate
        if ((w & 0x3B200400) == 0x38000400) {
            int size = (w >>> 30) & 3;
            int opc = (w >>> 22) & 3;
            boolean preIdx = ((w >>> 11) & 1) != 0;
            long imm9 = sext((w >>> 12) & 0x1FFL, 9);
            int rn = (w >>> 5) & 31, rt = w & 31;
            boolean isLoad = opc != 0;
            int memBits = 8 << size;
            boolean signed = opc >= 2;
            int regBits = (opc == 2 || size == 3) ? 64 : 32;
            if (rn == 31) {
                // SP pre/post-index single callee save/restore!
                if (isCalleeSavedOrFrame(rt) && savedCalleeRegs.contains(rt)) return false;
                if (curSp != null) {
                    long slot = preIdx ? (curSp + imm9) : curSp;
                    if (isLoad) {
                        Inst ll = addInst(bi, rva, Kind.LOCAL_LOAD, memBits);
                        ll.imm = slot;
                        ll.signed = signed;
                        writeReg(bi, rt, ll.id);
                    } else {
                        int val = readReg(bi, rt, Math.max(32, memBits), rva);
                        Inst ls = addInst(bi, rva, Kind.LOCAL_STORE, memBits, val);
                        ls.imm = slot;
                    }
                    return false;
                }
            } else {
                int baseId = readReg(bi, rn, 64, rva);
                int updatedId = addInst(bi, rva, Kind.ADD, 64, baseId, emitConst(bi, rva, imm9, 64)).id;
                int addrId = preIdx ? updatedId : baseId;
                if (isLoad) {
                    Inst ld = addInst(bi, rva, Kind.LOAD, memBits, addrId);
                    ld.signed = signed;
                    writeReg(bi, rt, coerceWidth(bi, rva, ld.id, regBits));
                } else {
                    int val = readReg(bi, rt, Math.max(32, memBits), rva);
                    addInst(bi, rva, Kind.STORE, memBits, addrId, val);
                }
                writeReg(bi, rn, updatedId);
                return false;
            }
        }
        emitAsmFallback(bi, rva, line);
        return false;
    }

    private int readExtendedReg(int bi, long rva, int rm, int option, int shift, int bits) {
        int val;
        boolean src64 = (option & 3) == 3;
        val = readReg(bi, rm, src64 ? 64 : 32, rva);
        switch (option) {
            case 0 -> { Inst e = addInst(bi, rva, Kind.ZEXT, bits, val); e.srcBits = 8; val = e.id; }
            case 1 -> { Inst e = addInst(bi, rva, Kind.ZEXT, bits, val); e.srcBits = 16; val = e.id; }
            case 2 -> { if (bits == 64) { Inst e = addInst(bi, rva, Kind.ZEXT, 64, val); e.srcBits = 32; val = e.id; } }
            case 4 -> { Inst e = addInst(bi, rva, Kind.SEXT, bits, val); e.srcBits = 8; e.signed = true; val = e.id; }
            case 5 -> { Inst e = addInst(bi, rva, Kind.SEXT, bits, val); e.srcBits = 16; e.signed = true; val = e.id; }
            case 6 -> { Inst e = addInst(bi, rva, Kind.SEXT, bits, val); e.srcBits = 32; e.signed = true; val = e.id; }
            default -> {}
        }
        if (shift > 0) {
            val = addInst(bi, rva, Kind.SHL, bits, val, emitConst(bi, rva, shift, bits)).id;
        }
        return val;
    }

    private void liftLoad(int bi, long rva, String op, String[] ops, Listing.Line line, int w) {
        if (ops.length < 2) { emitAsmFallback(bi, rva, line); return; }
        int rt = regNum(ops[0]);
        int regW = regBits(ops[0]);
        int memBits = op.endsWith("b") ? 8 : op.endsWith("h") ? 16 : op.equals("ldrsw") ? 32 : regW;
        boolean signed = op.equals("ldrsw") || op.equals("ldrsb") || op.equals("ldrsh");
        // Inspect raw instruction word for signed loads (`ldrsb`/`ldrsh`/`ldrsw` decoded as `ldrb`/`ldrh`/`ldr` by Arm64Disasm)
        if (w != 0 && ((w & 0x3B000000) == 0x39000000 || (w & 0x3B200C00) == 0x38000000 || (w & 0x3B200C00) == 0x38200800)) {
            int opc = (w >>> 22) & 3;
            int size = (w >>> 30) & 3;
            if (opc >= 2) {
                signed = true;
                memBits = 8 << size;
                if (opc == 2) regW = 64;
            }
        }

        // Check stack local load ([sp, #off] or [x29, #off])
        Long stackSlot = resolveStackMemSlot(ops[1], curSp, curFp);
        if (stackSlot != null) {
            if (isCalleeSavedOrFrame(rt) && savedCalleeSlots.contains(stackSlot)) return; // epilogue restore
            Inst ll = addInst(bi, rva, Kind.LOCAL_LOAD, memBits);
            ll.imm = stackSlot;
            ll.signed = signed;
            writeReg(bi, rt, ll.id);
            return;
        }

        // Check ADRP + LDR global/IAT fold!
        MemOperand mem = parseMemOperand(ops[1]);
        if (mem != null && mem.indexReg == null && mem.baseReg != null) {
            int baseRegNum = regNum(mem.baseReg);
            if (baseRegNum >= 0 && baseRegNum <= 30) {
                int baseId = readReg(bi, baseRegNum, 64, rva);
                Inst baseInst = all.get(baseId);
                if (baseInst.kind == Kind.GLOBAL_ADDR) {
                    long targetRva = baseInst.imm + mem.offset;
                    Inst gl = makeGlobalLoad(bi, rva, targetRva, memBits, signed);
                    writeReg(bi, rt, gl.id);
                    return;
                }
                if (baseInst.kind == Kind.STACK_ADDR) {
                    Inst ll = addInst(bi, rva, Kind.LOCAL_LOAD, memBits);
                    ll.imm = baseInst.imm + mem.offset;
                    ll.signed = signed;
                    writeReg(bi, rt, ll.id);
                    return;
                }
            }
        }
        if (line.relative() != -1) {
            Inst gl = makeGlobalLoad(bi, rva, line.relative(), memBits, signed);
            writeReg(bi, rt, gl.id);
            return;
        }

        int addrId = liftMemAddress(bi, rva, ops[1], w, memBits);
        if (addrId < 0) { emitAsmFallback(bi, rva, line); return; }
        Inst ld = addInst(bi, rva, Kind.LOAD, memBits, addrId);
        ld.signed = signed;
        writeReg(bi, rt, ld.id);
    }

    private void liftStore(int bi, long rva, String op, String[] ops, Listing.Line line, int w) {
        if (ops.length < 2) { emitAsmFallback(bi, rva, line); return; }
        int rt = regNum(ops[0]);
        int regW = regBits(ops[0]);
        int memBits = op.endsWith("b") ? 8 : op.endsWith("h") ? 16 : regW;

        Long stackSlot = resolveStackMemSlot(ops[1], curSp, curFp);
        if (stackSlot != null) {
            if (isCalleeSavedOrFrame(rt) && savedCalleeSlots.contains(stackSlot)) return; // prologue save
            int valId = readReg(bi, rt, Math.max(32, memBits), rva);
            Inst ls = addInst(bi, rva, Kind.LOCAL_STORE, memBits, valId);
            ls.imm = stackSlot;
            return;
        }

        int valId = readReg(bi, rt, Math.max(32, memBits), rva);
        MemOperand mem = parseMemOperand(ops[1]);
        if (mem != null && mem.indexReg == null && mem.baseReg != null) {
            int baseRegNum = regNum(mem.baseReg);
            if (baseRegNum >= 0 && baseRegNum <= 30) {
                int baseId = readReg(bi, baseRegNum, 64, rva);
                Inst baseInst = all.get(baseId);
                if (baseInst.kind == Kind.GLOBAL_ADDR) {
                    Inst ga = makeGlobalAddr(bi, rva, baseInst.imm + mem.offset, false);
                    addInst(bi, rva, Kind.STORE, memBits, ga.id, valId);
                    return;
                }
                if (baseInst.kind == Kind.STACK_ADDR) {
                    Inst ls = addInst(bi, rva, Kind.LOCAL_STORE, memBits, valId);
                    ls.imm = baseInst.imm + mem.offset;
                    return;
                }
            }
        }
        int addrId = liftMemAddress(bi, rva, ops[1], w, memBits);
        if (addrId < 0) { emitAsmFallback(bi, rva, line); return; }
        addInst(bi, rva, Kind.STORE, memBits, addrId, valId);
    }

    private void liftPairMem(int bi, long rva, String op, String[] ops, int w) {
        if (ops.length < 3) return;
        int rt = regNum(ops[0]), rt2 = regNum(ops[1]);
        boolean isLoad = op.equals("ldp");
        int bits = regBits(ops[0]);
        int scale = bits / 8;
        MemOperand mem = parseMemOperand(ops[2]);
        if (mem == null || mem.baseReg == null) return;

        // Check prologue/epilogue callee-saved register pair save/restore against sp/x29
        if ((mem.baseReg.equals("sp") || mem.baseReg.equals("x29"))
                && isCalleeSavedOrFrame(rt) && isCalleeSavedOrFrame(rt2)) {
            return; // clean prologue/epilogue strip!
        }

        // Otherwise lift as two real memory accesses!
        int mode = (w != 0 && (w & 0x3A000000) == 0x28000000) ? ((w >>> 23) & 3) : 2;
        if (mem.baseReg.equals("sp") || mem.baseReg.equals("x29")) {
            Long base = mem.baseReg.equals("sp") ? curSp : curFp;
            if (base != null) {
                long slot0 = (mode == 1) ? base : (base + mem.offset);
                long slot1 = slot0 + scale;
                if (isLoad) {
                    Inst l0 = addInst(bi, rva, Kind.LOCAL_LOAD, bits); l0.imm = slot0;
                    Inst l1 = addInst(bi, rva, Kind.LOCAL_LOAD, bits); l1.imm = slot1;
                    writeReg(bi, rt, l0.id);
                    writeReg(bi, rt2, l1.id);
                } else {
                    int v0 = readReg(bi, rt, bits, rva);
                    int v1 = readReg(bi, rt2, bits, rva);
                    Inst s0 = addInst(bi, rva, Kind.LOCAL_STORE, bits, v0); s0.imm = slot0;
                    Inst s1 = addInst(bi, rva, Kind.LOCAL_STORE, bits, v1); s1.imm = slot1;
                }
                return;
            }
        }
        int baseReg = regNum(mem.baseReg);
        if (baseReg < 0 || baseReg > 30) return;
        int baseId = readReg(bi, baseReg, 64, rva);
        long effOff = (mode == 1) ? 0L : mem.offset;
        int addr0 = (effOff == 0) ? baseId : addInst(bi, rva, Kind.ADD, 64, baseId, emitConst(bi, rva, effOff, 64)).id;
        int addr1 = addInst(bi, rva, Kind.ADD, 64, baseId, emitConst(bi, rva, effOff + scale, 64)).id;
        if (isLoad) {
            int l0 = addInst(bi, rva, Kind.LOAD, bits, addr0).id;
            int l1 = addInst(bi, rva, Kind.LOAD, bits, addr1).id;
            writeReg(bi, rt, l0);
            writeReg(bi, rt2, l1);
        } else {
            int v0 = readReg(bi, rt, bits, rva);
            int v1 = readReg(bi, rt2, bits, rva);
            addInst(bi, rva, Kind.STORE, bits, addr0, v0);
            addInst(bi, rva, Kind.STORE, bits, addr1, v1);
        }
        if (mode == 1 || mode == 3) {
            writeReg(bi, baseReg, addInst(bi, rva, Kind.ADD, 64, baseId, emitConst(bi, rva, mem.offset, 64)).id);
        }
    }

    private int liftMemAddress(int bi, long rva, String memTok, int w, int memBits) {
        MemOperand mem = parseMemOperand(memTok);
        if (mem == null || mem.baseReg == null) return -1;
        int baseId;
        if (mem.baseReg.equals("sp") && curSp != null) {
            Inst sa = addInst(bi, rva, Kind.STACK_ADDR, 64);
            sa.imm = curSp;
            baseId = sa.id;
        } else if (mem.baseReg.equals("x29") && curFp != null) {
            Inst sa = addInst(bi, rva, Kind.STACK_ADDR, 64);
            sa.imm = curFp;
            baseId = sa.id;
        } else {
            int br = regNum(mem.baseReg);
            if (br < 0 || br > 30) return -1;
            baseId = readReg(bi, br, 64, rva);
        }

        if (mem.indexReg != null) {
            int idxReg = regNum(mem.indexReg);
            int idxId;
            if (w != 0 && (w & 0x3B200C00) == 0x38200800) {
                int option = (w >>> 13) & 7;
                int sFlag = (w >>> 12) & 1;
                int size = (w >>> 30) & 3;
                int shift = sFlag != 0 ? size : 0;
                idxId = readExtendedReg(bi, rva, idxReg, option, shift, 64);
            } else {
                idxId = readReg(bi, idxReg, 64, rva);
            }
            return addInst(bi, rva, Kind.ADD, 64, baseId, idxId).id;
        }
        if (mem.offset != 0) {
            return addInst(bi, rva, Kind.ADD, 64, baseId, emitConst(bi, rva, mem.offset, 64)).id;
        }
        return baseId;
    }

    private int readOperandVal(int bi, long rva, String[] ops, int idx, int bits, int w) {
        String tok = ops[idx];
        if (tok.startsWith("#")) {
            Long imm = parseImm(tok);
            return emitConst(bi, rva, imm != null ? imm : 0L, bits);
        }
        int val = readReg(bi, regNum(tok), bits, rva);
        if (idx + 1 < ops.length) {
            Long shAmt = parseImm(ops[idx + 1].replace("lsl", "").replace("lsr", "").replace("asr", "").replace("ror", "").trim());
            if (shAmt != null && shAmt > 0) {
                int shiftType = (w != 0) ? ((w >>> 22) & 3) : 0;
                Kind sk = switch (shiftType) {
                    case 1 -> Kind.LSHR;
                    case 2 -> Kind.ASHR;
                    case 3 -> Kind.ROR;
                    default -> Kind.SHL;
                };
                val = addInst(bi, rva, sk, bits, val, emitConst(bi, rva, shAmt, bits)).id;
            }
        }
        return val;
    }

    private Inst makeGlobalAddr(int bi, long rva, long targetRva, boolean isPage) {
        Inst ga = addInst(bi, rva, Kind.GLOBAL_ADDR, 64);
        ga.imm = targetRva;
        ga.isPageBase = isPage;
        if (!isPage) {
            String sh = symbols.stringHint(targetRva);
            if (sh != null) {
                ga.text = sh;
            } else {
                ga.text = "&" + Effects.safe(symbols.name(targetRva));
            }
        }
        return ga;
    }

    private Inst makeGlobalLoad(int bi, long rva, long targetRva, int memBits, boolean signed) {
        Inst gl = addInst(bi, rva, Kind.GLOBAL_LOAD, memBits);
        gl.imm = targetRva;
        gl.signed = signed;
        String imp = symbols.pe.imports.get(targetRva);
        if (imp != null) {
            gl.callName = imp;
            gl.text = imp;
        } else {
            gl.text = Effects.safe(symbols.name(targetRva));
        }
        return gl;
    }

    private int buildFlagCond(int bi, long rva, String ccRaw) {
        String cc = ccRaw.toLowerCase(Locale.ROOT);
        if (curFlags == null) {
            Inst c = addInst(bi, rva, Kind.CMP, 1, emitConst(bi, rva, 0L, 32), emitConst(bi, rva, 0L, 32));
            c.text = cc;
            return c.id;
        }
        if (curFlags.op == FlagOp.AND) {
            int lhs = curFlags.lhsId, rhs = curFlags.rhsId;
            int bits = curFlags.bits;
            int andExpr = (lhs == rhs) ? lhs : addInst(bi, rva, Kind.AND, bits, lhs, rhs).id;
            int zero = emitConst(bi, rva, 0L, bits);
            Inst cmp = addInst(bi, rva, Kind.CMP, 1, andExpr, zero);
            cmp.text = cc;
            cmp.flagOp = FlagOp.SUB;
            return cmp.id;
        }
        if (curFlags.op == FlagOp.ADD) {
            int lhs = curFlags.lhsId, rhs = curFlags.rhsId;
            int bits = curFlags.bits;
            Inst rhsInst = all.get(rhs);
            if (rhsInst.kind == Kind.CONST) {
                long neg = (bits == 32) ? ((-rhsInst.imm) & 0xFFFFFFFFL) : (-rhsInst.imm);
                Inst cmp = addInst(bi, rva, Kind.CMP, 1, lhs, emitConst(bi, rva, neg, bits));
                cmp.text = cc;
                cmp.flagOp = FlagOp.SUB;
                return cmp.id;
            }
            int sum = addInst(bi, rva, Kind.ADD, bits, lhs, rhs).id;
            Inst cmp = addInst(bi, rva, Kind.CMP, 1, sum, emitConst(bi, rva, 0L, bits));
            cmp.text = cc;
            cmp.flagOp = FlagOp.SUB;
            return cmp.id;
        }
        Inst cmp = addInst(bi, rva, Kind.CMP, 1, curFlags.lhsId, curFlags.rhsId);
        cmp.text = cc;
        cmp.flagOp = FlagOp.SUB;
        return cmp.id;
    }

    private void emitCondBranch(int bi, Flow.Block fblk, long rva, int condId, Listing.Line line) {
        Inst br = addInst(bi, rva, Kind.COND_BR, 0, condId);
        br.targetTrue = fblk.taken();
        br.targetFalse = fblk.next();
        if (br.targetTrue < 0 && line.target() != -1) {
            br.imm = line.target();
            br.text = Effects.safe(symbols.name(line.target()));
        }
    }

    private void emitCallOrTail(int bi, long rva, long rawTargetRva, int indirectTargetId, String directImport, boolean isTail) {
        long resolvedRva = rawTargetRva;
        String resolvedImport = directImport;

        // Unwrap ARM64 ILT / IAT 12-byte thunks (`adrp x16/x17; add/ldr x16/x17; br x16/x17`)!
        if (resolvedImport == null && resolvedRva != -1) {
            ThunkTarget tt = resolveArm64Thunk(image, symbols, resolvedRva);
            if (tt != null) {
                if (tt.importName != null) resolvedImport = tt.importName;
                else if (tt.targetRva != -1) resolvedRva = tt.targetRva;
            }
        }

        String calleeName;
        AbiAnalyzer.ImportProto proto = null;
        int argCount = -1;
        boolean calleeVoid = false;

        if (resolvedImport != null) {
            calleeName = Effects.safe(Demangler.demangle(resolvedImport));
            proto = AbiAnalyzer.protoForImport(resolvedImport);
            if (proto != null) {
                argCount = Math.min(8, proto.abi().totalArgs());
                calleeVoid = proto.abi().isVoid();
            }
        } else if (resolvedRva != -1) {
            String sym = symbols.name(resolvedRva);
            String cleanImp = sym.startsWith("j_") ? sym.substring(2)
                : sym.endsWith("@plt") ? sym.substring(0, sym.length() - 4) : sym;
            proto = AbiAnalyzer.protoForImport(cleanImp);
            calleeName = Effects.safe(sym);
            if (proto != null) {
                argCount = Math.min(8, proto.abi().totalArgs());
                calleeVoid = proto.abi().isVoid();
            } else {
                CalleeAbi abi = analyzeArm64CalleeAbi(image, symbols, resolvedRva);
                if (abi.known()) {
                    argCount = abi.argCount();
                    calleeVoid = !abi.returnsValue();
                }
            }
        } else {
            calleeName = "fn_ptr";
        }

        // Fallback arg count: contiguous x0..xK written in current block since last call!
        if (argCount < 0) {
            int maxWritten = -1;
            for (int r = 0; r <= 7; r++) {
                if (blockWrittenArgRegs.get(r)) maxWritten = r;
            }
            argCount = Math.min(8, maxWritten + 1);
        }

        int[] callArgs = new int[argCount];
        for (int i = 0; i < argCount; i++) {
            int argBits = 64;
            if (proto != null && i < proto.paramTypes().length) {
                String pt = proto.paramTypes()[i];
                if (pt.equals("uint32_t") || pt.equals("int32_t") || pt.equals("uint16_t") || pt.equals("uint8_t")) {
                    argBits = 32;
                }
            }
            callArgs[i] = readReg(bi, i, argBits, rva);
        }

        Inst call = addInst(bi, rva, isTail ? Kind.TAIL_CALL : Kind.CALL, calleeVoid ? 0 : 64, callArgs);
        call.callName = calleeName;
        call.callTargetRva = resolvedRva;
        call.callTargetId = indirectTargetId;
        call.retVoid = calleeVoid;
        call.importProto = proto;

        if (!isTail) {
            // Clobber volatile caller-saved registers x0..x18 and flags
            for (int r = 1; r <= 18; r++) currentDef.get(bi).remove(r);
            blockWrittenArgRegs.clear();
            if (!calleeVoid) {
                writeRegSilent(bi, 0, call.id);
            } else {
                currentDef.get(bi).remove(0);
            }
            curFlags = null;
        }
    }

    private void emitAsmFallback(int bi, long rva, Listing.Line line) {
        missingCounter++;
        Inst a = addInst(bi, rva, Kind.ASM, 0);
        a.text = line.asm();
    }

    private void finalizeReturnValues() {
        // Determine whether any non-void-call path writes x0 before RET
        boolean anyX0Written = false;
        for (var ret : retInsts) {
            int bi = ret.block;
            if (endedWithVoidCall(bi)) continue;
            Integer def = currentDef.get(bi).get(0);
            if (def != null) {
                Inst v = all.get(def);
                if (v.kind != Kind.PARAM) {
                    anyX0Written = true;
                    break;
                }
            } else if (hasPredecessorWriteToX0(bi)) {
                anyX0Written = true;
                break;
            }
        }
        if (!anyX0Written) return;

        for (var ret : retInsts) {
            int bi = ret.block;
            if (endedWithVoidCall(bi)) continue;
            int valId = readRegRaw(bi, 0);
            if (all.get(valId).kind == Kind.PARAM && !hasPredecessorWriteToX0(bi)) {
                continue;
            }
            ret.args = new int[]{valId};
            ret.bits = all.get(valId).bits;
        }
    }

    private boolean endedWithVoidCall(int bi) {
        var insts = blocks.get(bi).insts;
        for (int i = insts.size() - 1; i >= 0; i--) {
            var inst = insts.get(i);
            if (inst.kind == Kind.RET || inst.kind == Kind.BR) continue;
            return inst.kind == Kind.CALL && inst.retVoid;
        }
        return false;
    }

    private boolean hasPredecessorWriteToX0(int startBi) {
        BitSet seen = new BitSet(blocks.size());
        ArrayDeque<Integer> q = new ArrayDeque<>();
        for (int p : reachablePreds(startBi)) { q.add(p); seen.set(p); }
        while (!q.isEmpty()) {
            int b = q.removeFirst();
            Integer d = currentDef.get(b).get(0);
            if (d != null && all.get(d).kind != Kind.PARAM) return true;
            for (int p : reachablePreds(b)) {
                if (!seen.get(p)) { seen.set(p); q.add(p); }
            }
        }
        return false;
    }

    // -------------------------------------------------------------------------
    // 4. Constant Folding, Algebraic Simplification, Home-Spill Folding, & DCE
    // -------------------------------------------------------------------------

    private void optimizeFixpoint() {
        for (int pass = 0; pass < 6; pass++) {
            boolean changed = false;
            int count = all.size();
            for (int i = 0; i < count; i++) {
                Inst inst = all.get(i);
                if (inst.dead) continue;
                int repl = simplify(inst);
                if (repl >= 0 && repl != inst.id) {
                    inst.dead = true;
                    replaceAllUses(inst.id, repl);
                    changed = true;
                }
            }
            // Simplify trivial PHIs exposed by folding
            for (var b : blocks) {
                for (var phi : b.phis) {
                    if (phi.dead) continue;
                    int r = tryRemoveTrivialPhi(phi);
                    if (r != phi.id) changed = true;
                }
            }
            if (!changed) break;
        }
    }

    private int simplify(Inst inst) {
        long mask = (inst.bits == 32) ? 0xFFFFFFFFL : -1L;
        switch (inst.kind) {
            case TRUNC -> {
                Inst a = all.get(inst.args[0]);
                if (a.bits <= inst.bits && a.kind != Kind.PARAM) return a.id;
                if (a.kind == Kind.CONST) {
                    inst.kind = Kind.CONST;
                    inst.imm = a.imm & mask;
                    inst.args = new int[0];
                    return -1;
                }
                if (a.kind == Kind.TRUNC && a.bits == inst.bits) return a.id;
            }
            case ZEXT -> {
                Inst a = all.get(inst.args[0]);
                if (a.kind == Kind.CONST) {
                    long sm = inst.srcBits >= 64 ? -1L : ((1L << inst.srcBits) - 1L);
                    inst.kind = Kind.CONST;
                    inst.imm = (a.imm & sm) & mask;
                    inst.args = new int[0];
                    return -1;
                }
                // Redundant zero-extension of an already-unsigned byte/halfword load
                if ((a.kind == Kind.LOAD || a.kind == Kind.LOCAL_LOAD) && !a.signed && a.bits <= inst.srcBits) {
                    return a.id;
                }
            }
            case SEXT -> {
                Inst a = all.get(inst.args[0]);
                if (a.kind == Kind.CONST) {
                    inst.kind = Kind.CONST;
                    inst.imm = sext(a.imm, inst.srcBits) & mask;
                    inst.args = new int[0];
                    return -1;
                }
            }
            case NOT -> {
                Inst a = all.get(inst.args[0]);
                if (a.kind == Kind.CONST) {
                    inst.kind = Kind.CONST;
                    inst.imm = (~a.imm) & mask;
                    inst.args = new int[0];
                    return -1;
                }
                if (a.kind == Kind.NOT) return a.args[0];
            }
            case NEG -> {
                Inst a = all.get(inst.args[0]);
                if (a.kind == Kind.CONST) {
                    inst.kind = Kind.CONST;
                    inst.imm = (-a.imm) & mask;
                    inst.args = new int[0];
                    return -1;
                }
                if (a.kind == Kind.NEG) return a.args[0];
            }
            case ADD -> {
                Inst a = all.get(inst.args[0]), b = all.get(inst.args[1]);
                if (a.kind == Kind.CONST && b.kind == Kind.CONST) {
                    inst.kind = Kind.CONST; inst.imm = (a.imm + b.imm) & mask; inst.args = new int[0]; return -1;
                }
                if (b.kind == Kind.CONST && b.imm == 0) return a.id;
                if (a.kind == Kind.CONST && a.imm == 0) return b.id;
                // Fold GLOBAL_ADDR(rva) + const -> GLOBAL_ADDR(rva + const) when non-string and in-section
                if (a.kind == Kind.GLOBAL_ADDR && b.kind == Kind.CONST && a.text != null && !a.text.startsWith("\"") && !a.text.startsWith("L\"")) {
                    long nr = a.imm + b.imm;
                    if (image.sectionAt(nr) != null) {
                        inst.kind = Kind.GLOBAL_ADDR;
                        inst.imm = nr;
                        inst.args = new int[0];
                        String sh = symbols.stringHint(nr);
                        inst.text = sh != null ? sh : ("&" + Effects.safe(symbols.name(nr)));
                        return -1;
                    }
                }
                // Fold ADD(ADD(x, c1), c2) -> ADD(x, c1 + c2)
                if (a.kind == Kind.ADD && b.kind == Kind.CONST && all.get(a.args[1]).kind == Kind.CONST) {
                    long sum = (all.get(a.args[1]).imm + b.imm) & mask;
                    inst.args = new int[]{a.args[0], emitConst(inst.block, inst.rva, sum, inst.bits)};
                    return -1;
                }
            }
            case SUB -> {
                Inst a = all.get(inst.args[0]), b = all.get(inst.args[1]);
                if (a.kind == Kind.CONST && b.kind == Kind.CONST) {
                    inst.kind = Kind.CONST; inst.imm = (a.imm - b.imm) & mask; inst.args = new int[0]; return -1;
                }
                if (b.kind == Kind.CONST && b.imm == 0) return a.id;
                if (a.id == b.id) {
                    inst.kind = Kind.CONST; inst.imm = 0; inst.args = new int[0]; return -1;
                }
            }
            case MUL -> {
                Inst a = all.get(inst.args[0]), b = all.get(inst.args[1]);
                if (a.kind == Kind.CONST && b.kind == Kind.CONST) {
                    inst.kind = Kind.CONST; inst.imm = (a.imm * b.imm) & mask; inst.args = new int[0]; return -1;
                }
                if (b.kind == Kind.CONST && b.imm == 1) return a.id;
                if (a.kind == Kind.CONST && a.imm == 1) return b.id;
                if ((b.kind == Kind.CONST && b.imm == 0) || (a.kind == Kind.CONST && a.imm == 0)) {
                    inst.kind = Kind.CONST; inst.imm = 0; inst.args = new int[0]; return -1;
                }
            }
            case UDIV -> {
                Inst a = all.get(inst.args[0]), b = all.get(inst.args[1]);
                if (a.kind == Kind.CONST && b.kind == Kind.CONST && b.imm != 0) {
                    long r = inst.bits == 32
                        ? Integer.toUnsignedLong(Integer.divideUnsigned((int) a.imm, (int) b.imm))
                        : Long.divideUnsigned(a.imm, b.imm);
                    inst.kind = Kind.CONST; inst.imm = r & mask; inst.args = new int[0]; return -1;
                }
                if (b.kind == Kind.CONST && b.imm == 1) return a.id;
            }
            case SDIV -> {
                Inst a = all.get(inst.args[0]), b = all.get(inst.args[1]);
                if (a.kind == Kind.CONST && b.kind == Kind.CONST && b.imm != 0) {
                    long r = inst.bits == 32 ? ((int) a.imm / (int) b.imm) : (a.imm / b.imm);
                    inst.kind = Kind.CONST; inst.imm = r & mask; inst.args = new int[0]; return -1;
                }
                if (b.kind == Kind.CONST && b.imm == 1) return a.id;
            }
            case AND -> {
                Inst a = all.get(inst.args[0]), b = all.get(inst.args[1]);
                if (a.kind == Kind.CONST && b.kind == Kind.CONST) {
                    inst.kind = Kind.CONST; inst.imm = (a.imm & b.imm) & mask; inst.args = new int[0]; return -1;
                }
                if (b.kind == Kind.CONST && b.imm == 0) { inst.kind = Kind.CONST; inst.imm = 0; inst.args = new int[0]; return -1; }
                if (b.kind == Kind.CONST && (b.imm & mask) == mask) return a.id;
                if (a.id == b.id) return a.id;
            }
            case OR -> {
                Inst a = all.get(inst.args[0]), b = all.get(inst.args[1]);
                if (a.kind == Kind.CONST && b.kind == Kind.CONST) {
                    inst.kind = Kind.CONST; inst.imm = (a.imm | b.imm) & mask; inst.args = new int[0]; return -1;
                }
                if (b.kind == Kind.CONST && b.imm == 0) return a.id;
                if (a.kind == Kind.CONST && a.imm == 0) return b.id;
                if (a.id == b.id) return a.id;
            }
            case XOR -> {
                Inst a = all.get(inst.args[0]), b = all.get(inst.args[1]);
                if (a.kind == Kind.CONST && b.kind == Kind.CONST) {
                    inst.kind = Kind.CONST; inst.imm = (a.imm ^ b.imm) & mask; inst.args = new int[0]; return -1;
                }
                if (b.kind == Kind.CONST && b.imm == 0) return a.id;
                if (a.kind == Kind.CONST && a.imm == 0) return b.id;
                if (a.id == b.id) { inst.kind = Kind.CONST; inst.imm = 0; inst.args = new int[0]; return -1; }
            }
            case BIC -> {
                Inst a = all.get(inst.args[0]), b = all.get(inst.args[1]);
                if (a.kind == Kind.CONST && b.kind == Kind.CONST) {
                    inst.kind = Kind.CONST; inst.imm = (a.imm & ~b.imm) & mask; inst.args = new int[0]; return -1;
                }
                if (b.kind == Kind.CONST && b.imm == 0) return a.id;
            }
            case SHL, LSHR, ASHR -> {
                Inst a = all.get(inst.args[0]), b = all.get(inst.args[1]);
                if (b.kind == Kind.CONST && b.imm == 0) return a.id;
                if (a.kind == Kind.CONST && b.kind == Kind.CONST) {
                    int s = (int) (b.imm & (inst.bits - 1));
                    long r = switch (inst.kind) {
                        case SHL -> a.imm << s;
                        case LSHR -> inst.bits == 32 ? Integer.toUnsignedLong(((int) a.imm) >>> s) : (a.imm >>> s);
                        default -> inst.bits == 32 ? (((int) a.imm) >> s) : (a.imm >> s);
                    };
                    inst.kind = Kind.CONST; inst.imm = r & mask; inst.args = new int[0]; return -1;
                }
            }
            case SELECT -> {
                if (inst.args[1] == inst.args[2]) return inst.args[1];
                // cset(cond) -> CMP directly when compared against 0
            }
            case CMP -> {
                // Fold `cmp(cset(C), 0, ne/eq)` -> `C` or `!C`
                Inst lhs = all.get(inst.args[0]), rhs = all.get(inst.args[1]);
                if (rhs.kind == Kind.CONST && rhs.imm == 0 && lhs.kind == Kind.SELECT
                        && all.get(lhs.args[1]).kind == Kind.CONST && all.get(lhs.args[1]).imm == 1
                        && all.get(lhs.args[2]).kind == Kind.CONST && all.get(lhs.args[2]).imm == 0) {
                    if ("ne".equals(inst.text)) return lhs.args[0];
                    if ("eq".equals(inst.text)) {
                        Inst inner = all.get(lhs.args[0]);
                        if (inner.kind == Kind.CMP) {
                            inst.args = inner.args.clone();
                            inst.text = invertCc(inner.text);
                            inst.flagOp = inner.flagOp;
                            return -1;
                        }
                    }
                }
            }
            default -> {}
        }
        return -1;
    }

    /**
     * Promote pure parameter home-space spills (`str x0, [sp, #8]` never modified/escaped)
     * and same-block single-use pure stack spills (`local_30 = "str"; ... use(local_30)`).
     */
    private void promoteHomeAndLocalSpills() {
        Set<Long> escaped = new HashSet<>();
        Map<Long, List<Inst>> storesBySlot = new HashMap<>();
        Map<Long, List<Inst>> loadsBySlot = new HashMap<>();
        int count = all.size();
        for (int i = 0; i < count; i++) {
            Inst inst = all.get(i);
            if (inst.dead) continue;
            if (inst.kind == Kind.STACK_ADDR) escaped.add(inst.imm);
            else if (inst.kind == Kind.LOCAL_STORE) storesBySlot.computeIfAbsent(inst.imm, k -> new ArrayList<>()).add(inst);
            else if (inst.kind == Kind.LOCAL_LOAD) loadsBySlot.computeIfAbsent(inst.imm, k -> new ArrayList<>()).add(inst);
        }

        for (var e : storesBySlot.entrySet()) {
            long slot = e.getKey();
            if (escaped.contains(slot)) continue;
            List<Inst> stores = e.getValue();
            List<Inst> loads = loadsBySlot.getOrDefault(slot, List.of());
            if (stores.size() != 1 || loads.isEmpty()) continue;

            Inst st = stores.getFirst();
            Inst val = all.get(st.args[0]);
            // Case 1: Entry-block parameter home spill (`local_18 = x0`) -> replace all loads with `x0`
            if (st.block == 0 && val.kind == Kind.PARAM && st.bits == 64) {
                boolean allCompatible = true;
                for (var ld : loads) {
                    if (ld.bits != 64 && ld.bits != 32) { allCompatible = false; break; }
                }
                if (allCompatible) {
                    for (var ld : loads) {
                        int repl = (ld.bits == 32) ? coerceWidth(ld.block, ld.rva, val.id, 32) : val.id;
                        ld.dead = true;
                        replaceAllUses(ld.id, repl);
                    }
                    st.dead = true;
                    continue;
                }
            }
            // Case 2: Same-block single-use pure spill (string/global addr or constant)
            if (loads.size() == 1 && loads.getFirst().block == st.block
                    && (val.kind == Kind.GLOBAL_ADDR || val.kind == Kind.CONST)
                    && loads.getFirst().bits == st.bits && !loads.getFirst().signed) {
                Inst ld = loads.getFirst();
                var bInsts = blocks.get(st.block).insts;
                if (bInsts.indexOf(st) < bInsts.indexOf(ld)) {
                    ld.dead = true;
                    replaceAllUses(ld.id, val.id);
                    st.dead = true;
                }
            }
        }
    }

    private void runDce() {
        boolean[] live = new boolean[all.size()];
        ArrayDeque<Integer> work = new ArrayDeque<>();
        for (var inst : all) {
            if (inst.dead) continue;
            if (isSideEffectingRoot(inst)) {
                live[inst.id] = true;
                work.add(inst.id);
            }
        }
        while (!work.isEmpty()) {
            Inst inst = all.get(work.removeFirst());
            for (int a : inst.args) {
                if (a >= 0 && a < live.length && !all.get(a).dead && !live[a]) {
                    live[a] = true;
                    work.add(a);
                }
            }
            if (inst.callTargetId >= 0 && inst.callTargetId < live.length
                    && !all.get(inst.callTargetId).dead && !live[inst.callTargetId]) {
                live[inst.callTargetId] = true;
                work.add(inst.callTargetId);
            }
        }
        for (var inst : all) {
            if (!live[inst.id]) inst.dead = true;
        }
    }

    private static boolean isSideEffectingRoot(Inst inst) {
        return switch (inst.kind) {
            case STORE, LOCAL_STORE, CALL, TAIL_CALL, BR, COND_BR, RET, TRAP, ASM -> true;
            default -> false;
        };
    }

    private void collectLiveSlots() {
        for (var inst : all) {
            if (inst.dead) continue;
            if (inst.kind == Kind.STACK_ADDR) {
                escapedSlots.add(inst.imm);
                liveSlots.add(inst.imm);
            } else if (inst.kind == Kind.LOCAL_LOAD || inst.kind == Kind.LOCAL_STORE) {
                liveSlots.add(inst.imm);
            }
        }
    }

    // -------------------------------------------------------------------------
    // 5. ARM64 Thunk & Inter-procedural Callee ABI / Cookie Pattern Helpers
    // -------------------------------------------------------------------------

    private record ThunkTarget(long targetRva, String importName) {}

    private static ThunkTarget resolveArm64Thunk(Image image, Symbols symbols, long rva) {
        if (image == null || image.isa() != Image.Isa.ARM64) return null;
        var range = image.at(rva);
        if (range == null || range.start() != rva || range.size() < 12 || range.size() > 24) return null;
        int pos = range.offset();
        byte[] data = image.data();
        if (pos < 0 || pos + 12 > data.length) return null;
        var bb = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        int w0 = bb.getInt(pos), w1 = bb.getInt(pos + 4), w2 = bb.getInt(pos + 8);
        // Check `ADRP x16/x17, page` + `ADD/LDR x16/x17, [x16/x17, #off]` + `BR x16/x17`
        if ((w0 & 0x9F000000) != 0x90000000 || (w2 & 0xFFFFFC1F) != 0xD61F0000) return null;
        int r0 = w0 & 31, r2 = (w2 >>> 5) & 31;
        int immlo = (w0 >>> 29) & 3, immhi = (w0 >>> 5) & 0x7FFFF;
        long imm = sext(((long) immhi << 2) | immlo, 21);
        long page = (rva & ~0xFFFL) + (imm << 12);

        // IAT thunk: `LDR x16/x17, [x16/x17, #off]`
        if ((w1 & 0xFFC00000) == 0xF9400000) {
            int r1t = w1 & 31, r1n = (w1 >>> 5) & 31;
            if (r0 == r1n && r1t == r2) {
                long slot = page + (((w1 >>> 10) & 0xFFFL) << 3);
                String imp = symbols.pe.imports.get(slot);
                if (imp != null) return new ThunkTarget(-1, imp);
            }
        }
        // ILT thunk: `ADD x16/x17, x16/x17, #off`
        if ((w1 & 0xFF000000) == 0x91000000) {
            int r1d = w1 & 31, r1n = (w1 >>> 5) & 31;
            if (r0 == r1n && r1d == r2) {
                int sh = ((w1 >>> 22) & 3) == 1 ? 12 : 0;
                long target = page + (((w1 >>> 10) & 0xFFFL) << sh);
                if (image.at(target) != null) return new ThunkTarget(target, null);
            }
        }
        return null;
    }

    /**
     * Detect MSVC ARM64 `__security_push_cookie` (-0x10) and `__security_pop_cookie` (+0x10) helpers
     * (either directly or through a 12-byte ILT thunk).
     */
    private static int securityCookieStackDelta(Image image, long rva) {
        if (image == null || image.isa() != Image.Isa.ARM64) return 0;
        long target = rva;
        var range = image.at(target);
        if (range == null || range.start() != target) return 0;
        // Unwrap ILT thunk if 12B
        if (range.size() >= 12 && range.size() <= 24) {
            int pos = range.offset();
            if (pos >= 0 && pos + 12 <= image.data().length) {
                var bb = ByteBuffer.wrap(image.data()).order(ByteOrder.LITTLE_ENDIAN);
                int w0 = bb.getInt(pos), w1 = bb.getInt(pos + 4), w2 = bb.getInt(pos + 8);
                if ((w0 & 0x9F000000) == 0x90000000 && (w1 & 0xFF000000) == 0x91000000 && (w2 & 0xFFFFFC1F) == 0xD61F0000) {
                    int r0 = w0 & 31, r1d = w1 & 31, r1n = (w1 >>> 5) & 31, r2 = (w2 >>> 5) & 31;
                    if (r0 == r1n && r1d == r2) {
                        int immlo = (w0 >>> 29) & 3, immhi = (w0 >>> 5) & 0x7FFFF;
                        long page = (target & ~0xFFFL) + (sext(((long) immhi << 2) | immlo, 21) << 12);
                        int sh = ((w1 >>> 22) & 3) == 1 ? 12 : 0;
                        target = page + (((w1 >>> 10) & 0xFFFL) << sh);
                        range = image.at(target);
                        if (range == null || range.start() != target) return 0;
                    }
                }
            }
        }
        int pos = range.offset();
        byte[] data = image.data();
        if (pos < 0 || pos + 24 > data.length) return 0;
        var bb = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        // `__security_push_cookie`: 24 bytes: sub sp,sp,#0x10; adrp x17; ldr x17,[x17,#off]; sub x17,sp,x17; str x17,[sp,#8]; ret
        if (range.size() == 24) {
            int w0 = bb.getInt(pos), w1 = bb.getInt(pos + 4), w4 = bb.getInt(pos + 16), w5 = bb.getInt(pos + 20);
            if (w0 == 0xD10043FF && (w1 & 0x9F00001F) == 0x90000011 && w4 == 0xF90007F1 && w5 == 0xD65F03C0) {
                return -16;
            }
        }
        // `__security_pop_cookie`: 36..48 bytes: adrp x17; ldr x16,[sp,#8]; ldr x17,[x17,#off]; sub x16,sp,x16; cmp x16,x17; b.ne; add sp,sp,#0x10; ret
        if (range.size() >= 32 && range.size() <= 48 && pos + 32 <= data.length) {
            int w0 = bb.getInt(pos), w1 = bb.getInt(pos + 4), w6 = bb.getInt(pos + 24), w7 = bb.getInt(pos + 28);
            if ((w0 & 0x9F00001F) == 0x90000011 && w1 == 0xF94007F0 && w6 == 0x910043FF && w7 == 0xD65F03C0) {
                return 16;
            }
        }
        return 0;
    }

    /** Lightweight cached AAPCS64 callee ABI analyzer (recovers arg count 0..8 and void vs non-void return). */
    static CalleeAbi analyzeArm64CalleeAbi(Image image, Symbols symbols, long funcRva) {
        if (image == null || image.isa() != Image.Isa.ARM64) return new CalleeAbi(0, true, false);
        String key = image.hash() + ":" + funcRva;
        CalleeAbi cached = CALLEE_ABI_CACHE.get(key);
        if (cached != null) return cached;

        var range = image.at(funcRva);
        if (range == null || range.start() != funcRva || !range.isFunction() || range.size() > 64 * 1024) {
            return new CalleeAbi(0, true, false);
        }
        var listing = Listing.decode(image, range);
        var rows = listing.rows();
        if (rows.isEmpty()) return new CalleeAbi(0, false, true);

        Set<Integer> written = new HashSet<>();
        int maxArg = -1;
        boolean writesX0 = false;
        boolean beforeFirstCallOrBranch = true;

        for (var l : rows) {
            String op = l.op().toLowerCase(Locale.ROOT);
            String[] ops = splitOps(l.args());
            if (beforeFirstCallOrBranch) {
                int readStart = writesFirstOp(op) ? 1 : 0;
                for (int k = readStart; k < ops.length; k++) {
                    for (int r : regsMentioned(ops[k])) {
                        if (r >= 0 && r <= 7 && !written.contains(r)) {
                            maxArg = Math.max(maxArg, r);
                        }
                    }
                }
                if (op.equals("bl") || op.equals("blr")) {
                    // Calls consume x0..x7 and clobber them
                    beforeFirstCallOrBranch = false;
                } else if (l.branch() || l.flow() == FlowControl.RETURN) {
                    beforeFirstCallOrBranch = false;
                }
                if (readStart == 1 && ops.length > 0) {
                    int d = regNum(ops[0]);
                    if (d >= 0 && d <= 7) written.add(d);
                    if (op.equals("ldp") && ops.length > 1) {
                        int d2 = regNum(ops[1]);
                        if (d2 >= 0 && d2 <= 7) written.add(d2);
                    }
                }
            }
            if (writesFirstOp(op) && ops.length > 0 && regNum(ops[0]) == 0) {
                writesX0 = true;
            }
            if (op.equals("bl") || op.equals("blr")) {
                // Non-void call may populate x0 for return
                writesX0 = true;
            }
        }
        CalleeAbi res = new CalleeAbi(maxArg + 1, writesX0, true);
        if (CALLEE_ABI_CACHE.size() > 4096) CALLEE_ABI_CACHE.clear();
        CALLEE_ABI_CACHE.put(key, res);
        return res;
    }

    // -------------------------------------------------------------------------
    // 6. Operand Parsing & Utility Helpers
    // -------------------------------------------------------------------------

    static String invertCc(String cc) {
        return switch (cc.toLowerCase(Locale.ROOT)) {
            case "eq" -> "ne"; case "ne" -> "eq";
            case "lt" -> "ge"; case "ge" -> "lt";
            case "le" -> "gt"; case "gt" -> "le";
            case "lo", "cc" -> "hs"; case "hs", "cs" -> "lo";
            case "ls" -> "hi"; case "hi" -> "ls";
            case "mi" -> "pl"; case "pl" -> "mi";
            case "vs" -> "vc"; case "vc" -> "vs";
            default -> "ne";
        };
    }

    static boolean writesFirstOp(String op) {
        return !(op.equals("str") || op.equals("strb") || op.equals("strh") || op.equals("stur")
            || op.equals("sturb") || op.equals("sturh") || op.equals("stp")
            || op.equals("cmp") || op.equals("cmn") || op.equals("tst")
            || op.equals("cbz") || op.equals("cbnz") || op.equals("tbz") || op.equals("tbnz")
            || op.equals("b") || op.startsWith("b.") || op.equals("bl") || op.equals("blr")
            || op.equals("br") || op.equals("ret") || op.equals("nop") || op.equals("brk") || op.equals("svc"));
    }

    static String[] splitOps(String args) {
        if (args == null || args.isBlank()) return new String[0];
        List<String> out = new ArrayList<>();
        int depth = 0, start = 0;
        for (int i = 0; i < args.length(); i++) {
            char c = args.charAt(i);
            if (c == '[') depth++;
            else if (c == ']') depth--;
            else if (c == ',' && depth == 0) {
                out.add(args.substring(start, i).trim());
                start = i + 1;
            }
        }
        out.add(args.substring(start).trim());
        return out.toArray(String[]::new);
    }

    static int regNum(String tok) {
        if (tok == null) return -1;
        String s = tok.trim().toLowerCase(Locale.ROOT);
        if (s.equals("xzr") || s.equals("wzr")) return 31;
        if (s.equals("sp") || s.equals("wsp")) return 31;
        if (s.equals("lr")) return 30;
        if (s.equals("fp")) return 29;
        if ((s.startsWith("x") || s.startsWith("w")) && s.length() >= 2 && Character.isDigit(s.charAt(1))) {
            try {
                int n = Integer.parseInt(s.substring(1));
                return (n >= 0 && n <= 30) ? n : -1;
            } catch (NumberFormatException ignored) {}
        }
        return -1;
    }

    static int regBits(String tok) {
        if (tok == null) return 64;
        String s = tok.trim().toLowerCase(Locale.ROOT);
        return s.startsWith("w") ? 32 : 64;
    }

    private static List<Integer> regsMentioned(String tok) {
        List<Integer> out = new ArrayList<>();
        String clean = tok.replace("[", " ").replace("]", " ").replace(",", " ").replace("!", " ");
        for (String part : clean.split("\\s+")) {
            int r = regNum(part);
            if (r >= 0 && r <= 30) out.add(r);
        }
        return out;
    }

    private record MemOperand(String baseReg, String indexReg, long offset) {}

    private static MemOperand parseMemOperand(String tok) {
        if (tok == null) return null;
        String s = tok.trim();
        int lb = s.indexOf('['), rb = s.indexOf(']');
        if (lb < 0 || rb <= lb) return null;
        String inside = s.substring(lb + 1, rb).trim();
        String[] parts = inside.split(",");
        String base = parts[0].trim().toLowerCase(Locale.ROOT);
        if (parts.length == 1) return new MemOperand(base, null, 0L);
        String p1 = parts[1].trim();
        if (p1.startsWith("#")) {
            Long imm = parseImm(p1);
            return new MemOperand(base, null, imm != null ? imm : 0L);
        }
        return new MemOperand(base, p1.toLowerCase(Locale.ROOT), 0L);
    }

    private static Long resolveStackMemSlot(String memTok, Long sp, Long fp) {
        MemOperand m = parseMemOperand(memTok);
        if (m == null || m.indexReg != null) return null;
        if ("sp".equals(m.baseReg) && sp != null) return sp + m.offset;
        if ("x29".equals(m.baseReg) && fp != null) return fp + m.offset;
        return null;
    }

    private static Long parseImm(String tok) {
        if (tok == null) return null;
        String s = tok.trim();
        if (s.startsWith("#")) s = s.substring(1).trim();
        return parseHexOrDec(s);
    }

    private static Long parseHexOrDec(String s) {
        if (s == null || s.isEmpty()) return null;
        try {
            boolean neg = s.startsWith("-");
            String body = neg ? s.substring(1) : s;
            long val;
            if (body.startsWith("0x") || body.startsWith("0X")) {
                val = Long.parseUnsignedLong(body.substring(2), 16);
            } else {
                val = Long.parseLong(body);
            }
            return neg ? -val : val;
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    private static int parseRawWord(String bytes) {
        if (bytes == null || bytes.length() < 11) return 0;
        String[] parts = bytes.trim().split("\\s+");
        if (parts.length != 4) return 0;
        try {
            int b0 = Integer.parseInt(parts[0], 16) & 0xFF;
            int b1 = Integer.parseInt(parts[1], 16) & 0xFF;
            int b2 = Integer.parseInt(parts[2], 16) & 0xFF;
            int b3 = Integer.parseInt(parts[3], 16) & 0xFF;
            return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
        } catch (NumberFormatException ignored) {
            return 0;
        }
    }

    private static long sext(long v, int bits) {
        int s = 64 - bits;
        return (v << s) >> s;
    }
}
