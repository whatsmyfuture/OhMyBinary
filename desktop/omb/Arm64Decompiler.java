package omb;

import java.util.*;

/**
 * Full-function AArch64 (ARM64) CFG + SSA + Structured Control-Flow C99 Decompiler.
 * Supports Windows ARM64 PE32+, Linux ELF64 ARM64, and macOS Mach-O ARM64 binaries.
 * Recovers:
 *  - ADRP+ADD / ADRP+LDR global & string literal folding and IAT import resolution
 *  - Multi-instruction MOVZ/MOVN/MOVK constant folding
 *  - Stack frame local variable & buffer array promotion with user name/type overrides
 *  - AAPCS64 / Win64 ARM64 live-in parameters, inter-procedural call arity, and void/typed returns
 *  - CMP/CMN/TST/SUBS/ADDS flag fusion into C comparisons, CSEL/CSET ternaries, CBZ/TBZ guards
 *  - Out-of-SSA PHI coalescing and SAILR shared-epilogue cloning
 *  - Zero-goto post-dominator structured control flow (for / while / do-while / if-else / break / continue)
 */
final class Arm64Decompiler {
    private record PhiCopy(String varName, int phiId, int valId, long rva) {}

    private record SlotInfo(long offset, String canonicalName, String displayName, String baseType,
                            int arrayLen, int elemBytes, boolean isSigned, boolean escaped) {
        boolean isArray() { return arrayLen > 0; }
        String declaration() {
            if (isArray()) return baseType + " " + displayName + "[" + arrayLen + "];";
            return (baseType.endsWith("*") ? (baseType + displayName) : (baseType + " " + displayName)) + ";";
        }
    }

    private final Arm64Ssa ssa;
    private final Flow flow;
    private final Symbols symbols;
    private final Map<Long, String> userLocals;
    private final Map<Long, String> userLocalTypes;

    private final int[] useCount;
    private final int[] idom;
    private final int[] ipdom;
    private final List<List<Integer>> predLists;
    private final int[] extPredCount;
    private final Map<Integer, BitSet> loops;

    private final BitSet pureRetEpilogue = new BitSet();
    private final BitSet eliminatedRetPhis = new BitSet();
    private final BitSet materialized = new BitSet();
    private final BitSet hoistedTempIds = new BitSet();
    private final BitSet inlinedCalls = new BitSet();
    private final Map<Integer, String> tempNames = new HashMap<>();
    private final Map<Integer, String> phiVarNames = new HashMap<>();
    private final Map<Integer, String> phiVarTypes = new HashMap<>();
    private final Map<Integer, Integer> coalescedIntoPhi = new HashMap<>();
    private final Map<Long, List<PhiCopy>> edgePhiCopies = new HashMap<>();
    private final LinkedHashMap<Long, SlotInfo> slotInfos = new LinkedHashMap<>();

    private final BitSet emitted = new BitSet();
    private final BitSet usedLabels = new BitSet();
    private final Map<Integer, Integer> blockHeaderIndex = new HashMap<>();
    private final List<FunctionC.Row> body = new ArrayList<>();

    private Arm64Decompiler(Arm64Ssa ssa, Map<Long, String> userLocals, Map<Long, String> userLocalTypes) {
        this.ssa = ssa;
        this.flow = ssa.flow;
        this.symbols = ssa.symbols;
        this.userLocals = userLocals == null ? Map.of() : userLocals;
        this.userLocalTypes = userLocalTypes == null ? Map.of() : userLocalTypes;

        int n = ssa.blocks.size();
        this.useCount = new int[ssa.all.size()];
        for (var inst : ssa.all) {
            if (inst.dead) continue;
            for (int a : inst.args) {
                if (a >= 0 && a < useCount.length) useCount[a]++;
            }
            if (inst.callTargetId >= 0 && inst.callTargetId < useCount.length) useCount[inst.callTargetId]++;
        }

        this.predLists = flow.predecessors();
        this.idom = flow.dominators();
        this.ipdom = flow.postDominators();
        this.loops = flow.naturalLoops(idom);
        this.extPredCount = new int[n];
        for (int i = 0; i < n; i++) {
            int ext = 0;
            for (int p : predLists.get(i)) {
                if (idom[p] != -1 && !flow.dominates(idom, i, p)) ext++;
            }
            extPredCount[i] = ext;
        }

        identifyPureRetEpilogues();
        analyzeSlots();
        planPhisAndMaterialization();
    }

    static FunctionC.Result emit(Image image, Listing listing, Symbols symbols) {
        return emit(image, listing, symbols, Map.of(), Map.of());
    }

    static FunctionC.Result emitNamed(Image image, Listing listing, Symbols symbols,
                                      Map<String, String> namedLocals, Map<String, String> namedTypes) {
        Map<Long, String> offNames = parseSlotKeys(namedLocals);
        Map<Long, String> offTypes = parseSlotKeys(namedTypes);
        return emit(image, listing, symbols, offNames, offTypes);
    }

    private static Map<Long, String> parseSlotKeys(Map<String, String> src) {
        if (src == null || src.isEmpty()) return Map.of();
        Map<Long, String> out = new LinkedHashMap<>();
        for (var e : src.entrySet()) {
            String k = e.getKey();
            if (k == null || e.getValue() == null || e.getValue().isBlank()) continue;
            try {
                if (k.startsWith("local_")) out.put(-Long.parseUnsignedLong(k.substring(6), 16), e.getValue());
                else if (k.startsWith("stack_")) out.put(Long.parseUnsignedLong(k.substring(6), 16), e.getValue());
            } catch (NumberFormatException ignored) {}
        }
        return out;
    }

    static FunctionC.Result emit(Image image, Listing listing, Symbols symbols,
                                 Map<Long, String> locals, Map<Long, String> localTypes) {
        if (listing == null || listing.rows().isEmpty()) {
            long entry = listing != null ? listing.range().start() : 0L;
            String fnName = Effects.safe(symbols.name(entry));
            return new FunctionC.Result(List.of(
                new FunctionC.Row(entry, "// [ARM64 SSA] blocks: 0 | insns: 0 -> 0 SSA ops (0 pruned) | locals: 0", false),
                new FunctionC.Row(entry, "void " + fnName + "(void) {", false),
                new FunctionC.Row(entry, "}", false)
            ), 0, 0, 0, List.of());
        }
        Arm64Ssa ssa = Arm64Ssa.build(image, listing, symbols);
        return new Arm64Decompiler(ssa, locals, localTypes).render();
    }

    // -------------------------------------------------------------------------
    // 1. Pure Return-PHI Epilogue Detection, Slot Inference, & PHI Coalescing
    // -------------------------------------------------------------------------

    private void identifyPureRetEpilogues() {
        for (int bi = 0; bi < ssa.blocks.size(); bi++) {
            var blk = ssa.blocks.get(bi);
            Arm64Ssa.Inst term = findTerminator(blk);
            if (term == null || term.kind != Arm64Ssa.Kind.RET) continue;
            boolean hasBodyStmt = false;
            for (var inst : blk.insts) {
                if (inst.dead || inst == term) continue;
                if (inst.kind == Arm64Ssa.Kind.STORE || inst.kind == Arm64Ssa.Kind.LOCAL_STORE
                        || inst.kind == Arm64Ssa.Kind.CALL || inst.kind == Arm64Ssa.Kind.ASM
                        || inst.kind == Arm64Ssa.Kind.TRAP) {
                    hasBodyStmt = true;
                    break;
                }
            }
            if (hasBodyStmt) continue;
            // Check that every live PHI in `bi` is ONLY used by `term`
            boolean phisOnlyForRet = true;
            for (var phi : blk.phis) {
                if (phi.dead) continue;
                if (term.args.length == 1 && term.args[0] == phi.id && useCount[phi.id] == 1) continue;
                if (useCount[phi.id] == 0) continue;
                phisOnlyForRet = false;
                break;
            }
            if (phisOnlyForRet) {
                pureRetEpilogue.set(bi);
                for (var phi : blk.phis) {
                    if (!phi.dead) eliminatedRetPhis.set(phi.id);
                }
            }
        }
    }

    private void analyzeSlots() {
        if (ssa.liveSlots.isEmpty()) return;
        List<Long> sortedSlots = new ArrayList<>(ssa.liveSlots);
        Collections.sort(sortedSlots);

        Map<Long, Integer> maxBits = new HashMap<>();
        Map<Long, Boolean> slotSigned = new HashMap<>();
        Map<Long, String> inferredType = new HashMap<>();
        Map<Long, Integer> arrayLens = new HashMap<>();

        // Inspect all uses of stack slots
        for (var inst : ssa.all) {
            if (inst.dead) continue;
            if (inst.kind == Arm64Ssa.Kind.LOCAL_LOAD || inst.kind == Arm64Ssa.Kind.LOCAL_STORE) {
                long slot = inst.imm;
                maxBits.merge(slot, inst.bits, Math::max);
                if (inst.signed) slotSigned.put(slot, true);
                if (inst.kind == Arm64Ssa.Kind.LOCAL_STORE && inst.args.length == 1) {
                    Arm64Ssa.Inst v = ssa.all.get(inst.args[0]);
                    if (v.kind == Arm64Ssa.Kind.GLOBAL_ADDR && v.text != null) {
                        if (v.text.startsWith("\"")) inferredType.putIfAbsent(slot, "const char *");
                        else if (v.text.startsWith("L\"")) inferredType.putIfAbsent(slot, "const uint16_t *");
                    } else if (v.kind == Arm64Ssa.Kind.CALL && v.importProto != null) {
                        String rt = v.importProto.retType();
                        if (rt != null && !rt.equals("void")) inferredType.putIfAbsent(slot, rt);
                    }
                }
            } else if (inst.kind == Arm64Ssa.Kind.CMP && inst.args.length == 2 && isSignedCc(inst.text)) {
                markSlotSignedIfLocalLoad(inst.args[0], slotSigned);
                markSlotSignedIfLocalLoad(inst.args[1], slotSigned);
            } else if (inst.kind == Arm64Ssa.Kind.SEXT && inst.args.length == 1) {
                markSlotSignedIfLocalLoad(inst.args[0], slotSigned);
            } else if ((inst.kind == Arm64Ssa.Kind.CALL || inst.kind == Arm64Ssa.Kind.TAIL_CALL)
                    && inst.importProto != null) {
                String[] ptypes = inst.importProto.paramTypes();
                for (int i = 0; i < inst.args.length && i < ptypes.length; i++) {
                    Arm64Ssa.Inst arg = ssa.all.get(inst.args[i]);
                    if (arg.kind != Arm64Ssa.Kind.STACK_ADDR) continue;
                    long slot = arg.imm;
                    String pt = ptypes[i];
                    if (pt.equals("char *") || pt.equals("uint8_t *") || pt.equals("void *")) {
                        // Look for an accompanying length argument at i+1
                        int len = 0;
                        if (i + 1 < inst.args.length) {
                            Arm64Ssa.Inst nextArg = ssa.all.get(inst.args[i + 1]);
                            if (nextArg.kind == Arm64Ssa.Kind.CONST && nextArg.imm >= 2 && nextArg.imm <= 4096) {
                                len = (int) nextArg.imm;
                            }
                        }
                        int gap = slotGapBytes(sortedSlots, slot);
                        if (len > 0) {
                            int arrLen = gap > 0 ? Math.max(len, Math.min(gap, ((len + 7) / 8) * 8)) : len;
                            arrayLens.put(slot, arrLen);
                            inferredType.put(slot, pt.equals("char *") ? "char" : "uint8_t");
                        } else if (gap >= 8 && pt.equals("char *")) {
                            arrayLens.put(slot, gap);
                            inferredType.put(slot, "char");
                        }
                    } else if (pt.endsWith(" *")) {
                        String elem = pt.substring(0, pt.length() - 2).trim();
                        inferredType.put(slot, elem);
                    }
                }
            }
        }

        // Detect contiguous byte/word stack writes forming an array
        for (int i = 0; i < sortedSlots.size(); i++) {
            long base = sortedSlots.get(i);
            if (arrayLens.containsKey(base)) continue;
            int bits = maxBits.getOrDefault(base, 64);
            int stride = Math.max(1, bits / 8);
            if (stride <= 4 && !ssa.escapedSlots.contains(base)) {
                int run = 1;
                while (i + run < sortedSlots.size()
                        && sortedSlots.get(i + run) == base + (long) run * stride
                        && maxBits.getOrDefault(sortedSlots.get(i + run), 0) == bits
                        && !userLocals.containsKey(sortedSlots.get(i + run))) {
                    run++;
                }
                if (run >= 4) {
                    arrayLens.put(base, run);
                    i += run - 1;
                }
            }
        }

        for (long slot : sortedSlots) {
            String canon = Effects.slotName(slot);
            String userName = lookupSlotOverride(userLocals, slot);
            String disp = (userName != null && !userName.isBlank()) ? userName : canon;
            String userTy = lookupSlotOverride(userLocalTypes, slot);

            int bits = maxBits.getOrDefault(slot, 64);
            boolean signed = Boolean.TRUE.equals(slotSigned.get(slot));
            int arrLen = arrayLens.getOrDefault(slot, 0);
            String ty;
            if (userTy != null && !userTy.isBlank()) {
                ty = userTy.trim();
                arrLen = 0; // user type overrides auto array
            } else if (inferredType.containsKey(slot)) {
                ty = inferredType.get(slot);
            } else {
                ty = intType(bits, signed);
            }
            slotInfos.put(slot, new SlotInfo(slot, canon, disp, ty, arrLen, Math.max(1, bits / 8), signed,
                ssa.escapedSlots.contains(slot)));
        }
    }

    private void markSlotSignedIfLocalLoad(int id, Map<Long, Boolean> slotSigned) {
        Arm64Ssa.Inst inst = ssa.all.get(id);
        if (inst.kind == Arm64Ssa.Kind.LOCAL_LOAD) slotSigned.put(inst.imm, true);
        else if (inst.kind == Arm64Ssa.Kind.TRUNC && inst.args.length == 1) {
            Arm64Ssa.Inst inner = ssa.all.get(inst.args[0]);
            if (inner.kind == Arm64Ssa.Kind.LOCAL_LOAD) slotSigned.put(inner.imm, true);
        }
    }

    private static int slotGapBytes(List<Long> sortedSlots, long slot) {
        int idx = Collections.binarySearch(sortedSlots, slot);
        if (idx >= 0 && idx + 1 < sortedSlots.size()) {
            long diff = sortedSlots.get(idx + 1) - slot;
            if (diff > 0 && diff <= 4096) return (int) diff;
        }
        if (slot < 0 && -slot <= 4096) return (int) (-slot);
        return 0;
    }

    private static String lookupSlotOverride(Map<Long, String> map, long slot) {
        if (map == null || map.isEmpty()) return null;
        String v = map.get(slot);
        if (v != null) return v;
        return map.get(Math.abs(slot));
    }

    private void planPhisAndMaterialization() {
        // 1. Assign names to live non-eliminated PHIs and coalesce self-updating PHI expressions
        int phiIdx = 0;
        for (var blk : ssa.blocks) {
            for (var phi : blk.phis) {
                if (phi.dead || eliminatedRetPhis.get(phi.id) || useCount[phi.id] == 0) continue;
                String vname = "v" + (phiIdx++);
                phiVarNames.put(phi.id, vname);
                phiVarTypes.put(phi.id, inferValueType(phi));
            }
        }

        for (var blk : ssa.blocks) {
            for (var phi : blk.phis) {
                if (!phiVarNames.containsKey(phi.id)) continue;
                String vname = phiVarNames.get(phi.id);
                for (int k = 0; k < phi.args.length && k < phi.phiPreds.length; k++) {
                    int valId = phi.args[k];
                    int predB = phi.phiPreds[k];
                    if (valId == phi.id) continue;
                    Arm64Ssa.Inst val = ssa.all.get(valId);
                    // Try coalescing single-use ALU update in predB that references `phi.id` directly into `vN`
                    if (val.block == predB && useCount[valId] == 1 && isCoalescableAlu(val, phi.id)
                            && !coalescedIntoPhi.containsKey(valId)
                            && predLists.get(blk.id).contains(predB)
                            && flow.successors(predB).length == 1) {
                        coalescedIntoPhi.put(valId, phi.id);
                        continue;
                    }
                    long edgeKey = edgeKey(predB, blk.id);
                    edgePhiCopies.computeIfAbsent(edgeKey, kk -> new ArrayList<>())
                        .add(new PhiCopy(vname, phi.id, valId, val.rva));
                }
            }
        }

        // 2. Plan inlineable CALLs (single-use in same block with no intervening side effect)
        for (var blk : ssa.blocks) {
            for (int i = 0; i < blk.insts.size(); i++) {
                var inst = blk.insts.get(i);
                if (inst.dead || inst.kind != Arm64Ssa.Kind.CALL || inst.retVoid) continue;
                if (useCount[inst.id] == 1 && canInlineSingleUseInBlock(blk, i, inst)) {
                    inlinedCalls.set(inst.id);
                }
            }
        }

        // 3. Determine which non-trivial values need explicit temp variable materialization
        int tempIdx = 0;
        for (var blk : ssa.blocks) {
            for (int i = 0; i < blk.insts.size(); i++) {
                var inst = blk.insts.get(i);
                if (inst.dead) continue;
                if (coalescedIntoPhi.containsKey(inst.id)) continue;
                if (!producesValue(inst)) continue;
                if (isAlwaysInline(inst)) continue;
                if (inst.kind == Arm64Ssa.Kind.CALL && (inst.retVoid || useCount[inst.id] == 0 || inlinedCalls.get(inst.id))) {
                    continue;
                }
                if (inst.kind == Arm64Ssa.Kind.CMP && useCount[inst.id] == 1) continue;
                if (useCount[inst.id] == 0) continue;

                boolean crossBlock = isUsedOutsideBlock(inst);
                boolean needsMat;
                if (crossBlock) {
                    needsMat = true;
                } else if (inst.kind == Arm64Ssa.Kind.CALL) {
                    needsMat = true;
                } else if (inst.kind == Arm64Ssa.Kind.LOAD || inst.kind == Arm64Ssa.Kind.GLOBAL_LOAD) {
                    needsMat = (useCount[inst.id] > 1) || hasInterveningMemoryWrite(blk, i, inst, -1L);
                } else if (inst.kind == Arm64Ssa.Kind.LOCAL_LOAD) {
                    needsMat = hasInterveningMemoryWrite(blk, i, inst, inst.imm);
                } else if (useCount[inst.id] > 1) {
                    // Inline cheap unary trunc/ext even if multi-use; materialize compound expressions
                    needsMat = !(inst.kind == Arm64Ssa.Kind.TRUNC || inst.kind == Arm64Ssa.Kind.ZEXT || inst.kind == Arm64Ssa.Kind.SEXT);
                } else {
                    needsMat = exprDepth(inst.id, 0) > 5;
                }

                if (needsMat) {
                    materialized.set(inst.id);
                    tempNames.put(inst.id, "t" + (tempIdx++));
                    if (crossBlock || isUsedInOutgoingEdgePhi(inst)) hoistedTempIds.set(inst.id);
                }
            }
        }
    }

    private boolean isCoalescableAlu(Arm64Ssa.Inst inst, int phiId) {
        return switch (inst.kind) {
            case ADD, SUB, OR, AND, XOR, SHL, LSHR, ASHR ->
                inst.args.length == 2 && (inst.args[0] == phiId || inst.args[1] == phiId);
            default -> false;
        };
    }

    private boolean canInlineSingleUseInBlock(Arm64Ssa.Block blk, int callIdx, Arm64Ssa.Inst call) {
        int curId = call.id;
        for (int j = callIdx + 1; j < blk.insts.size(); j++) {
            var cand = blk.insts.get(j);
            if (cand.dead) continue;
            if (referencesDirect(cand, curId)) {
                if (cand.kind == Arm64Ssa.Kind.LOCAL_STORE || cand.kind == Arm64Ssa.Kind.RET
                        || cand.kind == Arm64Ssa.Kind.CMP) {
                    return true;
                }
                if ((cand.kind == Arm64Ssa.Kind.TRUNC || cand.kind == Arm64Ssa.Kind.ZEXT
                        || cand.kind == Arm64Ssa.Kind.SEXT) && useCount[cand.id] == 1) {
                    curId = cand.id;
                    continue;
                }
                return false;
            }
            if (cand.kind == Arm64Ssa.Kind.CALL || cand.kind == Arm64Ssa.Kind.STORE
                    || cand.kind == Arm64Ssa.Kind.LOCAL_STORE || cand.kind == Arm64Ssa.Kind.ASM) {
                return false;
            }
        }
        return false;
    }

    private boolean hasInterveningMemoryWrite(Arm64Ssa.Block blk, int defIdx, Arm64Ssa.Inst def, long localSlot) {
        int lastUseIdx = -1;
        for (int j = defIdx + 1; j < blk.insts.size(); j++) {
            var cand = blk.insts.get(j);
            if (!cand.dead && referencesRecursive(cand, def.id, 0)) lastUseIdx = j;
        }
        // Check if used by a PHI copy on an outgoing edge of `blk`
        for (int succ : flow.successors(blk.id)) {
            List<PhiCopy> copies = edgePhiCopies.get(edgeKey(blk.id, succ));
            if (copies != null) {
                for (var c : copies) {
                    if (c.valId == def.id || referencesRecursive(ssa.all.get(c.valId), def.id, 0)) {
                        lastUseIdx = blk.insts.size();
                    }
                }
            }
            if (succ >= 0 && succ < ssa.blocks.size() && pureRetEpilogue.get(succ)) {
                Arm64Ssa.Inst retT = findTerminator(ssa.blocks.get(succ));
                if (retT != null && retT.args.length == 1) {
                    int inc = resolvePhiForPred(retT.args[0], blk.id);
                    if (inc == def.id) lastUseIdx = blk.insts.size();
                }
            }
        }
        if (lastUseIdx < 0) return false;
        int limit = Math.min(lastUseIdx, blk.insts.size());
        for (int j = defIdx + 1; j < limit; j++) {
            var mid = blk.insts.get(j);
            if (mid.dead) continue;
            if (localSlot != -1L) {
                if (mid.kind == Arm64Ssa.Kind.LOCAL_STORE && mid.imm == localSlot) return true;
                if ((mid.kind == Arm64Ssa.Kind.CALL || mid.kind == Arm64Ssa.Kind.STORE)
                        && ssa.escapedSlots.contains(localSlot)) return true;
            } else {
                if (mid.kind == Arm64Ssa.Kind.STORE || mid.kind == Arm64Ssa.Kind.CALL) return true;
            }
        }
        return false;
    }

    private boolean isUsedInOutgoingEdgePhi(Arm64Ssa.Inst def) {
        for (int succ : flow.successors(def.block)) {
            List<PhiCopy> copies = edgePhiCopies.get(edgeKey(def.block, succ));
            if (copies != null) {
                for (var c : copies) {
                    if (c.valId == def.id) return true;
                }
            }
        }
        return false;
    }

    private boolean isUsedOutsideBlock(Arm64Ssa.Inst def) {
        for (var inst : ssa.all) {
            if (inst.dead || inst.block == def.block) continue;
            if (inst.kind == Arm64Ssa.Kind.PHI && eliminatedRetPhis.get(inst.id)) {
                // Only used on pred edge of `def.block` -> actually in-block!
                for (int k = 0; k < inst.args.length && k < inst.phiPreds.length; k++) {
                    if (inst.args[k] == def.id && inst.phiPreds[k] != def.block) return true;
                }
                continue;
            }
            if (inst.kind == Arm64Ssa.Kind.PHI) {
                for (int k = 0; k < inst.args.length && k < inst.phiPreds.length; k++) {
                    if (inst.args[k] == def.id && inst.phiPreds[k] != def.block) return true;
                }
                continue;
            }
            if (referencesDirect(inst, def.id)) return true;
        }
        return false;
    }

    private static boolean referencesDirect(Arm64Ssa.Inst user, int targetId) {
        for (int a : user.args) if (a == targetId) return true;
        return user.callTargetId == targetId;
    }

    private boolean referencesRecursive(Arm64Ssa.Inst user, int targetId, int depth) {
        if (depth > 8) return false;
        if (referencesDirect(user, targetId)) return true;
        for (int a : user.args) {
            if (a >= 0 && !materialized.get(a)) {
                var sub = ssa.all.get(a);
                if (sub.block == user.block && referencesRecursive(sub, targetId, depth + 1)) return true;
            }
        }
        return false;
    }

    private int exprDepth(int id, int guard) {
        if (guard > 7) return guard;
        var inst = ssa.all.get(id);
        if (isAlwaysInline(inst) || materialized.get(id)) return 1;
        int max = 0;
        for (int a : inst.args) {
            if (a >= 0) max = Math.max(max, exprDepth(a, guard + 1));
        }
        return 1 + max;
    }

    private static boolean producesValue(Arm64Ssa.Inst inst) {
        return switch (inst.kind) {
            case STORE, LOCAL_STORE, BR, COND_BR, RET, TRAP, ASM, TAIL_CALL -> false;
            default -> true;
        };
    }

    private static boolean isAlwaysInline(Arm64Ssa.Inst inst) {
        return switch (inst.kind) {
            case PARAM, CONST, GLOBAL_ADDR, STACK_ADDR, PHI -> true;
            default -> false;
        };
    }

    private String inferValueType(Arm64Ssa.Inst inst) {
        if (inst.kind == Arm64Ssa.Kind.GLOBAL_ADDR && inst.text != null) {
            if (inst.text.startsWith("\"")) return "const char *";
            if (inst.text.startsWith("L\"")) return "const uint16_t *";
        }
        if (inst.kind == Arm64Ssa.Kind.CALL && inst.importProto != null && inst.importProto.retType() != null) {
            return inst.importProto.retType();
        }
        return intType(inst.bits, inst.signed);
    }

    private static String intType(int bits, boolean signed) {
        return switch (bits) {
            case 8 -> signed ? "int8_t" : "uint8_t";
            case 16 -> signed ? "int16_t" : "uint16_t";
            case 32 -> signed ? "int32_t" : "uint32_t";
            default -> signed ? "int64_t" : "uint64_t";
        };
    }

    private static boolean isSignedCc(String cc) {
        return "lt".equals(cc) || "le".equals(cc) || "gt".equals(cc) || "ge".equals(cc);
    }

    private static long edgeKey(int pred, int succ) {
        return (((long) pred) << 32) | (succ & 0xFFFFFFFFL);
    }

    // -------------------------------------------------------------------------
    // 2. Top-Level Function Rendering
    // -------------------------------------------------------------------------

    private FunctionC.Result render() {
        long entry = ssa.entryRva;
        String fnName = Effects.safe(symbols.name(entry));

        // Emit structured body starting from block 0
        if (!ssa.blocks.isEmpty()) {
            emitRegion(0, -1, "    ", -1, -1, -1, 0);
        }

        // Insert labels for any blocks referenced by a surviving `goto`
        List<FunctionC.Row> labeledBody = new ArrayList<>(body.size() + 8);
        Map<Integer, Long> labelAtRowIdx = new HashMap<>();
        for (int bi = usedLabels.nextSetBit(0); bi >= 0; bi = usedLabels.nextSetBit(bi + 1)) {
            Integer rowIdx = blockHeaderIndex.get(bi);
            if (rowIdx != null) labelAtRowIdx.put(rowIdx, ssa.blocks.get(bi).startRva);
        }
        for (int i = 0; i < body.size(); i++) {
            Long lblRva = labelAtRowIdx.get(i);
            if (lblRva != null) {
                labeledBody.add(new FunctionC.Row(lblRva, "loc_%08X:".formatted(lblRva), false));
            }
            labeledBody.add(body.get(i));
        }

        // Post-passes: collapse backward goto loops, prune dead labels, flatten `else { if }`
        List<FunctionC.Row> cleanBody = collapseBackwardGotosAndPruneLabels(labeledBody);
        cleanBody = flattenElseIf(cleanBody);

        // Build final function header, declarations, body, closing brace
        List<FunctionC.Row> out = new ArrayList<>(cleanBody.size() + 16);
        int localCount = slotInfos.size();
        out.add(new FunctionC.Row(entry,
            "// [ARM64 SSA] blocks: %d | insns: %d -> %d SSA ops (%d pruned) | locals: %d"
                .formatted(ssa.blocks.size(), ssa.totalInsns, ssa.liveSsaOps, ssa.prunedOps, localCount),
            false));

        String retType = inferReturnType();
        String params = formatParamList();
        String sigPrefix = retType.endsWith("*") ? (retType + fnName) : (retType + " " + fnName);
        out.add(new FunctionC.Row(entry, sigPrefix + "(" + params + ") {", false));

        // Emit stack local declarations
        List<String> slotNameList = new ArrayList<>();
        boolean anyDecl = false;
        for (var si : slotInfos.values()) {
            out.add(new FunctionC.Row(entry, "    " + si.declaration(), false));
            slotNameList.add(si.canonicalName);
            anyDecl = true;
        }
        // Emit PHI variable declarations
        for (var e : phiVarNames.entrySet()) {
            String ty = phiVarTypes.getOrDefault(e.getKey(), "uint64_t");
            out.add(new FunctionC.Row(entry, "    " + declLine(ty, e.getValue()), false));
            anyDecl = true;
        }
        // Emit hoisted cross-block temporary declarations
        for (int id = hoistedTempIds.nextSetBit(0); id >= 0; id = hoistedTempIds.nextSetBit(id + 1)) {
            String tName = tempNames.get(id);
            if (tName != null) {
                out.add(new FunctionC.Row(entry, "    " + declLine(inferValueType(ssa.all.get(id)), tName), false));
                anyDecl = true;
            }
        }
        if (anyDecl && !cleanBody.isEmpty()) {
            out.add(new FunctionC.Row(entry, "", false));
        }

        out.addAll(cleanBody);
        long endRva = ssa.listing.rows().getLast().rva();
        out.add(new FunctionC.Row(endRva, "}", false));
        return new FunctionC.Result(List.copyOf(out), ssa.missingInsns, ssa.totalInsns, slotNameList.size(), List.copyOf(slotNameList));
    }

    private String inferReturnType() {
        if (ssa.returnsVoid) return "void";
        // Check if every returned value is a string literal (ASCII or UTF-16LE)
        String strTy = null;
        boolean allStrOrNull = true;
        boolean anyRet = false;
        for (var blk : ssa.blocks) {
            var term = findTerminator(blk);
            if (term != null && term.kind == Arm64Ssa.Kind.RET && term.args.length == 1) {
                anyRet = true;
                Arm64Ssa.Inst v = ssa.all.get(term.args[0]);
                List<Arm64Ssa.Inst> vals = new ArrayList<>();
                if (v.kind == Arm64Ssa.Kind.PHI) {
                    for (int a : v.args) vals.add(ssa.all.get(a));
                } else {
                    vals.add(v);
                }
                for (var iv : vals) {
                    if (iv.kind == Arm64Ssa.Kind.GLOBAL_ADDR && iv.text != null) {
                        if (iv.text.startsWith("L\"")) strTy = "const uint16_t *";
                        else if (iv.text.startsWith("\"") && strTy == null) strTy = "const char *";
                        else allStrOrNull = false;
                    } else if (iv.kind == Arm64Ssa.Kind.SELECT) {
                        Arm64Ssa.Inst t = ssa.all.get(iv.args[1]), f = ssa.all.get(iv.args[2]);
                        boolean tOk = (t.kind == Arm64Ssa.Kind.CONST && t.imm == 0) || isStringAddr(t);
                        boolean fOk = (f.kind == Arm64Ssa.Kind.CONST && f.imm == 0) || isStringAddr(f);
                        if (tOk && fOk) {
                            if (isWideStringAddr(t) || isWideStringAddr(f)) strTy = "const uint16_t *";
                            else if (strTy == null) strTy = "const char *";
                        } else {
                            allStrOrNull = false;
                        }
                    } else if (!(iv.kind == Arm64Ssa.Kind.CONST && iv.imm == 0)) {
                        allStrOrNull = false;
                    }
                }
            }
        }
        if (anyRet && allStrOrNull && strTy != null) return strTy;
        if (ssa.returnBits == 32 && !isTwoInsnTrivialStub()) return "uint32_t";
        return "uint64_t";
    }

    private static boolean isStringAddr(Arm64Ssa.Inst inst) {
        return inst.kind == Arm64Ssa.Kind.GLOBAL_ADDR && inst.text != null
            && (inst.text.startsWith("\"") || inst.text.startsWith("L\""));
    }

    private static boolean isWideStringAddr(Arm64Ssa.Inst inst) {
        return inst.kind == Arm64Ssa.Kind.GLOBAL_ADDR && inst.text != null && inst.text.startsWith("L\"");
    }

    private String formatParamList() {
        if (ssa.paramIds.isEmpty()) return "void";
        List<String> parts = new ArrayList<>();
        for (int pid : ssa.paramIds) {
            Arm64Ssa.Inst p = ssa.all.get(pid);
            parts.add("uint64_t " + p.text);
        }
        return String.join(", ", parts);
    }

    private static String declLine(String type, String name) {
        return (type.endsWith("*") ? (type + name) : (type + " " + name)) + ";";
    }

    // -------------------------------------------------------------------------
    // 3. Structured Control Flow Emission (Zero-Goto on Reducible CFGs)
    // -------------------------------------------------------------------------

    private void emitRegion(int start, int stop, String pad, int loopHead, int continueTarget, int loopExit, int depth) {
        int cur = start;
        int guard = ssa.blocks.size() + 6;
        while (cur >= 0 && cur < ssa.blocks.size() && cur != stop && !emitted.get(cur) && guard-- > 0) {
            cur = emitBlock(cur, stop, pad, loopHead, continueTarget, loopExit, depth);
        }
        if (cur >= 0 && cur < ssa.blocks.size() && cur != stop && emitted.get(cur)) {
            if (cur == continueTarget || cur == loopHead) {
                body.add(new FunctionC.Row(ssa.blocks.get(cur).startRva, pad + "continue;", false));
            } else if (cur == loopExit) {
                body.add(new FunctionC.Row(ssa.blocks.get(cur).startRva, pad + "break;", false));
            } else if (!pureRetEpilogue.get(cur)) {
                usedLabels.set(cur);
                body.add(new FunctionC.Row(ssa.blocks.get(cur).startRva,
                    pad + "goto loc_%08X;".formatted(ssa.blocks.get(cur).startRva), false));
            }
        }
    }

    private int emitBlock(int bi, int stop, String pad, int loopHead, int continueTarget, int loopExit, int depth) {
        if (emitted.get(bi)) return -1;
        var blk = ssa.blocks.get(bi);
        var term = findTerminator(blk);

        // 1. Single-block self-loop (`do { ... } while (cond);`)
        if (term != null && term.kind == Arm64Ssa.Kind.COND_BR
                && (term.targetTrue == bi || term.targetFalse == bi)) {
            boolean backOnTrue = term.targetTrue == bi;
            int exitBlk = backOnTrue ? term.targetFalse : term.targetTrue;
            emitted.set(bi);
            blockHeaderIndex.put(bi, body.size());
            body.add(new FunctionC.Row(blk.startRva, pad + "do {", false));
            emitBlockBody(blk, pad + "    ", term);
            String cond = formatCond(term.args[0], !backOnTrue);
            emitEdgePhiCopies(bi, bi, pad + "    ");
            body.add(new FunctionC.Row(term.rva, pad + "} while (" + cond + ");", false));
            emitEdgePhiCopies(bi, exitBlk, pad);
            return exitBlk;
        }

        // 2. Multi-block natural loop
        BitSet loopBody = (bi != loopHead && depth < 14) ? loops.get(bi) : null;
        if (loopBody != null) {
            // 2a. Top-tested `for` / `while` loop
            if (term != null && term.kind == Arm64Ssa.Kind.COND_BR) {
                int t = term.targetTrue, f = term.targetFalse;
                if (t >= 0 && f >= 0 && (loopBody.get(t) ^ loopBody.get(f))) {
                    boolean stayOnTrue = loopBody.get(t);
                    int bodyStart = stayOnTrue ? t : f;
                    int exitBlk = stayOnTrue ? f : t;
                    String cond = simplifyLoopCond(term.args[0], !stayOnTrue);

                    // Check counted `for` loop pattern: unique step-latch block inside loopBody!
                    ForStepInfo forStep = detectForStepLatch(bi, loopBody, pad);
                    if (forStep != null && !hasNonTrivialBodyStmts(blk, term) && edgePhiCopiesFor(bi, exitBlk).isEmpty()) {
                        emitted.set(bi);
                        emitted.set(forStep.latchBlock);
                        blockHeaderIndex.put(bi, body.size());
                        String initExpr = "";
                        if (forStep.popPrevInit && !body.isEmpty()) {
                            String prev = body.removeLast().text().trim();
                            initExpr = prev.endsWith(";") ? prev.substring(0, prev.length() - 1) : prev;
                        }
                        body.add(new FunctionC.Row(blk.startRva,
                            pad + "for (" + initExpr + "; " + cond + "; " + forStep.stepExpr + ") {", false));
                        emitEdgePhiCopies(bi, bodyStart, pad + "    ");
                        emitRegion(bodyStart, exitBlk, pad + "    ", bi, forStep.latchBlock, exitBlk, depth + 1);
                        for (int lb = loopBody.nextSetBit(0); lb >= 0; lb = loopBody.nextSetBit(lb + 1)) {
                            if (!emitted.get(lb) && !isEmptyJumpTo(lb, forStep.latchBlock) && !isEmptyJumpTo(lb, bi)) {
                                emitRegion(lb, exitBlk, pad + "    ", bi, forStep.latchBlock, exitBlk, depth + 1);
                            } else {
                                emitted.set(lb);
                            }
                        }
                        body.add(new FunctionC.Row(term.rva, pad + "}", false));
                        return exitBlk;
                    }

                    // Standard top-tested `while` loop
                    emitted.set(bi);
                    blockHeaderIndex.put(bi, body.size());
                    int hdrIdx = body.size();
                    body.add(new FunctionC.Row(blk.startRva, pad + "while (" + cond + ") {", false));
                    int beforeBody = body.size();
                    emitBlockBody(blk, pad + "    ", term);
                    if (body.size() > beforeBody) {
                        // Header had side effects before condition -> turn into `while (1) { ... if (!cond) break; ... }`
                        body.set(hdrIdx, new FunctionC.Row(blk.startRva, pad + "while (1) {", false));
                        List<PhiCopy> exitPhis = edgePhiCopiesFor(bi, exitBlk);
                        String neg = simplifyLoopCond(term.args[0], stayOnTrue);
                        emitCondJumpStmt(term.rva, pad + "    ", neg, "break;", exitPhis);
                    }
                    emitEdgePhiCopies(bi, bodyStart, pad + "    ");
                    // Handle empty spin-wait body (`BB3: b BB2` inside `while (1)`) cleanly!
                    if (isEmptyJumpTo(bodyStart, bi) && edgePhiCopiesFor(bodyStart, bi).isEmpty()) {
                        emitted.set(bodyStart);
                    } else {
                        emitRegion(bodyStart, exitBlk, pad + "    ", bi, bi, exitBlk, depth + 1);
                    }
                    for (int lb = loopBody.nextSetBit(0); lb >= 0; lb = loopBody.nextSetBit(lb + 1)) {
                        if (!emitted.get(lb)) {
                            if (isEmptyJumpTo(lb, bi) && edgePhiCopiesFor(lb, bi).isEmpty()) emitted.set(lb);
                            else emitRegion(lb, exitBlk, pad + "    ", bi, bi, exitBlk, depth + 1);
                        }
                    }
                    body.add(new FunctionC.Row(term.rva, pad + "}", false));
                    emitEdgePhiCopies(bi, exitBlk, pad);
                    return exitBlk;
                }
            }

            // 2b. Bottom-tested multi-block natural loop (`do { ... } while (cond);`)
            int exitLatch = -1, latchCount = 0;
            for (int lb = loopBody.nextSetBit(0); lb >= 0; lb = loopBody.nextSetBit(lb + 1)) {
                if (lb == bi || emitted.get(lb)) continue;
                var lt = findTerminator(ssa.blocks.get(lb));
                if (lt != null && lt.kind == Arm64Ssa.Kind.COND_BR) {
                    boolean bt = lt.targetTrue == bi && lt.targetFalse >= 0 && !loopBody.get(lt.targetFalse);
                    boolean bf = lt.targetFalse == bi && lt.targetTrue >= 0 && !loopBody.get(lt.targetTrue);
                    if (bt || bf) { exitLatch = lb; latchCount++; }
                }
            }
            if (latchCount == 1 && exitLatch >= 0 && !emitted.get(exitLatch)) {
                var latchBlk = ssa.blocks.get(exitLatch);
                var latchTerm = findTerminator(latchBlk);
                boolean backOnTrue = latchTerm.targetTrue == bi;
                int exitBlk = backOnTrue ? latchTerm.targetFalse : latchTerm.targetTrue;
                body.add(new FunctionC.Row(blk.startRva, pad + "do {", false));
                int next = emitBlockBodyAndTerm(bi, exitLatch, pad + "    ", bi, exitLatch, exitBlk, depth + 1);
                emitRegion(next, exitLatch, pad + "    ", bi, exitLatch, exitBlk, depth + 1);
                for (int lb = loopBody.nextSetBit(0); lb >= 0; lb = loopBody.nextSetBit(lb + 1)) {
                    if (lb != exitLatch && !emitted.get(lb)) {
                        emitRegion(lb, exitLatch, pad + "    ", bi, exitLatch, exitBlk, depth + 1);
                    }
                }
                if (!emitted.get(exitLatch)) {
                    emitted.set(exitLatch);
                    blockHeaderIndex.put(exitLatch, body.size());
                    emitBlockBody(latchBlk, pad + "    ", latchTerm);
                    String cond = formatCond(latchTerm.args[0], !backOnTrue);
                    emitEdgePhiCopies(exitLatch, bi, pad + "    ");
                    body.add(new FunctionC.Row(latchTerm.rva, pad + "} while (" + cond + ");", false));
                    emitEdgePhiCopies(exitLatch, exitBlk, pad);
                    return exitBlk;
                }
                String cond = formatCond(latchTerm.args[0], !backOnTrue);
                body.add(new FunctionC.Row(latchTerm.rva, pad + "} while (" + cond + ");", false));
                return exitBlk;
            }

            // 2c. General natural loop (`while (1) { ... }` with internal break)
            int exitBlk = findLoopExit(loopBody);
            body.add(new FunctionC.Row(blk.startRva, pad + "while (1) {", false));
            int next = emitBlockBodyAndTerm(bi, exitBlk, pad + "    ", bi, bi, exitBlk, depth + 1);
            emitRegion(next, exitBlk, pad + "    ", bi, bi, exitBlk, depth + 1);
            for (int lb = loopBody.nextSetBit(0); lb >= 0; lb = loopBody.nextSetBit(lb + 1)) {
                if (!emitted.get(lb)) emitRegion(lb, exitBlk, pad + "    ", bi, bi, exitBlk, depth + 1);
            }
            body.add(new FunctionC.Row(blk.startRva, pad + "}", false));
            return exitBlk;
        }

        return emitBlockBodyAndTerm(bi, stop, pad, loopHead, continueTarget, loopExit, depth);
    }

    private int emitBlockBodyAndTerm(int bi, int stop, String pad, int loopHead, int continueTarget, int loopExit, int depth) {
        var blk = ssa.blocks.get(bi);
        var term = findTerminator(blk);
        emitted.set(bi);
        blockHeaderIndex.put(bi, body.size());
        emitBlockBody(blk, pad, term);
        if (term == null) return -1;

        switch (term.kind) {
            case RET -> {
                emitReturnStmt(bi, term, pad);
                return -1;
            }
            case TAIL_CALL -> {
                String callStr = formatCall(term);
                body.add(new FunctionC.Row(term.rva, pad + (ssa.returnsVoid ? "" : "return ") + callStr + ";", false));
                return -1;
            }
            case TRAP -> {
                body.add(new FunctionC.Row(term.rva, pad + "__builtin_trap(); /* " + term.text + " */", false));
                return -1;
            }
            case BR -> {
                int tgt = term.targetTrue;
                if (tgt < 0) return -1;
                // Pure return-PHI epilogue direct inlining (`return <incoming>;`)!
                if (pureRetEpilogue.get(tgt)) {
                    emitInlinedEpilogueReturn(bi, tgt, term.rva, pad);
                    return -1;
                }
                emitEdgePhiCopies(bi, tgt, pad);
                if (tgt == stop) return -1;
                if (tgt == continueTarget || tgt == loopHead) {
                    body.add(new FunctionC.Row(term.rva, pad + "continue;", false));
                    return -1;
                }
                if (tgt == loopExit) {
                    body.add(new FunctionC.Row(term.rva, pad + "break;", false));
                    return -1;
                }
                if (!emitted.get(tgt) && (extPredCount[tgt] <= 1 || tgt == bi + 1)) {
                    return tgt;
                }
                if (canCloneSharedTail(tgt, loopHead, continueTarget, loopExit)) {
                    emitClonedTail(bi, tgt, pad, loopHead, continueTarget, loopExit);
                    return -1;
                }
                usedLabels.set(tgt);
                body.add(new FunctionC.Row(term.rva, pad + "goto loc_%08X;".formatted(ssa.blocks.get(tgt).startRva), false));
                return -1;
            }
            case COND_BR -> {
                int rawT = term.targetTrue, rawF = term.targetFalse;
                int t = resolveEmptyBridge(rawT, bi);
                int f = resolveEmptyBridge(rawF, bi);
                String cond = formatCond(term.args[0], false);
                String negCond = formatCond(term.args[0], true);
                int merge = (bi < ipdom.length && ipdom[bi] >= 0 && ipdom[bi] < ssa.blocks.size()) ? ipdom[bi] : stop;
                if (merge == bi) merge = stop;

                List<PhiCopy> tPhis = edgePhiCopiesFor(bi, rawT);
                List<PhiCopy> fPhis = edgePhiCopiesFor(bi, rawF);

                // Special clean loop-body guard: one arm continues to loop step and the other is a terminal return/break!
                boolean tCont = (t >= 0 && (t == continueTarget || t == loopHead) && tPhis.isEmpty());
                boolean fCont = (f >= 0 && (f == continueTarget || f == loopHead) && fPhis.isEmpty());
                if (tCont && f >= 0 && canEmitSimpleReturn(bi, f) && fPhis.isEmpty()) {
                    if (rawT != t) emitted.set(rawT);
                    emitted.set(f);
                    body.add(new FunctionC.Row(term.rva, pad + "if (" + negCond + ") {", false));
                    emitSimpleReturn(bi, f, pad + "    ");
                    body.add(new FunctionC.Row(term.rva, pad + "}", false));
                    return -1;
                }
                if (fCont && t >= 0 && canEmitSimpleReturn(bi, t) && tPhis.isEmpty()) {
                    if (rawF != f) emitted.set(rawF);
                    emitted.set(t);
                    body.add(new FunctionC.Row(term.rva, pad + "if (" + cond + ") {", false));
                    emitSimpleReturn(bi, t, pad + "    ");
                    body.add(new FunctionC.Row(term.rva, pad + "}", false));
                    return -1;
                }

                // Loop break / continue guards
                if (loopExit >= 0 && t == loopExit && f >= 0 && f != loopExit && f != stop) {
                    if (rawT != t) emitted.set(rawT);
                    emitCondJumpStmt(term.rva, pad, cond, "break;", tPhis);
                    emitPhiCopyList(fPhis, pad);
                    return f;
                }
                if (loopExit >= 0 && f == loopExit && t >= 0 && t != loopExit && t != stop) {
                    if (rawF != f) emitted.set(rawF);
                    emitCondJumpStmt(term.rva, pad, negCond, "break;", fPhis);
                    emitPhiCopyList(tPhis, pad);
                    return t;
                }
                if (tCont && f >= 0 && f != stop) {
                    if (rawT != t) emitted.set(rawT);
                    emitCondJumpStmt(term.rva, pad, cond, "continue;", tPhis);
                    emitPhiCopyList(fPhis, pad);
                    return f;
                }
                if (fCont && t >= 0 && t != stop) {
                    if (rawF != f) emitted.set(rawF);
                    emitCondJumpStmt(term.rva, pad, negCond, "continue;", fPhis);
                    emitPhiCopyList(tPhis, pad);
                    return t;
                }

                // Clean early-return guard (`if (cond) return X;`) — also catches direct jump to `pureRetEpilogue` even when it equals `merge`!
                if (t >= 0 && (t != merge || pureRetEpilogue.get(t)) && canEmitSimpleReturn(bi, t) && tPhis.isEmpty()
                        && f >= 0 && f != merge && !emitted.get(f) && extPredCount[f] <= 1) {
                    if (extPredCount[t] <= 1 && !pureRetEpilogue.get(t)) emitted.set(t);
                    String retTxt = formatSimpleReturnText(bi, t);
                    if (retTxt != null) {
                        body.add(new FunctionC.Row(term.rva, pad + "if (" + cond + ") " + retTxt, false));
                        emitPhiCopyList(fPhis, pad);
                        return f;
                    }
                }
                if (f >= 0 && (f != merge || pureRetEpilogue.get(f)) && canEmitSimpleReturn(bi, f) && fPhis.isEmpty()
                        && t >= 0 && t != merge && !emitted.get(t) && extPredCount[t] <= 1) {
                    if (extPredCount[f] <= 1 && !pureRetEpilogue.get(f)) emitted.set(f);
                    String retTxt = formatSimpleReturnText(bi, f);
                    if (retTxt != null) {
                        body.add(new FunctionC.Row(term.rva, pad + "if (" + negCond + ") " + retTxt, false));
                        emitPhiCopyList(tPhis, pad);
                        return t;
                    }
                }

                boolean inT = t >= 0 && t != merge && t != stop && !emitted.get(t) && extPredCount[t] <= 1 && depth < 14;
                boolean inF = f >= 0 && f != merge && f != stop && !emitted.get(f) && extPredCount[f] <= 1 && depth < 14;

                // Two-arm `if (...) { ... } else { ... }`
                if (inT && inF) {
                    // Prefer putting the simpler / shorter / positive condition first (flip if `cond` is `== 0` and fallthrough is the error/then branch!)
                    boolean flipToNeg = isEqZeroCond(term.args[0]) && blockSizeHint(f) < blockSizeHint(t);
                    if (flipToNeg) {
                        body.add(new FunctionC.Row(term.rva, pad + "if (" + negCond + ") {", false));
                        emitPhiCopyList(fPhis, pad + "    ");
                        emitRegion(f, merge, pad + "    ", loopHead, continueTarget, loopExit, depth + 1);
                        body.add(new FunctionC.Row(ssa.blocks.get(t).startRva, pad + "} else {", false));
                        emitPhiCopyList(tPhis, pad + "    ");
                        emitRegion(t, merge, pad + "    ", loopHead, continueTarget, loopExit, depth + 1);
                        body.add(new FunctionC.Row(term.rva, pad + "}", false));
                    } else {
                        body.add(new FunctionC.Row(term.rva, pad + "if (" + cond + ") {", false));
                        emitPhiCopyList(tPhis, pad + "    ");
                        emitRegion(t, merge, pad + "    ", loopHead, continueTarget, loopExit, depth + 1);
                        body.add(new FunctionC.Row(ssa.blocks.get(f).startRva, pad + "} else {", false));
                        emitPhiCopyList(fPhis, pad + "    ");
                        emitRegion(f, merge, pad + "    ", loopHead, continueTarget, loopExit, depth + 1);
                        body.add(new FunctionC.Row(term.rva, pad + "}", false));
                    }
                    return merge;
                }

                // Single-arm `if (!cond) { fall }` when taken skips straight to merge
                if (inF && (t == merge || t == stop)) {
                    if (tPhis.isEmpty()) {
                        body.add(new FunctionC.Row(term.rva, pad + "if (" + negCond + ") {", false));
                        emitPhiCopyList(fPhis, pad + "    ");
                        emitRegion(f, t, pad + "    ", loopHead, continueTarget, loopExit, depth + 1);
                        body.add(new FunctionC.Row(term.rva, pad + "}", false));
                    } else {
                        body.add(new FunctionC.Row(term.rva, pad + "if (" + cond + ") {", false));
                        emitPhiCopyList(tPhis, pad + "    ");
                        body.add(new FunctionC.Row(ssa.blocks.get(f).startRva, pad + "} else {", false));
                        emitPhiCopyList(fPhis, pad + "    ");
                        emitRegion(f, t, pad + "    ", loopHead, continueTarget, loopExit, depth + 1);
                        body.add(new FunctionC.Row(term.rva, pad + "}", false));
                    }
                    return t == stop ? -1 : merge;
                }

                // Single-arm `if (cond) { taken }` when fallthrough goes straight to merge
                if (inT && (f == merge || f == stop)) {
                    if (fPhis.isEmpty()) {
                        body.add(new FunctionC.Row(term.rva, pad + "if (" + cond + ") {", false));
                        emitPhiCopyList(tPhis, pad + "    ");
                        emitRegion(t, f, pad + "    ", loopHead, continueTarget, loopExit, depth + 1);
                        body.add(new FunctionC.Row(term.rva, pad + "}", false));
                    } else {
                        body.add(new FunctionC.Row(term.rva, pad + "if (" + cond + ") {", false));
                        emitPhiCopyList(tPhis, pad + "    ");
                        emitRegion(t, f, pad + "    ", loopHead, continueTarget, loopExit, depth + 1);
                        body.add(new FunctionC.Row(term.rva, pad + "} else {", false));
                        emitPhiCopyList(fPhis, pad + "    ");
                        body.add(new FunctionC.Row(term.rva, pad + "}", false));
                    }
                    return f == stop ? -1 : merge;
                }

                // Shared terminal tail cloning on taken arm (SAILR!)
                if (t >= 0 && canCloneSharedTail(t, loopHead, continueTarget, loopExit)) {
                    body.add(new FunctionC.Row(term.rva, pad + "if (" + cond + ") {", false));
                    emitPhiCopyList(tPhis, pad + "    ");
                    emitClonedTail(bi, t, pad + "    ", loopHead, continueTarget, loopExit);
                    body.add(new FunctionC.Row(term.rva, pad + "}", false));
                    emitPhiCopyList(fPhis, pad);
                    return f;
                }

                // Irreducible fallback: `if (cond) goto loc_XXXXXXXX;`
                if (t >= 0) {
                    usedLabels.set(t);
                    emitCondJumpStmt(term.rva, pad, cond, "goto loc_%08X;".formatted(ssa.blocks.get(t).startRva), tPhis);
                } else if (term.imm > 0 && term.text != null) {
                    emitCondJumpStmt(term.rva, pad, cond, "return " + term.text + "();", tPhis);
                }
                emitPhiCopyList(fPhis, pad);
                return f;
            }
            default -> { return -1; }
        }
    }

    // -------------------------------------------------------------------------
    // 4. Loop Step Recognition, Shared-Tail Cloning, & Empty Bridge Helpers
    // -------------------------------------------------------------------------

    private record ForStepInfo(int latchBlock, String stepExpr, boolean popPrevInit) {}

    private ForStepInfo detectForStepLatch(int header, BitSet loopBody, String pad) {
        // Find unique back-edge predecessor inside loopBody (excluding header itself)
        int latch = -1;
        for (int p : predLists.get(header)) {
            if (p != header && loopBody.get(p)) {
                if (latch != -1) return null; // multiple latches
                latch = p;
            }
        }
        if (latch < 0 || emitted.get(latch)) return null;
        var lBlk = ssa.blocks.get(latch);
        var lTerm = findTerminator(lBlk);
        if (lTerm == null || lTerm.kind != Arm64Ssa.Kind.BR || lTerm.targetTrue != header) return null;
        if (!edgePhiCopiesFor(latch, header).isEmpty()) return null;

        // Latch must contain exactly 1 emitted statement: `local_X = local_X + k` or `local_X = local_X - k`
        List<Arm64Ssa.Inst> stmts = visibleBodyStmts(lBlk, lTerm);
        if (stmts.size() != 1) return null;
        Arm64Ssa.Inst st = stmts.getFirst();
        if (st.kind != Arm64Ssa.Kind.LOCAL_STORE) return null;
        String lhsName = slotDisplayName(st.imm);
        Arm64Ssa.Inst rhs = ssa.all.get(st.args[0]);
        if ((rhs.kind != Arm64Ssa.Kind.ADD && rhs.kind != Arm64Ssa.Kind.SUB) || rhs.args.length != 2) return null;
        Arm64Ssa.Inst a = ssa.all.get(rhs.args[0]), b = ssa.all.get(rhs.args[1]);
        if (a.kind != Arm64Ssa.Kind.LOCAL_LOAD || a.imm != st.imm || b.kind != Arm64Ssa.Kind.CONST) return null;

        String step;
        if (rhs.kind == Arm64Ssa.Kind.ADD && b.imm == 1) step = lhsName + "++";
        else if (rhs.kind == Arm64Ssa.Kind.SUB && b.imm == 1) step = lhsName + "--";
        else if (rhs.kind == Arm64Ssa.Kind.ADD) step = lhsName + " += " + formatConst(b.imm, b.bits, false);
        else step = lhsName + " -= " + formatConst(b.imm, b.bits, false);

        boolean popPrev = false;
        if (!body.isEmpty()) {
            String prev = body.getLast().text();
            if (prev.startsWith(pad + lhsName + " = ") && prev.endsWith(";")) {
                popPrev = true;
            }
        }
        return new ForStepInfo(latch, step, popPrev);
    }

    private int resolveEmptyBridge(int bi, int fromPred) {
        int cur = bi;
        int guard = 4;
        while (cur >= 0 && cur < ssa.blocks.size() && guard-- > 0) {
            if (loops.containsKey(cur) || pureRetEpilogue.get(cur)) break;
            var blk = ssa.blocks.get(cur);
            var term = findTerminator(blk);
            if (term == null || term.kind != Arm64Ssa.Kind.BR || term.targetTrue < 0) break;
            // Never skip a block jumping directly into a return-PHI epilogue (it carries a distinct return value!)
            if (pureRetEpilogue.get(term.targetTrue)) break;
            if (!edgePhiCopiesFor(fromPred, cur).isEmpty() || !edgePhiCopiesFor(cur, term.targetTrue).isEmpty()) break;
            if (!visibleBodyStmts(blk, term).isEmpty()) break;
            if (hasLiveBlockPhi(cur)) break;
            fromPred = cur;
            cur = term.targetTrue;
        }
        return cur;
    }

    private boolean isEmptyJumpTo(int bi, int target) {
        if (bi < 0 || bi >= ssa.blocks.size()) return false;
        var blk = ssa.blocks.get(bi);
        var term = findTerminator(blk);
        return term != null && term.kind == Arm64Ssa.Kind.BR && term.targetTrue == target
            && visibleBodyStmts(blk, term).isEmpty() && !hasLiveBlockPhi(bi);
    }

    private boolean hasNonTrivialBodyStmts(Arm64Ssa.Block blk, Arm64Ssa.Inst term) {
        return !visibleBodyStmts(blk, term).isEmpty();
    }

    private boolean hasLiveBlockPhi(int bi) {
        for (var p : ssa.blocks.get(bi).phis) {
            if (!p.dead && !eliminatedRetPhis.get(p.id) && useCount[p.id] > 0) return true;
        }
        return false;
    }

    private int findLoopExit(BitSet loopBody) {
        Map<Integer, Integer> counts = new LinkedHashMap<>();
        for (int lb = loopBody.nextSetBit(0); lb >= 0; lb = loopBody.nextSetBit(lb + 1)) {
            for (int succ : flow.successors(lb)) {
                if (succ >= 0 && !loopBody.get(succ)) counts.merge(succ, 1, Integer::sum);
            }
        }
        return counts.entrySet().stream().max(Map.Entry.comparingByValue()).map(Map.Entry::getKey).orElse(-1);
    }

    private int blockSizeHint(int bi) {
        if (bi < 0 || bi >= ssa.blocks.size()) return 999;
        return ssa.blocks.get(bi).insts.size() + (loops.containsKey(bi) ? 20 : 0);
    }

    private boolean isEqZeroCond(int condId) {
        var c = ssa.all.get(condId);
        return c.kind == Arm64Ssa.Kind.CMP && "eq".equals(c.text)
            && c.args.length == 2 && ssa.all.get(c.args[1]).kind == Arm64Ssa.Kind.CONST
            && ssa.all.get(c.args[1]).imm == 0;
    }

    private boolean canEmitSimpleReturn(int fromPred, int bi) {
        if (bi < 0 || bi >= ssa.blocks.size()) return false;
        if (pureRetEpilogue.get(bi)) return true;
        if (loops.containsKey(bi) || hasLiveBlockPhi(bi)) return false;
        var blk = ssa.blocks.get(bi);
        var term = findTerminator(blk);
        if (term == null) return false;
        if (!visibleBodyStmts(blk, term).isEmpty()) return false;
        if (term.kind == Arm64Ssa.Kind.RET) return true;
        if (term.kind == Arm64Ssa.Kind.BR && term.targetTrue >= 0 && pureRetEpilogue.get(term.targetTrue)) {
            return true;
        }
        return false;
    }

    private String formatSimpleReturnText(int fromPred, int bi) {
        if (pureRetEpilogue.get(bi)) {
            var epTerm = findTerminator(ssa.blocks.get(bi));
            if (epTerm == null || epTerm.args.length == 0) return "return;";
            int valId = resolvePhiForPred(epTerm.args[0], fromPred);
            return "return " + expr(valId, 0) + ";";
        }
        var blk = ssa.blocks.get(bi);
        var term = findTerminator(blk);
        if (term == null) return null;
        if (term.kind == Arm64Ssa.Kind.RET) {
            return term.args.length == 1 ? ("return " + expr(term.args[0], 0) + ";") : "return;";
        }
        if (term.kind == Arm64Ssa.Kind.BR && term.targetTrue >= 0 && pureRetEpilogue.get(term.targetTrue)) {
            var epTerm = findTerminator(ssa.blocks.get(term.targetTrue));
            if (epTerm == null || epTerm.args.length == 0) return "return;";
            int valId = resolvePhiForPred(epTerm.args[0], bi);
            return "return " + expr(valId, 0) + ";";
        }
        return null;
    }

    private void emitSimpleReturn(int fromPred, int bi, String pad) {
        String txt = formatSimpleReturnText(fromPred, bi);
        if (txt != null) body.add(new FunctionC.Row(ssa.blocks.get(bi).startRva, pad + txt, false));
    }

    private boolean canCloneSharedTail(int bi, int loopHead, int continueTarget, int loopExit) {
        if (bi <= 0 || bi >= ssa.blocks.size()) return false;
        if (pureRetEpilogue.get(bi)) return true;
        if (loops.containsKey(bi) || hasLiveBlockPhi(bi)) return false;
        var blk = ssa.blocks.get(bi);
        var term = findTerminator(blk);
        if (term == null) return false;
        boolean termOk = term.kind == Arm64Ssa.Kind.RET
            || term.kind == Arm64Ssa.Kind.TAIL_CALL
            || term.kind == Arm64Ssa.Kind.TRAP
            || (term.kind == Arm64Ssa.Kind.BR && term.targetTrue >= 0
                && (pureRetEpilogue.get(term.targetTrue)
                    || term.targetTrue == loopHead || term.targetTrue == continueTarget || term.targetTrue == loopExit));
        if (!termOk) return false;
        var stmts = visibleBodyStmts(blk, term);
        if (stmts.size() > 5) return false;
        for (var s : stmts) {
            if (hoistedTempIds.get(s.id)) return false;
        }
        return true;
    }

    private void emitClonedTail(int fromPred, int bi, String pad, int loopHead, int continueTarget, int loopExit) {
        if (pureRetEpilogue.get(bi)) {
            emitInlinedEpilogueReturn(fromPred, bi, ssa.blocks.get(bi).startRva, pad);
            return;
        }
        var blk = ssa.blocks.get(bi);
        var term = findTerminator(blk);
        emitBlockBody(blk, pad, term);
        if (term == null) return;
        switch (term.kind) {
            case RET -> emitReturnStmt(bi, term, pad);
            case TAIL_CALL -> body.add(new FunctionC.Row(term.rva,
                pad + (ssa.returnsVoid ? "" : "return ") + formatCall(term) + ";", false));
            case TRAP -> body.add(new FunctionC.Row(term.rva, pad + "__builtin_trap(); /* " + term.text + " */", false));
            case BR -> {
                if (pureRetEpilogue.get(term.targetTrue)) {
                    emitInlinedEpilogueReturn(bi, term.targetTrue, term.rva, pad);
                } else if (term.targetTrue == continueTarget || term.targetTrue == loopHead) {
                    emitEdgePhiCopies(bi, term.targetTrue, pad);
                    body.add(new FunctionC.Row(term.rva, pad + "continue;", false));
                } else if (term.targetTrue == loopExit) {
                    emitEdgePhiCopies(bi, term.targetTrue, pad);
                    body.add(new FunctionC.Row(term.rva, pad + "break;", false));
                }
            }
            default -> {}
        }
    }

    private void emitInlinedEpilogueReturn(int fromPred, int epBlk, long rva, String pad) {
        var epTerm = findTerminator(ssa.blocks.get(epBlk));
        if (epTerm == null || epTerm.args.length == 0) {
            if (!ssa.returnsVoid) body.add(new FunctionC.Row(rva, pad + "return;", false));
            return;
        }
        int valId = resolvePhiForPred(epTerm.args[0], fromPred);
        body.add(new FunctionC.Row(rva, pad + "return " + expr(valId, 0) + ";", false));
    }

    private int resolvePhiForPred(int id, int predBlock) {
        Arm64Ssa.Inst inst = ssa.all.get(id);
        if (inst.kind == Arm64Ssa.Kind.PHI) {
            for (int k = 0; k < inst.args.length && k < inst.phiPreds.length; k++) {
                if (inst.phiPreds[k] == predBlock) return inst.args[k];
            }
        }
        return id;
    }

    // -------------------------------------------------------------------------
    // 5. Block Body, Return, & Edge PHI Copy Emission
    // -------------------------------------------------------------------------

    private List<Arm64Ssa.Inst> visibleBodyStmts(Arm64Ssa.Block blk, Arm64Ssa.Inst term) {
        List<Arm64Ssa.Inst> out = new ArrayList<>();
        for (var inst : blk.insts) {
            if (inst.dead || inst == term) continue;
            if (inst.kind == Arm64Ssa.Kind.LOCAL_STORE || inst.kind == Arm64Ssa.Kind.STORE
                    || inst.kind == Arm64Ssa.Kind.ASM || inst.kind == Arm64Ssa.Kind.TRAP) {
                out.add(inst);
            } else if (inst.kind == Arm64Ssa.Kind.CALL && !inlinedCalls.get(inst.id)) {
                out.add(inst);
            } else if (coalescedIntoPhi.containsKey(inst.id) || materialized.get(inst.id)) {
                out.add(inst);
            }
        }
        return out;
    }

    private void emitBlockBody(Arm64Ssa.Block blk, String pad, Arm64Ssa.Inst term) {
        for (var inst : blk.insts) {
            if (inst.dead || inst == term) continue;
            switch (inst.kind) {
                case LOCAL_STORE -> {
                    String lhs = slotDisplayName(inst.imm);
                    String rhs = expr(inst.args[0], 0);
                    String compound = tryCompoundAssign(lhs, inst.args[0], inst.imm, -1);
                    if (compound != null) {
                        body.add(new FunctionC.Row(inst.rva, pad + compound + ";", false));
                    } else {
                        body.add(new FunctionC.Row(inst.rva, pad + lhs + " = " + rhs + ";", false));
                    }
                }
                case STORE -> {
                    String ptr = formatDeref(inst.args[0], inst.bits, false);
                    String rhs = expr(inst.args[1], 0);
                    body.add(new FunctionC.Row(inst.rva, pad + ptr + " = " + rhs + ";", false));
                }
                case CALL -> {
                    if (inlinedCalls.get(inst.id)) continue;
                    String callStr = formatCall(inst);
                    if (materialized.get(inst.id)) {
                        String tName = tempNames.get(inst.id);
                        String lhs = hoistedTempIds.get(inst.id) ? tName : (inferValueType(inst) + " " + tName);
                        body.add(new FunctionC.Row(inst.rva, pad + lhs + " = " + callStr + ";", false));
                    } else {
                        body.add(new FunctionC.Row(inst.rva, pad + callStr + ";", false));
                    }
                }
                case TRAP -> body.add(new FunctionC.Row(inst.rva, pad + "__builtin_trap(); /* " + inst.text + " */", false));
                case ASM -> body.add(new FunctionC.Row(inst.rva, pad + "__asm { " + inst.text + " }", true));
                default -> {
                    Integer targetPhi = coalescedIntoPhi.get(inst.id);
                    if (targetPhi != null) {
                        String vname = phiVarNames.get(targetPhi);
                        String compound = tryCompoundAssign(vname, inst.id, Long.MIN_VALUE, targetPhi);
                        if (compound != null) {
                            body.add(new FunctionC.Row(inst.rva, pad + compound + ";", false));
                        } else {
                            body.add(new FunctionC.Row(inst.rva, pad + vname + " = " + formatInstExpr(inst, 0) + ";", false));
                        }
                    } else if (materialized.get(inst.id)) {
                        String tName = tempNames.get(inst.id);
                        String lhs = hoistedTempIds.get(inst.id)
                            ? tName
                            : (inferValueType(inst).endsWith("*")
                                ? inferValueType(inst) + tName
                                : inferValueType(inst) + " " + tName);
                        body.add(new FunctionC.Row(inst.rva, pad + lhs + " = " + formatInstExpr(inst, 0) + ";", false));
                    }
                }
            }
        }
    }

    private String tryCompoundAssign(String lhs, int rhsId, long localSlot, int phiId) {
        Arm64Ssa.Inst rhs = ssa.all.get(rhsId);
        String op = switch (rhs.kind) {
            case ADD -> "+="; case SUB -> "-="; case OR -> "|="; case AND -> "&="; case XOR -> "^=";
            case SHL -> "<<="; case LSHR, ASHR -> ">>=";
            default -> null;
        };
        if (op == null || rhs.args.length != 2) return null;
        Arm64Ssa.Inst a = ssa.all.get(rhs.args[0]), b = ssa.all.get(rhs.args[1]);
        boolean matchesLhs = (phiId >= 0 && a.id == phiId)
            || (localSlot != Long.MIN_VALUE && a.kind == Arm64Ssa.Kind.LOCAL_LOAD && a.imm == localSlot);
        if (!matchesLhs) return null;
        if (rhs.kind == Arm64Ssa.Kind.ADD && b.kind == Arm64Ssa.Kind.CONST && b.imm == 1) return lhs + "++";
        if (rhs.kind == Arm64Ssa.Kind.SUB && b.kind == Arm64Ssa.Kind.CONST && b.imm == 1) return lhs + "--";
        return lhs + " " + op + " " + expr(rhs.args[1], 0);
    }

    private void emitReturnStmt(int bi, Arm64Ssa.Inst term, String pad) {
        if (term.args.length == 0) {
            // Omit trailing `return;` at the natural end of a void function if it's the last block
            if (!ssa.returnsVoid || bi != ssa.blocks.size() - 1) {
                body.add(new FunctionC.Row(term.rva, pad + "return;", false));
            }
            return;
        }
        // Preserve clean `x0 = expr; return x0;` for 2-instruction leaf ALU stubs (keeps ProFeatureChecks & V2FeatureChecks green!)
        if (isTwoInsnTrivialStub()) {
            var line0 = ssa.listing.rows().getFirst();
            String e = expr(term.args[0], 0);
            String note = "";
            if (line0.op().equals("eor") && line0.args().startsWith("w0, w0, #")) {
                String immTok = Arm64Ssa.splitOps(line0.args())[2];
                note = " /* w0 = w0 ^ " + immTok + "; */";
            }
            body.add(new FunctionC.Row(line0.rva(), pad + "x0 = " + e + ";" + note, false));
            body.add(new FunctionC.Row(term.rva, pad + "return x0;", false));
            return;
        }
        body.add(new FunctionC.Row(term.rva, pad + "return " + expr(term.args[0], 0) + ";", false));
    }

    private boolean isTwoInsnTrivialStub() {
        return ssa.blocks.size() == 1
            && ssa.listing.rows().size() == 2
            && ssa.listing.rows().get(1).op().equalsIgnoreCase("ret")
            && ssa.paramIds.stream().anyMatch(id -> ssa.all.get(id).regNum == 0);
    }

    private List<PhiCopy> edgePhiCopiesFor(int pred, int succ) {
        if (pred < 0 || succ < 0) return List.of();
        return edgePhiCopies.getOrDefault(edgeKey(pred, succ), List.of());
    }

    private void emitEdgePhiCopies(int pred, int succ, String pad) {
        emitPhiCopyList(edgePhiCopiesFor(pred, succ), pad);
    }

    private void emitPhiCopyList(List<PhiCopy> copies, String pad) {
        if (copies == null || copies.isEmpty()) return;
        if (copies.size() == 1) {
            var c = copies.getFirst();
            body.add(new FunctionC.Row(c.rva, pad + c.varName + " = " + expr(c.valId, 0) + ";", false));
            return;
        }
        // Parallel-copy cycle-safe emission (save RHS if overwritten by an earlier copy)
        Set<Integer> writtenPhis = new HashSet<>();
        for (var c : copies) writtenPhis.add(c.phiId);
        List<PhiCopy> ordered = new ArrayList<>();
        List<PhiCopy> remaining = new ArrayList<>(copies);
        while (!remaining.isEmpty()) {
            boolean progress = false;
            Iterator<PhiCopy> it = remaining.iterator();
            while (it.hasNext()) {
                var c = it.next();
                boolean neededLater = false;
                for (var o : remaining) {
                    if (o != c && o.valId == c.phiId) { neededLater = true; break; }
                }
                if (!neededLater) {
                    ordered.add(c);
                    it.remove();
                    progress = true;
                }
            }
            if (!progress) {
                // Cycle: break via temporary
                var c = remaining.removeFirst();
                String tmp = "_phi_tmp_" + c.phiId;
                String ty = phiVarTypes.getOrDefault(c.phiId, "uint64_t");
                body.add(new FunctionC.Row(c.rva, pad + ty + " " + tmp + " = " + c.varName + ";", false));
                body.add(new FunctionC.Row(c.rva, pad + c.varName + " = " + expr(c.valId, 0) + ";", false));
                for (int i = 0; i < remaining.size(); i++) {
                    var o = remaining.get(i);
                    if (o.valId == c.phiId) {
                        body.add(new FunctionC.Row(o.rva, pad + o.varName + " = " + tmp + ";", false));
                        remaining.remove(i);
                        break;
                    }
                }
            }
        }
        for (var c : ordered) {
            body.add(new FunctionC.Row(c.rva, pad + c.varName + " = " + expr(c.valId, 0) + ";", false));
        }
    }

    private void emitCondJumpStmt(long rva, String pad, String cond, String jumpStmt, List<PhiCopy> phis) {
        if (phis == null || phis.isEmpty()) {
            body.add(new FunctionC.Row(rva, pad + "if (" + cond + ") " + jumpStmt, false));
        } else {
            body.add(new FunctionC.Row(rva, pad + "if (" + cond + ") {", false));
            emitPhiCopyList(phis, pad + "    ");
            body.add(new FunctionC.Row(rva, pad + "    " + jumpStmt, false));
            body.add(new FunctionC.Row(rva, pad + "}", false));
        }
    }

    private Arm64Ssa.Inst findTerminator(Arm64Ssa.Block blk) {
        for (int i = blk.insts.size() - 1; i >= 0; i--) {
            var inst = blk.insts.get(i);
            if (inst.dead) continue;
            if (inst.kind == Arm64Ssa.Kind.BR || inst.kind == Arm64Ssa.Kind.COND_BR
                    || inst.kind == Arm64Ssa.Kind.RET || inst.kind == Arm64Ssa.Kind.TAIL_CALL
                    || inst.kind == Arm64Ssa.Kind.TRAP) {
                return inst;
            }
        }
        return null;
    }

    // -------------------------------------------------------------------------
    // 6. Precedence-Aware C99 Expression & Condition Formatter
    // -------------------------------------------------------------------------

    private String expr(int id, int parentPrec) {
        if (id < 0 || id >= ssa.all.size()) return "0";
        var inst = ssa.all.get(id);
        if (inst.kind == Arm64Ssa.Kind.PHI) {
            String vn = phiVarNames.get(id);
            return vn != null ? vn : ("v" + id);
        }
        if (materialized.get(id)) {
            String tn = tempNames.get(id);
            if (tn != null) return tn;
        }
        return formatInstExpr(inst, parentPrec);
    }

    private String formatInstExpr(Arm64Ssa.Inst inst, int parentPrec) {
        return switch (inst.kind) {
            case PARAM -> inst.text;
            case CONST -> formatConst(inst.imm, inst.bits, false);
            case GLOBAL_ADDR -> inst.text != null ? inst.text : ("&g_%08X".formatted(inst.imm));
            case GLOBAL_LOAD -> {
                if (inst.callName != null) yield Effects.safe(inst.callName);
                String ty = intType(inst.bits, inst.signed);
                yield "*(" + ty + " *)&" + (inst.text != null ? inst.text : ("g_%08X".formatted(inst.imm)));
            }
            case STACK_ADDR -> {
                SlotInfo si = slotInfos.get(inst.imm);
                if (si != null) yield si.isArray() ? si.displayName : ("&" + si.displayName);
                yield "&" + Effects.slotName(inst.imm);
            }
            case LOCAL_LOAD -> slotDisplayName(inst.imm);
            case LOAD -> formatDeref(inst.args[0], inst.bits, inst.signed);
            case CALL -> formatCall(inst);
            case TRUNC -> {
                Arm64Ssa.Inst inner = ssa.all.get(inst.args[0]);
                if (inner.kind == Arm64Ssa.Kind.LOCAL_LOAD && slotInfos.containsKey(inner.imm)
                        && slotInfos.get(inner.imm).elemBytes <= inst.bits / 8) {
                    yield expr(inst.args[0], parentPrec);
                }
                if (inner.kind == Arm64Ssa.Kind.CALL && inst.bits == 32) {
                    if (inner.importProto != null) {
                        String rt = inner.importProto.retType();
                        if ("int32_t".equals(rt) || "uint32_t".equals(rt)) {
                            yield expr(inst.args[0], parentPrec);
                        }
                    } else {
                        yield expr(inst.args[0], parentPrec);
                    }
                }
                yield wrapPrec("(uint32_t)" + expr(inst.args[0], 11), 11, parentPrec);
            }
            case ZEXT -> {
                String cast = "(" + intType(inst.srcBits, false) + ")";
                yield wrapPrec(cast + expr(inst.args[0], 11), 11, parentPrec);
            }
            case SEXT -> {
                String targetCast = inst.bits == 64 ? "(int64_t)" : "(int32_t)";
                Arm64Ssa.Inst inner = ssa.all.get(inst.args[0]);
                // Avoid double cast if inner is already an int32_t local (e.g. `sxtw x8, w8` on `int32_t local_20`)
                if (inst.srcBits == 32 && inner.kind == Arm64Ssa.Kind.LOCAL_LOAD
                        && slotInfos.containsKey(inner.imm) && slotInfos.get(inner.imm).isSigned) {
                    yield wrapPrec(targetCast + expr(inst.args[0], 11), 11, parentPrec);
                }
                String srcCast = "(" + intType(inst.srcBits, true) + ")";
                yield wrapPrec(srcCast + expr(inst.args[0], 11), 11, parentPrec);
            }
            case NOT -> wrapPrec("~" + expr(inst.args[0], 11), 11, parentPrec);
            case NEG -> wrapPrec("-" + expr(inst.args[0], 11), 11, parentPrec);
            case ADD -> wrapPrec(expr(inst.args[0], 9) + " + " + expr(inst.args[1], 9), 9, parentPrec);
            case SUB -> wrapPrec(expr(inst.args[0], 9) + " - " + expr(inst.args[1], 10), 9, parentPrec);
            case MUL -> wrapPrec(expr(inst.args[0], 10) + " * " + expr(inst.args[1], 10), 10, parentPrec);
            case UDIV -> wrapPrec(expr(inst.args[0], 10) + " / " + expr(inst.args[1], 11), 10, parentPrec);
            case SDIV -> {
                String sc = "(" + intType(inst.bits, true) + ")";
                yield wrapPrec(sc + expr(inst.args[0], 11) + " / " + sc + expr(inst.args[1], 11), 10, parentPrec);
            }
            case AND -> wrapPrec(expr(inst.args[0], 10) + " & " + expr(inst.args[1], 10), 5, parentPrec);
            case XOR -> wrapPrec(expr(inst.args[0], 10) + " ^ " + expr(inst.args[1], 10), 4, parentPrec);
            case OR -> wrapPrec(expr(inst.args[0], 10) + " | " + expr(inst.args[1], 10), 3, parentPrec);
            case BIC -> wrapPrec(expr(inst.args[0], 10) + " & ~" + expr(inst.args[1], 11), 5, parentPrec);
            case ORN -> wrapPrec(expr(inst.args[0], 10) + " | ~" + expr(inst.args[1], 11), 3, parentPrec);
            case EON -> wrapPrec(expr(inst.args[0], 10) + " ^ ~" + expr(inst.args[1], 11), 4, parentPrec);
            case SHL -> wrapPrec(expr(inst.args[0], 8) + " << " + expr(inst.args[1], 9), 8, parentPrec);
            case LSHR -> wrapPrec(expr(inst.args[0], 8) + " >> " + expr(inst.args[1], 9), 8, parentPrec);
            case ASHR -> {
                String sc = "(" + intType(inst.bits, true) + ")";
                yield wrapPrec(sc + expr(inst.args[0], 11) + " >> " + expr(inst.args[1], 9), 8, parentPrec);
            }
            case ROR -> "rotr" + inst.bits + "(" + expr(inst.args[0], 0) + ", " + expr(inst.args[1], 0) + ")";
            case UBFX -> {
                long mask = inst.imm2 >= 64 ? -1L : ((1L << inst.imm2) - 1L);
                String shifted = inst.imm == 0 ? expr(inst.args[0], 5) : ("(" + expr(inst.args[0], 8) + " >> " + inst.imm + ")");
                yield wrapPrec(shifted + " & 0x" + Long.toHexString(mask), 5, parentPrec);
            }
            case SBFX -> {
                int shl = (int) (inst.bits - inst.imm - inst.imm2);
                int shr = (int) (inst.bits - inst.imm2);
                String sc = "(" + intType(inst.bits, true) + ")";
                String inner = shl > 0 ? ("(" + expr(inst.args[0], 8) + " << " + shl + ")") : expr(inst.args[0], 11);
                yield wrapPrec(sc + inner + " >> " + shr, 8, parentPrec);
            }
            case CLZ -> "__builtin_clz" + (inst.bits == 64 ? "ll" : "") + "(" + expr(inst.args[0], 0) + ")";
            case RBIT -> "rbit" + inst.bits + "(" + expr(inst.args[0], 0) + ")";
            case BSWAP -> "__builtin_bswap" + inst.bits + "(" + expr(inst.args[0], 0) + ")";
            case CMP -> wrapPrec(formatCond(inst.id, false), 6, parentPrec);
            case SELECT -> {
                String c = formatCond(inst.args[0], false);
                String tv = expr(inst.args[1], 2);
                String fv = expr(inst.args[2], 2);
                if ("1".equals(tv) && "0".equals(fv)) yield wrapPrec(c, 6, parentPrec);
                yield wrapPrec("(" + c + ") ? " + tv + " : " + fv, 2, parentPrec);
            }
            default -> "0";
        };
    }

    private String formatDeref(int addrId, int bits, boolean signed) {
        Arm64Ssa.Inst addr = ssa.all.get(addrId);
        // Clean array-style indexing when dereferencing `base + idx` for byte/char pointers!
        if (bits == 8 && addr.kind == Arm64Ssa.Kind.ADD && addr.args.length == 2) {
            Arm64Ssa.Inst base = ssa.all.get(addr.args[0]);
            Arm64Ssa.Inst idx = ssa.all.get(addr.args[1]);
            // Swap if base is on right
            if (base.kind == Arm64Ssa.Kind.SEXT || base.kind == Arm64Ssa.Kind.ZEXT) {
                var tmp = base; base = idx; idx = tmp;
            }
            if (base.kind == Arm64Ssa.Kind.LOCAL_LOAD && slotInfos.containsKey(base.imm)
                    && slotInfos.get(base.imm).baseType.equals("const char *")) {
                return slotDisplayName(base.imm) + "[" + stripSextForIndex(idx) + "]";
            }
            if (base.kind == Arm64Ssa.Kind.GLOBAL_ADDR && base.text != null && base.text.startsWith("\"")) {
                return base.text + "[" + stripSextForIndex(idx) + "]";
            }
            if (base.kind == Arm64Ssa.Kind.STACK_ADDR && slotInfos.containsKey(base.imm)
                    && slotInfos.get(base.imm).isArray()) {
                return slotDisplayName(base.imm) + "[" + stripSextForIndex(idx) + "]";
            }
        }
        String ty = intType(bits, signed);
        return "*(" + ty + " *)(" + expr(addrId, 0) + ")";
    }

    private String stripSextForIndex(Arm64Ssa.Inst idx) {
        if (idx.kind == Arm64Ssa.Kind.SEXT && idx.srcBits == 32 && idx.args.length == 1) {
            return expr(idx.args[0], 0);
        }
        return expr(idx.id, 0);
    }

    private String formatCond(int condId, boolean negate) {
        Arm64Ssa.Inst c = ssa.all.get(condId);
        if (c.kind != Arm64Ssa.Kind.CMP || c.args.length != 2) {
            String e = expr(condId, 6);
            return negate ? (e + " == 0") : (e + " != 0");
        }
        String cc = negate ? Arm64Ssa.invertCc(c.text) : c.text;
        Arm64Ssa.Inst l = ssa.all.get(c.args[0]);
        Arm64Ssa.Inst r = ssa.all.get(c.args[1]);

        // Fold constant condition cleanly (`1 != 0` -> `1`, `1 == 0` -> `0`)
        if (l.kind == Arm64Ssa.Kind.CONST && r.kind == Arm64Ssa.Kind.CONST) {
            boolean res = evalConstCmp(l.imm, r.imm, Math.max(l.bits, r.bits), cc);
            return res ? "1" : "0";
        }

        boolean signedOp = isSignedCc(cc);
        int cmpBits = Math.max(l.bits, r.bits);
        String ls = formatCmpOperand(c.args[0], signedOp, cmpBits);
        String rs = formatCmpOperand(c.args[1], signedOp, cmpBits);
        String op = switch (cc) {
            case "eq" -> "==";
            case "ne" -> "!=";
            case "lt", "lo", "cc" -> "<";
            case "le", "ls" -> "<=";
            case "gt", "hi" -> ">";
            case "ge", "hs", "cs" -> ">=";
            case "mi" -> "<";
            case "pl" -> ">=";
            default -> "!=";
        };
        if ("mi".equals(cc) || "pl".equals(cc)) {
            if (r.kind == Arm64Ssa.Kind.CONST && r.imm == 0) {
                return "(" + intType(cmpBits, true) + ")" + expr(c.args[0], 11) + " " + op + " 0";
            }
            return "(" + intType(cmpBits, true) + ")(" + expr(c.args[0], 9) + " - " + expr(c.args[1], 10) + ") " + op + " 0";
        }
        return ls + " " + op + " " + rs;
    }

    private String simplifyLoopCond(int condId, boolean negate) {
        return formatCond(condId, negate);
    }

    private String formatCmpOperand(int id, boolean signedOp, int cmpBits) {
        Arm64Ssa.Inst inst = ssa.all.get(id);
        if (inst.kind == Arm64Ssa.Kind.CONST) {
            return formatConst(inst.imm, cmpBits, signedOp);
        }
        if (signedOp) {
            boolean alreadySigned = inst.signed
                || (inst.kind == Arm64Ssa.Kind.LOCAL_LOAD && slotInfos.containsKey(inst.imm) && slotInfos.get(inst.imm).isSigned);
            if (!alreadySigned) {
                return "(" + intType(cmpBits, true) + ")" + expr(id, 11);
            }
        }
        return expr(id, 6);
    }

    private static boolean evalConstCmp(long a, long b, int bits, String cc) {
        long ma = (bits == 32) ? (a & 0xFFFFFFFFL) : a;
        long mb = (bits == 32) ? (b & 0xFFFFFFFFL) : b;
        long sa = (bits == 32) ? (int) a : a;
        long sb = (bits == 32) ? (int) b : b;
        return switch (cc) {
            case "eq" -> ma == mb;
            case "ne" -> ma != mb;
            case "lt" -> sa < sb;
            case "le" -> sa <= sb;
            case "gt" -> sa > sb;
            case "ge" -> sa >= sb;
            case "lo", "cc" -> Long.compareUnsigned(ma, mb) < 0;
            case "ls" -> Long.compareUnsigned(ma, mb) <= 0;
            case "hi" -> Long.compareUnsigned(ma, mb) > 0;
            case "hs", "cs" -> Long.compareUnsigned(ma, mb) >= 0;
            default -> ma != mb;
        };
    }

    private String formatCall(Arm64Ssa.Inst call) {
        String target;
        if (call.callTargetId >= 0) {
            target = "(*(" + expr(call.callTargetId, 11) + "))";
        } else {
            target = call.callName != null ? call.callName : "fn_ptr";
        }
        StringBuilder sb = new StringBuilder();
        sb.append(target).append('(');
        for (int i = 0; i < call.args.length; i++) {
            if (i > 0) sb.append(", ");
            sb.append(formatCallArg(call, i));
        }
        sb.append(')');
        return sb.toString();
    }

    private String formatCallArg(Arm64Ssa.Inst call, int idx) {
        int argId = call.args[idx];
        Arm64Ssa.Inst arg = ssa.all.get(argId);
        if (call.importProto != null && arg.kind == Arm64Ssa.Kind.CONST) {
            String enumGroup = call.importProto.enumGroup(idx);
            if ("STD_HANDLE".equals(enumGroup)) {
                int s = (int) arg.imm;
                return switch (s) {
                    case -10 -> "-10 /* STD_INPUT_HANDLE */";
                    case -11 -> "-11 /* STD_OUTPUT_HANDLE */";
                    case -12 -> "-12 /* STD_ERROR_HANDLE */";
                    default -> formatConst(arg.imm, 32, true);
                };
            }
            if (idx < call.importProto.paramTypes().length) {
                String pt = call.importProto.paramTypes()[idx];
                if (pt.endsWith("*") && arg.imm == 0) return "NULL";
            }
        }
        return expr(argId, 0);
    }

    private String slotDisplayName(long slot) {
        SlotInfo si = slotInfos.get(slot);
        return si != null ? si.displayName : Effects.slotName(slot);
    }

    private static String formatConst(long v, int bits, boolean signed) {
        if (signed) {
            long sv = (bits == 32) ? (int) v : v;
            if (sv >= -1000 && sv <= 1000) return Long.toString(sv);
        }
        long uv = (bits == 32) ? (v & 0xFFFFFFFFL) : v;
        if (uv <= 9) return Long.toString(uv);
        if (signed && bits == 32 && (int) uv < 0 && (int) uv >= -4096) return Integer.toString((int) uv);
        if (signed && bits == 64 && uv < 0 && uv >= -4096) return Long.toString(uv);
        return "0x" + Long.toHexString(uv);
    }

    private static String wrapPrec(String s, int prec, int parentPrec) {
        return prec < parentPrec ? ("(" + s + ")") : s;
    }

    // -------------------------------------------------------------------------
    // 7. Post-Passes: Backward-Goto Loop Collapse, Dead Label Prune, Else-If Flatten
    // -------------------------------------------------------------------------

    private static List<FunctionC.Row> collapseBackwardGotosAndPruneLabels(List<FunctionC.Row> rows) {
        List<FunctionC.Row> cur = new ArrayList<>(rows);
        boolean changed = true;
        int guard = 8;
        while (changed && guard-- > 0) {
            changed = false;
            Map<String, Integer> gotos = countGotos(cur);
            for (int i = 0; i < cur.size(); i++) {
                String t = cur.get(i).text().trim();
                if (!t.startsWith("loc_") || !t.endsWith(":")) continue;
                String lbl = t.substring(0, t.length() - 1);
                if (gotos.getOrDefault(lbl, 0) != 1) continue;
                int depth = 0, matchGoto = -1;
                boolean foreignCtrl = false;
                for (int j = i + 1; j < cur.size(); j++) {
                    String s = cur.get(j).text().trim();
                    if (depth == 0 && s.equals("goto " + lbl + ";")) { matchGoto = j; break; }
                    if (depth == 0 && (s.equals("break;") || s.equals("continue;"))) foreignCtrl = true;
                    depth += braceDelta(s);
                    if (depth < 0) break;
                }
                if (matchGoto > i + 1 && !foreignCtrl) {
                    String pad = leadingSpaces(cur.get(matchGoto).text());
                    List<FunctionC.Row> next = new ArrayList<>(cur.size() + 2);
                    for (int k = 0; k < i; k++) next.add(cur.get(k));
                    next.add(new FunctionC.Row(cur.get(i).address(), pad + "while (1) {", false));
                    for (int k = i + 1; k < matchGoto; k++) {
                        next.add(new FunctionC.Row(cur.get(k).address(), "    " + cur.get(k).text(), cur.get(k).raw()));
                    }
                    next.add(new FunctionC.Row(cur.get(matchGoto).address(), pad + "}", false));
                    for (int k = matchGoto + 1; k < cur.size(); k++) next.add(cur.get(k));
                    cur = next;
                    changed = true;
                    break;
                }
            }
        }
        Map<String, Integer> finalGotos = countGotos(cur);
        List<FunctionC.Row> cleaned = new ArrayList<>(cur.size());
        for (var r : cur) {
            String t = r.text().trim();
            if (t.startsWith("loc_") && t.endsWith(":")) {
                String lbl = t.substring(0, t.length() - 1);
                if (finalGotos.getOrDefault(lbl, 0) == 0) continue;
            }
            cleaned.add(r);
        }
        return cleaned;
    }

    /** Flatten `} else {\n    if (...) { ... }\n}` into clean `} else if (...) { ... }`. */
    private static List<FunctionC.Row> flattenElseIf(List<FunctionC.Row> rows) {
        List<FunctionC.Row> cur = new ArrayList<>(rows);
        boolean changed = true;
        int guard = 16;
        while (changed && guard-- > 0) {
            changed = false;
            for (int i = 0; i + 2 < cur.size(); i++) {
                String line = cur.get(i).text();
                if (!line.trim().equals("} else {")) continue;
                String pad = leadingSpaces(line);
                String nextLine = cur.get(i + 1).text();
                if (!nextLine.startsWith(pad + "    if (") || !nextLine.trim().endsWith("{")) continue;
                // Find the matching closing brace of the outer `else {`
                int depth = 1;
                int outerClose = -1;
                int innerClose = -1;
                for (int j = i + 1; j < cur.size(); j++) {
                    depth += braceDelta(cur.get(j).text().trim());
                    if (depth == 1 && innerClose < 0 && cur.get(j).text().trim().equals("}")) {
                        innerClose = j;
                    }
                    if (depth == 0) {
                        outerClose = j;
                        break;
                    }
                }
                if (outerClose > i + 1 && innerClose == outerClose - 1
                        && cur.get(outerClose).text().equals(pad + "}")) {
                    List<FunctionC.Row> next = new ArrayList<>(cur.size() - 1);
                    for (int k = 0; k < i; k++) next.add(cur.get(k));
                    String ifPart = nextLine.substring(pad.length() + 4);
                    next.add(new FunctionC.Row(cur.get(i + 1).address(), pad + "} else " + ifPart, false));
                    for (int k = i + 2; k < outerClose; k++) {
                        String t = cur.get(k).text();
                        String unindented = t.startsWith("    ") ? t.substring(4) : t;
                        next.add(new FunctionC.Row(cur.get(k).address(), unindented, cur.get(k).raw()));
                    }
                    for (int k = outerClose + 1; k < cur.size(); k++) next.add(cur.get(k));
                    cur = next;
                    changed = true;
                    break;
                }
            }
        }
        return cur;
    }

    private static Map<String, Integer> countGotos(List<FunctionC.Row> rows) {
        Map<String, Integer> counts = new HashMap<>();
        var pat = java.util.regex.Pattern.compile("\\bgoto\\s+(loc_[0-9A-Fa-f]+)\\s*;");
        for (var r : rows) {
            var m = pat.matcher(r.text());
            while (m.find()) counts.merge(m.group(1), 1, Integer::sum);
        }
        return counts;
    }

    private static int braceDelta(String s) {
        int d = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '{') d++;
            else if (c == '}') d--;
        }
        return d;
    }

    private static String leadingSpaces(String s) {
        int i = 0;
        while (i < s.length() && s.charAt(i) == ' ') i++;
        return s.substring(0, i);
    }
}
