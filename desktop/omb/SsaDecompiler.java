package omb;

import java.util.*;

/**
 * OhMyBinary 1.0 Unified SSA-to-Structured-C99 Decompiler.
 * Recovers clean, strictly compilable C99 with:
 *  - Exact signed/unsigned C semantics (SDIV/SREM/ASHR/SEXT/SLT)
 *  - Precedence-aware expression formatting (zero redundant parens)
 *  - Auto-synthesized C99 struct layouts (`auto_rcx_t *rcx -> rcx->field_8`) & typed array indexing (`rcx[i]`)
 *  - Sound C99 block scoping (automatic hoisting) + safe Out-of-SSA PHI coalescing (`i++`, `sum += ...`)
 *  - Zero-goto top-tested (`while`) and bottom-tested multi-block (`do-while`) natural loop structuring
 *  - Pure C99 `pair64_t` 128-bit returns, exact Rust `&str` slicing, `[OBSERVED]` vs `[INFERRED]` provenance
 *  - Standalone compilable C99 emission (`emitCompilable`) for Clang differential equivalence verification
 */
final class SsaDecompiler {
    record FieldInfo(String type, int sizeBytes, boolean isFloat) {}
    record AutoStruct(String typeName, TreeMap<Long, FieldInfo> fields, int totalSize, String typedefCode) {}
    record ParamMeta(String reg, String cType, String name, String kind, int elemSize, AutoStruct struct) {}
    record CallSpec(String name, long targetRva, int argCount, String retType, boolean isPair, int[] floatArgBits, boolean returnsPtr) {}
    record GlobalSpec(String name, long rva, boolean isFuncPtr, byte[] initBytes) {}
    record StackSlotInfo(long offset, String canonicalName, String displayName, int sizeBytes, String cType, boolean userTyped) {}
    record CompilableUnit(String functionName, String cSource, String harnessSource, List<ParamMeta> params,
                          AbiAnalyzer.RetKind retKind, Map<String, AutoStruct> structs,
                          List<CallSpec> calls, List<GlobalSpec> globals, Map<Long, Integer> stackSlotSizes,
                          boolean hasCalls, boolean hasGlobals, boolean dynamicallyVerifiable, String verifyNote,
                          FunctionC.Result uiResult) {}

    private final Image image;
    private final FunctionSsa ssa;
    private final Flow flow;
    private final Symbols symbols;
    private final Map<String, String> localNames;
    private final Map<String, String> localTypes;
    private final Map<Long, String> formats;
    private final Map<Long, String> comments;
    private final Types types;
    private final String userSignature;
    private final Map<Long, String> callSignatures;
    private final List<Image.SehScope> sehScopes;
    private final boolean forCompile;
    private final Map<String, Effects.ParamSpec> paramMap = new HashMap<>();

    private final int[] useCounts;
    private final int[] idom;
    private final int[] ipdom;
    private final int[] predCount;
    private final List<List<Integer>> predLists;
    private final Map<Integer, BitSet> loops;
    private final BitSet emitted = new BitSet();
    private final BitSet usedLabels = new BitSet();
    private final BitSet inlinedReturnBlocks = new BitSet();
    private final Map<Integer, Integer> blockHeaderIndex = new HashMap<>();
    private final List<FunctionC.Row> body = new ArrayList<>();

    private final TreeMap<Long, Integer> scalarSlotBits = new TreeMap<>();
    private final Map<Long, Boolean> scalarSlotFloat = new HashMap<>();
    private final TreeMap<Long, Integer> arraySlotLens = new TreeMap<>();
    private final Set<Long> coveredByArray = new HashSet<>();
    private final Map<Long, Long> overlapBufBase = new HashMap<>();
    private final Set<Long> addressOnlySlots = new TreeSet<>();
    private final Set<Long> independentlyEscaped = new HashSet<>();

    // Pure C99 128-bit return pair: callId -> pair var name (`r82`), mapping both callId -> r82.rax and ret2Id -> r82.rdx
    private final Map<Integer, String> pairVarByCall = new HashMap<>();
    private final Map<Integer, String> pairFieldExpr = new HashMap<>();

    // Automatic parameter type, pointer element size, and auto-synthesized (including nested!) C struct inference
    private final Map<String, String> inferredParamTypes = new HashMap<>();
    private final Map<String, Integer> paramElemBytes = new HashMap<>();
    private final Map<String, String> paramElemTypes = new HashMap<>();
    private final Map<String, TreeMap<Long, FieldInfo>> inferredStructOffsets = new LinkedHashMap<>();
    private final Map<String, AutoStruct> autoStructs = new LinkedHashMap<>();
    private record ParamFieldRef(String reg, long offset) {
        String key() { return reg + "@" + offset; }
    }
    private final Map<Integer, ParamFieldRef> paramFieldLoads = new HashMap<>();
    private final Map<String, TreeMap<Long, FieldInfo>> nestedStructOffsets = new LinkedHashMap<>();
    private final Map<String, AutoStruct> nestedAutoStructs = new LinkedHashMap<>();
    private final Map<Integer, AutoStruct> nestedLoadStructs = new HashMap<>();
    private final Map<Integer, String> ssaPtrType = new HashMap<>();
    private final Map<Integer, Integer> ssaPtrElemBytes = new HashMap<>();

    // Out-of-SSA PHI copies (both per-pred and edge-exact!), C99 scope-hoisted vars, and sound PHI coalescing
    private record PhiCopy(String varName, int phiId, int valId, int succBlock, long rva) {}
    private final Map<Integer, List<PhiCopy>> phiCopiesByPred = new HashMap<>();
    private final Map<Long, List<PhiCopy>> phiCopiesByEdge = new HashMap<>();
    private final List<FunctionSsa.Inst> livePhis = new ArrayList<>();
    private final Map<Integer, String> coalescedTarget = new HashMap<>(); // valId -> "v<phiId>"
    private final Set<Integer> coalescedValIds = new HashSet<>();
    private final Set<Integer> hoistedVarIds = new TreeSet<>();
    private final Set<Integer> hoistedPairCallIds = new TreeSet<>();
    private final Set<Integer> inlinedCalls = new HashSet<>();
    private final Set<Integer> foldedCondCalls = new HashSet<>();
    private int pendingInlineRetCall = -1;

    private final List<ParamMeta> orderedParamMetas = new ArrayList<>();
    private final Map<String, CallSpec> externalCalls = new LinkedHashMap<>();
    private final Map<String, GlobalSpec> referencedGlobals = new LinkedHashMap<>();

    private SsaDecompiler(Image image, FunctionSsa ssa, Flow flow, Symbols symbols, Map<String, String> localNames,
                          Map<String, String> localTypes, Map<Long, String> formats, Map<Long, String> comments,
                          Types types, String signature, Map<Long, String> callSignatures, boolean forCompile) {
        this.image = image;
        this.ssa = ssa;
        this.flow = flow;
        this.symbols = symbols;
        this.localNames = localNames == null ? Map.of() : localNames;
        this.localTypes = localTypes == null ? Map.of() : localTypes;
        this.formats = formats == null ? Map.of() : formats;
        this.comments = comments == null ? Map.of() : comments;
        this.types = types;
        this.userSignature = signature;
        this.callSignatures = callSignatures == null ? Map.of() : callSignatures;
        this.sehScopes = (!forCompile && image != null) ? image.sehScopesFor(ssa.entryRva) : List.of();
        this.forCompile = forCompile;
        for (var ps : FunctionC.parseSignatureParams(signature)) paramMap.put(ps.reg(), ps);

        this.useCounts = new int[ssa.all.size()];
        for (var inst : ssa.all) {
            if (inst.dead) continue;
            for (int a : inst.args) {
                if (a >= 0 && a < useCounts.length) useCounts[a]++;
            }
            if (inst.callTargetId >= 0 && inst.callTargetId < useCounts.length) useCounts[inst.callTargetId]++;
        }

        int n = flow.blocks().size();
        this.predLists = flow.predecessors();
        this.predCount = new int[n];
        for (int i = 0; i < n; i++) predCount[i] = predLists.get(i).size();
        this.idom = flow.dominators();
        this.ipdom = flow.postDominators();
        this.loops = flow.naturalLoops(idom);

        // Pair CALL with its live CALL_RET2 (RDX return) using pure C99 `pair64_t rN` (`.rax`, `.rdx`)
        for (var inst : ssa.all) {
            if (!inst.dead && inst.kind == FunctionSsa.Kind.CALL_RET2 && inst.args.length == 1 && useCounts[inst.id] > 0) {
                int callId = inst.args[0];
                // Avoid colliding with Win64 GPR parameter names r8..r15!
                String pName = (callId >= 8 && callId <= 15) ? ("p" + callId) : ("r" + callId);
                pairVarByCall.put(callId, pName);
                pairFieldExpr.put(callId, pName + ".rax");
                pairFieldExpr.put(inst.id, pName + ".rdx");
            }
        }

        // Collect ALL live stack slots & infer pointer/array/struct (including 2-level nested struct) parameter types
        Set<Long> directMemSlots = new HashSet<>();
        for (var inst : ssa.all) {
            if (inst.dead) continue;
            if (inst.kind == FunctionSsa.Kind.LOAD && inst.bits == 64 && !inst.isFloat && inst.args.length == 1) {
                var a = ssa.all.get(inst.args[0]);
                if (a.kind == FunctionSsa.Kind.PARAM && !"rsp".equals(a.text)) {
                    paramFieldLoads.put(inst.id, new ParamFieldRef(a.text, 0L));
                } else if (a.kind == FunctionSsa.Kind.ADD && a.args.length == 2) {
                    var l = ssa.all.get(a.args[0]);
                    var r = ssa.all.get(a.args[1]);
                    if (l.kind == FunctionSsa.Kind.PARAM && !"rsp".equals(l.text)
                            && r.kind == FunctionSsa.Kind.CONST && r.imm >= 0 && r.imm <= 0x1000 && (r.imm & 7) == 0) {
                        paramFieldLoads.put(inst.id, new ParamFieldRef(l.text, r.imm));
                    }
                }
            }
        }
        for (var inst : ssa.all) {
            if (inst.dead) continue;
            if ((inst.kind == FunctionSsa.Kind.LOAD || inst.kind == FunctionSsa.Kind.STORE) && inst.args.length >= 1) {
                var addr = ssa.all.get(inst.args[0]);
                if (addr.kind == FunctionSsa.Kind.STACK_ADDR) {
                    scalarSlotBits.merge(addr.imm, inst.bits, Math::max);
                    if (inst.isFloat) scalarSlotFloat.put(addr.imm, true);
                    directMemSlots.add(addr.imm);
                } else {
                    observePointerAccess(addr, inst.bits, inst.isFloat);
                    observeNestedStructAccess(addr, inst.bits, inst.isFloat);
                }
            } else {
                for (int a : inst.args) {
                    if (a >= 0 && a < ssa.all.size() && ssa.all.get(a).kind == FunctionSsa.Kind.STACK_ADDR) {
                        independentlyEscaped.add(ssa.all.get(a).imm);
                    }
                }
            }
            if (inst.kind == FunctionSsa.Kind.STACK_ADDR && useCounts[inst.id] > 0) {
                addressOnlySlots.add(inst.imm);
            }
            if (inst.kind == FunctionSsa.Kind.GLOBAL_ADDR && useCounts[inst.id] > 0) {
                recordGlobalSpec(inst.text, inst.imm);
            }
        }
        addressOnlySlots.removeAll(directMemSlots);
        propagateInterProceduralTypes();
        finalizeParamAndPointerTypes();
        detectArrayDecls();
        mergeOverlappingStackSlots();

        // Prepare edge-exact Out-of-SSA PHI destruction copies
        for (var blk : ssa.blocks) {
            for (var phi : blk.phis) {
                if (phi.dead || useCounts[phi.id] == 0) continue;
                livePhis.add(phi);
                String name = "v" + phi.id;
                for (int k = 0; k < phi.args.length && k < phi.phiBlocks.length; k++) {
                    if (phi.args[k] == phi.id) continue;
                    var cp = new PhiCopy(name, phi.id, phi.args[k], blk.id, phi.rva);
                    phiCopiesByPred.computeIfAbsent(phi.phiBlocks[k], x -> new ArrayList<>()).add(cp);
                    phiCopiesByEdge.computeIfAbsent(edgeKey(phi.phiBlocks[k], blk.id), x -> new ArrayList<>()).add(cp);
                }
            }
        }

        // Perform safe Out-of-SSA PHI update coalescing (exact C99 scope hoisting runs after body emission!)
        computePhiCoalescing();
    }

    static FunctionC.Result emit(Image image, Flow flow, Symbols symbols, Map<String, String> localNames,
                                 Map<Long, String> formats, Map<Long, String> comments, Types types, String signature) {
        return emit(image, flow, symbols, localNames, Map.of(), formats, comments, types, signature);
    }

    static FunctionC.Result emit(Image image, Flow flow, Symbols symbols, Map<String, String> localNames,
                                 Map<String, String> localTypes, Map<Long, String> formats,
                                 Map<Long, String> comments, Types types, String signature) {
        return emit(image, flow, symbols, localNames, localTypes, formats, comments, types, signature, Map.of());
    }

    static FunctionC.Result emit(Image image, Flow flow, Symbols symbols, Map<String, String> localNames,
                                 Map<String, String> localTypes, Map<Long, String> formats,
                                 Map<Long, String> comments, Types types, String signature,
                                 Map<Long, String> callSignatures) {
        var ssa = FunctionSsa.buildForDecompile(image, flow, symbols, localNames);
        return new SsaDecompiler(image, ssa, flow, symbols, localNames, localTypes, formats, comments, types, signature, callSignatures, false).run();
    }

    static List<StackSlotInfo> analyzeStackFrame(Image image, Flow flow, Symbols symbols, Map<String, String> localNames,
                                                 Map<String, String> localTypes, Types types, String signature) {
        var ssa = FunctionSsa.buildForDecompile(image, flow, symbols, localNames);
        var dec = new SsaDecompiler(image, ssa, flow, symbols, localNames, localTypes, Map.of(), Map.of(), types, signature, Map.of(), false);
        dec.run();
        return dec.stackFrameLayout();
    }

    /** Emit both UI rows AND a complete standalone C99 compilation unit for Clang differential verification. */
    static CompilableUnit emitCompilable(Image image, Flow flow, Symbols symbols, Map<String, String> localNames,
                                         Map<Long, String> formats, Map<Long, String> comments, Types types, String signature) {
        var ssa = FunctionSsa.buildForDecompile(image, flow, symbols, localNames);
        var dec = new SsaDecompiler(image, ssa, flow, symbols, localNames, Map.of(), formats, comments, types, signature, Map.of(), true);
        var ui = dec.run();
        return dec.buildCompilableUnit(ui);
    }

    private void observePointerAccess(FunctionSsa.Inst addr, int bits, boolean isFloat) {
        int elemBytes = Math.max(1, bits / 8);
        String elemType = cType(bits, isFloat);
        FieldInfo info = new FieldInfo(elemType, elemBytes, isFloat);

        // 1. Direct PARAM dereference (*rcx)
        if (addr.kind == FunctionSsa.Kind.PARAM) {
            mergeStructField(addr.text, 0L, info);
            return;
        }
        // 2. ADD(base, offset)
        if (addr.kind == FunctionSsa.Kind.ADD && addr.args.length == 2) {
            var a = ssa.all.get(addr.args[0]);
            var b = ssa.all.get(addr.args[1]);
            // Constant struct offset on PARAM: PARAM + const
            if (a.kind == FunctionSsa.Kind.PARAM && b.kind == FunctionSsa.Kind.CONST && b.imm >= 0 && b.imm <= 0x1000) {
                mergeStructField(a.text, b.imm, info);
                return;
            }
            // Indexed array access on PARAM or pointer PHI: base + idx * elemBytes (or base + idx)
            String baseParam = tracePointerParam(a.id, new HashSet<>());
            if (baseParam != null) {
                mergeStructField(baseParam, -1L, info);
                if (a.kind == FunctionSsa.Kind.PHI) {
                    ssaPtrType.put(a.id, elemType + " *");
                    ssaPtrElemBytes.put(a.id, elemBytes);
                }
                return;
            }
            if (a.kind == FunctionSsa.Kind.PARAM) {
                mergeStructField(a.text, -1L, info);
            }
        }
        // 3. Direct dereference of a pointer PHI
        String baseParam = tracePointerParam(addr.id, new HashSet<>());
        if (baseParam != null) {
            mergeStructField(baseParam, -1L, info);
            if (addr.kind == FunctionSsa.Kind.PHI) {
                ssaPtrType.put(addr.id, elemType + " *");
                ssaPtrElemBytes.put(addr.id, elemBytes);
            }
        }
    }

    private void mergeStructField(String reg, long offset, FieldInfo info) {
        if ("rsp".equals(reg)) return; // Never treat stack pointer as a struct parameter
        var map = inferredStructOffsets.computeIfAbsent(reg, k -> new TreeMap<>());
        FieldInfo prev = map.get(offset);
        if (prev == null || info.sizeBytes > prev.sizeBytes || (info.sizeBytes == prev.sizeBytes && info.isFloat && !prev.isFloat)) {
            map.put(offset, info);
        }
    }

    /** Trace an SSA value through pointer PHIs and pointer ADDs back to its originating PARAM register, or null. */
    private String tracePointerParam(int id, Set<Integer> seen) {
        if (id < 0 || id >= ssa.all.size() || !seen.add(id)) return null;
        var n = ssa.all.get(id);
        if (n.kind == FunctionSsa.Kind.PARAM) return n.text;
        if (n.kind == FunctionSsa.Kind.PHI) {
            for (int a : n.args) {
                String p = tracePointerParam(a, seen);
                if (p != null) return p;
            }
        }
        if (n.kind == FunctionSsa.Kind.ADD && n.args.length == 2) {
            return tracePointerParam(n.args[0], seen);
        }
        return null;
    }

    private static long edgeKey(int pred, int succ) {
        return (((long) pred) << 32) | (succ & 0xffffffffL);
    }

    private void observeNestedStructAccess(FunctionSsa.Inst addr, int bits, boolean isFloat) {
        int elemBytes = Math.max(1, bits / 8);
        FieldInfo info = new FieldInfo(cType(bits, isFloat), elemBytes, isFloat);
        if (paramFieldLoads.containsKey(addr.id)) {
            var ref = paramFieldLoads.get(addr.id);
            nestedStructOffsets.computeIfAbsent(ref.key(), k -> new TreeMap<>()).putIfAbsent(0L, info);
            return;
        }
        if (addr.kind == FunctionSsa.Kind.ADD && addr.args.length == 2) {
            var lhs = ssa.all.get(addr.args[0]);
            var rhs = ssa.all.get(addr.args[1]);
            if (paramFieldLoads.containsKey(lhs.id) && rhs.kind == FunctionSsa.Kind.CONST && rhs.imm >= 0 && rhs.imm <= 0x1000) {
                var ref = paramFieldLoads.get(lhs.id);
                var map = nestedStructOffsets.computeIfAbsent(ref.key(), k -> new TreeMap<>());
                FieldInfo prev = map.get(rhs.imm);
                if (prev == null || info.sizeBytes > prev.sizeBytes) map.put(rhs.imm, info);
            }
        }
    }

    /** Inter-procedural type propagation: pull caller-propagated param types AND callee summaries! */
    private void propagateInterProceduralTypes() {
        // 0. Pull whole-program caller-propagated parameter types (from user 'Y' signatures & RTTI vtables)
        if (!forCompile) {
            for (var e : TypePropagator.incomingParamTypes(image, ssa.entryRva).entrySet()) {
                String reg = e.getKey(), ty = e.getValue();
                if (paramMap.containsKey(reg)) continue;
                inferredParamTypes.putIfAbsent(reg, ty);
                if (types != null && ty.endsWith("*")) {
                    String base = Types.sanitizeTypeName(ty.replace("const ", "").replace("struct ", "").replace("*", "").trim());
                    if (types.structs.containsKey(base)) {
                        paramMap.put(reg, new Effects.ParamSpec(reg, ty, reg));
                    }
                }
            }
        }
        for (var inst : ssa.all) {
            if (inst.dead || (inst.kind != FunctionSsa.Kind.CALL && inst.kind != FunctionSsa.Kind.TAIL_CALL)) continue;
            TypePropagator.FuncSummary sum = TypePropagator.summarizeImport(inst.text);
            if (sum == null && inst.imm > 0 && inst.imm != ssa.entryRva) {
                sum = TypePropagator.summarizeFunction(image, symbols, inst.imm);
            }
            if (sum == null) continue;
            if (sum.retPointer() && inst.bits == ssa.ptrBits && !pairVarByCall.containsKey(inst.id)) {
                ssaPtrType.putIfAbsent(inst.id, sum.retType());
                if (sum.retElemBytes() > 0) ssaPtrElemBytes.putIfAbsent(inst.id, sum.retElemBytes());
            }
            for (int k = 0; k < inst.args.length; k++) {
                var ah = sum.argHints().get(k);
                if (ah == null || !ah.isPointer()) continue;
                var arg = ssa.all.get(inst.args[k]);
                if (arg.kind != FunctionSsa.Kind.PARAM || "rsp".equals(arg.text) || paramMap.containsKey(arg.text)) continue;
                if (ah.hasStruct()) {
                    for (var fe : ah.structFields().entrySet()) {
                        var fh = fe.getValue();
                        mergeStructField(arg.text, fe.getKey(), new FieldInfo(fh.cType(), fh.sizeBytes(), fh.isFloat()));
                    }
                } else if (!inferredStructOffsets.containsKey(arg.text)) {
                    if (ah.cType().equals("char *")) {
                        inferredParamTypes.putIfAbsent(arg.text, "char *");
                        paramElemTypes.putIfAbsent(arg.text, "char");
                        paramElemBytes.putIfAbsent(arg.text, 1);
                    } else if (ah.elemBytes() > 0) {
                        String et = ah.cType().substring(0, ah.cType().length() - 1).trim();
                        inferredParamTypes.putIfAbsent(arg.text, et + " *");
                        paramElemTypes.putIfAbsent(arg.text, et);
                        paramElemBytes.putIfAbsent(arg.text, ah.elemBytes());
                    } else if (!forCompile && types != null && !ah.cType().equals("void *")) {
                        String base = Types.sanitizeTypeName(ah.cType().replace("const ", "").replace("struct ", "").replace("*", "").trim());
                        if (types.structs.containsKey(base)) {
                            inferredParamTypes.putIfAbsent(arg.text, ah.cType());
                            paramMap.put(arg.text, new Effects.ParamSpec(arg.text, ah.cType(), arg.text));
                        } else {
                            inferredParamTypes.putIfAbsent(arg.text, "void *");
                        }
                    } else {
                        inferredParamTypes.putIfAbsent(arg.text, "void *");
                    }
                }
            }
        }
    }

    private void finalizeParamAndPointerTypes() {
        // 1. Synthesize 2nd-level nested structs (`auto_rcx_f10_t`) BEFORE outer structs so outer fields carry typed pointers!
        Set<String> paramsWithNestedPtr = new HashSet<>();
        for (var e : nestedStructOffsets.entrySet()) {
            String key = e.getKey();
            var offs = e.getValue();
            if (offs.size() < 2 || offs.containsKey(-1L)) continue;
            int at = key.indexOf('@');
            String reg = key.substring(0, at);
            long off1 = Long.parseLong(key.substring(at + 1));
            if (paramMap.containsKey(reg)) continue;
            AutoStruct inner = tryBuildAutoStruct("auto_" + reg + "_f" + Long.toHexString(off1) + "_t", offs);
            if (inner == null) continue;
            nestedAutoStructs.put(key, inner);
            paramsWithNestedPtr.add(reg);
            inferredStructOffsets.computeIfAbsent(reg, k -> new TreeMap<>())
                .put(off1, new FieldInfo(inner.typeName + " *", 8, false));
        }
        for (var e : paramFieldLoads.entrySet()) {
            AutoStruct inner = nestedAutoStructs.get(e.getValue().key());
            if (inner != null) {
                nestedLoadStructs.put(e.getKey(), inner);
                ssaPtrType.put(e.getKey(), inner.typeName + " *");
            }
        }

        // 2. Synthesize top-level structs & typed pointers (prefer `uint8_t *` array over struct for contiguous dense bytes!)
        for (var e : inferredStructOffsets.entrySet()) {
            String reg = e.getKey();
            var offs = e.getValue();
            boolean hasVarIdx = offs.containsKey(-1L);
            boolean denseByteArray = !hasVarIdx && !paramsWithNestedPtr.contains(reg) && offs.size() >= 3
                && offs.firstKey() == 0L && offs.lastKey() == offs.size() - 1L
                && offs.values().stream().allMatch(fi -> fi.sizeBytes == 1 && !fi.isFloat);
            if (!hasVarIdx && !denseByteArray && (offs.size() >= 2 || paramsWithNestedPtr.contains(reg)) && !paramMap.containsKey(reg)) {
                AutoStruct st = tryBuildAutoStruct("auto_" + reg + "_t", offs);
                if (st != null) {
                    autoStructs.put(reg, st);
                    inferredParamTypes.put(reg, st.typeName + " *");
                    continue;
                }
            }
            Set<String> uniqueTypes = new HashSet<>();
            int elemSz = 0;
            for (var fi : offs.values()) {
                uniqueTypes.add(fi.type);
                elemSz = fi.sizeBytes;
            }
            if (uniqueTypes.size() == 1 && elemSz > 0) {
                String et = uniqueTypes.iterator().next();
                inferredParamTypes.put(reg, et + " *");
                paramElemTypes.put(reg, et);
                paramElemBytes.put(reg, elemSz);
            } else {
                inferredParamTypes.put(reg, "void *");
            }
        }
        for (var inst : ssa.all) {
            if (!inst.dead && inst.kind == FunctionSsa.Kind.PARAM) {
                if (inst.isFloat) {
                    inferredParamTypes.put(inst.text, inst.bits == 32 ? "float" : "double");
                } else if (inferredParamTypes.containsKey(inst.text)) {
                    ssaPtrType.put(inst.id, inferredParamTypes.get(inst.text));
                    if (paramElemBytes.containsKey(inst.text)) {
                        ssaPtrElemBytes.put(inst.id, paramElemBytes.get(inst.text));
                    }
                }
            }
        }
        // Propagate inferred element pointer types to PHIs initialized from pointer PARAMs
        for (var inst : ssa.all) {
            if (!inst.dead && inst.kind == FunctionSsa.Kind.PHI && !ssaPtrType.containsKey(inst.id)) {
                String bp = tracePointerParam(inst.id, new HashSet<>());
                if (bp != null && paramElemBytes.containsKey(bp)) {
                    ssaPtrType.put(inst.id, inferredParamTypes.get(bp));
                    ssaPtrElemBytes.put(inst.id, paramElemBytes.get(bp));
                }
            }
        }
    }

    private static AutoStruct tryBuildAutoStruct(String typeName, TreeMap<Long, FieldInfo> offs) {
        long cursor = 0;
        var sb = new StringBuilder();
        sb.append("typedef struct {\n");
        for (var e : offs.entrySet()) {
            long off = e.getKey();
            FieldInfo fi = e.getValue();
            int align = Math.min(8, fi.sizeBytes);
            if (off < cursor || (align > 1 && (off % align) != 0)) return null;
            if (off > cursor) {
                sb.append("    uint8_t _pad_").append(Long.toHexString(cursor))
                  .append('[').append(off - cursor).append("];\n");
            }
            sb.append("    ").append(fi.type).append(" field_").append(Long.toHexString(off)).append(";\n");
            cursor = off + fi.sizeBytes;
        }
        int totalSize = (int) ((cursor + 7) & ~7L);
        sb.append("} ").append(typeName).append(';');
        return new AutoStruct(typeName, new TreeMap<>(offs), Math.max(8, totalSize), sb.toString());
    }

    /**
     * Sound Out-of-SSA PHI coalescing:
     * If `vVal` is defined in block B, copied into `vPhi` at the end of B (`vPhi = vVal`), and `vPhi` is never read
     * anywhere after `vVal` in B (nor in any sibling PHI copy of B), and every external use of `vVal` is in a
     * direct successor of B that does not overwrite `vPhi`, write directly to `vPhi` (`vPhi = rhs`) instead!
     */
    private void computePhiCoalescing() {
        for (var blk : ssa.blocks) {
            var copies = phiCopiesByPred.get(blk.id);
            if (copies == null || copies.isEmpty()) continue;
            var term = findTerminator(blk);
            var stmts = emittedStmts(blk, term);

            Map<Integer, Integer> posInBlock = new HashMap<>();
            for (int i = 0; i < stmts.size(); i++) posInBlock.put(stmts.get(i).id, i);

            Set<Integer> claimedPhis = new HashSet<>();
            for (var cp : copies) {
                if (!claimedPhis.add(cp.phiId)) continue;
                int valId = cp.valId;
                Integer defIdx = posInBlock.get(valId);
                if (defIdx == null) continue;
                var valInst = ssa.all.get(valId);
                if (valInst.kind == FunctionSsa.Kind.CALL && pairVarByCall.containsKey(valId)) continue;
                if (valInst.kind == FunctionSsa.Kind.ASM || valInst.kind == FunctionSsa.Kind.STORE) continue;
                if (coalescedValIds.contains(valId)) continue;

                // Ensure same C type (e.g., both scalar integer or same pointer type)
                var phiInst = ssa.all.get(cp.phiId);
                if (phiInst.isFloat != valInst.isFloat) continue;
                if (!Objects.equals(ssaPtrType.get(cp.phiId), ssaPtrType.get(valId))) continue;

                // 1. Check no later statement in `blk` reads `cp.phiId`
                boolean phiReadAfter = false;
                for (int j = defIdx + 1; j < stmts.size(); j++) {
                    for (int arg : stmts.get(j).args) {
                        if (exprReferences(arg, cp.phiId, new HashSet<>())) { phiReadAfter = true; break; }
                    }
                    if (phiReadAfter) break;
                }
                if (phiReadAfter) continue;

                // 2. Check no OTHER PHI copy in `blk` reads `cp.phiId` (prevents breaking swaps like gcd!)
                for (var other : copies) {
                    if (other == cp) continue;
                    if (other.valId == cp.phiId || exprReferences(other.valId, cp.phiId, new HashSet<>())) {
                        phiReadAfter = true;
                        break;
                    }
                }
                if (phiReadAfter) continue;

                // 3. Check terminator does not read the OLD `cp.phiId` (reading `valId` is fine — it becomes `cp.phiId`!)
                if (term != null && term.args.length > 0 && exprReferencesExcept(term.args[0], cp.phiId, valId, new HashSet<>())) {
                    continue;
                }

                // 4. Check all external users of `valId` (outside `blk`) are safe:
                //    - A PHI taking `valId` from `blk`, OR
                //    - A user / PHI incoming edge in a direct single-pred exit block `eb` (`pred(eb) == {blk}`,
                //      `eb != cp.succBlock`, and `eb` never writes `cp.phiId`), where `vPhi` holds the exact value of `valId`.
                boolean unsafeExternal = false;
                for (var u : ssa.all) {
                    if (u.dead || u.id == cp.phiId) continue;
                    boolean usesVal = false;
                    for (int a : u.args) if (a == valId) { usesVal = true; break; }
                    if (!usesVal) continue;
                    if (u.block != blk.id) {
                        if (u.kind == FunctionSsa.Kind.PHI) {
                            boolean allSafeEdges = u.phiBlocks != null && u.phiBlocks.length > 0;
                            if (allSafeEdges) {
                                for (int k = 0; k < u.args.length && k < u.phiBlocks.length; k++) {
                                    if (u.args[k] != valId) continue;
                                    int pb = u.phiBlocks[k];
                                    if (pb != blk.id && !isSafeSinglePredExit(pb, blk.id, cp.phiId, cp.succBlock)) {
                                        allSafeEdges = false;
                                        break;
                                    }
                                }
                            }
                            if (!allSafeEdges) { unsafeExternal = true; break; }
                        } else if (u.kind != FunctionSsa.Kind.RET
                                && !isSafeSinglePredExit(u.block, blk.id, cp.phiId, cp.succBlock)) {
                            unsafeExternal = true;
                            break;
                        }
                    }
                }
                if (unsafeExternal) continue;

                coalescedTarget.put(valId, cp.varName);
                coalescedValIds.add(valId);
            }
        }
    }

    private boolean isSafeSinglePredExit(int exitBlk, int predBlk, int phiId, int phiBlk) {
        if (exitBlk < 0 || exitBlk >= predCount.length || exitBlk == phiBlk) return false;
        if (predCount[exitBlk] != 1 || predLists.get(exitBlk).getFirst() != predBlk) return false;
        var copies = phiCopiesByPred.get(exitBlk);
        if (copies != null) {
            for (var c : copies) if (c.phiId == phiId) return false;
        }
        return true;
    }

    private boolean exprReferences(int rootId, int targetId, Set<Integer> seen) {
        return exprReferencesExcept(rootId, targetId, -1, seen);
    }

    private boolean exprReferencesExcept(int rootId, int targetId, int stopAtId, Set<Integer> seen) {
        if (rootId < 0 || rootId >= ssa.all.size() || rootId == stopAtId || !seen.add(rootId)) return false;
        if (rootId == targetId) return true;
        var n = ssa.all.get(rootId);
        if (!canInline(n)) return false;
        for (int a : n.args) {
            if (exprReferencesExcept(a, targetId, stopAtId, seen)) return true;
        }
        return false;
    }

    private List<FunctionSsa.Inst> emittedStmts(FunctionSsa.BlockIR blk, FunctionSsa.Inst term) {
        List<FunctionSsa.Inst> out = new ArrayList<>();
        for (var inst : blk.insts) {
            if (inst.dead || inst == term || inst.kind == FunctionSsa.Kind.PARAM || inst.kind == FunctionSsa.Kind.CONST
                    || inst.kind == FunctionSsa.Kind.FCONST || inst.kind == FunctionSsa.Kind.CALL_RET2 || canInline(inst)) {
                continue;
            }
            out.add(inst);
        }
        return out;
    }

    private void detectArrayDecls() {
        for (var blk : ssa.blocks) {
            var live = emittedStmts(blk, findTerminator(blk));
            int i = 0;
            while (i < live.size()) {
                var run = matchConstByteRun(live, i);
                if (run.size() >= 4) {
                    long baseSlot = ssa.all.get(run.getFirst().args[0]).imm;
                    arraySlotLens.put(baseSlot, run.size());
                    for (int k = 0; k < run.size(); k++) {
                        long s = baseSlot + k;
                        coveredByArray.add(s);
                        scalarSlotBits.remove(s);
                        addressOnlySlots.remove(s);
                    }
                    i += run.size();
                } else {
                    i++;
                }
            }
        }
    }

    /**
     * Unify any overlapping stack slots (e.g. an 8-byte write at local_18 overlapped by a 1-byte write at local_17)
     * into a single contiguous `uint8_t[]` buffer so C preserves exact x86-64 byte-level memory aliasing!
     */
    private void mergeOverlappingStackSlots() {
        TreeMap<Long, Integer> spans = new TreeMap<>();
        for (var e : arraySlotLens.entrySet()) spans.put(e.getKey(), e.getValue());
        for (var e : scalarSlotBits.entrySet()) spans.merge(e.getKey(), Math.max(1, e.getValue() / 8), Math::max);
        TreeSet<Long> allObs = new TreeSet<>(ssa.stackSlots);
        allObs.addAll(spans.keySet());
        allObs.addAll(addressOnlySlots);
        for (long slot : addressOnlySlots) {
            Long next = allObs.higher(slot);
            int est = (next != null && next - slot > 0 && next - slot <= 0x100) ? (int) (next - slot) : 24;
            spans.merge(slot, est, Math::max);
        }
        if (spans.size() < 2) return;

        List<Map.Entry<Long, Integer>> list = new ArrayList<>(spans.entrySet());
        int i = 0;
        while (i < list.size()) {
            long base = list.get(i).getKey();
            long end = base + list.get(i).getValue();
            int j = i + 1;
            while (j < list.size() && list.get(j).getKey() < end) {
                end = Math.max(end, list.get(j).getKey() + list.get(j).getValue());
                j++;
            }
            if (j - i > 1) {
                int mergedBytes = (int) (end - base);
                arraySlotLens.put(base, mergedBytes);
                for (int k = i; k < j; k++) {
                    long s = list.get(k).getKey();
                    overlapBufBase.put(s, base);
                    scalarSlotBits.remove(s);
                    scalarSlotFloat.remove(s);
                    addressOnlySlots.remove(s);
                    if (s != base) arraySlotLens.remove(s);
                }
            }
            i = j;
        }

        // Also coalesce contiguous 1-byte scalar stack runs (>= 4 adjacent uint8_t slots, not crossing independently escaped bases)
        // into clean `uint8_t local_XX[N]` buffers instead of dozens of scalar `uint8_t` declarations.
        List<Long> byteSlots = new ArrayList<>();
        for (var e : scalarSlotBits.entrySet()) {
            long s = e.getKey();
            String canon = Effects.slotName(s);
            if (e.getValue() == 8 && !scalarSlotFloat.getOrDefault(s, false)
                    && !localNames.containsKey(canon) && !localTypes.containsKey(canon)) {
                byteSlots.add(s);
            }
        }
        int bi = 0;
        while (bi < byteSlots.size()) {
            long base = byteSlots.get(bi);
            int bj = bi + 1;
            while (bj < byteSlots.size()
                    && byteSlots.get(bj) == byteSlots.get(bj - 1) + 1
                    && !independentlyEscaped.contains(byteSlots.get(bj))) {
                bj++;
            }
            int runLen = bj - bi;
            if (runLen >= 4) {
                arraySlotLens.put(base, runLen);
                for (int k = bi; k < bj; k++) {
                    long s = byteSlots.get(k);
                    overlapBufBase.put(s, base);
                    scalarSlotBits.remove(s);
                }
            }
            bi = bj;
        }
    }

    private List<FunctionSsa.Inst> matchConstByteRun(List<FunctionSsa.Inst> insts, int startIdx) {
        List<FunctionSsa.Inst> run = new ArrayList<>();
        long expectedSlot = Long.MIN_VALUE;
        for (int i = startIdx; i < insts.size(); i++) {
            var inst = insts.get(i);
            if (inst.kind != FunctionSsa.Kind.STORE || inst.bits != 8 || inst.args.length != 2) break;
            var addr = ssa.all.get(inst.args[0]);
            var val = ssa.all.get(inst.args[1]);
            if (addr.kind != FunctionSsa.Kind.STACK_ADDR || val.kind != FunctionSsa.Kind.CONST) break;
            if (localNames.containsKey(Effects.slotName(addr.imm))) break;
            if (run.isEmpty()) {
                expectedSlot = addr.imm;
            } else if (addr.imm != expectedSlot || independentlyEscaped.contains(addr.imm)) {
                break;
            }
            run.add(inst);
            expectedSlot++;
        }
        return run;
    }

    private BitSet computeReachableFromEntry() {
        BitSet reach = new BitSet();
        if (ssa.blocks.isEmpty()) return reach;
        ArrayDeque<Integer> q = new ArrayDeque<>();
        reach.set(0);
        q.add(0);
        while (!q.isEmpty()) {
            int bi = q.poll();
            var term = findTerminator(ssa.blocks.get(bi));
            if (term == null) continue;
            if (term.kind == FunctionSsa.Kind.BR && term.targetTrue >= 0 && term.targetTrue < ssa.blocks.size() && !reach.get(term.targetTrue)) {
                reach.set(term.targetTrue); q.add(term.targetTrue);
            } else if (term.kind == FunctionSsa.Kind.COND_BR) {
                if (term.targetTrue >= 0 && term.targetTrue < ssa.blocks.size() && !reach.get(term.targetTrue)) {
                    reach.set(term.targetTrue); q.add(term.targetTrue);
                }
                if (term.targetFalse >= 0 && term.targetFalse < ssa.blocks.size() && !reach.get(term.targetFalse)) {
                    reach.set(term.targetFalse); q.add(term.targetFalse);
                }
            } else if (term.kind == FunctionSsa.Kind.SWITCH) {
                if (term.switchTargets != null) {
                    for (int t : term.switchTargets) {
                        if (t >= 0 && t < ssa.blocks.size() && !reach.get(t)) { reach.set(t); q.add(t); }
                    }
                }
                if (term.targetFalse >= 0 && term.targetFalse < ssa.blocks.size() && !reach.get(term.targetFalse)) {
                    reach.set(term.targetFalse); q.add(term.targetFalse);
                }
            }
        }
        return reach;
    }

    private final Set<String> uncertainInputs = new LinkedHashSet<>();

    private FunctionC.Result run() {
        long entry = ssa.entryRva;
        BitSet reachableFromEntry = computeReachableFromEntry();
        emitRegion(0, -1, "    ", -1, -1, 0);
        for (int i = 0; i < ssa.blocks.size(); i++) {
            if (!emitted.get(i) && (reachableFromEntry.get(i) || usedLabels.get(i))
                    && !(inlinedReturnBlocks.get(i) && !usedLabels.get(i))) {
                emitRegion(i, -1, "    ", -1, -1, 0);
            }
        }

        List<FunctionC.Row> labeled = new ArrayList<>(body.size() + usedLabels.cardinality());
        Map<Integer, List<Integer>> insertAt = new HashMap<>();
        for (int i = usedLabels.nextSetBit(0); i >= 0; i = usedLabels.nextSetBit(i + 1)) {
            Integer pos = blockHeaderIndex.get(i);
            if (pos != null) insertAt.computeIfAbsent(pos, k -> new ArrayList<>()).add(i);
        }
        for (int idx = 0; idx < body.size(); idx++) {
            var lbls = insertAt.get(idx);
            if (lbls != null) {
                for (int bi : lbls) {
                    labeled.add(new FunctionC.Row(ssa.blocks.get(bi).startRva, "loc_%08X:".formatted(ssa.blocks.get(bi).startRva), false));
                }
            }
            labeled.add(body.get(idx));
        }

        // Fold trivial cross-block single-use `T vN = call(...); local_X = vN;` -> `local_X = call(...);`
        labeled = foldAdjacentTempAssigns(labeled);
        // Canonicalize clean induction `v = init; while (cond) { ...; v += k; }` -> `for (v = init; cond; v += k) {`
        labeled = canonicalizeForLoops(labeled);
        // SAILR / Hex-Rays CMAT_TRANS2 post-pass: collapse scoped backward `loc_X: ... goto loc_X;` into `while (1)` & prune dead labels!
        labeled = collapseBackwardGotosAndPruneLabels(labeled);
        // Annotate Windows x64 SEH __try / __except / __finally scope markers
        if (!sehScopes.isEmpty()) labeled = annotateSehScopes(labeled);

        // Exact C99 brace-scope analysis: keep in-scope declarations inline at first use; hoist ONLY cross-scope vars in program order!
        List<String> hoistedDecls = resolveC99Scopes(labeled);

        List<FunctionC.Row> out = new ArrayList<>();
        for (var log : ssa.passLog) out.add(new FunctionC.Row(entry, "// [OBSERVED] " + log, false));
        if (userSignature == null || userSignature.isBlank()) {
            String retDesc = switch (ssa.returnKind) {
                case VOID -> "void (no return register written across all exit paths)";
                case INT8 -> "uint8_t (al-only boolean/byte return)";
                case FLOAT32 -> "float (xmm0)";
                case FLOAT64 -> "double (xmm0)";
                case PAIR_128 -> "pair64_t {rax, rdx}";
                default -> ssa.ptrBits == 32 ? "uint32_t (eax)" : "uint64_t (rax)";
            };
            String extraPair = pairVarByCall.isEmpty() ? "" : " | pair64_t = inferred {rax, rdx} 128-bit call return";
            out.add(new FunctionC.Row(entry, "// [INFERRED] ABI return: " + retDesc + extraPair, false));
            if (ssa.selfAbi.known() && ssa.selfAbi.isUsercall()) {
                out.add(new FunctionC.Row(entry, "// [INFERRED] __usercall: "
                    + ssa.selfAbi.formatUsercallPrototype(ssa.functionName, ssa.ptrBits, ssa.sysV64), false));
            }
        }
        for (var note : ssa.detectedNotes) out.add(new FunctionC.Row(entry, "// [INFERRED] " + note, false));
        for (var sc : sehScopes) {
            String kind = sc.isFinally() ? "__finally" : "__except";
            out.add(new FunctionC.Row(entry, "// [OBSERVED] SEH __try [0x%08X..0x%08X) -> %s handler @ 0x%08X%s"
                .formatted(sc.beginRva(), sc.endRva(), kind, sc.handlerRva(),
                    sc.jumpTargetRva() != 0 ? " (target 0x%08X)".formatted(sc.jumpTargetRva()) : ""), false));
        }
        for (var e : inferredStructOffsets.entrySet()) {
            var offs = e.getValue();
            if (offs.size() >= 2 && !offs.containsKey(-1L)) {
                var desc = new ArrayList<String>();
                offs.forEach((off, fi) -> desc.add("+0x%x:%s".formatted(off, fi.type)));
                out.add(new FunctionC.Row(entry, "// [INFERRED] struct layout *" + e.getKey() + " { " + String.join(", ", desc) + " }", false));
            }
        }
        // Emit synthesized C99 typedef structs (nested inner structs BEFORE outer structs!)
        for (var st : nestedAutoStructs.values()) {
            for (String line : st.typedefCode.split("\n")) {
                out.add(new FunctionC.Row(entry, line, false));
            }
        }
        for (var st : autoStructs.values()) {
            for (String line : st.typedefCode.split("\n")) {
                out.add(new FunctionC.Row(entry, line, false));
            }
        }

        orderedParamMetas.clear();
        if (userSignature != null && !userSignature.isBlank()) {
            out.add(new FunctionC.Row(entry, userSignature.strip().replaceFirst("\\s*\\{?$", "") + " {", false));
            for (var ps : FunctionC.parseSignatureParams(userSignature)) {
                orderedParamMetas.add(new ParamMeta(ps.reg(), ps.type(), ps.name(),
                    ps.isCharPtr() ? "array_u8" : (ps.type().contains("*") ? "ptr" : "int"), 1, null));
            }
        } else {
            Set<String> liveParams = new HashSet<>();
            for (var inst : ssa.all) {
                if (!inst.dead && inst.kind == FunctionSsa.Kind.PARAM && useCounts[inst.id] > 0
                        && !"rsp".equals(inst.text)) {
                    liveParams.add(inst.text);
                }
            }
            List<String> orderedRegs = new ArrayList<>();
            boolean win64 = image.bits()==64 && image.isa()==Image.Isa.X86
                && image.format()!=Image.Format.ELF && image.format()!=Image.Format.MACHO;
            boolean sysV64 = FunctionSsa.isSysV64(image);
            for (var r : ssa.liveInRegs) {
                if (!liveParams.contains(r) || orderedRegs.contains(r)) continue;
                if (win64 && win64ParamOrder(r) > 8) uncertainInputs.add(r);
                else if (sysV64 && sysV64ParamOrder(r) > 10) uncertainInputs.add(r);
                else orderedRegs.add(r);
            }
            if ((win64 || sysV64) && liveParams.contains("rbp")) uncertainInputs.add("rbp");
            // Enforce canonical ABI slot alignment: if slot K is used, ensure slots 0..K-1 exist!
            int maxSlot = -1;
            Set<Integer> presentSlots = new HashSet<>();
            int maxAlignSlot = sysV64 ? 11 : 9;
            for (var r : orderedRegs) {
                int sl = sysV64 ? sysV64ParamOrder(r) : win64ParamOrder(r);
                if (sl < maxAlignSlot) { presentSlots.add(sl); maxSlot = Math.max(maxSlot, sl); }
            }
            String[] slotDefaults = sysV64
                ? new String[]{"rdi", "rsi", "rdx", "rcx", "r8", "r9", "arg7", "arg8", "arg9", "arg10", "arg11"}
                : new String[]{"rcx", "rdx", "r8", "r9", "arg5", "arg6", "arg7", "arg8", "arg9"};
            for (int sl = 0; sl < maxSlot; sl++) {
                if ((win64 || sysV64) && !presentSlots.contains(sl)) {
                    orderedRegs.add(slotDefaults[sl]);
                    out.add(new FunctionC.Row(entry, "// [INFERRED] ABI slot "+(sl+1)+
                        " ("+slotDefaults[sl]+"): position reserved, no direct use",false));
                }
            }
            orderedRegs.sort(Comparator.comparingInt(r -> ssa.ptrBits == 32 ? x86ParamOrder(r)
                : (sysV64 ? sysV64ParamOrder(r) : win64ParamOrder(r))));
            List<String> params = new ArrayList<>();
            String defScalar = ssa.ptrBits == 32 ? "uint32_t" : "uint64_t";
            for (var p : orderedRegs) {
                if (paramMap.containsKey(p)) {
                    var ps = paramMap.get(p);
                    params.add(ps.type() + " " + ps.name());
                    orderedParamMetas.add(new ParamMeta(p, ps.type(), ps.name(), "ptr", 1, null));
                } else {
                    String ty = inferredParamTypes.getOrDefault(p, defScalar);
                    params.add(ty.endsWith("*") ? (ty + p) : (ty + " " + p));
                    AutoStruct st = autoStructs.get(p);
                    String kind = st != null ? "struct_ptr"
                        : ty.equals("float") ? "float"
                        : ty.equals("double") ? "double"
                        : ty.equals("uint32_t *") ? "array_u32"
                        : ty.equals("uint8_t *") ? "array_u8"
                        : ty.endsWith("*") ? "ptr" : "int";
                    orderedParamMetas.add(new ParamMeta(p, ty, p, kind, paramElemBytes.getOrDefault(p, 0), st));
                }
            }
            String pStr = params.isEmpty() ? "void" : String.join(", ", params);
            String retType = inferFunctionReturnType();
            out.add(new FunctionC.Row(entry, retType + ssa.functionName + "(" + pStr + ") {", false));
            String abiTag = sysV64 ? "SysV AMD64" : "Win64";
            for (String reg : uncertainInputs) {
                String type=inferredParamTypes.getOrDefault(reg,"uint64_t");
                out.add(new FunctionC.Row(entry,"    "+type+" "+reg+
                    " = OMB_UNKNOWN(\""+reg+"\"); /* entry register, not a "+abiTag+" argument */",false));
            }
        }

        // Assemble ALL stack variable declarations + Out-of-SSA PHI declarations + hoisted cross-block SSA vars
        TreeSet<Long> allDeclaredSlots = new TreeSet<>();
        allDeclaredSlots.addAll(scalarSlotBits.keySet());
        allDeclaredSlots.addAll(arraySlotLens.keySet());
        allDeclaredSlots.addAll(addressOnlySlots);

        TreeSet<Long> allObservedSlots = new TreeSet<>(ssa.stackSlots);
        allObservedSlots.addAll(allDeclaredSlots);

        List<String> slotNames = new ArrayList<>();
        int declCount = 0;
        for (long slot : allDeclaredSlots) {
            String canon = Effects.slotName(slot);
            slotNames.add(canon);
            String name = localNames.getOrDefault(canon, canon);
            String userTy = localTypes.get(canon);
            if (!forCompile && userTy != null && !userTy.isBlank()) {
                out.add(new FunctionC.Row(entry, "    " + formatLocalDecl(userTy, name) + "; /* user type */", false));
            } else if (arraySlotLens.containsKey(slot)) {
                out.add(new FunctionC.Row(entry, "    uint8_t " + name + "[" + arraySlotLens.get(slot) + "];", false));
            } else if (scalarSlotBits.containsKey(slot)) {
                int sb = scalarSlotBits.get(slot);
                boolean isF = scalarSlotFloat.getOrDefault(slot, false);
                if (sb == 128 && !isF) {
                    out.add(new FunctionC.Row(entry, "    uint8_t " + name + "[16];", false));
                } else {
                    out.add(new FunctionC.Row(entry, "    " + cType(sb, isF) + " " + name + ";", false));
                }
            } else {
                Long next = allObservedSlots.higher(slot);
                long estSize = (next != null && next - slot > 0 && next - slot <= 0x100) ? (next - slot) : 24;
                out.add(new FunctionC.Row(entry, "    uint8_t " + name + "[0x" + Long.toHexString(estSize) + "]; /* inferred stack object */", false));
            }
            declCount++;
        }
        livePhis.sort(Comparator.comparingInt(p -> p.id));
        for (var phi : livePhis) {
            String pt = ssaPtrType.get(phi.id);
            String decl = pt != null ? (pt.endsWith("*") ? pt + "v" + phi.id : pt + " v" + phi.id)
                : cType(phi.bits, phi.isFloat) + " v" + phi.id;
            out.add(new FunctionC.Row(entry, "    " + decl + ";", false));
            declCount++;
        }
        for (String hDecl : hoistedDecls) {
            out.add(new FunctionC.Row(entry, "    " + hDecl + ";", false));
            declCount++;
        }
        // If MSVC /GS stack cookie or raw stack access still references `rsp`, provide a valid local frame anchor!
        boolean usesRawRsp = labeled.stream().anyMatch(r -> java.util.regex.Pattern.compile("\\brsp\\b").matcher(r.text()).find());
        if (usesRawRsp) {
            long frameBytes = Math.max(0x100L, ssa.stackHighWaterMark + 0x80L);
            out.add(new FunctionC.Row(entry, "    uint8_t _stack_frame[0x" + Long.toHexString(frameBytes) + "] = { 0 }; /* /GS cookie / stack anchor */", false));
            out.add(new FunctionC.Row(entry, "    uintptr_t rsp = (uintptr_t)_stack_frame;", false));
            declCount += 2;
        }
        for (String flag : new String[]{"CF", "ZF", "SF", "OF", "PF"}) {
            var pat = java.util.regex.Pattern.compile("\\b" + flag + "\\b");
            if (labeled.stream().anyMatch(r -> pat.matcher(r.text()).find())) {
                out.add(new FunctionC.Row(entry, "    uint8_t " + flag + " = 0; /* x86 EFLAGS." + flag + " */", false));
                declCount++;
            }
        }
        if (declCount > 0) out.add(new FunctionC.Row(entry, "", false));

        out.addAll(labeled);
        long endRva = ssa.blocks.isEmpty() ? entry : flow.blocks().getLast().tail().rva();
        out.add(new FunctionC.Row(endRva, "}", false));
        int asmCount = (int) out.stream().filter(FunctionC.Row::raw).count();
        int totalInsns = flow.blocks().stream().mapToInt(b -> b.lines().size()).sum();
        return new FunctionC.Result(List.copyOf(out), asmCount, totalInsns, slotNames.size(), List.copyOf(slotNames));
    }

    /** Collapse adjacent `T vN = expr; target = vN;` when `vN` is used nowhere else in the emitted body. */
    private static List<FunctionC.Row> foldAdjacentTempAssigns(List<FunctionC.Row> rows) {
        var declPat = java.util.regex.Pattern.compile("^(\\s*)(?:uint\\d+_t|int\\d+_t|float|double|bool)\\s+(v\\d+)\\s*=\\s*(.+);$");
        var copyPat = java.util.regex.Pattern.compile("^(\\s*)([A-Za-z_]\\w*)\\s*=\\s*(v\\d+);$");
        String fullText = String.join("\n", rows.stream().map(FunctionC.Row::text).toList());
        List<FunctionC.Row> out = new ArrayList<>(rows.size());
        for (int i = 0; i < rows.size(); i++) {
            if (i + 1 < rows.size()) {
                var m1 = declPat.matcher(rows.get(i).text());
                var m2 = copyPat.matcher(rows.get(i + 1).text());
                if (m1.matches() && m2.matches() && m1.group(1).equals(m2.group(1)) && m1.group(2).equals(m2.group(3))) {
                    String tmp = m1.group(2);
                    // Count total occurrences of tmp across entire function; 2 = only this def + next-line copy!
                    var om = java.util.regex.Pattern.compile("\\b" + tmp + "\\b").matcher(fullText);
                    int occ = 0;
                    while (om.find()) occ++;
                    if (occ == 2) {
                        out.add(new FunctionC.Row(rows.get(i).address(),
                            m1.group(1) + m2.group(2) + " = " + m1.group(3) + ";", false));
                        i++;
                        continue;
                    }
                }
            }
            out.add(rows.get(i));
        }
        return out;
    }

    /**
     * Exact C99 `{ ... }` scope verifier:
     * Keeps all in-scope `vN` / `rN` declarations cleanly inline at their definition, and hoists ONLY
     * variables referenced outside their defining brace scope (in deterministic top-to-bottom program order).
     */
    private static List<String> resolveC99Scopes(List<FunctionC.Row> rows) {
        var inlineDecl = java.util.regex.Pattern.compile(
            "^(\\s*)((?:uint\\d+_t|int\\d+_t|char|size_t|float|double|bool|pair64_t|void|auto_\\w+_t)\\s*\\*?)\\s*([vpr]\\d+)\\s*=(.*)$");
        var varRef = java.util.regex.Pattern.compile("\\b([vpr]\\d+)\\b");

        record DeclSite(int lineIdx, String indent, String declType, String name, String rhs, int scopeId) {}
        Map<String, DeclSite> decls = new LinkedHashMap<>();
        List<Set<Integer>> activeScopesPerLine = new ArrayList<>(rows.size());
        ArrayDeque<Integer> stack = new ArrayDeque<>();
        int nextScope = 0;
        stack.push(0);

        for (int i = 0; i < rows.size(); i++) {
            String t = rows.get(i).text().trim();
            if (t.startsWith("}") && stack.size() > 1) stack.pop();
            activeScopesPerLine.add(new HashSet<>(stack));
            int curScope = stack.peek();

            var dm = inlineDecl.matcher(rows.get(i).text());
            if (dm.matches()) {
                String ty = dm.group(2).trim();
                String nm = dm.group(3);
                decls.putIfAbsent(nm, new DeclSite(i, dm.group(1), ty, nm, dm.group(4), curScope));
            }
            if (t.endsWith("{")) stack.push(++nextScope);
        }

        // Check if any use of an inline-declared var occurs outside its defining `{}` scope or before its declaration
        Set<String> needHoist = new LinkedHashSet<>();
        for (int i = 0; i < rows.size(); i++) {
            String text = rows.get(i).text();
            var rm = varRef.matcher(text);
            while (rm.find()) {
                String nm = rm.group(1);
                DeclSite ds = decls.get(nm);
                if (ds == null || i == ds.lineIdx) continue;
                if (i < ds.lineIdx || !activeScopesPerLine.get(i).contains(ds.scopeId)) {
                    needHoist.add(nm);
                }
            }
        }

        List<String> hoisted = new ArrayList<>();
        for (var ds : decls.values()) {
            if (!needHoist.contains(ds.name)) continue;
            String decl = ds.declType.endsWith("*") ? (ds.declType + ds.name) : (ds.declType + " " + ds.name);
            hoisted.add(decl);
            rows.set(ds.lineIdx, new FunctionC.Row(rows.get(ds.lineIdx).address(),
                ds.indent + ds.name + " =" + ds.rhs, rows.get(ds.lineIdx).raw()));
        }
        return hoisted;
    }

    private void recordGlobalSpec(String name, long rva) {
        if (referencedGlobals.containsKey(name)) return;
        boolean isFn = image.at(rva) != null && symbols.isFunction(rva);
        byte[] init = new byte[0];
        if (!isFn) {
            var sec = image.sectionAt(rva);
            if (sec != null) {
                int raw = image.rawOffset(rva, 1);
                if (raw >= 0) {
                    int maxLen = Math.min(4096, Math.max(1, (sec.rawOffset() + sec.rawSize()) - raw));
                    maxLen = Math.min(maxLen, image.data().length - raw);
                    if (maxLen > 0) init = Arrays.copyOfRange(image.data(), raw, raw + maxLen);
                }
            }
        }
        referencedGlobals.put(name, new GlobalSpec(name, rva, isFn, init));
    }

    private CompilableUnit buildCompilableUnit(FunctionC.Result ui) {
        var clean = new StringBuilder();
        clean.append("#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n#include <math.h>\n\n");
        clean.append("int _fltused = 1;\n");
        clean.append("typedef struct { uint64_t rax; uint64_t rdx; } pair64_t;\n");
        clean.append("static inline uint64_t rotl(uint64_t v, uint64_t s) { s &= 63; return (v << s) | (v >> ((64 - s) & 63)); }\n");
        clean.append("static inline uint64_t rotr(uint64_t v, uint64_t s) { s &= 63; return (v >> s) | (v << ((64 - s) & 63)); }\n");
        clean.append("static inline uint64_t bswap(uint64_t v) { return __builtin_bswap64(v); }\n");
        clean.append("static inline uint64_t omb_bsr(uint64_t v) { return v ? (63u - (uint64_t)__builtin_clzll(v)) : 0u; }\n");
        clean.append("static inline uint64_t omb_bsf(uint64_t v) { return v ? (uint64_t)__builtin_ctzll(v) : 0u; }\n");
        clean.append("static inline uint64_t omb_popcnt(uint64_t v) { return (uint64_t)__builtin_popcountll(v); }\n");
        clean.append("static inline uint64_t omb_tzcnt(uint64_t v, unsigned w) { return v ? (uint64_t)__builtin_ctzll(v) : (uint64_t)w; }\n");
        clean.append("static inline uint64_t omb_lzcnt(uint64_t v, unsigned w) { return v ? (uint64_t)(__builtin_clzll(v) - (64 - (int)w)) : (uint64_t)w; }\n\n");

        boolean hasAsm = ui.missing() > 0;
        List<CallSpec> callList = new ArrayList<>(externalCalls.values());
        List<GlobalSpec> globalList = new ArrayList<>(referencedGlobals.values());

        // Splice UI rows first so we know exact emitted calls/traps/memcpy usage (ignoring dead unreachable blocks!)
        String exportedName = ssa.functionName;
        var bodyLines = new StringBuilder();
        var harnessBodyLines = new StringBuilder();
        boolean exported = false;
        var defPat = java.util.regex.Pattern.compile("^(?:[A-Za-z_][\\w\\s*]+?)\\b([A-Za-z_]\\w*)\\s*\\([^;]*\\)\\s*\\{$");
        for (var r : ui.rows()) {
            String t = r.text();
            if (!exported && !t.startsWith("//") && !t.startsWith("typedef") && !t.startsWith("    ")
                    && !t.startsWith("}")) {
                var dm = defPat.matcher(t.trim());
                if (dm.matches()) {
                    exportedName = dm.group(1);
                    bodyLines.append("__declspec(dllexport) ").append(t).append('\n');
                    harnessBodyLines.append(t).append('\n');
                    exported = true;
                    continue;
                }
            }
            bodyLines.append(t).append('\n');
            harnessBodyLines.append(t).append('\n');
        }
        boolean hasTrap = bodyLines.indexOf("__builtin_trap()") >= 0;

        if (bodyLines.indexOf("memcpy(") >= 0) {
            clean.append("extern void *memcpy(void *, const void *, size_t);\n");
        }
        if (bodyLines.indexOf("memset(") >= 0) {
            clean.append("extern void *memset(void *, int, size_t);\n");
        }
        if (bodyLines.indexOf("__readgsqword(") >= 0) {
            clean.append("extern unsigned long long __readgsqword(unsigned long);\n");
        }
        if (bodyLines.indexOf("__readfsqword(") >= 0) {
            clean.append("extern unsigned long long __readfsqword(unsigned long);\n");
        }
        if (bodyLines.indexOf("__readfsdword(") >= 0) {
            clean.append("extern unsigned int __readfsdword(unsigned long);\n");
        }
        if (bodyLines.indexOf("_mm_getcsr(") >= 0) {
            clean.append("extern unsigned int _mm_getcsr(void);\n");
        }
        if (bodyLines.indexOf("_mm_setcsr(") >= 0) {
            clean.append("extern void _mm_setcsr(unsigned int);\n");
        }
        if (bodyLines.indexOf("__rdtsc(") >= 0) {
            clean.append("extern unsigned long long __rdtsc(void);\n");
        }
        if (java.util.regex.Pattern.compile("\\bCF\\b").matcher(bodyLines).find()
                && bodyLines.indexOf("uint8_t CF = 0;") < 0) {
            clean.append("static const uint64_t CF = 0;\n");
        }
        for (var g : globalList) {
            clean.append("extern uint8_t ").append(g.name).append("[];\n");
        }
        for (var c : callList) {
            clean.append("extern ").append(c.retType).append(' ').append(c.name).append("();\n");
        }
        if (!globalList.isEmpty() || !callList.isEmpty() || bodyLines.indexOf("memcpy(") >= 0) clean.append('\n');
        clean.append(bodyLines);

        // Build full standalone CRT + SEH verification harness (embedded .rdata/.data globals + call-oracle stubs!)
        var harness = new StringBuilder();
        harness.append("#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n#include <string.h>\n#include <math.h>\n\n");
        harness.append("typedef struct { uint64_t rax; uint64_t rdx; } pair64_t;\n");
        harness.append("static inline uint64_t rotl(uint64_t v, uint64_t s) { s &= 63; return (v << s) | (v >> ((64 - s) & 63)); }\n");
        harness.append("static inline uint64_t rotr(uint64_t v, uint64_t s) { s &= 63; return (v >> s) | (v << ((64 - s) & 63)); }\n");
        harness.append("static inline uint64_t bswap(uint64_t v) { return __builtin_bswap64(v); }\n");
        harness.append("static inline uint64_t omb_bsr(uint64_t v) { return v ? (63u - (uint64_t)__builtin_clzll(v)) : 0u; }\n");
        harness.append("static inline uint64_t omb_bsf(uint64_t v) { return v ? (uint64_t)__builtin_ctzll(v) : 0u; }\n");
        harness.append("static inline uint64_t omb_popcnt(uint64_t v) { return (uint64_t)__builtin_popcountll(v); }\n");
        harness.append("static inline uint64_t omb_tzcnt(uint64_t v, unsigned w) { return v ? (uint64_t)__builtin_ctzll(v) : (uint64_t)w; }\n");
        harness.append("static inline uint64_t omb_lzcnt(uint64_t v, unsigned w) { return v ? (uint64_t)(__builtin_clzll(v) - (64 - (int)w)) : (uint64_t)w; }\n");
        harness.append("static inline uint64_t omb_f32_bits(float f) { union { float f; uint32_t u; } x; x.f = f; return (uint64_t)x.u; }\n");
        harness.append("static inline uint64_t omb_f64_bits(double d) { union { double d; uint64_t u; } x; x.d = d; return x.u; }\n");
        harness.append("static inline float omb_bits_f32(uint64_t u) { union { float f; uint32_t u; } x; x.u = (uint32_t)u; return x.f; }\n");
        harness.append("static inline double omb_bits_f64(uint64_t u) { union { double d; uint64_t u; } x; x.u = u; return x.d; }\n\n");

        // Embed real initial PE bytes for all referenced .rdata/.data globals & reset helper for mutable .data globals!
        for (var g : globalList) {
            if (g.isFuncPtr || g.initBytes.length == 0) {
                harness.append("static uint8_t ").append(g.name).append("[16] = { 0 };\n");
            } else {
                harness.append("static const uint8_t ").append(g.name).append("_init[").append(g.initBytes.length).append("] = { ");
                for (int bi = 0; bi < g.initBytes.length; bi++) {
                    if (bi > 0) harness.append(',');
                    if (bi % 24 == 0 && bi > 0) harness.append("\n    ");
                    harness.append("0x%02x".formatted(g.initBytes[bi] & 0xff));
                }
                harness.append(" };\n");
                harness.append("static uint8_t ").append(g.name).append('[').append(g.initBytes.length).append("];\n");
            }
        }
        harness.append("static void omb_reset_globals(void) {\n");
        for (var g : globalList) {
            if (g.isFuncPtr || g.initBytes.length == 0) {
                harness.append("    memset(").append(g.name).append(", 0, sizeof(").append(g.name).append("));\n");
            } else {
                harness.append("    memcpy(").append(g.name).append(", ").append(g.name).append("_init, sizeof(").append(g.name).append("));\n");
            }
        }
        harness.append("}\n");
        harness.append("static const char g_omb_rodata_anchor[] = \"OMB_RODATA_ANCHOR\";\n\n");

        // Call-Oracle ring buffer & deterministic return feed (for functions that call external/sub functions!)
        if (!callList.isEmpty()) {
            harness.append("typedef struct {\n");
            harness.append("    uint32_t callee_id;\n");
            harness.append("    uint32_t argc;\n");
            harness.append("    uint64_t args[8];\n");
            harness.append("    uint32_t arg_kind[8];\n");
            harness.append("    uint32_t sym_id[8];\n");
            harness.append("    uint8_t  mem_snap[8][32];\n");
            harness.append("    uint32_t mem_len[8];\n");
            harness.append("} omb_trace_entry_t;\n");
            harness.append("static omb_trace_entry_t g_omb_trace[256];\n");
            harness.append("static uint32_t g_omb_trace_len = 0;\n");
            harness.append("static uint64_t g_omb_oracle_rax[256];\n");
            harness.append("static uint64_t g_omb_oracle_rdx[256];\n");
            harness.append("static uint8_t g_omb_oracle_mem[64][512];\n");
            harness.append("static uint32_t g_omb_oracle_idx = 0;\n");
            harness.append("static uint32_t g_omb_oracle_len = 0;\n");
            harness.append("static uint32_t g_omb_oracle_seed = 0;\n");
            harness.append("static uintptr_t g_omb_sym_addrs[").append(Math.max(1, globalList.size())).append("];\n");
            harness.append("static uint32_t g_omb_sym_count = ").append(globalList.size()).append(";\n\n");

            harness.append("static void omb_oracle_reset(const uint64_t *rax_in, const uint64_t *rdx_in, uint32_t count, uint32_t seed) {\n");
            harness.append("    g_omb_trace_len = 0; g_omb_oracle_idx = 0; g_omb_oracle_seed = seed;\n");
            harness.append("    g_omb_oracle_len = count > 256 ? 256 : count;\n");
            harness.append("    for (uint32_t i = 0; i < g_omb_oracle_len; i++) { g_omb_oracle_rax[i] = rax_in[i]; g_omb_oracle_rdx[i] = rdx_in[i]; }\n");
            harness.append("    for (uint32_t s = 0; s < 64; s++) {\n");
            harness.append("        for (uint32_t b = 0; b < 512; b++) g_omb_oracle_mem[s][b] = (uint8_t)(((seed * 37u + s * 13u + b * 7u) ^ 0x5Au) & 0xFFu);\n");
            harness.append("        uint16_t subsys = (uint16_t)(seed % 4u); memcpy(&g_omb_oracle_mem[s][0x5c], &subsys, 2);\n");
            harness.append("        uint32_t chars = (seed & 1u) ? 0xC0000000u : 0x40000000u; memcpy(&g_omb_oracle_mem[s][0x24], &chars, 4);\n");
            harness.append("    }\n");
            for (int si = 0; si < globalList.size(); si++) {
                harness.append("    g_omb_sym_addrs[").append(si).append("] = (uintptr_t)&").append(globalList.get(si).name).append(";\n");
            }
            harness.append("}\n");
            harness.append("static uint32_t omb_trace_count(void) { return g_omb_trace_len; }\n");
            harness.append("static const void *omb_trace_data(void) { return (const void *)g_omb_trace; }\n\n");

            harness.append("static pair64_t omb_record_call(uint32_t cid, uint32_t argc, const uint64_t *av, uint32_t ret_ptr) {\n");
            harness.append("    volatile uint8_t stack_anchor = 0;\n");
            harness.append("    uintptr_t sp_lo = (uintptr_t)&stack_anchor;\n");
            harness.append("    uintptr_t ro_base = (uintptr_t)g_omb_rodata_anchor;\n");
            harness.append("    if (g_omb_trace_len < 256) {\n");
            harness.append("        omb_trace_entry_t *e = &g_omb_trace[g_omb_trace_len++];\n");
            harness.append("        e->callee_id = cid; e->argc = argc;\n");
            harness.append("        for (uint32_t j = 0; j < 8; j++) {\n");
            harness.append("            uint64_t v = j < argc ? av[j] : 0;\n");
            harness.append("            e->args[j] = v; e->arg_kind[j] = 0; e->sym_id[j] = 0; e->mem_len[j] = 0;\n");
            harness.append("            for (uint32_t b = 0; b < 32; b++) e->mem_snap[j][b] = 0;\n");
            harness.append("            if (j >= argc) continue;\n");
            harness.append("            for (uint32_t s = 0; s < g_omb_sym_count; s++) {\n");
            harness.append("                if (v == (uint64_t)g_omb_sym_addrs[s]) { e->arg_kind[j] = 1; e->sym_id[j] = s; break; }\n");
            harness.append("            }\n");
            harness.append("            if (e->arg_kind[j] != 0) continue;\n");
            harness.append("            for (uint32_t s = 0; s < 64; s++) {\n");
            harness.append("                if (v == (uint64_t)(uintptr_t)&g_omb_oracle_mem[s][0]) { e->arg_kind[j] = 4; e->sym_id[j] = s; break; }\n");
            harness.append("            }\n");
            harness.append("            if (e->arg_kind[j] != 0) continue;\n");
            harness.append("            if (v > (uint64_t)sp_lo && v < (uint64_t)(sp_lo + 0x4000)) {\n");
            harness.append("                e->arg_kind[j] = 2; e->mem_len[j] = 32;\n");
            harness.append("                const uint8_t *p = (const uint8_t *)(uintptr_t)v;\n");
            harness.append("                for (uint32_t b = 0; b < 32; b++) e->mem_snap[j][b] = p[b];\n");
            harness.append("            } else if (j + 1 < argc && av[j + 1] >= 1 && av[j + 1] <= 256) {\n");
            harness.append("                uintptr_t pv = (uintptr_t)v;\n");
            harness.append("                uintptr_t diff = pv > ro_base ? (pv - ro_base) : (ro_base - pv);\n");
            harness.append("                if (diff < 0x40000) {\n");
            harness.append("                    uint32_t sl = (uint32_t)(av[j + 1] > 32 ? 32 : av[j + 1]);\n");
            harness.append("                    e->arg_kind[j] = 3; e->mem_len[j] = sl;\n");
            harness.append("                    const uint8_t *p = (const uint8_t *)pv;\n");
            harness.append("                    for (uint32_t b = 0; b < sl; b++) e->mem_snap[j][b] = p[b];\n");
            harness.append("                }\n");
            harness.append("            }\n");
            harness.append("        }\n");
            harness.append("    }\n");
            harness.append("    uint32_t oi = g_omb_oracle_idx++;\n");
            harness.append("    uint64_t rv = oi < g_omb_oracle_len ? g_omb_oracle_rax[oi] : 0;\n");
            harness.append("    uint64_t rdv = oi < g_omb_oracle_len ? g_omb_oracle_rdx[oi] : 0;\n");
            harness.append("    if (ret_ptr && rv != 0) {\n");
            harness.append("        if ((g_omb_oracle_seed % 3u) == 1u && (oi & 1u) == 1u) rv = 0;\n");
            harness.append("        else rv = (uint64_t)(uintptr_t)&g_omb_oracle_mem[oi & 63u][0];\n");
            harness.append("    }\n");
            harness.append("    pair64_t r = { rv, rdv };\n");
            harness.append("    return r;\n}\n\n");

            for (int ci = 0; ci < callList.size(); ci++) {
                var c = callList.get(ci);
                int ac = Math.min(8, c.argCount);
                String stubFn = "__omb_stub_" + c.name;
                harness.append("static ").append(c.retType).append(' ').append(stubFn).append('(');
                if (ac == 0) harness.append("void");
                else {
                    for (int k = 0; k < ac; k++) {
                        if (k > 0) harness.append(", ");
                        harness.append("uint64_t a").append(k);
                    }
                }
                harness.append(") {\n    uint64_t av[8] = { ");
                for (int k = 0; k < 8; k++) {
                    if (k > 0) harness.append(", ");
                    harness.append(k < ac ? "a" + k : "0");
                }
                harness.append(" };\n    pair64_t r = omb_record_call(").append(ci).append(", ").append(ac)
                    .append(", av, ").append(c.returnsPtr ? 1 : 0).append(");\n");
                if (c.retType.equals("void")) harness.append("    (void)r;\n");
                else if (c.retType.equals("pair64_t")) harness.append("    return r;\n");
                else if (c.retType.equals("float")) harness.append("    return omb_bits_f32(r.rax);\n");
                else if (c.retType.equals("double")) harness.append("    return omb_bits_f64(r.rax);\n");
                else harness.append("    return (").append(c.retType).append(")r.rax;\n");
                harness.append("}\n");

                // Type-erasing C99 macro so pointers, string literals, ints, and floats all pass cleanly without warnings!
                harness.append("#define ").append(c.name).append('(');
                for (int k = 0; k < ac; k++) { if (k > 0) harness.append(", "); harness.append("_a").append(k); }
                harness.append(") ").append(stubFn).append('(');
                for (int k = 0; k < ac; k++) {
                    if (k > 0) harness.append(", ");
                    int fb = (c.floatArgBits != null && k < c.floatArgBits.length) ? c.floatArgBits[k] : 0;
                    if (fb == 32) harness.append("omb_f32_bits(_a").append(k).append(')');
                    else if (fb == 64) harness.append("omb_f64_bits(_a").append(k).append(')');
                    else harness.append("(uint64_t)(uintptr_t)(_a").append(k).append(')');
                }
                harness.append(")\n");
            }
            harness.append('\n');
        }
        if ("main".equals(exportedName)) harness.append("#define main __omb_target_main\n");
        harness.append(harnessBodyLines);
        if ("main".equals(exportedName)) harness.append("#undef main\n");
        for (var c : callList) {
            harness.append("#undef ").append(c.name).append('\n');
        }

        boolean dynOk = uncertainInputs.isEmpty() && !hasAsm && !hasTrap && orderedParamMetas.size() <= 8;
        String note = dynOk
            ? (!callList.isEmpty() ? "call-oracle + trace verification (" + callList.size() + " callees)"
                : (!globalList.isEmpty() ? "embedded PE globals + native execution (" + globalList.size() + " globals)"
                    : "pure native execution (" + orderedParamMetas.size() + " params)"))
            : !uncertainInputs.isEmpty() ? "unresolved inputs: "+String.join(", ",uncertainInputs)
            : hasAsm ? "contains unlifted __asm"
            : hasTrap ? "contains trap"
            : orderedParamMetas.size() > 8 ? "more than 8 parameters"
            : "128-bit pair64_t top-level return";
        Map<Long, Integer> slotSizes = new LinkedHashMap<>();
        for (var e : arraySlotLens.entrySet()) slotSizes.put(e.getKey(), e.getValue());
        for (var e : scalarSlotBits.entrySet()) slotSizes.putIfAbsent(e.getKey(), Math.max(1, e.getValue() / 8));
        return new CompilableUnit(exportedName, clean.toString(), harness.toString(), List.copyOf(orderedParamMetas),
            ssa.returnKind, Map.copyOf(autoStructs), List.copyOf(callList), List.copyOf(globalList), Map.copyOf(slotSizes),
            !callList.isEmpty(), !globalList.isEmpty(), dynOk, note, ui);
    }

    private void emitRegion(int start, int stop, String pad, int loopHead, int loopExit, int depth) {
        int cur = start;
        int guard = ssa.blocks.size() + 4;
        while (cur >= 0 && cur < ssa.blocks.size() && cur != stop && !emitted.get(cur) && guard-- > 0) {
            cur = emitBlock(cur, stop, pad, loopHead, loopExit, depth);
        }
        if (cur >= 0 && cur < ssa.blocks.size() && cur != stop && emitted.get(cur)) {
            emitJump(cur, ssa.blocks.get(cur).startRva, pad, loopHead, loopExit);
        }
    }

    private boolean isUniqueLoopPreheader(int pred, int header, int stop, int loopHead, int loopExit) {
        if (header < 0 || header == stop || header == loopHead || header == loopExit) return false;
        BitSet lb = loops.get(header);
        if (lb == null || lb.get(pred)) return false;
        for (int p : predLists.get(header)) {
            if (p != pred && !lb.get(p)) return false;
        }
        return true;
    }

    private int emitBlock(int bi, int stop, String pad, int loopHead, int loopExit, int depth) {
        if (emitted.get(bi)) {
            emitJump(bi, ssa.blocks.get(bi).startRva, pad, loopHead, loopExit);
            return -1;
        }
        var blk = ssa.blocks.get(bi);
        FunctionSsa.Inst term = findTerminator(blk);

        // 1. Single-block self-loop (`do { ... } while (cond);`)
        if (term != null && term.kind == FunctionSsa.Kind.COND_BR && term.targetTrue == bi) {
            emitted.set(bi);
            blockHeaderIndex.put(bi, body.size());
            body.add(new FunctionC.Row(blk.startRva, pad + "do {", false));
            emitBlockBody(blk, pad + "    ", term);
            String condExpr = expr(term.args[0], term.rva, 0, 0);
            if (condClobberedByPhiCopies(term.args[0], bi)) {
                String cVar = "_c" + term.id;
                body.add(new FunctionC.Row(term.rva, pad + "    uint8_t " + cVar + " = (" + condExpr + ");", false));
                emitPhiCopies(bi, pad + "    ");
                body.add(new FunctionC.Row(term.rva, pad + "} while (" + cVar + ");", false));
            } else {
                emitPhiCopies(bi, pad + "    ");
                body.add(new FunctionC.Row(term.rva, pad + "} while (" + condExpr + ");", false));
            }
            return term.targetFalse;
        }

        // 2. Multi-block natural loop (`while (cond) { ... }` or bottom-tested `do { ... } while (cond);`)
        BitSet loopBody = (bi != loopHead && depth < 14) ? loops.get(bi) : null;
        if (loopBody != null) {
            // 2a. Top-tested `while` loop (with compound `while (A && B)` / `while (A || B)` condition folding!)
            if (term != null && term.kind == FunctionSsa.Kind.COND_BR) {
                CompoundCond cc = foldCompoundCond(bi, term, loopBody);
                int t = cc.trueTarget, f = cc.falseTarget;
                if (t >= 0 && f >= 0 && (loopBody.get(t) ^ loopBody.get(f))) {
                    int bodyStart = loopBody.get(t) ? t : f;
                    int exitBlk = loopBody.get(t) ? f : t;
                    String cond = cc.expr;
                    if (!loopBody.get(t)) cond = negateBoolExpr(cond);
                    emitted.set(bi);
                    for (int cb : cc.consumed) emitted.set(cb);
                    blockHeaderIndex.put(bi, body.size());
                    int preSize = body.size();
                    body.add(new FunctionC.Row(blk.startRva, pad + "while (" + cond + ") {", false));
                    int beforeBody = body.size();
                    emitBlockBody(blk, pad + "    ", term);
                    emitEdgePhiCopies(bi, bodyStart, pad + "    ");
                    if (body.size() > beforeBody) {
                        body.set(preSize, new FunctionC.Row(blk.startRva, pad + "while (1) {", false));
                        List<PhiCopy> exitPhis = edgePhiCopies(bi, exitBlk);
                        if (exitPhis.isEmpty()) {
                            body.add(new FunctionC.Row(term.rva, pad + "    if (" + negateBoolExpr(cond) + ") break;", false));
                        } else {
                            body.add(new FunctionC.Row(term.rva, pad + "    if (" + negateBoolExpr(cond) + ") {", false));
                            emitPhiCopyList(exitPhis, pad + "        ");
                            body.add(new FunctionC.Row(term.rva, pad + "        break;", false));
                            body.add(new FunctionC.Row(term.rva, pad + "    }", false));
                        }
                    }
                    emitRegion(bodyStart, exitBlk, pad + "    ", bi, exitBlk, depth + 1);
                    for (int lb = loopBody.nextSetBit(0); lb >= 0; lb = loopBody.nextSetBit(lb + 1)) {
                        if (!emitted.get(lb)) emitRegion(lb, exitBlk, pad + "    ", bi, exitBlk, depth + 1);
                    }
                    body.add(new FunctionC.Row(term.rva, pad + "}", false));
                    return exitBlk;
                }
            }

            // 2b. Bottom-tested multi-block natural loop (`do { ... } while (cond);`, supports `break;` and `continue;` back-edges!)
            int exitLatch = -1, exitLatchCount = 0;
            for (int lb = loopBody.nextSetBit(0); lb >= 0; lb = loopBody.nextSetBit(lb + 1)) {
                if (lb == bi || emitted.get(lb)) continue;
                var lt = findTerminator(ssa.blocks.get(lb));
                if (lt != null && lt.kind == FunctionSsa.Kind.COND_BR) {
                    boolean backT = lt.targetTrue == bi && lt.targetFalse >= 0 && !loopBody.get(lt.targetFalse);
                    boolean backF = lt.targetFalse == bi && lt.targetTrue >= 0 && !loopBody.get(lt.targetTrue);
                    if (backT || backF) { exitLatch = lb; exitLatchCount++; }
                }
            }
            if (exitLatchCount == 1 && exitLatch >= 0 && !emitted.get(exitLatch)) {
                var latchBlk = ssa.blocks.get(exitLatch);
                var latchTerm = findTerminator(latchBlk);
                boolean backOnTrue = latchTerm.targetTrue == bi && latchTerm.targetFalse >= 0 && !loopBody.get(latchTerm.targetFalse);
                int exitBlk = backOnTrue ? latchTerm.targetFalse : latchTerm.targetTrue;
                body.add(new FunctionC.Row(blk.startRva, pad + "do {", false));
                int next = emitBlockBodyAndTerm(bi, exitLatch, pad + "    ", bi, exitBlk, depth + 1);
                emitRegion(next, exitLatch, pad + "    ", bi, exitBlk, depth + 1);
                for (int lb = loopBody.nextSetBit(0); lb >= 0; lb = loopBody.nextSetBit(lb + 1)) {
                    if (lb != exitLatch && !emitted.get(lb)) {
                        emitRegion(lb, exitLatch, pad + "    ", bi, exitBlk, depth + 1);
                    }
                }
                if (!emitted.get(exitLatch)) {
                    emitted.set(exitLatch);
                    blockHeaderIndex.put(exitLatch, body.size());
                    emitBlockBody(latchBlk, pad + "    ", latchTerm);
                    String cond = expr(latchTerm.args[0], latchTerm.rva, 0, 0);
                    if (!backOnTrue) cond = FunctionC.negateCond(cond);
                    if (condClobberedByPhiCopies(latchTerm.args[0], exitLatch)) {
                        String cVar = "_c" + latchTerm.id;
                        body.add(new FunctionC.Row(latchTerm.rva, pad + "    uint8_t " + cVar + " = (" + cond + ");", false));
                        emitPhiCopies(exitLatch, pad + "    ");
                        body.add(new FunctionC.Row(latchTerm.rva, pad + "} while (" + cVar + ");", false));
                    } else {
                        emitPhiCopies(exitLatch, pad + "    ");
                        body.add(new FunctionC.Row(latchTerm.rva, pad + "} while (" + cond + ");", false));
                    }
                    return exitBlk;
                }
                String cond = expr(latchTerm.args[0], latchTerm.rva, 0, 0);
                if (!backOnTrue) cond = FunctionC.negateCond(cond);
                body.add(new FunctionC.Row(latchTerm.rva, pad + "} while (" + cond + ");", false));
                return exitBlk;
            }
        }

        return emitBlockBodyAndTerm(bi, stop, pad, loopHead, loopExit, depth);
    }

    private int emitBlockBodyAndTerm(int bi, int stop, String pad, int loopHead, int loopExit, int depth) {
        var blk = ssa.blocks.get(bi);
        FunctionSsa.Inst term = findTerminator(blk);
        emitted.set(bi);
        blockHeaderIndex.put(bi, body.size());
        pendingInlineRetCall = -1;
        emitBlockBody(blk, pad, term);
        if (term == null) {
            emitPhiCopies(bi, pad);
            return -1;
        }
        if (term.kind != FunctionSsa.Kind.COND_BR && term.kind != FunctionSsa.Kind.BR) {
            emitPhiCopies(bi, pad);
        }

        switch (term.kind) {
            case RET -> {
                if (term.args.length == 1) {
                    String retExpr = (pendingInlineRetCall == term.args[0])
                        ? formatCall(ssa.all.get(term.args[0]))
                        : expr(term.args[0], term.rva, 0, 0);
                    body.add(new FunctionC.Row(term.rva, pad + "return " + retExpr + ";", false));
                } else {
                    body.add(new FunctionC.Row(term.rva, pad + "return;", false));
                }
                pendingInlineRetCall = -1;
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
            case SWITCH -> {
                int merge = (bi < ipdom.length && ipdom[bi] >= 0 && ipdom[bi] < ssa.blocks.size()) ? ipdom[bi] : stop;
                String swExpr = term.args.length > 0 ? expr(term.args[0], term.rva, 0, 0) : term.text;
                Flow.SwitchMeta swMeta = flow.switchMeta().get(bi);
                if (swMeta != null && swMeta.caseBase() != 0 && !swExpr.contains("-")) {
                    body.add(new FunctionC.Row(term.rva, pad + "// switch pattern: " + swMeta.pattern()
                        + " (caseBase=0x" + Long.toHexString(swMeta.caseBase()) + ")", false));
                }
                body.add(new FunctionC.Row(term.rva, pad + "switch (" + swExpr + ") {", false));
                Set<Integer> doneTargets = new LinkedHashSet<>();
                if (swMeta != null && swMeta.caseValues().length > 0 && swMeta.caseValues().length == swMeta.targetBlocks().length) {
                    // Group identical case target blocks into clean fall-through case labels (`case 0x41: case 0x42:`)
                    Map<Integer, List<Integer>> byTarget = new LinkedHashMap<>();
                    for (int c = 0; c < swMeta.caseValues().length; c++) {
                        int tgt = swMeta.targetBlocks()[c];
                        if (tgt < 0 || tgt >= ssa.blocks.size()) continue;
                        byTarget.computeIfAbsent(tgt, k -> new ArrayList<>()).add(swMeta.caseValues()[c]);
                    }
                    for (var entrySw : byTarget.entrySet()) {
                        int tgt = entrySw.getKey();
                        for (int cv : entrySw.getValue()) {
                            String cLbl = (cv >= 0x20 && cv <= 0x7e && swMeta.caseBase() >= 0x20)
                                ? ("0x" + Integer.toHexString(cv) + " /* '" + (char) cv + "' */")
                                : (cv >= 10 || cv < 0 ? ("0x" + Integer.toHexString(cv)) : Integer.toString(cv));
                            body.add(new FunctionC.Row(term.rva, pad + "    case " + cLbl + ":", false));
                        }
                        if (!emitted.get(tgt) && predCount[tgt] == 1 && tgt != merge && depth < 12 && doneTargets.add(tgt)) {
                            emitRegion(tgt, merge, pad + "        ", loopHead, loopExit, depth + 1);
                            String lastEmitted = body.isEmpty() ? "" : body.getLast().text().trim();
                            if (!lastEmitted.startsWith("return ") && !lastEmitted.equals("return;")) {
                                body.add(new FunctionC.Row(ssa.blocks.get(tgt).startRva, pad + "        break;", false));
                            }
                        } else if (tgt != merge && depth < 12 && canCloneSharedTail(tgt, loopHead, loopExit)) {
                            emitClonedTailBlock(tgt, pad + "        ", loopHead, loopExit);
                        } else {
                            usedLabels.set(tgt);
                            body.add(new FunctionC.Row(term.rva, pad + "        goto loc_%08X;".formatted(ssa.blocks.get(tgt).startRva), false));
                        }
                    }
                } else if (term.switchTargets != null) {
                    for (int c = 0; c < term.switchTargets.length; c++) {
                        int tgt = term.switchTargets[c];
                        if (tgt < 0 || tgt >= ssa.blocks.size()) continue;
                        body.add(new FunctionC.Row(term.rva, pad + "    case " + c + ":", false));
                        if (!emitted.get(tgt) && predCount[tgt] == 1 && tgt != merge && depth < 12 && doneTargets.add(tgt)) {
                            emitRegion(tgt, merge, pad + "        ", loopHead, loopExit, depth + 1);
                            String lastEmitted = body.isEmpty() ? "" : body.getLast().text().trim();
                            if (!lastEmitted.startsWith("return ") && !lastEmitted.equals("return;")) {
                                body.add(new FunctionC.Row(ssa.blocks.get(tgt).startRva, pad + "        break;", false));
                            }
                        } else if (tgt != merge && depth < 12 && canCloneSharedTail(tgt, loopHead, loopExit)) {
                            // SAILR shared-epilogue un-merging inside switch cases (eliminates tail-merged goto!)
                            emitClonedTailBlock(tgt, pad + "        ", loopHead, loopExit);
                        } else {
                            usedLabels.set(tgt);
                            body.add(new FunctionC.Row(term.rva, pad + "        goto loc_%08X;".formatted(ssa.blocks.get(tgt).startRva), false));
                        }
                    }
                }
                body.add(new FunctionC.Row(term.rva, pad + "}", false));
                return merge;
            }
            case BR -> {
                int tgt = term.targetTrue;
                if (tgt >= 0) emitEdgePhiCopies(bi, tgt, pad);
                if (tgt < 0 || tgt == stop) return -1;
                if (tgt == loopHead) { body.add(new FunctionC.Row(term.rva, pad + "continue;", false)); return -1; }
                if (tgt == loopExit) { body.add(new FunctionC.Row(term.rva, pad + "break;", false)); return -1; }
                if (!emitted.get(tgt) && (predCount[tgt] == 1 || tgt == bi + 1 || isUniqueLoopPreheader(bi, tgt, stop, loopHead, loopExit))) {
                    return tgt;
                }
                if (canCloneSharedTail(tgt, loopHead, loopExit)) {
                    // SAILR compiler tail-merge inversion: clone small terminal epilogue instead of emitting `goto`!
                    emitClonedTailBlock(tgt, pad, loopHead, loopExit);
                    return -1;
                }
                usedLabels.set(tgt);
                body.add(new FunctionC.Row(term.rva, pad + "goto loc_%08X;".formatted(ssa.blocks.get(tgt).startRva), false));
                return -1;
            }
            case COND_BR -> {
                CompoundCond cc = foldCompoundCond(bi, term, null);
                for (int cb : cc.consumed) emitted.set(cb);
                int t = cc.trueTarget, f = cc.falseTarget;
                String cond = cc.expr;
                int merge = (bi < ipdom.length && ipdom[bi] >= 0 && ipdom[bi] < ssa.blocks.size()) ? ipdom[bi] : stop;
                if (merge == bi || cc.consumed.contains(merge)) merge = stop;

                List<PhiCopy> tPhis = edgePhiCopies(bi, t);
                List<PhiCopy> fPhis = edgePhiCopies(bi, f);

                // Clean 1-line loop `break;` / `continue;` structuring (both arms!) before falling back to `if/else` or `goto`!
                if (loopExit >= 0 && t == loopExit && f >= 0 && f != loopExit && f != stop) {
                    emitCondControl(term.rva, pad, cond, "break;", tPhis);
                    emitPhiCopyList(fPhis, pad);
                    return f;
                }
                if (loopExit >= 0 && f == loopExit && t >= 0 && t != loopExit && t != stop) {
                    emitCondControl(term.rva, pad, negateBoolExpr(cond), "break;", fPhis);
                    emitPhiCopyList(tPhis, pad);
                    return t;
                }
                if (loopHead >= 0 && bi != loopHead && t == loopHead && f >= 0 && f != loopHead && f != stop) {
                    emitCondControl(term.rva, pad, cond, "continue;", tPhis);
                    emitPhiCopyList(fPhis, pad);
                    return f;
                }
                if (loopHead >= 0 && bi != loopHead && f == loopHead && t >= 0 && t != loopHead && t != stop) {
                    emitCondControl(term.rva, pad, negateBoolExpr(cond), "continue;", fPhis);
                    emitPhiCopyList(tPhis, pad);
                    return t;
                }

                // Clean boolean return collapse: `if (cond) return 0; return 1;` -> `return !(cond);`!
                String qRetT = tPhis.isEmpty() ? simpleSsaReturn(t) : null;
                String qRetF = fPhis.isEmpty() ? simpleSsaReturn(f) : null;
                if (qRetT != null && qRetF != null && ("return 0;".equals(qRetT) || "return 1;".equals(qRetT))
                        && ("return 0;".equals(qRetF) || "return 1;".equals(qRetF)) && !qRetT.equals(qRetF)) {
                    inlinedReturnBlocks.set(t);
                    inlinedReturnBlocks.set(f);
                    String boolExpr = "return 1;".equals(qRetT) ? cond : deMorganNegate(cond);
                    body.add(new FunctionC.Row(term.rva, pad + "return " + boolExpr + ";", false));
                    return -1;
                }

                // Clean 1-line early-return guard (`if (cond) return X;` AND symmetric `if (!cond) return X;`)!
                if (qRetT != null && (predCount[t] > 1 || (f >= 0 && !emitted.get(f) && predCount[f] <= 1 + cc.mergedToFalse && !hasBlockPhi(f)))) {
                    inlinedReturnBlocks.set(t);
                    body.add(new FunctionC.Row(term.rva, pad + "if (" + cond + ") " + qRetT, false));
                    emitPhiCopyList(fPhis, pad);
                    return f;
                }
                if (qRetF != null && (predCount[f] > 1 || (t >= 0 && !emitted.get(t) && predCount[t] <= 1 + cc.mergedToTrue && !hasBlockPhi(t)))) {
                    inlinedReturnBlocks.set(f);
                    body.add(new FunctionC.Row(term.rva, pad + "if (" + negateBoolExpr(cond) + ") " + qRetF, false));
                    emitPhiCopyList(tPhis, pad);
                    return t;
                }

                boolean inT = t >= 0 && t != merge && t != stop && !emitted.get(t) && predCount[t] <= 1 + cc.mergedToTrue && depth < 14;
                boolean inF = f >= 0 && f != merge && f != stop && !emitted.get(f) && predCount[f] <= 1 + cc.mergedToFalse && depth < 14;

                if (inT && inF) {
                    // If taken-arm is a simple terminating block (return/trap) and merge is outside, emit flat guard without `else`!
                    boolean takenEnds = blockTerminatesWithoutMerge(t, merge);
                    if (takenEnds && merge < 0) {
                        body.add(new FunctionC.Row(term.rva, pad + "if (" + cond + ") {", false));
                        emitPhiCopyList(tPhis, pad + "    ");
                        emitRegion(t, merge, pad + "    ", loopHead, loopExit, depth + 1);
                        body.add(new FunctionC.Row(term.rva, pad + "}", false));
                        emitPhiCopyList(fPhis, pad);
                        return f;
                    }
                    body.add(new FunctionC.Row(term.rva, pad + "if (" + cond + ") {", false));
                    emitPhiCopyList(tPhis, pad + "    ");
                    emitRegion(t, merge, pad + "    ", loopHead, loopExit, depth + 1);
                    body.add(new FunctionC.Row(ssa.blocks.get(f).startRva, pad + "} else {", false));
                    emitPhiCopyList(fPhis, pad + "    ");
                    emitRegion(f, merge, pad + "    ", loopHead, loopExit, depth + 1);
                    body.add(new FunctionC.Row(term.rva, pad + "}", false));
                    return merge;
                }
                if (inF && (t == merge || t == stop)) {
                    if (tPhis.isEmpty()) {
                        body.add(new FunctionC.Row(term.rva, pad + "if (" + negateBoolExpr(cond) + ") {", false));
                        emitPhiCopyList(fPhis, pad + "    ");
                        emitRegion(f, t, pad + "    ", loopHead, loopExit, depth + 1);
                        body.add(new FunctionC.Row(term.rva, pad + "}", false));
                    } else {
                        body.add(new FunctionC.Row(term.rva, pad + "if (" + cond + ") {", false));
                        emitPhiCopyList(tPhis, pad + "    ");
                        body.add(new FunctionC.Row(ssa.blocks.get(f).startRva, pad + "} else {", false));
                        emitPhiCopyList(fPhis, pad + "    ");
                        emitRegion(f, t, pad + "    ", loopHead, loopExit, depth + 1);
                        body.add(new FunctionC.Row(term.rva, pad + "}", false));
                    }
                    return t == stop ? -1 : merge;
                }
                if (inT && (f == merge || f == stop)) {
                    if (fPhis.isEmpty()) {
                        body.add(new FunctionC.Row(term.rva, pad + "if (" + cond + ") {", false));
                        emitPhiCopyList(tPhis, pad + "    ");
                        emitRegion(t, f, pad + "    ", loopHead, loopExit, depth + 1);
                        body.add(new FunctionC.Row(term.rva, pad + "}", false));
                    } else {
                        body.add(new FunctionC.Row(term.rva, pad + "if (" + cond + ") {", false));
                        emitPhiCopyList(tPhis, pad + "    ");
                        emitRegion(t, f, pad + "    ", loopHead, loopExit, depth + 1);
                        body.add(new FunctionC.Row(term.rva, pad + "} else {", false));
                        emitPhiCopyList(fPhis, pad + "    ");
                        body.add(new FunctionC.Row(term.rva, pad + "}", false));
                    }
                    return f == stop ? -1 : merge;
                }
                if (t >= 0 && t == loopHead) emitCondControl(term.rva, pad, cond, "continue;", tPhis);
                else if (t >= 0 && t == loopExit) emitCondControl(term.rva, pad, cond, "break;", tPhis);
                else if (t >= 0 && canCloneSharedTail(t, loopHead, loopExit) && depth < 14) {
                    // SAILR shared-tail cloning on conditional arm (eliminates `if (cond) goto loc_epilogue;`!)
                    body.add(new FunctionC.Row(term.rva, pad + "if (" + cond + ") {", false));
                    emitPhiCopyList(tPhis, pad + "    ");
                    emitClonedTailBlock(t, pad + "    ", loopHead, loopExit);
                    body.add(new FunctionC.Row(term.rva, pad + "}", false));
                } else if (t >= 0) {
                    usedLabels.set(t);
                    emitCondControl(term.rva, pad, cond, "goto loc_%08X;".formatted(ssa.blocks.get(t).startRva), tPhis);
                } else if (term.imm > 0) {
                    emitCondControl(term.rva, pad, cond, "return " + term.text + "();", tPhis);
                }
                emitPhiCopyList(fPhis, pad);
                return f;
            }
            default -> { return -1; }
        }
    }

    private boolean hasBlockPhi(int bi) {
        if (bi < 0 || bi >= ssa.blocks.size()) return false;
        for (var p : ssa.blocks.get(bi).phis) if (!p.dead && useCounts[p.id] > 0) return true;
        return false;
    }

    private boolean blockTerminatesWithoutMerge(int bi, int merge) {
        if (bi < 0 || bi >= ssa.blocks.size()) return false;
        var term = findTerminator(ssa.blocks.get(bi));
        return term != null && (term.kind == FunctionSsa.Kind.RET || term.kind == FunctionSsa.Kind.TAIL_CALL || term.kind == FunctionSsa.Kind.TRAP);
    }

    /**
     * SAILR (USENIX Security 2024) shared-epilogue / compiler tail-merge inversion check:
     * True iff `bi` is a small, PHI-free, non-loop terminal block (`<= 5` emitted statements) ending in
     * `RET`, `TAIL_CALL`, `TRAP`, or direct loop `break`/`continue` that is safe to clone to eliminate `goto`.
     */
    private boolean canCloneSharedTail(int bi, int loopHead, int loopExit) {
        if (bi <= 0 || bi >= ssa.blocks.size()) return false;
        if (loops.containsKey(bi) || hasBlockPhi(bi)) return false;
        var blk = ssa.blocks.get(bi);
        var term = findTerminator(blk);
        if (term == null) return false;
        boolean termOk = term.kind == FunctionSsa.Kind.RET
            || term.kind == FunctionSsa.Kind.TAIL_CALL
            || term.kind == FunctionSsa.Kind.TRAP
            || (term.kind == FunctionSsa.Kind.BR && term.targetTrue >= 0
                && (term.targetTrue == loopHead || term.targetTrue == loopExit));
        if (!termOk) return false;
        var stmts = emittedStmts(blk, term);
        if (stmts.size() > 5) return false;
        // Avoid duplicating statements that define values referenced outside `bi` (preserves strict C99 SSA scoping!)
        for (var s : stmts) {
            if (hoistedVarIds.contains(s.id) || pairVarByCall.containsKey(s.id)) return false;
        }
        return true;
    }

    /** Clone a small SAILR terminal epilogue block inline and mark it inlined so unused standalone labels vanish. */
    private void emitClonedTailBlock(int bi, String pad, int loopHead, int loopExit) {
        inlinedReturnBlocks.set(bi);
        var blk = ssa.blocks.get(bi);
        var term = findTerminator(blk);
        pendingInlineRetCall = -1;
        emitBlockBody(blk, pad, term);
        if (term == null) return;
        switch (term.kind) {
            case RET -> {
                if (term.args.length == 1) {
                    String retExpr = (pendingInlineRetCall == term.args[0])
                        ? formatCall(ssa.all.get(term.args[0]))
                        : expr(term.args[0], term.rva, 0, 0);
                    body.add(new FunctionC.Row(term.rva, pad + "return " + retExpr + ";", false));
                } else {
                    body.add(new FunctionC.Row(term.rva, pad + "return;", false));
                }
                pendingInlineRetCall = -1;
            }
            case TAIL_CALL -> {
                String callStr = formatCall(term);
                body.add(new FunctionC.Row(term.rva, pad + (ssa.returnsVoid ? "" : "return ") + callStr + ";", false));
            }
            case TRAP -> body.add(new FunctionC.Row(term.rva, pad + "__builtin_trap(); /* " + term.text + " */", false));
            case BR -> {
                if (term.targetTrue >= 0) emitEdgePhiCopies(bi, term.targetTrue, pad);
                if (term.targetTrue == loopHead) body.add(new FunctionC.Row(term.rva, pad + "continue;", false));
                else if (term.targetTrue == loopExit) body.add(new FunctionC.Row(term.rva, pad + "break;", false));
            }
            default -> {}
        }
    }

    /**
     * Hex-Rays `CMAT_TRANS2` / SAILR post-pass:
     *  1. Collapses same-scope backward `loc_X: ... goto loc_X;` loops into `while (1) { ... }` when safe.
     *  2. Prunes any `loc_X:` label with zero remaining `goto loc_X;` references.
     */
    private static List<FunctionC.Row> collapseBackwardGotosAndPruneLabels(List<FunctionC.Row> rows) {
        List<FunctionC.Row> cur = new ArrayList<>(rows);
        // Pass 1: Collapse same-brace-depth backward `loc_X: ... goto loc_X;` into `while (1) { ... }`
        boolean changed = true;
        int guard = 8;
        while (changed && guard-- > 0) {
            changed = false;
            Map<String, Integer> gotoCounts = countGotos(cur);
            for (int i = 0; i < cur.size(); i++) {
                String t = cur.get(i).text().trim();
                if (!t.startsWith("loc_") || !t.endsWith(":")) continue;
                String lbl = t.substring(0, t.length() - 1);
                if (gotoCounts.getOrDefault(lbl, 0) != 1) continue;
                int depth = 0;
                int matchGoto = -1;
                boolean hasForeignBreakOrContinue = false;
                for (int j = i + 1; j < cur.size(); j++) {
                    String s = cur.get(j).text().trim();
                    if (depth == 0 && s.equals("goto " + lbl + ";")) {
                        matchGoto = j;
                        break;
                    }
                    if (depth == 0 && (s.equals("break;") || s.equals("continue;"))) hasForeignBreakOrContinue = true;
                    depth += braceDelta(s);
                    if (depth < 0) break;
                }
                if (matchGoto > i + 1 && !hasForeignBreakOrContinue) {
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
        // Pass 2: Prune any dead labels that have 0 remaining goto references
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

    private static Map<String, Integer> countGotos(List<FunctionC.Row> rows) {
        Map<String, Integer> counts = new HashMap<>();
        var pat = java.util.regex.Pattern.compile("\\bgoto\\s+(loc_[0-9A-Fa-f]+)\\s*;");
        for (var r : rows) {
            var m = pat.matcher(r.text());
            while (m.find()) counts.merge(m.group(1), 1, Integer::sum);
        }
        return counts;
    }

    private static int braceDelta(String trimmed) {
        int d = 0;
        boolean inStr = false;
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (c == '"' && (i == 0 || trimmed.charAt(i - 1) != '\\')) inStr = !inStr;
            if (!inStr) {
                if (c == '{') d++;
                else if (c == '}') d--;
            }
        }
        return d;
    }

    private static String leadingSpaces(String s) {
        int i = 0;
        while (i < s.length() && s.charAt(i) == ' ') i++;
        return s.substring(0, i);
    }

    private record CompoundCond(String expr, int trueTarget, int falseTarget, List<Integer> consumed,
                                int mergedToTrue, int mergedToFalse) {}

    /**
     * Hex-Rays-style short-circuit compound boolean condition recovery:
     * Chains pure condition-only blocks into `A && B`, `A && !B`, `A || B`, `A || !B` while guaranteeing
     * zero side effects and zero PHI-copy mismatches along the folded edges.
     */
    private CompoundCond foldCompoundCond(int startBi, FunctionSsa.Inst startTerm, BitSet stayInsideLoop) {
        return foldCompoundCondRec(startBi, startTerm, stayInsideLoop, new HashSet<>(), 0);
    }

    private CompoundCond foldCompoundCondRec(int startBi, FunctionSsa.Inst startTerm, BitSet stayInsideLoop,
                                             Set<Integer> outerConsumed, int depth) {
        int inlineCallId = -1;
        if (depth > 0) {
            var stmts = emittedStmts(ssa.blocks.get(startBi), startTerm);
            if (stmts.size() == 1 && stmts.getFirst().kind == FunctionSsa.Kind.CALL) {
                inlineCallId = stmts.getFirst().id;
                foldedCondCalls.add(inlineCallId);
            }
        }
        String curExpr = expr(startTerm.args[0], startTerm.rva, 0, 0);
        if (inlineCallId >= 0) foldedCondCalls.remove(inlineCallId);
        String topOp = "";
        int t = startTerm.targetTrue, f = startTerm.targetFalse;
        List<Integer> consumed = new ArrayList<>();
        int mergedT = 0, mergedF = 0;

        for (int step = 0; step < 6; step++) {
            boolean advanced = false;
            // Pattern 1: Short-circuit AND on `t` arm (`if (A) -> sub else -> f`, where `sub` shares `f`!)
            if (depth < 4 && isPureFoldableCondBlock(t, startBi, consumed, outerConsumed, stayInsideLoop)
                    && edgePhiCopies(startBi, t).isEmpty() && edgePhiCopies(startBi, f).isEmpty()) {
                Set<Integer> nextSeen = new HashSet<>(outerConsumed);
                nextSeen.add(startBi); nextSeen.addAll(consumed); nextSeen.add(t);
                var sub = foldCompoundCondRec(t, findTerminator(ssa.blocks.get(t)), stayInsideLoop, nextSeen, depth + 1);
                if (sub.falseTarget == f && sub.trueTarget != t && sub.trueTarget != startBi) {
                    markFoldedBlockCalls(t);
                    curExpr = joinBool(curExpr, topOp, "&&", sub.expr);
                    topOp = "&&";
                    consumed.add(t);
                    consumed.addAll(sub.consumed);
                    mergedF += 1 + sub.mergedToFalse;
                    mergedT += sub.mergedToTrue;
                    t = sub.trueTarget;
                    advanced = true;
                } else if (sub.trueTarget == f && sub.falseTarget != t && sub.falseTarget != startBi) {
                    markFoldedBlockCalls(t);
                    curExpr = joinBool(curExpr, topOp, "&&", negateBoolExpr(sub.expr));
                    topOp = "&&";
                    consumed.add(t);
                    consumed.addAll(sub.consumed);
                    mergedF += 1 + sub.mergedToTrue;
                    mergedT += sub.mergedToFalse;
                    t = sub.falseTarget;
                    advanced = true;
                }
            }
            if (advanced) continue;

            // Pattern 2: Short-circuit OR / inverted-AND on `f` arm (`if (A) -> t else -> sub`, where `sub` shares `t`!)
            if (depth < 4 && isPureFoldableCondBlock(f, startBi, consumed, outerConsumed, stayInsideLoop)
                    && edgePhiCopies(startBi, f).isEmpty() && edgePhiCopies(startBi, t).isEmpty()) {
                Set<Integer> nextSeen = new HashSet<>(outerConsumed);
                nextSeen.add(startBi); nextSeen.addAll(consumed); nextSeen.add(f);
                var sub = foldCompoundCondRec(f, findTerminator(ssa.blocks.get(f)), stayInsideLoop, nextSeen, depth + 1);
                if (sub.trueTarget == t && sub.falseTarget != f && sub.falseTarget != startBi) {
                    markFoldedBlockCalls(f);
                    curExpr = joinBool(curExpr, topOp, "||", sub.expr);
                    topOp = "||";
                    consumed.add(f);
                    consumed.addAll(sub.consumed);
                    mergedT += 1 + sub.mergedToTrue;
                    mergedF += sub.mergedToFalse;
                    f = sub.falseTarget;
                    advanced = true;
                } else if (sub.falseTarget == t && sub.trueTarget != f && sub.trueTarget != startBi) {
                    markFoldedBlockCalls(f);
                    // `if (A) -> t else { if (sub) -> T2 else -> t }` === `if (!A && sub) -> T2 else -> t`!
                    curExpr = joinBool(negateBoolExpr(curExpr), topOp.isEmpty() ? "" : "!", "&&", sub.expr);
                    topOp = "&&";
                    consumed.add(f);
                    consumed.addAll(sub.consumed);
                    int newMergedF = mergedT + 1 + sub.mergedToFalse;
                    int newMergedT = mergedF + sub.mergedToTrue;
                    mergedF = newMergedF;
                    mergedT = newMergedT;
                    int origT = t;
                    t = sub.trueTarget;
                    f = origT;
                    advanced = true;
                }
            }
            if (!advanced) break;
        }
        return new CompoundCond(curExpr, t, f, consumed, mergedT, mergedF);
    }

    private boolean isPureFoldableCondBlock(int bi, int startBi, List<Integer> consumed,
                                            Set<Integer> outerConsumed, BitSet stayInsideLoop) {
        if (bi < 0 || bi >= ssa.blocks.size() || bi == startBi || emitted.get(bi)
                || consumed.contains(bi) || outerConsumed.contains(bi)) return false;
        if (stayInsideLoop != null && !stayInsideLoop.get(bi)) return false;
        if (predCount[bi] != 1 || hasBlockPhi(bi) || phiCopiesByPred.containsKey(bi)) return false;
        var blk = ssa.blocks.get(bi);
        var term = findTerminator(blk);
        if (term == null || term.kind != FunctionSsa.Kind.COND_BR || term.args.length != 1) return false;
        var stmts = emittedStmts(blk, term);
        if (stmts.isEmpty()) return true;
        if (stmts.size() == 1) {
            var s = stmts.getFirst();
            if ((s.kind == FunctionSsa.Kind.LOAD || (s.kind == FunctionSsa.Kind.CALL && !pairVarByCall.containsKey(s.id)))
                    && useCounts[s.id] == 1 && exprReferences(term.args[0], s.id, new HashSet<>())) {
                return true;
            }
        }
        return false;
    }

    private void markFoldedBlockCalls(int bi) {
        var blk = ssa.blocks.get(bi);
        var term = findTerminator(blk);
        for (var s : emittedStmts(blk, term)) {
            if (s.kind == FunctionSsa.Kind.CALL) foldedCondCalls.add(s.id);
        }
    }

    private static String negateBoolExpr(String expr) {
        if (expr.contains(" && ") || expr.contains(" || ")) return "!(" + expr + ")";
        return FunctionC.negateCond(expr);
    }

    private static String joinBool(String lhs, String lhsOp, String op, String rhs) {
        String l = (!lhsOp.isEmpty() && !lhsOp.equals(op)) ? "(" + lhs + ")" : lhs;
        String otherOp = op.equals("&&") ? " || " : " && ";
        String r = hasTopLevelOp(rhs, otherOp) ? "(" + rhs + ")" : rhs;
        return l + " " + op + " " + r;
    }

    private static boolean hasTopLevelOp(String s, String op) {
        int d = 0;
        for (int i = 0; i <= s.length() - op.length(); i++) {
            char c = s.charAt(i);
            if (c == '(') d++;
            else if (c == ')') d--;
            else if (d == 0 && s.startsWith(op, i)) return true;
        }
        return false;
    }

    /** Clean De Morgan inversion for flat `||` / `&&` chains: `!(a != 1 || b != 2)` -> `a == 1 && b == 2`! */
    private static String deMorganNegate(String expr) {
        String s = stripOuterParens(expr);
        List<String> orParts = splitTopLevel(s, " || ");
        if (orParts.size() > 1) {
            var inv = new ArrayList<String>(orParts.size());
            for (String p : orParts) {
                String np = deMorganNegate(p);
                inv.add(hasTopLevelOp(np, " || ") ? "(" + np + ")" : np);
            }
            return String.join(" && ", inv);
        }
        List<String> andParts = splitTopLevel(s, " && ");
        if (andParts.size() > 1) {
            var inv = new ArrayList<String>(andParts.size());
            for (String p : andParts) {
                String np = deMorganNegate(p);
                inv.add(hasTopLevelOp(np, " && ") ? "(" + np + ")" : np);
            }
            return String.join(" || ", inv);
        }
        return FunctionC.negateCond(s);
    }

    private static String stripOuterParens(String s) {
        String t = s.trim();
        while (t.startsWith("(") && t.endsWith(")")) {
            int d = 0;
            boolean wraps = true;
            for (int i = 0; i < t.length() - 1; i++) {
                char c = t.charAt(i);
                if (c == '(') d++;
                else if (c == ')') d--;
                if (d == 0) { wraps = false; break; }
            }
            if (!wraps) break;
            t = t.substring(1, t.length() - 1).trim();
        }
        return t;
    }

    private static List<String> splitTopLevel(String s, String sep) {
        List<String> out = new ArrayList<>();
        int d = 0, start = 0;
        for (int i = 0; i <= s.length() - sep.length(); i++) {
            char c = s.charAt(i);
            if (c == '(') d++;
            else if (c == ')') d--;
            else if (d == 0 && s.startsWith(sep, i)) {
                out.add(s.substring(start, i).trim());
                i += sep.length() - 1;
                start = i + 1;
            }
        }
        out.add(s.substring(start).trim());
        return out;
    }

    private String inferFunctionReturnType() {
        if (ssa.returnKind == AbiAnalyzer.RetKind.VOID) return "void ";
        if (ssa.returnKind == AbiAnalyzer.RetKind.INT8) return "uint8_t ";
        if (ssa.returnKind == AbiAnalyzer.RetKind.FLOAT32) return "float ";
        if (ssa.returnKind == AbiAnalyzer.RetKind.FLOAT64) return "double ";
        String matched = null;
        for (var inst : ssa.all) {
            if (inst.dead || inst.kind != FunctionSsa.Kind.RET || inst.args.length != 1) continue;
            String pt = ssaPtrType.get(inst.args[0]);
            if (pt == null) { matched = null; break; }
            if (matched == null) matched = pt;
            else if (!matched.equals(pt)) { matched = null; break; }
        }
        if (matched != null) return matched.endsWith("*") ? matched : (matched + " ");
        return ssa.ptrBits == 32 ? "uint32_t " : "uint64_t ";
    }

    private void emitCondControl(long rva, String pad, String cond, String ctrlStmt, List<PhiCopy> edgePhis) {
        if (edgePhis.isEmpty()) {
            body.add(new FunctionC.Row(rva, pad + "if (" + cond + ") " + ctrlStmt, false));
        } else {
            body.add(new FunctionC.Row(rva, pad + "if (" + cond + ") {", false));
            emitPhiCopyList(edgePhis, pad + "    ");
            body.add(new FunctionC.Row(rva, pad + "    " + ctrlStmt, false));
            body.add(new FunctionC.Row(rva, pad + "}", false));
        }
    }

    private List<PhiCopy> edgePhiCopies(int predBlock, int succBlock) {
        if (succBlock < 0) return List.of();
        var list = phiCopiesByEdge.get(edgeKey(predBlock, succBlock));
        if (list == null || list.isEmpty()) return List.of();
        List<PhiCopy> active = new ArrayList<>(list.size());
        for (var c : list) {
            if (!c.varName.equals(coalescedTarget.get(c.valId))) active.add(c);
        }
        return active;
    }

    private void emitEdgePhiCopies(int predBlock, int succBlock, String pad) {
        emitPhiCopyList(edgePhiCopies(predBlock, succBlock), pad);
    }

    private void emitPhiCopyList(List<PhiCopy> copies, String pad) {
        for (var c : copies) {
            if (c.varName.equals(coalescedTarget.get(c.valId))) continue;
            String rhs = formatPointerAwareRhs(c.phiId, c.valId, c.rva);
            if (!rhs.equals(c.varName)) {
                emitAssign(c.rva, pad, c.varName, rhs, "");
            }
        }
    }

    private void emitPhiCopies(int predBlock, String pad) {
        var copies = phiCopiesByPred.get(predBlock);
        if (copies == null) return;
        emitPhiCopyList(copies, pad);
    }

    private void emitBlockBody(FunctionSsa.BlockIR blk, String pad, FunctionSsa.Inst term) {
        var live = emittedStmts(blk, term);
        boolean hasPhiCopies = phiCopiesByPred.containsKey(blk.id);

        for (int idx = 0; idx < live.size(); idx++) {
            var inst = live.get(idx);

            // Fold contiguous stack byte-array stores into pure C99 static const array + memcpy!
            if (inst.kind == FunctionSsa.Kind.STORE && inst.bits == 8) {
                var run = matchConstByteRun(live, idx);
                if (run.size() >= 4) {
                    long baseSlot = ssa.all.get(run.getFirst().args[0]).imm;
                    String canon = Effects.slotName(baseSlot);
                    String name = localNames.getOrDefault(canon, canon);
                    byte[] rawBytes = new byte[run.size()];
                    var bytes = new ArrayList<String>(run.size());
                    for (int k = 0; k < run.size(); k++) {
                        int b = (int) (ssa.all.get(run.get(k).args[1]).imm & 0xff);
                        rawBytes[k] = (byte) b;
                        bytes.add("0x%02x".formatted(b));
                    }
                    String strLit = FunctionSsa.formatPrintableStackString(rawBytes);
                    if (strLit != null && !strLit.contains("\\0")) {
                        body.add(new FunctionC.Row(inst.rva,
                            pad + "memcpy(" + name + ", \"" + strLit + "\", " + run.size() + ");", false));
                    } else {
                        body.add(new FunctionC.Row(inst.rva,
                            pad + "static const uint8_t k_" + name + "[" + run.size() + "] = { " + String.join(", ", bytes) + " };", false));
                        body.add(new FunctionC.Row(inst.rva,
                            pad + "memcpy(" + name + ", k_" + name + ", " + run.size() + ");", false));
                    }
                    idx += run.size() - 1;
                    continue;
                }
            }

            String cmt = comments.containsKey(inst.rva) ? " // " + comments.get(inst.rva).replace('\n', ' ') : "";
            switch (inst.kind) {
                case STORE -> {
                    var rv = ssa.all.get(inst.args[1]);
                    // Clean C99 128-bit vector zero/copy (`xorps` + `movups` -> `memset(dst, 0, 16)`; `movups` + `movups` -> `memcpy(dst, src, 16)`)
                    if (inst.bits == 128 && !inst.isFloat) {
                        String dstExpr = expr(inst.args[0], inst.rva, 0, 0);
                        if (rv.kind == FunctionSsa.Kind.CONST && rv.imm == 0L) {
                            body.add(new FunctionC.Row(inst.rva, pad + "memset(" + dstExpr + ", 0, 16);" + cmt, false));
                            break;
                        }
                        if (rv.kind == FunctionSsa.Kind.LOAD && rv.bits == 128 && rv.args.length == 1) {
                            String srcExpr = expr(rv.args[0], inst.rva, 0, 0);
                            String extra = "";
                            if (!forCompile && ssa.all.get(rv.args[0]).kind == FunctionSsa.Kind.GLOBAL_ADDR) {
                                long ga = ssa.all.get(rv.args[0]).imm;
                                if (symbols.stringHint(ga) == null) {
                                    int rawOff = image.rawOffset(ga, 16);
                                    if (rawOff >= 0) {
                                        var hx = new StringBuilder(" /* 16B: ");
                                        for (int bi2 = 0; bi2 < 16; bi2++) {
                                            if (bi2 > 0) hx.append(' ');
                                            hx.append("%02x".formatted(image.data()[rawOff + bi2] & 0xff));
                                        }
                                        extra = hx.append(" */").toString();
                                    }
                                }
                            }
                            body.add(new FunctionC.Row(inst.rva, pad + "memcpy(" + dstExpr + ", " + srcExpr + ", 16);" + extra + cmt, false));
                            break;
                        }
                    }
                    boolean storeAsFloat = inst.isFloat || isKnownFloatStoreTarget(inst.args[0], inst.bits);
                    String lhs = formatMemTarget(inst.args[0], inst.bits, storeAsFloat);
                    String rhs;
                    if (storeAsFloat && rv.kind == FunctionSsa.Kind.CONST && (inst.bits == 32 || inst.bits == 64)) {
                        rhs = FunctionSsa.formatFloatBits(rv.imm, inst.bits);
                    } else {
                        rhs = expr(inst.args[1], inst.rva, 0, 0);
                    }
                    emitAssign(inst.rva, pad, lhs, rhs, cmt);
                }
                case CALL -> {
                    String callStr = formatCall(inst);
                    String pairVar = pairVarByCall.get(inst.id);
                    if (pairVar != null) {
                        String prefix = hoistedPairCallIds.contains(inst.id) ? "" : "pair64_t ";
                        body.add(new FunctionC.Row(inst.rva, pad + prefix + pairVar + " = " + callStr + ";" + cmt, false));
                    } else if (inst.bits > 0 && useCounts[inst.id] > 0) {
                        // Inline single-use call directly into immediately following STORE or RET!
                        if (useCounts[inst.id] == 1 && idx + 1 < live.size()) {
                            var next = live.get(idx + 1);
                            if (next.kind == FunctionSsa.Kind.STORE && next.args.length == 2 && next.args[1] == inst.id
                                    && ssa.all.get(next.args[0]).kind == FunctionSsa.Kind.STACK_ADDR) {
                                String lhs = formatMemTarget(next.args[0], next.bits, next.isFloat);
                                body.add(new FunctionC.Row(inst.rva, pad + lhs + " = " + callStr + ";" + cmt, false));
                                inlinedCalls.add(inst.id);
                                idx++;
                                continue;
                            }
                        }
                        if (useCounts[inst.id] == 1 && idx == live.size() - 1 && !hasPhiCopies
                                && term != null && term.kind == FunctionSsa.Kind.RET
                                && term.args.length == 1 && term.args[0] == inst.id) {
                            pendingInlineRetCall = inst.id;
                            inlinedCalls.add(inst.id);
                            continue;
                        }
                        String targetVar = coalescedTarget.getOrDefault(inst.id, "v" + inst.id);
                        boolean needType = !coalescedTarget.containsKey(inst.id) && !hoistedVarIds.contains(inst.id);
                        String pt = ssaPtrType.get(inst.id);
                        String prefix = !needType ? ""
                            : (pt != null ? (pt.endsWith("*") ? pt : pt + " ") : cType(inst.bits, inst.isFloat) + " ");
                        body.add(new FunctionC.Row(inst.rva, pad + prefix + targetVar + " = " + callStr + ";" + cmt, false));
                    } else {
                        body.add(new FunctionC.Row(inst.rva, pad + callStr + ";" + cmt, false));
                    }
                }
                case ASM -> body.add(new FunctionC.Row(inst.rva, pad + "__asm { " + inst.text + " }" + cmt, true));
                default -> {
                    if (inst.producesValue() && useCounts[inst.id] > 0) {
                        String targetVar = coalescedTarget.getOrDefault(inst.id, "v" + inst.id);
                        boolean needType = !coalescedTarget.containsKey(inst.id) && !hoistedVarIds.contains(inst.id);
                        String rhs = formatOp(inst, inst.rva, 0);
                        if (needType) {
                            String pt = ssaPtrType.get(inst.id);
                            String tyPrefix = pt != null ? (pt.endsWith("*") ? pt : pt + " ") : cType(inst.bits, inst.isFloat) + " ";
                            body.add(new FunctionC.Row(inst.rva, pad + tyPrefix + targetVar + " = " + rhs + ";" + cmt, false));
                        } else {
                            emitAssign(inst.rva, pad, targetVar, rhs, cmt);
                        }
                    }
                }
            }
        }
    }

    /** Emit clean compound assignments (`x++`, `x += y`, `x |= y`, `x &= y`, `x ^= y`) when exact. */
    private void emitAssign(long rva, String pad, String lhs, String rhs, String cmt) {
        if (rhs.equals(lhs + " + 1")) {
            body.add(new FunctionC.Row(rva, pad + lhs + "++;" + cmt, false));
            return;
        }
        if (rhs.equals(lhs + " - 1")) {
            body.add(new FunctionC.Row(rva, pad + lhs + "--;" + cmt, false));
            return;
        }
        for (String op : new String[]{" + ", " - ", " | ", " & ", " ^ "}) {
            String pref = lhs + op;
            if (rhs.startsWith(pref)) {
                String tail = rhs.substring(pref.length());
                if (op.equals(" + ") || op.equals(" - ") || topLevelNoLowerPrec(tail, op.trim())) {
                    String cop = op.trim() + "=";
                    body.add(new FunctionC.Row(rva, pad + lhs + " " + cop + " " + tail + ";" + cmt, false));
                    return;
                }
            }
        }
        body.add(new FunctionC.Row(rva, pad + lhs + " = " + rhs + ";" + cmt, false));
    }

    private static boolean topLevelNoLowerPrec(String s, String op) {
        int depth = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '(') depth++;
            else if (c == ')') depth--;
            else if (depth == 0 && (c == '?' || c == ':')) return false;
        }
        return true;
    }

    private boolean canInline(FunctionSsa.Inst inst) {
        if (!inst.isPure()) return false;
        if (inst.kind == FunctionSsa.Kind.STACK_ADDR || inst.kind == FunctionSsa.Kind.GLOBAL_ADDR) return true;
        // Never inline LOAD across a STORE/CALL/ASM barrier (sound memory ordering!)
        if (inst.kind == FunctionSsa.Kind.LOAD) {
            if (useCounts[inst.id] != 1) return false;
            var blk = ssa.blocks.get(inst.block);
            boolean seen = false;
            for (var other : blk.insts) {
                if (other.dead) continue;
                if (other.id == inst.id) { seen = true; continue; }
                if (!seen) continue;
                for (int a : other.args) if (a == inst.id) return true;
                if (other.kind == FunctionSsa.Kind.STORE || other.kind == FunctionSsa.Kind.CALL
                        || other.kind == FunctionSsa.Kind.TAIL_CALL || other.kind == FunctionSsa.Kind.ASM) {
                    return false;
                }
            }
            return false;
        }
        // Always inline trivial `base + const` pointer offset arithmetic so `rcx->field_8` never spawns temp pointers!
        if (inst.kind == FunctionSsa.Kind.ADD && inst.args.length == 2) {
            var a = ssa.all.get(inst.args[0]);
            var b = ssa.all.get(inst.args[1]);
            if ((a.kind == FunctionSsa.Kind.PARAM || a.kind == FunctionSsa.Kind.STACK_ADDR || a.kind == FunctionSsa.Kind.GLOBAL_ADDR)
                    && b.kind == FunctionSsa.Kind.CONST) {
                return true;
            }
        }
        return useCounts[inst.id] <= 1;
    }

    private String formatPointerAwareRhs(int targetId, int valId, long rva) {
        Integer elemBytes = ssaPtrElemBytes.get(targetId);
        if (elemBytes != null && elemBytes > 0) {
            var n = ssa.all.get(valId);
            if (n.kind == FunctionSsa.Kind.ADD && n.args.length == 2) {
                var a = ssa.all.get(n.args[0]);
                var b = ssa.all.get(n.args[1]);
                if (Objects.equals(ssaPtrElemBytes.get(a.id), elemBytes)) {
                    String baseStr = expr(a.id, rva, 11, 0);
                    String stride = scaledIndexExpr(b, elemBytes, rva, 0);
                    if (stride != null) return baseStr + " + " + stride;
                    String pt = ssaPtrType.get(targetId);
                    return "(" + pt + ")((uint8_t *)" + baseStr + " + " + expr(b.id, rva, 11, 0) + ")";
                }
            }
        }
        return expr(valId, rva, 0, 0);
    }

    private String expr(int id, long useRva, int minPrec, int depth) {
        if (id < 0 || id >= ssa.all.size()) return "0";
        String pf = pairFieldExpr.get(id);
        if (pf != null) return pf;
        String co = coalescedTarget.get(id);
        if (co != null) return co;
        var n = ssa.all.get(id);
        if (depth > 14) return "v" + id;
        if (n.kind == FunctionSsa.Kind.PARAM) {
            var ps = paramMap.get(n.text);
            return ps != null ? ps.name() : n.text;
        }
        if (n.kind == FunctionSsa.Kind.CONST) {
            String fmt = formats.getOrDefault(useRva, formats.get(n.rva));
            String hex = "0x" + Long.toHexString(n.imm);
            if ("char".equals(fmt)) return DisplayFormat.formatImmediate(hex, "char", types);
            if ("dec".equals(fmt)) return Long.toString(n.imm);
            if (!forCompile && fmt != null && fmt.startsWith("enum:") && types != null) {
                String sym = types.formatEnum(fmt.substring(5), n.imm);
                if (sym != null) return sym;
            }
            return (n.imm >= 0 && n.imm <= 9) ? Long.toString(n.imm) : hex;
        }
        if (n.kind == FunctionSsa.Kind.FCONST) {
            return FunctionSsa.formatFloatBits(n.imm, n.bits);
        }
        if (canInline(n) || (n.kind == FunctionSsa.Kind.CALL && foldedCondCalls.contains(n.id))) {
            int p = effectivePrec(n, 0);
            String s = formatOp(n, useRva, depth + 1);
            return p < minPrec ? "(" + s + ")" : s;
        }
        return "v" + id;
    }

    private int effectivePrec(FunctionSsa.Inst n, int guard) {
        if (guard > 8) return 15;
        if (n.kind == FunctionSsa.Kind.ZEXT && n.args.length == 1) {
            var inner = ssa.all.get(n.args[0]);
            if (canInline(inner)) return effectivePrec(inner, guard + 1);
            return 15;
        }
        if (n.kind == FunctionSsa.Kind.TRUNC && n.args.length == 1) {
            var inner = ssa.all.get(n.args[0]);
            if (inner.kind == FunctionSsa.Kind.ZEXT && canInline(inner) && ssa.all.get(inner.args[0]).bits == n.bits) {
                return effectivePrec(ssa.all.get(inner.args[0]), guard + 1);
            }
            if (inner.kind == FunctionSsa.Kind.CONST) return 15;
        }
        return prec(n.kind);
    }

    private String formatOp(FunctionSsa.Inst n, long useRva, int depth) {
        return switch (n.kind) {
            case STACK_ADDR -> {
                Long ovBase = overlapBufBase.get(n.imm);
                if (ovBase != null) {
                    String bCanon = Effects.slotName(ovBase);
                    String bName = localNames.getOrDefault(bCanon, bCanon);
                    long delta = n.imm - ovBase;
                    yield delta == 0 ? bName : "(" + bName + " + 0x" + Long.toHexString(delta) + ")";
                }
                String name = localNames.getOrDefault(n.text, n.text);
                yield arraySlotLens.containsKey(n.imm) ? name : "&" + name;
            }
            case GLOBAL_ADDR -> {
                String hint = symbols.stringHint(n.imm);
                String gName = (!forCompile && n.displayText != null) ? n.displayText : n.text;
                yield "&" + gName + (hint != null ? " /* " + hint + " */" : "");
            }
            case LOAD -> formatMemTarget(n.args[0], n.bits, n.isFloat);
            case GS_LOAD -> ("fs".equals(n.text)
                ? (n.bits == 64 ? "__readfsqword(0x" : "__readfsdword(0x")
                : "__readgsqword(0x") + Long.toHexString(n.imm) + ")";
            case CARRY -> n.text != null ? n.text : "CF";
            case NOT -> "~" + expr(n.args[0], useRva, 14, depth);
            case NEG, FNEG -> "-" + expr(n.args[0], useRva, 14, depth);
            case BSWAP -> "bswap(" + expr(n.args[0], useRva, 0, depth) + ")";
            case BSR -> "omb_bsr(" + expr(n.args[0], useRva, 0, depth) + ")";
            case BSF -> "omb_bsf(" + expr(n.args[0], useRva, 0, depth) + ")";
            case POPCNT -> "omb_popcnt(" + expr(n.args[0], useRva, 0, depth) + ")";
            case TZCNT -> "omb_tzcnt(" + expr(n.args[0], useRva, 0, depth) + ", " + n.bits + ")";
            case LZCNT -> "omb_lzcnt(" + expr(n.args[0], useRva, 0, depth) + ", " + n.bits + ")";
            case FSQRT -> (n.bits == 32 ? "sqrtf(" : "sqrt(") + expr(n.args[0], useRva, 0, depth) + ")";
            case FABS -> (n.bits == 32 ? "fabsf(" : "fabs(") + expr(n.args[0], useRva, 0, depth) + ")";
            case FMIN -> (n.bits == 32 ? "fminf(" : "fmin(") + expr(n.args[0], useRva, 0, depth) + ", " + expr(n.args[1], useRva, 0, depth) + ")";
            case FMAX -> (n.bits == 32 ? "fmaxf(" : "fmax(") + expr(n.args[0], useRva, 0, depth) + ", " + expr(n.args[1], useRva, 0, depth) + ")";
            case I2F -> "(" + cType(n.bits, true) + ")" + expr(n.args[0], useRva, 14, depth);
            case F2I -> "(" + cSignedType(n.bits) + ")" + expr(n.args[0], useRva, 14, depth);
            case F2F -> "(" + cType(n.bits, true) + ")" + expr(n.args[0], useRva, 14, depth);
            case ZEXT -> zeroExtend(n, useRva, depth);
            case SEXT -> formatSext(n, useRva, depth);
            case TRUNC -> formatTrunc(n, useRva, depth);
            case ADD -> formatAdd(n, useRva, depth);
            case FADD -> bin(n, "+", 11, false, useRva, depth);
            case SUB, FSUB -> bin(n, "-", 11, true, useRva, depth);
            case MUL, FMUL -> bin(n, "*", 12, false, useRva, depth);
            case MULHI_U -> n.bits == 64
                ? "(uint64_t)(((__uint128_t)" + expr(n.args[0], useRva, 14, depth) + " * (__uint128_t)" + expr(n.args[1], useRva, 14, depth) + ") >> 64)"
                : "(uint32_t)(((uint64_t)" + expr(n.args[0], useRva, 14, depth) + " * (uint64_t)" + expr(n.args[1], useRva, 14, depth) + ") >> 32)";
            case MULHI_S -> n.bits == 64
                ? "(uint64_t)(((__int128)" + signedExpr(n.args[0], 64, 14, useRva, depth) + " * (__int128)" + signedExpr(n.args[1], 64, 14, useRva, depth) + ") >> 64)"
                : "(uint32_t)(((int64_t)" + signedExpr(n.args[0], 32, 14, useRva, depth) + " * (int64_t)" + signedExpr(n.args[1], 32, 14, useRva, depth) + ") >> 32)";
            case UDIV, FDIV -> bin(n, "/", 12, true, useRva, depth);
            case SDIV -> signedExpr(n.args[0], n.bits, 14, useRva, depth) + " / " + signedExpr(n.args[1], n.bits, 14, useRva, depth);
            case UREM -> bin(n, "%", 12, true, useRva, depth);
            case SREM -> signedExpr(n.args[0], n.bits, 14, useRva, depth) + " % " + signedExpr(n.args[1], n.bits, 14, useRva, depth);
            case AND -> formatAnd(n, useRva, depth);
            case OR -> bin(n, "|", 5, false, useRva, depth);
            case XOR -> bin(n, "^", 6, true, useRva, depth);
            case SHL -> formatShift(n, "<<", useRva, depth);
            case LSHR -> formatShift(n, ">>", useRva, depth);
            case ASHR -> signedExpr(n.args[0], n.bits, 14, useRva, depth) + " >> " + expr(n.args[1], useRva, 11, depth);
            case ROL -> "rotl(" + expr(n.args[0], useRva, 0, depth) + ", " + expr(n.args[1], useRva, 0, depth) + ")";
            case ROR -> "rotr(" + expr(n.args[0], useRva, 0, depth) + ", " + expr(n.args[1], useRva, 0, depth) + ")";
            case EQ, FEQ -> cmp(n, "==", useRva, depth);
            case NE, FNE -> cmp(n, "!=", useRva, depth);
            case ULT, FLT -> cmp(n, "<", useRva, depth);
            case ULE, FLE -> cmp(n, "<=", useRva, depth);
            case UGT, FGT -> cmp(n, ">", useRva, depth);
            case UGE, FGE -> cmp(n, ">=", useRva, depth);
            case SLT -> signedCmp(n, "<", useRva, depth);
            case SLE -> signedCmp(n, "<=", useRva, depth);
            case SGT -> signedCmp(n, ">", useRva, depth);
            case SGE -> signedCmp(n, ">=", useRva, depth);
            case SELECT -> expr(n.args[0], useRva, 4, depth) + " ? " + expr(n.args[1], useRva, 4, depth) + " : " + expr(n.args[2], useRva, 4, depth);
            case CALL -> formatCall(n);
            default -> "v" + n.id;
        };
    }

    private String zeroExtend(FunctionSsa.Inst n, long useRva, int depth) {
        var src = ssa.all.get(n.args[0]);
        String value = expr(src.id, useRva, 0, depth);
        // C promotes uint8_t and uint16_t arithmetic to int. Truncate before merging
        // the result with a wider parent; otherwise a carry leaks into the next byte.
        if (src.bits == 8 || src.bits == 16) {
            return switch (src.kind) {
                case ADD, SUB, MUL, SHL, LSHR, ASHR, NEG, NOT, XOR, AND, OR ->
                    "(" + cType(src.bits, false) + ")(" + value + ")";
                default -> value;
            };
        }
        return value;
    }

    private String formatSext(FunctionSsa.Inst n, long useRva, int depth) {
        var src = ssa.all.get(n.args[0]);
        int srcBits = src.bits;
        int innerId = n.args[0];
        if (src.kind == FunctionSsa.Kind.TRUNC && canInline(src) && src.bits == srcBits) {
            innerId = src.args[0];
        }
        String srcCast = "(" + cSignedType(srcBits) + ")" + expr(innerId, useRva, 14, depth);
        if (n.bits > srcBits) return "(" + cSignedType(n.bits) + ")" + srcCast;
        return srcCast;
    }

    /** True if `condId` reads a pre-update PHI variable that `emitPhiCopies(predBlk)` is about to overwrite in place. */
    private boolean condClobberedByPhiCopies(int condId, int predBlk) {
        var copies = phiCopiesByPred.get(predBlk);
        if (copies == null || copies.isEmpty()) return false;
        for (var cp : copies) {
            if (coalescedValIds.contains(cp.valId)) continue; // already updated before cond
            if (exprReferences(condId, cp.phiId, new HashSet<>())) return true;
        }
        return false;
    }

    private String formatTrunc(FunctionSsa.Inst n, long useRva, int depth) {
        var src = ssa.all.get(n.args[0]);
        if (src.kind == FunctionSsa.Kind.ZEXT && canInline(src) && ssa.all.get(src.args[0]).bits == n.bits) {
            return expr(src.args[0], useRva, 0, depth);
        }
        if (src.kind == FunctionSsa.Kind.CONST) {
            return expr(src.id, useRva, 0, depth);
        }
        return "(" + cType(n.bits, false) + ")" + expr(n.args[0], useRva, 14, depth);
    }

    /** Sound C99 shift: widen narrow/ZEXT operands to `(uint64_t)` on 64-bit shifts so `u32 << 32` is never C99 UB! */
    private String formatShift(FunctionSsa.Inst n, String op, long useRva, int depth) {
        var a = ssa.all.get(n.args[0]);
        String lhs;
        if (isPointerNode(a.id)) {
            lhs = ptrAsUint(a, useRva, depth);
        } else {
            boolean narrow = a.bits < n.bits
                || (a.kind == FunctionSsa.Kind.ZEXT && a.args.length == 1 && ssa.all.get(a.args[0]).bits < n.bits);
            if (narrow && n.bits == 64) {
                lhs = "(uint64_t)" + expr(a.id, useRva, 14, depth);
            } else {
                lhs = expr(a.id, useRva, 10, depth);
            }
        }
        String rhs = isPointerNode(n.args[1]) ? ptrAsUint(ssa.all.get(n.args[1]), useRva, depth) : expr(n.args[1], useRva, 11, depth);
        return lhs + " " + op + " " + rhs;
    }

    /** Clean signed subtraction for negative 32-bit sign-extended offsets (`x + 0xfffffffffffffffd` -> `x - 3`). */
    private String formatAdd(FunctionSsa.Inst n, long useRva, int depth) {
        var b = ssa.all.get(n.args[1]);
        if (b.kind == FunctionSsa.Kind.CONST && n.bits >= 32) {
            long sv = n.bits == 32 ? (int) b.imm : b.imm;
            if (sv < 0 && sv >= -0x7fffffffL) {
                long mag = -sv;
                String aStr = isPointerNode(n.args[0])
                    ? ptrAsUint(ssa.all.get(n.args[0]), useRva, depth)
                    : expr(n.args[0], useRva, 11, depth);
                String magStr = (mag >= 0 && mag <= 9) ? Long.toString(mag) : "0x" + Long.toHexString(mag);
                return aStr + " - " + magStr;
            }
        }
        return bin(n, "+", 11, false, useRva, depth);
    }

    private String formatAnd(FunctionSsa.Inst n, long useRva, int depth) {
        // Drop redundant `(uint8_t)` in `((uint8_t)x & 1)` when rhs constant fits in <= 0xff
        int aId = n.args[0], bId = n.args[1];
        var a = ssa.all.get(aId);
        var b = ssa.all.get(bId);
        if (b.kind == FunctionSsa.Kind.CONST && b.imm >= 0 && b.imm <= 0xff
                && a.kind == FunctionSsa.Kind.TRUNC && a.bits == 8 && canInline(a)) {
            return expr(a.args[0], useRva, 7, depth) + " & " + expr(bId, useRva, 8, depth);
        }
        return bin(n, "&", 7, false, useRva, depth);
    }

    private String signedExpr(int id, int bits, int minPrec, long useRva, int depth) {
        var n = ssa.all.get(id);
        if (n.kind == FunctionSsa.Kind.CONST) {
            long sv = switch (bits) {
                case 8 -> (byte) n.imm;
                case 16 -> (short) n.imm;
                case 32 -> (int) n.imm;
                default -> n.imm;
            };
            return Long.toString(sv);
        }
        int innerId = id;
        if (n.kind == FunctionSsa.Kind.TRUNC && canInline(n) && n.bits == bits) {
            innerId = n.args[0];
        } else if (n.kind == FunctionSsa.Kind.ZEXT && canInline(n) && ssa.all.get(n.args[0]).bits == bits) {
            innerId = n.args[0];
        }
        return "(" + cSignedType(bits) + ")" + expr(innerId, useRva, 14, depth);
    }

    private String signedCmp(FunctionSsa.Inst n, String op, long useRva, int depth) {
        int bits = ssa.all.get(n.args[0]).bits;
        return signedExpr(n.args[0], bits, 14, n.rva, depth) + " " + op + " " + signedExpr(n.args[1], bits, 14, n.rva, depth);
    }

    private boolean isPointerNode(int id) {
        if (id < 0 || id >= ssa.all.size()) return false;
        if (ssaPtrType.containsKey(id)) return true;
        var n = ssa.all.get(id);
        if (n.kind == FunctionSsa.Kind.GLOBAL_ADDR || n.kind == FunctionSsa.Kind.STACK_ADDR) return true;
        if (n.kind == FunctionSsa.Kind.PARAM) {
            if (autoStructs.containsKey(n.text) || paramElemTypes.containsKey(n.text)) return true;
            var ps = paramMap.get(n.text);
            if (ps != null && ps.type().contains("*")) return true;
        }
        return false;
    }

    private String ptrAsUint(FunctionSsa.Inst node, long useRva, int depth) {
        if (node.kind == FunctionSsa.Kind.GLOBAL_ADDR) {
            return "(uintptr_t)(" + expr(node.id, useRva, 0, depth) + ")";
        }
        return "(uintptr_t)" + expr(node.id, useRva, 14, depth);
    }

    private String bin(FunctionSsa.Inst n, String op, int p, boolean nonAssocRight, long useRva, int depth) {
        // Sound pointer arithmetic: prevent C from scaling byte offsets by sizeof(*ptr) on EITHER operand!
        if (n.kind == FunctionSsa.Kind.ADD && n.args.length == 2) {
            var a = ssa.all.get(n.args[0]);
            var b = ssa.all.get(n.args[1]);
            boolean ptrA = isPointerNode(a.id);
            boolean ptrB = isPointerNode(b.id);
            if (ptrA && !ptrB) {
                Integer elemBytes = ssaPtrElemBytes.get(a.id);
                if (ssaPtrType.containsKey(n.id) && elemBytes != null && elemBytes > 1) {
                    String scaled = scaledIndexExpr(b, elemBytes, useRva, depth);
                    if (scaled != null) return expr(a.id, useRva, p, depth) + " + " + scaled;
                }
                return ptrAsUint(a, useRva, depth) + " + " + expr(b.id, useRva, p + 1, depth);
            }
            if (!ptrA && ptrB) {
                Integer elemBytes = ssaPtrElemBytes.get(b.id);
                if (ssaPtrType.containsKey(n.id) && elemBytes != null && elemBytes > 1) {
                    String scaled = scaledIndexExpr(a, elemBytes, useRva, depth);
                    if (scaled != null) return expr(b.id, useRva, p, depth) + " + " + scaled;
                }
                return expr(a.id, useRva, p, depth) + " + " + ptrAsUint(b, useRva, depth);
            }
            if (ptrA && ptrB) {
                return ptrAsUint(a, useRva, depth) + " + " + ptrAsUint(b, useRva, depth);
            }
        }
        if (n.args.length == 2 && (n.kind == FunctionSsa.Kind.SUB || n.kind == FunctionSsa.Kind.AND
                || n.kind == FunctionSsa.Kind.OR || n.kind == FunctionSsa.Kind.XOR
                || n.kind == FunctionSsa.Kind.SHL || n.kind == FunctionSsa.Kind.LSHR
                || n.kind == FunctionSsa.Kind.MUL || n.kind == FunctionSsa.Kind.UDIV || n.kind == FunctionSsa.Kind.UREM)) {
            boolean ptrA = isPointerNode(n.args[0]);
            boolean ptrB = isPointerNode(n.args[1]);
            if (ptrA || ptrB) {
                String lhs = ptrA ? ptrAsUint(ssa.all.get(n.args[0]), useRva, depth) : expr(n.args[0], useRva, p, depth);
                String rhs = ptrB ? ptrAsUint(ssa.all.get(n.args[1]), useRva, depth) : expr(n.args[1], useRva, nonAssocRight ? p + 1 : p, depth);
                return lhs + " " + op + " " + rhs;
            }
        }
        String lhs = expr(n.args[0], useRva, p, depth);
        String rhs = expr(n.args[1], useRva, nonAssocRight ? p + 1 : p, depth);
        if (op.equals("|") || op.equals("^")) {
            if (ssa.all.get(n.args[0]).kind == FunctionSsa.Kind.AND) lhs = "(" + lhs + ")";
            if (ssa.all.get(n.args[1]).kind == FunctionSsa.Kind.AND) rhs = "(" + rhs + ")";
        }
        return lhs + " " + op + " " + rhs;
    }

    private String cmp(FunctionSsa.Inst n, String op, long useRva, int depth) {
        int p = (op.equals("==") || op.equals("!=")) ? 8 : 9;
        var a = ssa.all.get(n.args[0]);
        var b = ssa.all.get(n.args[1]);
        boolean ptrA = isPointerNode(a.id);
        boolean ptrB = isPointerNode(b.id);
        boolean zeroA = a.kind == FunctionSsa.Kind.CONST && a.imm == 0;
        boolean zeroB = b.kind == FunctionSsa.Kind.CONST && b.imm == 0;
        boolean castA = (ptrA && !ptrB && !zeroB) || (ptrA && ptrB && !op.equals("==") && !op.equals("!="));
        boolean castB = (!ptrA && ptrB && !zeroA) || (ptrA && ptrB && !op.equals("==") && !op.equals("!="));
        String lhs = castA ? ptrAsUint(a, n.rva, depth) : expr(a.id, n.rva, p + 1, depth);
        String rhs = castB ? ptrAsUint(b, n.rva, depth) : expr(b.id, n.rva, p + 1, depth);
        return lhs + " " + op + " " + rhs;
    }

    private static int prec(FunctionSsa.Kind k) {
        return switch (k) {
            case PARAM, CONST, FCONST, LOAD, GS_LOAD, CARRY, CALL, STACK_ADDR, GLOBAL_ADDR, BSWAP, FSQRT, FMIN, FMAX, ROL, ROR -> 15;
            case NOT, NEG, FNEG, ZEXT, SEXT, TRUNC, I2F, F2I, F2F -> 14;
            case MUL, FMUL, UDIV, SDIV, FDIV, UREM, SREM -> 12;
            case ADD, FADD, SUB, FSUB -> 11;
            case SHL, LSHR, ASHR -> 10;
            case ULT, ULE, UGT, UGE, SLT, SLE, SGT, SGE, FLT, FLE, FGT, FGE -> 9;
            case EQ, NE, FEQ, FNE -> 8;
            case AND -> 7;
            case XOR -> 6;
            case OR -> 5;
            case SELECT -> 3;
            default -> 15;
        };
    }

    private boolean isCallReturnDereferenced(int callId) {
        Set<Integer> derived = new HashSet<>();
        derived.add(callId);
        boolean changed = true;
        while (changed) {
            changed = false;
            for (var inst : ssa.all) {
                if (inst.dead) continue;
                if ((inst.kind == FunctionSsa.Kind.LOAD || inst.kind == FunctionSsa.Kind.STORE)
                        && inst.args.length >= 1 && derived.contains(inst.args[0])) {
                    return true;
                }
                if (inst.kind == FunctionSsa.Kind.ADD && inst.args.length == 2
                        && (derived.contains(inst.args[0]) || derived.contains(inst.args[1]))) {
                    if (derived.add(inst.id)) changed = true;
                } else if (inst.kind == FunctionSsa.Kind.PHI) {
                    for (int a : inst.args) if (derived.contains(a)) { if (derived.add(inst.id)) changed = true; break; }
                }
            }
        }
        return false;
    }

    private String formatCall(FunctionSsa.Inst n) {
        // Record external call specs (arity, return type, float args, dereferenced pointer return) for harness stubs
        if (!n.text.equals(ssa.functionName)) {
            boolean isPair = pairVarByCall.containsKey(n.id);
            boolean retPtr = isCallReturnDereferenced(n.id);
            String retTy = isPair ? "pair64_t"
                : n.bits == 0 ? "void" : cType(n.bits, n.isFloat);
            int[] fArgs = new int[n.args.length];
            for (int k = 0; k < n.args.length; k++) {
                var a = ssa.all.get(n.args[k]);
                if (a.isFloat) fArgs[k] = a.bits == 32 ? 32 : 64;
            }
            var prev = externalCalls.get(n.text);
            if (prev == null || (isPair && !prev.isPair) || (retPtr && !prev.returnsPtr) || n.args.length > prev.argCount) {
                externalCalls.put(n.text, new CallSpec(n.text, n.imm, Math.max(prev == null ? 0 : prev.argCount, n.args.length),
                    (prev != null && prev.isPair) ? "pair64_t" : retTy, isPair || (prev != null && prev.isPair), fArgs,
                    retPtr || (prev != null && prev.returnsPtr)));
            }
        }
        AbiAnalyzer.ImportProto impProto = (!forCompile && types != null) ? AbiAnalyzer.protoForImport(n.text) : null;
        var args = new ArrayList<String>();
        for (int k = 0; k < n.args.length; k++) {
            var a = ssa.all.get(n.args[k]);
            if (a.kind == FunctionSsa.Kind.GLOBAL_ADDR && k + 1 < n.args.length) {
                var next = ssa.all.get(n.args[k + 1]);
                if (next.kind == FunctionSsa.Kind.CONST && next.imm >= 1 && next.imm <= 256) {
                    String exact = image.stringSlice(a.imm, (int) next.imm);
                    if (exact != null) {
                        args.add(exact);
                        args.add(expr(n.args[k + 1], n.rva, 0, 0));
                        k++;
                        continue;
                    }
                }
            }
            if (impProto != null && a.kind == FunctionSsa.Kind.CONST) {
                String eg = impProto.enumGroup(k);
                if (eg != null) {
                    String sym = types.formatEnum(eg, a.imm);
                    if (sym != null) {
                        args.add(sym);
                        continue;
                    }
                }
            }
            args.add(expr(n.args[k], n.rva, 0, 0));
        }
        if (!forCompile && n.vtableSlotOff >= 0 && types != null) {
            String thisReg = n.vtableThisReg;
            String clsType = null;
            String thisExpr = !args.isEmpty() ? args.getFirst() : (thisReg != null ? thisReg : "this");
            if (thisReg != null) {
                if (paramMap.containsKey(thisReg)) {
                    clsType = paramMap.get(thisReg).type();
                    thisExpr = paramMap.get(thisReg).name();
                } else if (inferredParamTypes.containsKey(thisReg)) {
                    clsType = inferredParamTypes.get(thisReg);
                }
            }
            String method = clsType != null ? types.resolveVTableMethod(clsType, n.vtableSlotOff) : null;
            if (method != null) {
                if (args.isEmpty()) args.add(thisExpr);
                return thisExpr + "->vtable->" + method + "(" + String.join(", ", args) + ")";
            }
            return "(*((void **)(*(uintptr_t *)" + thisExpr + " + 0x" + Long.toHexString(n.vtableSlotOff) + ")))(" + String.join(", ", args) + ")";
        }
        if (!forCompile && n.callTargetId >= 0) {
            String callee = expr(n.callTargetId, n.rva, 15, 0);
            String forcedProto = callSignatures.get(n.rva);
            if (forcedProto != null && !forcedProto.isBlank()) {
                return "((" + forcedProto.strip() + ")" + callee + ")(" + String.join(", ", args) + ")";
            }
            boolean simple = callee.matches("[A-Za-z_]\\w*");
            if (n.kind == FunctionSsa.Kind.TAIL_CALL && !simple) {
                return "((void (*)(void))(" + callee + "))(" + String.join(", ", args) + ")";
            }
            String fnExpr = simple ? callee : "(" + callee + ")";
            return fnExpr + "(" + String.join(", ", args) + ")";
        }
        String callName = (!forCompile && n.displayText != null) ? n.displayText : n.text;
        if (!forCompile && callSignatures.containsKey(n.rva)) {
            String forcedProto = callSignatures.get(n.rva).strip();
            return "/* " + forcedProto + " */ " + callName + "(" + String.join(", ", args) + ")";
        }
        return callName + "(" + String.join(", ", args) + ")";
    }

    /** Canonicalize `v = init; while (cond) { ...; v++/v += k; }` into clean C99 `for (v = init; cond; step) {`. */
    private List<FunctionC.Row> canonicalizeForLoops(List<FunctionC.Row> rows) {
        var initPat = java.util.regex.Pattern.compile("^(\\s*)([A-Za-z_]\\w*)\\s*=\\s*([^;]+);$");
        var whilePat = java.util.regex.Pattern.compile("^(\\s*)while\\s*\\((.+)\\)\\s*\\{$");
        var stepPat = java.util.regex.Pattern.compile("^(\\s*)([A-Za-z_]\\w*)(\\+\\+|--|\\s*\\+=\\s*[^;]+|\\s*-=\\s*[^;]+);$");
        List<FunctionC.Row> out = new ArrayList<>(rows);
        for (int i = 1; i < out.size(); i++) {
            var wm = whilePat.matcher(out.get(i).text());
            if (!wm.matches()) continue;
            String pad = wm.group(1), cond = wm.group(2);
            if ("1".equals(cond.trim())) continue;
            var im = initPat.matcher(out.get(i - 1).text());
            if (!im.matches() || !im.group(1).equals(pad)) continue;
            String var = im.group(2), initVal = im.group(3).trim();
            if (!java.util.regex.Pattern.compile("\\b" + java.util.regex.Pattern.quote(var) + "\\b").matcher(cond).find()) continue;
            // Find matching closing brace for this while loop and confirm zero `continue;` inside
            int depth = 1, closeIdx = -1;
            boolean hasContinue = false;
            for (int j = i + 1; j < out.size(); j++) {
                String t = out.get(j).text().trim();
                if (t.endsWith("{")) depth++;
                if (t.startsWith("}")) {
                    depth--;
                    if (depth == 0) { closeIdx = j; break; }
                }
                if (depth == 1 && t.equals("continue;")) { hasContinue = true; break; }
            }
            if (closeIdx <= i + 1 || hasContinue) continue;
            // Check that the last statement in the loop body updates `var` at `pad + "    "` indentation
            var sm = stepPat.matcher(out.get(closeIdx - 1).text());
            if (!sm.matches() || !sm.group(1).equals(pad + "    ") || !sm.group(2).equals(var)) continue;
            String stepExpr = var + sm.group(3);
            long whileRva = out.get(i).address();
            out.set(i, new FunctionC.Row(whileRva, pad + "for (" + var + " = " + initVal + "; " + cond + "; " + stepExpr + ") {", false));
            out.remove(closeIdx - 1);
            out.remove(i - 1);
            i--;
        }
        return out;
    }

    /** Annotate emitted C99 rows with observed Windows x64 SEH `__try` / `__except` / `__finally` boundaries. */
    private List<FunctionC.Row> annotateSehScopes(List<FunctionC.Row> rows) {
        List<FunctionC.Row> out = new ArrayList<>(rows.size() + sehScopes.size() * 2);
        Set<Integer> opened = new HashSet<>(), closed = new HashSet<>();
        for (var row : rows) {
            long r = row.address();
            for (int i = 0; i < sehScopes.size(); i++) {
                var sc = sehScopes.get(i);
                if (!opened.contains(i) && r >= sc.beginRva() && r < sc.endRva()) {
                    opened.add(i);
                    out.add(new FunctionC.Row(sc.beginRva(), "    /* __try {  [SEH 0x%08X..0x%08X) */".formatted(sc.beginRva(), sc.endRva()), false));
                } else if (opened.contains(i) && !closed.contains(i) && r >= sc.endRva()) {
                    closed.add(i);
                    String kind = sc.isFinally() ? "__finally" : "__except";
                    out.add(new FunctionC.Row(sc.endRva(), "    /* } %s (handler=0x%08X%s) */".formatted(
                        kind, sc.handlerRva(), sc.jumpTargetRva() != 0 ? ", target=0x%08X".formatted(sc.jumpTargetRva()) : ""), false));
                }
            }
            out.add(row);
        }
        for (int i = 0; i < sehScopes.size(); i++) {
            if (opened.contains(i) && !closed.contains(i)) {
                var sc = sehScopes.get(i);
                out.add(new FunctionC.Row(sc.endRva(), "    /* } %s (handler=0x%08X) */".formatted(
                    sc.isFinally() ? "__finally" : "__except", sc.handlerRva()), false));
            }
        }
        return out;
    }

    private static String formatLocalDecl(String cType, String name) {
        String t = cType.strip();
        int br = t.indexOf('[');
        if (br > 0) return t.substring(0, br).strip() + " " + name + t.substring(br);
        return t.endsWith("*") ? t + name : t + " " + name;
    }

    private List<StackSlotInfo> stackFrameLayout() {
        TreeSet<Long> allDeclaredSlots = new TreeSet<>();
        allDeclaredSlots.addAll(scalarSlotBits.keySet());
        allDeclaredSlots.addAll(arraySlotLens.keySet());
        allDeclaredSlots.addAll(addressOnlySlots);
        TreeSet<Long> allObserved = new TreeSet<>(ssa.stackSlots);
        allObserved.addAll(allDeclaredSlots);

        List<StackSlotInfo> out = new ArrayList<>();
        for (long slot : allDeclaredSlots) {
            String canon = Effects.slotName(slot);
            String disp = localNames.getOrDefault(canon, canon);
            String userTy = localTypes.get(canon);
            int sz;
            String ty;
            if (arraySlotLens.containsKey(slot)) {
                sz = arraySlotLens.get(slot);
                ty = "uint8_t[" + sz + "]";
            } else if (scalarSlotBits.containsKey(slot)) {
                int bits = scalarSlotBits.get(slot);
                sz = Math.max(1, bits / 8);
                ty = cType(bits, scalarSlotFloat.getOrDefault(slot, false));
            } else {
                Long next = allObserved.higher(slot);
                sz = (int) ((next != null && next - slot > 0 && next - slot <= 0x100) ? (next - slot) : 24);
                ty = "uint8_t[0x" + Long.toHexString(sz) + "]";
            }
            boolean isUser = userTy != null && !userTy.isBlank();
            out.add(new StackSlotInfo(slot, canon, disp, sz, isUser ? userTy.strip() : ty, isUser));
        }
        return List.copyOf(out);
    }

    /** If `offsetInst` equals `idx * elemBytes` (or `const` divisible by `elemBytes`), return clean C index expression. */
    private String scaledIndexExpr(FunctionSsa.Inst offsetInst, int elemBytes, long useRva, int depth) {
        if (elemBytes == 1) return expr(offsetInst.id, useRva, 0, depth);
        if (offsetInst.kind == FunctionSsa.Kind.CONST && offsetInst.imm >= 0 && (offsetInst.imm % elemBytes) == 0) {
            return Long.toString(offsetInst.imm / elemBytes);
        }
        if (offsetInst.kind == FunctionSsa.Kind.MUL && offsetInst.args.length == 2) {
            var m0 = ssa.all.get(offsetInst.args[0]);
            var m1 = ssa.all.get(offsetInst.args[1]);
            if (m1.kind == FunctionSsa.Kind.CONST && m1.imm == elemBytes) return expr(m0.id, useRva, 0, depth);
            if (m0.kind == FunctionSsa.Kind.CONST && m0.imm == elemBytes) return expr(m1.id, useRva, 0, depth);
        }
        if (offsetInst.kind == FunctionSsa.Kind.SHL && offsetInst.args.length == 2) {
            var s1 = ssa.all.get(offsetInst.args[1]);
            if (s1.kind == FunctionSsa.Kind.CONST && (1L << s1.imm) == elemBytes) {
                return expr(offsetInst.args[0], useRva, 0, depth);
            }
        }
        return null;
    }

    private String formatMemTarget(int addrId, int bits, boolean isFloat) {
        var addr = ssa.all.get(addrId);
        int accessBytes = Math.max(1, bits / 8);
        String accessType = cType(bits, isFloat);

        // 1. Stack variable (with unified byte-buffer aliasing for overlapping sub-slot accesses!)
        if (addr.kind == FunctionSsa.Kind.STACK_ADDR) {
            Long ovBase = overlapBufBase.get(addr.imm);
            if (ovBase != null) {
                String bCanon = Effects.slotName(ovBase);
                String bName = localNames.getOrDefault(bCanon, bCanon);
                long delta = addr.imm - ovBase;
                if (bits == 8 && !isFloat) {
                    return bName + "[" + (delta < 10 ? delta : "0x" + Long.toHexString(delta)) + "]";
                }
                String ptrExpr = delta == 0 ? bName : (bName + " + 0x" + Long.toHexString(delta));
                return "*(" + accessType + " *)(" + ptrExpr + ")";
            }
            String name = localNames.getOrDefault(addr.text, addr.text);
            int slotW = scalarSlotBits.getOrDefault(addr.imm, bits);
            boolean slotF = scalarSlotFloat.getOrDefault(addr.imm, false);
            return (slotW == bits && slotF == isFloat) ? name : "*(" + accessType + " *)(&" + name + ")";
        }

        // 2. Direct PARAM dereference (user signature struct / char* / auto-synthesized struct / typed pointer)
        if (addr.kind == FunctionSsa.Kind.PARAM) {
            if (paramMap.containsKey(addr.text)) {
                var ps = paramMap.get(addr.text);
                String st = ps.pointedStruct(types);
                if (st != null) {
                    var fld = types.structs.get(st).fieldAt(0);
                    if (fld != null && fld.offset() == 0) return ps.name() + "->" + fld.name();
                }
                if (ps.isCharPtr() && bits == 8) return ps.name() + "[0]";
            }
            AutoStruct ast = autoStructs.get(addr.text);
            if (ast != null) {
                FieldInfo fi = ast.fields.get(0L);
                if (fi != null && fi.sizeBytes == accessBytes && fi.isFloat == isFloat) {
                    return addr.text + "->field_0";
                }
            }
            if (accessType.equals(paramElemTypes.get(addr.text))) {
                return addr.text + "[0]";
            }
        }

        // 2b. Nested struct pointer direct dereference (`rcx->field_10->field_0` or `v5->field_0`)
        AutoStruct nestedDirect = nestedLoadStructs.get(addr.id);
        if (nestedDirect != null) {
            FieldInfo fi = nestedDirect.fields.get(0L);
            if (fi != null && fi.sizeBytes == accessBytes && fi.isFloat == isFloat) {
                return expr(addr.id, addr.rva, 15, 0) + "->field_0";
            }
        }

        // 3. Base + offset / index (`rcx->field_8`, `rcx->field_10->field_4`, `rcx[i]`, `v28[v48]`)
        if (addr.kind == FunctionSsa.Kind.ADD && addr.args.length == 2) {
            var lhs = ssa.all.get(addr.args[0]);
            var rhs = ssa.all.get(addr.args[1]);
            // 3-nested. Nested struct pointer + const (`rcx->field_10->field_4` or `v5->field_4`)!
            AutoStruct nestedInner = nestedLoadStructs.get(lhs.id);
            if (nestedInner != null && rhs.kind == FunctionSsa.Kind.CONST) {
                FieldInfo fi = nestedInner.fields.get(rhs.imm);
                if (fi != null && fi.sizeBytes == accessBytes && fi.isFloat == isFloat) {
                    return expr(lhs.id, addr.rva, 15, 0) + "->field_" + Long.toHexString(rhs.imm);
                }
            }
            // 3a. User signature struct/char* + const
            if (lhs.kind == FunctionSsa.Kind.PARAM && rhs.kind == FunctionSsa.Kind.CONST && paramMap.containsKey(lhs.text)) {
                var ps = paramMap.get(lhs.text);
                long disp = rhs.imm;
                String st = ps.pointedStruct(types);
                if (st != null && disp >= 0) {
                    var fld = types.structs.get(st).fieldAt(disp);
                    if (fld != null && fld.offset() == disp) return ps.name() + "->" + fld.name();
                }
                if (ps.isCharPtr() && bits == 8 && disp >= 0) return ps.name() + "[" + disp + "]";
            }
            // 3b. Auto-synthesized struct field `rcx->field_8`!
            if (lhs.kind == FunctionSsa.Kind.PARAM && rhs.kind == FunctionSsa.Kind.CONST && autoStructs.containsKey(lhs.text)) {
                FieldInfo fi = autoStructs.get(lhs.text).fields.get(rhs.imm);
                if (fi != null && fi.sizeBytes == accessBytes && fi.isFloat == isFloat) {
                    return lhs.text + "->field_" + Long.toHexString(rhs.imm);
                }
            }
            // 3c. Typed array pointer indexing `rcx[v19]` or `v28[v48]`!
            String basePt = ssaPtrType.get(lhs.id);
            Integer baseElem = ssaPtrElemBytes.get(lhs.id);
            if (basePt != null && baseElem != null && baseElem == accessBytes && basePt.equals(accessType + " *")) {
                String idxExpr = scaledIndexExpr(rhs, baseElem, addr.rva, 0);
                if (idxExpr != null) {
                    return expr(lhs.id, addr.rva, 15, 0) + "[" + idxExpr + "]";
                }
            }
        }

        // 4. Direct typed pointer PHI/PARAM dereference
        String directPt = ssaPtrType.get(addr.id);
        if (directPt != null && directPt.equals(accessType + " *")) {
            return "*" + expr(addr.id, addr.rva, 14, 0);
        }

        return "*(" + accessType + " *)(" + expr(addrId, addr.rva, 0, 1) + ")";
    }

    private FunctionSsa.Inst findTerminator(FunctionSsa.BlockIR blk) {
        for (int i = blk.insts.size() - 1; i >= 0; i--) {
            var inst = blk.insts.get(i);
            if (inst.dead) continue;
            if (inst.kind == FunctionSsa.Kind.BR || inst.kind == FunctionSsa.Kind.COND_BR
                    || inst.kind == FunctionSsa.Kind.SWITCH || inst.kind == FunctionSsa.Kind.RET
                    || inst.kind == FunctionSsa.Kind.TAIL_CALL || inst.kind == FunctionSsa.Kind.TRAP) {
                return inst;
            }
        }
        return null;
    }

    private String simpleSsaReturn(int bi) {
        if (bi < 0 || bi >= ssa.blocks.size()) return null;
        var blk = ssa.blocks.get(bi);
        if (hasBlockPhi(bi) || phiCopiesByPred.containsKey(bi)) return null;
        var ret = findTerminator(blk);
        if (ret == null || ret.kind != FunctionSsa.Kind.RET) return null;
        if (!emittedStmts(blk, ret).isEmpty()) return null;
        if (ret.args.length == 0) return "return;";
        if (ret.args.length == 1) {
            var rv = ssa.all.get(ret.args[0]);
            if (rv.kind == FunctionSsa.Kind.CONST) {
                if (rv.imm == 0xffffffffL || rv.imm == -1L) return "return -1;";
                return "return " + (rv.imm >= 0 && rv.imm <= 9 ? Long.toString(rv.imm) : "0x" + Long.toHexString(rv.imm)) + ";";
            }
            if (rv.kind == FunctionSsa.Kind.FCONST) return "return " + FunctionSsa.formatFloatBits(rv.imm, rv.bits) + ";";
            return "return " + expr(ret.args[0], ret.rva, 0, 0) + ";";
        }
        return null;
    }

    private void emitJump(int target, long at, String pad, int loopHead, int loopExit) {
        if (target == loopHead) body.add(new FunctionC.Row(at, pad + "continue;", false));
        else if (target == loopExit) body.add(new FunctionC.Row(at, pad + "break;", false));
        else {
            usedLabels.set(target);
            body.add(new FunctionC.Row(at, pad + "goto loc_%08X;".formatted(ssa.blocks.get(target).startRva), false));
        }
    }

    private boolean isKnownFloatStoreTarget(int addrId, int bits) {
        if (bits != 32 && bits != 64) return false;
        String want = bits == 32 ? "float" : "double";
        var addr = ssa.all.get(addrId);
        if (addr.kind == FunctionSsa.Kind.PARAM) {
            var m = inferredStructOffsets.get(addr.text);
            return m != null && m.containsKey(0L) && want.equals(m.get(0L).type);
        }
        if (addr.kind == FunctionSsa.Kind.ADD && addr.args.length == 2) {
            var a = ssa.all.get(addr.args[0]);
            var b = ssa.all.get(addr.args[1]);
            if (a.kind == FunctionSsa.Kind.PARAM && b.kind == FunctionSsa.Kind.CONST) {
                var m = inferredStructOffsets.get(a.text);
                return m != null && m.containsKey(b.imm) && want.equals(m.get(b.imm).type);
            }
        }
        return false;
    }

    private static int x86ParamOrder(String reg) {
        return switch (reg) {
            case "rcx" -> 0;
            case "rdx" -> 1;
            case "arg1" -> 2;
            case "arg2" -> 3;
            case "arg3" -> 4;
            case "arg4" -> 5;
            case "arg5" -> 6;
            case "arg6" -> 7;
            case "arg7" -> 8;
            case "arg8" -> 9;
            case "arg9" -> 10;
            default -> 20;
        };
    }

    private static int win64ParamOrder(String reg) {
        return switch (reg) {
            case "rcx", "xmm0" -> 0;
            case "rdx", "xmm1" -> 1;
            case "r8", "xmm2" -> 2;
            case "r9", "xmm3" -> 3;
            case "arg5" -> 4;
            case "arg6" -> 5;
            case "arg7" -> 6;
            case "arg8" -> 7;
            case "arg9" -> 8;
            default -> 10;
        };
    }

    private static int sysV64ParamOrder(String reg) {
        return switch (reg) {
            case "rdi", "xmm0" -> 0;
            case "rsi", "xmm1" -> 1;
            case "rdx", "xmm2" -> 2;
            case "rcx", "xmm3" -> 3;
            case "r8", "xmm4" -> 4;
            case "r9", "xmm5" -> 5;
            case "xmm6" -> 6;
            case "xmm7" -> 7;
            case "arg7" -> 6;
            case "arg8" -> 7;
            case "arg9" -> 8;
            case "arg10" -> 9;
            case "arg11" -> 10;
            default -> 20;
        };
    }

    private static String cType(int bits, boolean isFloat) {
        if (isFloat) return bits == 32 ? "float" : "double";
        return switch (bits) {
            case 1 -> "bool";
            case 8 -> "uint8_t";
            case 16 -> "uint16_t";
            case 32 -> "uint32_t";
            case 128 -> "u128";
            default -> "uint64_t";
        };
    }

    private static String cSignedType(int bits) {
        return switch (bits) {
            case 8 -> "int8_t";
            case 16 -> "int16_t";
            case 32 -> "int32_t";
            default -> "int64_t";
        };
    }
}
