package omb;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Inter-procedural type & signature propagation engine (OhMyBinary 1.0.2).
 * Summarizes known Win32/UCRT/Winsock imports AND internal callees (bounded depth, cycle-safe) so callers
 * inherit callee parameter pointer/array/struct layouts and callee pointer/float return types automatically.
 */
final class TypePropagator {
    record FieldHint(String cType, int sizeBytes, boolean isFloat) {}

    record ArgHint(String cType, int elemBytes, boolean isFloat, boolean isPointer,
                   TreeMap<Long, FieldHint> structFields) {
        boolean hasStruct() { return structFields != null && structFields.size() >= 2 && !structFields.containsKey(-1L); }
    }

    record FuncSummary(String retType, int retElemBytes, boolean retPointer, Map<Integer, ArgHint> argHints) {}

    private static final Map<String, FuncSummary> CACHE = new ConcurrentHashMap<>();
    private static final Map<String, FuncSummary> USER_SIGNATURES = new ConcurrentHashMap<>();
    private static final Map<String, Map<String, String>> INCOMING_PARAM_TYPES = new ConcurrentHashMap<>();
    private static final ThreadLocal<Set<Long>> VISITING = ThreadLocal.withInitial(HashSet::new);

    private TypePropagator() {}

    /** Register an explicit user 'Y' C signature so all callers AND callees inherit its return & parameter types. */
    static FuncSummary registerUserSignature(Image image, long funcRva, String cSig) {
        if (image == null || funcRva <= 0 || cSig == null || cSig.isBlank()) return null;
        String key = image.hash() + ":" + funcRva;
        String clean = cSig.strip();
        int lp = clean.indexOf('(');
        if (lp <= 0) return null;
        String head = clean.substring(0, lp).trim();
        int sp = head.lastIndexOf(' ');
        String retType = sp > 0 ? head.substring(0, sp).trim() : "uint64_t";
        // Handle `Player* foo(...)` where '*' is attached to name or return type
        if (sp > 0 && head.substring(sp + 1).startsWith("*")) {
            retType = retType + " *";
        }
        Map<Integer, ArgHint> args = new LinkedHashMap<>();
        var parsedParams = FunctionC.parseSignatureParams(clean);
        for (int i = 0; i < parsedParams.size(); i++) {
            var ps = parsedParams.get(i);
            String t = normalizePtrType(ps.type());
            boolean ptr = t.endsWith("*");
            boolean flt = t.equals("float") || t.equals("double");
            args.put(i, new ArgHint(t, ptrElemBytes(t), flt, ptr, null));
        }
        String normRet = normalizePtrType(retType);
        FuncSummary sum = new FuncSummary(normRet, ptrElemBytes(normRet), normRet.endsWith("*"), args);
        USER_SIGNATURES.put(key, sum);
        CACHE.put(key, sum);
        return sum;
    }

    static Map<String, String> incomingParamTypes(Image image, long funcRva) {
        if (image == null || funcRva <= 0) return Map.of();
        return INCOMING_PARAM_TYPES.getOrDefault(image.hash() + ":" + funcRva, Map.of());
    }

    /**
     * Whole-program fixed-point type & signature propagation across an Analysis callgraph:
     *  1) Seeds user 'Y' signatures and C++ RTTI `Class::vfunc_i` `this` pointers.
     *  2) Propagates typed pointer/struct arguments top-down (caller -> callee) and return types bottom-up across up to 3 passes.
     */
    static int propagateWholeProgram(Analysis analysis) {
        if (analysis == null || analysis.image == null) return 0;
        Image img = analysis.image;
        String prefix = img.hash() + ":";
        USER_SIGNATURES.keySet().removeIf(k -> k.startsWith(prefix));
        INCOMING_PARAM_TYPES.keySet().removeIf(k -> k.startsWith(prefix));
        CACHE.keySet().removeIf(k -> k.startsWith(prefix));

        Set<Long> frontier = new LinkedHashSet<>();
        int updates = 0;

        // 1. Seed user signatures
        for (var e : analysis.book.signatures.entrySet()) {
            if (registerUserSignature(img, e.getKey(), e.getValue()) != null) {
                frontier.add(e.getKey());
                updates++;
            }
        }
        // 2. Seed C++ RTTI vtable methods (`this` = ClassName * in slot 0 / rcx)
        for (var vt : analysis.vtables) {
            String clsType = Types.sanitizeTypeName(vt.className()) + " *";
            for (long fnRva : vt.methods()) {
                if (putIncomingType(img, fnRva, "rcx", clsType)) {
                    frontier.add(fnRva);
                    updates++;
                }
            }
        }

        // 3. Multi-core parallel fixed-point top-down propagation (caller -> callees) up to 2048 callers/pass
        String[] gpr = {"rcx", "rdx", "r8", "r9"};
        AtomicInteger parUpdates = new AtomicInteger(updates);
        for (int pass = 0; pass < 3 && !frontier.isEmpty(); pass++) {
            Set<Long> nextFrontier = ConcurrentHashMap.newKeySet();
            List<Long> batch = frontier.size() > 2048 ? new ArrayList<>(frontier).subList(0, 2048) : new ArrayList<>(frontier);
            batch.parallelStream().forEach(callerRva -> {
                var range = img.at(callerRva);
                if (range == null || range.start() != callerRva || !range.isFunction() || range.size() > 16384) return;
                // Build caller's known param type map (user signature > incoming propagated)
                Map<String, String> callerTypes = new HashMap<>(incomingParamTypes(img, callerRva));
                String uSig = analysis.book.signatures.get(callerRva);
                if (uSig != null && !uSig.isBlank()) {
                    for (var ps : FunctionC.parseSignatureParams(uSig)) {
                        callerTypes.put(ps.reg(), normalizePtrType(ps.type()));
                    }
                }
                if (callerTypes.isEmpty()) return;

                var listing = analysis.listing(range);
                if (listing.rows().size() > 600) return;
                var flow = analysis.flow(range);
                var ssa = FunctionSsa.build(img, flow, analysis.symbols, Map.of());

                // Track SSA node -> propagated C type inside this caller (PARAMs + CALL return types)
                Map<Integer, String> nodeTypes = new HashMap<>();
                for (var inst : ssa.all) {
                    if (inst.dead) continue;
                    if (inst.kind == FunctionSsa.Kind.PARAM && callerTypes.containsKey(inst.text)) {
                        nodeTypes.put(inst.id, callerTypes.get(inst.text));
                    } else if (inst.kind == FunctionSsa.Kind.CALL && inst.imm > 0) {
                        FuncSummary sub = USER_SIGNATURES.get(prefix + inst.imm);
                        if (sub == null) sub = summarizeImport(inst.text);
                        if (sub != null && sub.retPointer()) nodeTypes.put(inst.id, sub.retType());
                    }
                }
                for (var inst : ssa.all) {
                    if (inst.dead || (inst.kind != FunctionSsa.Kind.CALL && inst.kind != FunctionSsa.Kind.TAIL_CALL)) continue;
                    if (inst.imm <= 0 || inst.imm == callerRva) continue;
                    if (analysis.book.signatures.containsKey(inst.imm)) continue; // never override explicit user signature
                    for (int k = 0; k < Math.min(inst.args.length, 4); k++) {
                        String argTy = nodeTypes.get(inst.args[k]);
                        if (argTy != null && argTy.endsWith("*") && !argTy.equals("void *")) {
                            String slotReg = img.bits() == 32 ? ("arg" + (k + 1)) : gpr[k];
                            if (putIncomingType(img, inst.imm, slotReg, argTy)) {
                                nextFrontier.add(inst.imm);
                                parUpdates.incrementAndGet();
                            }
                        }
                    }
                }
            });
            frontier = nextFrontier;
        }
        return parUpdates.get();
    }

    private static boolean putIncomingType(Image img, long funcRva, String reg, String cType) {
        String key = img.hash() + ":" + funcRva;
        var map = INCOMING_PARAM_TYPES.computeIfAbsent(key, k -> new ConcurrentHashMap<>());
        return map.putIfAbsent(reg, cType) == null;
    }

    private static String normalizePtrType(String raw) {
        if (raw == null) return "uint64_t";
        String s = raw.trim().replaceAll("\\s+", " ");
        if (s.endsWith("*") && !s.endsWith(" *")) s = s.substring(0, s.length() - 1).trim() + " *";
        return s;
    }

    static FuncSummary summarizeImport(String name) {
        var proto = AbiAnalyzer.protoForImport(name);
        if (proto == null) return null;
        Map<Integer, ArgHint> args = new LinkedHashMap<>();
        String[] pt = proto.paramTypes();
        for (int i = 0; i < pt.length; i++) {
            String t = pt[i];
            boolean ptr = t.endsWith("*");
            int eb = ptrElemBytes(t);
            boolean flt = t.equals("float") || t.equals("double");
            args.put(i, new ArgHint(t, eb, flt, ptr, null));
        }
        String rt = proto.retType();
        return new FuncSummary(rt, ptrElemBytes(rt), rt.endsWith("*"), args);
    }

    static FuncSummary summarizeFunction(Image image, Symbols symbols, long funcRva) {
        return summarizeRec(image, symbols, funcRva, 0);
    }

    private static FuncSummary summarizeRec(Image image, Symbols symbols, long funcRva, int depth) {
        if (image == null || funcRva <= 0 || depth > 2) return null;
        String key = image.hash() + ":" + funcRva;
        FuncSummary user = USER_SIGNATURES.get(key);
        if (user != null) return user;
        FuncSummary cached = CACHE.get(key);
        if (cached != null) return cached;

        Set<Long> vis = VISITING.get();
        if (!vis.add(funcRva)) return null;
        try {
            var range = image.at(funcRva);
            if (range == null || range.start() != funcRva || !range.isFunction() || range.size() > 16384) {
                return null;
            }
            var listing = Listing.decode(image, range);
            if (listing.rows().isEmpty() || listing.rows().size() > 600) return null;
            var flow = Flow.build(listing, image);
            var ssa = FunctionSsa.build(image, flow, symbols, Map.of());

            Map<String, TreeMap<Long, FieldHint>> paramAccesses = new LinkedHashMap<>();
            Map<String, ArgHint> paramPropagated = new LinkedHashMap<>();
            Map<Integer, String> callRetPtrTypes = new HashMap<>();

            // 1. Collect direct pointer/struct/indexed accesses on callee's own PARAMs
            for (var inst : ssa.all) {
                if (inst.dead) continue;
                if ((inst.kind == FunctionSsa.Kind.LOAD || inst.kind == FunctionSsa.Kind.STORE) && inst.args.length >= 1) {
                    observeAccess(ssa, ssa.all.get(inst.args[0]), inst.bits, inst.isFloat, paramAccesses);
                }
            }

            // 2. Transitive propagation from calls made by this callee (depth + 1)
            for (var inst : ssa.all) {
                if (inst.dead || (inst.kind != FunctionSsa.Kind.CALL && inst.kind != FunctionSsa.Kind.TAIL_CALL)) continue;
                FuncSummary sub = summarizeImport(inst.text);
                if (sub == null && inst.imm > 0 && inst.imm != funcRva) {
                    sub = summarizeRec(image, symbols, inst.imm, depth + 1);
                }
                if (sub == null) continue;
                if (sub.retPointer()) callRetPtrTypes.put(inst.id, sub.retType());
                for (int k = 0; k < inst.args.length; k++) {
                    ArgHint ah = sub.argHints().get(k);
                    if (ah == null || !ah.isPointer()) continue;
                    var a = ssa.all.get(inst.args[k]);
                    if (a.kind == FunctionSsa.Kind.PARAM && !"rsp".equals(a.text)) {
                        if (ah.hasStruct()) {
                            var m = paramAccesses.computeIfAbsent(a.text, x -> new TreeMap<>());
                            for (var fe : ah.structFields().entrySet()) m.putIfAbsent(fe.getKey(), fe.getValue());
                        } else {
                            paramPropagated.putIfAbsent(a.text, ah);
                        }
                    }
                }
            }

            // 3. Build argHints for Win64 parameter slots 0..3
            Map<Integer, ArgHint> argHints = new LinkedHashMap<>();
            String[] gpr = {"rcx", "rdx", "r8", "r9"};
            for (int slot = 0; slot < 4; slot++) {
                String reg = gpr[slot];
                var offs = paramAccesses.get(reg);
                if (offs != null && !offs.isEmpty()) {
                    if (!offs.containsKey(-1L) && offs.size() >= 2) {
                        argHints.put(slot, new ArgHint("void *", 0, false, true, new TreeMap<>(offs)));
                    } else {
                        Set<String> u = new HashSet<>();
                        int eb = 0;
                        for (var fi : offs.values()) { u.add(fi.cType()); eb = fi.sizeBytes(); }
                        if (u.size() == 1 && eb > 0) {
                            String et = u.iterator().next();
                            argHints.put(slot, new ArgHint(et + " *", eb, false, true, null));
                        } else {
                            argHints.put(slot, new ArgHint("void *", 0, false, true, null));
                        }
                    }
                } else if (paramPropagated.containsKey(reg)) {
                    argHints.put(slot, paramPropagated.get(reg));
                }
            }
            for (var inst : ssa.all) {
                if (!inst.dead && inst.kind == FunctionSsa.Kind.PARAM && inst.isFloat && inst.text.startsWith("xmm")) {
                    int idx = inst.text.charAt(3) - '0';
                    if (idx >= 0 && idx < 4) {
                        String ft = inst.bits == 32 ? "float" : "double";
                        argHints.putIfAbsent(idx, new ArgHint(ft, inst.bits / 8, true, false, null));
                    }
                }
            }

            // 4. Infer callee return type (void, float/double, or pointer returned from param/call)
            String retType = switch (ssa.returnKind) {
                case VOID -> "void";
                case FLOAT32 -> "float";
                case FLOAT64 -> "double";
                default -> "uint64_t";
            };
            boolean retPtr = false;
            int retElem = 0;
            if (ssa.returnKind == AbiAnalyzer.RetKind.INT64) {
                Set<String> retPtrCandidates = new HashSet<>();
                for (var inst : ssa.all) {
                    if (inst.dead || inst.kind != FunctionSsa.Kind.RET || inst.args.length != 1) continue;
                    var rv = ssa.all.get(inst.args[0]);
                    if (rv.kind == FunctionSsa.Kind.CALL && callRetPtrTypes.containsKey(rv.id)) {
                        retPtrCandidates.add(callRetPtrTypes.get(rv.id));
                    } else if (rv.kind == FunctionSsa.Kind.PARAM) {
                        int slot = gprSlot(rv.text);
                        ArgHint ah = slot >= 0 ? argHints.get(slot) : null;
                        if (ah != null && ah.isPointer() && !ah.hasStruct()) retPtrCandidates.add(ah.cType());
                    }
                }
                if (retPtrCandidates.size() == 1) {
                    retType = retPtrCandidates.iterator().next();
                    retPtr = retType.endsWith("*");
                    retElem = ptrElemBytes(retType);
                }
            }

            FuncSummary res = new FuncSummary(retType, retElem, retPtr, argHints);
            if (CACHE.size() > 4096) CACHE.clear();
            CACHE.put(key, res);
            return res;
        } finally {
            vis.remove(funcRva);
        }
    }

    private static void observeAccess(FunctionSsa ssa, FunctionSsa.Inst addr, int bits, boolean isFloat,
                                      Map<String, TreeMap<Long, FieldHint>> out) {
        int elemBytes = Math.max(1, bits / 8);
        String elemType = cScalarType(bits, isFloat);
        FieldHint hint = new FieldHint(elemType, elemBytes, isFloat);
        if (addr.kind == FunctionSsa.Kind.PARAM && !"rsp".equals(addr.text)) {
            mergeField(out, addr.text, 0L, hint);
            return;
        }
        if (addr.kind == FunctionSsa.Kind.ADD && addr.args.length == 2) {
            var a = ssa.all.get(addr.args[0]);
            var b = ssa.all.get(addr.args[1]);
            if (a.kind == FunctionSsa.Kind.PARAM && !"rsp".equals(a.text)
                    && b.kind == FunctionSsa.Kind.CONST && b.imm >= 0 && b.imm <= 0x1000) {
                mergeField(out, a.text, b.imm, hint);
                return;
            }
            String base = traceParam(ssa, a.id, new HashSet<>());
            if (base != null && !"rsp".equals(base)) {
                mergeField(out, base, -1L, hint);
            }
        }
    }

    private static void mergeField(Map<String, TreeMap<Long, FieldHint>> out, String reg, long off, FieldHint hint) {
        var map = out.computeIfAbsent(reg, k -> new TreeMap<>());
        FieldHint prev = map.get(off);
        if (prev == null || hint.sizeBytes() > prev.sizeBytes()
                || (hint.sizeBytes() == prev.sizeBytes() && hint.isFloat() && !prev.isFloat())) {
            map.put(off, hint);
        }
    }

    private static String traceParam(FunctionSsa ssa, int id, Set<Integer> seen) {
        if (id < 0 || id >= ssa.all.size() || !seen.add(id)) return null;
        var n = ssa.all.get(id);
        if (n.kind == FunctionSsa.Kind.PARAM) return n.text;
        if (n.kind == FunctionSsa.Kind.PHI) {
            for (int a : n.args) {
                String p = traceParam(ssa, a, seen);
                if (p != null) return p;
            }
        }
        if (n.kind == FunctionSsa.Kind.ADD && n.args.length == 2) return traceParam(ssa, n.args[0], seen);
        return null;
    }

    private static int gprSlot(String reg) {
        return switch (reg) {
            case "rcx" -> 0;
            case "rdx" -> 1;
            case "r8" -> 2;
            case "r9" -> 3;
            default -> -1;
        };
    }

    static int ptrElemBytes(String cType) {
        if (cType == null || !cType.endsWith("*")) return 0;
        String base = cType.substring(0, cType.length() - 1).trim();
        return switch (base) {
            case "char", "uint8_t", "int8_t" -> 1;
            case "uint16_t", "int16_t" -> 2;
            case "uint32_t", "int32_t", "float" -> 4;
            case "uint64_t", "int64_t", "double", "size_t" -> 8;
            default -> 0;
        };
    }

    private static String cScalarType(int bits, boolean isFloat) {
        if (isFloat) return bits == 32 ? "float" : "double";
        return switch (bits) {
            case 8 -> "uint8_t";
            case 16 -> "uint16_t";
            case 32 -> "uint32_t";
            default -> "uint64_t";
        };
    }
}
