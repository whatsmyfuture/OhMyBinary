package omb;

import java.util.*;
import java.util.regex.Pattern;

/** C-like machine state with local variable renaming, char/dec formatting, wider opcode coverage, and flag tracking. */
final class Effects {
    private static final Pattern MEMORY = Pattern.compile("(?:(byte|word|dword|qword|xmmword|ymmword) ptr )?(?:(gs|fs):)?\\[([^\\]]+)]");
    private static final Pattern SLOT = Pattern.compile("(rsp|rbp|esp|ebp)(?:([+-])([0-9a-fx]+))?");
    private static final Pattern REG = Pattern.compile("(?:[er]?[abcd]x|[er]?(?:si|di|bp|sp)|[abcd][lh]|[sd]il|[bs]pl|r(?:[89]|1[0-5])[dwbl]?|[xyz]mm[0-9]+)");

    record ParamSpec(String reg, String type, String name) {
        boolean isCharPtr() {
            String t = type.replace("const ", "").replace(" ", "");
            return t.equals("char*") || t.equals("uint8_t*") || t.equals("BYTE*") || t.equals("unsignedchar*");
        }
        String pointedStruct(Types types) {
            if (types == null || !type.contains("*")) return null;
            String base = type.replace("const ", "").replace("struct ", "").replace("*", "").trim();
            return types.structs.containsKey(base) ? base : null;
        }
    }

    private final Image image;
    private final Symbols symbols;
    private final Map<String, String> localNames;
    private final Map<Long, String> formats;
    private final Map<Long, String> structOffsets;
    private final Map<Long, String> comments;
    private final Types types;
    private final Map<String, ParamSpec> paramMap = new HashMap<>();
    private final Set<String> assigned = new HashSet<>();
    private final Set<Long> slots = new TreeSet<>();
    private final Map<Long, String> slotTypes = new LinkedHashMap<>();
    private final Set<String> liveIns = new LinkedHashSet<>();
    private final Map<String, String> liveInTypes = new HashMap<>();
    private final Set<String> defined = new HashSet<>();
    private Long sp, fp;
    private Listing.Line lastFlagsLine;
    private String lastRaxExpr;
    private boolean raxModified;

    Effects(Symbols symbols) { this(null, symbols, Map.of(), Map.of(), Map.of(), Map.of(), null, List.of()); }

    Effects(Symbols symbols, Map<String, String> localNames, Map<Long, String> formats) {
        this(null, symbols, localNames, formats, Map.of(), Map.of(), null, List.of());
    }

    Effects(Symbols symbols, Map<String, String> localNames, Map<Long, String> formats,
            Map<Long, String> structOffsets, Map<Long, String> comments, Types types) {
        this(null, symbols, localNames, formats, structOffsets, comments, types, List.of());
    }

    Effects(Symbols symbols, Map<String, String> localNames, Map<Long, String> formats,
            Map<Long, String> structOffsets, Map<Long, String> comments, Types types, List<ParamSpec> params) {
        this(null, symbols, localNames, formats, structOffsets, comments, types, params);
    }

    Effects(Image image, Symbols symbols, Map<String, String> localNames, Map<Long, String> formats,
            Map<Long, String> structOffsets, Map<Long, String> comments, Types types, List<ParamSpec> params) {
        this.image = image;
        this.symbols = symbols;
        this.localNames = localNames == null ? Map.of() : localNames;
        this.formats = formats == null ? Map.of() : formats;
        this.structOffsets = structOffsets == null ? Map.of() : structOffsets;
        this.comments = comments == null ? Map.of() : comments;
        this.types = types;
        if (params != null) for (var p : params) paramMap.put(p.reg(), p);
    }

    Set<Long> slots() { return slots; }
    Map<Long, String> slotTypes() { return slotTypes; }
    Set<String> saveDefined() { return new HashSet<>(defined); }
    void restoreDefined(Set<String> snap) { defined.clear(); defined.addAll(snap); }

    /** Return live-in parameter registers in canonical Win64 ABI order (rcx, rdx, r8, r9 / xmm0..xmm3). */
    List<String> liveIns() {
        List<String> list = new ArrayList<>(liveIns);
        list.sort(Comparator.comparingInt(Effects::win64ParamRank));
        return list;
    }

    String liveInType(String reg) {
        return liveInTypes.getOrDefault(reg, reg.startsWith("xmm") ? "double" : "uint64_t");
    }

    private static int win64ParamRank(String reg) {
        return switch (reg) {
            case "rcx" -> 0; case "xmm0" -> 1;
            case "rdx" -> 2; case "xmm1" -> 3;
            case "r8"  -> 4; case "xmm2" -> 5;
            case "r9"  -> 6; case "xmm3" -> 7;
            default -> 20;
        };
    }

    void start(Long depth) {
        start(depth, null);
    }

    void start(Long depth, Long framePtr) {
        start(depth, framePtr, null);
    }

    void start(Long depth, Long framePtr, Listing.Line incomingFlags) {
        sp = depth;
        fp = framePtr;
        assigned.clear();
        lastFlagsLine = incomingFlags;
        lastRaxExpr = null;
        raxModified = false;
    }

    static Long advanceFp(Long sp, Long fp, Listing.Line line) {
        if (line.args().startsWith("rbp, ") && line.op().equals("lea")) {
            var m = MEMORY.matcher(line.args().substring(5));
            if (m.matches()) {
                var s = SLOT.matcher(m.group(3));
                if (s.matches()) {
                    String b = s.group(1);
                    Long base = (b.equals("rsp") || b.equals("esp")) ? sp : fp;
                    if (base != null) {
                        try {
                            long off = s.group(3) == null ? 0 : Long.decode(s.group(3));
                            return base + ("-".equals(s.group(2)) ? -off : off);
                        } catch (NumberFormatException ignored) {}
                    }
                }
            }
            return null;
        }
        if (line.op().equals("mov") && (line.args().equals("rbp, rsp") || line.args().equals("ebp, esp"))) return sp;
        if (line.args().matches("^(?:rbp|ebp|bp|bpl)(?:,.*)?$") || line.op().equals("leave") ||
                (line.op().equals("xchg") && line.args().endsWith(", rbp"))) return null;
        return fp;
    }

    static Long advance(Long value, Listing.Line line) {
        if (value == null) return null;
        String op = line.op(), args = line.args();
        if ((args.equals("rsp") || args.equals("esp")) && op.equals("pop")) return null;
        if (op.equals("push") || op.equals("pop")) {
            if (args.contains("word ptr") && args.startsWith("word ") || line.bytes().startsWith("66 ")) return null;
            int step = (line.insn() != null && line.insn().getCodeSize() == com.github.icedland.iced.x86.CodeSize.CODE32) ? 4 : 8;
            return value + (op.equals("push") ? -step : step);
        }
        if ((op.equals("add") || op.equals("sub")) && (args.startsWith("rsp, ") || args.startsWith("esp, "))) {
            try {
                long amount = Long.decode(args.substring(5));
                return value + (op.equals("add") ? amount : -amount);
            } catch (NumberFormatException ex) { return null; }
        }
        if (op.equals("lea") && (args.startsWith("rsp, ") || args.startsWith("esp, ")) && line.insn() != null) {
            var ins = line.insn();
            int base = ins.getMemoryBase();
            if ((base == com.github.icedland.iced.x86.Register.RSP || base == com.github.icedland.iced.x86.Register.ESP)
                    && ins.getMemoryIndex() == com.github.icedland.iced.x86.Register.NONE) {
                return value + ins.getMemoryDisplacement64();
            }
            return null;
        }
        if (op.equals("and") && (args.startsWith("rsp, ") || args.startsWith("esp, "))) {
            return value; // Stack alignment (`and rsp, -0x10`) preserves approximate frame tracking
        }
        if (op.equals("leave") || op.equals("enter") || args.matches("^(?:rsp|esp|sp|spl)(?:,.*)?$") ||
            (op.equals("xchg") && args.endsWith(", rsp"))) return null;
        return value;
    }

    private String operand(String token, Listing.Line line, boolean address) {
        return operand(token, line, address, true, null);
    }

    private String operand(String token, Listing.Line line, boolean address, boolean isRead, String peerReg) {
        var match = MEMORY.matcher(token);
        if (!match.matches()) {
            String fmt = formats.get(line.rva());
            String formatted = DisplayFormat.formatImmediate(token, fmt, types);
            if (isRead) recordReadReg(token, line.op());
            String pReg = param(token);
            if (!pReg.isEmpty() && paramMap.containsKey(pReg) && token.equals(pReg)) {
                return paramMap.get(pReg).name();
            }
            return formatted;
        }
        String seg = match.group(2);
        String expr = match.group(3);
        if (seg != null && !address) {
            String sz = Objects.toString(match.group(1), "qword");
            String fn = switch (sz) {
                case "byte" -> "__read" + seg + "byte";
                case "word" -> "__read" + seg + "word";
                case "dword" -> "__read" + seg + "dword";
                default -> "__read" + seg + "qword";
            };
            String pebHint = (seg.equals("gs") && expr.equals("0x60")) || (seg.equals("fs") && expr.equals("0x30"))
                ? " /* PEB */" : "";
            return fn + "(" + expr + ")" + pebHint;
        }
        var slot = SLOT.matcher(expr);
        Long pos = slotPosition(slot);
        if (pos != null) {
            slots.add(pos);
            String baseName = slotName(pos);
            expr = "&" + localNames.getOrDefault(baseName, baseName);
        } else if (line.relative() != -1) {
            String name = symbols.name(line.relative());
            expr = name.startsWith("loc_") ? "image_base + 0x" + Long.toHexString(line.relative()) : "&" + Effects.safe(name);
        } else {
            recordRegsInExpr(expr);
            // 1. Automatic type propagation from user function signature ('Y' hotkey)
            String baseReg = expr.replaceFirst("[+-].*$", "").trim();
            ParamSpec ps = paramMap.get(baseReg);
            if (ps != null && !expr.contains("*")) {
                long disp = DisplayFormat.extractMemDisp(line);
                if (disp >= 0) {
                    String structName = ps.pointedStruct(types);
                    if (structName != null) {
                        var def = types.structs.get(structName);
                        var fld = def != null ? def.fieldAt(disp) : null;
                        if (fld != null && fld.offset() == disp) {
                            return address ? "&" + ps.name() + "->" + fld.name() : ps.name() + "->" + fld.name();
                        }
                    }
                    if (ps.isCharPtr() && "byte".equals(match.group(1)) && !address) {
                        return ps.name() + "[" + disp + "]";
                    }
                    if (!address && disp == 0 && ps.isCharPtr()) return "*" + ps.name();
                }
            }
            // 2. Explicit per-address structure offset ('T' hotkey)
            String sName = structOffsets.get(line.rva());
            if (sName != null && types != null) {
                long disp = DisplayFormat.extractMemDisp(line);
                var def = types.structs.get(sName);
                var fld = (def != null && disp >= 0) ? def.fieldAt(disp) : null;
                if (fld != null && fld.offset() == disp && REG.matcher(baseReg).matches()) {
                    return address ? "&((" + sName + " *)" + baseReg + ")->" + fld.name()
                                   : "((" + sName + " *)" + baseReg + ")->" + fld.name();
                }
            }
        }
        if (address) {
            // Fold strength-reduced LEA idioms: [r + r*2] -> r * 3, [r + r*4] -> r * 5, [r + r*8] -> r * 9
            if (expr.matches("[a-z0-9]+\\+[a-z0-9]+\\*[248]")) {
                String[] parts = expr.split("[+*]");
                if (parts.length == 3 && parts[0].equals(parts[1])) {
                    return parts[0] + " * " + (Integer.parseInt(parts[2]) + 1);
                }
            }
            return expr;
        }
        String type = switch (Objects.toString(match.group(1), "")) {
            case "byte" -> "uint8_t"; case "word" -> "uint16_t"; case "dword" -> floatHint(line.op(), "uint32_t");
            case "qword" -> floatHint(line.op(), "uint64_t"); case "xmmword" -> "u128"; case "ymmword" -> "u256";
            default -> inferRegType(peerReg, line.op());
        };
        if (pos != null) {
            String prev = slotTypes.get(pos);
            if (prev == null || typeWidth(type) > typeWidth(prev) || (typeWidth(type) == typeWidth(prev) && (type.equals("float") || type.equals("double")))) {
                slotTypes.put(pos, type);
            }
            String slotId = localNames.getOrDefault(slotName(pos), slotName(pos));
            if (type.equals(slotTypes.get(pos))) return slotId;
            return "*(" + type + " *)(&" + slotId + ")";
        }
        return "*(" + type + " *)(" + expr + ")";
    }

    private static String floatHint(String op, String fallback) {
        if (op == null) return fallback;
        if (op.endsWith("ss") && !op.startsWith("movs") || op.equals("movss")) return "float";
        if (op.endsWith("sd") && !op.equals("movsd") || (op.equals("movsd") && fallback.equals("uint64_t"))) return "double";
        return fallback;
    }

    private static int typeWidth(String type) {
        return switch (type) {
            case "uint8_t" -> 1; case "uint16_t" -> 2; case "uint32_t", "float" -> 4;
            case "uint64_t", "double" -> 8; case "u128" -> 16; case "u256" -> 32;
            default -> 8;
        };
    }

    private static String inferRegType(String reg, String op) {
        if (op != null) {
            if (op.equals("movss") || op.equals("addss") || op.equals("subss") || op.equals("mulss")
                    || op.equals("divss") || op.equals("ucomiss") || op.equals("comiss") || op.equals("sqrtss")) return "float";
            if (op.equals("movsd") || op.equals("addsd") || op.equals("subsd") || op.equals("mulsd")
                    || op.equals("divsd") || op.equals("ucomisd") || op.equals("comisd") || op.equals("sqrtsd")) return "double";
        }
        if (reg == null) return "uint64_t";
        if (reg.matches("[abcd][lh]|[sd]il|[bs]pl|r(?:[89]|1[0-5])[bl]")) return "uint8_t";
        if (reg.matches("[abcd]x|[sd]i|[bs]p|r(?:[89]|1[0-5])w")) return "uint16_t";
        if (reg.matches("e[abcd]x|e[sd]i|e[bs]p|r(?:[89]|1[0-5])d")) return "uint32_t";
        if (reg.matches("[xyz]mm[0-9]+")) return "u128";
        return "uint64_t";
    }

    private void recordReadReg(String tok, String op) {
        String p = param(tok);
        if (!p.isEmpty() && !defined.contains(p)) {
            liveIns.add(p);
            if (p.startsWith("xmm") && op != null) {
                if (op.endsWith("ss") || op.endsWith("ps")) liveInTypes.putIfAbsent(p, "float");
                else if (op.endsWith("sd") || op.endsWith("pd")) liveInTypes.putIfAbsent(p, "double");
            }
        }
    }

    private void recordRegsInExpr(String expr) {
        var m = REG.matcher(expr);
        while (m.find()) recordReadReg(m.group(), null);
    }

    private Long slotPosition(java.util.regex.Matcher slot) {
        if (!slot.matches()) return null;
        String baseReg = slot.group(1);
        Long base = (baseReg.equals("rsp") || baseReg.equals("esp")) ? sp : fp;
        if (base == null) return null;
        try {
            long off = slot.group(3) == null ? 0 : Long.decode(slot.group(3));
            return base + ("-".equals(slot.group(2)) ? -off : off);
        } catch (NumberFormatException e) { return null; }
    }

    static String slotName(long pos) {
        return (pos < 0 ? "local_" : "stack_") + Long.toHexString(Math.abs(pos));
    }

    private static String param(String reg) {
        return switch (reg) {
            case "cl", "ch", "cx", "ecx", "rcx" -> "rcx";
            case "dl", "dh", "dx", "edx", "rdx" -> "rdx";
            case "r8b", "r8l", "r8w", "r8d", "r8" -> "r8";
            case "r9b", "r9l", "r9w", "r9d", "r9" -> "r9";
            case "xmm0", "xmm1", "xmm2", "xmm3" -> reg;
            default -> "";
        };
    }

    private static boolean isRaxAlias(String reg) {
        return reg.equals("rax") || reg.equals("eax") || reg.equals("ax") || reg.equals("al") || reg.equals("ah");
    }

    private String args(Listing.Line line) {
        String imp = symbols.imported(line);
        AbiAnalyzer.AbiInfo abi = imp != null ? AbiAnalyzer.forImport(imp)
            : (image != null && line.target() != -1 ? AbiAnalyzer.analyze(image, line.target()) : null);
        String[] gprs = {"rcx", "rdx", "r8", "r9"};
        String[] xmms = {"xmm0", "xmm1", "xmm2", "xmm3"};
        if (abi != null && abi.known()) {
            if (abi.regArgs() == 0) return "";
            var list = new ArrayList<String>(abi.regArgs());
            for (int k = 0; k < abi.regArgs(); k++) {
                list.add(abi.xmmArgSlots()[k] ? xmms[k] : gprs[k]);
            }
            return String.join(", ", list);
        }
        var list = new ArrayList<String>();
        for (String arg : gprs) {
            if (!assigned.contains(arg)) break;
            list.add(arg);
        }
        return list.isEmpty() ? "/* args? */" : String.join(", ", list);
    }

    String transfer(Listing.Line line) {
        String imported = symbols.imported(line);
        if (imported != null) return safe(imported);
        if (line.target() != -1) return safe(symbols.name(line.target()));
        return "(*" + operand(line.args(), line, false) + ")";
    }

    static String safe(String name) { return name.replaceAll("[^a-zA-Z0-9_]", "_"); }

    private String inlineComment(Listing.Line line) {
        StringBuilder sb = new StringBuilder();
        if (line.relative() != -1) {
            String s = symbols.stringHint(line.relative());
            if (s != null) sb.append(" /* ").append(s).append(" */");
        }
        String userNote = comments.get(line.rva());
        if (userNote != null && !userNote.isEmpty()) {
            sb.append(" // ").append(userNote.replace('\n', ' '));
        }
        return sb.toString();
    }

    String emit(Listing.Line line) {
        String text = translate(line);
        if (line.args().startsWith("rbp, ") && line.op().equals("lea")) {
            var m = MEMORY.matcher(line.args().substring(5));
            fp = m.matches() ? slotPosition(SLOT.matcher(m.group(3))) : null;
        } else if (line.op().equals("mov") && line.args().equals("rbp, rsp")) {
            fp = sp;
        } else if (line.args().matches("^(?:rbp|ebp|bp|bpl)(?:,.*)?$") || line.op().equals("leave") ||
                (line.op().equals("xchg") && line.args().endsWith(", rbp"))) {
            fp = null;
        }
        updateFlags(line);
        sp = advance(sp, line);
        if (text == null || line.call()) {
            assigned.clear();
            if (line.call()) { lastRaxExpr = "rax"; raxModified = true; }
        }
        return text;
    }

    private void updateFlags(Listing.Line line) {
        String op = line.op();
        if (op.startsWith("lock ")) op = op.substring(5);
        switch (op) {
            case "cmp", "test", "sub", "add", "adc", "sbb", "and", "or", "xor", "dec", "inc", "neg",
                 "bt", "bts", "btr", "btc", "shl", "sal", "shr", "sar", "imul", "mul", "cmpxchg", "xadd",
                 "ucomiss", "ucomisd", "comiss", "comisd", "ptest" -> lastFlagsLine = line;
            case "mov", "movabs", "movzx", "movsx", "movsxd", "movd", "movq", "lea", "push", "pop",
                 "nop", "endbr64", "endbr32", "pause", "movaps", "movups", "movapd", "movupd",
                 "movdqa", "movdqu", "movss", "movsd", "cdqe", "cdq", "cqo", "cwde", "cbw", "cwd",
                 "xchg", "bswap", "not", "pshufd", "pshuflw", "pshufhw", "pshufb",
                 "punpcklbw", "punpcklwd", "punpckldq", "punpcklqdq", "punpckhbw", "punpckhwd", "punpckhdq", "punpckhqdq",
                 "paddb", "paddw", "paddd", "paddq", "psubb", "psubw", "psubd", "psubq",
                 "pcmpeqb", "pcmpeqw", "pcmpeqd", "pcmpeqq", "pcmpgtb", "pcmpgtw", "pcmpgtd", "pcmpgtq",
                 "pmovmskb", "movmskps", "movmskpd", "psrlq", "psrld", "psrlw", "psllq", "pslld", "psllw",
                 "pinsrb", "pinsrw", "pinsrd", "pinsrq", "pextrb", "pextrw", "pextrd", "pextrq",
                 "pxor", "por", "pand", "pandn", "xorps", "xorpd", "orps", "orpd", "andps", "andpd",
                 "vzeroupper", "mfence", "lfence", "sfence", "cpuid", "xgetbv" -> { /* flags preserved */ }
            default -> {
                if (!op.startsWith("set") && !op.startsWith("cmov") && !op.startsWith("vmov")) lastFlagsLine = null;
            }
        }
    }

    Listing.Line lastFlags() { return lastFlagsLine; }

    private String translate(Listing.Line line) {
        String op = line.op();
        boolean locked = false;
        if (op.startsWith("lock ")) { locked = true; op = op.substring(5); }
        if (line.call()) {
            String imp = symbols.imported(line);
            AbiAnalyzer.AbiInfo abi = imp != null ? AbiAnalyzer.forImport(imp)
                : (image != null && line.target() != -1 ? AbiAnalyzer.analyze(image, line.target()) : null);
            String callExpr = transfer(line) + "(" + args(line) + ");";
            if (abi != null && abi.known() && abi.isVoid()) return callExpr;
            return "rax = " + callExpr;
        }
        if (op.equals("ud2")) return "__builtin_trap();";
        if (op.equals("int3")) return "__debugbreak();";
        if (op.equals("cpuid")) return "__cpuid(&eax, &ebx, &ecx, &edx);";
        if (op.equals("xgetbv")) return "edx_eax = _xgetbv(ecx);";
        if (op.equals("rdtsc")) return "edx_eax = __rdtsc();";
        if (op.equals("rdtscp")) return "edx_eax = __rdtscp(&ecx);";
        if (op.equals("vzeroupper")) return "/* vzeroupper */";
        if (op.equals("mfence") || op.equals("lfence") || op.equals("sfence")) return "__" + op + "();";
        if (op.equals("clc")) return "CF = 0;";
        if (op.equals("stc")) return "CF = 1;";
        if (op.equals("cld")) return "DF = 0;";
        if (op.equals("std")) return "DF = 1;";
        if (op.equals("lahf")) return "ah = (uint8_t)flags;";
        if (op.equals("sahf")) return "flags = ah;";
        if (op.equals("ret") && line.args().isEmpty()) {
            if (raxModified && lastRaxExpr != null) return "return " + lastRaxExpr + ";";
            return "return; /* RAX: possible result */";
        }
        if (op.equals("nop") || op.equals("endbr64") || op.equals("endbr32") || op.equals("pause") || op.startsWith("prefetch")) return "/* " + op + " */";
        if (op.equals("cdqe")) { raxModified = true; lastRaxExpr = "(int64_t)(int32_t)eax"; return "rax = (int64_t)(int32_t)eax;"; }
        if (op.equals("cwde")) { raxModified = true; lastRaxExpr = "(int32_t)(int16_t)ax"; return "eax = (int32_t)(int16_t)ax;"; }
        if (op.equals("cbw")) return "ax = (int16_t)(int8_t)al;";
        if (op.equals("cdq")) return "edx = ((int32_t)eax < 0) ? -1 : 0;";
        if (op.equals("cqo")) return "rdx = ((int64_t)rax < 0) ? -1 : 0;";
        if (op.equals("cwd")) return "dx = ((int16_t)ax < 0) ? -1 : 0;";
        if (op.equals("leave")) return "rsp = rbp; rbp = pop();";
        if (op.equals("syscall")) { raxModified = true; lastRaxExpr = "rax"; return "rax = __syscall(rax, rdi, rsi, rdx, r10, r8, r9);"; }
        if (op.startsWith("rep ") || op.startsWith("repe ") || op.startsWith("repne ")
                || (line.args().isEmpty() && (
                    op.startsWith("movs") && op.length() == 5
                    || op.startsWith("stos") && op.length() == 5
                    || op.startsWith("scas") && op.length() == 5
                    || op.startsWith("lods") && op.length() == 5
                    || op.startsWith("cmps") && op.length() == 5))) {
            return "__" + op.replace(' ', '_') + "(); /* " + line.asm() + " */";
        }

        String[] ops = line.args().isEmpty() ? new String[0] : line.args().split(", ");
        if (ops.length == 0) return null;
        if (op.equals("int")) {
            if (ops[0].equals("0x29")) return "__fastfail(ecx);";
            return "__int(" + ops[0] + ");";
        }
        boolean zeroIdiom = ops.length == 2 && ops[0].equals(ops[1])
            && (op.equals("xor") || op.equals("pxor") || op.equals("xorps") || op.equals("xorpd") || op.equals("sub"));
        boolean pureWriteDst = ops.length >= 2 && (op.equals("mov") || op.equals("movabs") || op.equals("lea")
            || op.equals("movzx") || op.equals("movsx") || op.equals("movsxd")
            || op.equals("movd") || op.equals("movq")
            || op.equals("movaps") || op.equals("movups") || op.equals("movapd") || op.equals("movupd")
            || op.equals("movdqa") || op.equals("movdqu") || op.equals("movss") || op.equals("movsd")
            || op.equals("pmovmskb") || op.equals("movmskps") || op.equals("movmskpd")
            || op.startsWith("vmov")
            || zeroIdiom);
        String peer0 = ops.length >= 2 ? ops[1] : null;
        String peer1 = ops[0];
        String a = operand(ops[0], line, false, !pureWriteDst, peer0);
        String cmt = inlineComment(line);

        if (ops.length == 1) {
            if (op.startsWith("set")) {
                String cond = lastFlagsLine != null ? condition(lastFlagsLine, "j" + op.substring(3)) : flagFallbackCond("j" + op.substring(3));
                if (cond != null) {
                    trackWrite(ops[0], "(" + cond + ")");
                    return a + " = (" + cond + ") ? 1 : 0;";
                }
            }
            if (locked && op.equals("inc")) return "__atomic_fetch_add(&(" + a + "), 1);";
            if (locked && op.equals("dec")) return "__atomic_fetch_sub(&(" + a + "), 1);";
            return switch (op) {
                case "not" -> { trackWrite(ops[0], a); yield a + " = ~" + a + ";"; }
                case "neg" -> { trackWrite(ops[0], a); yield a + " = -" + a + ";"; }
                case "inc" -> { trackWrite(ops[0], a); yield a + "++;"; }
                case "dec" -> { trackWrite(ops[0], a); yield a + "--;"; }
                case "bswap" -> { trackWrite(ops[0], a); yield a + " = bswap(" + a + ");"; }
                case "push" -> "push(" + a + ");";
                case "pop" -> { trackWrite(ops[0], "pop()"); yield a + " = pop();"; }
                case "div" -> { raxModified = true; lastRaxExpr = "rax"; yield "rax = udiv(rdx_rax, " + a + "); rdx = urem(rdx_rax, " + a + ");"; }
                case "idiv" -> { raxModified = true; lastRaxExpr = "rax"; yield "rax = sdiv(rdx_rax, " + a + "); rdx = srem(rdx_rax, " + a + ");"; }
                case "mul" -> { raxModified = true; lastRaxExpr = "rax"; yield "rdx_rax = umul(rax, " + a + ");"; }
                case "imul" -> { raxModified = true; lastRaxExpr = "rax"; yield "rdx_rax = smul(rax, " + a + ");"; }
                default -> null;
            };
        }

        String b = operand(ops[1], line, op.equals("lea"), !zeroIdiom, peer1);
        if (ops.length == 3) {
            String c = operand(ops[2], line, false);
            if (op.equals("imul")) {
                trackWrite(ops[0], b + " * " + c);
                return a + " = " + b + " * " + c + ";";
            }
            if (op.equals("pshufd") || op.equals("pshuflw") || op.equals("pshufhw") || op.equals("shufps") || op.equals("shufpd")) {
                return a + " = _" + op + "(" + b + ", " + c + ");";
            }
            if (op.equals("pinsrb") || op.equals("pinsrw") || op.equals("pinsrd") || op.equals("pinsrq")) {
                return a + " = _" + op + "(" + a + ", " + b + ", " + c + ");";
            }
            if (op.equals("pextrb") || op.equals("pextrw") || op.equals("pextrd") || op.equals("pextrq")) {
                return a + " = _" + op + "(" + b + ", " + c + ");";
            }
            if (op.equals("shld") || op.equals("shrd")) {
                return a + " = __" + op + "(" + a + ", " + b + ", " + c + ");";
            }
            if (op.startsWith("vp") || op.startsWith("vadd") || op.startsWith("vsub") || op.startsWith("vmul")
                    || op.startsWith("vxor") || op.startsWith("vand") || op.startsWith("vor")) {
                return a + " = _" + op + "(" + b + ", " + c + ");";
            }
            return null;
        }
        if (ops.length != 2) return null;
        if (op.equals("cmp")) return "flags = cmp(" + a + ", " + b + ");" + cmt;
        if (op.equals("test")) return "flags = test(" + a + " & " + b + ");" + cmt;
        if (op.equals("ptest")) return "flags = ptest(" + a + ", " + b + ");";
        if (op.equals("ucomiss") || op.equals("ucomisd") || op.equals("comiss") || op.equals("comisd"))
            return "flags = fcmp(" + a + ", " + b + ");";
        if (op.equals("bt")) return "CF = ((" + a + " >> " + b + ") & 1);";
        if (op.equals("bts")) return "CF = ((" + a + " >> " + b + ") & 1); " + a + " |= (1ULL << " + b + ");";
        if (op.equals("btr")) return "CF = ((" + a + " >> " + b + ") & 1); " + a + " &= ~(1ULL << " + b + ");";
        if (op.equals("btc")) return "CF = ((" + a + " >> " + b + ") & 1); " + a + " ^= (1ULL << " + b + ");";
        if (op.equals("cmpxchg")) {
            raxModified = true; lastRaxExpr = "rax";
            return (locked ? "__atomic_cmpxchg" : "__cmpxchg") + "(&(" + a + "), &rax, " + b + ");";
        }
        if (op.equals("xadd")) {
            return (locked ? "__atomic_fetch_add" : "__xadd") + "(&(" + a + "), " + b + ");";
        }
        if (!REG.matcher(ops[0]).matches() && !MEMORY.matcher(ops[0]).matches()) return null;

        if (op.startsWith("cmov")) {
            String cond = lastFlagsLine != null ? condition(lastFlagsLine, "j" + op.substring(4)) : flagFallbackCond("j" + op.substring(4));
            if (cond != null) {
                trackWrite(ops[0], a);
                return "if (" + cond + ") " + a + " = " + b + ";";
            }
        }
        if (op.equals("xchg")) {
            trackWrite(ops[0], b);
            trackWrite(ops[1], a);
            return "swap(" + a + ", " + b + ");";
        }

        if (!param(ops[0]).isEmpty()) { assigned.add(param(ops[0])); defined.add(param(ops[0])); }
        String lockPrefix = locked ? "/* atomic */ " : "";
        String stmt = switch (op) {
            case "mov", "movabs", "lea", "movd", "movq", "movaps", "movups", "movapd", "movupd",
                 "movdqu", "movdqa", "movss", "movsd", "vmovaps", "vmovups", "vmovdqa", "vmovdqu", "vmovq", "vmovd" -> {
                trackWrite(ops[0], b);
                yield a + " = " + b + ";";
            }
            case "movsxd", "movsx" -> { trackWrite(ops[0], "sign_extend(" + b + ")"); yield a + " = sign_extend(" + b + ");"; }
            case "movzx" -> { trackWrite(ops[0], "zero_extend(" + b + ")"); yield a + " = zero_extend(" + b + ");"; }
            case "xor", "pxor", "xorps", "xorpd" -> {
                trackWrite(ops[0], zeroIdiom ? "0" : a);
                yield zeroIdiom ? a + " = 0;" : lockPrefix + a + " ^= " + b + ";";
            }
            case "add", "addss", "addsd", "addps", "addpd" -> { trackWrite(ops[0], a); yield lockPrefix + a + " += " + b + ";"; }
            case "sub", "subss", "subsd", "subps", "subpd" -> {
                trackWrite(ops[0], zeroIdiom ? "0" : a);
                yield zeroIdiom ? a + " = 0;" : lockPrefix + a + " -= " + b + ";";
            }
            case "adc" -> { trackWrite(ops[0], a); yield a + " += " + b + " + CF;"; }
            case "sbb" -> {
                if (a.equals(b)) { trackWrite(ops[0], "-CF"); yield a + " = -CF;"; }
                trackWrite(ops[0], a); yield a + " -= " + b + " + CF;";
            }
            case "or", "por", "orps", "orpd" -> { trackWrite(ops[0], a); yield lockPrefix + a + " |= " + b + ";"; }
            case "and", "pand", "andps", "andpd" -> { trackWrite(ops[0], a); yield lockPrefix + a + " &= " + b + ";"; }
            case "pandn", "andnps", "andnpd" -> { trackWrite(ops[0], a); yield a + " = (~" + a + ") & " + b + ";"; }
            case "imul", "mulss", "mulsd", "mulps", "mulpd" -> { trackWrite(ops[0], a); yield a + " *= " + b + ";"; }
            case "divss", "divsd", "divps", "divpd" -> { trackWrite(ops[0], a); yield a + " /= " + b + ";"; }
            case "shl", "sal" -> { trackWrite(ops[0], a); yield a + " <<= " + b + ";"; }
            case "shr" -> { trackWrite(ops[0], a); yield a + " = logical_right(" + a + ", " + b + ");"; }
            case "sar" -> { trackWrite(ops[0], a); yield a + " = arithmetic_right(" + a + ", " + b + ");"; }
            case "rol" -> { trackWrite(ops[0], a); yield a + " = rotl(" + a + ", " + b + ");"; }
            case "ror" -> { trackWrite(ops[0], a); yield a + " = rotr(" + a + ", " + b + ");"; }
            case "bsf" -> { trackWrite(ops[0], "ctz(" + b + ")"); yield a + " = ctz(" + b + ");"; }
            case "bsr" -> { trackWrite(ops[0], "bsr(" + b + ")"); yield a + " = bsr(" + b + ");"; }
            case "tzcnt" -> { trackWrite(ops[0], "tzcnt(" + b + ")"); yield a + " = tzcnt(" + b + ");"; }
            case "lzcnt" -> { trackWrite(ops[0], "lzcnt(" + b + ")"); yield a + " = lzcnt(" + b + ");"; }
            case "popcnt" -> { trackWrite(ops[0], "popcnt(" + b + ")"); yield a + " = popcnt(" + b + ");"; }
            case "cvtsi2ss", "cvtsi2sd", "cvtss2sd" -> { trackWrite(ops[0], "(double)" + b); yield a + " = (double)" + b + ";"; }
            case "cvtsd2ss" -> { trackWrite(ops[0], "(float)" + b); yield a + " = (float)" + b + ";"; }
            case "cvttss2si", "cvttsd2si" -> { trackWrite(ops[0], "(int64_t)" + b); yield a + " = (int64_t)" + b + ";"; }
            case "pmovmskb", "movmskps", "movmskpd" -> { trackWrite(ops[0], "_" + op + "(" + b + ")"); yield a + " = _" + op + "(" + b + ");"; }
            case "paddb", "paddw", "paddd", "paddq", "psubb", "psubw", "psubd", "psubq", "pmullw", "pmulld",
                 "punpcklbw", "punpcklwd", "punpckldq", "punpcklqdq", "punpckhbw", "punpckhwd", "punpckhdq", "punpckhqdq",
                 "pcmpeqb", "pcmpeqw", "pcmpeqd", "pcmpeqq", "pcmpgtb", "pcmpgtw", "pcmpgtd", "pcmpgtq",
                 "psrlw", "psrld", "psrlq", "psrldq", "psllw", "pslld", "psllq", "pslldq", "psraw", "psrad",
                 "pshufb", "packuswb", "packsswb", "packusdw", "packssdw",
                 "minss", "maxss", "minsd", "maxsd", "sqrtss", "sqrtsd" -> a + " = _" + op + "(" + a + ", " + b + ");";
            default -> null;
        };
        return stmt == null ? null : stmt + cmt;
    }

    private void trackWrite(String rawDst, String expr) {
        if (isRaxAlias(rawDst)) {
            raxModified = true;
            lastRaxExpr = expr;
        }
    }

    static String flagFallbackCond(String branch) {
        return switch (branch) {
            case "je", "jz" -> "ZF == 1";
            case "jne", "jnz" -> "ZF == 0";
            case "jb", "jc", "jnae" -> "CF == 1";
            case "jae", "jnc", "jnb" -> "CF == 0";
            case "jo" -> "OF == 1";
            case "jno" -> "OF == 0";
            case "js" -> "SF == 1";
            case "jns" -> "SF == 0";
            case "ja", "jnbe" -> "CF == 0 && ZF == 0";
            case "jbe", "jna" -> "CF == 1 || ZF == 1";
            case "jl", "jnge" -> "SF != OF";
            case "jge", "jnl" -> "SF == OF";
            case "jg", "jnle" -> "ZF == 0 && SF == OF";
            case "jle", "jng" -> "ZF == 1 || SF != OF";
            default -> null;
        };
    }

    String condition(Listing.Line test, String branch) {
        if (branch.equals("jo")) return "__overflow(" + (test != null ? test.op() : "op") + ")";
        if (branch.equals("jno")) return "!__overflow(" + (test != null ? test.op() : "op") + ")";
        String relation = switch (branch) {
            case "je", "jz" -> "=="; case "jne", "jnz" -> "!=";
            case "jg", "ja" -> ">"; case "jge", "jae", "jnc" -> ">=";
            case "jl", "jb", "jc" -> "<"; case "jle", "jbe" -> "<=";
            case "js" -> "< 0"; case "jns" -> ">= 0";
            default -> null;
        };
        if (test == null || relation == null) return null;
        String op = test.op().startsWith("lock ") ? test.op().substring(5) : test.op();
        String[] ops = test.args().isEmpty() ? new String[0] : test.args().split(", ");
        if (op.equals("cmpxchg")) {
            if (relation.equals("==")) return "cmpxchg_ok";
            if (relation.equals("!=")) return "!cmpxchg_ok";
        }
        if ((op.equals("bt") || op.equals("bts") || op.equals("btr") || op.equals("btc")) && ops.length == 2) {
            String x = operand(ops[0], test, false), y = operand(ops[1], test, false);
            if (branch.equals("jb") || branch.equals("jc")) return "((" + x + " >> " + y + ") & 1) != 0";
            if (branch.equals("jae") || branch.equals("jnc")) return "((" + x + " >> " + y + ") & 1) == 0";
        }
        if (ops.length == 1 && (op.equals("dec") || op.equals("inc") || op.equals("neg"))) {
            String x = operand(ops[0], test, false);
            if (relation.endsWith(" 0")) return "(int64_t)(" + x + ") " + relation;
            if (relation.equals("==") || relation.equals("!=")) return x + " " + relation + " 0";
        }
        if (ops.length != 2) return flagFallbackCond(branch);
        String x = operand(ops[0], test, false), y = operand(ops[1], test, false);
        if (relation.endsWith(" 0")) return "(int64_t)(" + x + ") " + relation;
        if (op.equals("test") && (relation.equals("==") || relation.equals("!=")))
            return (x.equals(y) ? x : "(" + x + " & " + y + ")") + " " + relation + " 0";
        if (op.equals("and") || op.equals("or") || op.equals("xor") || op.equals("shl") || op.equals("sal")
                || op.equals("shr") || op.equals("sar")) {
            if (relation.equals("==") || relation.equals("!=")) return x + " " + relation + " 0";
            return flagFallbackCond(branch);
        }
        if (op.equals("add") || op.equals("adc")) {
            if (branch.equals("jb") || branch.equals("jc")) return "__add_carry(" + x + ", " + y + ")";
            if (branch.equals("jae") || branch.equals("jnc")) return "!__add_carry(" + x + ", " + y + ")";
            if (relation.equals("==") || relation.equals("!=")) return x + " " + relation + " 0";
            return flagFallbackCond(branch);
        }
        if (op.equals("sub") || op.equals("sbb") || op.equals("cmp")
                || op.equals("ucomiss") || op.equals("ucomisd") || op.equals("comiss") || op.equals("comisd")) {
            String cast = switch (branch) {
                case "ja", "jae", "jb", "jbe" -> "as_unsigned";
                case "jg", "jge", "jl", "jle" -> "as_signed";
                default -> "";
            };
            return cast.isEmpty() ? x + " " + relation + " " + y : cast + "(" + x + ") " + relation + " " + cast + "(" + y + ")";
        }
        return flagFallbackCond(branch);
    }
}
