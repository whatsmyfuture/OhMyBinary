package omb;

import java.util.*;

/**
 * Full-function AArch64 (ARM64) structured C99 decompiler for ELF64 ARM64 binaries.
 * Lifts AArch64 instructions (AAPCS64: x0..x7 args, x0 return, sp/x29 frame) into readable C pseudocode.
 */
final class Arm64Decompiler {
    private Arm64Decompiler() {}

    static FunctionC.Result emit(Image image, Listing listing, Symbols symbols) {
        long entry = listing.range().start();
        String fnName = Effects.safe(symbols.name(entry));
        var rows = listing.rows();

        // Detect used input parameter registers (x0..x7 / w0..w7 read before written)
        Set<Integer> written = new HashSet<>();
        TreeSet<Integer> liveIn = new TreeSet<>();
        for (var l : rows) {
            String[] ops = splitOps(l.args());
            String op = l.op().toLowerCase(Locale.ROOT);
            int readStart = writesFirstOp(op) ? 1 : 0;
            for (int k = readStart; k < ops.length; k++) {
                int r = argRegNum(ops[k]);
                if (r >= 0 && r <= 7 && !written.contains(r)) liveIn.add(r);
            }
            if (readStart == 1 && ops.length > 0) {
                int d = argRegNum(ops[0]);
                if (d >= 0 && d <= 7) written.add(d);
            }
        }

        List<FunctionC.Row> out = new ArrayList<>();
        out.add(new FunctionC.Row(entry, "// [OBSERVED] ARM64 (AArch64) Decompiler — " + rows.size() + " instructions", false));
        String params = liveIn.isEmpty() ? "void"
            : String.join(", ", liveIn.stream().map(i -> "uint64_t x" + i).toList());
        out.add(new FunctionC.Row(entry, "uint64_t " + fnName + "(" + params + ") {", false));

        String lastCmp = "flags";
        Map<String, String> loadedImp = new HashMap<>();
        int missing = 0;
        for (var l : rows) {
            String op = l.op().toLowerCase(Locale.ROOT);
            String[] ops = splitOps(l.args());
            long rva = l.rva();
            String stmt = null;

            switch (op) {
                case "nop" -> { continue; }
                case "ret" -> stmt = "return x0;";
                case "mov" -> {
                    if (ops.length == 2) stmt = ops[0] + " = " + ops[1] + ";";
                }
                case "movz", "movn" -> {
                    if (ops.length >= 2) stmt = ops[0] + " = " + (op.equals("movn") ? "~" : "") + ops[1] + ";";
                }
                case "movk" -> {
                    if (ops.length >= 2) stmt = ops[0] + " |= " + ops[1] + ";";
                }
                case "uxtb", "uxth", "sxtb", "sxth", "sxtw" -> {
                    if (ops.length == 2) {
                        String cast = switch (op) {
                            case "uxtb" -> "(uint8_t)"; case "uxth" -> "(uint16_t)";
                            case "sxtb" -> "(int8_t)"; case "sxth" -> "(int16_t)"; default -> "(int32_t)";
                        };
                        stmt = ops[0] + " = " + cast + ops[1] + ";";
                    }
                }
                case "cset" -> {
                    if (ops.length == 2) stmt = ops[0] + " = (" + formatArmCond(ops[1], lastCmp) + ") ? 1 : 0;";
                }
                case "csel" -> {
                    if (ops.length == 4) stmt = ops[0] + " = (" + formatArmCond(ops[3], lastCmp) + ") ? " + ops[1] + " : " + ops[2] + ";";
                }
                case "brk" -> stmt = "__builtin_trap(); /* brk " + l.args() + " */";
                case "add", "adds" -> {
                    if (ops.length == 3) {
                        if (ops[0].equals("sp") && ops[1].equals("sp")) { continue; }
                        String ann = arm64RelComment(l, symbols);
                        stmt = ops[0] + " = " + ops[1] + " + " + ops[2] + ";" + ann;
                    }
                }
                case "sub", "subs" -> {
                    if (ops.length == 3) {
                        if (ops[0].equals("sp") && ops[1].equals("sp")) { continue; }
                        stmt = ops[0] + " = " + ops[1] + " - " + ops[2] + ";";
                        if (op.equals("subs")) lastCmp = "(" + ops[1] + " - " + ops[2] + ")";
                    }
                }
                case "mul" -> { if (ops.length == 3) stmt = ops[0] + " = " + ops[1] + " * " + ops[2] + ";"; }
                case "udiv", "sdiv" -> { if (ops.length == 3) stmt = ops[0] + " = " + ops[1] + " / " + ops[2] + ";"; }
                case "and", "ands" -> { if (ops.length == 3) stmt = ops[0] + " = " + ops[1] + " & " + ops[2] + ";"; }
                case "orr" -> { if (ops.length == 3) stmt = ops[0] + " = " + ops[1] + " | " + ops[2] + ";"; }
                case "eor" -> { if (ops.length == 3) stmt = ops[0] + " = " + ops[1] + " ^ " + ops[2] + ";"; }
                case "lsl" -> { if (ops.length == 3) stmt = ops[0] + " = " + ops[1] + " << " + ops[2] + ";"; }
                case "lsr", "asr" -> { if (ops.length == 3) stmt = ops[0] + " = " + ops[1] + " >> " + ops[2] + ";"; }
                case "cmp" -> {
                    if (ops.length == 2) { lastCmp = ops[0] + " <=> " + ops[1]; continue; }
                }
                case "adrp", "adr" -> {
                    if (ops.length == 2) stmt = ops[0] + " = " + ops[1] + ";";
                }
                case "ldr", "ldrb", "ldrh", "ldrsw", "ldur", "ldurb", "ldurh" -> {
                    if (ops.length >= 2) {
                        String ty = (op.endsWith("b")) ? "uint8_t" : (op.endsWith("h")) ? "uint16_t" : op.equals("ldrsw") ? "int32_t" : "uint64_t";
                        String imp = l.relative() != -1 ? symbols.pe.imports.get(l.relative()) : null;
                        if (imp != null) loadedImp.put(ops[0], imp);
                        else loadedImp.remove(ops[0]);
                        stmt = ops[0] + " = *(" + ty + " *)(" + formatMem(ops, 1) + ");" + arm64RelComment(l, symbols);
                    }
                }
                case "blr" -> {
                    if (ops.length == 1) {
                        String imp = loadedImp.get(ops[0]);
                        stmt = imp != null ? ("x0 = " + Effects.safe(imp) + "(x0, x1);") : ("x0 = " + ops[0] + "(x0, x1);");
                    }
                }
                case "str", "strb", "strh", "stur", "sturb", "sturh" -> {
                    if (ops.length >= 2) {
                        String ty = (op.endsWith("b")) ? "uint8_t" : (op.endsWith("h")) ? "uint16_t" : "uint64_t";
                        stmt = "*(" + ty + " *)(" + formatMem(ops, 1) + ") = " + ops[0] + ";";
                    }
                }
                case "stp", "ldp" -> { continue; } // prologue/epilogue pair saves
                case "bl" -> {
                    String tgt = l.target() != -1 ? symbols.name(l.target()) : l.args().trim();
                    stmt = "x0 = " + tgt + "(x0, x1);";
                }
                case "b" -> {
                    String tgt = l.target() != -1 ? "loc_%08X".formatted(l.target()) : l.args().trim();
                    stmt = "goto " + tgt + ";";
                }
                case "cbz", "cbnz" -> {
                    if (ops.length >= 2) {
                        String cond = op.equals("cbz") ? ops[0] + " == 0" : ops[0] + " != 0";
                        String tgt = l.target() != -1 ? "loc_%08X".formatted(l.target()) : ops[1];
                        stmt = "if (" + cond + ") goto " + tgt + ";";
                    }
                }
                default -> {
                    if (op.startsWith("b.")) {
                        String cc = op.substring(2);
                        String tgt = l.target() != -1 ? "loc_%08X".formatted(l.target()) : l.args().trim();
                        stmt = "if (" + formatArmCond(cc, lastCmp) + ") goto " + tgt + ";";
                    }
                }
            }
            if (stmt != null) {
                out.add(new FunctionC.Row(rva, "    " + stmt, false));
            } else {
                missing++;
                out.add(new FunctionC.Row(rva, "    __asm { " + l.asm() + " }", true));
            }
        }
        out.add(new FunctionC.Row(rows.isEmpty() ? entry : rows.getLast().rva(), "}", false));
        return new FunctionC.Result(List.copyOf(out), missing, rows.size(), 0, List.of());
    }

    private static boolean writesFirstOp(String op) {
        return !(op.equals("str") || op.equals("strb") || op.equals("strh") || op.equals("stp")
            || op.equals("cmp") || op.equals("cmn") || op.equals("tst") || op.equals("cbz")
            || op.equals("cbnz") || op.equals("b") || op.startsWith("b.") || op.equals("bl") || op.equals("ret"));
    }

    private static String[] splitOps(String args) {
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

    private static int argRegNum(String tok) {
        String s = tok.replace("[", "").replace("]", "").replace("!", "").trim().toLowerCase(Locale.ROOT);
        if ((s.startsWith("x") || s.startsWith("w")) && s.length() >= 2 && Character.isDigit(s.charAt(1))) {
            try { return Integer.parseInt(s.substring(1)); } catch (NumberFormatException ignored) {}
        }
        return -1;
    }

    private static String arm64RelComment(Listing.Line l, Symbols symbols) {
        if (l.relative() == -1) return "";
        String imp = symbols.pe.imports.get(l.relative());
        if (imp != null) return " /* __imp_" + imp + " */";
        String sh = symbols.stringHint(l.relative());
        if (sh != null) return " /* 0x" + Long.toHexString(l.relative()) + " " + sh + " */";
        return " /* &g_" + "%08X".formatted(l.relative()) + " */";
    }

    private static String formatMem(String[] ops, int idx) {
        String raw = ops[idx].replace("[", "").replace("]", "").replace("!", "").trim();
        return raw.replace(", #", " + ").replace(", ", " + ").replace("#", "");
    }

    private static String formatArmCond(String cc, String cmp) {
        if (cmp.contains(" <=> ")) {
            String[] p = cmp.split(" <=> ", 2);
            String op = switch (cc) {
                case "eq" -> "=="; case "ne" -> "!=";
                case "lt", "lo", "cc" -> "<"; case "le", "ls" -> "<=";
                case "gt", "hi" -> ">"; case "ge", "hs", "cs" -> ">=";
                default -> cc;
            };
            return p[0] + " " + op + " " + p[1];
        }
        return cc + "(" + cmp + ")";
    }
}
