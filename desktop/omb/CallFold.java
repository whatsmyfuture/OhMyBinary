package omb;

import java.util.*;
import java.util.regex.Pattern;
import static omb.FunctionC.Row;

/**
 * Post-emission C readability & accuracy pass:
 *  - Inline Win64 register args (rcx, rdx, r8, r9) + 5th stack arg ([rsp+0x20])
 *  - Fold immediate 1- and 2-slot spill/reload pairs (`slot = reg; reg2 = slot;`)
 *  - Collapse contiguous constant byte stores (`*(uint8_t*)(&local_XX) = imm;`) into a single array memcpy
 *  - Elide balanced Win64 prologue/epilogue noise (`push(rbp)`, `rsp -= frame`, `rsp += frame`, `rbp = pop()`)
 *  - Recover exact length-bounded Rust `&str` `(ptr, len)` string literals in calls
 */
final class CallFold {
    private CallFold() {}
    private static final Pattern CALL = Pattern.compile("(\\s*(?:rax = )?[A-Za-z_]\\w*\\()((?:rcx)(?:, rdx)?(?:, r8)?(?:, r9)?)(\\);)");
    private static final Pattern SET = Pattern.compile(
        "\\s*(rcx|rdx|r8|r9|ecx|edx|r8d|r9d) = " +
        "(&[A-Za-z_]\\w*|image_base [+-] 0x[0-9a-f]+|-?0x[0-9a-f]+|-?[0-9]+|'[^']+'|" +
        "[re][abcd]x|[re][sd]i|[re]bp|r(?:[89]|1[0-5])d?|" +
        "(?:sign|zero)_extend\\([er][abcd]x\\));(?: /\\*.*?\\*/)?");
    private static final Pattern ARG_READ = Pattern.compile("\\b([re][cd]x|r[89]d?)\\b");
    private static final Pattern BYTE_STORE = Pattern.compile("^(\\s*)(?:\\*\\(uint8_t \\*\\)\\(&)?(local_[0-9a-f]+)\\)? = (0x[0-9a-f]+|\\d+);$");
    private static final Pattern GLOBAL_LEN_ARG = Pattern.compile("&g_([0-9A-Fa-f]{8}), (0x[0-9a-f]+|\\d+)");

    private static String parent(String reg) {
        return switch (reg) {
            case "ecx" -> "rcx"; case "edx" -> "rdx";
            case "r8d" -> "r8"; case "r9d" -> "r9";
            default -> reg;
        };
    }

    static List<Row> simplify(List<Row> rows) {
        return simplify(rows, null, Map.of());
    }

    static List<Row> simplify(List<Row> rows, Image image, Map<String, String> localNames) {
        List<Row> pass1 = stripPrologueEpilogue(rows);
        List<Row> pass2 = foldByteArrays(pass1, localNames);
        List<Row> pass3 = foldSpillsAndCalls(pass2, image);
        return pass3;
    }

    private static List<Row> stripPrologueEpilogue(List<Row> rows) {
        boolean hasSubRsp = false, hasAddRsp = false;
        Set<String> pushedRegs = new HashSet<>(), poppedRegs = new HashSet<>();
        for (var r : rows) {
            String t = r.text().trim();
            if (t.matches("rsp -= 0x[0-9a-f]+;") || t.matches("rsp -= \\d+;")) hasSubRsp = true;
            if (t.matches("rsp \\+= 0x[0-9a-f]+;") || t.matches("rsp \\+= \\d+;")) hasAddRsp = true;
            if (t.matches("push\\((?:rbp|rbx|rsi|rdi|r1[2-5])\\);")) {
                pushedRegs.add(t.substring(5, t.length() - 2));
            }
            if (t.matches("(?:rbp|rbx|rsi|rdi|r1[2-5]) = pop\\(\\);")) {
                poppedRegs.add(t.substring(0, t.indexOf(' ')));
            }
        }
        Set<String> balancedRegs = new HashSet<>(pushedRegs);
        balancedRegs.retainAll(poppedRegs);
        boolean balancedFrame = hasSubRsp && hasAddRsp;

        List<Row> out = new ArrayList<>(rows.size());
        for (var r : rows) {
            String t = r.text().trim();
            if (balancedFrame && (t.matches("rsp [+-]= (?:0x[0-9a-f]+|\\d+);"))) continue;
            if (t.matches("push\\((?:rbp|rbx|rsi|rdi|r1[2-5])\\);")
                    && balancedRegs.contains(t.substring(5, t.length() - 2))) continue;
            if (t.matches("(?:rbp|rbx|rsi|rdi|r1[2-5]) = pop\\(\\);")
                    && balancedRegs.contains(t.substring(0, t.indexOf(' ')))) continue;
            if (balancedRegs.contains("rbp") && (t.equals("rbp = rsp;") || t.matches("rbp = &local_[0-9a-f]+;"))) continue;
            out.add(r);
        }
        return out;
    }

    private static final Pattern ADDR_TAKEN = Pattern.compile("&(local_[0-9a-f]+)\\b");

    private static List<Row> foldByteArrays(List<Row> rows, Map<String, String> localNames) {
        Set<String> escapedLocals = new HashSet<>();
        for (var r : rows) {
            var am = ADDR_TAKEN.matcher(r.text());
            while (am.find()) escapedLocals.add(am.group(1));
        }
        List<Row> out = new ArrayList<>(rows.size());
        Set<String> foldedBases = new HashSet<>();
        int i = 0;
        while (i < rows.size()) {
            var m0 = BYTE_STORE.matcher(rows.get(i).text());
            if (!m0.matches() || localNames.containsKey(m0.group(2))) {
                out.add(rows.get(i++));
                continue;
            }
            String pad = m0.group(1);
            String b0 = formatByte(m0.group(3));
            if (b0 == null) { out.add(rows.get(i++)); continue; }
            long startOff = Long.parseLong(m0.group(2).substring(6), 16);
            List<String> vals = new ArrayList<>();
            vals.add(b0);
            int j = i + 1;
            long expected = startOff - 1;
            while (j < rows.size()) {
                var mj = BYTE_STORE.matcher(rows.get(j).text());
                if (!mj.matches() || localNames.containsKey(mj.group(2))) break;
                // Stop before any byte slot whose address is taken independently (e.g. `&local_81` trailing XOR key!)
                if (escapedLocals.contains(mj.group(2))) break;
                String bj = formatByte(mj.group(3));
                if (bj == null) break;
                long off = Long.parseLong(mj.group(2).substring(6), 16);
                if (off != expected) break;
                vals.add(bj);
                expected--;
                j++;
            }
            if (vals.size() >= 4) {
                String base = m0.group(2);
                foldedBases.add(base);
                out.add(new Row(rows.get(i).address(),
                    pad + "static const uint8_t k_" + base + "[" + vals.size() + "] = { " + String.join(", ", vals) + " };", false));
                out.add(new Row(rows.get(i).address(),
                    pad + "memcpy(" + base + ", k_" + base + ", " + vals.size() + ");", false));
                i = j;
            } else {
                out.add(rows.get(i++));
            }
        }
        if (!foldedBases.isEmpty()) {
            for (int k = 0; k < out.size(); k++) {
                String t = out.get(k).text();
                String nt = t;
                for (String fb : foldedBases) nt = nt.replace("&" + fb, fb);
                if (!nt.equals(t)) out.set(k, new Row(out.get(k).address(), nt, out.get(k).raw()));
            }
        }
        return out;
    }

    private static String formatByte(String num) {
        try {
            long v = num.startsWith("0x") || num.startsWith("0X")
                ? Long.parseUnsignedLong(num.substring(2), 16) : Long.parseLong(num);
            if (v < 0 || v > 0xffL) return null;
            return "0x%02x".formatted((int) v);
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    private static List<Row> foldSpillsAndCalls(List<Row> rows, Image image) {
        List<Row> out = new ArrayList<>();
        String pendingStackArg5 = null;
        for (int idx = 0; idx < rows.size(); idx++) {
            var row = rows.get(idx);
            String trimmed = row.text().trim();

            // 1. Fold redundant `eax/rax = <expr>; return <expr|rax>;` -> `return <expr>;`
            if (trimmed.startsWith("return ") && trimmed.endsWith(";") && !out.isEmpty()) {
                String retExpr = trimmed.substring(7, trimmed.length() - 1).trim();
                String prev = out.getLast().text().trim();
                if (prev.equals("eax = " + retExpr + ";") || prev.equals("rax = " + retExpr + ";")
                        || prev.equals("al = " + retExpr + ";")) {
                    out.removeLast();
                } else if ((retExpr.equals("rax") || retExpr.equals("eax")) && (prev.startsWith("rax = ") || prev.startsWith("eax = ")) && prev.endsWith(";")) {
                    String rhs = prev.substring(6, prev.length() - 1).trim();
                    if (!rhs.equals("rax") && !rhs.equals("eax") && !rhs.contains(";")) {
                        String indent = row.text().substring(0, row.text().indexOf(trimmed));
                        out.removeLast();
                        out.add(new Row(row.address(), indent + "return " + rhs + ";", false));
                        continue;
                    }
                }
            }

            // 2. Fold 1-slot immediate spill/reload `local_X = r; r = local_X;` or `*(T*)(&slot) = r; r = *(T*)(&slot);`
            if (!out.isEmpty()) {
                String prev = out.getLast().text().trim();
                int eq1 = prev.indexOf(" = "), eq2 = trimmed.indexOf(" = ");
                if (eq1 > 0 && eq2 > 0 && prev.endsWith(";") && trimmed.endsWith(";")) {
                    String lhs1 = prev.substring(0, eq1), rhs1 = prev.substring(eq1 + 3, prev.length() - 1);
                    String lhs2 = trimmed.substring(0, eq2), rhs2 = trimmed.substring(eq2 + 3, trimmed.length() - 1);
                    if ((lhs1.startsWith("*(") || lhs1.startsWith("local_")) && lhs1.equals(rhs2) && rhs1.equals(lhs2)) {
                        continue;
                    }
                }
            }

            // 3. Fold 2-slot Rust `{rax, rdx}` spill/reload pairs right before next call:
            //    `s1 = rdx; s2 = rax; rdx = s1; rcx = s2;` -> `rcx = rax;`
            if (out.size() >= 2 && idx + 1 < rows.size()) {
                String p1 = out.get(out.size() - 2).text().trim();
                String p2 = out.get(out.size() - 1).text().trim();
                String n1 = trimmed;
                String n2 = rows.get(idx + 1).text().trim();
                if ((p1.startsWith("*(uint64_t *)(&local_") || p1.startsWith("local_"))
                        && (p2.startsWith("*(uint64_t *)(&local_") || p2.startsWith("local_"))) {
                    int e1 = p1.indexOf(" = "), e2 = p2.indexOf(" = "), en1 = n1.indexOf(" = "), en2 = n2.indexOf(" = ");
                    if (e1 > 0 && e2 > 0 && en1 > 0 && en2 > 0) {
                        String s1 = p1.substring(0, e1), v1 = p1.substring(e1 + 3, p1.length() - 1);
                        String s2 = p2.substring(0, e2), v2 = p2.substring(e2 + 3, p2.length() - 1);
                        String d1 = n1.substring(0, en1), r1 = n1.substring(en1 + 3, n1.length() - 1);
                        String d2 = n2.substring(0, en2), r2 = n2.substring(en2 + 3, n2.length() - 1);
                        if (r1.equals(s1) && r2.equals(s2)) {
                            String indent = row.text().substring(0, row.text().indexOf(trimmed));
                            out.removeLast();
                            out.removeLast();
                            if (!d1.equals(v1)) out.add(new Row(row.address(), indent + d1 + " = " + v1 + ";", false));
                            if (!d2.equals(v2)) out.add(new Row(rows.get(idx + 1).address(), indent + d2 + " = " + v2 + ";", false));
                            idx++;
                            continue;
                        }
                    }
                }
            }

            // 4. Detect 5th stack arg pattern: `r8 = <expr>; rax = rsp; *(uint64_t *)(rax+0x20) = r8;`
            if (trimmed.equals("*(uint64_t *)(rax+0x20) = r8;") && out.size() >= 2
                    && out.get(out.size() - 1).text().trim().equals("rax = rsp;")) {
                String r8Set = out.get(out.size() - 2).text().trim();
                if (r8Set.startsWith("r8 = ") && r8Set.endsWith(";")) {
                    pendingStackArg5 = r8Set.substring(5, r8Set.length() - 1);
                    out.removeLast();
                    out.removeLast();
                    continue;
                }
            }

            var call = CALL.matcher(row.text());
            if (!call.matches()) {
                if (trimmed.startsWith("if ") || trimmed.startsWith("return ") || trimmed.endsWith(":")) pendingStackArg5 = null;
                out.add(row);
                continue;
            }
            String[] args = call.group(2).split(", ");
            // Collect longest contiguous trailing run of pure Win64 argument assignments right before the call
            List<String> dests = new ArrayList<>();
            List<String> vals = new ArrayList<>();
            int consumeFrom = out.size();
            for (int i = out.size() - 1; i >= Math.max(0, out.size() - args.length); i--) {
                var set = SET.matcher(out.get(i).text());
                if (!set.matches()) break;
                String dest = parent(set.group(1)), value = set.group(2);
                if (!List.of(args).contains(dest) || dests.contains(dest)) break;
                if (!dest.equals(set.group(1)) && !value.matches("-?0x[0-9a-f]+|-?[0-9]+|'[^']+'"))
                    value = "(uint32_t)(" + value + ")";
                dests.addFirst(dest);
                vals.addFirst(value);
                consumeFrom = i;
            }
            // Verify forward program-order safety: no earlier consumed assignment overwrote a register read by a later one
            Map<String, String> actual = new HashMap<>();
            Set<String> seenWritten = new HashSet<>();
            int validStart = dests.size();
            for (int k = dests.size() - 1; k >= 0; k--) {
                // Check if dests[k] is read by any later assignment in [k+1 .. dests.size()-1]
                boolean clobbersLater = false;
                for (int later = k + 1; later < dests.size(); later++) {
                    var read = ARG_READ.matcher(vals.get(later));
                    while (read.find()) {
                        if (parent(read.group()).equals(dests.get(k))) { clobbersLater = true; break; }
                    }
                    if (clobbersLater) break;
                }
                if (clobbersLater) break;
                validStart = k;
            }
            int dropFrom = consumeFrom + validStart;
            for (int k = validStart; k < dests.size(); k++) {
                actual.put(dests.get(k), vals.get(k));
                seenWritten.add(dests.get(k));
            }
            String finalLine;
            if (!actual.isEmpty()) {
                out.subList(dropFrom, out.size()).clear();
                var argList = new ArrayList<String>();
                for (String a : args) argList.add(actual.getOrDefault(a, a));
                if (pendingStackArg5 != null && args.length == 4) argList.add(pendingStackArg5);
                finalLine = call.group(1) + String.join(", ", argList) + call.group(3);
            } else if (pendingStackArg5 != null && args.length == 4) {
                finalLine = call.group(1) + call.group(2) + ", " + pendingStackArg5 + call.group(3);
            } else {
                finalLine = row.text();
            }
            pendingStackArg5 = null;
            if (image != null) finalLine = refineRustStringArgs(finalLine, image);
            out.add(new Row(row.address(), finalLine, false));
        }
        return out;
    }

    /** Replace `(&g_XXXXXXXX, constLen)` in calls with exact length-bounded Rust `&str` literal when valid. */
    private static String refineRustStringArgs(String line, Image image) {
        var m = GLOBAL_LEN_ARG.matcher(line);
        var sb = new StringBuilder();
        while (m.find()) {
            long rva = Long.parseUnsignedLong(m.group(1), 16);
            int len = Integer.decode(m.group(2));
            String exact = image.stringSlice(rva, len);
            if (exact != null) {
                m.appendReplacement(sb, java.util.regex.Matcher.quoteReplacement(exact + ", " + m.group(2)));
            }
        }
        m.appendTail(sb);
        return sb.toString();
    }
}
