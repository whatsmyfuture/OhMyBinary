package omb;

import com.github.icedland.iced.x86.Instruction;
import com.github.icedland.iced.x86.OpKind;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * IDA-style immediate operand display formatting:
 * - 'R' ("char"): render immediate values like 0x4d or 0x746e694d as C char literals ('M', 'Mint')
 * - 'H' ("dec"): toggle hex <-> signed/unsigned decimal display
 */
final class DisplayFormat {
    private static final Pattern HEX_OR_DEC = Pattern.compile("(?<![\\w+\\-]\\s?)(0x[0-9a-fA-F]+|\\b\\d+\\b)");

    private DisplayFormat() {}

    static String toCharLiteral(long value) {
        if (value == 0) return "'\\0'";
        if (value >= 0 && value <= 0xff) {
            String c = formatSingleByte((int) value);
            return c != null ? "'" + c + "'" : null;
        }
        // Multi-byte little-endian ASCII constant (up to 8 bytes, IDA style e.g. 0x746e694d -> 'Mint')
        byte[] raw = new byte[8];
        int len = 0;
        long v = value;
        for (int i = 0; i < 8 && v != 0; i++) {
            raw[i] = (byte) (v & 0xff);
            v >>>= 8;
            len = i + 1;
        }
        if (len == 0) return null;
        var sb = new StringBuilder();
        for (int i = 0; i < len; i++) {
            String ch = formatSingleByte(raw[i] & 0xff);
            if (ch == null) return null;
            sb.append(ch);
        }
        return "'" + sb + "'";
    }

    private static String formatSingleByte(int b) {
        return switch (b) {
            case '\0' -> "\\0";
            case '\r' -> "\\r";
            case '\n' -> "\\n";
            case '\t' -> "\\t";
            case '\'' -> "\\'";
            case '\\' -> "\\\\";
            default -> (b >= 32 && b <= 126) ? String.valueOf((char) b) : null;
        };
    }

    /** Format a standalone immediate token according to mode ("char", "dec", "enum:<Group>", or null). */
    static String formatImmediate(String token, String mode) {
        return formatImmediate(token, mode, null);
    }

    static String formatImmediate(String token, String mode, Types types) {
        if (mode == null || mode.isEmpty()) return token;
        String trimmed = token.strip();
        Long val = parseNumber(trimmed);
        if (val == null) return token;
        if ("char".equals(mode)) {
            String lit = toCharLiteral(val);
            return lit != null ? lit : token;
        }
        if ("dec".equals(mode)) {
            return Long.toString(val);
        }
        if (mode.startsWith("enum:") && types != null) {
            String sym = types.formatEnum(mode.substring(5), val);
            return sym != null ? sym : token;
        }
        return token;
    }

    /** Apply display format ("char", "dec", or "enum:<Group>") to an instruction's formatted operand string. */
    static String formatOperands(Listing.Line line, String rendered, String mode) {
        return formatOperands(line, rendered, mode, null);
    }

    static String formatOperands(Listing.Line line, String rendered, String mode, Types types) {
        if (mode == null || mode.isEmpty() || rendered == null || rendered.isEmpty()) return rendered;
        // Split off any trailing "; ..." comment so we never corrupt string previews.
        int semi = rendered.indexOf("  ; ");
        String body = semi >= 0 ? rendered.substring(0, semi) : rendered;
        String comment = semi >= 0 ? rendered.substring(semi) : "";

        // Use structured iced-x86 immediate when available so [rcx + 0x1] displacements are untouched.
        Instruction ins = line != null ? line.insn() : null;
        if (ins != null) {
            String[] parts = body.split(", ");
            boolean changed = false;
            int count = Math.min(parts.length, ins.getOpCount());
            for (int k = 0; k < count; k++) {
                int kind = ins.getOpKind(k);
                if (isImmediateKind(kind)) {
                    long imm = ins.getImmediate(k);
                    String rep;
                    if ("char".equals(mode)) rep = toCharLiteral(imm);
                    else if ("dec".equals(mode)) rep = Long.toString(imm);
                    else if (mode.startsWith("enum:") && types != null) rep = types.formatEnum(mode.substring(5), imm);
                    else rep = null;
                    if (rep != null) {
                        parts[k] = rep;
                        changed = true;
                    }
                }
            }
            if (changed) return String.join(", ", parts) + comment;
        }

        // Fallback: format only the last comma-separated operand if it is a pure numeric literal.
        int comma = body.lastIndexOf(", ");
        if (comma >= 0) {
            String tail = body.substring(comma + 2).strip();
            String rep = formatImmediate(tail, mode, types);
            if (!rep.equals(tail)) return body.substring(0, comma + 2) + rep + comment;
        }
        return rendered;
    }

    /** Extract the first immediate integer operand of an instruction, or null if none. */
    static Long extractImmediate(Listing.Line line) {
        if (line == null) return null;
        Instruction ins = line.insn();
        if (ins != null) {
            for (int k = 0; k < ins.getOpCount(); k++) {
                if (isImmediateKind(ins.getOpKind(k))) return ins.getImmediate(k);
            }
        }
        int comma = line.args().lastIndexOf(", ");
        String tail = comma >= 0 ? line.args().substring(comma + 2).strip() : line.args().strip();
        return parseNumber(tail);
    }

    static boolean hasImmediate(Listing.Line line) {
        if (line == null) return false;
        Instruction ins = line.insn();
        if (ins != null) {
            for (int k = 0; k < ins.getOpCount(); k++) {
                if (isImmediateKind(ins.getOpKind(k))) return true;
            }
        }
        int comma = line.args().lastIndexOf(", ");
        String tail = comma >= 0 ? line.args().substring(comma + 2).strip() : line.args().strip();
        return parseNumber(tail) != null;
    }

    private static boolean isImmediateKind(int kind) {
        return kind == OpKind.IMMEDIATE8 || kind == OpKind.IMMEDIATE8_2ND || kind == OpKind.IMMEDIATE16
            || kind == OpKind.IMMEDIATE32 || kind == OpKind.IMMEDIATE64
            || kind == OpKind.IMMEDIATE8TO16 || kind == OpKind.IMMEDIATE8TO32
            || kind == OpKind.IMMEDIATE8TO64 || kind == OpKind.IMMEDIATE32TO64;
    }

    static Long parseNumber(String s) {
        if (s == null || s.isEmpty()) return null;
        try {
            if (s.startsWith("0x") || s.startsWith("0X")) return Long.parseUnsignedLong(s.substring(2), 16);
            if (s.startsWith("-0x") || s.startsWith("-0X")) return -Long.parseUnsignedLong(s.substring(3), 16);
            if (s.matches("-?\\d+")) return Long.parseLong(s);
            return null;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** Apply structure field offset label (IDA 'T' hotkey) to `[reg + 0x10]` -> `[reg + Struct.field]`. */
    static String formatStructOffset(Listing.Line line, String rendered, String structName, Types types) {
        if (structName == null || structName.isEmpty() || types == null || rendered == null) return rendered;
        long disp = extractMemDisp(line);
        if (disp < 0) return rendered;
        String field = types.formatField(structName, disp);
        if (field == null) return rendered;
        if (disp == 0) {
            return rendered.replaceFirst("\\[([^\\]+-]+)]", "[$1+" + field + "]");
        }
        String hexDisp = "0x" + Long.toHexString(disp);
        if (rendered.contains("+" + hexDisp)) return rendered.replace("+" + hexDisp, "+" + field);
        if (rendered.contains("+ " + hexDisp)) return rendered.replace("+ " + hexDisp, "+ " + field);
        String decDisp = Long.toString(disp);
        if (rendered.contains("+" + decDisp)) return rendered.replace("+" + decDisp, "+" + field);
        return rendered;
    }

    static long extractMemDisp(Listing.Line line) {
        if (line == null) return -1;
        Instruction ins = line.insn();
        if (ins != null) {
            for (int k = 0; k < ins.getOpCount(); k++) {
                if (ins.getOpKind(k) == OpKind.MEMORY && !ins.isIPRelativeMemoryOperand()) {
                    long d = ins.getMemoryDisplacement64();
                    if (d >= 0 && d < 0x100000) return d;
                }
            }
        }
        var m = Pattern.compile("\\[[^\\]]*\\+\\s*(0x[0-9a-fA-F]+|\\d+)\\]").matcher(line.args());
        if (m.find()) {
            Long v = parseNumber(m.group(1));
            if (v != null && v >= 0) return v;
        }
        return line.args().contains("[") ? 0 : -1;
    }

    /** Replace numeric tokens inside a C expression when R/H is toggled on that RVA. */
    static String formatExprImmediates(String expr, String mode) {
        if (mode == null || mode.isEmpty() || expr == null) return expr;
        Matcher m = HEX_OR_DEC.matcher(expr);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String tok = m.group(1);
            String rep = formatImmediate(tok, mode);
            m.appendReplacement(sb, Matcher.quoteReplacement(rep));
        }
        m.appendTail(sb);
        return sb.toString();
    }
}
