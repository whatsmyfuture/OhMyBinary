package omb;

import com.github.icedland.iced.x86.FlowControl;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

/**
 * Self-contained AArch64 (ARM64) disassembler for ELF64/PE-ARM64 ranges.
 * Decodes fixed 32-bit little-endian instructions into OhMyBinary Listing.Line records with
 * accurate FlowControl, branch targets, and ADRP/PC-relative references for CFG, Xrefs, and Graph.
 */
final class Arm64Disasm {
    private static final String[] COND = {
        "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
        "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"
    };

    private Arm64Disasm() {}

    static Listing decode(Image image, Image.Range range) {
        if (range.size() > 2 * 1024 * 1024) throw new IllegalArgumentException(I18n.t("단일 범위 크기 제한: 2 MiB", "Single range size limit: 2 MiB"));
        var buf = ByteBuffer.wrap(image.data()).order(ByteOrder.LITTLE_ENDIAN);
        List<Listing.Line> rows = new ArrayList<>();
        int invalid = 0;
        long[] adrpPage = new long[32];
        Arrays.fill(adrpPage, -1L);
        for (int pos = 0; pos + 4 <= range.size(); pos += 4) {
            long rva = range.start() + pos;
            int rawPos = range.offset() + pos;
            int w = buf.getInt(rawPos);
            String bytes = HexFormat.ofDelimiter(" ").formatHex(image.data(), rawPos, rawPos + 4);
            Decoded d = decodeOne(w, rva);
            if (d == null) {
                invalid++;
                rows.add(new Listing.Line(rva, bytes, ".word", "0x%08x".formatted(w), FlowControl.NEXT, -1, -1, null));
                continue;
            }
            long rel = d.relative;
            // Track ADRP page bases -> resolve ADRP+ADD and ADRP+LDR exact data/IAT RVAs for Xrefs & string hints!
            if ((w & 0x9F000000) == 0x90000000) {
                int rd = w & 31;
                if (rd < 31) adrpPage[rd] = d.relative;
                // Only emit XREF from ADRP itself when NOT consumed by a paired ADD/LDR within 4 instructions (avoids 4KB page-start XREF noise)
                boolean paired = false;
                for (int look = 1; look <= 4 && pos + (look + 1) * 4 <= range.size(); look++) {
                    int nw = buf.getInt(rawPos + look * 4);
                    if ((nw & 0x7F000000) == 0x11000000 && ((nw >>> 29) & 3) == 0 && ((nw >>> 5) & 31) == rd) { paired = true; break; }
                    if ((nw & 0x3B000000) == 0x39000000 && ((nw >>> 5) & 31) == rd) { paired = true; break; }
                }
                if (paired) rel = -1L;
            } else if ((w & 0x7F000000) == 0x11000000 && ((w >>> 29) & 3) == 0) { // ADD imm
                int rn = (w >>> 5) & 31, rd = w & 31;
                if (rn < 31 && adrpPage[rn] >= 0) {
                    int shift = ((w >>> 22) & 3) == 1 ? 12 : 0;
                    long imm = ((w >>> 10) & 0xFFFL) << shift;
                    rel = adrpPage[rn] + imm;
                }
                if (rd < 31) adrpPage[rd] = -1L;
            } else if ((w & 0x3B000000) == 0x39000000) { // LDR/STR unsigned imm
                int size = (w >>> 30) & 3;
                boolean load = (((w >>> 22) & 3) & 1) != 0;
                int rn = (w >>> 5) & 31, rt = w & 31;
                if (rn < 31 && adrpPage[rn] >= 0) {
                    long imm = ((w >>> 10) & 0xFFFL) << size;
                    rel = adrpPage[rn] + imm;
                }
                if (load && rt < 31) adrpPage[rt] = -1L;
            } else if (d.flow == FlowControl.CALL || d.flow == FlowControl.INDIRECT_CALL) {
                for (int r = 0; r <= 18; r++) adrpPage[r] = -1L;
            } else if (d.flow == FlowControl.RETURN || d.flow == FlowControl.UNCONDITIONAL_BRANCH || d.flow == FlowControl.INDIRECT_BRANCH) {
                Arrays.fill(adrpPage, -1L);
            } else {
                int rd = w & 31;
                if (rd < 31 && !d.op.startsWith("str") && !d.op.equals("stp") && !d.op.startsWith("cb") && !d.op.startsWith("tb") && !d.op.startsWith("b")) {
                    adrpPage[rd] = -1L;
                }
            }
            rows.add(new Listing.Line(rva, bytes, d.op, d.args, d.flow, d.target, rel, null));
        }
        return new Listing(range, List.copyOf(rows), invalid);
    }

    private record Decoded(String op, String args, int flow, long target, long relative) {}

    private static String xreg(int r, boolean sp) {
        if (r == 31) return sp ? "sp" : "xzr";
        return "x" + r;
    }

    private static String wreg(int r, boolean sp) {
        if (r == 31) return sp ? "wsp" : "wzr";
        return "w" + r;
    }

    private static String reg(int r, boolean sf, boolean sp) {
        return sf ? xreg(r, sp) : wreg(r, sp);
    }

    private static long sext(long v, int bits) {
        int s = 64 - bits;
        return (v << s) >> s;
    }

    private static Decoded decodeOne(int w, long rva) {
        // NOP / RET / BR / BLR / SVC / BRK
        if (w == 0xD503201F) return new Decoded("nop", "", FlowControl.NEXT, -1, -1);
        if ((w & 0xFFFFFC1F) == 0xD65F0000) {
            int rn = (w >>> 5) & 31;
            return new Decoded("ret", rn == 30 ? "" : xreg(rn, false), FlowControl.RETURN, -1, -1);
        }
        if ((w & 0xFFFFFC1F) == 0xD61F0000) {
            return new Decoded("br", xreg((w >>> 5) & 31, false), FlowControl.INDIRECT_BRANCH, -1, -1);
        }
        if ((w & 0xFFFFFC1F) == 0xD63F0000) {
            return new Decoded("blr", xreg((w >>> 5) & 31, false), FlowControl.INDIRECT_CALL, -1, -1);
        }
        if ((w & 0xFFE0001F) == 0xD4000001) {
            int imm16 = (w >>> 5) & 0xFFFF;
            return new Decoded("svc", "#0x" + Integer.toHexString(imm16), FlowControl.NEXT, -1, -1);
        }
        if ((w & 0xFFE0001F) == 0xD4200000) {
            int imm16 = (w >>> 5) & 0xFFFF;
            return new Decoded("brk", "#0x" + Integer.toHexString(imm16), FlowControl.EXCEPTION, -1, -1);
        }

        // B / BL (26-bit signed imm << 2)
        int top6 = (w >>> 26) & 0x3F;
        if (top6 == 0x05 || top6 == 0x25) {
            long off = sext(w & 0x03FFFFFFL, 26) << 2;
            long tgt = rva + off;
            boolean link = top6 == 0x25;
            return new Decoded(link ? "bl" : "b", "0x" + Long.toHexString(tgt),
                link ? FlowControl.CALL : FlowControl.UNCONDITIONAL_BRANCH, tgt, -1);
        }

        // B.cond (01010100 imm19 0 cond)
        if ((w & 0xFF000010) == 0x54000000) {
            long off = sext((w >>> 5) & 0x7FFFFL, 19) << 2;
            long tgt = rva + off;
            String c = COND[w & 0xF];
            return new Decoded("b." + c, "0x" + Long.toHexString(tgt), FlowControl.CONDITIONAL_BRANCH, tgt, -1);
        }

        // CBZ / CBNZ
        if ((w & 0x7E000000) == 0x34000000) {
            boolean sf = (w < 0);
            boolean nz = ((w >>> 24) & 1) != 0;
            long off = sext((w >>> 5) & 0x7FFFFL, 19) << 2;
            long tgt = rva + off;
            int rt = w & 31;
            return new Decoded(nz ? "cbnz" : "cbz", reg(rt, sf, false) + ", 0x" + Long.toHexString(tgt),
                FlowControl.CONDITIONAL_BRANCH, tgt, -1);
        }

        // TBZ / TBNZ
        if ((w & 0x7E000000) == 0x36000000) {
            boolean nz = ((w >>> 24) & 1) != 0;
            int bit = (((w >>> 31) & 1) << 5) | ((w >>> 19) & 0x1F);
            long off = sext((w >>> 5) & 0x3FFFL, 14) << 2;
            long tgt = rva + off;
            int rt = w & 31;
            return new Decoded(nz ? "tbnz" : "tbz", reg(rt, bit >= 32, false) + ", #" + bit + ", 0x" + Long.toHexString(tgt),
                FlowControl.CONDITIONAL_BRANCH, tgt, -1);
        }

        // ADR / ADRP
        if ((w & 0x1F000000) == 0x10000000) {
            boolean page = (w < 0);
            int immlo = (w >>> 29) & 3;
            int immhi = (w >>> 5) & 0x7FFFF;
            long imm = sext(((long) immhi << 2) | immlo, 21);
            long target = page ? ((rva & ~0xFFFL) + (imm << 12)) : (rva + imm);
            int rd = w & 31;
            return new Decoded(page ? "adrp" : "adr", xreg(rd, false) + ", 0x" + Long.toHexString(target),
                FlowControl.NEXT, -1, target);
        }

        // ADD / ADDS / SUB / SUBS (immediate)
        if ((w & 0x1F000000) == 0x11000000) {
            boolean sf = (w < 0);
            boolean sub = ((w >>> 30) & 1) != 0;
            boolean s = ((w >>> 29) & 1) != 0;
            int shift = ((w >>> 22) & 3) == 1 ? 12 : 0;
            long imm = ((w >>> 10) & 0xFFFL) << shift;
            int rn = (w >>> 5) & 31, rd = w & 31;
            if (s && rd == 31) {
                return new Decoded(sub ? "cmp" : "cmn", reg(rn, sf, true) + ", #0x" + Long.toHexString(imm), FlowControl.NEXT, -1, -1);
            }
            if (!sub && !s && imm == 0 && (rd == 31 || rn == 31)) {
                return new Decoded("mov", reg(rd, sf, true) + ", " + reg(rn, sf, true), FlowControl.NEXT, -1, -1);
            }
            String op = (sub ? "sub" : "add") + (s ? "s" : "");
            return new Decoded(op, reg(rd, sf, !s) + ", " + reg(rn, sf, true) + ", #0x" + Long.toHexString(imm), FlowControl.NEXT, -1, -1);
        }

        // MOVN / MOVZ / MOVK
        if ((w & 0x1F800000) == 0x12800000) {
            boolean sf = (w < 0);
            int opc = (w >>> 29) & 3;
            int hw = ((w >>> 21) & 3) * 16;
            int imm16 = (w >>> 5) & 0xFFFF;
            int rd = w & 31;
            String op = switch (opc) { case 0 -> "movn"; case 2 -> "movz"; case 3 -> "movk"; default -> "mov"; };
            String sh = hw == 0 ? "" : ", lsl #" + hw;
            return new Decoded(op, reg(rd, sf, false) + ", #0x" + Integer.toHexString(imm16) + sh, FlowControl.NEXT, -1, -1);
        }

        // Logical (shifted register): AND, ORR (MOV), EOR, ANDS (TST)
        if ((w & 0x1F000000) == 0x0A000000) {
            boolean sf = (w < 0);
            int opc = (w >>> 29) & 3;
            boolean n = ((w >>> 21) & 1) != 0;
            int rm = (w >>> 16) & 31, imm6 = (w >>> 10) & 63, rn = (w >>> 5) & 31, rd = w & 31;
            if (opc == 1 && !n && rn == 31 && imm6 == 0) {
                return new Decoded("mov", reg(rd, sf, false) + ", " + reg(rm, sf, false), FlowControl.NEXT, -1, -1);
            }
            if (opc == 3 && !n && rd == 31 && imm6 == 0) {
                return new Decoded("tst", reg(rn, sf, false) + ", " + reg(rm, sf, false), FlowControl.NEXT, -1, -1);
            }
            String op = switch (opc) {
                case 0 -> n ? "bic" : "and";
                case 1 -> n ? "orn" : "orr";
                case 2 -> n ? "eon" : "eor";
                default -> n ? "bics" : "ands";
            };
            String sh = imm6 == 0 ? "" : ", #" + imm6;
            return new Decoded(op, reg(rd, sf, false) + ", " + reg(rn, sf, false) + ", " + reg(rm, sf, false) + sh, FlowControl.NEXT, -1, -1);
        }

        // ADD / ADDS / SUB / SUBS (shifted register)
        if ((w & 0x1F200000) == 0x0B000000) {
            boolean sf = (w < 0);
            boolean sub = ((w >>> 30) & 1) != 0;
            boolean s = ((w >>> 29) & 1) != 0;
            int rm = (w >>> 16) & 31, imm6 = (w >>> 10) & 63, rn = (w >>> 5) & 31, rd = w & 31;
            if (s && rd == 31 && imm6 == 0) {
                return new Decoded(sub ? "cmp" : "cmn", reg(rn, sf, false) + ", " + reg(rm, sf, false), FlowControl.NEXT, -1, -1);
            }
            String op = (sub ? "sub" : "add") + (s ? "s" : "");
            String sh = imm6 == 0 ? "" : ", #" + imm6;
            return new Decoded(op, reg(rd, sf, false) + ", " + reg(rn, sf, false) + ", " + reg(rm, sf, false) + sh, FlowControl.NEXT, -1, -1);
        }

        // MADD / MUL / MSUB
        if ((w & 0x7FE00000) == 0x1B000000) {
            boolean sf = (w < 0);
            boolean sub = ((w >>> 15) & 1) != 0;
            int rm = (w >>> 16) & 31, ra = (w >>> 10) & 31, rn = (w >>> 5) & 31, rd = w & 31;
            if (!sub && ra == 31) {
                return new Decoded("mul", reg(rd, sf, false) + ", " + reg(rn, sf, false) + ", " + reg(rm, sf, false), FlowControl.NEXT, -1, -1);
            }
            return new Decoded(sub ? "msub" : "madd", reg(rd, sf, false) + ", " + reg(rn, sf, false) + ", " + reg(rm, sf, false) + ", " + reg(ra, sf, false), FlowControl.NEXT, -1, -1);
        }

        // Load / Store Pair (LDP / STP)
        if ((w & 0x3A000000) == 0x28000000) {
            boolean sf = (w < 0);
            boolean load = ((w >>> 22) & 1) != 0;
            int scale = sf ? 8 : 4;
            long imm = sext((w >>> 15) & 0x7FL, 7) * scale;
            int rt2 = (w >>> 10) & 31, rn = (w >>> 5) & 31, rt = w & 31;
            String off = imm == 0 ? "" : ", #" + imm;
            return new Decoded(load ? "ldp" : "stp",
                reg(rt, sf, false) + ", " + reg(rt2, sf, false) + ", [" + xreg(rn, true) + off + "]", FlowControl.NEXT, -1, -1);
        }

        // Load / Store Unsigned Immediate (LDR / STR / LDRB / STRB / LDRH / STRH)
        if ((w & 0x3B000000) == 0x39000000) {
            int size = (w >>> 30) & 3;
            int opc = (w >>> 22) & 3;
            boolean load = (opc & 1) != 0;
            long imm = ((w >>> 10) & 0xFFFL) << size;
            int rn = (w >>> 5) & 31, rt = w & 31;
            String suffix = switch (size) { case 0 -> "b"; case 1 -> "h"; default -> ""; };
            String op = (load ? "ldr" : "str") + suffix;
            String off = imm == 0 ? "" : ", #0x" + Long.toHexString(imm);
            return new Decoded(op, reg(rt, size == 3, false) + ", [" + xreg(rn, true) + off + "]", FlowControl.NEXT, -1, -1);
        }

        // Logical (immediate): AND, ORR, EOR, ANDS / TST
        if ((w & 0x1F800000) == 0x12000000) {
            boolean sf = (w < 0);
            int opc = (w >>> 29) & 3;
            int n = (w >>> 22) & 1;
            int immr = (w >>> 16) & 63;
            int imms = (w >>> 10) & 63;
            int rn = (w >>> 5) & 31, rd = w & 31;
            Long imm = decodeBitMask(sf, n, immr, imms);
            if (imm != null) {
                if (opc == 3 && rd == 31) {
                    return new Decoded("tst", reg(rn, sf, false) + ", #0x" + Long.toHexString(imm), FlowControl.NEXT, -1, -1);
                }
                if (opc == 1 && rn == 31) {
                    return new Decoded("mov", reg(rd, sf, true) + ", #0x" + Long.toHexString(imm), FlowControl.NEXT, -1, -1);
                }
                String op = switch (opc) { case 0 -> "and"; case 1 -> "orr"; case 2 -> "eor"; default -> "ands"; };
                return new Decoded(op, reg(rd, sf, opc != 3) + ", " + reg(rn, sf, false) + ", #0x" + Long.toHexString(imm), FlowControl.NEXT, -1, -1);
            }
        }

        // Bitfield (SBFM / BFM / UBFM -> LSL / LSR / ASR / UXTB / UXTH / SXTB / SXTH / SXTW)
        if ((w & 0x1F800000) == 0x13000000) {
            boolean sf = (w < 0);
            int opc = (w >>> 29) & 3;
            int immr = (w >>> 16) & 63;
            int imms = (w >>> 10) & 63;
            int rn = (w >>> 5) & 31, rd = w & 31;
            int width = sf ? 64 : 32;
            if (opc == 2) { // UBFM
                if (imms == width - 1) return new Decoded("lsr", reg(rd, sf, false) + ", " + reg(rn, sf, false) + ", #" + immr, FlowControl.NEXT, -1, -1);
                if (imms + 1 == immr) return new Decoded("lsl", reg(rd, sf, false) + ", " + reg(rn, sf, false) + ", #" + (width - immr), FlowControl.NEXT, -1, -1);
                if (immr == 0 && imms == 7) return new Decoded("uxtb", reg(rd, false, false) + ", " + wreg(rn, false), FlowControl.NEXT, -1, -1);
                if (immr == 0 && imms == 15) return new Decoded("uxth", reg(rd, false, false) + ", " + wreg(rn, false), FlowControl.NEXT, -1, -1);
                return new Decoded("ubfm", reg(rd, sf, false) + ", " + reg(rn, sf, false) + ", #" + immr + ", #" + imms, FlowControl.NEXT, -1, -1);
            } else if (opc == 0) { // SBFM
                if (imms == width - 1) return new Decoded("asr", reg(rd, sf, false) + ", " + reg(rn, sf, false) + ", #" + immr, FlowControl.NEXT, -1, -1);
                if (immr == 0 && imms == 7) return new Decoded("sxtb", reg(rd, sf, false) + ", " + wreg(rn, false), FlowControl.NEXT, -1, -1);
                if (immr == 0 && imms == 15) return new Decoded("sxth", reg(rd, sf, false) + ", " + wreg(rn, false), FlowControl.NEXT, -1, -1);
                if (sf && immr == 0 && imms == 31) return new Decoded("sxtw", xreg(rd, false) + ", " + wreg(rn, false), FlowControl.NEXT, -1, -1);
                return new Decoded("sbfm", reg(rd, sf, false) + ", " + reg(rn, sf, false) + ", #" + immr + ", #" + imms, FlowControl.NEXT, -1, -1);
            }
        }

        // Load / Store Unscaled Immediate (LDUR / STUR / LDURB / STURB / LDURH / STURH)
        if ((w & 0x3B200C00) == 0x38000000) {
            int size = (w >>> 30) & 3;
            int opc = (w >>> 22) & 3;
            boolean load = (opc & 1) != 0;
            long imm9 = sext((w >>> 12) & 0x1FFL, 9);
            int rn = (w >>> 5) & 31, rt = w & 31;
            String suffix = switch (size) { case 0 -> "b"; case 1 -> "h"; default -> ""; };
            String op = (load ? "ldur" : "stur") + suffix;
            String off = imm9 == 0 ? "" : ", #" + imm9;
            return new Decoded(op, reg(rt, size == 3, false) + ", [" + xreg(rn, true) + off + "]", FlowControl.NEXT, -1, -1);
        }

        // Load / Store Register Offset (`ldr/ldrb/str/strb rt, [xn, xm]`)
        if ((w & 0x3B200C00) == 0x38200800) {
            int size = (w >>> 30) & 3;
            int opc = (w >>> 22) & 3;
            boolean load = (opc & 1) != 0;
            int rm = (w >>> 16) & 31, rn = (w >>> 5) & 31, rt = w & 31;
            String suffix = switch (size) { case 0 -> "b"; case 1 -> "h"; default -> ""; };
            String op = (load ? "ldr" : "str") + suffix;
            return new Decoded(op, reg(rt, size == 3, false) + ", [" + xreg(rn, true) + ", " + xreg(rm, false) + "]", FlowControl.NEXT, -1, -1);
        }

        // CSEL / CSINC / CSET
        if ((w & 0x5FE00C00) == 0x1A800000) {
            boolean sf = (w < 0);
            int rm = (w >>> 16) & 31, cond = (w >>> 12) & 15, rn = (w >>> 5) & 31, rd = w & 31;
            boolean inc = ((w >>> 10) & 1) != 0;
            if (inc && rn == 31 && rm == 31) {
                return new Decoded("cset", reg(rd, sf, false) + ", " + COND[cond ^ 1], FlowControl.NEXT, -1, -1);
            }
            return new Decoded(inc ? "csinc" : "csel",
                reg(rd, sf, false) + ", " + reg(rn, sf, false) + ", " + reg(rm, sf, false) + ", " + COND[cond], FlowControl.NEXT, -1, -1);
        }

        return null;
    }

    /** ARMv8 DecodeBitMasks(N, imms, immr) for Logical Immediate instructions. */
    private static Long decodeBitMask(boolean sf, int n, int immr, int imms) {
        if (!sf && n != 0) return null;
        int len = 31 - Integer.numberOfLeadingZeros((n << 6) | (~imms & 0x3F));
        if (len < 1) return null;
        int esize = 1 << len;
        int levels = esize - 1;
        int s = imms & levels;
        if (s == levels) return null;
        int r = immr & levels;
        long welem = (s + 1 >= 64) ? -1L : ((1L << (s + 1)) - 1L);
        long rot = (r == 0) ? welem
            : (esize == 64 ? Long.rotateRight(welem, r)
                : (((welem >>> r) | (welem << (esize - r))) & ((1L << esize) - 1L)));
        long result = 0L;
        int totalBits = sf ? 64 : 32;
        for (int bit = 0; bit < totalBits; bit += esize) {
            result |= (rot << bit);
        }
        return sf ? result : (result & 0xFFFFFFFFL);
    }
}
