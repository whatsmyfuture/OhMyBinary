package omb;

final class Arm64 extends Decoder {
    Arm64(byte[] bytes) { super(bytes, Arch.ARM64); }
    @Override String name(int r) { return r == 31 ? "wzr" : "w" + r; }
    @Override boolean volatileRegister(int r) { return r <= 17; }

    @Override String instruction() {
        int w = input.getInt();
        if (w == 0xd65f03c0) { returned = true; return "ret"; }
        if (w == 0xd503201f) return "nop";
        int d = w & 31, n = (w >>> 5) & 31, m = (w >>> 16) & 31;
        int shift = (w >>> 10) & 63;
        if ((w & 0xffe00c00) == 0x1a800000) {
            Op condition = switch ((w >>> 12) & 15) {
                case 0 -> Op.EQ;
                case 1 -> Op.NE;
                case 2 -> Op.GE;
                case 3 -> Op.LT;
                case 8 -> Op.GT;
                case 9 -> Op.LE;
                default -> throw error("Only unsigned comparisons are supported");
            };
            return write(d, select(condition, reg(n), reg(m)),
                "csel " + name(d) + ", " + name(n) + ", " + name(m) + ", " + condition.arm());
        }
        // Bit 21 selects the halfword; bit 22 must be zero for a W register.
        if ((w & 0xbfc00000) == 0x12800000) {
            int value = ((w >>> 5) & 65535) << ((w >>> 17) & 16);
            if ((w & 0x40000000) == 0) value = ~value;
            return write(d, imm(value), "mov " + name(d) + ", #" + value);
        }
        if ((w & 0xffc00000) == 0x72800000) {
            int bits = (w >>> 17) & 16;
            int value = (w >>> 5) & 65535;
            Arg kept = expr(Op.AND, reg(d), imm(~(65535 << bits)));
            return write(d, expr(Op.OR, kept, imm(value << bits)),
                "movk " + name(d) + ", #" + value + ", lsl #" + bits);
        }
        if ((w & 0xffe00000) == 0x1b000000) {
            int a = (w >>> 10) & 31;
            Arg product = expr(Op.MUL, reg(n), reg(m));
            boolean sub = (w & 0x8000) != 0;
            return write(d, expr(sub ? Op.SUB : Op.ADD, reg(a), product),
                (sub ? "msub " : "madd ") + name(d) + ", " + name(n) + ", " + name(m) + ", " + name(a));
        }
        if ((w & 0xffe08000) == 0x53000000) {
            int end = (w >>> 10) & 31;
            if (end == 31) return binary(Op.SHR, d, n, imm(m));
            if (end + 1 == m) return binary(Op.SHL, d, n, imm(32 - m));
            throw error("Unsupported bitfield extract");
        }
        boolean immediate = (w & 0x9f800000) == 0x11000000;
        if (immediate || (w & 0x9f200000) == 0x0b000000) {
            if (immediate && n == 31) throw error("Stack pointer access");
            Arg rhs = immediate ? imm(((w >>> 10) & 4095) << ((w & 0x400000) == 0 ? 0 : 12))
                                : shifted(w, m, shift);
            boolean sub = (w & 0x40000000) != 0;
            if ((w & 0x20000000) != 0) {
                if (sub && d == 31) return compare(reg(n), rhs);
                throw error("Unsupported flags update");
            }
            return binary(sub ? Op.SUB : Op.ADD, d, n, rhs);
        }
        boolean mask = (w & 0x9fc00000) == 0x12000000;
        if (mask || (w & 0x9f000000) == 0x0a000000) {
            Op op = switch ((w >>> 29) & 3) {
                case 0 -> Op.AND;
                case 1 -> Op.OR;
                case 2 -> Op.XOR;
                default -> throw error("Unsupported flags update");
            };
            if (mask) return binary(op, d, n, imm(logicalImmediate(w, shift)));
            Arg source = shifted(w, m, shift);
            if ((w & 0x200000) != 0) {
                String mnemonic = switch (op) {
                    case AND -> "bic"; case OR -> "orn"; case XOR -> "eon";
                    default -> throw error("Unsupported logical instruction");
                };
                return write(d, expr(op, reg(n), expr(Op.XOR, source, imm(-1))),
                    mnemonic + " " + name(d) + ", " + name(n) + ", " + source.text());
            }
            return binary(op, d, n, source);
        }
        throw error("Unsupported word 0x%08x".formatted(w));
    }

    private int logicalImmediate(int w, int imms) {
        int width = Integer.highestOneBit(~imms & 63);
        if (width < 2) throw error("Reserved logical immediate");
        int ones = (imms & (width - 1)) + 1;
        if (ones == width) throw error("Reserved all-ones element");
        int element = (1 << ones) - 1;
        int repeated = 0;
        for (int bit = 0; bit < 32; bit += width) repeated |= element << bit;
        return Integer.rotateRight(repeated, (w >>> 16) & (width - 1));
    }

    private Arg shifted(int w, int m, int shift) {
        int kind = (w >>> 22) & 3;
        if (shift >= 32 || kind > 1) throw error("Unsupported shift");
        return shift == 0 ? reg(m) : expr(kind == 0 ? Op.SHL : Op.SHR, reg(m), imm(shift));
    }

    private String binary(Op op, int dst, int n, Arg rhs) {
        return write(dst, expr(op, reg(n), rhs),
            op.arm() + " " + name(dst) + ", " + name(n) + ", " + rhs.text());
    }
}
