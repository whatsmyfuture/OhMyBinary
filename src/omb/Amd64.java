package omb;

/** Register-only ModR/M instructions. LEA computes a value; no memory reads. */
final class Amd64 extends Decoder {
    private static final String[] NAMES = {"eax","ecx","edx","ebx","esp","ebp","esi","edi",
        "r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d"};
    private int rex;

    Amd64(byte[] bytes) { super(bytes, Arch.AMD64); }
    @Override String name(int r) { return NAMES[r]; }
    @Override boolean volatileRegister(int r) { return r <= 2 || (r >= 8 && r <= 11); }
    private int u8() { return Byte.toUnsignedInt(input.get()); }
    private int base(int bits) { return (bits & 7) + ((rex & 1) << 3); }

    @Override String instruction() {
        int op = u8();
        rex = 0;
        if (op >= 0x40 && op <= 0x47) {
            rex = op;
            op = u8();
        }
        if (op == 0xc3 && rex == 0) { returned = true; return "ret"; }
        if (op == 0x90 && rex == 0) return "nop";
        if (op >= 0xb8 && op <= 0xbf) return move(base(op), imm(input.getInt()));
        if (op == 0x0f) op = 0xf00 + u8();
        if (op < 0x40 && (op & 7) == 5) return group(op >> 3, 0, imm(input.getInt()));
        int modrm = u8();
        int group = (modrm >> 3) & 7;
        int r = group + ((rex & 4) << 1);
        int m = base(modrm);
        if (op == 0x8d && modrm < 192) return lea(r, modrm);
        if (modrm < 192) throw error("Memory operands are not supported");
        if (op >= 0xf42 && op <= 0xf47) {
            Op condition = switch (op) {
                case 0xf42 -> Op.LT;
                case 0xf43 -> Op.GE;
                case 0xf44 -> Op.EQ;
                case 0xf45 -> Op.NE;
                case 0xf46 -> Op.LE;
                default -> Op.GT;
            };
            return write(r, select(condition, reg(m), reg(r)),
                "cmov" + condition.x86() + " " + name(r) + ", " + name(m));
        }
        if (op < 0x40 && ((op & 7) == 1 || (op & 7) == 3)) {
            int dst = (op & 2) == 0 ? m : r;
            int src = (op & 2) == 0 ? r : m;
            if (dst == src && (op == 0x31 || op == 0x33 || op == 0x29 || op == 0x2b)) {
                left = null;
                return write(dst, imm(0), (op >= 0x30 ? "xor " : "sub ") + name(dst) + ", " + name(src));
            }
            return group(op >> 3, dst, reg(src));
        }
        return switch (op) {
            case 0x89 -> move(m, reg(r));
            case 0x8b -> move(r, reg(m));
            case 0x81, 0x83 -> group(group, m, imm(op == 0x81 ? input.getInt() : input.get()));
            case 0xfaf -> arithmetic(Op.MUL, r, reg(m));
            case 0x69, 0x6b -> {
                left = null;
                Arg factor = imm(op == 0x69 ? input.getInt() : input.get());
                yield write(r, expr(Op.MUL, reg(m), factor),
                    "imul " + name(r) + ", " + name(m) + ", " + factor.text());
            }
            case 0xc1, 0xd1 -> {
                int count = op == 0xd1 ? 1 : u8() & 31;
                yield arithmetic(switch (group) {
                    case 4 -> Op.SHL;
                    case 5 -> Op.SHR;
                    default -> throw error("Unsupported shift");
                }, m, imm(count));
            }
            case 0xf7 -> {
                if (group == 2) yield write(m, expr(Op.XOR, reg(m), imm(-1)), "not " + name(m));
                if (group != 3) throw error("Unsupported F7 instruction");
                left = null;
                yield write(m, expr(Op.SUB, imm(0), reg(m)), "neg " + name(m));
            }
            default -> throw error("Unsupported opcode 0x" + Integer.toHexString(op));
        };
    }

    private String move(int dst, Arg value) {
        return write(dst, value, "mov " + name(dst) + ", " + value.text());
    }

    private String group(int kind, int dst, Arg src) {
        if (kind == 7) return compare(reg(dst), src);
        return arithmetic(switch (kind) {
            case 0 -> Op.ADD;
            case 1 -> Op.OR;
            case 4 -> Op.AND;
            case 5 -> Op.SUB;
            case 6 -> Op.XOR;
            default -> throw error("Carry input unsupported");
        }, dst, src);
    }

    private String arithmetic(Op op, int dst, Arg src) {
        left = null;
        return write(dst, expr(op, reg(dst), src),
            op.x86() + " " + name(dst) + ", " + src.text());
    }

    private String lea(int dst, int modrm) {
        int mod = modrm >> 6;
        int b = base(modrm);
        Arg index = null;
        if ((modrm & 7) == 4) {
            int sib = u8();
            b = base(sib);
            int i = ((sib >> 3) & 7) + ((rex & 2) << 2);
            if (i != 4) index = expr(Op.MUL, reg(i), imm(1 << (sib >> 6)));
        } else if (mod == 0 && (modrm & 7) == 5) {
            throw error("RIP-relative LEA");
        }
        boolean noBase = mod == 0 && (b & 7) == 5;
        Arg value = noBase ? imm(0) : reg(b);
        if (index != null) value = expr(Op.ADD, value, index);
        if (mod == 1 || mod == 2 || noBase)
            value = expr(Op.ADD, value, imm(mod == 1 ? input.get() : input.getInt()));
        return write(dst, value, "lea " + name(dst) + ", [" + value.text() + "]");
    }
}
