package omb;

import java.util.Locale;

enum Op {
    X("x"), Y("y"), CONST("#"), ADD("+"), SUB("-"), MUL("*"), AND("&"), OR("|"), XOR("^"),
    SHL("<<"), SHR(">>"), LT("<"), LE("<="), GT(">"), GE(">="), EQ("=="), NE("!="), SELECT("?:");

    final String symbol;
    Op(String symbol) { this.symbol = symbol; }
    String mnemonic() { return name().toLowerCase(Locale.ROOT); }
    String x86() {
        return switch (this) {
            case LT -> "b"; case LE -> "be"; case GT -> "a"; case GE -> "ae";
            case EQ -> "e"; case MUL -> "imul"; default -> mnemonic();
        };
    }
    String arm() {
        return switch (this) {
            case LT -> "lo"; case LE -> "ls"; case GT -> "hi"; case GE -> "hs";
            case OR -> "orr"; case XOR -> "eor"; case SHL -> "lsl"; case SHR -> "lsr";
            default -> mnemonic();
        };
    }

    int eval(int a, int b) {
        return switch (this) {
            case ADD -> a + b;
            case SUB -> a - b;
            case MUL -> a * b;
            case AND -> a & b;
            case XOR -> a ^ b;
            case OR -> a | b;
            case SHL -> a << b;
            case SHR -> a >>> b;
            case LT -> Integer.compareUnsigned(a,b) < 0 ? 1 : 0;
            case LE -> Integer.compareUnsigned(a,b) <= 0 ? 1 : 0;
            case GT -> Integer.compareUnsigned(a,b) > 0 ? 1 : 0;
            case GE -> Integer.compareUnsigned(a,b) >= 0 ? 1 : 0;
            case EQ -> a == b ? 1 : 0;
            case NE -> a != b ? 1 : 0;
            default -> throw new IllegalStateException("Not binary: " + this);
        };
    }
}
