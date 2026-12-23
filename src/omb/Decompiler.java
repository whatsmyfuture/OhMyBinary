package omb;

/** Recover a C expression tree, naming only shared or long subexpressions. */
final class Decompiler {
    private Decompiler() {}

    static String emit(Ssa graph) {
        int[] uses = new int[graph.nodes.size()];
        for (var n : graph.nodes) for (int operand : n.inputs()) uses[operand]++;
        var body = new StringBuilder("#include <stdint.h>\n\nuint32_t omb_eval(uint32_t x, uint32_t y) {\n");
        String[] expr = new String[uses.length];
        int local = 0;
        for (int i = 0; i < uses.length; i++) {
            var n = graph.nodes.get(i);
            expr[i] = switch (n.op()) {
                case X, Y -> n.op().symbol;
                case CONST -> n.a() >= 0 && n.a() <= 99 ? n.a() + "u" : "0x%08xu".formatted(n.a());
                case SELECT -> "(" + expr[n.a()] + " ? " + expr[n.b()] + " : " + expr[n.c()] + ")";
                default -> "(" + expr[n.a()] + " " + n.op().symbol + " " + expr[n.b()] + ")";
            };
            if (i != graph.result && n.inputs().length != 0 && (uses[i] > 1 || expr[i].length() > 64)) {
                String name = "t" + local++;
                body.append("    const uint32_t ").append(name).append(" = ").append(expr[i]).append(";\n");
                expr[i] = name;
            }
        }
        return body.append("    return ").append(expr[graph.result]).append(";\n}\n").toString();
    }
}
