package omb;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;

final class Report {
    private Report() {}

    static void save(Path dir, Decoder.Result input, Ssa optimized) throws IOException {
        Files.writeString(dir.resolve("input.asm.txt"), input.listing());
        Files.writeString(dir.resolve("before.ssa"), dump(input.graph()));
        Files.writeString(dir.resolve("after.ssa"), dump(optimized));
        Files.writeString(dir.resolve("function.ll"), Backend.llvm(optimized));
        Files.writeString(dir.resolve("recovered.c"), Decompiler.emit(optimized));
        Files.writeString(dir.resolve("passes.txt"), String.join("\n", optimized.changes) + "\n");
    }

    static String dump(Ssa graph) {
        StringBuilder text = new StringBuilder();
        for (int i = 0; i < graph.nodes.size(); i++) {
            var n = graph.nodes.get(i);
            text.append('%').append(i).append(" = ").append(n.op().mnemonic());
            if (n.op() == Op.CONST) text.append(" 0x").append(HexFormat.of().toHexDigits(n.a()));
            for (int id : n.inputs()) text.append(" %").append(id);
            text.append('\n');
        }
        return text.append("return %").append(graph.result).append('\n').toString();
    }
}
