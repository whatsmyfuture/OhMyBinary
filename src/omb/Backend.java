package omb;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.concurrent.TimeUnit;

final class Backend {
    private Backend() {}
    private static final EnumMap<Arch,String> triples = new EnumMap<>(Arch.class);

    private static String effectiveTriple(Arch target) throws IOException, InterruptedException {
        if (triples.containsKey(target)) return triples.get(target);
        Path clang = Path.of(System.getProperty("omb.llvm")).toAbsolutePath().resolve("clang.exe");
        var p = new ProcessBuilder(clang.toString(), "--target=" + target.triple, "-print-effective-triple")
            .redirectError(ProcessBuilder.Redirect.INHERIT).start();
        if (!p.waitFor(10, TimeUnit.SECONDS)) {
            p.destroyForcibly();
            throw new IOException("Clang target lookup timed out");
        }
        String triple;
        try (var reader = p.inputReader()) { triple = reader.readLine(); }
        if (p.exitValue() != 0 || triple == null || !triple.matches(target.triple + "[0-9.]*"))
            throw new IOException("Unexpected Clang target: " + triple);
        triples.put(target, triple);
        return triple;
    }

    static String llvm(Ssa graph) {
        var text = new StringBuilder("define i32 @omb_eval(i32 %x, i32 %y) {\n");
        String[] ref = new String[graph.nodes.size()];
        for (int i = 0; i < ref.length; i++) {
            var node = graph.nodes.get(i);
            switch (node.op()) {
                case X, Y -> ref[i] = "%" + node.op().symbol;
                case CONST -> ref[i] = Integer.toString(node.a());
                default -> {
                    ref[i] = "%v" + i;
                    text.append("  ").append(ref[i]).append(" = ");
                    String code = switch (node.op()) {
                        case SELECT -> "select i1 " + ref[node.a()] + ", i32 " + ref[node.b()] +
                            ", i32 " + ref[node.c()];
                        case LT, LE, GT, GE -> "icmp u" + node.op().mnemonic() +
                            " i32 " + ref[node.a()] + ", " + ref[node.b()];
                        case EQ, NE -> "icmp " + node.op().mnemonic() +
                            " i32 " + ref[node.a()] + ", " + ref[node.b()];
                        default -> (node.op() == Op.SHR ? "lshr" : node.op().mnemonic()) +
                            " i32 " + ref[node.a()] + ", " + ref[node.b()];
                    };
                    text.append(code).append('\n');
                }
            }
        }
        return text.append("  ret i32 ").append(ref[graph.result]).append("\n}\n").toString();
    }

    static void run(Path dir, String exe, String... args) throws IOException, InterruptedException {
        Path bin = Path.of(System.getProperty("omb.llvm")).toAbsolutePath().resolve(exe + ".exe");
        if (!Files.isRegularFile(bin)) throw new IOException("Missing tool: " + bin);
        var cmd = new ArrayList<>(List.of(bin.toString()));
        cmd.addAll(List.of(args));
        var p = new ProcessBuilder(cmd).directory(dir.toFile()).inheritIO().start();
        if (!p.waitFor(45, TimeUnit.SECONDS)) {
            p.destroyForcibly();
            throw new IOException(exe + " timed out");
        }
        if (p.exitValue() != 0) throw new IOException(exe + " failed: " + p.exitValue());
    }

    static Decoder.Result compile(Path root, Arch target) throws IOException, InterruptedException {
        var dir = Files.createDirectory(root.resolve(target.name()));
        Files.writeString(dir.resolve("target.ll"), "target triple = \"" + effectiveTriple(target) + "\"\n" +
            Files.readString(root.resolve("function.ll")));
        run(dir, "clang", "--target=" + target.triple, "-O2", "-Werror", "-c", "target.ll", "-o", "function.obj");
        run(dir, "lld-link", "/dll", "/noentry", "/nodefaultlib", "/implib:function.lib", "/timestamp:0",
            "/export:omb_eval", "/out:function.dll", "function.obj");
        byte[] code = linkedText(dir.resolve("function.dll"), target);
        var decoded = Decoder.decode(target, code, true);
        Files.writeString(dir.resolve("linked.asm.txt"), decoded.listing());
        return decoded;
    }

    /** Read the linker output only. Confirm the sole export starts at the first text byte. */
    private static byte[] linkedText(Path dll, Arch target) throws IOException {
        var pe = ByteBuffer.wrap(Files.readAllBytes(dll)).order(ByteOrder.LITTLE_ENDIAN);
        int h = pe.getInt(60);
        int opt = h + 24;
        if (pe.getShort(0) != 0x5a4d || pe.getInt(h) != 0x4550 ||
            Short.toUnsignedInt(pe.getShort(h + 4)) != target.machine || pe.getShort(opt) != 0x20b)
            throw new IOException("Unexpected PE architecture");
        int count = Short.toUnsignedInt(pe.getShort(h + 6));
        int sections = opt + Short.toUnsignedInt(pe.getShort(h + 20));
        int exportRva = pe.getInt(opt + 112);
        int entry = -1, text = -1;
        byte[] code = null;
        for (int i = 0; i < count; i++) {
            int s = sections + i * 40;
            int rva = pe.getInt(s + 12), raw = pe.getInt(s + 20), size = pe.getInt(s + 8);
            if (exportRva >= rva && exportRva < rva + size) {
                int exports = raw + exportRva - rva;
                if (pe.getInt(exports + 20) != 1) throw new IOException("Expected one export");
                entry = pe.getInt(raw + pe.getInt(exports + 28) - rva);
            }
            if (pe.getLong(s) == 0x747865742eL) {
                text = rva;
                if (size <= 0 || size > 4096 || size > pe.getInt(s + 16))
                    throw new IOException("Unsupported text size: " + size);
                code = new byte[size];
                pe.get(raw, code);
            }
        }
        if (code == null || entry != text) throw new IOException("Unexpected export layout");
        return code;
    }
}
