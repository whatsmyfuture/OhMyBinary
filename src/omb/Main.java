package omb;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.Locale;
import java.util.SplittableRandom;
import java.util.function.IntBinaryOperator;

public final class Main {
    private Main() {}
    static final String DEMO = "89c8357856341231d0357856341283c007c3";
    private static final int[] EDGES = {0,1,-1,2,-2,31,32,Integer.MIN_VALUE,Integer.MAX_VALUE,0x55555555};

    public static void main(String[] args) throws InterruptedException {
        try {
            if (args.length == 1 && args[0].equals("demo")) {
                args = new String[]{"demo","amd64","out/demo-" + System.currentTimeMillis()};
            }
            if (args.length < 3) throw new IllegalArgumentException("Use omb.ps1 demo | inspect | compile | test");
            Path out = Path.of(args[2]).toAbsolutePath().normalize();
            if (Files.exists(out)) throw new IllegalArgumentException("Output already exists: " + out);
            switch (args[0]) {
                case "test" -> Checks.run(Files.createDirectories(out));
                case "demo" -> process(out, Arch.AMD64, DEMO, true, (x,y) -> (x ^ y) + 7);
                case "inspect", "compile" -> {
                    if (args.length != 4) throw new IllegalArgumentException("Provide one hex string");
                    var arch = Arch.valueOf(args[1].toUpperCase(Locale.ROOT));
                    process(out, arch, args[3], args[0].equals("compile"), null);
                }
                default -> throw new IllegalArgumentException("Unknown operation");
            }
            System.out.println("Output: " + out);
        } catch (IllegalArgumentException | IOException e) {
            System.err.println("OMB: " + e.getMessage());
            System.exit(1);
        }
    }

    static Ssa process(Path dir, Arch arch, String hex, boolean compile, IntBinaryOperator reference)
            throws IOException, InterruptedException {
        byte[] bytes = HexFormat.of().parseHex(hex.replaceAll("\\s+", ""));
        var source = Decoder.decode(arch, bytes, false);
        var optimized = source.graph().optimize();
        Files.createDirectories(dir.getParent());
        Files.createDirectory(dir);
        Files.writeString(dir.resolve("input.hex"), arch + " " + HexFormat.of().formatHex(bytes) + "\n");
        Report.save(dir, source, optimized);
        System.out.print(arch + " | " + dir.getFileName() + " | " + optimized.changes.getFirst() + "\n");
        if (reference == null || hex.equals(DEMO)) System.out.println(Decompiler.emit(optimized));
        IntBinaryOperator oracle = reference != null ? reference : source.graph()::evaluate;
        var report = new StringBuilder();
        if (reference != null) report.append(verify("input vs fixture", source.graph(), oracle));
        report.append(verify("optimized SSA", optimized, oracle));
        if (compile) {
            for (Arch target : Arch.values()) {
                var linked = Backend.compile(dir, target);
                report.append(verify(target + " linked code (re-decoded)", linked.graph(), oracle));
            }
        }
        Files.writeString(dir.resolve("verified.txt"), report);
        System.out.print(report);
        return optimized;
    }

    private static String verify(String stage, Ssa graph, IntBinaryOperator oracle) {
        var random = new SplittableRandom(0x4f4d42);
        int count = EDGES.length * EDGES.length + 4096;
        for (int i = 0; i < count; i++) {
            boolean edge = i < EDGES.length * EDGES.length;
            int x = edge ? EDGES[i / EDGES.length] : random.nextInt();
            int y = edge ? EDGES[i % EDGES.length] : random.nextInt();
            int got = graph.evaluate(x, y), want = oracle.applyAsInt(x, y);
            if (got != want) throw new IllegalStateException(
                "%s mismatch: x=%08x y=%08x got=%08x want=%08x".formatted(stage,x,y,got,want));
        }
        return "PASS " + stage + " : " + count + " pairs\n";
    }
}
