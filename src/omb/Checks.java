package omb;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.IntBinaryOperator;

/** Only built-in fixtures are allowed to reach the native test runner. */
final class Checks {
    private Checks() {}
    private record Example(String name, Arch arch, String hex, IntBinaryOperator expected) {}
    private static final List<Example> EXAMPLES = List.of(
        new Example("mask-pair", Arch.AMD64, Main.DEMO, (x,y) -> (x ^ y) + 7),
        new Example("shared-input", Arch.AMD64, "89c831d031c8c3", (x,y) -> y),
        new Example("unknown-mask", Arch.AMD64, "89c83534120000c3", (x,y) -> x ^ 0x1234),
        new Example("wide-mask", Arch.AMD64, "89c83578563412c3", (x,y) -> x ^ 0x12345678),
        new Example("arm-halfwords", Arch.ARM64, "08cf8a528846a2720000084ac0035fd6", (x,y) -> x ^ 0x12345678),
        new Example("repeated-mask", Arch.AMD64, "89c835ff00ff00c3", (x,y) -> x ^ 0x00ff00ff),
        new Example("complement", Arch.AMD64, "89c8f7d0c3", (x,y) -> ~x),
        new Example("carry-boundary", Arch.AMD64, "89c883f05583c00183f055c3", (x,y) -> ((x^85)+1)^85),
        new Example("constant", Arch.AMD64, "b8785634123500003412c3", (x,y) -> 0x5678),
        new Example("new-version", Arch.AMD64, "89c831d083c20131d0c3", (x,y) -> x ^ y ^ (y+1)),
        new Example("unsigned-min", Arch.AMD64, "89d039d10f42c1c3",
            (x,y) -> Integer.compareUnsigned(x,y) < 0 ? x : y),
        new Example("arm-multiply", Arch.ARM64, "007c011b001c0011c0035fd6", (x,y) -> x*y+7),
        new Example("arm-cancel", Arch.ARM64, "0000014a0000014ac0035fd6", (x,y) -> x),
        new Example("arm-select", Arch.ARM64, "1f00016b0030811ac0035fd6",
            (x,y) -> Integer.compareUnsigned(x,y) < 0 ? x : y),
        new Example("arm-shift", Arch.ARM64, "007c03530000010bc0035fd6", (x,y) -> (x>>>3)+y),
        new Example("mba-xor", Arch.AMD64, "89c809d021d129c8c3", (x,y) -> x ^ y),
        new Example("mba-add", Arch.AMD64, "89c809d021d101c8c3", (x,y) -> x + y)
    );

    static void run(Path root) throws IOException, InterruptedException {
        reject(Arch.AMD64, "c3", "Undefined input");
        reject(Arch.AMD64, "89c8", "Missing RET");
        reject(Arch.AMD64, "89c8c390", "Bytes after RET");
        reject(Arch.AMD64, "8b01c3", "Memory operands");
        reject(Arch.AMD64, "89cbc3", "Unsupported destination");
        reject(Arch.AMD64, "b801", "Truncated");
        reject(Arch.AMD64, "89c80f42c2c3", "without supported CMP");
        reject(Arch.ARM64, "00000014c0035fd6", "Unsupported word");
        reject(Arch.ARM64, "000001", "Truncated");
        reject(Arch.ARM64, "e0030091c0035fd6", "Unsupported word");
        System.out.println("PASS 10 negative cases");
        for (var example : EXAMPLES) {
            Path dir = root.resolve(example.name);
            var graph = Main.process(dir, example.arch, example.hex, true, example.expected);
            switch (example.name) {
                case "shared-input" -> require(graph.result == graph.y, "Nonadjacent XOR pair not removed");
                case "arm-cancel" -> require(graph.result == graph.x, "ARM XOR identity not simplified");
                case "constant" -> require(graph.nodes.get(graph.result).op() == Op.CONST, "Not folded");
                case "mask-pair" -> require(graph.nodes.size() == 5, "Extra mask operations survived");
                case "mba-xor" -> require(graph.nodes.size() == 3 && graph.nodes.get(graph.result).op() == Op.XOR,
                    "MBA (A|B)-(A&B) did not reduce to XOR");
                case "mba-add" -> require(graph.nodes.size() == 3 && graph.nodes.get(graph.result).op() == Op.ADD,
                    "MBA (A|B)+(A&B) did not reduce to ADD");
                default -> { }
            }
            nativeCheck(dir, example.expected);
        }
        System.out.println("PASS " + EXAMPLES.size() + " fixtures: AMD64 native DLL + recovered C, ARM64 re-decode");
    }

    private static void reject(Arch arch, String hex, String reason) {
        try {
            Decoder.decode(arch, HexFormat.of().parseHex(hex), false);
        } catch (IllegalArgumentException e) {
            require(e.getMessage().contains(reason), "Wrong rejection: " + e.getMessage());
            return;
        }
        throw new AssertionError("Accepted " + hex);
    }

    private static void require(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    private static void nativeCheck(Path root, IntBinaryOperator expected) throws IOException, InterruptedException {
        Path dir = root.resolve("AMD64");
        var code = new StringBuilder("""
            #define omb_eval recovered
            #include "../recovered.c"
            #undef omb_eval
            __declspec(dllimport) uint32_t omb_eval(uint32_t, uint32_t);
            static const uint32_t vectors[][3] = {
            """);
        var random = new java.util.SplittableRandom(42);
        for (int i = 0; i < 512; i++) {
            int x = random.nextInt(), y = random.nextInt();
            code.append("{0x%xu,0x%xu,0x%xu},\n".formatted(x,y,expected.applyAsInt(x,y)));
        }
        code.append("""
            };
            int check(void) {
                for (unsigned i = 0; i < sizeof(vectors)/sizeof(vectors[0]); i++) {
                    const uint32_t *v = vectors[i];
                    if (recovered(v[0], v[1]) != v[2]) return 1;
                    if (omb_eval(v[0], v[1]) != v[2]) return 2;
                }
                return 0;
            }
            """);
        Files.writeString(dir.resolve("check.c"), code);
        Backend.run(dir,"clang","--target=" + Arch.AMD64.triple,"-O1","-ffreestanding","-Wall",
            "-Werror","-c","check.c","-o","check.obj");
        Backend.run(dir,"lld-link","/nodefaultlib","/entry:check","/subsystem:console","/out:check.exe",
            "check.obj","function.lib");
        var proc = new ProcessBuilder(dir.resolve("check.exe").toString()).directory(dir.toFile()).start();
        if (!proc.waitFor(30, TimeUnit.SECONDS)) {
            proc.destroyForcibly();
            throw new IOException("Fixture timeout");
        }
        require(proc.exitValue() == 0, "Native check failed " + root + " exit=" + proc.exitValue());
        Files.writeString(dir.resolve("native.txt"), "PASS: recovered C and AMD64 DLL (512 vectors each)\n");
    }
}
