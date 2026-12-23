package omb;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

/** Windows ABI: unsigned 32-bit f(unsigned x, unsigned y). */
abstract class Decoder {
    record Result(Ssa graph, List<Integer> offsets, String listing, int length) {}
    record Arg(int id, String text) {}
    final ByteBuffer input;
    final Ssa graph = new Ssa();
    private final int[] registers = new int[32];
    private final Arch arch;
    private final List<Integer> offsets = new ArrayList<>();
    private final StringBuilder listing = new StringBuilder();
    int start;
    boolean returned;
    Arg left, right;

    Decoder(byte[] bytes, Arch arch) {
        input = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        this.arch = arch;
        Arrays.fill(registers, -1);
        registers[arch == Arch.AMD64 ? 1 : 0] = graph.x;
        registers[arch == Arch.AMD64 ? 2 : 1] = graph.y;
    }

    static Result decode(Arch arch, byte[] bytes, boolean linkedSection) {
        if (bytes.length < 1 || bytes.length > 4096) throw new IllegalArgumentException("Expected 1..4096 bytes");
        Decoder decoder = switch (arch) {
            case AMD64 -> new Amd64(bytes);
            case ARM64 -> new Arm64(bytes);
        };
        return decoder.run(linkedSection);
    }

    private Result run(boolean section) {
        while (input.hasRemaining() && !returned) {
            start = input.position();
            if (offsets.size() >= 256) throw error("More than 256 instructions");
            offsets.add(start);
            String asm;
            try {
                asm = instruction();
            } catch (java.nio.BufferUnderflowException e) {
                throw error("Truncated instruction");
            }
            String hex = HexFormat.of().formatHex(input.array(), start, input.position());
            listing.append("%04x  %-24s  %s%n".formatted(start, hex, asm));
        }
        if (!returned) throw error("Missing RET");
        if (!section && input.hasRemaining()) throw error("Bytes after RET");
        graph.result = reg(0).id();
        return new Result(graph, List.copyOf(offsets), listing.toString(), input.position());
    }

    abstract String instruction();
    abstract String name(int reg);
    abstract boolean volatileRegister(int reg);

    IllegalArgumentException error(String reason) {
        return new IllegalArgumentException("%s +0x%x: %s".formatted(arch, start, reason));
    }

    Arg reg(int r) {
        if (arch == Arch.ARM64 && r == 31) return new Arg(graph.constant(0), "wzr");
        if (registers[r] < 0) throw error("Undefined input: " + name(r));
        return new Arg(registers[r], name(r));
    }

    Arg imm(int value) {
        return new Arg(graph.constant(value), Integer.toString(value));
    }

    Arg expr(Op op, Arg a, Arg b) {
        return new Arg(graph.binary(op, a.id, b.id), "(" + a.text + " " + op.symbol + " " + b.text + ")");
    }

    String write(int r, Arg value, String asm) {
        if (!volatileRegister(r)) throw error("Unsupported destination: " + name(r));
        registers[r] = value.id;
        return asm;
    }

    String compare(Arg a, Arg b) {
        left = a;
        right = b;
        return "cmp " + a.text + ", " + b.text;
    }

    Arg select(Op condition, Arg yes, Arg no) {
        if (left == null) throw error("Conditional select without supported CMP");
        int predicate = graph.binary(condition, left.id, right.id);
        return new Arg(graph.select(predicate, yes.id, no.id), "select");
    }
}
