package omb;

import com.github.icedland.iced.x86.dec.ByteArrayCodeReader;
import com.github.icedland.iced.x86.fmt.intel.IntelFormatter;
import com.github.icedland.iced.x86.fmt.StringOutput;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.TimeUnit;

/**
 * SSA Deobfuscate -> LLVM IR -> Clang -O2 -> COFF .obj .text extraction -> Binary Patch generator.
 * Extracts compiled machine code from an x64 COFF object file and produces size-checked NOP-padded patch bytes.
 */
final class RecompilePatcher {
    record Result(byte[] machineCode, byte[] paddedPatch, int originalSize, int relocCount, String summary) {}

    private RecompilePatcher() {}

    static Path findClang() {
        String prop = System.getProperty("omb.llvm", System.getenv("LLVM_BIN") != null ? System.getenv("LLVM_BIN") : "");
        if (!prop.isBlank()) {
            var p = Path.of(prop, "clang.exe");
            if (Files.isRegularFile(p)) return p;
        }
        for (String year : List.of("18", "2022", "2019")) {
            for (String ed : List.of("Community", "Professional", "Enterprise", "BuildTools")) {
                var p = Path.of("C:\\Program Files\\Microsoft Visual Studio", year, ed, "VC\\Tools\\Llvm\\x64\\bin\\clang.exe");
                if (Files.isRegularFile(p)) return p;
            }
        }
        return null;
    }

    static Result compileToPatch(String llvmIr, int originalSize) throws IOException {
        Path clang = findClang();
        if (clang == null) throw new IOException(I18n.t("clang.exe를 찾을 수 없습니다 (VS LLVM 또는 PATH 확인).", "clang.exe not found (install VS LLVM or add clang to PATH)."));
        Path dir = Files.createTempDirectory("omb-patch-");
        Path ll = dir.resolve("func.ll"), obj = dir.resolve("func.obj");
        try {
            Files.writeString(ll, "target triple = \"x86_64-pc-windows-msvc\"\n" + llvmIr);
            var pb = new ProcessBuilder(clang.toString(), "--target=x86_64-pc-windows-msvc", "-O2",
                "-fno-asynchronous-unwind-tables", "-c", ll.toString(), "-o", obj.toString())
                .redirectErrorStream(true);
            var proc = pb.start();
            String log = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            try {
                if (!proc.waitFor(20, TimeUnit.SECONDS)) {
                    proc.destroyForcibly();
                    throw new IOException(I18n.t("Clang 컴파일 시간 초과", "Clang compile timed out"));
                }
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                throw new IOException(I18n.t("Clang 컴파일 중단", "Clang compile interrupted"));
            }
            if (proc.exitValue() != 0 || !Files.isRegularFile(obj)) {
                throw new IOException(I18n.t("Clang 오류 (exit=", "Clang error (exit=") + proc.exitValue() + "): " + log.trim());
            }
            return buildResult(Files.readAllBytes(obj), originalSize);
        } finally {
            Files.deleteIfExists(ll);
            Files.deleteIfExists(obj);
            Files.deleteIfExists(dir);
        }
    }

    /** Compile recovered/devirtualized C99 source via Clang -O2 into native x86-64 COFF .text patch bytes! */
    static Result compileCtoPatch(String cSource, int originalSize) throws IOException {
        Path clang = findClang();
        if (clang == null) throw new IOException(I18n.t("clang.exe를 찾을 수 없습니다 (VS LLVM 또는 PATH 확인).", "clang.exe not found (install VS LLVM or add clang to PATH)."));
        Path dir = Files.createTempDirectory("omb-cpatch-");
        Path cFile = dir.resolve("devirt.c"), obj = dir.resolve("devirt.obj");
        try {
            Files.writeString(cFile, cSource, StandardCharsets.UTF_8);
            var pb = new ProcessBuilder(clang.toString(), "--target=x86_64-pc-windows-msvc", "-O2",
                "-std=c99", "-fno-asynchronous-unwind-tables", "-fno-stack-protector",
                "-c", cFile.toString(), "-o", obj.toString())
                .redirectErrorStream(true);
            var proc = pb.start();
            String log = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            try {
                if (!proc.waitFor(20, TimeUnit.SECONDS)) {
                    proc.destroyForcibly();
                    throw new IOException(I18n.t("Clang C99 컴파일 시간 초과", "Clang C99 compile timed out"));
                }
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                throw new IOException(I18n.t("Clang C99 컴파일 중단", "Clang C99 compile interrupted"));
            }
            if (proc.exitValue() != 0 || !Files.isRegularFile(obj)) {
                throw new IOException(I18n.t("Clang C99 오류 (exit=", "Clang C99 error (exit=") + proc.exitValue() + "): " + log.trim());
            }
            return buildResult(Files.readAllBytes(obj), originalSize);
        } finally {
            Files.deleteIfExists(cFile);
            Files.deleteIfExists(obj);
            Files.deleteIfExists(dir);
        }
    }

    private static Result buildResult(byte[] coff, int originalSize) throws IOException {
        var extracted = extractCoffText(coff);
        byte[] code = extracted.bytes;
        byte[] padded = null;
        if (originalSize > 0 && code.length <= originalSize) {
            padded = Arrays.copyOf(code, originalSize);
            Arrays.fill(padded, code.length, originalSize, (byte) 0x90);
        }
        String hex = HexFormat.ofDelimiter(" ").formatHex(code);
        String dis = disassemblePreview(code);
        String summary = I18n.t("Clang -O2 컴파일 완료: %d B (원본 %d B, reloc=%d)\nBytes: %s\n--- Native x86-64 Disassembly ---\n%s%s", "Clang -O2 compile OK: %d B (orig %d B, reloc=%d)\nBytes: %s\n--- Native x86-64 Disassembly ---\n%s%s").formatted(
            code.length, originalSize, extracted.relocs, hex, dis,
            padded == null ? I18n.t("(경고: 재컴파일 크기가 원본 함수보다 커서 인플레이스 패치 불가)", "(WARN: recompiled size exceeds original function; cannot patch in-place)") :
                (extracted.relocs > 0 ? I18n.t("(주의: 외부 심볼 재배치 " + extracted.relocs + "건 포함)", "(NOTE: contains " + extracted.relocs + " external relocation(s))") :
                    I18n.t("(인플레이스 패치 가능 · 잔여 " + (originalSize - code.length) + " B NOP 패딩)", "(in-place patchable · " + (originalSize - code.length) + " B NOP-padded)")));
        return new Result(code, padded, originalSize, extracted.relocs, summary);
    }

    private static String disassemblePreview(byte[] code) {
        var sb = new StringBuilder();
        var dec = new com.github.icedland.iced.x86.dec.Decoder(64, new ByteArrayCodeReader(code), 0);
        var fmt = new IntelFormatter();
        var out = new StringOutput();
        for (int pos = 0; pos < code.length; ) {
            var ins = dec.decode();
            if (ins.getLength() <= 0) break;
            out.reset();
            fmt.format(ins, out);
            sb.append("  +%04X  %s%n".formatted(pos, out.toStringAndReset()));
            pos += ins.getLength();
        }
        return sb.toString();
    }

    private record CoffSection(byte[] bytes, int relocs) {}

    /** Parse x64 COFF .obj header and extract `.text` section bytes + relocation count. */
    static CoffSection extractCoffText(byte[] coff) throws IOException {
        if (coff.length < 20) throw new IOException(I18n.t("COFF 헤더 손상", "Corrupt COFF header"));
        var b = ByteBuffer.wrap(coff).order(ByteOrder.LITTLE_ENDIAN);
        int machine = Short.toUnsignedInt(b.getShort(0));
        int numSecs = Short.toUnsignedInt(b.getShort(2));
        int optSize = Short.toUnsignedInt(b.getShort(16));
        if (machine != 0x8664 && machine != 0x014c) {
            throw new IOException(I18n.t("COFF 머신 코드 불일치: 0x", "Unexpected COFF machine type: 0x") + Integer.toHexString(machine));
        }
        int secOff = 20 + optSize;
        for (int i = 0; i < numSecs; i++) {
            int p = secOff + i * 40;
            if (p + 40 > coff.length) break;
            int nameLen = 0;
            while (nameLen < 8 && coff[p + nameLen] != 0) nameLen++;
            String name = new String(coff, p, nameLen, StandardCharsets.US_ASCII);
            if (name.startsWith(".text")) {
                int rawSize = b.getInt(p + 16);
                int rawPtr = b.getInt(p + 20);
                int relocs = Short.toUnsignedInt(b.getShort(p + 32));
                if (rawSize > 0 && rawPtr >= 0 && rawPtr + rawSize <= coff.length) {
                    return new CoffSection(Arrays.copyOfRange(coff, rawPtr, rawPtr + rawSize), relocs);
                }
            }
        }
        throw new IOException(I18n.t("COFF 객체에서 .text 섹션을 찾지 못했습니다.", "No .text section found in COFF object."));
    }
}
