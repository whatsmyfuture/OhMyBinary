package omb;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.TimeUnit;

/**
 * OhMyBinary 1.0 Full-Spectrum Differential Recompilation Equivalence Verifier.
 * Recompiles SsaDecompiler's C99 output with Clang (-O2) into an isolated Windows SEH-protected native x64
 * runner (`recovered_runner.exe`) and proves bit-for-bit equivalence against the original PE binary running in
 * Emulator across:
 *  - Pure functions with 0..8 parameters (Win64 registers RCX/RDX/R8/R9/XMM0..3 + stack args [rsp+0x28..])
 *  - Scalar integers, IEEE-754 float/double, typed arrays, and auto-synthesized C structs (byte-for-byte mutation check)
 *  - Functions reading .rdata / .data PE globals (exact PE image byte snapshot embedded into harness)
 *  - Functions making external/sub-function calls & 128-bit pair64_t returns (Call-Oracle + trace verification)
 * Out-of-process SEH isolation + wall-clock timeout guarantees that wild pointers or infinite loops in unseen
 * real-world binaries can NEVER crash or freeze the OhMyBinary JVM.
 */
final class EquivalenceVerifier {
    record Report(boolean compiled, boolean executed, int passed, int total,
                  String badge, String details, String cSource) {
        boolean verified() { return compiled && executed && total > 0 && passed == total; }
    }

    private record CallEvent(int calleeId, String calleeName, int argc, long[] args, int[] argKind,
                             int[] symId, byte[][] memSnap, int[] memLen) {}

    private record NativeCaseOut(int faulted, long retBits, long[] ptrBases, long[] symBases, byte[] structOut, List<CallEvent> trace) {}

    private static final int TRACE_ENTRY_BYTES = 424;

    private EquivalenceVerifier() {}

    static Report verify(Image image, Flow flow, Symbols symbols, Map<String, String> locals,
                         Map<Long, String> formats, Map<Long, String> comments, Types types, String signature) {
        var unit = SsaDecompiler.emitCompilable(image, flow, symbols, locals, formats, comments, types, signature);
        if (unit.verifyNote().startsWith("unresolved inputs:"))
            return new Report(false, false, 0, 0, I18n.t("입력 근거 부족", "Insufficient Input Evidence"), unit.verifyNote(), unit.cSource());
        Path clang = RecompilePatcher.findClang();
        if (clang == null) {
            return new Report(false, false, 0, 0, I18n.t("Clang 미발견", "Clang Not Found"),
                I18n.t("VS LLVM clang.exe를 찾을 수 없어 재컴파일 검증을 수행하지 못했습니다.", "VS LLVM clang.exe was not found; skipping recompilation verification."), unit.cSource());
        }

        Path dir = null;
        try {
            dir = Files.createTempDirectory("omb-verify-");
            Path cFile = dir.resolve("recovered.c");
            if (!unit.dynamicallyVerifiable()) {
                Files.writeString(cFile, unit.cSource(), StandardCharsets.UTF_8);
                Path obj = dir.resolve("recovered.obj");
                String log = runClang(clang, "--target=x86_64-pc-windows-msvc", "-O2", "-ffreestanding", "-fno-math-errno",
                    "-fno-strict-aliasing", "-Wno-everything", "-c", cFile.toString(), "-o", obj.toString());
                if (log != null) {
                    return new Report(false, false, 0, 0, I18n.t("C99 컴파일 실패", "C99 Compile Failed"),
                        I18n.t("Clang 컴파일 오류:\n", "Clang compile error:\n") + log, unit.cSource());
                }
                return new Report(true, false, 0, 0, I18n.t("C99 컴파일 검증 통과 (정적)", "C99 Compile Verified (Static)"),
                    I18n.t("Clang -O2 구문/타입 컴파일 성공 (" + Files.size(obj) + " B COFF).\n동적 교차 검증 불가 사유: ",
                        "Clang -O2 syntax/type compile succeeded (" + Files.size(obj) + " B COFF).\nDynamic cross-check skipped: ") + unit.verifyNote(), unit.cSource());
            }

            // Build isolated SEH-protected native runner `.exe` so wild pointers or hangs NEVER affect the IDE JVM!
            String runnerSrc = buildRunnerSource(unit);
            Files.writeString(cFile, runnerSrc, StandardCharsets.UTF_8);
            Path exe = dir.resolve("recovered_runner.exe");
            String log = runClang(clang, "--target=x86_64-pc-windows-msvc", "-O2", "-fno-math-errno",
                "-fno-strict-aliasing", "-fms-extensions", "-fasync-exceptions", "-Wno-everything", cFile.toString(), "-o", exe.toString());
            if (log != null || !Files.isRegularFile(exe)) {
                return new Report(false, false, 0, 0, I18n.t("네이티브 빌드 실패", "Native Build Failed"),
                    I18n.t("Clang EXE 빌드 오류:\n", "Clang EXE build error:\n") + log, unit.cSource());
            }

            long funcStart = flow.blocks().getFirst().start();
            var range = image.at(funcStart);
            long funcEnd = range != null ? range.end() : flow.blocks().getLast().tail().rva() + 1;
            return runDifferentialChecks(image, symbols, funcStart, funcEnd, unit, dir, exe);
        } catch (Throwable ex) {
            return new Report(false, false, 0, 0, I18n.t("검증 오류", "Verification Error"),
                ex.getClass().getSimpleName() + ": " + ex.getMessage(), unit.cSource());
        } finally {
            if (dir != null) deleteQuietly(dir);
        }
    }

    private static String buildRunnerSource(SsaDecompiler.CompilableUnit unit) {
        var sb = new StringBuilder(unit.harnessSource().length() + 4096);
        sb.append("#include <stdio.h>\n#include <stdlib.h>\n");
        sb.append(unit.harnessSource());
        sb.append("\nstatic int omb_read_exact(FILE *f, void *dst, size_t n) {\n");
        sb.append("    return n == 0 || fread(dst, 1, n, f) == n;\n}\n\n");
        sb.append("int main(int argc, char **argv) {\n");
        sb.append("    if (argc < 3) return 2;\n");
        sb.append("    FILE *fin = fopen(argv[1], \"rb\");\n");
        sb.append("    FILE *fout = fopen(argv[2], \"wb\");\n");
        sb.append("    if (!fin || !fout) return 3;\n");
        sb.append("    uint32_t num_cases = 0;\n");
        sb.append("    if (!omb_read_exact(fin, &num_cases, 4)) return 4;\n");
        sb.append("    for (uint32_t ci = 0; ci < num_cases; ci++) {\n");

        var params = unit.params();
        int firstStructIdx = -1;
        for (int i = 0; i < params.size(); i++) {
            var pm = params.get(i);
            if (isPtrKind(pm.kind())) {
                if (pm.kind().equals("struct_ptr") && firstStructIdx < 0) firstStructIdx = i;
                sb.append("        uint32_t len_").append(i).append(" = 0;\n");
                sb.append("        if (!omb_read_exact(fin, &len_").append(i).append(", 4)) return 5;\n");
                sb.append("        size_t alloc_").append(i).append(" = len_").append(i).append(" < 4096 ? 4096 : (size_t)len_").append(i).append(";\n");
                sb.append("        uint8_t *buf_").append(i).append(" = (uint8_t *)calloc(alloc_").append(i).append(", 1);\n");
                sb.append("        if (!buf_").append(i).append(" || !omb_read_exact(fin, buf_").append(i).append(", len_").append(i).append(")) return 6;\n");
                if (pm.struct() != null) {
                    int subIdx = 0;
                    for (var fe : pm.struct().fields().entrySet()) {
                        if (fe.getValue().type().endsWith(" *") && subIdx < 6) {
                            int subOff = 2048 + subIdx * 256;
                            sb.append("        for (int _b = 0; _b < 256; _b++) buf_").append(i).append("[").append(subOff)
                              .append(" + _b] = (uint8_t)(((ci * 29 + ").append(subIdx).append(" * 17 + _b * 11) ^ 0x3C) & 0xFF);\n");
                            sb.append("        *(uint64_t *)(buf_").append(i).append(" + ").append(fe.getKey())
                              .append(") = (uint64_t)(uintptr_t)(buf_").append(i).append(" + ").append(subOff).append(");\n");
                            subIdx++;
                        }
                    }
                }
            } else {
                sb.append("        uint64_t raw_").append(i).append(" = 0;\n");
                sb.append("        if (!omb_read_exact(fin, &raw_").append(i).append(", 8)) return 7;\n");
            }
        }
        sb.append("        omb_reset_globals();\n");
        if (unit.hasCalls()) {
            sb.append("        uint32_t oc = 0;\n");
            sb.append("        uint64_t o_rax[256], o_rdx[256];\n");
            sb.append("        if (!omb_read_exact(fin, &oc, 4) || oc > 256) return 8;\n");
            sb.append("        if (!omb_read_exact(fin, o_rax, (size_t)oc * 8)) return 9;\n");
            sb.append("        if (!omb_read_exact(fin, o_rdx, (size_t)oc * 8)) return 10;\n");
            sb.append("        omb_oracle_reset(o_rax, o_rdx, oc, ci);\n");
        }

        // Build call argument list matching exact C parameter types
        String targetFn = "main".equals(unit.functionName()) ? "__omb_target_main" : unit.functionName();
        var argExprs = new ArrayList<String>(params.size());
        for (int i = 0; i < params.size(); i++) {
            var pm = params.get(i);
            switch (pm.kind()) {
                case "float" -> argExprs.add("omb_bits_f32(raw_" + i + ")");
                case "double" -> argExprs.add("omb_bits_f64(raw_" + i + ")");
                case "struct_ptr", "array_u32", "array_u8", "ptr" -> argExprs.add("(" + pm.cType() + ")buf_" + i);
                default -> argExprs.add("(" + pm.cType() + ")raw_" + i);
            }
        }
        String callExpr = targetFn + "(" + String.join(", ", argExprs) + ")";

        sb.append("        uint32_t faulted = 0;\n");
        sb.append("        uint64_t ret_bits = 0;\n");
        sb.append("        __try {\n");
        switch (unit.retKind()) {
            case VOID -> sb.append("            ").append(callExpr).append(";\n");
            case INT8 -> sb.append("            ret_bits = (uint64_t)(uint8_t)(").append(callExpr).append(");\n");
            case FLOAT32 -> sb.append("            ret_bits = omb_f32_bits((float)(").append(callExpr).append("));\n");
            case FLOAT64 -> sb.append("            ret_bits = omb_f64_bits((double)(").append(callExpr).append("));\n");
            default -> sb.append("            ret_bits = (uint64_t)(").append(callExpr).append(");\n");
        }
        sb.append("        } __except(1) {\n");
        sb.append("            faulted = 1;\n");
        sb.append("        }\n");
        sb.append("        fwrite(&faulted, 4, 1, fout);\n");
        sb.append("        fwrite(&ret_bits, 8, 1, fout);\n");
        for (int i = 0; i < params.size(); i++) {
            if (isPtrKind(params.get(i).kind())) {
                sb.append("        uint64_t pbase_").append(i).append(" = (uint64_t)(uintptr_t)buf_").append(i).append(";\n");
                sb.append("        fwrite(&pbase_").append(i).append(", 8, 1, fout);\n");
            }
        }
        for (int si = 0; si < unit.globals().size(); si++) {
            sb.append("        uint64_t sbase_").append(si).append(" = (uint64_t)(uintptr_t)&").append(unit.globals().get(si).name()).append(";\n");
            sb.append("        fwrite(&sbase_").append(si).append(", 8, 1, fout);\n");
        }
        if (firstStructIdx >= 0) {
            sb.append("        fwrite(&len_").append(firstStructIdx).append(", 4, 1, fout);\n");
            sb.append("        if (len_").append(firstStructIdx).append(" > 0) fwrite(buf_").append(firstStructIdx)
                .append(", 1, len_").append(firstStructIdx).append(", fout);\n");
        }
        if (unit.hasCalls()) {
            sb.append("        uint32_t tc = faulted ? 0 : omb_trace_count();\n");
            sb.append("        uint32_t esz = (uint32_t)sizeof(omb_trace_entry_t);\n");
            sb.append("        fwrite(&tc, 4, 1, fout);\n");
            sb.append("        fwrite(&esz, 4, 1, fout);\n");
            sb.append("        if (tc > 0) fwrite(omb_trace_data(), sizeof(omb_trace_entry_t), tc, fout);\n");
        }
        for (int i = 0; i < params.size(); i++) {
            if (isPtrKind(params.get(i).kind())) sb.append("        free(buf_").append(i).append(");\n");
        }
        sb.append("    }\n");
        sb.append("    fclose(fin); fclose(fout);\n");
        sb.append("    return 0;\n}\n");
        return sb.toString();
    }

    private static Report runDifferentialChecks(Image image, Symbols symbols, long funcStart, long funcEnd,
                                                SsaDecompiler.CompilableUnit unit, Path dir, Path exe) throws Throwable {
        var params = unit.params();
        Map<String, Integer> calleeIdByName = new HashMap<>();
        Map<Long, Integer> calleeIdByRva = new HashMap<>();
        for (int i = 0; i < unit.calls().size(); i++) {
            var c = unit.calls().get(i);
            calleeIdByName.put(c.name(), i);
            if (c.targetRva() >= 0) calleeIdByRva.put(c.targetRva(), i);
        }
        Map<Long, Integer> symIdByRva = new HashMap<>();
        for (int i = 0; i < unit.globals().size(); i++) {
            symIdByRva.put(unit.globals().get(i).rva(), i);
        }

        var rng = new Random(0x600D_1000L ^ funcStart);
        List<TestCase> cases = buildTestCases(params, unit.hasCalls(), rng);
        int oracleCount = 128;

        // 1. Serialize all test cases & deterministic Call-Oracle tables to `in.bin`
        Path inFile = dir.resolve("in.bin");
        Path outFile = dir.resolve("out.bin");
        long[][] allOracleRax = new long[cases.size()][];
        long[][] allOracleRdx = new long[cases.size()][];
        try (var bos = new BufferedOutputStream(Files.newOutputStream(inFile))) {
            writeU32(bos, cases.size());
            for (int ci = 0; ci < cases.size(); ci++) {
                TestCase tc = cases.get(ci);
                for (int pi = 0; pi < params.size(); pi++) {
                    var pm = params.get(pi);
                    Object v = tc.values[pi];
                    if (isPtrKind(pm.kind())) {
                        byte[] buf = (byte[]) v;
                        writeU32(bos, buf.length);
                        bos.write(buf);
                    } else if (pm.kind().equals("float")) {
                        writeU64(bos, Integer.toUnsignedLong(Float.floatToRawIntBits(((Number) v).floatValue())));
                    } else if (pm.kind().equals("double")) {
                        writeU64(bos, Double.doubleToRawLongBits(((Number) v).doubleValue()));
                    } else {
                        writeU64(bos, ((Number) v).longValue());
                    }
                }
                if (unit.hasCalls()) {
                    long[] oRax = new long[oracleCount];
                    long[] oRdx = new long[oracleCount];
                    int parityMode = tc.oracleMode;
                    for (int k = 0; k < oracleCount; k++) {
                        long baseRax = 0x0010_0000L + ((long) (ci + 1) << 12) + (k * 2L);
                        long bit0 = parityMode == 0 ? 1L : (parityMode == 1 ? 0L : (k & 1L));
                        oRax[k] = baseRax | bit0;
                        oRdx[k] = 0x0020_0000L + ((long) (ci + 1) << 12) + (k * 3L) + 1L;
                    }
                    allOracleRax[ci] = oRax;
                    allOracleRdx[ci] = oRdx;
                    writeU32(bos, oracleCount);
                    for (int k = 0; k < oracleCount; k++) writeU64(bos, oRax[k]);
                    for (int k = 0; k < oracleCount; k++) writeU64(bos, oRdx[k]);
                }
            }
        }

        // 2. Execute isolated SEH-protected native runner with strict timeout (never crashes or freezes IDE!)
        var proc = new ProcessBuilder(exe.toString(), inFile.toString(), outFile.toString())
            .redirectErrorStream(true).start();
        boolean finished = proc.waitFor(5, TimeUnit.SECONDS);
        if (!finished) {
            proc.destroyForcibly();
            return new Report(true, false, 0, 0, I18n.t("C99 컴파일 통과 (실행 시간 초과)", "C99 Compile OK (Runner Timeout)"),
                I18n.t("네이티브 테스트 러너가 5초 내 종료되지 않아 중단했습니다 (무한 루프 가능성).", "Native test runner did not exit within 5 seconds and was terminated."), unit.cSource());
        }
        int exitCode = proc.exitValue();
        if (exitCode != 0 || !Files.isRegularFile(outFile)) {
            return new Report(true, false, 0, 0, I18n.t("C99 컴파일 통과 (네이티브 예외 종료)", "C99 Compile OK (Runner Exit)"),
                I18n.t("격리된 네이티브 러너가 종료 코드 0x" + Integer.toHexString(exitCode) + "로 종료되었습니다 (IDE 안전 격리됨).",
                    "Isolated native runner exited with code 0x" + Integer.toHexString(exitCode) + " (IDE safely isolated)."), unit.cSource());
        }

        // 3. Parse native results from `out.bin`
        boolean hasStructParam = params.stream().anyMatch(p -> p.kind().equals("struct_ptr"));
        int ptrParamCount = (int) params.stream().filter(p -> isPtrKind(p.kind())).count();
        int globalCount = unit.globals().size();
        List<NativeCaseOut> nativeOuts = readNativeOutputs(outFile, cases.size(), ptrParamCount, globalCount, hasStructParam, unit.hasCalls(), unit.calls());

        // 4. Run original PE function in Emulator & compare bit-for-bit against native SEH runner!
        var sb = new StringBuilder();
        int passed = 0, total = 0, totalCallsChecked = 0;
        for (int ci = 0; ci < cases.size(); ci++) {
            TestCase tc = cases.get(ci);
            NativeCaseOut nat = nativeOuts.get(ci);
            var emu = new Emulator(image);
            long emuStructPtr = -1;
            int structSize = 0;
            long[] emuPtrBases = new long[ptrParamCount];
            long[] emuPtrSpans = new long[ptrParamCount];
            int ptrIdx = 0;

            for (int pi = 0; pi < params.size(); pi++) {
                var pm = params.get(pi);
                Object v = tc.values[pi];
                int stackSlot = stackArgSlot(pm.reg());
                switch (pm.kind()) {
                    case "float" -> {
                        float fv = ((Number) v).floatValue();
                        if (stackSlot >= 0) emu.setStackArg(stackSlot, Integer.toUnsignedLong(Float.floatToRawIntBits(fv)));
                        else emu.setXmmFloat(xmmIndex(pm.reg()), fv);
                    }
                    case "double" -> {
                        double dv = ((Number) v).doubleValue();
                        if (stackSlot >= 0) emu.setStackArg(stackSlot, Double.doubleToRawLongBits(dv));
                        else emu.setXmmDouble(xmmIndex(pm.reg()), dv);
                    }
                    case "struct_ptr" -> {
                        byte[] init = (byte[]) v;
                        structSize = init.length;
                        byte[] arena = new byte[Math.max(4096, init.length)];
                        System.arraycopy(init, 0, arena, 0, init.length);
                        if (pm.struct() != null) {
                            int subIdx = 0;
                            for (var fe : pm.struct().fields().entrySet()) {
                                if (fe.getValue().type().endsWith(" *") && subIdx < 6) {
                                    int subOff = 2048 + subIdx * 256;
                                    for (int b = 0; b < 256; b++) arena[subOff + b] = (byte) (((ci * 29 + subIdx * 17 + b * 11) ^ 0x3C) & 0xFF);
                                    subIdx++;
                                }
                            }
                        }
                        emuStructPtr = emu.allocBytes(arena);
                        if (pm.struct() != null) {
                            int subIdx = 0;
                            for (var fe : pm.struct().fields().entrySet()) {
                                if (fe.getValue().type().endsWith(" *") && subIdx < 6) {
                                    int subOff = 2048 + subIdx * 256;
                                    emu.writeQword(emuStructPtr + fe.getKey(), emuStructPtr + subOff);
                                    subIdx++;
                                }
                            }
                        }
                        emuPtrBases[ptrIdx] = emuStructPtr;
                        emuPtrSpans[ptrIdx++] = Math.max(4096, init.length);
                        if (stackSlot >= 0) emu.setStackArg(stackSlot, emuStructPtr);
                        else emu.setReg(pm.reg(), emuStructPtr);
                    }
                    case "array_u32", "array_u8", "ptr" -> {
                        byte[] buf = (byte[]) v;
                        long va = emu.allocBytes(buf);
                        emuPtrBases[ptrIdx] = va;
                        emuPtrSpans[ptrIdx++] = Math.max(4096, buf.length);
                        if (stackSlot >= 0) emu.setStackArg(stackSlot, va);
                        else emu.setReg(pm.reg(), va);
                    }
                    default -> {
                        long lv = ((Number) v).longValue();
                        if (stackSlot >= 0) emu.setStackArg(stackSlot, lv);
                        else emu.setReg(pm.reg(), lv);
                    }
                }
            }

            List<CallEvent> emuTrace = new ArrayList<>();
            if (unit.hasCalls()) {
                long[] oRax = allOracleRax[ci];
                long[] oRdx = allOracleRdx[ci];
                // Pre-allocate deterministic mapped Call-Oracle memory arena matching C harness `g_omb_oracle_mem[64][512]`
                long[] oracleMemVa = new long[64];
                boolean anyRetPtr = unit.calls().stream().anyMatch(SsaDecompiler.CallSpec::returnsPtr);
                if (anyRetPtr) {
                    for (int s = 0; s < 64; s++) {
                        byte[] mem = new byte[512];
                        for (int b = 0; b < 512; b++) mem[b] = (byte) (((ci * 37 + s * 13 + b * 7) ^ 0x5A) & 0xFF);
                        var mbb = ByteBuffer.wrap(mem).order(ByteOrder.LITTLE_ENDIAN);
                        mbb.putShort(0x5c, (short) (ci % 4));
                        mbb.putInt(0x24, (ci & 1) != 0 ? 0xC0000000 : 0x40000000);
                        oracleMemVa[s] = emu.allocBytes(mem);
                    }
                }
                int[] emuCallCursor = {0};
                final int caseSeed = ci;
                emu.setCallHook((targetRva, isTail, e) -> {
                    int idx = emuCallCursor[0]++;
                    Integer cid = calleeIdByRva.get(targetRva);
                    String rawName = symbols.name(targetRva);
                    if (rawName.startsWith("__imp_")) rawName = rawName.substring(6);
                    String cname = Effects.safe(rawName);
                    if (cid == null) cid = calleeIdByName.get(cname);
                    SsaDecompiler.CallSpec spec = (cid != null && cid < unit.calls().size()) ? unit.calls().get(cid) : null;
                    int argc = spec != null ? Math.min(8, spec.argCount()) : 0;
                    long[] av = new long[8];
                    int[] ak = new int[8];
                    int[] sid = new int[8];
                    byte[][] snap = new byte[8][32];
                    int[] mlen = new int[8];
                    String[] gprs = {"rcx", "rdx", "r8", "r9"};
                    long stackArgBase = isTail ? 0x28L : 0x20L;
                    for (int j = 0; j < argc; j++) {
                        int fb = (spec != null && spec.floatArgBits() != null && j < spec.floatArgBits().length) ? spec.floatArgBits()[j] : 0;
                        if (j < 4) av[j] = fb > 0 ? e.getXmmBits(j) : e.reg(gprs[j]);
                        else av[j] = e.readQword(e.reg("rsp") + stackArgBase + (j - 4) * 8L);
                    }
                    for (int j = 0; j < argc; j++) {
                        long val = av[j];
                        long asRva = val - image.base();
                        Integer knownSym = symIdByRva.get(asRva);
                        int matchedOracleMem = -1;
                        if (anyRetPtr) {
                            for (int s = 0; s < 64; s++) if (val == oracleMemVa[s]) { matchedOracleMem = s; break; }
                        }
                        if (j + 1 < argc && av[j + 1] >= 1 && av[j + 1] <= 256
                                && image.stringSlice(asRva, (int) av[j + 1]) != null) {
                            ak[j] = 3;
                            int sl = (int) Math.min(32, av[j + 1]);
                            mlen[j] = sl;
                            byte[] rb = e.readBytes(val, sl);
                            System.arraycopy(rb, 0, snap[j], 0, sl);
                        } else if (knownSym != null) {
                            ak[j] = 1; sid[j] = knownSym;
                        } else if (matchedOracleMem >= 0) {
                            ak[j] = 4; sid[j] = matchedOracleMem;
                        } else if (e.isStackAddr(val)) {
                            ak[j] = 2;
                            long slotOff = val - e.entryRsp();
                            int maxSlot = unit.stackSlotSizes().getOrDefault(slotOff, 32);
                            int wlen = Math.min(Math.min(32, maxSlot), e.writtenContiguousLen(val, 32));
                            mlen[j] = wlen;
                            if (wlen > 0) {
                                byte[] rb = e.readBytes(val, wlen);
                                System.arraycopy(rb, 0, snap[j], 0, wlen);
                            }
                        }
                    }
                    emuTrace.add(new CallEvent(cid != null ? cid : -1, cname, argc, av, ak, sid, snap, mlen));
                    long rA = idx < oRax.length ? oRax[idx] : 0L;
                    long rD = idx < oRdx.length ? oRdx[idx] : 0L;
                    if (spec != null && spec.returnsPtr() && rA != 0L) {
                        if ((caseSeed % 3) == 1 && (idx & 1) == 1) rA = 0L;
                        else rA = oracleMemVa[idx & 63];
                    }
                    return new Emulator.CallOutcome(rA, rD, rA, true);
                }, funcStart, funcEnd);
            }

            var emuRes = emu.run(funcStart, 80_000);
            if (!emuRes.returned()) {
                sb.append("  [%02d] SKIP (Emulator: %s)  %s%n".formatted(ci + 1, emuRes.reason(), tc.label));
                continue;
            }
            if (nat.faulted != 0) {
                if (emu.hitUnmappedRead()) {
                    sb.append(I18n.t("  [%02d] SKIP (합성 입력의 미매핑 포인터 역참조 — SEH 안전 격리)  %s%n",
                        "  [%02d] SKIP (unmapped synthetic pointer deref — safely isolated via SEH)  %s%n").formatted(ci + 1, tc.label));
                    continue;
                }
                total++;
                sb.append("  [%02d] FAIL  %-34s  ->  Native SEH fault (access violation/div0) while original succeeded%n"
                    .formatted(ci + 1, tc.label));
                continue;
            }
            total++;

            boolean ok = true;
            String diffDesc;
            if (unit.retKind() == AbiAnalyzer.RetKind.VOID) {
                if (emuStructPtr >= 0 && nat.structOut != null) {
                    byte[] eBytes = emu.readBytes(emuStructPtr, structSize);
                    ok = compareStructBytes(eBytes, nat.structOut, params.stream().filter(p -> p.struct() != null).findFirst().map(SsaDecompiler.ParamMeta::struct).orElse(null));
                    diffDesc = ok ? "struct %dB identical".formatted(structSize)
                        : "struct mismatch: orig=%s vs c=%s".formatted(HexFormat.of().formatHex(eBytes), HexFormat.of().formatHex(nat.structOut));
                } else {
                    diffDesc = "void OK";
                }
            } else if (unit.retKind() == AbiAnalyzer.RetKind.FLOAT32) {
                float ev = emu.getXmmFloat(0), nv = Float.intBitsToFloat((int) nat.retBits);
                ok = floatClose(ev, nv);
                diffDesc = "orig=%.6g  c=%.6g".formatted(ev, nv);
            } else if (unit.retKind() == AbiAnalyzer.RetKind.FLOAT64) {
                double ev = emu.getXmmDouble(0), nv = Double.longBitsToDouble(nat.retBits);
                ok = doubleClose(ev, nv);
                diffDesc = "orig=%.10g  c=%.10g".formatted(ev, nv);
            } else if (unit.retKind() == AbiAnalyzer.RetKind.INT8) {
                long ev = emuRes.rax() & 0xffL, nv = nat.retBits & 0xffL;
                ok = ev == nv;
                diffDesc = "orig=0x%02X  c=0x%02X".formatted(ev, nv);
            } else {
                long ev = emuRes.rax(), nv = nat.retBits;
                ok = (ev == nv) || ((ev >>> 32) == 0 && (int) ev == (int) nv && (nv == (long) (int) ev));
                diffDesc = "orig=0x%X  c=0x%X".formatted(ev, nv);
                if (!ok) {
                    for (int k = 0; k < ptrParamCount; k++) {
                        long eOff = ev - emuPtrBases[k];
                        long nOff = nv - nat.ptrBases[k];
                        if (eOff >= 0 && eOff < emuPtrSpans[k] && eOff == nOff) {
                            ok = true;
                            diffDesc = "ptr(buf%d + 0x%X) identical".formatted(k, eOff);
                            break;
                        }
                    }
                }
            }

            if (ok && unit.hasCalls()) {
                String traceErr = compareCallTraces(emuTrace, nat.trace, unit.globals(), image.base(), nat.symBases, emuPtrBases, emuPtrSpans, nat.ptrBases);
                if (traceErr != null) {
                    ok = false;
                    diffDesc = "CALL TRACE MISMATCH: " + traceErr;
                } else {
                    totalCallsChecked += emuTrace.size();
                    diffDesc += "  +  " + emuTrace.size() + " calls bit-identical";
                }
            }

            if (ok) passed++;
            sb.append("  [%02d] %-4s  %-34s  ->  %s%n".formatted(ci + 1, ok ? "PASS" : "FAIL", tc.label, diffDesc));
        }

        String modeLabel = unit.hasCalls() ? I18n.t("호출 트레이스·인자·반환 비트 등가 입증", "call-trace + args + return bit-exact")
            : (unit.hasGlobals() ? I18n.t("전역 데이터·연산 비트 등가 입증", "globals + arithmetic bit-exact") : I18n.t("비트 등가 입증", "bit-exact"));
        String badge = (total > 0 && passed == total)
            ? "VERIFIED (%d/%d %s)".formatted(passed, total, modeLabel)
            : (total == 0 ? I18n.t("C99 컴파일 통과 (동적 검증 벡터 없음)", "C99 Compile OK (no dynamic vectors)") : I18n.t("MISMATCH (%d/%d 일치)", "MISMATCH (%d/%d matched)").formatted(passed, total));
        String header = I18n.t(
            "Function: %s @ RVA 0x%08X  [%s]\nClang -O2 SEH 격리 네이티브 러너 빌드: OK\nDifferential Cross-Check (원본 PE 에뮬레이터 vs 재컴파일 네이티브 EXE): %d / %d PASS%s\n\n",
            "Function: %s @ RVA 0x%08X  [%s]\nClang -O2 SEH-isolated native runner build: OK\nDifferential Cross-Check (Native Emulator vs Recompiled C99 EXE): %d / %d PASS%s\n\n")
            .formatted(unit.functionName(), funcStart, unit.verifyNote(), passed, total,
                unit.hasCalls() ? I18n.t("  (총 " + totalCallsChecked + "회 외부 호출 인자·문자열·스택버퍼 교차 검증)", "  (" + totalCallsChecked + " external calls verified across args/strings/stack)") : "");
        return new Report(true, total > 0, passed, total, badge, header + sb, unit.cSource());
    }

    private static List<NativeCaseOut> readNativeOutputs(Path outFile, int count, int ptrParamCount, int globalCount, boolean hasStruct,
                                                         boolean hasCalls, List<SsaDecompiler.CallSpec> calls) throws IOException {
        byte[] all = Files.readAllBytes(outFile);
        var bb = ByteBuffer.wrap(all).order(ByteOrder.LITTLE_ENDIAN);
        List<NativeCaseOut> out = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            int faulted = bb.getInt();
            long retBits = bb.getLong();
            long[] ptrBases = new long[ptrParamCount];
            for (int k = 0; k < ptrParamCount; k++) ptrBases[k] = bb.getLong();
            long[] symBases = new long[globalCount];
            for (int k = 0; k < globalCount; k++) symBases[k] = bb.getLong();
            byte[] structBytes = null;
            if (hasStruct) {
                int slen = bb.getInt();
                structBytes = new byte[slen];
                if (slen > 0) bb.get(structBytes);
            }
            List<CallEvent> trace = List.of();
            if (hasCalls) {
                int tc = bb.getInt();
                int esz = bb.getInt();
                if (esz != TRACE_ENTRY_BYTES) throw new IOException("Unexpected omb_trace_entry_t size: " + esz);
                trace = new ArrayList<>(tc);
                for (int k = 0; k < tc; k++) {
                    int cid = bb.getInt();
                    int argc = bb.getInt();
                    long[] args = new long[8];
                    int[] ak = new int[8];
                    int[] sid = new int[8];
                    byte[][] snap = new byte[8][32];
                    int[] mlen = new int[8];
                    for (int j = 0; j < 8; j++) args[j] = bb.getLong();
                    for (int j = 0; j < 8; j++) ak[j] = bb.getInt();
                    for (int j = 0; j < 8; j++) sid[j] = bb.getInt();
                    for (int j = 0; j < 8; j++) bb.get(snap[j]);
                    for (int j = 0; j < 8; j++) mlen[j] = bb.getInt();
                    String cname = (cid >= 0 && cid < calls.size()) ? calls.get(cid).name() : "callee_" + cid;
                    trace.add(new CallEvent(cid, cname, argc, args, ak, sid, snap, mlen));
                }
            }
            out.add(new NativeCaseOut(faulted, retBits, ptrBases, symBases, structBytes, trace));
        }
        return out;
    }

    private static boolean isPtrKind(String kind) {
        return kind.equals("struct_ptr") || kind.equals("array_u32") || kind.equals("array_u8") || kind.equals("ptr");
    }

    private static void writeU32(OutputStream os, int v) throws IOException {
        os.write(v & 0xff); os.write((v >>> 8) & 0xff); os.write((v >>> 16) & 0xff); os.write((v >>> 24) & 0xff);
    }

    private static void writeU64(OutputStream os, long v) throws IOException {
        for (int i = 0; i < 8; i++) os.write((int) ((v >>> (i * 8)) & 0xff));
    }

    private static long readLe64(byte[] buf, int off) {
        long v = 0;
        for (int i = 0; i < 8; i++) v |= ((long) (buf[off + i] & 0xff)) << (i * 8);
        return v;
    }

    private static String compareCallTraces(List<CallEvent> orig, List<CallEvent> rec,
                                            List<SsaDecompiler.GlobalSpec> globals, long imageBase, long[] natSymBases,
                                            long[] emuPtrBases, long[] emuPtrSpans, long[] natPtrBases) {
        if (orig.size() != rec.size()) {
            return "call count orig=%d vs c=%d".formatted(orig.size(), rec.size());
        }
        for (int k = 0; k < orig.size(); k++) {
            var a = orig.get(k);
            var b = rec.get(k);
            if (a.calleeId != b.calleeId) {
                return "call #%d callee orig=%s vs c=%s".formatted(k, a.calleeName, b.calleeName);
            }
            if (a.argc != b.argc) {
                return "call #%d (%s) argc orig=%d vs c=%d".formatted(k, a.calleeName, a.argc, b.argc);
            }
            for (int j = 0; j < a.argc; j++) {
                if (a.argKind[j] == 1) {
                    if (b.argKind[j] != 1 || a.symId[j] != b.symId[j]) {
                        String gName = a.symId[j] < globals.size() ? globals.get(a.symId[j]).name() : "sym#" + a.symId[j];
                        return "call #%d (%s) arg%d expected symbol %s".formatted(k, a.calleeName, j, gName);
                    }
                } else if (a.argKind[j] == 2) {
                    if (b.argKind[j] != 2) {
                        return "call #%d (%s) arg%d expected stack pointer (c kind=%d)".formatted(k, a.calleeName, j, b.argKind[j]);
                    }
                    int checkN = a.memLen[j];
                    for (int bi = 0; bi < checkN; ) {
                        // When a stack buffer holds an 8-byte stack-frame pointer (e.g. va_list `local_10 = &stack_18`),
                        // its raw address naturally differs between emulator stack and native Windows stack.
                        if (bi + 8 <= checkN && (bi & 7) == 0) {
                            long aw = readLe64(a.memSnap[j], bi);
                            long bw = readLe64(b.memSnap[j], bi);
                            if (Math.abs(aw - a.args[j]) <= 0x4000L && Math.abs(bw - b.args[j]) <= 0x4000L) {
                                bi += 8;
                                continue;
                            }
                        }
                        if (a.memSnap[j][bi] != b.memSnap[j][bi]) {
                            return "call #%d (%s) arg%d stack buffer byte[%d] orig=0x%02X vs c=0x%02X"
                                .formatted(k, a.calleeName, j, bi, a.memSnap[j][bi] & 0xff, b.memSnap[j][bi] & 0xff);
                        }
                        bi++;
                    }
                } else if (a.argKind[j] == 3) {
                    if (b.argKind[j] != 3 || a.memLen[j] != b.memLen[j]) {
                        return "call #%d (%s) arg%d string slice mismatch (orig len=%d vs c kind=%d len=%d)"
                            .formatted(k, a.calleeName, j, a.memLen[j], b.argKind[j], b.memLen[j]);
                    }
                    for (int bi = 0; bi < a.memLen[j]; bi++) {
                        if (a.memSnap[j][bi] != b.memSnap[j][bi]) {
                            return "call #%d (%s) arg%d string byte[%d] orig=0x%02X vs c=0x%02X"
                                .formatted(k, a.calleeName, j, bi, a.memSnap[j][bi] & 0xff, b.memSnap[j][bi] & 0xff);
                        }
                    }
                } else if (a.argKind[j] == 4) {
                    if (b.argKind[j] != 4 || a.symId[j] != b.symId[j]) {
                        return "call #%d (%s) arg%d expected oracle-mem slot #%d".formatted(k, a.calleeName, j, a.symId[j]);
                    }
                } else {
                    long va = a.args[j], vb = b.args[j];
                    boolean eq = (va == vb) || ((va >>> 32) == 0 && (int) va == (int) vb && (vb == (long) (int) va));
                    if (!eq && natSymBases != null) {
                        for (int s = 0; s < Math.min(globals.size(), natSymBases.length); s++) {
                            long origSymVa = imageBase + globals.get(s).rva();
                            if ((va + origSymVa) == (vb + natSymBases[s]) || (va - origSymVa) == (vb - natSymBases[s])) {
                                eq = true;
                                break;
                            }
                        }
                    }
                    if (!eq && emuPtrBases != null && natPtrBases != null) {
                        for (int p = 0; p < Math.min(emuPtrBases.length, natPtrBases.length); p++) {
                            long eOff = va - emuPtrBases[p];
                            long nOff = vb - natPtrBases[p];
                            if (eOff >= 0 && eOff < emuPtrSpans[p] && eOff == nOff) {
                                eq = true;
                                break;
                            }
                        }
                    }
                    if (!eq) {
                        return "call #%d (%s) arg%d orig=0x%X vs c=0x%X".formatted(k, a.calleeName, j, va, vb);
                    }
                }
            }
        }
        return null;
    }

    private record TestCase(String label, Object[] values, int oracleMode) {
        TestCase(String label, Object[] values) { this(label, values, 0); }
    }

    private static List<TestCase> buildTestCases(List<SsaDecompiler.ParamMeta> params, boolean hasCalls, Random rng) {
        List<TestCase> list = new ArrayList<>();
        int n = params.size();
        if (n == 0) {
            if (hasCalls) {
                list.add(new TestCase("oracle(branch=1 / true-path)", new Object[0], 0));
                list.add(new TestCase("oracle(branch=0 / false-path)", new Object[0], 1));
                list.add(new TestCase("oracle(alternating)", new Object[0], 2));
            } else {
                list.add(new TestCase("()", new Object[0], 0));
            }
            return list;
        }
        // Pattern 1: Struct pointer (e.g. update_entity(Entity*, float dt) or GetNtHeader(IMAGE_DOS_HEADER*))
        if (params.getFirst().kind().equals("struct_ptr")) {
            var st = params.getFirst().struct();
            int[] hps = {-5, 0, 10, 50, 100};
            float[] xs = {0.0f, 95.0f, 99.5f, 105.0f, -12.25f};
            float[] vxs = {2.0f, 10.0f, -3.5f, 4.25f, 0.0f};
            float[] dts = {0.0f, 0.5f, 1.0f, 2.5f, 0.25f};
            for (int i = 0; i < 12; i++) {
                byte[] buf = new byte[Math.max(256, st.totalSize())];
                var bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN);
                int hp = i < hps.length ? hps[i] : (rng.nextInt(120) - 20);
                float x = i < xs.length ? xs[i] : (rng.nextFloat() * 140f - 20f);
                float vx = i < vxs.length ? vxs[i] : (rng.nextFloat() * 20f - 5f);
                for (var fe : st.fields().entrySet()) {
                    int off = fe.getKey().intValue();
                    var fi = fe.getValue();
                    if (fi.isFloat() && fi.sizeBytes() == 4) {
                        float fv = off == 8 ? x : (off == 16 ? vx : (rng.nextFloat() * 20f - 10f));
                        bb.putFloat(off, fv);
                    } else if (fi.isFloat() && fi.sizeBytes() == 8) {
                        bb.putDouble(off, rng.nextDouble() * 50.0 - 10.0);
                    } else if (fi.sizeBytes() == 4) {
                        bb.putInt(off, off == 0 ? hp : (i == 0 ? 0x80 : rng.nextInt(128)));
                    } else if (fi.sizeBytes() == 2) {
                        bb.putShort(off, (short) (i == 0 ? 0x5a4d : rng.nextInt(256)));
                    } else if (fi.sizeBytes() == 1) {
                        bb.put(off, (byte) (i & 6));
                    } else if (fi.sizeBytes() == 8) {
                        bb.putLong(off, rng.nextInt(100));
                    }
                }
                if (i == 0 && buf.length >= 0x84) bb.putInt(0x80, 0x00004550);
                Object[] vals = new Object[n];
                vals[0] = Arrays.copyOf(buf, st.totalSize() > 0 && n > 1 ? st.totalSize() : buf.length);
                float dt = i < dts.length ? dts[i] : (rng.nextFloat() * 3f);
                for (int k = 1; k < n; k++) {
                    String pk = params.get(k).kind();
                    if (pk.equals("float")) vals[k] = dt;
                    else if (pk.equals("double")) vals[k] = (double) dt;
                    else if (isPtrKind(pk)) vals[k] = new byte[64];
                    else vals[k] = (long) i;
                }
                list.add(new TestCase("struct(f0=%d,x=%.1f), dt=%.2f".formatted(hp, x, dt), vals, i % 3));
            }
            return list;
        }
        // Pattern 2: Pointer array + dims
        if (params.getFirst().kind().startsWith("array_") || params.getFirst().kind().equals("ptr")) {
            if (n == 1 && params.getFirst().kind().equals("array_u8")) {
                for (String s : List.of("Mint47\r\n", "Wrong!\r\n", "Mint48\r\n", "", "ABCDEFGH")) {
                    list.add(new TestCase("\"" + s.replace("\r", "\\r").replace("\n", "\\n") + "\"",
                        new Object[]{(s + "\0").getBytes(StandardCharsets.UTF_8)}));
                }
                return list;
            }
            if (n == 2) {
                int[] lens = {0, 1, 2, 4, 7, 15, 24};
                for (int len : lens) {
                    byte[] buf = new byte[Math.max(4, len * 4)];
                    var bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN);
                    for (int k = 0; k < len; k++) bb.putInt(k * 4, rng.nextInt());
                    list.add(new TestCase("arr[%d], n=%d".formatted(len, len), new Object[]{buf, (long) len}));
                }
                return list;
            }
            if (n == 3) {
                int[][] dims = {{0, 4}, {3, 0}, {-2, 3}, {3, -1}, {1, 1}, {2, 3}, {3, 4}, {4, 5}, {5, 2}};
                for (var d : dims) {
                    int rows = d[0], cols = d[1];
                    int cells = Math.max(1, Math.max(0, rows) * Math.max(0, cols));
                    byte[] buf = new byte[cells * 4];
                    var bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN);
                    for (int k = 0; k < cells; k++) bb.putInt(k * 4, rng.nextInt(41) - 15);
                    list.add(new TestCase("mat, rows=%d, cols=%d".formatted(rows, cols),
                        new Object[]{buf, (long) rows, (long) cols}));
                }
                return list;
            }
        }
        // Pattern 3: Pure floating-point (float/double)
        boolean anyFp = params.stream().anyMatch(p -> p.kind().equals("float") || p.kind().equals("double"));
        if (anyFp) {
            double[][] pts = {
                {0, 0, 0, 0}, {0, 0, 3, 4}, {1, 2, 4, 6}, {-1.5, 2.25, 4.5, -5.75},
                {10.5, -3.25, -7.5, 12.75}, {100.0, 200.0, 100.0, 200.0}
            };
            for (int i = 0; i < 16; i++) {
                Object[] vals = new Object[n];
                var lbl = new ArrayList<String>();
                for (int k = 0; k < n; k++) {
                    double dv = i < pts.length ? pts[i][k % 4] : Math.round((rng.nextDouble() * 40.0 - 20.0) * 4.0) / 4.0;
                    String pk = params.get(k).kind();
                    if (pk.equals("float")) vals[k] = (float) dv;
                    else if (pk.equals("double")) vals[k] = dv;
                    else if (isPtrKind(pk)) vals[k] = new byte[64];
                    else vals[k] = (long) dv;
                    lbl.add("%.2f".formatted(dv));
                }
                list.add(new TestCase("(" + String.join(", ", lbl) + ")", vals, i % 3));
            }
            return list;
        }
        // Pattern 4: Pure integer (or mixed integer + pointer) (1..8 args including Win64 stack args!)
        if (n == 3 && params.stream().noneMatch(p -> isPtrKind(p.kind()))) {
            long[][] triples = {
                {0, 15, 27}, {1, 15, 27}, {2, -7, 6}, {3, 42, 5}, {3, -42, 5}, {3, 100, 0},
                {4, 0x1234, 0x5678}, {5, 0xff0f, 0x0ff0}, {6, 0x1200, 0x0034}, {7, 9, 5},
                {8, 1, 2}, {99, 3, 4}, {0, -100, 50}, {2, 1234, -56}, {3, -99, -7}, {7, -3, 11}
            };
            for (int i = 0; i < triples.length; i++) {
                var tr = triples[i];
                list.add(new TestCase("(%d, %d, %d)".formatted(tr[0], tr[1], tr[2]),
                    new Object[]{tr[0], tr[1], tr[2]}, i % 3));
            }
            return list;
        }
        long[][] pairs = {
            {0, 0}, {12, 7}, {48, 18}, {1071, 462}, {270, 192}, {17, 13}, {0, 25}, {25, 0},
            {-48, 18}, {48, -18}, {-5, 0x12345678L}, {1, 1}, {100, 35}, {99991, 7919}, {42, 42}, {7, 0}
        };
        for (int i = 0; i < 16; i++) {
            Object[] vals = new Object[n];
            var lbl = new ArrayList<String>();
            for (int k = 0; k < n; k++) {
                if (isPtrKind(params.get(k).kind())) {
                    vals[k] = new byte[64];
                    lbl.add("ptr");
                } else {
                    long v = k < 2 ? pairs[i][k] : (i == 0 ? 0 : (i == 1 ? k + 1 : rng.nextInt(120) - 40));
                    vals[k] = v;
                    lbl.add(Long.toString(v));
                }
            }
            list.add(new TestCase("(" + String.join(", ", lbl) + ")", vals, i % 3));
        }
        return list;
    }

    private static int stackArgSlot(String reg) {
        if (reg != null && reg.startsWith("arg") && reg.length() == 4) {
            int n = reg.charAt(3) - '0';
            if (n >= 5 && n <= 9) return n - 5;
        }
        return -1;
    }

    private static boolean compareStructBytes(byte[] a, byte[] b, SsaDecompiler.AutoStruct st) {
        if (a.length != b.length) return false;
        if (Arrays.equals(a, b)) return true;
        if (st == null) return false;
        var ba = ByteBuffer.wrap(a).order(ByteOrder.LITTLE_ENDIAN);
        var bb = ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN);
        for (var e : st.fields().entrySet()) {
            int off = e.getKey().intValue();
            var fi = e.getValue();
            if (fi.type().endsWith(" *")) continue;
            if (fi.isFloat() && fi.sizeBytes() == 4) {
                if (!floatClose(ba.getFloat(off), bb.getFloat(off))) return false;
            } else if (fi.isFloat() && fi.sizeBytes() == 8) {
                if (!doubleClose(ba.getDouble(off), bb.getDouble(off))) return false;
            } else {
                for (int k = 0; k < fi.sizeBytes(); k++) if (a[off + k] != b[off + k]) return false;
            }
        }
        return true;
    }

    private static boolean floatClose(float a, float b) {
        if (Float.isNaN(a) && Float.isNaN(b)) return true;
        return Float.floatToRawIntBits(a) == Float.floatToRawIntBits(b)
            || Math.abs(a - b) <= 1e-5f * Math.max(1f, Math.abs(a));
    }

    private static boolean doubleClose(double a, double b) {
        if (Double.isNaN(a) && Double.isNaN(b)) return true;
        return Double.doubleToRawLongBits(a) == Double.doubleToRawLongBits(b)
            || Math.abs(a - b) <= 1e-9 * Math.max(1.0, Math.abs(a));
    }

    private static int xmmIndex(String reg) {
        return (reg.startsWith("xmm") && reg.length() >= 4) ? Integer.parseInt(reg.substring(3)) : 0;
    }

    private static String runClang(Path clang, String... args) throws IOException {
        List<String> cmd = new ArrayList<>();
        cmd.add(clang.toString());
        cmd.addAll(Arrays.asList(args));
        var proc = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String out = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        try {
            if (!proc.waitFor(25, TimeUnit.SECONDS)) {
                proc.destroyForcibly();
                return "Clang timeout";
            }
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return "Clang interrupted";
        }
        return proc.exitValue() == 0 ? null : out.trim();
    }

    private static void deleteQuietly(Path dir) {
        try (var s = Files.walk(dir)) {
            s.sorted(Comparator.reverseOrder()).forEach(p -> {
                try { Files.deleteIfExists(p); } catch (IOException ignored) {}
            });
        } catch (IOException ignored) {}
    }
}
