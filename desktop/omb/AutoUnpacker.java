package omb;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.*;
import java.util.*;
import java.util.function.Consumer;

/**
 * Dynamic Guard-Page OEP Auto-Unpacker + Built-in Scylla IAT Rebuilder.
 *
 * SECURITY: Always invokes WinDebugger on the host OS; UI callers MUST gate behind SafetyGuard.confirmDynamic!
 * Workflow:
 *  1. Launches target PE64 under WinDebugger (entry BP stop)
 *  2. Identifies target `.text` code section and arms `PAGE_GUARD` execution trap
 *  3. Continues until `STATUS_GUARD_PAGE_VIOLATION` triggers inside `.text` (OEP reached!)
 *  4. Dumps live main module from memory, realigns raw section offsets, patches `AddressOfEntryPoint = OEP`,
 *     rebuilds PE Import Directory via IatRebuilder, and writes `<name>.unpacked.exe`
 */
final class AutoUnpacker {
    record UnpackResult(Path outputFile, long oepRva, int dllCount, int apiCount, String summary) {}

    private AutoUnpacker() {}

    static UnpackResult unpack(Path exe, Path outputFile, Consumer<String> log) throws IOException {
        Consumer<String> out = log != null ? log : s -> {};
        Image staticImg = Image.open(exe);
        if (staticImg.format() != Image.Format.PE || staticImg.bits() != 64) {
            throw new IOException(I18n.t("자동 언패커는 현재 PE32+(x64) 실행 파일을 지원합니다.", "Auto-unpacker currently supports PE32+ (x64) executables only."));
        }
        Image.SectionInfo textSec = null;
        for (var s : staticImg.sections()) {
            if (s.name().equalsIgnoreCase(".text")) { textSec = s; break; }
        }
        if (textSec == null) {
            for (var s : staticImg.sections()) if (s.executable()) { textSec = s; break; }
        }
        if (textSec == null) throw new IOException(I18n.t("실행 가능한 대상 코드 섹션을 찾을 수 없습니다.", "No executable target code section found."));

        WinDebugger dbg = new WinDebugger(out);
        try {
            out.accept(I18n.t("1/5 디버거 시작: ", "1/5 Launching under debugger: ") + exe.getFileName());
            var ev = dbg.launch(exe, "", true);
            if (!dbg.isStopped()) throw new IOException(I18n.t("초기 진입점 정지 실패: ", "Failed to stop at initial entry point: ") + ev.detail());

            long base = dbg.imageBase();
            long textStart = base + textSec.rva();
            long textEnd = textStart + Math.max(textSec.virtualSize(), textSec.rawSize());
            long oepVa = dbg.entryVa();

            if (oepVa < textStart || oepVa >= textEnd) {
                out.accept(I18n.t("2/5 EP(0x%X)가 %s 밖 -> PAGE_GUARD OEP 트랩 설정 (0x%X..0x%X)",
                    "2/5 EP (0x%X) outside %s -> arming PAGE_GUARD OEP trap (0x%X..0x%X)")
                    .formatted(oepVa, textSec.name(), textStart, textEnd));
                dbg.setPageGuard(textStart, textEnd - textStart);
                for (int tries = 0; tries < 64; tries++) {
                    var stepEv = dbg.continueRun(12_000);
                    if ("EXIT_PROCESS".equals(stepEv.kind()) || "TIMEOUT".equals(stepEv.kind())) {
                        throw new IOException(I18n.t("OEP 도달 전 프로세스 종료/타임아웃: ", "Process exited or timed out before reaching OEP: ") + stepEv.detail());
                    }
                    var regs = dbg.readRegs();
                    if (regs.rip() >= textStart && regs.rip() < textEnd) {
                        oepVa = regs.rip();
                        out.accept(I18n.t("3/5 OEP 포착 완료! VA=0x%X (RVA=0x%X)", "3/5 OEP captured! VA=0x%X (RVA=0x%X)").formatted(oepVa, oepVa - base));
                        break;
                    }
                    // Rearm guard page if a data read triggered it before execution jumped in
                    if ("GUARD_PAGE".equals(stepEv.kind())) {
                        try { dbg.setPageGuard(textStart, textEnd - textStart); } catch (IOException ignored) {}
                    }
                }
            } else {
                out.accept(I18n.t("2/5 EP가 이미 %s 내부 (0x%X) — 현재 메모리 이미지 덤프 진행",
                    "2/5 EP already inside %s (0x%X) — dumping current memory image").formatted(textSec.name(), oepVa));
            }

            long oepRva = oepVa - base;
            var mods = WinProcess.listModules(dbg.pid());
            if (mods.isEmpty()) throw new IOException(I18n.t("메인 모듈 조회 실패", "Failed to query main module."));
            var mainMod = mods.getFirst();

            out.accept(I18n.t("4/5 라이브 메모리 덤프 및 OEP 헤더 복원 (%,d B)...", "4/5 Dumping live memory & restoring OEP headers (%,d B)...").formatted(mainMod.size()));
            byte[] mem = dbg.readMemory(mainMod.baseVa(), mainMod.size());
            WinProcess.fixDumpedPeHeaders(mem, mainMod.baseVa());
            patchEntryPoint(mem, (int) oepRva);

            out.accept(I18n.t("5/5 내장 Scylla IAT 스캔 및 Import Directory 재구축...", "5/5 Scanning resolved IAT & rebuilding PE Import Directory..."));
            var liveExports = IatRebuilder.collectLiveExports(dbg.pid());
            var rebuilt = IatRebuilder.rebuild(mem, liveExports);

            Files.write(outputFile, rebuilt.rebuiltPe());
            String summary = I18n.t("언패킹 완료: OEP RVA=0x%X | 복구 DLL %d개 · API %d개 | 저장: %s",
                "Unpack complete: OEP RVA=0x%X | Rebuilt %d DLL(s), %d API(s) | Saved: %s")
                .formatted(oepRva, rebuilt.dllCount(), rebuilt.apiCount(), outputFile.getFileName());
            out.accept(summary);
            return new UnpackResult(outputFile, oepRva, rebuilt.dllCount(), rebuilt.apiCount(), summary);
        } finally {
            dbg.shutdown();
        }
    }

    private static void patchEntryPoint(byte[] pe, int oepRva) {
        if (pe.length < 0x100) return;
        var bb = ByteBuffer.wrap(pe).order(ByteOrder.LITTLE_ENDIAN);
        int peOff = bb.getInt(0x3C);
        if (peOff > 0 && peOff + 44 <= pe.length) {
            bb.putInt(peOff + 40, oepRva); // OptionalHeader.AddressOfEntryPoint
        }
    }
}
