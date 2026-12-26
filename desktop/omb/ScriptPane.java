package omb;

import java.awt.*;
import java.util.*;
import java.util.List;
import java.util.regex.Pattern;
import javax.swing.*;
import static omb.Style.*;

/** Built-in interactive scripting, batch automation, and static emulation console (Ctrl+Shift+P). */
final class ScriptPane {
    final JPanel view = border(4);
    final JTextArea output = new JTextArea();
    final JTextArea script = new JTextArea(4, 60);
    private final Studio ui;

    ScriptPane(Studio ui) {
        this.ui = ui;
        output.setEditable(false);
        output.setFont(MONO);
        output.setBackground(surface);
        output.setForeground(ink);
        pad(output, 8, 10);

        script.setFont(MONO);
        script.setBackground(bg);
        script.setForeground(ink);
        pad(script, 6, 8);
        script.setText("help");

        var bar = border(6);
        bar.add(text(I18n.t("OMB Script, Java 25 & Python 3 Console  (Ctrl+Enter 명령 실행 · Java/Python 풀 스크립팅 지원)",
            "OMB Script, Java 25 & Python 3 Console  (Ctrl+Enter CLI · full Java 25 & Python 3 scripting)"), BODY, muted));
        bar.add(row(
            button(I18n.t("명령 실행", "Run CLI"), I18n.t("OMB 배치 명령 실행 (Ctrl+Enter)", "Run OMB CLI batch commands (Ctrl+Enter)"), this::runScript),
            button(I18n.t("Java 25 실행", "Run Java 25"), I18n.t("편집기 코드를 내장 Java 25 컴파일러로 즉시 실행 (omb/out 주입)", "Compile & execute editor code in-process with Java 25 (OmbApi omb)"), this::runJavaScript),
            button(I18n.t("Python 3 실행", "Run Python 3"), I18n.t("로컬 Python 3 + 127.0.0.1 브리지로 실행", "Execute editor code via Python 3 + loopback bridge"), this::runPythonScript),
            button(I18n.t("Java 예제", "Java Ex"), I18n.t("Java 25 스크립트 템플릿 삽입", "Insert Java 25 script template"), () -> script.setText(ScriptRunner.defaultJavaTemplate())),
            button(I18n.t("Py 예제", "Py Ex"), I18n.t("Python 3 스크립트 템플릿 삽입", "Insert Python 3 script template"), () -> script.setText(ScriptRunner.defaultPythonTemplate())),
            button(I18n.t("도움말", "Help"), I18n.t("명령 목록 출력", "Show command list"), () -> executeLine("help")),
            button(I18n.t("지우기", "Clear"), I18n.t("출력 초기화", "Clear output"), () -> output.setText(""))), BorderLayout.EAST);
        pad(bar, 4, 8);

        var bottom = border(4);
        bottom.add(bar, BorderLayout.NORTH);
        bottom.add(scroll(script));
        script.registerKeyboardAction(e -> runScript(), KeyStroke.getKeyStroke("control ENTER"), JComponent.WHEN_FOCUSED);

        view.add(split(JSplitPane.VERTICAL_SPLIT, scroll(output), bottom, 430));
        append("OhMyBinary Script & Static Emulation Console. Type `help` + Ctrl+Enter.\n");
    }

    void zoom(int size) {
        output.setFont(MONO.deriveFont((float) size));
        script.setFont(MONO.deriveFont((float) size));
    }

    void open() {
        ui.tabs.setSelectedComponent(view);
        script.requestFocusInWindow();
    }

    void runJavaScript() {
        if (ui.data == null) { append(I18n.t("열린 바이너리가 없습니다.\n", "No binary is currently open.\n")); return; }
        String code = script.getText();
        append("=== [Java 25 Script] compiling & executing ===\n");
        new SwingWorker<ScriptRunner.RunResult, Void>() {
            @Override protected ScriptRunner.RunResult doInBackground() {
                return ScriptRunner.runJava(ui.data, code, 20);
            }
            @Override protected void done() {
                try {
                    var res = get();
                    if (!res.output().isEmpty()) append(res.output() + (res.output().endsWith("\n") ? "" : "\n"));
                    if (!res.ok()) append("[Java Script ERROR] " + res.error() + "\n");
                    else append("[Java 25 OK in " + res.elapsedMs() + " ms]\n");
                    ui.viewRevision++;
                    ui.filterRows();
                    ui.pseudo.invalidate();
                    ui.syncedPseudo.invalidate();
                    ui.detail();
                } catch (Exception ex) { append("[Error] " + ex.getMessage() + "\n"); }
            }
        }.execute();
    }

    void runPythonScript() {
        if (ui.data == null) { append(I18n.t("열린 바이너리가 없습니다.\n", "No binary is currently open.\n")); return; }
        String code = script.getText();
        append("=== [Python 3 Bridge] executing ===\n");
        new SwingWorker<ScriptRunner.RunResult, Void>() {
            @Override protected ScriptRunner.RunResult doInBackground() {
                return ScriptRunner.runPython(ui.data, code, 20);
            }
            @Override protected void done() {
                try {
                    var res = get();
                    if (!res.output().isEmpty()) append(res.output() + (res.output().endsWith("\n") ? "" : "\n"));
                    if (!res.ok()) append("[Python Bridge ERROR] " + res.error() + "\n");
                    else append("[Python 3 OK in " + res.elapsedMs() + " ms]\n");
                    ui.viewRevision++;
                    ui.filterRows();
                    ui.pseudo.invalidate();
                    ui.syncedPseudo.invalidate();
                    ui.detail();
                } catch (Exception ex) { append("[Error] " + ex.getMessage() + "\n"); }
            }
        }.execute();
    }

    void runScript() {
        for (String raw : script.getText().split("\\R")) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//")) continue;
            append("> " + line + "\n");
            executeLine(line);
        }
    }

    String executeLine(String line) {
        if (ui.data == null) {
            append(I18n.t("열린 바이너리가 없습니다.\n", "No binary is currently open.\n"));
            return "";
        }
        var buf = new StringBuilder();
        try {
            List<String> toks = tokenize(line);
            if (toks.isEmpty()) return "";
            String cmd = toks.getFirst().toLowerCase(Locale.ROOT);
            switch (cmd) {
                case "help" -> buf.append(I18n.isEnglish() ? """
                    Commands:
                      info                              Binary / sections / PDB / RTTI VTable summary
                      funcs [filter]                    List functions matching filter
                      aob <bytes with ??>               Binary-wide AOB byte search (e.g. aob 80 39 ?? 75)
                      sig <rva>                         Generate unique AOB signature at RVA
                      xrefs <rva>                       Show incoming/outgoing code & data Xrefs
                      disasm <rva> [limit]              Disassemble instructions starting at RVA
                      ssa <rva> | llvm <rva> | c <rva>  Print optimized SSA / LLVM IR / standard C
                      ssac <rva>                        Print optimized SSA-C99 pseudocode
                      verify <rva>                      Verify C99 via Clang -O2 bit-exact differential test
                      mba <expr>                        Simplify MBA expression (e.g. mba (x^y)+2*(x&y))
                      flirt                             List FLIRT library signature matches
                      procs [filter]                    List live Windows processes (Win32 FFM)
                      read <rva> <len>                  Hex + ASCII memory dump
                      xor <rva> <len> <keyhex>          XOR decode preview over range
                      rename <rva> <name>               Rename function at RVA
                      comment <rva> <text...>           Set inline comment
                      sigtype <rva> <C prototype...>    Set function prototype & propagate types (Y)
                      ltype <rva> <slot> <C type...>    Retype local stack variable (Shift+Y)
                      callsig <rva> <C func-ptr...>     Force call-site prototype cast (Alt+Y)
                      stack <rva>                       Show recovered stack frame layout
                      enum <hex>                        Lookup built-in Windows/C enum flags (M)
                      load_til [all|win32|ntdll|...]    Load built-in Type Library (TIL)
                      import_header <path.h>            Import structs/unions/enums/typedefs from C header
                      define_struct <struct ...>        Define custom C struct/union
                      define_enum <enum ...>            Define custom C enum
                      propagate_types                   Run whole-program interprocedural type propagation
                      patch_asm <rva> <intel asm...>    Inline assemble & apply non-destructive patch
                      make_func <rva>                   Define function at RVA (P)
                      for_funcs <filter> : <cmd>        Batch run command over matching functions ($rva/$name)
                      devirt <rva> [maxSteps]           [Static] Guided Symbolic Deobfuscator
                      vmdevirt <rva> [maxSteps]         [Static] Stack/Threaded VM Devirtualizer
                      recompile_c <rva>                 [Static] Recompile devirtualized C99 via Clang -O2
                      emulate <rva> [rcx="str"|0x1 ...] [Static] Sandboxed x86-64 emulator
                      triage                            FindCrypt + Blazytko 5x + VM/obfuscation + RTTI scan
                      metrics                           Blazytko 5x metrics (CFF, CC, Large-BB, Overlap, 3-Gram, API)
                      cpp_eh [rva]                      MSVC x64 C++ EH (FH3/FH4) unwind metadata & base VTables
                      go_rust                           Go pclntab/Garble/abi.Type & Rust Trait VTables scan
                      partial_cfg <rva>                 Tickling VMP Partial CFG + Reprove Loop-PHI explorer
                      callsites <rva>                   List call sites & SSA-recovered args to target RVA
                      decrypt_strings <rva> <xorHex>    Auto-decrypt XOR strings at all call sites (dedup Set)
                      api_sig <apiName>                 Lookup Win32/ntdll C prototype (Rolf Rolles helper)
                      stl_gen <vector|list|string|wstring|rustvec> [elemType]  Instantiate STL/Rust struct
                      egraph <expr>                     Equality Saturation E-graph + msynth MBA solver
                      bindiff <other_binary_path>       Whole-binary patch diff against another PE/ELF/Mach-O
                      load_flirt <pack.ombflirt|.json>  Load external FLIRT signature pack and rescan
                      gen_flirt <lib|obj|a|dir> <out>   Generate .ombflirt pack from COFF .lib/.obj or ELF .a/.o
                      gen_til <hdr|dir|pdb> <out>       Generate .ombtil Type Library from .h/.hpp dir or .pdb
                      load_til_file <pack.ombtil>       Load external .ombtil Type Library & API prototypes
                      disk_xrefs                        Show exhaustive .ombx disk XREF store stats
                      demangle <symbol>                 Demangle MSVC, Itanium C++, or Rust v0 (_R...) symbol
                    """ : """
                    명령 목록:
                      info                              PE / 섹션 / PDB / RTTI VTable 요약
                      funcs [filter]                    함수 목록 검색
                      aob <bytes with ??>               바이너리 전체 AOB 검색 (예: aob 80 39 ?? 75)
                      sig <rva>                         해당 주소에서 고유 AOB 시그니처 생성
                      xrefs <rva>                       코드/데이터 Xref 조회
                      disasm <rva> [limit]              디스어셈블리 출력
                      ssa <rva> | llvm <rva> | c <rva>  최적화 SSA / LLVM IR / C 의사코드 출력
                      ssac <rva>                        SSA 최적화(MBA 해제 + 구조체/배열) C99 의사코드 출력
                      verify <rva>                      Clang -O2 재컴파일 + 원본 PE 비트 등가성 교차 검증
                      mba <expr>                        SiMBA 진리표 기반 MBA 수식 단순화 (예: mba (x^y)+2*(x&y))
                      flirt                             FLIRT 라이브러리 함수 시그니처 매칭 결과
                      procs [filter]                    실행 중 Windows 프로세스 목록 조회 (Win32 FFM)
                      read <rva> <len>                  메모리 Hex + ASCII 덤프
                      xor <rva> <len> <keyhex>          지정 구간 XOR 복호화 미리보기
                      rename <rva> <name>               함수 이름 변경
                      comment <rva> <text...>           인라인 주석 추가
                      sigtype <rva> <C prototype...>    함수 시그니처 & 타입 전파(Y) 설정
                      ltype <rva> <slot> <C type...>    지역 변수 C 타입 재지정 (Shift+Y)
                      callsig <rva> <C func-ptr...>     호출 지점 시그니처 강제 지정 (Alt+Y)
                      stack <rva>                       함수 스택 프레임 레이아웃 출력
                      enum <hex>                        Windows SDK 표준 Enum/플래그 상수 조회 (M)
                      load_til [all|win32|ntdll|...]    내장 Type Library(TIL) 로드
                      import_header <path.h>            C 헤더(.h/.hpp) 구조체/Enum 일괄 임포트
                      define_struct <struct ...>        사용자 C 구조체 등록
                      define_enum <enum ...>            사용자 C enum 등록
                      propagate_types                   전역 타입 전파 실행
                      patch_asm <rva> <intel asm...>    인라인 어셈블리 패치 적용 (Keypatch)
                      make_func <rva>                   지정 주소에서 함수 생성 (P)
                      for_funcs <filter> : <cmd>        일치 함수 전체에 배치 명령 실행 ($rva 치환)
                      devirt <rva> [maxSteps]           [정적/안전] Guided Symbolic 디옵퓨스케이트
                      vmdevirt <rva> [maxSteps]         [정적/안전] VM 디버추얼라이저
                      recompile_c <rva>                 [정적/안전] 복원 C99 Clang -O2 네이티브 컴파일
                      emulate <rva> [rcx="str"|0x1 ...] [정적/안전] 샌드박스 x86-64 정적 에뮬레이션 실행
                      triage                            FindCrypt + Blazytko 5종 + 난독화 + RTTI 전체 스캔
                      metrics                           Blazytko 5종 지표 (CFF, CC, 대형BB, Overlap, 3-Gram, API)
                      cpp_eh [rva]                      MSVC x64 C++ EH (FH3/FH4) 언와인드·기반 VTable 조회
                      go_rust                           Go pclntab/Garble/abi.Type 및 Rust Trait VTable 스캔
                      partial_cfg <rva>                 Tickling VMP Partial CFG + Reprove 루프 PHI 탐색
                      callsites <rva>                   대상 함수 호출 지점 및 SSA 상수 인자 추출
                      decrypt_strings <rva> <xorHex>    모든 호출 지점 XOR 문자열 자동 복호화(중복 방지 Set)
                      api_sig <apiName>                 Win32/ntdll C API 시그니처 조회
                      stl_gen <vector|list|string|wstring|rustvec> [elemType]  STL/Rust 구조체 자동 생성
                      egraph <expr>                     E-graph Equality Saturation + msynth 비선형 MBA 해제
                      bindiff <other_binary_path>       다른 PE/ELF/Mach-O와 전체 바이너리 패치 Diff
                      load_flirt <pack.ombflirt|.json>  외부 FLIRT 시그니처 팩 로드 및 재스캔
                      gen_flirt <lib|obj|a|dir> <out>   .lib/.obj/.a/.o에서 .ombflirt 시그니처 팩 자동 생성
                      gen_til <hdr|dir|pdb> <out>       .h 폴더 또는 .pdb에서 .ombtil 타입 라이브러리 생성
                      load_til_file <pack.ombtil>       외부 .ombtil 타입 라이브러리 및 API 로드
                      disk_xrefs                        디스크 기반 전수 XREF(.ombx) 상태 조회
                      demangle <symbol>                 MSVC / Itanium C++ / Rust v0 (_R...) 심볼 디맹글
                    """);
                case "info" -> {
                    var img = ui.image;
                    buf.append("%s (PE%d, Base=0x%X, Entry=0x%X, %d sections, %d functions, %d RTTI VTables)\n"
                        .formatted(img.name(), img.bits(), img.base(), img.entry(), img.sections().size(),
                            img.ranges().stream().filter(Image.Range::isFunction).count(), ui.data.vtables.size()));
                    if (ui.data.symbols.pe.pdbPath != null) buf.append("PDB: ").append(ui.data.symbols.pe.pdbPath).append('\n');
                }
                case "funcs" -> {
                    String f = toks.size() > 1 ? toks.get(1).toLowerCase(Locale.ROOT) : "";
                    int n = 0;
                    for (var r : ui.data.ordered) {
                        if (!r.isFunction()) continue;
                        String name = ui.data.symbols.name(r.start());
                        if (f.isEmpty() || name.toLowerCase(Locale.ROOT).contains(f)) {
                            buf.append("%08X  %6d B  %s\n".formatted(r.start(), r.size(), name));
                            if (++n >= 80) { buf.append(I18n.t("... (80건 표시)\n", "... (showing 80)\n")); break; }
                        }
                    }
                }
                case "aob" -> {
                    String pat = String.join(" ", toks.subList(1, toks.size()));
                    var hits = SearchPane.searchAob(ui.data, pat);
                    buf.append("AOB hits: ").append(hits.size()).append('\n');
                    for (int i = 0; i < Math.min(30, hits.size()); i++) {
                        var h = hits.get(i);
                        buf.append("  %08X  %-24s  %s\n".formatted(h.rva(), h.where(), h.detail()));
                    }
                }
                case "sig" -> {
                    long rva = parseRva(toks.get(1));
                    var r = ui.image.at(rva);
                    if (r == null) throw new IllegalArgumentException(I18n.t("코드 범위 밖 RVA", "RVA outside code ranges"));
                    var listing = Listing.decode(ui.image, r);
                    int idx = 0;
                    for (int i = 0; i < listing.rows().size(); i++) if (listing.rows().get(i).rva() == rva) { idx = i; break; }
                    var sig = SigMaker.makeUnique(ui.data, listing, idx);
                    buf.append("SIG (%dB, matches=%d): %s\n".formatted(sig.byteCount(), sig.matchCount(), sig.idaPattern()));
                }
                case "xrefs" -> {
                    long rva = parseRva(toks.get(1));
                    var in = ui.data.incomingOrDataRefs(rva);
                    var out = ui.data.outgoingRefs(rva);
                    buf.append("Incoming (%d):\n".formatted(in.size()));
                    for (var ref : in) buf.append("  <- %08X  %-5s  %s\n".formatted(ref.from(), ref.kind(), ui.data.describe(ref.from())));
                    buf.append("Outgoing (%d):\n".formatted(out.size()));
                    for (var ref : out) buf.append("  -> %08X  %-5s  %s\n".formatted(ref.to(), ref.kind(), ui.data.describe(ref.to())));
                }
                case "disasm" -> {
                    long rva = parseRva(toks.get(1));
                    int limit = toks.size() > 2 ? Integer.parseInt(toks.get(2)) : 40;
                    var r = ui.image.at(rva);
                    if (r == null) throw new IllegalArgumentException(I18n.t("코드 범위 밖 RVA", "RVA outside code ranges"));
                    var rows = Listing.decode(ui.image, r).rows();
                    int printed = 0;
                    for (var l : rows) {
                        if (l.rva() < rva) continue;
                        buf.append("%08X  %-24s  %s %s\n".formatted(l.rva(), l.bytes(), l.op(), ui.data.symbols.operand(l)));
                        if (++printed >= limit) break;
                    }
                }
                case "ssa", "llvm", "c", "ssac" -> {
                    long rva = parseRva(toks.get(1));
                    var r = ui.image.at(rva);
                    if (r == null) throw new IllegalArgumentException(I18n.t("코드 범위 밖 RVA", "RVA outside code ranges"));
                    var flow = Flow.build(Listing.decode(ui.image, r), ui.image);
                    if (cmd.equals("c")) {
                        var res = new FunctionC(ui.image, flow, ui.data.symbols, ui.data.book.localsFor(r.start()),
                            ui.data.book.formats, ui.data.book.structOffsets, ui.data.book.comments,
                            ui.data.types, ui.data.book.signatures.get(r.start())).emit();
                        for (var row : res.rows()) buf.append(row.text()).append('\n');
                    } else if (cmd.equals("ssac")) {
                        var res = SsaDecompiler.emit(ui.image, flow, ui.data.symbols, ui.data.book.localsFor(r.start()),
                            ui.data.book.formats, ui.data.book.comments, ui.data.types, ui.data.book.signatures.get(r.start()));
                        for (var row : res.rows()) buf.append(row.text()).append('\n');
                    } else {
                        var ssa = FunctionSsa.build(ui.image, flow, ui.data.symbols, ui.data.book.localsFor(r.start()));
                        buf.append(cmd.equals("llvm") ? ssa.llvmIr : ssa.afterDump);
                    }
                }
                case "verify" -> {
                    long rva = parseRva(toks.get(1));
                    var r = ui.image.at(rva);
                    if (r == null) throw new IllegalArgumentException(I18n.t("코드 범위 밖 RVA", "RVA outside code ranges"));
                    var flow = Flow.build(Listing.decode(ui.image, r), ui.image);
                    var rep = EquivalenceVerifier.verify(ui.image, flow, ui.data.symbols, ui.data.book.localsFor(r.start()),
                        ui.data.book.formats, ui.data.book.comments, ui.data.types, ui.data.book.signatures.get(r.start()));
                    buf.append("[").append(rep.badge()).append("]\n").append(rep.details()).append('\n');
                }
                case "mba" -> {
                    String expr = line.substring(line.indexOf(' ') + 1).trim();
                    buf.append(expr).append("  ==>  ").append(MbaSolver.simplifyExpression(expr)).append('\n');
                }
                case "flirt" -> {
                    buf.append("FLIRT matches: ").append(ui.data.flirtHits.size()).append('\n');
                    for (var h : ui.data.flirtHits) {
                        buf.append("  %08X  %-28s  [%s]\n".formatted(h.rva(), h.name(), h.category()));
                    }
                }
                case "procs" -> {
                    String f = toks.size() > 1 ? toks.get(1).toLowerCase(Locale.ROOT) : "";
                    var procs = WinProcess.listProcesses();
                    int n = 0;
                    for (var p : procs) {
                        if (f.isEmpty() || p.name().toLowerCase(Locale.ROOT).contains(f)) {
                            buf.append("  PID %-6d  %3d thr  %s\n".formatted(p.pid(), p.threads(), p.name()));
                            if (++n >= 40) { buf.append(I18n.t("... (40건 표시)\n", "... (showing 40)\n")); break; }
                        }
                    }
                }
                case "read", "xor" -> {
                    long rva = parseRva(toks.get(1));
                    int len = Math.clamp(Integer.decode(toks.get(2)), 1, 1024);
                    int raw = ui.image.rawOffset(rva, len);
                    if (raw < 0) throw new IllegalArgumentException(I18n.t("매핑 범위 밖 RVA", "RVA outside mapped file sections"));
                    byte[] slice = Arrays.copyOfRange(ui.image.data(), raw, raw + len);
                    if (cmd.equals("xor")) {
                        byte[] key = HexFormat.of().parseHex(toks.get(3).replaceAll("\\s+", ""));
                        buf.append(SigMaker.xorPreview(slice, key)).append('\n');
                    } else {
                        buf.append("HEX:   ").append(HexFormat.ofDelimiter(" ").formatHex(slice)).append('\n');
                        var asc = new StringBuilder();
                        for (byte b : slice) asc.append(b >= 32 && b < 127 ? (char) b : '.');
                        buf.append("ASCII: \"").append(asc).append("\"\n");
                    }
                }
                case "rename" -> {
                    long rva = parseRva(toks.get(1));
                    ui.data.symbols.rename(rva, toks.get(2));
                    ui.viewRevision++;
                    ui.filterRows();
                    ui.detail();
                    ui.travel.save(false);
                    buf.append("Renamed 0x%08X -> %s\n".formatted(rva, toks.get(2)));
                }
                case "comment" -> {
                    long rva = parseRva(toks.get(1));
                    String note = String.join(" ", toks.subList(2, toks.size()));
                    ui.notes.put(rva, note);
                    buf.append("Commented 0x%08X: %s\n".formatted(rva, note));
                }
                case "sigtype" -> {
                    long rva = parseRva(toks.get(1));
                    String sig = String.join(" ", toks.subList(2, toks.size()));
                    ui.data.book.signatures.put(rva, sig);
                    int prop = TypePropagator.propagateWholeProgram(ui.data);
                    ui.viewRevision++;
                    ui.pseudo.invalidate();
                    ui.syncedPseudo.invalidate();
                    ui.detail();
                    ui.travel.save(false);
                    buf.append("Set signature at 0x%08X: %s (propagated %d)\n".formatted(rva, sig, prop));
                }
                case "ltype" -> {
                    long rva = parseRva(toks.get(1));
                    String slot = toks.get(2);
                    String ty = String.join(" ", toks.subList(3, toks.size()));
                    ui.data.book.localType(rva, slot, ty);
                    ui.viewRevision++;
                    ui.pseudo.invalidate();
                    ui.syncedPseudo.invalidate();
                    ui.detail();
                    ui.travel.save(false);
                    buf.append("Set local type %s @ 0x%08X -> %s\n".formatted(slot, rva, ty));
                }
                case "stack" -> {
                    long rva = parseRva(toks.get(1));
                    var r = ui.image.at(rva);
                    if (r == null) throw new IllegalArgumentException(I18n.t("코드 범위 밖 RVA", "RVA outside code ranges"));
                    var flow = ui.data.flow(r);
                    var slots = SsaDecompiler.analyzeStackFrame(ui.image, flow, ui.data.symbols,
                        ui.data.book.localsFor(r.start()), ui.data.book.localTypesFor(r.start()),
                        ui.data.types, ui.data.book.signatures.get(r.start()));
                    buf.append("Stack frame (%d slots):\n".formatted(slots.size()));
                    for (var s : slots) {
                        buf.append("  %-8s  %-12s  %-16s  %-18s  %dB\n".formatted(
                            s.offset() < 0 ? "-0x" + Long.toHexString(-s.offset()) : "+0x" + Long.toHexString(s.offset()),
                            s.canonicalName(), s.displayName(), s.cType(), s.sizeBytes()));
                    }
                }
                case "enum" -> {
                    Long v = DisplayFormat.parseNumber(toks.get(1));
                    if (v == null) throw new IllegalArgumentException(I18n.t("숫자를 입력하세요 (예: enum 0x40)", "Enter a number (e.g. enum 0x40)"));
                    var hits = ui.data.types.matchingEnums(v);
                    buf.append("Enum matches for 0x%X (%d):\n".formatted(v, hits.size()));
                    for (String h : hits) buf.append("  ").append(h).append('\n');
                }
                case "define_struct" -> {
                    String defSrc = line.substring(line.indexOf(' ') + 1).trim();
                    var sd = ui.data.types.define(defSrc);
                    ui.data.book.customStructs.put(sd.name(), sd.source());
                    ui.typesPane.refresh();
                    buf.append("Defined struct %s (%d bytes, %d fields)\n".formatted(sd.name(), sd.totalSize(), sd.fields().size()));
                }
                case "define_enum" -> {
                    String defSrc = line.substring(line.indexOf(' ') + 1).trim();
                    var ed = ui.data.types.defineEnum(defSrc);
                    buf.append("Defined enum %s (%d constants)\n".formatted(ed.name(), ed.values().size()));
                }
                case "import_header" -> {
                    String hdrPath = line.substring(line.indexOf(' ') + 1).trim().replace("\"", "");
                    var res = ui.data.types.importHeaderFile(java.nio.file.Path.of(hdrPath));
                    for (String nm : res.names()) {
                        var sd = ui.data.types.structs.get(nm);
                        if (sd != null) ui.data.book.customStructs.put(sd.name(), sd.source());
                        var ed = ui.data.types.enums.get(nm);
                        if (ed != null) ui.data.book.customEnums.put(ed.name(), ed.source());
                    }
                    int prop = TypePropagator.propagateWholeProgram(ui.data);
                    ui.typesPane.refresh();
                    ui.pseudo.invalidate();
                    ui.syncedPseudo.invalidate();
                    buf.append("Imported header %s: structs=%d enums=%d typedefs=%d defines=%d (propagated %d)\n"
                        .formatted(hdrPath, res.structs(), res.enums(), res.typedefs(), res.defines(), prop));
                }
                case "propagate_types" -> {
                    int prop = TypePropagator.propagateWholeProgram(ui.data);
                    ui.viewRevision++;
                    ui.pseudo.invalidate();
                    ui.syncedPseudo.invalidate();
                    ui.detail();
                    buf.append("Whole-program type propagation complete: %d slots/functions updated\n".formatted(prop));
                }
                case "patch_asm" -> {
                    long rva = parseRva(toks.get(1));
                    String asmText = String.join(" ", toks.subList(2, toks.size()));
                    var res = InlineAssembler.assemble(asmText, rva, 0);
                    int n = ui.hex.applyPatch(rva, res.paddedBytes());
                    buf.append("Patched 0x%08X (%d B, %s): %s\n".formatted(rva, n, res.method(), res.hexSummary()));
                }
                case "make_func" -> {
                    long rva = parseRva(toks.get(1));
                    ui.defineFunctionAt(rva);
                    buf.append("Defined function at 0x%08X\n".formatted(rva));
                }
                case "for_funcs" -> {
                    int sep = line.indexOf(':');
                    if (sep < 0) throw new IllegalArgumentException(I18n.t("형식: for_funcs <filter> : <cmd with $rva>", "Usage: for_funcs <filter> : <cmd with $rva>"));
                    String flt = line.substring(cmd.length(), sep).trim().toLowerCase(Locale.ROOT);
                    String bodyCmd = line.substring(sep + 1).trim();
                    int ran = 0;
                    for (var r : List.copyOf(ui.data.ordered)) {
                        if (!r.isFunction()) continue;
                        String fn = ui.data.symbols.name(r.start());
                        if (!flt.isEmpty() && !flt.equals("*") && !fn.toLowerCase(Locale.ROOT).contains(flt)) continue;
                        String sub = bodyCmd.replace("$rva", Long.toHexString(r.start())).replace("$name", fn);
                        executeLine(sub);
                        if (++ran >= 64) { buf.append(I18n.t("... (64개 함수 제한)\n", "... (limit 64 functions)\n")); break; }
                    }
                    buf.append("for_funcs completed: %d functions\n".formatted(ran));
                }
                case "devirt" -> {
                    long rva = parseRva(toks.get(1));
                    int steps = toks.size() > 2 ? Integer.parseInt(toks.get(2)) : 64_000;
                    var rep = SymbolicDevirt.analyze(ui.image, ui.data.symbols, rva, steps);
                    buf.append(rep.summaryText());
                }
                case "vmdevirt" -> {
                    long rva = parseRva(toks.get(1));
                    int steps = toks.size() > 2 ? Integer.parseInt(toks.get(2)) : 64_000;
                    var rep = VmDevirt.devirtualize(ui.image, ui.data.symbols, rva, steps);
                    buf.append(rep.summaryText());
                }
                case "load_til" -> {
                    String preset = toks.size() > 1 ? toks.get(1) : "all";
                    var res = ui.data.types.loadTil(preset);
                    for (String nm : res.names()) {
                        var sd = ui.data.types.structs.get(nm);
                        if (sd != null) ui.data.book.customStructs.put(sd.name(), sd.source());
                        var ed = ui.data.types.enums.get(nm);
                        if (ed != null) ui.data.book.customEnums.put(ed.name(), ed.source());
                    }
                    ui.typesPane.refresh();
                    ui.viewRevision++;
                    ui.pseudo.invalidate();
                    ui.detail();
                    buf.append("TIL [%s] loaded: structs/unions=%d, enums=%d\n".formatted(preset, res.structs(), res.enums()));
                }
                case "callsig" -> {
                    long rva = parseRva(toks.get(1));
                    String proto = line.substring(line.indexOf(toks.get(1)) + toks.get(1).length()).strip();
                    if (proto.isEmpty()) ui.data.book.callSignatures.remove(rva);
                    else ui.data.book.callSignatures.put(rva, proto);
                    ui.viewRevision++;
                    ui.pseudo.invalidate();
                    ui.syncedPseudo.invalidate();
                    ui.detail();
                    buf.append("Call-site prototype @ 0x%08X = %s\n".formatted(rva, proto.isEmpty() ? "(cleared)" : proto));
                }
                case "recompile_c" -> {
                    long rva = parseRva(toks.get(1));
                    var r = ui.image.at(rva);
                    var rep = VmDevirt.devirtualize(ui.image, ui.data.symbols, rva);
                    var patched = RecompilePatcher.compileCtoPatch(rep.recoveredC99(), r != null ? r.size() : 0);
                    buf.append(patched.summary()).append('\n');
                }
                case "emulate" -> {
                    long rva = parseRva(toks.get(1));
                    var emu = new Emulator(ui.image);
                    for (int i = 2; i < toks.size(); i++) {
                        String arg = toks.get(i);
                        int eq = arg.indexOf('=');
                        if (eq <= 0) continue;
                        String reg = arg.substring(0, eq).trim();
                        String val = arg.substring(eq + 1).trim();
                        if (val.startsWith("\"") && val.endsWith("\"") && val.length() >= 2) {
                            String unesc = val.substring(1, val.length() - 1)
                                .replace("\\r", "\r").replace("\\n", "\n").replace("\\t", "\t");
                            emu.setReg(reg, emu.allocString(unesc));
                        } else {
                            Long num = DisplayFormat.parseNumber(val);
                            if (num != null) emu.setReg(reg, num);
                        }
                    }
                    var res = emu.run(rva, 10_000);
                    buf.append("Emulation %s in %d steps (%s)\n".formatted(res.returned() ? "RETURNED" : "HALTED", res.steps(), res.reason()));
                    buf.append("  RAX = 0x%X (%d)\n".formatted(res.rax(), res.rax()));
                    buf.append("  RCX = 0x%X   RDX = 0x%X   R8 = 0x%X   R9 = 0x%X\n"
                        .formatted(res.regs().get("rcx"), res.regs().get("rdx"), res.regs().get("r8"), res.regs().get("r9")));
                    if (!emu.envProbeWarnings().isEmpty()) {
                        buf.append("  [ENV_PROBES] ").append(String.join(", ", emu.envProbeWarnings())).append('\n');
                    }
                }
                case "triage" -> {
                    var findings = Triage.scan(ui.data);
                    buf.append("Triage findings: ").append(findings.size()).append('\n');
                    for (int i = 0; i < Math.min(40, findings.size()); i++) {
                        var f = findings.get(i);
                        buf.append("  %08X  [%-14s]  %-32s  %s\n".formatted(f.rva(), f.category(), f.name(), f.detail()));
                    }
                }
                case "metrics" -> {
                    var mr = Triage.analyzeMetrics(ui.data);
                    buf.append("Blazytko 5x: CFF=%d | CC=%d | LargeBB=%d | Overlap=%d | 3-Gram=%d | TopAPI=%d | ApiHashPairs=%d\n"
                        .formatted(mr.flattened().size(), mr.topComplex().size(), mr.topLargeBb().size(),
                            mr.overlapping().size(), mr.uncommonCode().size(), mr.topApiCallers().size(), mr.apiHashSuspects().size()));
                    for (var m : mr.flattened().stream().limit(10).toList())
                        buf.append("  [CFF]    %08X  %-24s  flat=%.2f bb=%d cc=%d\n".formatted(m.rva(), m.name(), m.flatteningScore(), m.blocks(), m.cc()));
                    for (var m : mr.uncommonCode().stream().limit(10).toList())
                        buf.append("  [3GRAM]  %08X  %-24s  uncommon=%.0f%% insns=%d exit=%s\n".formatted(m.rva(), m.name(), m.uncommon3Gram() * 100.0, m.insns(), m.exitMnemonic()));
                    for (var m : mr.topApiCallers().stream().limit(10).toList())
                        buf.append("  [API]    %08X  %-24s  callers=%d\n".formatted(m.rva(), m.name(), m.uniqueCallers()));
                    for (var s : mr.apiHashSuspects()) buf.append("  [HASH]   ").append(s).append('\n');
                }
                case "cpp_eh" -> {
                    if (toks.size() > 1) {
                        long rva = parseRva(toks.get(1));
                        var eh = CppEhParser.parseForFunction(ui.image, ui.data.symbols, ui.data.vtables, rva);
                        buf.append(eh == null ? "No MSVC C++ EH metadata @ 0x%08X\n".formatted(rva)
                            : String.join("\n", CppEhParser.formatBannerAndDetails(eh, true)) + "\n");
                    } else {
                        var map = ui.data.cppEh != null ? ui.data.cppEh : CppEhParser.scanAll(ui.image, ui.data.symbols, ui.data.vtables);
                        buf.append("MSVC C++ EH functions: ").append(map.size()).append('\n');
                        int n = 0;
                        for (var eh : map.values()) {
                            buf.append("  %08X  FH%d  states=%d  tries=%d  baseVTables=%d\n".formatted(
                                eh.funcRva(), eh.version(), eh.maxState(), eh.tryBlocks().size(), eh.baseVtableRvas().size()));
                            if (++n >= 30) break;
                        }
                    }
                }
                case "go_rust" -> {
                    var rep = ui.data.goRust != null ? ui.data.goRust : GoRustMetadata.scan(ui.image, ui.data.symbols, ui.data.vtables);
                    buf.append(GoRustMetadata.formatReport(rep)).append('\n');
                }
                case "partial_cfg" -> {
                    long rva = parseRva(toks.get(1));
                    var pr = VmDevirt.explorePartialCfgWithReprove(ui.image, rva, 128);
                    buf.append("Partial CFG + Reprove @ 0x%08X: blocks=%d edges=%d backEdges=%d reprove=%d phiHeaders=%d\n"
                        .formatted(rva, pr.blocksExplored(), pr.edgesFound(), pr.backEdges(), pr.reproveRounds(), pr.phiHeadersCreated()));
                    for (var br : pr.slicedBranches()) buf.append("  [slicePc] ").append(br).append('\n');
                }
                case "callsites", "decrypt_strings" -> {
                    long tgt = parseRva(toks.get(1));
                    int xorKey = cmd.equals("decrypt_strings") && toks.size() > 2
                        ? Integer.parseInt(toks.get(2).replaceFirst("^0[xX]", ""), 16) & 0xff : -1;
                    Set<Long> alreadyDecrypted = new HashSet<>(); // Blazytko dedup Set preventing double-decryption!
                    Set<Long> callers = new LinkedHashSet<>();
                    for (var ref : ui.data.incomingRefs(tgt)) {
                        if ("call".equals(ref.kind())) {
                            var sr = ui.image.at(ref.from());
                            if (sr != null) callers.add(sr.start());
                        }
                    }
                    buf.append("Callers of 0x%08X (%d unique):\n".formatted(tgt, callers.size()));
                    int decCount = 0;
                    for (long cRva : callers) {
                        var cr = ui.image.at(cRva);
                        if (cr == null || cr.size() > 65536) continue;
                        var ssa = FunctionSsa.build(ui.image, ui.data.flow(cr), ui.data.symbols, ui.data.book.localsFor(cRva));
                        for (var inst : ssa.all) {
                            if (inst.dead || (inst.kind != FunctionSsa.Kind.CALL && inst.kind != FunctionSsa.Kind.TAIL_CALL)) continue;
                            if (inst.imm != tgt) continue;
                            List<String> argList = new ArrayList<>();
                            for (int a : inst.args) {
                                var n = ssa.all.get(a);
                                if (n.kind == FunctionSsa.Kind.GLOBAL_ADDR) {
                                    argList.add("&g_%08X".formatted(n.imm));
                                    if (xorKey >= 0 && alreadyDecrypted.add(n.imm)) {
                                        int raw = ui.image.rawOffset(n.imm, 1);
                                        if (raw >= 0) {
                                            var dec = new StringBuilder();
                                            for (int p = raw; p < Math.min(ui.image.data().length, raw + 128); p++) {
                                                int ch = (ui.image.data()[p] & 0xff) ^ xorKey;
                                                if (ch == 0) break;
                                                if (ch >= 32 && ch < 127) dec.append((char) ch); else break;
                                            }
                                            if (dec.length() >= 2) {
                                                ui.data.book.comment(inst.rva, "decrypted: \"" + dec + "\"");
                                                decCount++;
                                                buf.append("  [DECRYPT @%08X] g_%08X -> \"%s\"\n".formatted(inst.rva, n.imm, dec));
                                            }
                                        }
                                    }
                                } else if (n.kind == FunctionSsa.Kind.CONST) argList.add("0x" + Long.toHexString(n.imm));
                                else argList.add("v" + a);
                            }
                            if (xorKey < 0) buf.append("  @%08X in %s: %s(%s)\n".formatted(inst.rva, ui.data.symbols.name(cRva), ui.data.symbols.name(tgt), String.join(", ", argList)));
                        }
                    }
                    if (xorKey >= 0) {
                        ui.viewRevision++; ui.pseudo.invalidate(); ui.detail();
                        buf.append("Annotated %d unique decrypted strings (deduped via already_decrypted Set).\n".formatted(decCount));
                    }
                }
                case "api_sig" -> {
                    String sig = Types.lookupApiSignature(toks.get(1));
                    buf.append(sig != null ? sig + "\n" : "Unknown API prototype: " + toks.get(1) + "\n");
                }
                case "stl_gen" -> {
                    String kind = toks.get(1).toLowerCase(Locale.ROOT);
                    String elem = toks.size() > 2 ? toks.get(2) : "uint64_t";
                    Types.StructDef def = switch (kind) {
                        case "vector" -> ui.data.types.makeMsvcVector(elem, null);
                        case "list" -> ui.data.types.makeMsvcList(elem, null);
                        case "string" -> ui.data.types.makeMsvcString();
                        case "wstring" -> ui.data.types.makeMsvcWString();
                        case "shared_ptr" -> ui.data.types.makeMsvcSharedPtr(elem, null);
                        case "rustvec" -> ui.data.types.makeRustVec(elem, null);
                        default -> throw new IllegalArgumentException("Unknown container kind: " + kind);
                    };
                    ui.data.book.customStructs.put(def.name(), def.source());
                    ui.typesPane.refresh();
                    buf.append("Generated ").append(def.name()).append(" (sizeof=0x").append(Long.toHexString(def.totalSize())).append(" B)\n");
                }
                case "egraph" -> {
                    String expr = line.substring(line.indexOf(toks.getFirst()) + toks.getFirst().length()).strip();
                    buf.append("EGraph+msynth => ").append(EGraphMba.simplifyExpression(expr, 64)).append('\n');
                }
                case "bindiff" -> {
                    String pathArg = line.substring(line.indexOf(toks.getFirst()) + toks.getFirst().length()).strip();
                    if (pathArg.startsWith("\"") && pathArg.endsWith("\"") && pathArg.length() >= 2) {
                        pathArg = pathArg.substring(1, pathArg.length() - 1);
                    }
                    Analysis other = new Analysis(Image.open(java.nio.file.Path.of(pathArg)));
                    var rep = BinaryDiff.compare(ui.data, other);
                    buf.append(rep.formatSummary(50));
                }
                case "load_flirt" -> {
                    String pathArg = line.substring(line.indexOf(toks.getFirst()) + toks.getFirst().length()).strip();
                    if (pathArg.startsWith("\"") && pathArg.endsWith("\"") && pathArg.length() >= 2) {
                        pathArg = pathArg.substring(1, pathArg.length() - 1);
                    }
                    var matcher = new FlirtMatcher();
                    int loaded = matcher.loadFromFile(java.nio.file.Path.of(pathArg));
                    var hits = matcher.scan(ui.image);
                    for (var h : hits) ui.data.symbols.identifySoft(h.rva(), h.name(), "FLIRT: " + h.category());
                    ui.data.flirtHits = hits;
                    ui.viewRevision++; ui.filterRows(); ui.detail();
                    buf.append("Loaded %d custom FLIRT signatures (total %d) -> %d matches.\n"
                        .formatted(loaded, matcher.signatureCount(), hits.size()));
                }
                case "demangle" -> {
                    String rawSym = line.substring(line.indexOf(toks.getFirst()) + toks.getFirst().length()).strip();
                    buf.append(Demangler.demangle(rawSym)).append('\n');
                }
                case "gen_flirt" -> {
                    if (toks.size() < 3) throw new IllegalArgumentException("Usage: gen_flirt <lib|obj|a|dir> <out.ombflirt>");
                    var src = java.nio.file.Path.of(unquote(toks.get(1)));
                    var dst = java.nio.file.Path.of(unquote(toks.get(2)));
                    var res = LibPackGenerator.generateFlirtFromPath(src, dst);
                    buf.append("Generated FLIRT pack: %d sigs (%d objs, %d skipped, %d dedup/collisions) -> %s\n"
                        .formatted(res.signaturesGenerated(), res.objectsParsed(), res.skippedShort(), res.duplicatesDropped(), res.outputFile()));
                }
                case "gen_til" -> {
                    if (toks.size() < 3) throw new IllegalArgumentException("Usage: gen_til <header|dir|pdb> <out.ombtil>");
                    var src = java.nio.file.Path.of(unquote(toks.get(1)));
                    var dst = java.nio.file.Path.of(unquote(toks.get(2)));
                    var res = src.toString().toLowerCase(Locale.ROOT).endsWith(".pdb")
                        ? LibPackGenerator.generateTilFromPdb(src, dst)
                        : LibPackGenerator.generateTilFromHeaders(src, dst);
                    buf.append("Generated .ombtil: %d structs, %d enums, %d typedefs, %d APIs -> %s\n"
                        .formatted(res.structs(), res.enums(), res.typedefs(), res.apiPrototypes(), res.outputFile()));
                }
                case "load_til_file" -> {
                    if (toks.size() < 2) throw new IllegalArgumentException("Usage: load_til_file <pack.ombtil>");
                    var p = java.nio.file.Path.of(unquote(toks.get(1)));
                    var res = LibPackGenerator.loadTilFile(p, ui.data.types);
                    var apis = LibPackGenerator.loadTilApis(p);
                    Types.registerApiPrototypes(apis);
                    ui.typesPane.refresh();
                    ui.viewRevision++; ui.pseudo.invalidate(); ui.detail();
                    buf.append("Loaded .ombtil: %d structs, %d enums, %d typedefs, %d APIs\n"
                        .formatted(res.structs(), res.enums(), res.typedefs(), apis.size()));
                }
                case "disk_xrefs" -> {
                    if (ui.data.isDiskBackedXrefs()) {
                        var s = ui.data.diskXrefs;
                        buf.append("DiskXrefStore (.ombx): %,d total XREFs (in=%,d, out=%,d, data=%,d) | file=%,d B | funcs=%d | complete=%s\n"
                            .formatted(s.totalXrefs(), s.incomingTotal(), s.outgoingTotal(), s.dataIncomingTotal(),
                                s.fileBytes(), s.functionsScanned(), s.isComplete()));
                    } else {
                        buf.append("In-memory XREFs: %,d total (partial=%s). Large binaries (>= 15k funcs or > 32 MB code) auto-use exhaustive .ombx disk store.\n"
                            .formatted(ui.data.xrefCount(), ui.data.partial));
                    }
                }
                default -> buf.append(I18n.t("알 수 없는 명령: ", "Unknown command: ")).append(cmd).append(I18n.t(" (`help` 입력)\n", " (type `help`)\n"));
            }
        } catch (Exception ex) {
            buf.append(I18n.t("오류: ", "Error: ")).append(ex.getMessage()).append('\n');
        }
        String res = buf.toString();
        append(res);
        return res;
    }

    private static String unquote(String s) {
        if (s != null && s.length() >= 2 && s.startsWith("\"") && s.endsWith("\"")) return s.substring(1, s.length() - 1);
        return s;
    }

    private long parseRva(String tok) {
        String s = tok.strip().replaceFirst("^0[xX]", "");
        long v = Long.parseUnsignedLong(s, 16);
        if (ui.image.at(v) == null && ui.image.sectionAt(v) == null && v >= ui.image.base()) return v - ui.image.base();
        return v;
    }

    private static List<String> tokenize(String line) {
        List<String> out = new ArrayList<>();
        var m = Pattern.compile("(?:[A-Za-z_][A-Za-z0-9_]*=)?\"(?:\\\\.|[^\"])*\"|\\S+").matcher(line);
        while (m.find()) out.add(m.group());
        return out;
    }

    private void append(String text) {
        output.append(text);
        output.setCaretPosition(output.getDocument().getLength());
    }
}
