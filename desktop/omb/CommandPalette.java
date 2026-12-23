package omb;

import java.awt.*;
import java.awt.event.KeyAdapter;
import java.awt.event.KeyEvent;
import java.util.List;
import java.util.Locale;
import javax.swing.*;
import static omb.Style.*;

/** VS Code / Binary Ninja style Command Palette (Ctrl+K / F1): instant feature discovery + keyboard execution. */
final class CommandPalette {
    record Action(String name, String category, String shortcut, String description, Runnable run) {}

    private CommandPalette() {}

    static void open(Studio ui) {
        List<Action> all = List.of(
            new Action(I18n.t("이전 화면으로 (전체 뒤로)", "Navigate Back (Global)"), I18n.t("탐색", "Nav"), "Alt+Left / Mouse4 / Esc",
                I18n.t("방금 보던 탭·함수·주소 화면으로 돌아가기", "Return to the previous tab, function, and address"), () -> ui.travel.step(true)),
            new Action(I18n.t("다음 화면으로 (전체 앞으로)", "Navigate Forward (Global)"), I18n.t("탐색", "Nav"), "Alt+Right / Mouse5",
                I18n.t("뒤로 가기 직전에 보던 화면으로 다시 이동", "Go forward to the next location in global history"), () -> ui.travel.step(false)),
            new Action(I18n.t("현재 탭 이전 위치 (탭별 뒤로)", "Tab Back"), I18n.t("탐색", "Nav"), "Alt+Shift+Left",
                I18n.t("현재 탭을 유지한 채 이전 함수/주소 기록으로 복귀", "Go back within the current tab's navigation history"), () -> ui.travel.stepTab(true)),
            new Action(I18n.t("현재 탭 다음 위치 (탭별 앞으로)", "Tab Forward"), I18n.t("탐색", "Nav"), "Alt+Shift+Right",
                I18n.t("현재 탭을 유지한 채 다음 함수/주소 기록으로 이동", "Go forward within the current tab's navigation history"), () -> ui.travel.stepTab(false)),
            new Action(I18n.t("Clang -O2 차등 재컴파일 등가성 검증", "Verify C99 via Clang -O2 Differential"), I18n.t("검증", "Verify"), "Pseudocode",
                I18n.t("복원 C99를 Clang -O2로 재컴파일해 원본 PE와 비트 단위 계산 결과를 자동 비교", "Recompile lifted C99 with Clang -O2 and compare bit-exact outputs against original native code"), () -> {
                ui.tabs.setSelectedComponent(ui.pseudo.view);
                ui.pseudo.verifyBtn.doClick(0);
            }),
            new Action(I18n.t("C 동기화 분할 보기 전환", "Toggle Synced Split C View"), I18n.t("보기", "View"), "Ctrl+\\",
                I18n.t("Disassembly/Graph 옆에 C 의사코드를 실시간 동기화로 나란히 표시", "Show synchronized C pseudocode side-by-side with Disassembly/Graph"), () -> ui.splitToggle.doClick(0)),
            new Action(I18n.t("그래프 / 디스어셈블리 전환", "Toggle Graph / Disassembly"), I18n.t("보기", "View"), "Space",
                I18n.t("현재 함수의 제어 흐름 그래프(CFG)와 선형 어셈블리를 전환", "Switch between Control-Flow Graph and linear disassembly"), ui.chrome::toggle),
            new Action(I18n.t("C 의사코드 열기", "Open C Pseudocode"), I18n.t("분석", "Analyze"), "F5",
                I18n.t("현재 함수의 구조화된 C 의사코드 탭으로 이동", "Jump to structured C99 pseudocode for the current function"), () -> ui.tabs.setSelectedComponent(ui.pseudo.view)),
            new Action(I18n.t("함수 타입 / 시그니처 지정 (타입 전파)", "Set Function Type / Signature"), I18n.t("타입", "Type"), "Y",
                I18n.t("예: int check(const char* input) 지정 시 input[i] / player->hp 자동 전파", "Set C prototype (e.g. int check(const char* input)) to propagate arg types"), ui::setFunctionType),
            new Action(I18n.t("지역 변수 타입 변경 (Retype)", "Retype Local Variable"), I18n.t("타입", "Type"), "Shift+Y",
                I18n.t("스택 지역 변수의 C 타입을 재지정하고 C 의사코드에 즉시 반영", "Override a local stack variable's C type"), ui::retypeLocal),
            new Action(I18n.t("호출 지점 시그니처 강제 지정 (간접 호출 캐스트)", "Force Call-Site Signature"), I18n.t("타입", "Type"), "Alt+Y",
                I18n.t("간접 호출(v259(...))에 함수 포인터 타입 캐스트 강제 적용", "Apply an explicit function-pointer prototype cast at an indirect call site"), ui::setCallSiteSignature),
            new Action(I18n.t("상수 → 문자('M') 리터럴 변환", "Constant -> Char ('M') Literal"), I18n.t("표기", "Format"), "R",
                I18n.t("0x4d, 0x746e694d 같은 상수를 'M', 'Mint' 문자 리터럴로 토글", "Toggle numeric immediate between hex and ASCII char literal"), () -> ui.toggleFormatCurrent("char")),
            new Action(I18n.t("상수 16진 / 10진 전환", "Constant Hex / Decimal"), I18n.t("표기", "Format"), "H",
                I18n.t("선택한 명령어의 숫자 상수를 16진수/10진수로 토글", "Toggle immediate radix between hexadecimal and signed decimal"), () -> ui.toggleFormatCurrent("dec")),
            new Action(I18n.t("상수 → 표준 Enum / 플래그 치환", "Apply Standard Enum / Flag"), I18n.t("표기", "Format"), "M",
                I18n.t("0x40 -> PAGE_EXECUTE_READWRITE 같은 표준 상수/Enum으로 치환", "Replace numeric constant with matching Windows/C enum flag"), ui::applyEnumConstant),
            new Action(I18n.t("구조체 오프셋 적용", "Apply Struct Offset"), I18n.t("타입", "Type"), "T",
                I18n.t("[rcx + 0x10] 메모리 오프셋을 PEB.ImageBaseAddress 등 구조체 필드로 표시", "Resolve [reg + disp] displacement as a struct field (e.g. PEB.ImageBaseAddress)"), ui::applyStructOffset),
            new Action(I18n.t("지역 변수 이름 변경", "Rename Local Variable"), I18n.t("주석", "Edit"), "N",
                I18n.t("스택 슬롯(local_XX)에 의미 있는 변수명 부여 (자동 저장)", "Assign a semantic name to a local stack variable"), ui::renameLocal),
            new Action(I18n.t("함수 이름 변경", "Rename Function"), I18n.t("주석", "Edit"), "F2",
                I18n.t("현재 함수의 이름 변경 (빈 값은 자동 이름 복원)", "Rename current function (blank restores automatic name)"), () -> {
                if (ui.current == null) return;
                String name = JOptionPane.showInputDialog(ui.frame,
                    I18n.t("함수 이름 (빈 값은 자동 이름 복원)", "Function name (blank restores automatic name)"), ui.title.getText());
                if (name != null) { try { ui.rename(name.strip()); } catch (IllegalArgumentException ex) { ui.status.setText(ex.getMessage()); } }
            }),
            new Action(I18n.t("커서 위치 함수 생성 (Make Function)", "Make Function at Cursor"), I18n.t("편집", "Edit"), "P",
                I18n.t("현재 커서 RVA부터 도달 가능한 코드로 새 함수 생성", "Define a new function starting at the current cursor RVA"), ui::makeFunctionAtCursor),
            new Action(I18n.t("어셈블리 인라인 패치 (Keypatch)", "Inline Assemble Patch (Keypatch)"), I18n.t("도구", "Tool"), "Ctrl+Alt+K",
                I18n.t("x86-64 명령어를 어셈블해 비파괴 바이트 패치로 적용", "Assemble x86-64 instruction and apply as a non-destructive patch"), ui::patchAsmAtCursor),
            new Action(I18n.t("인라인 주석 편집", "Edit Inline Comment"), I18n.t("주석", "Edit"), "; / Ctrl+;",
                I18n.t("현재 주소에 주석을 달아 Disassembly·Graph·C 코드에 바로 표시", "Add or edit a comment visible in Disassembly, Graph, and Pseudocode"), () -> ui.notes.edit(ui.notes.address())),
            new Action(I18n.t("북마크 추가 / 해제", "Toggle Bookmark"), I18n.t("주석", "Edit"), "Ctrl+B",
                I18n.t("현재 주소를 북마크 목록(Notes)에 고정", "Pin or unpin the current address in the Notes tab"), ui.notes::toggle),
            new Action(I18n.t("고유 AOB 시그니처 생성 (Sigmaker)", "Make Unique AOB Signature (Sigmaker)"), I18n.t("도구", "Tool"), "Ctrl+Alt+S",
                I18n.t("분기/RIP 변위를 ?? 마스킹해 바이너리 내 1건 일치 시그니처 복사", "Generate wildcarded AOB byte pattern unique in the binary"), () -> ui.makeSignature(
                ui.tabs.getSelectedComponent() == ui.graph.view ? ui.graph.selectedAddresses() : ui.inspector.selectedAddresses())),
            new Action(I18n.t("IR / SSA & LLVM IR · 정적 에뮬레이션", "IR / SSA, LLVM IR & Static Emulation"), I18n.t("분석", "Analyze"), "Tab 3",
                I18n.t("CFG+SSA 최적화(MBA/XOR 축약), LLVM IR, 샌드박스 에뮬레이션 및 Clang 재컴파일", "Inspect CFG+SSA optimization, LLVM IR, static symbolic deobfuscation, and emulation"), () -> ui.tabs.setSelectedIndex(2)),
            new Action(I18n.t("바이너리 전체 검색 (AOB / 명령 / 상수)", "Search Binary (AOB / Insn / Imm)"), I18n.t("검색", "Search"), "Ctrl+Shift+F",
                I18n.t("와일드카드 바이트 패턴(??), 명령어, 숫자/'문자' 상수 전체 검색", "Search wildcard AOB bytes, instructions, or immediate/char constants"), ui.search::open),
            new Action(I18n.t("문자열 목록 (Strings)", "Strings Browser"), I18n.t("검색", "Search"), "Shift+F12",
                I18n.t("추출된 ASCII / UTF-16LE 문자열과 코드 참조(Xref) 탐색", "Browse extracted ASCII / UTF-16LE strings and code Xrefs"), () -> ui.browser.open(0)),
            new Action(I18n.t("임포트 API 목록 (Imports)", "Imports Browser"), I18n.t("검색", "Search"), "Ctrl+I",
                I18n.t("PE Import/Delay-load/Ordinal API 목록과 호출 위치 탐색", "Browse imported APIs, ordinals, and call-site Xrefs"), () -> ui.browser.open(1)),
            new Action(I18n.t("암호화·난독화·RTTI 트리아지 (FindCrypt)", "Crypto / Obfuscation / RTTI Triage"), I18n.t("분석", "Analyze"), "Ctrl+Shift+T",
                I18n.t("AES/SHA/SplitMix64 상수, VM 난독화 패턴, C++ RTTI VTable 스캔", "Scan AES/SHA/CRC/Murmur constants, VM patterns, and C++ RTTI VTables"), () -> ui.tabs.setSelectedComponent(ui.triage.view)),
            new Action(I18n.t("로컬 C 구조체 / 타입 편집기", "Local C Struct / Type Editor"), I18n.t("타입", "Type"), "Shift+F1",
                I18n.t("Windows 내장 구조체 조회 및 사용자 C struct 정의", "Inspect built-in Windows types and define custom C structs"), () -> ui.tabs.setSelectedComponent(ui.typesPane.view)),
            new Action(I18n.t("Hex / 섹션 / 비파괴 바이트 패치", "Hex / Sections / Byte Patcher"), I18n.t("도구", "Tool"), "Ctrl+Shift+H",
                I18n.t("섹션 엔트로피·Hex 덤프 확인 및 원본 유지 바이트 패치/저장", "Inspect section entropy, Hex/ASCII dump, and non-destructive byte patches"), () -> ui.tabs.setSelectedComponent(ui.hex.view)),
            new Action(I18n.t("스크립트 / 정적 에뮬레이션 콘솔", "Script / Emulation Console"), I18n.t("도구", "Tool"), "Ctrl+Shift+P",
                I18n.t("배치 자동화 명령(aob/xor/rename/emulate 등) 실행 콘솔", "Run batch automation and sandboxed x86-64 emulation commands"), ui.scriptPane::open),
            new Action(I18n.t("Call Graph (시각적 호출 관계 그래프)", "Call Graph (Caller / Callee 2D)"), I18n.t("분석", "Analyze"), "Ctrl+Shift+G",
                I18n.t("Caller / Callee 2단계 호출 그래프를 2D 캔버스로 탐색 (더블클릭 이동)", "Interactive 2-hop Caller/Callee graph (double-click to jump)"), ui::showCallGraph),
            new Action(I18n.t("네이티브 x64 라이브 디버거 / GDB Remote", "Native x64 Live Debugger / GDB Remote"), I18n.t("동적", "Dynamic"), "Ctrl+Shift+D",
                I18n.t("Windows FFM 디버거, HWBP, 자동 언팩, GDB RSP 원격 연결 [동적 실행 주의]", "Windows FFM live debugger, HWBP, auto-unpacker, and GDB RSP client [Dynamic]"), () -> ui.tabs.setSelectedComponent(ui.debugger.view)),
            new Action(I18n.t("라이브 프로세스 검사 / 모듈 메모리 덤프", "Live Process Inspector / Module Dumper"), I18n.t("동적", "Dynamic"), "Ctrl+Shift+A",
                I18n.t("실행 중 Windows 프로세스의 모듈·VAD 조회 및 PE 보정 덤프 후 즉시 분석", "Inspect live process modules/VADs and dump PE images from memory [Dynamic]"), () -> ProcessPane.open(ui)),
            new Action(I18n.t("프로젝트 DB 내보내기 (.ombdb)", "Export Project DB (.ombdb)"), I18n.t("파일", "File"), "File",
                I18n.t("심볼·주석·구조체·시그니처·블록 태그를 압축 바이너리 DB로 내보내기", "Export symbols, comments, structs, signatures, and tags to .ombdb"), ui::exportProjectDb),
            new Action(I18n.t("프로젝트 DB 가져오기 (.ombdb)", "Import Project DB (.ombdb)"), I18n.t("파일", "File"), "File",
                I18n.t("저장된 .ombdb 프로젝트 스냅샷을 현재 바이너리에 즉시 복원", "Restore a saved .ombdb snapshot onto the active binary"), ui::importProjectDb),
            new Action(I18n.t("PDB 심볼 파일 로드", "Load PDB Symbols / Types"), I18n.t("심볼", "Symbols"), "File",
                I18n.t("Windows .pdb(MSF 7.0) 심볼을 불러와 함수/전역 이름 자동 복원", "Load Windows .pdb (MSF 7.0) symbols and TPI structs"), ui::loadPdb),
            new Action(I18n.t("두 함수 / 외부 PE 비교 (Diff)", "Function / Binary Diff"), I18n.t("분석", "Analyze"), "Tab 2",
                I18n.t("현재 파일 내 두 범위 또는 외부 PE 파일의 함수와 비교", "Diff two functions locally or against an external binary"), () -> ui.tabs.setSelectedIndex(1)),
            new Action(I18n.t("다크 / 라이트 테마 전환", "Toggle Dark / Light Theme"), I18n.t("보기", "View"), "View",
                I18n.t("화면 색상 테마를 즉시 전환", "Switch between dark and light UI themes"), ui::theme),
            new Action(I18n.t("언어 전환 (한국어 / English)", "Switch Language (English / Korean)"), I18n.t("보기", "View"), "View",
                I18n.t("UI 표시 언어를 영어 / 한국어로 전환", "Switch UI display language between English and Korean"), ui::toggleLanguage)
        );

        var dialog = new JDialog(ui.frame, I18n.t("명령 팔레트 · 기능 안내 (Ctrl+K)", "Command Palette (Ctrl+K)"), true);
        dialog.setSize(780, 480);
        dialog.setLocationRelativeTo(ui.frame);
        var root = border(6);
        pad(root, 8, 8);

        var table = grid(
            new String[]{I18n.t("기능", "Command"), I18n.t("분류", "Category"), I18n.t("단축키", "Shortcut"), I18n.t("설명", "Description")},
            new int[]{230, 68, 112, 350});
        var filtered = new java.util.concurrent.atomic.AtomicReference<List<Action>>(all);

        Runnable[] updater = new Runnable[1];
        var input = search(I18n.t(
            "기능 이름, 설명, 단축키 검색 (예: 문자, aob, struct, pdb, 에뮬, 분할)...",
            "Search commands, shortcuts, or descriptions (e.g. char, aob, struct, pdb, debug, split)..."), () -> updater[0].run());
        input.setFont(BODY.deriveFont(14f));
        pad(input, 6, 8);

        updater[0] = () -> {
            String q = input.getText().strip().toLowerCase(Locale.ROOT);
            var list = all.stream().filter(a -> q.isEmpty()
                || a.name().toLowerCase(Locale.ROOT).contains(q)
                || a.category().toLowerCase(Locale.ROOT).contains(q)
                || a.shortcut().toLowerCase(Locale.ROOT).contains(q)
                || a.description().toLowerCase(Locale.ROOT).contains(q)).toList();
            filtered.set(list);
            fill(table, list.stream().map(a -> new Object[]{a.name(), a.category(), a.shortcut(), a.description()})
                .toArray(Object[][]::new));
            if (!list.isEmpty()) focus(table, 0);
        };
        updater[0].run();

        Runnable execute = () -> {
            int row = table.getSelectedRow();
            var list = filtered.get();
            if (row < 0 || row >= list.size()) return;
            var act = list.get(row);
            dialog.dispose();
            SwingUtilities.invokeLater(act.run());
        };

        input.addKeyListener(new KeyAdapter() {
            @Override public void keyPressed(KeyEvent e) {
                int count = table.getRowCount();
                if (e.getKeyCode() == KeyEvent.VK_DOWN && count > 0) {
                    focus(table, (table.getSelectedRow() + 1) % count);
                    e.consume();
                } else if (e.getKeyCode() == KeyEvent.VK_UP && count > 0) {
                    focus(table, (table.getSelectedRow() - 1 + count) % count);
                    e.consume();
                } else if (e.getKeyCode() == KeyEvent.VK_ENTER) {
                    execute.run();
                    e.consume();
                } else if (e.getKeyCode() == KeyEvent.VK_ESCAPE) {
                    dialog.dispose();
                }
            }
        });
        jump(table, execute);
        dialog.getRootPane().registerKeyboardAction(e -> dialog.dispose(),
            KeyStroke.getKeyStroke("ESCAPE"), JComponent.WHEN_IN_FOCUSED_WINDOW);

        root.add(input, BorderLayout.NORTH);
        root.add(scroll(table), BorderLayout.CENTER);
        root.add(text(I18n.t(
            "↑/↓ 이동 · Enter 실행 · Esc 닫기  |  각 탭에 마우스를 올리면 역할 설명이 표시됩니다.",
            "Up/Down Navigate · Enter Run · Esc Close  |  Hover any tab for a quick summary."), BODY, muted), BorderLayout.SOUTH);
        dialog.setContentPane(root);
        dialog.setVisible(true);
    }
}
