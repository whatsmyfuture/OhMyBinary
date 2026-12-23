package omb;

import java.awt.*;
import javax.swing.*;
import javax.swing.text.JTextComponent;
import static omb.Style.*;

/** Menu actions and keyboard navigation are shared between the analysis views. */
final class Workspace {
    private final Studio ui;
    Workspace(Studio ui) { this.ui = ui; }

    void layout() {
        var menus = new JMenuBar();
        var file = new JMenu(I18n.t("파일", "File"));
        item(file, I18n.t("열기 (PE / ELF64)...", "Open (PE / ELF64)..."), "control O", () -> ui.open.doClick(0));
        item(file, I18n.t("Raw 바이너리 / 셸코드 열기 (.bin)...", "Open Raw Binary / Shellcode (.bin)..."), "control shift O", () -> FileInput.chooseRaw(ui));
        item(file, I18n.t("라이브 프로세스 검사 / 모듈 덤프 [동적]...", "Live Process Inspector / Dumper [Dynamic]..."), "control shift A", () -> ProcessPane.open(ui));
        item(file, I18n.t("PDB 심볼 로드...", "Load PDB Symbols / Types..."), null, ui::loadPdb);
        file.addSeparator();
        item(file, I18n.t("프로젝트 DB 내보내기 (.ombdb)...", "Export Project DB (.ombdb)..."), null, ui::exportProjectDb);
        item(file, I18n.t("프로젝트 DB 가져오기 (.ombdb)...", "Import Project DB (.ombdb)..."), null, ui::importProjectDb);
        file.addSeparator();
        item(file, I18n.t("XOR 예제", "Built-in XOR Demo"), null, () -> { if (!ui.loading) ui.install(Image.example()); });
        item(file, I18n.t("작업 저장", "Save Workspace"), "control S", () -> ui.travel.save(true));
        item(file, I18n.t("닫기", "Exit"), null, ui.travel::close);

        var edit = new JMenu(I18n.t("편집", "Edit"));
        item(edit, I18n.t("함수 이름 변경", "Rename Function"), "F2", this::rename);
        item(edit, I18n.t("함수 타입 / 시그니처 (타입 전파)", "Set Function Type / Signature"), "Y", ui::setFunctionType);
        item(edit, I18n.t("지역 변수 이름 변경", "Rename Local Variable"), "N", ui::renameLocal);
        item(edit, I18n.t("지역 변수 타입 변경 (Retype)", "Retype Local Variable"), "shift Y", ui::retypeLocal);
        item(edit, I18n.t("호출 지점 시그니처 강제 지정", "Force Call-Site Signature"), "alt Y", ui::setCallSiteSignature);
        edit.addSeparator();
        item(edit, I18n.t("상수 → 문자('A') 토글", "Constant -> Char ('A')"), "R", () -> ui.toggleFormatCurrent("char"));
        item(edit, I18n.t("상수 16진 / 10진 토글", "Constant Hex / Decimal"), "H", () -> ui.toggleFormatCurrent("dec"));
        item(edit, I18n.t("상수 → 표준 Enum / 플래그 치환", "Apply Standard Enum / Flag"), "M", ui::applyEnumConstant);
        item(edit, I18n.t("구조체 오프셋 적용", "Apply Struct Offset"), "T", ui::applyStructOffset);
        edit.addSeparator();
        item(edit, I18n.t("커서 위치 함수 생성 (Make Function)", "Make Function at Cursor"), "P", ui::makeFunctionAtCursor);
        item(edit, I18n.t("함수 시작/끝 경계 수정 (Edit Function)", "Edit Function Bounds"), "alt P", ui::editFunctionBounds);
        item(edit, I18n.t("어셈블리 인라인 패치 (Keypatch)...", "Inline Assemble Patch (Keypatch)..."), "control alt K", ui::patchAsmAtCursor);
        item(edit, I18n.t("주석 편집", "Edit Comment"), "control SEMICOLON", () -> ui.notes.edit(ui.notes.address()));
        item(edit, I18n.t("북마크 전환", "Toggle Bookmark"), "control B", ui.notes::toggle);

        var jump = new JMenu(I18n.t("이동", "Jump"));
        item(jump, I18n.t("이전 화면 (전체)", "Navigate Back (Global)"), "alt LEFT", () -> ui.back.doClick(0));
        item(jump, I18n.t("다음 화면 (전체)", "Navigate Forward (Global)"), "alt RIGHT", () -> ui.forward.doClick(0));
        item(jump, I18n.t("현재 탭 이전 위치", "Tab Back"), "alt shift LEFT", () -> ui.tabBack.doClick(0));
        item(jump, I18n.t("현재 탭 다음 위치", "Tab Forward"), "alt shift RIGHT", () -> ui.tabForward.doClick(0));
        jump.addSeparator();
        item(jump, I18n.t("주소 / 함수 검색", "Jump to Address / Function"), "control G", () -> { ui.filter.requestFocusInWindow(); ui.filter.selectAll(); });
        item(jump, I18n.t("들어오는 참조 (Xrefs)", "Incoming Xrefs"), "alt X", ui.refs::open);
        item(jump, I18n.t("Call Graph 보기", "Show Call Graph"), "control shift G", ui::showCallGraph);
        item(jump, I18n.t("함수 스택 프레임 보기", "Function Stack Frame"), "control shift K", () -> StackFrameDialog.open(ui));
        jump.addSeparator();
        item(jump, I18n.t("진입점 (Entry Point)", "Entry Point"), null, () -> { if (ui.image != null) ui.go(ui.image.entry()); });
        item(jump, "main", null, () -> {
            if (ui.data == null) return;
            if (ui.data.symbols.main < 0) ui.status.setText(I18n.t("main을 식별할 근거가 없습니다.", "No evidence found to identify main."));
            else ui.go(ui.data.symbols.main);
        });

        var searchMenu = new JMenu(I18n.t("검색", "Search"));
        item(searchMenu, I18n.t("바이너리 전체 검색 (AOB/명령/상수)", "Search Binary (AOB / Insn / Imm)"), "control shift F", ui.search::open);
        item(searchMenu, I18n.t("AOB 시그니처 생성 (Sigmaker)", "Make Unique AOB Signature (Sigmaker)"), "control alt S", () -> ui.makeSignature(
            ui.tabs.getSelectedComponent() == ui.graph.view ? ui.graph.selectedAddresses() : ui.inspector.selectedAddresses()));
        item(searchMenu, I18n.t("암호화/난독화 트리아지 (FindCrypt)", "Crypto / Obfuscation Triage (FindCrypt)"), "control shift T", () -> ui.tabs.setSelectedComponent(ui.triage.view));
        searchMenu.addSeparator();
        item(searchMenu, I18n.t("문자열 (Strings)", "Strings"), "shift F12", () -> ui.browser.open(0));
        item(searchMenu, I18n.t("임포트 (Imports)", "Imports"), "control I", () -> ui.browser.open(1));
        item(searchMenu, I18n.t("노트 / 북마크 목록", "Notes & Bookmarks"), "control shift B", () -> ui.tabs.setSelectedComponent(ui.notes.view));
        item(searchMenu, I18n.t("Hex / 섹션 / 패치", "Hex / Sections / Patches"), "control shift H", () -> ui.tabs.setSelectedComponent(ui.hex.view));

        var view = new JMenu(I18n.t("보기", "View"));
        item(view, I18n.t("그래프 / 코드 전환", "Toggle Graph / Disassembly"), null, this::toggle);
        item(view, I18n.t("C 의사코드", "C Pseudocode"), "F5", () -> ui.tabs.setSelectedComponent(ui.pseudo.view));
        item(view, I18n.t("C 동기화 분할 보기 토글", "Toggle Synced Split C"), "control BACK_SLASH", () -> ui.splitToggle.doClick(0));
        item(view, I18n.t("다음 미복원 명령", "Next Unlifted Instruction"), "F8", () -> {
            ui.tabs.setSelectedComponent(ui.pseudo.view); ui.pseudo.next();
        });
        view.addSeparator();
        item(view, I18n.t("로컬 타입 / 구조체 (Local Types)", "Local Types / Structs"), "shift F1", () -> ui.tabs.setSelectedComponent(ui.typesPane.view));
        item(view, I18n.t("스크립트 / 에뮬레이션 콘솔", "Script / Emulation Console"), "control shift P", ui.scriptPane::open);
        item(view, I18n.t("네이티브 x64 라이브 디버거 [동적]", "Native x64 Live Debugger [Dynamic]"), "control shift D", () -> ui.tabs.setSelectedComponent(ui.debugger.view));
        view.addSeparator();
        item(view, I18n.t("확대", "Zoom In"), "control EQUALS", () -> ui.zoom(1));
        item(view, I18n.t("축소", "Zoom Out"), "control MINUS", () -> ui.zoom(-1));
        item(view, I18n.t("그래프 배율 초기화", "Reset Graph Zoom"), null, ui.graph::reset);
        item(view, I18n.t("다크 / 라이트 테마 전환", "Toggle Dark / Light Theme"), null, ui::theme);
        item(view, I18n.t("언어 전환 (한국어 / English)", "Language: English / Korean"), null, ui::toggleLanguage);
        item(view, I18n.t("명령 팔레트 · 기능 안내", "Command Palette"), "control K", () -> CommandPalette.open(ui));

        var plugins = new JMenu(I18n.t("플러그인", "Plugins"));
        rebuildPluginMenu(plugins);

        menus.add(file); menus.add(edit); menus.add(jump); menus.add(searchMenu); menus.add(view); menus.add(plugins);
        menus.add(Box.createHorizontalStrut(6));
        menus.add(ui.open); menus.add(Box.createHorizontalStrut(3));
        menus.add(ui.back); menus.add(Box.createHorizontalStrut(2)); menus.add(ui.forward);
        menus.add(Box.createHorizontalStrut(4));
        menus.add(ui.tabBack); menus.add(Box.createHorizontalStrut(2)); menus.add(ui.tabForward);
        menus.add(Box.createHorizontalStrut(4));
        menus.add(ui.pin); menus.add(Box.createHorizontalStrut(3)); menus.add(ui.splitToggle);
        menus.add(Box.createHorizontalStrut(3));
        menus.add(button(I18n.t("명령  Ctrl+K", "Palette  Ctrl+K"), I18n.t("모든 기능과 단축키를 검색하고 바로 실행 (F1 / Ctrl+K)", "Open Command Palette (F1 / Ctrl+K)"), () -> CommandPalette.open(ui)));
        menus.add(Box.createHorizontalGlue()); menus.add(ui.file); menus.add(Box.createHorizontalStrut(8));
        ui.frame.setJMenuBar(menus);

        var functions = border(3);
        var filter = border(4);
        filter.add(ui.total, BorderLayout.NORTH);
        filter.add(ui.filter);
        filter.add(ui.gaps, BorderLayout.SOUTH);
        pad(filter, 4, 6);
        functions.add(filter, BorderLayout.NORTH);
        functions.add(scroll(ui.ranges));
        functions.setMinimumSize(new Dimension(220, 140));

        var side = split(JSplitPane.VERTICAL_SPLIT, functions, ui.refs.view, 404);
        side.setMinimumSize(new Dimension(218, 300));

        // Single clean scrollable tab row + clear 1-line tooltips for every tab
        ui.tabs.setTabLayoutPolicy(JTabbedPane.SCROLL_TAB_LAYOUT);
        addTab(ui.tabs, "Disassembly", ui.inspector.view, I18n.t(
            "선형 어셈블리 보기 · 하단에 선택한 x86-64 명령어 의미 즉시 표시 (우클릭: AOB/문자/구조체)",
            "Linear disassembly view · live instruction explanation bar (right-click: AOB / char / struct)"));
        addTab(ui.tabs, "Diff", ui.diff.view, I18n.t(
            "현재 파일의 두 함수 비교 또는 외부 PE 파일과 함수 단위 비교",
            "Compare two functions in the current file or against an external PE/ELF/Mach-O binary"));
        addTab(ui.tabs, "IR / SSA", ui.recovery.view, I18n.t(
            "다중 블록 SSA·MBA/XOR 난독화 축약·LLVM IR·정적 심볼릭 해제·정적 에뮬레이션·Clang 재컴파일",
            "Multi-block SSA, MBA/XOR simplification, LLVM IR, static symbolic deobfuscation, emulation & Clang recompile"));
        addTab(ui.tabs, "Graph", ui.graph.view, I18n.t(
            "제어 흐름 그래프(CFG) · 글씨 드래그 선택, 블록 제목 드래그 이동, 배경 드래그 화면 이동 (Space)",
            "Control-Flow Graph (CFG) · drag text to select, drag header to move block, drag background to pan (Space)"));
        addTab(ui.tabs, "Pseudocode  F5", ui.pseudo.view, I18n.t(
            "구조화된 C 의사코드 · Y 함수타입 전파, N 변수명, R 문자('A'), T 구조체 오프셋, ; 주석",
            "Structured C99 pseudocode · Y signature, N rename local, R char literal, T struct offset, ; comment"));
        addTab(ui.tabs, "Notes", ui.notes.view, I18n.t(
            "주석과 북마크 전체 목록 관리 (Ctrl+B / Ctrl+Shift+B)",
            "Manage all inline comments and bookmarks (Ctrl+B / Ctrl+Shift+B)"));
        addTab(ui.tabs, "Strings / Imports", ui.browser.view, I18n.t(
            "추출된 문자열(Shift+F12)과 임포트 API(Ctrl+I) 및 코드 참조 위치",
            "Extracted ASCII/UTF-16 strings (Shift+F12), imported APIs (Ctrl+I), and code cross-references"));
        addTab(ui.tabs, "Hex / Data", ui.hex.view, I18n.t(
            "PE 섹션 엔트로피·Hex/ASCII 덤프·원본 미수정 바이트 패치 및 패치본 저장 (Ctrl+Shift+H)",
            "Section entropy, Hex/ASCII dump, typed data definitions (D/A/*/U), and non-destructive byte patching (Ctrl+Shift+H)"));
        addTab(ui.tabs, "Search", ui.search.view, I18n.t(
            "바이너리 전체 AOB(?? 와일드카드)·명령어·상수/'문자' 검색 (Ctrl+Shift+F)",
            "Binary-wide AOB wildcard (??), instruction mnemonic, and immediate/'char' search (Ctrl+Shift+F)"));
        addTab(ui.tabs, "Crypto / Triage", ui.triage.view, I18n.t(
            "FindCrypt 암호화/해시 상수 + VM/난독화 + C++ RTTI VTable 자동 탐지 (Ctrl+Shift+T)",
            "FindCrypt crypto/hash constants, protector/VM heuristics, and C++ RTTI VTable scanner (Ctrl+Shift+T)"));
        addTab(ui.tabs, "Types", ui.typesPane.view, I18n.t(
            "Windows 내장 구조체·Enum 및 사용자 C struct 정의 · T 구조체 / M 상수 (Shift+F1)",
            "Built-in Windows structs/enums and custom C struct editor · T struct / M enum (Shift+F1)"));
        addTab(ui.tabs, "Script", ui.scriptPane.view, I18n.t(
            "배치 자동화 및 샌드박스 x86-64 정적 에뮬레이션 콘솔 (Ctrl+Shift+P)",
            "Batch automation and sandboxed x86-64 static emulation console (Ctrl+Shift+P)"));
        addTab(ui.tabs, "Debugger", ui.debugger.view, I18n.t(
            "Windows x64 FFM 네이티브 라이브 디버거 · 실행/연결·INT3/HWBP·GDB RSP (Ctrl+Shift+D)",
            "Windows x64 native FFM live debugger & GDB RSP remote client · INT3/HWBP/step/registers (Ctrl+Shift+D)"));

        var body = border(0);
        var heading = border(6);
        heading.setBackground(bg);
        heading.add(ui.title, BorderLayout.WEST);
        heading.add(ui.evidence);
        heading.add(row(button("Call Graph", "Ctrl+Shift+G", ui::showCallGraph), button(I18n.t("이름 변경", "Rename"), "F2", this::rename)), BorderLayout.EAST);
        pad(heading, 3, 8);
        body.add(heading, BorderLayout.NORTH);
        ui.mainSplit = split(JSplitPane.HORIZONTAL_SPLIT, ui.tabs, null, 0);
        ui.mainSplit.setDividerSize(0);
        ui.mainSplit.setResizeWeight(0.58);
        body.add(ui.mainSplit);
        body.add(ui.notes.actions(), BorderLayout.SOUTH);
        ui.frame.add(ui.navBar, BorderLayout.NORTH);
        ui.frame.add(split(JSplitPane.HORIZONTAL_SPLIT, side, body, 296));

        var foot = border(6);
        foot.setBackground(bg);
        ui.indexBar.setStringPainted(true);
        ui.indexBar.setPreferredSize(new Dimension(210, 18));
        ui.indexBar.setVisible(false);
        var footLeft = row(ui.indexBar, ui.status);
        foot.add(footLeft, BorderLayout.CENTER);
        foot.add(text(I18n.t(
            "Ctrl+K 팔레트 | Space 그래프 | M 상수 | Shift+Y 변수타입 | P 함수생성 | Ctrl+Alt+K 패치 | Ctrl+Shift+D 디버거",
            "Ctrl+K Palette | Space Graph | M Enum | Shift+Y Retype | P MakeFunc | Ctrl+Alt+K Patch | Ctrl+Shift+D Debugger"), BODY, muted), BorderLayout.EAST);
        pad(foot, 3, 8);
        ui.frame.add(foot, BorderLayout.SOUTH);

        ui.key("control K", () -> CommandPalette.open(ui));
        ui.key("F1", () -> CommandPalette.open(ui));
        ui.key("ESCAPE", () -> { if (!(ui.frame.getFocusOwner() instanceof JTextComponent tc && tc.isEditable())) ui.travel.step(true); });
        ui.key("SPACE", () -> { if (!(ui.frame.getFocusOwner() instanceof JTextComponent)) toggle(); });
        ui.key("X", () -> { if (!(ui.frame.getFocusOwner() instanceof JTextComponent)) ui.refs.open(); });
        ui.key("R", () -> { if (!(ui.frame.getFocusOwner() instanceof JTextComponent)) ui.toggleFormatCurrent("char"); });
        ui.key("H", () -> { if (!(ui.frame.getFocusOwner() instanceof JTextComponent)) ui.toggleFormatCurrent("dec"); });
        ui.key("M", () -> { if (!(ui.frame.getFocusOwner() instanceof JTextComponent)) ui.applyEnumConstant(); });
        ui.key("T", () -> { if (!(ui.frame.getFocusOwner() instanceof JTextComponent)) ui.applyStructOffset(); });
        ui.key("Y", () -> { if (!(ui.frame.getFocusOwner() instanceof JTextComponent)) ui.setFunctionType(); });
        ui.key("shift Y", () -> { if (!(ui.frame.getFocusOwner() instanceof JTextComponent)) ui.retypeLocal(); });
        ui.key("alt Y", () -> { if (!(ui.frame.getFocusOwner() instanceof JTextComponent)) ui.setCallSiteSignature(); });
        ui.key("P", () -> { if (!(ui.frame.getFocusOwner() instanceof JTextComponent)) ui.makeFunctionAtCursor(); });
        ui.key("alt P", () -> { if (!(ui.frame.getFocusOwner() instanceof JTextComponent)) ui.editFunctionBounds(); });
        ui.key("control alt K", ui::patchAsmAtCursor);
        ui.key("control shift K", () -> StackFrameDialog.open(ui));
        ui.key("control shift D", () -> ui.tabs.setSelectedComponent(ui.debugger.view));
        ui.key("SEMICOLON", () -> { if (!(ui.frame.getFocusOwner() instanceof JTextComponent)) ui.notes.edit(ui.notes.address()); });
        ui.key("N", () -> { if (!(ui.frame.getFocusOwner() instanceof JTextComponent)) ui.renameLocal(); });
        for (var table : new JTable[]{ui.ranges, ui.inspector.asm, ui.inspector.flow, ui.refs.incoming, ui.refs.outgoing}) {
            table.registerKeyboardAction(e -> toggle(), KeyStroke.getKeyStroke("SPACE"), JComponent.WHEN_FOCUSED);
        }
    }

    void toggle() {
        ui.tabs.setSelectedComponent(ui.tabs.getSelectedComponent() == ui.graph.view ? ui.inspector.view : ui.graph.view);
    }

    private void rename() {
        if (ui.current == null) return;
        String name = JOptionPane.showInputDialog(ui.frame,
            I18n.t("함수 이름 (빈 값은 자동 이름 복원)", "Function name (blank restores automatic name)"), ui.title.getText());
        if (name != null) {
            try { ui.rename(name.strip()); }
            catch (IllegalArgumentException e) { ui.status.setText(e.getMessage()); }
        }
    }

    private void rebuildPluginMenu(JMenu plugins) {
        plugins.removeAll();
        var list = PluginHost.discover();
        for (var p : list) {
            var mi = new JMenuItem(p.name() + "  —  " + p.description());
            mi.addActionListener(e -> {
                try {
                    ui.scriptPane.open();
                    PluginHost.run(p, ui);
                    ui.status.setText(I18n.t("플러그인 실행 완료: ", "Plugin finished: ") + p.name());
                } catch (java.io.IOException ex) {
                    ui.status.setText(I18n.t("플러그인 오류: ", "Plugin error: ") + ex.getMessage());
                }
            });
            plugins.add(mi);
        }
        if (!list.isEmpty()) plugins.addSeparator();
        item(plugins, I18n.t("예제 플러그인 생성 (~/.ohmybinary/plugins)", "Create Sample Plugin (~/.ohmybinary/plugins)"), null, () -> {
            try {
                var p = PluginHost.createSamplePlugin();
                rebuildPluginMenu(plugins);
                ui.status.setText(I18n.t("예제 플러그인 생성됨: ", "Sample plugin created: ") + p);
            } catch (java.io.IOException ex) {
                ui.status.setText(I18n.t("플러그인 생성 실패: ", "Plugin creation failed: ") + ex.getMessage());
            }
        });
        item(plugins, I18n.t("플러그인 목록 새로고침", "Refresh Plugins"), null, () -> rebuildPluginMenu(plugins));
    }

    private static void addTab(JTabbedPane tabs, String title, Component comp, String tip) {
        tabs.addTab(title, comp);
        tabs.setToolTipTextAt(tabs.getTabCount() - 1, tip);
    }

    private void item(JMenu menu, String name, String key, Runnable run) {
        var item = new JMenuItem(name);
        if (key != null) item.setAccelerator(KeyStroke.getKeyStroke(key));
        item.addActionListener(e -> run.run());
        menu.add(item);
    }
}
