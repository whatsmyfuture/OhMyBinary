package omb;

import java.awt.*;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import javax.swing.*;
import static omb.Style.*;

public final class Studio {
    final JFrame frame = new JFrame("OhMyBinary 3.0.0");
    final JProgressBar indexBar = new JProgressBar(0, 100);
    final Inspector inspector = new Inspector(this::go);
    final DiffPane diff = new DiffPane();
    final Recovery recovery = new Recovery(this::go);
    final JTabbedPane tabs = new JTabbedPane();
    final FunctionTableModel rangeModel = new FunctionTableModel();
    final JTable ranges = createVirtualFunctionTable(rangeModel);
    final JTextField filter = search("Filter / address    Ctrl+G", this::filterRows);
    final JCheckBox gaps = new JCheckBox(I18n.t("미분류 코드 포함", "Include Gaps"));
    final JLabel status = text(I18n.t("파일을 열거나 이 창에 놓으세요.", "Open or drop a binary into this window."), BODY, muted);
    final JLabel file = text("", BODY, muted), title = text("", MONO.deriveFont(Font.BOLD), ink);
    final JLabel evidence = text("", BODY, muted), total = text("", BOLD, accent);
    final JButton pin = button(I18n.t("기준 고정", "Pin Base"), I18n.t("현재 범위를 A로 고정하고 다음 선택과 비교", "Pin current function as diff baseline A"), this::togglePin);
    final Travel travel = new Travel(this);
    final JButton back = button(I18n.t("뒤로", "Back"), "Alt+Left / Mouse4 / Esc", () -> travel.step(true));
    final JButton forward = button(I18n.t("앞으로", "Forward"), "Alt+Right / Mouse5", () -> travel.step(false));
    final JButton tabBack = button(I18n.t("◀ 탭", "◀ Tab"), "Alt+Shift+Left", () -> travel.stepTab(true));
    final JButton tabForward = button(I18n.t("탭 ▶", "Tab ▶"), "Alt+Shift+Right", () -> travel.stepTab(false));
    final JButton open = button(I18n.t("열기", "Open"), "Ctrl+O · PE32/PE32+/ELF32/ELF64/Mach-O/RAW", this::choose);
    final Xrefs refs = new Xrefs(this::go);
    final GraphPane graph = new GraphPane(inspector::select, this::go);
    final PseudoPane pseudo = new PseudoPane(this::go);
    final Annotations notes = new Annotations(this);
    final BrowserPane browser = new BrowserPane(this);
    final HexPane hex = new HexPane();
    final SearchPane search = new SearchPane(this);
    final TriagePane triage = new TriagePane(this);
    final TypesPane typesPane = new TypesPane(this);
    final ScriptPane scriptPane = new ScriptPane(this);
    final DebuggerPane debugger = new DebuggerPane(this);
    final PseudoPane syncedPseudo = new PseudoPane(this::go);
    final JToggleButton splitToggle = toggle(I18n.t("C 분할 보기", "Split C"), I18n.t("현재 탭 옆에 동기화된 C 의사코드 분할 보기 (Ctrl+\\)", "Toggle side-by-side synced C pseudocode (Ctrl+\\)"));
    final NavBar navBar = new NavBar(this::jumpFromNavBar);
    JSplitPane mainSplit;
    final Workspace chrome = new Workspace(this);
    Flow flow;
    Analysis data;
    List<Image.Range> shown = List.of();
    Image image;
    Listing current, pinned;
    boolean updating, loading, syncing;
    int fontSize = 14;
    int viewRevision = 0;

    Studio() {
        travel.bind();
        diff.bindAnalysis(() -> data, this::go);
        inspector.bindActions(this::gotoData, this::toggleFormats, this::makeSignature, this::lazyByteAction, this::applyStructOffset);
        inspector.bindCaretRva(navBar::setCurrentRva);
        graph.bindFormat(this::toggleFormats, this::makeSignature, this::lazyByteAction, this::applyStructOffset);
        graph.bindBlockTags(this::setBlockColor, this::toggleBlockFold);
        recovery.bindPatcher((rva, patchBytes) -> {
            int n = hex.applyPatch(rva, patchBytes);
            if (n > 0) {
                tabs.setSelectedComponent(hex.view);
                hex.gotoRva(rva);
                status.setText(I18n.t(
                    "LLVM 재컴파일 패치 적용됨: RVA %08X (%d B) — '패치본 저장'으로 내보내기 가능",
                    "Applied LLVM recompiled patch at RVA %08X (%d B) — export via 'Save Patched...'").formatted(rva, n));
            }
        });
        pseudo.bindActions(this::smartRenameFromPseudo, mode -> toggleFormatCurrent(mode), this::applyStructOffset,
            this::setFunctionType, () -> notes.edit(notes.address()), rva -> {});
        pseudo.bindNavigation(travel::goInCurrentTab, this::gotoData, this::openXrefsFor, () -> travel.step(true));
        pseudo.bindExtraActions(this::retypeLocal, this::applyEnumConstant, () -> StackFrameDialog.open(this));
        pseudo.bindCallSigAction(this::setCallSiteSignature);
        syncedPseudo.bindActions(this::smartRenameFromPseudo, mode -> toggleFormatCurrent(mode), this::applyStructOffset,
            this::setFunctionType, () -> notes.edit(notes.address()), rva -> {
            if (!syncing && current != null && current.range().contains(rva)) {
                syncing = true;
                inspector.select(rva);
                syncing = false;
            }
        });
        syncedPseudo.bindNavigation(rva -> travel.go(rva, tabs.getSelectedIndex()), this::gotoData, this::openXrefsFor, () -> travel.step(true));
        syncedPseudo.bindExtraActions(this::retypeLocal, this::applyEnumConstant, () -> StackFrameDialog.open(this));
        syncedPseudo.bindCallSigAction(this::setCallSiteSignature);
        refs.bindDataJump(this::gotoData);
        splitToggle.setToolTipText(I18n.t(
            "Disassembly / Graph 오른쪽에 C 의사코드를 실시간 동기화 분할 표시 (Ctrl+\\)",
            "Show synchronized C pseudocode split view alongside Disassembly/Graph (Ctrl+\\)"));
        splitToggle.setMargin(new Insets(3, 9, 3, 9));
        splitToggle.addActionListener(e -> updateSplitView());

        frame.setMinimumSize(new Dimension(1050, 620));
        frame.addWindowListener(new java.awt.event.WindowAdapter() {
            @Override public void windowClosed(java.awt.event.WindowEvent e) {
                if (data != null) data.closeDiskStore();
            }
        });
        var screen = GraphicsEnvironment.getLocalGraphicsEnvironment().getMaximumWindowBounds();
        frame.setSize(Math.min(1420, screen.width), Math.min(890, screen.height));
        frame.setLocationRelativeTo(null);
        chrome.layout();
        tabs.addChangeListener(e -> { travel.onTabChanged(); detail(); });
        watch(inspector.asm, i -> {
            notes.update();
            long selRva = inspector.selectedRva();
            if (!syncing && splitToggle.isSelected() && current != null && selRva >= 0 && current.range().contains(selRva)) {
                syncing = true;
                syncedPseudo.select(selRva);
                syncing = false;
            }
        });
        pseudo.code.addCaretListener(e -> { if (tabs.getSelectedComponent() == pseudo.view) notes.update(); });
        watch(ranges, i -> { if (!updating && i < shown.size()) navigate(shown.get(i), true); });
        gaps.addActionListener(e -> filterRows());
        filter.addActionListener(e -> {
            if (image == null) return;
            long r = address();
            if (r >= 0 && image.at(r) != null) go(r);
            else if (r >= 0 && image.sectionAt(r) != null) gotoData(r);
            else if (!shown.isEmpty()) focus(ranges, 0);
        });
        key("control O", this::choose);
        key("control G", () -> { filter.requestFocusInWindow(); filter.selectAll(); });
        key("control F", () -> { tabs.setSelectedIndex(0); inspector.find.requestFocusInWindow(); });
        FileInput.bind(this);
        pin.setEnabled(false);
        back.setEnabled(false);
    }

    void key(String stroke, Runnable run) {
        frame.getRootPane().registerKeyboardAction(e -> run.run(), KeyStroke.getKeyStroke(stroke),
            JComponent.WHEN_IN_FOCUSED_WINDOW);
    }

    void zoom(int delta) {
        if (tabs.getSelectedComponent() == graph.view && delta != 0) { graph.zoom(delta > 0 ? 1.12 : 1 / 1.12); return; }
        fontSize = Math.clamp(fontSize + delta, 12, 23);
        inspector.zoom(fontSize);
        diff.grid.setFont(MONO.deriveFont((float) fontSize));
        diff.grid.setRowHeight(fontSize + 13);
        recovery.zoom(fontSize);
        pseudo.zoom(fontSize);
        syncedPseudo.zoom(fontSize);
        hex.zoom(fontSize);
        typesPane.zoom(fontSize);
        scriptPane.zoom(fontSize);
    }

    void loadPdb() {
        if (data == null || image == null) return;
        var fc = new JFileChooser();
        fc.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter("Windows Program Database (PDB)", "pdb"));
        if (fc.showOpenDialog(frame) != JFileChooser.APPROVE_OPTION) return;
        try {
            var pdb = PdbReader.loadRich(fc.getSelectedFile().toPath(), image);
            int n = data.symbols.applyPdbSymbols(pdb.symbols());
            int structsLoaded = 0, enumsLoaded = 0, localsLoaded = 0;
            for (String sd : pdb.structDefs()) {
                try {
                    var parsed = data.types.define(sd);
                    data.book.customStructs.put(parsed.name(), parsed.source());
                    structsLoaded++;
                } catch (IllegalArgumentException ignored) {}
            }
            for (String ed : pdb.enumDefs()) {
                try {
                    var parsed = data.types.defineEnum(ed);
                    data.book.customEnums.put(parsed.name(), parsed.source());
                    enumsLoaded++;
                } catch (IllegalArgumentException ignored) {}
            }
            for (var fe : pdb.funcLocals().entrySet()) {
                var slotMap = data.book.locals.computeIfAbsent(fe.getKey(), k -> new java.util.TreeMap<>());
                for (var le : fe.getValue().entrySet()) {
                    if (!slotMap.containsKey(le.getKey())) {
                        slotMap.put(le.getKey(), le.getValue());
                        localsLoaded++;
                    }
                }
            }
            viewRevision++;
            filterRows();
            typesPane.refresh();
            inspector.refreshFormats();
            pseudo.invalidate();
            syncedPseudo.invalidate();
            detail();
            status.setText(I18n.t("PDB 로드 완료: 심볼 %d개 · 구조체 %d개 · Enum %d개 · 지역변수 %d개 (%s)",
                "PDB loaded: %d symbols · %d structs · %d enums · %d locals (%s)")
                .formatted(n, structsLoaded, enumsLoaded, localsLoaded, fc.getSelectedFile().getName()));
        } catch (java.io.IOException ex) {
            status.setText(I18n.t("PDB 로드 실패: ", "PDB load failed: ") + ex.getMessage());
        }
    }

    void setFunctionType() {
        if (current == null || data == null) return;
        long entry = current.range().start();
        String existing = data.book.signatures.getOrDefault(entry,
            "int " + Effects.safe(data.symbols.name(entry)) + "(const char* input)");
        String next = JOptionPane.showInputDialog(frame,
            I18n.t("함수 C 시그니처 (예: int check(Player* player, uint32_t len) — 빈 값은 초기화)",
                "Function C prototype (e.g. int check(Player* player, uint32_t len) — blank clears)"), existing);
        if (next == null) return;
        if (next.isBlank()) data.book.signatures.remove(entry);
        else data.book.signatures.put(entry, next.strip());
        int propagated = TypePropagator.propagateWholeProgram(data);
        viewRevision++;
        pseudo.invalidate();
        syncedPseudo.invalidate();
        detail();
        travel.save(true);
        if (propagated > 0) status.setText(I18n.t("함수 시그니처 적용 · 전역 타입 전파 %d건 갱신",
            "Signature applied · whole-program type propagation updated %d item(s)").formatted(propagated));
    }

    void updateSplitView() {
        if (mainSplit == null) return;
        boolean on = splitToggle.isSelected();
        syncedPseudo.view.setVisible(on);
        if (on) {
            mainSplit.setRightComponent(syncedPseudo.view);
            mainSplit.setDividerSize(5);
            mainSplit.setDividerLocation(0.56);
            detail();
            SwingUtilities.invokeLater(graph::reset);
        } else {
            mainSplit.setRightComponent(null);
            mainSplit.setDividerSize(0);
            SwingUtilities.invokeLater(graph::reset);
        }
        mainSplit.revalidate();
        mainSplit.repaint();
    }

    void setBlockColor(long blockRva, String color) {
        if (data == null) return;
        if (color == null || color.isEmpty()) data.book.blockColors.remove(blockRva);
        else data.book.blockColors.put(blockRva, color);
        viewRevision++;
        detail();
        travel.save(false);
    }

    void toggleBlockFold(long blockRva) {
        if (data == null) return;
        if (!data.book.foldedBlocks.add(blockRva)) data.book.foldedBlocks.remove(blockRva);
        viewRevision++;
        detail();
        travel.save(false);
    }

    void exportProjectDb() {
        if (data == null) return;
        var fc = new JFileChooser();
        fc.setSelectedFile(new java.io.File(image.name() + ".ombdb"));
        if (fc.showSaveDialog(frame) != JFileChooser.APPROVE_OPTION) return;
        try {
            var st = ProjectDb.save(fc.getSelectedFile().toPath(), data);
            status.setText(I18n.t("프로젝트 DB 저장 완료: 심볼 %d · 주석 %d · 구조체 %d · 시그니처 %d",
                "Saved Project DB: %d symbols · %d comments · %d structs · %d signatures").formatted(
                st.symbols(), st.comments(), st.structs(), st.signatures()));
        } catch (java.io.IOException ex) {
            status.setText(I18n.t("DB 저장 실패: ", "Project DB save failed: ") + ex.getMessage());
        }
    }

    void importProjectDb() {
        if (data == null) return;
        var fc = new JFileChooser();
        fc.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter("OhMyBinary Project DB (.ombdb)", "ombdb"));
        if (fc.showOpenDialog(frame) != JFileChooser.APPROVE_OPTION) return;
        try {
            var st = ProjectDb.load(fc.getSelectedFile().toPath(), data);
            viewRevision++;
            filterRows();
            notes.refresh();
            typesPane.refresh();
            inspector.refreshFormats();
            pseudo.invalidate();
            syncedPseudo.invalidate();
            detail();
            status.setText(I18n.t("프로젝트 DB 로드 완료: 심볼 %d · 주석 %d · 구조체 %d · 태그 %d",
                "Loaded Project DB: %d symbols · %d comments · %d structs · %d tags").formatted(
                st.symbols(), st.comments(), st.structs(), st.blockTags()));
        } catch (java.io.IOException ex) {
            status.setText(I18n.t("DB 로드 실패: ", "Project DB load failed: ") + ex.getMessage());
        }
    }

    void showCallGraph() {
        CallGraphPane.open(this);
    }

    void applyStructOffset() {
        if (current == null || data == null) return;
        long rva = travel.position().rva();
        Listing.Line targetLine = null;
        for (var l : current.rows()) if (l.rva() == rva) { targetLine = l; break; }
        long disp = DisplayFormat.extractMemDisp(targetLine);
        var choices = new java.util.ArrayList<String>();
        choices.add(I18n.t("(해제 / 기본 오프셋)", "(Clear / Raw Offset)"));
        for (var s : data.types.structs.values()) {
            String field = disp >= 0 ? data.types.formatField(s.name(), disp) : null;
            choices.add(field != null ? s.name() + "   -> " + field : s.name());
        }
        Object picked = JOptionPane.showInputDialog(frame,
            I18n.t("RVA %08X (오프셋 +0x%X)에 적용할 구조체 선택", "Select struct for RVA %08X (offset +0x%X)").formatted(rva, Math.max(0, disp)),
            I18n.t("구조체 오프셋 적용 (T)", "Apply Struct Offset (T)"), JOptionPane.PLAIN_MESSAGE, null, choices.toArray(String[]::new), choices.get(0));
        if (picked == null) return;
        String sel = (String) picked;
        if (sel.startsWith("(")) data.book.structOffsets.remove(rva);
        else data.book.structOffsets.put(rva, sel.split("\\s+")[0]);
        viewRevision++;
        inspector.refreshFormats();
        pseudo.invalidate();
        syncedPseudo.invalidate();
        detail();
        travel.save(false);
    }

    void theme() {
        rebuildWindow(!dark, I18n.isEnglish());
    }

    void toggleLanguage() {
        rebuildWindow(dark, !I18n.isEnglish());
    }

    private void rebuildWindow(boolean nextDark, boolean nextEnglish) {
        if (loading) return;
        I18n.setEnglish(nextEnglish);
        setup(nextDark);
        Studio next = new Studio();
        next.frame.setBounds(frame.getBounds());
        next.fontSize = fontSize;
        next.zoom(0);
        if (image != null) {
            next.install(data);
            next.pinned = pinned;
            next.gaps.setSelected(gaps.isSelected());
            next.navigate(current.range(), false);
            next.filter.setText(filter.getText());
            next.filterRows();
            next.inspector.find.setText(inspector.find.getText());
            focus(next.inspector.asm, inspector.asm.getSelectedRow());
            next.diff.normalized.setSelected(diff.normalized.isSelected());
            next.diff.changed.setSelected(diff.changed.isSelected());
            next.tabs.setSelectedIndex(tabs.getSelectedIndex());
            next.detail();
            next.travel.restore(travel.position());
        }
        travel.transferTo(next);
        next.frame.setVisible(true);
        frame.dispose();
    }

    private void jumpFromNavBar(long rva) {
        if (image == null) return;
        if (image.at(rva) != null) go(rva);
        else if (image.sectionAt(rva) != null) gotoData(rva);
    }

    private void choose() { FileInput.choose(this); }
    void install(Image next) { install(new Analysis(next)); }

    void installAsync(Image next, Path sourcePath) {
        if (data != null && !travel.canLeave()) return;
        if (data != null) data.cancelIndexing();
        final Analysis[] holder = new Analysis[1];
        Analysis an = Analysis.openAsync(next,
            () -> SwingUtilities.invokeLater(() -> {
                Analysis cur = holder[0];
                if (cur != null && cur == data && cur.indexing) {
                    int tot = Math.max(1, cur.indexTotal);
                    int pct = Math.min(99, (cur.indexDone * 100) / tot);
                    indexBar.setVisible(true);
                    indexBar.setValue(pct);
                    indexBar.setString(I18n.t("인덱싱 %d%% (%d XREFs)", "Indexing %d%% (%d XREFs)").formatted(pct, cur.count));
                }
            }),
            () -> SwingUtilities.invokeLater(() -> {
                Analysis cur = holder[0];
                if (cur != null && cur == data && frame.isDisplayable()) {
                    indexBar.setVisible(false);
                    viewRevision++;
                    filterRows();
                    browser.refresh();
                    typesPane.refresh();
                    navBar.bind(cur);
                    Image.Range refRange = current != null ? current.range() : cur.image.at(cur.image.entry());
                    if (refRange != null) refs.show(cur, refRange);
                    pseudo.invalidate();
                    syncedPseudo.invalidate();
                    detail();
                    status.setText(I18n.t("백그라운드 분석 완료 · 함수 %d개 · XREF %,d개 · VTable %d개",
                        "Background analysis complete · %d functions · %,d XREFs · %d VTables").formatted(
                        cur.ordered.stream().filter(Image.Range::isFunction).count(), cur.count, cur.vtables.size()));
                }
            }));
        holder[0] = an;
        install(an);
        if (sourcePath != null) debugger.bindFile(sourcePath);
        if (an.indexing) {
            indexBar.setVisible(true);
            indexBar.setValue(0);
            indexBar.setString(I18n.t("백그라운드 인덱싱 중...", "Background indexing..."));
        }
    }

    void install(Analysis analysis) {
        if (data != null && !travel.canLeave()) return;
        if (data != null && data != analysis) data.cancelIndexing();
        if (image != null && image.hash().equals(analysis.image.hash()) && analysis != data && data.book.persistent())
            analysis = new Analysis(analysis.image);
        data = analysis;
        image = analysis.image;
        current = null;
        pinned = null;
        viewRevision++;
        indexBar.setVisible(analysis.indexing);
        travel.reset();
        filter.setText("");
        inspector.find.setText("");
        notes.reset();
        notes.find.setText("");
        notes.refresh();
        refs.reset();
        browser.filter.setText("");
        browser.refresh();
        hex.show(data);
        navBar.bind(data);
        search.reset();
        triage.reset();
        typesPane.refresh();
        frame.setTitle(image.name() + " — OhMyBinary 3.0.0");
        String archTag = image.isa() == Image.Isa.ARM64 ? "ARM64" : (image.isa().name() + image.bits());
        file.setText("%s/%s · %,d B".formatted(image.format(), archTag, image.data().length));
        file.setToolTipText(image.name() + "  |  SHA-256: " + image.hash());
        var first = image.at(image.entry());
        if (first == null) first = image.ranges().getFirst();
        gaps.setSelected(first.origin() == Image.Origin.GAP);
        filterRows();
        tabs.setSelectedComponent(first.origin() == Image.Origin.EXAMPLE ? recovery.view : graph.view);
        navigate(first, false);
        if (first.contains(image.entry())) inspector.select(image.entry());
        detail();
        travel.reset();
        if (data.book.last != null) travel.restore(data.book.last);
        if (data.book.problem() != null) status.setText(data.book.problem());
    }

    private long address() {
        try {
            long n = Long.parseUnsignedLong(filter.getText().strip().toLowerCase(Locale.ROOT).replaceFirst("^0x", ""), 16);
            return (image.at(n) != null || image.sectionAt(n) != null) ? n : n - image.base();
        } catch (NumberFormatException ex) { return -1; }
    }

    private final class FunctionTableModel extends javax.swing.table.AbstractTableModel {
        private static final long serialVersionUID = 1L;
        private final String[] cols = {"Function", "RVA", "Size"};
        @Override public int getRowCount() { return shown.size(); }
        @Override public int getColumnCount() { return 3; }
        @Override public String getColumnName(int c) { return cols[c]; }
        @Override public boolean isCellEditable(int r, int c) { return false; }
        @Override public Object getValueAt(int r, int c) {
            if (r < 0 || r >= shown.size() || data == null) return "";
            Image.Range rng = shown.get(r);
            return switch (c) {
                case 0 -> data.symbols.name(rng.start());
                case 1 -> "%08X".formatted(rng.start());
                default -> rng.size();
            };
        }
    }

    private static JTable createVirtualFunctionTable(javax.swing.table.AbstractTableModel model) {
        JTable t = grid(new String[]{"Function", "RVA", "Size"}, new int[]{142, 84, 46});
        t.setAutoCreateColumnsFromModel(false);
        t.setModel(model);
        return t;
    }

    void filterRows() {
        if (image == null) return;
        String term = filter.getText().strip().toLowerCase(Locale.ROOT);
        boolean includeGaps = gaps.isSelected();
        if (term.isEmpty()) {
            if (includeGaps) {
                shown = data.ordered;
            } else {
                List<Image.Range> out = new java.util.ArrayList<>(data.ordered.size());
                for (var r : data.ordered) {
                    if (r.origin() != Image.Origin.GAP) out.add(r);
                }
                shown = out;
            }
        } else {
            long addr = address();
            shown = data.ordered.stream().filter(r -> (includeGaps || r.origin() != Image.Origin.GAP) &&
                (data.symbols.name(r.start()).toLowerCase(Locale.ROOT).contains(term) ||
                r.label().toLowerCase(Locale.ROOT).contains(term) || r.contains(addr))).toList();
        }
        total.setText("Functions  (" + shown.size() + ")");
        updating = true;
        rangeModel.fireTableDataChanged();
        if (current != null) focus(ranges, indexInShown(current.range()));
        updating = false;
    }

    private int indexInShown(Image.Range target) {
        if (target == null) return -1;
        int sel = ranges.getSelectedRow();
        if (sel >= 0 && sel < shown.size() && shown.get(sel).equals(target)) return sel;
        return shown.indexOf(target);
    }

    void go(long rva) { travel.go(rva, 0); }

    void gotoData(long rva) {
        if (image == null || image.sectionAt(rva) == null) return;
        travel.remember();
        hex.gotoRva(rva);
        tabs.setSelectedComponent(hex.view);
        travel.markCurrent();
        status.setText(I18n.t("데이터 위치 이동: RVA %08X (VA %016X)", "Jumped to data: RVA %08X (VA %016X)").formatted(rva, image.base() + rva));
    }

    void makeSignature(List<Long> rvas) {
        if (current == null || data == null) return;
        try {
            var sig = SigMaker.fromRows(data, current, rvas);
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(
                new java.awt.datatransfer.StringSelection(sig.idaPattern()), null);
            status.setText(I18n.t("AOB 시그니처 복사됨 (%dB, %d건 일치): %s", "Copied AOB signature (%dB, %d match): %s")
                .formatted(sig.byteCount(), sig.matchCount(), sig.idaPattern()));
        } catch (IllegalArgumentException | IllegalStateException ex) {
            status.setText(I18n.t("시그니처 생성 실패: ", "Signature failed: ") + ex.getMessage());
        }
    }

    void lazyByteAction(List<Long> rvas, String kind) {
        if (current == null || rvas == null || rvas.isEmpty()) return;
        byte[] bytes = SigMaker.collectBytes(current, rvas);
        if (bytes.length == 0) return;
        if ("xor_preview".equals(kind)) {
            String keyStr = JOptionPane.showInputDialog(frame, I18n.t("XOR 키 (hex, 예: 5a 또는 12 34)", "XOR key (hex, e.g. 5a or 12 34)"), "5a");
            if (keyStr == null || keyStr.isBlank()) return;
            try {
                byte[] key = java.util.HexFormat.of().parseHex(keyStr.replaceAll("\\s+", ""));
                String preview = SigMaker.xorPreview(bytes, key);
                var area = new JTextArea(preview, 5, 56);
                area.setFont(MONO);
                area.setEditable(false);
                JOptionPane.showMessageDialog(frame, new JScrollPane(area),
                    I18n.t("XOR 복호화 미리보기 (", "XOR Decode Preview (") + bytes.length + "B ^ 0x" + keyStr.strip() + ")", JOptionPane.PLAIN_MESSAGE);
            } catch (IllegalArgumentException ex) {
                status.setText(I18n.t("잘못된 XOR 키: ", "Invalid XOR key: ") + ex.getMessage());
            }
            return;
        }
        String text = "c_array".equals(kind) ? SigMaker.toCArray(bytes) : SigMaker.toPythonBytes(bytes);
        try {
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(
                new java.awt.datatransfer.StringSelection(text), null);
            status.setText(I18n.t("클립보드 복사 완료 (", "Copied to clipboard (") + bytes.length + "B): " + text.substring(0, Math.min(72, text.length())));
        } catch (IllegalStateException ex) {
            status.setText(I18n.t("클립보드 사용 중", "Clipboard busy"));
        }
    }

    void toggleFormatCurrent(String mode) {
        if (current == null || data == null) return;
        var comp = tabs.getSelectedComponent();
        List<Long> rvas;
        if (comp == graph.view) rvas = graph.selectedAddresses();
        else if (comp == pseudo.view && pseudo.address() >= 0) rvas = List.of(pseudo.address());
        else rvas = inspector.selectedAddresses();
        if (rvas.isEmpty()) rvas = List.of(travel.position().rva());
        toggleFormats(rvas, mode);
    }

    void toggleFormats(List<Long> rvas, String mode) {
        if (current == null || data == null || rvas.isEmpty()) return;
        int changed = 0;
        for (long rva : rvas) {
            data.book.toggleFormat(rva, mode);
            changed++;
        }
        viewRevision++;
        inspector.refreshFormats();
        pseudo.invalidate();
        syncedPseudo.invalidate();
        detail();
        travel.save(false);
        String label = "char".equals(mode) ? I18n.t("문자('A')", "char ('A')") : I18n.t("10진수", "decimal");
        status.setText(I18n.t("%d개 주소의 상수 표기를 %s 모드로 전환했습니다.", "Toggled %d address(es) to %s display.").formatted(changed, label));
    }

    /** Smart caret-aware N rename in Pseudocode: renames stack local if on local, else renames callee/function under caret. */
    void smartRenameFromPseudo() {
        if (current == null || data == null) return;
        PseudoPane activeP = tabs.getSelectedComponent() == pseudo.view ? pseudo : syncedPseudo;
        long symRva = activeP.symbolAtCaret();
        if (symRva >= 0 && data.symbols.isFunction(symRva)) {
            String cur = data.symbols.name(symRva);
            String next = JOptionPane.showInputDialog(frame,
                I18n.t("함수 이름 변경 (0x%08X — 빈 값은 초기화)", "Rename function (0x%08X — blank restores default)").formatted(symRva), cur);
            if (next != null) {
                try {
                    data.symbols.rename(symRva, next.strip());
                    viewRevision++;
                    pseudo.invalidate();
                    syncedPseudo.invalidate();
                    notes.refresh();
                    browser.refresh();
                    filterRows();
                    detail();
                    travel.save(true);
                } catch (IllegalArgumentException ex) {
                    status.setText(ex.getMessage());
                }
            }
            return;
        }
        renameLocal();
    }

    void openXrefsFor(long symRva) {
        if (data == null) return;
        if (symRva >= 0 && image.at(symRva) != null) {
            refs.show(data, image.at(symRva));
            refs.open();
            status.setText(I18n.t("심볼 참조 표시: %s (RVA %08X)", "Showing Xrefs for %s (RVA %08X)").formatted(data.symbols.name(symRva), symRva));
        } else {
            refs.open();
        }
    }

    void renameLocal() {
        if (current == null || data == null) return;
        long entry = current.range().start();
        var slots = pseudo.slots();
        if (slots.isEmpty()) {
            // Ensure FunctionC ran at least once so we know available slots.
            var res = new FunctionC(flow, data.symbols, data.book.localsFor(entry), data.book.formats).emit();
            slots = res.slotNames();
        }
        if (slots.isEmpty()) {
            status.setText(I18n.t("이 함수에서 인식된 스택 지역 변수가 없습니다.", "No stack local variables detected in this function."));
            return;
        }
        String slot = pseudo.slotAtCaret();
        if (slot == null || !slots.contains(slot)) {
            Object picked = JOptionPane.showInputDialog(frame,
                I18n.t("이름을 변경할 스택 슬롯 선택", "Select stack local to rename"),
                I18n.t("지역 변수 이름", "Rename Local Variable"),
                JOptionPane.PLAIN_MESSAGE, null, slots.toArray(String[]::new), slots.getFirst());
            if (picked == null) return;
            slot = (String) picked;
        }
        String curName = data.book.localsFor(entry).getOrDefault(slot, "");
        String next = JOptionPane.showInputDialog(frame,
            I18n.t(slot + " 의 새 이름 (빈 값은 초기화)", "New name for " + slot + " (blank clears)"), curName);
        if (next == null) return;
        try {
            data.book.local(entry, slot, next.strip());
            viewRevision++;
            pseudo.invalidate();
            syncedPseudo.invalidate();
            detail();
            travel.save(true);
        } catch (IllegalArgumentException ex) {
            status.setText(ex.getMessage());
        }
    }

    /** Force C function-pointer prototype on a specific call / indirect call RVA (Alt+Y, persisted in Notebook). */
    void setCallSiteSignature() {
        if (current == null || data == null) return;
        long rva = travel.position().rva();
        String existing = data.book.callSignatures.getOrDefault(rva, "");
        String hint = existing.isBlank() ? "void *(*)(const char *)" : existing;
        String input = (String) JOptionPane.showInputDialog(frame,
            I18n.t("호출 지점 RVA %08X 강제 C 함수 포인터 시그니처 (비우면 해제):".formatted(rva),
                "Force call-site prototype at RVA %08X (blank to clear):".formatted(rva)),
            "Force Call Prototype (Alt+Y)", JOptionPane.PLAIN_MESSAGE, null, null, hint);
        if (input == null) return;
        if (input.isBlank()) data.book.callSignatures.remove(rva);
        else data.book.callSignatures.put(rva, input.strip());
        viewRevision++;
        pseudo.invalidate();
        syncedPseudo.invalidate();
        detail();
        travel.save(false);
        status.setText("Call-site prototype updated @ %08X".formatted(rva));
    }

    /** Per-local C type override (Shift+Y) right inside Pseudocode or Stack Frame view. */
    void retypeLocal() {
        if (current == null || data == null) return;
        long entry = current.range().start();
        var slots = pseudo.slots();
        if (slots.isEmpty()) {
            var res = SsaDecompiler.emit(image, flow, data.symbols, data.book.localsFor(entry),
                data.book.localTypesFor(entry), data.book.formats, data.book.comments, data.types, data.book.signatures.get(entry));
            slots = res.slotNames();
        }
        if (slots.isEmpty()) {
            status.setText(I18n.t("이 함수에서 타입을 지정할 스택 변수가 없습니다.", "No stack variables detected in this function."));
            return;
        }
        String slot = pseudo.slotAtCaret();
        if (slot == null || !slots.contains(slot)) {
            Object picked = JOptionPane.showInputDialog(frame,
                I18n.t("타입을 지정할 스택 변수 선택", "Select stack variable to retype"),
                I18n.t("지역 변수 타입 변경 (Shift+Y)", "Retype Local Variable (Shift+Y)"),
                JOptionPane.PLAIN_MESSAGE, null, slots.toArray(String[]::new), slots.getFirst());
            if (picked == null) return;
            slot = (String) picked;
        }
        String curTy = data.book.localTypesFor(entry).getOrDefault(slot, "uint64_t");
        String next = JOptionPane.showInputDialog(frame,
            I18n.t(slot + " 의 C 타입 (예: char[32], PEB *, Player *, uint32_t — 빈 값은 초기화)",
                "C type for " + slot + " (e.g. char[32], PEB *, Player *, uint32_t — blank resets)"), curTy);
        if (next == null) return;
        try {
            data.book.localType(entry, slot, next.strip());
            viewRevision++;
            pseudo.invalidate();
            syncedPseudo.invalidate();
            detail();
            travel.save(true);
            status.setText(I18n.t("지역 변수 타입 변경됨: ", "Retyped local: ") + slot + " -> " + (next.isBlank() ? I18n.t("(기본 복원)", "(default)") : next.strip()));
        } catch (IllegalArgumentException ex) {
            status.setText(ex.getMessage());
        }
    }

    /** IDA 'M' key: substitute immediate constant at cursor with Windows SDK / user Enum or bitflags. */
    void applyEnumConstant() {
        if (current == null || data == null) return;
        long rva = travel.position().rva();
        Listing.Line targetLine = null;
        for (var l : current.rows()) if (l.rva() == rva) { targetLine = l; break; }
        Long imm = DisplayFormat.extractImmediate(targetLine);
        var choices = new java.util.ArrayList<String>();
        choices.add(I18n.t("(해제 / 기본 16진수)", "(Clear / Raw Hex)"));
        if (imm != null) {
            choices.addAll(data.types.matchingEnums(imm));
        }
        for (String name : data.types.enums.keySet()) {
            if (choices.stream().noneMatch(c -> c.startsWith(name + ":"))) choices.add(name);
        }
        String prompt = imm != null
            ? I18n.t("RVA %08X (상수 0x%X)에 적용할 표준 Enum/플래그 그룹 선택", "Select enum/flag group for RVA %08X (const 0x%X)").formatted(rva, imm)
            : I18n.t("RVA %08X 에 적용할 Enum 그룹 선택", "Select enum group for RVA %08X").formatted(rva);
        Object picked = JOptionPane.showInputDialog(frame, prompt, I18n.t("표준 상수 치환 (M)", "Apply Standard Enum (M)"),
            JOptionPane.PLAIN_MESSAGE, null, choices.toArray(String[]::new), choices.get(Math.min(1, choices.size() - 1)));
        if (picked == null) return;
        String sel = (String) picked;
        if (sel.startsWith("(")) data.book.formats.remove(rva);
        else {
            String group = sel.contains(":") ? sel.substring(0, sel.indexOf(':')).trim() : sel.trim();
            data.book.formats.put(rva, "enum:" + group);
        }
        viewRevision++;
        inspector.refreshFormats();
        pseudo.invalidate();
        syncedPseudo.invalidate();
        detail();
        travel.save(false);
    }

    /** IDA 'P' key: define/promote a function starting at cursor RVA and re-index live. */
    void makeFunctionAtCursor() {
        if (current == null || image == null) return;
        defineFunctionAt(travel.position().rva());
    }

    void defineFunctionAt(long rva) {
        if (image == null || data == null) return;
        try {
            Image nextImg = image.makeFunctionAt(rva);
            reanalyzeWith(nextImg, rva);
            status.setText(I18n.t("함수 생성 완료 (P): sub_%08X", "Created function (P): sub_%08X").formatted(rva));
        } catch (IllegalArgumentException ex) {
            status.setText(I18n.t("함수 생성 실패: ", "Make function failed: ") + ex.getMessage());
        }
    }

    /** IDA 'Alt+P': interactively adjust current function's start and end RVA boundaries. */
    void editFunctionBounds() {
        if (current == null || image == null) return;
        var cur = current.range();
        String def = "%X - %X".formatted(cur.start(), cur.end());
        String ans = JOptionPane.showInputDialog(frame,
            I18n.t("함수 시작-끝 RVA (16진수, 예: 10AD - 10E8)", "Function start - end RVA (hex, e.g. 10AD - 10E8)"), def);
        if (ans == null || ans.isBlank()) return;
        try {
            String[] parts = ans.replace("0x", "").replace("0X", "").split("[-,\\s]+");
            if (parts.length < 2) throw new IllegalArgumentException(I18n.t("시작과 끝 주소를 '-'로 구분해 입력하세요.", "Enter start and end hex RVAs separated by '-'."));
            long s = Long.parseUnsignedLong(parts[0].trim(), 16);
            long e = Long.parseUnsignedLong(parts[1].trim(), 16);
            if (e <= s) throw new IllegalArgumentException(I18n.t("끝 RVA는 시작 RVA보다 커야 합니다.", "End RVA must be greater than start RVA."));
            Image nextImg = image.withFunctionRange(s, (int) (e - s));
            reanalyzeWith(nextImg, s);
            status.setText(I18n.t("함수 경계 수정 완료 (Alt+P): %08X - %08X (%d B)", "Updated function bounds (Alt+P): %08X - %08X (%d B)").formatted(s, e, e - s));
        } catch (IllegalArgumentException ex) {
            status.setText(I18n.t("경계 수정 실패: ", "Edit bounds failed: ") + ex.getMessage());
        }
    }

    private void reanalyzeWith(Image nextImg, long focusRva) {
        Analysis prev = data;
        Analysis next = new Analysis(nextImg);
        // Preserve in-memory user symbols, annotations, types, and formats cleanly across re-analysis
        prev.symbols.aliases().forEach((k, v) -> { try { next.symbols.rename(k, v); } catch (IllegalArgumentException ignored) {} });
        next.book.comments.putAll(prev.book.comments);
        next.book.stars.addAll(prev.book.stars);
        prev.book.locals.forEach((k, v) -> next.book.locals.put(k, new java.util.TreeMap<>(v)));
        prev.book.localTypes.forEach((k, v) -> next.book.localTypes.put(k, new java.util.TreeMap<>(v)));
        next.book.formats.putAll(prev.book.formats);
        next.book.structOffsets.putAll(prev.book.structOffsets);
        next.book.signatures.putAll(prev.book.signatures);
        next.book.blockColors.putAll(prev.book.blockColors);
        next.book.foldedBlocks.addAll(prev.book.foldedBlocks);
        prev.book.customStructs.forEach((n, body) -> {
            next.book.customStructs.put(n, body);
            try { next.types.define(body); } catch (IllegalArgumentException ignored) {}
        });
        data = next;
        image = nextImg;
        current = null;
        viewRevision++;
        navBar.bind(data);
        filterRows();
        var targetRange = image.at(focusRva);
        if (targetRange != null) navigate(targetRange, false);
        else if (!shown.isEmpty()) navigate(shown.getFirst(), false);
        notes.refresh();
        browser.refresh();
        typesPane.refresh();
        pseudo.invalidate();
        syncedPseudo.invalidate();
        detail();
    }

    void patchAsmAtCursor() {
        if (current == null || data == null) return;
        InlineAssembler.openPatchDialog(this, travel.position().rva());
    }

    void navigate(Image.Range range, boolean remember) {
        if (remember) travel.remember();
        current = data.listing(range);
        updating = true;
        focus(ranges, indexInShown(range));
        updating = false;
        flow = data.flow(range);
        navBar.setCurrentRva(range.start());
        inspector.show(data, current);
        refs.show(data, range);
        title.setText(data.symbols.name(range.start()));
        String origin = switch (range.origin()) {
            case EXAMPLE -> I18n.t("내장 예제", "Built-in Demo");
            case UNWIND -> I18n.t("PE 예외 테이블", "PE Unwind Table");
            case DISCOVERED -> I18n.t("호출/진입점 탐색 함수", "Discovered Function");
            case GAP -> I18n.t("미분류 바이트 · 함수 경계 아님", "Unclassified Gap");
        };
        String why = data.symbols.reason(range.start());
        evidence.setText("  %08X    %s    %d blocks    %d insns".formatted(range.start(), why.isEmpty() ? origin : why,
            flow.blocks().size(), current.rows().size()));
        evidence.setToolTipText(origin + I18n.t("  /  미해석 " + current.invalid() + "행", "  /  invalid " + current.invalid() + " line(s)"));
        pin.setEnabled(true);
        pin.setText(pinned == null ? I18n.t("기준 고정", "Pin Base") : I18n.t("고정 해제", "Unpin"));
        status.setText("RVA %08X - %08X    |    %d bytes    |    Xrefs %,d%s"
            .formatted(range.start(), range.end() - 1, range.size(), data.xrefCount(),
                data.isDiskBackedXrefs() ? I18n.t("  (디스크 전수 .ombx)", "  (exhaustive .ombx)")
                    : (data.partial ? I18n.t("  (부분 색인)", "  (partial index)") : "")));
        detail();
        if (remember) travel.markCurrent();
    }

    private void togglePin() {
        pinned = pinned == null ? current : null;
        pin.setText(pinned == null ? I18n.t("기준 고정", "Pin Base") : I18n.t("고정 해제", "Unpin"));
        tabs.setSelectedIndex(pinned == null ? 0 : 1);
        detail();
        if (pinned != null) status.setText(I18n.t("A 고정: " + pinned.range().label() + "    /    왼쪽에서 비교할 B 범위를 선택하세요.",
            "Pinned Base A: " + pinned.range().label() + "    /    Select function B on the left to diff."));
    }

    void rename(String name) {
        if (current == null) return;
        var location = travel.position();
        data.symbols.rename(current.range().start(), name);
        viewRevision++;
        pseudo.invalidate();
        notes.refresh();
        browser.refresh();
        filter.setText("");
        filterRows();
        travel.restore(location);
        travel.save(true);
    }

    void detail() {
        if (current == null) return;
        long entry = current.range().start();
        if (tabs.getSelectedIndex() == 1) diff.show(pinned, current);
        if (tabs.getSelectedIndex() == 2)
            recovery.show(image, current, flow, data.symbols, data.book.localsFor(entry));
        if (tabs.getSelectedComponent() == graph.view) {
            int i = Math.max(0, inspector.asm.getSelectedRow());
            graph.show(flow, data.symbols, current.rows().get(i).rva(),
                data.book.formats, data.book.structOffsets, data.book.comments,
                data.book.blockColors, data.book.foldedBlocks, data.types, viewRevision);
        }
        if (tabs.getSelectedComponent() == pseudo.view)
            pseudo.show(image, flow, data.symbols, data.book.localsFor(entry), data.book.localTypesFor(entry),
                data.book.formats, data.book.structOffsets, data.book.comments, data.types,
                data.book.signatures.get(entry), data.book.callSignatures, viewRevision);
        if (splitToggle.isSelected())
            syncedPseudo.show(image, flow, data.symbols, data.book.localsFor(entry), data.book.localTypesFor(entry),
                data.book.formats, data.book.structOffsets, data.book.comments, data.types,
                data.book.signatures.get(entry), data.book.callSignatures, viewRevision);
        if (tabs.getSelectedComponent() == browser.view) browser.display();
        if (tabs.getSelectedComponent() == triage.view) triage.display();
        notes.update();
    }

    public static void main(String[] args) throws Exception {
        if (args.length >= 2 && "--mcp".equals(args[0])) {
            McpServer.runStdio(Path.of(args[1]));
            return;
        }
        if (args.length >= 3 && "--gen-flirt".equals(args[0])) {
            var res = LibPackGenerator.generateFlirtFromPath(Path.of(args[1]), Path.of(args[2]));
            System.out.printf("FLIRT pack OK: %d sigs (%d objs) -> %s%n",
                res.signaturesGenerated(), res.objectsParsed(), res.outputFile());
            return;
        }
        if (args.length >= 3 && "--gen-til".equals(args[0])) {
            Path src = Path.of(args[1]), dst = Path.of(args[2]);
            var res = src.toString().toLowerCase(Locale.ROOT).endsWith(".pdb")
                ? LibPackGenerator.generateTilFromPdb(src, dst)
                : LibPackGenerator.generateTilFromHeaders(src, dst);
            System.out.printf("TIL pack OK: %d structs, %d enums, %d typedefs, %d APIs -> %s%n",
                res.structs(), res.enums(), res.typedefs(), res.apiPrototypes(), res.outputFile());
            return;
        }
        SwingUtilities.invokeLater(() -> {
            setup(true);
            var studio = new Studio();
            studio.frame.setVisible(true);
            if (args.length == 0) studio.install(Image.example());
            else FileInput.load(studio, Path.of(args[0]));
        });
    }
}
