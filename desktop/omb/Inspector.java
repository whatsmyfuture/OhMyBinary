package omb;

import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.util.*;
import java.util.List;
import java.util.function.BiConsumer;
import java.util.function.LongConsumer;
import java.util.regex.Pattern;
import javax.swing.*;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import static omb.Style.*;

/**
 * IDA Pro-grade Disassembly View (OhMyBinary 1.0.3):
 *  - Token-level syntax highlighting (registers, stack locals, hex immediates, symbols, strings, comments)
 *  - Toggle between Selected Function view and Full-Binary linear disassembly (`전체 보기`)
 *  - Toggleable raw opcode Bytes column (`바이트`, hidden by default for clean readability)
 *  - Left continuity gutter, active-line highlight, matching-token highlight, and `ret` block divider
 */
final class Inspector {
    private static final int MAX_FULL_ROWS = 60_000;
    private static final Pattern ASM_TOK = Pattern.compile(
        ";.*|\"(?:\\\\.|[^\"])*\"|'[^']*'|" +
        "\\b(?:byte|word|dword|qword|xmmword|ymmword|ptr)\\b|" +
        "\\b(?:r(?:ax|bx|cx|dx|si|di|bp|sp|ip|8|9|1[0-5])|e(?:ax|bx|cx|dx|si|di|bp|sp|ip)|" +
        "r(?:8|9|1[0-5])[dwb]|(?:a|b|c|d)[xlh]|(?:si|di|bp|sp)l?|(?:cs|ds|es|fs|gs|ss)|[xyz]mm\\d{1,2})\\b|" +
        "\\b(?:local|stack|var)_[0-9a-fA-F]+\\b|" +
        "\\b(?:sub|loc|g|j)_[0-9A-Za-z_]+\\b|" +
        "\\b0x[0-9a-fA-F]+\\b|\\b[0-9][0-9a-fA-F]*h\\b|\\b\\d+\\b|" +
        "[A-Za-z_][A-Za-z0-9_]*|[\\[\\],+\\-*:]|\\s+|.");

    private record ViewRow(Listing.Line line, Image.Range range, String banner) {
        boolean isBanner() { return line == null; }
        long rva() { return line != null ? line.rva() : (range != null ? range.start() : -1); }
    }

    final JPanel view = border(4);
    final JTable asm = new JTable(new DefaultTableModel(new String[]{"Address", "Bytes", "Instruction", "Operands"}, 0) {
        @Override public boolean isCellEditable(int r, int c) { return false; }
    });
    final JTable flow = grid(new String[]{"RVA", I18n.t("호출 · 분기 · 반환", "Calls · Branches · Ret")}, new int[]{90, 220});
    final JTextField find = search("Find instruction or symbol    Ctrl+F", this::match);
    final JToggleButton fullMode = toggle(I18n.t("전체 보기", "Full Binary"), I18n.t("켜짐: 바이너리 전체 선형 디스어셈블리 (IDA View-A) · 꺼짐: 선택한 함수만 보기", "Toggle full-binary vs selected function disassembly"));
    final JToggleButton showBytes = toggle(I18n.t("바이트", "Bytes"), I18n.t("명령어 원시 옵코드 바이트 컬럼 표시/숨김", "Show/hide raw opcode bytes"));
    final JLabel matches = text("", BODY, muted);
    final JLabel details = text("", BODY, muted);
    final JLabel counts = text("", BOLD, ink);

    private final LongConsumer visit;
    private LongConsumer visitData = rva -> {};
    private BiConsumer<List<Long>, String> onFormat = (rvas, mode) -> {};
    private java.util.function.Consumer<List<Long>> onSigMake = rvas -> {};
    private BiConsumer<List<Long>, String> onLazyAction = (rvas, kind) -> {};
    private Runnable onStructOffset = () -> {};
    private LongConsumer onCaretRva = rva -> {};

    private Analysis analysis;
    private Listing listing;
    private Image image;
    private Symbols names;
    private Map<Long, String> formats = Map.of();
    private Map<Long, String> structOffsets = Map.of();
    private Map<Long, String> comments = Map.of();
    private Types types;

    private List<ViewRow> viewRows = List.of();
    private List<ViewRow> cachedFullRows = null;
    private String cachedFullHash = null;
    private List<Listing.Line> transfers = List.of();
    private List<Integer> hits = List.of();
    private int current;
    private int fontSize = 14;

    Inspector(LongConsumer visit) {
        this.visit = visit;
        configureAsmTable();

        fullMode.setMargin(new Insets(3, 8, 3, 8));
        fullMode.addActionListener(e -> {
            long curRva = selectedRva();
            renderRows(0);
            if (curRva >= 0) select(curRva);
        });
        showBytes.setMargin(new Insets(3, 8, 3, 8));
        showBytes.addActionListener(e -> applyColumnWidths());

        var bar = border(6);
        bar.add(find, BorderLayout.CENTER);
        find.addActionListener(e -> next());
        bar.add(row(matches,
            fullMode,
            showBytes,
            button(I18n.t("다음", "Next"), I18n.t("다음 일치 항목", "Next match"), this::next),
            button(I18n.t("이동", "Follow"), I18n.t("직접 분기/호출 또는 데이터 대상 · Enter", "Follow direct branch/call or data ref · Enter"), this::follow),
            button(I18n.t("문자  R", "Char  R"), I18n.t("선택 행 상수를 문자('A')로 토글", "Toggle constant as char literal"), () -> triggerFormat("char")),
            button(I18n.t("AOB 시그", "Make Sig"), I18n.t("Sigmaker: 선택 위치에서 고유 AOB 시그니처 생성 (Ctrl+Alt+S)", "Sigmaker: create unique AOB signature (Ctrl+Alt+S)"), () -> onSigMake.accept(selectedAddresses())),
            button(I18n.t("복사", "Copy"), I18n.t("선택한 행 복사 (Ctrl+C)", "Copy selected rows (Ctrl+C)"), this::copySelected)), BorderLayout.EAST);
        pad(bar, 2, 8);
        view.add(bar, BorderLayout.NORTH);

        var panel = border(2);
        watch(asm, this::detail);
        jump(asm, this::follow);
        asm.registerKeyboardAction(e -> copySelected(), KeyStroke.getKeyStroke("control C"), JComponent.WHEN_FOCUSED);
        asm.registerKeyboardAction(e -> triggerFormat("char"), KeyStroke.getKeyStroke("R"), JComponent.WHEN_FOCUSED);
        asm.registerKeyboardAction(e -> triggerFormat("dec"), KeyStroke.getKeyStroke("H"), JComponent.WHEN_FOCUSED);
        asm.registerKeyboardAction(e -> onStructOffset.run(), KeyStroke.getKeyStroke("T"), JComponent.WHEN_FOCUSED);
        asm.registerKeyboardAction(e -> onSigMake.accept(selectedAddresses()), KeyStroke.getKeyStroke("control alt S"), JComponent.WHEN_FOCUSED);
        asm.setComponentPopupMenu(buildContextMenu());
        panel.add(scroll(asm));
        pad(details, 5, 10);
        panel.add(details, BorderLayout.SOUTH);

        var right = border(4);
        pad(counts, 6, 10);
        right.add(counts, BorderLayout.NORTH);
        right.add(scroll(flow));
        flow.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        flow.getColumnModel().getColumn(0).setPreferredWidth(82);
        flow.getColumnModel().getColumn(1).setPreferredWidth(185);
        right.setMinimumSize(new Dimension(180, 80));
        panel.setMinimumSize(new Dimension(420, 80));
        var split = split(JSplitPane.HORIZONTAL_SPLIT, panel, right, -1);
        panel.setPreferredSize(new Dimension(640, 300));
        right.setPreferredSize(new Dimension(240, 300));
        split.setResizeWeight(0.84);
        view.add(split);
        watch(flow, i -> { if (i < transfers.size()) select(transfers.get(i).rva()); });
        jump(flow, this::follow);
    }

    private void configureAsmTable() {
        asm.setRowHeight(fontSize + 8);
        asm.setFont(MONO.deriveFont((float) fontSize));
        asm.setShowGrid(false);
        asm.setIntercellSpacing(new Dimension(0, 0));
        asm.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        asm.setSelectionMode(ListSelectionModel.SINGLE_INTERVAL_SELECTION);
        asm.setBackground(surface);
        asm.setForeground(ink);
        asm.getTableHeader().setReorderingAllowed(false);
        asm.setDefaultRenderer(Object.class, new DisasmRenderer());
        applyColumnWidths();
    }

    private void applyColumnWidths() {
        var cm = asm.getColumnModel();
        int addrW = 148 * fontSize / 14;
        int bytesW = showBytes.isSelected() ? (196 * fontSize / 14) : 0;
        int opW = 86 * fontSize / 14;
        int argsW = 540 * fontSize / 14;
        cm.getColumn(0).setMinWidth(60);
        cm.getColumn(0).setPreferredWidth(addrW);
        cm.getColumn(1).setMinWidth(bytesW == 0 ? 0 : 40);
        cm.getColumn(1).setMaxWidth(bytesW == 0 ? 0 : 400);
        cm.getColumn(1).setPreferredWidth(bytesW);
        cm.getColumn(2).setMinWidth(48);
        cm.getColumn(2).setPreferredWidth(opW);
        cm.getColumn(3).setMinWidth(180);
        cm.getColumn(3).setPreferredWidth(argsW);
        asm.revalidate();
        asm.repaint();
    }

    void bindActions(LongConsumer visitData, BiConsumer<List<Long>, String> onFormat,
                     java.util.function.Consumer<List<Long>> onSigMake, BiConsumer<List<Long>, String> onLazyAction,
                     Runnable onStructOffset) {
        this.visitData = visitData;
        this.onFormat = onFormat;
        this.onSigMake = onSigMake;
        this.onLazyAction = onLazyAction;
        this.onStructOffset = onStructOffset;
    }

    void bindCaretRva(LongConsumer onCaretRva) {
        this.onCaretRva = onCaretRva != null ? onCaretRva : rva -> {};
    }

    private JPopupMenu buildContextMenu() {
        var menu = new JPopupMenu();
        addMenu(menu, I18n.t("선택 함수 / 바이너리 전체 전환", "Toggle Selected Function / Full Binary"), () -> fullMode.doClick(0));
        addMenu(menu, I18n.t("원시 바이트 컬럼 표시/숨김", "Show / Hide Opcode Bytes Column"), () -> showBytes.doClick(0));
        menu.addSeparator();
        addMenu(menu, I18n.t("AOB 시그니처 생성 (Sigmaker)   Ctrl+Alt+S", "Make AOB Signature (Sigmaker)   Ctrl+Alt+S"), () -> onSigMake.accept(selectedAddresses()));
        menu.addSeparator();
        addMenu(menu, I18n.t("상수 → 문자('A') 토글   R", "Constant -> Char ('A')   R"), () -> triggerFormat("char"));
        addMenu(menu, I18n.t("상수 16진/10진 토글   H", "Constant Hex / Decimal   H"), () -> triggerFormat("dec"));
        addMenu(menu, I18n.t("구조체 오프셋 적용   T", "Apply Struct Offset   T"), () -> onStructOffset.run());
        menu.addSeparator();
        addMenu(menu, I18n.t("선택 바이트 → C 배열 복사 (LazyIDA)", "Copy Bytes -> C Array"), () -> onLazyAction.accept(selectedAddresses(), "c_array"));
        addMenu(menu, I18n.t("선택 바이트 → Python bytes 복사", "Copy Bytes -> Python bytes"), () -> onLazyAction.accept(selectedAddresses(), "py_bytes"));
        addMenu(menu, I18n.t("선택 바이트 XOR 복호화 미리보기...", "XOR Decode Selected Bytes..."), () -> onLazyAction.accept(selectedAddresses(), "xor_preview"));
        menu.addSeparator();
        addMenu(menu, I18n.t("선택 명령어 복사   Ctrl+C", "Copy Selected Rows   Ctrl+C"), this::copySelected);
        addMenu(menu, I18n.t("현재 뷰 전체 복사", "Copy Entire View"), this::copy);
        return menu;
    }

    private static void addMenu(JPopupMenu menu, String title, Runnable action) {
        var item = new JMenuItem(title);
        item.addActionListener(e -> action.run());
        menu.add(item);
    }

    long selectedRva() {
        int i = asm.getSelectedRow();
        if (i < 0 || i >= viewRows.size()) return -1;
        return viewRows.get(i).rva();
    }

    List<Long> selectedAddresses() {
        if (viewRows.isEmpty()) return List.of();
        int[] sel = asm.getSelectedRows();
        List<Long> rvas = new ArrayList<>(sel.length);
        for (int i : sel) {
            if (i >= 0 && i < viewRows.size() && !viewRows.get(i).isBanner()) {
                rvas.add(viewRows.get(i).line.rva());
            }
        }
        return rvas;
    }

    private void triggerFormat(String mode) {
        var rvas = selectedAddresses();
        if (!rvas.isEmpty()) onFormat.accept(rvas, mode);
    }

    void show(Analysis source, Listing next) {
        boolean sameImg = (image != null && source.image.hash().equals(image.hash()));
        analysis = source;
        listing = next;
        image = source.image;
        names = source.symbols;
        formats = source.book.formats;
        structOffsets = source.book.structOffsets;
        comments = source.book.comments;
        types = source.types;
        if (!sameImg) {
            cachedFullRows = null;
            cachedFullHash = null;
        }
        asm.putClientProperty("omb.highlightToken", null);
        if (fullMode.isSelected() && cachedFullRows != null && image.hash().equals(cachedFullHash)) {
            select(next.range().start());
            updateTransfers();
        } else {
            renderRows(0);
            if (fullMode.isSelected()) select(next.range().start());
        }
    }

    void refreshFormats() {
        if (listing == null) return;
        long rva = selectedRva();
        cachedFullRows = null;
        renderRows(0);
        if (rva >= 0) select(rva);
    }

    private String sectionPrefix(long rva) {
        if (image == null) return "";
        var sec = image.sectionAt(rva);
        String sn = sec != null ? sec.name() : ".text";
        if (sn.length() > 7) sn = sn.substring(0, 7);
        return sn + ":";
    }

    private String operandText(Listing.Line l) {
        String s = DisplayFormat.formatOperands(l, names.operand(l), formats.get(l.rva()), types);
        s = DisplayFormat.formatStructOffset(l, s, structOffsets.get(l.rva()), types);
        String note = comments.get(l.rva());
        if (note != null && !note.isEmpty()) s += "  ; " + note.replace('\n', ' ');
        return s;
    }

    private List<ViewRow> buildFullRows() {
        if (cachedFullRows != null && image != null && image.hash().equals(cachedFullHash)) {
            return cachedFullRows;
        }
        List<ViewRow> out = new ArrayList<>(4096);
        List<Image.Range> allRanges = new ArrayList<>(image.ranges());
        allRanges.sort(Comparator.comparingLong(Image.Range::start));
        int budget = MAX_FULL_ROWS;
        for (var r : allRanges) {
            if (!r.isFunction() && allRanges.size() > 64) continue;
            if (budget <= 0) break;
            String fnName = names.name(r.start());
            out.add(new ViewRow(null, r, "; =============== %s (RVA %08X, %d B) ===============".formatted(fnName, r.start(), r.size())));
            Listing lst = analysis.listing(r);
            for (var l : lst.rows()) {
                if (budget-- <= 0) break;
                out.add(new ViewRow(l, r, null));
            }
        }
        if (budget <= 0) {
            out.add(new ViewRow(null, null, I18n.t(
                "; ... 표시 한도(%,d행) 도달 — 좌측 Functions에서 함수를 선택하거나 검색(Ctrl+Shift+F)을 사용하세요.",
                "; ... display limit (%,d lines) reached — pick a function on the left or press Ctrl+Shift+F to search.").formatted(MAX_FULL_ROWS)));
        }
        cachedFullRows = out;
        cachedFullHash = image.hash();
        return out;
    }

    private void renderRows(int selectRow) {
        if (listing == null || image == null) return;
        if (fullMode.isSelected()) {
            viewRows = buildFullRows();
        } else {
            var rows = listing.rows();
            viewRows = new ArrayList<>(rows.size());
            for (var l : rows) viewRows.add(new ViewRow(l, listing.range(), null));
        }

        Object[][] tableData = new Object[viewRows.size()][4];
        for (int i = 0; i < viewRows.size(); i++) {
            var vr = viewRows.get(i);
            if (vr.isBanner()) {
                tableData[i][0] = vr.range != null ? sectionPrefix(vr.range.start()) + "%08X".formatted(vr.range.start()) : "";
                tableData[i][1] = "";
                tableData[i][2] = "";
                tableData[i][3] = vr.banner;
            } else {
                var l = vr.line;
                tableData[i][0] = sectionPrefix(l.rva()) + "%08X".formatted(l.rva());
                tableData[i][1] = l.bytes();
                tableData[i][2] = l.op();
                tableData[i][3] = operandText(l);
            }
        }
        fill(asm, tableData);
        updateTransfers();
        focus(asm, Math.clamp(selectRow, 0, Math.max(0, viewRows.size() - 1)));
        match();
    }

    private void updateTransfers() {
        if (listing == null) return;
        var rows = listing.rows();
        transfers = rows.stream().filter(l -> l.call() || l.branch() || l.op().equals("ret")).toList();
        fill(flow, transfers.stream().map(l -> new Object[]{"%08X".formatted(l.rva()), l.op() + " " + operandText(l)})
            .toArray(Object[][]::new));
        String scope = fullMode.isSelected() ? I18n.t("전체 %,d행  ·  ", "Full %,d lines  ·  ").formatted(viewRows.size()) : "";
        counts.setText(scope + I18n.t("호출 ", "Calls ") + rows.stream().filter(Listing.Line::call).count() +
            I18n.t(" / 분기 ", " / Branches ") + rows.stream().filter(Listing.Line::branch).count());
    }

    private void focusTop(int row) {
        if (row < 0 || row >= asm.getRowCount()) return;
        asm.setRowSelectionInterval(row, row);
        int lookAhead = Math.min(asm.getRowCount() - 1, row + 18);
        asm.scrollRectToVisible(asm.getCellRect(lookAhead, 0, true));
        asm.scrollRectToVisible(asm.getCellRect(Math.max(0, row - 2), 0, true));
    }

    void select(long rva) {
        for (int i = 0; i < viewRows.size(); i++) {
            var vr = viewRows.get(i);
            if (!vr.isBanner() && vr.line.rva() == rva) { focusTop(i); return; }
        }
        for (int i = 0; i < viewRows.size(); i++) {
            var vr = viewRows.get(i);
            if (vr.isBanner() && vr.range != null && vr.range.start() == rva) {
                focusTop(Math.min(i + 1, viewRows.size() - 1));
                return;
            }
        }
        details.setText(I18n.t("명령 시작점이 아닙니다. RVA %08X", "Not an instruction boundary: RVA %08X").formatted(rva));
    }

    private void detail(int i) {
        if (i < 0 || i >= viewRows.size()) return;
        var vr = viewRows.get(i);
        if (vr.isBanner()) {
            if (vr.range != null) {
                onCaretRva.accept(vr.range.start());
                details.setText("VA %016X  |  %s (%d B)".formatted(image.base() + vr.range.start(),
                    names.name(vr.range.start()), vr.range.size()));
            }
            return;
        }
        var l = vr.line;
        onCaretRva.accept(l.rva());
        String tok = null;
        if (!l.args().isEmpty()) {
            String first = l.args().split(",")[0].replaceAll(".*ptr\\s*", "").replaceAll("[\\[\\]+\\-* ]", " ").trim().split("\\s+")[0];
            if (first.matches("[A-Za-z_][A-Za-z0-9_]{1,32}")) tok = first;
        }
        asm.putClientProperty("omb.highlightToken", tok);
        asm.repaint();
        String fmt = formats.get(l.rva());
        String tag = fmt == null ? "" : " [" + fmt + "]";
        String guide = InsnExplain.describe(l);
        String hint = guide.isEmpty() ? "" : "    ·    " + guide;
        long fileOff = vr.range != null ? (vr.range.offset() + l.rva() - vr.range.start()) : Math.max(0, image.rawOffset(l.rva(), 1));
        String fnTag = vr.range != null ? (names.name(vr.range.start()) + "+0x" + Long.toHexString(l.rva() - vr.range.start())) : "";
        details.setText("FILE %08X  |  VA %016X  (%s)  |  %s %s%s%s"
            .formatted(fileOff, image.base() + l.rva(), fnTag, l.op(), operandText(l), tag, hint));
        details.setToolTipText(details.getText());
    }

    private void follow() {
        int i = asm.getSelectedRow();
        if (i < 0 || i >= viewRows.size()) return;
        var vr = viewRows.get(i);
        if (vr.isBanner()) {
            if (vr.range != null) visit.accept(vr.range.start());
            return;
        }
        var l = vr.line;
        if (l.target() != -1) visit.accept(l.target());
        else if (l.relative() != -1 && image.sectionAt(l.relative()) != null) visitData.accept(l.relative());
        else details.setText(I18n.t("직접 이동할 수 있는 주소가 없습니다.  ", "No direct jump/data target on this line:  ") + l.asm());
    }

    private void match() {
        if (viewRows.isEmpty()) return;
        String term = find.getText().strip().toLowerCase(Locale.ROOT);
        hits = term.isEmpty() ? List.of() : java.util.stream.IntStream.range(0, viewRows.size())
            .filter(i -> {
                var vr = viewRows.get(i);
                if (vr.isBanner()) return vr.banner.toLowerCase(Locale.ROOT).contains(term);
                return (vr.line.asm() + " " + operandText(vr.line)).toLowerCase(Locale.ROOT).contains(term);
            })
            .boxed().toList();
        current = -1;
        matches.setText(term.isEmpty() ? "" : hits.size() + I18n.t("개", " hits"));
        if (!hits.isEmpty()) next();
    }

    private void next() {
        if (hits.isEmpty()) return;
        current = (current + 1) % hits.size();
        matches.setText((current + 1) + " / " + hits.size());
        focus(asm, hits.get(current));
    }

    private void copySelected() {
        if (viewRows.isEmpty()) return;
        int[] sel = asm.getSelectedRows();
        if (sel.length == 0) return;
        var text = new StringBuilder();
        for (int i : sel) {
            if (i >= 0 && i < viewRows.size()) {
                var vr = viewRows.get(i);
                if (vr.isBanner()) text.append(vr.banner).append('\n');
                else {
                    var l = vr.line;
                    text.append("%08X  %-32s  %s %s%n".formatted(l.rva(), l.bytes(), l.op(), operandText(l)));
                }
            }
        }
        try {
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(text.toString()), null);
            details.setText(I18n.t("선택한 " + sel.length + "행을 복사했습니다.", "Copied " + sel.length + " selected line(s)."));
        } catch (IllegalStateException e) {
            details.setText(I18n.t("클립보드를 다른 프로그램에서 사용 중입니다.", "Clipboard busy."));
        }
    }

    private void copy() {
        if (viewRows.isEmpty()) return;
        var text = new StringBuilder();
        for (var vr : viewRows) {
            if (vr.isBanner()) text.append(vr.banner).append('\n');
            else text.append(vr.line.text()).append('\n');
        }
        try {
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(text.toString()), null);
            details.setText(I18n.t("현재 뷰 전체를 복사했습니다.  " + viewRows.size() + "행", "Copied entire view (" + viewRows.size() + " lines)."));
        } catch (IllegalStateException e) {
            details.setText(I18n.t("클립보드 사용 중", "Clipboard busy."));
        }
    }

    void zoom(int size) {
        fontSize = size;
        for (JTable t : List.of(asm, flow)) {
            t.setFont(MONO.deriveFont((float) size));
            t.setRowHeight(size + 8);
        }
        applyColumnWidths();
    }

    /** Custom IDA View-A multi-token syntax painter for crisp dark/light disassembly readability. */
    @SuppressWarnings("serial")
    private final class DisasmRenderer extends DefaultTableCellRenderer {
        private int paintRow, paintCol;
        private boolean paintSel;
        private String paintText = "";

        @Override public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected,
                                                                 boolean hasFocus, int row, int column) {
            super.getTableCellRendererComponent(table, value, isSelected, false, row, column);
            paintRow = row;
            paintCol = column;
            paintSel = isSelected;
            paintText = value == null ? "" : value.toString();
            setFont(table.getFont());
            boolean banner = row >= 0 && row < viewRows.size() && viewRows.get(row).isBanner();
            Color rowBg = isSelected ? tone(0x3a3723, 0xfff0b3)
                : (banner ? tone(0x1e222b, 0xe8edf5) : surface);
            setBackground(rowBg);
            setForeground(ink);
            setText("");
            setBorder(BorderFactory.createEmptyBorder(0, column == 0 ? 14 : 6, 0, 6));
            return this;
        }

        @Override protected void paintComponent(Graphics g) {
            var g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            int w = getWidth(), h = getHeight();
            g2.setColor(getBackground());
            g2.fillRect(0, 0, w, h);

            boolean banner = paintRow >= 0 && paintRow < viewRows.size() && viewRows.get(paintRow).isBanner();
            ViewRow vr = (paintRow >= 0 && paintRow < viewRows.size()) ? viewRows.get(paintRow) : null;
            g2.setFont(getFont());
            var fm = g2.getFontMetrics();
            int y = (h - fm.getHeight()) / 2 + fm.getAscent();

            if (paintCol == 0) {
                // IDA-style subtle cyan continuity dot in left gutter
                if (!banner) {
                    g2.setColor(tone(0x3b8ed0, 0x2b6cb0));
                    g2.fillOval(5, h / 2 - 2, 4, 4);
                }
                g2.setColor(banner ? gold : muted);
                g2.drawString(paintText, 15, y);
            } else if (paintCol == 1) {
                g2.setColor(muted);
                g2.drawString(paintText, 6, y);
            } else if (paintCol == 2) {
                g2.setColor(mnemonicColor(paintText));
                g2.drawString(paintText, 6, y);
            } else if (paintCol == 3) {
                if (banner) {
                    g2.setColor(gold);
                    g2.drawString(paintText, 6, y);
                } else {
                    paintOperandTokens(g2, fm, paintText, 6, y);
                }
            }

            // Subtle IDA-style dashed separator line under `ret` / `retn` instructions
            if (vr != null && !vr.isBanner() && (vr.line.op().equals("ret") || vr.line.op().equals("retn"))) {
                g2.setColor(tone(0x3a404c, 0xc0c8d4));
                var dashed = new BasicStroke(1f, BasicStroke.CAP_BUTT, BasicStroke.JOIN_MITER, 10f, new float[]{4f, 4f}, 0f);
                g2.setStroke(dashed);
                g2.drawLine(0, h - 1, w, h - 1);
            }
            g2.dispose();
        }

        private Color mnemonicColor(String op) {
            if (op.isEmpty()) return ink;
            if (op.equals("call")) return accent;
            if (op.equals("ret") || op.equals("retn") || op.equals("int3") || op.equals("ud2")) return rose;
            if (op.startsWith("j")) return gold;
            if (op.equals("nop")) return muted;
            return tone(0xeef2f7, 0x14181f);
        }

        private void paintOperandTokens(Graphics2D g2, FontMetrics fm, String text, int x, int y) {
            String hiTok = (String) asm.getClientProperty("omb.highlightToken");
            Color regCol = tone(0x6fd6ff, 0x0b6699);
            Color localCol = tone(0xf7ba63, 0xa85508);
            Color immCol = tone(0xf29479, 0xb33a1e);
            Color symCol = tone(0x82bfff, 0x1751b0);
            Color punctCol = tone(0x838d9c, 0x626c7a);
            Color hiPill = tone(0x4f4624, 0xffe699);

            var m = ASM_TOK.matcher(text);
            int curX = x;
            while (m.find()) {
                String tok = m.group();
                int tw = fm.stringWidth(tok);
                if (hiTok != null && !paintSel && tok.equals(hiTok)) {
                    g2.setColor(hiPill);
                    g2.fillRoundRect(curX - 1, y - fm.getAscent(), tw + 2, fm.getHeight(), 4, 4);
                }
                g2.setColor(tokenColor(tok, regCol, localCol, immCol, symCol, punctCol));
                g2.drawString(tok, curX, y);
                curX += tw;
            }
        }

        private Color tokenColor(String tok, Color regCol, Color localCol, Color immCol, Color symCol, Color punctCol) {
            char c0 = tok.charAt(0);
            if (c0 == ';') return muted;
            if (c0 == '"' || c0 == '\'') return green;
            if (c0 == '[' || c0 == ']' || c0 == ',' || c0 == '+' || c0 == '-' || c0 == '*' || c0 == ':') return punctCol;
            if (tok.equals("byte") || tok.equals("word") || tok.equals("dword") || tok.equals("qword")
                    || tok.equals("xmmword") || tok.equals("ymmword") || tok.equals("ptr")) return punctCol;
            if (tok.startsWith("local_") || tok.startsWith("stack_") || tok.startsWith("var_")) return localCol;
            if (tok.startsWith("sub_") || tok.startsWith("loc_") || tok.startsWith("g_") || tok.startsWith("j_")) return symCol;
            if (Character.isDigit(c0) || tok.startsWith("0x")) return immCol;
            if (isReg(tok)) return regCol;
            return symCol;
        }

        private boolean isReg(String t) {
            return switch (t) {
                case "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip",
                     "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip",
                     "ax", "bx", "cx", "dx", "si", "di", "bp", "sp",
                     "al", "ah", "bl", "bh", "cl", "ch", "dl", "dh", "sil", "dil", "bpl", "spl",
                     "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
                     "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
                     "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w",
                     "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b",
                     "cs", "ds", "es", "fs", "gs", "ss" -> true;
                default -> (t.startsWith("xmm") || t.startsWith("ymm") || t.startsWith("zmm")) && t.length() <= 5;
            };
        }
    }
}
