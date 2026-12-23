package omb;

import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.awt.event.*;
import java.awt.geom.Path2D;
import java.awt.geom.Point2D;
import java.awt.geom.Rectangle2D;
import java.util.*;
import java.util.List;
import java.util.function.BiConsumer;
import java.util.function.LongConsumer;
import javax.swing.*;
import static omb.Style.*;

final class GraphPane {
    private static final class Box {
        final Rectangle bounds;
        final Flow.Block block;
        Box(Rectangle bounds, Flow.Block block) { this.bounds = bounds; this.block = block; }
    }

    private final List<Box> boxes = new ArrayList<>();
    final JPanel canvas = new JPanel() {
        @Override protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            render((Graphics2D) g);
        }
    };
    final JPanel view = border(0);
    final Camera camera = new Camera(canvas);
    final JToggleButton selectMode = Style.toggle(I18n.t("영역 선택", "Box Select"), I18n.t("드래그로 여러 블록·명령 영역 선택", "Marquee select multiple blocks/lines"));
    final JLabel selInfo = text("", BODY, accent);

    private final LongConsumer select, open;
    private BiConsumer<List<Long>, String> onFormat = (rvas, mode) -> {};
    private java.util.function.Consumer<List<Long>> onSigMake = rvas -> {};
    private BiConsumer<List<Long>, String> onLazyAction = (rvas, kind) -> {};
    private Runnable onStructOffset = () -> {};
    private Symbols symbols;
    private Map<Long, String> formats = Map.of();
    private Map<Long, String> structOffsets = Map.of();
    private Map<Long, String> comments = Map.of();
    private Map<Long, String> blockColors = Map.of();
    private Set<Long> foldedBlocks = Set.of();
    private BiConsumer<Long, String> onBlockColor = (rva, color) -> {};
    private LongConsumer onBlockFold = rva -> {};
    private Types types;
    private String highlightToken;
    private long cursor;
    private int row = 21;
    private int width, height;
    private Flow graph;
    private int lastRevision = -1;
    private boolean showMinimap = true;
    private final HashSet<Long> expanded = new HashSet<>();
    private final LinkedHashSet<Long> selectedRvas = new LinkedHashSet<>();

    // Character-level text selection state (just like selecting text in a browser/editor/IDA Graph)
    private Box textSelBox;
    private int textStartRow = -1, textStartCol = -1;
    private int textEndRow = -1, textEndCol = -1;
    private boolean textDragging;

    // Marquee selection (Shift+drag or selectMode) & Block header drag
    private Point2D.Double dragStartWorld, dragCurWorld;
    private Box draggingBox;
    private double dragBoxOffX, dragBoxOffY;
    private boolean dragMoved;
    private static final int FIRST = 4, LAST = 3;

    private boolean manuallyFolded(Flow.Block b) { return foldedBlocks.contains(b.start()); }
    private boolean folded(Flow.Block b) {
        return !manuallyFolded(b) && b.lines().size() > FIRST + LAST + 2 && !expanded.contains(b.start());
    }
    private int rows(Flow.Block b) {
        if (manuallyFolded(b)) return 1;
        return folded(b) ? FIRST + LAST + 1 : b.lines().size();
    }
    private int original(Flow.Block b, int i) {
        if (manuallyFolded(b)) return -2;
        if (!folded(b) || i < FIRST) return i;
        return i == FIRST ? -1 : b.lines().size() - LAST + i - FIRST - 1;
    }
    private void toggle(Flow.Block b) {
        if (!expanded.add(b.start())) expanded.remove(b.start());
        cursor = b.start();
        clearTextSelection();
        select.accept(cursor);
        arrange();
    }

    private Box boxAt(Point2D.Double world) {
        int x = (int) world.x, y = (int) world.y;
        for (int i = boxes.size() - 1; i >= 0; i--) {
            if (boxes.get(i).bounds.contains(x, y)) return boxes.get(i);
        }
        return null;
    }

    private String rowText(Flow.Block b, int visualRow) {
        int idx = original(b, visualRow);
        if (idx == -2) return I18n.t("[+ " + b.lines().size() + " instructions folded — 클릭하여 펼치기]", "[+ " + b.lines().size() + " instructions folded — click to expand]");
        if (idx < 0) return "...  " + (b.lines().size() - FIRST - LAST) + " more instructions";
        return format(b.lines().get(idx));
    }

    private int charAt(Box box, int visualRow, double worldX) {
        String s = rowText(box.block, visualRow);
        var fm = canvas.getFontMetrics(MONO);
        double relX = worldX - (box.bounds.x + 11);
        if (relX <= 0) return 0;
        for (int c = 1; c <= s.length(); c++) {
            int w = fm.stringWidth(s.substring(0, c));
            int prev = fm.stringWidth(s.substring(0, c - 1));
            if (relX < (prev + w) / 2.0) return c - 1;
        }
        return s.length();
    }

    private void clearTextSelection() {
        textSelBox = null;
        textStartRow = textStartCol = textEndRow = textEndCol = -1;
        textDragging = false;
    }

    boolean hasTextSelection() {
        return textSelBox != null && textStartRow >= 0 && textEndRow >= 0
            && (textStartRow != textEndRow || textStartCol != textEndCol);
    }

    String selectedText() {
        if (!hasTextSelection()) return "";
        int r0 = textStartRow, c0 = textStartCol, r1 = textEndRow, c1 = textEndCol;
        if (r0 > r1 || (r0 == r1 && c0 > c1)) {
            int tr = r0; r0 = r1; r1 = tr;
            int tc = c0; c0 = c1; c1 = tc;
        }
        var sb = new StringBuilder();
        int maxR = rows(textSelBox.block) - 1;
        r0 = Math.clamp(r0, 0, maxR);
        r1 = Math.clamp(r1, 0, maxR);
        for (int r = r0; r <= r1; r++) {
            String line = rowText(textSelBox.block, r);
            int a = (r == r0) ? Math.clamp(c0, 0, line.length()) : 0;
            int b = (r == r1) ? Math.clamp(c1, 0, line.length()) : line.length();
            if (r > r0) sb.append('\n');
            sb.append(line, Math.min(a, b), Math.max(a, b));
        }
        return sb.toString();
    }

    private void syncTextSelectedRvas() {
        selectedRvas.clear();
        if (textSelBox == null || textStartRow < 0 || textEndRow < 0) return;
        int r0 = Math.min(textStartRow, textEndRow);
        int r1 = Math.max(textStartRow, textEndRow);
        int maxR = rows(textSelBox.block) - 1;
        for (int r = Math.clamp(r0, 0, maxR); r <= Math.clamp(r1, 0, maxR); r++) {
            int idx = original(textSelBox.block, r);
            if (idx >= 0) selectedRvas.add(textSelBox.block.lines().get(idx).rva());
        }
        if (!selectedRvas.isEmpty()) {
            cursor = selectedRvas.iterator().next();
            select.accept(cursor);
        }
        syncSelectionLabel();
    }

    GraphPane(LongConsumer select, LongConsumer open) {
        this.select = select;
        this.open = open;
        canvas.setBackground(bg);
        canvas.setFocusable(true);
        selectMode.setToolTipText(I18n.t(
            "켜면 빈 배경에서도 좌클릭 드래그로 다중 블록을 사각형 선택합니다 (블록 내 글씨 드래그는 항상 텍스트 선택)",
            "When toggled ON, left-dragging background marquee-selects multiple blocks (dragging inside a block always selects text)"));
        selectMode.setMargin(new Insets(3, 8, 3, 8));

        camera.setAllowPan(e -> {
            if (e.isShiftDown() || selectMode.isSelected()) return false;
            return boxAt(camera.world(e.getPoint())) == null;
        });

        view.add(camera.toolbar(this::center, selInfo, selectMode,
            button(I18n.t("문자  R", "Char  R"), I18n.t("선택 줄 상수를 문자('A')로 토글", "Toggle constant as char"), () -> triggerFormat("char")),
            button(I18n.t("선택 복사", "Copy"), I18n.t("드래그한 글씨 또는 선택 명령어 복사 (Ctrl+C)", "Copy selected text or instructions (Ctrl+C)"), this::copySelected)), BorderLayout.NORTH);
        view.add(canvas);

        var mouse = new MouseAdapter() {
            @Override public void mouseMoved(MouseEvent e) {
                var world = camera.world(e.getPoint());
                Box hit = boxAt(world);
                if (hit == null) canvas.setCursor(Cursor.getDefaultCursor());
                else if (world.y < hit.bounds.y + 25) canvas.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
                else canvas.setCursor(Cursor.getPredefinedCursor(Cursor.TEXT_CURSOR));
            }

            @Override public void mousePressed(MouseEvent e) {
                if (!SwingUtilities.isLeftMouseButton(e)) return;
                canvas.requestFocusInWindow();
                dragStartWorld = null;
                dragCurWorld = null;
                draggingBox = null;
                textDragging = false;
                dragMoved = false;

                var world = camera.world(e.getPoint());
                Box hit = boxAt(world);

                // 1. Shift+Drag or SelectMode ON on background -> Marquee box select across blocks
                if ((e.isShiftDown() && hit == null) || (selectMode.isSelected() && hit == null)) {
                    clearTextSelection();
                    dragStartWorld = world;
                    dragCurWorld = world;
                    if (!e.isControlDown()) selectedRvas.clear();
                    updateSelectionFromMarquee();
                    canvas.repaint();
                    return;
                }

                if (hit != null) {
                    boolean inHeader = world.y < hit.bounds.y + 25;
                    boolean onFoldBtn = inHeader && hit.block.lines().size() > FIRST + LAST + 2
                        && world.x >= hit.bounds.x + hit.bounds.width - 38;
                    if (inHeader && !onFoldBtn) {
                        // 2. Dragging a block's title bar moves the block
                        clearTextSelection();
                        draggingBox = hit;
                        dragBoxOffX = world.x - hit.bounds.x;
                        dragBoxOffY = world.y - hit.bounds.y;
                        cursor = hit.block.start();
                        select.accept(cursor);
                        canvas.repaint();
                    } else if (!inHeader) {
                        // 3. Dragging inside instruction text -> genuine character-level text selection!
                        int vr = Math.clamp((int) ((world.y - hit.bounds.y - 26) / row), 0, rows(hit.block) - 1);
                        int col = charAt(hit, vr, world.x);
                        if (e.isShiftDown() && textSelBox == hit && textStartRow >= 0) {
                            textEndRow = vr;
                            textEndCol = col;
                        } else {
                            textSelBox = hit;
                            textStartRow = textEndRow = vr;
                            textStartCol = textEndCol = col;
                        }
                        textDragging = true;
                        syncTextSelectedRvas();
                        canvas.repaint();
                    }
                }
            }

            @Override public void mouseDragged(MouseEvent e) {
                if (draggingBox != null) {
                    var world = camera.world(e.getPoint());
                    int nx = Math.max(8, (int) Math.round(world.x - dragBoxOffX));
                    int ny = Math.max(8, (int) Math.round(world.y - dragBoxOffY));
                    draggingBox.bounds.setLocation(nx, ny);
                    width = Math.max(width, nx + draggingBox.bounds.width + 64);
                    height = Math.max(height, ny + draggingBox.bounds.height + 64);
                    dragMoved = true;
                    canvas.setCursor(Cursor.getPredefinedCursor(Cursor.MOVE_CURSOR));
                    canvas.repaint();
                    return;
                }
                if (textDragging && textSelBox != null) {
                    var world = camera.world(e.getPoint());
                    int vr = Math.clamp((int) ((world.y - textSelBox.bounds.y - 26) / row), 0, rows(textSelBox.block) - 1);
                    int col = charAt(textSelBox, vr, world.x);
                    if (vr != textEndRow || col != textEndCol) {
                        textEndRow = vr;
                        textEndCol = col;
                        dragMoved = true;
                        syncTextSelectedRvas();
                        canvas.repaint();
                    }
                    return;
                }
                if (dragStartWorld != null) {
                    dragCurWorld = camera.world(e.getPoint());
                    if (dragCurWorld.distance(dragStartWorld) >= 3) dragMoved = true;
                    updateSelectionFromMarquee();
                    canvas.repaint();
                }
            }

            @Override public void mouseReleased(MouseEvent e) {
                if (draggingBox != null) {
                    draggingBox = null;
                    canvas.setCursor(Cursor.getDefaultCursor());
                    canvas.repaint();
                }
                if (textDragging) {
                    textDragging = false;
                    canvas.repaint();
                }
                if (dragStartWorld != null) {
                    dragStartWorld = null;
                    dragCurWorld = null;
                    canvas.repaint();
                }
            }

            @Override public void mouseClicked(MouseEvent e) {
                if (!SwingUtilities.isLeftMouseButton(e) || dragMoved) return;
                var point = camera.world(e.getPoint());
                int y = (int) point.y;
                Box box = boxAt(point);
                if (box != null) {
                    var lines = box.block.lines();
                    int vr = Math.clamp((y - box.bounds.y - 26) / row, 0, rows(box.block) - 1);
                    int i = original(box.block, vr);
                    if (i == -2) {
                        onBlockFold.accept(box.block.start());
                        return;
                    }
                    if (i < 0 || (y < box.bounds.y + 25 && lines.size() > FIRST + LAST + 2)) {
                        toggle(box.block);
                        return;
                    }
                    var line = lines.get(i);
                    cursor = line.rva();
                    // Pick exact token under clicked character for IDA-style token highlight!
                    String full = rowText(box.block, vr);
                    int col = charAt(box, vr, point.x);
                    highlightToken = wordAt(full, col);
                    if (highlightToken == null) highlightToken = extractHighlightToken(line);
                    if (e.isControlDown()) {
                        if (!selectedRvas.remove(cursor)) selectedRvas.add(cursor);
                    } else if (!e.isShiftDown()) {
                        clearTextSelection();
                        selectedRvas.clear();
                        selectedRvas.add(cursor);
                    }
                    syncSelectionLabel();
                    select.accept(cursor);
                    canvas.repaint();
                    if (e.getClickCount() == 2) open.accept(line.target() == -1 ? cursor : line.target());
                } else if (!e.isShiftDown() && !e.isControlDown()) {
                    clearTextSelection();
                    selectedRvas.clear();
                    highlightToken = null;
                    syncSelectionLabel();
                    canvas.repaint();
                }
            }
        };
        canvas.addMouseListener(mouse);
        canvas.addMouseMotionListener(mouse);

        canvas.registerKeyboardAction(e -> copySelected(), KeyStroke.getKeyStroke("control C"), JComponent.WHEN_FOCUSED);
        canvas.registerKeyboardAction(e -> triggerFormat("char"), KeyStroke.getKeyStroke("R"), JComponent.WHEN_FOCUSED);
        canvas.registerKeyboardAction(e -> triggerFormat("dec"), KeyStroke.getKeyStroke("H"), JComponent.WHEN_FOCUSED);
        canvas.registerKeyboardAction(e -> onStructOffset.run(), KeyStroke.getKeyStroke("T"), JComponent.WHEN_FOCUSED);
        canvas.registerKeyboardAction(e -> onSigMake.accept(selectedAddresses()), KeyStroke.getKeyStroke("control alt S"), JComponent.WHEN_FOCUSED);
        canvas.registerKeyboardAction(e -> { clearTextSelection(); selectedRvas.clear(); highlightToken = null; syncSelectionLabel(); canvas.repaint(); },
            KeyStroke.getKeyStroke("ESCAPE"), JComponent.WHEN_FOCUSED);
        canvas.registerKeyboardAction(e -> stepLine(-1), KeyStroke.getKeyStroke("UP"), JComponent.WHEN_FOCUSED);
        canvas.registerKeyboardAction(e -> stepLine(1), KeyStroke.getKeyStroke("DOWN"), JComponent.WHEN_FOCUSED);
        canvas.setComponentPopupMenu(buildContextMenu());
    }

    private static String wordAt(String s, int col) {
        if (s == null || s.isEmpty() || col < 0 || col > s.length()) return null;
        int p = Math.min(col, s.length() - 1);
        if (!isWordChar(s.charAt(p)) && p > 0 && isWordChar(s.charAt(p - 1))) p--;
        if (!isWordChar(s.charAt(p))) return null;
        int a = p, b = p + 1;
        while (a > 0 && isWordChar(s.charAt(a - 1))) a--;
        while (b < s.length() && isWordChar(s.charAt(b))) b++;
        String w = s.substring(a, b);
        return w.length() >= 2 && !w.matches("[0-9A-F]{8}") ? w : null;
    }

    private static boolean isWordChar(char c) { return Character.isLetterOrDigit(c) || c == '_'; }

    void bindFormat(BiConsumer<List<Long>, String> onFormat,
                    java.util.function.Consumer<List<Long>> onSigMake,
                    BiConsumer<List<Long>, String> onLazyAction,
                    Runnable onStructOffset) {
        this.onFormat = onFormat;
        this.onSigMake = onSigMake;
        this.onLazyAction = onLazyAction;
        this.onStructOffset = onStructOffset;
    }

    void bindBlockTags(BiConsumer<Long, String> onBlockColor, LongConsumer onBlockFold) {
        this.onBlockColor = onBlockColor;
        this.onBlockFold = onBlockFold;
    }

    private long currentBlockStart() {
        for (var box : boxes) {
            if (cursor >= box.block.start() && cursor <= box.block.tail().rva()) return box.block.start();
        }
        return boxes.isEmpty() ? -1 : boxes.getFirst().block.start();
    }

    private JPopupMenu buildContextMenu() {
        var menu = new JPopupMenu();
        addMenu(menu, I18n.t("선택 글씨 / 명령어 복사   Ctrl+C", "Copy Selected Text / Instructions   Ctrl+C"), this::copySelected);
        addMenu(menu, I18n.t("AOB 시그니처 생성 (Sigmaker)   Ctrl+Alt+S", "Make AOB Signature (Sigmaker)   Ctrl+Alt+S"), () -> onSigMake.accept(selectedAddresses()));
        menu.addSeparator();
        addMenu(menu, I18n.t("선택 줄 상수 → 문자('A') 토글   R", "Constant -> Char ('A')   R"), () -> triggerFormat("char"));
        addMenu(menu, I18n.t("선택 줄 상수 16진/10진 토글   H", "Constant Hex / Decimal   H"), () -> triggerFormat("dec"));
        addMenu(menu, I18n.t("구조체 오프셋 적용   T", "Apply Struct Offset   T"), () -> onStructOffset.run());
        menu.addSeparator();
        var colorMenu = new JMenu(I18n.t("블록 색상 태깅", "Block Color Tag"));
        addMenu(colorMenu, I18n.t("빨강 (의심/중요)", "Red (Suspicious / Key)"), () -> { long b = currentBlockStart(); if (b >= 0) onBlockColor.accept(b, "red"); });
        addMenu(colorMenu, I18n.t("주황 (주의/난독화)", "Amber (Caution / Obfuscated)"), () -> { long b = currentBlockStart(); if (b >= 0) onBlockColor.accept(b, "amber"); });
        addMenu(colorMenu, I18n.t("초록 (분석 완료)", "Green (Analyzed)"), () -> { long b = currentBlockStart(); if (b >= 0) onBlockColor.accept(b, "green"); });
        addMenu(colorMenu, I18n.t("파랑 (분기/참조)", "Blue (Branch / Ref)"), () -> { long b = currentBlockStart(); if (b >= 0) onBlockColor.accept(b, "blue"); });
        addMenu(colorMenu, I18n.t("색상 초기화", "Clear Color"), () -> { long b = currentBlockStart(); if (b >= 0) onBlockColor.accept(b, ""); });
        menu.add(colorMenu);
        addMenu(menu, I18n.t("현재 블록 접기 / 펼치기", "Fold / Unfold Block"), () -> { long b = currentBlockStart(); if (b >= 0) onBlockFold.accept(b); });
        menu.addSeparator();
        addMenu(menu, I18n.t("선택 바이트 → C 배열 복사 (LazyIDA)", "Copy Bytes -> C Array"), () -> onLazyAction.accept(selectedAddresses(), "c_array"));
        addMenu(menu, I18n.t("선택 바이트 → Python bytes 복사", "Copy Bytes -> Python bytes"), () -> onLazyAction.accept(selectedAddresses(), "py_bytes"));
        addMenu(menu, I18n.t("선택 바이트 XOR 복호화 미리보기...", "XOR Decode Selected Bytes..."), () -> onLazyAction.accept(selectedAddresses(), "xor_preview"));
        menu.addSeparator();
        addMenu(menu, I18n.t("미니맵 표시 전환", "Toggle Minimap"), () -> { showMinimap = !showMinimap; canvas.repaint(); });
        return menu;
    }

    private static void addMenu(JPopupMenu menu, String title, Runnable action) {
        var item = new JMenuItem(title);
        item.addActionListener(e -> action.run());
        menu.add(item);
    }

    private static void addMenu(JMenu menu, String title, Runnable action) {
        var item = new JMenuItem(title);
        item.addActionListener(e -> action.run());
        menu.add(item);
    }

    List<Long> selectedAddresses() {
        if (!selectedRvas.isEmpty()) return List.copyOf(selectedRvas);
        return cursor >= 0 ? List.of(cursor) : List.of();
    }

    private void triggerFormat(String mode) {
        var list = selectedAddresses();
        if (!list.isEmpty()) onFormat.accept(list, mode);
    }

    private void stepLine(int delta) {
        if (graph == null) return;
        for (var box : boxes) {
            var lines = box.block.lines();
            for (int i = 0; i < lines.size(); i++) {
                if (lines.get(i).rva() == cursor) {
                    int next = Math.clamp(i + delta, 0, lines.size() - 1);
                    cursor = lines.get(next).rva();
                    clearTextSelection();
                    selectedRvas.clear();
                    selectedRvas.add(cursor);
                    syncSelectionLabel();
                    select.accept(cursor);
                    canvas.repaint();
                    return;
                }
            }
        }
    }

    private Rectangle2D.Double marqueeRect() {
        if (dragStartWorld == null || dragCurWorld == null) return null;
        double rx = Math.min(dragStartWorld.x, dragCurWorld.x);
        double ry = Math.min(dragStartWorld.y, dragCurWorld.y);
        double rw = Math.max(1.0, Math.abs(dragCurWorld.x - dragStartWorld.x));
        double rh = Math.max(1.0, Math.abs(dragCurWorld.y - dragStartWorld.y));
        return new Rectangle2D.Double(rx, ry, rw, rh);
    }

    private void updateSelectionFromMarquee() {
        var rect = marqueeRect();
        if (rect == null) return;
        selectedRvas.clear();
        for (var box : boxes) {
            var r = box.bounds;
            if (!rect.intersects(r)) continue;
            for (int i = 0; i < rows(box.block); i++) {
                int idx = original(box.block, i);
                if (idx < 0) continue;
                int lineTop = r.y + 26 + i * row;
                Rectangle2D.Double lineRect = new Rectangle2D.Double(r.x, lineTop, r.width, row);
                if (rect.intersects(lineRect)) {
                    selectedRvas.add(box.block.lines().get(idx).rva());
                }
            }
        }
        if (!selectedRvas.isEmpty()) {
            cursor = selectedRvas.iterator().next();
            select.accept(cursor);
        }
        syncSelectionLabel();
    }

    private void syncSelectionLabel() {
        if (hasTextSelection()) {
            String s = selectedText();
            selInfo.setText(I18n.t("글씨 선택 " + s.length() + "자 (" + selectedRvas.size() + "행)",
                "Selected " + s.length() + " chars (" + selectedRvas.size() + " lines)"));
        } else {
            selInfo.setText(selectedRvas.size() > 1 ? I18n.t("선택 " + selectedRvas.size() + "행", selectedRvas.size() + " lines selected") : "");
        }
    }

    void copySelected() {
        if (graph == null) return;
        String text;
        if (hasTextSelection()) {
            text = selectedText();
        } else {
            Set<Long> want = selectedRvas.isEmpty() ? Set.of(cursor) : selectedRvas;
            var sb = new StringBuilder();
            for (var box : boxes) {
                for (var l : box.block.lines()) {
                    if (want.contains(l.rva())) sb.append(format(l)).append('\n');
                }
            }
            text = sb.toString();
        }
        if (text.isEmpty()) return;
        try {
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(text), null);
            selInfo.setText(I18n.t("복사됨 (" + text.length() + "자)", "Copied (" + text.length() + " chars)"));
        } catch (IllegalStateException ex) {
            selInfo.setText(I18n.t("클립보드 사용 중", "Clipboard busy"));
        }
    }

    void show(Flow flow, Symbols names, long current) {
        show(flow, names, current, Map.of(), Map.of(), Map.of(), null, 0);
    }

    void show(Flow flow, Symbols names, long current, Map<Long, String> fmts,
              Map<Long, String> soff, Map<Long, String> notes, Types t, int revision) {
        show(flow, names, current, fmts, soff, notes, Map.of(), Set.of(), t, revision);
    }

    void show(Flow flow, Symbols names, long current, Map<Long, String> fmts,
              Map<Long, String> soff, Map<Long, String> notes, Map<Long, String> bCols, Set<Long> bFolds, Types t, int revision) {
        if (flow == graph && cursor == current && lastRevision == revision) return;
        if (flow != graph) {
            expanded.clear();
            clearTextSelection();
            selectedRvas.clear();
            highlightToken = null;
            syncSelectionLabel();
        }
        cursor = current;
        graph = flow;
        symbols = names;
        formats = fmts == null ? Map.of() : fmts;
        structOffsets = soff == null ? Map.of() : soff;
        comments = notes == null ? Map.of() : notes;
        blockColors = bCols == null ? Map.of() : bCols;
        foldedBlocks = bFolds == null ? Set.of() : bFolds;
        types = t;
        lastRevision = revision;
        for (var block : graph.blocks()) {
            if (folded(block) && current >= block.lines().get(FIRST).rva() &&
                    current < block.lines().get(block.lines().size() - LAST).rva()) expanded.add(block.start());
        }
        arrange();
    }

    private void arrange() {
        var flow = graph;
        boxes.clear();
        clearTextSelection();
        int n = flow.blocks().size();
        int[] depth = new int[n];
        int levels = 1;
        for (int i = 0; i < n; i++) {
            var b = flow.blocks().get(i);
            for (int j : new int[]{b.taken(), b.next()})
                if (j > i) depth[j] = Math.max(depth[j], depth[i] + 1);
            levels = Math.max(levels, depth[i] + 1);
        }
        int[] heights = new int[levels], widths = new int[levels], y = new int[levels], w = new int[n];
        width = 0;
        var metrics = canvas.getFontMetrics(MONO);
        for (int i = 0; i < n; i++) {
            var b = flow.blocks().get(i);
            int d = depth[i];
            w[i] = Math.max(244, metrics.stringWidth(symbols.name(b.start())) + 50);
            for (int k = 0; k < rows(b); k++) {
                int index = original(b, k);
                if (index >= 0) w[i] = Math.max(w[i], metrics.stringWidth(format(b.lines().get(index))) + 28);
            }
            widths[d] += w[i] + 42;
            heights[d] = Math.max(heights[d], 36 + row * rows(b));
            width = Math.max(width, widths[d] + 88);
        }
        height = 38;
        int[] x = new int[levels];
        for (int d = 0; d < levels; d++) {
            y[d] = height;
            height += heights[d] + 62;
            x[d] = (width - widths[d] + 42) / 2;
        }
        for (int i = 0; i < n; i++) {
            int d = depth[i];
            var b = flow.blocks().get(i);
            boxes.add(new Box(new Rectangle(x[d], y[d], w[i], 36 + row * rows(b)), b));
            x[d] += w[i] + 42;
        }
        center();
    }

    void zoom(double factor) { camera.zoom(factor); }
    void reset() { center(); camera.reset(); }

    private void center() {
        for (var b : boxes) {
            if (cursor < b.block.start() || cursor > b.block.tail().rva()) continue;
            for (int i = 0; i < rows(b.block); i++) {
                int idx = original(b.block, i);
                if (idx < 0 || b.block.lines().get(idx).rva() != cursor) continue;
                var r = b.bounds;
                camera.arrange(width, height, new Rectangle(r.x, r.y + 24 + i * row, r.width, row));
                return;
            }
        }
    }

    private String renderedOperand(Listing.Line l) {
        String s = DisplayFormat.formatOperands(l, symbols.operand(l), formats.get(l.rva()), types);
        s = DisplayFormat.formatStructOffset(l, s, structOffsets.get(l.rva()), types);
        String note = comments.get(l.rva());
        if (note != null && !note.isEmpty()) s += "  ; " + note.replace('\n', ' ');
        return s.length() > 72 ? s.substring(0, 69) + "..." : s;
    }

    private static String extractHighlightToken(Listing.Line l) {
        String args = l.args();
        if (args.isEmpty()) return null;
        String first = args.split(",")[0].replaceAll(".*ptr\\s*", "").replaceAll("[\\[\\]+\\-* ]", " ").trim().split("\\s+")[0];
        return first.matches("[A-Za-z_][A-Za-z0-9_]{1,32}") ? first : null;
    }

    private String format(Listing.Line l) {
        return "%08X  %-7s %s".formatted(l.rva(), l.op(), renderedOperand(l));
    }

    private void render(Graphics2D g) {
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        var savedTransform = g.getTransform();
        camera.transform(g);
        g.setFont(MONO.deriveFont(12f));
        for (int i = 0; i < boxes.size(); i++) {
            var b = boxes.get(i).block;
            if (b.taken() >= 0) edge(g, i, b.taken(), b.conditional() ? "T" : "");
            if (b.next() >= 0) edge(g, i, b.next(), b.conditional() ? "F" : "");
        }

        // Normalize text selection endpoints for drawing
        int tsR0 = textStartRow, tsC0 = textStartCol, tsR1 = textEndRow, tsC1 = textEndCol;
        if (tsR0 > tsR1 || (tsR0 == tsR1 && tsC0 > tsC1)) {
            int tr = tsR0; tsR0 = tsR1; tsR1 = tr;
            int tc = tsC0; tsC0 = tsC1; tsC1 = tc;
        }

        for (var box : boxes) {
            var r = box.bounds;
            if (!r.intersects(g.getClipBounds())) continue;
            boolean focused = cursor >= box.block.start() && cursor <= box.block.tail().rva();
            String tag = blockColors.get(box.block.start());
            Color headerBg = tag != null ? switch (tag) {
                case "red" -> tone(0x5c262a, 0xf8d7da);
                case "amber" -> tone(0x5a4320, 0xfff3cd);
                case "green" -> tone(0x214a32, 0xd1e7dd);
                case "blue" -> tone(0x233b5c, 0xcfe2ff);
                default -> focused ? selected : tone(0x2b303a, 0xe2e7ee);
            } : (focused ? selected : tone(0x2b303a, 0xe2e7ee));
            g.setColor(surface); g.fillRoundRect(r.x, r.y, r.width, r.height, 8, 8);
            g.setColor(headerBg); g.fillRoundRect(r.x, r.y, r.width, 25, 8, 8);
            g.fillRect(r.x, r.y + 16, r.width, 9);
            g.setColor(focused ? accent : line); g.setStroke(new BasicStroke(focused ? 1.6f : 1.0f));
            g.drawRoundRect(r.x, r.y, r.width, r.height, 8, 8);
            g.setStroke(new BasicStroke(1.0f));
            g.setFont(MONO.deriveFont(Font.BOLD, 13.5f));
            g.setColor(ink); g.drawString(symbols.name(box.block.start()), r.x + 11, r.y + 17);
            if (manuallyFolded(box.block))
                g.drawString("[+]", r.x + r.width - 34, r.y + 17);
            else if (box.block.lines().size() > FIRST + LAST + 2)
                g.drawString(folded(box.block) ? "[+]" : "[-]", r.x + r.width - 34, r.y + 17);
            int y = r.y + 42;
            g.setFont(MONO);
            var fm = g.getFontMetrics();
            for (int i = 0; i < rows(box.block); i++) {
                int index = original(box.block, i);
                int x = r.x + 11;
                if (index == -2) {
                    g.setColor(gold);
                    g.drawString(I18n.t("[+ " + box.block.lines().size() + " instructions folded — 클릭하여 펼치기]", "[+ " + box.block.lines().size() + " instructions folded — click to expand]"), x, y);
                    y += row;
                    continue;
                }
                if (index < 0) {
                    g.setColor(blue);
                    g.drawString("...  " + (box.block.lines().size() - FIRST - LAST) + " more instructions", x, y);
                    y += row;
                    continue;
                }
                var l = box.block.lines().get(index);
                String oper = renderedOperand(l);
                String code = "%08X  %-7s %s".formatted(l.rva(), l.op(), oper);
                boolean tokHit = highlightToken != null && code.matches(".*\\b" + java.util.regex.Pattern.quote(highlightToken) + "\\b.*");

                // 1. Background highlight (cursor / token match / marquee selection)
                if (hasTextSelection() && box == textSelBox && i >= tsR0 && i <= tsR1) {
                    int cA = (i == tsR0) ? Math.clamp(tsC0, 0, code.length()) : 0;
                    int cB = (i == tsR1) ? Math.clamp(tsC1, 0, code.length()) : code.length();
                    int sx = x + fm.stringWidth(code.substring(0, Math.min(cA, cB)));
                    int sw = Math.max(4, fm.stringWidth(code.substring(Math.min(cA, cB), Math.max(cA, cB))));
                    g.setColor(selected);
                    g.fillRect(sx, y - 15, sw, row - 1);
                } else if (!hasTextSelection() && selectedRvas.contains(l.rva()) && selectedRvas.size() > 1) {
                    g.setColor(selected); g.fillRect(r.x + 2, y - 15, r.width - 4, row);
                } else if (l.rva() == cursor && !hasTextSelection()) {
                    g.setColor(highlightBg); g.fillRect(r.x + 2, y - 15, r.width - 4, row);
                } else if (tokHit) {
                    g.setColor(tone(0x30362a, 0xfff8d6)); g.fillRect(r.x + 2, y - 15, r.width - 4, row);
                }

                // 2. Render syntax-colored instruction text
                g.setColor(muted); g.drawString(code.substring(0, 10), x, y);
                g.setColor(l.branch() ? gold : l.call() ? rose : (l.op().equals("cmp") || l.op().equals("test")) ? green : blue);
                g.drawString(l.op(), x + fm.stringWidth(code.substring(0, 10)), y);
                int operX = x + fm.stringWidth(code.substring(0, code.length() - oper.length()));
                int cmtIdx = oper.indexOf("  ; ");
                if (cmtIdx >= 0) {
                    String mainOp = oper.substring(0, cmtIdx);
                    String cmtOp = oper.substring(cmtIdx);
                    g.setColor(formats.containsKey(l.rva()) ? green : ink);
                    g.drawString(mainOp, operX, y);
                    g.setColor(green);
                    g.drawString(cmtOp, operX + fm.stringWidth(mainOp), y);
                } else {
                    g.setColor(formats.containsKey(l.rva()) ? green : ink);
                    g.drawString(oper, operX, y);
                }
                y += row;
            }
        }

        // Draw translucent marquee box ONLY when using Shift+Drag / selectMode on background
        var marquee = marqueeRect();
        if (marquee != null && dragMoved) {
            g.setColor(new Color(accent.getRed(), accent.getGreen(), accent.getBlue(), 45));
            g.fill(marquee);
            g.setColor(accent);
            g.setStroke(new BasicStroke(1.5f, BasicStroke.CAP_BUTT, BasicStroke.JOIN_MITER,
                10f, new float[]{6f, 4f}, 0f));
            g.draw(marquee);
        }

        g.setTransform(savedTransform);
        if (showMinimap && boxes.size() > 1 && width > 0 && height > 0 && canvas.getWidth() >= 520 && canvas.getHeight() > 280) {
            renderMinimap(g);
        }
    }

    private void renderMinimap(Graphics2D g) {
        int mw = 168, mh = 118, pad = 12;
        int mx = canvas.getWidth() - mw - pad;
        int my = canvas.getHeight() - mh - pad;
        g.setColor(new Color(bg.getRed(), bg.getGreen(), bg.getBlue(), 220));
        g.fillRoundRect(mx, my, mw, mh, 6, 6);
        g.setColor(line);
        g.drawRoundRect(mx, my, mw, mh, 6, 6);

        double s = Math.min((mw - 12.0) / Math.max(1, width), (mh - 12.0) / Math.max(1, height));
        double ox = mx + (mw - width * s) / 2.0;
        double oy = my + (mh - height * s) / 2.0;

        for (var box : boxes) {
            var r = box.bounds;
            boolean focused = cursor >= box.block.start() && cursor <= box.block.tail().rva();
            g.setColor(focused ? accent : muted);
            g.fillRect((int) (ox + r.x * s), (int) (oy + r.y * s),
                Math.max(3, (int) (r.width * s)), Math.max(2, (int) (r.height * s)));
        }
        var tl = camera.world(new Point(0, 0));
        var br = camera.world(new Point(canvas.getWidth(), canvas.getHeight()));
        int vx = Math.clamp((int) (ox + tl.x * s), mx + 2, mx + mw - 4);
        int vy = Math.clamp((int) (oy + tl.y * s), my + 2, my + mh - 4);
        int vw = Math.min(mx + mw - 2 - vx, Math.max(8, (int) ((br.x - tl.x) * s)));
        int vh = Math.min(my + mh - 2 - vy, Math.max(8, (int) ((br.y - tl.y) * s)));
        g.setColor(accent);
        g.drawRect(vx, vy, vw, vh);
    }

    private void edge(Graphics2D g, int i, int j, String kind) {
        Rectangle a = boxes.get(i).bounds, b = boxes.get(j).bounds;
        int shift = kind.equals("T") ? 26 : kind.equals("F") ? -26 : 0;
        int x = a.x + a.width / 2 + shift, y = a.y + a.height;
        int end = b.x + b.width / 2 - shift, z = b.y;
        g.setColor(kind.equals("T") ? tone(0x7bc798, 0x177449) :
            kind.equals("F") ? rose : blue);
        g.setStroke(new BasicStroke(1.35f));
        var path = new Path2D.Double();
        path.moveTo(x, y);
        if (z > y && z - y < 90) {
            path.lineTo(x, y + 28); path.lineTo(end, y + 28);
        } else {
            int lane = i >= j ? 18 + (i % 6) * 6 : width - 18 - (i % 6) * 6;
            path.lineTo(x, y + 16); path.lineTo(lane, y + 16);
            path.lineTo(lane, z - 18); path.lineTo(end, z - 18);
        }
        path.lineTo(end, z - 3);
        g.draw(path);
        g.fillPolygon(new int[]{end - 4, end + 4, end}, new int[]{z - 8, z - 8, z}, 3);
        g.drawString(kind, x + 5, y + 13);
    }
}
