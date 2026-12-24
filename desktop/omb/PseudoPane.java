package omb;

import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.event.MouseMotionAdapter;
import java.util.*;
import java.util.List;
import java.util.function.LongConsumer;
import java.util.regex.Pattern;
import javax.swing.*;
import javax.swing.text.*;
import static omb.Style.*;

/**
 * OhMyBinary 1.0 Interactive C Pseudocode Pane:
 *  - Standard C & SSA-C (MBA/XOR deobfuscation, auto-struct, zero-goto loops)
 *  - Double-click / Ctrl+Click / Enter on C function calls jumps straight into callee pseudocode (or data globals -> Hex)
 *  - Binary Ninja-style hover preview tooltips for callees and globals
 *  - Caret-aware N (smart rename local/callee/function), X (symbol Xrefs), Esc (Back)
 *  - One-click Clang -O2 Differential Recompilation Equivalence Verifier
 */
final class PseudoPane {
    private static final Pattern COLOR = Pattern.compile(
        "//.*|/\\*.*?\\*/|'[^']*'|\"(?:\\\\.|[^\"])*\"|" +
        "\\b(?:if|else|while|do|for|switch|case|default|break|continue|return|goto|static|const|typedef|struct|sizeof|__asm)\\b|" +
        "\\b(?:void|auto|bool|char|float|double|size_t|uintptr_t|uint\\d+_t|int\\d+_t|pair64_t|u128|u256|auto_\\w+_t)\\b|" +
        "->[A-Za-z_]\\w*|" +
        "\\b(?:local|stack)_[0-9a-f]+\\b|" +
        "\\b(?:g|loc)_[0-9A-Fa-f]+\\b|" +
        "\\b(?:0x[\\da-f]+|\\d+(?:\\.\\d+)?f?)\\b|\\b\\w+(?=\\()");
    private static final Pattern SLOT_TOKEN = Pattern.compile("\\b((?:local|stack)_[0-9a-f]+)\\b");

    private static final Pattern REDUNDANT_CAST = Pattern.compile("\\((?:uint64_t|uintptr_t)\\)(?=[A-Za-z_(&])");
    final JPanel view = border(0);
    final JTextPane code = new JTextPane();
    final JLabel state = text("", BODY, muted);
    final JButton nextRaw = button(I18n.t("미복원 F8", "Asm F8"), I18n.t("다음 원문 유지 명령 (F8)", "Jump to next unlifted asm line (F8)"), this::next);
    final JButton renameVar = button(I18n.t("이름 N", "Rename N"), I18n.t("커서 위치 지역 변수 또는 함수 이름 변경 (N)", "Rename local variable or function at caret (N)"), () -> this.onRenameLocal.run());
    final JButton charToggle = button(I18n.t("문자 R", "Char R"), I18n.t("현재 줄 상수를 문자('A')로 토글 (R)", "Toggle constant as character literal (R)"), () -> this.onFormat.accept("char"));
    final JButton stackBtn = button(I18n.t("스택", "Stack"), I18n.t("함수 스택 프레임 레이아웃 보기/이름·타입 편집 (Ctrl+Shift+K)", "Open Stack Frame viewer/editor (Ctrl+Shift+K)"), () -> this.onStackFrame.run());
    final JButton verifyBtn = button(I18n.t("등가성 검증", "Verify -O2"), I18n.t("복원 C를 Clang -O2로 재컴파일해 원본 PE와 비트 단위 계산 결과를 교차 검증", "Verify recovered C99 bit-for-bit via Clang -O2"), this::verifyInteractive);
    final JToggleButton ssaMode = toggle(I18n.t("SSA 최적화 C", "SSA C99"), I18n.t("SSA IR 최적화 + 비선형 MBA/불투명 술어 해제 C99 (해제 시 저수준 일반 C)", "High-level SSA-C99 with MBA/opaque deobfuscation"));
    final JToggleButton hideCasts = toggle(I18n.t("캐스트 숨김", "Hide Casts"), I18n.t("읽기 편하도록 (uint64_t)/(uintptr_t) 표시 캐스트 숨기기 (\\)", "Hide redundant display casts (\\)"));
    final JToggleButton showUnwind = toggle(I18n.t("C++ EH", "C++ EH"), I18n.t("MSVC C++ __wind/__unwind 예외 메타데이터 펼치기/접기 (Ctrl+Shift+U)", "Toggle MSVC C++ __wind/__unwind metadata details (Ctrl+Shift+U)"));
    private final JLabel at = text("", BODY, muted);
    private final JTextPane gutter = new JTextPane();
    private final LongConsumer visit;
    private LongConsumer onCaretRva = rva -> {};
    private LongConsumer onFollowCallee;
    private LongConsumer onFollowData = rva -> {};
    private LongConsumer onSymbolXrefs = rva -> {};
    private Runnable onRenameLocal = () -> {};
    private Runnable onRetypeLocal = () -> {};
    private Runnable onEnumConst = () -> {};
    private Runnable onStackFrame = () -> {};
    private Runnable onBack = () -> {};
    private java.util.function.Consumer<String> onFormat = m -> {};
    private Runnable onStructOffset = () -> {};
    private Runnable onSetFuncType = () -> {};
    private Runnable onEditComment = () -> {};
    private List<FunctionC.Row> rows = List.of();
    private List<String> currentSlots = List.of();
    private Image activeImage;
    private Flow active;
    private Symbols activeNames;
    private Map<String, String> activeLocals = Map.of();
    private Map<String, String> activeLocalTypes = Map.of();
    private Map<Long, String> activeFormats = Map.of();
    private Map<Long, String> activeStructOffsets = Map.of();
    private Map<Long, String> activeComments = Map.of();
    private Map<Long, String> activeCallSignatures = Map.of();
    private Types activeTypes;
    private String activeSignature;
    private int activeRevision = -1;
    private Runnable onSetCallSig = () -> {};
    private boolean writing;
    private String lastHoverWord;
    private final Map<Long, String> hoverCache = new LinkedHashMap<>(64, 0.75f, true) {
        @Override protected boolean removeEldestEntry(Map.Entry<Long, String> eldest) { return size() > 48; }
    };
    private final Highlighter.HighlightPainter tokenPainter =
        new DefaultHighlighter.DefaultHighlightPainter(tone(0x4b4226, 0xfff0b3));

    PseudoPane(LongConsumer visit) {
        this.visit = visit;
        this.onFollowCallee = visit;
        var top = border(5);
        top.add(state);
        ssaMode.setSelected(true);
        ssaMode.setToolTipText(I18n.t("켜짐: SSA-C99 고수준 복원(기본) · 끄기: 저수준 레지스터 C 뷰", "ON: High-level SSA-C99 (default) · OFF: Low-level register C view"));
        ssaMode.setMargin(new Insets(2, 8, 2, 8));
        ssaMode.addActionListener(e -> rerender());
        hideCasts.setMargin(new Insets(2, 7, 2, 7));
        hideCasts.addActionListener(e -> rerender());
        showUnwind.setMargin(new Insets(2, 7, 2, 7));
        showUnwind.addActionListener(e -> rerender());
        top.add(row(ssaMode, hideCasts, showUnwind, stackBtn, verifyBtn, charToggle, renameVar, button(I18n.t("복사", "Copy"), I18n.t("현재 C 의사코드 복사", "Copy C pseudocode"), this::copy), nextRaw), BorderLayout.EAST);
        pad(top, 3, 7);
        view.add(top, BorderLayout.NORTH);
        code.setEditable(false);
        code.setBackground(surface);
        code.setForeground(ink);
        code.setFont(MONO);
        code.setMargin(new Insets(8, 12, 8, 10));
        code.addCaretListener(e -> location());
        code.addMouseListener(new MouseAdapter() {
            @Override public void mouseClicked(MouseEvent event) {
                if (event.getClickCount() == 2 || (event.getClickCount() == 1 && event.isControlDown())) {
                    int pos = code.viewToModel2D(event.getPoint());
                    if (pos >= 0) navigateAt(pos);
                    else openCurrent();
                }
            }
        });
        code.addMouseMotionListener(new MouseMotionAdapter() {
            @Override public void mouseMoved(MouseEvent event) {
                updateHover(event);
            }
        });
        code.registerKeyboardAction(e -> navigateAt(code.getCaretPosition()), KeyStroke.getKeyStroke("ENTER"), JComponent.WHEN_FOCUSED);
        code.registerKeyboardAction(e -> onBack.run(), KeyStroke.getKeyStroke("ESCAPE"), JComponent.WHEN_FOCUSED);
        code.registerKeyboardAction(e -> onRenameLocal.run(), KeyStroke.getKeyStroke("N"), JComponent.WHEN_FOCUSED);
        code.registerKeyboardAction(e -> onSymbolXrefs.accept(symbolAtCaret()), KeyStroke.getKeyStroke("X"), JComponent.WHEN_FOCUSED);
        code.registerKeyboardAction(e -> onFormat.accept("char"), KeyStroke.getKeyStroke("R"), JComponent.WHEN_FOCUSED);
        code.registerKeyboardAction(e -> onFormat.accept("dec"), KeyStroke.getKeyStroke("H"), JComponent.WHEN_FOCUSED);
        code.registerKeyboardAction(e -> onStructOffset.run(), KeyStroke.getKeyStroke("T"), JComponent.WHEN_FOCUSED);
        code.registerKeyboardAction(e -> onSetFuncType.run(), KeyStroke.getKeyStroke("Y"), JComponent.WHEN_FOCUSED);
        code.registerKeyboardAction(e -> onRetypeLocal.run(), KeyStroke.getKeyStroke("shift Y"), JComponent.WHEN_FOCUSED);
        code.registerKeyboardAction(e -> onEnumConst.run(), KeyStroke.getKeyStroke("M"), JComponent.WHEN_FOCUSED);
        code.registerKeyboardAction(e -> hideCasts.doClick(0), KeyStroke.getKeyStroke("BACK_SLASH"), JComponent.WHEN_FOCUSED);
        code.registerKeyboardAction(e -> showUnwind.doClick(0), KeyStroke.getKeyStroke("control shift U"), JComponent.WHEN_FOCUSED);
        code.registerKeyboardAction(e -> onEditComment.run(), KeyStroke.getKeyStroke("SEMICOLON"), JComponent.WHEN_FOCUSED);
        code.setComponentPopupMenu(buildContextMenu());
        gutter.setEditable(false);
        gutter.setFocusable(false);
        gutter.setBackground(bg);
        gutter.setForeground(muted);
        gutter.setFont(MONO);
        gutter.setMargin(new Insets(8, 8, 8, 8));
        JPanel holder = border(0);
        holder.add(code, BorderLayout.NORTH);
        var scroller = scroll(holder);
        scroller.setRowHeaderView(gutter);
        view.add(scroller);
        pad(at, 3, 10);
        view.add(at, BorderLayout.SOUTH);
        nextRaw.setEnabled(false);
        renameVar.setEnabled(false);
        verifyBtn.setEnabled(false);
    }

    void bindActions(Runnable renameLocal, java.util.function.Consumer<String> formatToggle,
                     Runnable structOffset, Runnable setFuncType, Runnable editComment, LongConsumer onCaretRva) {
        this.onRenameLocal = renameLocal;
        this.onFormat = formatToggle;
        this.onStructOffset = structOffset;
        this.onSetFuncType = setFuncType;
        this.onEditComment = editComment;
        this.onCaretRva = onCaretRva;
    }

    void bindNavigation(LongConsumer followCallee, LongConsumer followData, LongConsumer symbolXrefs, Runnable back) {
        this.onFollowCallee = followCallee != null ? followCallee : visit;
        this.onFollowData = followData != null ? followData : rva -> {};
        this.onSymbolXrefs = symbolXrefs != null ? symbolXrefs : rva -> {};
        this.onBack = back != null ? back : () -> {};
    }

    void bindExtraActions(Runnable retypeLocal, Runnable enumConst, Runnable stackFrame) {
        this.onRetypeLocal = retypeLocal != null ? retypeLocal : () -> {};
        this.onEnumConst = enumConst != null ? enumConst : () -> {};
        this.onStackFrame = stackFrame != null ? stackFrame : () -> {};
    }

    private void rerender() {
        if (active != null && activeNames != null) {
            var f = active; active = null;
            show(activeImage, f, activeNames, activeLocals, activeLocalTypes, activeFormats,
                activeStructOffsets, activeComments, activeTypes, activeSignature, activeCallSignatures, activeRevision);
        }
    }

    void bindCallSigAction(Runnable onSetCallSig) {
        this.onSetCallSig = onSetCallSig == null ? () -> {} : onSetCallSig;
    }

    private JPopupMenu buildContextMenu() {
        var menu = new JPopupMenu();
        addItem(menu, I18n.t("커서 위치 호출 함수/데이터로 이동   Enter / 더블클릭", "Follow Call / Data at Caret   Enter"), () -> navigateAt(code.getCaretPosition()));
        addItem(menu, I18n.t("호출 지점 시그니처 강제 지정 (간접 호출 캐스트)   Alt+Y", "Force Call-Site Prototype (Indirect Cast)   Alt+Y"), () -> onSetCallSig.run());
        addItem(menu, I18n.t("지역 변수 타입 변경 (Retype)   Shift+Y", "Retype Local Variable   Shift+Y"), () -> onRetypeLocal.run());
        addItem(menu, I18n.t("스택 프레임 레이아웃 보기   Ctrl+Shift+K", "Stack Frame Layout   Ctrl+Shift+K"), () -> onStackFrame.run());
        addItem(menu, I18n.t("상수 -> 표준 Enum/플래그 치환   M", "Apply Standard Enum / Flag   M"), () -> onEnumConst.run());
        addItem(menu, I18n.t("표시 캐스트 숨기기/보이기   \\", "Toggle Hide Casts   \\"), () -> hideCasts.doClick(0));
        addItem(menu, I18n.t("C++ EH __wind/__unwind 펼치기/접기   Ctrl+Shift+U", "Toggle C++ EH __wind/__unwind   Ctrl+Shift+U"), () -> showUnwind.doClick(0));
        addItem(menu, I18n.t("해당 디스어셈블리 원문으로 이동", "Jump to Disassembly Line"), this::openCurrent);
        addItem(menu, I18n.t("커서 심볼 참조(Xrefs) 보기   X", "Show Xrefs to Symbol   X"), () -> onSymbolXrefs.accept(symbolAtCaret()));
        menu.addSeparator();
        addItem(menu, I18n.t("Clang -O2 재컴파일 등가성 검증...", "Verify C99 Equivalence via Clang -O2..."), this::verifyInteractive);
        addItem(menu, I18n.t("함수 타입 / 시그니처 설정 (타입 전파)   Y", "Set Function Type / Signature   Y"), () -> this.onSetFuncType.run());
        addItem(menu, I18n.t("지역 변수 / 심볼 이름 변경   N", "Rename Local / Symbol   N"), () -> this.onRenameLocal.run());
        menu.addSeparator();
        addItem(menu, I18n.t("상수 → 문자('A') 토글   R", "Constant -> Char ('A')   R"), () -> this.onFormat.accept("char"));
        addItem(menu, I18n.t("상수 16진/10진 토글   H", "Constant Hex / Decimal   H"), () -> this.onFormat.accept("dec"));
        addItem(menu, I18n.t("구조체 오프셋 적용   T", "Apply Struct Offset   T"), () -> this.onStructOffset.run());
        addItem(menu, I18n.t("인라인 주석 편집   ;", "Edit Inline Comment   ;"), () -> this.onEditComment.run());
        menu.addSeparator();
        addItem(menu, I18n.t("C 코드 복사", "Copy C Code"), this::copy);
        return menu;
    }

    private static void addItem(JPopupMenu menu, String label, Runnable action) {
        var item = new JMenuItem(label);
        item.addActionListener(e -> action.run());
        menu.add(item);
    }

    List<String> slots() { return currentSlots; }

    String wordAt(int pos) {
        String text = code.getText();
        if (pos < 0 || pos > text.length()) return null;
        int start = pos, end = pos;
        while (start > 0 && isIdentChar(text.charAt(start - 1))) start--;
        while (end < text.length() && isIdentChar(text.charAt(end))) end++;
        if (end - start < 2 || end - start > 96) return null;
        String w = text.substring(start, end);
        return Character.isJavaIdentifierStart(w.charAt(0)) ? w : null;
    }

    /** Resolve the identifier under the caret to a binary RVA (callee, current function, or global), or -1. */
    long symbolAtCaret() {
        if (activeNames == null) return -1;
        String w = wordAt(code.getCaretPosition());
        return w == null ? -1 : activeNames.resolveByName(w);
    }

    String slotAtCaret() {
        String w = wordAt(code.getCaretPosition());
        if (w != null && (SLOT_TOKEN.matcher(w).matches() || activeLocals.containsValue(w))) {
            if (SLOT_TOKEN.matcher(w).matches()) return w;
            for (var e : activeLocals.entrySet()) if (e.getValue().equals(w)) return e.getKey();
        }
        int i = index();
        if (i < 0 || i >= rows.size()) return null;
        var m = SLOT_TOKEN.matcher(rows.get(i).text());
        return m.find() ? m.group(1) : null;
    }

    /** Jump to callee function (staying in Pseudocode) or data global (Hex), else jump to Disassembly line. */
    boolean navigateAt(int pos) {
        if (activeNames != null && activeImage != null) {
            String w = wordAt(pos);
            if (w != null) {
                long rva = activeNames.resolveByName(w);
                long selfEntry = active != null && !active.blocks().isEmpty() ? active.blocks().getFirst().start() : -1;
                if (rva >= 0 && rva != selfEntry) {
                    if (activeImage.at(rva) != null && activeNames.isFunction(rva)) {
                        onFollowCallee.accept(rva);
                        return true;
                    }
                    if (activeImage.at(rva) == null && activeImage.sectionAt(rva) != null) {
                        onFollowData.accept(rva);
                        return true;
                    }
                }
            }
        }
        openCurrent();
        return false;
    }

    private void updateHover(MouseEvent e) {
        if (activeNames == null || activeImage == null) {
            code.setToolTipText(null);
            return;
        }
        int pos = code.viewToModel2D(e.getPoint());
        String w = pos >= 0 ? wordAt(pos) : null;
        long rva = w != null ? activeNames.resolveByName(w) : -1;
        long selfEntry = active != null && !active.blocks().isEmpty() ? active.blocks().getFirst().start() : -1;
        boolean navigable = rva >= 0 && rva != selfEntry && (activeNames.isFunction(rva) || activeImage.sectionAt(rva) != null);
        code.setCursor(Cursor.getPredefinedCursor((e.isControlDown() && navigable) ? Cursor.HAND_CURSOR : Cursor.TEXT_CURSOR));

        if (Objects.equals(w, lastHoverWord)) return;
        lastHoverWord = w;
        if (!navigable) {
            code.setToolTipText(null);
            return;
        }
        if (activeNames.isFunction(rva)) {
            code.setToolTipText(buildFunctionTooltip(rva, w));
        } else {
            String str = activeNames.stringHint(rva);
            code.setToolTipText(("<html><b>%s</b> &nbsp; (Data RVA 0x%08X)%s<br><i>"
                + I18n.t("더블클릭 / Ctrl+클릭: Hex / Data 이동", "Double-click / Ctrl+Click: Jump to Hex / Data") + "</i></html>")
                .formatted(escHtml(w), rva, str != null ? "<br><code>" + escHtml(str) + "</code>" : ""));
        }
    }

    private String buildFunctionTooltip(long rva, String name) {
        return hoverCache.computeIfAbsent(rva, k -> {
            var range = activeImage.at(k);
            if (range == null || range.size() > 16 * 1024) {
                return ("<html><b>%s</b> @ RVA 0x%08X<br><i>"
                    + I18n.t("더블클릭 / Ctrl+클릭: 함수 C 의사코드 이동", "Double-click / Ctrl+Click: Open callee C pseudocode")
                    + "</i></html>").formatted(escHtml(name), k);
            }
            var f = Flow.build(Listing.decode(activeImage, range), activeImage);
            var res = new FunctionC(activeImage, f, activeNames, Map.of(), Map.of(), Map.of(), Map.of(), activeTypes, null).emit();
            var sb = new StringBuilder("<html><b>").append(escHtml(name))
                .append("</b> &nbsp; <span style='color:gray'>RVA 0x%08X (%d B)</span><pre>".formatted(k, range.size()));
            int shown = 0;
            for (var r : res.rows()) {
                if (r.text().trim().startsWith("//")) continue;
                sb.append(escHtml(r.text())).append('\n');
                if (++shown >= 7) { sb.append("    ...\n"); break; }
            }
            sb.append("</pre><i>").append(I18n.t("더블클릭 / Ctrl+클릭: 호출 함수 이동 · Esc: 복귀", "Double-click / Ctrl+Click: Jump to callee · Esc: Back")).append("</i></html>");
            return sb.toString();
        });
    }

    private static String escHtml(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    EquivalenceVerifier.Report verifyNow() {
        if (activeImage == null || active == null || activeNames == null) return null;
        return EquivalenceVerifier.verify(activeImage, active, activeNames, activeLocals,
            activeFormats, activeComments, activeTypes, activeSignature);
    }

    private void verifyInteractive() {
        if (activeImage == null || active == null || activeNames == null) return;
        String fnName = activeNames.name(active.blocks().getFirst().start());
        if (!SafetyGuard.confirmDynamic(view,
                I18n.t("Clang -O2 네이티브 등가성 검증 러너 실행", "Clang -O2 Native Equivalence Verifier Runner"), fnName,
                I18n.t("원본 PE 바이트는 실행하지 않으나, 복원된 C 코드를 컴파일한 로컬 SEH 격리 러너(.exe)를 실행합니다(외부 호출은 스텁 대체).",
                    "Original PE bytes are NOT executed; a freshly compiled SEH-guarded local C99 runner (.exe) with stubbed external calls is executed."))) {
            at.setText(I18n.t("등가성 검증이 취소되었습니다.", "Equivalence verification cancelled."));
            return;
        }
        verifyBtn.setEnabled(false);
        at.setText(I18n.t("Clang -O2 재컴파일 및 원본 PE 에뮬레이터 비트 등가성 교차 검증 중...", "Recompiling with Clang -O2 and cross-checking bit-exact equivalence..."));
        var img = activeImage;
        var fl = active;
        var syms = activeNames;
        var locs = activeLocals;
        var fmts = activeFormats;
        var cmts = activeComments;
        var ty = activeTypes;
        var sig = activeSignature;
        new SwingWorker<EquivalenceVerifier.Report, Void>() {
            @Override protected EquivalenceVerifier.Report doInBackground() {
                return EquivalenceVerifier.verify(img, fl, syms, locs, fmts, cmts, ty, sig);
            }
            @Override protected void done() {
                verifyBtn.setEnabled(true);
                try {
                    var rep = get();
                    at.setText(I18n.t("[등가성 검증] ", "[Verify -O2] ") + rep.badge());
                    showVerifyDialog(rep);
                } catch (Exception ex) {
                    at.setText(I18n.t("등가성 검증 오류: ", "Verification error: ") + ex.getMessage());
                }
            }
        }.execute();
    }

    private void showVerifyDialog(EquivalenceVerifier.Report rep) {
        var owner = SwingUtilities.getWindowAncestor(view);
        var dlg = new JDialog(owner, I18n.t("Clang -O2 차등 재컴파일 등가성 검증 — ", "Clang -O2 Differential Equivalence — ") + rep.badge(), Dialog.ModalityType.MODELESS);
        dlg.setSize(820, 560);
        dlg.setLocationRelativeTo(owner);
        var details = new JTextArea(rep.details());
        details.setEditable(false);
        details.setFont(MONO);
        details.setBackground(surface);
        details.setForeground(rep.verified() ? green : (rep.compiled() ? ink : rose));
        pad(details, 8, 10);

        var src = new JTextArea(rep.cSource());
        src.setEditable(false);
        src.setFont(MONO);
        src.setBackground(bg);
        src.setForeground(ink);
        pad(src, 8, 10);

        var tabs = new JTabbedPane();
        tabs.addTab(I18n.t("검증 결과 (", "Result (") + rep.badge() + ")", scroll(details));
        tabs.addTab(I18n.t("컴파일된 C99 소스", "Compiled C99 Source"), scroll(src));

        var foot = border(6);
        foot.add(text(rep.verified()
            ? I18n.t("원본 PE 기계어와 복원된 C99 재컴파일 바이너리의 출력이 모든 테스트 벡터에서 비트 단위로 일치합니다.",
                "Bit-exact match across all test vectors between native emulation and Clang -O2 recompiled C99.")
            : rep.badge(), BODY, rep.verified() ? green : muted));
        foot.add(row(button(I18n.t("C99 소스 복사", "Copy C99 Source"), I18n.t("독립 컴파일 가능한 C99 소스 복사", "Copy standalone C99 source"), () -> {
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(rep.cSource()), null);
        }), button(I18n.t("닫기", "Close"), I18n.t("대화상자 닫기", "Close dialog"), dlg::dispose)), BorderLayout.EAST);
        pad(foot, 6, 8);

        var root = border(4);
        root.add(tabs, BorderLayout.CENTER);
        root.add(foot, BorderLayout.SOUTH);
        dlg.setContentPane(root);
        dlg.setVisible(true);
    }

    void invalidate() { active = null; hoverCache.clear(); }

    void zoom(int size) {
        code.setFont(MONO.deriveFont((float) size));
        gutter.setFont(code.getFont());
    }

    private int index() {
        return code.getDocument().getDefaultRootElement().getElementIndex(code.getCaretPosition());
    }

    long address() { return index() < rows.size() ? rows.get(index()).address() : -1; }

    void select(long rva) {
        int best = -1;
        for (int i = 0; i < rows.size(); i++) {
            var r = rows.get(i);
            if (r.address() == rva) {
                best = i;
                if (!r.text().stripLeading().startsWith("//") && !r.text().endsWith(":")) break;
            }
        }
        if (best >= 0) code.setCaretPosition(code.getDocument().getDefaultRootElement().getElement(best).getStartOffset());
    }

    private void location() {
        if (writing || rows.isEmpty()) return;
        int i = index();
        if (i < rows.size()) {
            long rva = rows.get(i).address();
            at.setText(I18n.t(
                "RVA %08X    |    %d / %d    |    더블클릭/Enter: 호출 이동   Esc: 뒤로   N: 이름   X: Xrefs   R: 문자   Y: 타입",
                "RVA %08X    |    %d / %d    |    Double-click/Enter: Follow   Esc: Back   N: Rename   X: Xrefs   R: Char   Y: Type")
                .formatted(rva, i + 1, rows.size()));
            highlightWordAtCaret();
            onCaretRva.accept(rva);
        }
    }

    private void highlightWordAtCaret() {
        var hl = code.getHighlighter();
        hl.removeAllHighlights();
        String text = code.getText();
        int pos = code.getCaretPosition();
        if (pos < 0 || pos > text.length()) return;
        int start = pos, end = pos;
        while (start > 0 && isIdentChar(text.charAt(start - 1))) start--;
        while (end < text.length() && isIdentChar(text.charAt(end))) end++;
        if (end - start < 2 || end - start > 48) return;
        String word = text.substring(start, end);
        if (!Character.isJavaIdentifierStart(word.charAt(0))) return;
        var m = Pattern.compile("\\b" + Pattern.quote(word) + "\\b").matcher(text);
        int hits = 0;
        while (m.find() && hits < 200) {
            try { hl.addHighlight(m.start(), m.end(), tokenPainter); hits++; }
            catch (BadLocationException ignored) {}
        }
    }

    private static boolean isIdentChar(char c) {
        return Character.isLetterOrDigit(c) || c == '_';
    }

    private static boolean isKeyword(String t) {
        return switch (t) {
            case "if", "else", "while", "do", "for", "switch", "case", "default",
                 "break", "continue", "return", "goto", "static", "const", "typedef",
                 "struct", "sizeof", "__asm" -> true;
            default -> false;
        };
    }

    void openCurrent() {
        if (index() < rows.size()) visit.accept(rows.get(index()).address());
    }

    private void copy() {
        String sel = code.getSelectedText();
        String text = (sel != null && !sel.isEmpty()) ? sel : code.getText();
        if (text.isEmpty()) return;
        try {
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(text), null);
            at.setText(I18n.t("C 의사코드를 클립보드에 복사했습니다.", "Copied C pseudocode to clipboard."));
        } catch (IllegalStateException ex) {
            at.setText(I18n.t("클립보드 사용 중", "Clipboard busy"));
        }
    }

    void next() {
        if (rows.isEmpty()) return;
        int i = index();
        for (int k = 1; k <= rows.size(); k++) {
            int pos = (i + k) % rows.size();
            if (!rows.get(pos).raw()) continue;
            var element = code.getDocument().getDefaultRootElement().getElement(pos);
            code.requestFocusInWindow();
            code.select(element.getStartOffset(), element.getEndOffset() - 1);
            return;
        }
    }

    void show(Flow flow, Symbols names) {
        show(null, flow, names, Map.of(), Map.of(), Map.of(), Map.of(), null, null, 0);
    }

    void show(Flow flow, Symbols names, Map<String, String> locals, Map<Long, String> formats,
              Map<Long, String> structOffsets, Map<Long, String> comments, Types types, String signature, int revision) {
        show(null, flow, names, locals, formats, structOffsets, comments, types, signature, revision);
    }

    void show(Image image, Flow flow, Symbols names, Map<String, String> locals, Map<Long, String> formats,
              Map<Long, String> structOffsets, Map<Long, String> comments, Types types, String signature, int revision) {
        show(image, flow, names, locals, Map.of(), formats, structOffsets, comments, types, signature, revision);
    }

    void show(Image image, Flow flow, Symbols names, Map<String, String> locals, Map<String, String> localTypes,
              Map<Long, String> formats, Map<Long, String> structOffsets, Map<Long, String> comments,
              Types types, String signature, int revision) {
        show(image, flow, names, locals, localTypes, formats, structOffsets, comments, types, signature, Map.of(), revision);
    }

    void show(Image image, Flow flow, Symbols names, Map<String, String> locals, Map<String, String> localTypes,
              Map<Long, String> formats, Map<Long, String> structOffsets, Map<Long, String> comments,
              Types types, String signature, Map<Long, String> callSignatures, int revision) {
        if (active == flow && activeRevision == revision) return;
        if (activeImage != image || activeRevision != revision) hoverCache.clear();
        activeImage = image;
        active = flow;
        activeNames = names;
        activeLocals = locals;
        activeLocalTypes = localTypes == null ? Map.of() : localTypes;
        activeFormats = formats;
        activeStructOffsets = structOffsets;
        activeComments = comments;
        activeTypes = types;
        activeSignature = signature;
        activeCallSignatures = callSignatures == null ? Map.of() : callSignatures;
        activeRevision = revision;
        lastHoverWord = null;
        long entry = flow.blocks().getFirst().start();
        int instructions = flow.blocks().stream().mapToInt(b -> b.lines().size()).sum();
        if (instructions > 6000 || flow.blocks().size() > 2000) {
            state.setText(I18n.t("단일 범위 표시 한도 초과 · Disassembly 탭을 사용하세요.", "Function exceeds single-view decompile limit · use Disassembly tab."));
            nextRaw.setEnabled(false);
            renameVar.setEnabled(false);
            verifyBtn.setEnabled(false);
            rows = List.of();
            currentSlots = List.of();
        } else if (names.isGap(entry)) {
            state.setText(I18n.t("미분류 코드 · 함수 경계가 없어 C로 복원하지 않습니다.", "Unclassified code gap · press P to create a function first."));
            nextRaw.setEnabled(false);
            renameVar.setEnabled(false);
            verifyBtn.setEnabled(false);
            rows = List.of();
            currentSlots = List.of();
        } else {
            FunctionC.Result result;
            String modeTag;
            if (image != null && image.isa() == Image.Isa.ARM64) {
                var range = image.at(entry);
                result = Arm64Decompiler.emitNamed(image, Listing.decode(image, range), names, locals, activeLocalTypes);
                modeTag = "ARM64-SSA";
            } else if (ssaMode.isSelected() && image != null) {
                result = SsaDecompiler.emit(image, flow, names, locals, activeLocalTypes, formats, comments, types, signature, activeCallSignatures);
                modeTag = "SSA-C99";
            } else {
                result = new FunctionC(image, flow, names, locals, formats, structOffsets, comments, types, signature).emit();
                modeTag = "C";
            }
            rows = result.rows();
            // Rolf Rolles C++ EH Unwind Metadata UX: collapsed 1-line banner by default, expandable via Ctrl+Shift+U!
            if (image != null && image.format() == Image.Format.PE && image.bits() == 64) {
                var ehInfo = CppEhParser.parseForFunction(image, names, List.of(), entry);
                if (ehInfo != null) {
                    var ehLines = CppEhParser.formatBannerAndDetails(ehInfo, showUnwind.isSelected());
                    if (!ehLines.isEmpty()) {
                        List<FunctionC.Row> merged = new ArrayList<>(ehLines.size() + rows.size());
                        for (String el : ehLines) merged.add(new FunctionC.Row(entry, el, false));
                        merged.addAll(rows);
                        rows = List.copyOf(merged);
                    }
                }
            }
            currentSlots = result.slotNames();
            state.setText(modeTag + " | " + result.total() + I18n.t(" 명령 · asm ", " insns · asm ") + result.missing() +
                I18n.t(" · 스택 ", " · stack ") + result.slots() + (hideCasts.isSelected() ? I18n.t(" · 캐스트 숨김", " · no casts") : ""));
            nextRaw.setEnabled(result.missing() > 0);
            renameVar.setEnabled(true);
            verifyBtn.setEnabled(image != null && image.isa() == Image.Isa.X86 && image.bits() == 64);
        }
        writing = true;
        var doc = new DefaultStyledDocument();
        StringBuilder addresses = new StringBuilder();
        var all = new StringBuilder();
        boolean stripCasts = hideCasts.isSelected();
        for (var row : rows) {
            addresses.append("%08X%n".formatted(row.address()));
            String line = row.text();
            if (stripCasts && !line.trim().startsWith("//")) line = REDUNDANT_CAST.matcher(line).replaceAll("");
            all.append(line).append('\n');
        }
        try {
            doc.insertString(0, all.toString(), null);
        } catch (BadLocationException e) { throw new IllegalStateException(e); }
        var para = new SimpleAttributeSet();
        StyleConstants.setLineSpacing(para, 0.22f);
        doc.setParagraphAttributes(0, doc.getLength(), para, false);
        var m = COLOR.matcher(all);
        Color fieldCol = tone(0x6fd6d6, 0x0b667a);
        Color globalCol = tone(0xc2a2f5, 0x6b3fa0);
        Color numCol = tone(0xf29d79, 0xb34a1e);
        while (m.find()) {
            String token = m.group();
            var attr = new SimpleAttributeSet();
            Color c;
            if (token.startsWith("/")) c = muted;
            else if (token.startsWith("'") || token.startsWith("\"")) c = green;
            else if (token.startsWith("->")) c = fieldCol;
            else if (token.startsWith("local_") || token.startsWith("stack_")) c = gold;
            else if (token.startsWith("g_") || token.startsWith("loc_")) c = globalCol;
            else if (Character.isDigit(token.charAt(0))) c = numCol;
            else if (m.end() < all.length() && all.charAt(m.end()) == '(') c = accent;
            else if (isKeyword(token)) c = rose;
            else c = blue;
            StyleConstants.setForeground(attr, c);
            if (token.startsWith("/")) StyleConstants.setItalic(attr, true);
            doc.setCharacterAttributes(m.start(), m.end() - m.start(), attr, false);
        }
        code.setDocument(doc);
        code.setCaretPosition(0);
        var gDoc = new DefaultStyledDocument();
        try {
            gDoc.insertString(0, addresses.toString(), null);
        } catch (BadLocationException e) { throw new IllegalStateException(e); }
        gDoc.setParagraphAttributes(0, gDoc.getLength(), para, false);
        var gAttr = new SimpleAttributeSet();
        StyleConstants.setForeground(gAttr, muted);
        gDoc.setCharacterAttributes(0, gDoc.getLength(), gAttr, false);
        gutter.setDocument(gDoc);
        gutter.setCaretPosition(0);
        at.setText("");
        writing = false;
        location();
    }
}
