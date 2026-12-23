package omb;

import java.awt.*;
import java.awt.event.*;
import java.io.IOException;
import java.util.*;
import javax.swing.*;
import static omb.Notebook.Position;

/**
 * Full IDA/Binary Ninja style navigation history:
 *  - Global history across tabs, functions, and Hex RVAs (Alt+Left/Right, Mouse Button 4/5, Esc)
 *  - Independent per-tab Back/Forward stacks (Alt+Shift+Left/Right & per-tab toolbar controls)
 */
final class Travel {
    private final Studio ui;
    private final ArrayDeque<Position> past = new ArrayDeque<>(), future = new ArrayDeque<>();
    private final Map<Integer, ArrayDeque<Long>> tabPast = new HashMap<>(), tabFuture = new HashMap<>();
    private AWTEventListener mouseNavListener;
    private boolean detached;
    private boolean navigating;
    private Position lastRecorded;

    Travel(Studio ui) { this.ui = ui; }

    void bind() {
        ui.frame.setDefaultCloseOperation(WindowConstants.DO_NOTHING_ON_CLOSE);
        mouseNavListener = event -> {
            if (!(event instanceof MouseEvent me) || me.getID() != MouseEvent.MOUSE_PRESSED) return;
            int btn = me.getButton();
            if (btn != 4 && btn != 5) return;
            if (!(me.getSource() instanceof Component c)) return;
            if (SwingUtilities.getWindowAncestor(c) != ui.frame) return;
            me.consume();
            step(btn == 4);
        };
        Toolkit.getDefaultToolkit().addAWTEventListener(mouseNavListener, AWTEvent.MOUSE_EVENT_MASK);
        ui.frame.addWindowListener(new WindowAdapter() {
            @Override public void windowClosing(WindowEvent event) { close(); }
            @Override public void windowClosed(WindowEvent event) {
                unbindMouse();
                ui.debugger.shutdown();
                if (!detached) save(false);
            }
        });
        reset();
    }

    private void unbindMouse() {
        if (mouseNavListener != null) {
            Toolkit.getDefaultToolkit().removeAWTEventListener(mouseNavListener);
            mouseNavListener = null;
        }
    }

    void close() {
        if (!canLeave()) return;
        detached = true;
        unbindMouse();
        ui.debugger.shutdown();
        ui.frame.dispose();
    }

    boolean canLeave() {
        return save(false) || JOptionPane.showConfirmDialog(ui.frame,
            ui.status.getText() + I18n.t("\n저장하지 않고 계속할까요?", "\nContinue without saving?"),
            I18n.t("저장 실패", "Save Failed"),
            JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE) == JOptionPane.YES_OPTION;
    }

    boolean save(boolean notify) {
        if (ui.current == null || !ui.data.book.persistent()) {
            if (notify) ui.status.setText(I18n.t("예제는 저장하지 않습니다.", "Built-in demo is not saved."));
            return true;
        }
        try {
            Position p = position();
            long codeRva = ui.image.at(p.rva()) != null ? p.rva() : ui.current.range().start();
            int safeTab = Math.clamp(p.tab(), 0, 12);
            ui.data.book.save(new Position(codeRva, safeTab));
            if (notify) ui.status.setText(I18n.t("작업 저장 완료  ·  ", "Workspace saved  ·  ") + ui.image.name());
            return true;
        } catch (IOException ex) {
            ui.status.setText(I18n.t("저장 실패: ", "Save failed: ") + ex.getMessage());
            return false;
        }
    }

    Position position() {
        int tab = Math.max(0, ui.tabs.getSelectedIndex());
        if (ui.tabs.getSelectedComponent() == ui.hex.view && ui.hex.currentRva() >= 0) {
            return new Position(ui.hex.currentRva(), tab);
        }
        if (ui.tabs.getSelectedComponent() == ui.pseudo.view && ui.pseudo.address() >= 0) {
            return new Position(ui.pseudo.address(), tab);
        }
        int i = Math.max(0, ui.inspector.asm.getSelectedRow());
        long rva = (ui.current != null && !ui.current.rows().isEmpty())
            ? ui.current.rows().get(Math.min(i, ui.current.rows().size() - 1)).rva() : 0L;
        return new Position(rva, tab);
    }

    void reset() {
        past.clear();
        future.clear();
        tabPast.clear();
        tabFuture.clear();
        lastRecorded = ui.current != null ? position() : null;
        sync();
    }

    void markCurrent() {
        lastRecorded = ui.current != null ? position() : null;
        sync();
    }

    private String describePos(long rva, int tab) {
        String tabName = (tab >= 0 && tab < ui.tabs.getTabCount()) ? ui.tabs.getTitleAt(tab) : "";
        String sym = (ui.data != null && ui.data.symbols != null) ? ui.data.symbols.name(rva) : "%08X".formatted(rva);
        return "%s (%08X) · %s".formatted(sym, rva, tabName);
    }

    void sync() {
        ui.back.setEnabled(!past.isEmpty());
        ui.forward.setEnabled(!future.isEmpty());
        ui.back.setToolTipText(past.isEmpty() ? I18n.t("이전 화면 · Alt+Left / Mouse4", "Back · Alt+Left / Mouse4")
            : I18n.t("이전 화면: ", "Back: ") + describePos(past.peek().rva(), past.peek().tab()) + " (Alt+Left / Mouse4)");
        ui.forward.setToolTipText(future.isEmpty() ? I18n.t("다음 화면 · Alt+Right / Mouse5", "Forward · Alt+Right / Mouse5")
            : I18n.t("다음 화면: ", "Forward: ") + describePos(future.peek().rva(), future.peek().tab()) + " (Alt+Right / Mouse5)");

        int tab = Math.max(0, ui.tabs.getSelectedIndex());
        var tp = tabPast.get(tab);
        var tf = tabFuture.get(tab);
        ui.tabBack.setEnabled(tp != null && !tp.isEmpty());
        ui.tabForward.setEnabled(tf != null && !tf.isEmpty());
        ui.tabBack.setToolTipText(tp == null || tp.isEmpty() ? I18n.t("현재 탭 이전 위치 · Alt+Shift+Left", "Tab Back · Alt+Shift+Left")
            : I18n.t("현재 탭 뒤로: ", "Tab Back: ") + describePos(tp.peek(), tab) + " (Alt+Shift+Left)");
        ui.tabForward.setToolTipText(tf == null || tf.isEmpty() ? I18n.t("현재 탭 다음 위치 · Alt+Shift+Right", "Tab Forward · Alt+Shift+Right")
            : I18n.t("현재 탭 앞으로: ", "Tab Forward: ") + describePos(tf.peek(), tab) + " (Alt+Shift+Right)");
    }

    /** Record tab/view switch in global history when user clicks another tab (so Mouse4/5 restores screens). */
    void onTabChanged() {
        if (navigating || ui.loading || ui.updating || ui.current == null) { sync(); return; }
        Position now = position();
        if (lastRecorded != null && lastRecorded.tab() != now.tab()) {
            if (!lastRecorded.equals(past.peek())) past.push(lastRecorded);
            if (past.size() > 200) past.removeLast();
            future.clear();
        }
        lastRecorded = now;
        sync();
    }

    void remember() {
        if (navigating || ui.current == null) return;
        Position p = position();
        if (!p.equals(past.peek())) past.push(p);
        if (past.size() > 200) past.removeLast();
        future.clear();

        var tp = tabPast.computeIfAbsent(p.tab(), k -> new ArrayDeque<>());
        if (tp.isEmpty() || tp.peek() != p.rva()) tp.push(p.rva());
        if (tp.size() > 200) tp.removeLast();
        var tf = tabFuture.get(p.tab());
        if (tf != null) tf.clear();

        lastRecorded = p;
        sync();
    }

    /** Global Back/Forward across tabs, functions, and Hex RVAs. */
    void step(boolean reverse) {
        var source = reverse ? past : future;
        if (source.isEmpty() || ui.current == null) return;
        Position cur = position();
        Position target = source.pop();
        if (!cur.equals(target)) {
            (reverse ? future : past).push(cur);
        }
        restore(target);
        sync();
    }

    /** Per-tab Back/Forward staying inside the currently selected tab. */
    void stepTab(boolean reverse) {
        if (ui.current == null) return;
        int tab = Math.max(0, ui.tabs.getSelectedIndex());
        var source = (reverse ? tabPast : tabFuture).get(tab);
        if (source == null || source.isEmpty()) return;
        Position cur = position();
        long targetRva = source.pop();
        if (cur.rva() != targetRva) {
            (reverse ? tabFuture : tabPast).computeIfAbsent(tab, k -> new ArrayDeque<>()).push(cur.rva());
        }
        restore(new Position(targetRva, tab));
        sync();
    }

    void restore(Position p) {
        navigating = true;
        try {
            boolean hexTab = p.tab() >= 0 && p.tab() < ui.tabs.getTabCount()
                && ui.tabs.getComponentAt(p.tab()) == ui.hex.view;
            if (hexTab && ui.image.sectionAt(p.rva()) != null) {
                ui.hex.gotoRva(p.rva());
                ui.tabs.setSelectedIndex(p.tab());
                ui.detail();
                lastRecorded = position();
                return;
            }
            var range = ui.image.at(p.rva());
            if (range == null) {
                if (ui.image.sectionAt(p.rva()) != null) {
                    ui.hex.gotoRva(p.rva());
                    ui.tabs.setSelectedComponent(ui.hex.view);
                    lastRecorded = position();
                    return;
                }
                ui.status.setText(I18n.t("코드 범위 밖의 주소입니다.", "Address is outside decoded code ranges."));
                return;
            }
            if (!ui.shown.contains(range)) {
                if (range.origin() == Image.Origin.GAP) ui.gaps.setSelected(true);
                ui.filter.setText("");
                ui.filterRows();
            }
            ui.navigate(range, false);
            ui.inspector.select(p.rva());
            int safeTab = Math.clamp(p.tab(), 0, ui.tabs.getTabCount() - 1);
            ui.tabs.setSelectedIndex(safeTab);
            ui.detail();
            if (ui.tabs.getSelectedComponent() == ui.pseudo.view) ui.pseudo.select(p.rva());
            lastRecorded = position();
        } finally {
            navigating = false;
        }
    }

    void go(long rva, int tab) {
        if (ui.current == null) return;
        if (ui.image.at(rva) == null) {
            if (ui.image.sectionAt(rva) != null) { ui.gotoData(rva); return; }
            ui.status.setText(I18n.t("코드 범위 밖의 주소입니다.", "Address is outside decoded code ranges."));
            return;
        }
        remember();
        restore(new Position(rva, tab));
        sync();
    }

    /** Jump to a target code RVA while remaining inside the currently active tab (used by C call jump). */
    void goInCurrentTab(long rva) {
        go(rva, Math.max(0, ui.tabs.getSelectedIndex()));
    }

    void transferTo(Studio next) {
        unbindMouse();
        next.travel.past.addAll(past);
        next.travel.future.addAll(future);
        for (var e : tabPast.entrySet()) next.travel.tabPast.put(e.getKey(), new ArrayDeque<>(e.getValue()));
        for (var e : tabFuture.entrySet()) next.travel.tabFuture.put(e.getKey(), new ArrayDeque<>(e.getValue()));
        next.travel.lastRecorded = lastRecorded;
        next.travel.sync();
        detached = true;
    }
}
