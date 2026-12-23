package omb;

import java.awt.*;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Objects;
import java.util.TreeSet;
import javax.swing.*;
import javax.swing.text.JTextComponent;
import static omb.Style.*;

final class Annotations {
    private record Edit(long rva, String beforeNote, boolean beforeStar, String afterNote, boolean afterStar) {}

    private final Studio ui;
    final JLabel summary = text("", BODY, muted);
    final JTable table = grid(new String[]{"RVA", "Function", "Mark", I18n.t("주석", "Comment")}, new int[]{94, 180, 66, 440});
    final JPanel view = border(3);
    final JTextField find = search(I18n.t("함수명, 주소, 주석 검색", "Filter function, address, or comment"), this::refresh);
    final JButton undoBtn = button(I18n.t("실행 취소", "Undo"), I18n.t("노트 변경 취소 (Ctrl+Z)", "Undo note edit (Ctrl+Z)"), this::undo);
    final JButton redoBtn = button(I18n.t("다시 실행", "Redo"), I18n.t("취소한 노트 변경 복원 (Ctrl+Y)", "Redo note edit (Ctrl+Y)"), this::redo);
    final JLabel saveError = text("", BODY, rose);
    private final JPanel errorBar = border(6);
    private final JButton bookmark = button(I18n.t("북마크", "Bookmark"), "Ctrl+B", this::toggle);
    private final JLabel count = text("", BODY, muted);
    private final JPanel actions = border(4);
    private final Deque<Edit> undoStack = new ArrayDeque<>(), redoStack = new ArrayDeque<>();
    private String lastSaveError;

    Annotations(Studio studio) {
        ui = studio;
        var bar = border(6);
        bar.add(find);
        bar.add(row(count, undoBtn, redoBtn, button(I18n.t("이동", "Jump"), "Enter", this::open),
            button(I18n.t("수정", "Edit"), I18n.t("선택한 주석 편집", "Edit selected comment"), () -> edit(selected())),
            button(I18n.t("북마크 전환", "Toggle Bookmark"), I18n.t("선택한 북마크 추가 또는 해제", "Toggle bookmark on selected entry"), () -> toggle(selected()))), BorderLayout.EAST);
        pad(bar, 4, 6);
        view.add(bar, BorderLayout.NORTH);
        table.getColumnModel().getColumn(0).setMaxWidth(105);
        table.getColumnModel().getColumn(2).setMaxWidth(65);
        view.add(scroll(table));

        errorBar.add(saveError);
        errorBar.add(button(I18n.t("다시 저장", "Retry Save"), I18n.t("실패한 노트 저장을 다시 시도합니다", "Retry saving notes"), this::retrySave), BorderLayout.EAST);
        pad(errorBar, 4, 8);
        errorBar.setVisible(false);
        view.add(errorBar, BorderLayout.SOUTH);

        jump(table, this::open);
        actions.add(summary);
        actions.add(row(button(I18n.t("주석", "Comment"), "Ctrl+;", () -> edit(address())), bookmark), BorderLayout.EAST);
        pad(actions, 2, 7);

        view.registerKeyboardAction(e -> {
            if (!(ui.frame.getFocusOwner() instanceof JTextComponent tc && tc.isEditable())) undo();
        }, KeyStroke.getKeyStroke("control Z"), JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT);
        view.registerKeyboardAction(e -> {
            if (!(ui.frame.getFocusOwner() instanceof JTextComponent tc && tc.isEditable())) redo();
        }, KeyStroke.getKeyStroke("control Y"), JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT);
        syncHistory();
    }

    JPanel actions() { return actions; }

    void reset() {
        undoStack.clear();
        redoStack.clear();
        clearSaveError();
        syncHistory();
    }

    boolean canUndo() { return !undoStack.isEmpty(); }
    boolean canRedo() { return !redoStack.isEmpty(); }
    String lastSaveError() { return lastSaveError; }

    private void syncHistory() {
        undoBtn.setEnabled(!undoStack.isEmpty());
        redoBtn.setEnabled(!redoStack.isEmpty());
    }

    private void showSaveError(String msg) {
        lastSaveError = msg;
        saveError.setText("[!] " + msg + I18n.t(" (메모리 변경 사항은 유지됨)", " (in-memory edits kept)"));
        errorBar.setVisible(true);
        view.revalidate();
        view.repaint();
    }

    private void clearSaveError() {
        lastSaveError = null;
        saveError.setText("");
        errorBar.setVisible(false);
    }

    void retrySave() {
        if (ui.data == null) return;
        if (ui.travel.save(true)) clearSaveError();
        else showSaveError(ui.status.getText());
    }

    private long selected() {
        int i = table.getSelectedRow();
        return i < 0 ? -1 : Long.parseLong((String) table.getValueAt(i, 0), 16);
    }

    long address() {
        if (ui.current == null) return -1;
        return ui.tabs.getSelectedComponent() == view ? selected() : ui.travel.position().rva();
    }

    private void open() { if (selected() >= 0) ui.go(selected()); }
    void toggle() { toggle(address()); }

    void toggle(long rva) {
        if (rva < 0 || ui.data == null) return;
        var book = ui.data.book;
        String beforeNote = book.comments.get(rva);
        boolean beforeStar = book.stars.contains(rva);
        boolean afterStar = !beforeStar;
        if (afterStar) book.stars.add(rva);
        else book.stars.remove(rva);
        recordEdit(new Edit(rva, beforeNote, beforeStar, beforeNote, afterStar));
        changed();
    }

    void edit(long rva) {
        if (rva < 0 || ui.data == null) return;
        var area = new JTextArea(ui.data.book.comments.getOrDefault(rva, ""), 6, 48);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        if (JOptionPane.showConfirmDialog(ui.frame, new JScrollPane(area),
                I18n.t("주석  %08X   (비우면 삭제)", "Comment  %08X   (blank deletes)").formatted(rva), JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) return;
        try { put(rva, area.getText()); }
        catch (IllegalArgumentException ex) { ui.status.setText(ex.getMessage()); }
    }

    void put(long rva, String note) {
        if (rva < 0 || ui.data == null) return;
        var book = ui.data.book;
        String beforeNote = book.comments.get(rva);
        boolean beforeStar = book.stars.contains(rva);
        book.comment(rva, note);
        String afterNote = book.comments.get(rva);
        if (Objects.equals(beforeNote, afterNote)) return;
        recordEdit(new Edit(rva, beforeNote, beforeStar, afterNote, beforeStar));
        changed();
    }

    private void recordEdit(Edit edit) {
        undoStack.push(edit);
        if (undoStack.size() > 200) undoStack.removeLast();
        redoStack.clear();
        syncHistory();
    }

    boolean undo() {
        if (undoStack.isEmpty() || ui.data == null) return false;
        Edit e = undoStack.pop();
        applyState(e.rva(), e.beforeNote(), e.beforeStar());
        redoStack.push(e);
        syncHistory();
        changed();
        return true;
    }

    boolean redo() {
        if (redoStack.isEmpty() || ui.data == null) return false;
        Edit e = redoStack.pop();
        applyState(e.rva(), e.afterNote(), e.afterStar());
        undoStack.push(e);
        syncHistory();
        changed();
        return true;
    }

    private void applyState(long rva, String note, boolean star) {
        var book = ui.data.book;
        if (note == null || note.isBlank()) book.comments.remove(rva);
        else book.comment(rva, note);
        if (star) book.stars.add(rva);
        else book.stars.remove(rva);
    }

    private void changed() {
        refresh();
        update();
        ui.viewRevision++;
        ui.inspector.refreshFormats();
        ui.pseudo.invalidate();
        ui.syncedPseudo.invalidate();
        ui.detail();
        if (ui.travel.save(true)) {
            clearSaveError();
        } else {
            showSaveError(ui.status.getText());
        }
    }

    void refresh() {
        if (ui.data == null) return;
        long prev = selected();
        var book = ui.data.book;
        var all = new TreeSet<>(book.comments.keySet());
        all.addAll(book.stars);
        String query = find.getText().strip().toLowerCase(java.util.Locale.ROOT);
        Object[][] rows = all.stream().map(a -> new Object[]{"%08X".formatted(a), ui.data.describe(a),
            book.stars.contains(a) ? "★" : "", book.comments.getOrDefault(a, "").replace('\n', ' ')})
            .filter(r -> java.util.Arrays.toString(r).toLowerCase(java.util.Locale.ROOT).contains(query))
            .toArray(Object[][]::new);
        fill(table, rows);
        count.setText(rows.length + " / " + all.size());
        int row = 0;
        for (int i = 0; i < rows.length; i++) if (rows[i][0].equals("%08X".formatted(prev))) row = i;
        focus(table, row);
    }

    void update() {
        if (ui.current == null) return;
        long rva = address();
        var book = ui.data.book;
        boolean marked = book.stars.contains(rva);
        String note = book.comments.getOrDefault(rva, "");
        boolean show = ui.tabs.getSelectedIndex() < 5;
        actions.setVisible(show);
        summary.setForeground(lastSaveError != null ? rose : note.isEmpty() ? muted : blue);
        summary.setText("%08X    %s%s".formatted(rva, marked ? "★   " : "",
            note.isEmpty() ? I18n.t("Ctrl+;  주석 추가", "Ctrl+;  Add comment") : note.replace('\n', ' ')));
        summary.setToolTipText(lastSaveError != null ? lastSaveError : (note.isEmpty() ? null : I18n.t("주석: ", "Comment: ") + note));
        bookmark.setText(marked ? I18n.t("북마크 해제", "Unbookmark") : I18n.t("북마크", "Bookmark"));
    }
}
