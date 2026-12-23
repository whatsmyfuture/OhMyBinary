package omb;

import java.awt.*;
import java.util.List;
import javax.swing.*;
import static omb.Style.*;

/**
 * IDA-style Function Stack Frame Viewer (Ctrl+Shift+K):
 * displays every recovered stack slot ordered by frame offset with inline Rename (N) and Retype (Shift+Y).
 */
final class StackFrameDialog {
    private StackFrameDialog() {}

    static void open(Studio ui) {
        if (ui.current == null || ui.data == null || ui.flow == null) return;
        long entry = ui.current.range().start();
        String fnName = ui.data.symbols.name(entry);

        var dlg = new JDialog(ui.frame, "Stack Frame  —  " + fnName + "  (Ctrl+Shift+K)", true);
        var root = border(6);
        pad(root, 8, 10);

        var info = text("", BODY, muted);
        var table = grid(new String[]{"Offset", "Slot", "Name", "Type", "Size", "Origin"},
            new int[]{92, 104, 150, 175, 64, 90});

        var currentRows = new java.util.concurrent.atomic.AtomicReference<List<SsaDecompiler.StackSlotInfo>>(List.of());

        Runnable reload = () -> {
            var slots = SsaDecompiler.analyzeStackFrame(ui.image, ui.flow, ui.data.symbols,
                ui.data.book.localsFor(entry), ui.data.book.localTypesFor(entry),
                ui.data.types, ui.data.book.signatures.get(entry));
            currentRows.set(slots);
            Object[][] rows = new Object[slots.size()][];
            for (int i = 0; i < slots.size(); i++) {
                var s = slots.get(i);
                String off = s.offset() < 0
                    ? "-0x" + Long.toHexString(-s.offset())
                    : "+0x" + Long.toHexString(s.offset());
                rows[i] = new Object[]{off, s.canonicalName(), s.displayName(), s.cType(),
                    s.sizeBytes() + " B", s.userTyped() ? I18n.t("사용자 지정", "User") : I18n.t("추론", "Inferred")};
            }
            fill(table, rows);
            info.setText(I18n.t("%s (%08X)  ·  스택 변수 %d개  (더블클릭: 타입 변경)",
                "%s (%08X)  ·  %d stack slots  (double-click to retype)").formatted(fnName, entry, slots.size()));
            if (!slots.isEmpty()) focus(table, 0);
        };

        Runnable renameSel = () -> {
            int i = table.getSelectedRow();
            var list = currentRows.get();
            if (i < 0 || i >= list.size()) return;
            var s = list.get(i);
            String next = JOptionPane.showInputDialog(dlg,
                I18n.t(s.canonicalName() + " 의 새 이름 (빈 값은 초기화)", "New name for " + s.canonicalName() + " (blank clears)"), s.displayName());
            if (next == null) return;
            try {
                ui.data.book.local(entry, s.canonicalName(), next.strip());
                ui.viewRevision++;
                ui.pseudo.invalidate();
                ui.syncedPseudo.invalidate();
                ui.detail();
                ui.travel.save(false);
                reload.run();
            } catch (IllegalArgumentException ex) {
                ui.status.setText(ex.getMessage());
            }
        };

        Runnable retypeSel = () -> {
            int i = table.getSelectedRow();
            var list = currentRows.get();
            if (i < 0 || i >= list.size()) return;
            var s = list.get(i);
            String next = JOptionPane.showInputDialog(dlg,
                I18n.t(s.displayName() + " (" + s.canonicalName() + ") C 타입 (예: char[32], PEB *, uint32_t — 빈 값은 초기화)",
                    "C type for " + s.displayName() + " (" + s.canonicalName() + ", e.g. char[32], PEB *, uint32_t — blank resets)"),
                s.cType());
            if (next == null) return;
            try {
                ui.data.book.localType(entry, s.canonicalName(), next.strip());
                ui.viewRevision++;
                ui.pseudo.invalidate();
                ui.syncedPseudo.invalidate();
                ui.detail();
                ui.travel.save(false);
                reload.run();
            } catch (IllegalArgumentException ex) {
                ui.status.setText(ex.getMessage());
            }
        };

        jump(table, retypeSel);
        var top = border(4);
        top.add(info);
        top.add(row(
            button(I18n.t("이름 변경  N", "Rename  N"), I18n.t("선택한 스택 변수 이름 변경", "Rename selected stack variable"), renameSel),
            button(I18n.t("타입 변경  Shift+Y", "Retype  Shift+Y"), I18n.t("선택한 스택 변수 C 타입 지정", "Set C type for selected stack variable"), retypeSel),
            button(I18n.t("닫기", "Close"), "Esc", dlg::dispose)
        ), BorderLayout.EAST);

        root.add(top, BorderLayout.NORTH);
        root.add(scroll(table));
        dlg.setContentPane(root);
        dlg.getRootPane().registerKeyboardAction(e -> dlg.dispose(), KeyStroke.getKeyStroke("ESCAPE"),
            JComponent.WHEN_IN_FOCUSED_WINDOW);
        dlg.setSize(740, 420);
        dlg.setLocationRelativeTo(ui.frame);
        reload.run();
        dlg.setVisible(true);
    }
}
