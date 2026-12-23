package omb;

import java.awt.*;
import java.util.List;
import java.util.Locale;
import javax.swing.*;
import static omb.Style.*;

/** FindCrypt + protector/VM obfuscation + Blazytko 5x metrics & API-hashing triage tab. */
final class TriagePane {
    final JPanel view = border(4);
    final JTable table = grid(new String[]{"RVA", "Category", "Signature / Indicator", "Details"},
        new int[]{94, 128, 250, 440});
    final JTextField filter = search(I18n.t("암호화, CFF, CC, 3-Gram, API Hashing, 안티디버그 필터", "Filter crypto, CFF, CC, 3-gram, API hashing, anti-debug"), this::render);
    final JCheckBox excludeOverlap = new JCheckBox(I18n.t("Overlap 가비지 제외", "Exclude Overlap Garbage"));
    private final JLabel summary = text("", BODY, muted);
    private final Studio ui;
    private List<Triage.Finding> all = List.of();
    private List<Triage.Finding> visible = List.of();
    private Analysis scannedFor;

    TriagePane(Studio ui) {
        this.ui = ui;
        excludeOverlap.setOpaque(false);
        excludeOverlap.setForeground(ink);
        excludeOverlap.setFont(BODY);
        excludeOverlap.setToolTipText(I18n.t(
            "명령어 바이트 겹침 가비지 함수를 제외하고 순수 고복잡도/VM 핸들러 후보만 표시 (Blazytko 교차 필터)",
            "Filter out overlapping-instruction junk functions to isolate clean VM init & handler candidates (Blazytko cross-filter)"));
        excludeOverlap.addActionListener(e -> render());
        var bar = border(6);
        bar.add(filter, BorderLayout.CENTER);
        bar.add(row(excludeOverlap, button(I18n.t("다시 스캔", "Rescan"), I18n.t("FindCrypt + Blazytko 5종 난독화·API 지표 전체 재스캔", "Rescan FindCrypt, Blazytko 5x metrics, RTTI, and anti-analysis indicators"), this::rescan), summary), BorderLayout.EAST);
        pad(bar, 4, 8);
        view.add(bar, BorderLayout.NORTH);
        view.add(scroll(table));
        var foot = text(I18n.t(
            "FindCrypt + Blazytko 5종(CFF/CC/대형BB/Overlap/3-Gram/API Fan-In) + PE 스푸핑/안티디버그/RTTI · 더블클릭 이동",
            "FindCrypt + Blazytko 5x (CFF/CC/Large-BB/Overlap/3-Gram/API Fan-In) + PE Spoof/Anti-Debug/RTTI · Double-click to jump"),
            BODY, muted);
        pad(foot, 4, 8);
        view.add(foot, BorderLayout.SOUTH);
        jump(table, this::follow);
    }

    void reset() {
        scannedFor = null;
        all = List.of();
        visible = List.of();
        fill(table, new Object[0][]);
        summary.setText("");
    }

    void display() {
        if (ui.data != null && scannedFor != ui.data) rescan();
    }

    void rescan() {
        if (ui.data == null) return;
        scannedFor = ui.data;
        all = Triage.scan(ui.data);
        render();
    }

    private void render() {
        String q = filter.getText().strip().toLowerCase(Locale.ROOT);
        boolean hideOverlap = excludeOverlap.isSelected();
        visible = all.stream().filter(f -> {
            if (hideOverlap && "Overlap Garbage".equals(f.category())) return false;
            return q.isEmpty()
                || f.category().toLowerCase(Locale.ROOT).contains(q)
                || f.name().toLowerCase(Locale.ROOT).contains(q)
                || f.detail().toLowerCase(Locale.ROOT).contains(q)
                || Long.toHexString(f.rva()).contains(q);
        }).toList();
        fill(table, visible.stream().map(f -> new Object[]{
            "%08X".formatted(f.rva()), f.category(), f.name(), f.detail()
        }).toArray(Object[][]::new));
        summary.setText(visible.size() + " / " + all.size() + I18n.t("건", " hits"));
        if (!visible.isEmpty()) focus(table, 0);
    }

    private void follow() {
        int i = table.getSelectedRow();
        if (i < 0 || i >= visible.size()) return;
        var f = visible.get(i);
        if (f.isCode() && ui.image.at(f.rva()) != null) ui.go(f.rva());
        else ui.gotoData(f.rva());
    }
}
