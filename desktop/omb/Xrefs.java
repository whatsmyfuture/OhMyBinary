package omb;

import java.awt.*;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.LongConsumer;
import javax.swing.*;
import static omb.Style.*;

final class Xrefs {
    final JPanel view = border(2);
    final JTabbedPane tabs = new JTabbedPane();
    final JTable incoming = table(), outgoing = table();
    final JToggleButton pin = toggle(I18n.t("고정", "Pin"), I18n.t("현재 대상의 XREF 목록을 고정하고 다른 함수로 이동해도 유지", "Pin current XREF list across navigation"));
    final JTextField filter = search(I18n.t("XREF 검색...", "Filter XREFs..."), this::applyFilter);
    final JComboBox<String> kindFilter = new JComboBox<>(new String[]{I18n.t("전체", "All"), "call", "jump", "addr", "data", "mem", "ptr"});
    final JLabel targetLabel = text("Xrefs", BOLD, ink);

    private Analysis currentData;
    private Image.Range shownRange, latestRange;
    private List<Analysis.Ref> from = List.of(), to = List.of();
    private List<Analysis.Ref> shownFrom = List.of(), shownTo = List.of();
    private final LongConsumer go;
    private LongConsumer goData = rva -> {};

    Xrefs(LongConsumer go) {
        this.go = go;
        var head = border(4);
        targetLabel.setToolTipText(I18n.t("To: 현재 범위를 참조하는 위치 / From: 현재 범위가 참조하는 대상",
            "To: callers/references into this function · From: outgoing references"));
        head.add(targetLabel);
        head.add(pin, BorderLayout.EAST);

        kindFilter.setFont(BODY);
        kindFilter.setToolTipText(I18n.t("XREF 종류 필터 (call / jump / addr / data / mem / ptr)",
            "Filter XREF kind (call / jump / addr / data / mem / ptr)"));
        kindFilter.addActionListener(e -> applyFilter());

        var controls = border(4);
        controls.add(filter);
        controls.add(kindFilter, BorderLayout.EAST);

        var top = border(3);
        top.add(head, BorderLayout.NORTH);
        top.add(controls, BorderLayout.SOUTH);
        pad(top, 3, 6);

        tabs.addTab("Xrefs to", scroll(incoming));
        tabs.addTab("Xrefs from", scroll(outgoing));
        tabs.setMinimumSize(new Dimension(180, 100));
        jump(incoming, () -> follow(true));
        jump(outgoing, () -> follow(false));

        pin.addActionListener(e -> {
            if (!pin.isSelected() && currentData != null && latestRange != null && latestRange != shownRange) {
                loadRange(currentData, latestRange);
            } else {
                updateHeader();
            }
        });

        view.add(top, BorderLayout.NORTH);
        view.add(tabs);
        view.setMinimumSize(new Dimension(180, 140));
    }

    void bindDataJump(LongConsumer goData) { this.goData = goData; }

    void reset() {
        pin.setSelected(false);
        filter.setText("");
        kindFilter.setSelectedIndex(0);
        currentData = null;
        shownRange = null;
        latestRange = null;
        from = List.of();
        to = List.of();
        shownFrom = List.of();
        shownTo = List.of();
        targetLabel.setText("Xrefs");
    }

    long shownTargetRva() { return shownRange != null ? shownRange.start() : -1; }

    private static JTable table() {
        return grid(new String[]{"Kind", "Function + offset"}, new int[]{56, 192});
    }

    void follow(boolean inbound) {
        int i = (inbound ? incoming : outgoing).getSelectedRow();
        var list = inbound ? shownFrom : shownTo;
        if (i < 0 || i >= list.size()) return;
        var ref = list.get(i);
        long dst = inbound ? ref.from() : ref.to();
        if (ref.kind().equals("data") || ref.kind().equals("mem") || (inbound && ref.kind().equals("ptr"))) {
            goData.accept(dst);
        } else {
            go.accept(dst);
        }
    }

    void show(Analysis data, Image.Range r) {
        boolean sameFile = currentData == data;
        currentData = data;
        latestRange = r;
        if (pin.isSelected() && sameFile && shownRange != null) {
            updateHeader();
            return;
        }
        loadRange(data, r);
    }

    private void loadRange(Analysis data, Image.Range r) {
        shownRange = r;
        from = data.incoming.getOrDefault(r.start(), List.of());
        to = data.outgoing.getOrDefault(r.start(), List.of());
        updateHeader();
        applyFilter();
        tabs.setSelectedIndex(shownFrom.isEmpty() && !shownTo.isEmpty() ? 1 : 0);
    }

    private void updateHeader() {
        if (currentData == null || shownRange == null) {
            targetLabel.setText("Xrefs");
            return;
        }
        String name = currentData.symbols.name(shownRange.start());
        targetLabel.setText((pin.isSelected() ? I18n.t("[고정] ", "[PIN] ") : "Xrefs · ") + name);
        targetLabel.setToolTipText((pin.isSelected() ? I18n.t("[고정됨] ", "[Pinned] ") : "") + name
            + I18n.t(" (%08X) — To: 참조하는 위치 / From: 참조 대상", " (%08X) — To: incoming refs / From: outgoing refs").formatted(shownRange.start()));
    }

    void applyFilter() {
        if (currentData == null) return;
        String q = filter.getText().strip().toLowerCase(Locale.ROOT);
        String kind = (String) kindFilter.getSelectedItem();
        boolean allKinds = kindFilter.getSelectedIndex() <= 0 || kind == null || "전체".equals(kind) || "All".equals(kind);

        List<Analysis.Ref> fIn = new ArrayList<>();
        List<Object[]> rowsIn = new ArrayList<>();
        for (var x : from) {
            if (!allKinds && !kind.equals(x.kind())) continue;
            String desc = currentData.describe(x.from());
            if (!q.isEmpty() && !desc.toLowerCase(Locale.ROOT).contains(q)
                    && !x.kind().toLowerCase(Locale.ROOT).contains(q)
                    && !"%08x".formatted(x.from()).contains(q)) continue;
            fIn.add(x);
            rowsIn.add(new Object[]{x.kind(), desc});
        }
        shownFrom = List.copyOf(fIn);

        List<Analysis.Ref> fOut = new ArrayList<>();
        List<Object[]> rowsOut = new ArrayList<>();
        for (var x : to) {
            if (!allKinds && !kind.equals(x.kind())) continue;
            String desc = currentData.describe(x.to());
            if (!q.isEmpty() && !desc.toLowerCase(Locale.ROOT).contains(q)
                    && !x.kind().toLowerCase(Locale.ROOT).contains(q)
                    && !"%08x".formatted(x.to()).contains(q)) continue;
            fOut.add(x);
            rowsOut.add(new Object[]{x.kind(), desc});
        }
        shownTo = List.copyOf(fOut);

        fill(incoming, rowsIn.toArray(Object[][]::new));
        fill(outgoing, rowsOut.toArray(Object[][]::new));
        boolean filtered = !q.isEmpty() || !allKinds;
        tabs.setTitleAt(0, filtered ? "To (" + shownFrom.size() + "/" + from.size() + ")" : "To (" + from.size() + ")");
        tabs.setTitleAt(1, filtered ? "From (" + shownTo.size() + "/" + to.size() + ")" : "From (" + to.size() + ")");
        focus(incoming, 0);
        focus(outgoing, 0);
    }

    void open() {
        tabs.setSelectedIndex(0);
        incoming.requestFocusInWindow();
    }
}
