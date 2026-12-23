package omb;

import java.awt.*;
import java.util.List;
import java.util.Locale;
import javax.swing.*;
import static omb.Style.*;

final class BrowserPane {
    final JPanel view=border(3);
    final JTable entries=grid(new String[]{"RVA","Type / Module","Refs","Value"},new int[]{95,205,54,520});
    final JTable uses=grid(new String[]{"RVA","Function + offset","Instruction"},new int[]{100,220,500});
    final JTextField filter=search(I18n.t("문자열, 모듈, 이름 또는 주소 검색", "Filter strings, modules, names, or addresses"),this::refresh);
    final JCheckBox used=new JCheckBox(I18n.t("참조 있음", "Referenced only"));
    final JComboBox<String> kind=new JComboBox<>(new String[]{"Strings","Imports"});
    private final JLabel count=text("",BODY,muted);
    private final JTextArea preview=new JTextArea(2,20);
    private final Studio ui;
    private List<Catalog.Entry> rows=List.of();
    private List<Long> sites=List.of();
    private Analysis source;

    BrowserPane(Studio ui) {
        this.ui=ui;
        var bar=border(6);
        bar.add(kind,BorderLayout.WEST);bar.add(filter);bar.add(row(used,count),BorderLayout.EAST);
        pad(bar,4,7);
        view.add(bar,BorderLayout.NORTH);
        preview.setEditable(false);
        preview.setFont(MONO);
        preview.setLineWrap(true);
        preview.setBackground(bg);
        pad(preview,5,8);
        var bottom=border(3);
        bottom.add(scroll(preview),BorderLayout.NORTH);
        bottom.add(scroll(uses));
        var help=text(I18n.t("참조 더블클릭: 원문으로 이동     Enter: 선택한 참조     Ctrl+Enter: C로 이동",
            "Double-click Xref: Disassembly     Enter: Follow Xref     Ctrl+Enter: Jump to C"),BODY,muted);
        pad(help,4,8);
        bottom.add(help,BorderLayout.SOUTH);
        view.add(split(JSplitPane.VERTICAL_SPLIT,scroll(entries),bottom,290));
        entries.getColumnModel().getColumn(2).setMaxWidth(65);
        watch(entries,this::select);
        jump(entries,()->follow(false));jump(uses,()->follow(false));
        for (var table:List.of(entries,uses)) table.registerKeyboardAction(e -> follow(true),
            KeyStroke.getKeyStroke("control ENTER"),JComponent.WHEN_FOCUSED);
        kind.addActionListener(e->refresh());
        used.addActionListener(e->refresh());
        filter.addActionListener(e -> entries.requestFocusInWindow());
    }
    void open(int mode) {
        if (ui.current==null) return;
        kind.setSelectedIndex(mode);
        ui.tabs.setSelectedComponent(view);
        filter.requestFocusInWindow();
        filter.selectAll();
    }
    void display() {
        if (source!=ui.data) refresh();
    }
    void refresh() {
        if (ui.data==null) return;
        source=ui.data;
        Catalog catalog=source.catalog;
        String term=filter.getText().strip().toLowerCase(Locale.ROOT);
        var list=kind.getSelectedIndex()==0?catalog.strings:catalog.imports;
        rows=list.stream().filter(e-> !used.isSelected() || !e.uses().isEmpty())
            .filter(e -> term.isEmpty() || e.kind().toLowerCase(Locale.ROOT).contains(term) ||
                e.value().toLowerCase(Locale.ROOT).contains(term) || Long.toHexString(e.address()).contains(term)).toList();
        fill(entries,rows.stream().map(r -> new Object[]{"%08X".formatted(r.address()),r.kind(),r.uses().size(),r.value()})
            .toArray(Object[][]::new));
        count.setText(rows.size()+" / "+list.size()+((source.partial||catalog.limited)?I18n.t("  부분", "  partial"):""));
        if (rows.isEmpty()) select(-1); else focus(entries,0);
    }
    private void select(int i) {
        var entry=i<0?null:rows.get(i);
        sites=entry==null?List.of():entry.uses();
        preview.setText(entry==null?I18n.t("검색 결과 없음", "No matches"):entry.value());
        preview.setCaretPosition(0);
        fill(uses,sites.stream().map(at->new Object[]{"%08X".formatted(at),source.describe(at),
            source.catalog.useText.getOrDefault(at,"")}).toArray(Object[][]::new));
        focus(uses,0);
    }
    void follow(boolean c) {
        int i=uses.getSelectedRow();
        if (i<0) {ui.status.setText(I18n.t("코드에서 확인한 직접 참조가 없습니다.", "No direct code reference found."));return;}
        ui.travel.go(sites.get(i),c?4:0);
    }
}
