package omb;

import java.awt.*;
import java.util.*;
import java.util.List;
import javax.swing.*;
import static omb.Style.*;

/** Binary-wide search: AOB byte patterns (with ?? wildcards), instructions/mnemonics, and immediate constants. */
final class SearchPane {
    record Hit(long rva, String where, String detail, boolean isCode) {}

    final JPanel view = border(4);
    final JComboBox<String> mode = new JComboBox<>(new String[]{
        I18n.t("AOB / Bytes (?? 와일드카드)", "AOB / Bytes (?? wildcards)"),
        I18n.t("전체 명령어 검색", "All Instructions"),
        I18n.t("상수 (Immediate) 검색", "Immediate Constant")
    });
    final JTextField query = new JTextField();
    final JTable results = grid(new String[]{"RVA", "Location", "Match"}, new int[]{96, 220, 560});
    private final JLabel count = text("", BODY, muted);
    private final Studio ui;
    private List<Hit> hits = List.of();

    SearchPane(Studio ui) {
        this.ui = ui;
        query.putClientProperty("JTextField.placeholderText", I18n.t(
            "예: 80 39 4d  /  48 83 ec ?? b9  /  xor  /  0x5a  /  'M'",
            "e.g. 80 39 4d  /  48 83 ec ?? b9  /  xor  /  0x5a  /  'M'"));
        var bar = border(6);
        bar.add(mode, BorderLayout.WEST);
        bar.add(query, BorderLayout.CENTER);
        bar.add(row(button(I18n.t("검색", "Search"), I18n.t("바이너리 전체 검색 (Enter)", "Search entire binary (Enter)"), this::runSearch), count), BorderLayout.EAST);
        pad(bar, 4, 8);
        view.add(bar, BorderLayout.NORTH);
        view.add(scroll(results));
        var hint = text(I18n.t(
            "더블클릭 / Enter: 원문(또는 Hex) 이동     Ctrl+Enter: C 의사코드 이동",
            "Double-click / Enter: Jump to Disassembly (or Hex)     Ctrl+Enter: Jump to C Pseudocode"), BODY, muted);
        pad(hint, 4, 8);
        view.add(hint, BorderLayout.SOUTH);

        query.addActionListener(e -> runSearch());
        jump(results, () -> follow(false));
        results.registerKeyboardAction(e -> follow(true), KeyStroke.getKeyStroke("control ENTER"), JComponent.WHEN_FOCUSED);
    }

    void reset() {
        hits = List.of();
        fill(results, new Object[0][]);
        count.setText("");
    }

    void open() {
        ui.tabs.setSelectedComponent(view);
        query.requestFocusInWindow();
        query.selectAll();
    }

    void runSearch() {
        if (ui.data == null) return;
        String q = query.getText().strip();
        if (q.isEmpty()) return;
        try {
            hits = switch (mode.getSelectedIndex()) {
                case 0 -> searchAob(ui.data, q);
                case 1 -> searchInstructions(ui.data, q);
                default -> searchImmediate(ui.data, q);
            };
            fill(results, hits.stream().map(h -> new Object[]{"%08X".formatted(h.rva), h.where, h.detail})
                .toArray(Object[][]::new));
            count.setText(hits.size() + I18n.t("건", " hits") + (hits.size() >= 2000 ? I18n.t(" (상한)", " (limit)") : ""));
            if (!hits.isEmpty()) focus(results, 0);
        } catch (IllegalArgumentException ex) {
            count.setText(ex.getMessage());
        }
    }

    static List<Hit> searchAob(Analysis data, String pattern) {
        String[] toks = pattern.trim().split("\\s+");
        if (toks.length == 0) throw new IllegalArgumentException(I18n.t("패턴을 입력하세요.", "Enter an AOB byte pattern."));
        int[] pat = new int[toks.length]; // -1 = wildcard
        for (int i = 0; i < toks.length; i++) {
            String t = toks[i];
            if (t.equals("?") || t.equals("??") || t.equals("*")) pat[i] = -1;
            else {
                if (t.length() != 2) throw new IllegalArgumentException(I18n.t("잘못된 바이트: ", "Invalid byte token: ") + t);
                pat[i] = Integer.parseInt(t, 16);
            }
        }
        byte[] bytes = data.image.data();
        List<Hit> out = new ArrayList<>();
        for (var sec : data.image.sections()) {
            int start = sec.rawOffset();
            int len = Math.min(sec.rawSize(), bytes.length - start);
            for (int off = 0; off + pat.length <= len; off++) {
                boolean ok = true;
                for (int k = 0; k < pat.length; k++) {
                    if (pat[k] >= 0 && (bytes[start + off + k] & 0xff) != pat[k]) { ok = false; break; }
                }
                if (ok) {
                    long rva = sec.rva() + off;
                    int previewLen = Math.min(16, len - off);
                    String hex = HexFormat.ofDelimiter(" ").formatHex(bytes, start + off, start + off + previewLen);
                    out.add(new Hit(rva, data.describe(rva), hex, sec.executable()));
                    if (out.size() >= 2000) return out;
                }
            }
        }
        return out;
    }

    static List<Hit> searchInstructions(Analysis data, String query) {
        String needle = query.toLowerCase(Locale.ROOT);
        List<Hit> out = new ArrayList<>();
        for (var r : data.ordered) {
            if (r.origin() == Image.Origin.GAP) continue;
            for (var line : Listing.decode(data.image, r).rows()) {
                String full = (line.op() + " " + data.symbols.operand(line)).toLowerCase(Locale.ROOT);
                if (full.contains(needle)) {
                    out.add(new Hit(line.rva(), data.describe(line.rva()), line.op() + " " + data.symbols.operand(line), true));
                    if (out.size() >= 2000) return out;
                }
            }
        }
        return out;
    }

    static List<Hit> searchImmediate(Analysis data, String query) {
        long target;
        if (query.length() == 3 && query.startsWith("'") && query.endsWith("'")) {
            target = query.charAt(1);
        } else {
            Long parsed = DisplayFormat.parseNumber(query);
            if (parsed == null) throw new IllegalArgumentException(I18n.t("숫자(0x5a, 90) 또는 문자('M')를 입력하세요.", "Enter a number (0x5a, 90) or char literal ('M')."));
            target = parsed;
        }
        List<Hit> out = new ArrayList<>();
        for (var r : data.ordered) {
            if (r.origin() == Image.Origin.GAP) continue;
            for (var line : Listing.decode(data.image, r).rows()) {
                var ins = line.insn();
                if (ins == null) continue;
                boolean matched = false;
                for (int k = 0; k < ins.getOpCount(); k++) {
                    int kind = ins.getOpKind(k);
                    if (kind >= com.github.icedland.iced.x86.OpKind.IMMEDIATE8
                            && kind <= com.github.icedland.iced.x86.OpKind.IMMEDIATE32TO64) {
                        if (ins.getImmediate(k) == target) { matched = true; break; }
                    }
                }
                if (matched) {
                    out.add(new Hit(line.rva(), data.describe(line.rva()), line.op() + " " + data.symbols.operand(line), true));
                    if (out.size() >= 2000) return out;
                }
            }
        }
        return out;
    }

    private void follow(boolean toC) {
        int i = results.getSelectedRow();
        if (i < 0 || i >= hits.size()) return;
        var h = hits.get(i);
        if (h.isCode && ui.image.at(h.rva) != null) {
            ui.travel.go(h.rva, toC ? 4 : 0);
        } else {
            ui.gotoData(h.rva);
        }
    }
}
