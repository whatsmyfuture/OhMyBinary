package omb;

import java.awt.BorderLayout;
import java.io.IOException;
import java.util.List;
import java.util.function.LongConsumer;
import java.util.function.Supplier;
import javax.swing.*;
import static omb.Style.*;

final class DiffPane {
    final JPanel view = border(6);
    final JCheckBox normalized = new JCheckBox(I18n.t("내부 분기 주소 정규화", "Normalize branch offsets"), true);
    final JCheckBox changed = new JCheckBox(I18n.t("변경만", "Changed only"));
    final JTable grid = grid(new String[]{I18n.t("A · 기준", "A · Base"), "Δ", I18n.t("B · 현재", "B · Current")}, new int[]{450, 44, 450});
    private final JLabel summary = text("", BODY, muted);
    private final JLabel names = text("", MONO, accent);
    private final JComboBox<String> extFuncs = new JComboBox<>();
    private Listing a, b;
    private Image extImage;
    private List<Image.Range> extRanges = List.of();
    private Supplier<Analysis> analysisSupplier = () -> null;
    private LongConsumer onJump = rva -> {};

    void bindAnalysis(Supplier<Analysis> supplier, LongConsumer jump) {
        this.analysisSupplier = supplier != null ? supplier : () -> null;
        this.onJump = jump != null ? jump : rva -> {};
    }

    DiffPane() {
        var top = border(4);
        extFuncs.setVisible(false);
        extFuncs.addActionListener(e -> pickExternal());
        top.add(row(names, normalized, changed,
            button(I18n.t("외부 PE 비교...", "Compare External Binary..."), I18n.t("다른 바이너리의 함수와 현재 함수를 비교", "Compare current function against an external binary"), this::loadExternal),
            button(I18n.t("전체 바이너리 패치 Diff...", "BinDiff Binary..."), I18n.t("두 바이너리의 전체 함수를 자동 매칭해 변경·추가·삭제된 함수 탐지 (BinDiff 스타일)", "Whole-binary patch diff matching all functions across two binaries"), this::runWholeBinaryDiff),
            extFuncs), BorderLayout.NORTH);
        pad(summary, 3, 10);
        top.add(summary);
        view.add(top, BorderLayout.NORTH);
        view.add(scroll(grid));
        grid.getColumnModel().getColumn(1).setMaxWidth(48);
        normalized.addActionListener(e -> refresh());
        changed.addActionListener(e -> refresh());
        var guide = text(I18n.t(
            "-  기준만     +  현재만     ~  주소만 다름     =  같은 표기     !  변경    ·    의미 동치 판정이 아닙니다.",
            "-  Base only     +  Current only     ~  Relocated addr     =  Equal     !  Changed    ·    Syntactic diff (not semantic proof)."), BODY, muted);
        pad(guide, 8, 10);
        view.add(guide, BorderLayout.SOUTH);
    }

    private void loadExternal() {
        var fc = new JFileChooser();
        fc.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter("Windows PE (x86/x64)", "exe", "dll"));
        if (fc.showOpenDialog(view) != JFileChooser.APPROVE_OPTION) return;
        try {
            extImage = Image.open(fc.getSelectedFile().toPath());
            extRanges = extImage.ranges().stream().filter(Image.Range::isFunction).toList();
            extFuncs.removeAllItems();
            var syms = new Symbols(extImage);
            for (var r : extRanges) extFuncs.addItem("%s (%08X, %dB)".formatted(syms.name(r.start()), r.start(), r.size()));
            extFuncs.setVisible(!extRanges.isEmpty());
            if (!extRanges.isEmpty()) {
                // Auto-match by same start RVA if present
                int best = 0;
                if (b != null) {
                    for (int i = 0; i < extRanges.size(); i++) {
                        if (extRanges.get(i).start() == b.range().start()) { best = i; break; }
                    }
                }
                extFuncs.setSelectedIndex(best);
                pickExternal();
            }
        } catch (IOException ex) {
            summary.setText(I18n.t("외부 파일 열기 실패: ", "Failed to open external binary: ") + ex.getMessage());
        }
    }

    private void runWholeBinaryDiff() {
        Analysis cur = analysisSupplier.get();
        if (cur == null) {
            summary.setText(I18n.t("먼저 기준 바이너리를 여세요.", "Open a primary binary first."));
            return;
        }
        var fc = new JFileChooser();
        fc.setDialogTitle(I18n.t("패치 비교할 두 번째 바이너리 선택 (PE / ELF / Mach-O)", "Select Second Binary for Whole-Binary Patch Diff"));
        if (fc.showOpenDialog(view) != JFileChooser.APPROVE_OPTION) return;
        java.nio.file.Path otherPath = fc.getSelectedFile().toPath();
        summary.setText(I18n.t("전체 바이너리 함수 매칭 중... ", "Running whole-binary patch diff... ") + otherPath.getFileName());
        new SwingWorker<BinaryDiff.DiffReport, Void>() {
            @Override protected BinaryDiff.DiffReport doInBackground() throws Exception {
                Analysis other = new Analysis(Image.open(otherPath));
                return BinaryDiff.compare(cur, other);
            }
            @Override protected void done() {
                try {
                    BinaryDiff.DiffReport rep = get();
                    summary.setText("BinDiff %s vs %s — Matched %d | Modified %d | Added %d | Removed %d (%d ms)"
                        .formatted(rep.fileA(), rep.fileB(), rep.matched(), rep.modified(), rep.added(), rep.removed(), rep.elapsedMs()));
                    var area = new JTextArea(rep.formatSummary(200), 26, 98);
                    area.setFont(MONO);
                    area.setEditable(false);
                    var jumpBtn = button(I18n.t("첫 변경 함수로 이동", "Jump to First Modified"),
                        I18n.t("가장 많이 변경된 함수로 이동", "Jump to highest-delta modified function"), () -> {
                            for (var m : rep.matches()) {
                                if ("MODIFIED".equals(m.status()) && m.rvaA() >= 0) { onJump.accept(m.rvaA()); break; }
                            }
                        });
                    var panel = border(6);
                    panel.add(scroll(area), BorderLayout.CENTER);
                    panel.add(row(jumpBtn), BorderLayout.SOUTH);
                    JOptionPane.showMessageDialog(view, panel,
                        "BinDiff — " + rep.fileA() + " vs " + rep.fileB(), JOptionPane.PLAIN_MESSAGE);
                } catch (Exception ex) {
                    summary.setText(I18n.t("BinDiff 실패: ", "BinDiff failed: ") + ex.getMessage());
                }
            }
        }.execute();
    }

    private void pickExternal() {
        int i = extFuncs.getSelectedIndex();
        if (extImage == null || i < 0 || i >= extRanges.size()) return;
        a = Listing.decode(extImage, extRanges.get(i));
        refresh();
    }

    void show(Listing left, Listing right) {
        if (left != null) {
            a = left;
            extImage = null;
            extFuncs.setVisible(false);
        } else if (extImage == null) {
            a = null;
        }
        b = right;
        refresh();
    }

    private String cell(Listing.Line line) {
        return line == null ? "" : "%08X   %s".formatted(line.rva(), line.asm());
    }

    private void refresh() {
        if (a == null || b == null) {
            names.setText("A  —");
            summary.setText(I18n.t("기준 고정을 누른 뒤 두 번째 범위를 선택하거나 '외부 PE 비교...'로 다른 바이너리를 불러오세요.",
                "Click 'Pin Base' then select a second function, or click 'Compare External Binary...' to diff against another file."));
            fill(grid, new Object[0][]);
            return;
        }
        String aLabel = extImage != null ? extImage.name() + ":%08X".formatted(a.range().start())
            : "%08X".formatted(a.range().start());
        names.setText("A  %s    B  %08X".formatted(aLabel, b.range().start()));
        var diff = Comparison.between(a, b, normalized.isSelected());
        summary.setText((diff.aligned() ? I18n.t("순서 정렬", "LCS aligned") : I18n.t("대용량 · 행 번호 비교", "Large · line-by-line")) +
            I18n.t("     변경 ", "     Changed ") + diff.edits() + I18n.t("행     주소 차이 ", " lines     Relocated ") + diff.relocated() + I18n.t("행", " lines"));
        fill(grid, diff.rows().stream().filter(row -> !changed.isSelected() ||
            !(row.mark().equals("=") || row.mark().equals("~")))
            .map(row -> new Object[]{cell(row.a()), row.mark(), cell(row.b())}).toArray(Object[][]::new));
        focus(grid, 0);
    }
}
