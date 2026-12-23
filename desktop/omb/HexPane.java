package omb;

import java.awt.*;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.List;
import javax.swing.*;
import static omb.Style.*;

/** PE Sections overview, interactive Hex+ASCII viewer, and non-destructive byte patcher / exporter. */
final class HexPane {
    final JPanel view = border(4);
    final JTable sections = grid(new String[]{"Section", "RVA", "VirtSize", "RawOff", "RawSize", "Perms", "Entropy"},
        new int[]{90, 90, 90, 90, 90, 62, 72});
    final JTextArea dump = new JTextArea();
    final JTextField jumpRva = new JTextField(12);
    private final JLabel meta = text("", BODY, muted);
    private final JLabel patchStatus = text("", BODY, gold);

    private Analysis source;
    private final Map<Integer, Byte> patches = new TreeMap<>();
    private Image.SectionInfo activeSec;
    private long lastFocusedRva = -1;

    long currentRva() { return lastFocusedRva >= 0 ? lastFocusedRva : (activeSec != null ? activeSec.rva() : -1); }

    HexPane() {
        var top = border(4);
        var controls = row(
            text(I18n.t("RVA 이동:", "Jump RVA:"), BODY, muted), jumpRva,
            button(I18n.t("이동", "Go"), I18n.t("입력한 16진 RVA로 이동", "Jump to hex RVA"), this::jumpFromField),
            button(I18n.t("데이터  D", "Data  D"), I18n.t("현재 RVA를 db/dw/dd/dq 순환 정의", "Cycle db/dw/dd/dq data definition at current RVA"), this::cycleDataDef),
            button(I18n.t("문자열  A", "String  A"), I18n.t("현재 RVA를 ASCII/UTF-16 문자열로 정의", "Define ASCII/UTF-16 string at current RVA"), () -> defineDataAtCurrent("str")),
            button(I18n.t("배열  *", "Array  *"), I18n.t("현재 RVA를 지정 크기 배열로 정의", "Define typed array at current RVA"), this::defineArrayDialog),
            button(I18n.t("해제  U", "Undef  U"), I18n.t("현재 RVA의 데이터 정의 해제", "Undefine data at current RVA"), () -> defineDataAtCurrent(null)),
            button(I18n.t("바이트 패치", "Patch Bytes"), I18n.t("메모리 사본에 바이트 패치 적용 (원본 미수정)", "Apply non-destructive byte patch to in-memory copy"), this::patchDialog),
            button(I18n.t("패치 초기화", "Clear Patches"), I18n.t("적용한 바이트 패치 모두 취소", "Discard all pending byte patches"), this::clearPatches),
            button(I18n.t("패치본 저장...", "Save Patched..."), I18n.t("패치된 사본을 새 파일로 저장", "Save patched copy to a new file"), this::savePatched),
            patchStatus
        );
        top.add(meta, BorderLayout.NORTH);
        top.add(controls, BorderLayout.SOUTH);
        pad(top, 4, 8);
        view.add(top, BorderLayout.NORTH);

        dump.setEditable(false);
        dump.setFont(MONO);
        dump.setBackground(surface);
        dump.setForeground(ink);
        pad(dump, 8, 10);
        dump.registerKeyboardAction(e -> cycleDataDef(), KeyStroke.getKeyStroke("D"), JComponent.WHEN_FOCUSED);
        dump.registerKeyboardAction(e -> defineDataAtCurrent("str"), KeyStroke.getKeyStroke("A"), JComponent.WHEN_FOCUSED);
        dump.registerKeyboardAction(e -> defineArrayDialog(), KeyStroke.getKeyStroke("shift 8"), JComponent.WHEN_FOCUSED);
        dump.registerKeyboardAction(e -> defineDataAtCurrent(null), KeyStroke.getKeyStroke("U"), JComponent.WHEN_FOCUSED);

        jumpRva.addActionListener(e -> jumpFromField());
        watch(sections, i -> {
            if (source == null || i < 0 || i >= source.image.sections().size()) return;
            showSection(source.image.sections().get(i), -1);
        });

        view.add(split(JSplitPane.VERTICAL_SPLIT, scroll(sections), scroll(dump), 155));
    }

    void zoom(int size) {
        dump.setFont(MONO.deriveFont((float) size));
    }

    void show(Analysis analysis) {
        source = analysis;
        patches.clear();
        updatePatchStatus();
        var img = analysis.image;
        var pe = analysis.symbols.pe;
        String pdb = pe.pdbPath != null ? "   |   PDB: " + pe.pdbPath : "";
        String fwd = pe.forwardedExports.isEmpty() ? "" : "   |   Forwarded exports: " + pe.forwardedExports.size();
        meta.setText("%s   |   %s%d (%s)   |   Base 0x%X   |   Entry 0x%X   |   Imports %d   |   Exports %d%s%s"
            .formatted(img.name(), img.format(), img.bits(), img.isa(), img.base(), img.entry(),
                pe.imports.size(), pe.exports.size(), fwd, pdb));

        var secs = img.sections();
        fill(sections, secs.stream().map(s -> new Object[]{
            s.name(), "%08X".formatted(s.rva()), "%08X".formatted(s.virtualSize()),
            "%08X".formatted(s.rawOffset()), "%08X".formatted(s.rawSize()),
            s.perms(), "%.2f".formatted(s.entropy(img.data()))
        }).toArray(Object[][]::new));
        if (!secs.isEmpty()) {
            focus(sections, 0);
            showSection(secs.getFirst(), -1);
        } else {
            dump.setText(I18n.t("(섹션 없음)", "(no sections)"));
        }
    }

    void gotoRva(long rva) {
        if (source == null) return;
        lastFocusedRva = rva;
        var secs = source.image.sections();
        for (int i = 0; i < secs.size(); i++) {
            var s = secs.get(i);
            if (rva >= s.rva() && rva < s.virtualEnd()) {
                focus(sections, i);
                showSection(s, rva);
                return;
            }
        }
    }

    /** Apply non-destructive byte patch at RVA (e.g., from LLVM RecompilePatcher). */
    int applyPatch(long rva, byte[] bytes) {
        if (source == null || bytes == null || bytes.length == 0) return 0;
        int raw = source.image.rawOffset(rva, bytes.length);
        if (raw < 0) return 0;
        for (int i = 0; i < bytes.length; i++) patches.put(raw + i, bytes[i]);
        updatePatchStatus();
        if (activeSec != null) showSection(activeSec, rva);
        return bytes.length;
    }

    private void jumpFromField() {
        String s = jumpRva.getText().strip().replaceFirst("^0[xX]", "");
        if (s.isEmpty()) return;
        try {
            long rva = Long.parseUnsignedLong(s, 16);
            if (source != null && source.image.sectionAt(rva) == null && rva >= source.image.base())
                rva -= source.image.base();
            gotoRva(rva);
        } catch (NumberFormatException ex) {
            patchStatus.setText(I18n.t("잘못된 16진 주소입니다.", "Invalid hex address."));
        }
    }

    private void showSection(Image.SectionInfo sec, long focusRva) {
        activeSec = sec;
        byte[] data = source.image.data();
        int maxBytes = Math.min(sec.rawSize(), 128 * 1024);
        int baseOff = sec.rawOffset();
        int startDelta = 0;
        if (focusRva >= sec.rva() && focusRva - sec.rva() >= maxBytes) {
            startDelta = (int) ((focusRva - sec.rva()) & ~0xfL);
            maxBytes = Math.min(sec.rawSize() - startDelta, 64 * 1024);
        }
        var sb = new StringBuilder();
        if (!source.book.dataDefs.isEmpty()) {
            boolean anyInSec = false;
            for (var e : source.book.dataDefs.entrySet()) {
                long drva = e.getKey();
                if (drva >= sec.rva() && drva < sec.virtualEnd()) {
                    if (!anyInSec) { sb.append("; --- User Data Definitions (D: db/dw/dd/dq | A: str | *: array | U: undefine) ---\n"); anyInSec = true; }
                    sb.append("; %08X  %-12s  %s\n".formatted(drva, e.getValue(), formatDefinedData(drva, e.getValue())));
                }
            }
            if (anyInSec) sb.append('\n');
        }
        int targetLine = 0;
        int lineIdx = 0;
        for (int rel = startDelta; rel < startDelta + maxBytes; rel += 16) {
            long rowRva = sec.rva() + rel;
            if (focusRva >= rowRva && focusRva < rowRva + 16) targetLine = lineIdx;
            sb.append("%08X  ".formatted(rowRva));
            var ascii = new StringBuilder(16);
            for (int col = 0; col < 16; col++) {
                if (col == 8) sb.append(' ');
                int filePos = baseOff + rel + col;
                if (rel + col < sec.rawSize() && filePos < data.length) {
                    boolean patched = patches.containsKey(filePos);
                    int b = (patched ? patches.get(filePos) : data[filePos]) & 0xff;
                    sb.append("%02x%c".formatted(b, patched ? '*' : ' '));
                    ascii.append(b >= 32 && b < 127 ? (char) b : '.');
                } else {
                    sb.append("   ");
                    ascii.append(' ');
                }
            }
            sb.append(" |").append(ascii).append("|\n");
            lineIdx++;
        }
        if (sec.rawSize() > startDelta + maxBytes) {
            sb.append(I18n.t(
                "... (총 %d bytes 중 일부 표시 — RVA 이동으로 원하는 위치를 바로 조회하세요)\n",
                "... (showing slice of %d bytes — use Jump RVA to inspect any offset)\n").formatted(sec.rawSize()));
        }
        dump.setText(sb.toString());
        try {
            dump.setCaretPosition(dump.getLineStartOffset(Math.min(targetLine, Math.max(0, dump.getLineCount() - 1))));
        } catch (javax.swing.text.BadLocationException ignored) {
            dump.setCaretPosition(0);
        }
    }

    private void patchDialog() {
        if (source == null) return;
        var panel = new JPanel(new GridLayout(2, 2, 6, 6));
        var rvaField = new JTextField(activeSec != null ? Long.toHexString(activeSec.rva()) : "1000");
        var hexField = new JTextField("90 90");
        panel.add(new JLabel(I18n.t("대상 RVA (hex):", "Target RVA (hex):"))); panel.add(rvaField);
        panel.add(new JLabel(I18n.t("교체 바이트 (hex):", "Replacement bytes (hex):"))); panel.add(hexField);
        if (JOptionPane.showConfirmDialog(view, panel, I18n.t("바이트 패치 (원본 파일 미변경)", "Patch Bytes (Non-destructive)"),
                JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) return;
        try {
            long rva = Long.parseUnsignedLong(rvaField.getText().strip().replaceFirst("^0[xX]", ""), 16);
            byte[] repl = HexFormat.of().parseHex(hexField.getText().replaceAll("\\s+", ""));
            if (repl.length == 0) return;
            int raw = source.image.rawOffset(rva, repl.length);
            if (raw < 0) throw new IllegalArgumentException(I18n.t("파일 매핑 범위 밖의 RVA입니다.", "RVA is outside file-backed section range."));
            for (int i = 0; i < repl.length; i++) patches.put(raw + i, repl[i]);
            updatePatchStatus();
            gotoRva(rva);
        } catch (IllegalArgumentException ex) {
            patchStatus.setText(I18n.t("패치 실패: ", "Patch failed: ") + ex.getMessage());
        }
    }

    private void clearPatches() {
        patches.clear();
        updatePatchStatus();
        if (activeSec != null) showSection(activeSec, -1);
    }

    private void savePatched() {
        if (source == null) return;
        var fc = new JFileChooser();
        fc.setSelectedFile(new java.io.File(source.image.name().replaceFirst("(\\.[^.]+)$", "_patched$1")));
        if (fc.showSaveDialog(view) != JFileChooser.APPROVE_OPTION) return;
        Path out = fc.getSelectedFile().toPath();
        byte[] copy = Arrays.copyOf(source.image.data(), source.image.data().length);
        patches.forEach((off, b) -> { if (off >= 0 && off < copy.length) copy[off] = b; });
        try {
            Files.write(out, copy);
            patchStatus.setText(I18n.t("저장 완료 (" + patches.size() + " B 패치): ", "Saved (" + patches.size() + " B patched): ") + out.getFileName());
        } catch (IOException ex) {
            patchStatus.setText(I18n.t("저장 실패: ", "Save failed: ") + ex.getMessage());
        }
    }

    /** Cycle IDA 'D' data definition at current RVA: db -> dw -> dd -> dq -> db. */
    void cycleDataDef() {
        long rva = currentRva();
        if (source == null || rva < 0) return;
        String cur = source.book.dataDefs.get(rva);
        String next = switch (cur == null ? "" : cur) {
            case "db" -> "dw";
            case "dw" -> "dd";
            case "dd" -> "dq";
            default -> "db";
        };
        defineData(rva, next);
    }

    void defineDataAtCurrent(String kind) {
        long rva = currentRva();
        if (source == null || rva < 0) return;
        defineData(rva, kind);
    }

    private void defineArrayDialog() {
        long rva = currentRva();
        if (source == null || rva < 0) return;
        String ans = JOptionPane.showInputDialog(view,
            I18n.t("배열 정의 (RVA %08X, 예: db:16 또는 dd:8 또는 dq:4)", "Define array at RVA %08X (e.g. db:16, dd:8, dq:4)").formatted(rva), "dd:8");
        if (ans == null || ans.isBlank()) return;
        String clean = ans.strip().toLowerCase(Locale.ROOT);
        if (!clean.matches("(db|dw|dd|dq):\\d+")) {
            patchStatus.setText(I18n.t("형식 오류: db:16 / dd:8 / dq:4 형태로 입력하세요.", "Invalid format: use db:16, dd:8, or dq:4."));
            return;
        }
        defineData(rva, "arr:" + clean);
    }

    void defineData(long rva, String kind) {
        if (source == null || source.image.sectionAt(rva) == null) return;
        if (kind == null || kind.isBlank()) source.book.dataDefs.remove(rva);
        else source.book.dataDefs.put(rva, kind);
        patchStatus.setText(kind == null
            ? I18n.t("데이터 정의 해제: %08X", "Undefined data: %08X").formatted(rva)
            : I18n.t("데이터 정의: %08X -> %s (%s)", "Defined data: %08X -> %s (%s)").formatted(rva, kind, formatDefinedData(rva, kind)));
        if (activeSec != null) showSection(activeSec, rva);
    }

    String formatDefinedData(long rva, String kind) {
        if (source == null || kind == null) return "";
        if ("str".equals(kind)) {
            String preview = source.image.stringPreview(rva, 64);
            return preview != null ? preview : "(non-printable)";
        }
        if (kind.startsWith("arr:")) {
            String[] p = kind.substring(4).split(":");
            if (p.length == 2) {
                int elem = elemSize(p[0]);
                int cnt = Math.clamp(Integer.parseInt(p[1]), 1, 64);
                int raw = source.image.rawOffset(rva, elem * cnt);
                if (raw < 0) return "(out of range)";
                var sb = new StringBuilder("[");
                for (int i = 0; i < Math.min(cnt, 8); i++) {
                    if (i > 0) sb.append(", ");
                    sb.append("0x").append(Long.toHexString(readScalar(source.image.data(), raw + i * elem, elem)));
                }
                if (cnt > 8) sb.append(", ... (").append(cnt).append(" items)");
                return sb.append(']').toString();
            }
        }
        int sz = elemSize(kind);
        int raw = source.image.rawOffset(rva, sz);
        if (raw < 0) return "(out of range)";
        long v = readScalar(source.image.data(), raw, sz);
        return "0x" + Long.toHexString(v) + " (" + v + ")";
    }

    private static int elemSize(String k) {
        return switch (k) { case "dw" -> 2; case "dd" -> 4; case "dq" -> 8; default -> 1; };
    }

    private static long readScalar(byte[] d, int off, int sz) {
        long v = 0;
        for (int i = 0; i < sz; i++) v |= ((long) (d[off + i] & 0xff)) << (i * 8);
        return v;
    }

    private void updatePatchStatus() {
        patchStatus.setText(patches.isEmpty() ? "" : I18n.t("대기 패치 ", "Pending patches: ") + patches.size() + " B");
    }
}
