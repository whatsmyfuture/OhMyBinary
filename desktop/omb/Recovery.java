package omb;

import java.awt.BorderLayout;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.function.LongConsumer;
import java.util.regex.Pattern;
import javax.swing.*;
import static omb.Style.*;

final class Recovery {
    private static final Pattern RVA_TAG = Pattern.compile("@([0-9A-Fa-f]{8})");
    final JPanel view = border(8);
    final JLabel state = text("", BOLD, accent);
    final JTextArea result = area(), before = area(), after = area();
    private final JLabel left = text("", BOLD, blue), right = text("", BOLD, accent);

    private Listing partial;
    private Image activeImage;
    private Listing activeListing;
    private Symbols activeSymbols;
    private String activeLlvmIr;
    private java.util.function.BiConsumer<Long, byte[]> onApplyPatch = (rva, b) -> {};

    void bindPatcher(java.util.function.BiConsumer<Long, byte[]> onApplyPatch) {
        this.onApplyPatch = onApplyPatch;
    }

    Recovery(LongConsumer navigate) {
        result.addMouseListener(new MouseAdapter() {
            @Override public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() != 2) return;
                try {
                    int row = result.getLineOfOffset(result.viewToModel2D(e.getPoint()));
                    if (partial != null) {
                        if (row >= 0 && row < partial.rows().size())
                            navigate.accept(partial.rows().get(row).rva());
                        return;
                    }
                    int start = result.getLineStartOffset(row);
                    int end = result.getLineEndOffset(row);
                    String line = result.getText(start, end - start);
                    var m = RVA_TAG.matcher(line);
                    if (m.find()) navigate.accept(Long.parseUnsignedLong(m.group(1), 16));
                } catch (javax.swing.text.BadLocationException | NumberFormatException ex) {
                    state.setText(I18n.t("해당 줄을 찾을 수 없습니다.", "Could not locate line address."));
                }
            }
        });
        var topBar = border(6);
        pad(state, 5, 12);
        topBar.add(state, BorderLayout.CENTER);
        topBar.add(row(
            button(I18n.t("정적 심볼릭 해제", "Symbolic Deobf"), I18n.t("100% 정적 Guided Symbolic Evaluation (호스트 실행 없음 · MBA/불투명분기/PUSH+RET/SSE4.1+AVX2 해제)", "100% Static Guided Symbolic Deobfuscator (zero host execution)"), this::runSymbolicDevirt),
            button(I18n.t("VM 디버추얼라이저", "VM Devirt"), I18n.t("100% 정적 스택/스레드형 VM 디버추얼라이저 + Clang -O2 C99 네이티브 패치 생성", "100% Static Stack/Threaded VM Devirtualizer + Clang -O2 C99 Native Patch"), this::runVmDevirt),
            button(I18n.t("정적 에뮬레이션", "Static Emulate"), I18n.t("현재 함수를 샌드박스 x86-64 에뮬레이터로 실행 (호스트 실행 없음)", "Run sandboxed static x86-64 emulator (zero host execution)"), this::emulateDialog),
            button(I18n.t("LLVM 재컴파일 → 패치", "LLVM Recompile -> Patch"), I18n.t("Clang -O2로 최적화 LLVM IR을 기계어로 컴파일하고 COFF .text 패치 바이트 생성/적용", "Recompile optimized LLVM IR with Clang -O2 into COFF patch bytes"), this::recompileLlvm)
        ), BorderLayout.EAST);
        view.add(topBar, BorderLayout.NORTH);
        var bottom = split(JSplitPane.HORIZONTAL_SPLIT, section(left, before), section(right, after), 475);
        bottom.setResizeWeight(.5);
        view.add(split(JSplitPane.VERTICAL_SPLIT, scroll(result), bottom, 244));
    }

    private void runSymbolicDevirt() {
        if (activeImage == null || activeListing == null || activeSymbols == null) return;
        var rep = SymbolicDevirt.analyze(activeImage, activeSymbols, activeListing.range().start());
        var out = new JTextArea(rep.summaryText(), 24, 88);
        out.setFont(MONO);
        out.setEditable(false);
        JOptionPane.showMessageDialog(view, new JScrollPane(out),
            I18n.t("정적 심볼릭 디옵퓨스케이션 — ", "Static Symbolic Deobfuscation — ") + rep.functionName(), JOptionPane.PLAIN_MESSAGE);
    }

    private void runVmDevirt() {
        if (activeImage == null || activeListing == null || activeSymbols == null) return;
        var rep = VmDevirt.devirtualize(activeImage, activeSymbols, activeListing.range().start());
        var out = new JTextArea(rep.summaryText(), 24, 92);
        out.setFont(MONO);
        out.setEditable(false);
        Object[] opts = {I18n.t("Clang -O2 네이티브 패치 컴파일", "Compile C99 Patch (Clang -O2)"), I18n.t("닫기", "Close")};
        int choice = JOptionPane.showOptionDialog(view, new JScrollPane(out),
            I18n.t("VM 디버추얼라이저 — ", "VM Devirtualizer — ") + rep.functionName(),
            JOptionPane.DEFAULT_OPTION, JOptionPane.PLAIN_MESSAGE, null, opts, opts[1]);
        if (choice == 0) {
            try {
                var patched = RecompilePatcher.compileCtoPatch(rep.recoveredC99(), activeListing.range().size());
                state.setText("VM Devirt -> Clang -O2 OK (%d B / orig %d B)".formatted(patched.machineCode().length, patched.originalSize()));
                if (patched.paddedPatch() != null && patched.relocCount() == 0) {
                    int apply = JOptionPane.showConfirmDialog(view,
                        patched.summary() + "\n\n" + I18n.t("Hex / Data 패치 버퍼에 적용할까요?", "Apply to non-destructive Hex patch buffer?"),
                        "VM Devirt -> Native Patch", JOptionPane.YES_NO_OPTION);
                    if (apply == JOptionPane.YES_OPTION) onApplyPatch.accept(activeListing.range().start(), patched.paddedPatch());
                } else {
                    var area = new JTextArea(patched.summary(), 12, 78);
                    area.setFont(MONO); area.setEditable(false);
                    JOptionPane.showMessageDialog(view, new JScrollPane(area), "VM Devirt Clang -O2 Result", JOptionPane.INFORMATION_MESSAGE);
                }
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(view, ex.getMessage(), "Clang -O2 Error", JOptionPane.WARNING_MESSAGE);
            }
        }
    }

    private void emulateDialog() {
        if (activeImage == null || activeListing == null) return;
        var panel = new JPanel(new java.awt.GridLayout(2, 2, 6, 6));
        var rcxF = new JTextField("\"Mint47\\r\\n\"");
        var rdxF = new JTextField("0");
        panel.add(new JLabel(I18n.t("RCX (hex 또는 \"문자열\"):", "RCX (hex or \"string\"):"))); panel.add(rcxF);
        panel.add(new JLabel(I18n.t("RDX (hex 또는 \"문자열\"):", "RDX (hex or \"string\"):"))); panel.add(rdxF);
        if (JOptionPane.showConfirmDialog(view, panel, I18n.t("샌드박스 x86-64 에뮬레이션 @ %08X", "Sandboxed x86-64 Static Emulation @ %08X").formatted(activeListing.range().start()),
                JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) return;
        var emu = new Emulator(activeImage);
        applyEmuArg(emu, "rcx", rcxF.getText().trim());
        applyEmuArg(emu, "rdx", rdxF.getText().trim());
        var res = emu.run(activeListing.range().start(), 10_000);
        var sb = new StringBuilder();
        sb.append("Result: %s in %d steps (%s)\n".formatted(res.returned() ? "RETURNED" : "HALTED", res.steps(), res.reason()));
        sb.append("RAX = 0x%X (%d)\nRCX = 0x%X   RDX = 0x%X   R8 = 0x%X   R9 = 0x%X\n\n--- Execution Trace ---\n"
            .formatted(res.rax(), res.rax(), res.regs().get("rcx"), res.regs().get("rdx"), res.regs().get("r8"), res.regs().get("r9")));
        for (var t : res.trace()) sb.append(t).append('\n');
        var out = new JTextArea(sb.toString(), 20, 72);
        out.setFont(MONO);
        out.setEditable(false);
        JOptionPane.showMessageDialog(view, new JScrollPane(out), I18n.t("에뮬레이션 결과", "Emulation Result"), JOptionPane.PLAIN_MESSAGE);
    }

    private static void applyEmuArg(Emulator emu, String reg, String val) {
        if (val.startsWith("\"") && val.endsWith("\"") && val.length() >= 2) {
            String s = val.substring(1, val.length() - 1).replace("\\r", "\r").replace("\\n", "\n");
            emu.setReg(reg, emu.allocString(s));
        } else {
            Long n = DisplayFormat.parseNumber(val);
            if (n != null) emu.setReg(reg, n);
        }
    }

    private void recompileLlvm() {
        if (activeLlvmIr == null || activeLlvmIr.isBlank() || activeListing == null) {
            state.setText(I18n.t("컴파일할 LLVM IR이 없습니다.", "No LLVM IR available to compile."));
            return;
        }
        try {
            var res = RecompilePatcher.compileToPatch(activeLlvmIr, activeListing.range().size());
            state.setText(I18n.t("Clang -O2 재컴파일 성공! (%d B / 원본 %d B)", "Clang -O2 recompile OK (%d B / orig %d B)").formatted(res.machineCode().length, res.originalSize()));
            if (res.paddedPatch() != null && res.relocCount() == 0) {
                int choice = JOptionPane.showConfirmDialog(view,
                    res.summary() + "\n\n" + I18n.t("Hex / Data 탭의 비파괴 메모리 패치 버퍼에 적용할까요?", "Apply to non-destructive Hex / Data patch buffer?"),
                    I18n.t("LLVM 재컴파일 → 바이너리 패치", "LLVM Recompile -> Binary Patch"), JOptionPane.YES_NO_OPTION);
                if (choice == JOptionPane.YES_OPTION) {
                    onApplyPatch.accept(activeListing.range().start(), res.paddedPatch());
                }
            } else {
                var area = new JTextArea(res.summary(), 8, 72);
                area.setFont(MONO); area.setEditable(false);
                JOptionPane.showMessageDialog(view, new JScrollPane(area), I18n.t("LLVM 재컴파일 결과", "LLVM Recompile Result"), JOptionPane.INFORMATION_MESSAGE);
            }
        } catch (Exception ex) {
            var area = new JTextArea(ex.getMessage(), 12, 72);
            area.setFont(MONO); area.setEditable(false);
            JOptionPane.showMessageDialog(view, new JScrollPane(area), I18n.t("Clang LLVM IR 진단", "Clang LLVM IR Diagnostics"), JOptionPane.WARNING_MESSAGE);
        }
    }

    private static JTextArea area() {
        var t = new JTextArea();
        t.setEditable(false);
        t.setFont(MONO);
        t.setTabSize(4);
        pad(t, 12, 14);
        return t;
    }

    private static JPanel section(JLabel label, JTextArea text) {
        var pane = border(4);
        pad(label, 6, 12);
        pane.add(label, BorderLayout.NORTH);
        pane.add(scroll(text));
        return pane;
    }

    void zoom(int size) {
        for (var area : List.of(result, before, after)) area.setFont(MONO.deriveFont((float) size));
    }

    void show(Image image, Listing listing) {
        show(image, listing, null, null, Map.of());
    }

    void show(Image image, Listing listing, Flow flow, Symbols symbols, Map<String, String> locals) {
        var r = listing.range();
        activeImage = image;
        activeListing = listing;
        activeSymbols = symbols;
        activeLlvmIr = null;
        partial = null;
        state.setToolTipText(null);
        // 1. Try strict verified 32-bit integer SSA engine first (for XOR demo and pure leaf math functions).
        try {
            if (r.origin() == Image.Origin.GAP) throw new IllegalArgumentException("Unconfirmed function boundary");
            if (r.size() > 4096) throw new IllegalArgumentException("Range exceeds 4096 bytes");
            var bytes = Arrays.copyOfRange(image.data(), r.offset(), r.offset() + r.size());
            var original = Decoder.decode(Arch.AMD64, bytes, false).graph();
            var optimized = original.optimize();
            activeLlvmIr = Backend.llvm(optimized);
            state.setForeground(accent);
            state.setText(I18n.t("조건부 C 복원    /    uint32_t (x, y) 검증 엔진    /    실행 검증 안 함",
                "Conditional C Recovery    /    uint32_t (x, y) Verified Engine    /    Static"));
            result.setText(Decompiler.emit(optimized) + "\n/* " + String.join("\n   ", optimized.changes) + " */");
            left.setText(I18n.t("원본 SSA    /    ", "Original SSA    /    ") + original.nodes.size());
            right.setText(I18n.t("최적화 SSA    /    ", "Optimized SSA    /    ") + optimized.nodes.size());
            before.setText(Report.dump(original));
            after.setText(Report.dump(optimized));
            for (var area : List.of(result, before, after)) area.setCaretPosition(0);
            return;
        } catch (IllegalArgumentException ignored) {
            // Fall through to full multi-block CFG + SSA IR lifter!
        }

        // 2. Full multi-block CFG + SSA IR + LLVM IR pipeline (for real PE functions).
        if (r.isFunction() && flow != null && symbols != null && listing.rows().size() <= 6000) {
            var ssa = FunctionSsa.build(image, flow, symbols, locals);
            activeLlvmIr = ssa.llvmIr;
            state.setForeground(accent);
            String extra = ssa.detectedNotes.isEmpty() ? "" : I18n.t("    /    데이터 패턴 " + ssa.detectedNotes.size() + "건 탐지", "    /    " + ssa.detectedNotes.size() + " data pattern(s)");
            state.setText("CFG + SSA IR & LLVM IR    /    " + String.join("  ·  ", ssa.passLog) + extra + I18n.t("    /    더블클릭: 원문", "    /    Double-click: source"));
            result.setText(ssa.llvmIr);
            left.setText(I18n.t("최적화 전 SSA    /    ", "Before SSA    /    ") + ssa.beforeCount + " nodes");
            right.setText(I18n.t("최적화 후 SSA    /    ", "After SSA    /    ") + ssa.afterCount + " nodes");
            before.setText(ssa.beforeDump);
            after.setText(ssa.afterDump);
            for (var area : List.of(result, before, after)) area.setCaretPosition(0);
            return;
        }

        // 3. Fallback for unclassified GAP ranges or huge functions.
        state.setForeground(gold);
        partial = listing;
        state.setText(I18n.t("명령별 의사코드 · C 아님    /    더블클릭: 원문    /    플래그·부수 효과 일부 생략",
            "Per-Instruction Summary · Not C    /    Double-click: source    /    Partial flags/effects"));
        state.setToolTipText("Unclassified or oversized range");
        var calls = new StringBuilder();
        var branches = new StringBuilder();
        var summary = new StringBuilder();
        for (var line : listing.rows()) {
            String row = "%08X   %s%n".formatted(line.rva(), line.asm());
            if (line.call()) calls.append(row);
            if (line.branch()) branches.append(row);
            summary.append("%08X    %s%n".formatted(line.rva(), Reading.effect(image, line)));
        }
        result.setText(summary.toString());
        left.setText(I18n.t("호출 위치", "Call Sites"));
        right.setText(I18n.t("분기 위치", "Branch Sites"));
        before.setText(calls.isEmpty() ? "—" : calls.toString());
        after.setText(branches.isEmpty() ? "—" : branches.toString());
        for (var area : List.of(result, before, after)) area.setCaretPosition(0);
    }
}
