package omb;

import java.awt.*;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.List;
import java.util.concurrent.TimeUnit;
import javax.swing.*;
import static omb.Style.*;

/**
 * IDA Keypatch-style inline x86-64 Intel-syntax assembler & non-destructive binary patcher (Ctrl+Alt+K).
 * - Fast built-in encoder for common reversing patches (nop, ret, int3, xor reg,reg, mov eax/rax,imm, jmp/call/jcc rel32)
 * - Full arbitrary x86-64 Intel-syntax assembly via VS LLVM clang.exe COFF .text extraction when available
 * - Automatic 0x90 NOP padding to exact instruction boundary so patched bytes never corrupt the next instruction
 */
final class InlineAssembler {
    record PatchResult(byte[] rawBytes, byte[] paddedBytes, String method, String hexSummary) {}

    private InlineAssembler() {}

    static PatchResult assemble(String intelAsm, long atRva, int padToLength) throws IOException {
        if (intelAsm == null || intelAsm.isBlank()) throw new IOException(I18n.t("어셈블리 명령어를 입력하세요.", "Enter an assembly instruction."));
        String normalized = intelAsm.trim();
        byte[] fast = tryFastEncode(normalized, atRva);
        String method;
        byte[] raw;
        if (fast != null) {
            raw = fast;
            method = "Built-in x86-64 Encoder";
        } else {
            raw = assembleWithClang(normalized, atRva);
            method = "LLVM Clang x86-64 Assembler";
        }
        if (raw.length == 0) throw new IOException(I18n.t("어셈블 결과가 비어 있습니다.", "Assembly output is empty."));
        int targetLen = Math.max(raw.length, Math.max(0, padToLength));
        byte[] padded = Arrays.copyOf(raw, targetLen);
        for (int i = raw.length; i < targetLen; i++) padded[i] = (byte) 0x90;
        var sb = new StringBuilder();
        for (int i = 0; i < padded.length; i++) {
            if (i > 0) sb.append(' ');
            sb.append("%02X".formatted(padded[i] & 0xff));
        }
        return new PatchResult(raw, padded, method, sb.toString());
    }

    /** Instant zero-dependency encoder for the highest-frequency single/multi-statement x86-64 patches. */
    private static byte[] tryFastEncode(String asm, long baseRva) {
        String[] stmts = asm.split("[;\\r\\n]+");
        var out = new java.io.ByteArrayOutputStream();
        long curRva = baseRva;
        for (String raw : stmts) {
            String s = raw.trim().replaceAll("\\s+", " ").toLowerCase(Locale.ROOT);
            if (s.isEmpty()) continue;
            byte[] enc = encodeOne(s, curRva);
            if (enc == null) return null;
            out.writeBytes(enc);
            curRva += enc.length;
        }
        return out.size() > 0 ? out.toByteArray() : null;
    }

    private static byte[] encodeOne(String s, long curRva) {
        return switch (s) {
            case "nop" -> new byte[]{(byte) 0x90};
            case "ret", "retn" -> new byte[]{(byte) 0xC3};
            case "int3", "int 3" -> new byte[]{(byte) 0xCC};
            case "xor eax, eax" -> new byte[]{0x31, (byte) 0xC0};
            case "xor rax, rax" -> new byte[]{0x48, 0x31, (byte) 0xC0};
            case "xor ecx, ecx" -> new byte[]{0x31, (byte) 0xC9};
            case "xor edx, edx" -> new byte[]{0x31, (byte) 0xD2};
            case "mov eax, 0" -> new byte[]{(byte) 0xB8, 0, 0, 0, 0};
            case "mov eax, 1" -> new byte[]{(byte) 0xB8, 1, 0, 0, 0};
            case "mov al, 0" -> new byte[]{(byte) 0xB0, 0};
            case "mov al, 1" -> new byte[]{(byte) 0xB0, 1};
            case "mov rax, rcx" -> new byte[]{0x48, (byte) 0x89, (byte) 0xC8};
            case "mov rax, rdx" -> new byte[]{0x48, (byte) 0x89, (byte) 0xD0};
            default -> encodeParameterized(s, curRva);
        };
    }

    private static byte[] encodeParameterized(String s, long curRva) {
        if (s.startsWith("mov eax, ")) {
            Long v = parseImm(s.substring(9));
            if (v != null) return le(new byte[]{(byte) 0xB8}, v.intValue());
        }
        if (s.startsWith("mov al, ")) {
            Long v = parseImm(s.substring(8));
            if (v != null && v >= -128 && v <= 255) return new byte[]{(byte) 0xB0, (byte) (v & 0xff)};
        }
        if (s.startsWith("jmp ")) {
            Long dst = parseImm(s.substring(4));
            if (dst != null) return le(new byte[]{(byte) 0xE9}, (int) (dst - (curRva + 5)));
        }
        if (s.startsWith("call ")) {
            Long dst = parseImm(s.substring(5));
            if (dst != null) return le(new byte[]{(byte) 0xE8}, (int) (dst - (curRva + 5)));
        }
        if (s.startsWith("je ") || s.startsWith("jz ")) {
            Long dst = parseImm(s.substring(3));
            if (dst != null) return le(new byte[]{0x0F, (byte) 0x84}, (int) (dst - (curRva + 6)));
        }
        if (s.startsWith("jne ") || s.startsWith("jnz ")) {
            Long dst = parseImm(s.substring(4));
            if (dst != null) return le(new byte[]{0x0F, (byte) 0x85}, (int) (dst - (curRva + 6)));
        }
        return null;
    }

    private static byte[] le(byte[] prefix, int imm32) {
        byte[] out = Arrays.copyOf(prefix, prefix.length + 4);
        out[prefix.length] = (byte) (imm32 & 0xff);
        out[prefix.length + 1] = (byte) ((imm32 >>> 8) & 0xff);
        out[prefix.length + 2] = (byte) ((imm32 >>> 16) & 0xff);
        out[prefix.length + 3] = (byte) ((imm32 >>> 24) & 0xff);
        return out;
    }

    private static Long parseImm(String tok) {
        String t = tok.strip();
        if (t.isEmpty()) return null;
        try {
            if (t.startsWith("0x")) return Long.parseUnsignedLong(t.substring(2), 16);
            if (t.startsWith("-0x")) return -Long.parseUnsignedLong(t.substring(3), 16);
            return Long.parseLong(t);
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    /** Assemble arbitrary Intel-syntax x86-64 code via clang.exe and extract raw .text section bytes. */
    private static byte[] assembleWithClang(String intelAsm, long atRva) throws IOException {
        Path clang = RecompilePatcher.findClang();
        if (clang == null) {
            throw new IOException(I18n.t("복잡한 어셈블리 패치에는 VS LLVM clang.exe가 필요합니다 (단순 nop/ret/mov/xor/jmp/je/jne/call은 내장 인코더 지원).", "VS LLVM clang.exe is required for complex inline assembly (nop/ret/mov/xor/jmp/je/jne/call use built-in encoder)."));
        }
        Path dir = Files.createTempDirectory("omb-asm-");
        try {
            var body = new StringBuilder();
            body.append(".intel_syntax noprefix\n.text\n");
            for (String line : intelAsm.split("[;\\r\\n]+")) {
                String t = line.trim();
                if (!t.isEmpty()) body.append("    ").append(t).append('\n');
            }
            Path sFile = dir.resolve("patch.s");
            Path objFile = dir.resolve("patch.obj");
            Files.writeString(sFile, body.toString(), StandardCharsets.UTF_8);
            var pb = new ProcessBuilder(clang.toString(), "--target=x86_64-pc-windows-msvc",
                "-c", sFile.toString(), "-o", objFile.toString());
            pb.redirectErrorStream(true);
            Process proc = pb.start();
            String log = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            try {
                if (!proc.waitFor(15, TimeUnit.SECONDS)) {
                    proc.destroyForcibly();
                    throw new IOException(I18n.t("어셈블러 타임아웃", "Assembler timed out"));
                }
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                throw new IOException(I18n.t("어셈블 중단됨", "Assembly interrupted"), ie);
            }
            if (proc.exitValue() != 0 || !Files.isRegularFile(objFile)) {
                throw new IOException(I18n.t("어셈블 실패 (RVA %08X):\n%s", "Assemble failed (RVA %08X):\n%s").formatted(atRva, log.trim()));
            }
            return extractCoffText(Files.readAllBytes(objFile));
        } finally {
            try (var walk = Files.walk(dir)) {
                walk.sorted(Comparator.reverseOrder()).forEach(p -> {
                    try { Files.deleteIfExists(p); } catch (IOException ignored) {}
                });
            }
        }
    }

    private static byte[] extractCoffText(byte[] coff) throws IOException {
        if (coff.length < 20) throw new IOException(I18n.t("잘못된 COFF 오브젝트", "Invalid COFF object"));
        var b = ByteBuffer.wrap(coff).order(ByteOrder.LITTLE_ENDIAN);
        int numSec = Short.toUnsignedInt(b.getShort(2));
        int optSize = Short.toUnsignedInt(b.getShort(16));
        int secOff = 20 + optSize;
        for (int i = 0; i < numSec; i++) {
            int p = secOff + i * 40;
            if (p + 40 > coff.length) break;
            String name = new String(coff, p, 8, StandardCharsets.US_ASCII).replace("\0", "");
            if (name.startsWith(".text")) {
                int rawSize = b.getInt(p + 16);
                int rawPtr = b.getInt(p + 20);
                int relocs = Short.toUnsignedInt(b.getShort(p + 32));
                if (relocs > 0) throw new IOException(I18n.t("재배치(relocation)가 필요한 외부 심볼 참조는 인라인 패치에서 직접 주소를 사용하세요.", "External symbol relocations are not supported in inline patches; use a direct address."));
                if (rawPtr < 0 || rawSize < 0 || rawPtr + rawSize > coff.length)
                    throw new IOException(I18n.t("손상된 .text 섹션", "Corrupt .text section"));
                return Arrays.copyOfRange(coff, rawPtr, rawPtr + rawSize);
            }
        }
        throw new IOException(I18n.t("오브젝트에서 .text 섹션을 찾지 못했습니다.", "No .text section found in object."));
    }

    /** Interactive Keypatch dialog (Ctrl+Alt+K). */
    static void openPatchDialog(Studio ui, long rva) {
        if (ui.data == null || ui.current == null || rva < 0) return;
        Listing.Line target = null;
        for (var l : ui.current.rows()) if (l.rva() == rva) { target = l; break; }
        int origLen = target != null ? Math.max(1, (target.bytes().length() + 1) / 3) : 1;
        String origAsm = target != null ? (target.op() + " " + target.args()).trim() : "(unknown)";
        String origBytes = target != null ? target.bytes() : "";

        var dlg = new JDialog(ui.frame, I18n.t("어셈블리 인라인 패치 (Keypatch · Ctrl+Alt+K)", "Inline Assemble Patch (Keypatch · Ctrl+Alt+K)"), true);
        var root = border(8);
        pad(root, 10, 12);

        var info = text(I18n.t("RVA %08X   |   원본 (%d B): %s   [%s]", "RVA %08X   |   Original (%d B): %s   [%s]").formatted(rva, origLen, origAsm, origBytes), MONO, ink);
        var input = new JTextField(origAsm, 46);
        input.setFont(MONO);
        var nopPad = new JCheckBox(I18n.t("원본 명령 크기(" + origLen + " B)에 맞춰 0x90 NOP 자동 패딩", "Auto-pad with 0x90 NOP to original instruction length (" + origLen + " B)"), true);
        var preview = text(I18n.t("명령어를 입력하면 바이트가 미리 표시됩니다. (세미콜론 ; 으로 다중 명령 가능)", "Type Intel x86-64 asm to preview encoded bytes (use ';' for multiple instructions)"), MONO, muted);

        Runnable updatePreview = () -> {
            try {
                var res = assemble(input.getText(), rva, nopPad.isSelected() ? origLen : 0);
                String warn = res.rawBytes().length > origLen
                    ? I18n.t("  [주의: 원본 " + origLen + "B 초과 -> 다음 명령 일부 덮어씀]", "  [WARN: exceeds original " + origLen + "B -> overwrites next instruction]") : "";
                preview.setForeground(res.rawBytes().length > origLen ? gold : green);
                preview.setText(res.method() + " (" + res.paddedBytes().length + " B): " + res.hexSummary() + warn);
            } catch (IOException ex) {
                preview.setForeground(rose);
                preview.setText(ex.getMessage().lines().findFirst().orElse(I18n.t("어셈블 오류", "Assemble error")));
            }
        };

        input.getDocument().addDocumentListener(new javax.swing.event.DocumentListener() {
            @Override public void insertUpdate(javax.swing.event.DocumentEvent e) { updatePreview.run(); }
            @Override public void removeUpdate(javax.swing.event.DocumentEvent e) { updatePreview.run(); }
            @Override public void changedUpdate(javax.swing.event.DocumentEvent e) { updatePreview.run(); }
        });
        nopPad.addActionListener(e -> updatePreview.run());

        Runnable apply = () -> {
            try {
                var res = assemble(input.getText(), rva, nopPad.isSelected() ? origLen : 0);
                int n = ui.hex.applyPatch(rva, res.paddedBytes());
                if (n > 0) {
                    ui.tabs.setSelectedComponent(ui.hex.view);
                    ui.hex.gotoRva(rva);
                    ui.status.setText(I18n.t(
                        "어셈블리 패치 적용됨: RVA %08X (%d B, %s) — '패치본 저장'으로 내보내기 가능",
                        "Applied asm patch at RVA %08X (%d B, %s) — export via 'Save Patched...'")
                        .formatted(rva, n, res.hexSummary()));
                    dlg.dispose();
                } else {
                    preview.setForeground(rose);
                    preview.setText(I18n.t("파일 오프셋 매핑 실패: RVA ", "Failed to map file offset for RVA ") + Long.toHexString(rva));
                }
            } catch (IOException ex) {
                preview.setForeground(rose);
                preview.setText(ex.getMessage().lines().findFirst().orElse(I18n.t("어셈블 실패", "Assemble failed")));
            }
        };

        var center = new JPanel(new GridLayout(3, 1, 4, 6));
        center.add(input);
        center.add(nopPad);
        center.add(preview);

        var btns = row(
            button(I18n.t("NOP 채우기", "Fill NOP"), I18n.t("현재 명령을 NOP으로 대체", "Replace instruction with NOPs"), () -> { input.setText("nop"); updatePreview.run(); }),
            button(I18n.t("패치 적용  Enter", "Apply Patch  Enter"), I18n.t("비파괴 메모리 사본에 적용", "Apply to non-destructive in-memory copy"), apply),
            button(I18n.t("취소", "Cancel"), "Esc", dlg::dispose)
        );
        input.addActionListener(e -> apply.run());

        root.add(info, BorderLayout.NORTH);
        root.add(center, BorderLayout.CENTER);
        root.add(btns, BorderLayout.SOUTH);
        dlg.setContentPane(root);
        dlg.getRootPane().registerKeyboardAction(e -> dlg.dispose(), KeyStroke.getKeyStroke("ESCAPE"),
            JComponent.WHEN_IN_FOCUSED_WINDOW);
        dlg.setSize(680, 210);
        dlg.setLocationRelativeTo(ui.frame);
        updatePreview.run();
        dlg.setVisible(true);
    }
}
