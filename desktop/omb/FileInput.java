package omb;

import java.awt.*;
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.UnsupportedFlavorException;
import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.ExecutionException;
import javax.swing.*;

final class FileInput {
    private FileInput() {}
    static void bind(Studio ui) {
        ui.frame.setTransferHandler(new TransferHandler() {
            @Override public boolean canImport(TransferSupport s) {return s.isDataFlavorSupported(DataFlavor.javaFileListFlavor);}
            @Override public boolean importData(TransferSupport s) {
                if (!canImport(s) || ui.loading) return false;
                try {
                    var files=(List<?>)s.getTransferable().getTransferData(DataFlavor.javaFileListFlavor);
                    if (files.size()!=1 || !(files.getFirst() instanceof File f)) return false;
                    load(ui,f.toPath());
                    return true;
                } catch (IOException | UnsupportedFlavorException e) {
                    ui.status.setText(e.getMessage());
                    return false;
                }
            }
        });
    }
    static void choose(Studio ui) {
        if (ui.loading) return;
        var fc=new JFileChooser();
        fc.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter(
            "PE / ELF64 / Raw Shellcode (.exe, .dll, .sys, .elf, .so, .bin, .dmp, .sc)",
            "exe", "dll", "sys", "elf", "so", "bin", "dmp", "sc", "raw"));
        if (fc.showOpenDialog(ui.frame)==JFileChooser.APPROVE_OPTION) load(ui,fc.getSelectedFile().toPath());
    }
    static void chooseRaw(Studio ui) {
        if (ui.loading) return;
        var fc=new JFileChooser();
        fc.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter(
            "Raw Binary / Shellcode / Dump (.bin, .sc, .dmp, .raw)", "bin", "sc", "dmp", "raw"));
        if (fc.showOpenDialog(ui.frame)==JFileChooser.APPROVE_OPTION) promptAndLoadRaw(ui, fc.getSelectedFile().toPath());
    }
    static void load(Studio ui,Path path) {
        if (ui.loading) return;
        if (!ui.travel.save(false)) return;
        ui.loading=true;
        ui.open.setEnabled(false);
        ui.status.setText(I18n.t("읽는 중  ·  ", "Loading  ·  ") + path.getFileName());
        new SwingWorker<Image,Void>() {
            @Override protected Image doInBackground() throws IOException { return Image.open(path); }
            @Override protected void done() {
                ui.loading=false;
                ui.open.setEnabled(true);
                if (!ui.frame.isDisplayable()) return;
                try {
                    Image opened = get();
                    ui.installAsync(opened, path);
                } catch (ExecutionException ex) {
                    String msg = ex.getCause() != null ? ex.getCause().getMessage() : ex.getMessage();
                    // Offer Raw Binary / Shellcode loader automatically when file lacks PE/ELF/Mach-O headers
                    if (msg != null && (msg.contains("Windows PE") || msg.contains("Corrupt PE") || msg.contains("손상된 PE"))) {
                        promptAndLoadRaw(ui, path);
                    } else {
                        ui.status.setText(I18n.t("열기 실패  ·  ", "Open failed  ·  ") + msg);
                    }
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                    ui.status.setText(I18n.t("읽기 중단", "Load cancelled"));
                }
            }
        }.execute();
    }

    static void promptAndLoadRaw(Studio ui, Path path) {
        if (ui.loading) return;
        var archBox = new JComboBox<>(new String[]{"x86-64 (Win64 ABI)", "x86-32 (Win32)", "ARM64 (AArch64)"});
        var baseField = new JTextField("0x0", 18);
        long autoEntry = Image.detectRawEntry(path, 64, Image.Isa.X86);
        var entryField = new JTextField("0x" + Long.toHexString(autoEntry), 18);
        var panel = new JPanel(new GridLayout(0, 2, 8, 6));
        panel.add(new JLabel(I18n.t("아키텍처 / ABI", "Architecture / ABI"))); panel.add(archBox);
        panel.add(new JLabel(I18n.t("베이스 주소 (Hex)", "Base Address (Hex)"))); panel.add(baseField);
        panel.add(new JLabel(I18n.t("진입 오프셋 (Hex)", "Entry Offset (Hex)"))); panel.add(entryField);
        int ok = JOptionPane.showConfirmDialog(ui.frame, panel,
            I18n.t("Raw 바이너리 / 셸코드 로드 — ", "Load Raw Binary / Shellcode — ") + path.getFileName(),
            JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        if (ok != JOptionPane.OK_OPTION) {
            ui.status.setText(I18n.t("Raw 로드 취소", "Raw load cancelled"));
            return;
        }
        int sel = archBox.getSelectedIndex();
        int bits = sel == 1 ? 32 : 64;
        Image.Isa isa = sel == 2 ? Image.Isa.ARM64 : Image.Isa.X86;
        long base = parseHexUnsigned(baseField.getText(), 0L);
        long entry = parseHexUnsigned(entryField.getText(), autoEntry);
        loadRaw(ui, path, base, bits, isa, entry);
    }

    static void loadRaw(Studio ui, Path path, long base, int bits, Image.Isa isa, long entry) {
        if (ui.loading) return;
        if (!ui.travel.save(false)) return;
        ui.loading = true;
        ui.open.setEnabled(false);
        ui.status.setText(I18n.t("Raw 분석 중  ·  ", "Loading raw  ·  ") + path.getFileName());
        new SwingWorker<Image, Void>() {
            @Override protected Image doInBackground() throws IOException {
                return Image.openRaw(path, base, bits, isa, entry);
            }
            @Override protected void done() {
                ui.loading = false;
                ui.open.setEnabled(true);
                if (!ui.frame.isDisplayable()) return;
                try {
                    ui.installAsync(get(), path);
                } catch (ExecutionException ex) {
                    ui.status.setText(I18n.t("Raw 열기 실패  ·  ", "Raw open failed  ·  ")
                        + (ex.getCause() != null ? ex.getCause().getMessage() : ex.getMessage()));
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                    ui.status.setText(I18n.t("읽기 중단", "Load cancelled"));
                }
            }
        }.execute();
    }

    private static long parseHexUnsigned(String raw, long fallback) {
        if (raw == null) return fallback;
        String s = raw.trim().toLowerCase(java.util.Locale.ROOT);
        if (s.startsWith("0x")) s = s.substring(2);
        if (s.isEmpty()) return fallback;
        try { return Long.parseUnsignedLong(s, 16); } catch (NumberFormatException ex) { return fallback; }
    }
}
