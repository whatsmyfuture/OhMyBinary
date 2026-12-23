package omb;

import java.awt.*;
import java.io.IOException;
import java.nio.file.Files;
import java.util.*;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import javax.swing.*;
import static omb.Style.*;

/**
 * Live Windows process inspector, module viewer, memory region browser, and PE module dumper dialog.
 * Allows dumping an in-memory module directly into OhMyBinary for immediate analysis.
 */
final class ProcessPane {
    private ProcessPane() {}

    static void open(Studio ui) {
        if (!WinProcess.available()) {
            ui.status.setText(I18n.t("라이브 프로세스 도구는 Windows x64에서만 사용할 수 있습니다.", "Live process tools are available on Windows x64 only."));
            return;
        }
        var dialog = new JDialog(ui.frame, I18n.t("라이브 프로세스 검사 / 모듈 메모리 덤프 (Win32 FFM)", "Live Process Inspector / Module Memory Dumper (Win32 FFM)"), false);
        dialog.setSize(920, 620);
        dialog.setLocationRelativeTo(ui.frame);

        var filter = search(I18n.t("프로세스 이름 / PID 필터...", "Filter process name or PID..."), () -> {});
        var procTable = grid(new String[]{"PID", "Process", "Threads", "PPID"}, new int[]{72, 260, 72, 72});
        var modTable = grid(new String[]{"Module", "Base VA", "Size", "Path"}, new int[]{180, 140, 90, 320});
        var status = text(I18n.t("프로세스를 선택하면 로드된 모듈을 표시합니다.", "Select a process to view loaded modules."), BODY, muted);

        var allProcs = new AtomicReference<List<WinProcess.ProcInfo>>(List.of());
        var shownProcs = new AtomicReference<List<WinProcess.ProcInfo>>(List.of());
        var shownMods = new AtomicReference<List<WinProcess.ModInfo>>(List.of());
        final int[] activePid = {-1};

        Runnable applyFilter = () -> {
            String q = filter.getText().trim().toLowerCase(Locale.ROOT);
            var list = allProcs.get().stream()
                .filter(p -> q.isEmpty() || p.name().toLowerCase(Locale.ROOT).contains(q) || Integer.toString(p.pid()).contains(q))
                .toList();
            shownProcs.set(list);
            fill(procTable, list.stream().map(p -> new Object[]{
                p.pid(), p.name(), p.threads(), p.ppid()
            }).toArray(Object[][]::new));
        };

        Runnable refreshProcs = () -> {
            try {
                allProcs.set(WinProcess.listProcesses());
                applyFilter.run();
                status.setText(I18n.t("실행 중 프로세스 " + allProcs.get().size() + "개 로드됨", "Loaded " + allProcs.get().size() + " running processes"));
            } catch (IOException ex) {
                status.setText(I18n.t("오류: ", "Error: ") + ex.getMessage());
            }
        };

        filter.getDocument().addDocumentListener(new javax.swing.event.DocumentListener() {
            @Override public void insertUpdate(javax.swing.event.DocumentEvent e) { applyFilter.run(); }
            @Override public void removeUpdate(javax.swing.event.DocumentEvent e) { applyFilter.run(); }
            @Override public void changedUpdate(javax.swing.event.DocumentEvent e) { applyFilter.run(); }
        });

        watch(procTable, row -> {
            var plist = shownProcs.get();
            if (row < 0 || row >= plist.size()) return;
            var p = plist.get(row);
            activePid[0] = p.pid();
            try {
                var mods = WinProcess.listModules(p.pid());
                shownMods.set(mods);
                fill(modTable, mods.stream().map(m -> new Object[]{
                    m.name(), "%016X".formatted(m.baseVa()), "0x" + Integer.toHexString(m.size()), m.path()
                }).toArray(Object[][]::new));
                status.setText(I18n.t("PID %d (%s) — 모듈 %d개", "PID %d (%s) — %d modules").formatted(p.pid(), p.name(), mods.size()));
            } catch (IOException ex) {
                shownMods.set(List.of());
                fill(modTable, new Object[0][]);
                status.setText(ex.getMessage());
            }
        });

        var dumpOpen = button(I18n.t("덤프 후 바로 분석", "Dump & Analyze"), I18n.t("선택한 모듈을 메모리에서 덤프하고 PE 헤더 보정 후 OhMyBinary로 열기", "Dump module from memory, fix PE section headers, and open in OhMyBinary"), () -> {
            int row = modTable.getSelectedRow();
            var mods = shownMods.get();
            if (activePid[0] < 0 || row < 0 || row >= mods.size()) {
                status.setText(I18n.t("먼저 덤프할 모듈을 선택하세요.", "Select a module to dump first."));
                return;
            }
            var mod = mods.get(row);
            try {
                var img = WinProcess.dumpModuleAsImage(activePid[0], mod);
                ui.install(img);
                status.setText(I18n.t("덤프 및 로드 완료: ", "Dumped and loaded: ") + mod.name() + " (" + mod.size() + " B)");
                dialog.dispose();
            } catch (IOException ex) {
                status.setText(I18n.t("덤프 실패: ", "Dump failed: ") + ex.getMessage());
            }
        });

        var dumpSave = button(I18n.t("덤프 파일 저장...", "Save Dump..."), I18n.t("선택한 모듈을 디스크에 저장 (PE 섹션 정렬 보정)", "Save dumped module to disk with fixed PE headers"), () -> {
            int row = modTable.getSelectedRow();
            var mods = shownMods.get();
            if (activePid[0] < 0 || row < 0 || row >= mods.size()) return;
            var mod = mods.get(row);
            try {
                byte[] mem = WinProcess.readMemory(activePid[0], mod.baseVa(), mod.size());
                WinProcess.fixDumpedPeHeaders(mem, mod.baseVa());
                var fc = new JFileChooser();
                fc.setSelectedFile(new java.io.File(mod.name() + ".dump.bin"));
                if (fc.showSaveDialog(dialog) == JFileChooser.APPROVE_OPTION) {
                    Files.write(fc.getSelectedFile().toPath(), mem);
                    status.setText(I18n.t("저장 완료: ", "Saved: ") + fc.getSelectedFile().getName());
                }
            } catch (IOException ex) {
                status.setText(I18n.t("덤프 저장 실패: ", "Dump save failed: ") + ex.getMessage());
            }
        });

        var showRegions = button(I18n.t("메모리 영역(VAD)", "Memory Map (VAD)"), I18n.t("선택한 프로세스의 커밋된 가상 메모리 영역 보기", "Inspect committed virtual memory regions (VAD)"), () -> {
            if (activePid[0] < 0) return;
            try {
                var regs = WinProcess.listMemoryRegions(activePid[0], 500);
                var sb = new StringBuilder();
                sb.append("PID ").append(activePid[0]).append(" — Committed Regions (").append(regs.size()).append(")\n\n");
                sb.append("%-18s  %-10s  %-6s  %s\n".formatted("Base VA", "Size", "Prot", "Type"));
                for (var r : regs) {
                    sb.append("%016X  0x%-8X  %-6s  %s\n".formatted(r.baseVa(), r.size(), r.protectText(), r.typeText()));
                }
                var area = new JTextArea(sb.toString(), 22, 64);
                area.setFont(MONO); area.setEditable(false);
                JOptionPane.showMessageDialog(dialog, new JScrollPane(area), I18n.t("메모리 맵 — PID ", "Memory Map — PID ") + activePid[0], JOptionPane.PLAIN_MESSAGE);
            } catch (IOException ex) {
                status.setText(ex.getMessage());
            }
        });

        var top = border(6);
        top.add(filter, BorderLayout.CENTER);
        top.add(row(button(I18n.t("새로고침", "Refresh"), I18n.t("프로세스 목록 갱신", "Refresh process list"), refreshProcs), showRegions, dumpSave, dumpOpen), BorderLayout.EAST);
        pad(top, 6, 8);
        var north = border(0);
        north.add(SafetyGuard.warningBanner(I18n.t(
            "[라이브 프로세스 도구] 현재 PC의 실행 중 프로세스 메모리를 읽기 전용으로 덤프합니다. 악성코드는 메인 PC에서 실행하지 말고 반드시 VM에서 실행 후 덤프하세요.",
            "[LIVE PROCESS TOOL] Reads memory of running host processes. Never run malware on your host PC — run inside an isolated VM before dumping.")),
            BorderLayout.NORTH);
        north.add(top, BorderLayout.CENTER);

        var splitPane = split(JSplitPane.VERTICAL_SPLIT, scroll(procTable), scroll(modTable), 240);
        pad(status, 4, 8);
        var root = border(4);
        root.add(north, BorderLayout.NORTH);
        root.add(splitPane, BorderLayout.CENTER);
        root.add(status, BorderLayout.SOUTH);
        dialog.setContentPane(root);
        refreshProcs.run();
        dialog.setVisible(true);
    }
}
