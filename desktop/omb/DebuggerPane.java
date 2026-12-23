package omb;

import java.awt.*;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Path;
import javax.swing.*;
import static omb.Style.*;

/**
 * Integrated Windows x64 Live Debugger UI Tab (Ctrl+Shift+D):
 * Launch/Attach, Software BP (F2/RVA), Single-Step (F7), Continue (F9), live x64 registers, live stack, and RIP sync.
 */
final class DebuggerPane {
    final JPanel view = border(4);
    final JTextField targetField = new JTextField(28);
    final JTextField bpField = new JTextField(12);
    final JComboBox<String> hwSlotBox = new JComboBox<>(new String[]{"DR0", "DR1", "DR2", "DR3"});
    final JComboBox<String> hwTypeBox = new JComboBox<>(new String[]{"EXEC", "WRITE", "R/W"});
    final JComboBox<String> hwSizeBox = new JComboBox<>(new String[]{"1", "2", "4", "8"});
    final JTextField hwAddrField = new JTextField(14);
    final JTextField gdbHostField = new JTextField("127.0.0.1:1234", 16);
    final JTable regsTable = grid(new String[]{"Register", "Value (Hex)", "Note"}, new int[]{78, 168, 220});
    final JTable stackTable = grid(new String[]{"RSP+Off", "Address", "Qword Value"}, new int[]{72, 154, 170});
    final JTextArea logArea = new JTextArea();
    final JLabel stateLabel = text(I18n.t("디버거 대기 중 (Windows x64 FFM Debug API / GDB RSP Remote)", "Debugger idle (Windows x64 FFM Debug API / GDB RSP Remote)"), BODY, muted);

    private final Studio ui;
    final WinDebugger engine;
    final GdbRemoteClient gdbClient;

    DebuggerPane(Studio ui) {
        this.ui = ui;
        this.engine = new WinDebugger(msg -> SwingUtilities.invokeLater(() -> {
            logArea.append(msg + "\n");
            logArea.setCaretPosition(logArea.getDocument().getLength());
        }));
        this.gdbClient = new GdbRemoteClient(msg -> SwingUtilities.invokeLater(() -> {
            logArea.append(msg + "\n");
            logArea.setCaretPosition(logArea.getDocument().getLength());
        }));

        targetField.setFont(MONO);
        bpField.setFont(MONO);
        bpField.setToolTipText(I18n.t("소프트웨어 INT3 브레이크포인트 RVA 또는 VA (16진수)", "Software INT3 breakpoint RVA or VA (hex)"));
        hwAddrField.setFont(MONO);
        hwAddrField.setToolTipText(I18n.t("하드웨어 BP / 메모리 Watchpoint RVA 또는 VA (16진수, 원본 코드 무수정)", "Hardware BP / memory watchpoint RVA or VA (hex, zero code patches)"));

        var row1 = row(
            text(I18n.t("대상 EXE:", "Target EXE:"), BODY, muted), targetField,
            button(I18n.t("찾아보기", "Browse"), I18n.t("실행할 PE64 파일 선택", "Choose PE64 executable to launch"), this::browseExe),
            button(I18n.t("시작 (진입점 정지)", "Launch (Break EP)"), I18n.t("CreateProcessW(DEBUG_ONLY_THIS_PROCESS)로 실행 후 진입점 BP 정지", "Launch via CreateProcessW and break at entry point"), this::launchTarget),
            button(I18n.t("PID 연결", "Attach PID"), I18n.t("실행 중인 프로세스에 DebugActiveProcess 연결", "Attach to running PID via DebugActiveProcess"), this::attachPid),
            button(I18n.t("자동 언팩 + OEP/IAT", "Auto-Unpack (OEP+IAT)"), I18n.t("PAGE_GUARD OEP 포착 + 메모리 덤프 + 내장 Scylla IAT 재구축 [동적 실행]", "PAGE_GUARD OEP capture + memory dump + Scylla-style IAT rebuild [Dynamic]"), this::autoUnpackTarget)
        );
        var row2 = row(
            button(I18n.t("계속  F9", "Continue  F9"), I18n.t("실행 재개", "Resume execution"), this::continueRun),
            button(I18n.t("스텝  F7", "Step  F7"), I18n.t("명령 1개 실행 (Trap Flag)", "Single-step one instruction (Trap Flag)"), this::stepInto),
            button(I18n.t("현재 RIP 이동", "Sync RIP"), I18n.t("현재 RIP 주소로 Disassembly 탭 동기화", "Navigate Disassembly view to current RIP"), this::syncRip),
            text("INT3 BP:", BODY, muted), bpField,
            button(I18n.t("BP 설정", "Set BP"), I18n.t("소프트웨어 INT3(0xCC) 브레이크포인트 설정", "Set software INT3 (0xCC) breakpoint"), this::addBp),
            button(I18n.t("분리", "Detach"), "DebugActiveProcessStop", this::detach),
            button(I18n.t("종료", "Terminate"), "TerminateProcess", this::terminate)
        );
        gdbHostField.setFont(MONO);
        gdbHostField.setToolTipText(I18n.t("원격 gdbserver / QEMU / 커널 GDB RSP 스텁 주소 (host:port)", "Remote gdbserver / QEMU / kernel GDB RSP stub address (host:port)"));
        var row3 = row(
            text("HWBP / Watchpoint:", BODY, muted), hwSlotBox, hwTypeBox,
            text(I18n.t("크기(B):", "Size(B):"), BODY, muted), hwSizeBox, hwAddrField,
            button(I18n.t("HWBP 설정", "Set HWBP"), I18n.t("DR0~DR3 하드웨어 실행 중단점 또는 메모리 쓰기/읽기 Watchpoint 설정 (CRC 무결성 검사 우회)", "Set DR0-DR3 hardware execution BP or memory watchpoint (no CRC modification)"), this::setHwBp),
            button(I18n.t("HWBP 해제", "Clear HWBP"), I18n.t("선택한 DR 슬롯 해제", "Clear selected DR slot"), this::clearHwBp)
        );
        var row4 = row(
            text("GDB Remote (QEMU/Linux/Kernel):", BODY, muted), gdbHostField,
            button(I18n.t("GDB 연결", "GDB Connect"), I18n.t("원격 GDB RSP(TCP) 디버거 연결 [동적]", "Connect to remote GDB RSP (TCP) debugger [Dynamic]"), this::connectGdb),
            button(I18n.t("GDB 스텝", "GDB Step"), I18n.t("원격 GDB 싱글 스텝 (s)", "Remote GDB single-step (s)"), this::gdbStep),
            button(I18n.t("GDB 계속", "GDB Continue"), I18n.t("원격 GDB 실행 재개 (c)", "Remote GDB continue (c)"), this::gdbContinue),
            button(I18n.t("GDB 분리", "GDB Detach"), I18n.t("원격 GDB 세션 분리 (D)", "Detach remote GDB session (D)"), this::disconnectGdb)
        );
        var top = border(4);
        var rows = new JPanel();
        rows.setLayout(new BoxLayout(rows, BoxLayout.Y_AXIS));
        rows.setOpaque(false);
        rows.add(row1);
        rows.add(row2);
        rows.add(row3);
        rows.add(row4);
        var controls = border(4);
        controls.add(rows, BorderLayout.CENTER);
        controls.add(stateLabel, BorderLayout.SOUTH);
        pad(controls, 4, 8);
        top.add(SafetyGuard.warningBanner(SafetyGuard.dynamicBannerText()), BorderLayout.NORTH);
        top.add(controls, BorderLayout.CENTER);

        logArea.setEditable(false);
        logArea.setFont(MONO);
        logArea.setBackground(surface);
        logArea.setForeground(ink);
        pad(logArea, 6, 8);

        var tables = split(JSplitPane.HORIZONTAL_SPLIT, scroll(regsTable), scroll(stackTable), 440);
        view.add(top, BorderLayout.NORTH);
        view.add(split(JSplitPane.VERTICAL_SPLIT, tables, scroll(logArea), 340));
    }

    void bindFile(Path file) {
        if (file != null) targetField.setText(file.toAbsolutePath().toString());
    }

    void shutdown() {
        engine.shutdown();
        gdbClient.close();
    }

    private void connectGdb() {
        String raw = gdbHostField.getText().strip();
        int colon = raw.lastIndexOf(':');
        if (colon <= 0 || colon >= raw.length() - 1) {
            stateLabel.setText(I18n.t("host:port 형식으로 입력하세요 (예: 127.0.0.1:1234).", "Enter host:port (e.g. 127.0.0.1:1234)."));
            return;
        }
        String host = raw.substring(0, colon).trim();
        int port;
        try { port = Integer.parseInt(raw.substring(colon + 1).trim()); }
        catch (NumberFormatException ex) { stateLabel.setText(I18n.t("잘못된 포트 번호입니다.", "Invalid port number.")); return; }
        if (!SafetyGuard.confirmDynamic(ui.frame,
                I18n.t("원격 GDB RSP 디버거 연결 (TCP)", "Remote GDB RSP Debugger Connect (TCP)"), host + ":" + port,
                I18n.t("원격 gdbserver/QEMU/커널 스텁에 TCP로 연결해 레지스터·메모리를 읽고 실행을 제어합니다.", "Connect via TCP to a remote gdbserver/QEMU/kernel stub to read registers/memory and control execution."))) {
            stateLabel.setText(I18n.t("GDB 연결이 취소되었습니다.", "GDB connection cancelled."));
            return;
        }
        runAsync(I18n.t("GDB " + host + ":" + port + " 연결 중...", "Connecting to GDB " + host + ":" + port + "..."), () -> {
            gdbClient.connect(host, port, 5000);
            String stop = gdbClient.queryStopReason();
            var regs = gdbClient.readRegistersX64();
            refreshGdbRegs("GDB Connected (" + stop + ")", regs);
        });
    }

    private void gdbStep() {
        if (!gdbClient.isConnected()) { stateLabel.setText(I18n.t("먼저 GDB Remote에 연결하세요.", "Connect to GDB Remote first.")); return; }
        runAsync(I18n.t("GDB 스텝...", "GDB stepping..."), () -> {
            var st = gdbClient.step();
            refreshGdbRegs("GDB Step sig=" + st.signal() + " (" + st.rawReply() + ")", st.regs());
        });
    }

    private void gdbContinue() {
        if (!gdbClient.isConnected()) { stateLabel.setText(I18n.t("먼저 GDB Remote에 연결하세요.", "Connect to GDB Remote first.")); return; }
        runAsync(I18n.t("GDB 실행 재개...", "GDB continuing..."), () -> {
            var st = gdbClient.continueRun();
            refreshGdbRegs("GDB Stop sig=" + st.signal() + " (" + st.rawReply() + ")", st.regs());
        });
    }

    private void disconnectGdb() {
        runAsync(I18n.t("GDB 분리 중...", "Detaching GDB..."), () -> {
            gdbClient.detach();
            SwingUtilities.invokeLater(() -> stateLabel.setText(I18n.t("GDB Remote 연결 종료", "GDB Remote disconnected")));
        });
    }

    private void refreshGdbRegs(String header, java.util.Map<String, Long> regs) {
        SwingUtilities.invokeLater(() -> {
            stateLabel.setText(header);
            Object[][] rows = regs.entrySet().stream()
                .map(e -> new Object[]{e.getKey().toUpperCase(java.util.Locale.ROOT), "%016X".formatted(e.getValue()), "GDB-RSP"})
                .toArray(Object[][]::new);
            fill(regsTable, rows);
        });
    }

    private void browseExe() {
        var fc = new JFileChooser();
        if (fc.showOpenDialog(ui.frame) == JFileChooser.APPROVE_OPTION) {
            targetField.setText(fc.getSelectedFile().getAbsolutePath());
        }
    }

    private void launchTarget() {
        String path = targetField.getText().strip();
        if (path.isEmpty()) { stateLabel.setText(I18n.t("대상 실행 파일 경로를 입력하세요.", "Enter a target executable path.")); return; }
        if (!SafetyGuard.confirmDynamic(ui.frame,
                I18n.t("네이티브 디버거 실행 (CreateProcessW)", "Native Debugger Launch (CreateProcessW)"), path,
                I18n.t("진입점 BP에 도달하기 전에도 TLS 콜백·DLL 엔트리포인트가 실행될 수 있습니다.", "TLS callbacks and DLL entry points can execute before the entry-point breakpoint is reached."))) {
            stateLabel.setText(I18n.t("실행이 사용자에 의해 취소되었습니다.", "Launch cancelled by user."));
            return;
        }
        runAsync(I18n.t("실행 중...", "Launching..."), () -> {
            var ev = engine.launch(Path.of(path), "", true);
            refreshAfterStop(ev);
        });
    }

    private void autoUnpackTarget() {
        String path = targetField.getText().strip();
        if (path.isEmpty()) { stateLabel.setText(I18n.t("언팩할 PE64 실행 파일 경로를 입력하세요.", "Enter a PE64 executable path to unpack.")); return; }
        if (!SafetyGuard.confirmDynamic(ui.frame,
                I18n.t("자동 언패커 (PAGE_GUARD OEP + IAT 재구축)", "Auto-Unpacker (PAGE_GUARD OEP + IAT Rebuild)"), path,
                I18n.t("패커 스텁이 원본 코드를 복호화할 때까지 대상 EXE가 호스트 OS에서 실제로 실행됩니다. 반드시 VM에서만 실행하세요.", "The target executable runs natively on the host OS until the packer stub unpacks to OEP. Run only inside an isolated VM."))) {
            stateLabel.setText(I18n.t("자동 언팩이 취소되었습니다.", "Auto-unpack cancelled."));
            return;
        }
        Path src = Path.of(path);
        String name = src.getFileName().toString();
        String outName = name.endsWith(".exe") ? name.substring(0, name.length() - 4) + ".unpacked.exe" : name + ".unpacked.exe";
        Path dst = src.toAbsolutePath().getParent().resolve(outName);
        runAsync(I18n.t("자동 언팩 중 (Guard-Page OEP + Scylla IAT)...", "Auto-unpacking (Guard-Page OEP + IAT rebuild)..."), () -> {
            var res = AutoUnpacker.unpack(src, dst, msg -> SwingUtilities.invokeLater(() -> {
                logArea.append(msg + "\n");
                logArea.setCaretPosition(logArea.getDocument().getLength());
            }));
            Image unpacked = Image.open(res.outputFile());
            SwingUtilities.invokeLater(() -> {
                stateLabel.setText(res.summary());
                ui.install(unpacked);
            });
        });
    }

    private void attachPid() {
        String s = JOptionPane.showInputDialog(ui.frame, I18n.t("연결할 대상 프로세스 PID 입력", "Target process PID to attach"));
        if (s == null || s.isBlank()) return;
        try {
            int targetPid = Integer.parseInt(s.strip());
            if (!SafetyGuard.confirmDynamic(ui.frame,
                    I18n.t("라이브 프로세스 디버거 연결 (DebugActiveProcess)", "Attach Native Debugger (DebugActiveProcess)"),
                    "PID " + targetPid,
                    I18n.t("시스템 프로세스에 연결하거나 종료하면 OS가 불안정해질 수 있습니다.", "Attaching to or terminating system processes may destabilize the OS."))) {
                stateLabel.setText(I18n.t("PID 연결이 취소되었습니다.", "PID attach cancelled."));
                return;
            }
            runAsync(I18n.t("PID " + targetPid + " 연결 중...", "Attaching to PID " + targetPid + "..."), () -> {
                var ev = engine.attach(targetPid);
                refreshAfterStop(ev);
            });
        } catch (NumberFormatException ex) {
            stateLabel.setText(I18n.t("올바른 숫자 PID를 입력하세요.", "Enter a valid numeric PID."));
        }
    }

    private void continueRun() {
        runAsync(I18n.t("실행 재개...", "Continuing..."), () -> refreshAfterStop(engine.continueRun(10_000)));
    }

    private void stepInto() {
        runAsync(I18n.t("싱글 스텝...", "Single-stepping..."), () -> refreshAfterStop(engine.stepInto(5_000)));
    }

    private void addBp() {
        String raw = bpField.getText().strip().replaceFirst("^0[xX]", "");
        if (raw.isEmpty()) return;
        try {
            long addr = Long.parseUnsignedLong(raw, 16);
            long va = (engine.imageBase() != 0 && addr < 0x10000000L) ? engine.imageBase() + addr : addr;
            runAsync(I18n.t("BP 설정 중...", "Setting BP..."), () -> {
                engine.setBreakpoint(va);
                SwingUtilities.invokeLater(() -> stateLabel.setText(I18n.t("BP 설정 완료: VA 0x%X", "BP set: VA 0x%X").formatted(va)));
            });
        } catch (NumberFormatException ex) {
            stateLabel.setText(I18n.t("잘못된 16진 주소입니다.", "Invalid hex address."));
        }
    }

    private void setHwBp() {
        String raw = hwAddrField.getText().strip().replaceFirst("^0[xX]", "");
        if (raw.isEmpty()) return;
        try {
            long addr = Long.parseUnsignedLong(raw, 16);
            long va = (engine.imageBase() != 0 && addr < 0x10000000L) ? engine.imageBase() + addr : addr;
            int slot = hwSlotBox.getSelectedIndex();
            WinDebugger.HwBpType type = switch (hwTypeBox.getSelectedIndex()) {
                case 1 -> WinDebugger.HwBpType.WRITE;
                case 2 -> WinDebugger.HwBpType.READ_WRITE;
                default -> WinDebugger.HwBpType.EXEC;
            };
            int sz = Integer.parseInt((String) hwSizeBox.getSelectedItem());
            runAsync(I18n.t("HWBP 설정 중...", "Setting HWBP..."), () -> {
                engine.setHardwareBreakpoint(slot, va, type, sz);
                SwingUtilities.invokeLater(() -> stateLabel.setText(I18n.t("HWBP 설정: DR%d [%s %dB] @ 0x%X", "HWBP set: DR%d [%s %dB] @ 0x%X").formatted(slot, type.label, sz, va)));
            });
        } catch (NumberFormatException ex) {
            stateLabel.setText(I18n.t("잘못된 16진 주소입니다.", "Invalid hex address."));
        }
    }

    private void clearHwBp() {
        int slot = hwSlotBox.getSelectedIndex();
        runAsync(I18n.t("HWBP 해제 중...", "Clearing HWBP..."), () -> {
            engine.clearHardwareBreakpoint(slot);
            SwingUtilities.invokeLater(() -> stateLabel.setText(I18n.t("HWBP 해제됨: DR", "HWBP cleared: DR") + slot));
        });
    }

    private void detach() {
        runAsync(I18n.t("분리 중...", "Detaching..."), () -> {
            engine.detach();
            SwingUtilities.invokeLater(() -> stateLabel.setText(I18n.t("디버거 분리됨", "Debugger detached")));
        });
    }

    private void terminate() {
        runAsync(I18n.t("종료 중...", "Terminating..."), () -> {
            engine.terminate();
            SwingUtilities.invokeLater(() -> stateLabel.setText(I18n.t("대상 프로세스 종료됨", "Target process terminated")));
        });
    }

    private void syncRip() {
        if (!engine.isStopped()) return;
        runAsync(I18n.t("RIP 동기화...", "Syncing RIP..."), () -> {
            var r = engine.readRegs();
            long rva = r.rip() - engine.imageBase();
            SwingUtilities.invokeLater(() -> {
                if (ui.image != null && ui.image.at(rva) != null) {
                    ui.go(rva);
                    stateLabel.setText(I18n.t("RIP 동기화됨: RVA 0x%X (VA 0x%X)", "RIP synced: RVA 0x%X (VA 0x%X)").formatted(rva, r.rip()));
                } else {
                    stateLabel.setText(I18n.t("RIP 0x%X 는 현재 열린 모듈 범위 밖입니다.", "RIP 0x%X is outside the currently opened module.").formatted(r.rip()));
                }
            });
        });
    }

    private void refreshAfterStop(WinDebugger.StopEvent ev) throws IOException {
        WinDebugger.Regs regs = engine.isStopped() ? engine.readRegs() : null;
        byte[] stack = (regs != null && regs.rsp() != 0) ? safeRead(regs.rsp(), 128) : null;
        String liveSym = (regs != null && regs.rip() != 0) ? safeSym(regs.rip()) : null;
        SwingUtilities.invokeLater(() -> {
            stateLabel.setText(ev.kind() + "  ·  PID " + ev.pid() + "  ·  " + ev.detail());
            if (regs != null) {
                String ripNote = describeVa(regs.rip());
                if (liveSym != null && !liveSym.isBlank()) {
                    ripNote = ripNote.isBlank() ? liveSym : (ripNote + "  (" + liveSym + ")");
                }
                fill(regsTable, new Object[][]{
                    {"RIP", "%016X".formatted(regs.rip()), ripNote},
                    {"RSP", "%016X".formatted(regs.rsp()), ""},
                    {"RBP", "%016X".formatted(regs.rbp()), ""},
                    {"RAX", "%016X".formatted(regs.rax()), ""},
                    {"RBX", "%016X".formatted(regs.rbx()), ""},
                    {"RCX", "%016X".formatted(regs.rcx()), ""},
                    {"RDX", "%016X".formatted(regs.rdx()), ""},
                    {"RSI", "%016X".formatted(regs.rsi()), ""},
                    {"RDI", "%016X".formatted(regs.rdi()), ""},
                    {"R8",  "%016X".formatted(regs.r8()),  ""},
                    {"R9",  "%016X".formatted(regs.r9()),  ""},
                    {"R10", "%016X".formatted(regs.r10()), ""},
                    {"R11", "%016X".formatted(regs.r11()), ""},
                    {"R12", "%016X".formatted(regs.r12()), ""},
                    {"R13", "%016X".formatted(regs.r13()), ""},
                    {"R14", "%016X".formatted(regs.r14()), ""},
                    {"R15", "%016X".formatted(regs.r15()), ""},
                    {"EFLAGS", "%08X".formatted(regs.eflags()), (regs.eflags() & 0x40) != 0 ? "ZF=1" : "ZF=0"},
                    {"DR0", "%016X".formatted(regs.dr0()), ""},
                    {"DR1", "%016X".formatted(regs.dr1()), ""},
                    {"DR2", "%016X".formatted(regs.dr2()), ""},
                    {"DR3", "%016X".formatted(regs.dr3()), ""},
                    {"DR7", "%016X".formatted(regs.dr7()), (regs.dr7() & 0xFF) != 0 ? "HWBP active" : ""}
                });
            }
            if (stack != null && regs != null) {
                var bb = ByteBuffer.wrap(stack).order(ByteOrder.LITTLE_ENDIAN);
                int cnt = stack.length / 8;
                Object[][] rows = new Object[cnt][];
                for (int i = 0; i < cnt; i++) {
                    rows[i] = new Object[]{"+0x%02X".formatted(i * 8), "%016X".formatted(regs.rsp() + i * 8L),
                        "%016X".formatted(bb.getLong(i * 8))};
                }
                fill(stackTable, rows);
            }
        });
    }

    private byte[] safeRead(long va, int len) {
        try { return engine.readMemory(va, len); } catch (IOException ignored) { return null; }
    }

    private String safeSym(long va) {
        try { return engine.resolveLiveSymbol(va); } catch (IOException ignored) { return null; }
    }

    private String describeVa(long va) {
        if (ui.data == null || engine.imageBase() == 0) return "";
        long rva = va - engine.imageBase();
        if (ui.image.at(rva) != null) return ui.data.describe(rva);
        return "";
    }

    @FunctionalInterface
    private interface IoAction { void run() throws IOException; }

    private void runAsync(String busy, IoAction action) {
        stateLabel.setText(busy);
        var worker = new Thread(() -> {
            try {
                action.run();
            } catch (IOException ex) {
                SwingUtilities.invokeLater(() -> stateLabel.setText(I18n.t("오류: ", "Error: ") + ex.getMessage()));
            }
        }, "omb-dbg-ui-op");
        worker.setDaemon(true);
        worker.start();
    }
}
