package omb;

import java.awt.*;
import javax.swing.*;
import static omb.Style.*;

/**
 * Malware-safe dynamic execution guard: ensures NO live OS process execution, debugger attach,
 * or native runner launch occurs without an unmistakable host-safety warning and explicit user consent
 * (default choice is ALWAYS Cancel).
 */
final class SafetyGuard {
    static String dynamicBannerText() {
        return I18n.t(
            "[동적 실행 주의] 악성코드·출처 불명 바이너리를 메인 PC에서 실행하면 감염·유출·손상이 발생할 수 있습니다. 반드시 VM/샌드박스 격리 환경에서만 실행하세요.",
            "[DYNAMIC EXECUTION WARNING] Running malware or untrusted binaries on your host PC risks compromise. Always run dynamic features inside an isolated VM/sandbox."
        );
    }

    static final String DYNAMIC_BANNER_TEXT =
        "[동적 실행 주의] 악성코드·출처 불명 바이너리를 메인 PC에서 실행하면 감염·유출·손상이 발생할 수 있습니다. 반드시 VM/샌드박스 격리 환경에서만 실행하세요.";

    private SafetyGuard() {}

    static JPanel warningBanner(String message) {
        var panel = border(4);
        panel.setBackground(tone(0x3a2028, 0xfff0f3));
        var lbl = text("[!] " + message, BOLD, rose);
        pad(lbl, 5, 10);
        panel.add(lbl, BorderLayout.CENTER);
        panel.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, rose));
        return panel;
    }

    /**
     * Explicit confirmation gate for live dynamic actions (default option = Cancel).
     * Returns true ONLY if the user actively selects the proceed option.
     */
    static boolean confirmDynamic(Component parent, String actionName, String target, String extraNote) {
        String tgt = target == null || target.isBlank() ? I18n.t("(지정 대상)", "(target)") : target;
        String note = extraNote == null || extraNote.isBlank() ? "" : I18n.t("\n참고: ", "\nNote: ") + extraNote + "\n";
        String msg = I18n.isEnglish()
            ? """
              [WARNING: LIVE HOST EXECUTION — %s]
              Target: %s

              This action executes code or attaches to a live process on your host OS.
              • If analyzing malware or untrusted samples, click Cancel and run inside an isolated VM/sandbox.
              • Static views (Disassembly, Graph, Pseudocode, Symbolic Deobf, VM Devirt, Static Emulator)
                NEVER execute target bytes and are safe on your host PC.
              %s
              Do you want to proceed?""".formatted(actionName, tgt, note)
            : """
              [경고: 호스트 PC 동적 실행 — %s]
              대상: %s

              이 작업은 현재 PC(호스트 OS)에서 코드를 실제로 실행하거나 라이브 프로세스에 연결합니다.
              • 악성코드 또는 출처가 불확실한 샘플이라면 즉시 '취소'하고 VM/샌드박스에서 실행하세요.
              • 정적 분석(Disassembly, Graph, Pseudocode, 정적 심볼릭 디옵퓨스케이트, 정적 에뮬레이터)은
                대상 바이너리를 실행하지 않으므로 메인 PC에서도 안전합니다.
              %s
              정말로 계속 진행하시겠습니까?""".formatted(actionName, tgt, note);
        Object[] options = {I18n.t("취소 (안전)", "Cancel (Safe)"), I18n.t("위험 이해 · 계속 실행", "I Understand — Proceed")};
        int choice = JOptionPane.showOptionDialog(parent, msg,
            I18n.t("동적 실행 보안 경고 — ", "Dynamic Execution Security Warning — ") + actionName,
            JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE, null, options, options[0]);
        return choice == 1;
    }
}
