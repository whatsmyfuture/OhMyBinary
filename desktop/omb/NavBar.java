package omb;

import java.awt.*;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.event.MouseMotionAdapter;
import java.util.List;
import java.util.function.LongConsumer;
import javax.swing.*;
import static omb.Style.*;

/**
 * IDA Pro-style clickable Address-Space Navigation Bar (OhMyBinary 1.0.3).
 * Visualizes the full PE/ELF virtual layout (functions, import thunks, packed/high-entropy sections,
 * data, unexplored code) with a live cursor marker and single-click navigation.
 */
@SuppressWarnings("serial")
final class NavBar extends JPanel {
    private transient Analysis data;
    private long minRva = 0, maxRva = 1;
    private long currentRva = -1;
    private final transient LongConsumer onJump;

    NavBar(LongConsumer onJump) {
        this.onJump = onJump;
        setPreferredSize(new Dimension(200, 16));
        setMinimumSize(new Dimension(120, 16));
        setMaximumSize(new Dimension(Integer.MAX_VALUE, 16));
        setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        setOpaque(true);

        var mouse = new MouseAdapter() {
            @Override public void mousePressed(MouseEvent e) { jumpAt(e.getX()); }
            @Override public void mouseDragged(MouseEvent e) { jumpAt(e.getX()); }
        };
        addMouseListener(mouse);
        addMouseMotionListener(mouse);
        addMouseMotionListener(new MouseMotionAdapter() {
            @Override public void mouseMoved(MouseEvent e) { updateTip(e.getX()); }
        });
    }

    void bind(Analysis analysis) {
        this.data = analysis;
        this.currentRva = -1;
        if (analysis == null || analysis.image == null) {
            minRva = 0; maxRva = 1;
            repaint();
            return;
        }
        long lo = Long.MAX_VALUE, hi = 0;
        for (var sec : analysis.image.sections()) {
            long s0 = sec.rva();
            long s1 = s0 + Math.max(sec.virtualSize(), sec.rawSize());
            if (s0 < lo) lo = s0;
            if (s1 > hi) hi = s1;
        }
        for (var r : analysis.image.ranges()) {
            if (r.start() < lo) lo = r.start();
            if (r.end() > hi) hi = r.end();
        }
        minRva = lo == Long.MAX_VALUE ? 0 : lo;
        maxRva = Math.max(minRva + 1, hi);
        repaint();
    }

    void setCurrentRva(long rva) {
        if (this.currentRva != rva) {
            this.currentRva = rva;
            repaint();
        }
    }

    private long rvaAtX(int x) {
        int w = Math.max(1, getWidth());
        double frac = Math.clamp(x / (double) w, 0.0, 1.0);
        return minRva + (long) ((maxRva - minRva) * frac);
    }

    private void jumpAt(int x) {
        if (data == null || data.image == null) return;
        long target = rvaAtX(x);
        var r = data.image.at(target);
        if (r != null) {
            onJump.accept(r.start());
            return;
        }
        // Snap to nearest function if close, otherwise jump to section data
        Image.Range best = null;
        long bestDist = Long.MAX_VALUE;
        for (var cand : data.image.ranges()) {
            if (!cand.isFunction()) continue;
            long d = Math.abs(cand.start() - target);
            if (d < bestDist) { bestDist = d; best = cand; }
        }
        long span = Math.max(1, maxRva - minRva);
        if (best != null && bestDist <= Math.max(64, span / 80)) {
            onJump.accept(best.start());
        } else {
            onJump.accept(target);
        }
    }

    private void updateTip(int x) {
        if (data == null || data.image == null) { setToolTipText(null); return; }
        long rva = rvaAtX(x);
        var sec = data.image.sectionAt(rva);
        String secName = sec != null ? sec.name() : "unmapped";
        var r = data.image.at(rva);
        String who = r != null ? data.symbols.name(r.start()) : (sec != null ? (sec.executable() ? "unexplored code" : "data") : "");
        setToolTipText("%s  |  RVA 0x%08X  |  %s  (%s)".formatted(secName, rva, who, I18n.t("클릭 이동", "Click to jump")));
    }

    @Override protected void paintComponent(Graphics g) {
        var g2 = (Graphics2D) g.create();
        int w = getWidth(), h = getHeight();
        g2.setColor(tone(0x16191f, 0xdde2ea));
        g2.fillRect(0, 0, w, h);
        if (data == null || data.image == null || maxRva <= minRva) {
            g2.dispose();
            return;
        }
        double scale = w / (double) (maxRva - minRva);

        // 1. Paint PE/ELF sections
        for (var sec : data.image.sections()) {
            int x0 = (int) Math.floor((sec.rva() - minRva) * scale);
            int x1 = Math.max(x0 + 1, (int) Math.ceil((sec.rva() + Math.max(sec.virtualSize(), sec.rawSize()) - minRva) * scale));
            Color c;
            if (sec.executable()) {
                c = sec.entropy(data.image.data()) >= 7.2 ? tone(0xb86e1e, 0xd98a2b) : tone(0x9a7530, 0xd1a954);
            } else if (sec.writable()) {
                c = tone(0x4e5563, 0xa8b3c4);
            } else {
                c = tone(0x526350, 0x99b096);
            }
            g2.setColor(c);
            g2.fillRect(x0, 1, Math.max(1, x1 - x0), h - 2);
        }

        // 2. Overlay discovered / unwind functions & IAT thunks
        List<Image.Range> ranges = data.image.ranges();
        Color fnCol = tone(0x3a7bc8, 0x2b6cb0);
        Color thunkCol = tone(0x8e6bd6, 0x7c52c7);
        for (var r : ranges) {
            if (!r.isFunction()) continue;
            int x0 = (int) Math.floor((r.start() - minRva) * scale);
            int x1 = Math.max(x0 + 1, (int) Math.ceil((r.end() - minRva) * scale));
            String nm = data.symbols.name(r.start());
            g2.setColor(nm.startsWith("j_") ? thunkCol : fnCol);
            g2.fillRect(x0, 1, Math.max(1, x1 - x0), h - 2);
        }

        // 3. Current RVA cursor marker
        if (currentRva >= minRva && currentRva <= maxRva) {
            int cx = Math.clamp((int) Math.round((currentRva - minRva) * scale), 1, Math.max(1, w - 2));
            g2.setColor(tone(0xffe066, 0xd62828));
            g2.fillRect(cx - 1, 0, 3, h);
        }

        g2.setColor(line);
        g2.drawLine(0, h - 1, w, h - 1);
        g2.dispose();
    }
}
