package omb;

import java.awt.*;
import java.awt.event.*;
import java.awt.geom.Path2D;
import java.util.*;
import java.util.List;
import javax.swing.*;
import static omb.Style.*;

/**
 * Interactive visual 2D Call Graph viewer (Ctrl+Shift+G).
 * Displays Callers (column 0) -> Focused Function (column 1) -> Callees (column 2) -> 2nd-level Callees (column 3).
 * Click any node to highlight its edges; double-click to jump directly to that function.
 */
final class CallGraphPane {
    private record Node(long rva, String label, int col, Rectangle bounds) {}
    private record Edge(int from, int to) {}

    private CallGraphPane() {}

    static void open(Studio ui) {
        if (ui.current == null || ui.data == null) return;
        long rootRva = ui.current.range().start();
        var data = ui.data;

        List<Node> nodes = new ArrayList<>();
        List<Edge> edges = new ArrayList<>();
        Map<Long, Integer> idxMap = new LinkedHashMap<>();

        // Column 1: Center focused function
        int centerIdx = 0;
        nodes.add(new Node(rootRva, data.symbols.name(rootRva), 1, new Rectangle()));
        idxMap.put(rootRva, centerIdx);

        // Column 0: Direct Callers (up to 16)
        List<Long> callers = new ArrayList<>();
        for (var ref : data.incoming.getOrDefault(rootRva, List.of())) {
            if (!ref.kind().equals("call") && !ref.kind().equals("addr") && !ref.kind().equals("ptr")) continue;
            var srcRange = data.image.at(ref.from());
            long callerRva = srcRange != null ? srcRange.start() : ref.from();
            if (callerRva != rootRva && !callers.contains(callerRva)) {
                callers.add(callerRva);
                if (callers.size() >= 16) break;
            }
        }
        for (long cr : callers) {
            int ci = idxMap.computeIfAbsent(cr, r -> {
                nodes.add(new Node(r, data.describe(r), 0, new Rectangle()));
                return nodes.size() - 1;
            });
            edges.add(new Edge(ci, centerIdx));
        }

        // Column 2: Direct Callees (up to 18)
        List<Long> callees = new ArrayList<>();
        for (var ref : data.outgoing.getOrDefault(rootRva, List.of())) {
            if (!ref.kind().equals("call")) continue;
            if (!callees.contains(ref.to())) {
                callees.add(ref.to());
                if (callees.size() >= 18) break;
            }
        }
        for (long ce : callees) {
            int ei = idxMap.computeIfAbsent(ce, r -> {
                nodes.add(new Node(r, data.symbols.name(r), 2, new Rectangle()));
                return nodes.size() - 1;
            });
            edges.add(new Edge(centerIdx, ei));
            // Column 3: 2nd-level Callees (up to 4 per direct callee, total cap 20)
            int subCount = 0;
            for (var sref : data.outgoing.getOrDefault(ce, List.of())) {
                if (!sref.kind().equals("call") || idxMap.size() >= 48) continue;
                int si = idxMap.computeIfAbsent(sref.to(), r -> {
                    nodes.add(new Node(r, data.symbols.name(r), 3, new Rectangle()));
                    return nodes.size() - 1;
                });
                edges.add(new Edge(ei, si));
                if (++subCount >= 4) break;
            }
        }

        // Lay out columns neatly
        int[] colCounts = new int[4];
        for (var n : nodes) colCounts[n.col]++;
        int[] colCur = new int[4];
        int colW = 240, nodeW = 196, nodeH = 44, gapY = 18;
        int maxColH = 0;
        for (int c = 0; c < 4; c++) maxColH = Math.max(maxColH, colCounts[c] * (nodeH + gapY));
        for (int i = 0; i < nodes.size(); i++) {
            var n = nodes.get(i);
            int totalH = colCounts[n.col] * (nodeH + gapY) - gapY;
            int startY = 40 + (maxColH - totalH) / 2;
            int x = 36 + n.col * colW;
            int y = startY + colCur[n.col]++ * (nodeH + gapY);
            n.bounds.setBounds(x, y, nodeW, nodeH);
        }

        var dialog = new JDialog(ui.frame, "Visual Call Graph — " + data.symbols.name(rootRva), false);
        dialog.setSize(1040, 660);
        dialog.setLocationRelativeTo(ui.frame);

        final int[] selected = {centerIdx};
        var canvas = new JPanel() {
            @Override protected void paintComponent(Graphics g0) {
                super.paintComponent(g0);
                var g = (Graphics2D) g0;
                g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
                g.setColor(bg);
                g.fillRect(0, 0, getWidth(), getHeight());

                // Draw column headers
                String[] colTitles = {I18n.t("Callers (호출자)", "Callers"), "Current Function",
                    I18n.t("Callees (호출 대상)", "Callees"), "2nd-Level Callees"};
                g.setFont(BOLD);
                g.setColor(muted);
                for (int c = 0; c < 4; c++) {
                    if (colCounts[c] > 0) g.drawString(colTitles[c], 36 + c * colW, 24);
                }

                // Draw smooth cubic edges
                for (var e : edges) {
                    var a = nodes.get(e.from).bounds;
                    var b = nodes.get(e.to).bounds;
                    boolean hi = e.from == selected[0] || e.to == selected[0];
                    g.setColor(hi ? accent : line);
                    g.setStroke(new BasicStroke(hi ? 2.0f : 1.1f));
                    int x1 = a.x + a.width, y1 = a.y + a.height / 2;
                    int x2 = b.x, y2 = b.y + b.height / 2;
                    int mx = (x1 + x2) / 2;
                    var path = new Path2D.Double();
                    path.moveTo(x1, y1);
                    path.curveTo(mx, y1, mx, y2, x2, y2);
                    g.draw(path);
                    g.fillPolygon(new int[]{x2 - 7, x2 - 7, x2}, new int[]{y2 - 4, y2 + 4, y2}, 3);
                }

                // Draw function cards
                for (int i = 0; i < nodes.size(); i++) {
                    var n = nodes.get(i);
                    var r = n.bounds;
                    boolean isCenter = i == centerIdx;
                    boolean isSel = i == selected[0];
                    g.setColor(isCenter ? tone(0x28384a, 0xdceeff) : isSel ? selectedCol() : surface);
                    g.fillRoundRect(r.x, r.y, r.width, r.height, 8, 8);
                    g.setColor(isCenter ? accent : isSel ? blue : line);
                    g.setStroke(new BasicStroke(isCenter || isSel ? 1.8f : 1.0f));
                    g.drawRoundRect(r.x, r.y, r.width, r.height, 8, 8);

                    g.setFont(MONO.deriveFont(Font.BOLD, 12f));
                    g.setColor(ink);
                    String lbl = n.label.length() > 24 ? n.label.substring(0, 21) + "..." : n.label;
                    g.drawString(lbl, r.x + 10, r.y + 18);
                    g.setFont(MONO.deriveFont(11f));
                    g.setColor(muted);
                    g.drawString("0x%08X".formatted(n.rva), r.x + 10, r.y + 34);
                }
            }
        };
        int prefW = 36 + 4 * colW + 40;
        int prefH = Math.max(540, maxColH + 90);
        canvas.setPreferredSize(new Dimension(prefW, prefH));

        canvas.addMouseListener(new MouseAdapter() {
            @Override public void mouseClicked(MouseEvent e) {
                for (int i = 0; i < nodes.size(); i++) {
                    if (nodes.get(i).bounds.contains(e.getPoint())) {
                        selected[0] = i;
                        canvas.repaint();
                        if (e.getClickCount() == 2) {
                            long target = nodes.get(i).rva;
                            if (data.image.at(target) != null) ui.go(target);
                            else if (data.image.sectionAt(target) != null) ui.gotoData(target);
                            dialog.dispose();
                        }
                        return;
                    }
                }
            }
        });

        var top = border(6);
        top.add(text(I18n.t("노드 클릭: 연결선 강조  ·  더블클릭: 해당 함수로 바로 이동  ·  총 " + nodes.size() + "개 노드 / " + edges.size() + "개 호출선",
            "Click node: highlight edges  ·  Double-click: jump to function  ·  " + nodes.size() + " nodes / " + edges.size() + " call edges"), BODY, muted));
        pad(top, 5, 10);
        var root = border(0);
        root.add(top, BorderLayout.NORTH);
        root.add(scroll(canvas), BorderLayout.CENTER);
        dialog.setContentPane(root);
        dialog.setVisible(true);
    }

    private static Color selectedCol() { return Style.selected; }
}
