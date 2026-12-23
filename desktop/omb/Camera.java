package omb;

import java.awt.*;
import java.awt.event.*;
import java.awt.geom.Point2D;
import java.util.function.Predicate;
import javax.swing.*;
import static omb.Style.*;

/** Screen = translation + scale * graph. Both drawing and picking use this transform. */
final class Camera extends MouseAdapter {
    private final JComponent canvas;
    private final JLabel percent = text("100%", MONO, ink);
    private double x, y, scale = 1;
    private int width, height;
    private Point press;
    private double startX, startY;
    private boolean moved, fit;
    private Rectangle selection = new Rectangle();
    private Predicate<MouseEvent> allowPan = e -> !e.isShiftDown();

    Camera(JComponent canvas) {
        this.canvas = canvas;
        canvas.addMouseWheelListener(this);
        canvas.addMouseListener(this);
        canvas.addMouseMotionListener(this);
        canvas.addComponentListener(new ComponentAdapter() {
            @Override public void componentResized(ComponentEvent e) {
                if (fit) fit();
                else if (!moved) center();
                else update();
            }
        });
    }

    void setAllowPan(Predicate<MouseEvent> predicate) {
        this.allowPan = predicate == null ? e -> true : predicate;
    }

    JPanel toolbar(Runnable focus, Component... extraControls) {
        var panel = border(0);
        panel.add(text(I18n.t(
            "휠: 세로 스크롤  |  Ctrl+휠: 포인터 중심 확대/축소  |  명령어 드래그: 선택  |  블록 제목: 이동  |  배경: 팬",
            "Wheel: Scroll  |  Ctrl+Wheel: Zoom  |  Drag Text: Select  |  Header: Move  |  Bg: Pan"), BODY, muted));
        var controls = new java.util.ArrayList<Component>();
        for (var c : extraControls) controls.add(c);
        controls.add(button("-", I18n.t("축소", "Zoom Out"), () -> zoom(1 / 1.15)));
        controls.add(percent);
        controls.add(button("+", I18n.t("확대", "Zoom In"), () -> zoom(1.15)));
        controls.add(button(I18n.t("전체 맞춤", "Fit All"), I18n.t("모든 블록 보기", "Fit entire CFG"), this::fit));
        controls.add(button(I18n.t("현재 위치", "Center"), I18n.t("선택한 명령어로 복귀", "Center on selection"), focus));
        controls.add(button("1:1", I18n.t("기본 배율", "Reset Zoom"), this::reset));
        panel.add(row(controls.toArray(Component[]::new)), BorderLayout.EAST);
        pad(panel, 3, 7);
        return panel;
    }

    void arrange(int w, int h, Rectangle r) {
        width = w; height = h;
        selection = r;
        center();
    }

    void center() {
        fit = false;
        moved = false;
        x = canvas.getWidth() / 2.0 - selection.getCenterX() * scale;
        y = canvas.getHeight() * .36 - selection.getCenterY() * scale;
        if (selection.y * scale < canvas.getHeight() * .36) y = 0;
        update();
    }

    void fit() {
        if (width == 0 || height == 0) return;
        fit = true;
        moved = false;
        scale = Math.max(.000001, Math.min(1.35, Math.min((double) canvas.getWidth() / width,
            (double) canvas.getHeight() / height)));
        x = (canvas.getWidth() - width * scale) / 2;
        y = (canvas.getHeight() - height * scale) / 2;
        update();
    }

    void reset() { scale = 1; center(); }

    private void update() {
        x = Math.clamp(x, -width * scale + 24, Math.max(24, canvas.getWidth() - 24));
        y = Math.clamp(y, -height * scale + 24, Math.max(24, canvas.getHeight() - 24));
        percent.setText(scale < .01 ? "<1%" : Math.round(scale * 100) + "%");
        canvas.repaint();
    }

    Point2D.Double world(Point p) { return new Point2D.Double((p.x - x) / scale, (p.y - y) / scale); }
    void transform(Graphics2D g) { g.translate(x, y); g.scale(scale, scale); }
    void zoom(double factor) { zoom(new Point(canvas.getWidth() / 2, canvas.getHeight() / 2), factor); }

    private void zoom(Point p, double factor) {
        var at = world(p);
        scale = Math.clamp(scale * factor, Math.min(.08, scale), 4);
        x = p.x - at.x * scale;
        y = p.y - at.y * scale;
        fit = false;
        moved = true;
        update();
    }

    @Override public void mouseWheelMoved(MouseWheelEvent e) {
        double clicks = e.getPreciseWheelRotation();
        if (e.isControlDown()) {
            zoom(e.getPoint(), Math.pow(1.15, -clicks));
        } else {
            y -= clicks * 54;
            fit = false;
            moved = true;
            update();
        }
        e.consume();
    }

    @Override public void mousePressed(MouseEvent e) {
        if (!SwingUtilities.isLeftMouseButton(e) && !SwingUtilities.isMiddleMouseButton(e)) return;
        canvas.requestFocusInWindow();
        if (SwingUtilities.isLeftMouseButton(e) && !allowPan.test(e)) { press = null; return; }
        press = e.getPoint();
        startX = x;
        startY = y;
    }

    @Override public void mouseDragged(MouseEvent e) {
        if (press == null || press.distance(e.getPoint()) < 3) return;
        moved = true; fit = false;
        canvas.setCursor(Cursor.getPredefinedCursor(Cursor.MOVE_CURSOR));
        x = startX + e.getX() - press.x;
        y = startY + e.getY() - press.y;
        update();
    }

    @Override public void mouseReleased(MouseEvent e) {
        press = null;
        canvas.setCursor(Cursor.getDefaultCursor());
    }
}
