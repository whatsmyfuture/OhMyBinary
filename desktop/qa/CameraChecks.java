package omb;

import java.awt.Point;
import java.awt.event.*;
import java.nio.file.Path;

final class CameraChecks {
    private CameraChecks() {}
    static void run(Studio ui, Path file) {
        var canvas = ui.graph.canvas;
        var camera = ui.graph.camera;
        Point p = new Point(20, 150);
        Point q = new Point(120, 150);
        camera.reset();
        var before = camera.world(p);

        // 1. Plain mouse wheel must scroll vertically without changing zoom
        canvas.dispatchEvent(new MouseWheelEvent(canvas, MouseEvent.MOUSE_WHEEL, 1, 0, p.x, p.y,
            0, false, MouseWheelEvent.WHEEL_UNIT_SCROLL, 3, 1));
        var scrolled = camera.world(p);
        if (scrolled.x != before.x || scrolled.y <= before.y || camera.world(q).x - scrolled.x != 100)
            throw new AssertionError("Wheel must scroll vertically without zoom");

        // 2. Ctrl+wheel must zoom centered on the pointer
        canvas.dispatchEvent(new MouseWheelEvent(canvas, MouseEvent.MOUSE_WHEEL, 2, InputEvent.CTRL_DOWN_MASK, p.x, p.y,
            0, false, MouseWheelEvent.WHEEL_UNIT_SCROLL, 3, -1));
        double error = camera.world(p).distance(scrolled);
        double span = camera.world(q).x - scrolled.x;
        if (error > 1e-6 || span >= 100) throw new AssertionError("Pointer moved while Ctrl+wheel zooming");

        // 3. Background drag must pan 1:1 with pointer displacement
        canvas.dispatchEvent(new MouseEvent(canvas, MouseEvent.MOUSE_PRESSED, 3, InputEvent.BUTTON1_DOWN_MASK,
            p.x, p.y, 1, false, MouseEvent.BUTTON1));
        canvas.dispatchEvent(new MouseEvent(canvas, MouseEvent.MOUSE_DRAGGED, 4, InputEvent.BUTTON1_DOWN_MASK,
            q.x, q.y + 50, 0, false, MouseEvent.NOBUTTON));
        canvas.dispatchEvent(new MouseEvent(canvas, MouseEvent.MOUSE_RELEASED, 5, 0, q.x, q.y + 50, 1, false, MouseEvent.BUTTON1));
        if (camera.world(new Point(q.x, q.y + 50)).distance(scrolled) > 1e-6)
            throw new AssertionError("Drag displacement differs from pointer movement");

        camera.fit();
        DesktopTest.capture(ui, file);
        camera.reset();
        if (camera.world(p).distance(before) > 1e-6) throw new AssertionError("Reset failed");
        System.out.printf("PASS wheel scroll %.1f, Ctrl+wheel pointer error %.8f (span %.1f), drag 100 x 50, reset%n",
            scrolled.y - before.y, error, span);
    }
}
