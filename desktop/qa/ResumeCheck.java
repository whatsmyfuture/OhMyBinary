package omb;

import java.nio.file.Path;
import javax.swing.SwingUtilities;

/** Run in two independent JVMs with a temporary project root. */
public final class ResumeCheck {
    private ResumeCheck() {}
    public static void main(String[] args) throws Exception {
        System.setProperty("omb.projects",args[1]);
        Analysis data=new Analysis(Image.open(Path.of(args[0])));
        SwingUtilities.invokeAndWait(() -> {
            Style.setup(false);
            var ui=new Studio();
            try {
                ui.frame.setLocation(-5000,0);
                ui.frame.setVisible(true);
                ui.install(data);
                if (args[2].equals("write")) {
                    ui.go(data.symbols.main>=0?data.symbols.main:ui.current.range().start());
                    ui.rename("reviewed_entry");
                    ui.tabs.setSelectedComponent(ui.pseudo.view);
                } else {
                    if (!ui.title.getText().equals("reviewed_entry") ||
                            ui.tabs.getSelectedComponent()!=ui.pseudo.view)
                        throw new AssertionError("Reopened at "+ui.title.getText()+" / "+
                            ui.tabs.getTitleAt(ui.tabs.getSelectedIndex())+" rather than reviewed_entry / Pseudocode");
                    System.out.println("PASS independent JVM restore");
                }
            } finally {
                ui.frame.dispatchEvent(new java.awt.event.WindowEvent(ui.frame,java.awt.event.WindowEvent.WINDOW_CLOSING));
                if (ui.frame.isDisplayable()) throw new AssertionError("Window did not close");
            }
        });
    }
}
