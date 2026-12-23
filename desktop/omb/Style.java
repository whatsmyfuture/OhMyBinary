package omb;

import com.formdev.flatlaf.FlatDarkLaf;
import com.formdev.flatlaf.FlatLightLaf;
import java.awt.*;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.function.IntConsumer;
import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;

final class Style {
    private Style() {}
    static boolean dark;
    static Color bg, surface, surfaceAlt, ink, muted, accent, selected, blue, rose, gold, green, line, highlightBg;
    static final Font BODY = new Font("Malgun Gothic", Font.PLAIN, 13);
    static final Font BOLD = BODY.deriveFont(Font.BOLD);
    static final Font MONO = new Font("Consolas", Font.PLAIN, 14);

    static void setup(boolean night) {
        dark = night;
        if (night) FlatDarkLaf.setup(); else FlatLightLaf.setup();
        bg = tone(0x21242a, 0xedf0f5);
        surface = tone(0x181b20, 0xffffff);
        surfaceAlt = tone(0x1d2026, 0xf7f9fc);
        ink = tone(0xe8ebf0, 0x161a21);
        muted = tone(0x8e99a8, 0x5c687a);
        accent = tone(0x7cc4ff, 0x1452a6);
        selected = tone(0x274466, 0xd4e6ff);
        blue = tone(0x82bfff, 0x1751b0);
        rose = tone(0xf095c8, 0x991f68);
        gold = tone(0xfbc774, 0x9e4b10);
        green = tone(0x7dd49c, 0x147a49);
        line = tone(0x363b44, 0xcbd1da);
        highlightBg = tone(0x4b4226, 0xfff0b3);
        UIManager.put("defaultFont", BODY);
        for (String key : new String[]{"Panel.background", "SplitPane.background", "TabbedPane.background",
                "ScrollPane.background", "Viewport.background", "TextArea.background", "Table.background"})
            UIManager.put(key, surface);
        for (String key : new String[]{"Label.foreground", "Table.foreground", "Button.foreground",
                "TextArea.foreground", "TextField.foreground", "CheckBox.foreground"}) UIManager.put(key, ink);
        Color btnBg = tone(0x262a33, 0xe9edf3);
        Color btnHover = tone(0x313744, 0xdce3ee);
        Color btnPress = tone(0x1e222a, 0xcfd8e6);
        UIManager.put("TableHeader.background", bg);
        UIManager.put("TableHeader.foreground", muted);
        UIManager.put("Component.focusColor", accent);
        UIManager.put("Button.background", btnBg);
        UIManager.put("Button.startBackground", btnBg);
        UIManager.put("Button.endBackground", btnBg);
        UIManager.put("Button.hoverBackground", btnHover);
        UIManager.put("Button.pressedBackground", btnPress);
        UIManager.put("Button.focusedBackground", btnBg);
        UIManager.put("Button.borderColor", line);
        UIManager.put("Button.hoverBorderColor", accent);
        UIManager.put("Button.focusedBorderColor", accent);
        UIManager.put("Button.innerFocusWidth", 0);
        UIManager.put("Button.focusWidth", 0);
        UIManager.put("Button.arc", 6);
        UIManager.put("Button.gradient", null);
        UIManager.put("ToggleButton.background", btnBg);
        UIManager.put("ToggleButton.hoverBackground", btnHover);
        UIManager.put("ToggleButton.pressedBackground", btnPress);
        UIManager.put("ToggleButton.selectedBackground", selected);
        UIManager.put("ToggleButton.selectedForeground", dark ? ink : accent);
        UIManager.put("ToggleButton.borderColor", line);
        UIManager.put("ToggleButton.hoverBorderColor", accent);
        UIManager.put("ToggleButton.innerFocusWidth", 0);
        UIManager.put("ToggleButton.focusWidth", 0);
        UIManager.put("ToggleButton.arc", 6);
        UIManager.put("ToggleButton.gradient", null);
        UIManager.put("Component.arc", 6);
        UIManager.put("TextComponent.arc", 6);
        UIManager.put("TabbedPane.tabHeight", 30);
        UIManager.put("TabbedPane.tabInsets", new Insets(0, 11, 0, 11));
        UIManager.put("TabbedPane.tabSelectionHeight", 2);
        UIManager.put("TabbedPane.showTabSeparators", true);
        UIManager.put("Component.focusWidth", 0);
        UIManager.put("TextField.background", bg);
        UIManager.put("TabbedPane.underlineColor", accent);
        UIManager.put("TabbedPane.selectedBackground", surface);
        UIManager.put("SplitPaneDivider.gripColor", muted);
        UIManager.put("SplitPane.dividerSize", 5);
        UIManager.put("ScrollBar.width", 11);
    }

    static Color tone(int night, int day) { return new Color(dark ? night : day); }
    static JPanel border(int gap) { return new JPanel(new BorderLayout(gap, gap)); }
    static JPanel row(Component... parts) {
        var panel = new JPanel(new FlowLayout(FlowLayout.LEADING, 6, 0));
        panel.setOpaque(false);
        for (var c : parts) panel.add(c);
        return panel;
    }
    static void pad(JComponent item, int v, int h) { item.setBorder(new EmptyBorder(v, h, v, h)); }
    static JLabel text(String value, Font font, Color color) {
        var l = new JLabel(value);
        l.putClientProperty("html.disable", Boolean.TRUE);
        l.setFont(font);
        l.setForeground(color);
        return l;
    }
    static JButton button(String title, String hint, Runnable action) {
        var b = new JButton(title);
        b.setToolTipText(hint);
        b.setFocusPainted(false);
        b.setMargin(new Insets(4, 10, 4, 10));
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        b.addActionListener(e -> action.run());
        return b;
    }
    static JToggleButton toggle(String title, String hint) {
        var b = new JToggleButton(title);
        b.setToolTipText(hint);
        b.setFocusPainted(false);
        b.setMargin(new Insets(4, 10, 4, 10));
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        return b;
    }
    static JButton primary(String title, String hint, Runnable action) {
        var b = button(title, hint, action);
        b.setBackground(accent);
        b.setForeground(dark ? bg : Color.WHITE);
        b.setFont(BOLD);
        return b;
    }
    static JTextField search(String hint, Runnable change) {
        var f = new JTextField();
        f.putClientProperty("JTextField.placeholderText", hint);
        f.setToolTipText(hint);
        f.getDocument().addDocumentListener(new DocumentListener() {
            @Override public void changedUpdate(DocumentEvent e) { change.run(); }
            @Override public void insertUpdate(DocumentEvent e) { change.run(); }
            @Override public void removeUpdate(DocumentEvent e) { change.run(); }
        });
        return f;
    }
    static JScrollPane scroll(Component view) {
        var pane = new JScrollPane(view);
        pane.setBorder(BorderFactory.createEmptyBorder());
        pane.getVerticalScrollBar().setUnitIncrement(22);
        return pane;
    }
    static JSplitPane split(int direction, Component a, Component b, int pos) {
        var s = new JSplitPane(direction, a, b);
        s.setBorder(null);
        s.setContinuousLayout(true);
        s.setDividerLocation(pos);
        s.setResizeWeight(direction == JSplitPane.VERTICAL_SPLIT ? 0.7 : 0);
        return s;
    }
    static void watch(JTable t, IntConsumer select) {
        t.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting() && t.getSelectedRow() >= 0) select.accept(t.getSelectedRow());
        });
    }
    static void jump(JTable t, Runnable action) {
        t.addMouseListener(new MouseAdapter() {
            @Override public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2 && t.rowAtPoint(e.getPoint()) >= 0) action.run();
            }
        });
        t.registerKeyboardAction(e -> action.run(), KeyStroke.getKeyStroke("ENTER"), JComponent.WHEN_FOCUSED);
    }
    static void focus(JTable t, int index) {
        if (index < 0 || index >= t.getRowCount()) return;
        t.setRowSelectionInterval(index, index);
        t.scrollRectToVisible(t.getCellRect(index, 0, true));
    }
    static JTable grid(String[] headers, int[] widths) {
        var t = new JTable(new DefaultTableModel(headers, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        });
        t.setRowHeight(24);
        t.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        t.setShowGrid(false);
        t.setIntercellSpacing(new Dimension(2, 1));
        t.setFont(MONO);
        t.getTableHeader().setReorderingAllowed(false);
        t.getTableHeader().setPreferredSize(new Dimension(0, 26));
        t.setFillsViewportHeight(true);
        for (int i = 0; i < widths.length; i++) {
            var c = t.getColumnModel().getColumn(i);
            c.setPreferredWidth(widths[i]);
            c.setMinWidth(Math.min(44, widths[i]));
        }
        t.setDefaultRenderer(Object.class, new DefaultTableCellRenderer() {
            @Override public Component getTableCellRendererComponent(JTable table, Object value,
                    boolean active, boolean focused, int r, int c) {
                putClientProperty("html.disable", Boolean.TRUE);
                super.getTableCellRendererComponent(table, value, active, false, r, c);
                String mark = table.getColumnCount() == 3 ? String.valueOf(table.getValueAt(r, 1)) : "";
                String str = String.valueOf(value);
                Color fg = switch (mark) {
                    case "+" -> accent; case "-" -> rose; case "~", "!" -> gold;
                    default -> c == 0 ? muted : ink;
                };
                if (table.getColumnCount() == 4) {
                    if (c == 1) fg = muted;
                    if (c == 2) fg = str.startsWith("j") || str.equals("ret") ? gold
                        : str.equals("call") ? rose
                        : (str.equals("cmp") || str.equals("test")) ? green : blue;
                    if (c == 3 && (str.contains("'") || str.contains("; "))) fg = str.contains("'") ? green : ink;
                }
                if (table.getColumnCount() == 2 && c == 0) fg = str.startsWith("gap") ? muted : ink;
                if (table.getColumnName(0).equals("Function")) fg = c == 0 ? (str.startsWith("sub_") ?
                    ink : str.startsWith("gap_") ? muted : str.startsWith("j_") ? rose : blue) : muted;

                // Token click highlight (shared via client property on JTable)
                String hiTok = (String) table.getClientProperty("omb.highlightToken");
                boolean tokenHit = hiTok != null && !hiTok.isEmpty() && c >= 2
                    && str.matches(".*\\b" + java.util.regex.Pattern.quote(hiTok) + "\\b.*");

                setFont(str.chars().anyMatch(ch -> ch > 255) ? BODY : table.getFont());
                setForeground(active ? ink : fg);
                setBackground(active ? selected : (tokenHit ? highlightBg : ((r & 1) == 1 ? surfaceAlt : surface)));
                pad(this, 0, 7);
                setToolTipText(str.length() > 6 ? str : null);
                return this;
            }
        });
        return t;
    }
    static void fill(JTable t, Object[][] rows) {
        Object[] headers = new Object[t.getColumnCount()];
        for (int i = 0; i < headers.length; i++) headers[i] = t.getColumnName(i);
        t.setAutoCreateColumnsFromModel(false);
        ((DefaultTableModel) t.getModel()).setDataVector(rows, headers);
    }
}
