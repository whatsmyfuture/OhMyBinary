package omb;

import java.awt.*;
import java.util.List;
import javax.swing.*;
import static omb.Style.*;

/** IDA Local Types (Shift+F1) panel: inspect built-in Windows structs and add/edit custom C structs. */
final class TypesPane {
    final JPanel view = border(4);
    final JTable structList = grid(new String[]{"Struct", "Size", "Fields"}, new int[]{180, 72, 60});
    final JTable fieldList = grid(new String[]{"Offset", "Size", "Type", "Field"}, new int[]{80, 62, 160, 220});
    final JTextArea editor = new JTextArea();
    private final JLabel status = text("", BODY, muted);
    private final Studio ui;
    private List<Types.StructDef> shown = List.of();

    TypesPane(Studio ui) {
        this.ui = ui;
        var bar = border(6);
        bar.add(text(I18n.t("로컬 C 구조체·공용체·TIL (Disassembly/Graph/C에서 'T' 키로 오프셋 적용)",
            "Local C Structs / Unions / TIL (press 'T' to apply struct offsets)"), BODY, muted));
        bar.add(row(
            button(I18n.t("TIL 로드", "Load TIL"), I18n.t("내장 Windows/NT/PE/Network/Crypto 타입 라이브러리(TIL) 불러오기", "Load built-in Win32/NtDll/PE/Network/Crypto Type Library (TIL)"), this::loadTilDialog),
            button(I18n.t(".ombtil 로드", "Load .ombtil"), I18n.t("외부 .ombtil 타입 라이브러리 파일 로드", "Load external .ombtil Type Library file"), this::loadOmbtilFileDialog),
            button(I18n.t("TIL 생성", "Gen .ombtil"), I18n.t(".h 헤더 폴더 또는 .pdb에서 .ombtil 대량 생성", "Bulk-compile a .h header directory or .pdb into .ombtil"), this::generateTilDialog),
            button(I18n.t("STL/Rust 생성", "Gen STL/Rust"), I18n.t("파라미터화 MSVC STL(vector/list/map/string/shared_ptr) 및 Rust(Vec/slice) 구조체 자동 생성", "Generate parameterized MSVC STL (vector/list/map/string/shared_ptr) & Rust (Vec/slice) layouts"), this::generateStlDialog),
            button(I18n.t(".h 헤더 임포트", "Import .h"), I18n.t("C/C++ 헤더 파일(.h/.hpp)에서 struct/union/enum/typedef/#define 일괄 로드", "Import structs/unions/enums/typedefs from C/C++ .h/.hpp"), this::importHeaderDialog),
            button(I18n.t("+ 필드 편집", "+ Field"), I18n.t("선택된 구조체/공용체에 필드 추가 또는 타입 변경", "Add or update a field in the selected struct/union"), this::addFieldDialog),
            button(I18n.t("적용", "Apply"), I18n.t("아래 C struct/union 정의를 파싱해 추가 또는 갱신", "Parse & apply C struct/union definition below"), this::applyEditor),
            button(I18n.t("템플릿", "Template"), I18n.t("새 구조체 작성 템플릿 채우기", "Insert struct template"), this::template),
            status), BorderLayout.EAST);
        pad(bar, 4, 8);
        view.add(bar, BorderLayout.NORTH);

        editor.setFont(MONO);
        editor.setBackground(surface);
        editor.setForeground(ink);
        editor.setTabSize(4);
        pad(editor, 8, 10);
        editor.getDocument().addDocumentListener(new javax.swing.event.DocumentListener() {
            @Override public void insertUpdate(javax.swing.event.DocumentEvent e) { livePreview(); }
            @Override public void removeUpdate(javax.swing.event.DocumentEvent e) { livePreview(); }
            @Override public void changedUpdate(javax.swing.event.DocumentEvent e) { livePreview(); }
        });

        watch(structList, this::selectStruct);
        var right = split(JSplitPane.VERTICAL_SPLIT, scroll(fieldList), scroll(editor), 260);
        view.add(split(JSplitPane.HORIZONTAL_SPLIT, scroll(structList), right, 320));
    }

    private void livePreview() {
        String src = editor.getText();
        if (src == null || src.isBlank()) return;
        try {
            var tmp = new Types();
            if (ui.data != null) tmp.structs.putAll(ui.data.types.structs);
            var def = tmp.define(src);
            fill(fieldList, def.fields().stream().map(f -> new Object[]{
                "+0x%X".formatted(f.offset()), f.size(), f.type(), f.name()
            }).toArray(Object[][]::new));
            status.setText(I18n.t("미리보기 OK: sizeof(", "Preview OK: sizeof(") + def.name() + ") = 0x" + Long.toHexString(def.totalSize()) + " B");
        } catch (IllegalArgumentException ex) {
            status.setText(I18n.t("편집 중... (", "Editing... (") + ex.getMessage() + ")");
        }
    }

    void zoom(int size) {
        editor.setFont(MONO.deriveFont((float) size));
    }

    void refresh() {
        if (ui.data == null) return;
        shown = List.copyOf(ui.data.types.structs.values());
        fill(structList, shown.stream().map(s -> new Object[]{
            s.name(), "0x" + Long.toHexString(s.totalSize()), s.fields().size()
        }).toArray(Object[][]::new));
        if (!shown.isEmpty()) {
            focus(structList, 0);
            selectStruct(0);
        }
    }

    private void selectStruct(int i) {
        if (i < 0 || i >= shown.size()) return;
        var def = shown.get(i);
        fill(fieldList, def.fields().stream().map(f -> new Object[]{
            "+0x%X".formatted(f.offset()), f.size(), f.type(), f.name()
        }).toArray(Object[][]::new));
        editor.setText(def.source());
        editor.setCaretPosition(0);
    }

    private void template() {
        editor.setText("""
            struct MyStruct {
                void* vtable;
                uint32_t flags;
                uint32_t count;
                void* data;
            };""");
        editor.requestFocusInWindow();
    }

    private void importHeaderDialog() {
        if (ui.data == null) return;
        var fc = new JFileChooser();
        fc.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter("C/C++ Header Files (*.h, *.hpp)", "h", "hpp", "hh"));
        if (fc.showOpenDialog(ui.frame) != JFileChooser.APPROVE_OPTION) return;
        try {
            var res = ui.data.types.importHeaderFile(fc.getSelectedFile().toPath());
            for (String nm : res.names()) {
                var sd = ui.data.types.structs.get(nm);
                if (sd != null) ui.data.book.customStructs.put(sd.name(), sd.source());
                var ed = ui.data.types.enums.get(nm);
                if (ed != null) ui.data.book.customEnums.put(ed.name(), ed.source());
            }
            refresh();
            ui.viewRevision++;
            ui.inspector.refreshFormats();
            ui.pseudo.invalidate();
            ui.syncedPseudo.invalidate();
            ui.detail();
            ui.travel.save(true);
            status.setText(I18n.t("헤더 임포트 완료: struct %d · enum %d · typedef %d · #define %d (%s)",
                "Imported header: %d structs · %d enums · %d typedefs · %d defines (%s)").formatted(
                res.structs(), res.enums(), res.typedefs(), res.defines(), fc.getSelectedFile().getName()));
        } catch (java.io.IOException ex) {
            status.setText(I18n.t("헤더 임포트 실패: ", "Header import failed: ") + ex.getMessage());
        }
    }

    private void loadTilDialog() {
        if (ui.data == null) return;
        String[] choices = Types.tilNames().toArray(String[]::new);
        String pick = (String) JOptionPane.showInputDialog(ui.frame,
            I18n.t("불러올 내장 Type Library(TIL) 선택:", "Select built-in Type Library (TIL):"),
            "Load Type Library (TIL)", JOptionPane.PLAIN_MESSAGE, null, choices, "all");
        if (pick == null) return;
        var res = ui.data.types.loadTil(pick);
        for (String nm : res.names()) {
            var sd = ui.data.types.structs.get(nm);
            if (sd != null) ui.data.book.customStructs.put(sd.name(), sd.source());
            var ed = ui.data.types.enums.get(nm);
            if (ed != null) ui.data.book.customEnums.put(ed.name(), ed.source());
        }
        refresh();
        ui.viewRevision++;
        ui.inspector.refreshFormats();
        ui.pseudo.invalidate();
        ui.syncedPseudo.invalidate();
        ui.detail();
        ui.travel.save(true);
        status.setText("TIL [%s]: struct/union %d · enum %d".formatted(pick, res.structs(), res.enums()));
    }

    private void loadOmbtilFileDialog() {
        if (ui.data == null) return;
        var fc = new JFileChooser();
        fc.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter("OhMyBinary Type Library (*.ombtil)", "ombtil"));
        if (fc.showOpenDialog(ui.frame) != JFileChooser.APPROVE_OPTION) return;
        try {
            var p = fc.getSelectedFile().toPath();
            var res = LibPackGenerator.loadTilFile(p, ui.data.types);
            var apis = LibPackGenerator.loadTilApis(p);
            Types.registerApiPrototypes(apis);
            for (String nm : res.names()) {
                var sd = ui.data.types.structs.get(nm);
                if (sd != null) ui.data.book.customStructs.put(sd.name(), sd.source());
                var ed = ui.data.types.enums.get(nm);
                if (ed != null) ui.data.book.customEnums.put(ed.name(), ed.source());
            }
            refresh();
            ui.viewRevision++;
            ui.inspector.refreshFormats();
            ui.pseudo.invalidate();
            ui.syncedPseudo.invalidate();
            ui.detail();
            status.setText(".ombtil loaded: %d structs · %d enums · %d APIs (%s)"
                .formatted(res.structs(), res.enums(), apis.size(), fc.getSelectedFile().getName()));
        } catch (java.io.IOException ex) {
            status.setText(".ombtil load failed: " + ex.getMessage());
        }
    }

    private void generateTilDialog() {
        var inFc = new JFileChooser();
        inFc.setFileSelectionMode(JFileChooser.FILES_AND_DIRECTORIES);
        inFc.setDialogTitle(I18n.t("헤더 파일/폴더 또는 PDB 선택", "Select .h/.hpp Header, Directory, or .pdb"));
        if (inFc.showOpenDialog(ui.frame) != JFileChooser.APPROVE_OPTION) return;
        var outFc = new JFileChooser();
        outFc.setSelectedFile(new java.io.File("custom.ombtil"));
        if (outFc.showSaveDialog(ui.frame) != JFileChooser.APPROVE_OPTION) return;
        try {
            var src = inFc.getSelectedFile().toPath();
            var dst = outFc.getSelectedFile().toPath();
            var res = src.toString().toLowerCase(java.util.Locale.ROOT).endsWith(".pdb")
                ? LibPackGenerator.generateTilFromPdb(src, dst)
                : LibPackGenerator.generateTilFromHeaders(src, dst);
            status.setText("Generated .ombtil: %d structs · %d enums · %d APIs -> %s"
                .formatted(res.structs(), res.enums(), res.apiPrototypes(), dst.getFileName()));
        } catch (java.io.IOException ex) {
            status.setText(".ombtil generation failed: " + ex.getMessage());
        }
    }

    private void generateStlDialog() {
        if (ui.data == null) return;
        String[] kinds = {"std::vector<T>", "std::list<T>", "std::map<K,V>", "std::string (MSVC SSO)", "std::wstring (MSVC SSO)", "std::shared_ptr<T>", "rust::Vec<T> + slice"};
        String pick = (String) JOptionPane.showInputDialog(ui.frame,
            I18n.t("생성할 STL / Rust 컨테이너 레이아웃 선택:", "Select MSVC STL / Rust container layout to instantiate:"),
            "Generate STL / Rust Type", JOptionPane.PLAIN_MESSAGE, null, kinds, kinds[0]);
        if (pick == null) return;
        try {
            Types.StructDef def;
            if (pick.startsWith("std::string")) {
                def = ui.data.types.makeMsvcString();
            } else if (pick.startsWith("std::wstring")) {
                def = ui.data.types.makeMsvcWString();
            } else if (pick.startsWith("std::map")) {
                String kv = JOptionPane.showInputDialog(ui.frame, I18n.t("키,값 C 타입 입력 (예: uint32_t,void*):", "Key,Value C types (e.g. uint32_t,void*):"), "uint32_t,void*");
                if (kv == null || kv.isBlank()) return;
                String[] p = kv.split(",");
                def = ui.data.types.makeMsvcMap(p[0].trim(), p.length > 1 ? p[1].trim() : "void*", null);
            } else {
                String elem = JOptionPane.showInputDialog(ui.frame, I18n.t("원소 C 타입 입력 (예: uint64_t, void*, std_wstring):", "Element C type (e.g. uint64_t, void*, std_wstring):"), "uint64_t");
                if (elem == null || elem.isBlank()) return;
                if (pick.startsWith("std::vector")) def = ui.data.types.makeMsvcVector(elem.trim(), null);
                else if (pick.startsWith("std::list")) def = ui.data.types.makeMsvcList(elem.trim(), null);
                else if (pick.startsWith("std::shared_ptr")) def = ui.data.types.makeMsvcSharedPtr(elem.trim(), null);
                else def = ui.data.types.makeRustVec(elem.trim(), null);
            }
            ui.data.book.customStructs.put(def.name(), def.source());
            refresh();
            ui.viewRevision++;
            ui.pseudo.invalidate();
            ui.syncedPseudo.invalidate();
            ui.detail();
            ui.travel.save(true);
            status.setText("Generated " + def.name() + " (sizeof=0x" + Long.toHexString(def.totalSize()) + " B)");
        } catch (IllegalArgumentException ex) {
            status.setText("Error: " + ex.getMessage());
        }
    }

    private void addFieldDialog() {
        if (ui.data == null) return;
        int row = structList.getSelectedRow();
        if (row < 0 || row >= shown.size()) { status.setText(I18n.t("먼저 구조체를 선택하세요.", "Select a struct first.")); return; }
        String sname = shown.get(row).name();
        String spec = JOptionPane.showInputDialog(ui.frame,
            I18n.t(sname + "에 추가/수정할 필드 입력 (예: uint32_t flags 또는 void* next):",
                "Add/update field in " + sname + " (e.g. uint32_t flags or void* next):"));
        if (spec == null || spec.isBlank()) return;
        String clean = spec.strip().replaceAll(";$", "").trim();
        int sp = clean.lastIndexOf(' ');
        if (sp <= 0) { status.setText(I18n.t("타입과 필드명을 공백으로 구분하세요.", "Separate type and field name with a space.")); return; }
        try {
            var def = ui.data.types.addOrUpdateField(sname, clean.substring(0, sp), clean.substring(sp + 1));
            ui.data.book.customStructs.put(def.name(), def.source());
            refresh();
            ui.viewRevision++;
            ui.pseudo.invalidate();
            ui.syncedPseudo.invalidate();
            ui.detail();
            ui.travel.save(true);
            status.setText("Updated " + def.name() + " (0x" + Long.toHexString(def.totalSize()) + " B)");
        } catch (IllegalArgumentException ex) {
            status.setText("Error: " + ex.getMessage());
        }
    }

    private void applyEditor() {
        if (ui.data == null) return;
        try {
            var def = ui.data.types.define(editor.getText());
            ui.data.book.customStructs.put(def.name(), def.source());
            refresh();
            ui.viewRevision++;
            ui.inspector.refreshFormats();
            ui.pseudo.invalidate();
            ui.detail();
            ui.travel.save(true);
            status.setText(I18n.t("적용됨: ", "Applied: ") + def.name() + " (0x" + Long.toHexString(def.totalSize()) + " B)");
        } catch (IllegalArgumentException ex) {
            status.setText(I18n.t("오류: ", "Error: ") + ex.getMessage());
        }
    }
}
