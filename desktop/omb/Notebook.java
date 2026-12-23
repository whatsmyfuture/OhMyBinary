package omb;

import java.io.*;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** One local notebook per file content, never written beside or into the input. */
final class Notebook {
    record Position(long rva, int tab) {}
    final Map<Long, String> comments = new TreeMap<>();
    final Set<Long> stars = new TreeSet<>();
    final Map<Long, Map<String, String>> locals = new TreeMap<>();
    final Map<Long, Map<String, String>> localTypes = new TreeMap<>();
    final Map<Long, String> formats = new TreeMap<>();
    final Map<Long, String> structOffsets = new TreeMap<>();
    final Map<Long, String> signatures = new TreeMap<>();
    final Map<Long, String> callSignatures = new TreeMap<>();
    final Map<String, String> customStructs = new LinkedHashMap<>();
    final Map<String, String> customEnums = new LinkedHashMap<>();
    final Map<Long, String> blockColors = new TreeMap<>();
    final Set<Long> foldedBlocks = new TreeSet<>();
    final Map<Long, String> dataDefs = new TreeMap<>();
    private final Path file;
    private final Symbols names;
    private byte[] baseline;
    private String blocked;
    Position last;

    Notebook(Image image, Symbols names) {
        this.names = names;
        String root = System.getProperty("omb.projects",
            Path.of(System.getProperty("user.home"), ".ohmybinary", "projects").toString());
        file = root.isBlank() || !image.hash().matches("[a-f0-9]{64}") ||
            image.ranges().getFirst().origin() == Image.Origin.EXAMPLE ? null :
            Path.of(root, image.hash() + ".properties");
        if (file == null) return;
        try {
            baseline = read();
            if (baseline != null) restore(image);
        } catch (IOException | IllegalArgumentException ex) {
            blocked = I18n.t("저장본 읽기 실패 · 원본 보존: ", "Failed to read saved notes (original preserved): ") + ex.getMessage();
            comments.clear(); stars.clear(); locals.clear(); localTypes.clear(); formats.clear();
            structOffsets.clear(); signatures.clear(); callSignatures.clear(); customStructs.clear(); customEnums.clear();
            blockColors.clear(); foldedBlocks.clear(); dataDefs.clear(); last = null;
            names.clearUserNames();
        }
    }

    String problem() { return blocked; }
    boolean persistent() { return file != null; }

    Map<String, String> localsFor(long entry) {
        return locals.getOrDefault(entry, Map.of());
    }

    Map<String, String> localTypesFor(long entry) {
        return localTypes.getOrDefault(entry, Map.of());
    }

    void localType(long entry, String slot, String cType) {
        if (!slot.matches("(local|stack)_[0-9a-f]+")) throw new IllegalArgumentException(I18n.t("잘못된 스택 위치", "Invalid stack slot"));
        var map = localTypes.computeIfAbsent(entry, k -> new TreeMap<>());
        if (cType == null || cType.isBlank()) { map.remove(slot); return; }
        String clean = cType.strip();
        if (clean.length() > 64 || clean.indexOf('\0') >= 0 || clean.indexOf(';') >= 0)
            throw new IllegalArgumentException(I18n.t("잘못된 C 타입 표기입니다.", "Invalid C type syntax."));
        map.put(slot, clean);
    }

    String toggleFormat(long rva, String targetMode) {
        String cur = formats.get(rva);
        if (targetMode.equals(cur)) {
            formats.remove(rva);
            return null;
        }
        formats.put(rva, targetMode);
        return targetMode;
    }

    private byte[] read() throws IOException {
        if (Files.notExists(file)) return null;
        if (Files.size(file) > 4_194_304) throw new IOException(I18n.t("노트 용량 제한 4 MiB", "Notebook size limit is 4 MiB"));
        return Files.readAllBytes(file);
    }

    private void restore(Image image) throws IOException {
        var props = new Properties();
        props.load(new StringReader(new String(baseline, StandardCharsets.UTF_8)));
        String ver = props.getProperty("version");
        boolean compatVersion = "1".equals(ver) || "1.0".equals(ver) || "0.9".equals(ver);
        if (!compatVersion || !image.hash().equals(props.getProperty("sha256")))
            throw new IOException(I18n.t("파일 식별자 또는 버전 불일치", "Notebook hash or version mismatch"));
        for (String key : props.stringPropertyNames()) {
            String[] parts = key.split("\\.", 3);
            if (parts.length < 2) continue;
            String value = props.getProperty(key);
            if ("struct".equals(parts[0])) {
                customStructs.put(parts[1], value);
                continue;
            }
            if ("enum".equals(parts[0])) {
                customEnums.put(parts[1], value);
                continue;
            }
            long rva = Long.parseLong(parts[1], 16);
            if ("ddef".equals(parts[0])) {
                if (image.sectionAt(rva) == null) throw new IOException(I18n.t("잘못된 데이터 정의 주소", "Invalid data definition address"));
                dataDefs.put(rva, value);
                continue;
            }
            var region = image.at(rva);
            if (region == null) throw new IOException(I18n.t("잘못된 노트 주소", "Invalid note address"));
            switch (parts[0]) {
                case "name" -> {
                    if (region.start() != rva) throw new IOException(I18n.t("잘못된 함수 시작 주소", "Invalid function start address"));
                    names.rename(rva, value);
                }
                case "note" -> comment(rva, value);
                case "star" -> stars.add(rva);
                case "fmt" -> {
                    if ("char".equals(value) || "dec".equals(value) || value.startsWith("enum:")) formats.put(rva, value);
                }
                case "soff" -> structOffsets.put(rva, value);
                case "sig" -> signatures.put(rva, value);
                case "csig" -> callSignatures.put(rva, value);
                case "bcol" -> blockColors.put(rva, value);
                case "bfold" -> foldedBlocks.add(rva);
                case "local" -> {
                    if (parts.length != 3) throw new IOException(I18n.t("지역 변수 키 오류", "Invalid local variable key"));
                    local(rva, parts[2], value);
                }
                case "ltype" -> {
                    if (parts.length != 3) throw new IOException(I18n.t("지역 변수 타입 키 오류", "Invalid local type key"));
                    localType(rva, parts[2], value);
                }
                case "last" -> {
                    int tab = Integer.parseInt(value);
                    if (tab < 0 || tab > 15) throw new IOException(I18n.t("알 수 없는 탭", "Unknown tab index"));
                    last = new Position(rva, tab);
                }
                default -> throw new IOException(I18n.t("지원하지 않는 노트 항목", "Unsupported notebook entry"));
            }
        }
    }

    void comment(long at, String text) {
        if (text.length() > 2000 || text.indexOf('\0') >= 0)
            throw new IllegalArgumentException(I18n.t("주석은 2,000자 이내로 입력하세요.", "Comment must be <= 2,000 characters."));
        if (text.isBlank()) comments.remove(at);
        else comments.put(at, text.strip());
    }

    void local(long entry, String slot, String value) {
        if (!slot.matches("(local|stack)_[0-9a-f]+")) throw new IllegalArgumentException(I18n.t("잘못된 스택 위치", "Invalid stack slot"));
        var map = locals.computeIfAbsent(entry, k -> new TreeMap<>());
        if (value.isBlank()) { map.remove(slot); return; }
        if (!value.matches("[a-zA-Z_][a-zA-Z0-9_]{0,55}") || value.matches("(local|stack)_.*"))
            throw new IllegalArgumentException(I18n.t("지역 변수 이름은 영문 식별자로 입력하세요.", "Local variable name must be a valid ASCII identifier."));
        if (map.containsValue(value) && !value.equals(map.get(slot)))
            throw new IllegalArgumentException(I18n.t("다른 스택 위치에 이미 쓰인 이름입니다.", "Name is already assigned to another stack slot."));
        map.put(slot, value);
    }

    private static String key(String kind, long at) { return kind + "." + Long.toHexString(at); }

    void save(Position pos) throws IOException {
        if (file == null) return;
        if (blocked != null) throw new IOException(blocked);
        Properties p = new Properties();
        p.setProperty("version", "1");
        p.setProperty("sha256", file.getFileName().toString().substring(0, 64));
        p.setProperty(key("last", pos.rva()), Integer.toString(pos.tab()));
        names.aliases().forEach((a, s) -> p.setProperty(key("name", a), s));
        comments.forEach((a, s) -> p.setProperty(key("note", a), s));
        stars.forEach(a -> p.setProperty(key("star", a), "1"));
        formats.forEach((a, s) -> p.setProperty(key("fmt", a), s));
        structOffsets.forEach((a, s) -> p.setProperty(key("soff", a), s));
        signatures.forEach((a, s) -> p.setProperty(key("sig", a), s));
        callSignatures.forEach((a, s) -> p.setProperty(key("csig", a), s));
        blockColors.forEach((a, s) -> p.setProperty(key("bcol", a), s));
        foldedBlocks.forEach(a -> p.setProperty(key("bfold", a), "1"));
        dataDefs.forEach((a, s) -> p.setProperty(key("ddef", a), s));
        customStructs.forEach((n, s) -> p.setProperty("struct." + n, s));
        customEnums.forEach((n, s) -> p.setProperty("enum." + n, s));
        locals.forEach((a, m) -> m.forEach((k, v) -> p.setProperty(key("local", a) + "." + k, v)));
        localTypes.forEach((a, m) -> m.forEach((k, v) -> p.setProperty(key("ltype", a) + "." + k, v)));
        StringWriter out = new StringWriter();
        p.store(out, "OhMyBinary");
        byte[] next = out.toString().getBytes(StandardCharsets.UTF_8);
        if (next.length > 4_194_304) throw new IOException(I18n.t("노트 용량 제한 4 MiB", "Notebook size limit is 4 MiB"));
        Path dir = Files.createDirectories(file.getParent());
        try (var channel = FileChannel.open(dir.resolve(file.getFileName() + ".lock"),
                StandardOpenOption.CREATE, StandardOpenOption.WRITE);
             var lock = channel.tryLock()) {
            if (lock == null || !Arrays.equals(read(), baseline))
                throw new IOException(I18n.t("다른 창에서 노트 변경 중 · 덮어쓰지 않았습니다.", "Notes modified by another window — skipped overwrite."));
            Path temp = Files.createTempFile(dir, "omb-", ".tmp");
            try {
                Files.write(temp, next);
                try {
                    Files.move(temp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                } catch (AtomicMoveNotSupportedException ex) {
                    Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING);
                }
                baseline = next;
                last = pos;
            } finally { Files.deleteIfExists(temp); }
        } catch (java.nio.channels.OverlappingFileLockException e) {
            throw new IOException(I18n.t("다른 창에서 저장 중입니다.", "Another window is currently saving."), e);
        }
    }
}
