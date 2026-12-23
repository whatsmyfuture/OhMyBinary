package omb;

import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

/**
 * Fast compressed binary project database (.ombdb) for instant snapshot export/import
 * of symbols, comments, bookmarks, locals, formats, struct offsets, signatures, structs,
 * graph block colors, and folded blocks across large binaries.
 */
final class ProjectDb {
    private static final String MAGIC = "OMBDB001";
    private static final long MAX_FILE_BYTES = 64L * 1024 * 1024;
    private static final int MAX_SECTION_ENTRIES = 200_000;
    private static final int MAX_LOCALS_PER_FUNC = 8_192;
    private ProjectDb() {}

    record Stats(int symbols, int comments, int structs, int signatures, int blockTags) {}

    static Stats save(Path dest, Analysis data) throws IOException {
        Path target = dest.toAbsolutePath().normalize();
        Path parent = target.getParent();
        if (parent != null) Files.createDirectories(parent);
        Path temp = Files.createTempFile(parent != null ? parent : Path.of("."), ".ombdb-", ".tmp");
        try {
            Stats stats;
            try (var out = new DataOutputStream(new BufferedOutputStream(new GZIPOutputStream(Files.newOutputStream(temp))))) {
                out.writeUTF(MAGIC);
                out.writeUTF(data.image.hash());
                out.writeUTF(data.image.name());

                var aliases = data.symbols.aliases();
                out.writeInt(aliases.size());
                for (var e : aliases.entrySet()) { out.writeLong(e.getKey()); out.writeUTF(e.getValue()); }

                out.writeInt(data.book.comments.size());
                for (var e : data.book.comments.entrySet()) { out.writeLong(e.getKey()); out.writeUTF(e.getValue()); }

                out.writeInt(data.book.stars.size());
                for (long r : data.book.stars) out.writeLong(r);

                out.writeInt(data.book.formats.size());
                for (var e : data.book.formats.entrySet()) { out.writeLong(e.getKey()); out.writeUTF(e.getValue()); }

                out.writeInt(data.book.structOffsets.size());
                for (var e : data.book.structOffsets.entrySet()) { out.writeLong(e.getKey()); out.writeUTF(e.getValue()); }

                out.writeInt(data.book.signatures.size());
                for (var e : data.book.signatures.entrySet()) { out.writeLong(e.getKey()); out.writeUTF(e.getValue()); }

                out.writeInt(data.book.customStructs.size());
                for (var e : data.book.customStructs.entrySet()) { out.writeUTF(e.getKey()); out.writeUTF(e.getValue()); }

                out.writeInt(data.book.locals.size());
                for (var e : data.book.locals.entrySet()) {
                    out.writeLong(e.getKey());
                    out.writeInt(e.getValue().size());
                    for (var kv : e.getValue().entrySet()) { out.writeUTF(kv.getKey()); out.writeUTF(kv.getValue()); }
                }

                out.writeInt(data.book.blockColors.size());
                for (var e : data.book.blockColors.entrySet()) { out.writeLong(e.getKey()); out.writeUTF(e.getValue()); }

                out.writeInt(data.book.foldedBlocks.size());
                for (long r : data.book.foldedBlocks) out.writeLong(r);

                out.flush();
                stats = new Stats(aliases.size(), data.book.comments.size(), data.book.customStructs.size(),
                    data.book.signatures.size(), data.book.blockColors.size() + data.book.foldedBlocks.size());
            }
            try {
                Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException ex) {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
            }
            return stats;
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    private static int readCount(DataInputStream in, String label, int limit) throws IOException {
        int n = in.readInt();
        if (n < 0 || n > limit) {
            throw new IOException(I18n.t("손상된 .ombdb 파일: 비정상적인 " + label + " 개수 (" + n + ")", "Corrupt .ombdb file: invalid " + label + " count (" + n + ")"));
        }
        return n;
    }

    /**
     * Transactional import: parses, CRC-verifies, and validates the entire database into a staged
     * snapshot BEFORE mutating any state in {@code data}. Any truncation, corruption, hash mismatch,
     * or invalid record leaves {@code data} completely untouched.
     */
    static Stats load(Path src, Analysis data) throws IOException {
        if (!Files.isRegularFile(src)) throw new IOException(I18n.t("프로젝트 DB 파일을 찾을 수 없습니다: ", "Project DB file not found: ") + src);
        long size = Files.size(src);
        if (size <= 0 || size > MAX_FILE_BYTES) {
            throw new IOException(I18n.t("손상되거나 허용 크기(64 MiB)를 초과한 .ombdb 파일입니다.", "Corrupt or oversized (>64 MiB) .ombdb file."));
        }

        Map<Long, String> stagedSymbols = new LinkedHashMap<>();
        Map<Long, String> stagedComments = new LinkedHashMap<>();
        List<Long> stagedStars = new ArrayList<>();
        Map<Long, String> stagedFormats = new LinkedHashMap<>();
        Map<Long, String> stagedStructOffsets = new LinkedHashMap<>();
        Map<Long, String> stagedSignatures = new LinkedHashMap<>();
        Map<String, String> stagedStructs = new LinkedHashMap<>();
        Map<Long, Map<String, String>> stagedLocals = new LinkedHashMap<>();
        Map<Long, String> stagedColors = new LinkedHashMap<>();
        List<Long> stagedFolds = new ArrayList<>();

        try (var in = new DataInputStream(new BufferedInputStream(new GZIPInputStream(Files.newInputStream(src))))) {
            String magic = in.readUTF();
            if (!MAGIC.equals(magic)) throw new IOException(I18n.t("올바른 .ombdb 프로젝트 DB 파일이 아닙니다.", "Not a valid .ombdb project DB file."));
            String hash = in.readUTF();
            String savedName = in.readUTF();
            if (!hash.equals(data.image.hash())) {
                throw new IOException(I18n.t("대상 바이너리 SHA-256 불일치 (DB: ", "Target binary SHA-256 mismatch (DB: ") + savedName + ")");
            }

            int symN = readCount(in, I18n.t("심볼", "symbols"), MAX_SECTION_ENTRIES);
            Set<String> seenSymbolNames = new HashSet<>();
            for (int i = 0; i < symN; i++) {
                long rva = in.readLong();
                String name = in.readUTF();
                if (!name.isBlank()) {
                    if (!name.matches("[A-Za-z_][A-Za-z0-9_:.<>~-]{0,127}"))
                        throw new IOException(I18n.t("손상된 심볼 이름: ", "Corrupt symbol name: ") + name);
                    if (!seenSymbolNames.add(name))
                        throw new IOException(I18n.t("중복된 심볼 이름: ", "Duplicate symbol name: ") + name);
                }
                stagedSymbols.put(rva, name);
            }

            int cmtN = readCount(in, I18n.t("주석", "comments"), MAX_SECTION_ENTRIES);
            for (int i = 0; i < cmtN; i++) {
                long rva = in.readLong();
                String text = in.readUTF();
                if (text.length() > 2000 || text.indexOf('\0') >= 0)
                    throw new IOException(I18n.t("손상된 주석 항목 (RVA ", "Corrupt comment entry (RVA ") + Long.toHexString(rva) + ")");
                stagedComments.put(rva, text);
            }

            int starN = readCount(in, I18n.t("북마크", "bookmarks"), MAX_SECTION_ENTRIES);
            for (int i = 0; i < starN; i++) stagedStars.add(in.readLong());

            int fmtN = readCount(in, I18n.t("표시 형식", "display formats"), MAX_SECTION_ENTRIES);
            for (int i = 0; i < fmtN; i++) {
                long rva = in.readLong();
                String fmt = in.readUTF();
                if (!"char".equals(fmt) && !"dec".equals(fmt) && !fmt.startsWith("enum:"))
                    throw new IOException(I18n.t("알 수 없는 표시 형식: ", "Unknown display format: ") + fmt);
                stagedFormats.put(rva, fmt);
            }

            int soffN = readCount(in, I18n.t("구조체 오프셋", "struct offsets"), MAX_SECTION_ENTRIES);
            for (int i = 0; i < soffN; i++) stagedStructOffsets.put(in.readLong(), in.readUTF());

            int sigN = readCount(in, I18n.t("함수 시그니처", "function signatures"), MAX_SECTION_ENTRIES);
            for (int i = 0; i < sigN; i++) stagedSignatures.put(in.readLong(), in.readUTF());

            int stN = readCount(in, I18n.t("사용자 구조체", "custom structs"), MAX_SECTION_ENTRIES);
            for (int i = 0; i < stN; i++) {
                String n = in.readUTF(), body = in.readUTF();
                if (n.isBlank() || body.isBlank()) throw new IOException(I18n.t("손상된 사용자 구조체 항목", "Corrupt custom struct entry"));
                stagedStructs.put(n, body);
            }

            int locFuncs = readCount(in, I18n.t("지역 변수 함수", "local functions"), MAX_SECTION_ENTRIES);
            for (int i = 0; i < locFuncs; i++) {
                long entry = in.readLong();
                int cnt = readCount(in, I18n.t("지역 변수", "local variables"), MAX_LOCALS_PER_FUNC);
                Map<String, String> fnLocals = new LinkedHashMap<>();
                Set<String> usedNames = new HashSet<>();
                for (int j = 0; j < cnt; j++) {
                    String slot = in.readUTF(), val = in.readUTF();
                    if (!slot.matches("(local|stack)_[0-9a-f]+"))
                        throw new IOException(I18n.t("손상된 지역 변수 슬롯: ", "Corrupt local slot: ") + slot);
                    if (!val.isBlank()) {
                        if (!val.matches("[a-zA-Z_][a-zA-Z0-9_]{0,55}") || val.matches("(local|stack)_.*"))
                            throw new IOException(I18n.t("손상된 지역 변수 이름: ", "Corrupt local name: ") + val);
                        if (!usedNames.add(val))
                            throw new IOException(I18n.t("중복된 지역 변수 이름: ", "Duplicate local name: ") + val);
                    }
                    fnLocals.put(slot, val);
                }
                stagedLocals.put(entry, fnLocals);
            }

            int colN = readCount(in, I18n.t("블록 색상", "block colors"), MAX_SECTION_ENTRIES);
            for (int i = 0; i < colN; i++) stagedColors.put(in.readLong(), in.readUTF());

            int foldN = readCount(in, I18n.t("접힌 블록", "folded blocks"), MAX_SECTION_ENTRIES);
            for (int i = 0; i < foldN; i++) stagedFolds.add(in.readLong());

            // Force GZIPInputStream to consume and verify the trailing CRC32 + ISIZE trailer before commit.
            if (in.read() != -1) {
                throw new IOException(I18n.t("손상된 .ombdb 파일: 예상치 못한 후행 데이터", "Corrupt .ombdb file: unexpected trailing data"));
            }
        } catch (EOFException | UTFDataFormatException | java.util.zip.ZipException ex) {
            throw new IOException(I18n.t("손상되거나 잘린 .ombdb 파일: ", "Corrupt or truncated .ombdb file: ") + ex.getMessage(), ex);
        }

        // Verify symbol rename conflicts against current binary before committing any change.
        Map<Long, String> existingAliases = data.symbols.aliases();
        for (var e : stagedSymbols.entrySet()) {
            String name = e.getValue();
            if (name.isBlank()) continue;
            for (var r : data.image.ranges()) {
                if (r.start() == e.getKey()) continue;
                String effective = stagedSymbols.containsKey(r.start())
                    ? stagedSymbols.get(r.start())
                    : data.symbols.name(r.start());
                if (name.equals(effective)) {
                    throw new IOException(I18n.t("심볼 이름 충돌 (RVA %08X): %s", "Symbol name conflict (RVA %08X): %s").formatted(e.getKey(), name));
                }
            }
        }

        // All checks passed — commit staged snapshot atomically to `data`.
        try {
            for (var e : stagedSymbols.entrySet()) data.symbols.rename(e.getKey(), e.getValue());
        } catch (IllegalArgumentException ex) {
            // Roll back user aliases on any unforeseen rename error
            data.symbols.clearUserNames();
            for (var e : existingAliases.entrySet()) data.symbols.rename(e.getKey(), e.getValue());
            throw new IOException(I18n.t("심볼 적용 실패: ", "Failed to apply symbols: ") + ex.getMessage(), ex);
        }
        for (var e : stagedComments.entrySet()) data.book.comment(e.getKey(), e.getValue());
        data.book.stars.addAll(stagedStars);
        data.book.formats.putAll(stagedFormats);
        data.book.structOffsets.putAll(stagedStructOffsets);
        data.book.signatures.putAll(stagedSignatures);
        for (var e : stagedStructs.entrySet()) {
            data.book.customStructs.put(e.getKey(), e.getValue());
            try { data.types.define(e.getValue()); } catch (IllegalArgumentException ignored) {}
        }
        for (var e : stagedLocals.entrySet()) {
            for (var kv : e.getValue().entrySet()) data.book.local(e.getKey(), kv.getKey(), kv.getValue());
        }
        data.book.blockColors.putAll(stagedColors);
        data.book.foldedBlocks.addAll(stagedFolds);

        return new Stats(stagedSymbols.size(), stagedComments.size(), stagedStructs.size(),
            stagedSignatures.size(), stagedColors.size() + stagedFolds.size());
    }
}
