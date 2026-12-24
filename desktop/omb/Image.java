package omb;

import com.github.icedland.iced.x86.FlowControl;
import com.github.icedland.iced.x86.OpKind;
import com.github.icedland.iced.x86.dec.ByteArrayCodeReader;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;

/** Read-only file-backed PE32/PE32+, ELF32/ELF64, Mach-O 64/Universal, or Raw Binary / Shellcode image. */
record Image(String name, byte[] data, long base, long entry, String hash, List<Range> ranges,
             int bits, List<SectionInfo> sections, Format format, Isa isa, Map<Long, String> elfSymbols,
             Map<Long, String> elfImports) {
    enum Format { PE, ELF, MACHO, RAW }
    enum Isa { X86, ARM64 }
    enum Origin { UNWIND, DISCOVERED, GAP, EXAMPLE }
    record SehScope(long funcRva, long beginRva, long endRva, long handlerRva, long jumpTargetRva, boolean isFinally) {}

    record Range(long start, int offset, int size, Origin origin) {
        long end() { return start + size; }
        boolean contains(long address) { return address >= start && address < end(); }
        boolean isFunction() { return origin == Origin.UNWIND || origin == Origin.DISCOVERED; }
        String label() {
            return switch (origin) {
                case EXAMPLE -> "xor_demo";
                case UNWIND, DISCOVERED -> "sub_%08X".formatted(start);
                case GAP -> "gap_%08X".formatted(start);
            };
        }
    }

    record SectionInfo(String name, long rva, int rawOffset, int rawSize, long virtualSize, int characteristics) {
        boolean executable() { return (characteristics & 0x20000000) != 0; }
        boolean readable() { return (characteristics & 0x40000000) != 0; }
        boolean writable() { return (characteristics & 0x80000000) != 0; }
        int mappedSize() { return virtualSize > 0 ? (int) Math.min(rawSize, virtualSize) : rawSize; }
        long virtualEnd() { return rva + Math.max(virtualSize, rawSize); }
        boolean covers(long from, long to) { return from >= rva && to > from && to <= rva + mappedSize(); }
        boolean coversRaw(long from, long to) { return from >= rva && to > from && to <= rva + rawSize; }
        int raw(long from) { return rawOffset + (int) (from - rva); }
        String perms() {
            return (readable() ? "R" : "-") + (writable() ? "W" : "-") + (executable() ? "X" : "-");
        }
        double entropy(byte[] data) {
            int len = Math.min(rawSize, Math.max(0, data.length - rawOffset));
            if (len <= 0) return 0.0;
            int[] freq = new int[256];
            for (int i = 0; i < len; i++) freq[data[rawOffset + i] & 0xff]++;
            double e = 0.0;
            for (int c : freq) {
                if (c == 0) continue;
                double p = (double) c / len;
                e -= p * (Math.log(p) / Math.log(2.0));
            }
            return e;
        }
    }

    Image(String name, byte[] data, long base, long entry, String hash, List<Range> ranges) {
        this(name, data, base, entry, hash, ranges, 64, List.of(), Format.PE, Isa.X86, Map.of(), Map.of());
    }

    Image(String name, byte[] data, long base, long entry, String hash, List<Range> ranges,
          int bits, List<SectionInfo> sections) {
        this(name, data, base, entry, hash, ranges, bits, sections, Format.PE, Isa.X86, Map.of(), Map.of());
    }

    Image(String name, byte[] data, long base, long entry, String hash, List<Range> ranges,
          int bits, List<SectionInfo> sections, Format format, Isa isa, Map<Long, String> elfSymbols) {
        this(name, data, base, entry, hash, ranges, bits, sections, format, isa, elfSymbols, Map.of());
    }

    Range at(long rva) {
        int low = 0, high = ranges.size();
        while (low < high) {
            int m = (low + high) >>> 1;
            Range r = ranges.get(m);
            if (r.contains(rva)) return r;
            if (rva < r.start) high = m;
            else low = m + 1;
        }
        return null;
    }

    SectionInfo sectionAt(long rva) {
        for (var s : sections) {
            if (rva >= s.rva && rva < s.virtualEnd()) return s;
        }
        return null;
    }

    int rawOffset(long rva, int size) {
        if (rva < 0 || size <= 0) return -1;
        for (var s : sections) {
            if (s.coversRaw(rva, rva + size)) {
                int pos = s.raw(rva);
                if (pos >= 0 && pos + size <= data.length) return pos;
            }
        }
        return -1;
    }

    /** Extract a printable ASCII or UTF-16LE preview at a file-backed data RVA, or null if not a string. */
    String stringPreview(long rva, int maxChars) {
        var sec = sectionAt(rva);
        if (sec == null || (format != Format.RAW && sec.executable())) return null;
        int off = rawOffset(rva, 1);
        if (off < 0) return null;
        int endLimit = Math.min(data.length, sec.rawOffset + sec.rawSize);
        // Check UTF-16LE first if second byte is 0 and first is printable ASCII.
        if (off + 4 <= endLimit && isPrintableAscii(data[off]) && data[off + 1] == 0
                && isPrintableAscii(data[off + 2]) && data[off + 3] == 0) {
            var sb = new StringBuilder();
            int p = off;
            while (p + 2 <= endLimit && sb.length() < maxChars) {
                int lo = data[p] & 0xff, hi = data[p + 1] & 0xff;
                if (lo == 0 && hi == 0) break;
                if (hi != 0 || !isStringChar(lo)) break;
                appendEscaped(sb, (char) lo);
                p += 2;
            }
            if (sb.length() >= 3) return "L\"" + sb + "\"";
        }
        // Check ASCII/UTF-8 printable run.
        var sb = new StringBuilder();
        int p = off;
        while (p < endLimit && sb.length() < maxChars) {
            int b = data[p] & 0xff;
            if (b == 0) break;
            if (!isStringChar(b)) break;
            appendEscaped(sb, (char) b);
            p++;
        }
        return sb.length() >= 3 ? "\"" + sb + "\"" : null;
    }

    /** Extract an exact-length printable string slice (e.g. Rust `&str` `(ptr, len)` without null terminators). */
    String stringSlice(long rva, int exactLen) {
        if (exactLen <= 0 || exactLen > 256) return null;
        var sec = sectionAt(rva);
        if (sec == null || (format != Format.RAW && sec.executable())) return null;
        int off = rawOffset(rva, exactLen);
        if (off < 0) return null;
        var sb = new StringBuilder(exactLen + 8);
        for (int i = 0; i < exactLen; i++) {
            int b = data[off + i] & 0xff;
            if (!isStringChar(b)) return null;
            appendEscaped(sb, (char) b);
        }
        return "\"" + sb + "\"";
    }

    private static boolean isPrintableAscii(byte b) { return b >= 32 && b < 127; }
    private static boolean isStringChar(int b) { return (b >= 32 && b < 127) || b == '\r' || b == '\n' || b == '\t'; }
    private static void appendEscaped(StringBuilder sb, char c) {
        switch (c) {
            case '\r' -> sb.append("\\r");
            case '\n' -> sb.append("\\n");
            case '\t' -> sb.append("\\t");
            case '"' -> sb.append("\\\"");
            case '\\' -> sb.append("\\\\");
            default -> sb.append(c);
        }
    }

    static Image example() {
        byte[] bytes = HexFormat.of().parseHex(Main.DEMO);
        return new Image("XOR demo", bytes, 0, 0, digest(bytes),
            List.of(new Range(0, 0, bytes.length, Origin.EXAMPLE)), 64,
            List.of(new SectionInfo(".text", 0, 0, bytes.length, bytes.length, 0x60000020)));
    }

    private static String digest(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException e) { throw new AssertionError(e); }
    }

    static Image open(Path path) throws IOException {
        byte[] bytes = readBoundedBytes(path);
        return parse(path.getFileName().toString(), bytes);
    }

    /** Open a headerless raw binary / shellcode / memory dump with explicit base address, bit width, ISA, and entry offset (-1 = auto). */
    static Image openRaw(Path path, long base, int bits, Isa isa, long entry) throws IOException {
        byte[] bytes = readBoundedBytes(path);
        return parseRaw(path.getFileName().toString(), bytes, base, bits, isa, entry);
    }

    private static byte[] readBoundedBytes(Path path) throws IOException {
        int limit = 1024 * 1024 * 1024;
        if (!Files.isRegularFile(path) || Files.size(path) > limit)
            throw new IOException(I18n.t("1 GiB 이하의 일반 파일을 선택하세요.", "Select a regular file up to 1 GiB."));
        try (var stream = Files.newInputStream(path)) {
            byte[] bytes = stream.readNBytes(limit + 1);
            if (bytes.length > limit) throw new IOException(I18n.t("파일 크기 제한 초과", "File exceeds maximum size limit."));
            return bytes;
        }
    }

    static long detectRawEntry(Path path, int bits, Isa isa) {
        try {
            byte[] data = readBoundedBytes(path);
            return detectRawEntry(data, bits, isa);
        } catch (IOException ex) {
            return 0L;
        }
    }

    static long detectRawEntry(byte[] data, int bits, Isa isa) {
        if (data.length == 0) return 0L;
        if (isa == Isa.ARM64) {
            for (int off = 0; off + 4 <= data.length; off += 4) {
                int w = ByteBuffer.wrap(data, off, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
                if (w != 0 && w != -1) return off;
            }
            return 0L;
        }
        // Prefer first strong prologue, then first plausible non-zero code offset
        TreeSet<Long> seeds = new TreeSet<>();
        collectRawPrologueSeeds(data, bits, 0L, seeds, 16);
        if (!seeds.isEmpty()) return seeds.first();
        for (int off = 0; off < data.length; off++) {
            int b = data[off] & 0xff;
            if (b != 0x00 && b != 0xCC && b != 0x90 && isPlausibleX86Code(data, bits, 0L, off, 6)) return off;
        }
        return 0L;
    }

    /** Parse a raw flat binary / shellcode / stripped memory dump into a full OhMyBinary Image with function discovery. */
    static Image parseRaw(String name, byte[] data, long base, int bits, Isa isa, long entry) throws IOException {
        require(data != null && data.length > 0, I18n.t("빈 바이너리 파일입니다.", "Binary file is empty."));
        int actualBits = isa == Isa.ARM64 ? 64 : (bits == 32 ? 32 : 64);
        long resolvedEntry = (entry >= 0 && entry < data.length) ? entry : detectRawEntry(data, actualBits, isa);
        var sec = new SectionInfo(".raw", 0L, 0, data.length, data.length, 0xE0000020);
        List<SectionInfo> sections = List.of(sec);
        List<Range> ranges = new ArrayList<>();

        if (isa == Isa.X86) {
            TreeSet<Long> seeds = new TreeSet<>();
            if (resolvedEntry >= 0 && resolvedEntry < data.length && (data[(int) resolvedEntry] & 0xff) != 0) {
                seeds.add(resolvedEntry);
            }
            collectRawPrologueSeeds(data, actualBits, base, seeds, 1024);
            collectRawCallSeeds(data, actualBits, base, seeds, 1024);
            NavigableMap<Long, Long> discovered = discoverInSection(data, actualBits, base, sec, sections, List.of(), seeds);
            long cursor = 0;
            for (var e : discovered.entrySet()) {
                long a = e.getKey(), z = e.getValue();
                if (a < cursor) continue;
                gap(ranges, sec, cursor, a);
                ranges.add(new Range(a, (int) a, (int) (z - a), Origin.DISCOVERED));
                cursor = z;
            }
            gap(ranges, sec, cursor, data.length);
        } else {
            // ARM64 raw binary: detect standard STP/SUB-SP prologues (4-byte aligned) + chunk remaining gaps
            List<Long> starts = new ArrayList<>();
            long alignedEntry = resolvedEntry & ~3L;
            if (alignedEntry < data.length) starts.add(alignedEntry);
            var bb = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
            for (int off = 0; off + 4 <= data.length && starts.size() < 2048; off += 4) {
                int insn = bb.getInt(off);
                boolean isStpFpLr = (insn & 0xFFC07FFF) == 0xA9807BFD || (insn & 0xFFC07FFF) == 0xA9007BFD;
                boolean isSubSp = (insn & 0xFF0003FF) == 0xD10003FF;
                if ((isStpFpLr || isSubSp) && !starts.contains((long) off)) starts.add((long) off);
            }
            Collections.sort(starts);
            long cursor = 0;
            for (int i = 0; i < starts.size(); i++) {
                long a = starts.get(i);
                long z = (i + 1 < starts.size()) ? Math.min(starts.get(i + 1), a + 64 * 1024) : Math.min(data.length, a + 64 * 1024);
                if (a < cursor || z <= a) continue;
                gap(ranges, sec, cursor, a);
                ranges.add(new Range(a, (int) a, (int) (z - a), Origin.DISCOVERED));
                cursor = z;
            }
            gap(ranges, sec, cursor, data.length);
        }
        if (ranges.isEmpty()) ranges.add(new Range(0, 0, data.length, Origin.GAP));
        return new Image(name, data, base, resolvedEntry, digest(data), List.copyOf(ranges),
            actualBits, sections, Format.RAW, isa, Map.of());
    }

    private static boolean isPlausibleX86Code(byte[] data, int bits, long base, int off, int minInsns) {
        if (off < 0 || off >= data.length) return false;
        int first = data[off] & 0xff;
        if (first == 0x00 || first == 0xCC || first == 0xFF) return false;
        int avail = Math.min(96, data.length - off);
        var dec = new com.github.icedland.iced.x86.dec.Decoder(bits, new ByteArrayCodeReader(data, off, avail), base + off);
        int valid = 0, pos = off;
        for (int i = 0; i < Math.max(minInsns, 8) && pos < data.length; i++) {
            var ins = dec.decode();
            int len = ins.getLength();
            if (ins.isInvalid() || len <= 0 || pos + len > data.length) return false;
            // Reject `add [rax], al` zero-padding slides (`00 00`)
            if (len == 2 && (data[pos] & 0xff) == 0 && (data[pos + 1] & 0xff) == 0) return false;
            int mn = ins.getMnemonic();
            if (mn == com.github.icedland.iced.x86.Mnemonic.IN || mn == com.github.icedland.iced.x86.Mnemonic.OUT
                    || mn == com.github.icedland.iced.x86.Mnemonic.HLT || mn == com.github.icedland.iced.x86.Mnemonic.IRET
                    || mn == com.github.icedland.iced.x86.Mnemonic.CLI || mn == com.github.icedland.iced.x86.Mnemonic.STI
                    || mn == com.github.icedland.iced.x86.Mnemonic.BOUND || mn == com.github.icedland.iced.x86.Mnemonic.AAA
                    || mn == com.github.icedland.iced.x86.Mnemonic.AAS || mn == com.github.icedland.iced.x86.Mnemonic.DAA
                    || mn == com.github.icedland.iced.x86.Mnemonic.DAS
                    || mn == com.github.icedland.iced.x86.Mnemonic.INT1 || mn == com.github.icedland.iced.x86.Mnemonic.INSB
                    || mn == com.github.icedland.iced.x86.Mnemonic.OUTSB || mn == com.github.icedland.iced.x86.Mnemonic.WAIT) {
                return false;
            }
            valid++;
            pos += len;
            int fc = ins.getFlowControl();
            if (fc == FlowControl.RETURN || fc == FlowControl.UNCONDITIONAL_BRANCH) return valid >= 2;
        }
        return valid >= minInsns;
    }

    private static void collectRawPrologueSeeds(byte[] data, int bits, long base, Set<Long> seeds, int cap) {
        int limit = Math.min(data.length, 4 * 1024 * 1024);
        for (int i = 0; i + 6 <= limit && seeds.size() < cap; i++) {
            int b0 = data[i] & 0xff, b1 = data[i + 1] & 0xff, b2 = data[i + 2] & 0xff, b3 = data[i + 3] & 0xff;
            boolean boundary = (i == 0) || ((i & 0xF) == 0);
            if (!boundary && i > 0) {
                int prev = data[i - 1] & 0xff;
                boundary = (prev == 0xCC || prev == 0x90 || prev == 0xC3 || prev == 0x00);
            }
            boolean hit = false;
            if (bits == 64) {
                // Strong unaligned/aligned Win64 shadow-space save + `sub rsp` (`mov [rsp+...], r9/r8/rdx/rcx` -> `sub rsp`)
                boolean isShadowSave = (b3 == 0x24 && b1 == 0x89
                    && ((b0 == 0x4C && (b2 == 0x4C || b2 == 0x44))
                        || (b0 == 0x48 && (b2 == 0x5C || b2 == 0x4C || b2 == 0x54 || b2 == 0x74 || b2 == 0x7C))));
                if (isShadowSave && hasSubRspNearby(data, i + 4, Math.min(limit, i + 28))) {
                    hit = true;
                }
            }
            if (!hit && !boundary) continue;
            if (!hit && bits == 64) {
                // `mov [rsp+...], rbx/rcx/rdx/rsi/rdi` (48 89 5C/4C/54/74/7C 24)
                if (b0 == 0x48 && b1 == 0x89 && b3 == 0x24 && (b2 == 0x5C || b2 == 0x4C || b2 == 0x54 || b2 == 0x74 || b2 == 0x7C)) hit = true;
                // `push rbp; mov rbp, rsp` (55 48 89 E5)
                else if (b0 == 0x55 && b1 == 0x48 && b2 == 0x89 && b3 == 0xE5) hit = true;
                // `sub rsp, imm8/imm32` (48 83 EC ?? / 48 81 EC ...)
                else if (b0 == 0x48 && ((b1 == 0x83 && b2 == 0xEC) || (b1 == 0x81 && b2 == 0xEC))) hit = true;
                // `push reg` sequence followed shortly by `sub rsp` (e.g. `56 57 55 53 48 83 EC` / `40 53 48 83 EC`)
                else if ((b0 == 0x40 && b1 >= 0x53 && b1 <= 0x57 && b2 == 0x48 && (b3 == 0x83 || b3 == 0x81))
                        || (b0 >= 0x53 && b0 <= 0x57 && b1 >= 0x53 && b1 <= 0x57
                            && ((b2 == 0x48 && b3 == 0x83) || (i + 7 <= limit && ((data[i + 3] & 0xff) == 0x48 || (data[i + 4] & 0xff) == 0x48))))) {
                    hit = true;
                }
                // `endbr64` (F3 0F 1E FA)
                else if (b0 == 0xF3 && b1 == 0x0F && b2 == 0x1E && b3 == 0xFA) hit = true;
            } else if (!hit) {
                if (b0 == 0x55 && ((b1 == 0x89 && b2 == 0xE5) || (b1 == 0x8B && b2 == 0xEC))) hit = true;
                else if (b0 == 0x8B && b1 == 0xFF && b2 == 0x55 && (b3 == 0x8B || b3 == 0x89)) hit = true;
            }
            if (hit && isPlausibleX86Code(data, bits, base, i, 6)) {
                seeds.add((long) i);
                i += 15;
            }
        }
    }

    private static boolean hasSubRspNearby(byte[] data, int from, int to) {
        for (int p = from; p + 3 <= to; p++) {
            if ((data[p] & 0xff) == 0x48 && (((data[p + 1] & 0xff) == 0x83 && (data[p + 2] & 0xff) == 0xEC)
                    || ((data[p + 1] & 0xff) == 0x81 && (data[p + 2] & 0xff) == 0xEC))) {
                return true;
            }
        }
        return false;
    }

    private static void collectRawCallSeeds(byte[] data, int bits, long base, Set<Long> seeds, int cap) {
        int limit = Math.min(data.length - 5, 4 * 1024 * 1024);
        var bb = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i <= limit && seeds.size() < cap * 2; i++) {
            if ((data[i] & 0xff) != 0xE8) continue;
            int rel = bb.getInt(i + 1);
            long tgt = (long) i + 5L + rel;
            if (tgt < 0 || tgt + 6 >= data.length || tgt == i) continue;
            // Confirm both the callsite continuation AND the target decode cleanly (filters out random 0xE8 bytes in data!)
            if (isPlausibleX86Code(data, bits, base, i + 5, 4) && isPlausibleX86Code(data, bits, base, (int) tgt, 6)) {
                seeds.add(tgt);
            }
        }
    }

    private static long u32(ByteBuffer b, int off) { return Integer.toUnsignedLong(b.getInt(off)); }
    private static void require(boolean ok, String message) throws IOException {
        if (!ok) throw new IOException(message);
    }

    static Image parse(String name, byte[] data) throws IOException {
        if (ElfLoader.isElf(data)) return ElfLoader.parse(name, data);
        if (MachOLoader.isMachO(data)) return MachOLoader.parse(name, data);
        var b = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        require(data.length >= 64 && b.getShort(0) == 0x5a4d, I18n.t("올바른 Windows PE, ELF, 또는 Mach-O 파일이 아닙니다.", "Not a valid Windows PE, ELF, or Mach-O binary."));
        int pe = b.getInt(60);
        require(pe >= 64 && pe <= data.length - 24 && b.getInt(pe) == 0x4550, I18n.t("손상된 PE 헤더", "Corrupt PE header."));
        int machine = Short.toUnsignedInt(b.getShort(pe + 4));
        int count = Short.toUnsignedInt(b.getShort(pe + 6));
        int opt = pe + 24, size = Short.toUnsignedInt(b.getShort(pe + 20));
        require(count <= 96 && size >= 96 && opt + size + 40L * count <= data.length,
            I18n.t("PE 섹션 테이블이 잘렸습니다.", "PE section table is truncated."));
        int magic = Short.toUnsignedInt(b.getShort(opt));
        int bits;
        Isa isa;
        if (machine == 0x8664 && magic == 0x20b) { bits = 64; isa = Isa.X86; }
        else if (machine == 0xaa64 && magic == 0x20b) { bits = 64; isa = Isa.ARM64; }
        else if (machine == 0x014c && magic == 0x10b) { bits = 32; isa = Isa.X86; }
        else throw new IOException(I18n.t("현재 GUI는 x86/AMD64/ARM64 PE(PE32/PE32+)만 지원합니다. (machine=0x%04x)", "Only x86/AMD64/ARM64 PE (PE32/PE32+) is supported (machine=0x%04x).").formatted(machine));

        require(bits == 32 ? size >= 96 : size >= 112, I18n.t("Optional Header가 잘렸습니다.", "PE Optional Header is truncated."));
        long base = bits == 64 ? b.getLong(opt + 24) : u32(b, opt + 28);
        long entry = u32(b, opt + 16);
        long sectionAlign = u32(b, opt + 32);
        long sizeOfImage = u32(b, opt + 56);
        boolean kernelRawRwxMode = sectionAlign > 0 && sectionAlign < 0x1000L;
        if (!kernelRawRwxMode) {
            require(count > 0, I18n.t("PE 섹션이 없습니다.", "PE has 0 sections."));
        }
        int dirCountOff = bits == 64 ? opt + 108 : opt + 92;
        int dirBaseOff = bits == 64 ? opt + 112 : opt + 96;
        long numDirs = dirCountOff + 4 <= opt + size ? u32(b, dirCountOff) : 0;

        List<SectionInfo> sections = new ArrayList<>();
        if (kernelRawRwxMode) {
            // Windows kernel MiBuildImageControlArea (SectionFlags |= 0x200000): when SectionAlignment < 0x1000,
            // section headers are ignored and the entire file is mapped 1:1 (RVA == file offset) as a single RWX region!
            int mappedLen = (int) Math.min(data.length, Math.max(sizeOfImage, data.length));
            sections.add(new SectionInfo(".pe_raw_rwx", 0L, 0, mappedLen, Math.max(sizeOfImage, mappedLen), 0xE0000020));
        } else {
            for (int i = 0; i < count; i++) {
                int s = opt + size + i * 40;
                String secName = readSectionName(data, s);
                long virtual = u32(b, s + 8);
                long rva = u32(b, s + 12);
                long rawSize = u32(b, s + 16);
                long rawOff = u32(b, s + 20);
                int chars = b.getInt(s + 36);
                if (rawSize > 0) require(rawOff + rawSize <= data.length, I18n.t("파일을 벗어난 섹션: ", "Section extends past EOF: ") + secName);
                sections.add(new SectionInfo(secName, rva, (int) rawOff, (int) rawSize, virtual, chars));
            }
            sections.sort(Comparator.comparingLong(SectionInfo::rva));
            long previous = 0;
            for (var s : sections) {
                if (s.mappedSize() == 0) continue;
                require(s.rva >= previous && s.rva + s.mappedSize() <= 0x100000000L, I18n.t("겹치는 섹션", "Overlapping sections"));
                previous = s.rva + s.mappedSize();
            }
        }

        // Parse PE32+ Exception Directory (.pdata) when present (x64: 12B entries, ARM64: 8B packed/xdata entries).
        NavigableMap<Long, Long> boundaries = new TreeMap<>();
        if (bits == 64 && numDirs >= 4 && dirBaseOff + 32 <= opt + size) {
            long rva = u32(b, dirBaseOff + 24), bytes = u32(b, dirBaseOff + 28);
            if (bytes > 0) {
                if (isa == Isa.ARM64) {
                    require(bytes % 8 == 0 && bytes <= 8L * 4_000_000, I18n.t("지원하지 않는 ARM64 예외 테이블 크기", "Unsupported ARM64 exception table size"));
                    var table = sections.stream().filter(s -> s.coversRaw(rva, rva + bytes)).findFirst()
                        .orElseThrow(() -> new IOException(I18n.t("잘못된 예외 테이블 주소", "Invalid exception table address")));
                    int pos = table.raw(rva);
                    for (int i = pos; i < pos + bytes; i += 8) {
                        long a = u32(b, i), uw = u32(b, i + 4);
                        if (a == 0 && uw == 0) continue;
                        long fnLen = 0;
                        if ((uw & 3L) != 0) {
                            fnLen = ((uw >>> 2) & 0x7FFL) * 4L;
                        } else if (uw > 0) {
                            for (var sec : sections) {
                                if (sec.coversRaw(uw, uw + 4)) {
                                    long h0 = u32(b, sec.raw(uw));
                                    fnLen = (h0 & 0x3FFFFL) * 4L;
                                    break;
                                }
                            }
                        }
                        if (fnLen > 0 && fnLen <= 2 * 1024 * 1024) boundaries.putIfAbsent(a, a + fnLen);
                    }
                } else {
                    require(bytes % 12 == 0 && bytes <= 12L * 4_000_000, I18n.t("지원하지 않는 예외 테이블 크기", "Unsupported exception table size"));
                    var table = sections.stream().filter(s -> s.coversRaw(rva, rva + bytes)).findFirst()
                        .orElseThrow(() -> new IOException(I18n.t("잘못된 예외 테이블 주소", "Invalid exception table address")));
                    int pos = table.raw(rva);
                    for (int i = pos; i < pos + bytes; i += 12) {
                        long a = u32(b, i), z = u32(b, i + 4);
                        if (a == 0 && z == 0) continue;
                        if (a < z && z - a <= 2 * 1024 * 1024) boundaries.putIfAbsent(a, z);
                    }
                }
            }
        }

        // Collect extra function seeds (entry, exports, TLS callbacks) for recursive-descent discovery.
        var tempImg = new Image(name, data, base, entry, "", List.of(), bits, List.copyOf(sections), Format.PE, isa, Map.of());
        var peNames = new PeNames(tempImg);
        TreeSet<Long> seeds = new TreeSet<>();
        if (entry > 0) seeds.add(entry);
        seeds.addAll(peNames.exports.keySet());
        seeds.addAll(peNames.tlsCallbacks);

        // Scan UNWIND ranges for direct call targets to catch leaf functions & IAT thunks.
        // For huge PE32+ binaries (e.g. chrome.dll / msedge.dll / AAA games with >= 15,000 .pdata entries),
        // skip full-.text single-threaded call-seed scan during initial load so 300MB+ files open in ~1-2s!
        boolean hugePdata = boundaries.size() >= 15_000;
        for (var s : sections) {
            if (!s.executable() || s.mappedSize() == 0) continue;
            long secEnd = s.rva + s.mappedSize();
            if (isa == Isa.ARM64) {
                if (!hugePdata) {
                    int rawLimit = Math.min(s.rawSize(), data.length - s.rawOffset());
                    for (int off = 0; off + 4 <= rawLimit && seeds.size() < 65_536; off += 4) {
                        int w = b.getInt(s.rawOffset() + off);
                        if (((w >>> 26) & 0x3F) == 0x25) { // ARM64 BL
                            long disp = (((long) (w & 0x03FFFFFF) << 38) >> 38) << 2;
                            long tgt = s.rva + off + disp;
                            if (tgt >= s.rva && tgt < secEnd && (tgt & 3L) == 0) seeds.add(tgt);
                        }
                    }
                }
            } else {
                if (bits == 32) {
                    collectPrologueSeeds32(data, s, seeds);
                }
                if (!hugePdata) {
                    for (var rec : boundaries.subMap(s.rva, true, secEnd, false).entrySet()) {
                        long a = rec.getKey(), z = rec.getValue();
                        if (z <= secEnd) collectCallSeeds(data, bits, base, s.raw(a), a, (int) (z - a), seeds);
                    }
                }
            }
        }

        // Build executable ranges: UNWIND first, then recursive-descent DISCOVERED functions inside gaps.
        List<Range> ranges = new ArrayList<>(Math.min(boundaries.size() + 1024, 2_000_000));
        for (var s : sections) {
            if (!s.executable() || s.mappedSize() == 0) continue;
            long cursor = s.rva, secEnd = s.rva + s.mappedSize();
            List<long[]> unwindSpans = new ArrayList<>();
            for (var rec : boundaries.subMap(s.rva, true, secEnd, false).entrySet()) {
                long a = rec.getKey(), z = rec.getValue();
                if (a < cursor || !s.covers(a, z)) continue;
                unwindSpans.add(new long[]{a, z});
                cursor = z;
            }
            // Discover functions inside gaps between UNWIND spans using worklist.
            NavigableMap<Long, Long> discovered = isa == Isa.ARM64
                ? discoverArm64InSection(data, s, unwindSpans, seeds)
                : discoverInSection(data, bits, base, s, sections, unwindSpans, seeds);

            // Emit sorted non-overlapping ranges: UNWIND, DISCOVERED, and remaining GAP chunks.
            NavigableMap<Long, Range> merged = new TreeMap<>();
            for (var sp : unwindSpans) {
                merged.put(sp[0], new Range(sp[0], s.raw(sp[0]), (int) (sp[1] - sp[0]), Origin.UNWIND));
            }
            for (var e : discovered.entrySet()) {
                long a = e.getKey(), z = e.getValue();
                merged.putIfAbsent(a, new Range(a, s.raw(a), (int) (z - a), Origin.DISCOVERED));
            }
            cursor = s.rva;
            for (var r : merged.values()) {
                if (r.start < cursor) continue;
                if (!hugePdata || (r.start - cursor) > 32) gap(ranges, s, cursor, r.start);
                ranges.add(r);
                cursor = r.end();
            }
            if (!hugePdata || (secEnd - cursor) > 32) gap(ranges, s, cursor, secEnd);
        }
        require(!ranges.isEmpty(), I18n.t("실행 가능한 코드 섹션이 없습니다.", "No executable code section found."));
        return new Image(name, data, base, entry, digest(data), List.copyOf(ranges), bits, List.copyOf(sections), Format.PE, isa, Map.of());
    }

    private static NavigableMap<Long, Long> discoverArm64InSection(byte[] data, SectionInfo sec,
                                                                   List<long[]> unwindSpans, TreeSet<Long> seeds) {
        NavigableMap<Long, Long> out = new TreeMap<>();
        long secEnd = sec.rva + sec.mappedSize();
        TreeSet<Long> sortedStarts = new TreeSet<>();
        for (var sp : unwindSpans) sortedStarts.add(sp[0]);
        for (long seed : seeds) {
            if (seed >= sec.rva && seed + 4 <= secEnd && (seed & 3L) == 0 && !insideAny(unwindSpans, seed)) {
                sortedStarts.add(seed);
            }
        }
        var bb = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        for (long start : sortedStarts) {
            if (insideAny(unwindSpans, start)) continue;
            Long nextBoundary = sortedStarts.higher(start);
            long hardEnd = nextBoundary != null ? Math.min(nextBoundary, secEnd) : secEnd;
            hardEnd = Math.min(hardEnd, start + 64 * 1024);
            // Bound leaf / IAT thunk cleanly at BR or RET if encountered before nextBoundary
            long end = hardEnd;
            int rawStart = sec.raw(start);
            for (long p = start; p + 4 <= hardEnd; p += 4) {
                int w = bb.getInt(rawStart + (int) (p - start));
                boolean isRet = (w & 0xFFFFFC1F) == 0xD65F0000;
                boolean isBr = (w & 0xFFFFFC1F) == 0xD61F0000;
                if (isRet || isBr) { end = p + 4; break; }
            }
            if (end > start && sec.covers(start, end)) out.put(start, end);
        }
        return out;
    }

    private static boolean insideAny(List<long[]> spans, long rva) {
        for (var sp : spans) {
            if (rva >= sp[0] && rva < sp[1]) return true;
        }
        return false;
    }

    /**
     * Parse Windows x64 PE32+ UNWIND_INFO Language-Specific Data (`SCOPE_TABLE`) for a function RVA
     * to recover `__try { ... } __except(...) / __finally` exception scopes (matching IDA SEH scope recovery).
     */
    List<SehScope> sehScopesFor(long funcRva) {
        if (format != Format.PE || bits != 64 || isa != Isa.X86 || data.length < 64) return List.of();
        var b = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        if (b.getShort(0) != 0x5a4d) return List.of();
        int pe = b.getInt(60);
        if (pe < 64 || pe > data.length - 24 || b.getInt(pe) != 0x4550) return List.of();
        int opt = pe + 24, size = Short.toUnsignedInt(b.getShort(pe + 20));
        if (opt + 144 > data.length || size < 144) return List.of();
        long numDirs = u32(b, opt + 108);
        if (numDirs < 4) return List.of();
        long pdataRva = u32(b, opt + 112 + 24), pdataBytes = u32(b, opt + 112 + 28);
        if (pdataBytes <= 0 || pdataBytes % 12 != 0) return List.of();
        int pOff = rawOffset(pdataRva, (int) Math.min(pdataBytes, Integer.MAX_VALUE));
        if (pOff < 0) return List.of();
        long unwindRva = -1;
        int entryCount = (int) (pdataBytes / 12L);
        int lo = 0, hi = entryCount - 1;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            long a = u32(b, pOff + mid * 12);
            if (a == funcRva) { unwindRva = u32(b, pOff + mid * 12 + 8); break; }
            if (a < funcRva) lo = mid + 1;
            else hi = mid - 1;
        }
        if (unwindRva <= 0 && entryCount <= 8192) {
            for (int i = 0; i < entryCount; i++) {
                long a = u32(b, pOff + i * 12);
                if (a == funcRva) { unwindRva = u32(b, pOff + i * 12 + 8); break; }
            }
        }
        if (unwindRva <= 0) return List.of();
        int uOff = rawOffset(unwindRva, 4);
        if (uOff < 0 || uOff + 4 > data.length) return List.of();
        int verFlags = data[uOff] & 0xff;
        int flags = verFlags >>> 3;
        if ((flags & 0x3) == 0) return List.of(); // neither UNW_FLAG_EHANDLER (1) nor UNW_FLAG_UHANDLER (2)
        int codeCount = data[uOff + 2] & 0xff;
        int alignedCodes = (codeCount + 1) & ~1;
        int handlerOff = uOff + 4 + alignedCodes * 2;
        if (handlerOff + 8 > data.length) return List.of();
        long excHandlerRva = u32(b, handlerOff);
        long scopeCount = u32(b, handlerOff + 4);
        if (scopeCount <= 0 || scopeCount > 128) return List.of();
        if (handlerOff + 8 + scopeCount * 16L > data.length) return List.of();
        List<SehScope> out = new ArrayList<>();
        for (int i = 0; i < scopeCount; i++) {
            int sp = handlerOff + 8 + i * 16;
            long beg = u32(b, sp), end = u32(b, sp + 4), hnd = u32(b, sp + 8), jmp = u32(b, sp + 12);
            if (beg >= funcRva && end > beg && end - funcRva <= 2 * 1024 * 1024) {
                boolean isFin = jmp == 0 && hnd != 0;
                out.add(new SehScope(funcRva, beg, end, hnd != 0 ? hnd : excHandlerRva, jmp, isFin));
            }
        }
        return List.copyOf(out);
    }

    /**
     * Inspect PE Optional Header for kernel raw-mapping / section-header spoofing anomalies
     * (x86matthew `SectionAlignment < 0x1000` -> `SectionFlags |= 0x200000` RWX mapping, `NumberOfSections == 0`,
     * `SizeOfHeaders == 0`, or EntryPoint placed inside headers / non-executable section).
     */
    record PeHeaderAnomalies(boolean lowSectionAlignRwx, long sectionAlignment, int rawSectionCount,
                             long sizeOfHeaders, boolean epInHeader, boolean epInFakeNxSection,
                             boolean hasLlvmBitcode) {}

    PeHeaderAnomalies peHeaderAnomalies() {
        if (format != Format.PE || data.length < 64) {
            return new PeHeaderAnomalies(false, 0x1000, sections.size(), 0, false, false, false);
        }
        var b = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        if (b.getShort(0) != 0x5a4d) return new PeHeaderAnomalies(false, 0x1000, sections.size(), 0, false, false, false);
        int pe = b.getInt(60);
        if (pe < 64 || pe > data.length - 24 || b.getInt(pe) != 0x4550) {
            return new PeHeaderAnomalies(false, 0x1000, sections.size(), 0, false, false, false);
        }
        int rawCount = Short.toUnsignedInt(b.getShort(pe + 6));
        int opt = pe + 24, optSize = Short.toUnsignedInt(b.getShort(pe + 20));
        if (opt + 64 > data.length || optSize < 64) {
            return new PeHeaderAnomalies(false, 0x1000, rawCount, 0, false, false, false);
        }
        long secAlign = u32(b, opt + 32);
        long sizeOfHeaders = u32(b, opt + 60);
        boolean lowAlign = secAlign > 0 && secAlign < 0x1000L;
        boolean epInHeader = entry > 0 && (sizeOfHeaders == 0 ? entry < 0x400L : entry < sizeOfHeaders);
        boolean epFakeNx = false;
        boolean hasLlvmbc = false;
        for (int i = 0; i < rawCount && opt + optSize + (i + 1) * 40 <= data.length; i++) {
            int s = opt + optSize + i * 40;
            String nm = readSectionName(data, s);
            if (nm.equalsIgnoreCase(".llvmbc")) hasLlvmbc = true;
            long srva = u32(b, s + 12);
            long sv = Math.max(u32(b, s + 8), u32(b, s + 16));
            int ch = b.getInt(s + 36);
            if (entry >= srva && entry < srva + sv && (ch & 0x20000000) == 0) epFakeNx = true;
        }
        return new PeHeaderAnomalies(lowAlign, secAlign, rawCount, sizeOfHeaders, epInHeader, epFakeNx, hasLlvmbc);
    }

    /** Extract `.llvmbc` embedded LLVM bitcode section if present (strips Windows LLD trailing zero padding). */
    byte[] extractLlvmBitcode() {
        for (var s : sections) {
            if (!s.name().equalsIgnoreCase(".llvmbc") || s.rawSize() < 8) continue;
            int off = s.rawOffset();
            int len = Math.min(s.rawSize(), data.length - off);
            if (len < 8) continue;
            // Strip LLD FileAlignment trailing zero padding, align to 4 bytes, append 4-byte END_BLOCK word
            int end = len;
            while (end > 4 && data[off + end - 1] == 0) end--;
            int aligned = (end + 3) & ~3;
            byte[] out = new byte[aligned + 4];
            System.arraycopy(data, off, out, 0, Math.min(aligned, len));
            return out;
        }
        return null;
    }

    private static String readSectionName(byte[] data, int off) {
        int len = 0;
        while (len < 8 && data[off + len] != 0) len++;
        return new String(data, off, len, StandardCharsets.US_ASCII);
    }

    private static void collectPrologueSeeds32(byte[] data, SectionInfo sec, Set<Long> seeds) {
        int raw = sec.rawOffset, len = Math.min(sec.mappedSize(), Math.max(0, data.length - raw));
        int limit = Math.min(len, 4 * 1024 * 1024);
        for (int i = 0; i + 3 <= limit && seeds.size() < 4096; i++) {
            int b0 = data[raw + i] & 0xff;
            int b1 = data[raw + i + 1] & 0xff;
            int b2 = data[raw + i + 2] & 0xff;
            boolean boundary = (i == 0) || ((i & 0xF) == 0);
            if (!boundary && i > 0) {
                int prev = data[raw + i - 1] & 0xff;
                boundary = (prev == 0xCC || prev == 0x90 || prev == 0xC3);
            }
            if (!boundary) continue;
            // `push ebp; mov ebp, esp` (55 89 E5 or 55 8B EC)
            if (b0 == 0x55 && ((b1 == 0x89 && b2 == 0xE5) || (b1 == 0x8B && b2 == 0xEC))) {
                seeds.add(sec.rva + i);
                i += 2;
            } else if (i + 5 <= limit && b0 == 0x8B && b1 == 0xFF && b2 == 0x55
                    && (((data[raw + i + 3] & 0xff) == 0x8B && (data[raw + i + 4] & 0xff) == 0xEC)
                        || ((data[raw + i + 3] & 0xff) == 0x89 && (data[raw + i + 4] & 0xff) == 0xE5))) {
                // Hot-patchable Win32 prologue: `mov edi, edi; push ebp; mov ebp, esp`
                seeds.add(sec.rva + i);
                i += 4;
            }
        }
    }

    static void collectCallSeeds(byte[] data, int bits, long base, int rawOff, long rva, int size,
                                         Set<Long> seeds) {
        if (size <= 0 || rawOff < 0 || rawOff + size > data.length) return;
        var reader = new ByteArrayCodeReader(data, rawOff, size);
        var dec = new com.github.icedland.iced.x86.dec.Decoder(bits, reader, base + rva);
        for (int pos = 0; pos < size; ) {
            var ins = dec.decode();
            int len = ins.getLength();
            if (len < 1 || pos + len > size) break;
            if (!ins.isInvalid() && (ins.getFlowControl() == FlowControl.CALL
                    || ins.getFlowControl() == FlowControl.UNCONDITIONAL_BRANCH)) {
                int kind = ins.getOp0Kind();
                if (kind == OpKind.NEAR_BRANCH64 || kind == OpKind.NEAR_BRANCH32 || kind == OpKind.NEAR_BRANCH16) {
                    long target = ins.getNearBranchTarget() - base;
                    if (target > 0) seeds.add(target);
                }
            }
            pos += len;
        }
    }

    static NavigableMap<Long, Long> discoverInSection(
            byte[] data, int bits, long base, SectionInfo sec, List<SectionInfo> allSections,
            List<long[]> unwindSpans, Set<Long> initialSeeds) {
        long secStart = sec.rva, secEnd = sec.rva + sec.mappedSize();
        // Build quick lookup of UNWIND boundaries so we never overwrite or cross into an UNWIND span.
        TreeMap<Long, Long> occupied = new TreeMap<>();
        for (var sp : unwindSpans) occupied.put(sp[0], sp[1]);

        NavigableMap<Long, Long> discovered = new TreeMap<>();
        ArrayDeque<Long> queue = new ArrayDeque<>();
        Set<Long> visited = new HashSet<>();
        for (long s : initialSeeds) {
            if (s >= secStart && s < secEnd && !inSpan(occupied, s)) {
                if (visited.add(s)) queue.add(s);
            }
        }

        int maxDiscovered = 4096;
        while (!queue.isEmpty() && discovered.size() < maxDiscovered) {
            long start = queue.removeFirst();
            if (inSpan(occupied, start) || inSpan(discovered, start)) continue;
            int rawStart = sec.raw(start);
            if (rawStart < 0 || rawStart >= data.length) continue;
            int firstByte = data[rawStart] & 0xff;
            if (firstByte == 0xcc || firstByte == 0x00) continue;

            // Upper bound is the next occupied/discovered span or section end.
            long limit = secEnd;
            Long nextOcc = occupied.higherKey(start);
            if (nextOcc != null) limit = Math.min(limit, nextOcc);
            Long nextDisc = discovered.higherKey(start);
            if (nextDisc != null) limit = Math.min(limit, nextDisc);
            long maxLen = Math.min(limit - start, 64 * 1024);
            if (maxLen <= 0) continue;

            // Detect 6-byte IAT jump thunk: FF 25 <disp32/abs32>
            if (maxLen >= 6 && (data[rawStart] & 0xff) == 0xff && (data[rawStart + 1] & 0xff) == 0x25) {
                discovered.put(start, start + 6);
                continue;
            }

            // Trace reachable instructions within [start, start + maxLen) to locate function end.
            long end = traceFunctionEnd(data, bits, base, sec, allSections, start, start + maxLen, queue, visited, occupied, discovered);
            if (end > start && end <= limit) {
                discovered.put(start, end);
            }
        }
        return discovered;
    }

    private static long traceFunctionEnd(
            byte[] data, int bits, long base, SectionInfo sec, List<SectionInfo> allSections,
            long start, long limit, ArrayDeque<Long> funcQueue, Set<Long> funcVisited,
            TreeMap<Long, Long> occupied, NavigableMap<Long, Long> discovered) {
        ArrayDeque<Long> blocks = new ArrayDeque<>();
        Set<Long> seen = new HashSet<>();
        blocks.add(start);
        seen.add(start);
        long furthest = start;
        int insnCount = 0;
        long lastTableRva = -1;
        int lastBound = 64;
        int lastStride = 4;

        while (!blocks.isEmpty() && insnCount < 4096) {
            long pc = blocks.removeFirst();
            if (pc < start || pc >= limit) continue;
            int avail = (int) (limit - pc);
            var reader = new ByteArrayCodeReader(data, sec.raw(pc), avail);
            var dec = new com.github.icedland.iced.x86.dec.Decoder(bits, reader, base + pc);
            var resolver = new IndirectResolver(base);
            int prevJccMn = -1;
            long prevJccTarget = -1;
            while (pc < limit && insnCount < 4096) {
                var ins = dec.decode();
                int len = ins.getLength();
                if (len < 1 || pc + len > limit || ins.isInvalid()) break;
                int b0 = data[sec.raw(pc)] & 0xff;
                if (b0 == 0xcc && pc > start) break;
                insnCount++;
                pc += len;
                if (pc > furthest) furthest = pc;

                // Track jump-table metadata (`cmp reg, bound` + `lea base, [rip+table]`) across leaf switch dispatchers
                int mn = ins.getMnemonic();
                if (mn == com.github.icedland.iced.x86.Mnemonic.CMP && ins.getOpCount() == 2) {
                    int k1 = ins.getOp1Kind();
                    if (k1 >= OpKind.IMMEDIATE8 && k1 <= OpKind.IMMEDIATE32TO64) {
                        long imm = ins.getImmediate(1);
                        if (imm >= 1 && imm <= 255) lastBound = (int) imm + 1;
                    }
                } else if (mn == com.github.icedland.iced.x86.Mnemonic.LEA && ins.isIPRelativeMemoryOperand()) {
                    long tbl = ins.ipRelativeMemoryAddress() - base;
                    if (findRawOffset(allSections, data.length, tbl, 8) >= 0) {
                        lastTableRva = tbl;
                        lastStride = 4;
                    }
                } else if ((mn == com.github.icedland.iced.x86.Mnemonic.MOV || mn == com.github.icedland.iced.x86.Mnemonic.MOVSXD)
                        && ins.getOpCount() == 2 && ins.getOp1Kind() == OpKind.MEMORY && ins.getMemoryIndexScale() == 8) {
                    lastStride = 8;
                }

                int flow = ins.getFlowControl();
                int kind = ins.getOp0Kind();
                long target = (kind == OpKind.NEAR_BRANCH64 || kind == OpKind.NEAR_BRANCH32 || kind == OpKind.NEAR_BRANCH16)
                    ? ins.getNearBranchTarget() - base : -1;

                if (flow == FlowControl.CALL) {
                    if (target >= sec.rva && target < sec.rva + sec.mappedSize()
                            && !inSpan(occupied, target) && !inSpan(discovered, target) && funcVisited.add(target)) {
                        funcQueue.add(target);
                    }
                } else if (flow == FlowControl.INDIRECT_CALL) {
                    long resolvedCall = resolver.resolveIndirectCall(ins);
                    if (resolvedCall >= sec.rva && resolvedCall < sec.rva + sec.mappedSize()
                            && !inSpan(occupied, resolvedCall) && !inSpan(discovered, resolvedCall) && funcVisited.add(resolvedCall)) {
                        funcQueue.add(resolvedCall);
                    }
                } else if (flow == FlowControl.CONDITIONAL_BRANCH) {
                    var opaque = resolver.opaqueDirection(ins);
                    if (opaque == IndirectResolver.OpaqueDir.ALWAYS_TAKEN) {
                        if (target >= start && target < limit && seen.add(target)) blocks.add(target);
                        break; // Skip anti-disasm junk bytes in dead fallthrough!
                    } else if (opaque == IndirectResolver.OpaqueDir.NEVER_TAKEN) {
                        // Dead taken branch — fall through cleanly without following decoy jump!
                    } else {
                        if (target >= start && target < limit && seen.add(target)) blocks.add(target);
                        if (IndirectResolver.isComplementaryJccPair(prevJccMn, prevJccTarget, mn, target)) {
                            break; // `je T; jne T; .byte junk` unconditional pair — do NOT fall through into junk!
                        }
                    }
                    prevJccMn = mn;
                    prevJccTarget = target;
                    resolver.step(ins);
                    continue;
                } else if (flow == FlowControl.UNCONDITIONAL_BRANCH) {
                    if (target >= start && target < limit && seen.add(target)) {
                        blocks.add(target);
                    } else if (target >= sec.rva && target < sec.rva + sec.mappedSize()
                            && !inSpan(occupied, target) && !inSpan(discovered, target) && funcVisited.add(target)) {
                        funcQueue.add(target);
                    }
                    break;
                } else if (flow == FlowControl.INDIRECT_BRANCH || flow == FlowControl.RETURN) {
                    var br = resolver.resolveIndirectJump(ins);
                    if (br != null) {
                        long[] tgts = br.unconditional() ? new long[]{br.takenRva()} : new long[]{br.takenRva(), br.fallRva()};
                        for (long tRva : tgts) {
                            if (tRva >= start && tRva < limit) {
                                if (seen.add(tRva)) blocks.add(tRva);
                            } else if (tRva >= sec.rva && tRva < sec.rva + sec.mappedSize()
                                    && !inSpan(occupied, tRva) && !inSpan(discovered, tRva) && funcVisited.add(tRva)) {
                                funcQueue.add(tRva);
                            }
                        }
                        break;
                    }
                    // Follow jump-table targets inside [start, limit) so leaf switch functions recover all cases & cold blocks!
                    if (flow == FlowControl.INDIRECT_BRANCH && lastTableRva >= 0) {
                        int tblRaw = findRawOffset(allSections, data.length, lastTableRva, lastStride * 2);
                        if (tblRaw >= 0) {
                            var bb = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
                            for (int ti = 0; ti < lastBound; ti++) {
                                int pos = tblRaw + ti * lastStride;
                                if (pos + lastStride > data.length) break;
                                long tgtRva;
                                if (lastStride == 4) {
                                    int ent = bb.getInt(pos);
                                    long asRva = Integer.toUnsignedLong(ent);
                                    long asDelta = lastTableRva + ent;
                                    if (asRva >= start && asRva < limit) tgtRva = asRva;
                                    else if (asDelta >= start && asDelta < limit) tgtRva = asDelta;
                                    else break;
                                } else {
                                    tgtRva = bb.getLong(pos) - base;
                                    if (tgtRva < start || tgtRva >= limit) break;
                                }
                                if (seen.add(tgtRva)) blocks.add(tgtRva);
                            }
                        }
                        lastTableRva = -1;
                    }
                    break;
                } else if (flow == FlowControl.EXCEPTION || flow == FlowControl.INTERRUPT) {
                    break;
                }
                prevJccMn = -1;
                prevJccTarget = -1;
                resolver.step(ins);
            }
        }
        return furthest;
    }

    private static int findRawOffset(List<SectionInfo> sections, int dataLen, long rva, int size) {
        if (rva < 0 || size <= 0) return -1;
        for (var s : sections) {
            if (s.coversRaw(rva, rva + size)) {
                int pos = s.raw(rva);
                if (pos >= 0 && pos + size <= dataLen) return pos;
            }
        }
        return -1;
    }

    private static boolean inSpan(NavigableMap<Long, Long> map, long rva) {
        var floor = map.floorEntry(rva);
        return floor != null && rva >= floor.getKey() && rva < floor.getValue();
    }

    /**
     * IDA 'P' (Make Function): auto-trace a function starting at `startRva` inside a mapped section
     * and return an updated Image with clean non-overlapping ranges.
     */
    Image makeFunctionAt(long startRva) {
        var sec = sectionAt(startRva);
        if (sec == null) throw new IllegalArgumentException(I18n.t("매핑된 섹션 밖의 주소입니다: 0x", "Address outside mapped sections: 0x") + Long.toHexString(startRva));
        long secEnd = sec.rva() + sec.mappedSize();
        if (startRva < sec.rva() || startRva >= secEnd) {
            throw new IllegalArgumentException(I18n.t("파일 매핑 범위 밖의 주소입니다: 0x", "Address outside executable file-backed range: 0x") + Long.toHexString(startRva));
        }
        long limit = secEnd;
        for (var r : ranges) {
            if (r.isFunction() && r.start() > startRva && r.start() < limit) {
                limit = r.start();
                break;
            }
        }
        limit = Math.min(limit, startRva + 0x10000L);
        long endRva;
        if (isa == Isa.X86) {
            endRva = traceFunctionEnd(data, bits, base, sec, sections, startRva, limit,
                new ArrayDeque<>(), new HashSet<>(), new TreeMap<>(), new TreeMap<>());
            if (endRva <= startRva) endRva = Math.min(limit, startRva + 16);
        } else {
            endRva = Math.min(limit, startRva + 64);
        }
        return withFunctionRange(startRva, (int) Math.max(1, endRva - startRva));
    }

    /**
     * IDA 'Alt+P' (Edit Function Bounds): define or resize a DISCOVERED function `[startRva, startRva + size)`
     * while keeping `ranges` strictly sorted and non-overlapping.
     */
    Image withFunctionRange(long startRva, int size) {
        if (size <= 0) throw new IllegalArgumentException(I18n.t("함수 크기는 1바이트 이상이어야 합니다.", "Function size must be >= 1 byte."));
        var sec = sectionAt(startRva);
        if (sec == null || !sec.coversRaw(startRva, startRva + size)) {
            throw new IllegalArgumentException(I18n.t("지정한 함수 범위가 섹션 원시 바이트 범위를 벗어납니다.", "Specified function range exceeds section raw bytes."));
        }
        long endRva = startRva + size;
        List<Range> next = new ArrayList<>(ranges.size() + 2);
        boolean inserted = false;
        Range created = new Range(startRva, sec.raw(startRva), size, Origin.DISCOVERED);
        for (var r : ranges) {
            if (r.end() <= startRva) {
                next.add(r);
            } else if (r.start() >= endRva) {
                if (!inserted) { next.add(created); inserted = true; }
                next.add(r);
            } else {
                // Overlapping range: preserve any non-overlapping left/right slices cleanly
                if (r.start() < startRva) {
                    int leftLen = (int) (startRva - r.start());
                    next.add(new Range(r.start(), r.offset(), leftLen, r.origin()));
                }
                if (!inserted) { next.add(created); inserted = true; }
                if (r.end() > endRva) {
                    int rightLen = (int) (r.end() - endRva);
                    int rightOff = r.offset() + (int) (endRva - r.start());
                    next.add(new Range(endRva, rightOff, rightLen, r.origin()));
                }
            }
        }
        if (!inserted) next.add(created);
        return new Image(name, data, base, entry, hash, List.copyOf(next), bits, sections, format, isa, elfSymbols, elfImports);
    }

    private static void gap(List<Range> list, SectionInfo s, long from, long to) {
        for (long pos = from; pos < to; pos += 4096)
            list.add(new Range(pos, s.raw(pos), (int) Math.min(to - pos, 4096), Origin.GAP));
    }
}
