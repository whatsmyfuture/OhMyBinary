package omb;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;

/**
 * Mach-O 64-bit & Universal (Fat) binary loader supporting macOS/iOS x86-64 (CPU_TYPE_X86_64)
 * and Apple Silicon ARM64 (CPU_TYPE_ARM64).
 * Parses LC_SEGMENT_64, LC_SYMTAB, LC_MAIN, LC_UNIXTHREAD, and LC_FUNCTION_STARTS (ULEB128 exact function bounds).
 */
final class MachOLoader {
    private static final int MH_MAGIC_64 = 0xFEEDFACF;
    private static final int FAT_MAGIC = 0xCAFEBABE;
    private static final int FAT_CIGAM = 0xBEBAFECA;
    private static final int CPU_TYPE_X86_64 = 0x01000007;
    private static final int CPU_TYPE_ARM64 = 0x0100000C;
    private static final int LC_SYMTAB = 0x02;
    private static final int LC_UNIXTHREAD = 0x05;
    private static final int LC_SEGMENT_64 = 0x19;
    private static final int LC_FUNCTION_STARTS = 0x26;
    private static final int LC_MAIN = 0x80000028;

    private MachOLoader() {}

    static boolean isMachO(byte[] data) {
        if (data.length < 32) return false;
        int le = ByteBuffer.wrap(data, 0, 4).order(ByteOrder.LITTLE_ENDIAN).getInt(0);
        if (le == MH_MAGIC_64) return true;
        int be = ByteBuffer.wrap(data, 0, 4).order(ByteOrder.BIG_ENDIAN).getInt(0);
        if (be == FAT_MAGIC || le == FAT_CIGAM) {
            // Distinguish Java .class (0xCAFEBABE with minor/major version >= 45) from Mach-O Fat (nfat_arch 1..16)
            int nfat = ByteBuffer.wrap(data).order(ByteOrder.BIG_ENDIAN).getInt(4);
            return nfat >= 1 && nfat <= 16 && data.length >= 8 + nfat * 20;
        }
        return false;
    }

    static Image parse(String name, byte[] data) throws IOException {
        byte[] slice = extractFatSlice(data);
        var b = ByteBuffer.wrap(slice).order(ByteOrder.LITTLE_ENDIAN);
        if (slice.length < 32 || b.getInt(0) != MH_MAGIC_64) {
            throw new IOException(I18n.t("지원하지 않는 Mach-O 헤더 (64-bit Little-Endian Mach-O만 지원)", "Unsupported Mach-O header (64-bit little-endian Mach-O only)"));
        }
        int cpuType = b.getInt(4);
        Image.Isa isa;
        if (cpuType == CPU_TYPE_X86_64) isa = Image.Isa.X86;
        else if (cpuType == CPU_TYPE_ARM64) isa = Image.Isa.ARM64;
        else throw new IOException(I18n.t("지원하지 않는 Mach-O CPU 타입: 0x", "Unsupported Mach-O CPU type: 0x") + Integer.toHexString(cpuType));

        int ncmds = b.getInt(16);
        int sizeofcmds = b.getInt(20);
        if (ncmds <= 0 || ncmds > 4096 || 32L + Integer.toUnsignedLong(sizeofcmds) > slice.length) {
            throw new IOException(I18n.t("Mach-O 로드 커맨드 테이블이 손상되었습니다.", "Corrupt Mach-O load command table."));
        }

        record RawSeg(String name, long vmaddr, long vmsize, long fileoff, long filesize, int initprot) {}
        record RawSec(String segName, String secName, long addr, long size, int offset, int flags) {}
        List<RawSeg> segs = new ArrayList<>();
        List<RawSec> rawSecs = new ArrayList<>();
        long textBase = Long.MAX_VALUE;
        long entryOff = -1, entryVa = -1;
        int symoff = 0, nsyms = 0, stroff = 0, strsize = 0;
        int fnStartsOff = 0, fnStartsSize = 0;

        int pos = 32;
        for (int i = 0; i < ncmds && pos + 8 <= slice.length; i++) {
            int cmd = b.getInt(pos);
            int cmdsize = b.getInt(pos + 4);
            if (cmdsize < 8 || pos + cmdsize > slice.length) break;

            if (cmd == LC_SEGMENT_64 && cmdsize >= 72) {
                String segName = readFixedString(slice, pos + 8, 16);
                long vmaddr = b.getLong(pos + 24);
                long vmsize = b.getLong(pos + 32);
                long fileoff = b.getLong(pos + 40);
                long filesize = b.getLong(pos + 48);
                int initprot = b.getInt(pos + 60);
                int nsects = b.getInt(pos + 64);
                segs.add(new RawSeg(segName, vmaddr, vmsize, fileoff, filesize, initprot));
                if ("__TEXT".equals(segName) || (filesize > 0 && vmaddr > 0 && vmaddr < textBase && !"__PAGEZERO".equals(segName))) {
                    if ("__TEXT".equals(segName)) textBase = vmaddr;
                    else if (textBase == Long.MAX_VALUE) textBase = vmaddr;
                }
                int sp = pos + 72;
                for (int s = 0; s < nsects && sp + 80 <= pos + cmdsize; s++, sp += 80) {
                    String secName = readFixedString(slice, sp, 16);
                    String sSeg = readFixedString(slice, sp + 16, 16);
                    long addr = b.getLong(sp + 32);
                    long size = b.getLong(sp + 40);
                    int off = b.getInt(sp + 48);
                    int flags = b.getInt(sp + 64);
                    rawSecs.add(new RawSec(sSeg, secName, addr, size, off, flags));
                }
            } else if (cmd == LC_SYMTAB && cmdsize >= 24) {
                symoff = b.getInt(pos + 8);
                nsyms = b.getInt(pos + 12);
                stroff = b.getInt(pos + 16);
                strsize = b.getInt(pos + 20);
            } else if (cmd == LC_FUNCTION_STARTS && cmdsize >= 16) {
                fnStartsOff = b.getInt(pos + 8);
                fnStartsSize = b.getInt(pos + 12);
            } else if (cmd == LC_MAIN && cmdsize >= 16) {
                entryOff = b.getLong(pos + 8);
            } else if (cmd == LC_UNIXTHREAD && cmdsize >= 16) {
                // Fallback entry from thread state (x86_64 RIP at +16 + 16*8, ARM64 PC at +16 + 32*8)
                int ripOff = isa == Image.Isa.X86 ? pos + 16 + 16 * 8 : pos + 16 + 32 * 8;
                if (ripOff + 8 <= pos + cmdsize) entryVa = b.getLong(ripOff);
            }
            pos += cmdsize;
        }
        long base = textBase == Long.MAX_VALUE ? 0L : textBase;

        List<Image.SectionInfo> sections = new ArrayList<>();
        for (var rs : rawSecs) {
            if (rs.size <= 0 || rs.offset < 0 || rs.offset + rs.size > slice.length) continue;
            long rva = rs.addr - base;
            if (rva < 0) continue;
            boolean isCode = (rs.flags & 0x80000000) != 0 || (rs.flags & 0x400) != 0
                || "__text".equals(rs.secName) || "__stubs".equals(rs.secName);
            boolean isWrite = "__DATA".equals(rs.segName) || "__DATA_CONST".equals(rs.segName);
            int chars = 0x40000000 | (isCode ? 0x20000000 : 0) | (isWrite ? 0x80000000 : 0);
            String secLabel = rs.segName.isEmpty() ? rs.secName : (rs.segName + "," + rs.secName);
            sections.add(new Image.SectionInfo(secLabel, rva, rs.offset, (int) rs.size, rs.size, chars));
        }
        if (sections.isEmpty()) {
            for (var sg : segs) {
                if (sg.filesize <= 0 || sg.fileoff < 0 || sg.fileoff + sg.filesize > slice.length) continue;
                if ("__PAGEZERO".equals(sg.name)) continue;
                long rva = sg.vmaddr - base;
                if (rva < 0) continue;
                int chars = ((sg.initprot & 1) != 0 ? 0x40000000 : 0)
                    | ((sg.initprot & 2) != 0 ? 0x80000000 : 0)
                    | ((sg.initprot & 4) != 0 ? 0x20000000 : 0);
                sections.add(new Image.SectionInfo(sg.name, rva, (int) sg.fileoff, (int) sg.filesize, sg.vmsize, chars));
            }
        }
        sections.sort(Comparator.comparingLong(Image.SectionInfo::rva));

        // Parse symbol table (nlist_64: 16 bytes each)
        Map<Long, String> machoSyms = new TreeMap<>();
        TreeSet<Long> symStarts = new TreeSet<>();
        if (symoff > 0 && nsyms > 0 && stroff > 0 && symoff + (long) nsyms * 16 <= slice.length) {
            int strLimit = Math.min(slice.length, stroff + Math.max(0, strsize));
            for (int i = 0; i < nsyms; i++) {
                int p = symoff + i * 16;
                int strx = b.getInt(p);
                int nType = slice[p + 4] & 0xff;
                int nSect = slice[p + 5] & 0xff;
                long nVal = b.getLong(p + 8);
                if ((nType & 0xE0) != 0 || nSect == 0 || nVal < base) continue; // skip STAB debug symbols
                long rva = nVal - base;
                String sym = readCString(slice, stroff + strx, strLimit);
                if (!sym.isEmpty()) {
                    if (sym.startsWith("_") && sym.length() > 1) sym = sym.substring(1);
                    machoSyms.putIfAbsent(rva, Demangler.demangle(sym));
                }
                symStarts.add(rva);
            }
        }

        // Parse LC_FUNCTION_STARTS (delta-encoded ULEB128 exact function start offsets from __TEXT!)
        TreeSet<Long> fnStarts = new TreeSet<>();
        if (fnStartsOff > 0 && fnStartsSize > 0 && fnStartsOff + fnStartsSize <= slice.length) {
            int p = fnStartsOff, end = fnStartsOff + fnStartsSize;
            long cur = 0;
            while (p < end) {
                long delta = 0;
                int shift = 0;
                while (p < end) {
                    int byt = slice[p++] & 0xff;
                    delta |= (long) (byt & 0x7f) << shift;
                    if ((byt & 0x80) == 0) break;
                    shift += 7;
                    if (shift > 56) break;
                }
                if (delta == 0) break;
                cur += delta;
                fnStarts.add(cur);
            }
        }
        fnStarts.addAll(symStarts);

        long entryRva = entryOff >= 0 ? entryOff : (entryVa >= base ? entryVa - base : -1L);
        if (entryRva < 0) {
            for (var e : machoSyms.entrySet()) {
                if ("main".equals(e.getValue())) { entryRva = e.getKey(); break; }
            }
        }

        List<Image.Range> ranges = new ArrayList<>();
        for (var sec : sections) {
            if (!sec.executable() || sec.mappedSize() == 0) continue;
            long secStart = sec.rva(), secEnd = sec.rva() + sec.mappedSize();
            List<Long> starts = new ArrayList<>(fnStarts.subSet(secStart, true, secEnd, false));
            if (entryRva >= secStart && entryRva < secEnd && !fnStarts.contains(entryRva)) {
                starts.add(entryRva);
                Collections.sort(starts);
            }
            if (starts.isEmpty()) starts.add(secStart);
            if (entryRva < 0) entryRva = starts.getFirst();
            long cursor = secStart;
            for (int i = 0; i < starts.size(); i++) {
                long a = starts.get(i);
                long z = (i + 1 < starts.size()) ? starts.get(i + 1) : secEnd;
                z = Math.min(z, Math.min(secEnd, a + 2 * 1024 * 1024));
                if (a < cursor || z <= a) continue;
                addGaps(ranges, sec, cursor, a);
                ranges.add(new Image.Range(a, sec.raw(a), (int) (z - a), Image.Origin.DISCOVERED));
                cursor = z;
            }
            addGaps(ranges, sec, cursor, secEnd);
        }
        if (ranges.isEmpty()) throw new IOException(I18n.t("Mach-O 실행 가능한 코드 섹션이 없습니다.", "Mach-O binary has no executable code sections."));
        if (entryRva < 0) entryRva = ranges.getFirst().start();
        return new Image(name, slice, base, entryRva, sha256(slice), List.copyOf(ranges), 64,
            List.copyOf(sections), Image.Format.MACHO, isa, Map.copyOf(machoSyms));
    }

    private static byte[] extractFatSlice(byte[] data) throws IOException {
        int be = ByteBuffer.wrap(data, 0, 4).order(ByteOrder.BIG_ENDIAN).getInt(0);
        if (be != FAT_MAGIC) return data;
        var b = ByteBuffer.wrap(data).order(ByteOrder.BIG_ENDIAN);
        int nfat = b.getInt(4);
        if (nfat <= 0 || nfat > 16 || data.length < 8 + nfat * 20) throw new IOException(I18n.t("손상된 Universal Mach-O Fat 헤더", "Corrupt Universal Mach-O Fat header."));
        int bestOff = -1, bestSize = -1, bestScore = -1;
        for (int i = 0; i < nfat; i++) {
            int p = 8 + i * 20;
            int cpu = b.getInt(p);
            int off = b.getInt(p + 8);
            int size = b.getInt(p + 12);
            if (off < 0 || size <= 0 || off + size > data.length) continue;
            int score = cpu == CPU_TYPE_ARM64 ? 3 : (cpu == CPU_TYPE_X86_64 ? 2 : 0);
            if (score > bestScore) { bestScore = score; bestOff = off; bestSize = size; }
        }
        if (bestOff < 0) throw new IOException(I18n.t("Universal Mach-O에 지원되는 x86-64/ARM64 슬라이스가 없습니다.", "No supported x86-64/ARM64 slice found in Universal Mach-O."));
        return Arrays.copyOfRange(data, bestOff, bestOff + bestSize);
    }

    private static void addGaps(List<Image.Range> list, Image.SectionInfo s, long from, long to) {
        for (long pos = from; pos < to; pos += 4096) {
            list.add(new Image.Range(pos, s.raw(pos), (int) Math.min(to - pos, 4096), Image.Origin.GAP));
        }
    }

    private static String readFixedString(byte[] data, int off, int maxLen) {
        int len = 0;
        while (len < maxLen && off + len < data.length && data[off + len] != 0) len++;
        return new String(data, off, len, StandardCharsets.US_ASCII);
    }

    private static String readCString(byte[] data, int start, int limit) {
        if (start < 0 || start >= data.length) return "";
        int end = Math.min(data.length, limit > start ? limit : data.length);
        int p = start;
        while (p < end && data[p] != 0 && p - start < 256) p++;
        return new String(data, start, p - start, StandardCharsets.UTF_8);
    }

    private static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException e) { throw new AssertionError(e); }
    }
}
