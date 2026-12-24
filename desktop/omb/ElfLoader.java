package omb;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;

/**
 * ELF32 (x86) & ELF64 (x86-64 / ARM64) binary loader.
 * Recovers executable/data/NOBITS (.bss) sections, .symtab/.dynsym symbols,
 * .rela.plt/.rela.dyn + .plt/.plt.sec/.plt.got imports, DWARF .eh_frame FDE function boundaries,
 * and recursive-descent function discovery for stripped PIE/non-PIE ELF binaries.
 */
final class ElfLoader {
    private ElfLoader() {}

    static boolean isElf(byte[] data) {
        return data.length >= 52 && data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F';
    }

    static Image parse(String name, byte[] data) throws IOException {
        var b = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        if (data[5] != 1) {
            throw new IOException(I18n.t("현재 ELF 로더는 Little-Endian ELF32/ELF64만 지원합니다.", "ELF loader currently supports little-endian ELF32/ELF64 only."));
        }
        if (data[4] == 1) return parse32(name, data, b);
        if (data[4] != 2 || data.length < 64) {
            throw new IOException(I18n.t("현재 ELF 로더는 32/64-bit Little-Endian ELF만 지원합니다.", "ELF loader supports 32/64-bit little-endian ELF only."));
        }
        int machine = Short.toUnsignedInt(b.getShort(18));
        Image.Isa isa;
        if (machine == 62) isa = Image.Isa.X86;        // EM_X86_64
        else if (machine == 183) isa = Image.Isa.ARM64; // EM_AARCH64
        else throw new IOException(I18n.t("지원하지 않는 ELF 아키텍처 (e_machine=" + machine + ", 지원: x86-64/ARM64)", "Unsupported ELF architecture (e_machine=" + machine + ", supported: x86-64/ARM64)"));

        long entryVa = b.getLong(24);
        long shoff = b.getLong(40);
        int shentsize = Short.toUnsignedInt(b.getShort(58));
        int shnum = Short.toUnsignedInt(b.getShort(60));
        int shstrndx = Short.toUnsignedInt(b.getShort(62));

        if (shoff <= 0 || shnum == 0 || shentsize < 64 || shoff + (long) shnum * shentsize > data.length) {
            throw new IOException(I18n.t("ELF 섹션 헤더 테이블이 없거나 잘렸습니다.", "ELF section header table is missing or truncated."));
        }

        int shstrOff = 0, shstrSize = 0;
        if (shstrndx < shnum) {
            int p = (int) (shoff + (long) shstrndx * shentsize);
            shstrOff = (int) b.getLong(p + 24);
            shstrSize = (int) b.getLong(p + 32);
        }

        long minVa = Long.MAX_VALUE;
        record RawSec(String name, int type, long flags, long va, int off, int size, int link, int entsize) {}
        List<RawSec> rawSecs = new ArrayList<>();
        for (int i = 0; i < shnum; i++) {
            int p = (int) (shoff + (long) i * shentsize);
            int nameOff = b.getInt(p);
            int type = b.getInt(p + 4);
            long flags = b.getLong(p + 8);
            long va = b.getLong(p + 16);
            long off = b.getLong(p + 24);
            long size = b.getLong(p + 32);
            int link = b.getInt(p + 40);
            int entsize = (int) b.getLong(p + 56);
            String sname = readCString(data, shstrOff + nameOff, shstrOff + shstrSize);
            if ((flags & 0x2L) != 0 && va > 0 && va < minVa) minVa = va;
            rawSecs.add(new RawSec(sname, type, flags, va, (int) off, (int) size, link, entsize));
        }
        long base = minVa == Long.MAX_VALUE ? 0L : (minVa & ~0xFFFL);

        List<Image.SectionInfo> sections = new ArrayList<>();
        for (var rs : rawSecs) {
            if ((rs.flags & 0x2L) == 0 || rs.size <= 0) continue; // SHF_ALLOC only
            long rva = rs.va - base;
            if (rva < 0) continue;
            int chars = 0x40000000; // readable
            if ((rs.flags & 0x1L) != 0) chars |= 0x80000000; // SHF_WRITE
            if ((rs.flags & 0x4L) != 0) chars |= 0x20000000; // SHF_EXECINSTR
            if (rs.type == 8) {
                // SHT_NOBITS (.bss / .tbss): zero-initialized virtual data section (0 raw bytes)
                sections.add(new Image.SectionInfo(rs.name.isEmpty() ? ".bss" : rs.name, rva, 0, 0, rs.size, chars));
                continue;
            }
            if (rs.off < 0 || rs.off + rs.size > data.length) continue;
            sections.add(new Image.SectionInfo(rs.name.isEmpty() ? ".sec" : rs.name, rva, rs.off, rs.size, rs.size, chars));
        }
        sections.sort(Comparator.comparingLong(Image.SectionInfo::rva));

        // 1. Parse .symtab (type 2) and .dynsym (type 11) for symbols, function bounds, and indexed dynSym table
        Map<Long, String> elfSyms = new TreeMap<>();
        NavigableMap<Long, Long> symFuncs = new TreeMap<>();
        Map<Integer, String[]> symTablesBySec = new HashMap<>();
        for (int si = 0; si < rawSecs.size(); si++) {
            var rs = rawSecs.get(si);
            if ((rs.type != 2 && rs.type != 11) || rs.entsize < 24 || rs.link < 0 || rs.link >= rawSecs.size()) continue;
            var strSec = rawSecs.get(rs.link);
            int count = rs.size / rs.entsize;
            String[] names = new String[count];
            for (int i = 0; i < count; i++) {
                int p = rs.off + i * rs.entsize;
                if (p + 24 > data.length) break;
                int stName = b.getInt(p);
                int stInfo = data[p + 4] & 0xff;
                int stType = stInfo & 0x0f;
                long stVal = b.getLong(p + 8);
                long stSize = b.getLong(p + 16);
                String symName = readCString(data, strSec.off + stName, strSec.off + strSec.size);
                names[i] = symName;
                if (stVal == 0 || stVal < base) continue;
                long rva = stVal - base;
                if (!symName.isEmpty()) elfSyms.putIfAbsent(rva, Demangler.demangle(symName));
                if (stType == 2 && stSize > 0 && stSize <= 2 * 1024 * 1024) {
                    symFuncs.putIfAbsent(rva, rva + stSize);
                }
            }
            symTablesBySec.put(si, names);
        }

        // 2. Parse .rela.plt / .rela.dyn (SHT_RELA type 4) to map GOT slots -> external import symbol names
        Map<Long, String> elfImports = new TreeMap<>();
        for (var rs : rawSecs) {
            if (rs.type != 4 || rs.entsize < 24 || rs.off < 0 || rs.off + rs.size > data.length) continue;
            String[] syms = symTablesBySec.get(rs.link);
            if (syms == null) continue;
            int count = rs.size / rs.entsize;
            for (int i = 0; i < count; i++) {
                int p = rs.off + i * rs.entsize;
                long rOffset = b.getLong(p);
                long rInfo = b.getLong(p + 8);
                int symIdx = (int) (rInfo >>> 32);
                int relType = (int) (rInfo & 0xffffffffL);
                if (symIdx <= 0 || symIdx >= syms.length) continue;
                String symName = syms[symIdx];
                if (symName == null || symName.isEmpty() || rOffset < base) continue;
                // R_X86_64_JUMP_SLOT (7), R_X86_64_GLOB_DAT (6), R_X86_64_64 (1), R_AARCH64_JUMP_SLOT (1026), GLOB_DAT (1025)
                if (relType == 7 || relType == 6 || relType == 1 || relType == 1026 || relType == 1025) {
                    long gotRva = rOffset - base;
                    elfImports.putIfAbsent(gotRva, symName);
                }
            }
        }

        // 3. Parse DWARF .eh_frame FDEs for exact compiled function boundaries (critical for stripped ELF64!)
        NavigableMap<Long, Long> ehFuncs = new TreeMap<>();
        for (var rs : rawSecs) {
            if (".eh_frame".equals(rs.name) && rs.size > 0 && rs.off >= 0 && rs.off + rs.size <= data.length) {
                parseEhFrame(data, b, rs.off, rs.size, rs.va, base, 8, ehFuncs);
            }
        }

        // 4. Collect function seeds: entry, .init_array/.fini_array, symFuncs, ehFuncs, and PLT stub entries
        long entryRva = entryVa >= base ? entryVa - base : 0L;
        TreeSet<Long> seeds = new TreeSet<>();
        if (entryRva > 0) seeds.add(entryRva);
        seeds.addAll(symFuncs.keySet());
        seeds.addAll(ehFuncs.keySet());
        for (var rs : rawSecs) {
            if ((".init_array".equals(rs.name) || ".fini_array".equals(rs.name))
                    && rs.off >= 0 && rs.off + rs.size <= data.length) {
                for (int off = 0; off + 8 <= rs.size; off += 8) {
                    long fnVa = b.getLong(rs.off + off);
                    if (fnVa > base) seeds.add(fnVa - base);
                }
            }
        }

        // 5. Identify PLT stubs (.plt.sec / .plt.got / .plt) jumping through GOT slots in elfImports
        NavigableMap<Long, Long> pltStubs = new TreeMap<>();
        if (isa == Image.Isa.X86) {
            for (var sec : sections) {
                if (!sec.executable() || sec.mappedSize() < 6) continue;
                String sn = sec.name();
                if (!sn.equals(".plt.sec") && !sn.equals(".plt.got") && !sn.equals(".plt")) continue;
                scanX86PltStubs(data, b, sec, elfImports, pltStubs);
            }
        }

        // Merge authoritative bounds: PLT stubs first inside .plt* sections (overrides section-wide .eh_frame PLT FDEs),
        // then .eh_frame UNWIND FDEs and .symtab/.dynsym function bounds.
        NavigableMap<Long, Long> primaryBounds = new TreeMap<>();
        primaryBounds.putAll(pltStubs);
        for (var e : ehFuncs.entrySet()) {
            boolean inPltStub = !pltStubs.subMap(e.getKey(), true, e.getValue(), false).isEmpty();
            if (!inPltStub) primaryBounds.putIfAbsent(e.getKey(), e.getValue());
        }
        for (var e : symFuncs.entrySet()) primaryBounds.putIfAbsent(e.getKey(), e.getValue());

        if (isa == Image.Isa.X86) {
            for (var sec : sections) {
                if (!sec.executable() || sec.mappedSize() == 0) continue;
                long secEnd = sec.rva() + sec.mappedSize();
                for (var e : primaryBounds.subMap(sec.rva(), true, secEnd, false).entrySet()) {
                    long a = e.getKey(), z = Math.min(e.getValue(), secEnd);
                    if (z > a) Image.collectCallSeeds(data, 64, base, sec.raw(a), a, (int) (z - a), seeds);
                }
            }
        }

        List<Image.Range> ranges = new ArrayList<>();
        for (var sec : sections) {
            if (!sec.executable() || sec.mappedSize() == 0) continue;
            long cursor = sec.rva(), secEnd = sec.rva() + sec.mappedSize();
            List<long[]> fixedSpans = new ArrayList<>();
            NavigableMap<Long, Image.Range> merged = new TreeMap<>();
            for (var e : primaryBounds.subMap(sec.rva(), true, secEnd, false).entrySet()) {
                long a = e.getKey(), z = Math.min(e.getValue(), secEnd);
                if (a < cursor || z <= a) continue;
                Image.Origin org = ehFuncs.containsKey(a) ? Image.Origin.UNWIND : Image.Origin.DISCOVERED;
                fixedSpans.add(new long[]{a, z});
                merged.put(a, new Image.Range(a, sec.raw(a), (int) (z - a), org));
                cursor = z;
            }
            if (isa == Image.Isa.X86 && !sec.name().startsWith(".plt")) {
                NavigableMap<Long, Long> discovered = Image.discoverInSection(
                    data, 64, base, sec, sections, fixedSpans, seeds);
                for (var e : discovered.entrySet()) {
                    long a = e.getKey(), z = Math.min(e.getValue(), secEnd);
                    if (z > a) merged.putIfAbsent(a, new Image.Range(a, sec.raw(a), (int) (z - a), Image.Origin.DISCOVERED));
                }
            } else if (merged.isEmpty() && entryRva >= sec.rva() && entryRva < secEnd) {
                long z = Math.min(secEnd, entryRva + 4096);
                merged.put(entryRva, new Image.Range(entryRva, sec.raw(entryRva), (int) (z - entryRva), Image.Origin.DISCOVERED));
            }
            cursor = sec.rva();
            for (var r : merged.values()) {
                if (r.start() < cursor) continue;
                addGaps(ranges, sec, cursor, r.start());
                ranges.add(r);
                cursor = r.end();
            }
            addGaps(ranges, sec, cursor, secEnd);
        }
        if (ranges.isEmpty()) throw new IOException(I18n.t("ELF 실행 가능한 코드 섹션이 없습니다.", "ELF binary has no executable code sections."));
        return new Image(name, data, base, entryRva, sha256(data), List.copyOf(ranges), 64,
            List.copyOf(sections), Image.Format.ELF, isa, Map.copyOf(elfSyms), Map.copyOf(elfImports));
    }

    private static Image parse32(String name, byte[] data, ByteBuffer b) throws IOException {
        int machine = Short.toUnsignedInt(b.getShort(18));
        if (machine != 3) { // EM_386
            throw new IOException(I18n.t("지원하지 않는 ELF32 아키텍처 (e_machine=" + machine + ", 지원: x86 EM_386)", "Unsupported ELF32 architecture (e_machine=" + machine + ", supported: x86 EM_386)"));
        }
        long entryVa = Integer.toUnsignedLong(b.getInt(24));
        long shoff = Integer.toUnsignedLong(b.getInt(32));
        int shentsize = Short.toUnsignedInt(b.getShort(46));
        int shnum = Short.toUnsignedInt(b.getShort(48));
        int shstrndx = Short.toUnsignedInt(b.getShort(50));
        if (shoff <= 0 || shnum == 0 || shentsize < 40 || shoff + (long) shnum * shentsize > data.length) {
            throw new IOException(I18n.t("ELF32 섹션 헤더 테이블이 없거나 잘렸습니다.", "ELF32 section header table is missing or truncated."));
        }
        int shstrOff = 0, shstrSize = 0;
        if (shstrndx < shnum) {
            int p = (int) (shoff + (long) shstrndx * shentsize);
            shstrOff = b.getInt(p + 16);
            shstrSize = b.getInt(p + 20);
        }
        long minVa = Long.MAX_VALUE;
        record RawSec32(String name, int type, long flags, long va, int off, int size, int link, int entsize) {}
        List<RawSec32> rawSecs = new ArrayList<>();
        for (int i = 0; i < shnum; i++) {
            int p = (int) (shoff + (long) i * shentsize);
            int nameOff = b.getInt(p);
            int type = b.getInt(p + 4);
            long flags = Integer.toUnsignedLong(b.getInt(p + 8));
            long va = Integer.toUnsignedLong(b.getInt(p + 12));
            int off = b.getInt(p + 16);
            int size = b.getInt(p + 20);
            int link = b.getInt(p + 24);
            int entsize = b.getInt(p + 36);
            String sname = readCString(data, shstrOff + nameOff, shstrOff + shstrSize);
            if ((flags & 0x2L) != 0 && va > 0 && va < minVa) minVa = va;
            rawSecs.add(new RawSec32(sname, type, flags, va, off, size, link, entsize));
        }
        long base = minVa == Long.MAX_VALUE ? 0L : (minVa & ~0xFFFL);
        List<Image.SectionInfo> sections = new ArrayList<>();
        for (var rs : rawSecs) {
            if ((rs.flags & 0x2L) == 0 || rs.size <= 0) continue;
            long rva = rs.va - base;
            if (rva < 0) continue;
            int chars = 0x40000000 | ((rs.flags & 0x1L) != 0 ? 0x80000000 : 0) | ((rs.flags & 0x4L) != 0 ? 0x20000000 : 0);
            if (rs.type == 8) {
                sections.add(new Image.SectionInfo(rs.name.isEmpty() ? ".bss" : rs.name, rva, 0, 0, rs.size, chars));
                continue;
            }
            if (rs.off < 0 || rs.off + rs.size > data.length) continue;
            sections.add(new Image.SectionInfo(rs.name.isEmpty() ? ".sec" : rs.name, rva, rs.off, rs.size, rs.size, chars));
        }
        sections.sort(Comparator.comparingLong(Image.SectionInfo::rva));

        Map<Long, String> elfSyms = new TreeMap<>();
        NavigableMap<Long, Long> funcBounds = new TreeMap<>();
        Map<Integer, String[]> symTablesBySec = new HashMap<>();
        for (int si = 0; si < rawSecs.size(); si++) {
            var rs = rawSecs.get(si);
            if ((rs.type != 2 && rs.type != 11) || rs.entsize < 16 || rs.link < 0 || rs.link >= rawSecs.size()) continue;
            var strSec = rawSecs.get(rs.link);
            int count = rs.size / rs.entsize;
            String[] names = new String[count];
            for (int i = 0; i < count; i++) {
                int p = rs.off + i * rs.entsize;
                if (p + 16 > data.length) break;
                int stName = b.getInt(p);
                long stVal = Integer.toUnsignedLong(b.getInt(p + 4));
                long stSize = Integer.toUnsignedLong(b.getInt(p + 8));
                int stType = data[p + 12] & 0x0f;
                String symName = readCString(data, strSec.off + stName, strSec.off + strSec.size);
                names[i] = symName;
                if (stVal == 0 || stVal < base) continue;
                long rva = stVal - base;
                if (!symName.isEmpty()) elfSyms.putIfAbsent(rva, Demangler.demangle(symName));
                if (stType == 2 && stSize > 0 && stSize <= 2 * 1024 * 1024) funcBounds.putIfAbsent(rva, rva + stSize);
            }
            symTablesBySec.put(si, names);
        }

        Map<Long, String> elfImports = new TreeMap<>();
        for (var rs : rawSecs) {
            if (rs.type != 9 || rs.entsize < 8 || rs.off < 0 || rs.off + rs.size > data.length) continue; // SHT_REL
            String[] syms = symTablesBySec.get(rs.link);
            if (syms == null) continue;
            int count = rs.size / rs.entsize;
            for (int i = 0; i < count; i++) {
                int p = rs.off + i * rs.entsize;
                long rOffset = Integer.toUnsignedLong(b.getInt(p));
                int rInfo = b.getInt(p + 4);
                int symIdx = rInfo >>> 8;
                int relType = rInfo & 0xff;
                if (symIdx <= 0 || symIdx >= syms.length) continue;
                String symName = syms[symIdx];
                if (symName == null || symName.isEmpty() || rOffset < base) continue;
                if (relType == 7 || relType == 6 || relType == 1) elfImports.putIfAbsent(rOffset - base, symName);
            }
        }

        NavigableMap<Long, Long> ehFuncs = new TreeMap<>();
        for (var rs : rawSecs) {
            if (".eh_frame".equals(rs.name) && rs.size > 0 && rs.off >= 0 && rs.off + rs.size <= data.length) {
                parseEhFrame(data, b, rs.off, rs.size, rs.va, base, 4, ehFuncs);
            }
        }
        for (var e : ehFuncs.entrySet()) funcBounds.putIfAbsent(e.getKey(), e.getValue());

        long entryRva = entryVa >= base ? entryVa - base : 0L;
        TreeSet<Long> seeds = new TreeSet<>(funcBounds.keySet());
        if (entryRva > 0) seeds.add(entryRva);

        List<Image.Range> ranges = new ArrayList<>();
        for (var sec : sections) {
            if (!sec.executable() || sec.mappedSize() == 0) continue;
            long cursor = sec.rva(), secEnd = sec.rva() + sec.mappedSize();
            List<long[]> fixedSpans = new ArrayList<>();
            NavigableMap<Long, Image.Range> merged = new TreeMap<>();
            for (var e : funcBounds.subMap(sec.rva(), true, secEnd, false).entrySet()) {
                long a = e.getKey(), z = Math.min(e.getValue(), secEnd);
                if (a < cursor || z <= a) continue;
                Image.Origin org = ehFuncs.containsKey(a) ? Image.Origin.UNWIND : Image.Origin.DISCOVERED;
                fixedSpans.add(new long[]{a, z});
                merged.put(a, new Image.Range(a, sec.raw(a), (int) (z - a), org));
                cursor = z;
            }
            if (!sec.name().startsWith(".plt")) {
                NavigableMap<Long, Long> discovered = Image.discoverInSection(
                    data, 32, base, sec, sections, fixedSpans, seeds);
                for (var e : discovered.entrySet()) {
                    long a = e.getKey(), z = Math.min(e.getValue(), secEnd);
                    if (z > a) merged.putIfAbsent(a, new Image.Range(a, sec.raw(a), (int) (z - a), Image.Origin.DISCOVERED));
                }
            }
            cursor = sec.rva();
            for (var r : merged.values()) {
                if (r.start() < cursor) continue;
                addGaps(ranges, sec, cursor, r.start());
                ranges.add(r);
                cursor = r.end();
            }
            addGaps(ranges, sec, cursor, secEnd);
        }
        if (ranges.isEmpty()) throw new IOException(I18n.t("ELF32 실행 가능한 코드 섹션이 없습니다.", "ELF32 binary has no executable code sections."));
        return new Image(name, data, base, entryRva, sha256(data), List.copyOf(ranges), 32,
            List.copyOf(sections), Image.Format.ELF, Image.Isa.X86, Map.copyOf(elfSyms), Map.copyOf(elfImports));
    }

    /** Scan x86-64 `.plt.sec`, `.plt.got`, and `.plt` stubs (`[endbr64;] jmp [rip+disp32]`) referencing GOT imports. */
    private static void scanX86PltStubs(byte[] data, ByteBuffer b, Image.SectionInfo sec,
                                        Map<Long, String> elfImports, NavigableMap<Long, Long> pltStubs) {
        int rawStart = sec.rawOffset();
        int len = sec.mappedSize();
        for (int off = 0; off + 6 <= len; ) {
            int p = rawStart + off;
            long stubRva = sec.rva() + off;
            // Intel CET PLT stub: `endbr64 (F3 0F 1E FA); jmp qword ptr [rip + disp32] (FF 25 ..)` (16-byte stride)
            if (off + 10 <= len && (data[p] & 0xff) == 0xf3 && (data[p + 1] & 0xff) == 0x0f
                    && (data[p + 2] & 0xff) == 0x1e && (data[p + 3] & 0xff) == 0xfa
                    && (data[p + 4] & 0xff) == 0xff && (data[p + 5] & 0xff) == 0x25) {
                int disp = b.getInt(p + 6);
                long gotRva = stubRva + 10 + disp;
                if (elfImports.containsKey(gotRva)) {
                    int stubSz = Math.min(16, len - off);
                    pltStubs.putIfAbsent(stubRva, stubRva + stubSz);
                    off += stubSz;
                    continue;
                }
            }
            // Classic PLT stub: `jmp qword ptr [rip + disp32] (FF 25 ..)`
            if ((data[p] & 0xff) == 0xff && (data[p + 1] & 0xff) == 0x25) {
                int disp = b.getInt(p + 2);
                long gotRva = stubRva + 6 + disp;
                if (elfImports.containsKey(gotRva)) {
                    int stubSz = Math.min(sec.name().equals(".plt.got") ? 8 : 16, len - off);
                    pltStubs.putIfAbsent(stubRva, stubRva + stubSz);
                    off += stubSz;
                    continue;
                }
            }
            off++;
        }
    }

    /** Parse DWARF `.eh_frame` CIE + FDE records to recover exact function ranges on stripped ELF binaries. */
    private static void parseEhFrame(byte[] data, ByteBuffer b, int ehOff, int ehSize,
                                     long ehVa, long base, int ptrBytes, NavigableMap<Long, Long> out) {
        int end = Math.min(data.length, ehOff + ehSize);
        Map<Integer, Integer> cieFdeEnc = new HashMap<>();
        int pos = ehOff;
        while (pos + 4 <= end) {
            int recStart = pos;
            long len = Integer.toUnsignedLong(b.getInt(pos));
            pos += 4;
            if (len == 0) break;
            if (len == 0xffffffffL) {
                if (pos + 8 > end) break;
                len = b.getLong(pos);
                pos += 8;
            }
            if (len < 4 || len > end - pos) break;
            int recEnd = pos + (int) len;
            int cieFieldOff = pos;
            int cieId = b.getInt(pos);
            pos += 4;

            if (cieId == 0) {
                // CIE record
                int p = pos;
                if (p >= recEnd) { pos = recEnd; continue; }
                int version = data[p++] & 0xff;
                int augStart = p;
                while (p < recEnd && data[p] != 0) p++;
                String aug = new String(data, augStart, p - augStart, StandardCharsets.US_ASCII);
                if (p < recEnd) p++; // skip NUL
                // Skip eh_data (if "eh"), code_alignment_factor (ULEB), data_alignment_factor (SLEB), return_address_register
                if (aug.contains("eh")) p += ptrBytes;
                p = skipLeb128(data, p, recEnd);
                p = skipLeb128(data, p, recEnd);
                p = version == 1 ? p + 1 : skipLeb128(data, p, recEnd);
                int fdeEnc = 0x00; // DW_EH_PE_absptr
                if (aug.startsWith("z") && p < recEnd) {
                    p = skipLeb128(data, p, recEnd); // augmentation data length
                    for (int ai = 1; ai < aug.length() && p < recEnd; ai++) {
                        char ch = aug.charAt(ai);
                        if (ch == 'L') {
                            p++;
                        } else if (ch == 'P') {
                            int pEnc = data[p++] & 0xff;
                            int sz = ehEncodedSize(data, p, recEnd, pEnc, ptrBytes);
                            if (sz < 0) break;
                            p += sz;
                        } else if (ch == 'R') {
                            fdeEnc = data[p++] & 0xff;
                        }
                    }
                }
                cieFdeEnc.put(recStart, fdeEnc);
            } else {
                // FDE record
                int ciePtr = cieFieldOff - cieId;
                int fdeEnc = cieFdeEnc.getOrDefault(ciePtr, 0x1b); // default pcrel | sdata4
                if (fdeEnc != 0xff) { // DW_EH_PE_omit
                    int p = pos;
                    long fieldVa = ehVa + (p - ehOff);
                    long[] beginRes = decodeEhPtr(data, b, p, recEnd, fdeEnc, fieldVa, ehVa, ptrBytes, true);
                    if (beginRes != null) {
                        long pcBeginVa = beginRes[0];
                        int p2 = (int) beginRes[1];
                        long[] rangeRes = decodeEhPtr(data, b, p2, recEnd, fdeEnc & 0x0f, 0L, 0L, ptrBytes, false);
                        if (rangeRes != null) {
                            long pcRange = rangeRes[0];
                            if (pcBeginVa >= base && pcRange > 0 && pcRange <= 2 * 1024 * 1024) {
                                long rva = pcBeginVa - base;
                                out.putIfAbsent(rva, rva + pcRange);
                            }
                        }
                    }
                }
            }
            pos = recEnd;
        }
    }

    private static int skipLeb128(byte[] data, int p, int end) {
        while (p < end) {
            int b = data[p++] & 0xff;
            if ((b & 0x80) == 0) break;
        }
        return p;
    }

    private static int ehEncodedSize(byte[] data, int p, int end, int enc, int ptrBytes) {
        if (enc == 0xff) return 0;
        return switch (enc & 0x0f) {
            case 0x00 -> ptrBytes;
            case 0x01, 0x09 -> skipLeb128(data, p, end) - p;
            case 0x02, 0x0a -> 2;
            case 0x03, 0x0b -> 4;
            case 0x04, 0x0c -> 8;
            default -> -1;
        };
    }

    /** Decode a DWARF EH pointer or range; returns {decodedValue, nextOffset} or null. */
    private static long[] decodeEhPtr(byte[] data, ByteBuffer b, int p, int end, int enc,
                                      long fieldVa, long ehVa, int ptrBytes, boolean applyBase) {
        int valEnc = enc & 0x0f;
        long val;
        int next;
        switch (valEnc) {
            case 0x00 -> { // absptr
                if (p + ptrBytes > end) return null;
                val = ptrBytes == 8 ? b.getLong(p) : Integer.toUnsignedLong(b.getInt(p));
                next = p + ptrBytes;
            }
            case 0x02 -> { if (p + 2 > end) return null; val = Short.toUnsignedLong(b.getShort(p)); next = p + 2; }
            case 0x03 -> { if (p + 4 > end) return null; val = Integer.toUnsignedLong(b.getInt(p)); next = p + 4; }
            case 0x04 -> { if (p + 8 > end) return null; val = b.getLong(p); next = p + 8; }
            case 0x0a -> { if (p + 2 > end) return null; val = b.getShort(p); next = p + 2; }
            case 0x0b -> { if (p + 4 > end) return null; val = b.getInt(p); next = p + 4; }
            case 0x0c -> { if (p + 8 > end) return null; val = b.getLong(p); next = p + 8; }
            default -> { return null; }
        }
        if (applyBase) {
            int app = enc & 0x70;
            if (app == 0x10) val += fieldVa;       // DW_EH_PE_pcrel
            else if (app == 0x30) val += ehVa;     // DW_EH_PE_datarel
        }
        return new long[]{val, next};
    }

    private static void addGaps(List<Image.Range> list, Image.SectionInfo s, long from, long to) {
        for (long pos = from; pos < to; pos += 4096) {
            list.add(new Image.Range(pos, s.raw(pos), (int) Math.min(to - pos, 4096), Image.Origin.GAP));
        }
    }

    private static String readCString(byte[] data, int start, int limit) {
        if (start < 0 || start >= data.length) return "";
        int end = Math.min(data.length, limit > start ? limit : data.length);
        int p = start;
        while (p < end && data[p] != 0 && p - start < 2048) p++;
        return new String(data, start, p - start, StandardCharsets.UTF_8);
    }

    private static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException e) { throw new AssertionError(e); }
    }
}
