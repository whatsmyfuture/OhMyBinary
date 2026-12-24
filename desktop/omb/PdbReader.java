package omb;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

/**
 * Pure-Java Windows PDB 7.0 (MSF 7.00) symbol & type reader.
 * Extracts public & procedure symbols (S_PUB32 / S_GPROC32 / S_LPROC32 / S_GPROC32_ID / S_LPROC32_ID / S_GDATA32),
 * TPI Stream 2 structs, unions, and enums (LF_STRUCTURE / LF_CLASS / LF_UNION / LF_ENUM / LF_ENUMERATE),
 * and DBI Module Stream local/parameter stack slots (S_REGREL32 / S_BPREL32 / S_LOCAL + S_DEFRANGE_*).
 */
final class PdbReader {
    record PdbData(Map<Long, String> symbols, List<String> structDefs) {}
    record TpiData(List<String> structDefs, List<String> enumDefs) {}
    record PdbFullData(
        Map<Long, String> symbols,
        List<String> structDefs,
        List<String> enumDefs,
        Map<Long, Map<String, String>> funcLocals
    ) {}

    private static final byte[] MAGIC = "Microsoft C/C++ MSF 7.00\r\n\u001aDS\0\0\0".getBytes(StandardCharsets.ISO_8859_1);
    private static final int MAX_MODULE_COUNT = 4096;
    private static final int MAX_MODULE_TOTAL_BYTES = 64 * 1024 * 1024;
    private static final int MAX_TPI_TYPES = 1024;

    private PdbReader() {}

    static Map<Long, String> load(Path pdbFile, Image image) throws IOException {
        return loadRich(pdbFile, image).symbols();
    }

    static PdbData loadFull(Path pdbFile, Image image) throws IOException {
        var r = loadRich(pdbFile, image);
        return new PdbData(r.symbols(), r.structDefs());
    }

    static PdbFullData loadRich(Path pdbFile, Image image) throws IOException {
        if (!Files.isRegularFile(pdbFile)) throw new IOException(I18n.t("PDB 파일을 찾을 수 없습니다: ", "PDB file not found: ") + pdbFile);
        if (Files.size(pdbFile) > 512L * 1024 * 1024) throw new IOException(I18n.t("PDB 크기 제한 초과 (512 MiB)", "PDB exceeds 512 MiB limit"));
        return parseRich(Files.readAllBytes(pdbFile), image);
    }

    static Map<Long, String> parse(byte[] data, Image image) throws IOException {
        return parseRich(data, image).symbols();
    }

    static PdbData parseFull(byte[] data, Image image) throws IOException {
        var r = parseRich(data, image);
        return new PdbData(r.symbols(), r.structDefs());
    }

    static PdbFullData parseRich(byte[] data, Image image) throws IOException {
        if (data.length < 64) throw new IOException(I18n.t("잘못된 PDB 파일", "Invalid PDB file"));
        for (int i = 0; i < MAGIC.length; i++) {
            if (data[i] != MAGIC[i]) throw new IOException(I18n.t("MSF 7.00 PDB 헤더가 아닙니다.", "Not an MSF 7.00 PDB file."));
        }
        var b = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        int blockSize = b.getInt(32);
        int dirBytes = b.getInt(44);
        int blockMapAddr = b.getInt(52);
        if (blockSize < 512 || (blockSize & (blockSize - 1)) != 0 || dirBytes <= 0 || blockMapAddr <= 0) {
            throw new IOException(I18n.t("손상된 PDB SuperBlock", "Corrupt PDB SuperBlock"));
        }
        int dirBlockCount = (dirBytes + blockSize - 1) / blockSize;
        int mapOff = blockMapAddr * blockSize;
        if (mapOff + dirBlockCount * 4 > data.length) throw new IOException(I18n.t("잘린 PDB 디렉터리 맵", "Truncated PDB directory map"));

        int[] dirBlocks = new int[dirBlockCount];
        for (int i = 0; i < dirBlockCount; i++) dirBlocks[i] = b.getInt(mapOff + i * 4);
        byte[] dirBuf = readBlocks(data, blockSize, dirBlocks, dirBytes);
        var db = ByteBuffer.wrap(dirBuf).order(ByteOrder.LITTLE_ENDIAN);

        int numStreams = db.getInt(0);
        if (numStreams < 4 || numStreams > 100_000) throw new IOException(I18n.t("잘못된 PDB 스트림 개수", "Invalid PDB stream count"));
        int[] streamSizes = new int[numStreams];
        for (int i = 0; i < numStreams; i++) streamSizes[i] = db.getInt(4 + i * 4);

        int pos = 4 + numStreams * 4;
        int[][] streamBlocks = new int[numStreams][];
        for (int i = 0; i < numStreams; i++) {
            int sz = streamSizes[i];
            if (sz <= 0 || sz == -1) { streamBlocks[i] = new int[0]; continue; }
            int cnt = (sz + blockSize - 1) / blockSize;
            if (pos + cnt * 4 > dirBuf.length) throw new IOException(I18n.t("잘린 PDB 스트림 블록 테이블", "Truncated PDB stream block table"));
            streamBlocks[i] = new int[cnt];
            for (int k = 0; k < cnt; k++) {
                streamBlocks[i][k] = db.getInt(pos);
                pos += 4;
            }
        }

        // Stream 2 = TPI Stream (CodeView LF_STRUCTURE / LF_CLASS / LF_UNION / LF_ENUM / LF_FIELDLIST)
        TpiData tpiData = new TpiData(List.of(), List.of());
        if (streamSizes[2] >= 56 && streamSizes[2] <= 32 * 1024 * 1024) {
            try {
                byte[] tpi = readBlocks(data, blockSize, streamBlocks[2], streamSizes[2]);
                tpiData = parseTpiAll(tpi);
            } catch (Exception ignored) {}
        }

        // Stream 3 = DBI Stream
        if (streamSizes[3] < 64) throw new IOException(I18n.t("DBI 스트림 누락", "Missing PDB DBI stream"));
        byte[] dbi = readBlocks(data, blockSize, streamBlocks[3], streamSizes[3]);
        var dbiBuf = ByteBuffer.wrap(dbi).order(ByteOrder.LITTLE_ENDIAN);
        int symRecStream = Short.toUnsignedInt(dbiBuf.getShort(20));

        var sections = image.sections();
        Map<Long, String> out = new LinkedHashMap<>();

        if (symRecStream < numStreams && streamSizes[symRecStream] > 0) {
            byte[] syms = readBlocks(data, blockSize, streamBlocks[symRecStream], streamSizes[symRecStream]);
            parseGlobalSymRecords(syms, sections, out);
        }

        // Parse DBI ModInfo substream -> per-module CodeView symbol streams for function locals & parameters
        Map<Long, Map<String, String>> funcLocals = new LinkedHashMap<>();
        parseDbiModules(data, blockSize, numStreams, streamSizes, streamBlocks, dbi, dbiBuf, sections, out, funcLocals);

        if (out.isEmpty() && (symRecStream >= numStreams || streamSizes[symRecStream] <= 0) && funcLocals.isEmpty()) {
            throw new IOException(I18n.t("PDB 심볼 레코드 스트림 없음", "Missing PDB symbol record stream"));
        }

        Map<Long, Map<String, String>> frozenLocals = new LinkedHashMap<>();
        funcLocals.forEach((k, v) -> frozenLocals.put(k, Collections.unmodifiableMap(v)));
        return new PdbFullData(
            Collections.unmodifiableMap(out),
            tpiData.structDefs(),
            tpiData.enumDefs(),
            Collections.unmodifiableMap(frozenLocals)
        );
    }

    private static void parseGlobalSymRecords(byte[] syms, List<Image.SectionInfo> sections, Map<Long, String> out) {
        var sb = ByteBuffer.wrap(syms).order(ByteOrder.LITTLE_ENDIAN);
        int p = 0;
        while (p + 4 <= syms.length) {
            int recLen = Short.toUnsignedInt(sb.getShort(p));
            if (recLen < 2 || p + 2 + recLen > syms.length) break;
            int recEnd = p + 2 + recLen;
            int kind = Short.toUnsignedInt(sb.getShort(p + 2));

            int off = -1, seg = -1, nameStart = -1;
            if (kind == 0x110E && p + 14 <= recEnd) { // S_PUB32
                off = sb.getInt(p + 8);
                seg = Short.toUnsignedInt(sb.getShort(p + 12));
                nameStart = p + 14;
            } else if ((kind == 0x110C || kind == 0x110D) && p + 14 <= recEnd) { // S_LDATA32 / S_GDATA32
                off = sb.getInt(p + 8);
                seg = Short.toUnsignedInt(sb.getShort(p + 12));
                nameStart = p + 14;
            } else if ((kind == 0x110F || kind == 0x1110 || kind == 0x1146 || kind == 0x1147) && p + 40 <= recEnd) {
                // S_LPROC32 / S_GPROC32 / S_LPROC32_ID / S_GPROC32_ID
                off = sb.getInt(p + 32);
                seg = Short.toUnsignedInt(sb.getShort(p + 36));
                nameStart = p + 39;
            }

            if (seg >= 1 && seg <= sections.size() && off >= 0 && nameStart > 0 && nameStart < recEnd) {
                int end = nameStart;
                while (end < recEnd && syms[end] != 0) end++;
                if (end > nameStart) {
                    String raw = new String(syms, nameStart, end - nameStart, StandardCharsets.UTF_8);
                    long rva = sections.get(seg - 1).rva() + Integer.toUnsignedLong(off);
                    String pretty = Demangler.demangle(raw);
                    out.putIfAbsent(rva, pretty);
                }
            }
            p = recEnd;
        }
    }

    /** Walk DBI Stream 3 ModInfo substream and parse each module's CodeView symbol stream for locals & params. */
    private static void parseDbiModules(
            byte[] data, int blockSize, int numStreams, int[] streamSizes, int[][] streamBlocks,
            byte[] dbi, ByteBuffer dbiBuf, List<Image.SectionInfo> sections,
            Map<Long, String> symbols, Map<Long, Map<String, String>> funcLocals) {
        if (dbi.length < 64) return;
        int modInfoSize = dbiBuf.getInt(24);
        if (modInfoSize <= 0 || 64 + modInfoSize > dbi.length) return;

        int mp = 64;
        int modEnd = 64 + modInfoSize;
        int modulesParsed = 0;
        int totalModBytes = 0;

        while (mp + 64 <= modEnd && modulesParsed < MAX_MODULE_COUNT && totalModBytes < MAX_MODULE_TOTAL_BYTES) {
            int modSymStream = Short.toUnsignedInt(dbiBuf.getShort(mp + 34));
            int symByteSize = dbiBuf.getInt(mp + 36);

            // Advance past fixed 64-byte ModInfo header + ModuleName\0 + ObjFileName\0, 4-byte aligned
            int next = mp + 64;
            while (next < modEnd && dbi[next] != 0) next++;
            if (next < modEnd) next++;
            while (next < modEnd && dbi[next] != 0) next++;
            if (next < modEnd) next++;
            next = (next + 3) & ~3;
            if (next <= mp) break;
            mp = next;

            if (modSymStream == 0xFFFF || modSymStream >= numStreams) continue;
            int streamSz = streamSizes[modSymStream];
            if (streamSz <= 4 || streamSz > 32 * 1024 * 1024) continue;
            totalModBytes += streamSz;
            modulesParsed++;

            try {
                byte[] modBytes = readBlocks(data, blockSize, streamBlocks[modSymStream], streamSz);
                int symLimit = (symByteSize > 4 && symByteSize <= modBytes.length) ? symByteSize : modBytes.length;
                parseModuleSymStream(modBytes, symLimit, sections, symbols, funcLocals);
            } catch (Exception ignored) {}
        }
    }

    /** Parse a single DBI module CodeView symbol stream (`S_GPROC32*`, `S_LPROC32*`, `S_REGREL32`, `S_BPREL32`, `S_LOCAL`, `S_END`). */
    private static void parseModuleSymStream(
            byte[] modBytes, int symLimit, List<Image.SectionInfo> sections,
            Map<Long, String> symbols, Map<Long, Map<String, String>> funcLocals) {
        if (symLimit < 4) return;
        var mb = ByteBuffer.wrap(modBytes).order(ByteOrder.LITTLE_ENDIAN);
        int p = mb.getInt(0) == 4 ? 4 : 0; // Skip CV_SIGNATURE_C13 (0x00000004)

        Deque<Long> scopeStack = new ArrayDeque<>();
        String pendingLocalName = null;

        while (p + 4 <= symLimit) {
            int recLen = Short.toUnsignedInt(mb.getShort(p));
            if (recLen < 2 || p + 2 + recLen > symLimit) break;
            int recEnd = p + 2 + recLen;
            int kind = Short.toUnsignedInt(mb.getShort(p + 2));

            switch (kind) {
                case 0x110F, 0x1110, 0x1146, 0x1147 -> {
                    // S_LPROC32 / S_GPROC32 / S_LPROC32_ID / S_GPROC32_ID
                    pendingLocalName = null;
                    long procRva = -1L;
                    if (p + 40 <= recEnd) {
                        int off = mb.getInt(p + 32);
                        int seg = Short.toUnsignedInt(mb.getShort(p + 36));
                        if (seg >= 1 && seg <= sections.size() && off >= 0) {
                            procRva = sections.get(seg - 1).rva() + Integer.toUnsignedLong(off);
                            String rawName = readNulString(modBytes, p + 39, recEnd);
                            if (!rawName.isEmpty()) {
                                symbols.putIfAbsent(procRva, Demangler.demangle(rawName));
                            }
                        }
                    }
                    scopeStack.push(procRva);
                }
                case 0x1102, 0x1103, 0x1104, 0x114D, 0x115D -> {
                    // S_THUNK32 / S_BLOCK32 / S_WITH32 / S_INLINESITE / S_INLINESITE2
                    pendingLocalName = null;
                    scopeStack.push(-1L);
                }
                case 0x0006, 0x114E -> {
                    // S_END / S_INLINESITE_END
                    pendingLocalName = null;
                    if (!scopeStack.isEmpty()) scopeStack.pop();
                }
                case 0x1111 -> {
                    // S_REGREL32: +4 int32 off, +8 u32 typind, +12 u16 reg, +14 name\0
                    pendingLocalName = null;
                    long fnRva = activeProcRva(scopeStack);
                    if (fnRva >= 0 && p + 15 <= recEnd) {
                        int off = mb.getInt(p + 4);
                        String rawName = readNulString(modBytes, p + 14, recEnd);
                        recordLocal(funcLocals, fnRva, off, rawName);
                    }
                }
                case 0x110B -> {
                    // S_BPREL32: +4 int32 off, +8 u32 typind, +12 name\0
                    pendingLocalName = null;
                    long fnRva = activeProcRva(scopeStack);
                    if (fnRva >= 0 && p + 13 <= recEnd) {
                        int off = mb.getInt(p + 4);
                        String rawName = readNulString(modBytes, p + 12, recEnd);
                        recordLocal(funcLocals, fnRva, off, rawName);
                    }
                }
                case 0x113E -> {
                    // S_LOCAL: +4 u32 typind, +8 u16 flags, +10 name\0 (followed by S_DEFRANGE_*)
                    pendingLocalName = (p + 11 <= recEnd) ? readNulString(modBytes, p + 10, recEnd) : null;
                }
                case 0x1142, 0x1144 -> {
                    // S_DEFRANGE_FRAMEPOINTER_REL / S_DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE: +4 int32 offFramePointer
                    long fnRva = activeProcRva(scopeStack);
                    if (fnRva >= 0 && pendingLocalName != null && p + 8 <= recEnd) {
                        int off = mb.getInt(p + 4);
                        recordLocal(funcLocals, fnRva, off, pendingLocalName);
                    }
                }
                case 0x1145 -> {
                    // S_DEFRANGE_REGISTER_REL: +4 u16 baseReg, +6 u16 flags, +8 int32 offBasePointer
                    long fnRva = activeProcRva(scopeStack);
                    if (fnRva >= 0 && pendingLocalName != null && p + 12 <= recEnd) {
                        int off = mb.getInt(p + 8);
                        recordLocal(funcLocals, fnRva, off, pendingLocalName);
                    }
                }
                default -> {
                    if (kind < 0x113F || kind > 0x1145) pendingLocalName = null;
                }
            }
            p = recEnd;
        }
    }

    private static long activeProcRva(Deque<Long> scopeStack) {
        for (long v : scopeStack) {
            if (v >= 0) return v;
        }
        return -1L;
    }

    private static void recordLocal(Map<Long, Map<String, String>> funcLocals, long fnRva, int offset, String rawName) {
        String clean = sanitizeLocalName(rawName);
        if (clean == null) return;
        String slot = Effects.slotName(offset);
        var map = funcLocals.computeIfAbsent(fnRva, k -> new LinkedHashMap<>());
        if (!map.containsKey(slot) && !map.containsValue(clean)) {
            map.put(slot, clean);
        }
    }

    private static String sanitizeLocalName(String raw) {
        if (raw == null || raw.isBlank()) return null;
        String clean = raw.strip().replaceAll("[^A-Za-z0-9_]", "_");
        if (!clean.matches("[a-zA-Z_][a-zA-Z0-9_]{0,55}")) return null;
        if (clean.matches("(local|stack)_.*")) return "var_" + clean;
        return clean;
    }

    private static String readNulString(byte[] buf, int start, int limit) {
        if (start < 0 || start >= limit) return "";
        int end = start;
        while (end < limit && buf[end] != 0) end++;
        return end > start ? new String(buf, start, end - start, StandardCharsets.UTF_8) : "";
    }

    /** Backward-compatible entry point returning C struct & union definitions from TPI Stream 2. */
    static List<String> parseTpiStructs(byte[] tpi) {
        return parseTpiAll(tpi).structDefs();
    }

    /**
     * Parse CodeView TPI stream (Stream 2): `LF_FIELDLIST` (0x1203) with `LF_MEMBER` (0x150D) / `LF_ENUMERATE` (0x1502),
     * plus `LF_STRUCTURE` (0x1505) / `LF_CLASS` (0x1504) / `LF_UNION` (0x1506) / `LF_ENUM` (0x1507).
     */
    static TpiData parseTpiAll(byte[] tpi) {
        if (tpi == null || tpi.length < 56) return new TpiData(List.of(), List.of());
        var bb = ByteBuffer.wrap(tpi).order(ByteOrder.LITTLE_ENDIAN);
        int hdrSize = bb.getInt(4);
        int minTi = bb.getInt(8);
        int maxTi = bb.getInt(12);
        int recBytes = bb.getInt(16);
        if (hdrSize < 56 || minTi < 0x1000 || maxTi <= minTi || hdrSize + recBytes > tpi.length) {
            return new TpiData(List.of(), List.of());
        }

        record Member(String name, int fieldTi, long offset) {}
        record EnumEntry(String name, long value) {}
        record FieldList(List<Member> members, List<EnumEntry> enums, int continuationTi) {}
        record TypeDecl(int leaf, String name, int fieldTi) {}

        Map<Integer, FieldList> fieldLists = new HashMap<>();
        Map<Integer, String> typeNames = new HashMap<>();
        Map<Integer, Integer> enumUtypes = new HashMap<>();
        Map<Integer, Integer> ptrTargets = new HashMap<>();
        List<TypeDecl> structDecls = new ArrayList<>();
        List<TypeDecl> enumDecls = new ArrayList<>();

        int p = hdrSize;
        int endAll = hdrSize + recBytes;
        int ti = minTi;
        while (p + 4 <= endAll && ti < maxTi) {
            int recLen = Short.toUnsignedInt(bb.getShort(p));
            if (recLen < 2 || p + 2 + recLen > endAll) break;
            int recEnd = p + 2 + recLen;
            int leaf = Short.toUnsignedInt(bb.getShort(p + 2));

            if (leaf == 0x1203) { // LF_FIELDLIST
                List<Member> members = new ArrayList<>();
                List<EnumEntry> enums = new ArrayList<>();
                int continuationTi = 0;
                int q = p + 4;
                while (q + 4 <= recEnd) {
                    int sub = Short.toUnsignedInt(bb.getShort(q));
                    if (sub == 0x150D && q + 10 <= recEnd) { // LF_MEMBER
                        int fieldTi = bb.getInt(q + 4);
                        int[] nextOff = new int[1];
                        long memOff = readCvNumeric(tpi, bb, q + 8, recEnd, nextOff);
                        int ns = nextOff[0];
                        int ne = ns;
                        while (ne < recEnd && tpi[ne] != 0) ne++;
                        if (ne > ns) {
                            String mName = new String(tpi, ns, ne - ns, StandardCharsets.UTF_8);
                            if (mName.matches("[A-Za-z_]\\w*")) {
                                members.add(new Member(mName, fieldTi, memOff));
                            }
                        }
                        q = ne + 1;
                    } else if (sub == 0x1502 && q + 6 <= recEnd) { // LF_ENUMERATE
                        int[] nextOff = new int[1];
                        long enumVal = readCvNumeric(tpi, bb, q + 4, recEnd, nextOff);
                        int ns = nextOff[0];
                        int ne = ns;
                        while (ne < recEnd && tpi[ne] != 0) ne++;
                        if (ne > ns) {
                            String eName = new String(tpi, ns, ne - ns, StandardCharsets.UTF_8);
                            String clean = eName.replaceAll("[^A-Za-z0-9_]", "_");
                            if (clean.matches("[A-Za-z_]\\w*")) {
                                enums.add(new EnumEntry(clean, enumVal));
                            }
                        }
                        q = ne + 1;
                    } else if (sub == 0x1512 && q + 8 <= recEnd) { // LF_INDEX (fieldlist continuation)
                        continuationTi = bb.getInt(q + 4);
                        q += 8;
                    } else if (sub == 0x1400 && q + 10 <= recEnd) { // LF_BCLASS
                        int[] nextOff = new int[1];
                        readCvNumeric(tpi, bb, q + 8, recEnd, nextOff);
                        q = nextOff[0];
                    } else if ((sub == 0x1401 || sub == 0x1402) && q + 14 <= recEnd) { // LF_VBCLASS / LF_IVBCLASS
                        int[] nextOff = new int[1];
                        readCvNumeric(tpi, bb, q + 12, recEnd, nextOff);
                        readCvNumeric(tpi, bb, nextOff[0], recEnd, nextOff);
                        q = nextOff[0];
                    } else if (sub == 0x1409 && q + 8 <= recEnd) { // LF_VFUNCTAB
                        q += 8;
                    } else if ((sub == 0x150E || sub == 0x150F || sub == 0x1510) && q + 8 <= recEnd) {
                        // LF_STMEMBER / LF_METHOD / LF_NESTTYPE: 8-byte header + NUL name
                        int ne = q + 8;
                        while (ne < recEnd && tpi[ne] != 0) ne++;
                        q = ne + 1;
                    } else if (sub == 0x1511 && q + 8 <= recEnd) { // LF_ONEMETHOD
                        int attr = Short.toUnsignedInt(bb.getShort(q + 2));
                        int mprop = (attr >>> 2) & 0x7;
                        int ne = q + ((mprop == 4 || mprop == 6) ? 12 : 8);
                        while (ne < recEnd && tpi[ne] != 0) ne++;
                        q = ne + 1;
                    } else {
                        break;
                    }
                    while (q < recEnd && (tpi[q] & 0xff) > 0xF0) {
                        int pad = tpi[q] & 0x0F;
                        if (pad <= 0) break;
                        q += pad;
                    }
                }
                if (!members.isEmpty() || !enums.isEmpty() || continuationTi >= 0x1000) {
                    fieldLists.put(ti, new FieldList(members, enums, continuationTi));
                }
            } else if (leaf == 0x1002 && p + 12 <= recEnd) { // LF_POINTER
                ptrTargets.put(ti, bb.getInt(p + 4));
            } else if ((leaf == 0x1505 || leaf == 0x1504) && p + 22 <= recEnd) { // LF_STRUCTURE / LF_CLASS
                int prop = Short.toUnsignedInt(bb.getShort(p + 6));
                boolean fwdRef = (prop & 0x80) != 0;
                int fieldTi = bb.getInt(p + 8);
                int[] nextOff = new int[1];
                readCvNumeric(tpi, bb, p + 20, recEnd, nextOff);
                String rawName = readNulString(tpi, nextOff[0], recEnd);
                String clean = rawName.replaceAll("[^A-Za-z0-9_]", "_");
                if (clean.matches("[A-Za-z_]\\w{0,60}")) {
                    typeNames.put(ti, clean);
                    if (!fwdRef && fieldTi >= 0x1000) structDecls.add(new TypeDecl(leaf, clean, fieldTi));
                }
            } else if (leaf == 0x1506 && p + 14 <= recEnd) { // LF_UNION
                int prop = Short.toUnsignedInt(bb.getShort(p + 6));
                boolean fwdRef = (prop & 0x80) != 0;
                int fieldTi = bb.getInt(p + 8);
                int[] nextOff = new int[1];
                readCvNumeric(tpi, bb, p + 12, recEnd, nextOff);
                String rawName = readNulString(tpi, nextOff[0], recEnd);
                String clean = rawName.replaceAll("[^A-Za-z0-9_]", "_");
                if (clean.matches("[A-Za-z_]\\w{0,60}")) {
                    typeNames.put(ti, clean);
                    if (!fwdRef && fieldTi >= 0x1000) structDecls.add(new TypeDecl(leaf, clean, fieldTi));
                }
            } else if (leaf == 0x1507 && p + 17 <= recEnd) { // LF_ENUM
                int prop = Short.toUnsignedInt(bb.getShort(p + 6));
                boolean fwdRef = (prop & 0x80) != 0;
                int utype = bb.getInt(p + 8);
                int fieldTi = bb.getInt(p + 12);
                String rawName = readNulString(tpi, p + 16, recEnd);
                String clean = rawName.replaceAll("[^A-Za-z0-9_]", "_");
                if (clean.matches("[A-Za-z_]\\w{0,60}")) {
                    enumUtypes.put(ti, utype);
                    if (!fwdRef && fieldTi >= 0x1000) enumDecls.add(new TypeDecl(leaf, clean, fieldTi));
                }
            }

            p = recEnd;
            ti++;
        }

        List<String> structsOut = new ArrayList<>();
        Set<String> seenStructs = new HashSet<>();
        for (var decl : structDecls) {
            if (structsOut.size() >= MAX_TPI_TYPES) break;
            if (seenStructs.contains(decl.name)) continue;
            List<Member> allMembers = new ArrayList<>();
            Set<Integer> visited = new HashSet<>();
            int curTi = decl.fieldTi;
            while (curTi >= 0x1000 && visited.add(curTi) && visited.size() <= 32) {
                var fl = fieldLists.get(curTi);
                if (fl == null) break;
                allMembers.addAll(fl.members);
                curTi = fl.continuationTi;
            }
            if (allMembers.isEmpty()) continue;
            seenStructs.add(decl.name);
            String kw = decl.leaf == 0x1506 ? "union " : "struct ";
            var sb = new StringBuilder(kw).append(decl.name).append(" {\n");
            for (var m : allMembers) {
                sb.append("    ").append(cvType(m.fieldTi, typeNames, enumUtypes, ptrTargets)).append(' ').append(m.name).append(";\n");
            }
            sb.append("};");
            structsOut.add(sb.toString());
        }

        List<String> enumsOut = new ArrayList<>();
        Set<String> seenEnums = new HashSet<>();
        for (var decl : enumDecls) {
            if (enumsOut.size() >= MAX_TPI_TYPES) break;
            if (seenEnums.contains(decl.name)) continue;
            List<EnumEntry> allEntries = new ArrayList<>();
            Set<Integer> visited = new HashSet<>();
            int curTi = decl.fieldTi;
            while (curTi >= 0x1000 && visited.add(curTi) && visited.size() <= 32) {
                var fl = fieldLists.get(curTi);
                if (fl == null) break;
                allEntries.addAll(fl.enums);
                curTi = fl.continuationTi;
            }
            if (allEntries.isEmpty()) continue;
            seenEnums.add(decl.name);
            var sb = new StringBuilder("enum ").append(decl.name).append(" {\n");
            Set<String> usedKeys = new HashSet<>();
            int emitted = 0;
            for (var e : allEntries) {
                if (!usedKeys.add(e.name)) continue;
                if (emitted > 0) sb.append(",\n");
                sb.append("    ").append(e.name).append(" = ").append(e.value);
                emitted++;
            }
            if (emitted > 0) {
                sb.append("\n};");
                enumsOut.add(sb.toString());
            }
        }

        return new TpiData(List.copyOf(structsOut), List.copyOf(enumsOut));
    }

    private static long readCvNumeric(byte[] buf, ByteBuffer bb, int pos, int limit, int[] nextPos) {
        if (pos + 2 > limit) { nextPos[0] = limit; return 0; }
        int tag = Short.toUnsignedInt(bb.getShort(pos));
        if (tag < 0x8000) { nextPos[0] = pos + 2; return tag; }
        return switch (tag) {
            case 0x8000 -> { nextPos[0] = Math.min(limit, pos + 3); yield pos + 3 <= limit ? buf[pos + 2] : 0; }
            case 0x8001 -> { nextPos[0] = Math.min(limit, pos + 4); yield pos + 4 <= limit ? bb.getShort(pos + 2) : 0; }
            case 0x8002 -> { nextPos[0] = Math.min(limit, pos + 4); yield pos + 4 <= limit ? Short.toUnsignedInt(bb.getShort(pos + 2)) : 0; }
            case 0x8003 -> { nextPos[0] = Math.min(limit, pos + 6); yield pos + 6 <= limit ? bb.getInt(pos + 2) : 0; }
            case 0x8004 -> { nextPos[0] = Math.min(limit, pos + 6); yield pos + 6 <= limit ? Integer.toUnsignedLong(bb.getInt(pos + 2)) : 0; }
            case 0x8009, 0x800A -> { nextPos[0] = Math.min(limit, pos + 10); yield pos + 10 <= limit ? bb.getLong(pos + 2) : 0; }
            default -> { nextPos[0] = pos + 2; yield 0; }
        };
    }

    private static String cvType(int ti, Map<Integer, String> typeNames, Map<Integer, Integer> enumUtypes, Map<Integer, Integer> ptrTargets) {
        if (ti >= 0x1000) {
            Integer utype = enumUtypes.get(ti);
            if (utype != null) return cvSimpleType(utype);
            Integer target = ptrTargets.get(ti);
            if (target != null) {
                String tName = typeNames.get(target);
                return tName != null ? tName + " *" : "void *";
            }
            String named = typeNames.get(ti);
            if (named != null) return named;
            return "void *";
        }
        return cvSimpleType(ti);
    }

    private static String cvSimpleType(int ti) {
        if (ti >= 0x1000) return "void *";
        if ((ti & 0x0F00) != 0) return "void *"; // pointer mode (T_64P* / T_32P*)
        return switch (ti & 0xFF) {
            case 0x10, 0x20, 0x70 -> "int8_t";
            case 0x21, 0x30 -> "uint8_t";
            case 0x11, 0x72 -> "int16_t";
            case 0x22, 0x71, 0x73 -> "uint16_t";
            case 0x12, 0x74 -> "int32_t";
            case 0x23, 0x75 -> "uint32_t";
            case 0x13, 0x76 -> "int64_t";
            case 0x24, 0x77 -> "uint64_t";
            case 0x40 -> "float";
            case 0x41 -> "double";
            default -> "uint64_t";
        };
    }

    private static byte[] readBlocks(byte[] data, int blockSize, int[] blocks, int totalBytes) throws IOException {
        byte[] out = new byte[totalBytes];
        int written = 0;
        for (int blk : blocks) {
            if (written >= totalBytes) break;
            int srcOff = blk * blockSize;
            int chunk = Math.min(blockSize, totalBytes - written);
            if (srcOff < 0 || srcOff + chunk > data.length) throw new IOException(I18n.t("PDB 블록 범위 오류", "PDB block out of bounds"));
            System.arraycopy(data, srcOff, out, written, chunk);
            written += chunk;
        }
        return out;
    }
}
