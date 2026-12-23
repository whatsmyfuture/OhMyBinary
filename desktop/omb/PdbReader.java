package omb;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

/**
 * Pure-Java Windows PDB 7.0 (MSF 7.00) symbol reader.
 * Extracts public & procedure symbols (S_PUB32 / S_GPROC32 / S_LPROC32 / S_GDATA32) and maps (seg, off) -> PE RVA.
 */
final class PdbReader {
    record PdbData(Map<Long, String> symbols, List<String> structDefs) {}

    private static final byte[] MAGIC = "Microsoft C/C++ MSF 7.00\r\n\u001aDS\0\0\0".getBytes(StandardCharsets.ISO_8859_1);

    private PdbReader() {}

    static Map<Long, String> load(Path pdbFile, Image image) throws IOException {
        return loadFull(pdbFile, image).symbols();
    }

    static PdbData loadFull(Path pdbFile, Image image) throws IOException {
        if (!Files.isRegularFile(pdbFile)) throw new IOException(I18n.t("PDB 파일을 찾을 수 없습니다: ", "PDB file not found: ") + pdbFile);
        if (Files.size(pdbFile) > 512L * 1024 * 1024) throw new IOException(I18n.t("PDB 크기 제한 초과 (512 MiB)", "PDB exceeds 512 MiB limit"));
        return parseFull(Files.readAllBytes(pdbFile), image);
    }

    static Map<Long, String> parse(byte[] data, Image image) throws IOException {
        return parseFull(data, image).symbols();
    }

    static PdbData parseFull(byte[] data, Image image) throws IOException {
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

        // Stream 2 = TPI Stream (CodeView LF_STRUCTURE / LF_FIELDLIST / LF_MEMBER -> C struct defs)
        List<String> structDefs = List.of();
        if (streamSizes[2] >= 56 && streamSizes[2] <= 32 * 1024 * 1024) {
            try {
                byte[] tpi = readBlocks(data, blockSize, streamBlocks[2], streamSizes[2]);
                structDefs = parseTpiStructs(tpi);
            } catch (Exception ignored) {}
        }

        // Stream 3 = DBI Stream
        if (streamSizes[3] < 64) throw new IOException(I18n.t("DBI 스트림 누락", "Missing PDB DBI stream"));
        byte[] dbi = readBlocks(data, blockSize, streamBlocks[3], streamSizes[3]);
        var dbiBuf = ByteBuffer.wrap(dbi).order(ByteOrder.LITTLE_ENDIAN);
        int symRecStream = Short.toUnsignedInt(dbiBuf.getShort(20));
        if (symRecStream >= numStreams || streamSizes[symRecStream] <= 0) {
            throw new IOException(I18n.t("PDB 심볼 레코드 스트림 없음", "Missing PDB symbol record stream"));
        }

        byte[] syms = readBlocks(data, blockSize, streamBlocks[symRecStream], streamSizes[symRecStream]);
        var sb = ByteBuffer.wrap(syms).order(ByteOrder.LITTLE_ENDIAN);
        var sections = image.sections();
        Map<Long, String> out = new LinkedHashMap<>();

        int p = 0;
        while (p + 4 <= syms.length) {
            int recLen = Short.toUnsignedInt(sb.getShort(p));
            if (recLen < 2 || p + 2 + recLen > syms.length) break;
            int recEnd = p + 2 + recLen;
            int kind = Short.toUnsignedInt(sb.getShort(p + 2));

            int off = -1, seg = -1, nameStart = -1;
            if (kind == 0x110E && p + 14 <= recEnd) {
                off = sb.getInt(p + 8);
                seg = Short.toUnsignedInt(sb.getShort(p + 12));
                nameStart = p + 14;
            } else if ((kind == 0x110C || kind == 0x110D) && p + 14 <= recEnd) {
                off = sb.getInt(p + 8);
                seg = Short.toUnsignedInt(sb.getShort(p + 12));
                nameStart = p + 14;
            } else if ((kind == 0x110F || kind == 0x1110) && p + 40 <= recEnd) {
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
        return new PdbData(out, structDefs);
    }

    /** Parse CodeView TPI stream (Stream 2) `LF_FIELDLIST` (0x1203) + `LF_STRUCTURE`/`LF_CLASS` (0x1505/0x1504). */
    static List<String> parseTpiStructs(byte[] tpi) {
        if (tpi.length < 56) return List.of();
        var bb = ByteBuffer.wrap(tpi).order(ByteOrder.LITTLE_ENDIAN);
        int hdrSize = bb.getInt(4);
        int minTi = bb.getInt(8);
        int maxTi = bb.getInt(12);
        int recBytes = bb.getInt(16);
        if (hdrSize < 56 || minTi < 0x1000 || maxTi <= minTi || hdrSize + recBytes > tpi.length) return List.of();

        record Member(String name, String cType, long offset) {}
        Map<Integer, List<Member>> fieldLists = new HashMap<>();
        List<String> out = new ArrayList<>();
        Set<String> seenNames = new HashSet<>();

        int p = hdrSize;
        int endAll = hdrSize + recBytes;
        int ti = minTi;
        while (p + 4 <= endAll && ti < maxTi && out.size() < 256) {
            int recLen = Short.toUnsignedInt(bb.getShort(p));
            if (recLen < 2 || p + 2 + recLen > endAll) break;
            int recEnd = p + 2 + recLen;
            int leaf = Short.toUnsignedInt(bb.getShort(p + 2));
            if (leaf == 0x1203) { // LF_FIELDLIST
                List<Member> members = new ArrayList<>();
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
                                members.add(new Member(mName, cvSimpleType(fieldTi), memOff));
                            }
                        }
                        q = ne + 1;
                        while (q < recEnd && (tpi[q] & 0xff) > 0xF0) q += (tpi[q] & 0x0F);
                    } else {
                        break;
                    }
                }
                if (!members.isEmpty()) fieldLists.put(ti, members);
            } else if ((leaf == 0x1505 || leaf == 0x1504) && p + 20 <= recEnd) { // LF_STRUCTURE / LF_CLASS
                int prop = Short.toUnsignedInt(bb.getShort(p + 6));
                boolean fwdRef = (prop & 0x80) != 0;
                int fieldTi = bb.getInt(p + 8);
                if (!fwdRef && fieldLists.containsKey(fieldTi)) {
                    int[] nextOff = new int[1];
                    readCvNumeric(tpi, bb, p + 20, recEnd, nextOff);
                    int ns = nextOff[0];
                    int ne = ns;
                    while (ne < recEnd && tpi[ne] != 0) ne++;
                    if (ne > ns) {
                        String rawName = new String(tpi, ns, ne - ns, StandardCharsets.UTF_8);
                        String clean = rawName.replaceAll("[^A-Za-z0-9_]", "_");
                        if (clean.matches("[A-Za-z_]\\w{0,60}") && seenNames.add(clean)) {
                            var sb = new StringBuilder("struct ").append(clean).append(" {\n");
                            for (var m : fieldLists.get(fieldTi)) {
                                sb.append("    ").append(m.cType()).append(' ').append(m.name()).append(";\n");
                            }
                            sb.append("};");
                            out.add(sb.toString());
                        }
                    }
                }
            }
            p = recEnd;
            ti++;
        }
        return List.copyOf(out);
    }

    private static long readCvNumeric(byte[] buf, ByteBuffer bb, int pos, int limit, int[] nextPos) {
        if (pos + 2 > limit) { nextPos[0] = limit; return 0; }
        int tag = Short.toUnsignedInt(bb.getShort(pos));
        if (tag < 0x8000) { nextPos[0] = pos + 2; return tag; }
        return switch (tag) {
            case 0x8001, 0x8002 -> { nextPos[0] = Math.min(limit, pos + 4); yield pos + 4 <= limit ? Short.toUnsignedInt(bb.getShort(pos + 2)) : 0; }
            case 0x8003, 0x8004 -> { nextPos[0] = Math.min(limit, pos + 6); yield pos + 6 <= limit ? Integer.toUnsignedLong(bb.getInt(pos + 2)) : 0; }
            case 0x8009, 0x800A -> { nextPos[0] = Math.min(limit, pos + 10); yield pos + 10 <= limit ? bb.getLong(pos + 2) : 0; }
            default -> { nextPos[0] = pos + 2; yield 0; }
        };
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
