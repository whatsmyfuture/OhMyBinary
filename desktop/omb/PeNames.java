package omb;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Resolve PE32/PE32+ exports (including ordinals & forwarders), imports (standard & delay-load), TLS, and PDB path. */
final class PeNames {
    final Map<Long, String> imports = new HashMap<>(), exports = new HashMap<>();
    final Map<Long, String> modules = new HashMap<>();
    final Map<String, String> forwardedExports = new LinkedHashMap<>();
    final List<Long> tlsCallbacks = new ArrayList<>();
    String pdbPath;

    private final ByteBuffer buf;
    private final int sections, count, bits;
    private final long imageBase;
    private long budget = 4_000_000;

    PeNames(Image image) {
        buf = ByteBuffer.wrap(image.data()).order(ByteOrder.LITTLE_ENDIAN);
        bits = image.bits();
        imageBase = image.base();
        if (image.format() == Image.Format.ELF && !image.elfImports().isEmpty()) {
            for (var e : image.elfImports().entrySet()) {
                imports.putIfAbsent(e.getKey(), e.getValue());
                modules.putIfAbsent(e.getKey(), "ELF PLT/GOT");
            }
            sections = 0; count = 0;
            return;
        }
        if (image.format() != Image.Format.PE || image.data().length < 64) { sections = 0; count = 0; return; }
        int pe = buf.getInt(60);
        if (pe < 64 || pe > image.data().length - 24 || buf.getInt(pe) != 0x4550) { sections = 0; count = 0; return; }
        int opt = pe + 24;
        int optSize = Short.toUnsignedInt(buf.getShort(pe + 20));
        sections = opt + optSize;
        count = Short.toUnsignedInt(buf.getShort(pe + 6));
        int dirCountOff = bits == 64 ? opt + 108 : opt + 92;
        int dirBaseOff = bits == 64 ? opt + 112 : opt + 96;
        if (dirCountOff + 4 > sections) return;
        long numDirs = u(dirCountOff);

        if (numDirs > 0 && dirBaseOff + 8 <= sections) readExports(u(dirBaseOff), u(dirBaseOff + 4));
        if (numDirs > 1 && dirBaseOff + 16 <= sections) readImports(u(dirBaseOff + 8), u(dirBaseOff + 12));
        if (numDirs > 6 && dirBaseOff + 56 <= sections) readDebug(u(dirBaseOff + 48), u(dirBaseOff + 52));
        if (numDirs > 9 && dirBaseOff + 80 <= sections) readTls(u(dirBaseOff + 72), u(dirBaseOff + 76));
        if (numDirs > 13 && dirBaseOff + 112 <= sections) readDelayImports(u(dirBaseOff + 104), u(dirBaseOff + 108));
    }

    private long u(int p) { return Integer.toUnsignedLong(buf.getInt(p)); }

    private int raw(long rva, int bytes) {
        if (rva <= 0 || rva > 0xffffffffL || budget <= 0) return -1;
        for (int i = 0; i < count; i++) {
            int p = sections + i * 40;
            if (p + 40 > buf.limit()) break;
            long offset = rva - u(p + 12);
            long rawSz = u(p + 16);
            long rawPtr = u(p + 20);
            if (offset >= 0 && offset + bytes <= rawSz && rawPtr + offset + bytes <= buf.limit()) {
                return (int) (rawPtr + offset);
            }
        }
        return -1;
    }

    private String name(long addr) {
        int p = raw(addr, 1);
        if (p < 0) return null;
        int end = p;
        while (end < buf.limit() && end - p < 300 && budget-- > 0) {
            int ch = buf.get(end) & 0xff;
            if (ch == 0 && end > p && raw(addr, end - p + 1) == p)
                return new String(buf.array(), p, end - p, StandardCharsets.US_ASCII);
            if (ch < 32 || ch > 126) break;
            end++;
        }
        return null;
    }

    private void readExports(long rva, long size) {
        int p = raw(rva, 40);
        if (p < 0) return;
        long ordinalBase = u(p + 16);
        long numFuncs = Math.min(65536, u(p + 20));
        long numNames = Math.min(65536, u(p + 24));
        long funcsRva = u(p + 28);
        long namesRva = u(p + 32);
        long ordsRva = u(p + 36);

        Map<Integer, String> ordinalToName = new HashMap<>();
        for (int i = 0; i < numNames; i++) {
            int n = raw(namesRva + 4L * i, 4), o = raw(ordsRva + 2L * i, 2);
            if (n < 0 || o < 0) break;
            int ordIdx = Short.toUnsignedInt(buf.getShort(o));
            String s = name(u(n));
            if (s != null) ordinalToName.putIfAbsent(ordIdx, s);
        }
        for (int ordIdx = 0; ordIdx < numFuncs; ordIdx++) {
            int f = raw(funcsRva + 4L * ordIdx, 4);
            if (f < 0) break;
            long funcRva = u(f);
            if (funcRva == 0) continue;
            String sym = ordinalToName.getOrDefault(ordIdx, "Ordinal_" + (ordinalBase + ordIdx));
            if (size > 0 && funcRva >= rva && funcRva < rva + size) {
                String target = name(funcRva);
                if (target != null) forwardedExports.put(sym, target);
            } else {
                exports.putIfAbsent(funcRva, sym);
            }
        }
    }

    private void readImports(long rva, long size) {
        int left = 65536;
        int stride = bits == 64 ? 8 : 4;
        for (int i = 0; i + 20 <= Math.min(131072, size); i += 20) {
            int p = raw(rva + i, 20);
            if (p < 0 || u(p + 16) == 0) break;
            String module = name(u(p + 12));
            long table = u(p) == 0 ? u(p + 16) : u(p);
            long iatBase = u(p + 16);
            readThunkTable(table, iatBase, module, stride, left, false);
        }
    }

    private void readDelayImports(long rva, long size) {
        if (rva == 0 || size == 0) return;
        int stride = bits == 64 ? 8 : 4;
        for (int i = 0; i + 32 <= Math.min(65536, size); i += 32) {
            int p = raw(rva + i, 32);
            if (p < 0) break;
            long attrs = u(p);
            long nameAddr = u(p + 4);
            long iatAddr = u(p + 12);
            long intAddr = u(p + 16);
            if (nameAddr == 0 || iatAddr == 0) break;
            boolean rvaMode = (attrs & 1) != 0;
            long modRva = rvaMode ? nameAddr : nameAddr - imageBase;
            long iatRva = rvaMode ? iatAddr : iatAddr - imageBase;
            long intRva = rvaMode ? intAddr : intAddr - imageBase;
            String module = name(modRva);
            readThunkTable(intRva == 0 ? iatRva : intRva, iatRva, module, stride, 16384, !rvaMode);
        }
    }

    private void readThunkTable(long tableRva, long iatBase, String module, int stride, int maxEntries, boolean vaMode) {
        String modLabel = module != null ? module : "IAT";
        for (int idx = 0; idx < maxEntries; idx++) {
            long off = (long) idx * stride;
            int thunk = raw(tableRva + off, stride);
            if (thunk < 0) break;
            long entry = bits == 64 ? buf.getLong(thunk) : u(thunk);
            if (entry == 0) break;
            boolean byOrdinal = bits == 64 ? (entry < 0) : ((entry & 0x80000000L) != 0);
            String sym;
            if (byOrdinal) {
                long ord = entry & 0xffffL;
                String baseMod = modLabel.replaceFirst("\\.[Dd][Ll][Ll]$", "");
                sym = baseMod + "_Ord" + ord;
            } else {
                long hintNameRva = vaMode ? entry - imageBase : entry;
                if (hintNameRva <= 0 || hintNameRva > 0xffffffffL) continue;
                sym = name(hintNameRva + 2);
            }
            if (sym != null) {
                long slot = iatBase + off;
                imports.putIfAbsent(slot, sym);
                if (module != null) modules.putIfAbsent(slot, module);
            }
        }
    }

    private void readDebug(long rva, long size) {
        if (rva == 0 || size < 28) return;
        for (int i = 0; i + 28 <= Math.min(4096, size); i += 28) {
            int p = raw(rva + i, 28);
            if (p < 0) break;
            int type = buf.getInt(p + 12);
            int sz = buf.getInt(p + 16);
            int ptr = buf.getInt(p + 24);
            if (type == 2 && sz > 24 && ptr > 0 && ptr + sz <= buf.limit()) {
                // CodeView RSDS: 4-byte sig "RSDS" + 16-byte GUID + 4-byte age + NUL-terminated UTF-8 path
                if (buf.getInt(ptr) == 0x53445352) {
                    int end = ptr + 24;
                    while (end < ptr + sz && buf.get(end) != 0) end++;
                    if (end > ptr + 24) {
                        pdbPath = new String(buf.array(), ptr + 24, end - (ptr + 24), StandardCharsets.UTF_8);
                        return;
                    }
                }
            }
        }
    }

    private void readTls(long rva, long size) {
        int tlsSize = bits == 64 ? 40 : 24;
        if (rva == 0 || size < tlsSize) return;
        int p = raw(rva, tlsSize);
        if (p < 0) return;
        long cbVa = bits == 64 ? buf.getLong(p + 24) : u(p + 12);
        if (cbVa <= imageBase) return;
        long cbRva = cbVa - imageBase;
        int stride = bits == 64 ? 8 : 4;
        for (int i = 0; i < 64; i++) {
            int entryPos = raw(cbRva + (long) i * stride, stride);
            if (entryPos < 0) break;
            long fnVa = bits == 64 ? buf.getLong(entryPos) : u(entryPos);
            if (fnVa == 0 || fnVa <= imageBase) break;
            tlsCallbacks.add(fnVa - imageBase);
        }
    }
}
