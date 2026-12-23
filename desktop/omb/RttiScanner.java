package omb;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * MSVC x64 C++ RTTI CompleteObjectLocator & VTable auto-discovery.
 * Self-validates via `pSelf == colRva` and `.?AV`/`.?AU` TypeDescriptor names.
 */
final class RttiScanner {
    record VTableInfo(String className, long colRva, long vtableRva, List<Long> methods) {}

    private RttiScanner() {}

    static List<VTableInfo> scan(Image image, Symbols symbols) {
        if ((image.bits() != 64 && image.bits() != 32) || image.sections().isEmpty()) return List.of();
        if (image.bits() == 32) return scan32(image, symbols);
        byte[] data = image.data();
        var buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);

        // 1. Locate valid x64 RTTICompleteObjectLocator structs in readable non-exec sections
        Map<Long, String> colToClass = new LinkedHashMap<>();
        for (var sec : image.sections()) {
            if (sec.executable() || !sec.readable() || sec.rawSize() < 24) continue;
            int limit = Math.min(sec.rawSize(), 16 * 1024 * 1024);
            for (int off = 0; off + 24 <= limit; off += 4) {
                int fp = sec.rawOffset() + off;
                if (fp + 24 > data.length) break;
                int sig = buf.getInt(fp);
                if (sig != 1) continue; // x64 RVA-based COL always has signature == 1
                long selfRva = Integer.toUnsignedLong(buf.getInt(fp + 20));
                long expectedRva = sec.rva() + off;
                if (selfRva != expectedRva) continue;

                long tdRva = Integer.toUnsignedLong(buf.getInt(fp + 12));
                long chdRva = Integer.toUnsignedLong(buf.getInt(fp + 16));
                if (image.rawOffset(chdRva, 16) < 0) continue;
                String cls = readTypeDescriptorName(image, tdRva);
                if (cls != null) colToClass.put(expectedRva, cls);
            }
        }
        if (colToClass.isEmpty()) return List.of();

        // 2. Find VTables whose meta-pointer at [vtable - 8] points to image.base() + colRva
        List<VTableInfo> out = new ArrayList<>();
        for (var sec : image.sections()) {
            if (sec.executable() || !sec.readable() || sec.rawSize() < 16) continue;
            int limit = Math.min(sec.rawSize(), 16 * 1024 * 1024);
            for (int off = 0; off + 16 <= limit; off += 8) {
                int fp = sec.rawOffset() + off;
                if (fp + 16 > data.length) break;
                long metaVa = buf.getLong(fp);
                if (metaVa <= image.base()) continue;
                String cls = colToClass.get(metaVa - image.base());
                if (cls == null) continue;

                long vtableRva = sec.rva() + off + 8;
                List<Long> methods = new ArrayList<>();
                for (int m = 0; m < 128; m++) {
                    int mfp = fp + 8 + m * 8;
                    if (mfp + 8 > sec.rawOffset() + limit || mfp + 8 > data.length) break;
                    long fnVa = buf.getLong(mfp);
                    if (fnVa <= image.base()) break;
                    long fnRva = fnVa - image.base();
                    if (!symbols.isFunction(fnRva)) break;
                    methods.add(fnRva);
                }
                if (!methods.isEmpty()) {
                    out.add(new VTableInfo(cls, metaVa - image.base(), vtableRva, List.copyOf(methods)));
                }
            }
        }
        return out;
    }

    private static List<VTableInfo> scan32(Image image, Symbols symbols) {
        byte[] data = image.data();
        var buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        long base = image.base();
        Map<Long, String> colToClass = new LinkedHashMap<>();
        for (var sec : image.sections()) {
            if (sec.executable() || !sec.readable() || sec.rawSize() < 20) continue;
            int limit = Math.min(sec.rawSize(), 16 * 1024 * 1024);
            for (int off = 0; off + 20 <= limit; off += 4) {
                int fp = sec.rawOffset() + off;
                if (fp + 20 > data.length) break;
                if (buf.getInt(fp) != 0) continue; // x86-32 COL always has signature == 0
                long tdVa = Integer.toUnsignedLong(buf.getInt(fp + 12));
                long chdVa = Integer.toUnsignedLong(buf.getInt(fp + 16));
                if (tdVa <= base || chdVa <= base) continue;
                long tdRva = tdVa - base, chdRva = chdVa - base;
                if (image.rawOffset(chdRva, 16) < 0) continue;
                String cls = readTypeDescriptorName(image, tdRva, 8);
                if (cls != null) colToClass.put(sec.rva() + off, cls);
            }
        }
        if (colToClass.isEmpty()) return List.of();
        List<VTableInfo> out = new ArrayList<>();
        for (var sec : image.sections()) {
            if (sec.executable() || !sec.readable() || sec.rawSize() < 8) continue;
            int limit = Math.min(sec.rawSize(), 16 * 1024 * 1024);
            for (int off = 0; off + 8 <= limit; off += 4) {
                int fp = sec.rawOffset() + off;
                if (fp + 8 > data.length) break;
                long metaVa = Integer.toUnsignedLong(buf.getInt(fp));
                if (metaVa <= base) continue;
                String cls = colToClass.get(metaVa - base);
                if (cls == null) continue;
                long vtableRva = sec.rva() + off + 4;
                List<Long> methods = new ArrayList<>();
                for (int m = 0; m < 128; m++) {
                    int mfp = fp + 4 + m * 4;
                    if (mfp + 4 > sec.rawOffset() + limit || mfp + 4 > data.length) break;
                    long fnVa = Integer.toUnsignedLong(buf.getInt(mfp));
                    if (fnVa <= base) break;
                    long fnRva = fnVa - base;
                    if (!symbols.isFunction(fnRva)) break;
                    methods.add(fnRva);
                }
                if (!methods.isEmpty()) out.add(new VTableInfo(cls, metaVa - base, vtableRva, List.copyOf(methods)));
            }
        }
        return out;
    }

    private static String readTypeDescriptorName(Image image, long tdRva) {
        return readTypeDescriptorName(image, tdRva, 16);
    }

    private static String readTypeDescriptorName(Image image, long tdRva, int nameOff) {
        int off = image.rawOffset(tdRva + nameOff, 6);
        if (off < 0) return null;
        byte[] data = image.data();
        if (data[off] != '.' || data[off + 1] != '?' || data[off + 2] != 'A') return null;
        if (data[off + 3] != 'V' && data[off + 3] != 'U') return null;
        int end = off + 4;
        int max = Math.min(data.length, off + 200);
        while (end < max && data[end] != 0) end++;
        if (end <= off + 4) return null;
        String mangled = new String(data, off + 4, end - (off + 4), StandardCharsets.US_ASCII);
        // .?AVClass@Ns@@ -> Ns::Class
        String[] parts = mangled.replaceAll("@+$", "").split("@");
        if (parts.length == 0) return null;
        List<String> list = Arrays.asList(parts);
        Collections.reverse(list);
        return String.join("::", list);
    }
}
