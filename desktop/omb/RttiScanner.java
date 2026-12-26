package omb;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * MSVC x64 & x86-32 C++ RTTI CompleteObjectLocator, ClassHierarchyDescriptor,
 * BaseClassDescriptor (multiple & virtual inheritance), and VTable auto-discovery.
 * Self-validates via `pSelf == colRva` (x64) and `.?AV`/`.?AU` TypeDescriptor names.
 */
final class RttiScanner {
    record BaseClassInfo(String className, int mdisp, int pdisp, int vdisp, int numContainedBases, int attributes) {}

    record VTableInfo(String className, long colRva, long vtableRva, List<Long> methods,
                      int subobjectOffset, List<BaseClassInfo> bases, boolean multipleInheritance, boolean virtualInheritance) {
        VTableInfo(String className, long colRva, long vtableRva, List<Long> methods) {
            this(className, colRva, vtableRva, methods, 0, List.of(), false, false);
        }
    }

    private record ColInfo(String className, int subobjectOffset, List<BaseClassInfo> bases,
                           boolean multipleInheritance, boolean virtualInheritance) {}

    private record HierarchyInfo(List<BaseClassInfo> bases, boolean multipleInheritance, boolean virtualInheritance) {}

    private static final int MAX_BASE_CLASSES = 64;

    private RttiScanner() {}

    static List<VTableInfo> scan(Image image, Symbols symbols) {
        if ((image.bits() != 64 && image.bits() != 32) || image.sections().isEmpty()) return List.of();
        if (image.bits() == 32) return scan32(image, symbols);
        byte[] data = image.data();
        var buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);

        // 1. Locate valid x64 RTTICompleteObjectLocator structs in readable non-exec sections
        Map<Long, ColInfo> colMap = new LinkedHashMap<>();
        for (var sec : image.sections()) {
            if (sec.executable() || !sec.readable() || sec.rawSize() < 24) continue;
            int limit = Math.min(sec.rawSize(), 64 * 1024 * 1024);
            for (int off = 0; off + 24 <= limit; off += 4) {
                int fp = sec.rawOffset() + off;
                if (fp + 24 > data.length) break;
                int sig = buf.getInt(fp);
                if (sig != 1) continue; // x64 RVA-based COL always has signature == 1
                long selfRva = Integer.toUnsignedLong(buf.getInt(fp + 20));
                long expectedRva = sec.rva() + off;
                if (selfRva != expectedRva) continue;

                int subobjOff = buf.getInt(fp + 4);
                if (subobjOff < 0 || subobjOff > 0x100000) continue;
                long tdRva = Integer.toUnsignedLong(buf.getInt(fp + 12));
                long chdRva = Integer.toUnsignedLong(buf.getInt(fp + 16));
                if (image.rawOffset(chdRva, 16) < 0) continue;
                String cls = readTypeDescriptorName(image, tdRva, 16);
                if (cls == null) continue;

                HierarchyInfo hi = parseHierarchy(image, buf, chdRva, cls, true);
                colMap.put(expectedRva, new ColInfo(cls, subobjOff, hi.bases(), hi.multipleInheritance(), hi.virtualInheritance()));
            }
        }
        if (colMap.isEmpty()) return List.of();

        // 2. Find VTables whose meta-pointer at [vtable - 8] points to image.base() + colRva
        List<VTableInfo> out = new ArrayList<>();
        for (var sec : image.sections()) {
            if (sec.executable() || !sec.readable() || sec.rawSize() < 16) continue;
            int limit = Math.min(sec.rawSize(), 64 * 1024 * 1024);
            for (int off = 0; off + 16 <= limit; off += 8) {
                int fp = sec.rawOffset() + off;
                if (fp + 16 > data.length) break;
                long metaVa = buf.getLong(fp);
                if (metaVa <= image.base()) continue;
                long colRva = metaVa - image.base();
                ColInfo ci = colMap.get(colRva);
                if (ci == null) continue;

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
                    out.add(new VTableInfo(ci.className(), colRva, vtableRva, List.copyOf(methods),
                        ci.subobjectOffset(), ci.bases(), ci.multipleInheritance(), ci.virtualInheritance()));
                }
            }
        }
        return out;
    }

    private static List<VTableInfo> scan32(Image image, Symbols symbols) {
        byte[] data = image.data();
        var buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        long base = image.base();
        Map<Long, ColInfo> colMap = new LinkedHashMap<>();
        for (var sec : image.sections()) {
            if (sec.executable() || !sec.readable() || sec.rawSize() < 20) continue;
            int limit = Math.min(sec.rawSize(), 64 * 1024 * 1024);
            for (int off = 0; off + 20 <= limit; off += 4) {
                int fp = sec.rawOffset() + off;
                if (fp + 20 > data.length) break;
                if (buf.getInt(fp) != 0) continue; // x86-32 COL always has signature == 0
                int subobjOff = buf.getInt(fp + 4);
                if (subobjOff < 0 || subobjOff > 0x100000) continue;
                long tdVa = Integer.toUnsignedLong(buf.getInt(fp + 12));
                long chdVa = Integer.toUnsignedLong(buf.getInt(fp + 16));
                if (tdVa <= base || chdVa <= base) continue;
                long tdRva = tdVa - base, chdRva = chdVa - base;
                if (image.rawOffset(chdRva, 16) < 0) continue;
                String cls = readTypeDescriptorName(image, tdRva, 8);
                if (cls == null) continue;

                HierarchyInfo hi = parseHierarchy(image, buf, chdRva, cls, false);
                colMap.put(sec.rva() + off, new ColInfo(cls, subobjOff, hi.bases(), hi.multipleInheritance(), hi.virtualInheritance()));
            }
        }
        if (colMap.isEmpty()) return List.of();
        List<VTableInfo> out = new ArrayList<>();
        for (var sec : image.sections()) {
            if (sec.executable() || !sec.readable() || sec.rawSize() < 8) continue;
            int limit = Math.min(sec.rawSize(), 64 * 1024 * 1024);
            for (int off = 0; off + 8 <= limit; off += 4) {
                int fp = sec.rawOffset() + off;
                if (fp + 8 > data.length) break;
                long metaVa = Integer.toUnsignedLong(buf.getInt(fp));
                if (metaVa <= base) continue;
                long colRva = metaVa - base;
                ColInfo ci = colMap.get(colRva);
                if (ci == null) continue;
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
                if (!methods.isEmpty()) {
                    out.add(new VTableInfo(ci.className(), colRva, vtableRva, List.copyOf(methods),
                        ci.subobjectOffset(), ci.bases(), ci.multipleInheritance(), ci.virtualInheritance()));
                }
            }
        }
        return out;
    }

    /**
     * Parse MSVC RTTIClassHierarchyDescriptor -> RTTIBaseClassArray -> RTTIBaseClassDescriptor entries.
     * Supports both x64 (32-bit RVA fields) and x86-32 (32-bit VA fields).
     */
    private static HierarchyInfo parseHierarchy(Image image, ByteBuffer buf, long chdRva, String selfClass, boolean is64) {
        int chdOff = image.rawOffset(chdRva, 16);
        if (chdOff < 0) return new HierarchyInfo(List.of(), false, false);
        int chdSig = buf.getInt(chdOff);
        if (chdSig != 0) return new HierarchyInfo(List.of(), false, false);

        int attrs = buf.getInt(chdOff + 4);
        boolean multi = (attrs & 1) != 0;
        boolean virt = (attrs & 2) != 0;
        int numBases = buf.getInt(chdOff + 8);
        if (numBases <= 0 || numBases > MAX_BASE_CLASSES) {
            return new HierarchyInfo(List.of(), multi, virt);
        }

        long bcaPtr = Integer.toUnsignedLong(buf.getInt(chdOff + 12));
        long bcaRva;
        if (is64) {
            bcaRva = bcaPtr;
        } else {
            if (bcaPtr <= image.base()) return new HierarchyInfo(List.of(), multi, virt);
            bcaRva = bcaPtr - image.base();
        }
        int bcaOff = image.rawOffset(bcaRva, numBases * 4);
        if (bcaOff < 0) return new HierarchyInfo(List.of(), multi, virt);

        int tdNameOff = is64 ? 16 : 8;
        List<BaseClassInfo> bases = new ArrayList<>();
        for (int i = 0; i < numBases; i++) {
            long bcdPtr = Integer.toUnsignedLong(buf.getInt(bcaOff + i * 4));
            long bcdRva;
            if (is64) {
                if (bcdPtr == 0) continue;
                bcdRva = bcdPtr;
            } else {
                if (bcdPtr <= image.base()) continue;
                bcdRva = bcdPtr - image.base();
            }
            int bcdOff = image.rawOffset(bcdRva, 24);
            if (bcdOff < 0) continue;

            long tdPtr = Integer.toUnsignedLong(buf.getInt(bcdOff));
            long tdRva;
            if (is64) {
                if (tdPtr == 0) continue;
                tdRva = tdPtr;
            } else {
                if (tdPtr <= image.base()) continue;
                tdRva = tdPtr - image.base();
            }
            String baseName = readTypeDescriptorName(image, tdRva, tdNameOff);
            if (baseName == null) continue;

            int numContained = buf.getInt(bcdOff + 4);
            int mdisp = buf.getInt(bcdOff + 8);
            int pdisp = buf.getInt(bcdOff + 12);
            int vdisp = buf.getInt(bcdOff + 16);
            int bcdAttrs = buf.getInt(bcdOff + 20);

            // MSVC RTTIBaseClassArray[0] is normally the class itself (mdisp == 0, pdisp == -1); exclude self from bases
            if (i == 0 && baseName.equals(selfClass) && mdisp == 0 && pdisp < 0) continue;

            bases.add(new BaseClassInfo(baseName, mdisp, pdisp, vdisp, numContained, bcdAttrs));
        }
        return new HierarchyInfo(List.copyOf(bases), multi, virt);
    }

    /**
     * Synthesize a clean C struct definition reflecting the MSVC single/multiple/virtual inheritance layout
     * (primary `vtable` at +0x0, base subobjects at exact `mdisp` offsets with padding, and inheritance header comment),
     * guaranteed compatible with {@link Types#define(String)}.
     */
    static String synthesizeClassStruct(VTableInfo vt) {
        if (vt == null || vt.className() == null || vt.className().isBlank()) return "";
        int ptrSize = 8;
        for (var b : vt.bases()) {
            if (b.pdisp() < 0 && b.mdisp() > 0 && (b.mdisp() % 8) != 0 && (b.mdisp() % 4) == 0) {
                ptrSize = 4;
                break;
            }
        }
        return synthesizeClassStruct(vt, ptrSize);
    }

    static String synthesizeClassStruct(VTableInfo vt, int ptrSize) {
        if (vt == null || vt.className() == null || vt.className().isBlank()) return "";
        int pSize = ptrSize == 4 ? 4 : 8;
        String safeCls = safeIdent(vt.className(), "Class");
        String vtName = safeCls + "_vtable";

        List<BaseClassInfo> realBases = new ArrayList<>();
        for (var b : vt.bases()) {
            if (b == null || b.className() == null || b.className().isBlank()) continue;
            if (b.className().equals(vt.className()) && b.mdisp() == 0 && b.pdisp() < 0) continue;
            realBases.add(b);
        }

        // Build C++ inheritance header comment: `// C++ class Derived : Base1 (+0x0), Base2 (+0x10)`
        var sb = new StringBuilder();
        sb.append("// C++ class ").append(vt.className());
        if (!realBases.isEmpty()) {
            sb.append(" : ");
            for (int i = 0; i < realBases.size(); i++) {
                if (i > 0) sb.append(", ");
                var b = realBases.get(i);
                if (b.pdisp() >= 0) {
                    sb.append("virtual ").append(b.className())
                        .append(" (pdisp=+0x").append(Integer.toHexString(b.pdisp()))
                        .append(", vdisp=+0x").append(Integer.toHexString(b.vdisp())).append(')');
                } else {
                    sb.append(b.className()).append(" (+0x").append(Integer.toHexString(Math.max(0, b.mdisp()))).append(')');
                }
            }
        }
        if (vt.subobjectOffset() > 0) {
            sb.append(" [subobject +0x").append(Integer.toHexString(vt.subobjectOffset())).append(']');
        }
        sb.append('\n');

        // Group non-virtual bases by exact mdisp offset (first base at each offset is most-derived subobject)
        TreeMap<Integer, List<BaseClassInfo>> byOffset = new TreeMap<>();
        List<BaseClassInfo> primaryAtZero = new ArrayList<>();
        for (var b : realBases) {
            if (b.pdisp() >= 0 || b.mdisp() < 0) continue;
            if (b.mdisp() == 0) primaryAtZero.add(b);
            else byOffset.computeIfAbsent(b.mdisp(), k -> new ArrayList<>()).add(b);
        }

        sb.append("struct ").append(safeCls).append(" {\n");
        sb.append("    ").append(vtName).append("* vtable;");
        if (!primaryAtZero.isEmpty()) {
            sb.append(" // +0x0 (").append(joinBaseNames(primaryAtZero)).append(')');
        } else {
            sb.append(" // +0x0");
        }
        sb.append('\n');

        long cursor = pSize;
        Set<String> usedFieldNames = new HashSet<>();
        usedFieldNames.add("vtable");

        for (var entry : byOffset.entrySet()) {
            int mdisp = entry.getKey();
            List<BaseClassInfo> group = entry.getValue();
            if (mdisp < cursor) continue;
            if (mdisp > cursor) {
                long padLen = mdisp - cursor;
                sb.append("    uint8_t _pad_").append(Long.toHexString(cursor))
                    .append('[').append(padLen).append("];\n");
                cursor = mdisp;
            }
            BaseClassInfo lead = group.getFirst();
            String safeBase = safeIdent(lead.className(), "Base");
            String fieldName = "base_" + safeBase;
            if (!usedFieldNames.add(fieldName)) fieldName = fieldName + "_" + Integer.toHexString(mdisp);
            if (mdisp % pSize == 0) {
                sb.append("    ").append(safeBase).append("_vtable* ").append(fieldName)
                    .append("; // +0x").append(Integer.toHexString(mdisp))
                    .append(" (").append(joinBaseNames(group)).append(")\n");
                cursor += pSize;
            } else if (mdisp % 4 == 0) {
                sb.append("    uint32_t ").append(fieldName)
                    .append("; // +0x").append(Integer.toHexString(mdisp))
                    .append(" (").append(joinBaseNames(group)).append(")\n");
                cursor += 4;
            } else {
                sb.append("    uint8_t ").append(fieldName)
                    .append("; // +0x").append(Integer.toHexString(mdisp))
                    .append(" (").append(joinBaseNames(group)).append(")\n");
                cursor += 1;
            }
        }

        // Emit vbptr slot if virtual inheritance places vbptr at a distinct positive offset
        if (vt.virtualInheritance()) {
            Set<Integer> vbOffsets = new TreeSet<>();
            for (var b : realBases) {
                if (b.pdisp() > 0) vbOffsets.add(b.pdisp());
            }
            for (int vbOff : vbOffsets) {
                if (vbOff < cursor) continue;
                if (vbOff > cursor) {
                    long padLen = vbOff - cursor;
                    sb.append("    uint8_t _pad_").append(Long.toHexString(cursor))
                        .append('[').append(padLen).append("];\n");
                    cursor = vbOff;
                }
                String vbName = usedFieldNames.add("vbptr") ? "vbptr" : ("vbptr_" + Integer.toHexString(vbOff));
                sb.append("    void* ").append(vbName).append("; // +0x").append(Integer.toHexString(vbOff))
                    .append(" (vbtable ptr)\n");
                cursor += pSize;
            }
        }

        sb.append("};");
        return sb.toString();
    }

    private static String joinBaseNames(List<BaseClassInfo> list) {
        var sb = new StringBuilder();
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) sb.append(", ");
            sb.append(list.get(i).className());
        }
        return sb.toString();
    }

    private static String safeIdent(String raw, String fallback) {
        String s = Types.sanitizeTypeName(raw);
        if (s.isEmpty()) return fallback;
        if (Character.isDigit(s.charAt(0))) return fallback + "_" + s;
        return s;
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
