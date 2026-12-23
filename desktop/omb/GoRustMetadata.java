package omb;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Static Go ({@code pclntab}, {@code Go buildinf}, {@code abi.Type}/{@code rtype}) and
 * Rust ({@code rustc} markers, Trait Object VTables) runtime metadata recovery across PE, ELF, and Mach-O images.
 */
final class GoRustMetadata {
    record GoFunc(long rva, String name, String sourceFile) {}
    record GoType(long rva, String name, String kind, long size, List<String> fields) {}
    record RustVTable(long vtableRva, long dropInPlaceRva, long size, long align,
                      List<Long> methods, String inferredLabel) {}
    record Report(boolean isGo, String goVersionHint, long pclntabRva, boolean garbleSuspected,
                  List<GoFunc> goFuncs, List<GoType> goTypes, boolean isRust, String rustcHint,
                  List<RustVTable> rustVTables, List<String> notes) {}

    private static final long MAGIC_GO_120 = 0xFFFFFFF1L;
    private static final long MAGIC_GO_118 = 0xFFFFFFF0L;
    private static final long MAGIC_GO_116 = 0xFFFFFFFAL;
    private static final long MAGIC_GO_102 = 0xFFFFFFFBL;

    private static final byte[] GO_BUILDINFO_MAGIC = new byte[] {
        (byte) 0xFF, ' ', 'G', 'o', ' ', 'b', 'u', 'i', 'l', 'd', 'i', 'n', 'f', ':'
    };

    private static final int MAX_GO_FUNCS = 20_000;
    private static final int MAX_GO_TYPES = 4_096;
    private static final int MAX_RUST_VTABLES = 4_096;
    private static final int MAX_SCAN_BYTES_PER_SECTION = 64 * 1024 * 1024;
    private static final int MAX_TYPE_SCAN_BYTES = 16 * 1024 * 1024;
    private static final long MAX_RUST_SIZE = 0x100000L;

    private static final String[] GO_KIND_NAMES = {
        "invalid", "bool", "int", "int8", "int16", "int32", "int64",
        "uint", "uint8", "uint16", "uint32", "uint64", "uintptr",
        "float32", "float64", "complex64", "complex128",
        "array", "chan", "func", "interface", "map", "ptr", "slice",
        "string", "struct", "unsafe.Pointer"
    };

    private record PclnHit(Image.SectionInfo section, int rawOffset, long rva, int formatVer,
                           boolean garbleFallback, long rawMagic) {}
    private record GoBuildInfoHit(long rva, String versionHint) {}
    private record RustMarkerHit(boolean detected, String rustcHint, List<String> matchedMarkers) {}

    private GoRustMetadata() {}

    /** Run static Go and Rust runtime metadata recovery on an opened {@link Image}. */
    static Report scan(Image image, Symbols symbols, List<RttiScanner.VTableInfo> msvcVtables) {
        if (image == null || image.data() == null || image.data().length < 32 || image.sections().isEmpty()) {
            return new Report(false, "", -1L, false, List.of(), List.of(), false, "", List.of(), List.of());
        }
        int ptrSize = image.bits() == 32 ? 4 : 8;
        byte[] data = image.data();
        var buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        List<String> notes = new ArrayList<>();

        // --- 1. Go Metadata Recovery (Go buildinf + pclntab + garble fallback + abi.Type/rtype) ---
        GoBuildInfoHit buildInfo = findGoBuildInfo(image, buf, ptrSize);
        boolean hasGopclntabSec = hasGopclntabSection(image);
        PclnHit pcln = findPclntab(image, buf, ptrSize, buildInfo != null || hasGopclntabSec);

        boolean isGo = pcln != null || buildInfo != null || hasGopclntabSec;
        boolean garbleSuspected = pcln != null && pcln.garbleFallback();
        long pclntabRva = pcln != null ? pcln.rva() : -1L;
        String goVersionHint = buildInfo != null ? buildInfo.versionHint() : "";

        if (isGo && goVersionHint.isEmpty()) {
            goVersionHint = scanGoVersionString(image);
        }
        if (goVersionHint.isEmpty() && pcln != null) {
            goVersionHint = switch (pcln.formatVer()) {
                case 120 -> "go1.20+";
                case 118 -> "go1.18-1.19";
                case 116 -> "go1.16-1.17";
                case 102 -> "go1.2-1.15";
                default -> "go";
            };
        }

        List<GoFunc> goFuncs = List.of();
        if (pcln != null) {
            goFuncs = parsePclntabFunctions(image, buf, ptrSize, pcln, notes);
            if (pcln.garbleFallback()) {
                notes.add("Go pclntab magic wiped/altered (0x%08X); recovered via structural invariant (garble suspected)"
                    .formatted(pcln.rawMagic()));
            }
        } else if (buildInfo != null) {
            notes.add("Go buildinf found @ 0x%08X but pclntab could not be located".formatted(buildInfo.rva()));
        }

        List<GoType> goTypes = List.of();
        if (isGo) {
            goTypes = scanGoTypes(image, buf, ptrSize, pcln, goVersionHint, notes);
        }

        // --- 2. Rust Metadata & Trait Object VTable Recovery ---
        RustMarkerHit rustMarkers = detectRustMarkers(image, symbols);
        boolean isRust = rustMarkers.detected();
        String rustcHint = rustMarkers.rustcHint();
        if (isRust && !rustMarkers.matchedMarkers().isEmpty()) {
            notes.add("Rust markers: " + String.join(", ", rustMarkers.matchedMarkers()));
        }

        List<RustVTable> rustVTables = List.of();
        if (isRust || !isGo) {
            rustVTables = scanRustVTables(image, buf, symbols, msvcVtables, ptrSize, isRust);
            if (!isRust && !rustVTables.isEmpty()) {
                boolean hasRustSym = rustVTables.stream().anyMatch(v ->
                    v.inferredLabel().contains("drop_in_place") || v.inferredLabel().contains("::"));
                if (hasRustSym) {
                    isRust = true;
                    notes.add("Rust inferred from drop_in_place/trait VTable symbol labels");
                } else {
                    notes.add("Found " + rustVTables.size() + " trait-vtable-like layout(s) without explicit rustc markers");
                }
            }
        }

        return new Report(
            isGo, goVersionHint, pclntabRva, garbleSuspected,
            goFuncs, goTypes,
            isRust, rustcHint, rustVTables,
            List.copyOf(notes)
        );
    }

    /** Format a concise human-readable report summarizing recovered Go and Rust metadata. */
    static String formatReport(Report r) {
        if (r == null) return "No metadata report.";
        if (!r.isGo() && !r.isRust() && r.rustVTables().isEmpty()) {
            return "No Go pclntab or Rust runtime metadata detected.";
        }
        var sb = new StringBuilder();

        if (r.isGo()) {
            sb.append("=== Go Runtime Metadata ===\n");
            sb.append("Version Hint : ").append(r.goVersionHint().isEmpty() ? "(unknown)" : r.goVersionHint()).append('\n');
            if (r.pclntabRva() >= 0) {
                sb.append("pclntab RVA  : 0x%08X".formatted(r.pclntabRva()));
                if (r.garbleSuspected()) sb.append("  [GARBLE / OBFUSCATION SUSPECTED]");
                sb.append('\n');
            }
            sb.append("Functions    : ").append(r.goFuncs().size()).append('\n');
            sb.append("Types/Structs: ").append(r.goTypes().size()).append('\n');

            if (!r.goFuncs().isEmpty()) {
                sb.append("\n-- Go Functions (sample) --\n");
                int shown = 0;
                // Prioritize user/main package functions first.
                for (var fn : r.goFuncs()) {
                    if (fn.name().startsWith("main.")) {
                        appendGoFuncLine(sb, fn);
                        if (++shown >= 25) break;
                    }
                }
                if (shown < 25) {
                    for (var fn : r.goFuncs()) {
                        if (fn.name().startsWith("main.")) continue;
                        appendGoFuncLine(sb, fn);
                        if (++shown >= 25) break;
                    }
                }
                if (r.goFuncs().size() > shown) {
                    sb.append("  ... (+").append(r.goFuncs().size() - shown).append(" more)\n");
                }
            }

            if (!r.goTypes().isEmpty()) {
                sb.append("\n-- Go Types & Structs (sample) --\n");
                int shown = 0;
                for (var ty : r.goTypes()) {
                    if (!"struct".equals(ty.kind())) continue;
                    appendGoTypeLine(sb, ty);
                    if (++shown >= 20) break;
                }
                if (shown < 20) {
                    for (var ty : r.goTypes()) {
                        if ("struct".equals(ty.kind())) continue;
                        appendGoTypeLine(sb, ty);
                        if (++shown >= 20) break;
                    }
                }
                if (r.goTypes().size() > shown) {
                    sb.append("  ... (+").append(r.goTypes().size() - shown).append(" more)\n");
                }
            }
            sb.append('\n');
        }

        if (r.isRust() || !r.rustVTables().isEmpty()) {
            sb.append("=== Rust Runtime Metadata ===\n");
            sb.append("Detected     : ").append(r.isRust() ? "yes" : "heuristic vtables only").append('\n');
            if (!r.rustcHint().isEmpty()) {
                sb.append("rustc Hint   : ").append(r.rustcHint()).append('\n');
            }
            sb.append("Trait VTables: ").append(r.rustVTables().size()).append('\n');
            int shown = 0;
            for (var vt : r.rustVTables()) {
                sb.append("  0x%08X  drop=0x%08X  size=%d  align=%d  methods=%d  %s\n".formatted(
                    vt.vtableRva(), vt.dropInPlaceRva(), vt.size(), vt.align(), vt.methods().size(), vt.inferredLabel()));
                if (++shown >= 30) break;
            }
            if (r.rustVTables().size() > shown) {
                sb.append("  ... (+").append(r.rustVTables().size() - shown).append(" more)\n");
            }
            sb.append('\n');
        }

        if (!r.notes().isEmpty()) {
            sb.append("=== Notes ===\n");
            for (var n : r.notes()) {
                sb.append("  - ").append(n).append('\n');
            }
        }
        return sb.toString().stripTrailing();
    }

    private static void appendGoFuncLine(StringBuilder sb, GoFunc fn) {
        sb.append("  0x%08X  %s".formatted(fn.rva(), fn.name()));
        if (!fn.sourceFile().isEmpty()) sb.append("  (").append(fn.sourceFile()).append(')');
        sb.append('\n');
    }

    private static void appendGoTypeLine(StringBuilder sb, GoType ty) {
        sb.append("  0x%08X  %-8s size=%-5d %s".formatted(ty.rva(), ty.kind(), ty.size(), ty.name()));
        if (!ty.fields().isEmpty()) {
            sb.append(" { ").append(String.join("; ", ty.fields())).append(" }");
        }
        sb.append('\n');
    }

    // ==================== Go buildinf & Version Detection ====================

    private static boolean hasGopclntabSection(Image image) {
        for (var sec : image.sections()) {
            String n = sec.name().toLowerCase(Locale.ROOT);
            if (n.contains("gopclntab")) return true;
        }
        return false;
    }

    private static boolean isMetadataSection(Image image, Image.SectionInfo sec) {
        if (sec == null || !sec.readable()) return false;
        if (!sec.executable()) return true;
        for (var s : image.sections()) {
            if (!s.executable() && s.rawSize() >= 32) return false;
        }
        return true;
    }

    private static GoBuildInfoHit findGoBuildInfo(Image image, ByteBuffer buf, int ptrSize) {
        byte[] data = image.data();
        List<Image.SectionInfo> ordered = new ArrayList<>(image.sections());
        ordered.sort(Comparator.comparingInt(s -> {
            String n = s.name().toLowerCase(Locale.ROOT);
            if (n.contains("buildinfo")) return 0;
            if (n.contains("rdata") || n.contains("rodata")) return 1;
            if (n.contains("data")) return 2;
            return 3;
        }));

        for (var sec : ordered) {
            if (!isMetadataSection(image, sec) || sec.rawSize() < 32) continue;
            int start = sec.rawOffset();
            int len = Math.min(sec.rawSize(), Math.min(MAX_SCAN_BYTES_PER_SECTION, data.length - start));
            if (len < 32) continue;
            int idx = indexOfBytes(data, start, start + len, GO_BUILDINFO_MAGIC);
            if (idx < 0) continue;

            long rva = sec.rva() + (idx - start);
            String version = parseGoBuildInfoVersion(image, buf, idx, start + len, ptrSize);
            return new GoBuildInfoHit(rva, version);
        }
        return null;
    }

    private static String parseGoBuildInfoVersion(Image image, ByteBuffer buf, int pos, int limit, int defaultPtrSize) {
        byte[] data = image.data();
        if (pos + 32 > limit) return "";
        int biPtr = data[pos + 14] & 0xFF;
        int flags = data[pos + 15] & 0xFF;
        if (biPtr != 4 && biPtr != 8) biPtr = defaultPtrSize;

        // Go 1.18+: inline varint-prefixed strings starting at +32.
        if ((flags & 0x02) != 0) {
            int[] cursor = { pos + 32 };
            long strLen = readUleb128(data, cursor, limit);
            if (strLen >= 3 && strLen <= 128 && cursor[0] + strLen <= limit) {
                String s = new String(data, cursor[0], (int) strLen, StandardCharsets.UTF_8);
                if (isPrintableAsciiString(s)) return s;
            }
            return "";
        }

        // Go 1.13-1.17: pointer at +16 to Go string struct { dataPtr, len }.
        if ((flags & 0x01) == 0 && pos + 16 + biPtr <= limit) {
            long hdrVa = readPtr(buf, pos + 16, biPtr);
            long hdrRva = vaToRva(image, hdrVa);
            int hdrOff = image.rawOffset(hdrRva, biPtr * 2);
            if (hdrOff >= 0) {
                long strVa = readPtr(buf, hdrOff, biPtr);
                long strLen = readPtr(buf, hdrOff + biPtr, biPtr);
                if (strLen >= 3 && strLen <= 128) {
                    long strRva = vaToRva(image, strVa);
                    int strOff = image.rawOffset(strRva, (int) strLen);
                    if (strOff >= 0) {
                        String s = new String(data, strOff, (int) strLen, StandardCharsets.UTF_8);
                        if (isPrintableAsciiString(s)) return s;
                    }
                }
            }
        }
        return "";
    }

    private static String scanGoVersionString(Image image) {
        byte[] data = image.data();
        byte[] needle = "go1.".getBytes(StandardCharsets.US_ASCII);
        for (var sec : image.sections()) {
            if (!isMetadataSection(image, sec) || sec.rawSize() < 8) continue;
            int start = sec.rawOffset();
            int end = Math.min(data.length, start + Math.min(sec.rawSize(), 16 * 1024 * 1024));
            int p = start;
            while (p < end) {
                int idx = indexOfBytes(data, p, end, needle);
                if (idx < 0) break;
                // Require non-alphanumeric boundary before "go1." so we avoid matching "...algo1.0".
                boolean leftOk = idx == start || !isAsciiAlphaNum(data[idx - 1] & 0xFF);
                if (leftOk && idx + 5 <= end && isAsciiDigit(data[idx + 4] & 0xFF)) {
                    int k = idx + 4;
                    while (k < end && k - idx < 24) {
                        int ch = data[k] & 0xFF;
                        if (isAsciiDigit(ch) || ch == '.' || ch == 'r' || ch == 'c' || ch == 'b' || ch == 'e' || ch == 't' || ch == 'a') {
                            k++;
                        } else {
                            break;
                        }
                    }
                    String cand = new String(data, idx, k - idx, StandardCharsets.US_ASCII);
                    if (cand.matches("go1\\.[0-9]{1,2}(\\.[0-9]{1,2})?((rc|beta)[0-9]{1,2})?")) {
                        return cand;
                    }
                }
                p = idx + 4;
            }
        }
        return "";
    }

    // ==================== Go pclntab Discovery & Parsing ====================

    private static PclnHit findPclntab(Image image, ByteBuffer buf, int ptrSize, boolean allowGarbleFallback) {
        byte[] data = image.data();
        List<Image.SectionInfo> candidates = new ArrayList<>();
        for (var sec : image.sections()) {
            if (!isMetadataSection(image, sec) || sec.rawSize() < 32) continue;
            candidates.add(sec);
        }
        candidates.sort(Comparator.comparingInt(s -> {
            String n = s.name().toLowerCase(Locale.ROOT);
            if (n.contains("gopclntab")) return 0;
            if (n.contains("rdata") || n.contains("rodata")) return 1;
            if (n.contains("const")) return 2;
            return 3;
        }));

        // Pass 1: Standard Go pclntab magic scan (Go 1.2 through 1.26).
        for (var sec : candidates) {
            int start = sec.rawOffset();
            int maxLen = Math.min(sec.rawSize(), Math.min(MAX_SCAN_BYTES_PER_SECTION, data.length - start));
            int headerMin = 8 + ptrSize * 2;
            for (int off = 0; off + headerMin <= maxLen; off += 4) {
                int fp = start + off;
                long magic = u32(buf, fp);
                int fmtVer = magicToVersion(magic);
                if (fmtVer == 0) continue;
                if (validatePclntabHeader(data, buf, fp, start + maxLen, ptrSize, fmtVer)) {
                    return new PclnHit(sec, fp, sec.rva() + off, fmtVer, false, magic);
                }
            }
        }

        // Pass 2: Garble-resilient structural fallback when magic is wiped/mutated.
        if (allowGarbleFallback) {
            for (var sec : candidates) {
                int start = sec.rawOffset();
                int maxLen = Math.min(sec.rawSize(), Math.min(MAX_SCAN_BYTES_PER_SECTION, data.length - start));
                int headerSize118 = 8 + ptrSize * 8;
                for (int off = 0; off + headerSize118 <= maxLen; off += 8) {
                    int fp = start + off;
                    int pad1 = data[fp + 4] & 0xFF;
                    int pad2 = data[fp + 5] & 0xFF;
                    int minLc = data[fp + 6] & 0xFF;
                    int ps = data[fp + 7] & 0xFF;
                    if (pad1 != 0 || pad2 != 0 || ps != ptrSize) continue;
                    if (minLc != 1 && minLc != 2 && minLc != 4) continue;

                    if (validateGarbleCandidate(data, buf, fp, start + maxLen, ptrSize, 120)) {
                        return new PclnHit(sec, fp, sec.rva() + off, 120, true, u32(buf, fp));
                    }
                    if (validateGarbleCandidate(data, buf, fp, start + maxLen, ptrSize, 116)) {
                        return new PclnHit(sec, fp, sec.rva() + off, 116, true, u32(buf, fp));
                    }
                }
            }
        }
        return null;
    }

    private static int magicToVersion(long magic) {
        if (magic == MAGIC_GO_120) return 120;
        if (magic == MAGIC_GO_118) return 118;
        if (magic == MAGIC_GO_116) return 116;
        if (magic == MAGIC_GO_102) return 102;
        return 0;
    }

    private static boolean validatePclntabHeader(byte[] data, ByteBuffer buf, int fp, int secEnd,
                                                 int ptrSize, int fmtVer) {
        int pad1 = data[fp + 4] & 0xFF;
        int pad2 = data[fp + 5] & 0xFF;
        int minLc = data[fp + 6] & 0xFF;
        int ps = data[fp + 7] & 0xFF;
        if (pad1 != 0 || pad2 != 0 || ps != ptrSize) return false;
        if (minLc != 1 && minLc != 2 && minLc != 4) return false;

        int remain = secEnd - fp;
        if (fmtVer == 120 || fmtVer == 118) {
            if (remain < 8 + ptrSize * 8) return false;
            long nfunc = readPtr(buf, fp + 8, ptrSize);
            long funcnameOff = readPtr(buf, fp + 8 + ptrSize * 3, ptrSize);
            long pclnOff = readPtr(buf, fp + 8 + ptrSize * 7, ptrSize);
            if (nfunc <= 0 || nfunc > 500_000) return false;
            if (funcnameOff <= 0 || funcnameOff >= remain) return false;
            if (pclnOff <= 0 || pclnOff >= remain) return false;
            if (pclnOff + nfunc * 8L > remain) return false;
            return probeFunctab118(data, buf, fp, secEnd, funcnameOff, pclnOff, (int) Math.min(nfunc, 3));
        }
        if (fmtVer == 116) {
            if (remain < 8 + ptrSize * 7) return false;
            long nfunc = readPtr(buf, fp + 8, ptrSize);
            long funcnameOff = readPtr(buf, fp + 8 + ptrSize * 2, ptrSize);
            long pclnOff = readPtr(buf, fp + 8 + ptrSize * 6, ptrSize);
            if (nfunc <= 0 || nfunc > 500_000) return false;
            if (funcnameOff <= 0 || funcnameOff >= remain) return false;
            if (pclnOff <= 0 || pclnOff >= remain) return false;
            if (pclnOff + nfunc * (ptrSize * 2L) > remain) return false;
            return probeFunctab116(data, buf, fp, secEnd, ptrSize, funcnameOff, pclnOff, (int) Math.min(nfunc, 3));
        }
        // Go 1.2 - 1.15
        if (remain < 8 + ptrSize * 3) return false;
        long nfunc = readPtr(buf, fp + 8, ptrSize);
        if (nfunc <= 0 || nfunc > 500_000) return false;
        if (8L + ptrSize + nfunc * (ptrSize * 2L) > remain) return false;
        return probeFunctab102(data, buf, fp, secEnd, ptrSize, (int) Math.min(nfunc, 3));
    }

    private static boolean validateGarbleCandidate(byte[] data, ByteBuffer buf, int fp, int secEnd,
                                                   int ptrSize, int fmtVer) {
        int remain = secEnd - fp;
        if (fmtVer == 120) {
            if (remain < 8 + ptrSize * 8) return false;
            long nfunc = readPtr(buf, fp + 8, ptrSize);
            long funcnameOff = readPtr(buf, fp + 8 + ptrSize * 3, ptrSize);
            long pclnOff = readPtr(buf, fp + 8 + ptrSize * 7, ptrSize);
            if (nfunc < 10 || nfunc > 500_000) return false;
            if (funcnameOff < 8 + ptrSize * 8 || funcnameOff >= remain) return false;
            if (pclnOff < 8 + ptrSize * 8 || pclnOff >= remain) return false;
            if (pclnOff + nfunc * 8L > remain) return false;
            return probeFunctab118(data, buf, fp, secEnd, funcnameOff, pclnOff, 3);
        }
        if (remain < 8 + ptrSize * 7) return false;
        long nfunc = readPtr(buf, fp + 8, ptrSize);
        long funcnameOff = readPtr(buf, fp + 8 + ptrSize * 2, ptrSize);
        long pclnOff = readPtr(buf, fp + 8 + ptrSize * 6, ptrSize);
        if (nfunc < 10 || nfunc > 500_000) return false;
        if (funcnameOff < 8 + ptrSize * 7 || funcnameOff >= remain) return false;
        if (pclnOff < 8 + ptrSize * 7 || pclnOff >= remain) return false;
        if (pclnOff + nfunc * (ptrSize * 2L) > remain) return false;
        return probeFunctab116(data, buf, fp, secEnd, ptrSize, funcnameOff, pclnOff, 3);
    }

    private static boolean probeFunctab118(byte[] data, ByteBuffer buf, int fp, int secEnd,
                                           long funcnameOff, long pclnOff, int checks) {
        long prevEntry = -1;
        int pclnBase = fp + (int) pclnOff;
        int nameBase = fp + (int) funcnameOff;
        for (int i = 0; i < checks; i++) {
            int entPos = pclnBase + i * 8;
            if (entPos + 8 > secEnd) return false;
            long entryOff = u32(buf, entPos);
            long funcOff = u32(buf, entPos + 4);
            if (prevEntry >= 0 && entryOff < prevEntry) return false;
            prevEntry = entryOff;
            if (funcOff > secEnd - pclnBase - 8) return false;
            int fPos = pclnBase + (int) funcOff;
            if (u32(buf, fPos) != entryOff) return false;
            int nameOff = buf.getInt(fPos + 4);
            if (nameOff < 0 || nameBase + nameOff >= secEnd) return false;
            String name = readNullTermUtf8(data, nameBase + nameOff, secEnd, 256);
            if (name == null || name.isEmpty()) return false;
        }
        return true;
    }

    private static boolean probeFunctab116(byte[] data, ByteBuffer buf, int fp, int secEnd, int ptrSize,
                                           long funcnameOff, long pclnOff, int checks) {
        long prevEntry = -1;
        int pclnBase = fp + (int) pclnOff;
        int nameBase = fp + (int) funcnameOff;
        int stride = ptrSize * 2;
        for (int i = 0; i < checks; i++) {
            int entPos = pclnBase + i * stride;
            if (entPos + stride > secEnd) return false;
            long entry = readPtr(buf, entPos, ptrSize);
            long funcOff = readPtr(buf, entPos + ptrSize, ptrSize);
            if (prevEntry >= 0 && entry < prevEntry) return false;
            prevEntry = entry;
            if (funcOff < 0 || funcOff > secEnd - pclnBase - ptrSize - 4) return false;
            int fPos = pclnBase + (int) funcOff;
            if (readPtr(buf, fPos, ptrSize) != entry) return false;
            int nameOff = buf.getInt(fPos + ptrSize);
            if (nameOff < 0 || nameBase + nameOff >= secEnd) return false;
            String name = readNullTermUtf8(data, nameBase + nameOff, secEnd, 256);
            if (name == null || name.isEmpty()) return false;
        }
        return true;
    }

    private static boolean probeFunctab102(byte[] data, ByteBuffer buf, int fp, int secEnd, int ptrSize, int checks) {
        long prevEntry = -1;
        int ftabBase = fp + 8 + ptrSize;
        int stride = ptrSize * 2;
        for (int i = 0; i < checks; i++) {
            int entPos = ftabBase + i * stride;
            if (entPos + stride > secEnd) return false;
            long entry = readPtr(buf, entPos, ptrSize);
            long funcOff = readPtr(buf, entPos + ptrSize, ptrSize);
            if (prevEntry >= 0 && entry < prevEntry) return false;
            prevEntry = entry;
            if (funcOff < 0 || funcOff > secEnd - fp - ptrSize - 4) return false;
            int fPos = fp + (int) funcOff;
            if (readPtr(buf, fPos, ptrSize) != entry) return false;
            int nameOff = buf.getInt(fPos + ptrSize);
            if (nameOff < 0 || fp + nameOff >= secEnd) return false;
            String name = readNullTermUtf8(data, fp + nameOff, secEnd, 256);
            if (name == null || name.isEmpty()) return false;
        }
        return true;
    }

    private static List<GoFunc> parsePclntabFunctions(Image image, ByteBuffer buf, int ptrSize,
                                                      PclnHit hit, List<String> notes) {
        byte[] data = image.data();
        int fp = hit.rawOffset();
        int secEnd = Math.min(data.length, hit.section().rawOffset() + hit.section().rawSize());
        int remain = secEnd - fp;
        List<GoFunc> funcs = new ArrayList<>();

        if (hit.formatVer() == 120 || hit.formatVer() == 118) {
            long nfunc = readPtr(buf, fp + 8, ptrSize);
            long textStart = readPtr(buf, fp + 8 + ptrSize * 2, ptrSize);
            long funcnameOff = readPtr(buf, fp + 8 + ptrSize * 3, ptrSize);
            long cuOff = readPtr(buf, fp + 8 + ptrSize * 4, ptrSize);
            long filetabOff = readPtr(buf, fp + 8 + ptrSize * 5, ptrSize);
            long pctabOff = readPtr(buf, fp + 8 + ptrSize * 6, ptrSize);
            long pclnOff = readPtr(buf, fp + 8 + ptrSize * 7, ptrSize);

            long textBaseRva = resolveTextBaseRva(image, textStart);
            int pclnBase = fp + (int) pclnOff;
            int nameBase = fp + (int) funcnameOff;
            boolean hasFiles = cuOff > 0 && cuOff < remain && filetabOff > 0 && filetabOff < remain
                && pctabOff > 0 && pctabOff < remain;
            int cuBase = hasFiles ? fp + (int) cuOff : -1;
            int fileBase = hasFiles ? fp + (int) filetabOff : -1;
            int pctabBase = hasFiles ? fp + (int) pctabOff : -1;

            int cap = (int) Math.min(nfunc, MAX_GO_FUNCS);
            if (nfunc > MAX_GO_FUNCS) {
                notes.add("Go pclntab has " + nfunc + " functions; capped at " + MAX_GO_FUNCS);
            }
            for (int i = 0; i < cap; i++) {
                int entPos = pclnBase + i * 8;
                if (entPos + 8 > secEnd) break;
                long entryOff = u32(buf, entPos);
                long funcOff = u32(buf, entPos + 4);
                if (funcOff > secEnd - pclnBase - 8) continue;
                int fPos = pclnBase + (int) funcOff;
                int nameOff = buf.getInt(fPos + 4);
                if (nameOff < 0 || nameBase + nameOff >= secEnd) continue;
                String name = readNullTermUtf8(data, nameBase + nameOff, secEnd, 512);
                if (name == null || name.isEmpty()) continue;

                String sourceFile = "";
                if (hasFiles && fPos + 36 <= secEnd) {
                    long pcfileOff = u32(buf, fPos + 20);
                    long funcCuIdx = u32(buf, fPos + 32);
                    sourceFile = resolveGo118SourceFile(data, buf, secEnd, pctabBase, cuBase, fileBase, pcfileOff, funcCuIdx);
                }

                long rva = textBaseRva + entryOff;
                funcs.add(new GoFunc(rva, name, sourceFile));
            }
            return List.copyOf(funcs);
        }

        if (hit.formatVer() == 116) {
            long nfunc = readPtr(buf, fp + 8, ptrSize);
            long funcnameOff = readPtr(buf, fp + 8 + ptrSize * 2, ptrSize);
            long pclnOff = readPtr(buf, fp + 8 + ptrSize * 6, ptrSize);
            int pclnBase = fp + (int) pclnOff;
            int nameBase = fp + (int) funcnameOff;
            int stride = ptrSize * 2;
            int cap = (int) Math.min(nfunc, MAX_GO_FUNCS);
            if (nfunc > MAX_GO_FUNCS) {
                notes.add("Go pclntab has " + nfunc + " functions; capped at " + MAX_GO_FUNCS);
            }
            for (int i = 0; i < cap; i++) {
                int entPos = pclnBase + i * stride;
                if (entPos + stride > secEnd) break;
                long entry = readPtr(buf, entPos, ptrSize);
                long funcOff = readPtr(buf, entPos + ptrSize, ptrSize);
                if (funcOff < 0 || funcOff > secEnd - pclnBase - ptrSize - 4) continue;
                int fPos = pclnBase + (int) funcOff;
                int nameOff = buf.getInt(fPos + ptrSize);
                if (nameOff < 0 || nameBase + nameOff >= secEnd) continue;
                String name = readNullTermUtf8(data, nameBase + nameOff, secEnd, 512);
                if (name == null || name.isEmpty()) continue;
                funcs.add(new GoFunc(vaToRva(image, entry), name, ""));
            }
            return List.copyOf(funcs);
        }

        // Go 1.2 - 1.15
        long nfunc = readPtr(buf, fp + 8, ptrSize);
        int ftabBase = fp + 8 + ptrSize;
        int stride = ptrSize * 2;
        int cap = (int) Math.min(nfunc, MAX_GO_FUNCS);
        if (nfunc > MAX_GO_FUNCS) {
            notes.add("Go pclntab has " + nfunc + " functions; capped at " + MAX_GO_FUNCS);
        }
        for (int i = 0; i < cap; i++) {
            int entPos = ftabBase + i * stride;
            if (entPos + stride > secEnd) break;
            long entry = readPtr(buf, entPos, ptrSize);
            long funcOff = readPtr(buf, entPos + ptrSize, ptrSize);
            if (funcOff < 0 || funcOff > secEnd - fp - ptrSize - 4) continue;
            int fPos = fp + (int) funcOff;
            int nameOff = buf.getInt(fPos + ptrSize);
            if (nameOff < 0 || fp + nameOff >= secEnd) continue;
            String name = readNullTermUtf8(data, fp + nameOff, secEnd, 512);
            if (name == null || name.isEmpty()) continue;
            funcs.add(new GoFunc(vaToRva(image, entry), name, ""));
        }
        return List.copyOf(funcs);
    }

    private static String resolveGo118SourceFile(byte[] data, ByteBuffer buf, int secEnd,
                                                 int pctabBase, int cuBase, int fileBase,
                                                 long pcfileOff, long funcCuIdx) {
        if (pcfileOff == 0 || pcfileOff >= secEnd - pctabBase) return "";
        int[] cur = { pctabBase + (int) pcfileOff };
        long uv = readUleb128(data, cur, secEnd);
        if (uv <= 0) return "";
        // Go pcdata value delta: zig-zag decoded delta added to initial value -1.
        long delta = (uv >>> 1) ^ -(uv & 1L);
        long fileNo = -1L + delta;
        if (fileNo < 0 || fileNo > 100_000) return "";
        long cuSlotByteOff = (funcCuIdx + fileNo) * 4L;
        if (cuSlotByteOff < 0 || cuSlotByteOff > secEnd - cuBase - 4) return "";
        long fileStrOff = u32(buf, cuBase + (int) cuSlotByteOff);
        if (fileStrOff == 0xFFFFFFFFL || fileStrOff >= secEnd - fileBase) return "";
        String file = readNullTermUtf8(data, fileBase + (int) fileStrOff, secEnd, 256);
        return file != null ? file : "";
    }

    private static long resolveTextBaseRva(Image image, long textStart) {
        if (textStart != 0) {
            if (textStart >= image.base()) {
                long cand = textStart - image.base();
                if (image.sectionAt(cand) != null) return cand;
            }
            if (image.sectionAt(textStart) != null) return textStart;
        }
        for (var sec : image.sections()) {
            String n = sec.name().toLowerCase(Locale.ROOT);
            if (sec.executable() && (n.equals(".text") || n.equals("__text") || n.endsWith("__text"))) {
                return sec.rva();
            }
        }
        for (var sec : image.sections()) {
            if (sec.executable()) return sec.rva();
        }
        return textStart >= image.base() ? (textStart - image.base()) : textStart;
    }

    // ==================== Go abi.Type / rtype & Struct Field Recovery ====================

    private static List<GoType> scanGoTypes(Image image, ByteBuffer buf, int ptrSize, PclnHit pcln,
                                            String goVersionHint, List<String> notes) {
        boolean pre119FieldOffset = isGoPre119(goVersionHint);
        List<Long> typeBases = discoverTypesBaseCandidates(image, buf, ptrSize, pcln);
        if (typeBases.isEmpty()) return List.of();

        long bestBase = -1L;
        int bestScore = 0;
        for (long candBase : typeBases) {
            int score = scoreTypesBase(image, buf, ptrSize, candBase);
            if (score > bestScore) {
                bestScore = score;
                bestBase = candBase;
            }
        }
        if (bestBase < 0 || bestScore < 2) return List.of();

        var typeSec = image.sectionAt(bestBase);
        if (typeSec == null) return List.of();

        byte[] data = image.data();
        int rtypeSize = ptrSize == 8 ? 48 : 32;
        int startOff = image.rawOffset(bestBase, rtypeSize);
        if (startOff < 0) return List.of();
        int secEnd = Math.min(data.length, typeSec.rawOffset() + typeSec.rawSize());
        int scanEnd = Math.min(secEnd, startOff + MAX_TYPE_SCAN_BYTES);

        List<GoType> structs = new ArrayList<>();
        List<GoType> others = new ArrayList<>();
        Set<Long> seenRvas = new HashSet<>();

        for (int fp = startOff; fp + rtypeSize <= scanEnd; fp += ptrSize) {
            if (structs.size() >= MAX_GO_TYPES) break;
            long typeRva = typeSec.rva() + (fp - typeSec.rawOffset());
            if (seenRvas.contains(typeRva)) continue;

            GoType parsed = parseGoRtypeAt(image, buf, ptrSize, bestBase, fp, typeRva, pre119FieldOffset);
            if (parsed == null) continue;
            seenRvas.add(typeRva);

            if ("struct".equals(parsed.kind())) {
                structs.add(parsed);
            } else if (others.size() < MAX_GO_TYPES) {
                others.add(parsed);
            }
        }

        List<GoType> combined = new ArrayList<>(Math.min(MAX_GO_TYPES, structs.size() + others.size()));
        combined.addAll(structs);
        for (var o : others) {
            if (combined.size() >= MAX_GO_TYPES) break;
            combined.add(o);
        }
        if (!combined.isEmpty()) {
            notes.add("Go types base @ 0x%08X (%d structs, %d total types)".formatted(bestBase, structs.size(), combined.size()));
        }
        return List.copyOf(combined);
    }

    private static List<Long> discoverTypesBaseCandidates(Image image, ByteBuffer buf, int ptrSize, PclnHit pcln) {
        LinkedHashSet<Long> candidates = new LinkedHashSet<>();

        // 1. Locate firstmoduledata via pointer to pclntabRva and inspect nearby (types, etypes) pairs.
        if (pcln != null) {
            long targetVa = image.base() + pcln.rva();
            byte[] data = image.data();
            for (var sec : image.sections()) {
                if (sec.executable() || sec.rawSize() < 128) continue;
                String n = sec.name().toLowerCase(Locale.ROOT);
                if (!n.contains("data") && !n.contains("noptr")) continue;
                int start = sec.rawOffset();
                int end = Math.min(data.length, start + Math.min(sec.rawSize(), 16 * 1024 * 1024));
                for (int fp = start; fp + ptrSize * 64 <= end; fp += ptrSize) {
                    long v = readPtr(buf, fp, ptrSize);
                    if (v != targetVa && v != pcln.rva()) continue;
                    // Scan the moduledata struct (next ~512 bytes) for (types, etypes) inside .rodata/.rdata.
                    int scanLimit = Math.min(end - ptrSize * 2, fp + ptrSize * 80);
                    for (int q = fp + ptrSize * 10; q <= scanLimit; q += ptrSize) {
                        long a = readPtr(buf, q, ptrSize);
                        long b = readPtr(buf, q + ptrSize, ptrSize);
                        long aRva = vaToRva(image, a);
                        long bRva = vaToRva(image, b);
                        if (aRva <= 0 || bRva <= aRva || bRva - aRva > 128L * 1024 * 1024) continue;
                        var s = image.sectionAt(aRva);
                        if (s != null && !s.executable() && s.readable() && bRva <= s.virtualEnd()) {
                            candidates.add(aRva);
                        }
                    }
                    break;
                }
            }
        }

        // 2. Fallback: start of .rodata / __rodata / .rdata / __const sections.
        for (var sec : image.sections()) {
            if (sec.executable() || !sec.readable() || sec.rawSize() < 64) continue;
            String n = sec.name().toLowerCase(Locale.ROOT);
            if (n.contains("rodata") || n.contains("rdata") || n.contains("const")) {
                candidates.add(sec.rva());
            }
        }
        return List.copyOf(candidates);
    }

    private static int scoreTypesBase(Image image, ByteBuffer buf, int ptrSize, long typesBase) {
        var sec = image.sectionAt(typesBase);
        if (sec == null) return 0;
        int rtypeSize = ptrSize == 8 ? 48 : 32;
        int start = image.rawOffset(typesBase, rtypeSize);
        if (start < 0) return 0;
        int end = Math.min(image.data().length, Math.min(sec.rawOffset() + sec.rawSize(), start + 2 * 1024 * 1024));

        int hits = 0;
        for (int fp = start; fp + rtypeSize <= end && hits < 24; fp += ptrSize) {
            long typeRva = sec.rva() + (fp - sec.rawOffset());
            GoType t = parseGoRtypeAt(image, buf, ptrSize, typesBase, fp, typeRva, false);
            if (t != null) {
                hits++;
                if ("struct".equals(t.kind()) && !t.fields().isEmpty()) hits += 2;
            }
        }
        return hits;
    }

    private static GoType parseGoRtypeAt(Image image, ByteBuffer buf, int ptrSize, long typesBase,
                                         int fp, long typeRva, boolean pre119FieldOffset) {
        byte[] data = image.data();
        long size = readPtr(buf, fp, ptrSize);
        long ptrdata = readPtr(buf, fp + ptrSize, ptrSize);
        if (size < 0 || size > 0x10000000L) return null;
        if (ptrdata < 0 || ptrdata > size) return null;
        if (ptrdata % ptrSize != 0) return null;

        int metaOff = fp + ptrSize * 2;
        int tflag = data[metaOff + 4] & 0xFF;
        int align = data[metaOff + 5] & 0xFF;
        int fieldAlign = data[metaOff + 6] & 0xFF;
        int kindByte = data[metaOff + 7] & 0xFF;
        int kindId = kindByte & 0x1F;

        if ((tflag & 0xC0) != 0) return null;
        if (kindId < 1 || kindId >= GO_KIND_NAMES.length) return null;
        if (!isValidGoAlign(align, size) || !isValidGoAlign(fieldAlign, size)) return null;

        int eqOff = metaOff + 8;
        long equalVa = readPtr(buf, eqOff, ptrSize);
        long gcDataVa = readPtr(buf, eqOff + ptrSize, ptrSize);
        if (equalVa != 0 && !isExecutableVa(image, equalVa)) return null;
        if (gcDataVa != 0 && !isReadableDataVa(image, gcDataVa)) return null;

        int strFieldOff = eqOff + ptrSize * 2;
        int strOff = buf.getInt(strFieldOff);
        if (strOff <= 0 || strOff > 64 * 1024 * 1024) return null;

        String typeName = readGoAbiNameAtRva(image, typesBase + strOff, (tflag & 0x02) != 0);
        if (typeName == null || !isPlausibleGoTypeName(typeName)) return null;

        List<String> fields = List.of();
        if (kindId == 25) {
            // abi.StructType follows abi.Type immediately: PkgPath (ptr), Fields slice { dataPtr, len, cap }.
            int stOff = strFieldOff + 8;
            int need = ptrSize * 4;
            if (stOff + need > data.length) return null;
            long pkgPathVa = readPtr(buf, stOff, ptrSize);
            long fieldsPtrVa = readPtr(buf, stOff + ptrSize, ptrSize);
            long fieldsLen = readPtr(buf, stOff + ptrSize * 2, ptrSize);
            long fieldsCap = readPtr(buf, stOff + ptrSize * 3, ptrSize);
            if (pkgPathVa != 0 && !isReadableDataVa(image, pkgPathVa)) return null;
            if (fieldsLen < 0 || fieldsLen > 256 || fieldsCap != fieldsLen) return null;

            if (fieldsLen > 0) {
                long fieldsRva = vaToRva(image, fieldsPtrVa);
                int fStride = ptrSize * 3;
                int fRaw = image.rawOffset(fieldsRva, (int) (fieldsLen * fStride));
                if (fRaw < 0) return null;
                List<String> parsedFields = new ArrayList<>((int) fieldsLen);
                long prevOffset = -1L;
                for (int i = 0; i < fieldsLen; i++) {
                    int sf = fRaw + i * fStride;
                    long fNameVa = readPtr(buf, sf, ptrSize);
                    long fTypeVa = readPtr(buf, sf + ptrSize, ptrSize);
                    long rawOff = readPtr(buf, sf + ptrSize * 2, ptrSize);

                    String fName = readGoAbiNameAtRva(image, vaToRva(image, fNameVa), false);
                    if (fName == null || fName.isEmpty() || !isPlausibleGoIdent(fName)) return null;

                    long fieldOffset = rawOff;
                    if (pre119FieldOffset || (size > 0 && rawOff > size && (rawOff >>> 1) <= size)) {
                        fieldOffset = rawOff >>> 1;
                    }
                    if (fieldOffset < 0 || fieldOffset > size || (prevOffset >= 0 && fieldOffset < prevOffset)) {
                        return null;
                    }
                    prevOffset = fieldOffset;

                    String fTypeName = readGoTypeNameShallow(image, buf, ptrSize, typesBase, vaToRva(image, fTypeVa));
                    if (fTypeName != null && !fTypeName.isEmpty()) {
                        parsedFields.add("+0x%X %s %s".formatted(fieldOffset, fName, fTypeName));
                    } else {
                        parsedFields.add("+0x%X %s".formatted(fieldOffset, fName));
                    }
                }
                fields = List.copyOf(parsedFields);
            }
        }

        return new GoType(typeRva, typeName, GO_KIND_NAMES[kindId], size, fields);
    }

    private static String readGoTypeNameShallow(Image image, ByteBuffer buf, int ptrSize, long typesBase, long rva) {
        int rtypeSize = ptrSize == 8 ? 48 : 32;
        int fp = image.rawOffset(rva, rtypeSize);
        if (fp < 0) return null;
        int tflag = image.data()[fp + ptrSize * 2 + 4] & 0xFF;
        int strOff = buf.getInt(fp + ptrSize * 4 + 8);
        if (strOff <= 0 || strOff > 64 * 1024 * 1024) return null;
        String name = readGoAbiNameAtRva(image, typesBase + strOff, (tflag & 0x02) != 0);
        return (name != null && isPlausibleGoTypeName(name)) ? name : null;
    }

    /** Decode Go {@code abi.Name} (1-byte flags + ULEB128 varint length [Go 1.17+] or 2-byte BE length [Go <= 1.16] + UTF-8). */
    private static String readGoAbiNameAtRva(Image image, long rva, boolean extraStar) {
        var sec = image.sectionAt(rva);
        if (sec == null || sec.executable() || !sec.readable()) return null;
        int off = image.rawOffset(rva, 3);
        if (off < 0) return null;
        byte[] data = image.data();
        int secEnd = Math.min(data.length, sec.rawOffset() + sec.rawSize());

        int flags = data[off] & 0xFF;
        if ((flags & 0xE0) != 0) return null;

        int namePos;
        int nameLen;
        int b1 = data[off + 1] & 0xFF;
        int b2 = data[off + 2] & 0xFF;
        if (b1 == 0 && b2 > 0 && b2 <= 200) {
            // Go 1.7 - 1.16: 2-byte big-endian length.
            nameLen = b2;
            namePos = off + 3;
        } else {
            // Go 1.17+: ULEB128 varint length.
            int[] cur = { off + 1 };
            long lenLong = readUleb128(data, cur, secEnd);
            if (lenLong <= 0 || lenLong > 200) return null;
            nameLen = (int) lenLong;
            namePos = cur[0];
        }

        if (namePos + nameLen > secEnd) return null;
        for (int i = 0; i < nameLen; i++) {
            int c = data[namePos + i] & 0xFF;
            if (c < 0x20 || c == 0x7F) return null;
        }
        String name = new String(data, namePos, nameLen, StandardCharsets.UTF_8);
        if (extraStar && name.startsWith("*") && name.length() > 1) {
            name = name.substring(1);
        }
        return name;
    }

    private static boolean isValidGoAlign(int align, long size) {
        if (align == 0) return size == 0;
        return align <= 64 && (align & (align - 1)) == 0;
    }

    private static boolean isPlausibleGoTypeName(String s) {
        if (s.isEmpty() || s.length() > 200) return false;
        int c0 = s.charAt(0);
        boolean startOk = Character.isLetter(c0) || c0 == '_' || c0 == '*' || c0 == '[' || c0 == '(';
        if (!startOk) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x20 || c >= 0x7F) return false;
        }
        return true;
    }

    private static boolean isPlausibleGoIdent(String s) {
        if (s.isEmpty() || s.length() > 128) return false;
        char c0 = s.charAt(0);
        if (!Character.isLetter(c0) && c0 != '_') return false;
        for (int i = 1; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!Character.isLetterOrDigit(c) && c != '_' && c != '.') return false;
        }
        return true;
    }

    private static boolean isGoPre119(String versionHint) {
        if (versionHint == null || !versionHint.startsWith("go1.")) return false;
        int dot = versionHint.indexOf('.', 4);
        String minorStr = dot > 4 ? versionHint.substring(4, dot) : versionHint.substring(4);
        int end = 0;
        while (end < minorStr.length() && Character.isDigit(minorStr.charAt(end))) end++;
        if (end == 0) return false;
        int minor = Integer.parseInt(minorStr.substring(0, end));
        return minor < 19;
    }

    // ==================== Rust Marker Detection & Trait Object VTable Scanner ====================

    private static RustMarkerHit detectRustMarkers(Image image, Symbols symbols) {
        byte[] data = image.data();
        String[] markers = {
            "rustc/",
            "core::panicking::",
            "alloc::",
            "src\\main.rs",
            "src/main.rs",
            "rust_eh_personality"
        };
        byte[][] needles = new byte[markers.length][];
        for (int i = 0; i < markers.length; i++) {
            needles[i] = markers[i].getBytes(StandardCharsets.US_ASCII);
        }

        List<String> matched = new ArrayList<>();
        Set<String> matchedSet = new LinkedHashSet<>();
        String rustcHint = "";

        for (var sec : image.sections()) {
            if (!isMetadataSection(image, sec) || sec.rawSize() < 8) continue;
            int start = sec.rawOffset();
            int end = Math.min(data.length, start + Math.min(sec.rawSize(), MAX_SCAN_BYTES_PER_SECTION));
            for (int m = 0; m < markers.length; m++) {
                if (matchedSet.contains(markers[m]) && (m != 0 || !rustcHint.isEmpty())) continue;
                int idx = indexOfBytes(data, start, end, needles[m]);
                if (idx >= 0) {
                    matchedSet.add(markers[m]);
                    if (m == 0 && rustcHint.isEmpty()) {
                        rustcHint = extractRustcHint(data, idx, end);
                    }
                }
            }
        }

        // Also check symbol tables (exports, imports, ELF symbols).
        if (symbols != null) {
            checkSymbolMapForRust(image.elfSymbols(), matchedSet);
            checkSymbolMapForRust(symbols.pe.exports, matchedSet);
            checkSymbolMapForRust(symbols.pe.imports, matchedSet);
        } else if (!image.elfSymbols().isEmpty()) {
            checkSymbolMapForRust(image.elfSymbols(), matchedSet);
        }

        matched.addAll(matchedSet);
        return new RustMarkerHit(!matched.isEmpty(), rustcHint, List.copyOf(matched));
    }

    private static void checkSymbolMapForRust(Map<Long, String> symMap, Set<String> matchedSet) {
        if (symMap == null || symMap.isEmpty()) return;
        for (String sym : symMap.values()) {
            if (sym == null) continue;
            if (sym.contains("rust_eh_personality")) matchedSet.add("rust_eh_personality");
            else if (sym.contains("core::panicking::") || sym.contains("4core9panicking")) matchedSet.add("core::panicking::");
            else if (sym.contains("alloc::") || sym.contains("5alloc")) matchedSet.add("alloc::");
        }
    }

    private static String extractRustcHint(byte[] data, int idx, int limit) {
        int end = idx;
        int max = Math.min(limit, idx + 64);
        while (end < max) {
            int ch = data[end] & 0xFF;
            if (ch < 0x21 || ch >= 0x7F || ch == '"' || ch == '\'' || ch == '\\') break;
            if (end > idx + 6 && ch == '/' && end + 8 <= max) {
                String tail = new String(data, end, Math.min(8, max - end), StandardCharsets.US_ASCII);
                if (tail.startsWith("/library") || tail.startsWith("/src")) break;
            }
            end++;
        }
        return new String(data, idx, end - idx, StandardCharsets.US_ASCII);
    }

    private static List<RustVTable> scanRustVTables(Image image, ByteBuffer buf, Symbols symbols,
                                                    List<RttiScanner.VTableInfo> msvcVtables,
                                                    int ptrSize, boolean confirmedRust) {
        byte[] data = image.data();
        Set<Long> excludedRvas = buildMsvcExclusionSet(msvcVtables, ptrSize);
        boolean hasFuncRanges = image.ranges().stream().anyMatch(Image.Range::isFunction);
        List<RustVTable> out = new ArrayList<>();

        for (var sec : image.sections()) {
            if (sec.executable() || !sec.readable() || sec.rawSize() < ptrSize * 4) continue;
            int start = sec.rawOffset();
            int limit = Math.min(sec.rawSize(), Math.min(MAX_SCAN_BYTES_PER_SECTION, data.length - start));

            for (int off = 0; off + ptrSize * 4 <= limit && out.size() < MAX_RUST_VTABLES; off += ptrSize) {
                long vtableRva = sec.rva() + off;
                if (excludedRvas.contains(vtableRva)) continue;

                int fp = start + off;
                // [+0] drop_in_place: must be a valid function pointer in code range.
                long dropVa = readPtr(buf, fp, ptrSize);
                long dropRva = resolveCodePtr(image, symbols, dropVa, hasFuncRanges);
                if (dropRva < 0) continue;

                // [+ptrSize] size: 0 <= size <= 0x100000
                long size = readPtr(buf, fp + ptrSize, ptrSize);
                if (size < 0 || size > MAX_RUST_SIZE) continue;

                // [+2*ptrSize] align: power of 2 in {1, 2, 4, 8, 16, 32, 64, 128, 256, 4096} and size % align == 0
                long align = readPtr(buf, fp + ptrSize * 2, ptrSize);
                if (!isValidRustAlign(align) || (size % align) != 0) continue;

                // Reject if [vtable - ptrSize] points to an MSVC RTTI CompleteObjectLocator.
                if (hasMsvcColBefore(image, buf, vtableRva, ptrSize)) continue;

                // [+3*ptrSize ..] >= 1 consecutive valid code pointers (methods).
                List<Long> methods = new ArrayList<>();
                for (int m = 0; m < 64; m++) {
                    int mOff = off + (3 + m) * ptrSize;
                    if (mOff + ptrSize > limit) break;
                    long fnVa = readPtr(buf, start + mOff, ptrSize);
                    long fnRva = resolveCodePtr(image, symbols, fnVa, hasFuncRanges);
                    if (fnRva < 0) break;
                    methods.add(fnRva);
                }
                if (methods.isEmpty()) continue;

                // Without explicit Rust markers, require tighter hygiene to prevent false positives on generic data tables.
                if (!confirmedRust) {
                    if (off >= ptrSize && resolveCodePtr(image, symbols, readPtr(buf, fp - ptrSize, ptrSize), hasFuncRanges) >= 0) {
                        continue;
                    }
                    if (size == 0 && methods.size() < 2) continue;
                }

                String label = inferRustVtableLabel(image, symbols, vtableRva, dropRva, size, align, methods, sec, fp);
                out.add(new RustVTable(vtableRva, dropRva, size, align, List.copyOf(methods), label));

                // Skip past this vtable so sub-slices are not double-counted.
                off += (2 + methods.size()) * ptrSize;
            }
        }
        return List.copyOf(out);
    }

    private static Set<Long> buildMsvcExclusionSet(List<RttiScanner.VTableInfo> msvcVtables, int ptrSize) {
        if (msvcVtables == null || msvcVtables.isEmpty()) return Set.of();
        Set<Long> set = new HashSet<>(msvcVtables.size() * 4);
        for (var vt : msvcVtables) {
            if (vt == null) continue;
            long base = vt.vtableRva();
            set.add(base - ptrSize);
            int slots = Math.max(1, vt.methods().size());
            for (int i = 0; i < slots; i++) {
                set.add(base + (long) i * ptrSize);
            }
        }
        return set;
    }

    private static boolean hasMsvcColBefore(Image image, ByteBuffer buf, long vtableRva, int ptrSize) {
        int metaOff = image.rawOffset(vtableRva - ptrSize, ptrSize);
        if (metaOff < 0) return false;
        long metaVa = readPtr(buf, metaOff, ptrSize);
        if (metaVa <= image.base()) return false;
        long colRva = metaVa - image.base();
        if (ptrSize == 8) {
            int colOff = image.rawOffset(colRva, 24);
            return colOff >= 0 && buf.getInt(colOff) == 1 && u32(buf, colOff + 20) == colRva;
        }
        int colOff = image.rawOffset(colRva, 20);
        if (colOff < 0 || buf.getInt(colOff) != 0) return false;
        long tdVa = u32(buf, colOff + 12);
        if (tdVa <= image.base()) return false;
        int tdOff = image.rawOffset(tdVa - image.base() + 8, 4);
        if (tdOff < 0) return false;
        byte[] d = image.data();
        return d[tdOff] == '.' && d[tdOff + 1] == '?' && d[tdOff + 2] == 'A';
    }

    private static boolean isValidRustAlign(long align) {
        return align == 1L || align == 2L || align == 4L || align == 8L
            || align == 16L || align == 32L || align == 64L
            || align == 128L || align == 256L || align == 4096L;
    }

    private static long resolveCodePtr(Image image, Symbols symbols, long va, boolean hasFuncRanges) {
        long rva = vaToRva(image, va);
        if (rva <= 0) return -1L;
        var sec = image.sectionAt(rva);
        if (sec == null || !sec.executable()) return -1L;
        if (symbols != null && hasFuncRanges) {
            return symbols.isFunction(rva) ? rva : -1L;
        }
        if (hasFuncRanges) {
            var r = image.at(rva);
            return (r != null && r.start() == rva && r.isFunction()) ? rva : -1L;
        }
        int raw = image.rawOffset(rva, 1);
        if (raw < 0) return -1L;
        int b0 = image.data()[raw] & 0xFF;
        return (b0 != 0x00 && b0 != 0xCC) ? rva : -1L;
    }

    private static String inferRustVtableLabel(Image image, Symbols symbols, long vtableRva, long dropRva,
                                               long size, long align, List<Long> methods,
                                               Image.SectionInfo sec, int fp) {
        if (symbols != null) {
            String vtSym = symbols.name(vtableRva);
            if (isMeaningfulSymbol(vtSym)) {
                return Demangler.demangle(vtSym);
            }
            String dropSym = symbols.name(dropRva);
            if (isMeaningfulSymbol(dropSym)) {
                return Demangler.demangle(dropSym);
            }
            for (long mRva : methods) {
                String mSym = symbols.name(mRva);
                if (isMeaningfulSymbol(mSym)) {
                    return "trait(" + Demangler.demangle(mSym) + ")";
                }
            }
        }
        // Check adjacent printable Rust path/type string near the vtable (within +/- 192 bytes).
        String nearby = findAdjacentRustHint(image, sec, fp);
        if (nearby != null) {
            return nearby + " (size=%d, align=%d)".formatted(size, align);
        }
        return "dyn_vtable_%08X (size=%d, align=%d, %d method%s)"
            .formatted(vtableRva, size, align, methods.size(), methods.size() == 1 ? "" : "s");
    }

    private static boolean isMeaningfulSymbol(String sym) {
        if (sym == null || sym.isBlank()) return false;
        return !sym.startsWith("sub_") && !sym.startsWith("loc_") && !sym.startsWith("g_") && !sym.startsWith("gap_");
    }

    private static String findAdjacentRustHint(Image image, Image.SectionInfo sec, int fp) {
        byte[] data = image.data();
        int secStart = sec.rawOffset();
        int secEnd = Math.min(data.length, secStart + sec.rawSize());
        int lo = Math.max(secStart, fp - 192);
        int hi = Math.min(secEnd, fp + 192);
        byte[] colons = "::".getBytes(StandardCharsets.US_ASCII);

        String best = null;
        int bestScore = Integer.MAX_VALUE;
        int pos = lo;
        while (pos < hi) {
            int hit = indexOfBytes(data, pos, hi, colons);
            if (hit < 0) break;
            int s = hit;
            while (s > lo && isRustPathChar(data[s - 1] & 0xFF)) s--;
            int e = hit + 2;
            while (e < hi && isRustPathChar(data[e] & 0xFF) && e - s < 96) e++;
            pos = Math.max(hit + 2, e);
            if (e - s < 6) continue;
            String cand = new String(data, s, e - s, StandardCharsets.US_ASCII);
            if (!cand.contains("::") || !Character.isLetter(cand.charAt(0))) continue;
            int dist = Math.abs(((s + e) >>> 1) - fp);
            int penalty = cand.startsWith("core::panicking") ? 256 : 0;
            int score = dist + penalty;
            if (score < bestScore) {
                bestScore = score;
                best = cand;
            }
        }
        return best;
    }

    private static boolean isRustPathChar(int b) {
        return isAsciiAlphaNum(b) || b == '_' || b == ':' || b == '<' || b == '>';
    }

    // ==================== Low-Level Helpers ====================

    private static long vaToRva(Image image, long va) {
        if (va <= 0) return -1L;
        if (image.base() > 0 && va >= image.base()) {
            long rva = va - image.base();
            if (image.sectionAt(rva) != null) return rva;
        }
        if (image.sectionAt(va) != null) return va;
        return -1L;
    }

    private static boolean isExecutableVa(Image image, long va) {
        long rva = vaToRva(image, va);
        if (rva < 0) return false;
        var sec = image.sectionAt(rva);
        return sec != null && sec.executable();
    }

    private static boolean isReadableDataVa(Image image, long va) {
        long rva = vaToRva(image, va);
        if (rva < 0) return false;
        var sec = image.sectionAt(rva);
        return sec != null && !sec.executable() && sec.readable();
    }

    private static long readPtr(ByteBuffer buf, int off, int ptrSize) {
        return ptrSize == 8 ? buf.getLong(off) : Integer.toUnsignedLong(buf.getInt(off));
    }

    private static long u32(ByteBuffer buf, int off) {
        return Integer.toUnsignedLong(buf.getInt(off));
    }

    private static long readUleb128(byte[] data, int[] cursor, int limit) {
        long result = 0;
        int shift = 0;
        int pos = cursor[0];
        while (pos < limit && shift < 63) {
            int b = data[pos++] & 0xFF;
            result |= (long) (b & 0x7F) << shift;
            if ((b & 0x80) == 0) {
                cursor[0] = pos;
                return result;
            }
            shift += 7;
        }
        return -1L;
    }

    private static String readNullTermUtf8(byte[] data, int off, int limit, int maxLen) {
        if (off < 0 || off >= limit) return null;
        int end = off;
        int max = Math.min(limit, off + maxLen);
        while (end < max && data[end] != 0) {
            int b = data[end] & 0xFF;
            if (b < 0x20 && b != '\t') return null;
            end++;
        }
        if (end <= off || end >= max && end < limit && data[end] != 0) return null;
        return new String(data, off, end - off, StandardCharsets.UTF_8);
    }

    private static int indexOfBytes(byte[] haystack, int from, int to, byte[] needle) {
        int nLen = needle.length;
        if (nLen == 0 || to - from < nLen) return -1;
        byte first = needle[0];
        int max = to - nLen;
        for (int i = from; i <= max; i++) {
            if (haystack[i] != first) continue;
            int j = 1;
            while (j < nLen && haystack[i + j] == needle[j]) j++;
            if (j == nLen) return i;
        }
        return -1;
    }

    private static boolean isAsciiDigit(int b) {
        return b >= '0' && b <= '9';
    }

    private static boolean isAsciiAlphaNum(int b) {
        return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9');
    }

    private static boolean isPrintableAsciiString(String s) {
        if (s.isEmpty()) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x20 || c >= 0x7F) return false;
        }
        return true;
    }
}
