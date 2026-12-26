package omb;

import com.github.icedland.iced.x86.ConstantOffsets;
import com.github.icedland.iced.x86.FlowControl;
import com.github.icedland.iced.x86.OpKind;
import com.github.icedland.iced.x86.Register;
import com.github.icedland.iced.x86.dec.ByteArrayCodeReader;
import com.github.icedland.iced.x86.dec.Decoder;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Pure-Java Bulk Library Signature (.ombflirt) &amp; Type Library (.ombtil) Generator and Loader.
 * <ul>
 *   <li>Parses AR archives ({@code .lib}/{@code .a}), COFF objects ({@code .obj}, standard + BigObj),
 *       ELF32/ELF64 relocatable objects ({@code .o}), and PE+PDB pairs to emit relocation-masked
 *       {@code .ombflirt} signature packs directly consumable by {@link FlirtMatcher#loadFromFile(Path)}.</li>
 *   <li>Compiles single or bulk C/C++ headers ({@code .h}/{@code .hpp}) and standalone PDB TPI streams
 *       into portable {@code # OMBTIL01} {@code .ombtil} type libraries and loads them back into {@link Types}.</li>
 * </ul>
 */
final class LibPackGenerator {

    record FlirtGenResult(int filesScanned, int objectsParsed, int signaturesGenerated,
                          int skippedShort, int duplicatesDropped, Path outputFile) {}

    record TilGenResult(int filesScanned, int structs, int enums, int typedefs,
                        int defines, int apiPrototypes, Path outputFile) {}

    private static final String OMBTIL_HEADER = "# OMBTIL01";

    private static final byte[] AR_MAGIC = "!<arch>\n".getBytes(StandardCharsets.ISO_8859_1);
    private static final byte[] AR_THIN_MAGIC = "!<thin>\n".getBytes(StandardCharsets.ISO_8859_1);
    private static final byte[] PDB_MSF_MAGIC = "Microsoft C/C++ MSF 7.00\r\n\u001aDS\0\0\0".getBytes(StandardCharsets.ISO_8859_1);
    // BigObj ClassID {D1BAA1C7-BAEE-4ba9-AF20-FAF66AA4DCB8}
    private static final byte[] BIGOBJ_CLSID = new byte[] {
        (byte) 0xC7, (byte) 0xA1, (byte) 0xBA, (byte) 0xD1,
        (byte) 0xEE, (byte) 0xBA, (byte) 0xA9, (byte) 0x4B,
        (byte) 0xAF, (byte) 0x20, (byte) 0xFA, (byte) 0xF6,
        (byte) 0x6A, (byte) 0xA4, (byte) 0xDC, (byte) 0xB8
    };

    // COFF machine constants
    private static final int IMAGE_FILE_MACHINE_I386 = 0x014C;
    private static final int IMAGE_FILE_MACHINE_AMD64 = 0x8664;
    private static final int IMAGE_FILE_MACHINE_ARM64 = 0xAA64;

    // COFF section flags
    private static final int IMAGE_SCN_CNT_CODE = 0x00000020;
    private static final int IMAGE_SCN_LNK_REMOVE = 0x00000800;
    private static final int IMAGE_SCN_LNK_NRELOC_OVFL = 0x01000000;
    private static final int IMAGE_SCN_MEM_DISCARDABLE = 0x02000000;
    private static final int IMAGE_SCN_MEM_EXECUTE = 0x20000000;

    // ELF constants
    private static final int EM_386 = 3;
    private static final int EM_X86_64 = 62;
    private static final int EM_AARCH64 = 183;
    private static final int SHT_PROGBITS = 1;
    private static final int SHT_SYMTAB = 2;
    private static final int SHT_RELA = 4;
    private static final int SHT_REL = 9;
    private static final int SHT_SYMTAB_SHNDX = 18;
    private static final long SHF_EXECINSTR = 0x4L;

    // Signature extraction thresholds
    private static final int MAX_SIG_LEN = 32;
    private static final int MIN_SIG_LEN = 12;
    private static final int MIN_DISTINCT_FUNC_LEN = 8;
    private static final int MIN_CONCRETE_BYTES = 6;

    // Resource caps
    private static final int MAX_WALK_DEPTH = 16;
    private static final int MAX_ARCHIVE_FILES = 2000;
    private static final long MAX_ARCHIVE_FILE_BYTES = 256L * 1024 * 1024;
    private static final int MAX_HEADER_FILES = 500;
    private static final long MAX_HEADER_TOTAL_BYTES = 64L * 1024 * 1024;
    private static final long MAX_PDB_BYTES = 512L * 1024 * 1024;

    // Header normalization & API prototype extraction patterns
    private static final Pattern MULTI_ALIAS_TAIL = Pattern.compile(
        "}\\s*([A-Za-z_]\\w*)\\s*,\\s*((?:\\*\\s*[A-Za-z_]\\w*|[A-Za-z_]\\w*)(?:\\s*,\\s*(?:\\*\\s*[A-Za-z_]\\w*|[A-Za-z_]\\w*))*)\\s*;");
    private static final Pattern SIMPLE_TYPEDEF_LINE = Pattern.compile(
        "(?m)^\\s*typedef\\s+([A-Za-z_][\\w\\s*]+?)\\s+([A-Za-z_]\\w*)\\s*;");
    private static final Pattern DECLSPEC_PAT = Pattern.compile("__declspec\\s*\\([^)]*\\)");
    private static final Pattern ATTR_PAT = Pattern.compile("__attribute__\\s*\\(\\(.*?\\)\\)", Pattern.DOTALL);
    private static final Pattern EXTERN_C_OPEN = Pattern.compile("\\bextern\\s+\"C\"\\s*\\{");
    private static final Pattern SAL_CALL_PAT = Pattern.compile(
        "\\b_(?:In|Out|Inout|Field|Ret|Deref|Check|Success|Must_inspect|When|At|Pre|Post|Readable|Writable|Analysis)[A-Za-z0-9_]*_\\s*\\([^)]*\\)");
    private static final Pattern SAL_TOKEN_PAT = Pattern.compile(
        "\\b_(?:In|Out|Inout|In_opt|Out_opt|Inout_opt|In_z|Out_z|In_opt_z|Out_opt_z|Outptr|Outptr_opt|Outptr_result_maybenull|Ret_maybenull|Ret_notnull|Ret_z|Reserved|Check_return|Must_inspect_result|Null_terminated|Maybenull|Notnull|Post_invalid)_\\b");
    private static final Pattern LEADING_QUAL_PAT = Pattern.compile(
        "^(?:(?:extern|static|inline|__inline|__forceinline|WINBASEAPI|WINUSERAPI|WINADVAPI|WINOLEAPI|NTSYSCALLAPI|NTSYSAPI|WINSOCK_API_LINKAGE|CRTIMP|_ACRTIMP|_CRTIMP|_VCRTIMP|APIENTRY|WINAPI|NTAPI|CALLBACK|WSAAPI|__cdecl|__stdcall|__fastcall|__vectorcall|CDECL|STDCALL)\\s+)+");
    private static final Pattern API_PROTO_PAT = Pattern.compile(
        "^((?:(?:const|volatile|struct|union|enum|unsigned|signed|long|short)\\s+)*[A-Za-z_]\\w*(?:\\s*\\*+)*(?:\\s+const)?)\\s+(?:(?:WINAPI|NTAPI|APIENTRY|CALLBACK|WSAAPI|__cdecl|__stdcall|__fastcall|__vectorcall|CDECL|STDCALL)\\s+)?([A-Za-z_]\\w*)\\s*\\(([^()]*)\\)$");
    private static final Set<String> C_KEYWORDS = Set.of(
        "if", "else", "for", "while", "do", "switch", "case", "default", "return", "break", "continue",
        "goto", "sizeof", "typeof", "typedef", "struct", "union", "enum", "class", "namespace", "template",
        "using", "defined", "static_assert", "_Static_assert", "alignas", "alignof", "decltype",
        "__attribute__", "__declspec", "pragma", "define", "include", "ifdef", "ifndef", "endif"
    );

    private LibPackGenerator() {}

    // =========================================================================
    // 1. FLIRT Signature Generation (.lib / .obj / .a / .o -> .ombflirt)
    // =========================================================================

    static FlirtGenResult generateFlirtFromPath(Path inputFileOrDir, Path outFlirt) throws IOException {
        return generateFlirtFromPath(inputFileOrDir, outFlirt, null);
    }

    static FlirtGenResult generateFlirtFromPath(Path inputFileOrDir, Path outFlirt, String categoryOverride) throws IOException {
        if (inputFileOrDir == null || !Files.exists(inputFileOrDir)) {
            throw new IOException(I18n.t("입력 경로를 찾을 수 없습니다: ", "Input path not found: ") + inputFileOrDir);
        }
        if (outFlirt == null) {
            throw new IOException(I18n.t("출력 파일 경로가 비어 있습니다.", "Output path is null."));
        }

        List<Path> inputs = collectBinaryInputs(inputFileOrDir);
        FlirtCollector collector = new FlirtCollector();
        int filesScanned = 0;

        for (Path p : inputs) {
            if (!Files.isRegularFile(p)) continue;
            long sz = Files.size(p);
            if (sz <= 0 || sz > MAX_ARCHIVE_FILE_BYTES) continue;
            byte[] data = Files.readAllBytes(p);
            filesScanned++;
            String cat = (categoryOverride != null && !categoryOverride.isBlank())
                ? sanitizeField(categoryOverride)
                : sanitizeField(stripExtension(p.getFileName().toString()));
            if (cat.isEmpty()) cat = "LibPack";

            if (hasPrefix(data, 0, data.length, AR_MAGIC)) {
                parseArArchive(data, cat, collector);
            } else if (hasPrefix(data, 0, data.length, AR_THIN_MAGIC)) {
                // Thin AR archives store only external paths; skip cleanly
            } else {
                parseObjectBytes(data, 0, data.length, cat, collector);
            }
        }

        List<FlirtEntry> finalEntries = collector.finalizeEntries();
        writeFlirtFile(outFlirt, inputFileOrDir.getFileName().toString(), filesScanned,
            collector.objectsParsed, finalEntries, collector.skippedShort, collector.duplicatesDropped);

        return new FlirtGenResult(filesScanned, collector.objectsParsed, finalEntries.size(),
            collector.skippedShort, collector.duplicatesDropped, outFlirt);
    }

    /**
     * Extract relocation-masked FLIRT signatures from a PE binary + matching PDB symbol file.
     * Uses iced-x86 {@link Decoder} and {@link ConstantOffsets} on x86/x64 (and ARM64 encoding masks on AArch64)
     * so RIP-relative displacements, branch targets, and absolute address immediates are wildcarded.
     */
    static FlirtGenResult generateFlirtFromPdb(Path pePath, Path pdbPath, Path outFlirt) throws IOException {
        if (pePath == null || !Files.isRegularFile(pePath)) {
            throw new IOException(I18n.t("PE 파일을 찾을 수 없습니다: ", "PE file not found: ") + pePath);
        }
        if (pdbPath == null || !Files.isRegularFile(pdbPath)) {
            throw new IOException(I18n.t("PDB 파일을 찾을 수 없습니다: ", "PDB file not found: ") + pdbPath);
        }
        if (outFlirt == null) {
            throw new IOException(I18n.t("출력 파일 경로가 비어 있습니다.", "Output path is null."));
        }

        Image img = Image.open(pePath);
        PdbReader.PdbFullData pdb = PdbReader.loadRich(pdbPath, img);
        String category = sanitizeField("PDB " + stripExtension(pePath.getFileName().toString()));

        // Collect all known executable boundary RVAs for fallback function-size estimation
        TreeSet<Long> execBoundaries = new TreeSet<>();
        for (var r : img.ranges()) {
            if (r.isFunction()) execBoundaries.add(r.start());
        }
        for (var e : pdb.symbols().entrySet()) {
            var sec = img.sectionAt(e.getKey());
            if (sec != null && sec.executable()) execBoundaries.add(e.getKey());
        }

        FlirtCollector collector = new FlirtCollector();
        collector.objectsParsed = 1;
        byte[] imgData = img.data();

        for (var e : pdb.symbols().entrySet()) {
            long rva = e.getKey();
            String rawName = e.getValue();
            if (!isUsableFunctionName(rawName, null)) continue;

            Image.SectionInfo sec = img.sectionAt(rva);
            if (sec == null || !sec.executable()) continue;
            int rawOff = img.rawOffset(rva, 1);
            if (rawOff < 0 || rawOff >= imgData.length) continue;

            int secAvail = Math.min(imgData.length - rawOff, (sec.rawOffset() + sec.rawSize()) - rawOff);
            if (secAvail <= 0) continue;

            int funcSize = estimatePeFuncSize(img, rva, sec, execBoundaries, secAvail);
            if (funcSize < MIN_DISTINCT_FUNC_LEN) {
                collector.skippedShort++;
                continue;
            }

            int maxBytes = Math.min(MAX_SIG_LEN, Math.min(funcSize, secAvail));
            MaskedSig sig = (img.isa() == Image.Isa.ARM64)
                ? extractArm64PeSig(imgData, rawOff, maxBytes, funcSize)
                : extractX86PeSig(img, imgData, rva, rawOff, maxBytes, funcSize);

            if (sig == null) {
                collector.skippedShort++;
                continue;
            }
            String cleanName = cleanSymbolName(rawName);
            if (cleanName.isEmpty()) continue;
            collector.addCandidate(cleanName, category, img.isa(), sig.patternHex());
        }

        List<FlirtEntry> finalEntries = collector.finalizeEntries();
        writeFlirtFile(outFlirt, pePath.getFileName() + " + " + pdbPath.getFileName(), 1,
            collector.objectsParsed, finalEntries, collector.skippedShort, collector.duplicatesDropped);

        return new FlirtGenResult(1, collector.objectsParsed, finalEntries.size(),
            collector.skippedShort, collector.duplicatesDropped, outFlirt);
    }

    private static List<Path> collectBinaryInputs(Path inputFileOrDir) throws IOException {
        if (Files.isRegularFile(inputFileOrDir)) {
            return List.of(inputFileOrDir);
        }
        List<Path> found = new ArrayList<>();
        try (Stream<Path> walk = Files.walk(inputFileOrDir, MAX_WALK_DEPTH)) {
            walk.filter(Files::isRegularFile)
                .filter(LibPackGenerator::isArchiveOrObjectExt)
                .sorted()
                .limit(MAX_ARCHIVE_FILES)
                .forEach(found::add);
        }
        return found;
    }

    private static boolean isArchiveOrObjectExt(Path p) {
        String n = p.getFileName().toString().toLowerCase(Locale.ROOT);
        return n.endsWith(".lib") || n.endsWith(".obj") || n.endsWith(".a") || n.endsWith(".o");
    }

    // -------------------------------------------------------------------------
    // AR Archive Parser (`!<arch>\n`)
    // -------------------------------------------------------------------------

    private static void parseArArchive(byte[] data, String category, FlirtCollector collector) {
        int pos = AR_MAGIC.length;
        int longNamesOff = -1;
        int longNamesLen = 0;

        while (pos + 60 <= data.length) {
            if (data[pos + 58] != 0x60 || data[pos + 59] != 0x0A) {
                // Tolerate occasional extra newline alignment byte between members
                if (data[pos] == '\n' && pos + 61 <= data.length
                        && data[pos + 59] == 0x60 && data[pos + 60] == 0x0A) {
                    pos++;
                } else {
                    break;
                }
            }

            String rawName = new String(data, pos, 16, StandardCharsets.ISO_8859_1).trim();
            String sizeStr = new String(data, pos + 48, 10, StandardCharsets.ISO_8859_1).trim();
            long sizeLong;
            try {
                sizeLong = Long.parseLong(sizeStr);
            } catch (NumberFormatException ex) {
                break;
            }

            int memberStart = pos + 60;
            if (sizeLong < 0 || memberStart + sizeLong > data.length) break;
            int memberLen = (int) sizeLong;
            int nextPos = memberStart + memberLen;
            if ((nextPos & 1) != 0) nextPos++;

            // Handle special AR directory/metadata members
            if ("/".equals(rawName) || "/SYM64/".equals(rawName) || "/<ECSYMBOLS>/".equals(rawName)
                    || "__.SYMDEF".equals(rawName) || "__.SYMDEF SORTED".equals(rawName)) {
                pos = nextPos;
                continue;
            }
            if ("//".equals(rawName)) {
                longNamesOff = memberStart;
                longNamesLen = memberLen;
                pos = nextPos;
                continue;
            }

            int payloadStart = memberStart;
            int payloadLen = memberLen;

            // BSD extended filename (`#1/<len>`) embeds filename bytes at start of member payload
            if (rawName.startsWith("#1/")) {
                try {
                    int extLen = Integer.parseInt(rawName.substring(3).trim());
                    if (extLen > 0 && extLen <= payloadLen) {
                        payloadStart += extLen;
                        payloadLen -= extLen;
                    }
                } catch (NumberFormatException ignored) {}
            } else if (rawName.startsWith("/") && longNamesOff >= 0 && rawName.length() > 1) {
                // GNU/MSVC long-name table index (validated lazily; name is informational)
                resolveLongArName(data, longNamesOff, longNamesLen, rawName);
            }

            if (payloadLen >= 20) {
                parseObjectBytes(data, payloadStart, payloadLen, category, collector);
            }
            pos = nextPos;
        }
    }

    private static String resolveLongArName(byte[] data, int tableOff, int tableLen, String rawName) {
        try {
            int idx = Integer.parseInt(rawName.substring(1).trim());
            if (idx < 0 || idx >= tableLen) return rawName;
            int start = tableOff + idx;
            int end = start;
            int limit = tableOff + tableLen;
            while (end < limit && data[end] != '/' && data[end] != '\n' && data[end] != 0) end++;
            return new String(data, start, end - start, StandardCharsets.ISO_8859_1);
        } catch (NumberFormatException ex) {
            return rawName;
        }
    }

    // -------------------------------------------------------------------------
    // Object Format Dispatcher (ELF .o vs COFF .obj vs Import Stub)
    // -------------------------------------------------------------------------

    private static void parseObjectBytes(byte[] data, int off, int len, String category, FlirtCollector collector) {
        if (len < 20 || off < 0 || off + len > data.length) return;

        // 1. ELF relocatable object (`7F 45 4C 46`)
        if (data[off] == 0x7F && data[off + 1] == 'E' && data[off + 2] == 'L' && data[off + 3] == 'F') {
            parseElfObject(data, off, len, category, collector);
            return;
        }

        // 2. Check anonymous COFF header (`Sig1 == 0x0000 && Sig2 == 0xFFFF`):
        //    - Version 0: Microsoft short import library stub (IMPORT_OBJECT_HEADER) -> skip cleanly
        //    - Version 1: LTCG / CIL bitcode (ANON_OBJECT_HEADER) -> skip cleanly
        //    - Version >= 2 with BigObj ClassID: ANON_OBJECT_HEADER_BIGOBJ -> parse as BigObj COFF
        int w0 = readU16LE(data, off);
        int w1 = readU16LE(data, off + 2);
        if (w0 == 0x0000 && w1 == 0xFFFF) {
            if (len >= 56 && readU16LE(data, off + 4) >= 2 && matchesBytes(data, off + 12, BIGOBJ_CLSID)) {
                parseCoffObject(data, off, len, true, category, collector);
            }
            return;
        }

        // 3. Standard COFF `.obj` (AMD64 / I386 / ARM64)
        if (w0 == IMAGE_FILE_MACHINE_AMD64 || w0 == IMAGE_FILE_MACHINE_I386 || w0 == IMAGE_FILE_MACHINE_ARM64) {
            parseCoffObject(data, off, len, false, category, collector);
        }
    }

    // -------------------------------------------------------------------------
    // COFF .obj Parser (Standard 20B Header + BigObj 56B Header)
    // -------------------------------------------------------------------------

    private record CoffSection(String name, int virtualAddr, int rawSize, int rawPtr,
                               int relocPtr, int relocCount, int characteristics) {
        boolean isCode() {
            if ((characteristics & (IMAGE_SCN_LNK_REMOVE | IMAGE_SCN_MEM_DISCARDABLE)) != 0) return false;
            return (characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE)) != 0;
        }
    }

    private record CoffFuncSym(String rawName, int sectionIndex, int value, int storageClass, int symType) {}

    private record RelocSpan(int offset, int width) {}

    private static void parseCoffObject(byte[] data, int off, int len, boolean bigObj,
                                        String category, FlirtCollector collector) {
        int machine;
        int numSections;
        int ptrToSymTab;
        int numSymbols;
        int secTableOff;
        int symEntrySize;

        if (bigObj) {
            if (len < 56) return;
            machine = readU16LE(data, off + 6);
            numSections = readI32LE(data, off + 44);
            ptrToSymTab = readI32LE(data, off + 48);
            numSymbols = readI32LE(data, off + 52);
            secTableOff = 56;
            symEntrySize = 20;
        } else {
            if (len < 20) return;
            machine = readU16LE(data, off);
            numSections = readU16LE(data, off + 2);
            ptrToSymTab = readI32LE(data, off + 8);
            numSymbols = readI32LE(data, off + 12);
            int optHdrSize = readU16LE(data, off + 16);
            secTableOff = 20 + optHdrSize;
            symEntrySize = 18;
        }

        Image.Isa isa = coffMachineToIsa(machine);
        if (isa == null) return;
        if (numSections <= 0 || numSections > 65535) return;
        if (secTableOff < 0 || (long) secTableOff + (long) numSections * 40L > len) return;
        if (ptrToSymTab <= 0 || numSymbols <= 0) return;
        long symTabEnd = (long) ptrToSymTab + (long) numSymbols * symEntrySize;
        if (symTabEnd > len) return;

        int strTabOff = (int) symTabEnd;
        int strTabSize = (strTabOff + 4 <= len) ? readI32LE(data, off + strTabOff) : 0;
        if (strTabSize < 4 || (long) strTabOff + strTabSize > len) strTabSize = Math.max(0, len - strTabOff);

        // Parse 40-byte IMAGE_SECTION_HEADER entries (1-based index in COFF symbols)
        CoffSection[] sections = new CoffSection[numSections + 1];
        for (int s = 1; s <= numSections; s++) {
            int sh = off + secTableOff + (s - 1) * 40;
            String rawSecName = readFixedAscii(data, sh, 8);
            if (rawSecName.startsWith("/") && rawSecName.length() > 1) {
                rawSecName = resolveCoffStringOffset(data, off, strTabOff, strTabSize, rawSecName.substring(1), rawSecName);
            }
            int virtAddr = readI32LE(data, sh + 12);
            int rawSize = readI32LE(data, sh + 16);
            int rawPtr = readI32LE(data, sh + 20);
            int relocPtr = readI32LE(data, sh + 24);
            int relocCnt = readU16LE(data, sh + 32);
            int chars = readI32LE(data, sh + 36);
            sections[s] = new CoffSection(rawSecName, virtAddr, rawSize, rawPtr, relocPtr, relocCnt, chars);
        }

        // Parse IMAGE_SYMBOL / IMAGE_SYMBOL_EX table
        Map<Integer, List<CoffFuncSym>> symsBySec = new HashMap<>();
        int i = 0;
        while (i < numSymbols) {
            int sp = off + ptrToSymTab + i * symEntrySize;
            int auxCount = data[sp + symEntrySize - 1] & 0xFF;
            int storageClass = data[sp + symEntrySize - 2] & 0xFF;
            int symType = readU16LE(data, sp + symEntrySize - 4);
            int secNum = bigObj ? readI32LE(data, sp + 12) : readI16LE(data, sp + 12);
            int value = readI32LE(data, sp + 8);

            if ((storageClass == 2 || storageClass == 3) && secNum >= 1 && secNum <= numSections && value >= 0) {
                CoffSection sec = sections[secNum];
                if (sec.isCode() && sec.rawPtr() > 0 && sec.rawSize() > 0
                        && value < sec.rawSize()
                        && (long) sec.rawPtr() + sec.rawSize() <= len) {
                    String symName = readCoffSymbolName(data, sp, off, strTabOff, strTabSize);
                    boolean isFuncType = (symType & 0x30) == 0x20;
                    boolean inTextSec = sec.name().startsWith(".text");
                    boolean isSectionSym = (storageClass == 3 && value == 0 && symType == 0
                        && (symName.equals(sec.name()) || auxCount > 0));
                    if (!isSectionSym && isUsableFunctionName(symName, sec.name())
                            && (isFuncType || (inTextSec && storageClass == 2))) {
                        symsBySec.computeIfAbsent(secNum, k -> new ArrayList<>())
                            .add(new CoffFuncSym(symName, secNum, value, storageClass, symType));
                    }
                }
            }
            i += 1 + auxCount;
        }

        collector.objectsParsed++;
        if (symsBySec.isEmpty()) return;

        // Extract relocation-masked signatures per code section
        for (var entry : symsBySec.entrySet()) {
            int secNum = entry.getKey();
            CoffSection sec = sections[secNum];
            List<CoffFuncSym> funcs = deduplicateCoffAliases(entry.getValue());
            List<RelocSpan> relocs = readCoffRelocations(data, off, len, sec, machine);

            for (int f = 0; f < funcs.size(); f++) {
                CoffFuncSym fn = funcs.get(f);
                int startOff = fn.value();
                int nextOff = (f + 1 < funcs.size()) ? funcs.get(f + 1).value() : sec.rawSize();
                int funcSize = nextOff - startOff;
                if (funcSize <= 0) continue;

                int sigLen = Math.min(MAX_SIG_LEN, funcSize);
                // Trim trailing x86 INT3 (0xCC) COMDAT alignment padding on short functions (< 32B)
                if (isa == Image.Isa.X86 && funcSize <= MAX_SIG_LEN) {
                    sigLen = trimTrailingInt3(data, off + sec.rawPtr() + startOff, sigLen);
                }

                if (sigLen < MIN_DISTINCT_FUNC_LEN) {
                    collector.skippedShort++;
                    continue;
                }
                if (sigLen < MIN_SIG_LEN && sigLen < trimTrailingInt3(data, off + sec.rawPtr() + startOff, Math.min(MAX_SIG_LEN, funcSize))) {
                    collector.skippedShort++;
                    continue;
                }

                boolean[] mask = new boolean[sigLen];
                for (var rel : relocs) {
                    int relStart = rel.offset() - startOff;
                    int relEnd = relStart + rel.width();
                    if (relEnd <= 0 || relStart >= sigLen) continue;
                    int from = Math.max(0, relStart);
                    int to = Math.min(sigLen, relEnd);
                    for (int k = from; k < to; k++) mask[k] = true;
                }

                String pattern = buildPatternIfValid(data, off + sec.rawPtr() + startOff, sigLen, mask);
                if (pattern == null) {
                    collector.skippedShort++;
                    continue;
                }
                String cleanName = cleanSymbolName(fn.rawName());
                if (cleanName.isEmpty()) continue;
                collector.addCandidate(cleanName, category, isa, pattern);
            }
        }
    }

    private static List<CoffFuncSym> deduplicateCoffAliases(List<CoffFuncSym> raw) {
        // Sort by offset, preferring EXTERNAL (2) over STATIC (3), then explicit function type (0x20), then shorter name
        raw.sort(Comparator.comparingInt(CoffFuncSym::value)
            .thenComparingInt(CoffFuncSym::storageClass)
            .thenComparingInt(s -> (s.symType() & 0x30) == 0x20 ? 0 : 1)
            .thenComparingInt(s -> s.rawName().length())
            .thenComparing(CoffFuncSym::rawName));
        List<CoffFuncSym> out = new ArrayList<>(raw.size());
        int lastVal = -1;
        for (var s : raw) {
            if (s.value() == lastVal) continue;
            out.add(s);
            lastVal = s.value();
        }
        return out;
    }

    private static List<RelocSpan> readCoffRelocations(byte[] data, int objOff, int objLen,
                                                       CoffSection sec, int machine) {
        if (sec.relocPtr() <= 0) return List.of();
        boolean hasOvfl = (sec.characteristics() & IMAGE_SCN_LNK_NRELOC_OVFL) != 0 && sec.relocCount() == 0xFFFF;
        int count = sec.relocCount();
        int relStart = sec.relocPtr();

        if (hasOvfl) {
            if ((long) relStart + 10L > objLen) return List.of();
            int totalWithHeader = readI32LE(data, objOff + relStart);
            if (totalWithHeader <= 1) return List.of();
            count = totalWithHeader - 1;
            relStart += 10;
        }
        if (count <= 0) return List.of();

        int maxReadable = Math.max(0, (objLen - relStart) / 10);
        int actualCount = Math.min(count, maxReadable);
        List<RelocSpan> out = new ArrayList<>(Math.min(actualCount, 4096));
        for (int i = 0; i < actualCount; i++) {
            int rp = objOff + relStart + i * 10;
            int rva = readI32LE(data, rp) - sec.virtualAddr();
            int type = readU16LE(data, rp + 8);
            int width = coffRelocMaskWidth(machine, type);
            if (width > 0 && rva >= 0) {
                out.add(new RelocSpan(rva, width));
            }
        }
        return out;
    }

    private static int coffRelocMaskWidth(int machine, int type) {
        if (type == 0) return 0; // *_ABSOLUTE
        return switch (machine) {
            case IMAGE_FILE_MACHINE_AMD64 -> switch (type) {
                case 0x0001 -> 8; // IMAGE_REL_AMD64_ADDR64
                case 0x000C -> 1; // IMAGE_REL_AMD64_SECREL7
                // ADDR32 (2), ADDR32NB (3), REL32..REL32_5 (4..9), SECTION (0xA), SECREL (0xB), TOKEN (0xD), SREL32 (0xE)
                default -> 4;
            };
            case IMAGE_FILE_MACHINE_I386 -> switch (type) {
                case 0x0001, 0x0002 -> 2; // DIR16 / REL16
                case 0x000D -> 1;         // SECREL7
                // DIR32 (6), DIR32NB (7), SECTION (0xA), SECREL (0xB), TOKEN (0xC), REL32 (0x14)
                default -> 4;
            };
            case IMAGE_FILE_MACHINE_ARM64 -> switch (type) {
                case 0x000E -> 8; // IMAGE_REL_ARM64_ADDR64
                // BRANCH26 (3), PAGEBASE_REL21 (4), REL21 (5), PAGEOFFSET_12A (6), PAGEOFFSET_12L (7), ADDR32/NB, etc.
                default -> 4;
            };
            default -> 4;
        };
    }

    private static Image.Isa coffMachineToIsa(int machine) {
        return switch (machine) {
            case IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386 -> Image.Isa.X86;
            case IMAGE_FILE_MACHINE_ARM64 -> Image.Isa.ARM64;
            default -> null;
        };
    }

    private static String readCoffSymbolName(byte[] data, int symPos, int objOff, int strTabOff, int strTabSize) {
        int zeroes = readI32LE(data, symPos);
        if (zeroes == 0) {
            int strOff = readI32LE(data, symPos + 4);
            if (strOff >= 4 && strOff < strTabSize) {
                return readNulString(data, objOff + strTabOff + strOff, objOff + strTabOff + strTabSize);
            }
            return "";
        }
        return readFixedAscii(data, symPos, 8);
    }

    private static String resolveCoffStringOffset(byte[] data, int objOff, int strTabOff, int strTabSize,
                                                  String decimalOffset, String fallback) {
        try {
            int strOff = Integer.parseInt(decimalOffset.trim());
            if (strOff >= 4 && strOff < strTabSize) {
                return readNulString(data, objOff + strTabOff + strOff, objOff + strTabOff + strTabSize);
            }
        } catch (NumberFormatException ignored) {}
        return fallback;
    }

    // -------------------------------------------------------------------------
    // ELF .o Parser (ELF64 & ELF32, Little/Big Endian)
    // -------------------------------------------------------------------------

    private record ElfSec(String name, int type, long flags, long offset, long size,
                          int link, int info, long entsize) {}

    private record ElfFuncSym(String rawName, int secIdx, long value, long size, int bind) {}

    private static void parseElfObject(byte[] data, int off, int len, String category, FlirtCollector collector) {
        if (len < 52) return;
        int elfClass = data[off + 4] & 0xFF; // 1 = ELF32, 2 = ELF64
        int elfData = data[off + 5] & 0xFF;  // 1 = LE, 2 = BE
        if ((elfClass != 1 && elfClass != 2) || (elfData != 1 && elfData != 2)) return;
        boolean is64 = (elfClass == 2);
        if (is64 && len < 64) return;

        ByteBuffer bb = ByteBuffer.wrap(data, off, len)
            .order(elfData == 2 ? ByteOrder.BIG_ENDIAN : ByteOrder.LITTLE_ENDIAN);

        int machine = Short.toUnsignedInt(bb.getShort(off + 18));
        Image.Isa isa = switch (machine) {
            case EM_X86_64, EM_386 -> Image.Isa.X86;
            case EM_AARCH64 -> Image.Isa.ARM64;
            default -> null;
        };
        if (isa == null) return;

        long shoff = is64 ? bb.getLong(off + 40) : Integer.toUnsignedLong(bb.getInt(off + 32));
        int shentsize = Short.toUnsignedInt(bb.getShort(off + (is64 ? 58 : 46)));
        int shnum = Short.toUnsignedInt(bb.getShort(off + (is64 ? 60 : 48)));
        int shstrndx = Short.toUnsignedInt(bb.getShort(off + (is64 ? 62 : 50)));
        int minShdr = is64 ? 64 : 40;
        if (shoff <= 0 || shentsize < minShdr || shoff + minShdr > len) return;

        // Extended section count / shstrndx via section 0
        if (shnum == 0) {
            long ext = is64 ? bb.getLong(off + (int) shoff + 32) : Integer.toUnsignedLong(bb.getInt(off + (int) shoff + 20));
            if (ext <= 0 || ext > 65535) return;
            shnum = (int) ext;
        }
        if (shstrndx == 0xFFFF) {
            shstrndx = bb.getInt(off + (int) shoff + (is64 ? 40 : 24));
        }
        if (shoff + (long) shnum * shentsize > len) return;

        long shstrOff = 0, shstrSize = 0;
        if (shstrndx > 0 && shstrndx < shnum) {
            int sp = off + (int) (shoff + (long) shstrndx * shentsize);
            shstrOff = is64 ? bb.getLong(sp + 24) : Integer.toUnsignedLong(bb.getInt(sp + 16));
            shstrSize = is64 ? bb.getLong(sp + 32) : Integer.toUnsignedLong(bb.getInt(sp + 20));
        }

        ElfSec[] secs = new ElfSec[shnum];
        for (int s = 0; s < shnum; s++) {
            int p = off + (int) (shoff + (long) s * shentsize);
            int nameOff = bb.getInt(p);
            int type = bb.getInt(p + 4);
            long flags = is64 ? bb.getLong(p + 8) : Integer.toUnsignedLong(bb.getInt(p + 8));
            long sOff = is64 ? bb.getLong(p + 24) : Integer.toUnsignedLong(bb.getInt(p + 16));
            long sSize = is64 ? bb.getLong(p + 32) : Integer.toUnsignedLong(bb.getInt(p + 20));
            int link = bb.getInt(p + (is64 ? 40 : 24));
            int info = bb.getInt(p + (is64 ? 44 : 28));
            long entsize = is64 ? bb.getLong(p + 56) : Integer.toUnsignedLong(bb.getInt(p + 36));
            String sName = (shstrOff > 0 && shstrOff + nameOff < len && shstrOff + shstrSize <= len)
                ? readNulString(data, off + (int) (shstrOff + nameOff), off + (int) (shstrOff + shstrSize))
                : "";
            secs[s] = new ElfSec(sName, type, flags, sOff, sSize, link, info, entsize);
        }

        // Index SHT_RELA / SHT_REL sections by their target section index (`sh_info`)
        Map<Integer, List<RelocSpan>> relocsBySec = new HashMap<>();
        for (int s = 0; s < shnum; s++) {
            ElfSec rs = secs[s];
            if (rs.type() != SHT_RELA && rs.type() != SHT_REL) continue;
            int targetSec = rs.info();
            if (targetSec <= 0 || targetSec >= shnum) continue;
            if (rs.offset() < 0 || rs.offset() + rs.size() > len) continue;
            int defaultEnt = is64 ? (rs.type() == SHT_RELA ? 24 : 16) : (rs.type() == SHT_RELA ? 12 : 8);
            int entSz = rs.entsize() >= defaultEnt ? (int) rs.entsize() : defaultEnt;
            int count = (int) (rs.size() / entSz);
            List<RelocSpan> list = relocsBySec.computeIfAbsent(targetSec, k -> new ArrayList<>(Math.min(count, 256)));
            for (int i = 0; i < count; i++) {
                int rp = off + (int) rs.offset() + i * entSz;
                long rOff = is64 ? bb.getLong(rp) : Integer.toUnsignedLong(bb.getInt(rp));
                int rType = is64
                    ? (int) (bb.getLong(rp + 8) & 0xFFFFFFFFL)
                    : (bb.getInt(rp + 4) & 0xFF);
                int width = elfRelocMaskWidth(machine, rType);
                if (width > 0 && rOff >= 0 && rOff < Integer.MAX_VALUE) {
                    list.add(new RelocSpan((int) rOff, width));
                }
            }
        }

        // Optional extended section index table (SHT_SYMTAB_SHNDX)
        Map<Integer, ElfSec> shndxBySymtab = new HashMap<>();
        for (int s = 0; s < shnum; s++) {
            if (secs[s].type() == SHT_SYMTAB_SHNDX && secs[s].link() > 0 && secs[s].link() < shnum) {
                shndxBySymtab.put(secs[s].link(), secs[s]);
            }
        }

        collector.objectsParsed++;

        // Parse .symtab (`SHT_SYMTAB`) function symbols
        int symEntMin = is64 ? 24 : 16;
        for (int s = 0; s < shnum; s++) {
            ElfSec symSec = secs[s];
            if (symSec.type() != SHT_SYMTAB) continue;
            if (symSec.link() <= 0 || symSec.link() >= shnum) continue;
            if (symSec.offset() < 0 || symSec.offset() + symSec.size() > len) continue;
            ElfSec strSec = secs[symSec.link()];
            if (strSec.offset() < 0 || strSec.offset() + strSec.size() > len) continue;

            int entSz = symSec.entsize() >= symEntMin ? (int) symSec.entsize() : symEntMin;
            int count = (int) (symSec.size() / entSz);
            ElfSec shndxSec = shndxBySymtab.get(s);

            Map<Integer, List<ElfFuncSym>> funcsBySec = new HashMap<>();
            for (int i = 0; i < count; i++) {
                int sp = off + (int) symSec.offset() + i * entSz;
                int stName = bb.getInt(sp);
                int stInfo;
                int stShndx;
                long stVal;
                long stSize;
                if (is64) {
                    stInfo = data[sp + 4] & 0xFF;
                    stShndx = Short.toUnsignedInt(bb.getShort(sp + 6));
                    stVal = bb.getLong(sp + 8);
                    stSize = bb.getLong(sp + 16);
                } else {
                    stVal = Integer.toUnsignedLong(bb.getInt(sp + 4));
                    stSize = Integer.toUnsignedLong(bb.getInt(sp + 8));
                    stInfo = data[sp + 12] & 0xFF;
                    stShndx = Short.toUnsignedInt(bb.getShort(sp + 14));
                }

                if ((stInfo & 0x0F) != 2) continue; // STT_FUNC only
                if (stShndx == 0xFFFF && shndxSec != null && shndxSec.offset() + (long) i * 4L + 4L <= len) {
                    stShndx = bb.getInt(off + (int) shndxSec.offset() + i * 4);
                }
                if (stShndx <= 0 || stShndx >= shnum) continue;

                ElfSec codeSec = secs[stShndx];
                if (codeSec.type() != SHT_PROGBITS || (codeSec.flags() & SHF_EXECINSTR) == 0) continue;
                if (codeSec.offset() < 0 || codeSec.offset() + codeSec.size() > len) continue;
                if (stVal < 0 || stVal >= codeSec.size()) continue;

                if (stSize < MIN_DISTINCT_FUNC_LEN) {
                    collector.skippedShort++;
                    continue;
                }

                String rawName = (stName > 0 && stName < strSec.size())
                    ? readNulString(data, off + (int) strSec.offset() + stName, off + (int) (strSec.offset() + strSec.size()))
                    : "";
                if (!isUsableFunctionName(rawName, codeSec.name())) continue;
                int bind = (stInfo >>> 4) & 0x0F; // 0=LOCAL, 1=GLOBAL, 2=WEAK
                funcsBySec.computeIfAbsent(stShndx, k -> new ArrayList<>())
                    .add(new ElfFuncSym(rawName, stShndx, stVal, stSize, bind));
            }

            for (var entry : funcsBySec.entrySet()) {
                int secIdx = entry.getKey();
                ElfSec codeSec = secs[secIdx];
                List<ElfFuncSym> funcs = deduplicateElfAliases(entry.getValue());
                List<RelocSpan> relocs = relocsBySec.getOrDefault(secIdx, List.of());

                for (var fn : funcs) {
                    long avail = Math.min(fn.size(), codeSec.size() - fn.value());
                    int sigLen = (int) Math.min(MAX_SIG_LEN, avail);
                    if (sigLen < MIN_DISTINCT_FUNC_LEN) {
                        collector.skippedShort++;
                        continue;
                    }

                    int startOff = (int) fn.value();
                    boolean[] mask = new boolean[sigLen];
                    for (var rel : relocs) {
                        int relStart = rel.offset() - startOff;
                        int relEnd = relStart + rel.width();
                        if (relEnd <= 0 || relStart >= sigLen) continue;
                        int from = Math.max(0, relStart);
                        int to = Math.min(sigLen, relEnd);
                        for (int k = from; k < to; k++) mask[k] = true;
                    }

                    String pattern = buildPatternIfValid(data, off + (int) codeSec.offset() + startOff, sigLen, mask);
                    if (pattern == null) {
                        collector.skippedShort++;
                        continue;
                    }
                    String cleanName = cleanSymbolName(fn.rawName());
                    if (cleanName.isEmpty()) continue;
                    collector.addCandidate(cleanName, category, isa, pattern);
                }
            }
        }
    }

    private static List<ElfFuncSym> deduplicateElfAliases(List<ElfFuncSym> raw) {
        // Prefer STB_GLOBAL (1) -> STB_WEAK (2) -> STB_LOCAL (0)
        raw.sort(Comparator.comparingLong(ElfFuncSym::value)
            .thenComparingInt(s -> s.bind() == 1 ? 0 : (s.bind() == 2 ? 1 : 2))
            .thenComparingInt(s -> s.rawName().length())
            .thenComparing(ElfFuncSym::rawName));
        List<ElfFuncSym> out = new ArrayList<>(raw.size());
        long lastVal = -1L;
        for (var s : raw) {
            if (s.value() == lastVal) continue;
            out.add(s);
            lastVal = s.value();
        }
        return out;
    }

    private static int elfRelocMaskWidth(int machine, int rType) {
        if (rType == 0) return 0; // R_*_NONE
        return switch (machine) {
            case EM_X86_64 -> switch (rType) {
                case 1, 18, 24, 25, 27, 28, 32 -> 8; // 64 / GOTOFF64 / PC64 / GOTPC64 / GOT64 / GOTPCREL64 / SIZE64
                case 12, 13 -> 2;                     // 16 / PC16
                case 14, 15 -> 1;                     // 8 / PC8
                default -> 4;                         // PC32 / PLT32 / GOTPCREL / 32 / 32S / GOTPCRELX / REX_GOTPCRELX
            };
            case EM_386 -> switch (rType) {
                case 20, 21 -> 2; // 16 / PC16
                case 22, 23 -> 1; // 8 / PC8
                default -> 4;     // 32 / PC32 / GOT32 / PLT32 / GOTOFF / GOTPC / GOT32X
            };
            case EM_AARCH64 -> switch (rType) {
                case 257, 260 -> 8; // R_AARCH64_ABS64 / PREL64
                default -> 4;       // CALL26 / JUMP26 / ADR_PREL_PG_HI21 / ADD_ABS_LO12_NC / LDST* / etc.
            };
            default -> 4;
        };
    }

    // -------------------------------------------------------------------------
    // PE + PDB Instruction-Aware Masking (iced-x86 & ARM64)
    // -------------------------------------------------------------------------

    private record MaskedSig(String patternHex) {}

    private static int estimatePeFuncSize(Image img, long rva, Image.SectionInfo sec,
                                          TreeSet<Long> execBoundaries, int secAvail) {
        Image.Range range = img.at(rva);
        if (range != null && range.isFunction() && range.start() == rva && range.size() > 0) {
            return Math.min(range.size(), secAvail);
        }
        Long next = execBoundaries.higher(rva);
        long secEnd = sec.rva() + sec.rawSize();
        long end = (next != null && next < secEnd) ? next : secEnd;
        return (int) Math.min(secAvail, Math.max(0L, end - rva));
    }

    private static MaskedSig extractX86PeSig(Image img, byte[] data, long rva, int rawOff,
                                             int maxBytes, int funcSize) {
        int scanLen = Math.min(maxBytes, data.length - rawOff);
        if (scanLen < MIN_DISTINCT_FUNC_LEN) return null;

        boolean[] mask = new boolean[scanLen];
        var reader = new ByteArrayCodeReader(data, rawOff, scanLen);
        var dec = new Decoder(img.bits(), reader, img.base() + rva);

        int covered = 0;
        long imageSpan = computeImageSpan(img);
        while (covered < scanLen) {
            var ins = dec.decode();
            int insLen = ins.getLength();
            if (ins.isInvalid() || insLen <= 0 || covered + insLen > scanLen) break;

            ConstantOffsets co = dec.getConstantOffsets(ins);
            if (co.hasDisplacement()) {
                boolean relocDisp = ins.isIPRelativeMemoryOperand()
                    || co.displacementSize == 8
                    || (co.displacementSize == 4 && ins.getMemoryBase() == Register.NONE
                        && (img.bits() == 32 ? isLikelyImageVa(img.base(), imageSpan, ins.getMemoryDisplacement64()) : true));
                if (relocDisp) {
                    markWild(mask, covered + co.displacementOffset, co.displacementSize);
                }
            }
            if (co.hasImmediate()) {
                int op0 = ins.getOp0Kind();
                boolean branchImm = op0 == OpKind.NEAR_BRANCH64 || op0 == OpKind.NEAR_BRANCH32 || op0 == OpKind.NEAR_BRANCH16;
                boolean absPtr = (co.immediateSize == 8 && isLikelyImageVa(img.base(), imageSpan, ins.getImmediate64()))
                    || (img.bits() == 32 && co.immediateSize == 4
                        && isLikelyImageVa(img.base(), imageSpan, Integer.toUnsignedLong(ins.getImmediate32())));
                if (branchImm || absPtr) {
                    markWild(mask, covered + co.immediateOffset, co.immediateSize);
                }
            }

            covered += insLen;
            int fc = ins.getFlowControl();
            if (fc == FlowControl.RETURN && covered < scanLen && (data[rawOff + covered] & 0xFF) == 0xCC) {
                break;
            }
        }

        int finalLen = trimTrailingInt3(data, rawOff, covered);
        if (finalLen < MIN_DISTINCT_FUNC_LEN) return null;
        if (finalLen < MIN_SIG_LEN && finalLen < Math.min(MAX_SIG_LEN, funcSize) && covered < scanLen) {
            return null;
        }
        String pat = buildPatternIfValid(data, rawOff, finalLen, mask);
        return pat == null ? null : new MaskedSig(pat);
    }

    private static MaskedSig extractArm64PeSig(byte[] data, int rawOff, int maxBytes, int funcSize) {
        int alignedLen = (Math.min(maxBytes, data.length - rawOff) / 4) * 4;
        if (alignedLen < MIN_DISTINCT_FUNC_LEN) return null;

        boolean[] mask = new boolean[alignedLen];
        boolean prevAdrp = false;
        for (int pos = 0; pos + 4 <= alignedLen; pos += 4) {
            int w = readI32LE(data, rawOff + pos);
            boolean isBOrBl = (w & 0x7C000000) == 0x14000000;
            boolean isAdrOrAdrp = (w & 0x1F000000) == 0x10000000;
            boolean isLdrLit = (w & 0x3B000000) == 0x18000000;
            boolean isCondBr = (w & 0xFF000010) == 0x54000000;
            boolean isCbz = (w & 0x7E000000) == 0x34000000;
            boolean isTbz = (w & 0x7E000000) == 0x36000000;
            boolean isAddImm = (w & 0x7F000000) == 0x11000000;
            boolean isLdstImm = (w & 0x3B000000) == 0x39000000;

            if (isBOrBl || isAdrOrAdrp || isLdrLit) {
                markWild(mask, pos, 4);
            } else if (isCondBr || isCbz || isTbz) {
                markWild(mask, pos, 3);
            } else if (prevAdrp && (isAddImm || isLdstImm)) {
                markWild(mask, pos + 1, 2);
            }
            prevAdrp = isAdrOrAdrp;
        }

        if (alignedLen < MIN_SIG_LEN && alignedLen < Math.min(MAX_SIG_LEN, funcSize)) return null;
        String pat = buildPatternIfValid(data, rawOff, alignedLen, mask);
        return pat == null ? null : new MaskedSig(pat);
    }

    private static long computeImageSpan(Image img) {
        long maxEnd = 0x10000L;
        for (var s : img.sections()) {
            maxEnd = Math.max(maxEnd, s.virtualEnd());
        }
        return maxEnd;
    }

    private static boolean isLikelyImageVa(long base, long span, long val) {
        return base > 0 && val >= base && val < base + span + 0x100000L;
    }

    private static void markWild(boolean[] mask, int start, int size) {
        for (int i = start; i < start + size && i < mask.length; i++) {
            if (i >= 0) mask[i] = true;
        }
    }

    // -------------------------------------------------------------------------
    // Signature Validation, Deduplication, Collision Dropping & Writing
    // -------------------------------------------------------------------------

    private record FlirtKey(Image.Isa isa, String pattern) {}
    private record FlirtEntry(String name, String category, Image.Isa isa, String pattern) {}

    private static final class FlirtCollector {
        int objectsParsed;
        int skippedShort;
        int duplicatesDropped;

        // null value sentinel inside collidedKeys indicates ambiguous collision across distinct names
        private final Map<FlirtKey, FlirtEntry> byPattern = new LinkedHashMap<>();
        private final Set<FlirtKey> collided = new HashSet<>();

        void addCandidate(String name, String category, Image.Isa isa, String pattern) {
            FlirtKey key = new FlirtKey(isa, pattern);
            if (collided.contains(key)) {
                duplicatesDropped++;
                return;
            }
            FlirtEntry prev = byPattern.get(key);
            if (prev == null) {
                byPattern.put(key, new FlirtEntry(name, category, isa, pattern));
            } else if (prev.name().equals(name)) {
                // Exact duplicate (e.g. COMDAT repeated across object modules): keep first
                duplicatesDropped++;
            } else {
                // Standard IDA sigmake rule: drop ambiguous collisions between DIFFERENT function names
                byPattern.remove(key);
                collided.add(key);
                duplicatesDropped += 2;
            }
        }

        List<FlirtEntry> finalizeEntries() {
            return List.copyOf(byPattern.values());
        }
    }

    private static int trimTrailingInt3(byte[] data, int off, int len) {
        int end = len;
        while (end > MIN_DISTINCT_FUNC_LEN && (data[off + end - 1] & 0xFF) == 0xCC) {
            end--;
        }
        return end;
    }

    private static String buildPatternIfValid(byte[] data, int off, int len, boolean[] mask) {
        if (len < MIN_DISTINCT_FUNC_LEN || off < 0 || off + len > data.length) return null;
        int concrete = 0;
        boolean allPadding = true;
        var sb = new StringBuilder(len * 3);
        for (int i = 0; i < len; i++) {
            if (i > 0) sb.append(' ');
            if (mask[i]) {
                sb.append("??");
            } else {
                int b = data[off + i] & 0xFF;
                concrete++;
                if (b != 0xCC && b != 0x90 && b != 0x00) allPadding = false;
                sb.append(HEX_UPPER[b >>> 4]).append(HEX_UPPER[b & 0x0F]);
            }
        }
        if (concrete < MIN_CONCRETE_BYTES || allPadding) return null;
        return sb.toString();
    }

    private static final char[] HEX_UPPER = "0123456789ABCDEF".toCharArray();

    private static boolean isUsableFunctionName(String rawName, String sectionName) {
        if (rawName == null || rawName.isBlank()) return false;
        if (sectionName != null && rawName.equals(sectionName)) return false;
        if (rawName.startsWith(".") || rawName.startsWith("$") || rawName.startsWith("\u007F")) return false;
        if (rawName.startsWith("??_C@") || rawName.startsWith("??_7") || rawName.startsWith("??_8")
                || rawName.startsWith("??_R")) return false;
        if (rawName.startsWith("__imp_") || rawName.startsWith("__real@")
                || rawName.startsWith("__xmm@") || rawName.startsWith("__ymm@")
                || rawName.startsWith("__zmm@") || rawName.startsWith("__IMPORT_DESCRIPTOR_")
                || rawName.startsWith("__NULL_IMPORT_DESCRIPTOR")) return false;
        return true;
    }

    private static String cleanSymbolName(String raw) {
        String demangled = Demangler.demangle(raw);
        if (demangled == null || demangled.isBlank()) demangled = raw;
        return sanitizeField(demangled);
    }

    private static String sanitizeField(String s) {
        if (s == null) return "";
        String cleaned = s.replace("|", "_or_")
            .replace('\r', ' ')
            .replace('\n', ' ')
            .replace('\t', ' ')
            .replaceAll("\\s+", " ")
            .strip();
        while (cleaned.startsWith("#") || cleaned.startsWith("//")) {
            cleaned = cleaned.startsWith("//") ? cleaned.substring(2).strip() : cleaned.substring(1).strip();
        }
        return cleaned;
    }

    private static void writeFlirtFile(Path outFlirt, String sourceLabel, int filesScanned,
                                       int objectsParsed, List<FlirtEntry> entries,
                                       int skippedShort, int duplicatesDropped) throws IOException {
        if (outFlirt.getParent() != null) Files.createDirectories(outFlirt.getParent());
        var sb = new StringBuilder(entries.size() * 96 + 256);
        sb.append("# OMBFLIRT v1.0 - Generated by OhMyBinary LibPackGenerator\n");
        sb.append("# Source: ").append(sanitizeField(sourceLabel))
          .append(" (files=").append(filesScanned)
          .append(", objects=").append(objectsParsed)
          .append(", signatures=").append(entries.size())
          .append(", skipped_short=").append(skippedShort)
          .append(", duplicates_dropped=").append(duplicatesDropped).append(")\n");
        sb.append("# Format: name | category | isa | pattern\n");
        for (var e : entries) {
            String isaStr = e.isa() == Image.Isa.ARM64 ? "arm64" : "x86";
            sb.append(e.name()).append(" | ")
              .append(e.category()).append(" | ")
              .append(isaStr).append(" | ")
              .append(e.pattern()).append('\n');
        }
        Files.writeString(outFlirt, sb.toString(), StandardCharsets.UTF_8);
    }

    // =========================================================================
    // 2. Bulk .h / .pdb -> .ombtil Type Library Compiler & Loader
    // =========================================================================

    static TilGenResult generateTilFromHeaders(Path headerFileOrDir, Path outTil) throws IOException {
        if (headerFileOrDir == null || !Files.exists(headerFileOrDir)) {
            throw new IOException(I18n.t("헤더 경로를 찾을 수 없습니다: ", "Header path not found: ") + headerFileOrDir);
        }
        if (outTil == null) {
            throw new IOException(I18n.t("출력 TIL 경로가 비어 있습니다.", "Output TIL path is null."));
        }

        List<Path> headers = collectHeaderInputs(headerFileOrDir);
        Types scratch = new Types();
        Set<String> builtinTypedefs = new HashSet<>(scratch.typedefs.keySet());

        Map<String, String> collectedTypedefs = new LinkedHashMap<>();
        Map<String, Types.EnumDef> collectedEnums = new LinkedHashMap<>();
        Map<String, Types.StructDef> collectedStructs = new LinkedHashMap<>();
        Map<Long, String> collectedDefines = new LinkedHashMap<>();
        Map<String, String> collectedApis = new LinkedHashMap<>();

        int filesScanned = 0;
        long totalBytes = 0;

        for (Path h : headers) {
            if (!Files.isRegularFile(h)) continue;
            long sz = Files.size(h);
            if (sz <= 0) continue;
            if (totalBytes + sz > MAX_HEADER_TOTAL_BYTES) {
                if (filesScanned == 0) {
                    throw new IOException(I18n.t("헤더 크기가 64 MiB 제한을 초과합니다: ", "Header exceeds 64 MiB limit: ") + h);
                }
                break;
            }
            totalBytes += sz;
            filesScanned++;

            String rawText = readTextLenient(h);
            String normalized = normalizeHeaderForTypes(rawText);

            // Track typedefs explicitly declared in this header
            String noComments = stripCComments(normalized);
            Matcher tm = SIMPLE_TYPEDEF_LINE.matcher(noComments);
            while (tm.find()) {
                String base = tm.group(1).trim().replaceAll("\\s+", " ");
                String alias = tm.group(2).trim();
                if (!base.contains("{") && !base.startsWith("struct ") && !base.startsWith("enum ")
                        && !base.startsWith("union ")) {
                    collectedTypedefs.put(alias, base);
                }
            }

            // Import structs, enums, typedefs, and numeric #defines via Types.importHeader
            Types.HeaderImportResult res = scratch.importHeader(normalized);
            for (String name : res.names()) {
                Types.StructDef sd = scratch.structs.get(name);
                if (sd != null) collectedStructs.put(name, sd);
                Types.EnumDef ed = scratch.enums.get(name);
                if (ed != null && !"HEADER_DEFINES".equals(name)) collectedEnums.put(name, ed);
            }
            // Capture any additional alias typedefs added by importHeader (e.g., tag -> alias)
            for (var td : scratch.typedefs.entrySet()) {
                if (!builtinTypedefs.contains(td.getKey())) {
                    collectedTypedefs.putIfAbsent(td.getKey(), td.getValue());
                }
            }
            Types.EnumDef defs = scratch.enums.get("HEADER_DEFINES");
            if (defs != null && !defs.values().isEmpty()) {
                collectedDefines.putAll(defs.values());
            }

            // Extract C function declarations as [API] prototypes
            extractApiPrototypes(noComments, collectedApis);
        }

        if (!collectedDefines.isEmpty()) {
            collectedEnums.put("HEADER_DEFINES", buildEnumDef("HEADER_DEFINES", true, collectedDefines));
        }

        int enumCount = collectedEnums.containsKey("HEADER_DEFINES")
            ? collectedEnums.size() - 1
            : collectedEnums.size();
        int defineCount = collectedDefines.size();

        writeTilFile(outTil, headerFileOrDir.getFileName().toString(), filesScanned,
            collectedTypedefs, collectedEnums, collectedStructs, collectedApis, enumCount, defineCount);

        return new TilGenResult(filesScanned, collectedStructs.size(), enumCount,
            collectedTypedefs.size(), defineCount, collectedApis.size(), outTil);
    }

    /**
     * Compile a standalone Windows PDB 7.0 (MSF 7.00) TPI Stream 2 into a portable {@code .ombtil} type library.
     */
    static TilGenResult generateTilFromPdb(Path pdbPath, Path outTil) throws IOException {
        if (pdbPath == null || !Files.isRegularFile(pdbPath)) {
            throw new IOException(I18n.t("PDB 파일을 찾을 수 없습니다: ", "PDB file not found: ") + pdbPath);
        }
        if (outTil == null) {
            throw new IOException(I18n.t("출력 TIL 경로가 비어 있습니다.", "Output TIL path is null."));
        }
        if (Files.size(pdbPath) > MAX_PDB_BYTES) {
            throw new IOException(I18n.t("PDB 크기 제한 초과 (512 MiB)", "PDB exceeds 512 MiB limit"));
        }

        byte[] pdbBytes = Files.readAllBytes(pdbPath);
        byte[] tpiStream = readPdbTpiStream(pdbBytes);
        PdbReader.TpiData tpi = PdbReader.parseTpiAll(tpiStream);

        Types scratch = new Types();
        Map<String, Types.EnumDef> collectedEnums = new LinkedHashMap<>();
        Map<String, Types.StructDef> collectedStructs = new LinkedHashMap<>();

        for (String enumSrc : tpi.enumDefs()) {
            try {
                Types.EnumDef ed = scratch.defineEnum(enumSrc);
                collectedEnums.put(ed.name(), ed);
            } catch (IllegalArgumentException ignored) {}
        }
        for (String structSrc : tpi.structDefs()) {
            try {
                Types.StructDef sd = scratch.define(structSrc);
                collectedStructs.put(sd.name(), sd);
            } catch (IllegalArgumentException ignored) {}
        }

        writeTilFile(outTil, pdbPath.getFileName().toString(), 1,
            Map.of(), collectedEnums, collectedStructs, Map.of(), collectedEnums.size(), 0);

        return new TilGenResult(1, collectedStructs.size(), collectedEnums.size(), 0, 0, 0, outTil);
    }

    /**
     * Load a {@code # OMBTIL01} {@code .ombtil} file into {@code targetTypes}
     * ({@code typedefs}, {@code enums}, {@code structs}) in a single pass.
     */
    static Types.HeaderImportResult loadTilFile(Path tilFile, Types targetTypes) throws IOException {
        if (tilFile == null || !Files.isRegularFile(tilFile)) {
            throw new IOException(I18n.t("TIL 파일을 찾을 수 없습니다: ", "TIL file not found: ") + tilFile);
        }
        if (targetTypes == null) {
            throw new IllegalArgumentException("targetTypes must not be null");
        }

        List<String> lines = Files.readAllLines(tilFile, StandardCharsets.UTF_8);
        boolean headerSeen = false;
        for (String raw : lines) {
            String t = raw.strip();
            if (t.isEmpty()) continue;
            headerSeen = OMBTIL_HEADER.equals(t);
            break;
        }
        if (!headerSeen) {
            throw new IOException(I18n.t("유효한 # OMBTIL01 헤더가 아닙니다: ", "Invalid .ombtil file (missing # OMBTIL01 header): ") + tilFile);
        }

        String section = "";
        int structCnt = 0, enumCnt = 0, typedefCnt = 0, defineCnt = 0;
        List<String> names = new ArrayList<>();
        List<String> warnings = new ArrayList<>();

        int i = 0;
        while (i < lines.size()) {
            String trimmed = lines.get(i).strip();
            i++;
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue;

            if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
                section = trimmed;
                continue;
            }

            switch (section) {
                case "[TYPEDEF]" -> {
                    int eq = trimmed.indexOf('=');
                    if (eq > 0 && eq + 1 < trimmed.length()) {
                        String alias = trimmed.substring(0, eq).strip();
                        String base = trimmed.substring(eq + 1).strip();
                        if (!alias.isEmpty() && !base.isEmpty()) {
                            targetTypes.typedefs.put(alias, base);
                            typedefCnt++;
                        }
                    }
                }
                case "[ENUM]" -> {
                    if (!trimmed.startsWith("ENUM ")) continue;
                    String[] hdr = trimmed.split("\\s+");
                    if (hdr.length < 2) continue;
                    String enumName = hdr[1].strip();
                    boolean bitflag = true;
                    for (int k = 2; k < hdr.length; k++) {
                        if (hdr[k].startsWith("bitflag=")) {
                            bitflag = Boolean.parseBoolean(hdr[k].substring("bitflag=".length()));
                        }
                    }
                    Map<Long, String> vals = new LinkedHashMap<>();
                    while (i < lines.size()) {
                        String entryLine = lines.get(i).strip();
                        i++;
                        if ("END".equals(entryLine)) break;
                        if (entryLine.isEmpty() || entryLine.startsWith("#")) continue;
                        int eq = entryLine.indexOf('=');
                        if (eq <= 0) continue;
                        String kName = entryLine.substring(0, eq).strip();
                        String vStr = entryLine.substring(eq + 1).strip();
                        try {
                            long val = parseTilNumber(vStr);
                            vals.put(val, kName);
                        } catch (NumberFormatException ex) {
                            warnings.add("Invalid enum value in " + enumName + ": " + entryLine);
                        }
                    }
                    if (!vals.isEmpty()) {
                        if ("HEADER_DEFINES".equals(enumName)) {
                            Map<Long, String> merged = new LinkedHashMap<>();
                            Types.EnumDef existing = targetTypes.enums.get("HEADER_DEFINES");
                            if (existing != null) merged.putAll(existing.values());
                            merged.putAll(vals);
                            targetTypes.enums.put("HEADER_DEFINES", buildEnumDef("HEADER_DEFINES", true, merged));
                            defineCnt += vals.size();
                        } else {
                            targetTypes.enums.put(enumName, buildEnumDef(enumName, bitflag, vals));
                            enumCnt++;
                            names.add(enumName);
                        }
                    }
                }
                case "[STRUCT]" -> {
                    boolean isUnion = trimmed.startsWith("UNION ");
                    boolean isStruct = trimmed.startsWith("STRUCT ");
                    if (!isStruct && !isUnion) continue;
                    String[] hdr = trimmed.split("\\s+");
                    if (hdr.length < 2) continue;
                    String sName = hdr[1].strip();
                    var cSrc = new StringBuilder(isUnion ? "union " : "struct ").append(sName).append(" {\n");
                    int fieldCount = 0;
                    while (i < lines.size()) {
                        String fieldLine = lines.get(i).strip();
                        i++;
                        if ("END".equals(fieldLine)) break;
                        if (fieldLine.isEmpty() || fieldLine.startsWith("#")) continue;
                        cSrc.append("    ").append(fieldLine);
                        if (!fieldLine.endsWith(";")) cSrc.append(';');
                        cSrc.append('\n');
                        fieldCount++;
                    }
                    cSrc.append("};");
                    if (fieldCount > 0) {
                        try {
                            Types.StructDef def = targetTypes.define(cSrc.toString());
                            structCnt++;
                            names.add(def.name());
                        } catch (IllegalArgumentException ex) {
                            warnings.add("Failed to load " + sName + ": " + ex.getMessage());
                        }
                    }
                }
                case "[API]" -> {
                    // API prototypes are accessible via loadTilApis(tilFile)
                }
                default -> {}
            }
        }

        return new Types.HeaderImportResult(structCnt, enumCnt, typedefCnt, defineCnt,
            List.copyOf(names), List.copyOf(warnings));
    }

    /** Load all {@code [API]} function prototypes (`funcName -> C prototype`) from a {@code .ombtil} file. */
    static Map<String, String> loadTilApis(Path tilFile) throws IOException {
        if (tilFile == null || !Files.isRegularFile(tilFile)) {
            throw new IOException(I18n.t("TIL 파일을 찾을 수 없습니다: ", "TIL file not found: ") + tilFile);
        }
        List<String> lines = Files.readAllLines(tilFile, StandardCharsets.UTF_8);
        boolean headerSeen = false;
        for (String raw : lines) {
            String t = raw.strip();
            if (t.isEmpty()) continue;
            headerSeen = OMBTIL_HEADER.equals(t);
            break;
        }
        if (!headerSeen) {
            throw new IOException(I18n.t("유효한 # OMBTIL01 헤더가 아닙니다: ", "Invalid .ombtil file (missing # OMBTIL01 header): ") + tilFile);
        }

        Map<String, String> apis = new LinkedHashMap<>();
        boolean inApi = false;
        for (String raw : lines) {
            String t = raw.strip();
            if (t.isEmpty() || t.startsWith("#")) continue;
            if (t.startsWith("[") && t.endsWith("]")) {
                inApi = "[API]".equals(t);
                continue;
            }
            if (!inApi) continue;
            int eq = t.indexOf('=');
            if (eq > 0 && eq + 1 < t.length()) {
                String fnName = t.substring(0, eq).strip();
                String proto = t.substring(eq + 1).strip();
                if (!fnName.isEmpty() && !proto.isEmpty()) {
                    apis.put(fnName, proto);
                }
            }
        }
        return Collections.unmodifiableMap(apis);
    }

    private static List<Path> collectHeaderInputs(Path headerFileOrDir) throws IOException {
        if (Files.isRegularFile(headerFileOrDir)) {
            return List.of(headerFileOrDir);
        }
        List<Path> found = new ArrayList<>();
        try (Stream<Path> walk = Files.walk(headerFileOrDir, MAX_WALK_DEPTH)) {
            walk.filter(Files::isRegularFile)
                .filter(LibPackGenerator::isHeaderExt)
                .sorted()
                .limit(MAX_HEADER_FILES)
                .forEach(found::add);
        }
        return found;
    }

    private static boolean isHeaderExt(Path p) {
        String n = p.getFileName().toString().toLowerCase(Locale.ROOT);
        return n.endsWith(".h") || n.endsWith(".hpp") || n.endsWith(".hh") || n.endsWith(".hxx");
    }

    private static String readTextLenient(Path path) throws IOException {
        byte[] bytes = Files.readAllBytes(path);
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException ex) {
            return new String(bytes, StandardCharsets.ISO_8859_1);
        }
    }

    /**
     * Normalize Win32/C multi-alias struct/enum tails (`} FOO, *PFOO;`) and compiler attributes
     * so {@link Types#importHeader(String)} cleanly parses real SDK headers without losing pointer aliases.
     */
    private static String normalizeHeaderForTypes(String src) {
        if (src == null || src.isEmpty()) return "";
        String s = DECLSPEC_PAT.matcher(src).replaceAll(" ");
        s = ATTR_PAT.matcher(s).replaceAll(" ");
        Matcher m = MULTI_ALIAS_TAIL.matcher(s);
        var sb = new StringBuilder(s.length() + 128);
        while (m.find()) {
            String primary = m.group(1).trim();
            String rest = m.group(2);
            var rep = new StringBuilder("} ").append(primary).append(";\n");
            for (String aliasTok : rest.split(",")) {
                String t = aliasTok.strip();
                if (t.isEmpty()) continue;
                int stars = 0;
                while (stars < t.length() && t.charAt(stars) == '*') stars++;
                String aliasName = t.substring(stars).strip();
                if (aliasName.matches("[A-Za-z_]\\w*")) {
                    rep.append("typedef ").append(primary).append("*".repeat(stars))
                       .append(' ').append(aliasName).append(";\n");
                }
            }
            m.appendReplacement(sb, Matcher.quoteReplacement(rep.toString()));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static void extractApiPrototypes(String commentFreeSource, Map<String, String> outApis) {
        // Strip preprocessor lines (including backslash line continuations)
        String noPreproc = stripPreprocessorDirectives(commentFreeSource);
        // Strip compiler attributes & SAL annotations
        String clean = DECLSPEC_PAT.matcher(noPreproc).replaceAll(" ");
        clean = ATTR_PAT.matcher(clean).replaceAll(" ");
        clean = SAL_CALL_PAT.matcher(clean).replaceAll(" ");
        clean = SAL_TOKEN_PAT.matcher(clean).replaceAll(" ");
        // Unwrap `extern "C" { ... }` blocks so inner prototypes remain visible
        clean = unwrapExternCBlocks(clean);
        // Remove struct/union/enum/inline-function `{ ... }` bodies
        String topLevel = stripBraceBodies(clean);

        for (String rawStmt : topLevel.split(";")) {
            String stmt = rawStmt.replaceAll("\\s+", " ").strip();
            if (stmt.isEmpty() || stmt.length() > 1024) continue;
            if (!stmt.contains("(") || !stmt.endsWith(")")) continue;
            if (stmt.startsWith("typedef ") || stmt.startsWith("struct ") || stmt.startsWith("union ")
                    || stmt.startsWith("enum ") || stmt.startsWith("using ") || stmt.startsWith("template ")
                    || stmt.startsWith("namespace ") || stmt.startsWith("class ")) continue;
            // Skip function-pointer variable declarations like `void (*cb)(int)`
            if (stmt.contains("(*")) continue;

            stmt = LEADING_QUAL_PAT.matcher(stmt).replaceFirst("").strip();
            Matcher m = API_PROTO_PAT.matcher(stmt);
            if (!m.matches()) continue;

            String retType = m.group(1).replaceAll("\\s+", " ").replace(" *", "*").strip();
            String funcName = m.group(2).strip();
            String params = m.group(3).replaceAll("\\s+", " ").replace(" *", "*").replace(" ,", ",").strip();

            if (C_KEYWORDS.contains(funcName) || C_KEYWORDS.contains(retType)) continue;
            if (retType.isEmpty() || funcName.isEmpty()) continue;
            if (params.isEmpty()) params = "void";

            String proto = retType + " " + funcName + "(" + params + ")";
            outApis.putIfAbsent(funcName, proto);
        }
    }

    private static String stripCComments(String src) {
        var sb = new StringBuilder(src.length());
        int n = src.length();
        int i = 0;
        while (i < n) {
            char c = src.charAt(i);
            if (c == '/' && i + 1 < n && src.charAt(i + 1) == '/') {
                i += 2;
                while (i < n && src.charAt(i) != '\n') i++;
            } else if (c == '/' && i + 1 < n && src.charAt(i + 1) == '*') {
                i += 2;
                while (i + 1 < n && !(src.charAt(i) == '*' && src.charAt(i + 1) == '/')) i++;
                i = Math.min(n, i + 2);
                sb.append(' ');
            } else {
                sb.append(c);
                i++;
            }
        }
        return sb.toString();
    }

    private static String stripPreprocessorDirectives(String src) {
        var sb = new StringBuilder(src.length());
        String[] lines = src.split("\\R", -1);
        boolean continuing = false;
        for (String line : lines) {
            String t = line.stripLeading();
            if (continuing || t.startsWith("#")) {
                continuing = line.stripTrailing().endsWith("\\");
                sb.append('\n');
            } else {
                sb.append(line).append('\n');
            }
        }
        return sb.toString();
    }

    private static String unwrapExternCBlocks(String src) {
        String cur = src;
        for (int guard = 0; guard < 16; guard++) {
            Matcher m = EXTERN_C_OPEN.matcher(cur);
            if (!m.find()) break;
            int openIdx = m.end() - 1;
            int depth = 0;
            int closeIdx = -1;
            for (int i = openIdx; i < cur.length(); i++) {
                char c = cur.charAt(i);
                if (c == '{') depth++;
                else if (c == '}' && --depth == 0) { closeIdx = i; break; }
            }
            if (closeIdx < 0) break;
            cur = cur.substring(0, m.start()) + " " + cur.substring(openIdx + 1, closeIdx) + " " + cur.substring(closeIdx + 1);
        }
        return cur;
    }

    private static String stripBraceBodies(String src) {
        var sb = new StringBuilder(src.length());
        int depth = 0;
        for (int i = 0; i < src.length(); i++) {
            char c = src.charAt(i);
            if (c == '{') {
                if (depth == 0) sb.append(" {BODY}");
                depth++;
            } else if (c == '}') {
                if (depth > 0) depth--;
                if (depth == 0) sb.append(';');
            } else if (depth == 0) {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static Types.EnumDef buildEnumDef(String name, boolean bitflag, Map<Long, String> values) {
        var sb = new StringBuilder("enum ").append(name).append(" {\n");
        values.forEach((v, k) -> {
            sb.append("    ").append(k).append(" = ");
            if (v < 0) sb.append(v);
            else sb.append("0x").append(Long.toHexString(v));
            sb.append(",\n");
        });
        sb.append("};");
        return new Types.EnumDef(name, Collections.unmodifiableMap(new LinkedHashMap<>(values)), bitflag, sb.toString());
    }

    private static long parseTilNumber(String vStr) {
        String s = vStr.strip();
        if (s.startsWith("0x") || s.startsWith("0X")) {
            return Long.parseUnsignedLong(s.substring(2), 16);
        }
        return Long.parseLong(s);
    }

    private static void writeTilFile(Path outTil, String sourceName, int filesScanned,
                                     Map<String, String> typedefs,
                                     Map<String, Types.EnumDef> enums,
                                     Map<String, Types.StructDef> structs,
                                     Map<String, String> apis,
                                     int enumCount, int defineCount) throws IOException {
        if (outTil.getParent() != null) Files.createDirectories(outTil.getParent());
        var sb = new StringBuilder(4096);
        sb.append(OMBTIL_HEADER).append('\n');
        sb.append("# Source: ").append(sanitizeField(sourceName)).append('\n');
        sb.append("# Stats: files=").append(filesScanned)
          .append(" structs=").append(structs.size())
          .append(" enums=").append(enumCount)
          .append(" typedefs=").append(typedefs.size())
          .append(" defines=").append(defineCount)
          .append(" apis=").append(apis.size()).append("\n\n");

        if (!typedefs.isEmpty()) {
            sb.append("[TYPEDEF]\n");
            for (var e : typedefs.entrySet()) {
                sb.append(e.getKey()).append(" = ").append(e.getValue()).append('\n');
            }
            sb.append('\n');
        }

        if (!enums.isEmpty()) {
            sb.append("[ENUM]\n");
            for (var ed : enums.values()) {
                if (ed.values().isEmpty()) continue;
                sb.append("ENUM ").append(ed.name()).append(" bitflag=").append(ed.bitflag()).append('\n');
                for (var kv : ed.values().entrySet()) {
                    long val = kv.getKey();
                    sb.append("  ").append(kv.getValue()).append(" = ");
                    if (val < 0) sb.append(val);
                    else sb.append("0x").append(Long.toHexString(val));
                    sb.append('\n');
                }
                sb.append("END\n");
            }
            sb.append('\n');
        }

        if (!structs.isEmpty()) {
            sb.append("[STRUCT]\n");
            for (var sd : structs.values()) {
                if (sd.fields().isEmpty()) continue;
                String srcTrim = sd.source() == null ? "" : sd.source().strip();
                boolean isUnion = srcTrim.startsWith("union ") || srcTrim.startsWith("typedef union ");
                sb.append(isUnion ? "UNION " : "STRUCT ").append(sd.name())
                  .append(" align=").append(sd.alignment())
                  .append(" size=").append(sd.totalSize()).append('\n');
                for (var f : sd.fields()) {
                    int br = f.type().indexOf('[');
                    if (br > 0) {
                        sb.append("  ").append(f.type(), 0, br).append(' ')
                          .append(f.name()).append(f.type().substring(br)).append('\n');
                    } else {
                        sb.append("  ").append(f.type()).append(' ').append(f.name()).append('\n');
                    }
                }
                sb.append("END\n");
            }
            sb.append('\n');
        }

        if (!apis.isEmpty()) {
            sb.append("[API]\n");
            for (var e : apis.entrySet()) {
                sb.append(e.getKey()).append(" = ").append(e.getValue()).append('\n');
            }
            sb.append('\n');
        }

        Files.writeString(outTil, sb.toString(), StandardCharsets.UTF_8);
    }

    /** Extract MSF 7.00 Stream 2 (TPI) directly from a standalone PDB file without requiring an Image. */
    private static byte[] readPdbTpiStream(byte[] data) throws IOException {
        if (data.length < 64 || !hasPrefix(data, 0, data.length, PDB_MSF_MAGIC)) {
            throw new IOException(I18n.t("MSF 7.00 PDB 헤더가 아닙니다.", "Not an MSF 7.00 PDB file."));
        }
        ByteBuffer b = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        int blockSize = b.getInt(32);
        int dirBytes = b.getInt(44);
        int blockMapAddr = b.getInt(52);
        if (blockSize < 512 || (blockSize & (blockSize - 1)) != 0 || dirBytes <= 0 || blockMapAddr <= 0) {
            throw new IOException(I18n.t("손상된 PDB SuperBlock", "Corrupt PDB SuperBlock"));
        }
        int dirBlockCount = (dirBytes + blockSize - 1) / blockSize;
        long mapOff = (long) blockMapAddr * blockSize;
        if (mapOff < 0 || mapOff + (long) dirBlockCount * 4L > data.length) {
            throw new IOException(I18n.t("잘린 PDB 디렉터리 맵", "Truncated PDB directory map"));
        }
        int[] dirBlocks = new int[dirBlockCount];
        for (int i = 0; i < dirBlockCount; i++) dirBlocks[i] = b.getInt((int) mapOff + i * 4);
        byte[] dirBuf = readMsfBlocks(data, blockSize, dirBlocks, dirBytes);
        ByteBuffer db = ByteBuffer.wrap(dirBuf).order(ByteOrder.LITTLE_ENDIAN);

        int numStreams = db.getInt(0);
        if (numStreams < 3 || numStreams > 100_000) {
            throw new IOException(I18n.t("잘못된 PDB 스트림 개수", "Invalid PDB stream count"));
        }
        int[] streamSizes = new int[numStreams];
        for (int i = 0; i < numStreams; i++) streamSizes[i] = db.getInt(4 + i * 4);

        int pos = 4 + numStreams * 4;
        for (int s = 0; s < 3; s++) {
            int sz = streamSizes[s];
            int cnt = (sz <= 0 || sz == -1) ? 0 : (sz + blockSize - 1) / blockSize;
            if (pos + cnt * 4 > dirBuf.length) {
                throw new IOException(I18n.t("잘린 PDB 스트림 블록 테이블", "Truncated PDB stream block table"));
            }
            if (s == 2) {
                if (sz < 56 || sz > 32 * 1024 * 1024) return new byte[0];
                int[] tpiBlocks = new int[cnt];
                for (int k = 0; k < cnt; k++) {
                    tpiBlocks[k] = db.getInt(pos + k * 4);
                }
                return readMsfBlocks(data, blockSize, tpiBlocks, sz);
            }
            pos += cnt * 4;
        }
        return new byte[0];
    }

    private static byte[] readMsfBlocks(byte[] data, int blockSize, int[] blocks, int totalBytes) throws IOException {
        byte[] out = new byte[totalBytes];
        int written = 0;
        for (int blk : blocks) {
            if (written >= totalBytes) break;
            long srcOff = (long) blk * blockSize;
            int chunk = Math.min(blockSize, totalBytes - written);
            if (srcOff < 0 || srcOff + chunk > data.length) {
                throw new IOException(I18n.t("PDB 블록 범위 오류", "PDB block out of bounds"));
            }
            System.arraycopy(data, (int) srcOff, out, written, chunk);
            written += chunk;
        }
        return out;
    }

    // =========================================================================
    // 3. Low-Level Binary & String Utilities
    // =========================================================================

    private static boolean hasPrefix(byte[] data, int off, int len, byte[] prefix) {
        if (len < prefix.length || off < 0 || off + prefix.length > data.length) return false;
        for (int i = 0; i < prefix.length; i++) {
            if (data[off + i] != prefix[i]) return false;
        }
        return true;
    }

    private static boolean matchesBytes(byte[] data, int off, byte[] expected) {
        if (off < 0 || off + expected.length > data.length) return false;
        for (int i = 0; i < expected.length; i++) {
            if (data[off + i] != expected[i]) return false;
        }
        return true;
    }

    private static int readU16LE(byte[] b, int off) {
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8);
    }

    private static int readI16LE(byte[] b, int off) {
        return (short) readU16LE(b, off);
    }

    private static int readI32LE(byte[] b, int off) {
        return (b[off] & 0xFF)
            | ((b[off + 1] & 0xFF) << 8)
            | ((b[off + 2] & 0xFF) << 16)
            | ((b[off + 3] & 0xFF) << 24);
    }

    private static String readFixedAscii(byte[] data, int off, int maxLen) {
        int end = off;
        int limit = Math.min(data.length, off + maxLen);
        while (end < limit && data[end] != 0) end++;
        return new String(data, off, end - off, StandardCharsets.ISO_8859_1);
    }

    private static String readNulString(byte[] data, int off, int limit) {
        if (off < 0 || off >= limit || off >= data.length) return "";
        int cap = Math.min(limit, data.length);
        int end = off;
        while (end < cap && data[end] != 0) end++;
        return new String(data, off, end - off, StandardCharsets.UTF_8);
    }

    private static String stripExtension(String fileName) {
        int dot = fileName.lastIndexOf('.');
        return dot > 0 ? fileName.substring(0, dot) : fileName;
    }
}
