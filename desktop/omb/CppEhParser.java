package omb;

import com.github.icedland.iced.x86.FlowControl;
import com.github.icedland.iced.x86.Instruction;
import com.github.icedland.iced.x86.Mnemonic;
import com.github.icedland.iced.x86.OpKind;
import com.github.icedland.iced.x86.Register;
import com.github.icedland.iced.x86.dec.ByteArrayCodeReader;
import com.github.icedland.iced.x86.dec.Decoder;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * PE32+ x64 MSVC C++ Exception Handling metadata recovery (FH3 {@code __CxxFrameHandler3} and
 * FH4 {@code __CxxFrameHandler4}, plus {@code __GSHandlerCheck_EH} / {@code __GSHandlerCheck_EH4}).
 * Recovers unwind state transitions, try/catch tables with demangled MSVC TypeDescriptors,
 * and mines unwind funclets for member offsets, destructor calls, and base-class VTables.
 */
final class CppEhParser {
    record UnwindAction(int state, int toState, long actionFuncletRva, String actionName,
                        List<String> minedDestructors, List<Long> minedMemberOffsets,
                        List<String> minedBaseVtables) {}
    record TryBlock(int tryLow, int tryHigh, int catchHigh, List<CatchHandler> catches) {}
    record CatchHandler(int adjectives, long typeDescriptorRva, String typeName, int dispCatchObj, long handlerRva) {}
    record FuncEhInfo(long funcRva, int version, int maxState, long handlerRva, List<UnwindAction> unwindMap,
                      List<TryBlock> tryBlocks, Set<Long> baseVtableRvas, List<String> summaryNotes) {}

    private static final int FH3_MAGIC_1 = 0x19930520;
    private static final int FH3_MAGIC_2 = 0x19930521;
    private static final int FH3_MAGIC_3 = 0x19930522;
    private static final int FH3_MAGIC_MASK = 0x1FFFFFFF;

    private static final int UNW_FLAG_EHANDLER = 0x1;
    private static final int UNW_FLAG_UHANDLER = 0x2;
    private static final int UNW_FLAG_CHAININFO = 0x4;

    private static final int MAX_PDATA_ENTRIES = 2_500_000;
    private static final int MAX_SCAN_PDATA_ENTRIES = 200_000;
    private static final int MAX_EH_FUNCTIONS = 50_000;
    private static final int MAX_UNWIND_STATES = 4096;
    private static final int MAX_TRY_BLOCKS = 1024;
    private static final int MAX_CATCH_HANDLERS = 64;
    private static final int MAX_FUNCLET_INSNS = 48;

    private record PdataSpan(int rawOffset, int entryCount) {}
    private record MinedFunclet(List<String> destructors, List<Long> memberOffsets,
                                List<String> baseVtableLabels, Set<Long> baseVtableRvas) {}

    private CppEhParser() {}

    /** Parse C++ EH metadata (FH3 or FH4) for a single function RVA, or return {@code null} if none exists. */
    static FuncEhInfo parseForFunction(Image image, Symbols symbols, List<RttiScanner.VTableInfo> vtables, long funcRva) {
        if (image == null || image.format() != Image.Format.PE || image.bits() != 64 || image.isa() != Image.Isa.X86) return null;
        byte[] data = image.data();
        var buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        PdataSpan pdata = locatePdata(image, buf);
        if (pdata == null) return null;

        long unwindRva = findUnwindRva(buf, pdata, funcRva);
        if (unwindRva <= 0) return null;

        Map<Long, RttiScanner.VTableInfo> vtableIndex = indexVtables(vtables);
        return parseFromUnwindRva(image, buf, symbols, vtableIndex, funcRva, unwindRva, true);
    }

    /** Single-pass bounded scan over PE32+ {@code .pdata} recovering C++ EH metadata for all EH-enabled functions. */
    static Map<Long, FuncEhInfo> scanAll(Image image, Symbols symbols, List<RttiScanner.VTableInfo> vtables) {
        if (image == null || image.format() != Image.Format.PE || image.bits() != 64 || image.isa() != Image.Isa.X86) return Map.of();
        byte[] data = image.data();
        var buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        PdataSpan pdata = locatePdata(image, buf);
        if (pdata == null) return Map.of();

        Map<Long, RttiScanner.VTableInfo> vtableIndex = indexVtables(vtables);
        Map<Long, FuncEhInfo> results = new LinkedHashMap<>();
        int count = Math.min(pdata.entryCount(), MAX_SCAN_PDATA_ENTRIES);
        for (int i = 0; i < count && results.size() < MAX_EH_FUNCTIONS; i++) {
            int off = pdata.rawOffset() + i * 12;
            if (off + 12 > data.length) break;
            long beginRva = u32(buf, off);
            long endRva = u32(buf, off + 4);
            long unwindRva = u32(buf, off + 8);
            if (beginRva == 0 || endRva <= beginRva || unwindRva == 0) continue;
            if (results.containsKey(beginRva)) continue;
            FuncEhInfo info = parseFromUnwindRva(image, buf, symbols, vtableIndex, beginRva, unwindRva, false);
            if (info != null) results.put(beginRva, info);
        }
        return Collections.unmodifiableMap(results);
    }

    /**
     * Format a Hex-Rays 9.0-style collapsible banner and optional expanded {@code __unwind} / {@code __try}
     * state table for pseudocode views.
     */
    static List<String> formatBannerAndDetails(FuncEhInfo info, boolean expanded) {
        if (info == null) return List.of();
        List<String> lines = new ArrayList<>();
        int nonZeroActions = 0;
        int minedDtorCount = 0;
        for (var u : info.unwindMap()) {
            if (u.actionFuncletRva() != 0) nonZeroActions++;
            minedDtorCount += u.minedDestructors().size();
        }
        String verTag = info.version() == 4 ? "FH4" : "FH3";
        String toggle = expanded ? "[-]" : "[+]";
        String banner = "// %s C++ EH (%s): maxState=%d, %d unwind action%s, %d try block%s, %d base vtable%s%s"
            .formatted(
                toggle,
                verTag,
                info.maxState(),
                nonZeroActions, nonZeroActions == 1 ? "" : "s",
                info.tryBlocks().size(), info.tryBlocks().size() == 1 ? "" : "s",
                info.baseVtableRvas().size(), info.baseVtableRvas().size() == 1 ? "" : "s",
                expanded ? "" : "  (expand for __unwind/__try table)"
            );
        lines.add(banner);
        if (!expanded) return List.copyOf(lines);

        lines.add("//   handler=0x%08X  func=0x%08X  minedDtors=%d".formatted(info.handlerRva(), info.funcRva(), minedDtorCount));
        if (!info.summaryNotes().isEmpty()) {
            lines.add("//   notes: " + String.join("; ", info.summaryNotes()));
        }

        if (!info.unwindMap().isEmpty()) {
            lines.add("//   __unwind state table:");
            for (var act : info.unwindMap()) {
                var sb = new StringBuilder();
                sb.append("//     [state ").append(act.state()).append(" -> ").append(act.toState()).append("] ");
                if (act.actionFuncletRva() != 0) {
                    sb.append(act.actionName()).append(" @ 0x%08X".formatted(act.actionFuncletRva()));
                } else {
                    sb.append("<no-op>");
                }
                if (!act.minedDestructors().isEmpty()) {
                    sb.append(" | dtors=").append(String.join(", ", act.minedDestructors()));
                }
                if (!act.minedMemberOffsets().isEmpty()) {
                    sb.append(" | offsets=");
                    for (int k = 0; k < act.minedMemberOffsets().size(); k++) {
                        if (k > 0) sb.append(", ");
                        sb.append(formatSignedHex(act.minedMemberOffsets().get(k)));
                    }
                }
                if (!act.minedBaseVtables().isEmpty()) {
                    sb.append(" | baseVtables=").append(String.join(", ", act.minedBaseVtables()));
                }
                lines.add(sb.toString());
            }
        }

        if (!info.tryBlocks().isEmpty()) {
            lines.add("//   __try / __catch map:");
            for (var tb : info.tryBlocks()) {
                lines.add("//     try [states %d..%d] (catchHigh=%d):".formatted(tb.tryLow(), tb.tryHigh(), tb.catchHigh()));
                for (var ch : tb.catches()) {
                    String catchType = formatCatchType(ch.adjectives(), ch.typeName());
                    String tdPart = ch.typeDescriptorRva() != 0 ? " td=0x%08X".formatted(ch.typeDescriptorRva()) : "";
                    String objPart = ch.dispCatchObj() != 0 ? " catchObj=%s".formatted(formatSignedHex(ch.dispCatchObj())) : "";
                    lines.add("//       catch (%s) -> 0x%08X%s%s".formatted(catchType, ch.handlerRva(), objPart, tdPart));
                }
            }
        }

        if (!info.baseVtableRvas().isEmpty()) {
            var sb = new StringBuilder("//   recovered base VTables:");
            for (long vt : info.baseVtableRvas()) {
                sb.append(" 0x%08X".formatted(vt));
            }
            lines.add(sb.toString());
        }

        return List.copyOf(lines);
    }

    private static PdataSpan locatePdata(Image image, ByteBuffer buf) {
        byte[] data = image.data();
        if (data.length < 64 || buf.getShort(0) != 0x5A4D) return null;
        int pe = buf.getInt(60);
        if (pe < 64 || pe > data.length - 24 || buf.getInt(pe) != 0x4550) return null;
        int opt = pe + 24;
        int optSize = Short.toUnsignedInt(buf.getShort(pe + 20));
        if (opt + 144 > data.length || optSize < 144) return null;
        if (Short.toUnsignedInt(buf.getShort(opt)) != 0x020B) return null;
        long numDirs = u32(buf, opt + 108);
        if (numDirs < 4) return null;
        long pdataRva = u32(buf, opt + 112 + 24);
        long pdataBytes = u32(buf, opt + 112 + 28);
        if (pdataRva == 0 || pdataBytes < 12) return null;

        var sec = image.sectionAt(pdataRva);
        if (sec == null) return null;
        long secDelta = pdataRva - sec.rva();
        long availInSec = sec.rawSize() - secDelta;
        if (availInSec < 12) return null;
        long usableBytes = Math.min(pdataBytes, availInSec);
        int rawOff = image.rawOffset(pdataRva, 12);
        if (rawOff < 0) return null;
        usableBytes = Math.min(usableBytes, data.length - (long) rawOff);
        int entryCount = (int) Math.min(usableBytes / 12L, MAX_PDATA_ENTRIES);
        return entryCount > 0 ? new PdataSpan(rawOff, entryCount) : null;
    }

    private static long findUnwindRva(ByteBuffer buf, PdataSpan pdata, long funcRva) {
        // PE32+ .pdata is normally sorted by BeginAddress; binary search first, then fall back to linear scan.
        int lo = 0, hi = pdata.entryCount() - 1;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            long a = u32(buf, pdata.rawOffset() + mid * 12);
            if (a == funcRva) return u32(buf, pdata.rawOffset() + mid * 12 + 8);
            if (a < funcRva) lo = mid + 1;
            else hi = mid - 1;
        }
        if (pdata.entryCount() <= 8192) {
            for (int i = 0; i < pdata.entryCount(); i++) {
                int off = pdata.rawOffset() + i * 12;
                if (u32(buf, off) == funcRva) return u32(buf, off + 8);
            }
        }
        return -1;
    }

    private static Map<Long, RttiScanner.VTableInfo> indexVtables(List<RttiScanner.VTableInfo> vtables) {
        if (vtables == null || vtables.isEmpty()) return Map.of();
        Map<Long, RttiScanner.VTableInfo> map = new HashMap<>(vtables.size() * 2);
        for (var vt : vtables) {
            if (vt != null) map.putIfAbsent(vt.vtableRva(), vt);
        }
        return map;
    }

    private static FuncEhInfo parseFromUnwindRva(Image image, ByteBuffer buf, Symbols symbols,
                                                 Map<Long, RttiScanner.VTableInfo> vtableIndex,
                                                 long funcRva, long unwindRva, boolean followChain) {
        byte[] data = image.data();
        long curUnwindRva = unwindRva;
        int hops = 0;
        while (hops < 4) {
            // Bit 0 of UnwindData indicates an indirect RUNTIME_FUNCTION pointer in x64 PE ABI.
            if ((curUnwindRva & 1L) != 0) {
                int indOff = image.rawOffset(curUnwindRva & ~1L, 12);
                if (indOff < 0) return null;
                curUnwindRva = u32(buf, indOff + 8);
                hops++;
                continue;
            }
            int uOff = image.rawOffset(curUnwindRva, 4);
            if (uOff < 0 || uOff + 4 > data.length) return null;
            int verFlags = data[uOff] & 0xFF;
            int version = verFlags & 0x7;
            if (version != 1 && version != 2) return null;
            int flags = verFlags >>> 3;
            int codeCount = data[uOff + 2] & 0xFF;
            int alignedCodes = (codeCount + 1) & ~1;
            int trailerOff = uOff + 4 + alignedCodes * 2;

            if ((flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER)) != 0) {
                if (trailerOff + 8 > data.length) return null;
                long handlerRva = u32(buf, trailerOff);
                long handlerDataRva = u32(buf, trailerOff + 4);
                if (handlerRva == 0 || handlerDataRva == 0) return null;
                return parseLanguageHandlerData(image, buf, symbols, vtableIndex, funcRva, handlerRva, handlerDataRva);
            }
            if (followChain && (flags & UNW_FLAG_CHAININFO) != 0) {
                if (trailerOff + 12 > data.length) return null;
                long chainedUnwind = u32(buf, trailerOff + 8);
                if (chainedUnwind == 0 || chainedUnwind == curUnwindRva) return null;
                curUnwindRva = chainedUnwind;
                hops++;
                continue;
            }
            return null;
        }
        return null;
    }

    private static FuncEhInfo parseLanguageHandlerData(Image image, ByteBuffer buf, Symbols symbols,
                                                       Map<Long, RttiScanner.VTableInfo> vtableIndex,
                                                       long funcRva, long handlerRva, long handlerDataRva) {
        String handlerName = resolveHandlerHint(image, buf, symbols, handlerRva);
        String lowerName = handlerName != null ? handlerName.toLowerCase(Locale.ROOT) : "";

        // Explicitly skip C SEH handlers (__C_specific_handler, __GSHandlerCheck_SEH, plain __GSHandlerCheck).
        boolean knownSeh = lowerName.contains("c_specific_handler")
            || lowerName.contains("gshandlercheck_seh")
            || (lowerName.contains("gshandlercheck") && !lowerName.contains("_eh"));
        if (knownSeh) return null;

        boolean knownFh4 = lowerName.contains("cxxframehandler4") || lowerName.contains("gshandlercheck_eh4");
        boolean knownFh3 = lowerName.contains("cxxframehandler3") || lowerName.contains("cxxframehandler")
            && !knownFh4 || (lowerName.contains("gshandlercheck_eh") && !knownFh4);

        // 1. Try FH3 first (unambiguous 29-bit magic 0x19930520..0x19930522).
        if (!knownFh4) {
            FuncEhInfo fh3 = tryParseFh3(image, buf, symbols, vtableIndex, funcRva, handlerRva, handlerDataRva, handlerName);
            if (fh3 != null) return fh3;
        }

        // 2. Try FH4 (either confirmed by handler name or structurally validated on stripped binaries).
        if (!knownFh3) {
            return tryParseFh4(image, buf, symbols, vtableIndex, funcRva, handlerRva, handlerDataRva, handlerName, knownFh4);
        }
        return null;
    }

    private static FuncEhInfo tryParseFh3(Image image, ByteBuffer buf, Symbols symbols,
                                          Map<Long, RttiScanner.VTableInfo> vtableIndex,
                                          long funcRva, long handlerRva, long funcInfoRva, String handlerName) {
        var fiSec = image.sectionAt(funcInfoRva);
        if (fiSec == null || fiSec.executable()) return null;
        int fiOff = image.rawOffset(funcInfoRva, 28);
        if (fiOff < 0) return null;

        int rawMagic = buf.getInt(fiOff);
        int magic = rawMagic & FH3_MAGIC_MASK;
        if (magic != FH3_MAGIC_1 && magic != FH3_MAGIC_2 && magic != FH3_MAGIC_3) return null;

        int maxState = buf.getInt(fiOff + 4);
        long dispUnwindMap = u32(buf, fiOff + 8);
        int nTryBlocks = buf.getInt(fiOff + 12);
        long dispTryBlockMap = u32(buf, fiOff + 16);
        int nIpMapEntries = buf.getInt(fiOff + 20);
        long dispIpToStateMap = u32(buf, fiOff + 24);

        if (maxState < 0 || maxState > MAX_UNWIND_STATES) return null;
        if (nTryBlocks < 0 || nTryBlocks > MAX_TRY_BLOCKS) return null;
        if (nIpMapEntries < 0 || nIpMapEntries > 65536) return null;

        List<String> notes = new ArrayList<>();
        if (handlerName != null && !handlerName.isBlank()) notes.add("handler=" + handlerName);
        String magicTag = switch (magic) {
            case FH3_MAGIC_1 -> "magic=0x19930520 (VC6/FH3)";
            case FH3_MAGIC_2 -> "magic=0x19930521 (VC7/FH3)";
            default -> "magic=0x19930522 (VC8+/FH3)";
        };
        notes.add(magicTag);
        if (nIpMapEntries > 0 && dispIpToStateMap != 0) {
            notes.add("ip2state=" + nIpMapEntries + " @ 0x%08X".formatted(dispIpToStateMap));
        }
        if (magic == FH3_MAGIC_3 && image.rawOffset(funcInfoRva, 40) == fiOff) {
            int ehFlags = buf.getInt(fiOff + 36);
            if ((ehFlags & 0x01) != 0) notes.add("EHs");
            if ((ehFlags & 0x04) != 0) notes.add("noexcept");
        }

        List<UnwindAction> unwindMap = new ArrayList<>(maxState);
        Set<Long> allBaseVtables = new LinkedHashSet<>();

        if (maxState > 0 && dispUnwindMap != 0) {
            int uwBytes = maxState * 8;
            int uwOff = image.rawOffset(dispUnwindMap, uwBytes);
            if (uwOff < 0) return null;
            for (int state = 0; state < maxState; state++) {
                int entryOff = uwOff + state * 8;
                int toState = buf.getInt(entryOff);
                long actionRva = u32(buf, entryOff + 4);
                if (toState < -1 || toState >= maxState) return null;
                if (actionRva != 0 && !isExecutableRva(image, actionRva)) return null;

                String actionName = actionRva != 0 ? resolveFuncName(symbols, actionRva) : "";
                MinedFunclet mined = actionRva != 0
                    ? mineFunclet(image, buf, symbols, vtableIndex, actionRva)
                    : emptyMined();
                allBaseVtables.addAll(mined.baseVtableRvas());
                unwindMap.add(new UnwindAction(
                    state, toState, actionRva, actionName,
                    mined.destructors(), mined.memberOffsets(), mined.baseVtableLabels()
                ));
            }
        }

        List<TryBlock> tryBlocks = new ArrayList<>(nTryBlocks);
        if (nTryBlocks > 0 && dispTryBlockMap != 0) {
            int tbBytes = nTryBlocks * 20;
            int tbOff = image.rawOffset(dispTryBlockMap, tbBytes);
            if (tbOff < 0) return null;
            for (int t = 0; t < nTryBlocks; t++) {
                int eOff = tbOff + t * 20;
                int tryLow = buf.getInt(eOff);
                int tryHigh = buf.getInt(eOff + 4);
                int catchHigh = buf.getInt(eOff + 8);
                int nCatches = buf.getInt(eOff + 12);
                long dispHandlerArray = u32(buf, eOff + 16);
                if (nCatches < 0 || nCatches > MAX_CATCH_HANDLERS) return null;

                List<CatchHandler> catches = new ArrayList<>(nCatches);
                if (nCatches > 0 && dispHandlerArray != 0) {
                    int hOff = image.rawOffset(dispHandlerArray, nCatches * 20);
                    if (hOff < 0) return null;
                    for (int c = 0; c < nCatches; c++) {
                        int cOff = hOff + c * 20;
                        int adjectives = buf.getInt(cOff);
                        long dispType = u32(buf, cOff + 4);
                        int dispCatchObj = buf.getInt(cOff + 8);
                        long dispOfHandler = u32(buf, cOff + 12);
                        String typeName = readTypeDescriptorName(image, dispType, adjectives);
                        catches.add(new CatchHandler(adjectives, dispType, typeName, dispCatchObj, dispOfHandler));
                    }
                }
                tryBlocks.add(new TryBlock(tryLow, tryHigh, catchHigh, List.copyOf(catches)));
            }
        }

        if (!allBaseVtables.isEmpty()) {
            notes.add("recovered " + allBaseVtables.size() + " base vtable(s) from funclets");
        }

        return new FuncEhInfo(
            funcRva, 3, maxState, handlerRva,
            List.copyOf(unwindMap), List.copyOf(tryBlocks),
            Collections.unmodifiableSet(allBaseVtables), List.copyOf(notes)
        );
    }

    private static FuncEhInfo tryParseFh4(Image image, ByteBuffer buf, Symbols symbols,
                                          Map<Long, RttiScanner.VTableInfo> vtableIndex,
                                          long funcRva, long handlerRva, long funcInfoRva,
                                          String handlerName, boolean confirmedFh4) {
        // Reject small integers (e.g., C SEH SCOPE_TABLE.Count == 1..64) when unconfirmed.
        if (!confirmedFh4 && funcInfoRva < 0x1000L) return null;
        var fiSec = image.sectionAt(funcInfoRva);
        if (fiSec == null || fiSec.executable() || !fiSec.readable()) return null;

        ByteCursor cur = cursorAt(image, funcInfoRva, 64);
        if (cur == null || !cur.has(1)) return null;
        int hdr = cur.readU8();
        if ((hdr & 0x80) != 0) return null; // Reserved bit 7 must be zero in FH4 FuncInfoHeader.

        boolean isCatchFunclet = (hdr & 0x01) != 0;
        boolean isSeparated = (hdr & 0x02) != 0;
        boolean hasBbt = (hdr & 0x04) != 0;
        boolean hasUnwindMap = (hdr & 0x08) != 0;
        boolean hasTryBlockMap = (hdr & 0x10) != 0;
        boolean isEHs = (hdr & 0x20) != 0;
        boolean isNoExcept = (hdr & 0x40) != 0;

        // On stripped binaries without handler symbols, require at least an UnwindMap or TryBlockMap to validate structure.
        if (!confirmedFh4 && !hasUnwindMap && !hasTryBlockMap) return null;

        if (hasBbt && cur.readUnsigned() < 0) return null;
        long dispUnwindMap = 0;
        if (hasUnwindMap) {
            dispUnwindMap = cur.readU32();
            if (dispUnwindMap <= 0) return null;
        }
        long dispTryBlockMap = 0;
        if (hasTryBlockMap) {
            dispTryBlockMap = cur.readU32();
            if (dispTryBlockMap <= 0) return null;
        }
        long dispIpToStateMap = cur.readU32();
        if (dispIpToStateMap < 0) return null;
        if (dispIpToStateMap != 0) {
            var ipSec = image.sectionAt(dispIpToStateMap);
            if (ipSec == null || ipSec.executable() || !ipSec.readable()) return null;
        }
        if (isCatchFunclet && cur.readUnsigned() < 0) return null;

        List<String> notes = new ArrayList<>();
        if (handlerName != null && !handlerName.isBlank()) notes.add("handler=" + handlerName);
        notes.add("FH4 hdr=0x%02X".formatted(hdr));
        if (isCatchFunclet) notes.add("catchFunclet");
        if (isSeparated) notes.add("separatedIP2State");
        if (isEHs) notes.add("EHs");
        if (isNoExcept) notes.add("noexcept");
        if (dispIpToStateMap != 0) notes.add("ip2state @ 0x%08X".formatted(dispIpToStateMap));

        int maxState = 0;
        List<UnwindAction> unwindMap = new ArrayList<>();
        Set<Long> allBaseVtables = new LinkedHashSet<>();

        if (hasUnwindMap) {
            ByteCursor uCur = cursorToSectionEnd(image, dispUnwindMap);
            if (uCur == null) return null;
            long numEntriesLong = uCur.readUnsigned();
            if (numEntriesLong <= 0 || numEntriesLong > MAX_UNWIND_STATES) return null;
            maxState = (int) numEntriesLong;

            int entriesStart = uCur.pos;
            Map<Integer, Integer> offsetToState = new HashMap<>(maxState * 2);

            for (int state = 0; state < maxState; state++) {
                int relStart = uCur.pos - entriesStart;
                offsetToState.put(relStart, state);

                long nextAndType = uCur.readUnsigned();
                if (nextAndType < 0) return null;
                int type = (int) (nextAndType & 0x3L);
                long nextByteDelta = nextAndType >>> 2;

                int toState;
                if (nextByteDelta == 0) {
                    toState = -1;
                } else {
                    if (nextByteDelta > relStart) return null;
                    Integer targetState = offsetToState.get(relStart - (int) nextByteDelta);
                    if (targetState == null) return null;
                    toState = targetState;
                }

                long actionRva = 0;
                long directObjOffset = -1;
                switch (type) {
                    case 0 -> { /* NoUW: no unwind action */ }
                    case 1, 2 -> {
                        // 1 = DtorWithObj, 2 = DtorWithPtrToObj
                        actionRva = uCur.readU32();
                        if (actionRva < 0) return null;
                        long obj = uCur.readUnsigned();
                        if (obj < 0) return null;
                        directObjOffset = obj;
                    }
                    case 3 -> {
                        // 3 = RVA funclet (generic unwind funclet)
                        actionRva = uCur.readU32();
                        if (actionRva < 0) return null;
                    }
                    default -> { return null; }
                }

                if (actionRva != 0 && !isExecutableRva(image, actionRva)) return null;

                String actionName = actionRva != 0 ? resolveFuncName(symbols, actionRva) : "";
                List<String> dtors = new ArrayList<>();
                List<Long> offsets = new ArrayList<>();
                List<String> vtableLabels = new ArrayList<>();

                if ((type == 1 || type == 2) && actionRva != 0) {
                    String tag = type == 2 ? (actionName + "(*obj)") : actionName;
                    addUnique(dtors, tag);
                    if (directObjOffset >= 0) addUnique(offsets, directObjOffset);
                }
                if (actionRva != 0) {
                    MinedFunclet mined = mineFunclet(image, buf, symbols, vtableIndex, actionRva);
                    for (String d : mined.destructors()) addUnique(dtors, d);
                    for (Long mo : mined.memberOffsets()) addUnique(offsets, mo);
                    for (String vl : mined.baseVtableLabels()) addUnique(vtableLabels, vl);
                    allBaseVtables.addAll(mined.baseVtableRvas());
                }

                unwindMap.add(new UnwindAction(
                    state, toState, actionRva, actionName,
                    List.copyOf(dtors), List.copyOf(offsets), List.copyOf(vtableLabels)
                ));
            }
        }

        List<TryBlock> tryBlocks = new ArrayList<>();
        if (hasTryBlockMap) {
            ByteCursor tCur = cursorToSectionEnd(image, dispTryBlockMap);
            if (tCur == null) return null;
            long numTryLong = tCur.readUnsigned();
            if (numTryLong <= 0 || numTryLong > MAX_TRY_BLOCKS) return null;
            int numTry = (int) numTryLong;

            for (int t = 0; t < numTry; t++) {
                long tryLowL = tCur.readUnsigned();
                long tryHighL = tCur.readUnsigned();
                long catchHighL = tCur.readUnsigned();
                long dispHandlerArray = tCur.readU32();
                if (tryLowL < 0 || tryHighL < 0 || catchHighL < 0 || dispHandlerArray <= 0) return null;
                if (tryLowL > tryHighL || catchHighL < tryHighL || tryHighL > MAX_UNWIND_STATES) return null;

                ByteCursor hCur = cursorToSectionEnd(image, dispHandlerArray);
                if (hCur == null) return null;
                long numHandlersLong = hCur.readUnsigned();
                if (numHandlersLong <= 0 || numHandlersLong > MAX_CATCH_HANDLERS) return null;
                int numHandlers = (int) numHandlersLong;

                List<CatchHandler> catches = new ArrayList<>(numHandlers);
                for (int c = 0; c < numHandlers; c++) {
                    if (!hCur.has(1)) return null;
                    int hHdr = hCur.readU8();
                    int contCount = (hHdr >>> 5) & 0x03;
                    if (contCount == 3) return null; // Invalid FH4 HandlerTypeHeader contAddr value.

                    int adjectives = 0;
                    if ((hHdr & 0x01) != 0) {
                        long adj = hCur.readUnsigned();
                        if (adj < 0) return null;
                        adjectives = (int) adj;
                    }
                    long dispType = 0;
                    if ((hHdr & 0x02) != 0) {
                        dispType = hCur.readU32();
                        if (dispType < 0) return null;
                        if (dispType != 0 && image.rawOffset(dispType, 16) < 0) return null;
                    }
                    int dispCatchObj = 0;
                    if ((hHdr & 0x04) != 0) {
                        long obj = hCur.readUnsigned();
                        if (obj < 0) return null;
                        dispCatchObj = (int) obj;
                    }
                    long dispOfHandler = 0;
                    if ((hHdr & 0x08) != 0) {
                        dispOfHandler = hCur.readU32();
                        if (dispOfHandler <= 0 || !isExecutableRva(image, dispOfHandler)) return null;
                    }
                    boolean contIsRva = (hHdr & 0x10) != 0;
                    for (int k = 0; k < contCount; k++) {
                        long cont = contIsRva ? hCur.readU32() : hCur.readUnsigned();
                        if (cont < 0) return null;
                    }

                    String typeName = readTypeDescriptorName(image, dispType, adjectives);
                    catches.add(new CatchHandler(adjectives, dispType, typeName, dispCatchObj, dispOfHandler));
                }
                tryBlocks.add(new TryBlock((int) tryLowL, (int) tryHighL, (int) catchHighL, List.copyOf(catches)));
            }
        }

        if (!allBaseVtables.isEmpty()) {
            notes.add("recovered " + allBaseVtables.size() + " base vtable(s) from funclets");
        }

        return new FuncEhInfo(
            funcRva, 4, maxState, handlerRva,
            List.copyOf(unwindMap), List.copyOf(tryBlocks),
            Collections.unmodifiableSet(allBaseVtables), List.copyOf(notes)
        );
    }

    /**
     * Mine up to 48 x64 instructions inside an unwind funclet for:
     * 1) member/stack offsets (`lea reg, [rcx/rdx/rbp + disp]`, `add rcx, imm`) feeding `call`/`jmp`
     * 2) called/tail-jumped destructors
     * 3) base-class VTable pointers (`lea reg, [rip + vtableRva]; mov [rcx/reg], reg`)
     */
    private static MinedFunclet mineFunclet(Image image, ByteBuffer buf, Symbols symbols,
                                            Map<Long, RttiScanner.VTableInfo> vtableIndex,
                                            long funcletRva) {
        var sec = image.sectionAt(funcletRva);
        if (sec == null || !sec.executable()) return emptyMined();
        int rawStart = image.rawOffset(funcletRva, 1);
        if (rawStart < 0) return emptyMined();
        int secEndRaw = Math.min(image.data().length, sec.rawOffset() + sec.mappedSize());
        int maxBytes = Math.min(MAX_FUNCLET_INSNS * 15, secEndRaw - rawStart);
        if (maxBytes <= 0) return emptyMined();

        byte[] data = image.data();
        var reader = new ByteArrayCodeReader(data, rawStart, maxBytes);
        var decoder = new Decoder(64, reader, image.base() + funcletRva);

        List<String> destructors = new ArrayList<>();
        List<Long> memberOffsets = new ArrayList<>();
        List<String> baseVtableLabels = new ArrayList<>();
        Set<Long> baseVtableRvas = new LinkedHashSet<>();

        // Lightweight symbolic register state across the funclet basic block.
        Map<Integer, Long> regMemberOff = new HashMap<>();
        Set<Integer> regTracksObj = new HashSet<>();
        regTracksObj.add(Register.RCX);
        regTracksObj.add(Register.RDX);
        regTracksObj.add(Register.RBP);
        Map<Integer, Long> regRipRva = new HashMap<>();
        Long lastPreparedOffset = null;

        int pos = 0;
        for (int i = 0; i < MAX_FUNCLET_INSNS && pos < maxBytes; i++) {
            if ((data[rawStart + pos] & 0xFF) == 0xCC) break;
            Instruction ins = decoder.decode();
            int len = ins.getLength();
            if (ins.isInvalid() || len <= 0 || pos + len > maxBytes) break;
            pos += len;

            int mn = ins.getMnemonic();
            int fc = ins.getFlowControl();

            // 1. Track `lea reg, [rip + disp]` (vtable / global) and `lea reg, [rcx/rdx/rbp + disp]` (member/local offset).
            if (mn == Mnemonic.LEA && ins.getOpCount() == 2 && ins.getOp0Kind() == OpKind.REGISTER) {
                int dst = canonicalReg64(ins.getOp0Register());
                if (ins.isIPRelativeMemoryOperand()) {
                    long targetRva = ins.ipRelativeMemoryAddress() - image.base();
                    regRipRva.put(dst, targetRva);
                    regMemberOff.remove(dst);
                } else {
                    regRipRva.remove(dst);
                    int base = canonicalReg64(ins.getMemoryBase());
                    if (base != Register.NONE && ins.getMemoryIndex() == Register.NONE
                            && (base == Register.RCX || base == Register.RDX || base == Register.RBP
                                || regTracksObj.contains(base))) {
                        long disp = ins.getMemoryDisplacement64();
                        long baseAcc = regMemberOff.getOrDefault(base, 0L);
                        long totalOff = baseAcc + disp;
                        regTracksObj.add(dst);
                        regMemberOff.put(dst, totalOff);
                        if (totalOff != 0L) lastPreparedOffset = totalOff;
                    } else {
                        regMemberOff.remove(dst);
                    }
                }
                continue;
            }

            // 2. Track `add reg, imm` / `sub reg, imm` (e.g. `add rcx, 0x20` before tail-calling member destructor).
            if ((mn == Mnemonic.ADD || mn == Mnemonic.SUB) && ins.getOpCount() == 2
                    && ins.getOp0Kind() == OpKind.REGISTER && isImmediate(ins.getOp1Kind())) {
                int dst = canonicalReg64(ins.getOp0Register());
                regRipRva.remove(dst);
                if (dst == Register.RCX || regTracksObj.contains(dst)) {
                    long imm = ins.getImmediate(1);
                    long delta = (mn == Mnemonic.SUB) ? -imm : imm;
                    long nextOff = regMemberOff.getOrDefault(dst, 0L) + delta;
                    regTracksObj.add(dst);
                    regMemberOff.put(dst, nextOff);
                    if (nextOff != 0L) lastPreparedOffset = nextOff;
                }
                continue;
            }

            // 3. Track `mov` register propagation, `[rdx/rbp/rcx+disp]` loads, and vtable stores `mov [rcx/reg], reg`.
            if (mn == Mnemonic.MOV && ins.getOpCount() == 2) {
                int k0 = ins.getOp0Kind();
                int k1 = ins.getOp1Kind();
                if (k0 == OpKind.REGISTER && k1 == OpKind.REGISTER) {
                    int dst = canonicalReg64(ins.getOp0Register());
                    int src = canonicalReg64(ins.getOp1Register());
                    propagateReg(dst, src, regRipRva, regMemberOff, regTracksObj);
                    if (dst == Register.RCX && regMemberOff.containsKey(dst) && regMemberOff.get(dst) != 0L) {
                        lastPreparedOffset = regMemberOff.get(dst);
                    }
                    continue;
                }
                if (k0 == OpKind.REGISTER && k1 == OpKind.MEMORY) {
                    int dst = canonicalReg64(ins.getOp0Register());
                    regRipRva.remove(dst);
                    int base = canonicalReg64(ins.getMemoryBase());
                    long disp = ins.getMemoryDisplacement64();
                    if (ins.isIPRelativeMemoryOperand()) {
                        regMemberOff.remove(dst);
                    } else if (base == Register.RDX || base == Register.RBP) {
                        // Loading `this` or local pointer from EstablisherFrame: track as object base (offset 0).
                        regTracksObj.add(dst);
                        regMemberOff.put(dst, 0L);
                    } else if (base == Register.RCX || regTracksObj.contains(base)) {
                        regTracksObj.add(dst);
                        long totalOff = regMemberOff.getOrDefault(base, 0L) + disp;
                        regMemberOff.put(dst, totalOff);
                        if (totalOff != 0L) lastPreparedOffset = totalOff;
                    } else {
                        regMemberOff.remove(dst);
                    }
                    continue;
                }
                if (k0 == OpKind.MEMORY && k1 == OpKind.REGISTER) {
                    int src = canonicalReg64(ins.getOp1Register());
                    Long candRva = regRipRva.get(src);
                    if (candRva != null) {
                        int memBase = canonicalReg64(ins.getMemoryBase());
                        boolean isStackSpill = memBase == Register.RSP;
                        RttiScanner.VTableInfo known = vtableIndex.get(candRva);
                        if (known != null) {
                            baseVtableRvas.add(candRva);
                            addUnique(baseVtableLabels, known.className() + " @ 0x%08X".formatted(candRva));
                        } else if (!isStackSpill && looksLikeVtablePointerArray(image, buf, symbols, candRva)) {
                            baseVtableRvas.add(candRva);
                            String label = resolveVtableLabel(image, buf, symbols, candRva);
                            addUnique(baseVtableLabels, label);
                        }
                    }
                    continue;
                }
            }

            // 4. Detect direct/indirect `call` or tail-call `jmp` to destructors.
            if (fc == FlowControl.CALL || fc == FlowControl.INDIRECT_CALL
                    || fc == FlowControl.UNCONDITIONAL_BRANCH || fc == FlowControl.INDIRECT_BRANCH) {
                String targetLabel = resolveCallOrJumpTarget(image, symbols, ins, regRipRva);
                if (targetLabel != null) {
                    addUnique(destructors, targetLabel);
                    Long rcxOff = regMemberOff.get(Register.RCX);
                    if (rcxOff != null && rcxOff != 0L) {
                        addUnique(memberOffsets, rcxOff);
                    } else if (lastPreparedOffset != null && lastPreparedOffset != 0L) {
                        addUnique(memberOffsets, lastPreparedOffset);
                    }
                }
                if (fc == FlowControl.UNCONDITIONAL_BRANCH || fc == FlowControl.INDIRECT_BRANCH) {
                    break;
                }
                // After a call, volatile registers (RAX/RCX/RDX) are clobbered.
                regRipRva.remove(Register.RAX);
                regRipRva.remove(Register.RCX);
                regRipRva.remove(Register.RDX);
                regMemberOff.remove(Register.RCX);
                lastPreparedOffset = null;
                continue;
            }

            if (fc == FlowControl.RETURN || fc == FlowControl.EXCEPTION || fc == FlowControl.INTERRUPT) {
                break;
            }

            // Clear tracked RIP-relative value if destination register is overwritten by another instruction.
            if (ins.getOpCount() >= 1 && ins.getOp0Kind() == OpKind.REGISTER) {
                int dst = canonicalReg64(ins.getOp0Register());
                if (mn != Mnemonic.CMP && mn != Mnemonic.TEST) {
                    regRipRva.remove(dst);
                }
            }
        }

        return new MinedFunclet(
            List.copyOf(destructors),
            List.copyOf(memberOffsets),
            List.copyOf(baseVtableLabels),
            Collections.unmodifiableSet(baseVtableRvas)
        );
    }

    private static void propagateReg(int dst, int src, Map<Integer, Long> regRipRva,
                                     Map<Integer, Long> regMemberOff, Set<Integer> regTracksObj) {
        Long rip = regRipRva.get(src);
        if (rip != null) regRipRva.put(dst, rip);
        else regRipRva.remove(dst);

        Long off = regMemberOff.get(src);
        if (off != null) regMemberOff.put(dst, off);
        else regMemberOff.remove(dst);

        if (regTracksObj.contains(src)) regTracksObj.add(dst);
        else regTracksObj.remove(dst);
    }

    private static String resolveCallOrJumpTarget(Image image, Symbols symbols, Instruction ins,
                                                  Map<Integer, Long> regRipRva) {
        int op0 = ins.getOp0Kind();
        if (op0 == OpKind.NEAR_BRANCH64 || op0 == OpKind.NEAR_BRANCH32 || op0 == OpKind.NEAR_BRANCH16) {
            long targetRva = ins.getNearBranchTarget() - image.base();
            if (targetRva <= 0 || !isExecutableRva(image, targetRva)) return null;
            return resolveFuncName(symbols, targetRva);
        }
        if (op0 == OpKind.MEMORY && ins.isIPRelativeMemoryOperand()) {
            long slotRva = ins.ipRelativeMemoryAddress() - image.base();
            if (slotRva <= 0) return null;
            if (symbols != null) {
                String imp = symbols.pe.imports.get(slotRva);
                if (imp != null) return Demangler.demangle(imp);
                return symbols.name(slotRva);
            }
            return "sub_%08X".formatted(slotRva);
        }
        if (op0 == OpKind.REGISTER) {
            int reg = canonicalReg64(ins.getOp0Register());
            Long rva = regRipRva.get(reg);
            if (rva != null && rva > 0 && isExecutableRva(image, rva)) {
                return resolveFuncName(symbols, rva);
            }
        }
        return null;
    }

    private static boolean looksLikeVtablePointerArray(Image image, ByteBuffer buf, Symbols symbols, long rva) {
        var sec = image.sectionAt(rva);
        if (sec == null || sec.executable() || !sec.readable()) return false;
        int off = image.rawOffset(rva, 8);
        if (off < 0) return false;
        long base = image.base();

        // Verify at least 1 consecutive valid code pointer in `.rdata`.
        int validPtrs = 0;
        for (int i = 0; i < 4; i++) {
            int pOff = image.rawOffset(rva + i * 8L, 8);
            if (pOff < 0) break;
            long fnVa = buf.getLong(pOff);
            if (fnVa <= base) break;
            long fnRva = fnVa - base;
            boolean ok = symbols != null ? symbols.isFunction(fnRva) : isExecutableRva(image, fnRva);
            if (!ok) break;
            validPtrs++;
        }
        return validPtrs >= 1;
    }

    private static String resolveVtableLabel(Image image, ByteBuffer buf, Symbols symbols, long vtableRva) {
        int metaOff = image.rawOffset(vtableRva - 8, 8);
        if (metaOff >= 0) {
            long metaVa = buf.getLong(metaOff);
            if (metaVa > image.base()) {
                long colRva = metaVa - image.base();
                int colOff = image.rawOffset(colRva, 24);
                if (colOff >= 0 && buf.getInt(colOff) == 1 && u32(buf, colOff + 20) == colRva) {
                    long tdRva = u32(buf, colOff + 12);
                    String cls = readTypeDescriptorName(image, tdRva, 0);
                    if (cls != null && !cls.isEmpty() && !cls.equals("...") && !cls.startsWith("type_")) {
                        return cls + " @ 0x%08X".formatted(vtableRva);
                    }
                }
            }
        }
        if (symbols != null) {
            String sym = symbols.name(vtableRva);
            if (sym != null && !sym.startsWith("g_") && !sym.startsWith("loc_")) {
                return Demangler.demangle(sym) + " @ 0x%08X".formatted(vtableRva);
            }
        }
        return "vtable_%08X".formatted(vtableRva);
    }

    private static String resolveHandlerHint(Image image, ByteBuffer buf, Symbols symbols, long handlerRva) {
        if (symbols == null) return null;
        String direct = symbols.name(handlerRva);
        if (direct != null && !direct.startsWith("sub_") && !direct.startsWith("loc_") && !direct.startsWith("gap_")) {
            return direct;
        }
        // Check 6-byte IAT thunk `FF 25 disp32` -> imported handler name.
        int off = image.rawOffset(handlerRva, 6);
        if (off >= 0) {
            byte[] data = image.data();
            if ((data[off] & 0xFF) == 0xFF && (data[off + 1] & 0xFF) == 0x25) {
                int disp = buf.getInt(off + 2);
                long slotRva = handlerRva + 6 + disp;
                String imp = symbols.pe.imports.get(slotRva);
                if (imp != null) return imp;
            }
        }
        return direct;
    }

    private static String resolveFuncName(Symbols symbols, long rva) {
        if (symbols == null) return "sub_%08X".formatted(rva);
        String name = symbols.name(rva);
        return (name != null && !name.isBlank()) ? name : "sub_%08X".formatted(rva);
    }

    private static boolean isExecutableRva(Image image, long rva) {
        if (rva <= 0) return false;
        var sec = image.sectionAt(rva);
        return sec != null && sec.executable() && image.rawOffset(rva, 1) >= 0;
    }

    /** Decode MSVC x64 {@code TypeDescriptor.name} (offset +16) into a readable C++ type name. */
    private static String readTypeDescriptorName(Image image, long tdRva, int adjectives) {
        if (tdRva == 0) return "...";
        int off = image.rawOffset(tdRva + 16, 2);
        if (off < 0) return (adjectives & 0x40) != 0 ? "..." : "type_%08X".formatted(tdRva);
        byte[] data = image.data();
        int end = off;
        int max = Math.min(data.length, off + 256);
        while (end < max && data[end] != 0) end++;
        if (end <= off) return (adjectives & 0x40) != 0 ? "..." : "type_%08X".formatted(tdRva);
        String raw = new String(data, off, end - off, StandardCharsets.US_ASCII);
        return demangleMsvcTypeDescriptor(raw);
    }

    private static String demangleMsvcTypeDescriptor(String raw) {
        if (raw == null || raw.isEmpty()) return "...";
        String s = raw.startsWith(".") ? raw.substring(1) : raw;
        if (s.isEmpty()) return raw;

        boolean isPtr = false;
        boolean isConstPtrTarget = false;
        if (s.startsWith("PEAV") || s.startsWith("PEAU") || s.startsWith("PEAW4") || s.startsWith("PEAT")) {
            isPtr = true;
            s = "?" + s.substring(2);
        } else if (s.startsWith("PEBV") || s.startsWith("PEBU") || s.startsWith("PEBW4") || s.startsWith("PEBT")) {
            isPtr = true;
            isConstPtrTarget = true;
            s = "?" + s.substring(2);
        } else if (s.startsWith("PAV") || s.startsWith("PAU")) {
            isPtr = true;
            s = "?" + s.substring(1);
        } else if (s.startsWith("PBV") || s.startsWith("PBU")) {
            isPtr = true;
            isConstPtrTarget = true;
            s = "?" + s.substring(1);
        }

        // Standard MSVC class/struct/union/enum prefixes: ?AV, ?AU, ?AT, ?AW4, ?BV, ?BU
        String body = null;
        if (s.startsWith("?AV") || s.startsWith("?AU") || s.startsWith("?AT")
                || s.startsWith("?BV") || s.startsWith("?BU")) {
            body = s.substring(3);
        } else if (s.startsWith("?AW4") || s.startsWith("?BW4")) {
            body = s.substring(4);
        }

        if (body != null) {
            String name = parseMsvcQualifiedName(body);
            if (!name.isEmpty()) {
                if (isPtr) return (isConstPtrTarget ? "const " : "") + name + "*";
                return name;
            }
        }

        // Common primitive & pointer TypeDescriptor codes.
        return switch (s) {
            case "H" -> "int";
            case "I" -> "unsigned int";
            case "D" -> "char";
            case "E" -> "unsigned char";
            case "F" -> "short";
            case "G" -> "unsigned short";
            case "J" -> "long";
            case "K" -> "unsigned long";
            case "_J" -> "int64_t";
            case "_K" -> "uint64_t";
            case "M" -> "float";
            case "N" -> "double";
            case "_N" -> "bool";
            case "X" -> "void";
            case "PEAD", "PAD" -> "char*";
            case "PEBD", "PBD" -> "const char*";
            case "PEAX", "PAX" -> "void*";
            case "PEBX", "PBX" -> "const void*";
            case "PEA_W", "PA_W" -> "wchar_t*";
            case "PEB_W", "PB_W" -> "const wchar_t*";
            default -> raw;
        };
    }

    private static String parseMsvcQualifiedName(String body) {
        List<String> parts = new ArrayList<>();
        int i = 0;
        while (i < body.length()) {
            if (body.charAt(i) == '@') break;
            if (body.startsWith("?$", i)) {
                int nameStart = i + 2;
                int at = body.indexOf('@', nameStart);
                if (at < 0) break;
                String tmpl = body.substring(nameStart, at);
                if (!tmpl.isEmpty()) parts.add(tmpl);
                i = skipMsvcTemplateArgs(body, at + 1, 0);
                continue;
            }
            int at = body.indexOf('@', i);
            if (at < 0) {
                String tail = body.substring(i);
                if (!tail.isEmpty()) parts.add(tail);
                break;
            }
            String seg = body.substring(i, at);
            if (!seg.isEmpty()) parts.add(seg);
            i = at + 1;
        }
        if (parts.isEmpty()) return "";
        Collections.reverse(parts);
        return String.join("::", parts);
    }

    private static int skipMsvcTemplateArgs(String s, int pos, int depth) {
        if (depth > 16) return s.length();
        int p = pos;
        while (p < s.length()) {
            char c = s.charAt(p);
            if (c == '@') return p + 1;
            if (s.startsWith("?$", p)) {
                int at = s.indexOf('@', p + 2);
                if (at < 0) return s.length();
                p = skipMsvcTemplateArgs(s, at + 1, depth + 1);
                p = skipMsvcScopes(s, p, depth + 1);
                continue;
            }
            if ((c == 'V' || c == 'U' || c == 'T') && p + 1 < s.length()) {
                if (s.startsWith("?$", p + 1)) {
                    p++;
                    continue;
                }
                p = skipMsvcScopes(s, p + 1, depth + 1);
                continue;
            }
            if (c == 'W' && p + 2 < s.length() && s.charAt(p + 1) >= '0' && s.charAt(p + 1) <= '7') {
                p = skipMsvcScopes(s, p + 2, depth + 1);
                continue;
            }
            p++;
        }
        return p;
    }

    private static int skipMsvcScopes(String s, int pos, int depth) {
        if (depth > 16) return s.length();
        int p = pos;
        while (p < s.length()) {
            char c = s.charAt(p);
            if (c == '@') return p + 1;
            if (c >= '0' && c <= '9') {
                p++;
                continue;
            }
            if (s.startsWith("?$", p)) {
                int at = s.indexOf('@', p + 2);
                if (at < 0) return s.length();
                p = skipMsvcTemplateArgs(s, at + 1, depth + 1);
                continue;
            }
            int at = s.indexOf('@', p);
            if (at < 0) return s.length();
            p = at + 1;
        }
        return p;
    }

    private static String formatCatchType(int adjectives, String typeName) {
        if ("...".equals(typeName)) return "...";
        var sb = new StringBuilder();
        if ((adjectives & 0x01) != 0 && !typeName.startsWith("const ")) sb.append("const ");
        if ((adjectives & 0x02) != 0) sb.append("volatile ");
        sb.append(typeName);
        if ((adjectives & 0x08) != 0 && !typeName.endsWith("&")) sb.append("&");
        return sb.toString();
    }

    private static String formatSignedHex(long v) {
        return v < 0 ? "-0x%X".formatted(-v) : "+0x%X".formatted(v);
    }

    private static MinedFunclet emptyMined() {
        return new MinedFunclet(List.of(), List.of(), List.of(), Set.of());
    }

    private static <T> void addUnique(List<T> list, T item) {
        if (item != null && !list.contains(item)) list.add(item);
    }

    private static boolean isImmediate(int opKind) {
        return opKind == OpKind.IMMEDIATE8
            || opKind == OpKind.IMMEDIATE16
            || opKind == OpKind.IMMEDIATE32
            || opKind == OpKind.IMMEDIATE64
            || opKind == OpKind.IMMEDIATE8TO16
            || opKind == OpKind.IMMEDIATE8TO32
            || opKind == OpKind.IMMEDIATE8TO64
            || opKind == OpKind.IMMEDIATE32TO64;
    }

    private static int canonicalReg64(int reg) {
        return switch (reg) {
            case Register.AL, Register.AH, Register.AX, Register.EAX, Register.RAX -> Register.RAX;
            case Register.BL, Register.BH, Register.BX, Register.EBX, Register.RBX -> Register.RBX;
            case Register.CL, Register.CH, Register.CX, Register.ECX, Register.RCX -> Register.RCX;
            case Register.DL, Register.DH, Register.DX, Register.EDX, Register.RDX -> Register.RDX;
            case Register.SIL, Register.SI, Register.ESI, Register.RSI -> Register.RSI;
            case Register.DIL, Register.DI, Register.EDI, Register.RDI -> Register.RDI;
            case Register.BPL, Register.BP, Register.EBP, Register.RBP -> Register.RBP;
            case Register.SPL, Register.SP, Register.ESP, Register.RSP -> Register.RSP;
            case Register.R8L, Register.R8W, Register.R8D, Register.R8 -> Register.R8;
            case Register.R9L, Register.R9W, Register.R9D, Register.R9 -> Register.R9;
            case Register.R10L, Register.R10W, Register.R10D, Register.R10 -> Register.R10;
            case Register.R11L, Register.R11W, Register.R11D, Register.R11 -> Register.R11;
            case Register.R12L, Register.R12W, Register.R12D, Register.R12 -> Register.R12;
            case Register.R13L, Register.R13W, Register.R13D, Register.R13 -> Register.R13;
            case Register.R14L, Register.R14W, Register.R14D, Register.R14 -> Register.R14;
            case Register.R15L, Register.R15W, Register.R15D, Register.R15 -> Register.R15;
            default -> reg;
        };
    }

    private static long u32(ByteBuffer buf, int off) {
        return Integer.toUnsignedLong(buf.getInt(off));
    }

    private static ByteCursor cursorAt(Image image, long rva, int maxSpan) {
        var sec = image.sectionAt(rva);
        if (sec == null) return null;
        int start = image.rawOffset(rva, 1);
        if (start < 0) return null;
        int secEnd = Math.min(image.data().length, sec.rawOffset() + sec.rawSize());
        int end = Math.min(secEnd, start + maxSpan);
        return end > start ? new ByteCursor(image.data(), start, end) : null;
    }

    private static ByteCursor cursorToSectionEnd(Image image, long rva) {
        var sec = image.sectionAt(rva);
        if (sec == null || sec.executable() || !sec.readable()) return null;
        int start = image.rawOffset(rva, 1);
        if (start < 0) return null;
        int end = Math.min(image.data().length, sec.rawOffset() + sec.rawSize());
        return end > start ? new ByteCursor(image.data(), start, end) : null;
    }

    /** Bounded cursor implementing MSVC FH4 {@code ReadUnsigned} (1-to-5 byte tag-encoded uint32) and {@code ReadInt}. */
    private static final class ByteCursor {
        final byte[] data;
        int pos;
        final int end;

        ByteCursor(byte[] data, int pos, int end) {
            this.data = data;
            this.pos = pos;
            this.end = end;
        }

        boolean has(int n) {
            return n >= 0 && pos <= end - n;
        }

        int readU8() {
            if (!has(1)) return -1;
            return data[pos++] & 0xFF;
        }

        long readU32() {
            if (!has(4)) return -1L;
            long v = (data[pos] & 0xFFL)
                | ((data[pos + 1] & 0xFFL) << 8)
                | ((data[pos + 2] & 0xFFL) << 16)
                | ((data[pos + 3] & 0xFFL) << 24);
            pos += 4;
            return v;
        }

        /**
         * MSVC {@code FH4::ReadUnsigned}:
         * low-bit tag {@code 0} -> 1B {@code v >>> 1}, {@code 01} -> 2B {@code v >>> 2},
         * {@code 011} -> 3B {@code v >>> 3}, {@code 0111} -> 4B {@code v >>> 4},
         * {@code 1111} -> 5B (next 4 bytes as uint32).
         */
        long readUnsigned() {
            if (!has(1)) return -1L;
            int b0 = data[pos] & 0xFF;
            if ((b0 & 0x01) == 0) {
                pos += 1;
                return b0 >>> 1;
            }
            if ((b0 & 0x03) == 0x01) {
                if (!has(2)) return -1L;
                int v = b0 | ((data[pos + 1] & 0xFF) << 8);
                pos += 2;
                return v >>> 2;
            }
            if ((b0 & 0x07) == 0x03) {
                if (!has(3)) return -1L;
                int v = b0 | ((data[pos + 1] & 0xFF) << 8) | ((data[pos + 2] & 0xFF) << 16);
                pos += 3;
                return v >>> 3;
            }
            if ((b0 & 0x0F) == 0x07) {
                if (!has(4)) return -1L;
                int v = b0
                    | ((data[pos + 1] & 0xFF) << 8)
                    | ((data[pos + 2] & 0xFF) << 16)
                    | ((data[pos + 3] & 0xFF) << 24);
                pos += 4;
                return Integer.toUnsignedLong(v >>> 4);
            }
            // Tag 0b1111: 5 bytes total; payload is the next 4 bytes as little-endian uint32.
            if (!has(5)) return -1L;
            pos += 1;
            return readU32();
        }
    }
}
