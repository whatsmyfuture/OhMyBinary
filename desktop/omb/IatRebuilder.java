package omb;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Built-in Scylla-style PE64 Import Address Table (IAT) Rebuilder:
 *  - Builds VA -> (dllName, funcName) reverse map from live process loaded modules (or supplied map)
 *  - Scans dumped PE memory for resolved API pointer tables (IAT thunks)
 *  - Appends a properly aligned `.omb_iat` section with standard IMAGE_IMPORT_DESCRIPTORs,
 *    OriginalFirstThunk (INT), Hint/Name entries, and updates PE Import Directory & SizeOfImage
 */
final class IatRebuilder {
    record ApiTarget(String dll, String name) {}
    record RebuildResult(byte[] rebuiltPe, int dllCount, int apiCount, long iatRva, long importDirRva) {}

    private IatRebuilder() {}

    /** Collect `exportVa -> (dllName, exportName)` across all loaded DLLs in live PID (read-only). */
    static Map<Long, ApiTarget> collectLiveExports(int pid) throws IOException {
        Map<Long, ApiTarget> map = new HashMap<>();
        var mods = WinProcess.listModules(pid);
        for (int i = 1; i < mods.size(); i++) { // skip main executable at index 0
            var m = mods.get(i);
            if (m.size() < 0x200 || m.size() > 64 * 1024 * 1024) continue;
            try {
                byte[] hdr = WinProcess.readMemory(pid, m.baseVa(), Math.min(m.size(), 0x1000));
                if (hdr.length < 0x100 || hdr[0] != 'M' || hdr[1] != 'Z') continue;
                var hb = ByteBuffer.wrap(hdr).order(ByteOrder.LITTLE_ENDIAN);
                int pe = hb.getInt(0x3C);
                if (pe < 0 || pe + 0x90 > hdr.length) continue;
                int magic = Short.toUnsignedInt(hb.getShort(pe + 24));
                int ddOff = pe + 24 + (magic == 0x20b ? 112 : 96);
                if (ddOff + 8 > hdr.length) continue;
                int expRva = hb.getInt(ddOff);
                int expSize = hb.getInt(ddOff + 4);
                if (expRva <= 0 || expSize < 40 || expSize > 8 * 1024 * 1024) continue;
                byte[] expBuf = WinProcess.readMemory(pid, m.baseVa() + expRva, expSize);
                parseExportBuffer(m.name(), m.baseVa(), expRva, expBuf, map);
            } catch (IOException ignored) {}
        }
        return map;
    }

    private static void parseExportBuffer(String dllName, long modBase, int expRva, byte[] buf, Map<Long, ApiTarget> out) {
        if (buf.length < 40) return;
        var bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN);
        int numFuncs = bb.getInt(20);
        int numNames = bb.getInt(24);
        int addrFuncs = bb.getInt(28);
        int addrNames = bb.getInt(32);
        int addrOrds = bb.getInt(36);
        if (numNames <= 0 || numNames > 32_768 || numFuncs <= 0 || numFuncs > 65_536) return;
        for (int i = 0; i < numNames; i++) {
            int namePtrOff = (addrNames - expRva) + i * 4;
            int ordOff = (addrOrds - expRva) + i * 2;
            if (namePtrOff < 0 || namePtrOff + 4 > buf.length || ordOff < 0 || ordOff + 2 > buf.length) continue;
            int nameRva = bb.getInt(namePtrOff);
            int ord = Short.toUnsignedInt(bb.getShort(ordOff));
            int fnPtrOff = (addrFuncs - expRva) + ord * 4;
            if (fnPtrOff < 0 || fnPtrOff + 4 > buf.length) continue;
            int fnRva = bb.getInt(fnPtrOff);
            if (fnRva <= 0 || (fnRva >= expRva && fnRva < expRva + buf.length)) continue; // skip forwarders
            int nameOff = nameRva - expRva;
            if (nameOff < 0 || nameOff >= buf.length) continue;
            int end = nameOff;
            while (end < buf.length && buf[end] != 0) end++;
            if (end > nameOff) {
                String fnName = new String(buf, nameOff, end - nameOff, StandardCharsets.US_ASCII);
                out.putIfAbsent(modBase + Integer.toUnsignedLong(fnRva), new ApiTarget(dllName, fnName));
            }
        }
    }

    /**
     * Scan dumped PE64 bytes for resolved 8-byte API pointers matching `liveExports`,
     * group them by contiguous IAT thunk runs & DLL, and append a clean `.omb_iat` PE Import Directory section.
     */
    static RebuildResult rebuild(byte[] peBytes, Map<Long, ApiTarget> liveExports) throws IOException {
        if (peBytes.length < 0x200 || peBytes[0] != 'M' || peBytes[1] != 'Z') {
            throw new IOException(I18n.t("유효한 PE 이미지가 아닙니다.", "Not a valid PE image."));
        }
        var bb = ByteBuffer.wrap(peBytes).order(ByteOrder.LITTLE_ENDIAN);
        int peOff = bb.getInt(0x3C);
        if (peOff < 0 || peOff + 0x108 > peBytes.length) throw new IOException(I18n.t("PE 헤더 오프셋 오류", "Invalid PE header offset."));
        int magic = Short.toUnsignedInt(bb.getShort(peOff + 24));
        if (magic != 0x20b) throw new IOException(I18n.t("현재 IAT 재구축은 PE32+(x64) 이미지를 지원합니다.", "IAT rebuilder currently supports PE32+ (x64) images only."));

        int numSec = Short.toUnsignedInt(bb.getShort(peOff + 6));
        int optSize = Short.toUnsignedInt(bb.getShort(peOff + 20));
        int secAlign = Math.max(0x1000, bb.getInt(peOff + 56));
        int fileAlign = Math.max(0x200, bb.getInt(peOff + 60));
        int secTableOff = peOff + 24 + optSize;
        if (secTableOff + (numSec + 1) * 40 > peBytes.length) {
            throw new IOException(I18n.t("새 .omb_iat 섹션 헤더를 추가할 헤더 여유 공간이 부족합니다.", "Insufficient PE header slack to append .omb_iat section header."));
        }

        // 1. Scan non-executable sections (or all sections) for contiguous 8-byte pointers into `liveExports`
        record ThunkRun(long firstThunkRva, String dll, List<String> funcs) {}
        List<ThunkRun> runs = new ArrayList<>();
        long maxVirtEnd = 0;
        int maxRawEnd = peBytes.length;

        for (int i = 0; i < numSec; i++) {
            int s = secTableOff + i * 40;
            int vSize = bb.getInt(s + 8);
            int vAddr = bb.getInt(s + 12);
            int rSize = bb.getInt(s + 16);
            int rPtr = bb.getInt(s + 20);
            int chars = bb.getInt(s + 36);
            maxVirtEnd = Math.max(maxVirtEnd, Integer.toUnsignedLong(vAddr) + Math.max(Integer.toUnsignedLong(vSize), Integer.toUnsignedLong(rSize)));
            maxRawEnd = Math.max(maxRawEnd, rPtr + rSize);
            if ((chars & 0x20000000) != 0 || rSize < 8 || rPtr < 0 || rPtr + rSize > peBytes.length) continue;

            int pos = 0;
            while (pos + 8 <= rSize) {
                long ptr = bb.getLong(rPtr + pos);
                ApiTarget hit = liveExports.get(ptr);
                if (hit == null) { pos += 8; continue; }
                long runRva = Integer.toUnsignedLong(vAddr) + pos;
                String dll = hit.dll();
                List<String> funcs = new ArrayList<>();
                while (pos + 8 <= rSize) {
                    long p2 = bb.getLong(rPtr + pos);
                    ApiTarget h2 = liveExports.get(p2);
                    if (h2 == null || !h2.dll().equalsIgnoreCase(dll)) break;
                    funcs.add(h2.name());
                    pos += 8;
                }
                if (!funcs.isEmpty()) runs.add(new ThunkRun(runRva, dll, funcs));
            }
        }

        if (runs.isEmpty()) {
            return new RebuildResult(peBytes.clone(), 0, 0, 0, 0);
        }

        // 2. Build `.omb_iat` section payload: [IMAGE_IMPORT_DESCRIPTOR * (N+1)] [INT tables] [DLL names + Hint/Name]
        long newSecRva = alignUp(maxVirtEnd, secAlign);
        int newSecRaw = (int) alignUp(maxRawEnd, fileAlign);

        int descBytes = (runs.size() + 1) * 20;
        var intBuf = new ByteArrayOutputStream();
        var strBuf = new ByteArrayOutputStream();

        int[] intOffsets = new int[runs.size()];
        int[] dllNameOffsets = new int[runs.size()];
        int totalApis = 0;

        // Pre-compute string table base after descriptors + INT tables
        int totalIntBytes = 0;
        for (var r : runs) totalIntBytes += (r.funcs().size() + 1) * 8;
        long strBaseRva = newSecRva + descBytes + totalIntBytes;

        for (int i = 0; i < runs.size(); i++) {
            var r = runs.get(i);
            intOffsets[i] = descBytes + intBuf.size();
            dllNameOffsets[i] = strBuf.size();
            strBuf.writeBytes(r.dll().getBytes(StandardCharsets.US_ASCII));
            strBuf.write(0);
            if ((strBuf.size() & 1) != 0) strBuf.write(0);

            for (String fn : r.funcs()) {
                long hintNameRva = strBaseRva + strBuf.size();
                writeU64(intBuf, hintNameRva);
                // IMAGE_IMPORT_BY_NAME: uint16 Hint (0) + ASCIIZ name + 2-byte align
                strBuf.write(0); strBuf.write(0);
                strBuf.writeBytes(fn.getBytes(StandardCharsets.US_ASCII));
                strBuf.write(0);
                if ((strBuf.size() & 1) != 0) strBuf.write(0);
                totalApis++;
            }
            writeU64(intBuf, 0L); // null-terminate OriginalFirstThunk array
        }

        byte[] intArr = intBuf.toByteArray();
        byte[] strArr = strBuf.toByteArray();
        int rawPayloadSize = descBytes + intArr.length + strArr.length;
        int alignedRawSize = (int) alignUp(rawPayloadSize, fileAlign);
        int alignedVirtSize = (int) alignUp(rawPayloadSize, secAlign);

        byte[] out = Arrays.copyOf(peBytes, newSecRaw + alignedRawSize);
        var ob = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN);

        // Write IMAGE_IMPORT_DESCRIPTOR array at newSecRaw
        for (int i = 0; i < runs.size(); i++) {
            int d = newSecRaw + i * 20;
            ob.putInt(d, (int) (newSecRva + intOffsets[i]));       // OriginalFirstThunk
            ob.putInt(d + 4, 0);                                   // TimeDateStamp
            ob.putInt(d + 8, 0);                                   // ForwarderChain
            ob.putInt(d + 12, (int) (strBaseRva + dllNameOffsets[i])); // Name RVA
            ob.putInt(d + 16, (int) runs.get(i).firstThunkRva());  // FirstThunk (points right at discovered IAT!)
        }
        System.arraycopy(intArr, 0, out, newSecRaw + descBytes, intArr.length);
        System.arraycopy(strArr, 0, out, newSecRaw + descBytes + intArr.length, strArr.length);

        // Append `.omb_iat` section header
        int newSecHdr = secTableOff + numSec * 40;
        byte[] secName = ".omb_iat".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(secName, 0, out, newSecHdr, Math.min(8, secName.length));
        ob.putInt(newSecHdr + 8, rawPayloadSize);
        ob.putInt(newSecHdr + 12, (int) newSecRva);
        ob.putInt(newSecHdr + 16, alignedRawSize);
        ob.putInt(newSecHdr + 20, newSecRaw);
        ob.putInt(newSecHdr + 36, 0xC0000040); // READ | WRITE | INITIALIZED_DATA

        // Update NumberOfSections, SizeOfImage, and DataDirectory[1] (Import Table)
        ob.putShort(peOff + 6, (short) (numSec + 1));
        ob.putInt(peOff + 80, (int) (newSecRva + alignedVirtSize));
        int impDirOff = peOff + 24 + 112 + 8; // DataDirectory[1] in PE32+
        ob.putInt(impDirOff, (int) newSecRva);
        ob.putInt(impDirOff + 4, descBytes);

        return new RebuildResult(out, runs.size(), totalApis, runs.getFirst().firstThunkRva(), newSecRva);
    }

    private static long alignUp(long v, long align) {
        return (v + align - 1) & ~(align - 1);
    }

    private static void writeU64(ByteArrayOutputStream out, long v) {
        for (int i = 0; i < 8; i++) out.write((int) ((v >>> (i * 8)) & 0xff));
    }
}
