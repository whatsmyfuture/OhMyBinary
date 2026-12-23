package omb;

import com.github.icedland.iced.x86.ConstantOffsets;
import com.github.icedland.iced.x86.OpKind;
import com.github.icedland.iced.x86.dec.ByteArrayCodeReader;
import java.util.*;

/**
 * Built-in IDA Sigmaker + LazyIDA byte formatting utility.
 * Uses iced-x86 ConstantOffsets to mask relocatable branch/RIP/address displacements with '??'
 * and automatically extends the signature until it uniquely matches once in the PE image.
 */
final class SigMaker {
    record Signature(String idaPattern, String codeMask, int byteCount, int matchCount, long startRva) {}

    private SigMaker() {}

    static Signature makeUnique(Analysis data, Listing listing, int startRow) {
        if (listing == null || listing.rows().isEmpty()) throw new IllegalArgumentException(I18n.t("범위가 비어 있습니다.", "Range is empty."));
        int row = Math.clamp(startRow, 0, listing.rows().size() - 1);
        long startRva = listing.rows().get(row).rva();
        var tokens = new ArrayList<String>();
        var mask = new StringBuilder();
        int totalBytes = 0;

        for (int i = row; i < listing.rows().size() && totalBytes < 64; i++) {
            appendInstructionPattern(data.image, listing.rows().get(i), tokens, mask);
            totalBytes = tokens.size();
            if (totalBytes >= 5) {
                String pat = String.join(" ", tokens);
                int matches = SearchPane.searchAob(data, pat).size();
                if (matches == 1) {
                    return new Signature(pat, mask.toString(), totalBytes, 1, startRva);
                }
            }
        }
        String pat = String.join(" ", tokens);
        int matches = pat.isEmpty() ? 0 : SearchPane.searchAob(data, pat).size();
        return new Signature(pat, mask.toString(), totalBytes, matches, startRva);
    }

    static Signature fromRows(Analysis data, Listing listing, List<Long> selectedRvas) {
        if (selectedRvas == null || selectedRvas.isEmpty()) return makeUnique(data, listing, 0);
        if (selectedRvas.size() == 1) {
            long target = selectedRvas.getFirst();
            for (int i = 0; i < listing.rows().size(); i++) {
                if (listing.rows().get(i).rva() == target) return makeUnique(data, listing, i);
            }
        }
        Set<Long> set = new HashSet<>(selectedRvas);
        var tokens = new ArrayList<String>();
        var mask = new StringBuilder();
        long firstRva = -1;
        for (var l : listing.rows()) {
            if (!set.contains(l.rva())) continue;
            if (firstRva < 0) firstRva = l.rva();
            appendInstructionPattern(data.image, l, tokens, mask);
        }
        String pat = String.join(" ", tokens);
        int matches = pat.isEmpty() ? 0 : SearchPane.searchAob(data, pat).size();
        return new Signature(pat, mask.toString(), tokens.size(), matches, firstRva);
    }

    private static void appendInstructionPattern(Image image, Listing.Line line, List<String> tokens, StringBuilder mask) {
        int rawOff = image.rawOffset(line.rva(), 1);
        byte[] rawBytes = HexFormat.of().parseHex(line.bytes().replace(" ", ""));
        boolean[] wildcard = new boolean[rawBytes.length];

        if (rawOff >= 0 && rawOff + rawBytes.length <= image.data().length) {
            var reader = new ByteArrayCodeReader(image.data(), rawOff, rawBytes.length);
            var dec = new com.github.icedland.iced.x86.dec.Decoder(image.bits(), reader, image.base() + line.rva());
            var ins = dec.decode();
            ConstantOffsets co = dec.getConstantOffsets(ins);
            // Mask RIP-relative displacements & near branch displacements (relocatable across builds!)
            if (co.hasDisplacement()) {
                boolean relocDisp = ins.isIPRelativeMemoryOperand() || co.displacementSize >= 4
                    || (image.bits() == 32 && ins.getMemoryDisplacement64() >= image.base());
                if (relocDisp) markWild(wildcard, co.displacementOffset, co.displacementSize);
            }
            if (co.hasImmediate()) {
                int op0 = ins.getOp0Kind();
                boolean branchImm = op0 == OpKind.NEAR_BRANCH64 || op0 == OpKind.NEAR_BRANCH32 || op0 == OpKind.NEAR_BRANCH16;
                boolean absPtr = co.immediateSize == 8 || (co.immediateSize == 4 && ins.getImmediate32() >= 0x100000);
                if (branchImm || absPtr) markWild(wildcard, co.immediateOffset, co.immediateSize);
            }
        }
        for (int i = 0; i < rawBytes.length; i++) {
            if (wildcard[i]) {
                tokens.add("??");
                mask.append('?');
            } else {
                tokens.add("%02X".formatted(rawBytes[i] & 0xff));
                mask.append('x');
            }
        }
    }

    private static void markWild(boolean[] wild, int off, int size) {
        for (int i = off; i < off + size && i < wild.length; i++) {
            if (i >= 0) wild[i] = true;
        }
    }

    // --- LazyIDA byte exporters ---

    static byte[] collectBytes(Listing listing, List<Long> selectedRvas) {
        Set<Long> want = new HashSet<>(selectedRvas);
        var out = new java.io.ByteArrayOutputStream();
        for (var l : listing.rows()) {
            if (!want.contains(l.rva())) continue;
            byte[] b = HexFormat.of().parseHex(l.bytes().replace(" ", ""));
            out.writeBytes(b);
        }
        return out.toByteArray();
    }

    static String toCArray(byte[] bytes) {
        var sb = new StringBuilder("const uint8_t data[").append(bytes.length).append("] = { ");
        for (int i = 0; i < bytes.length; i++) {
            if (i > 0) sb.append(", ");
            sb.append("0x%02x".formatted(bytes[i] & 0xff));
        }
        return sb.append(" };").toString();
    }

    static String toPythonBytes(byte[] bytes) {
        var sb = new StringBuilder("data = b\"");
        for (byte b : bytes) sb.append("\\x%02x".formatted(b & 0xff));
        return sb.append('"').toString();
    }

    static String xorPreview(byte[] bytes, byte[] key) {
        if (bytes.length == 0 || key.length == 0) return "";
        byte[] out = new byte[bytes.length];
        var ascii = new StringBuilder(bytes.length);
        for (int i = 0; i < bytes.length; i++) {
            int v = (bytes[i] ^ key[i % key.length]) & 0xff;
            out[i] = (byte) v;
            ascii.append(v >= 32 && v < 127 ? (char) v : '.');
        }
        return "HEX:   " + HexFormat.ofDelimiter(" ").formatHex(out) + "\nASCII: \"" + ascii + "\"";
    }
}
