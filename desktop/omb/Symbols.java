package omb;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

final class Symbols {
    private final Image image;
    final PeNames pe;
    private final Map<Long, String> names = new HashMap<>(), hints = new HashMap<>(), user = new HashMap<>();
    private final Map<Long, String> dataSymbols = new HashMap<>();
    long main = -1, rust = -1;

    Symbols(Image image) {
        this.image = image;
        pe = new PeNames(image);
        for (var e : image.elfSymbols().entrySet()) {
            long rva = e.getKey();
            String rawSym = e.getValue();
            String sym = Demangler.demangle(rawSym);
            if (image.at(rva) != null) {
                identify(rva, sym, sym.equals(rawSym) ? "ELF symbol" : "ELF symbol (demangled)");
                if (rawSym.equals("main") && function(rva)) main = rva;
            } else {
                dataSymbols.putIfAbsent(rva, sym);
            }
        }
        for (var e : pe.exports.entrySet()) {
            String raw = e.getValue();
            String pretty = Demangler.demangle(raw);
            identify(e.getKey(), pretty, pretty.equals(raw) ? "PE export" : "PE export (demangled)");
            if (raw.equals("main") && function(e.getKey())) main = e.getKey();
        }
        for (int i = 0; i < pe.tlsCallbacks.size(); i++) {
            identify(pe.tlsCallbacks.get(i), "tls_callback_" + i, "PE TLS callback");
        }
        // Auto-label IAT / ELF PLT jump thunks (`[endbr64;] FF 25 ...`) as j_<ImportName>.
        for (var r : image.ranges()) {
            if (r.origin() == Image.Origin.EXAMPLE || r.size() < 6) continue;
            long slot = thunkSlot(r);
            if (slot >= 0) {
                String imp = pe.imports.get(slot);
                if (imp != null) {
                    String pretty = Demangler.demangle(imp);
                    String label = image.format() == Image.Format.ELF ? (pretty + "@plt") : ("j_" + pretty);
                    identify(r.start(), label, (image.format() == Image.Format.ELF ? "PLT thunk -> " : "IAT thunk -> ")
                        + pe.modules.getOrDefault(slot, "IAT"));
                }
            }
        }
        var entry = image.at(image.entry());
        if (entry == null || entry.origin() == Image.Origin.EXAMPLE) return;
        identify(image.entry(), image.format() == Image.Format.ELF ? "_start" : "start",
            image.format() == Image.Format.ELF ? "ELF e_entry" : "PE AddressOfEntryPoint");
        if (entry.start() != image.entry()) return;
        var startup = Listing.decode(image, entry);
        findMain(startup);
        for (var line : startup.rows()) {
            if (line.target() != -1 && (line.branch() || line.call()) && function(line.target()))
                findMain(Listing.decode(image, image.at(line.target())));
        }
        if (main != -1) findRustWrapper(Listing.decode(image, image.at(main)));
    }

    private long thunkSlot(Image.Range r) {
        byte[] bytes = image.data();
        int pos = r.offset();
        if (pos < 0 || pos + 6 > bytes.length) return -1;
        // Windows ARM64 PE IAT thunk: `ADRP x16/x17, page; LDR x16/x17, [x16/x17, #off]; BR x16/x17` (12 bytes)
        if (image.isa() == Image.Isa.ARM64 && pos + 12 <= bytes.length) {
            var bb = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
            int w0 = bb.getInt(pos), w1 = bb.getInt(pos + 4), w2 = bb.getInt(pos + 8);
            if ((w0 & 0x9F000000) == 0x90000000 && (w1 & 0xFFC00000) == 0xF9400000 && (w2 & 0xFFFFFC1F) == 0xD61F0000) {
                int r0 = w0 & 31, r1t = w1 & 31, r1n = (w1 >>> 5) & 31, r2 = (w2 >>> 5) & 31;
                if (r0 == r1n && r1t == r2) {
                    int immlo = (w0 >>> 29) & 3, immhi = (w0 >>> 5) & 0x7FFFF;
                    long imm = ((((long) immhi << 2) | immlo) << 43) >> 43;
                    long page = (r.start() & ~0xFFFL) + (imm << 12);
                    long off = ((w1 >>> 10) & 0xFFFL) << 3;
                    return page + off;
                }
            }
            return -1;
        }
        // Intel CET ELF `.plt.sec` / `.plt.got` stub: `endbr64 (F3 0F 1E FA); jmp [rip+disp32] (FF 25 ..)`
        if (pos + 10 <= bytes.length && (bytes[pos] & 0xff) == 0xf3 && (bytes[pos + 1] & 0xff) == 0x0f
                && (bytes[pos + 2] & 0xff) == 0x1e && (bytes[pos + 3] & 0xff) == 0xfa
                && bytes[pos + 4] == (byte) 0xff && bytes[pos + 5] == 0x25) {
            int imm = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getInt(pos + 6);
            return image.bits() == 64 ? r.start() + 10 + imm : Integer.toUnsignedLong(imm) - image.base();
        }
        if (bytes[pos] != (byte) 0xff || bytes[pos + 1] != 0x25) return -1;
        int imm = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getInt(pos + 2);
        return image.bits() == 64 ? r.start() + 6 + imm : Integer.toUnsignedLong(imm) - image.base();
    }

    boolean isGap(long rva) {
        var range = image.at(rva);
        return range != null && range.origin() == Image.Origin.GAP;
    }

    boolean isFunction(long rva) { return function(rva); }

    private boolean function(long rva) {
        Image.Range r = image.at(rva);
        return r != null && r.start() == rva && r.isFunction();
    }

    private void identify(long at, String name, String reason) {
        if (image.at(at) == null || names.containsKey(at)) return;
        names.put(at, name);
        hints.put(at, reason);
    }

    void identifySoft(long at, String name, String reason) {
        if (image.at(at) == null || names.containsKey(at)) return;
        names.put(at, name);
        hints.put(at, reason);
    }

    void applyDwarfSymbol(long at, String name) {
        if (name == null || name.isBlank() || user.containsKey(at)) return;
        if (image.at(at) != null) {
            String existing = names.get(at);
            if (existing == null || existing.equals("_start") || existing.equals("start") || existing.startsWith("sub_")) {
                names.put(at, name);
                hints.put(at, "DWARF debug_info");
            }
        } else if (image.sectionAt(at) != null) {
            dataSymbols.putIfAbsent(at, name);
        }
    }

    void identifyData(long at, String name) {
        dataSymbols.putIfAbsent(at, name);
    }

    int applyPdbSymbols(Map<Long, String> pdb) {
        int applied = 0;
        for (var e : pdb.entrySet()) {
            long rva = e.getKey();
            String sym = e.getValue();
            if (image.at(rva) != null && !user.containsKey(rva)) {
                names.put(rva, sym);
                hints.put(rva, I18n.t("PDB 심볼", "PDB Symbol"));
                applied++;
            } else if (image.sectionAt(rva) != null) {
                dataSymbols.put(rva, sym);
                applied++;
            }
        }
        return applied;
    }

    String name(long address) {
        String symbol = user.getOrDefault(address, names.get(address));
        if (symbol != null) return symbol;
        String dsym = dataSymbols.get(address);
        if (dsym != null) return dsym;
        String imp = pe.imports.get(address);
        if (imp != null) {
            String pretty = Demangler.demangle(imp);
            return pretty.equals(imp) ? ("__imp_" + imp) : pretty;
        }
        var r = image.at(address);
        if (r != null) return r.start() == address ? r.label() : "loc_%08X".formatted(address);
        var sec = image.sectionAt(address);
        if (sec != null) return "g_%08X".formatted(address);
        return "loc_%08X".formatted(address);
    }

    /** Resolve a C identifier (`sub_XXXXXXXX`, `rust_main`, `g_XXXXXXXX`, `j_WriteFile`, user alias) back to its RVA, or -1. */
    long resolveByName(String token) {
        if (token == null || token.isBlank()) return -1;
        String t = token.strip();
        for (var e : user.entrySet()) if (e.getValue().equals(t) || Effects.safe(e.getValue()).equals(t)) return e.getKey();
        for (var e : names.entrySet()) if (e.getValue().equals(t) || Effects.safe(e.getValue()).equals(t)) return e.getKey();
        for (var e : dataSymbols.entrySet()) if (e.getValue().equals(t) || Effects.safe(e.getValue()).equals(t)) return e.getKey();
        for (var e : pe.imports.entrySet()) {
            if (e.getValue().equals(t) || ("__imp_" + e.getValue()).equals(t) || ("j_" + e.getValue()).equals(t)) {
                for (var r : image.ranges()) {
                    if (r.isFunction() && name(r.start()).equals("j_" + e.getValue())) return r.start();
                }
                return e.getKey();
            }
        }
        if ((t.startsWith("sub_") || t.startsWith("gap_") || t.startsWith("loc_") || t.startsWith("g_")) && t.length() >= 4) {
            String hex = t.substring(t.indexOf('_') + 1);
            if (hex.matches("[0-9A-Fa-f]{1,8}")) {
                long rva = Long.parseUnsignedLong(hex, 16);
                if (image.at(rva) != null || image.sectionAt(rva) != null) return rva;
            }
        }
        return -1;
    }

    String stringHint(long rva) {
        return image.stringPreview(rva, 48);
    }

    String reason(long rva) {
        if (user.containsKey(rva)) return I18n.t("사용자 지정", "User Renamed");
        if (hints.containsKey(rva)) return hints.get(rva);
        var r = image.at(rva);
        if (r != null && r.start() == rva && r.origin() == Image.Origin.DISCOVERED) return I18n.t("호출/진입점 탐색 함수", "Discovered Function");
        return "";
    }

    Map<Long, String> aliases() { return Map.copyOf(user); }
    void clearUserNames() { user.clear(); }

    void rename(long rva, String name) {
        if (name.isBlank()) { user.remove(rva); return; }
        if (!name.matches("[A-Za-z_][A-Za-z0-9_:.<>~-]{0,127}"))
            throw new IllegalArgumentException(I18n.t("영문 식별자 1~128자를 입력하세요.", "Enter a valid identifier (1-128 ASCII chars)."));
        for (var r : image.ranges()) {
            if (r.start() != rva && (name(r.start()).equals(name) ||
                    names.getOrDefault(r.start(), r.label()).equals(name)))
                throw new IllegalArgumentException(I18n.t("이미 사용 중인 이름입니다.", "Name is already in use."));
        }
        user.put(rva, name);
    }

    String imported(Listing.Line l) {
        return pe.imports.get(importSlot(l));
    }

    long importSlot(Listing.Line l) {
        if (l.relative() != -1 && (l.call() || l.branch())) return l.relative();
        if (l.target() == -1) return -1;
        var r = image.at(l.target());
        if (r == null || r.end() - l.target() < 6) return -1;
        int pos = r.offset() + (int) (l.target() - r.start());
        byte[] bytes = image.data();
        if (pos < 0 || pos + 6 > bytes.length) return -1;
        if (pos + 10 <= bytes.length && (bytes[pos] & 0xff) == 0xf3 && (bytes[pos + 1] & 0xff) == 0x0f
                && (bytes[pos + 2] & 0xff) == 0x1e && (bytes[pos + 3] & 0xff) == 0xfa
                && bytes[pos + 4] == (byte) 0xff && bytes[pos + 5] == 0x25) {
            int disp = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getInt(pos + 6);
            return image.bits() == 64 ? l.target() + 10 + disp : Integer.toUnsignedLong(disp) - image.base();
        }
        if (bytes[pos] != (byte) 0xff || bytes[pos + 1] != 0x25) return -1;
        int disp = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getInt(pos + 2);
        return image.bits() == 64 ? l.target() + 6 + disp : Integer.toUnsignedLong(disp) - image.base();
    }

    String operand(Listing.Line l) {
        String imp = imported(l);
        if (imp != null) return imp;
        if (l.target() != -1 && image.at(l.target()) != null) return name(l.target());
        if (l.relative() != -1) {
            if (l.op().equals("lea") && function(l.relative()))
                return l.args().split(",")[0] + ", &" + name(l.relative());
            String str = stringHint(l.relative());
            if (str != null) return l.args() + "  ; " + str;
        }
        return l.args();
    }

    private void findMain(Listing listing) {
        if (main != -1) return;
        int argc = -100, argv = -100;
        var rows = listing.rows();
        for (int i = 0; i < rows.size(); i++) {
            var l = rows.get(i);
            if (!l.call()) continue;
            String imp = imported(l);
            // Linux glibc ELF64 `_start`: `lea rdi, [rip + main]; call [rip + __libc_start_main@GOTPCREL]`
            if (imp != null && imp.contains("__libc_start_main")) {
                for (int k = i - 1; k >= Math.max(0, i - 12); k--) {
                    var prev = rows.get(k);
                    if ((prev.op().equals("lea") || prev.op().equals("mov")) && prev.args().startsWith("rdi,")) {
                        long cand = prev.relative();
                        if (cand != -1 && function(cand)) {
                            main = cand;
                            identify(main, "main", I18n.t("추정 · glibc __libc_start_main(main)", "Inferred · glibc __libc_start_main(main)"));
                            return;
                        }
                    }
                }
            }
            if ("__p___argc".equals(imp)) argc = i;
            else if ("__p___argv".equals(imp)) argv = i;
            else if (i - Math.min(argc, argv) <= 12 && function(l.target())) {
                main = l.target();
                identify(main, "main", I18n.t("추정 · CRT argc/argv 다음 호출", "Inferred · CRT argc/argv entry"));
                identify(listing.range().start(), "crt_startup", I18n.t("추정 · CRT 인자 초기화", "Inferred · CRT startup"));
                return;
            }
        }
    }

    private void findRustWrapper(Listing listing) {
        var rows = listing.rows();
        if (rows.size() > 24) return;
        for (int i = 2; i + 2 < rows.size(); i++) {
            var line = rows.get(i);
            if (!line.op().equals("lea") || !line.args().startsWith("rcx,") || !function(line.relative())) continue;
            var call = rows.get(i + 2);
            if (!rows.get(i - 2).args().equals("r8, rdx") || !rows.get(i - 1).args().equals("rdx, ecx") ||
                !rows.get(i + 1).op().equals("xor") || !rows.get(i + 1).args().equals("r9d, r9d") ||
                !call.call() || !function(call.target())) continue;
            rust = line.relative();
            identify(rust, "rust_main", I18n.t("추정 · main이 런타임에 전달한 함수 포인터", "Inferred · Rust main passed to lang_start"));
            identify(call.target(), "rust_lang_start", I18n.t("추정 · Rust 시작 래퍼 패턴", "Inferred · Rust lang_start wrapper"));
            return;
        }
    }
}
