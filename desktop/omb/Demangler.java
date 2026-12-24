package omb;

import java.util.*;

/** Lightweight MSVC (?name@scope@@...), Itanium/Rust legacy (_ZN...E / _ZSt...), and Rust v0 symbol demangler. */
final class Demangler {
    private Demangler() {}

    static String demangle(String raw) {
        if (raw == null || raw.isEmpty()) return raw;
        if (raw.startsWith("?")) return demangleMsvc(raw);
        if (raw.startsWith("_R") || raw.startsWith("__R") || isBareRustV0(raw)) {
            String v0 = demangleRustV0(raw);
            if (v0 != null) return v0;
        }
        if (raw.startsWith("_ZN") || raw.startsWith("__ZN")) return demangleItaniumRust(raw);
        if (raw.startsWith("_Z")) return demangleItaniumShort(raw);
        return raw;
    }

    /** Demangle MSVC C++ names like ?foo@Bar@Ns@@QEAAHXZ -> Ns::Bar::foo and ?cout@std@@3V... -> std::cout */
    private static String demangleMsvc(String s) {
        int i = 1;
        String special = null;
        if (i < s.length() && s.charAt(i) == '?') {
            i++;
            if (i < s.length()) {
                special = switch (s.charAt(i++)) {
                    case '0' -> "<ctor>";
                    case '1' -> "<dtor>";
                    case '2' -> "operator new";
                    case '3' -> "operator delete";
                    case '4' -> "operator=";
                    case '5' -> "operator>>";
                    case '6' -> "operator<<";
                    case '7' -> "operator!";
                    case '8' -> "operator==";
                    case '9' -> "operator!=";
                    case 'A' -> "operator[]";
                    case 'B' -> "operator cast";
                    case 'C' -> "operator->";
                    case 'D' -> "operator*";
                    case 'E' -> "operator++";
                    case 'F' -> "operator--";
                    case 'G' -> "operator-";
                    case 'H' -> "operator+";
                    case 'R' -> "operator()";
                    case '_' -> {
                        if (i < s.length() && s.charAt(i) == '7') { i++; yield "`vftable'"; }
                        if (i < s.length() && s.charAt(i) == 'R') { i++; yield "`RTTI'"; }
                        if (i < s.length() && s.charAt(i) == 'U') { i++; yield "operator new[]"; }
                        if (i < s.length() && s.charAt(i) == 'V') { i++; yield "operator delete[]"; }
                        yield null;
                    }
                    default -> null;
                };
            }
        }
        List<String> parts = new ArrayList<>();
        if (special != null) parts.add(special);
        while (i < s.length()) {
            if (s.charAt(i) == '@') break;
            if (s.startsWith("?$", i)) {
                // Template name `?$basic_istream@DU?$char_traits@D@std@@@std@@...`: extract template identifier and skip args
                int nameStart = i + 2;
                int at = s.indexOf('@', nameStart);
                if (at < 0) break;
                String tmpl = s.substring(nameStart, at);
                if (!tmpl.isEmpty()) parts.add(tmpl);
                // Advance past balanced nested `?$...@...@@` template argument lists until its closing `@` (leaving outer scope `@std@@`)
                int depth = 1;
                int p = at + 1;
                while (p < s.length() && depth > 0) {
                    if (s.startsWith("?$", p)) { depth++; p += 2; }
                    else if (s.startsWith("@@", p)) {
                        depth--;
                        p += (depth == 0) ? 2 : 2;
                        // For `?$outer@...?$inner@D@std@@@std@@`: after inner `@@`, the third `@` closes outer!
                        while (depth > 0 && p < s.length() && s.charAt(p) == '@') { depth--; p++; }
                    } else p++;
                }
                i = p;
                continue;
            }
            int at = s.indexOf('@', i);
            if (at < 0) break;
            String seg = s.substring(i, at);
            if (!seg.isEmpty()) parts.add(seg);
            i = at + 1;
        }
        if (parts.isEmpty()) return s;
        String leaf = parts.getFirst();
        if (parts.size() == 1) return leaf;
        List<String> scopes = new ArrayList<>(parts.subList(1, parts.size()));
        Collections.reverse(scopes);
        if ("<ctor>".equals(leaf)) leaf = scopes.getLast();
        else if ("<dtor>".equals(leaf)) leaf = "~" + scopes.getLast();
        return String.join("::", scopes) + "::" + leaf;
    }

    /** Demangle common Itanium C++ libstdc++ abbreviations (`_ZSt...`, `_ZNS...`, `_Znwm`, `_ZdlPv`, `_ZNKSt...`). */
    private static String demangleItaniumShort(String s) {
        if (s.equals("_Znwm") || s.equals("_Znwj")) return "operator new";
        if (s.equals("_Znam") || s.equals("_Znaj")) return "operator new[]";
        if (s.equals("_ZdlPv") || s.equals("_ZdlPvm") || s.equals("_ZdlPvj")) return "operator delete";
        if (s.equals("_ZdaPv") || s.equals("_ZdaPvm")) return "operator delete[]";
        if (s.equals("_ZSt4cout")) return "std::cout";
        if (s.equals("_ZSt3cin")) return "std::cin";
        if (s.equals("_ZSt4cerr")) return "std::cerr";
        if (s.equals("_ZSt4endlIcSt11char_traitsIcEERSt13basic_ostreamIT_T0_ES6_")) return "std::endl";
        if (s.startsWith("_ZStls")) return "std::operator<<";
        if (s.startsWith("_ZStrs")) return "std::operator>>";
        if (s.startsWith("_ZNSols")) return "std::ostream::operator<<";
        if (s.startsWith("_ZNSirs")) return "std::istream::operator>>";
        if (s.startsWith("_ZNSo3put")) return "std::ostream::put";
        if (s.startsWith("_ZNSo5flush")) return "std::ostream::flush";
        if (s.startsWith("_ZSt7getline")) return "std::getline";
        if (s.startsWith("_ZSt16__throw_bad_cast")) return "std::__throw_bad_cast";
        if (s.startsWith("_ZSt20__throw_length_error")) return "std::__throw_length_error";
        if (s.startsWith("_ZSt19__throw_logic_error")) return "std::__throw_logic_error";
        if (s.startsWith("_ZSt24__throw_out_of_range")) return "std::__throw_out_of_range";
        if (s.startsWith("_ZSt28__throw_bad_array_new_length")) return "std::__throw_bad_array_new_length";
        if (s.startsWith("_ZNKSt") || s.startsWith("_ZNSt") || s.startsWith("_ZSt")) {
            return demangleItaniumGeneral(s);
        }
        return s;
    }

    private static String demangleItaniumGeneral(String s) {
        int i = 2;
        boolean nested = false;
        if (i < s.length() && s.charAt(i) == 'N') { nested = true; i++; }
        if (i < s.length() && (s.charAt(i) == 'K' || s.charAt(i) == 'V' || s.charAt(i) == 'r')) i++;
        List<String> parts = new ArrayList<>();
        while (i < s.length() && s.charAt(i) != 'E') {
            if (s.startsWith("St", i)) { parts.add("std"); i += 2; continue; }
            if (s.startsWith("Sa", i)) { parts.add("std::allocator"); i += 2; continue; }
            if (s.startsWith("Sb", i)) { parts.add("std::basic_string"); i += 2; continue; }
            if (s.startsWith("Ss", i)) { parts.add("std::string"); i += 2; continue; }
            if (s.startsWith("Si", i)) { parts.add("std::istream"); i += 2; continue; }
            if (s.startsWith("So", i)) { parts.add("std::ostream"); i += 2; continue; }
            if (s.startsWith("Sd", i)) { parts.add("std::iostream"); i += 2; continue; }
            if (s.charAt(i) == 'I') {
                // Skip balanced template args `I...E`
                int depth = 1; i++;
                while (i < s.length() && depth > 0) {
                    char ch = s.charAt(i);
                    if (ch == 'I') { depth++; i++; }
                    else if (ch == 'E') { depth--; i++; }
                    else if (Character.isDigit(ch)) {
                        int st = i;
                        while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
                        int len = Integer.parseInt(s.substring(st, i));
                        i = Math.min(s.length(), i + len);
                    } else i++;
                }
                continue;
            }
            if (Character.isDigit(s.charAt(i))) {
                int st = i;
                while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
                int len = Integer.parseInt(s.substring(st, i));
                if (len <= 0 || i + len > s.length()) break;
                String seg = s.substring(i, i + len);
                i += len;
                if (!seg.equals("__cxx11")) parts.add(seg);
                if (!nested && parts.size() >= 2) break;
                continue;
            }
            if (s.startsWith("C1", i) || s.startsWith("C2", i)) { parts.add("<ctor>"); i += 2; break; }
            if (s.startsWith("D1", i) || s.startsWith("D2", i) || s.startsWith("D0", i)) { parts.add("<dtor>"); i += 2; break; }
            if (s.startsWith("ls", i)) { parts.add("operator<<"); i += 2; break; }
            if (s.startsWith("rs", i)) { parts.add("operator>>"); i += 2; break; }
            if (s.startsWith("aS", i)) { parts.add("operator="); i += 2; break; }
            if (s.startsWith("pL", i)) { parts.add("operator+="); i += 2; break; }
            if (s.startsWith("ix", i)) { parts.add("operator[]"); i += 2; break; }
            break;
        }
        if (parts.isEmpty()) return s;
        String last = parts.getLast();
        if ("<ctor>".equals(last) && parts.size() >= 2) parts.set(parts.size() - 1, parts.get(parts.size() - 2));
        else if ("<dtor>".equals(last) && parts.size() >= 2) parts.set(parts.size() - 1, "~" + parts.get(parts.size() - 2));
        return String.join("::", parts);
    }

    /** Demangle Itanium / Rust legacy names like _ZN4core3fmt5write17h1234567890abcdefE -> core::fmt::write */
    private static String demangleItaniumRust(String s) {
        if (s.startsWith("_ZNS") || s.startsWith("_ZNSt") || s.startsWith("_ZNKSt")) {
            return demangleItaniumGeneral(s);
        }
        int i = s.startsWith("__ZN") ? 4 : 3;
        List<String> parts = new ArrayList<>();
        while (i < s.length() && s.charAt(i) != 'E') {
            int start = i;
            while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
            if (i == start) break;
            int len = Integer.parseInt(s.substring(start, i));
            if (len <= 0 || i + len > s.length()) break;
            String seg = s.substring(i, i + len);
            i += len;
            // Strip Rust hash suffix segment (17h<16 hex chars>)
            if (seg.length() == 17 && seg.charAt(0) == 'h' && seg.substring(1).matches("[0-9a-f]{16}")) continue;
            seg = seg.replace("$LT$", "<").replace("$GT$", ">").replace("$C$", ",")
                     .replace("$SP$", " ").replace("$RF$", "&").replace("$u20$", " ")
                     .replace("$u7b$", "{").replace("$u7d$", "}").replace("..", "::");
            parts.add(seg);
        }
        return parts.isEmpty() ? s : String.join("::", parts);
    }

    /** Quick pre-filter for Mach-O stripped bare `R...` Rust v0 symbols without catching normal C/Win32 names. */
    private static boolean isBareRustV0(String s) {
        if (s.length() < 4 || s.charAt(0) != 'R') return false;
        int p = 1;
        while (p < s.length() && s.charAt(p) >= '0' && s.charAt(p) <= '9') p++;
        if (p >= s.length()) return false;
        char tag = s.charAt(p);
        if (tag == 'C') return p + 1 < s.length() && s.charAt(p + 1) == 's';
        return tag == 'N' || tag == 'M' || tag == 'X' || tag == 'Y' || tag == 'I';
    }

    /**
     * Full RFC-2603 Rust v0 symbol demangler (`_R...`, `__R...`, or Mach-O leading-`_`-stripped `R...`).
     * Returns null if `raw` is not a valid Rust v0 symbol so caller falls back cleanly to original text.
     */
    private static String demangleRustV0(String raw) {
        int prefixLen;
        boolean bare = false;
        if (raw.startsWith("__R")) prefixLen = 3;
        else if (raw.startsWith("_R")) prefixLen = 2;
        else if (raw.startsWith("R")) { prefixLen = 1; bare = true; }
        else return null;

        if (prefixLen >= raw.length()) return null;
        String body = raw.substring(prefixLen);
        int start = 0;
        // Optional encoding version decimal digits (RFC-2603 reserves version digits; v0 omits them)
        while (start < body.length() && body.charAt(start) >= '0' && body.charAt(start) <= '9') start++;
        if (start >= body.length()) return null;
        char rootTag = body.charAt(start);
        if (rootTag != 'C' && rootTag != 'M' && rootTag != 'X' && rootTag != 'Y' && rootTag != 'N' && rootTag != 'I') {
            return null;
        }

        try {
            var parser = new RustV0Parser(body, start);
            boolean ok = parser.parsePath(true);
            String result = parser.out.toString();
            if (!ok || result.isEmpty()) return null;

            // Consume optional trailing instantiating crate `<path>` without printing
            boolean trailingOk = true;
            if (parser.pos < parser.len) {
                char next = body.charAt(parser.pos);
                if (next == 'C' || next == 'M' || next == 'X' || next == 'Y' || next == 'N' || next == 'I' || next == 'B') {
                    boolean prevPrint = parser.printing;
                    parser.printing = false;
                    trailingOk = parser.parsePath(false);
                    parser.printing = prevPrint;
                }
            }
            // Optional vendor-specific suffix (`.llvm.12345`, `.cold`, `$...`)
            boolean atEndOrVendor = parser.pos >= parser.len
                    || body.charAt(parser.pos) == '.' || body.charAt(parser.pos) == '$';
            if (bare && (!trailingOk || !atEndOrVendor)) return null;
            return result;
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    private static final class RustV0Parser {
        private static final int MAX_DEPTH = 64;
        private static final int MAX_OUT = 4096;
        private static final long U64_MAX_DIV_62 = Long.divideUnsigned(-1L, 62L);

        final String s;
        final int len;
        final StringBuilder out = new StringBuilder(128);
        int pos;
        int depth;
        int boundLifetimeDepth;
        boolean printing = true;
        boolean truncated;
        long lastBase62;
        long lastDisambiguator;

        record Ident(String name, long disambiguator) {}

        RustV0Parser(String body, int startPos) {
            this.s = body;
            this.len = body.length();
            this.pos = startPos;
        }

        private void emit(String text) {
            if (!printing || truncated || text == null || text.isEmpty()) return;
            if (out.length() + text.length() > MAX_OUT) {
                int rem = Math.max(0, MAX_OUT - out.length());
                if (rem > 0) out.append(text, 0, rem);
                out.append("...");
                truncated = true;
                return;
            }
            out.append(text);
        }

        private void emit(char c) {
            if (!printing || truncated) return;
            if (out.length() >= MAX_OUT) {
                out.append("...");
                truncated = true;
                return;
            }
            out.append(c);
        }

        private int peek() {
            return pos < len ? s.charAt(pos) : -1;
        }

        private boolean eat(char expected) {
            if (pos < len && s.charAt(pos) == expected) {
                pos++;
                return true;
            }
            return false;
        }

        private int nextChar() {
            return pos < len ? s.charAt(pos++) : -1;
        }

        /** RFC-2603 `<decimal-number> = "0" | [1-9][0-9]*`. Returns -1 on failure. */
        private int parseDecimal() {
            if (pos >= len) return -1;
            char c = s.charAt(pos);
            if (c == '0') {
                pos++;
                return 0;
            }
            if (c < '1' || c > '9') return -1;
            long val = 0;
            while (pos < len) {
                char d = s.charAt(pos);
                if (d < '0' || d > '9') break;
                val = val * 10 + (d - '0');
                if (val > 1_000_000) return -1;
                pos++;
            }
            return (int) val;
        }

        /**
         * RFC-2603 `<base-62-number> = (<digit>|<lower>|<upper>)* "_"` (unsigned 64-bit).
         * `"_"` -> 0; `<digits> "_"` -> decodeBase62(digits) + 1. Stores result in `lastBase62`.
         */
        private boolean parseBase62() {
            if (pos >= len) return false;
            if (eat('_')) {
                lastBase62 = 0L;
                return true;
            }
            long val = 0L;
            boolean any = false;
            while (pos < len) {
                char c = s.charAt(pos++);
                if (c == '_') {
                    if (!any) { lastBase62 = 0L; return true; }
                    if (val == -1L) return false;
                    lastBase62 = val + 1L;
                    return true;
                }
                int digit;
                if (c >= '0' && c <= '9') digit = c - '0';
                else if (c >= 'a' && c <= 'z') digit = 10 + (c - 'a');
                else if (c >= 'A' && c <= 'Z') digit = 36 + (c - 'A');
                else return false;
                if (Long.compareUnsigned(val, U64_MAX_DIV_62) > 0) return false;
                long mul = val * 62L;
                if (Long.compareUnsigned(mul, -1L - digit) > 0) return false;
                val = mul + digit;
                any = true;
            }
            return false;
        }

        /** `<disambiguator> = "s" <base-62-number>`: absent -> 0, present -> base62 + 1 (unsigned u64). */
        private boolean parseOptDisambiguator() {
            if (!eat('s')) {
                lastDisambiguator = 0L;
                return true;
            }
            if (!parseBase62()) return false;
            lastDisambiguator = lastBase62 + 1L;
            return true;
        }

        /** `<undisambiguated-identifier> = ["u"] <decimal-number> ["_"] <bytes>`. */
        private String parseUndisambiguatedIdent() {
            boolean punycode = eat('u');
            int byteLen = parseDecimal();
            if (byteLen < 0) return null;
            eat('_');
            if (pos + byteLen > len) return null;
            String rawBytes = s.substring(pos, pos + byteLen);
            pos += byteLen;
            return punycode ? decodePunycode(rawBytes) : rawBytes;
        }

        private Ident parseIdent() {
            if (!parseOptDisambiguator()) return null;
            long dis = lastDisambiguator;
            String name = parseUndisambiguatedIdent();
            if (name == null) return null;
            return new Ident(name, dis);
        }

        /** `<path> = C | M | X | Y | N | I | B`. */
        boolean parsePath(boolean inValue) {
            if (depth >= MAX_DEPTH || pos >= len) return false;
            depth++;
            try {
                int tag = nextChar();
                return switch (tag) {
                    case 'C' -> {
                        Ident id = parseIdent();
                        if (id == null) yield false;
                        emit(id.name);
                        yield true;
                    }
                    case 'M' -> {
                        if (!skipImplPath()) yield false;
                        emit('<');
                        boolean ok = parseType();
                        emit('>');
                        yield ok;
                    }
                    case 'X' -> {
                        if (!skipImplPath()) yield false;
                        emit('<');
                        if (!parseType()) yield false;
                        emit(" as ");
                        boolean ok = parsePath(false);
                        emit('>');
                        yield ok;
                    }
                    case 'Y' -> {
                        emit('<');
                        if (!parseType()) yield false;
                        emit(" as ");
                        boolean ok = parsePath(false);
                        emit('>');
                        yield ok;
                    }
                    case 'N' -> {
                        int ns = nextChar();
                        if (ns < 0) yield false;
                        if (!parsePath(inValue)) yield false;
                        Ident id = parseIdent();
                        if (id == null) yield false;
                        if (ns >= 'A' && ns <= 'Z') {
                            emit("::{");
                            if (ns == 'C') {
                                emit(id.name.isEmpty() ? "closure" : id.name);
                            } else if (ns == 'S') {
                                emit("shim:");
                                emit(id.name.isEmpty() ? "shim" : id.name);
                            } else {
                                emit((char) ns);
                                if (!id.name.isEmpty()) { emit(':'); emit(id.name); }
                            }
                            emit('#');
                            emit(Long.toUnsignedString(id.disambiguator));
                            emit('}');
                        } else if (ns >= 'a' && ns <= 'z') {
                            if (!id.name.isEmpty()) {
                                emit("::");
                                emit(id.name);
                            }
                        } else {
                            yield false;
                        }
                        yield true;
                    }
                    case 'I' -> {
                        if (!parsePath(inValue)) yield false;
                        int markBeforeAngles = out.length();
                        if (inValue) emit("::");
                        emit('<');
                        int printedArgs = 0;
                        while (pos < len && peek() != 'E') {
                            if (peek() == 'L') {
                                // Peek/parse lifetime; skip erased lifetimes (`L_`) in generic arg lists
                                int savedPos = pos;
                                pos++;
                                if (!parseBase62()) yield false;
                                if (lastBase62 == 0L) continue; // erased lifetime omitted
                                pos = savedPos;
                            }
                            if (printedArgs > 0) emit(", ");
                            if (!parseGenericArg()) yield false;
                            printedArgs++;
                        }
                        if (!eat('E')) yield false;
                        if (printedArgs == 0 && printing && !truncated) {
                            out.setLength(markBeforeAngles);
                        } else {
                            emit('>');
                        }
                        yield true;
                    }
                    case 'B' -> parseBackrefPath(inValue);
                    default -> false;
                };
            } finally {
                depth--;
            }
        }

        private boolean skipImplPath() {
            if (!parseOptDisambiguator()) return false;
            boolean prev = printing;
            printing = false;
            try {
                return parsePath(false);
            } finally {
                printing = prev;
            }
        }

        private boolean parseBackrefPath(boolean inValue) {
            int backrefStart = pos - 1;
            if (!parseBase62()) return false;
            long target = lastBase62;
            if (Long.compareUnsigned(target, backrefStart) >= 0) return false;
            if (!printing) return true;
            int saved = pos;
            pos = (int) target;
            try {
                return parsePath(inValue);
            } finally {
                pos = saved;
            }
        }

        private boolean parseBackrefType() {
            int backrefStart = pos - 1;
            if (!parseBase62()) return false;
            long target = lastBase62;
            if (Long.compareUnsigned(target, backrefStart) >= 0) return false;
            if (!printing) return true;
            int saved = pos;
            pos = (int) target;
            try {
                return parseType();
            } finally {
                pos = saved;
            }
        }

        private boolean parseBackrefConst() {
            int backrefStart = pos - 1;
            if (!parseBase62()) return false;
            long target = lastBase62;
            if (Long.compareUnsigned(target, backrefStart) >= 0) return false;
            if (!printing) return true;
            int saved = pos;
            pos = (int) target;
            try {
                return parseConst();
            } finally {
                pos = saved;
            }
        }

        private boolean parseGenericArg() {
            int c = peek();
            if (c < 0) return false;
            if (c == 'L') {
                pos++;
                if (!parseBase62()) return false;
                emitLifetime(lastBase62);
                return true;
            }
            if (c == 'K') {
                pos++;
                return parseConst();
            }
            return parseType();
        }

        private void emitLifetime(long lt) {
            if (lt == 0) {
                emit("'_");
                return;
            }
            long idx = boundLifetimeDepth - lt;
            if (idx >= 0 && idx < 26) {
                emit('\'');
                emit((char) ('a' + idx));
            } else if (idx >= 26) {
                emit("'l");
                emit(Long.toString(idx));
            } else {
                emit("'_");
            }
        }

        /** `<type>` according to RFC-2603. */
        boolean parseType() {
            if (depth >= MAX_DEPTH || pos >= len) return false;
            depth++;
            try {
                int tag = nextChar();
                String basic = basicType(tag);
                if (basic != null) {
                    emit(basic);
                    return true;
                }
                return switch (tag) {
                    case 'A' -> {
                        emit('[');
                        if (!parseType()) yield false;
                        emit("; ");
                        if (!parseConst()) yield false;
                        emit(']');
                        yield true;
                    }
                    case 'S' -> {
                        emit('[');
                        boolean ok = parseType();
                        emit(']');
                        yield ok;
                    }
                    case 'T' -> {
                        emit('(');
                        int count = 0;
                        while (pos < len && peek() != 'E') {
                            if (count > 0) emit(", ");
                            if (!parseType()) yield false;
                            count++;
                        }
                        if (!eat('E')) yield false;
                        if (count == 1) emit(',');
                        emit(')');
                        yield true;
                    }
                    case 'R', 'Q' -> {
                        emit('&');
                        if (eat('L')) {
                            if (!parseBase62()) yield false;
                            if (lastBase62 != 0L) {
                                emitLifetime(lastBase62);
                                emit(' ');
                            }
                        }
                        if (tag == 'Q') emit("mut ");
                        yield parseType();
                    }
                    case 'P' -> {
                        emit("*const ");
                        yield parseType();
                    }
                    case 'O' -> {
                        emit("*mut ");
                        yield parseType();
                    }
                    case 'F' -> parseFnSig();
                    case 'D' -> parseDynTrait();
                    case 'B' -> parseBackrefType();
                    case 'C', 'M', 'X', 'Y', 'N', 'I' -> {
                        pos--;
                        yield parsePath(false);
                    }
                    default -> false;
                };
            } finally {
                depth--;
            }
        }

        private static String basicType(int tag) {
            return switch (tag) {
                case 'a' -> "i8";
                case 'b' -> "bool";
                case 'c' -> "char";
                case 'd' -> "f64";
                case 'e' -> "str";
                case 'f' -> "f32";
                case 'h' -> "u8";
                case 'i' -> "isize";
                case 'j' -> "usize";
                case 'l' -> "i32";
                case 'm' -> "u32";
                case 'n' -> "i128";
                case 'o' -> "u128";
                case 's' -> "i16";
                case 't' -> "u16";
                case 'u' -> "()";
                case 'v' -> "...";
                case 'x' -> "i64";
                case 'y' -> "u64";
                case 'z' -> "!";
                case 'p' -> "_";
                default -> null;
            };
        }

        /** `<fn-sig> = [<binder>] ["U"] ["K" <abi>] <type>* "E" <type>`. */
        private boolean parseFnSig() {
            int addedLifetimes = parseOptBinder();
            if (addedLifetimes < 0) return false;
            try {
                if (eat('U')) emit("unsafe ");
                if (eat('K')) {
                    if (eat('C')) {
                        emit("extern \"C\" ");
                    } else {
                        String abi = parseUndisambiguatedIdent();
                        if (abi == null) return false;
                        emit("extern \"");
                        emit(abi.replace('_', '-'));
                        emit("\" ");
                    }
                }
                emit("fn(");
                int count = 0;
                while (pos < len && peek() != 'E') {
                    if (count > 0) emit(", ");
                    if (!parseType()) return false;
                    count++;
                }
                if (!eat('E')) return false;
                emit(')');
                if (peek() == 'u') {
                    pos++; // omit `-> ()`
                    return true;
                }
                emit(" -> ");
                return parseType();
            } finally {
                boundLifetimeDepth -= addedLifetimes;
            }
        }

        /** `<dyn-bounds> <lifetime> = [<binder>] <dyn-trait>* "E" <lifetime>`. */
        private boolean parseDynTrait() {
            emit("dyn ");
            int addedLifetimes = parseOptBinder();
            if (addedLifetimes < 0) return false;
            try {
                int traitCount = 0;
                while (pos < len && peek() != 'E') {
                    if (traitCount > 0) emit(" + ");
                    if (!parseSingleDynTrait()) return false;
                    traitCount++;
                }
                if (!eat('E')) return false;
            } finally {
                boundLifetimeDepth -= addedLifetimes;
            }
            if (!eat('L')) return false;
            if (!parseBase62()) return false;
            if (lastBase62 != 0L) {
                emit(" + ");
                emitLifetime(lastBase62);
            }
            return true;
        }

        /** `<dyn-trait> = <path> ("p" <undisambiguated-identifier> <type>)*`. */
        private boolean parseSingleDynTrait() {
            if (!parsePath(false)) return false;
            boolean hasAngles = printing && !truncated && out.length() > 0 && out.charAt(out.length() - 1) == '>';
            int assocCount = 0;
            while (eat('p')) {
                String assocName = parseUndisambiguatedIdent();
                if (assocName == null) return false;
                if (assocCount == 0) {
                    if (hasAngles && printing && !truncated) {
                        out.setLength(out.length() - 1); // reopen `<...`
                        emit(", ");
                    } else {
                        emit('<');
                    }
                } else {
                    emit(", ");
                }
                emit(assocName);
                emit(" = ");
                if (!parseType()) return false;
                assocCount++;
            }
            if (assocCount > 0) emit('>');
            return true;
        }

        /** Optional `<binder> = "G" <base-62-number>` binding `n + 1` lifetimes. Returns count added, or -1 on error. */
        private int parseOptBinder() {
            if (!eat('G')) return 0;
            if (!parseBase62() || Long.compareUnsigned(lastBase62, 64L) > 0) return -1;
            int count = (int) lastBase62 + 1;
            emit("for<");
            for (int i = 0; i < count; i++) {
                if (i > 0) emit(", ");
                int idx = boundLifetimeDepth + i;
                if (idx < 26) {
                    emit('\'');
                    emit((char) ('a' + idx));
                } else {
                    emit("'l");
                    emit(Integer.toString(idx));
                }
            }
            emit("> ");
            boundLifetimeDepth += count;
            return count;
        }

        /** `<const> = "p" | "B" <base62> | <type> <const-data>` (plus ADT/tuple/array/ref const forms). */
        private boolean parseConst() {
            if (depth >= MAX_DEPTH || pos >= len) return false;
            depth++;
            try {
                int c = peek();
                if (c < 0) return false;
                if (c == 'p') {
                    pos++;
                    emit('_');
                    return true;
                }
                if (c == 'B') {
                    pos++;
                    return parseBackrefConst();
                }
                if (c == 'V') { // ADT const: V <path> <const>* E
                    pos++;
                    if (!parsePath(true)) return false;
                    emit('{');
                    int cnt = 0;
                    while (pos < len && peek() != 'E') {
                        if (cnt > 0) emit(", ");
                        if (!parseConst()) return false;
                        cnt++;
                    }
                    if (!eat('E')) return false;
                    emit('}');
                    return true;
                }
                if (c == 'T') { // Tuple const: T <const>* E
                    pos++;
                    emit('(');
                    int cnt = 0;
                    while (pos < len && peek() != 'E') {
                        if (cnt > 0) emit(", ");
                        if (!parseConst()) return false;
                        cnt++;
                    }
                    if (!eat('E')) return false;
                    if (cnt == 1) emit(',');
                    emit(')');
                    return true;
                }
                if (c == 'A') { // Array const: A <const>* E
                    pos++;
                    emit('[');
                    int cnt = 0;
                    while (pos < len && peek() != 'E') {
                        if (cnt > 0) emit(", ");
                        if (!parseConst()) return false;
                        cnt++;
                    }
                    if (!eat('E')) return false;
                    emit(']');
                    return true;
                }
                if (c == 'R' || c == 'Q') { // Ref const
                    pos++;
                    emit(c == 'Q' ? "&mut " : "&");
                    return parseConst();
                }
                // Primitive typed constant: `<basic-type> ["n"] <hex-digits> "_"`
                int ty = nextChar();
                boolean negative = eat('n');
                int hexStart = pos;
                while (pos < len) {
                    char ch = s.charAt(pos);
                    if (ch == '_') break;
                    boolean isHex = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
                    if (!isHex) return false;
                    pos++;
                }
                String hex = s.substring(hexStart, pos);
                if (!eat('_')) return false;
                if (hex.isEmpty()) return false;
                switch (ty) {
                    case 'b' -> emit("0".equals(hex) ? "false" : "1".equals(hex) ? "true" : hex);
                    case 'c' -> {
                        try {
                            int cp = Integer.parseInt(hex, 16);
                            if (cp >= 0x20 && cp < 0x7F && cp != '\'' && cp != '\\') {
                                emit('\''); emit((char) cp); emit('\'');
                            } else {
                                emit("'\\u{"); emit(hex); emit("}'");
                            }
                        } catch (NumberFormatException e) {
                            emit("'\\u{"); emit(hex); emit("}'");
                        }
                    }
                    case 'a', 's', 'l', 'x', 'n', 'i', 'h', 't', 'm', 'y', 'o', 'j' -> {
                        if (negative) emit('-');
                        if (hex.length() <= 15) {
                            long v = Long.parseUnsignedLong(hex, 16);
                            emit(v <= 0xFFFF ? Long.toString(v) : "0x" + hex);
                        } else {
                            emit("0x");
                            emit(hex);
                        }
                    }
                    default -> {
                        if (negative) emit('-');
                        emit("0x");
                        emit(hex);
                    }
                }
                return true;
            } finally {
                depth--;
            }
        }

        /** Decode RFC-2603 Punycode (`_` delimiter instead of `-`). Falls back to raw input on malformed data. */
        private static String decodePunycode(String input) {
            if (input.isEmpty()) return input;
            try {
                int base = 36, tmin = 1, tmax = 26, skew = 38, damp = 700;
                int n = 128, i = 0, bias = 72;
                List<Integer> codePoints = new ArrayList<>(input.length());
                int delim = input.lastIndexOf('_');
                int idx = 0;
                if (delim >= 0) {
                    for (int j = 0; j < delim; j++) {
                        char c = input.charAt(j);
                        if (c >= 128) return input;
                        codePoints.add((int) c);
                    }
                    idx = delim + 1;
                }
                while (idx < input.length()) {
                    int oldi = i;
                    int w = 1;
                    for (int k = base; ; k += base) {
                        if (idx >= input.length()) return input;
                        char ch = input.charAt(idx++);
                        int digit;
                        if (ch >= 'a' && ch <= 'z') digit = ch - 'a';
                        else if (ch >= 'A' && ch <= 'Z') digit = ch - 'A';
                        else if (ch >= '0' && ch <= '9') digit = 26 + (ch - '0');
                        else return input;
                        if (digit > (Integer.MAX_VALUE - i) / w) return input;
                        i += digit * w;
                        int t = k <= bias ? tmin : (k >= bias + tmax ? tmax : k - bias);
                        if (digit < t) break;
                        if (w > Integer.MAX_VALUE / (base - t)) return input;
                        w *= (base - t);
                    }
                    int outLen = codePoints.size() + 1;
                    // Adapt bias
                    int delta = (oldi == 0) ? (i - oldi) / damp : (i - oldi) / 2;
                    delta += delta / outLen;
                    int k = 0;
                    while (delta > ((base - tmin) * tmax) / 2) {
                        delta /= (base - tmin);
                        k += base;
                    }
                    bias = k + ((base - tmin + 1) * delta) / (delta + skew);
                    if (i / outLen > Integer.MAX_VALUE - n) return input;
                    n += i / outLen;
                    i %= outLen;
                    if (!Character.isValidCodePoint(n)) return input;
                    codePoints.add(i, n);
                    i++;
                }
                var sb = new StringBuilder(codePoints.size());
                for (int cp : codePoints) sb.appendCodePoint(cp);
                return sb.toString();
            } catch (RuntimeException e) {
                return input;
            }
        }
    }
}
