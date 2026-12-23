package omb;

import java.util.*;

/** Lightweight MSVC (?name@scope@@...), Itanium/Rust legacy (_ZN...E / _ZSt...), and Rust v0 symbol demangler. */
final class Demangler {
    private Demangler() {}

    static String demangle(String raw) {
        if (raw == null || raw.isEmpty()) return raw;
        if (raw.startsWith("?")) return demangleMsvc(raw);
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
}
