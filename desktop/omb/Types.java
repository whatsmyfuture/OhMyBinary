package omb;

import java.util.*;
import java.util.regex.Pattern;

/**
 * Local C struct/type repository (IDA Local Types + 'T' structure offset resolution).
 * Ships with core Windows x64/x86 structs and parses user C struct definitions with natural alignment.
 */
final class Types {
    record Field(String name, String type, long offset, int size) {}
    record StructDef(String name, List<Field> fields, long totalSize, int alignment, String source) {
        StructDef(String name, List<Field> fields, long totalSize, String source) {
            this(name, fields, totalSize, 8, source);
        }
        Field fieldAt(long offset) {
            for (var f : fields) {
                if (offset >= f.offset && offset < f.offset + f.size) return f;
            }
            return null;
        }
    }
    record EnumDef(String name, Map<Long, String> values, boolean bitflag, String source) {}
    record HeaderImportResult(int structs, int enums, int typedefs, int defines, List<String> names, List<String> warnings) {}

    private static final Pattern HEADER = Pattern.compile("(?s)(?:typedef\\s+)?(struct|union)\\s+([A-Za-z_]\\w*)?\\s*\\{(.*?)}\\s*([A-Za-z_]\\w*)?\\s*;?");
    private static final Pattern ENUM_HEADER = Pattern.compile("(?s)(?:typedef\\s+)?enum\\s+([A-Za-z_]\\w*)?\\s*\\{(.*?)}\\s*([A-Za-z_]\\w*)?\\s*;?");
    private static final Pattern FIELD = Pattern.compile("([A-Za-z_][\\w\\s*]+?)\\s+([A-Za-z_]\\w*)(?:\\[(\\d+|0x[0-9a-fA-F]+)])?\\s*;");
    private static final Pattern FUNC_PTR_FIELD = Pattern.compile("[A-Za-z_][\\w\\s*]+?\\(\\s*(?:(?:__cdecl|__stdcall|__fastcall|WINAPI|CALLBACK)\\s*)?\\*\\s*([A-Za-z_]\\w*)\\s*\\)\\s*\\([^)]*\\)\\s*;");
    private static final Pattern DEFINE_NUM = Pattern.compile("(?m)^\\s*#\\s*define\\s+([A-Za-z_]\\w*)\\s+\\(?\\s*(0[xX][0-9a-fA-F]+|-?\\d+)[uUlL]*\\s*\\)?\\s*$");
    private static final Pattern SIMPLE_TYPEDEF = Pattern.compile("(?m)^\\s*typedef\\s+([A-Za-z_][\\w\\s*]+?)\\s+([A-Za-z_]\\w*)\\s*;");

    final Map<String, StructDef> structs = new LinkedHashMap<>();
    final Map<String, EnumDef> enums = new LinkedHashMap<>();
    final Map<String, String> typedefs = new LinkedHashMap<>();
    final Map<String, RttiScanner.VTableInfo> vtablesByClass = new LinkedHashMap<>();
    final int ptrSize;

    Types() {
        this(8);
    }

    Types(int ptrSize) {
        this.ptrSize = ptrSize == 4 ? 4 : 8;
        loadBuiltinTypedefs();
        loadBuiltins();
        loadBuiltinEnums();
    }

    private void loadBuiltinTypedefs() {
        String p = ptrSize == 4 ? "uint32_t" : "uint64_t";
        typedefs.put("UINT", "uint32_t");
        typedefs.put("UINT8", "uint8_t");
        typedefs.put("UINT16", "uint16_t");
        typedefs.put("UINT32", "uint32_t");
        typedefs.put("UINT64", "uint64_t");
        typedefs.put("INT", "int32_t");
        typedefs.put("INT8", "int8_t");
        typedefs.put("INT16", "int16_t");
        typedefs.put("INT32", "int32_t");
        typedefs.put("INT64", "int64_t");
        typedefs.put("ULONG", "uint32_t");
        typedefs.put("LONG", "int32_t");
        typedefs.put("USHORT", "uint16_t");
        typedefs.put("UCHAR", "uint8_t");
        typedefs.put("CHAR", "char");
        typedefs.put("BYTE", "uint8_t");
        typedefs.put("WORD", "uint16_t");
        typedefs.put("DWORD", "uint32_t");
        typedefs.put("QWORD", "uint64_t");
        typedefs.put("BOOL", "int32_t");
        typedefs.put("BOOLEAN", "uint8_t");
        typedefs.put("NTSTATUS", "int32_t");
        typedefs.put("HRESULT", "int32_t");
        typedefs.put("SIZE_T", p);
        typedefs.put("ULONG_PTR", p);
        typedefs.put("LONG_PTR", p);
        typedefs.put("UINT_PTR", p);
        typedefs.put("INT_PTR", p);
        typedefs.put("DWORD_PTR", p);
        typedefs.put("WPARAM", p);
        typedefs.put("LPARAM", p);
        typedefs.put("LRESULT", p);
        typedefs.put("PVOID", "void*");
        typedefs.put("LPVOID", "void*");
        typedefs.put("LPCVOID", "void*");
        typedefs.put("HANDLE", "void*");
        typedefs.put("HMODULE", "void*");
        typedefs.put("HINSTANCE", "void*");
        typedefs.put("HWND", "void*");
        typedefs.put("FARPROC", "void*");
        typedefs.put("LPCSTR", "char*");
        typedefs.put("LPSTR", "char*");
        typedefs.put("LPCWSTR", "uint16_t*");
        typedefs.put("LPWSTR", "uint16_t*");
    }

    private void loadBuiltins() {
        define("""
            struct LIST_ENTRY {
                void* Flink;
                void* Blink;
            };""");
        define("""
            struct UNICODE_STRING {
                uint16_t Length;
                uint16_t MaximumLength;
                uint32_t _pad;
                void* Buffer;
            };""");
        define("""
            struct PEB {
                uint8_t InheritedAddressSpace;
                uint8_t ReadImageFileExecOptions;
                uint8_t BeingDebugged;
                uint8_t BitField;
                uint32_t _pad0;
                void* Mutant;
                void* ImageBaseAddress;
                void* Ldr;
                void* ProcessParameters;
            };""");
        define("""
            struct PEB_LDR_DATA {
                uint32_t Length;
                uint8_t Initialized;
                uint8_t _pad[3];
                void* SsHandle;
                LIST_ENTRY InLoadOrderModuleList;
                LIST_ENTRY InMemoryOrderModuleList;
                LIST_ENTRY InInitializationOrderModuleList;
            };""");
        define("""
            struct LDR_DATA_TABLE_ENTRY {
                LIST_ENTRY InLoadOrderLinks;
                LIST_ENTRY InMemoryOrderLinks;
                LIST_ENTRY InInitializationOrderLinks;
                void* DllBase;
                void* EntryPoint;
                uint32_t SizeOfImage;
                uint32_t _pad0;
                UNICODE_STRING FullDllName;
                UNICODE_STRING BaseDllName;
            };""");
        define("""
            struct RTL_USER_PROCESS_PARAMETERS {
                uint32_t MaximumLength;
                uint32_t Length;
                uint32_t Flags;
                uint32_t DebugFlags;
                void* ConsoleHandle;
                uint32_t ConsoleFlags;
                uint32_t _pad0;
                void* StandardInput;
                void* StandardOutput;
                void* StandardError;
                UNICODE_STRING CurrentDirectoryPath;
                void* CurrentDirectoryHandle;
                UNICODE_STRING DllPath;
                UNICODE_STRING ImagePathName;
                UNICODE_STRING CommandLine;
            };""");
        define("""
            struct TEB {
                void* ExceptionList;
                void* StackBase;
                void* StackLimit;
                void* SubSystemTib;
                void* FiberData;
                void* ArbitraryUserPointer;
                void* Self;
                void* EnvironmentPointer;
                void* UniqueProcess;
                void* UniqueThread;
                void* ActiveRpcHandle;
                void* ThreadLocalStoragePointer;
                void* ProcessEnvironmentBlock;
            };""");
        define("""
            struct IMAGE_DOS_HEADER {
                uint16_t e_magic;
                uint16_t e_cblp;
                uint16_t e_cp;
                uint16_t e_crlc;
                uint16_t e_cparhdr;
                uint16_t e_minalloc;
                uint16_t e_maxalloc;
                uint16_t e_ss;
                uint16_t e_sp;
                uint16_t e_csum;
                uint16_t e_ip;
                uint16_t e_cs;
                uint16_t e_lfarlc;
                uint16_t e_ovno;
                uint16_t e_res[4];
                uint16_t e_oemid;
                uint16_t e_oeminfo;
                uint16_t e_res2[10];
                int32_t e_lfanew;
            };""");
        define("""
            struct IMAGE_FILE_HEADER {
                uint16_t Machine;
                uint16_t NumberOfSections;
                uint32_t TimeDateStamp;
                uint32_t PointerToSymbolTable;
                uint32_t NumberOfSymbols;
                uint16_t SizeOfOptionalHeader;
                uint16_t Characteristics;
            };""");
        define("""
            struct IMAGE_SECTION_HEADER {
                char Name[8];
                uint32_t VirtualSize;
                uint32_t VirtualAddress;
                uint32_t SizeOfRawData;
                uint32_t PointerToRawData;
                uint32_t PointerToRelocations;
                uint32_t PointerToLinenumbers;
                uint16_t NumberOfRelocations;
                uint16_t NumberOfLinenumbers;
                uint32_t Characteristics;
            };""");
        define("""
            struct EXCEPTION_RECORD {
                uint32_t ExceptionCode;
                uint32_t ExceptionFlags;
                void* ExceptionRecord;
                void* ExceptionAddress;
                uint32_t NumberParameters;
                uint32_t _pad;
                uint64_t ExceptionInformation[15];
            };""");
        define("""
            struct PROCESS_INFORMATION {
                void* hProcess;
                void* hThread;
                uint32_t dwProcessId;
                uint32_t dwThreadId;
            };""");
        define("""
            struct OVERLAPPED {
                uint64_t Internal;
                uint64_t InternalHigh;
                uint32_t Offset;
                uint32_t OffsetHigh;
                void* hEvent;
            };""");
        define("""
            struct SECURITY_ATTRIBUTES {
                uint32_t nLength;
                uint32_t _pad;
                void* lpSecurityDescriptor;
                int32_t bInheritHandle;
            };""");
        define("""
            struct SOCKADDR_IN {
                uint16_t sin_family;
                uint16_t sin_port;
                uint32_t sin_addr;
                uint8_t sin_zero[8];
            };""");
    }

    private void loadBuiltinEnums() {
        registerEnum("STD_HANDLE", false, Map.of(
            0xfffffff6L, "STD_INPUT_HANDLE",
            0xfffffff5L, "STD_OUTPUT_HANDLE",
            0xfffffff4L, "STD_ERROR_HANDLE"
        ));
        registerEnum("PAGE_PROTECT", true, orderedMap(
            0x01L, "PAGE_NOACCESS",
            0x02L, "PAGE_READONLY",
            0x04L, "PAGE_READWRITE",
            0x08L, "PAGE_WRITECOPY",
            0x10L, "PAGE_EXECUTE",
            0x20L, "PAGE_EXECUTE_READ",
            0x40L, "PAGE_EXECUTE_READWRITE",
            0x80L, "PAGE_EXECUTE_WRITECOPY",
            0x100L, "PAGE_GUARD",
            0x200L, "PAGE_NOCACHE",
            0x400L, "PAGE_WRITECOMBINE"
        ));
        registerEnum("MEM_ALLOC", true, orderedMap(
            0x1000L, "MEM_COMMIT",
            0x2000L, "MEM_RESERVE",
            0x4000L, "MEM_DECOMMIT",
            0x8000L, "MEM_RELEASE",
            0x10000L, "MEM_FREE",
            0x80000L, "MEM_RESET",
            0x100000L, "MEM_TOP_DOWN",
            0x20000000L, "MEM_LARGE_PAGES"
        ));
        registerEnum("GENERIC_ACCESS", true, orderedMap(
            0x80000000L, "GENERIC_READ",
            0x40000000L, "GENERIC_WRITE",
            0x20000000L, "GENERIC_EXECUTE",
            0x10000000L, "GENERIC_ALL"
        ));
        registerEnum("FILE_SHARE", true, orderedMap(
            0x1L, "FILE_SHARE_READ",
            0x2L, "FILE_SHARE_WRITE",
            0x4L, "FILE_SHARE_DELETE"
        ));
        registerEnum("CREATE_DISP", false, orderedMap(
            1L, "CREATE_NEW",
            2L, "CREATE_ALWAYS",
            3L, "OPEN_EXISTING",
            4L, "OPEN_ALWAYS",
            5L, "TRUNCATE_EXISTING"
        ));
        registerEnum("FORMAT_MESSAGE", true, orderedMap(
            0x0100L, "FORMAT_MESSAGE_ALLOCATE_BUFFER",
            0x0200L, "FORMAT_MESSAGE_IGNORE_INSERTS",
            0x0400L, "FORMAT_MESSAGE_FROM_STRING",
            0x0800L, "FORMAT_MESSAGE_FROM_HMODULE",
            0x1000L, "FORMAT_MESSAGE_FROM_SYSTEM",
            0x2000L, "FORMAT_MESSAGE_ARGUMENT_ARRAY"
        ));
        registerEnum("MB_FLAGS", true, orderedMap(
            0x0001L, "MB_OKCANCEL",
            0x0002L, "MB_ABORTRETRYIGNORE",
            0x0003L, "MB_YESNOCANCEL",
            0x0004L, "MB_YESNO",
            0x0010L, "MB_ICONERROR",
            0x0020L, "MB_ICONQUESTION",
            0x0030L, "MB_ICONWARNING",
            0x0040L, "MB_ICONINFORMATION",
            0x1000L, "MB_SYSTEMMODAL"
        ));
        registerEnum("PROCESS_ACCESS", true, orderedMap(
            0x001FFFFFL, "PROCESS_ALL_ACCESS",
            0x0001L, "PROCESS_TERMINATE",
            0x0002L, "PROCESS_CREATE_THREAD",
            0x0008L, "PROCESS_VM_OPERATION",
            0x0010L, "PROCESS_VM_READ",
            0x0020L, "PROCESS_VM_WRITE",
            0x0400L, "PROCESS_QUERY_INFORMATION",
            0x1000L, "PROCESS_QUERY_LIMITED_INFORMATION"
        ));
        registerEnum("SOCKET_DOMAIN", false, orderedMap(
            2L, "AF_INET",
            23L, "AF_INET6"
        ));
        registerEnum("SOCKET_TYPE", false, orderedMap(
            1L, "SOCK_STREAM",
            2L, "SOCK_DGRAM",
            3L, "SOCK_RAW"
        ));
        registerEnum("NTSTATUS", false, orderedMap(
            0x00000000L, "STATUS_SUCCESS",
            0xC0000005L, "STATUS_ACCESS_VIOLATION",
            0xC000000DL, "STATUS_INVALID_PARAMETER",
            0xC0000022L, "STATUS_ACCESS_DENIED",
            0xC0000023L, "STATUS_BUFFER_TOO_SMALL",
            0xC0000034L, "STATUS_OBJECT_NAME_NOT_FOUND",
            0x80000003L, "STATUS_BREAKPOINT",
            0x80000004L, "STATUS_SINGLE_STEP"
        ));
    }

    private static Map<Long, String> orderedMap(Object... kv) {
        Map<Long, String> m = new LinkedHashMap<>();
        for (int i = 0; i + 1 < kv.length; i += 2) m.put((Long) kv[i], (String) kv[i + 1]);
        return m;
    }

    private void registerEnum(String name, boolean bitflag, Map<Long, String> values) {
        var sb = new StringBuilder("enum ").append(name).append(" {\n");
        values.forEach((v, k) -> sb.append("    ").append(k).append(" = 0x").append(Long.toHexString(v)).append(",\n"));
        sb.append("};");
        enums.put(name, new EnumDef(name, Collections.unmodifiableMap(new LinkedHashMap<>(values)), bitflag, sb.toString()));
    }

    EnumDef defineEnum(String cSource) {
        String cleaned = stripComments(cSource);
        var m = ENUM_HEADER.matcher(cleaned.strip());
        if (!m.matches()) throw new IllegalArgumentException(I18n.t("C enum 형식이 아닙니다. 예: enum Flags { FLAG_A = 1, FLAG_B = 2 };", "Invalid C enum syntax. Example: enum Flags { FLAG_A = 1, FLAG_B = 2 };"));
        String tag = m.group(1), alias = m.group(3);
        String name = (alias != null && !alias.isBlank()) ? alias : tag;
        if (name == null || name.isBlank()) throw new IllegalArgumentException(I18n.t("enum 이름이 필요합니다.", "Enum name is required."));
        String body = m.group(2);
        Map<Long, String> vals = new LinkedHashMap<>();
        long next = 0;
        for (String item : body.split(",")) {
            String t = item.strip();
            if (t.isEmpty()) continue;
            int eq = t.indexOf('=');
            String k;
            if (eq >= 0) {
                k = t.substring(0, eq).strip();
                String rhs = t.substring(eq + 1).strip().replaceAll("[uUlL]+$", "");
                next = parseConstExpr(rhs, vals);
            } else {
                k = t;
            }
            if (!k.matches("[A-Za-z_]\\w*")) throw new IllegalArgumentException(I18n.t("잘못된 enum 항목: ", "Invalid enum entry: ") + k);
            vals.put(next, k);
            next++;
        }
        if (vals.isEmpty()) throw new IllegalArgumentException(I18n.t("enum에 최소 1개 이상의 상수가 필요합니다.", "Enum must contain at least one constant."));
        var def = new EnumDef(name, Collections.unmodifiableMap(new LinkedHashMap<>(vals)), true, cSource.strip());
        enums.put(name, def);
        if (tag != null && !tag.isBlank() && !tag.equals(name)) typedefs.put(tag, name);
        return def;
    }

    private static long parseConstExpr(String rhs, Map<Long, String> prev) {
        String s = rhs.strip();
        if (s.startsWith("(") && s.endsWith(")")) s = s.substring(1, s.length() - 1).strip();
        int sh = s.indexOf("<<");
        if (sh > 0) {
            return parseConstExpr(s.substring(0, sh), prev) << parseConstExpr(s.substring(sh + 2), prev);
        }
        int or = s.indexOf('|');
        if (or > 0) {
            return parseConstExpr(s.substring(0, or), prev) | parseConstExpr(s.substring(or + 1), prev);
        }
        if (s.startsWith("0x") || s.startsWith("0X")) return Long.parseUnsignedLong(s.substring(2), 16);
        for (var e : prev.entrySet()) {
            if (e.getValue().equals(s)) return e.getKey();
        }
        return Long.parseLong(s);
    }

    private static String stripComments(String src) {
        return src.replaceAll("/\\*[\\s\\S]*?\\*/", " ").replaceAll("//[^\\n]*", "");
    }

    /** Format an integer immediate using a named enum/bitflag group, or null if not representable. */
    String formatEnum(String group, long value) {
        EnumDef def = enums.get(group);
        if (def == null) return null;
        long u32 = value & 0xffffffffL;
        String exact = def.values().get(value);
        if (exact == null) exact = def.values().get(u32);
        if (exact != null) return exact;
        if (!def.bitflag() || u32 == 0) return null;
        long rem = u32;
        List<String> parts = new ArrayList<>();
        for (var e : def.values().entrySet()) {
            long mask = e.getKey() & 0xffffffffL;
            if (mask != 0 && (rem & mask) == mask) {
                parts.add(e.getValue());
                rem &= ~mask;
            }
        }
        if (!parts.isEmpty() && rem == 0) return String.join(" | ", parts);
        return null;
    }

    /** Return candidate `"EnumGroup: SYMBOL"` strings matching `value` (for IDA `M` key dialog). */
    List<String> matchingEnums(long value) {
        List<String> out = new ArrayList<>();
        for (var e : enums.values()) {
            String sym = formatEnum(e.name(), value);
            if (sym != null) out.add(e.name() + ": " + sym);
        }
        return out;
    }

    StructDef define(String cSource) {
        String cleaned = stripComments(cSource);
        var m = HEADER.matcher(cleaned.strip());
        if (!m.matches()) throw new IllegalArgumentException(I18n.t("C 구조체/공용체 형식이 아닙니다. 예: struct Foo { uint32_t a; void* b; };", "Invalid C struct/union syntax. Example: struct Foo { uint32_t a; void* b; };"));
        boolean isUnion = "union".equals(m.group(1));
        String tag = m.group(2), alias = m.group(4);
        String name = (alias != null && !alias.isBlank()) ? alias : tag;
        if (name == null || name.isBlank()) throw new IllegalArgumentException(I18n.t("구조체/공용체 이름이 필요합니다.", "Struct/union name is required."));
        String body = m.group(3);
        List<Field> fields = new ArrayList<>();
        long offset = 0;
        long maxUnionSize = 0;
        int maxAlign = 1;
        for (String stmt : body.split(";")) {
            String s = stmt.strip();
            if (s.isEmpty() || s.startsWith("#")) continue;
            String line = s + ";";
            var fpm = FUNC_PTR_FIELD.matcher(line);
            if (fpm.matches()) {
                String fname = fpm.group(1);
                int align = ptrSize;
                maxAlign = Math.max(maxAlign, align);
                long fOff = isUnion ? 0L : offset;
                if (!isUnion && fOff % align != 0) fOff += align - (fOff % align);
                fields.add(new Field(fname, "void*", fOff, ptrSize));
                if (isUnion) maxUnionSize = Math.max(maxUnionSize, ptrSize);
                else offset = fOff + ptrSize;
                continue;
            }
            var fm = FIELD.matcher(line);
            if (!fm.matches()) continue;
            String rawType = fm.group(1).trim().replaceAll("\\s+", " ");
            String fname = fm.group(2);
            int count = 1;
            if (fm.group(3) != null) count = Integer.decode(fm.group(3));
            int elemSize = typeSize(rawType);
            int align = typeAlign(rawType);
            maxAlign = Math.max(maxAlign, align);
            int total = elemSize * Math.max(1, count);
            String displayType = count > 1 ? rawType + "[" + count + "]" : rawType;
            if (isUnion) {
                fields.add(new Field(fname, displayType, 0L, total));
                maxUnionSize = Math.max(maxUnionSize, total);
            } else {
                if (offset % align != 0) offset += align - (offset % align);
                fields.add(new Field(fname, displayType, offset, total));
                offset += total;
            }
        }
        if (fields.isEmpty()) throw new IllegalArgumentException(I18n.t("구조체/공용체에 최소 1개 이상의 필드가 필요합니다.", "Struct/union must contain at least one field."));
        long finalSize = isUnion ? maxUnionSize : offset;
        if (finalSize % maxAlign != 0) finalSize += maxAlign - (finalSize % maxAlign);
        var def = new StructDef(name, List.copyOf(fields), finalSize, maxAlign, cSource.strip());
        structs.put(name, def);
        if (tag != null && !tag.isBlank() && !tag.equals(name)) typedefs.put(tag, name);
        return def;
    }

    /** Append or replace a field inside an existing struct/union definition and re-compute exact layout. */
    StructDef addOrUpdateField(String structName, String fieldType, String fieldName) {
        var existing = structs.get(structName);
        if (existing == null) throw new IllegalArgumentException(I18n.t("구조체를 찾을 수 없습니다: ", "Struct not found: ") + structName);
        String ft = fieldType == null ? "" : fieldType.strip();
        String fn = fieldName == null ? "" : fieldName.strip();
        if (ft.isEmpty() || !fn.matches("[A-Za-z_]\\w*(?:\\[\\d+])?")) {
            throw new IllegalArgumentException(I18n.t("필드 형식 오류 (예: uint32_t flags 또는 uint8_t buf[16])", "Invalid field syntax (e.g. uint32_t flags or uint8_t buf[16])"));
        }
        boolean isUnion = existing.source().strip().startsWith("union ") || existing.source().contains("typedef union ");
        var sb = new StringBuilder(isUnion ? "union " : "struct ").append(existing.name()).append(" {\n");
        boolean replaced = false;
        String baseName = fn.contains("[") ? fn.substring(0, fn.indexOf('[')) : fn;
        for (var f : existing.fields()) {
            if (f.name().equals(baseName)) {
                sb.append("    ").append(ft).append(' ').append(fn).append(";\n");
                replaced = true;
            } else {
                int br = f.type().indexOf('[');
                if (br > 0) sb.append("    ").append(f.type().substring(0, br)).append(' ').append(f.name()).append(f.type().substring(br)).append(";\n");
                else sb.append("    ").append(f.type()).append(' ').append(f.name()).append(";\n");
            }
        }
        if (!replaced) sb.append("    ").append(ft).append(' ').append(fn).append(";\n");
        sb.append("};");
        return define(sb.toString());
    }

    static List<String> tilNames() {
        return List.of("win32_core", "ntdll_internals", "pe_loader", "network_crypto",
            "chromium_stl", "linux_posix", "crypto_structs", "all");
    }

    /** Load a built-in IDA-style Type Library (TIL) preset of Windows/NT/PE/Network/Chromium/Linux/Crypto structs & enums. */
    HeaderImportResult loadTil(String preset) {
        String p = preset == null ? "all" : preset.strip().toLowerCase(Locale.ROOT);
        if ("all".equals(p)) {
            int s = 0, e = 0, t = 0, d = 0;
            List<String> names = new ArrayList<>(), warns = new ArrayList<>();
            for (String each : List.of("win32_core", "ntdll_internals", "pe_loader", "network_crypto",
                    "chromium_stl", "linux_posix", "crypto_structs")) {
                var r = loadTil(each);
                s += r.structs(); e += r.enums(); t += r.typedefs(); d += r.defines();
                names.addAll(r.names()); warns.addAll(r.warnings());
            }
            return new HeaderImportResult(s, e, t, d, List.copyOf(names), List.copyOf(warns));
        }
        String hdr = switch (p) {
            case "win32_core" -> """
                struct FILETIME { uint32_t dwLowDateTime; uint32_t dwHighDateTime; };
                struct SYSTEMTIME { uint16_t wYear; uint16_t wMonth; uint16_t wDayOfWeek; uint16_t wDay; uint16_t wHour; uint16_t wMinute; uint16_t wSecond; uint16_t wMilliseconds; };
                struct SECURITY_ATTRIBUTES { uint32_t nLength; void* lpSecurityDescriptor; int32_t bInheritHandle; };
                struct OVERLAPPED { uint64_t Internal; uint64_t InternalHigh; uint32_t Offset; uint32_t OffsetHigh; void* hEvent; };
                struct PROCESS_INFORMATION { void* hProcess; void* hThread; uint32_t dwProcessId; uint32_t dwThreadId; };
                struct STARTUPINFOA { uint32_t cb; char* lpReserved; char* lpDesktop; char* lpTitle; uint32_t dwX; uint32_t dwY; uint32_t dwXSize; uint32_t dwYSize; uint32_t dwXCountChars; uint32_t dwYCountChars; uint32_t dwFillAttribute; uint32_t dwFlags; uint16_t wShowWindow; uint16_t cbReserved2; uint8_t* lpReserved2; void* hStdInput; void* hStdOutput; void* hStdError; };
                struct STARTUPINFOW { uint32_t cb; uint16_t* lpReserved; uint16_t* lpDesktop; uint16_t* lpTitle; uint32_t dwX; uint32_t dwY; uint32_t dwXSize; uint32_t dwYSize; uint32_t dwXCountChars; uint32_t dwYCountChars; uint32_t dwFillAttribute; uint32_t dwFlags; uint16_t wShowWindow; uint16_t cbReserved2; uint8_t* lpReserved2; void* hStdInput; void* hStdOutput; void* hStdError; };
                struct SYSTEM_INFO { uint32_t dwOemId; uint32_t dwPageSize; void* lpMinimumApplicationAddress; void* lpMaximumApplicationAddress; uint64_t dwActiveProcessorMask; uint32_t dwNumberOfProcessors; uint32_t dwProcessorType; uint32_t dwAllocationGranularity; uint16_t wProcessorLevel; uint16_t wProcessorRevision; };
                struct MEMORY_BASIC_INFORMATION { void* BaseAddress; void* AllocationBase; uint32_t AllocationProtect; uint32_t PartitionId; uint64_t RegionSize; uint32_t State; uint32_t Protect; uint32_t Type; };
                struct EXCEPTION_RECORD { uint32_t ExceptionCode; uint32_t ExceptionFlags; void* ExceptionRecord; void* ExceptionAddress; uint32_t NumberParameters; uint64_t ExceptionInformation[15]; };
                struct RTL_CRITICAL_SECTION { void* DebugInfo; int32_t LockCount; int32_t RecursionCount; void* OwningThread; void* LockSemaphore; uint64_t SpinCount; };
                struct CONTEXT { uint64_t P1Home; uint64_t P2Home; uint64_t P3Home; uint64_t P4Home; uint64_t P5Home; uint64_t P6Home; uint32_t ContextFlags; uint32_t MxCsr; uint16_t SegCs; uint16_t SegDs; uint16_t SegEs; uint16_t SegFs; uint16_t SegGs; uint16_t SegSs; uint32_t EFlags; uint64_t Dr0; uint64_t Dr1; uint64_t Dr2; uint64_t Dr3; uint64_t Dr6; uint64_t Dr7; uint64_t Rax; uint64_t Rcx; uint64_t Rdx; uint64_t Rbx; uint64_t Rsp; uint64_t Rbp; uint64_t Rsi; uint64_t Rdi; uint64_t R8; uint64_t R9; uint64_t R10; uint64_t R11; uint64_t R12; uint64_t R13; uint64_t R14; uint64_t R15; uint64_t Rip; };
                union LARGE_INTEGER { int64_t QuadPart; uint32_t LowPart; };
                """;
            case "ntdll_internals" -> """
                struct ANSI_STRING { uint16_t Length; uint16_t MaximumLength; char* Buffer; };
                struct CLIENT_ID { void* UniqueProcess; void* UniqueThread; };
                struct OBJECT_ATTRIBUTES { uint32_t Length; void* RootDirectory; UNICODE_STRING* ObjectName; uint32_t Attributes; void* SecurityDescriptor; void* SecurityQualityOfService; };
                struct IO_STATUS_BLOCK { int32_t Status; uint64_t Information; };
                struct PROCESS_BASIC_INFORMATION { int32_t ExitStatus; void* PebBaseAddress; uint64_t AffinityMask; int32_t BasePriority; uint64_t UniqueProcessId; uint64_t InheritedFromUniqueProcessId; };
                struct THREAD_BASIC_INFORMATION { int32_t ExitStatus; void* TebBaseAddress; CLIENT_ID ClientId; uint64_t AffinityMask; int32_t Priority; int32_t BasePriority; };
                struct SECTION_IMAGE_INFORMATION { void* TransferAddress; uint32_t ZeroBits; uint64_t MaximumStackSize; uint64_t CommittedStackSize; uint32_t SubSystemType; uint32_t SubSystemVersion; uint32_t OperatingSystemVersion; uint16_t ImageCharacteristics; uint16_t DllCharacteristics; uint16_t Machine; uint8_t ImageContainsCode; uint8_t ImageFlags; uint32_t LoaderFlags; uint32_t ImageFileSize; uint32_t CheckSum; };
                enum NT_PROCESS_INFO_CLASS { ProcessBasicInformation = 0, ProcessDebugPort = 7, ProcessWow64Information = 26, ProcessImageFileName = 27, ProcessDebugObjectHandle = 30, ProcessDebugFlags = 31 };
                """;
            case "pe_loader" -> """
                struct IMAGE_FILE_HEADER { uint16_t Machine; uint16_t NumberOfSections; uint32_t TimeDateStamp; uint32_t PointerToSymbolTable; uint32_t NumberOfSymbols; uint16_t SizeOfOptionalHeader; uint16_t Characteristics; };
                struct IMAGE_DATA_DIRECTORY { uint32_t VirtualAddress; uint32_t Size; };
                struct IMAGE_SECTION_HEADER { uint8_t Name[8]; uint32_t VirtualSize; uint32_t VirtualAddress; uint32_t SizeOfRawData; uint32_t PointerToRawData; uint32_t PointerToRelocations; uint32_t PointerToLinenumbers; uint16_t NumberOfRelocations; uint16_t NumberOfLinenumbers; uint32_t Characteristics; };
                struct IMAGE_IMPORT_DESCRIPTOR { uint32_t OriginalFirstThunk; uint32_t TimeDateStamp; uint32_t ForwarderChain; uint32_t Name; uint32_t FirstThunk; };
                struct IMAGE_EXPORT_DIRECTORY { uint32_t Characteristics; uint32_t TimeDateStamp; uint16_t MajorVersion; uint16_t MinorVersion; uint32_t Name; uint32_t Base; uint32_t NumberOfFunctions; uint32_t NumberOfNames; uint32_t AddressOfFunctions; uint32_t AddressOfNames; uint32_t AddressOfNameOrdinals; };
                struct IMAGE_BASE_RELOCATION { uint32_t VirtualAddress; uint32_t SizeOfBlock; };
                struct RUNTIME_FUNCTION { uint32_t BeginAddress; uint32_t EndAddress; uint32_t UnwindInfoAddress; };
                """;
            case "network_crypto" -> """
                struct WSADATA { uint16_t wVersion; uint16_t wHighVersion; uint16_t iMaxSockets; uint16_t iMaxUdpDg; char* lpVendorInfo; char szDescription[257]; char szSystemStatus[129]; };
                struct SOCKADDR_IN6 { uint16_t sin6_family; uint16_t sin6_port; uint32_t sin6_flowinfo; uint8_t sin6_addr[16]; uint32_t sin6_scope_id; };
                struct ADDRINFOA { int32_t ai_flags; int32_t ai_family; int32_t ai_socktype; int32_t ai_protocol; uint64_t ai_addrlen; char* ai_canonname; void* ai_addr; void* ai_next; };
                struct DATA_BLOB { uint32_t cbData; uint8_t* pbData; };
                struct BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO { uint32_t cbSize; uint32_t dwInfoVersion; uint8_t* pbNonce; uint32_t cbNonce; uint8_t* pbAuthData; uint32_t cbAuthData; uint8_t* pbTag; uint32_t cbTag; uint8_t* pbMacContext; uint32_t cbMacContext; uint32_t cbAAD; uint64_t cbData; uint32_t dwFlags; };
                enum CRYPTO_ALG_ID { CALG_MD5 = 0x8003, CALG_SHA1 = 0x8004, CALG_SHA_256 = 0x800c, CALG_AES_128 = 0x660e, CALG_AES_256 = 0x6610, CALG_RC4 = 0x6801 };
                """;
            case "chromium_stl" -> """
                struct std_string_msvc { uint8_t _Buf[16]; uint64_t _Mysize; uint64_t _Myres; };
                struct std_string_libcxx { uint64_t __cap; uint64_t __size; char* __data; };
                struct std_vector_generic { void* _Myfirst; void* _Mylast; void* _Myend; };
                struct std_string_view { char* _Data; uint64_t _Size; };
                struct std_shared_ptr_raw { void* _Ptr; void* _Rep; };
                struct base_span { void* data_; uint64_t size_; };
                struct mojo_MessageHeader { uint32_t num_bytes; uint32_t version; uint32_t interface_id; uint32_t name; uint32_t flags; uint32_t padding; uint64_t request_id; };
                struct v8_Local { void* val_; };
                struct PartitionSlotSpanMetadata { void* freelist_head; void* next_slot_span; void* bucket; uint32_t marked_full; uint16_t num_allocated_slots; uint16_t num_unprovisioned_slots; };
                """;
            case "linux_posix" -> """
                struct Elf64_Ehdr { uint8_t e_ident[16]; uint16_t e_type; uint16_t e_machine; uint32_t e_version; uint64_t e_entry; uint64_t e_phoff; uint64_t e_shoff; uint32_t e_flags; uint16_t e_ehsize; uint16_t e_phentsize; uint16_t e_phnum; uint16_t e_shentsize; uint16_t e_shnum; uint16_t e_shstrndx; };
                struct Elf64_Phdr { uint32_t p_type; uint32_t p_flags; uint64_t p_offset; uint64_t p_vaddr; uint64_t p_paddr; uint64_t p_filesz; uint64_t p_memsz; uint64_t p_align; };
                struct Elf64_Shdr { uint32_t sh_name; uint32_t sh_type; uint64_t sh_flags; uint64_t sh_addr; uint64_t sh_offset; uint64_t sh_size; uint32_t sh_link; uint32_t sh_info; uint64_t sh_addralign; uint64_t sh_entsize; };
                struct timespec { int64_t tv_sec; int64_t tv_nsec; };
                struct timeval { int64_t tv_sec; int64_t tv_usec; };
                struct sockaddr_in { uint16_t sin_family; uint16_t sin_port; uint32_t sin_addr; uint8_t sin_zero[8]; };
                struct iovec { void* iov_base; uint64_t iov_len; };
                struct epoll_event { uint32_t events; uint64_t data; };
                struct rlimit { uint64_t rlim_cur; uint64_t rlim_max; };
                enum POSIX_OPEN_FLAGS { O_RDONLY = 0, O_WRONLY = 1, O_RDWR = 2, O_CREAT = 64, O_EXCL = 128, O_TRUNC = 512, O_APPEND = 1024, O_NONBLOCK = 2048 };
                enum ELF_PT_TYPE { PT_NULL = 0, PT_LOAD = 1, PT_DYNAMIC = 2, PT_INTERP = 3, PT_NOTE = 4, PT_PHDR = 6, PT_TLS = 7, PT_GNU_EH_FRAME = 0x6474e550, PT_GNU_STACK = 0x6474e551, PT_GNU_RELRO = 0x6474e552 };
                """;
            case "crypto_structs" -> """
                struct AES_KEY { uint32_t rd_key[60]; int32_t rounds; };
                struct SHA256_CTX { uint32_t h[8]; uint32_t Nl; uint32_t Nh; uint32_t data[16]; uint32_t num; uint32_t md_len; };
                struct SHA512_CTX { uint64_t h[8]; uint64_t Nl; uint64_t Nh; uint64_t u[16]; uint32_t num; uint32_t md_len; };
                struct MD5_CTX { uint32_t A; uint32_t B; uint32_t C; uint32_t D; uint32_t Nl; uint32_t Nh; uint32_t data[16]; uint32_t num; };
                struct CHACHA20_CTX { uint32_t state[16]; uint8_t keystream[64]; uint64_t position; };
                struct RC4_KEY { uint8_t S[256]; uint32_t x; uint32_t y; };
                struct EVP_CIPHER_CTX { void* cipher; void* engine; int32_t encrypt; int32_t buf_len; uint8_t oiv[16]; uint8_t iv[16]; uint8_t buf[32]; int32_t num; void* app_data; int32_t key_len; uint64_t flags; void* cipher_data; };
                """;
            default -> throw new IllegalArgumentException(I18n.t("알 수 없는 TIL 프리셋: " + preset + " (가능: " + String.join(", ", tilNames()) + ")", "Unknown TIL preset: " + preset + " (available: " + String.join(", ", tilNames()) + ")"));
        };
        return importHeader(hdr);
    }

    /** Auto-register C++ RTTI VTable struct (`Class_vtable`) + multi-inheritance class struct layout. */
    StructDef registerVTable(RttiScanner.VTableInfo vt, Symbols symbols) {
        if (vt == null || vt.methods().isEmpty()) return null;
        String safeCls = sanitizeTypeName(vt.className());
        String vtName = vt.subobjectOffset() > 0
            ? (safeCls + "_off_" + Integer.toHexString(vt.subobjectOffset()) + "_vtable")
            : (safeCls + "_vtable");
        var sb = new StringBuilder("struct ").append(vtName).append(" {\n");
        Set<String> usedNames = new HashSet<>();
        for (int i = 0; i < vt.methods().size(); i++) {
            long fnRva = vt.methods().get(i);
            String raw = symbols != null ? symbols.name(fnRva) : ("vfunc_" + i);
            int colon = raw.lastIndexOf("::");
            String method = colon >= 0 ? raw.substring(colon + 2) : raw;
            method = sanitizeTypeName(method);
            if (method.isEmpty() || Character.isDigit(method.charAt(0))) method = "vfunc_" + i;
            if (!usedNames.add(method)) method = method + "_" + i;
            sb.append("    void* ").append(method).append("; // 0x").append(Long.toHexString(fnRva)).append("\n");
        }
        sb.append("};");
        StructDef vtDef = define(sb.toString());
        if (vt.subobjectOffset() == 0) {
            vtablesByClass.put(safeCls, vt);
            vtablesByClass.put(vt.className(), vt);
            if (!vt.bases().isEmpty()) {
                try { define(RttiScanner.synthesizeClassStruct(vt, ptrSize)); }
                catch (IllegalArgumentException ignored) {
                    if (!structs.containsKey(safeCls)) define("struct " + safeCls + " {\n    " + vtName + "* vtable;\n};");
                }
            } else if (!structs.containsKey(safeCls)) {
                define("struct " + safeCls + " {\n    " + vtName + "* vtable;\n};");
            }
        } else if (!structs.containsKey(safeCls)) {
            define("struct " + safeCls + " {\n    " + vtName + "* vtable;\n};");
        }
        return vtDef;
    }

    static String sanitizeTypeName(String raw) {
        if (raw == null) return "";
        return raw.replace("::", "_").replaceAll("[^A-Za-z0-9_]", "_").replaceAll("_+", "_").replaceAll("^_|_$", "");
    }

    /** Resolve a class vtable method field name for indirect virtual calls (`this->vtable->Method(...)`). */
    String resolveVTableMethod(String classType, long slotOffset) {
        if (classType == null || slotOffset < 0) return null;
        String base = sanitizeTypeName(classType.replace("const ", "").replace("struct ", "").replace("*", "").trim());
        StructDef vtDef = structs.get(base + "_vtable");
        if (vtDef == null && base.endsWith("_vtable")) vtDef = structs.get(base);
        if (vtDef == null) return null;
        Field f = vtDef.fieldAt(slotOffset);
        return (f != null && f.offset() == slotOffset) ? f.name() : null;
    }

    /** Parse a multi-declaration C/C++ `.h` header file (structs, typedef structs, enums, typedefs, numeric #defines). */
    HeaderImportResult importHeaderFile(java.nio.file.Path path) throws java.io.IOException {
        String text = java.nio.file.Files.readString(path, java.nio.charset.StandardCharsets.UTF_8);
        return importHeader(text);
    }

    HeaderImportResult importHeader(String headerSource) {
        String cleaned = stripComments(headerSource == null ? "" : headerSource);
        int structCnt = 0, enumCnt = 0, typedefCnt = 0, defineCnt = 0;
        List<String> names = new ArrayList<>();
        List<String> warnings = new ArrayList<>();

        // 1. Numeric #define constants -> register into HEADER_DEFINES enum group
        Map<Long, String> defines = new LinkedHashMap<>();
        var dm = DEFINE_NUM.matcher(cleaned);
        while (dm.find()) {
            try {
                String k = dm.group(1);
                long v = parseConstExpr(dm.group(2), defines);
                defines.put(v, k);
                defineCnt++;
            } catch (NumberFormatException ignored) {}
        }
        if (!defines.isEmpty()) {
            Map<Long, String> merged = new LinkedHashMap<>();
            if (enums.containsKey("HEADER_DEFINES")) merged.putAll(enums.get("HEADER_DEFINES").values());
            merged.putAll(defines);
            registerEnum("HEADER_DEFINES", true, merged);
        }

        // 2. Simple scalar/pointer typedefs (before structs so struct fields can reference them)
        var tm = SIMPLE_TYPEDEF.matcher(cleaned);
        while (tm.find()) {
            String base = tm.group(1).trim().replaceAll("\\s+", " ");
            String alias = tm.group(2).trim();
            if (!base.contains("{") && !base.startsWith("struct ") && !base.startsWith("enum ")) {
                typedefs.put(alias, base);
                typedefCnt++;
            }
        }

        // 3. Balanced-brace extraction of all `struct`, `union`, and `enum` declarations
        var declStart = Pattern.compile("\\b(?:typedef\\s+)?(struct|union|enum)\\b");
        var sm = declStart.matcher(cleaned);
        int pos = 0;
        while (sm.find(pos)) {
            int startIdx = sm.start();
            String kind = sm.group(1);
            int openBrace = cleaned.indexOf('{', sm.end());
            int semiBefore = cleaned.indexOf(';', sm.end());
            if (openBrace < 0 || (semiBefore >= 0 && semiBefore < openBrace)) {
                // Forward declaration `struct Foo;` or `typedef struct Foo Bar;`
                if (semiBefore >= 0) pos = semiBefore + 1;
                else break;
                continue;
            }
            // Match balanced braces
            int depth = 0, closeBrace = -1;
            for (int i = openBrace; i < cleaned.length(); i++) {
                char c = cleaned.charAt(i);
                if (c == '{') depth++;
                else if (c == '}' && --depth == 0) { closeBrace = i; break; }
            }
            if (closeBrace < 0) break;
            int endSemi = cleaned.indexOf(';', closeBrace);
            int endIdx = endSemi >= 0 ? endSemi + 1 : closeBrace + 1;
            String block = cleaned.substring(startIdx, endIdx).strip();
            pos = endIdx;
            try {
                if ("struct".equals(kind) || "union".equals(kind)) {
                    var def = define(block);
                    structCnt++;
                    names.add(def.name());
                } else {
                    var edef = defineEnum(block);
                    enumCnt++;
                    names.add(edef.name());
                }
            } catch (IllegalArgumentException ex) {
                warnings.add(ex.getMessage());
            }
        }
        return new HeaderImportResult(structCnt, enumCnt, typedefCnt, defineCnt, List.copyOf(names), List.copyOf(warnings));
    }

    private int typeAlign(String type) {
        return typeAlignRec(type, 0);
    }

    private int typeAlignRec(String type, int depth) {
        if (depth > 8 || type == null) return ptrSize;
        if (type.contains("*")) return ptrSize;
        String t = type.replace("unsigned ", "").replace("signed ", "")
            .replace("const ", "").replace("volatile ", "").replace("struct ", "").trim();
        if (typedefs.containsKey(t)) return typeAlignRec(typedefs.get(t), depth + 1);
        var existing = structs.get(t);
        if (existing != null) return Math.max(1, Math.min(ptrSize, existing.alignment()));
        return Math.max(1, Math.min(ptrSize, typeSizeRec(t, depth)));
    }

    private int typeSize(String type) {
        return typeSizeRec(type, 0);
    }

    private int typeSizeRec(String type, int depth) {
        if (depth > 8 || type == null) return ptrSize;
        if (type.contains("*")) return ptrSize;
        String t = type.replace("unsigned ", "").replace("signed ", "")
            .replace("const ", "").replace("volatile ", "").replace("struct ", "").trim();
        if (typedefs.containsKey(t)) return typeSizeRec(typedefs.get(t), depth + 1);
        return switch (t) {
            case "uint8_t", "int8_t", "char", "bool", "BYTE", "BOOLEAN" -> 1;
            case "uint16_t", "int16_t", "short", "WORD", "WCHAR", "wchar_t" -> 2;
            case "uint32_t", "int32_t", "int", "float", "DWORD", "LONG", "ULONG", "BOOL" -> 4;
            case "uint64_t", "int64_t", "long long", "double", "QWORD" -> 8;
            case "SIZE_T", "PVOID", "HANDLE", "uintptr_t", "intptr_t", "size_t" -> ptrSize;
            default -> {
                var existing = structs.get(t);
                yield existing != null ? (int) existing.totalSize : ptrSize;
            }
        };
    }

    /** Resolve `StructName.field` for a given struct name and byte offset. */
    String formatField(String structName, long offset) {
        var def = structs.get(structName);
        if (def == null) return null;
        var f = def.fieldAt(offset);
        if (f == null) return null;
        long delta = offset - f.offset;
        return delta == 0 ? def.name + "." + f.name : def.name + "." + f.name + "+0x" + Long.toHexString(delta);
    }

    /** Find all structs that have a valid field starting at `offset` (for IDA 'T' dialog suggestions). */
    List<String> matchingStructs(long offset) {
        List<String> out = new ArrayList<>();
        for (var def : structs.values()) {
            var f = def.fieldAt(offset);
            if (f != null && f.offset == offset) out.add(def.name + "." + f.name + "  (" + f.type + ")");
        }
        return out;
    }

    // --- Rolf Rolles Parameterized MSVC STL & Rust Standard Container Type Generators (v2.0) ---

    /** Instantiate an MSVC x64/x86 `std::vector<T>` layout (`_Myfirst`, `_Mylast`, `_Myend`). */
    StructDef makeMsvcVector(String elemType, String suffix) {
        String safe = sanitizeSuffix(suffix != null && !suffix.isBlank() ? suffix : elemType);
        return define("""
            struct std_vector_%s {
                %s* _Myfirst;
                %s* _Mylast;
                %s* _Myend;
            };""".formatted(safe, elemType, elemType, elemType));
    }

    /** Instantiate an MSVC x64 `std::string` SSO layout (16B inline `_Buf` / `_Ptr`, `_Mysize`, `_Myres`). */
    StructDef makeMsvcString() {
        return define("""
            struct std_string {
                char _Buf_or_Ptr[16];
                size_t _Mysize;
                size_t _Myres;
            };""");
    }

    /** Instantiate an MSVC x64 `std::wstring` SSO layout (16B inline UTF-16LE `_Buf` / `_Ptr`, `_Mysize`, `_Myres`). */
    StructDef makeMsvcWString() {
        return define("""
            struct std_wstring {
                uint16_t _Buf_or_Ptr[8];
                size_t _Mysize;
                size_t _Myres;
            };""");
    }

    /** Instantiate an MSVC `std::list<T>` node + head wrapper (`_Next`, `_Prev`, `_Myval`). */
    StructDef makeMsvcList(String elemType, String suffix) {
        String safe = sanitizeSuffix(suffix != null && !suffix.isBlank() ? suffix : elemType);
        define("""
            struct std_list_node_%s {
                void* _Next;
                void* _Prev;
                %s _Myval;
            };""".formatted(safe, elemType));
        return define("""
            struct std_list_%s {
                std_list_node_%s* _Myhead;
                size_t _Mysize;
            };""".formatted(safe, safe));
    }

    /** Instantiate an MSVC `std::map<K, V>` red-black tree node + head wrapper. */
    StructDef makeMsvcMap(String keyType, String valType, String suffix) {
        String safe = sanitizeSuffix(suffix != null && !suffix.isBlank() ? suffix : (keyType + "_" + valType));
        define("""
            struct std_map_node_%s {
                void* _Left;
                void* _Parent;
                void* _Right;
                uint8_t _Color;
                uint8_t _Isnil;
                uint16_t _pad0;
                uint32_t _pad1;
                %s first;
                %s second;
            };""".formatted(safe, keyType, valType));
        return define("""
            struct std_map_%s {
                std_map_node_%s* _Myhead;
                size_t _Mysize;
            };""".formatted(safe, safe));
    }

    /** Instantiate an MSVC `std::shared_ptr<T>` layout (`_Ptr`, `_Rep`). */
    StructDef makeMsvcSharedPtr(String elemType, String suffix) {
        String safe = sanitizeSuffix(suffix != null && !suffix.isBlank() ? suffix : elemType);
        return define("""
            struct std_shared_ptr_%s {
                %s* _Ptr;
                void* _Rep;
            };""".formatted(safe, elemType));
    }

    /** Instantiate standard Rust fat-pointer slice (`&[T]` / `&str`) and owned `Vec<T>` / `String` layouts. */
    StructDef makeRustVec(String elemType, String suffix) {
        String safe = sanitizeSuffix(suffix != null && !suffix.isBlank() ? suffix : elemType);
        define("""
            struct rust_slice_%s {
                %s* ptr;
                size_t len;
            };""".formatted(safe, elemType));
        return define("""
            struct rust_vec_%s {
                %s* ptr;
                size_t cap;
                size_t len;
            };""".formatted(safe, elemType));
    }

    private static final java.util.concurrent.ConcurrentHashMap<String, String> CUSTOM_API_PROTOTYPES =
        new java.util.concurrent.ConcurrentHashMap<>();

    static void registerApiPrototypes(Map<String, String> apis) {
        if (apis == null || apis.isEmpty()) return;
        for (var e : apis.entrySet()) {
            if (e.getKey() != null && !e.getKey().isBlank() && e.getValue() != null && !e.getValue().isBlank()) {
                CUSTOM_API_PROTOTYPES.put(e.getKey().strip(), e.getValue().strip());
            }
        }
    }

    /**
     * Rolf Rolles `PrintTypeSignature(apiName)` — one-click Win32 / ntdll / CRT / .ombtil API prototype resolver
     * for dynamic `GetProcAddress` / API-hashing indirect call casting (`Alt+Y`).
     */
    static String lookupApiSignature(String apiName) {
        if (apiName == null || apiName.isBlank()) return null;
        String clean = apiName.strip();
        int bang = clean.lastIndexOf('!');
        if (bang >= 0) clean = clean.substring(bang + 1);
        String custom = CUSTOM_API_PROTOTYPES.get(clean);
        return custom != null ? custom : API_PROTOTYPES.get(clean);
    }

    static List<String> knownApiSignatureNames() {
        if (CUSTOM_API_PROTOTYPES.isEmpty()) return List.copyOf(API_PROTOTYPES.keySet());
        Set<String> all = new LinkedHashSet<>(API_PROTOTYPES.keySet());
        all.addAll(CUSTOM_API_PROTOTYPES.keySet());
        return List.copyOf(all);
    }

    private static String sanitizeSuffix(String s) {
        return s.replace("*", "ptr").replaceAll("[^A-Za-z0-9_]+", "_").replaceAll("^_+|_+$", "");
    }

    private static final Map<String, String> API_PROTOTYPES = buildApiPrototypes();

    private static Map<String, String> buildApiPrototypes() {
        Map<String, String> m = new LinkedHashMap<>(400);
        // ── Kernel32 / Loader / Memory ──
        m.put("LoadLibraryA", "HMODULE LoadLibraryA(LPCSTR lpLibFileName)");
        m.put("LoadLibraryW", "HMODULE LoadLibraryW(LPCWSTR lpLibFileName)");
        m.put("LoadLibraryExA", "HMODULE LoadLibraryExA(LPCSTR lpLibFileName, HANDLE hFile, DWORD dwFlags)");
        m.put("LoadLibraryExW", "HMODULE LoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags)");
        m.put("FreeLibrary", "BOOL FreeLibrary(HMODULE hLibModule)");
        m.put("GetProcAddress", "FARPROC GetProcAddress(HMODULE hModule, LPCSTR lpProcName)");
        m.put("GetModuleHandleA", "HMODULE GetModuleHandleA(LPCSTR lpModuleName)");
        m.put("GetModuleHandleW", "HMODULE GetModuleHandleW(LPCWSTR lpModuleName)");
        m.put("GetModuleHandleExA", "BOOL GetModuleHandleExA(DWORD dwFlags, LPCSTR lpModuleName, HMODULE* phModule)");
        m.put("GetModuleHandleExW", "BOOL GetModuleHandleExW(DWORD dwFlags, LPCWSTR lpModuleName, HMODULE* phModule)");
        m.put("GetModuleFileNameA", "DWORD GetModuleFileNameA(HMODULE hModule, LPSTR lpFilename, DWORD nSize)");
        m.put("GetModuleFileNameW", "DWORD GetModuleFileNameW(HMODULE hModule, LPWSTR lpFilename, DWORD nSize)");
        m.put("VirtualAlloc", "LPVOID VirtualAlloc(LPVOID lpAddress, SIZE_T dwSize, DWORD flAllocationType, DWORD flProtect)");
        m.put("VirtualAllocEx", "LPVOID VirtualAllocEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize, DWORD flAllocationType, DWORD flProtect)");
        m.put("VirtualProtect", "BOOL VirtualProtect(LPVOID lpAddress, SIZE_T dwSize, DWORD flNewProtect, DWORD* lpflOldProtect)");
        m.put("VirtualProtectEx", "BOOL VirtualProtectEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize, DWORD flNewProtect, DWORD* lpflOldProtect)");
        m.put("VirtualFree", "BOOL VirtualFree(LPVOID lpAddress, SIZE_T dwSize, DWORD dwFreeType)");
        m.put("VirtualFreeEx", "BOOL VirtualFreeEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize, DWORD dwFreeType)");
        m.put("VirtualQuery", "SIZE_T VirtualQuery(LPCVOID lpAddress, MEMORY_BASIC_INFORMATION* lpBuffer, SIZE_T dwLength)");
        m.put("VirtualQueryEx", "SIZE_T VirtualQueryEx(HANDLE hProcess, LPCVOID lpAddress, MEMORY_BASIC_INFORMATION* lpBuffer, SIZE_T dwLength)");
        m.put("HeapCreate", "HANDLE HeapCreate(DWORD flOptions, SIZE_T dwInitialSize, SIZE_T dwMaximumSize)");
        m.put("HeapDestroy", "BOOL HeapDestroy(HANDLE hHeap)");
        m.put("GetProcessHeap", "HANDLE GetProcessHeap(void)");
        m.put("HeapAlloc", "LPVOID HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes)");
        m.put("HeapReAlloc", "LPVOID HeapReAlloc(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem, SIZE_T dwBytes)");
        m.put("HeapFree", "BOOL HeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem)");
        m.put("HeapSize", "SIZE_T HeapSize(HANDLE hHeap, DWORD dwFlags, LPCVOID lpMem)");
        m.put("LocalAlloc", "HANDLE LocalAlloc(UINT uFlags, SIZE_T uBytes)");
        m.put("LocalFree", "HANDLE LocalFree(HANDLE hMem)");
        m.put("GlobalAlloc", "HANDLE GlobalAlloc(UINT uFlags, SIZE_T dwBytes)");
        m.put("GlobalFree", "HANDLE GlobalFree(HANDLE hMem)");
        m.put("GlobalLock", "LPVOID GlobalLock(HANDLE hMem)");
        m.put("GlobalUnlock", "BOOL GlobalUnlock(HANDLE hMem)");
        m.put("FlushInstructionCache", "BOOL FlushInstructionCache(HANDLE hProcess, LPCVOID lpBaseAddress, SIZE_T dwSize)");
        m.put("MapViewOfFile", "LPVOID MapViewOfFile(HANDLE hFileMappingObject, DWORD dwDesiredAccess, DWORD dwFileOffsetHigh, DWORD dwFileOffsetLow, SIZE_T dwNumberOfBytesToMap)");
        m.put("UnmapViewOfFile", "BOOL UnmapViewOfFile(LPCVOID lpBaseAddress)");
        m.put("CreateFileMappingA", "HANDLE CreateFileMappingA(HANDLE hFile, void* lpFileMappingAttributes, DWORD flProtect, DWORD dwMaximumSizeHigh, DWORD dwMaximumSizeLow, LPCSTR lpName)");
        m.put("CreateFileMappingW", "HANDLE CreateFileMappingW(HANDLE hFile, void* lpFileMappingAttributes, DWORD flProtect, DWORD dwMaximumSizeHigh, DWORD dwMaximumSizeLow, LPCWSTR lpName)");

        // ── Kernel32 / File & Console I/O ──
        m.put("CreateFileA", "HANDLE CreateFileA(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, void* lpSecurityAttributes, DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes, HANDLE hTemplateFile)");
        m.put("CreateFileW", "HANDLE CreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, void* lpSecurityAttributes, DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes, HANDLE hTemplateFile)");
        m.put("ReadFile", "BOOL ReadFile(HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead, DWORD* lpNumberOfBytesRead, OVERLAPPED* lpOverlapped)");
        m.put("WriteFile", "BOOL WriteFile(HANDLE hFile, LPCVOID lpBuffer, DWORD nNumberOfBytesToWrite, DWORD* lpNumberOfBytesWritten, OVERLAPPED* lpOverlapped)");
        m.put("SetFilePointer", "DWORD SetFilePointer(HANDLE hFile, LONG lDistanceToMove, LONG* lpDistanceToMoveHigh, DWORD dwMoveMethod)");
        m.put("SetFilePointerEx", "BOOL SetFilePointerEx(HANDLE hFile, int64_t liDistanceToMove, int64_t* lpNewFilePointer, DWORD dwMoveMethod)");
        m.put("GetFileSize", "DWORD GetFileSize(HANDLE hFile, DWORD* lpFileSizeHigh)");
        m.put("GetFileSizeEx", "BOOL GetFileSizeEx(HANDLE hFile, int64_t* lpFileSize)");
        m.put("DeleteFileA", "BOOL DeleteFileA(LPCSTR lpFileName)");
        m.put("DeleteFileW", "BOOL DeleteFileW(LPCWSTR lpFileName)");
        m.put("MoveFileExW", "BOOL MoveFileExW(LPCWSTR lpExistingFileName, LPCWSTR lpNewFileName, DWORD dwFlags)");
        m.put("CopyFileW", "BOOL CopyFileW(LPCWSTR lpExistingFileName, LPCWSTR lpNewFileName, BOOL bFailIfExists)");
        m.put("GetFileAttributesA", "DWORD GetFileAttributesA(LPCSTR lpFileName)");
        m.put("GetFileAttributesW", "DWORD GetFileAttributesW(LPCWSTR lpFileName)");
        m.put("FindFirstFileA", "HANDLE FindFirstFileA(LPCSTR lpFileName, void* lpFindFileData)");
        m.put("FindFirstFileW", "HANDLE FindFirstFileW(LPCWSTR lpFileName, void* lpFindFileData)");
        m.put("FindNextFileW", "BOOL FindNextFileW(HANDLE hFindFile, void* lpFindFileData)");
        m.put("FindClose", "BOOL FindClose(HANDLE hFindFile)");
        m.put("CreateDirectoryW", "BOOL CreateDirectoryW(LPCWSTR lpPathName, void* lpSecurityAttributes)");
        m.put("GetTempPathW", "DWORD GetTempPathW(DWORD nBufferLength, LPWSTR lpBuffer)");
        m.put("GetFullPathNameW", "DWORD GetFullPathNameW(LPCWSTR lpFileName, DWORD nBufferLength, LPWSTR lpBuffer, LPWSTR* lpFilePart)");
        m.put("GetStdHandle", "HANDLE GetStdHandle(DWORD nStdHandle)");
        m.put("WriteConsoleA", "BOOL WriteConsoleA(HANDLE hConsoleOutput, LPCVOID lpBuffer, DWORD nNumberOfCharsToWrite, DWORD* lpNumberOfCharsWritten, LPVOID lpReserved)");
        m.put("WriteConsoleW", "BOOL WriteConsoleW(HANDLE hConsoleOutput, LPCVOID lpBuffer, DWORD nNumberOfCharsToWrite, DWORD* lpNumberOfCharsWritten, LPVOID lpReserved)");
        m.put("ReadConsoleA", "BOOL ReadConsoleA(HANDLE hConsoleInput, LPVOID lpBuffer, DWORD nNumberOfCharsToRead, DWORD* lpNumberOfCharsRead, LPVOID pInputControl)");
        m.put("ReadConsoleW", "BOOL ReadConsoleW(HANDLE hConsoleInput, LPVOID lpBuffer, DWORD nNumberOfCharsToRead, DWORD* lpNumberOfCharsRead, LPVOID pInputControl)");
        m.put("AllocConsole", "BOOL AllocConsole(void)");
        m.put("CloseHandle", "BOOL CloseHandle(HANDLE hObject)");
        m.put("DuplicateHandle", "BOOL DuplicateHandle(HANDLE hSourceProcessHandle, HANDLE hSourceHandle, HANDLE hTargetProcessHandle, HANDLE* lpTargetHandle, DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwOptions)");
        m.put("DeviceIoControl", "BOOL DeviceIoControl(HANDLE hDevice, DWORD dwIoControlCode, LPVOID lpInBuffer, DWORD nInBufferSize, LPVOID lpOutBuffer, DWORD nOutBufferSize, DWORD* lpBytesReturned, OVERLAPPED* lpOverlapped)");
        m.put("CreatePipe", "BOOL CreatePipe(HANDLE* hReadPipe, HANDLE* hWritePipe, void* lpPipeAttributes, DWORD nSize)");
        m.put("CreateNamedPipeW", "HANDLE CreateNamedPipeW(LPCWSTR lpName, DWORD dwOpenMode, DWORD dwPipeMode, DWORD nMaxInstances, DWORD nOutBufferSize, DWORD nInBufferSize, DWORD nDefaultTimeOut, void* lpSecurityAttributes)");
        m.put("ConnectNamedPipe", "BOOL ConnectNamedPipe(HANDLE hNamedPipe, OVERLAPPED* lpOverlapped)");

        // ── Kernel32 / Process, Thread, Sync, Debug & System ──
        m.put("GetCurrentProcess", "HANDLE GetCurrentProcess(void)");
        m.put("GetCurrentProcessId", "DWORD GetCurrentProcessId(void)");
        m.put("GetCurrentThread", "HANDLE GetCurrentThread(void)");
        m.put("GetCurrentThreadId", "DWORD GetCurrentThreadId(void)");
        m.put("OpenProcess", "HANDLE OpenProcess(DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwProcessId)");
        m.put("OpenThread", "HANDLE OpenThread(DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwThreadId)");
        m.put("TerminateProcess", "BOOL TerminateProcess(HANDLE hProcess, UINT uExitCode)");
        m.put("TerminateThread", "BOOL TerminateThread(HANDLE hThread, DWORD dwExitCode)");
        m.put("ExitProcess", "void ExitProcess(UINT uExitCode)");
        m.put("ExitThread", "void ExitThread(DWORD dwExitCode)");
        m.put("CreateProcessA", "BOOL CreateProcessA(LPCSTR lpApplicationName, LPSTR lpCommandLine, void* lpProcessAttributes, void* lpThreadAttributes, BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment, LPCSTR lpCurrentDirectory, STARTUPINFOA* lpStartupInfo, PROCESS_INFORMATION* lpProcessInformation)");
        m.put("CreateProcessW", "BOOL CreateProcessW(LPCWSTR lpApplicationName, LPWSTR lpCommandLine, void* lpProcessAttributes, void* lpThreadAttributes, BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment, LPCWSTR lpCurrentDirectory, STARTUPINFOW* lpStartupInfo, PROCESS_INFORMATION* lpProcessInformation)");
        m.put("CreateThread", "HANDLE CreateThread(void* lpThreadAttributes, SIZE_T dwStackSize, void* lpStartAddress, LPVOID lpParameter, DWORD dwCreationFlags, DWORD* lpThreadId)");
        m.put("CreateRemoteThread", "HANDLE CreateRemoteThread(HANDLE hProcess, void* lpThreadAttributes, SIZE_T dwStackSize, void* lpStartAddress, LPVOID lpParameter, DWORD dwCreationFlags, DWORD* lpThreadId)");
        m.put("SuspendThread", "DWORD SuspendThread(HANDLE hThread)");
        m.put("ResumeThread", "DWORD ResumeThread(HANDLE hThread)");
        m.put("GetThreadContext", "BOOL GetThreadContext(HANDLE hThread, CONTEXT* lpContext)");
        m.put("SetThreadContext", "BOOL SetThreadContext(HANDLE hThread, CONTEXT* lpContext)");
        m.put("QueueUserAPC", "DWORD QueueUserAPC(void* pfnAPC, HANDLE hThread, ULONG_PTR dwData)");
        m.put("ReadProcessMemory", "BOOL ReadProcessMemory(HANDLE hProcess, LPCVOID lpBaseAddress, LPVOID lpBuffer, SIZE_T nSize, SIZE_T* lpNumberOfBytesRead)");
        m.put("WriteProcessMemory", "BOOL WriteProcessMemory(HANDLE hProcess, LPVOID lpBaseAddress, LPCVOID lpBuffer, SIZE_T nSize, SIZE_T* lpNumberOfBytesWritten)");
        m.put("CreateToolhelp32Snapshot", "HANDLE CreateToolhelp32Snapshot(DWORD dwFlags, DWORD th32ProcessID)");
        m.put("Process32FirstW", "BOOL Process32FirstW(HANDLE hSnapshot, void* lppe)");
        m.put("Process32NextW", "BOOL Process32NextW(HANDLE hSnapshot, void* lppe)");
        m.put("Module32FirstW", "BOOL Module32FirstW(HANDLE hSnapshot, void* lpme)");
        m.put("Module32NextW", "BOOL Module32NextW(HANDLE hSnapshot, void* lpme)");
        m.put("WaitForSingleObject", "DWORD WaitForSingleObject(HANDLE hHandle, DWORD dwMilliseconds)");
        m.put("WaitForMultipleObjects", "DWORD WaitForMultipleObjects(DWORD nCount, HANDLE* lpHandles, BOOL bWaitAll, DWORD dwMilliseconds)");
        m.put("CreateEventA", "HANDLE CreateEventA(void* lpEventAttributes, BOOL bManualReset, BOOL bInitialState, LPCSTR lpName)");
        m.put("CreateEventW", "HANDLE CreateEventW(void* lpEventAttributes, BOOL bManualReset, BOOL bInitialState, LPCWSTR lpName)");
        m.put("SetEvent", "BOOL SetEvent(HANDLE hEvent)");
        m.put("ResetEvent", "BOOL ResetEvent(HANDLE hEvent)");
        m.put("CreateMutexA", "HANDLE CreateMutexA(void* lpMutexAttributes, BOOL bInitialOwner, LPCSTR lpName)");
        m.put("CreateMutexW", "HANDLE CreateMutexW(void* lpMutexAttributes, BOOL bInitialOwner, LPCWSTR lpName)");
        m.put("ReleaseMutex", "BOOL ReleaseMutex(HANDLE hMutex)");
        m.put("CreateSemaphoreW", "HANDLE CreateSemaphoreW(void* lpSemaphoreAttributes, LONG lInitialCount, LONG lMaximumCount, LPCWSTR lpName)");
        m.put("InitializeCriticalSection", "void InitializeCriticalSection(RTL_CRITICAL_SECTION* lpCriticalSection)");
        m.put("EnterCriticalSection", "void EnterCriticalSection(RTL_CRITICAL_SECTION* lpCriticalSection)");
        m.put("LeaveCriticalSection", "void LeaveCriticalSection(RTL_CRITICAL_SECTION* lpCriticalSection)");
        m.put("DeleteCriticalSection", "void DeleteCriticalSection(RTL_CRITICAL_SECTION* lpCriticalSection)");
        m.put("AcquireSRWLockExclusive", "void AcquireSRWLockExclusive(void* SRWLock)");
        m.put("ReleaseSRWLockExclusive", "void ReleaseSRWLockExclusive(void* SRWLock)");
        m.put("AcquireSRWLockShared", "void AcquireSRWLockShared(void* SRWLock)");
        m.put("ReleaseSRWLockShared", "void ReleaseSRWLockShared(void* SRWLock)");
        m.put("TlsAlloc", "DWORD TlsAlloc(void)");
        m.put("TlsFree", "BOOL TlsFree(DWORD dwTlsIndex)");
        m.put("TlsGetValue", "LPVOID TlsGetValue(DWORD dwTlsIndex)");
        m.put("TlsSetValue", "BOOL TlsSetValue(DWORD dwTlsIndex, LPVOID lpTlsValue)");
        m.put("Sleep", "void Sleep(DWORD dwMilliseconds)");
        m.put("SleepEx", "DWORD SleepEx(DWORD dwMilliseconds, BOOL bAlertable)");
        m.put("GetTickCount", "DWORD GetTickCount(void)");
        m.put("GetTickCount64", "uint64_t GetTickCount64(void)");
        m.put("QueryPerformanceCounter", "BOOL QueryPerformanceCounter(LARGE_INTEGER* lpPerformanceCount)");
        m.put("QueryPerformanceFrequency", "BOOL QueryPerformanceFrequency(LARGE_INTEGER* lpFrequency)");
        m.put("GetSystemTimeAsFileTime", "void GetSystemTimeAsFileTime(FILETIME* lpSystemTimeAsFileTime)");
        m.put("GetSystemInfo", "void GetSystemInfo(SYSTEM_INFO* lpSystemInfo)");
        m.put("GetLastError", "DWORD GetLastError(void)");
        m.put("SetLastError", "void SetLastError(DWORD dwErrCode)");
        m.put("GetCommandLineA", "LPSTR GetCommandLineA(void)");
        m.put("GetCommandLineW", "LPWSTR GetCommandLineW(void)");
        m.put("GetEnvironmentVariableW", "DWORD GetEnvironmentVariableW(LPCWSTR lpName, LPWSTR lpBuffer, DWORD nSize)");
        m.put("MultiByteToWideChar", "int MultiByteToWideChar(UINT CodePage, DWORD dwFlags, LPCSTR lpMultiByteStr, int cbMultiByte, LPWSTR lpWideCharStr, int cchWideChar)");
        m.put("WideCharToMultiByte", "int WideCharToMultiByte(UINT CodePage, DWORD dwFlags, LPCWSTR lpWideCharStr, int cchWideChar, LPSTR lpMultiByteStr, int cbMultiByte, LPCSTR lpDefaultChar, BOOL* lpUsedDefaultChar)");
        m.put("IsDebuggerPresent", "BOOL IsDebuggerPresent(void)");
        m.put("CheckRemoteDebuggerPresent", "BOOL CheckRemoteDebuggerPresent(HANDLE hProcess, BOOL* pbDebuggerPresent)");
        m.put("OutputDebugStringA", "void OutputDebugStringA(LPCSTR lpOutputString)");
        m.put("OutputDebugStringW", "void OutputDebugStringW(LPCWSTR lpOutputString)");
        m.put("DebugBreak", "void DebugBreak(void)");
        m.put("AddVectoredExceptionHandler", "PVOID AddVectoredExceptionHandler(ULONG First, PVOID Handler)");
        m.put("RemoveVectoredExceptionHandler", "ULONG RemoveVectoredExceptionHandler(PVOID Handle)");
        m.put("SetUnhandledExceptionFilter", "PVOID SetUnhandledExceptionFilter(PVOID lpTopLevelExceptionFilter)");
        m.put("UnhandledExceptionFilter", "LONG UnhandledExceptionFilter(void* ExceptionInfo)");
        m.put("RaiseException", "void RaiseException(DWORD dwExceptionCode, DWORD dwExceptionFlags, DWORD nNumberOfArguments, ULONG_PTR* lpArguments)");
        m.put("CreateJobObjectW", "HANDLE CreateJobObjectW(void* lpJobAttributes, LPCWSTR lpName)");
        m.put("SetInformationJobObject", "BOOL SetInformationJobObject(HANDLE hJob, int JobObjectInformationClass, LPVOID lpJobObjectInformation, DWORD cbJobObjectInformationLength)");
        m.put("AssignProcessToJobObject", "BOOL AssignProcessToJobObject(HANDLE hJob, HANDLE hProcess)");
        m.put("IsProcessorFeaturePresent", "BOOL IsProcessorFeaturePresent(DWORD ProcessorFeature)");

        // ── NTDLL Native APIs ──
        m.put("NtAllocateVirtualMemory", "NTSTATUS NtAllocateVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, ULONG_PTR ZeroBits, SIZE_T* RegionSize, ULONG AllocationType, ULONG Protect)");
        m.put("NtFreeVirtualMemory", "NTSTATUS NtFreeVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, SIZE_T* RegionSize, ULONG FreeType)");
        m.put("NtProtectVirtualMemory", "NTSTATUS NtProtectVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, SIZE_T* RegionSize, ULONG NewProtect, ULONG* OldProtect)");
        m.put("NtQueryVirtualMemory", "NTSTATUS NtQueryVirtualMemory(HANDLE ProcessHandle, PVOID BaseAddress, ULONG MemoryInformationClass, PVOID MemoryInformation, SIZE_T MemoryInformationLength, SIZE_T* ReturnLength)");
        m.put("NtReadVirtualMemory", "NTSTATUS NtReadVirtualMemory(HANDLE ProcessHandle, PVOID BaseAddress, PVOID Buffer, SIZE_T NumberOfBytesToRead, SIZE_T* NumberOfBytesRead)");
        m.put("NtWriteVirtualMemory", "NTSTATUS NtWriteVirtualMemory(HANDLE ProcessHandle, PVOID BaseAddress, PVOID Buffer, SIZE_T NumberOfBytesToWrite, SIZE_T* NumberOfBytesWritten)");
        m.put("NtOpenProcess", "NTSTATUS NtOpenProcess(HANDLE* ProcessHandle, ULONG DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, CLIENT_ID* ClientId)");
        m.put("NtClose", "NTSTATUS NtClose(HANDLE Handle)");
        m.put("NtQueryInformationProcess", "NTSTATUS NtQueryInformationProcess(HANDLE ProcessHandle, ULONG ProcessInformationClass, PVOID ProcessInformation, ULONG ProcessInformationLength, ULONG* ReturnLength)");
        m.put("NtSetInformationProcess", "NTSTATUS NtSetInformationProcess(HANDLE ProcessHandle, ULONG ProcessInformationClass, PVOID ProcessInformation, ULONG ProcessInformationLength)");
        m.put("NtQueryInformationThread", "NTSTATUS NtQueryInformationThread(HANDLE ThreadHandle, ULONG ThreadInformationClass, PVOID ThreadInformation, ULONG ThreadInformationLength, ULONG* ReturnLength)");
        m.put("NtSetInformationThread", "NTSTATUS NtSetInformationThread(HANDLE ThreadHandle, ULONG ThreadInformationClass, PVOID ThreadInformation, ULONG ThreadInformationLength)");
        m.put("NtQuerySystemInformation", "NTSTATUS NtQuerySystemInformation(ULONG SystemInformationClass, PVOID SystemInformation, ULONG SystemInformationLength, ULONG* ReturnLength)");
        m.put("NtSetInformationJobObject", "NTSTATUS NtSetInformationJobObject(HANDLE JobHandle, ULONG JobObjectInformationClass, PVOID JobObjectInformation, ULONG JobObjectInformationLength)");
        m.put("NtCreateThreadEx", "NTSTATUS NtCreateThreadEx(HANDLE* ThreadHandle, ULONG DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, HANDLE ProcessHandle, PVOID StartRoutine, PVOID Argument, ULONG CreateFlags, SIZE_T ZeroBits, SIZE_T StackSize, SIZE_T MaximumStackSize, PVOID AttributeList)");
        m.put("NtCreateSection", "NTSTATUS NtCreateSection(HANDLE* SectionHandle, ULONG DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, LARGE_INTEGER* MaximumSize, ULONG SectionPageProtection, ULONG AllocationAttributes, HANDLE FileHandle)");
        m.put("NtMapViewOfSection", "NTSTATUS NtMapViewOfSection(HANDLE SectionHandle, HANDLE ProcessHandle, PVOID* BaseAddress, ULONG_PTR ZeroBits, SIZE_T CommitSize, LARGE_INTEGER* SectionOffset, SIZE_T* ViewSize, ULONG InheritDisposition, ULONG AllocationType, ULONG Win32Protect)");
        m.put("NtUnmapViewOfSection", "NTSTATUS NtUnmapViewOfSection(HANDLE ProcessHandle, PVOID BaseAddress)");
        m.put("NtCreateFile", "NTSTATUS NtCreateFile(HANDLE* FileHandle, ULONG DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, IO_STATUS_BLOCK* IoStatusBlock, LARGE_INTEGER* AllocationSize, ULONG FileAttributes, ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength)");
        m.put("NtReadFile", "NTSTATUS NtReadFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext, IO_STATUS_BLOCK* IoStatusBlock, PVOID Buffer, ULONG Length, LARGE_INTEGER* ByteOffset, ULONG* Key)");
        m.put("NtWriteFile", "NTSTATUS NtWriteFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext, IO_STATUS_BLOCK* IoStatusBlock, PVOID Buffer, ULONG Length, LARGE_INTEGER* ByteOffset, ULONG* Key)");
        m.put("NtDeviceIoControlFile", "NTSTATUS NtDeviceIoControlFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext, IO_STATUS_BLOCK* IoStatusBlock, ULONG IoControlCode, PVOID InputBuffer, ULONG InputBufferLength, PVOID OutputBuffer, ULONG OutputBufferLength)");
        m.put("NtDelayExecution", "NTSTATUS NtDelayExecution(BOOLEAN Alertable, LARGE_INTEGER* DelayInterval)");
        m.put("NtWaitForSingleObject", "NTSTATUS NtWaitForSingleObject(HANDLE Handle, BOOLEAN Alertable, LARGE_INTEGER* Timeout)");
        m.put("NtContinue", "NTSTATUS NtContinue(CONTEXT* ContextRecord, BOOLEAN TestAlert)");
        m.put("NtTerminateProcess", "NTSTATUS NtTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus)");
        m.put("LdrLoadDll", "NTSTATUS LdrLoadDll(LPCWSTR PathToFile, ULONG* Flags, UNICODE_STRING* ModuleFileName, HMODULE* ModuleHandle)");
        m.put("LdrGetProcedureAddress", "NTSTATUS LdrGetProcedureAddress(HMODULE ModuleHandle, ANSI_STRING* FunctionName, ULONG Ordinal, PVOID* FunctionAddress)");
        m.put("RtlInitUnicodeString", "void RtlInitUnicodeString(UNICODE_STRING* DestinationString, LPCWSTR SourceString)");
        m.put("RtlInitAnsiString", "void RtlInitAnsiString(ANSI_STRING* DestinationString, LPCSTR SourceString)");
        m.put("RtlCopyMemory", "void RtlCopyMemory(void* Destination, const void* Source, SIZE_T Length)");
        m.put("RtlZeroMemory", "void RtlZeroMemory(void* Destination, SIZE_T Length)");
        m.put("RtlAllocateHeap", "PVOID RtlAllocateHeap(PVOID HeapHandle, ULONG Flags, SIZE_T Size)");
        m.put("RtlFreeHeap", "BOOLEAN RtlFreeHeap(PVOID HeapHandle, ULONG Flags, PVOID BaseAddress)");
        m.put("RtlCaptureContext", "void RtlCaptureContext(CONTEXT* ContextRecord)");
        m.put("RtlLookupFunctionEntry", "RUNTIME_FUNCTION* RtlLookupFunctionEntry(uint64_t ControlPc, uint64_t* ImageBase, void* HistoryTable)");
        m.put("RtlVirtualUnwind", "PVOID RtlVirtualUnwind(DWORD HandlerType, uint64_t ImageBase, uint64_t ControlPc, RUNTIME_FUNCTION* FunctionEntry, CONTEXT* ContextRecord, PVOID* HandlerData, uint64_t* EstablisherFrame, void* ContextPointers)");
        m.put("RtlAddFunctionTable", "BOOLEAN RtlAddFunctionTable(RUNTIME_FUNCTION* FunctionTable, DWORD EntryCount, uint64_t BaseAddress)");
        m.put("RtlGetVersion", "NTSTATUS RtlGetVersion(void* lpVersionInformation)");
        m.put("RtlDecompressBuffer", "NTSTATUS RtlDecompressBuffer(USHORT CompressionFormat, BYTE* UncompressedBuffer, ULONG UncompressedBufferSize, BYTE* CompressedBuffer, ULONG CompressedBufferSize, ULONG* FinalUncompressedSize)");
        m.put("AmsiScanBuffer", "HRESULT AmsiScanBuffer(PVOID amsiContext, PVOID buffer, ULONG length, LPCWSTR contentName, PVOID amsiSession, ULONG* result)");
        m.put("EtwEventWrite", "ULONG EtwEventWrite(uint64_t RegHandle, PVOID EventDescriptor, ULONG UserDataCount, PVOID UserData)");
        m.put("EtwEventRegister", "ULONG EtwEventRegister(void* ProviderId, PVOID EnableCallback, PVOID CallbackContext, uint64_t* RegHandle)");

        // ── Advapi32 / Registry / Services / Tokens ──
        m.put("RegOpenKeyExA", "LONG RegOpenKeyExA(HANDLE hKey, LPCSTR lpSubKey, DWORD ulOptions, DWORD samDesired, HANDLE* phkResult)");
        m.put("RegOpenKeyExW", "LONG RegOpenKeyExW(HANDLE hKey, LPCWSTR lpSubKey, DWORD ulOptions, DWORD samDesired, HANDLE* phkResult)");
        m.put("RegCreateKeyExW", "LONG RegCreateKeyExW(HANDLE hKey, LPCWSTR lpSubKey, DWORD Reserved, LPWSTR lpClass, DWORD dwOptions, DWORD samDesired, void* lpSecurityAttributes, HANDLE* phkResult, DWORD* lpdwDisposition)");
        m.put("RegQueryValueExA", "LONG RegQueryValueExA(HANDLE hKey, LPCSTR lpValueName, DWORD* lpReserved, DWORD* lpType, BYTE* lpData, DWORD* lpcbData)");
        m.put("RegQueryValueExW", "LONG RegQueryValueExW(HANDLE hKey, LPCWSTR lpValueName, DWORD* lpReserved, DWORD* lpType, BYTE* lpData, DWORD* lpcbData)");
        m.put("RegSetValueExA", "LONG RegSetValueExA(HANDLE hKey, LPCSTR lpValueName, DWORD Reserved, DWORD dwType, BYTE* lpData, DWORD cbData)");
        m.put("RegSetValueExW", "LONG RegSetValueExW(HANDLE hKey, LPCWSTR lpValueName, DWORD Reserved, DWORD dwType, BYTE* lpData, DWORD cbData)");
        m.put("RegDeleteValueW", "LONG RegDeleteValueW(HANDLE hKey, LPCWSTR lpValueName)");
        m.put("RegCloseKey", "LONG RegCloseKey(HANDLE hKey)");
        m.put("OpenProcessToken", "BOOL OpenProcessToken(HANDLE ProcessHandle, DWORD DesiredAccess, HANDLE* TokenHandle)");
        m.put("GetTokenInformation", "BOOL GetTokenInformation(HANDLE TokenHandle, int TokenInformationClass, LPVOID TokenInformation, DWORD TokenInformationLength, DWORD* ReturnLength)");
        m.put("LookupPrivilegeValueW", "BOOL LookupPrivilegeValueW(LPCWSTR lpSystemName, LPCWSTR lpName, void* lpLuid)");
        m.put("AdjustTokenPrivileges", "BOOL AdjustTokenPrivileges(HANDLE TokenHandle, BOOL DisableAllPrivileges, void* NewState, DWORD BufferLength, void* PreviousState, DWORD* ReturnLength)");
        m.put("OpenSCManagerW", "HANDLE OpenSCManagerW(LPCWSTR lpMachineName, LPCWSTR lpDatabaseName, DWORD dwDesiredAccess)");
        m.put("CreateServiceW", "HANDLE CreateServiceW(HANDLE hSCManager, LPCWSTR lpServiceName, LPCWSTR lpDisplayName, DWORD dwDesiredAccess, DWORD dwServiceType, DWORD dwStartType, DWORD dwErrorControl, LPCWSTR lpBinaryPathName, LPCWSTR lpLoadOrderGroup, DWORD* lpdwTagId, LPCWSTR lpDependencies, LPCWSTR lpServiceStartName, LPCWSTR lpPassword)");
        m.put("OpenServiceW", "HANDLE OpenServiceW(HANDLE hSCManager, LPCWSTR lpServiceName, DWORD dwDesiredAccess)");
        m.put("StartServiceW", "BOOL StartServiceW(HANDLE hService, DWORD dwNumServiceArgs, LPCWSTR* lpServiceArgVectors)");
        m.put("CloseServiceHandle", "BOOL CloseServiceHandle(HANDLE hSCObject)");
        m.put("GetUserNameW", "BOOL GetUserNameW(LPWSTR lpBuffer, DWORD* pcbBuffer)");
        m.put("GetComputerNameW", "BOOL GetComputerNameW(LPWSTR lpBuffer, DWORD* nSize)");

        // ── User32 / Shell32 / GDI32 / COM ──
        m.put("MessageBoxA", "int MessageBoxA(HWND hWnd, LPCSTR lpText, LPCSTR lpCaption, UINT uType)");
        m.put("MessageBoxW", "int MessageBoxW(HWND hWnd, LPCWSTR lpText, LPCWSTR lpCaption, UINT uType)");
        m.put("CreateWindowExW", "HWND CreateWindowExW(DWORD dwExStyle, LPCWSTR lpClassName, LPCWSTR lpWindowName, DWORD dwStyle, int X, int Y, int nWidth, int nHeight, HWND hWndParent, HANDLE hMenu, HINSTANCE hInstance, LPVOID lpParam)");
        m.put("ShowWindow", "BOOL ShowWindow(HWND hWnd, int nCmdShow)");
        m.put("DestroyWindow", "BOOL DestroyWindow(HWND hWnd)");
        m.put("FindWindowA", "HWND FindWindowA(LPCSTR lpClassName, LPCSTR lpWindowName)");
        m.put("FindWindowW", "HWND FindWindowW(LPCWSTR lpClassName, LPCWSTR lpWindowName)");
        m.put("GetForegroundWindow", "HWND GetForegroundWindow(void)");
        m.put("GetWindowThreadProcessId", "DWORD GetWindowThreadProcessId(HWND hWnd, DWORD* lpdwProcessId)");
        m.put("SendMessageW", "LRESULT SendMessageW(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam)");
        m.put("PostMessageW", "BOOL PostMessageW(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam)");
        m.put("GetMessageW", "BOOL GetMessageW(void* lpMsg, HWND hWnd, UINT wMsgFilterMin, UINT wMsgFilterMax)");
        m.put("DispatchMessageW", "LRESULT DispatchMessageW(void* lpMsg)");
        m.put("DefWindowProcW", "LRESULT DefWindowProcW(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam)");
        m.put("SetWindowsHookExW", "HANDLE SetWindowsHookExW(int idHook, PVOID lpfn, HINSTANCE hmod, DWORD dwThreadId)");
        m.put("UnhookWindowsHookEx", "BOOL UnhookWindowsHookEx(HANDLE hhk)");
        m.put("GetAsyncKeyState", "int16_t GetAsyncKeyState(int vKey)");
        m.put("SendInput", "UINT SendInput(UINT cInputs, void* pInputs, int cbSize)");
        m.put("GetDC", "HANDLE GetDC(HWND hWnd)");
        m.put("ReleaseDC", "int ReleaseDC(HWND hWnd, HANDLE hDC)");
        m.put("BitBlt", "BOOL BitBlt(HANDLE hdc, int x, int y, int cx, int cy, HANDLE hdcSrc, int x1, int y1, DWORD rop)");
        m.put("ShellExecuteW", "HINSTANCE ShellExecuteW(HWND hwnd, LPCWSTR lpOperation, LPCWSTR lpFile, LPCWSTR lpParameters, LPCWSTR lpDirectory, int nShowCmd)");
        m.put("CoInitializeEx", "HRESULT CoInitializeEx(LPVOID pvReserved, DWORD dwCoInit)");
        m.put("CoCreateInstance", "HRESULT CoCreateInstance(void* rclsid, void* pUnkOuter, DWORD dwClsContext, void* riid, LPVOID* ppv)");
        m.put("CoUninitialize", "void CoUninitialize(void)");

        // ── Network (Winsock2 / WinINet / WinHTTP) ──
        m.put("WSAStartup", "int WSAStartup(WORD wVersionRequired, WSADATA* lpWSAData)");
        m.put("WSACleanup", "int WSACleanup(void)");
        m.put("WSAGetLastError", "int WSAGetLastError(void)");
        m.put("socket", "uint64_t socket(int af, int type, int protocol)");
        m.put("connect", "int connect(uint64_t s, void* name, int namelen)");
        m.put("bind", "int bind(uint64_t s, void* addr, int namelen)");
        m.put("listen", "int listen(uint64_t s, int backlog)");
        m.put("accept", "uint64_t accept(uint64_t s, void* addr, int* addrlen)");
        m.put("send", "int send(uint64_t s, LPCSTR buf, int len, int flags)");
        m.put("recv", "int recv(uint64_t s, LPSTR buf, int len, int flags)");
        m.put("sendto", "int sendto(uint64_t s, LPCSTR buf, int len, int flags, void* to, int tolen)");
        m.put("recvfrom", "int recvfrom(uint64_t s, LPSTR buf, int len, int flags, void* from, int* fromlen)");
        m.put("closesocket", "int closesocket(uint64_t s)");
        m.put("setsockopt", "int setsockopt(uint64_t s, int level, int optname, LPCSTR optval, int optlen)");
        m.put("getaddrinfo", "int getaddrinfo(LPCSTR pNodeName, LPCSTR pServiceName, ADDRINFOA* pHints, ADDRINFOA** ppResult)");
        m.put("freeaddrinfo", "void freeaddrinfo(ADDRINFOA* pAddrInfo)");
        m.put("inet_pton", "int inet_pton(int Family, LPCSTR pszAddrString, PVOID pAddrBuf)");
        m.put("htons", "uint16_t htons(uint16_t hostshort)");
        m.put("htonl", "uint32_t htonl(uint32_t hostlong)");
        m.put("ntohs", "uint16_t ntohs(uint16_t netshort)");
        m.put("ntohl", "uint32_t ntohl(uint32_t netlong)");
        m.put("InternetOpenA", "HANDLE InternetOpenA(LPCSTR lpszAgent, DWORD dwAccessType, LPCSTR lpszProxy, LPCSTR lpszProxyBypass, DWORD dwFlags)");
        m.put("InternetOpenW", "HANDLE InternetOpenW(LPCWSTR lpszAgent, DWORD dwAccessType, LPCWSTR lpszProxy, LPCWSTR lpszProxyBypass, DWORD dwFlags)");
        m.put("InternetOpenUrlA", "HANDLE InternetOpenUrlA(HANDLE hInternet, LPCSTR lpszUrl, LPCSTR lpszHeaders, DWORD dwHeadersLength, DWORD dwFlags, ULONG_PTR dwContext)");
        m.put("InternetConnectA", "HANDLE InternetConnectA(HANDLE hInternet, LPCSTR lpszServerName, uint16_t nServerPort, LPCSTR lpszUserName, LPCSTR lpszPassword, DWORD dwService, DWORD dwFlags, ULONG_PTR dwContext)");
        m.put("HttpOpenRequestA", "HANDLE HttpOpenRequestA(HANDLE hConnect, LPCSTR lpszVerb, LPCSTR lpszObjectName, LPCSTR lpszVersion, LPCSTR lpszReferrer, LPCSTR* lplpszAcceptTypes, DWORD dwFlags, ULONG_PTR dwContext)");
        m.put("HttpSendRequestA", "BOOL HttpSendRequestA(HANDLE hRequest, LPCSTR lpszHeaders, DWORD dwHeadersLength, LPVOID lpOptional, DWORD dwOptionalLength)");
        m.put("InternetReadFile", "BOOL InternetReadFile(HANDLE hFile, LPVOID lpBuffer, DWORD dwNumberOfBytesToRead, DWORD* lpdwNumberOfBytesRead)");
        m.put("InternetCloseHandle", "BOOL InternetCloseHandle(HANDLE hInternet)");
        m.put("WinHttpOpen", "HANDLE WinHttpOpen(LPCWSTR pszAgentW, DWORD dwAccessType, LPCWSTR pszProxyW, LPCWSTR pszProxyBypassW, DWORD dwFlags)");
        m.put("WinHttpConnect", "HANDLE WinHttpConnect(HANDLE hSession, LPCWSTR pswzServerName, uint16_t nServerPort, DWORD dwReserved)");
        m.put("WinHttpOpenRequest", "HANDLE WinHttpOpenRequest(HANDLE hConnect, LPCWSTR pwszVerb, LPCWSTR pwszObjectName, LPCWSTR pwszVersion, LPCWSTR pwszReferrer, LPCWSTR* ppwszAcceptTypes, DWORD dwFlags)");
        m.put("WinHttpSendRequest", "BOOL WinHttpSendRequest(HANDLE hRequest, LPCWSTR lpszHeaders, DWORD dwHeadersLength, LPVOID lpOptional, DWORD dwOptionalLength, DWORD dwTotalLength, ULONG_PTR dwContext)");
        m.put("WinHttpReceiveResponse", "BOOL WinHttpReceiveResponse(HANDLE hRequest, LPVOID lpReserved)");
        m.put("WinHttpReadData", "BOOL WinHttpReadData(HANDLE hRequest, LPVOID lpBuffer, DWORD dwNumberOfBytesToRead, DWORD* lpdwNumberOfBytesRead)");
        m.put("WinHttpCloseHandle", "BOOL WinHttpCloseHandle(HANDLE hInternet)");

        // ── CryptoAPI / CNG BCrypt / DPAPI / OpenSSL & BoringSSL ──
        m.put("BCryptOpenAlgorithmProvider", "NTSTATUS BCryptOpenAlgorithmProvider(PVOID* phAlgorithm, LPCWSTR pszAlgId, LPCWSTR pszImplementation, ULONG dwFlags)");
        m.put("BCryptCloseAlgorithmProvider", "NTSTATUS BCryptCloseAlgorithmProvider(PVOID hAlgorithm, ULONG dwFlags)");
        m.put("BCryptGenerateSymmetricKey", "NTSTATUS BCryptGenerateSymmetricKey(PVOID hAlgorithm, PVOID* phKey, BYTE* pbKeyObject, ULONG cbKeyObject, BYTE* pbSecret, ULONG cbSecret, ULONG dwFlags)");
        m.put("BCryptEncrypt", "NTSTATUS BCryptEncrypt(PVOID hKey, BYTE* pbInput, ULONG cbInput, PVOID pPaddingInfo, BYTE* pbIV, ULONG cbIV, BYTE* pbOutput, ULONG cbOutput, ULONG* pcbResult, ULONG dwFlags)");
        m.put("BCryptDecrypt", "NTSTATUS BCryptDecrypt(PVOID hKey, BYTE* pbInput, ULONG cbInput, PVOID pPaddingInfo, BYTE* pbIV, ULONG cbIV, BYTE* pbOutput, ULONG cbOutput, ULONG* pcbResult, ULONG dwFlags)");
        m.put("BCryptCreateHash", "NTSTATUS BCryptCreateHash(PVOID hAlgorithm, PVOID* phHash, BYTE* pbHashObject, ULONG cbHashObject, BYTE* pbSecret, ULONG cbSecret, ULONG dwFlags)");
        m.put("BCryptHashData", "NTSTATUS BCryptHashData(PVOID hHash, BYTE* pbInput, ULONG cbInput, ULONG dwFlags)");
        m.put("BCryptFinishHash", "NTSTATUS BCryptFinishHash(PVOID hHash, BYTE* pbOutput, ULONG cbOutput, ULONG dwFlags)");
        m.put("BCryptDestroyHash", "NTSTATUS BCryptDestroyHash(PVOID hHash)");
        m.put("BCryptDestroyKey", "NTSTATUS BCryptDestroyKey(PVOID hKey)");
        m.put("BCryptGenRandom", "NTSTATUS BCryptGenRandom(PVOID hAlgorithm, BYTE* pbBuffer, ULONG cbBuffer, ULONG dwFlags)");
        m.put("CryptAcquireContextW", "BOOL CryptAcquireContextW(HANDLE* phProv, LPCWSTR szContainer, LPCWSTR szProvider, DWORD dwProvType, DWORD dwFlags)");
        m.put("CryptCreateHash", "BOOL CryptCreateHash(HANDLE hProv, DWORD Algid, HANDLE hKey, DWORD dwFlags, HANDLE* phHash)");
        m.put("CryptHashData", "BOOL CryptHashData(HANDLE hHash, BYTE* pbData, DWORD dwDataLen, DWORD dwFlags)");
        m.put("CryptDeriveKey", "BOOL CryptDeriveKey(HANDLE hProv, DWORD Algid, HANDLE hBaseData, DWORD dwFlags, HANDLE* phKey)");
        m.put("CryptEncrypt", "BOOL CryptEncrypt(HANDLE hKey, HANDLE hHash, BOOL Final, DWORD dwFlags, BYTE* pbData, DWORD* pdwDataLen, DWORD dwBufLen)");
        m.put("CryptDecrypt", "BOOL CryptDecrypt(HANDLE hKey, HANDLE hHash, BOOL Final, DWORD dwFlags, BYTE* pbData, DWORD* pdwDataLen)");
        m.put("CryptProtectData", "BOOL CryptProtectData(DATA_BLOB* pDataIn, LPCWSTR szDataDescr, DATA_BLOB* pOptionalEntropy, PVOID pvReserved, PVOID pPromptStruct, DWORD dwFlags, DATA_BLOB* pDataOut)");
        m.put("CryptUnprotectData", "BOOL CryptUnprotectData(DATA_BLOB* pDataIn, LPWSTR* ppszDataDescr, DATA_BLOB* pOptionalEntropy, PVOID pvReserved, PVOID pPromptStruct, DWORD dwFlags, DATA_BLOB* pDataOut)");
        m.put("EVP_EncryptInit_ex", "int EVP_EncryptInit_ex(EVP_CIPHER_CTX* ctx, void* type, void* impl, uint8_t* key, uint8_t* iv)");
        m.put("EVP_EncryptUpdate", "int EVP_EncryptUpdate(EVP_CIPHER_CTX* ctx, uint8_t* out, int* outl, uint8_t* in, int inl)");
        m.put("EVP_EncryptFinal_ex", "int EVP_EncryptFinal_ex(EVP_CIPHER_CTX* ctx, uint8_t* out, int* outl)");
        m.put("EVP_DecryptInit_ex", "int EVP_DecryptInit_ex(EVP_CIPHER_CTX* ctx, void* type, void* impl, uint8_t* key, uint8_t* iv)");
        m.put("EVP_DecryptUpdate", "int EVP_DecryptUpdate(EVP_CIPHER_CTX* ctx, uint8_t* out, int* outl, uint8_t* in, int inl)");
        m.put("EVP_DecryptFinal_ex", "int EVP_DecryptFinal_ex(EVP_CIPHER_CTX* ctx, uint8_t* outm, int* outl)");
        m.put("EVP_DigestInit_ex", "int EVP_DigestInit_ex(void* ctx, void* type, void* impl)");
        m.put("EVP_DigestUpdate", "int EVP_DigestUpdate(void* ctx, void* d, size_t cnt)");
        m.put("EVP_DigestFinal_ex", "int EVP_DigestFinal_ex(void* ctx, uint8_t* md, uint32_t* s)");
        m.put("SHA256_Init", "int SHA256_Init(SHA256_CTX* c)");
        m.put("SHA256_Update", "int SHA256_Update(SHA256_CTX* c, void* data, size_t len)");
        m.put("SHA256_Final", "int SHA256_Final(uint8_t* md, SHA256_CTX* c)");
        m.put("AES_set_encrypt_key", "int AES_set_encrypt_key(uint8_t* userKey, int bits, AES_KEY* key)");
        m.put("AES_set_decrypt_key", "int AES_set_decrypt_key(uint8_t* userKey, int bits, AES_KEY* key)");
        m.put("AES_encrypt", "void AES_encrypt(uint8_t* in, uint8_t* out, AES_KEY* key)");
        m.put("AES_decrypt", "void AES_decrypt(uint8_t* in, uint8_t* out, AES_KEY* key)");
        m.put("SSL_read", "int SSL_read(void* ssl, void* buf, int num)");
        m.put("SSL_write", "int SSL_write(void* ssl, void* buf, int num)");
        m.put("SSL_connect", "int SSL_connect(void* ssl)");

        // ── C Standard Library / UCRT / glibc / POSIX ──
        m.put("malloc", "void* malloc(size_t size)");
        m.put("calloc", "void* calloc(size_t nmemb, size_t size)");
        m.put("realloc", "void* realloc(void* ptr, size_t size)");
        m.put("free", "void free(void* ptr)");
        m.put("aligned_alloc", "void* aligned_alloc(size_t alignment, size_t size)");
        m.put("memcpy", "void* memcpy(void* dest, const void* src, size_t n)");
        m.put("memmove", "void* memmove(void* dest, const void* src, size_t n)");
        m.put("memset", "void* memset(void* s, int c, size_t n)");
        m.put("memcmp", "int memcmp(const void* s1, const void* s2, size_t n)");
        m.put("memchr", "void* memchr(const void* s, int c, size_t n)");
        m.put("strlen", "size_t strlen(const char* s)");
        m.put("strnlen", "size_t strnlen(const char* s, size_t maxlen)");
        m.put("strcpy", "char* strcpy(char* dest, const char* src)");
        m.put("strncpy", "char* strncpy(char* dest, const char* src, size_t n)");
        m.put("strcat", "char* strcat(char* dest, const char* src)");
        m.put("strncat", "char* strncat(char* dest, const char* src, size_t n)");
        m.put("strcmp", "int strcmp(const char* s1, const char* s2)");
        m.put("strncmp", "int strncmp(const char* s1, const char* s2, size_t n)");
        m.put("stricmp", "int stricmp(const char* s1, const char* s2)");
        m.put("_stricmp", "int _stricmp(const char* s1, const char* s2)");
        m.put("strcasecmp", "int strcasecmp(const char* s1, const char* s2)");
        m.put("strchr", "char* strchr(const char* s, int c)");
        m.put("strrchr", "char* strrchr(const char* s, int c)");
        m.put("strstr", "char* strstr(const char* haystack, const char* needle)");
        m.put("strtok", "char* strtok(char* str, const char* delim)");
        m.put("strdup", "char* strdup(const char* s)");
        m.put("wcslen", "size_t wcslen(const uint16_t* s)");
        m.put("wcscmp", "int wcscmp(const uint16_t* s1, const uint16_t* s2)");
        m.put("wcsncmp", "int wcsncmp(const uint16_t* s1, const uint16_t* s2, size_t n)");
        m.put("wcscpy", "uint16_t* wcscpy(uint16_t* dest, const uint16_t* src)");
        m.put("wcschr", "uint16_t* wcschr(const uint16_t* s, uint16_t c)");
        m.put("wcsstr", "uint16_t* wcsstr(const uint16_t* haystack, const uint16_t* needle)");
        m.put("printf", "int printf(const char* format)");
        m.put("fprintf", "int fprintf(void* stream, const char* format)");
        m.put("sprintf", "int sprintf(char* str, const char* format)");
        m.put("snprintf", "int snprintf(char* str, size_t size, const char* format)");
        m.put("vsnprintf", "int vsnprintf(char* str, size_t size, const char* format, void* ap)");
        m.put("sscanf", "int sscanf(const char* str, const char* format)");
        m.put("puts", "int puts(const char* s)");
        m.put("fputs", "int fputs(const char* s, void* stream)");
        m.put("putchar", "int putchar(int c)");
        m.put("getchar", "int getchar(void)");
        m.put("fgets", "char* fgets(char* s, int size, void* stream)");
        m.put("fopen", "void* fopen(const char* pathname, const char* mode)");
        m.put("fclose", "int fclose(void* stream)");
        m.put("fread", "size_t fread(void* ptr, size_t size, size_t nmemb, void* stream)");
        m.put("fwrite", "size_t fwrite(const void* ptr, size_t size, size_t nmemb, void* stream)");
        m.put("fseek", "int fseek(void* stream, long offset, int whence)");
        m.put("ftell", "long ftell(void* stream)");
        m.put("fflush", "int fflush(void* stream)");
        m.put("atoi", "int atoi(const char* nptr)");
        m.put("atol", "long atol(const char* nptr)");
        m.put("atoll", "int64_t atoll(const char* nptr)");
        m.put("strtol", "long strtol(const char* nptr, char** endptr, int base)");
        m.put("strtoul", "uint64_t strtoul(const char* nptr, char** endptr, int base)");
        m.put("strtoll", "int64_t strtoll(const char* nptr, char** endptr, int base)");
        m.put("strtoull", "uint64_t strtoull(const char* nptr, char** endptr, int base)");
        m.put("strtod", "double strtod(const char* nptr, char** endptr)");
        m.put("qsort", "void qsort(void* base, size_t nmemb, size_t size, void* compar)");
        m.put("bsearch", "void* bsearch(const void* key, const void* base, size_t nmemb, size_t size, void* compar)");
        m.put("rand", "int rand(void)");
        m.put("srand", "void srand(uint32_t seed)");
        m.put("time", "int64_t time(int64_t* tloc)");
        m.put("clock", "int64_t clock(void)");
        m.put("exit", "void exit(int status)");
        m.put("_exit", "void _exit(int status)");
        m.put("abort", "void abort(void)");
        m.put("atexit", "int atexit(void* function)");
        m.put("getenv", "char* getenv(const char* name)");
        m.put("system", "int system(const char* command)");
        m.put("open", "int open(const char* pathname, int flags, uint32_t mode)");
        m.put("close", "int close(int fd)");
        m.put("read", "int64_t read(int fd, void* buf, size_t count)");
        m.put("write", "int64_t write(int fd, const void* buf, size_t count)");
        m.put("lseek", "int64_t lseek(int fd, int64_t offset, int whence)");
        m.put("ioctl", "int ioctl(int fd, uint64_t request, void* argp)");
        m.put("fcntl", "int fcntl(int fd, int cmd, uint64_t arg)");
        m.put("mmap", "void* mmap(void* addr, size_t length, int prot, int flags, int fd, int64_t offset)");
        m.put("munmap", "int munmap(void* addr, size_t length)");
        m.put("mprotect", "int mprotect(void* addr, size_t len, int prot)");
        m.put("fork", "int fork(void)");
        m.put("execve", "int execve(const char* pathname, char** argv, char** envp)");
        m.put("waitpid", "int waitpid(int pid, int* wstatus, int options)");
        m.put("kill", "int kill(int pid, int sig)");
        m.put("getpid", "int getpid(void)");
        m.put("getppid", "int getppid(void)");
        m.put("getuid", "uint32_t getuid(void)");
        m.put("geteuid", "uint32_t geteuid(void)");
        m.put("ptrace", "int64_t ptrace(int request, int pid, void* addr, void* data)");
        m.put("dlopen", "void* dlopen(const char* filename, int flags)");
        m.put("dlsym", "void* dlsym(void* handle, const char* symbol)");
        m.put("dlclose", "int dlclose(void* handle)");
        m.put("pthread_create", "int pthread_create(void* thread, void* attr, void* start_routine, void* arg)");
        m.put("pthread_join", "int pthread_join(uint64_t thread, void** retval)");
        m.put("pthread_mutex_lock", "int pthread_mutex_lock(void* mutex)");
        m.put("pthread_mutex_unlock", "int pthread_mutex_unlock(void* mutex)");
        m.put("epoll_create1", "int epoll_create1(int flags)");
        m.put("epoll_ctl", "int epoll_ctl(int epfd, int op, int fd, epoll_event* event)");
        m.put("epoll_wait", "int epoll_wait(int epfd, epoll_event* events, int maxevents, int timeout)");
        m.put("clock_gettime", "int clock_gettime(int clk_id, timespec* tp)");
        m.put("nanosleep", "int nanosleep(timespec* req, timespec* rem)");
        m.put("prctl", "int prctl(int option, uint64_t arg2, uint64_t arg3, uint64_t arg4, uint64_t arg5)");
        m.put("seccomp", "int seccomp(uint32_t operation, uint32_t flags, void* args)");
        m.put("sigaction", "int sigaction(int signum, void* act, void* oldact)");
        m.put("syscall", "int64_t syscall(int64_t number)");
        m.put("getrandom", "int64_t getrandom(void* buf, size_t buflen, uint32_t flags)");
        m.put("stat", "int stat(const char* pathname, void* statbuf)");
        m.put("fstat", "int fstat(int fd, void* statbuf)");
        m.put("unlink", "int unlink(const char* pathname)");
        m.put("chmod", "int chmod(const char* pathname, uint32_t mode)");
        m.put("mkdir", "int mkdir(const char* pathname, uint32_t mode)");
        m.put("pipe", "int pipe(int* pipefd)");
        m.put("dup2", "int dup2(int oldfd, int newfd)");
        m.put("select", "int select(int nfds, void* readfds, void* writefds, void* exceptfds, timeval* timeout)");
        m.put("poll", "int poll(void* fds, uint64_t nfds, int timeout)");
        m.put("sin", "double sin(double x)");
        m.put("cos", "double cos(double x)");
        m.put("sqrt", "double sqrt(double x)");
        m.put("pow", "double pow(double x, double y)");
        m.put("exp", "double exp(double x)");
        m.put("log", "double log(double x)");
        m.put("floor", "double floor(double x)");
        m.put("ceil", "double ceil(double x)");
        m.put("fabs", "double fabs(double x)");
        m.put("atan2", "double atan2(double y, double x)");
        m.put("__cxa_throw", "void __cxa_throw(void* thrown_exception, void* tinfo, void* dest)");
        m.put("__cxa_allocate_exception", "void* __cxa_allocate_exception(size_t thrown_size)");
        m.put("__cxa_begin_catch", "void* __cxa_begin_catch(void* exceptionObject)");
        m.put("__cxa_end_catch", "void __cxa_end_catch(void)");
        m.put("__cxa_guard_acquire", "int __cxa_guard_acquire(int64_t* guard_object)");
        m.put("__cxa_guard_release", "void __cxa_guard_release(int64_t* guard_object)");
        m.put("__stack_chk_fail", "void __stack_chk_fail(void)");
        m.put("__libc_start_main", "int __libc_start_main(void* main, int argc, char** ubp_av, void* init, void* fini, void* rtld_fini, void* stack_end)");
        return Collections.unmodifiableMap(m);
    }
}
