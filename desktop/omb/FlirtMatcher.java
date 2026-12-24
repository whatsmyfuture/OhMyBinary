package omb;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * FLIRT-style library & compiler runtime function signature matcher (x86/x64 + ARM64).
 * Uses a 256-bucket first-byte dispatch table so 1.5M+ function Chromium/Edge binaries
 * scan in milliseconds, plus supports external `.ombflirt` and `.json` signature packs.
 */
final class FlirtMatcher {
    record Sig(String name, String category, Image.Isa isa, int[] pattern, boolean bodyScan) {
        Sig(String name, String category, int[] pattern) {
            this(name, category, Image.Isa.X86, pattern, category.startsWith("Crypto ") || category.startsWith("Hash "));
        }
        boolean matches(byte[] data, int offset, int size) {
            if (size < pattern.length || offset < 0 || offset + pattern.length > data.length) return false;
            for (int i = 0; i < pattern.length; i++) {
                if (pattern[i] >= 0 && (data[offset + i] & 0xff) != pattern[i]) return false;
            }
            return true;
        }
    }

    record Hit(long rva, String name, String category) {}

    private static final Pattern JSON_OBJ = Pattern.compile("\\{[^{}]*}");
    private static final Pattern JSON_FIELD = Pattern.compile("\"([A-Za-z0-9_]+)\"\\s*:\\s*\"([^\"]*)\"");

    private static final List<Sig> BUILTIN = buildBuiltin();

    private static List<Sig> buildBuiltin() {
        List<Sig> s = new ArrayList<>(200);
        // ── MSVC x64 Security Cookie / Stack Probe / CFG ──
        s.add(sig("__security_check_cookie", "MSVC CRT", "48 3B 0D ?? ?? ?? ?? 75 ?? 48 C1 C1 10 66 F7 C1 FF FF"));
        s.add(sig("__security_check_cookie", "MSVC CRT", "48 3B 0D ?? ?? ?? ?? 75 ?? 48 C1 C1 10"));
        s.add(sig("__security_init_cookie", "MSVC CRT", "48 83 EC 28 48 8B 05 ?? ?? ?? ?? 48 85 C0 74 ?? 48 B9 32 A2 DF 2D 99 2B 00 00"));
        s.add(sig("__security_init_cookie_v2", "MSVC CRT", "48 89 5C 24 08 57 48 83 EC 20 48 8B 05 ?? ?? ?? ?? 48 B9 32 A2 DF 2D 99 2B 00 00"));
        s.add(sig("__report_gsfailure", "MSVC CRT", "48 83 EC 28 B9 02 00 00 00 CD 29"));
        s.add(sig("__report_gsfailure_win10", "MSVC CRT", "48 89 4C 24 08 48 83 EC 28 B9 02 00 00 00 CD 29"));
        s.add(sig("__report_rangecheckfailure", "MSVC CRT", "B9 08 00 00 00 CD 29"));
        s.add(sig("__report_securityfailure", "MSVC CRT", "48 83 EC 28 CD 29"));
        s.add(sig("__chkstk", "MSVC CRT", "48 83 EC 10 4C 89 14 24 4C 89 5C 24 08"));
        s.add(sig("__chkstk", "MSVC CRT", "48 83 EC 10 4C 89 14 24 4C 89 5C 24 08 4D 33 DB"));
        s.add(sig("__chkstk_ms", "MinGW/LLVM CRT", "51 50 48 3D 00 10 00 00 4C 8D 54 24 18"));
        s.add(sig("___chkstk_ms", "LLVM/Rust CRT", "51 50 48 81 F8 00 10 00 00 72 ?? 4C 8D 5C 24 18"));
        s.add(sig("_guard_dispatch_icall_nop", "MSVC CFG", "FF E0 CC"));
        s.add(sig("_guard_check_icall_nop", "MSVC CFG", "C3 CC CC CC"));
        s.add(sig("_guard_xfg_dispatch_icall_nop", "MSVC CFG", "48 FF E0 CC"));
        s.add(sig("__tailMerge_stub", "MSVC DelayLoad", "48 89 4C 24 08 48 89 54 24 10 4C 89 44 24 18 4C 89 4C 24 20"));

        // ── MSVC x64 Exception Handling & Startup ──
        s.add(sig("__GSHandlerCheck", "MSVC EH", "48 83 EC 28 48 8B 44 24 50 4D 8B D1 48 8B D1"));
        s.add(sig("__GSHandlerCheck_SEH", "MSVC EH", "48 83 EC 28 48 8B 44 24 50 48 8B 4C 24 40"));
        s.add(sig("__GSHandlerCheck_EH", "MSVC EH", "48 83 EC 28 48 8B 44 24 50 48 8B 54 24 48"));
        s.add(sig("__GSHandlerCheck_EH4", "MSVC EH", "48 83 EC 28 48 8B 44 24 50 48 89 54 24 38"));
        s.add(sig("__C_specific_handler", "MSVC EH", "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 41 54 41 55 41 56 41 57 48 83 EC 40"));
        s.add(sig("__CxxFrameHandler3", "MSVC C++ EH", "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 30 49 8B F1"));
        s.add(sig("__CxxFrameHandler4", "MSVC C++ EH", "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 40 49 8B D9"));
        s.add(sig("__scrt_common_main_seh", "MSVC Startup", "48 89 5C 24 08 57 48 83 EC 20 65 48 8B 04 25 30 00 00 00"));
        s.add(sig("__scrt_common_main_seh", "MSVC Startup", "48 83 EC 28 E8 ?? ?? ?? ?? 84 C0 75 ?? B9 07 00 00 00"));
        s.add(sig("__scrt_initialize_crt", "MSVC Startup", "48 83 EC 28 84 C9 75 ?? C6 05 ?? ?? ?? ?? 01"));
        s.add(sig("__scrt_uninitialize_crt", "MSVC Startup", "80 3D ?? ?? ?? ?? 00 74 ?? 84 D2 75 ??"));
        s.add(sig("__scrt_acquire_startup_lock", "MSVC Startup", "65 48 8B 04 25 30 00 00 00 48 8B 50 08 33 C0 F0 48 0F B1 15"));
        s.add(sig("__scrt_release_startup_lock", "MSVC Startup", "84 C9 75 ?? 33 C0 48 87 05 ?? ?? ?? ?? C3"));
        s.add(sig("__scrt_is_nonwritable_in_current_image", "MSVC Startup", "48 8D 05 ?? ?? ?? ?? 48 2B C8 48 8B D1"));
        s.add(sig("__scrt_initialize_onexit_tables", "MSVC Startup", "40 53 48 83 EC 20 80 3D ?? ?? ?? ?? 00 0F B6 D9"));
        s.add(sig("__scrt_fastfail", "MSVC Startup", "48 83 EC 28 48 89 4C 24 30 65 48 8B 04 25 60 00 00 00"));
        s.add(sig("__scrt_dllmain_crt_thread_attach", "MSVC Startup", "48 83 EC 28 E8 ?? ?? ?? ?? 84 C0 74 ?? E8 ?? ?? ?? ?? 84 C0"));
        s.add(sig("__scrt_dllmain_crt_thread_detach", "MSVC Startup", "48 83 EC 28 E8 ?? ?? ?? ?? E8 ?? ?? ?? ?? B0 01 48 83 C4 28 C3"));
        s.add(sig("__isa_available_init", "MSVC CRT", "48 83 EC 28 48 89 5C 24 20 33 C0 0F A2"));
        s.add(sig("_Init_thread_header", "MSVC C++", "48 83 EC 28 48 89 5C 24 30 48 8B D9 E8 ?? ?? ?? ?? 8B 03"));
        s.add(sig("_Init_thread_footer", "MSVC C++", "48 83 EC 28 48 89 5C 24 30 48 8B D9 E8 ?? ?? ?? ?? B8 01 00 00 00"));
        s.add(sig("_Init_thread_abort", "MSVC C++", "48 83 EC 28 48 89 5C 24 30 48 8B D9 E8 ?? ?? ?? ?? C7 03 00 00 00 00"));
        s.add(sig("__acrt_iob_func", "MSVC UCRT", "48 63 C1 48 8D 0D ?? ?? ?? ?? 48 6B C0 30 48 03 C1 C3"));
        s.add(sig("__stdio_common_vfprintf", "MSVC UCRT", "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 41 56 41 57 48 83 EC 30 49 8B F1"));
        s.add(sig("__delayLoadHelper2", "MSVC DelayLoad", "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 41 54 41 55 41 56 41 57 48 83 EC 50"));
        s.add(sig("TlsCallback_stub", "PE TLS", "83 FA 01 75 ?? 48 8B"));

        // ── CRT Memory & String Routines (ERMS / SSE2 / AVX2 / Scalar) ──
        s.add(sig("memcpy_erms", "CRT Memory", "48 8B C1 4C 8B C9 49 83 F8 20"));
        s.add(sig("memcpy_avx2", "CRT Memory", "48 8B C1 49 83 F8 20 72 ?? 49 83 F8 40"));
        s.add(sig("memcpy_rep_movsb", "CRT Memory", "48 89 F8 48 89 D1 F3 A4 C3"));
        s.add(sig("memmove_erms", "CRT Memory", "48 8B C1 4C 8B D1 4C 2B D2 49 3B D0"));
        s.add(sig("memmove_avx2", "CRT Memory", "48 8B C1 4C 2B C2 4C 3B C0"));
        s.add(sig("memset_erms", "CRT Memory", "4C 8B D9 0F B6 D2 49 B8 01 01 01 01 01 01 01 01"));
        s.add(sig("memset_avx2", "CRT Memory", "4C 8B D9 0F B6 D2 49 B8 01 01 01 01 01 01 01 01 49 0F AF D0"));
        s.add(sig("memset_rep_stosb", "CRT Memory", "48 89 F8 40 88 F0 48 89 D1 F3 AA C3"));
        s.add(sig("memcmp_sse2", "CRT Memory", "49 83 F8 08 72 ?? 48 2B D1"));
        s.add(sig("memcmp_avx2", "CRT Memory", "49 83 F8 20 72 ?? C5 FE 6F 01"));
        s.add(sig("memchr_sse2", "CRT Memory", "4D 85 C0 74 ?? 66 0F 6E C2 66 0F 60 C0"));
        s.add(sig("strlen_scalar", "CRT String", "48 8B C1 48 F7 D0 48 83 E1 07"));
        s.add(sig("strlen_sse2", "CRT String", "48 8B C1 83 E1 0F 74 ?? 66 0F EF C0"));
        s.add(sig("strlen_avx2", "CRT String", "C5 F9 EF C0 89 C8 83 E0 1F"));
        s.add(sig("strnlen_sse2", "CRT String", "48 85 D2 74 ?? 48 8B C1 66 0F EF C0"));
        s.add(sig("strcmp_sse2", "CRT String", "48 2B D1 0F 1F 40 00 0F B6 01"));
        s.add(sig("strncmp_loop", "CRT String", "4D 85 C0 74 ?? 0F B6 01 0F B6 02"));
        s.add(sig("strcpy_scalar", "CRT String", "48 8B C1 48 2B D1 0F B6 04 0A 88 01"));
        s.add(sig("strchr_sse2", "CRT String", "66 0F 6E C2 66 0F 60 C0 66 0F 61 C0"));
        s.add(sig("strrchr_sse2", "CRT String", "45 33 C0 66 0F 6E C2 66 0F 60 C0"));
        s.add(sig("strstr_stub", "CRT String", "0F B6 02 84 C0 75 ?? 48 8B C1 C3"));
        s.add(sig("wcslen_sse2", "CRT String", "48 8B C1 F6 C1 01 75 ?? 66 0F EF C0"));
        s.add(sig("wcscmp_loop", "CRT String", "0F B7 01 0F B7 02 66 3B C2 75 ?? 66 85 C0"));
        s.add(sig("wcscpy_loop", "CRT String", "48 8B C1 48 2B D1 0F B7 04 0A 66 89 01"));
        s.add(sig("atoi_loop", "CRT Stdlib", "33 C0 0F B6 11 80 EA 30 80 FA 09"));
        s.add(sig("qsort_stub", "CRT Stdlib", "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 41 54 41 55 41 56 41 57 48 81 EC"));
        s.add(sig("bsearch_loop", "CRT Stdlib", "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 41 54 41 55 41 56 41 57 48 83 EC 20 4C 8B F1"));

        // ── MSVC C++ Allocators / RTTI / STL / Math ──
        s.add(sig("operator_new_x64", "MSVC C++", "48 83 EC 28 48 8B D9 E8 ?? ?? ?? ?? 48 85 C0 75 ??"));
        s.add(sig("operator_delete_x64", "MSVC C++", "48 83 EC 28 E8 ?? ?? ?? ?? 48 83 C4 28 C3"));
        s.add(sig("operator_delete_sized", "MSVC C++", "E9 ?? ?? ?? ?? CC CC CC"));
        s.add(sig("_CxxThrowException", "MSVC C++ EH", "48 83 EC 48 48 89 54 24 28 48 89 4C 24 20"));
        s.add(sig("__RTDynamicCast", "MSVC C++ RTTI", "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 41 54 41 55 41 56 41 57 48 83 EC 30"));
        s.add(sig("__RTtypeid", "MSVC C++ RTTI", "48 89 5C 24 08 57 48 83 EC 20 48 85 C9 74 ?? 48 8B 01"));
        s.add(sig("_purecall", "MSVC C++", "48 83 EC 28 E8 ?? ?? ?? ?? B9 19 00 00 00"));
        s.add(sig("std::string::_Tidy_deallocate", "MSVC STL", "48 83 79 18 10 72 ?? 48 8B 11 48 8B 41 18"));
        s.add(sig("std::string::c_str", "MSVC STL", "48 83 79 18 10 48 8B C1 72 ?? 48 8B 01 C3"));
        s.add(sig("std::_Xlength_error", "MSVC STL", "48 83 EC 28 48 8D 15 ?? ?? ?? ?? E8 ?? ?? ?? ?? CC"));
        s.add(sig("std::_Xout_of_range", "MSVC STL", "48 83 EC 28 48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? CC"));
        s.add(sig("std::vector::size", "MSVC STL", "48 8B 41 08 48 2B 01 48 C1 F8 03 C3"));
        s.add(sig("__std_exception_copy", "MSVC C++", "48 89 5C 24 08 57 48 83 EC 20 48 8B DA 48 8B F9 80 79 08 00"));
        s.add(sig("__std_exception_destroy", "MSVC C++", "48 89 5C 24 08 57 48 83 EC 20 48 8B D9 80 79 08 00 74"));

        // ── Clang / LLVM / Chromium / PartitionAlloc / libc++ / BoringSSL / Abseil ──
        s.add(sig("clang_chkstk_x64", "Clang/Chromium", "41 52 41 53 4D 8D 5C 24 18 4C 2B D8 49 3B DC"));
        s.add(sig("clang_trap_ud2", "Clang/Chromium", "0F 0B CC"));
        s.add(sig("chromium_immediate_crash", "Chromium", "CC 0F 0B"));
        s.add(sig("chromium_base_check_fail", "Chromium", "48 83 EC 28 E8 ?? ?? ?? ?? CC 0F 0B"));
        s.add(sig("libcxx_string_dealloc", "libc++/Chromium", "F6 01 01 74 ?? 48 8B 49 10 E9 ?? ?? ?? ?? C3"));
        s.add(sig("libcxx_string_data_ptr", "libc++/Chromium", "F6 01 01 48 8D 41 01 48 0F 45 41 10 C3"));
        s.add(sig("libcxx_string_size", "libc++/Chromium", "0F B6 01 F6 C0 01 74 ?? 48 8B 41 08 C3"));
        s.add(sig("libcxx_vector_size_qword", "libc++/Chromium", "48 8B 41 08 48 2B 01 48 C1 F8 03 C3"));
        s.add(sig("partition_alloc_fast_free", "Chromium PA", "48 85 C9 74 ?? 48 89 C8 48 25 00 00 E0 FF"));
        s.add(sig("partition_alloc_slot_span", "Chromium PA", "48 89 C8 48 25 00 00 E0 FF 48 05 00 10 00 00"));
        s.add(sig("v8_smi_tag_check", "Chromium V8", "A8 01 75 ?? 48 D1 F8"));
        s.add(sig("v8_isolate_current", "Chromium V8", "65 48 8B 04 25 58 00 00 00 48 8B 00"));
        s.add(sig("boringssl_cleanse", "BoringSSL", "48 85 D2 74 ?? 31 C0 48 89 D1 F3 AA C3"));
        s.add(sig("boringssl_crypto_memcmp", "BoringSSL", "4D 85 C0 74 ?? 31 C0 0F 1F 00"));
        s.add(sig("boringssl_sha256_block_avx2", "BoringSSL", "55 53 56 57 41 54 41 55 41 56 41 57 C5 F8 77"));
        s.add(sig("boringssl_aes_hw_encrypt", "BoringSSL", "F3 0F 6F 01 8B 82 F0 00 00 00"));
        s.add(sig("boringssl_chacha20_avx2", "BoringSSL", "48 83 FA 00 74 ?? 55 48 89 E5"));
        s.add(sig("absl_raw_hash_ctrl_match", "Abseil/Chromium", "66 0F 6E C2 66 0F 60 C0 66 0F 61 C0 66 0F 74"));
        s.add(sig("absl_cityhash_mix", "Abseil/Chromium", "49 B8 9D DF EA 0E B3 82 D6 9B"));
        s.add(sig("clang_cxa_guard_acquire", "Clang C++", "80 39 00 75 ?? 48 83 EC 28"));
        s.add(sig("clang_cxa_atexit", "Clang C++", "48 83 EC 28 4C 8B C9 48 8B CA"));
        s.add(sig("llvm_bswap64_helper", "LLVM Runtime", "48 89 C8 48 0F C8 C3"));
        s.add(sig("llvm_ctpop64_helper", "LLVM Runtime", "F3 48 0F B8 C1 C3"));
        s.add(sig("llvm_udivti3_stub", "LLVM Runtime", "48 89 5C 24 08 57 48 83 EC 20 49 8B D9 49 85 C8"));

        // ── MSVC x86-32 CRT / EH / Security Cookie ──
        s.add(sig("__security_check_cookie_32", "MSVC32 CRT", "3B 0D ?? ?? ?? ?? 75 ?? C3"));
        s.add(sig("__alloca_probe_16", "MSVC32 CRT", "51 8D 4C 24 08 2B C8 83 E1 0F 03 C1 1B C9 0B C1"));
        s.add(sig("__chkstk_32", "MSVC32 CRT", "51 8D 4C 24 04 3D 00 10 00 00"));
        s.add(sig("__SEH_prolog4", "MSVC32 EH", "68 ?? ?? ?? ?? 64 FF 35 00 00 00 00 8B 44 24 10"));
        s.add(sig("__SEH_epilog4", "MSVC32 EH", "8B 4D F0 64 89 0D 00 00 00 00 59 5F 5E 5B C9"));
        s.add(sig("_EH_prolog3", "MSVC32 EH", "50 64 FF 35 00 00 00 00 8D 44 24 0C"));
        s.add(sig("__EH_epilog3", "MSVC32 EH", "8B 4D F4 64 89 0D 00 00 00 00 59 5F 5E 5B C9 C3"));
        s.add(sig("__allmul_32", "MSVC32 Math", "8B 44 24 08 8B 4C 24 10 0B C8 8B 4C 24 0C 75"));
        s.add(sig("__alldiv_32", "MSVC32 Math", "57 56 53 33 FF 8B 44 24 14 0B C0 7D"));
        s.add(sig("__aulldiv_32", "MSVC32 Math", "53 56 8B 44 24 18 0B C0 75"));
        s.add(sig("__allshl_32", "MSVC32 Math", "80 F9 40 73 ?? 80 F9 20 73 ?? 0F A5 C2 D3 E0 C3"));
        s.add(sig("__allshr_32", "MSVC32 Math", "80 F9 40 73 ?? 80 F9 20 73 ?? 0F AD D0 C1 FA"));
        s.add(sig("memcpy_x86", "CRT32 Memory", "55 8B EC 57 56 8B 75 0C 8B 4D 10 8B 7D 08 F3 A4"));
        s.add(sig("memset_x86", "CRT32 Memory", "55 8B EC 57 8B 7D 08 8B 4D 10 0F B6 45 0C F3 AA"));
        s.add(sig("strlen_x86", "CRT32 String", "8B 4C 24 04 F7 C1 03 00 00 00 74"));
        s.add(sig("__RTC_CheckEsp", "MSVC Debug", "75 ?? C3"));

        // ── GCC / Clang / MinGW / glibc ELF64 Startup & Runtime ──
        s.add(sig("_start_elf64", "ELF64 CRT", "31 ED 49 89 D1 5E 48 89 E2 48 83 E4 F0 50 54"));
        s.add(sig("_start_elf64_cet", "ELF64 CRT", "F3 0F 1E FA 31 ED 49 89 D1 5E 48 89 E2"));
        s.add(sig("__libc_csu_init", "ELF64 CRT", "41 57 41 89 FF 41 56 49 89 F6 41 55 49 89 D5 41 54"));
        s.add(sig("__libc_csu_init_cet", "ELF64 CRT", "F3 0F 1E FA 41 57 4C 8D 3D ?? ?? ?? ?? 41 56"));
        s.add(sig("__stack_chk_fail", "GCC/Clang SSP", "48 83 EC 08 E8 ?? ?? ?? ??"));
        s.add(sig("deregister_tm_clones", "ELF64 CRT", "48 8D 3D ?? ?? ?? ?? 48 8D 05 ?? ?? ?? ?? 48 39 F8 74"));
        s.add(sig("register_tm_clones", "ELF64 CRT", "48 8D 3D ?? ?? ?? ?? 48 8D 35 ?? ?? ?? ?? 48 29 FE"));
        s.add(sig("__do_global_dtors_aux", "ELF64 CRT", "F3 0F 1E FA 80 3D ?? ?? ?? ?? 00 75 ?? 55"));
        s.add(sig("frame_dummy", "ELF64 CRT", "F3 0F 1E FA E9 ?? ?? ?? ??"));
        s.add(sig("glibc_strlen_avx2", "glibc ELF64", "F3 0F 1E FA 89 F8 25 FF 0F 00 00"));
        s.add(sig("glibc_memcpy_erms", "glibc ELF64", "F3 0F 1E FA 48 89 F8 48 89 D1 F3 A4 C3"));
        s.add(sig("glibc_memset_erms", "glibc ELF64", "F3 0F 1E FA 48 89 F8 40 88 F0 48 89 D1 F3 AA C3"));
        s.add(sig("glibc_syscall_stub", "glibc ELF64", "48 89 F8 48 89 F7 48 89 D6 48 89 CA 4D 89 C2 4D 89 C8 4C 8B 4C 24 08 0F 05"));
        s.add(sig("musl_start_c", "musl ELF64", "31 ED 48 89 E7 48 83 E4 F0 E8 ?? ?? ?? ??"));
        s.add(sig("mingw_crt_startup", "MinGW CRT", "55 57 56 53 48 83 EC 38 65 48 8B 04 25 30 00 00 00"));

        // ── Go Runtime (x86-64 Windows/Linux) ──
        s.add(sig("runtime.morestack_noctxt", "Go Runtime", "BA 00 00 00 00 E9 ?? ?? ?? ??"));
        s.add(sig("runtime.morestack", "Go Runtime", "65 48 8B 0C 25 ?? ?? ?? ?? 48 8B 59 30"));
        s.add(sig("runtime.gcWriteBarrier", "Go Runtime", "48 83 EC ?? 48 89 ?? 4C 8B ?? 65 48 8B"));
        s.add(sig("runtime.memequal", "Go Runtime", "48 39 D8 75 ?? B0 01 C3"));
        s.add(sig("runtime.memequal_avx2", "Go Runtime", "48 39 D8 75 ?? B8 01 00 00 00 C3"));
        s.add(sig("runtime.duffzero", "Go Runtime", "0F 11 07 0F 11 47 10 0F 11 47 20 0F 11 47 30"));
        s.add(sig("runtime.duffcopy", "Go Runtime", "0F 10 06 48 83 C6 10 0F 11 07 48 83 C7 10"));
        s.add(sig("runtime.memclrNoHeapPointers", "Go Runtime", "48 83 FB 00 74 ?? 48 83 FB 08 72"));
        s.add(sig("runtime.memmove", "Go Runtime", "48 89 F8 48 89 DE 48 83 F9 00 74"));
        s.add(sig("runtime.aeshashbody", "Go Runtime", "66 0F 38 DC C0 66 0F 38 DC C0"));
        s.add(sig("runtime.cmpbody", "Go Runtime", "48 39 F7 74 ?? 48 39 D3"));
        s.add(sig("runtime.stackcheck", "Go Runtime", "49 3B 66 10 76 ??"));

        // ── Rust core / alloc / std / panic / formatting / drop ──
        s.add(sig("rust_panic_bounds_check", "Rust std", "48 83 EC 28 48 89 54 24 20 48 89 4C 24 18 E8 ?? ?? ?? ??"));
        s.add(sig("rust_eh_personality", "Rust EH", "48 83 EC 28 E8 ?? ?? ?? ?? 48 83 C4 28 C3"));
        s.add(sig("__rust_alloc", "Rust Alloc", "48 83 EC 28 48 85 C9 74 ?? 48 85 D2 74 ??"));
        s.add(sig("__rust_dealloc", "Rust Alloc", "48 83 EC 28 48 85 C9 74 ?? E8 ?? ?? ?? ??"));
        s.add(sig("__rust_realloc", "Rust Alloc", "48 83 EC 28 4D 85 C9 74 ??"));
        s.add(sig("__rust_alloc_zeroed", "Rust Alloc", "48 83 EC 28 48 85 C9 74 ?? 48 85 D2 74 ?? 48 83"));
        s.add(sig("core::panicking::panic_fmt", "Rust core", "48 83 EC 28 4C 8B 41 08 48 8B 01"));
        s.add(sig("core::panicking::panic_bounds_check_elf", "Rust core", "50 48 89 F9 48 89 F2 48 89 FE E8 ?? ?? ?? ?? 0F 0B"));
        s.add(sig("core::str::slice_error_fail", "Rust core", "48 83 EC 38 48 89 4C 24 20"));
        s.add(sig("alloc::raw_vec::capacity_overflow", "Rust alloc", "48 83 EC 28 48 8D 0D ?? ?? ?? ?? BA 11 00 00 00"));
        s.add(sig("rust_begin_unwind", "Rust std", "48 83 EC 28 E8 ?? ?? ?? ?? 0F 0B"));
        s.add(sig("rust_drop_noop", "Rust core", "C3 66 2E 0F 1F 84 00 00 00 00 00"));
        s.add(sig("rust_siphash_round", "Rust Hash", "48 01 D0 48 C1 C2 0D 48 31 C2 48 C1 C0 20"));

        // ── Crypto / Hash / Compression (prefix + bounded body-constant scan) ──
        s.add(sig("sha256_init_iv", "Crypto SHA-256", "C7 ?? 67 E6 09 6A C7 ?? ?? 85 AE 67 BB"));
        s.add(sig("sha256_init_iv_le", "Crypto SHA-256", "67 E6 09 6A ?? ?? ?? 85 AE 67 BB"));
        s.add(sig("sha256_k0_k1", "Crypto SHA-256", "98 2F 8A 42 91 44 37 71"));
        s.add(sig("sha512_init_iv", "Crypto SHA-512", "08 C9 BC F3 67 E6 09 6A"));
        s.add(sig("sha1_init_iv", "Crypto SHA-1", "01 23 45 67 89 AB CD EF FE DC BA 98"));
        s.add(sig("md5_init_iv", "Crypto MD5", "C7 ?? 01 23 45 67 C7 ?? ?? 89 AB CD EF"));
        s.add(sig("md5_sin_t0", "Crypto MD5", "78 A4 6A D7 56 B7 C7 E8"));
        s.add(sig("chacha20_sigma_const", "Crypto ChaCha20", "65 78 70 61 6E 64 20 33 32 2D 62 79 74 65 20 6B"));
        s.add(sig("chacha20_sigma_u32", "Crypto ChaCha20", "65 78 70 61 ?? ?? ?? 6E 64 20 33"));
        s.add(sig("blake2s_iv0_iv1", "Crypto BLAKE2", "67 E6 09 6A 85 AE 67 BB"));
        s.add(sig("blake2b_iv0", "Crypto BLAKE2", "08 C9 BC F3 67 E6 09 6A 84 CA A7 3B"));
        s.add(sig("poly1305_clamp_mask", "Crypto Poly1305", "FF FF FF 0F FC FF FF 0F"));
        s.add(sig("aesni_keygen_assist", "Crypto AES-NI", "66 0F 3A DF"));
        s.add(sig("aesni_enc_round", "Crypto AES-NI", "66 0F 38 DC"));
        s.add(sig("aesni_enc_last", "Crypto AES-NI", "66 0F 38 DD"));
        s.add(sig("aesni_dec_round", "Crypto AES-NI", "66 0F 38 DE"));
        s.add(sig("aesni_dec_last", "Crypto AES-NI", "66 0F 38 DF"));
        s.add(sig("aesni_imc", "Crypto AES-NI", "66 0F 38 DB"));
        s.add(sig("sha_ni_rnds4", "Crypto SHA-NI", "0F 38 CC"));
        s.add(sig("pclmulqdq_ghash", "Crypto GCM", "66 0F 3A 44"));
        s.add(sig("tea_xxtea_delta", "Crypto TEA", "B9 79 37 9E"));
        s.add(sig("rc4_ksa_loop", "Crypto RC4", "33 C0 88 04 01 48 FF C0 48 3D 00 01 00 00"));
        s.add(sig("crc32_hw_sse42", "Hash CRC32", "F2 0F 38 F0"));
        s.add(sig("crc32_hw_qword", "Hash CRC32", "F2 48 0F 38 F1"));
        s.add(sig("crc32_poly_ieee", "Hash CRC32", "20 83 B8 ED"));
        s.add(sig("crc32c_poly_castagnoli", "Hash CRC32", "78 3B F6 82"));
        s.add(sig("xxhash64_prime1", "Hash xxHash", "85 EB CA 77 C2 B2 AE 63"));
        s.add(sig("xxhash32_prime1", "Hash xxHash", "B1 79 54 9E"));
        s.add(sig("fnv1a_64_offset", "Hash FNV-1a", "25 23 22 84 E4 9C F2 CB"));
        s.add(sig("fnv1a_64_prime", "Hash FNV-1a", "B3 01 00 00 00 01 00 00"));
        s.add(sig("murmur3_c1_const", "Hash Murmur3", "CC 9E 2D 51"));
        s.add(sig("murmur3_fmix64", "Hash Murmur3", "CD 8C 55 ED D7 AF 51 FF"));
        s.add(sig("splitmix64_gamma", "Hash SplitMix", "15 7C 4A 7F B9 79 37 9E"));
        s.add(sig("zlib_gzip_magic", "Compression zlib", "1F 8B 08"));
        s.add(sig("zstd_frame_magic", "Compression Zstd", "28 B5 2F FD"));
        s.add(sig("lz4_frame_magic", "Compression LZ4", "04 22 4D 18"));
        s.add(sig("base64_table_ref", "Encoding Base64", "41 42 43 44 45 46 47 48 49 4A 4B 4C 4D 4E 4F 50"));

        // ── ARM64 (AArch64) Windows PE64 / ELF64 / Mach-O CRT, Crypto & Runtime ──
        s.add(sigArm64("__security_check_cookie_arm64", "ARM64 MSVC CRT", "?? ?? ?? ?? ?? ?? ?? F9 1F 00 00 EB"));
        s.add(sigArm64("__chkstk_arm64", "ARM64 MSVC CRT", "EF 11 04 D3 10 00 40 F8"));
        s.add(sigArm64("__chkstk_arm64_win", "ARM64 MSVC CRT", "EF 11 04 D3 FF 83 00 D1"));
        s.add(sigArm64("_guard_check_icall_nop_arm64", "ARM64 MSVC CFG", "C0 03 5F D6"));
        s.add(sigArm64("_guard_dispatch_icall_arm64", "ARM64 MSVC CFG", "E0 01 1F D6"));
        s.add(sigArm64("arm64_thunk_br_x16", "ARM64 Thunk", "00 02 1F D6"));
        s.add(sigArm64("arm64_thunk_br_x17", "ARM64 Thunk", "20 02 1F D6"));
        s.add(sigArm64("arm64_iat_thunk_adrp_ldr_br", "ARM64 IAT Thunk", "?? ?? ?? 90 10 ?? 40 F9 00 02 1F D6"));
        s.add(sigArm64("arm64_iat_thunk_x17", "ARM64 IAT Thunk", "?? ?? ?? 90 11 ?? 40 F9 20 02 1F D6"));
        s.add(sigArm64("arm64_memcpy_neon", "ARM64 CRT Memory", "43 00 00 B4 42 40 00 F1"));
        s.add(sigArm64("arm64_memset_neon", "ARM64 CRT Memory", "21 0C 01 4E 03 00 00 AA"));
        s.add(sigArm64("arm64_strlen_loop", "ARM64 CRT String", "01 00 00 AA 22 04 40 38"));
        s.add(sigArm64("arm64_strcmp_loop", "ARM64 CRT String", "02 04 40 38 23 04 40 38"));
        s.add(sigArm64("arm64_elf_start", "ARM64 ELF CRT", "FD 03 1F AA FE 03 1F AA E1 03 00 91"));
        s.add(sigArm64("arm64_pac_leaf_ret", "ARM64 PAC", "7F 23 03 D5 ?? ?? ?? ?? BF 23 03 D5 C0 03 5F D6"));
        s.add(sigArm64("arm64_bti_c_prologue", "ARM64 BTI", "5F 24 03 D5 FD 7B ?? A9"));
        s.add(sigArm64("arm64_rust_panic_abort", "ARM64 Rust", "20 00 20 D4"));
        s.add(sigArm64("arm64_go_morestack", "ARM64 Go", "E3 03 1E AA ?? ?? ?? 94"));
        s.add(sigArm64("arm64_aese_crypto", "Crypto ARM64 AES", "?? 48 28 4E"));
        s.add(sigArm64("arm64_aesd_crypto", "Crypto ARM64 AES", "?? 58 28 4E"));
        s.add(sigArm64("arm64_sha256h_crypto", "Crypto ARM64 SHA256", "?? 40 ?? 5E"));
        s.add(sigArm64("arm64_crc32b_hw", "Hash ARM64 CRC32", "?? 40 ?? 1A"));
        s.add(sigArm64("arm64_crc32cb_hw", "Hash ARM64 CRC32", "?? 50 ?? 1A"));
        s.add(sigArm64("arm64_pmull_ghash", "Crypto ARM64 GCM", "?? E0 20 0E"));
        s.add(sigArm64("arm64_svc_syscall", "ARM64 Syscall", "01 00 00 D4 C0 03 5F D6"));
        return List.copyOf(s);
    }

    private final List<Sig> signatures = new ArrayList<>(BUILTIN);

    FlirtMatcher() {}

    int signatureCount() { return signatures.size(); }

    void addCustom(String name, String category, String patternHex) {
        addCustom(name, category, Image.Isa.X86, patternHex);
    }

    void addCustom(String name, String category, Image.Isa isa, String patternHex) {
        if (name == null || name.isBlank() || patternHex == null || patternHex.isBlank()) {
            throw new IllegalArgumentException("FLIRT signature requires non-empty name and hex pattern");
        }
        String cat = (category == null || category.isBlank()) ? "Custom FLIRT" : category.strip();
        signatures.add(sig(name.strip(), cat, isa == null ? Image.Isa.X86 : isa, patternHex));
    }

    /**
     * Load external FLIRT signature pack from `.ombflirt` (`name | category | [arm64|x86] | hex pattern`)
     * or `.json` (`[{"name":"...","category":"...","isa":"X86","pattern":"48 83 EC ??"}]`).
     */
    int loadFromFile(Path path) throws IOException {
        String text = Files.readString(path, StandardCharsets.UTF_8);
        String trimmed = text.strip();
        if (trimmed.isEmpty()) return 0;
        int added = 0;
        if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
            Matcher om = JSON_OBJ.matcher(trimmed);
            while (om.find()) {
                Map<String, String> kv = new HashMap<>();
                Matcher fm = JSON_FIELD.matcher(om.group());
                while (fm.find()) kv.put(fm.group(1).toLowerCase(Locale.ROOT), fm.group(2));
                String name = kv.get("name");
                String pat = kv.get("pattern");
                if (name != null && pat != null && !name.isBlank() && !pat.isBlank()) {
                    String cat = kv.getOrDefault("category", "External FLIRT");
                    Image.Isa isa = "arm64".equalsIgnoreCase(kv.get("isa")) ? Image.Isa.ARM64 : Image.Isa.X86;
                    addCustom(name, cat, isa, pat);
                    added++;
                }
            }
            return added;
        }
        for (String rawLine : text.split("\\R")) {
            String line = rawLine.strip();
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//")) continue;
            String[] parts = line.split("\\|");
            if (parts.length < 2) continue;
            String name = parts[0].strip();
            String cat = parts.length >= 3 ? parts[1].strip() : "External FLIRT";
            Image.Isa isa = Image.Isa.X86;
            String pat;
            if (parts.length >= 4) {
                isa = "arm64".equalsIgnoreCase(parts[2].strip()) ? Image.Isa.ARM64 : Image.Isa.X86;
                pat = parts[3].strip();
            } else {
                pat = parts[parts.length - 1].strip();
            }
            if (!name.isEmpty() && !pat.isEmpty()) {
                addCustom(name, cat, isa, pat);
                added++;
            }
        }
        return added;
    }

    List<Hit> scan(Image image) {
        Image.Isa targetIsa = image.isa();
        if (targetIsa != Image.Isa.X86 && targetIsa != Image.Isa.ARM64) return List.of();
        byte[] data = image.data();

        // Build 256-bucket first-byte dispatch table for O(1) prefix lookup across 1.5M+ functions
        @SuppressWarnings({"unchecked", "rawtypes"})
        List<Sig>[] byFirstByte = new List[256];
        List<Sig> wildPrefix = new ArrayList<>();
        List<Sig> bodySigs = new ArrayList<>();
        for (var s : signatures) {
            if (s.isa() != targetIsa || s.pattern().length == 0) continue;
            int b0 = s.pattern()[0];
            if (b0 >= 0 && b0 < 256) {
                if (byFirstByte[b0] == null) byFirstByte[b0] = new ArrayList<>(4);
                byFirstByte[b0].add(s);
            } else {
                wildPrefix.add(s);
            }
            if (s.bodyScan()) bodySigs.add(s);
        }

        // For massive Chromium/Edge binaries (> 50k functions), cap expensive inner body-scans to prevent N*256 blowup
        boolean allowBodyScan = !bodySigs.isEmpty() && image.ranges().size() <= 50_000;

        return image.ranges().parallelStream()
            .filter(Image.Range::isFunction)
            .map(r -> {
                int off = r.offset();
                int sz = r.size();
                if (off < 0 || sz <= 0 || off >= data.length) return null;
                int b0 = data[off] & 0xff;
                List<Sig> bucket = byFirstByte[b0];
                if (bucket != null) {
                    for (int i = 0; i < bucket.size(); i++) {
                        Sig s = bucket.get(i);
                        if (s.matches(data, off, sz)) return new Hit(r.start(), s.name(), s.category());
                    }
                }
                for (int i = 0; i < wildPrefix.size(); i++) {
                    Sig s = wildPrefix.get(i);
                    if (s.matches(data, off, sz)) return new Hit(r.start(), s.name(), s.category());
                }
                if (allowBodyScan && sz >= 8) {
                    for (int i = 0; i < bodySigs.size(); i++) {
                        Sig s = bodySigs.get(i);
                        int plen = s.pattern().length;
                        if (sz <= plen) continue;
                        int scanLim = Math.min(sz - plen, 256);
                        int first = s.pattern()[0];
                        for (int k = 1; k <= scanLim; k++) {
                            if (first >= 0 && (data[off + k] & 0xff) != first) continue;
                            if (s.matches(data, off + k, sz - k)) return new Hit(r.start(), s.name(), s.category());
                        }
                    }
                }
                return null;
            })
            .filter(Objects::nonNull)
            .sorted(Comparator.comparingLong(Hit::rva))
            .toList();
    }

    private static Sig sig(String name, String category, String hex) {
        return sig(name, category, Image.Isa.X86, hex);
    }

    private static Sig sigArm64(String name, String category, String hex) {
        return sig(name, category, Image.Isa.ARM64, hex);
    }

    private static Sig sig(String name, String category, Image.Isa isa, String hex) {
        String[] parts = hex.trim().split("\\s+");
        int[] pat = new int[parts.length];
        for (int i = 0; i < parts.length; i++) {
            pat[i] = parts[i].equals("??") || parts[i].equals("?") ? -1 : Integer.parseInt(parts[i], 16);
        }
        boolean body = category.startsWith("Crypto ") || category.startsWith("Hash ") || category.startsWith("Compression ");
        return new Sig(name, category, isa, pat, body);
    }
}
