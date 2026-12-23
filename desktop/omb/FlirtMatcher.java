package omb;

import java.util.*;

/**
 * FLIRT-style library & compiler runtime function signature matcher.
 * Matches masked byte prefixes (with wildcards for relocations) against discovered functions
 * to automatically identify CRT, security cookie, memory helpers, and Rust runtime stubs.
 */
final class FlirtMatcher {
    record Sig(String name, String category, int[] pattern) {
        boolean matches(byte[] data, int offset, int size) {
            if (size < pattern.length || offset < 0 || offset + pattern.length > data.length) return false;
            for (int i = 0; i < pattern.length; i++) {
                if (pattern[i] >= 0 && (data[offset + i] & 0xff) != pattern[i]) return false;
            }
            return true;
        }
    }

    record Hit(long rva, String name, String category) {}

    private static final List<Sig> BUILTIN = List.of(
        // MSVC Security Cookie / Stack Probe / CFG
        sig("__security_check_cookie", "MSVC CRT", "48 3B 0D ?? ?? ?? ?? 75 ?? 48 C1 C1 10 66 F7 C1 FF FF"),
        sig("__security_check_cookie", "MSVC CRT", "48 3B 0D ?? ?? ?? ?? 75 ?? 48 C1 C1 10"),
        sig("__security_init_cookie", "MSVC CRT", "48 83 EC 28 48 8B 05 ?? ?? ?? ?? 48 85 C0 74 ?? 48 B9 32 A2 DF 2D 99 2B 00 00"),
        sig("__report_gsfailure", "MSVC CRT", "48 83 EC 28 B9 02 00 00 00 CD 29"),
        sig("__report_rangecheckfailure", "MSVC CRT", "B9 08 00 00 00 CD 29"),
        sig("__chkstk", "MSVC CRT", "48 83 EC 10 4C 89 14 24 4C 89 5C 24 08"),
        sig("__chkstk", "MSVC CRT", "48 83 EC 10 4C 89 14 24 4C 89 5C 24 08 4D 33 DB"),
        sig("__chkstk_ms", "MinGW/LLVM CRT", "51 50 48 3D 00 10 00 00 4C 8D 54 24 18"),
        sig("___chkstk_ms", "LLVM/Rust CRT", "51 50 48 81 F8 00 10 00 00 72 ?? 4C 8D 5C 24 18"),
        sig("_guard_dispatch_icall_nop", "MSVC CFG", "FF E0 CC"),
        sig("_guard_check_icall_nop", "MSVC CFG", "C3 CC CC CC"),
        // MSVC Exception Handling & Startup
        sig("__GSHandlerCheck", "MSVC EH", "48 83 EC 28 48 8B 44 24 50 4D 8B D1 48 8B D1"),
        sig("__GSHandlerCheck_SEH", "MSVC EH", "48 83 EC 28 48 8B 44 24 50 48 8B 4C 24 40"),
        sig("__GSHandlerCheck_EH", "MSVC EH", "48 83 EC 28 48 8B 44 24 50 48 8B 54 24 48"),
        sig("__C_specific_handler", "MSVC EH", "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 41 54 41 55 41 56 41 57 48 83 EC 40"),
        sig("__scrt_common_main_seh", "MSVC Startup", "48 89 5C 24 08 57 48 83 EC 20 65 48 8B 04 25 30 00 00 00"),
        sig("__scrt_common_main_seh", "MSVC Startup", "48 83 EC 28 E8 ?? ?? ?? ?? 84 C0 75 ?? B9 07 00 00 00"),
        sig("__scrt_initialize_crt", "MSVC Startup", "48 83 EC 28 84 C9 75 ?? C6 05 ?? ?? ?? ?? 01"),
        sig("__scrt_uninitialize_crt", "MSVC Startup", "80 3D ?? ?? ?? ?? 00 74 ?? 84 D2 75 ??"),
        sig("__scrt_acquire_startup_lock", "MSVC Startup", "65 48 8B 04 25 30 00 00 00 48 8B 50 08 33 C0 F0 48 0F B1 15"),
        sig("__scrt_release_startup_lock", "MSVC Startup", "84 C9 75 ?? 33 C0 48 87 05 ?? ?? ?? ?? C3"),
        sig("__scrt_is_nonwritable_in_current_image", "MSVC Startup", "48 8D 05 ?? ?? ?? ?? 48 2B C8 48 8B D1"),
        sig("__isa_available_init", "MSVC CRT", "48 83 EC 28 48 89 5C 24 20 33 C0 0F A2"),
        // CRT Memory & String Routines (ERMS / SSE2 / AVX2)
        sig("memcpy_erms", "CRT Memory", "48 8B C1 4C 8B C9 49 83 F8 20"),
        sig("memcpy_avx2", "CRT Memory", "48 8B C1 49 83 F8 20 72 ?? 49 83 F8 40"),
        sig("memmove_erms", "CRT Memory", "48 8B C1 4C 8B D1 4C 2B D2 49 3B D0"),
        sig("memset_erms", "CRT Memory", "4C 8B D9 0F B6 D2 49 B8 01 01 01 01 01 01 01 01"),
        sig("memset_avx2", "CRT Memory", "4C 8B D9 0F B6 D2 49 B8 01 01 01 01 01 01 01 01 49 0F AF D0"),
        sig("memcmp_sse2", "CRT Memory", "49 83 F8 08 72 ?? 48 2B D1"),
        sig("strlen_scalar", "CRT String", "48 8B C1 48 F7 D0 48 83 E1 07"),
        sig("strlen_sse2", "CRT String", "48 8B C1 83 E1 0F 74 ?? 66 0F EF C0"),
        sig("strcmp_sse2", "CRT String", "48 2B D1 0F 1F 40 00 0F B6 01"),
        sig("wcslen_sse2", "CRT String", "48 8B C1 F6 C1 01 75 ?? 66 0F EF C0"),
        // Rust std / core / panic / EH stubs
        sig("rust_panic_bounds_check", "Rust std", "48 83 EC 28 48 89 54 24 20 48 89 4C 24 18 E8 ?? ?? ?? ??"),
        sig("rust_eh_personality", "Rust EH", "48 83 EC 28 E8 ?? ?? ?? ?? 48 83 C4 28 C3"),
        sig("__rust_alloc", "Rust Alloc", "48 83 EC 28 48 85 C9 74 ?? 48 85 D2 74 ??"),
        sig("__rust_dealloc", "Rust Alloc", "48 83 EC 28 48 85 C9 74 ?? E8 ?? ?? ?? ??"),
        // PE TLS / DelayLoad
        sig("TlsCallback_stub", "PE TLS", "83 FA 01 75 ?? 48 8B"),
        sig("__delayLoadHelper2", "MSVC DelayLoad", "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 41 54 41 55 41 56 41 57 48 83 EC 50"),
        // MSVC x86-32 CRT / EH / Security Cookie
        sig("__security_check_cookie_32", "MSVC32 CRT", "3B 0D ?? ?? ?? ?? 75 ?? C3"),
        sig("__alloca_probe_16", "MSVC32 CRT", "51 8D 4C 24 08 2B C8 83 E1 0F 03 C1 1B C9 0B C1"),
        sig("__chkstk_32", "MSVC32 CRT", "51 8D 4C 24 04 3D 00 10 00 00"),
        sig("__SEH_prolog4", "MSVC32 EH", "68 ?? ?? ?? ?? 64 FF 35 00 00 00 00 8B 44 24 10"),
        sig("__SEH_epilog4", "MSVC32 EH", "8B 4D F0 64 89 0D 00 00 00 00 59 5F 5E 5B C9"),
        sig("_EH_prolog3", "MSVC32 EH", "50 64 FF 35 00 00 00 00 8D 44 24 0C"),
        sig("memcpy_x86", "CRT32 Memory", "55 8B EC 57 56 8B 75 0C 8B 4D 10 8B 7D 08 F3 A4"),
        sig("memset_x86", "CRT32 Memory", "55 8B EC 57 8B 7D 08 8B 4D 10 0F B6 45 0C F3 AA"),
        // MSVC C++ Allocators / RTTI / Exception Throw
        sig("operator_new_x64", "MSVC C++", "48 83 EC 28 48 8B D9 E8 ?? ?? ?? ?? 48 85 C0 75 ??"),
        sig("operator_delete_x64", "MSVC C++", "48 83 EC 28 E8 ?? ?? ?? ?? 48 83 C4 28 C3"),
        sig("_CxxThrowException", "MSVC C++ EH", "48 83 EC 48 48 89 54 24 28 48 89 4C 24 20"),
        sig("__RTDynamicCast", "MSVC C++ RTTI", "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 41 54 41 55 41 56 41 57 48 83 EC 30"),
        sig("__RTC_CheckEsp", "MSVC Debug", "75 ?? C3"),
        sig("_purecall", "MSVC C++", "48 83 EC 28 E8 ?? ?? ?? ?? B9 19 00 00 00"),
        // GCC / Clang / MinGW / glibc ELF64 Startup & Helpers
        sig("_start_elf64", "ELF64 CRT", "31 ED 49 89 D1 5E 48 89 E2 48 83 E4 F0 50 54"),
        sig("_start_elf64_cet", "ELF64 CRT", "F3 0F 1E FA 31 ED 49 89 D1 5E 48 89 E2"),
        sig("__libc_csu_init", "ELF64 CRT", "41 57 41 89 FF 41 56 49 89 F6 41 55 49 89 D5 41 54"),
        sig("__stack_chk_fail", "GCC/Clang SSP", "48 83 EC 08 E8 ?? ?? ?? ??"),
        sig("deregister_tm_clones", "ELF64 CRT", "48 8D 3D ?? ?? ?? ?? 48 8D 05 ?? ?? ?? ?? 48 39 F8 74"),
        sig("register_tm_clones", "ELF64 CRT", "48 8D 3D ?? ?? ?? ?? 48 8D 35 ?? ?? ?? ?? 48 29 FE"),
        // Go Runtime (x86-64 Windows/Linux)
        sig("runtime.morestack_noctxt", "Go Runtime", "BA 00 00 00 00 E9 ?? ?? ?? ??"),
        sig("runtime.gcWriteBarrier", "Go Runtime", "48 83 EC ?? 48 89 ?? 4C 8B ?? 65 48 8B"),
        sig("runtime.memequal", "Go Runtime", "48 39 D8 75 ?? B0 01 C3"),
        sig("runtime.duffzero", "Go Runtime", "0F 11 07 0F 11 47 10 0F 11 47 20 0F 11 47 30"),
        sig("runtime.duffcopy", "Go Runtime", "0F 10 06 48 83 C6 10 0F 11 07 48 83 C7 10"),
        // Rust core / alloc / panic / slice / formatting
        sig("core::panicking::panic_fmt", "Rust core", "48 83 EC 28 4C 8B 41 08 48 8B 01"),
        sig("core::str::slice_error_fail", "Rust core", "48 83 EC 38 48 89 4C 24 20"),
        sig("alloc::raw_vec::capacity_overflow", "Rust alloc", "48 83 EC 28 48 8D 0D ?? ?? ?? ?? BA 11 00 00 00"),
        sig("rust_begin_unwind", "Rust std", "48 83 EC 28 E8 ?? ?? ?? ?? 0F 0B"),
        sig("__rust_realloc", "Rust Alloc", "48 83 EC 28 4D 85 C9 74 ??"),
        // Standard Crypto / Hash / Compression Signatures (SHA-256 / MD5 / ChaCha20 / AES-NI / CRC32 / Base64 / Zlib)
        sig("sha256_init_iv", "Crypto SHA-256", "C7 ?? 67 E6 09 6A C7 ?? ?? 85 AE 67 BB"),
        sig("sha256_init_iv_le", "Crypto SHA-256", "67 E6 09 6A ?? ?? ?? 85 AE 67 BB"),
        sig("md5_init_iv", "Crypto MD5", "C7 ?? 01 23 45 67 C7 ?? ?? 89 AB CD EF"),
        sig("chacha20_sigma_const", "Crypto ChaCha20", "65 78 70 61 6E 64 20 33 32 2D 62 79 74 65 20 6B"),
        sig("aesni_keygen_assist", "Crypto AES-NI", "66 0F 3A DF"),
        sig("aesni_enc_round", "Crypto AES-NI", "66 0F 38 DC"),
        sig("aesni_dec_round", "Crypto AES-NI", "66 0F 38 DE"),
        sig("crc32_hw_sse42", "Hash CRC32", "F2 0F 38 F0"),
        sig("crc32_poly_ieee", "Hash CRC32", "20 83 B8 ED"),
        sig("xxhash64_prime1", "Hash xxHash", "85 EB CA 77 C2 B2 AE 63"),
        sig("fnv1a_64_offset", "Hash FNV-1a", "25 23 22 84 E4 9C F2 CB"),
        sig("murmur3_c1_const", "Hash Murmur3", "CC 9E 2D 51"),
        sig("zlib_inflate_fixed", "Compression zlib", "1F 8B 08"),
        // String / Math / Memory Win32 & UCRT Helpers
        sig("strcpy_scalar", "CRT String", "48 8B C1 48 2B D1 0F B6 04 0A 88 01"),
        sig("strchr_sse2", "CRT String", "66 0F 6E C2 66 0F 60 C0 66 0F 61 C0"),
        sig("strstr_stub", "CRT String", "0F B6 02 84 C0 75 ?? 48 8B C1 C3"),
        sig("atoi_loop", "CRT Stdlib", "33 C0 0F B6 11 80 EA 30 80 FA 09"),
        sig("rc4_ksa_loop", "Crypto RC4", "33 C0 88 04 01 48 FF C0 48 3D 00 01 00 00"),
        sig("base64_table_ref", "Encoding Base64", "41 42 43 44 45 46 47 48 49 4A 4B 4C 4D 4E 4F 50")
    );

    private final List<Sig> signatures = new ArrayList<>(BUILTIN);

    FlirtMatcher() {}

    void addCustom(String name, String category, String patternHex) {
        signatures.add(sig(name, category, patternHex));
    }

    List<Hit> scan(Image image) {
        if (image.isa() != Image.Isa.X86) return List.of();
        byte[] data = image.data();
        return image.ranges().parallelStream()
            .filter(Image.Range::isFunction)
            .map(r -> {
                for (var s : signatures) {
                    if (s.matches(data, r.offset(), r.size())) {
                        return new Hit(r.start(), s.name(), s.category());
                    }
                    // Also check crypto/hash constant-body patterns inside the first 256 bytes of function body
                    if ((s.category().startsWith("Crypto ") || s.category().startsWith("Hash ")) && r.size() >= s.pattern().length) {
                        int scanLim = Math.min(r.size() - s.pattern().length, 256);
                        for (int k = 1; k <= scanLim; k++) {
                            if (s.matches(data, r.offset() + k, r.size() - k)) {
                                return new Hit(r.start(), s.name(), s.category());
                            }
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
        String[] parts = hex.trim().split("\\s+");
        int[] pat = new int[parts.length];
        for (int i = 0; i < parts.length; i++) {
            pat[i] = parts[i].equals("??") || parts[i].equals("?") ? -1 : Integer.parseInt(parts[i], 16);
        }
        return new Sig(name, category, pat);
    }
}
