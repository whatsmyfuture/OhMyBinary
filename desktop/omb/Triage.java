package omb;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * FindCrypt-style crypto/hash constant scanner + protector/VM obfuscation triage + Blazytko 5x Detection Suite:
 *  1. Control-Flow Flattening Score (`FlatteningScore >= 0.9` over Dominator Tree back-edges)
 *  2. Cyclomatic Complexity (`CC = |E| - |V| + 2`) Top-10% & sharp peaks
 *  3. Large Basic Blocks (`AvgInsn / BB`) Top-10% (unrolled crypto, MBA, single-block VM handlers)
 *  4. Universal Byte-Set Instruction Overlapping + VMP/Adylkuzz Cross-Filter (separating clean VM init/handlers from overlap garbage)
 *  5. Statistical 3-Gram Uncommon Code Score (x86/x64 & ARM64 mnemonic ground truth, zero lifting cost)
 *  6. Unique Caller Count API Candidate Ranking + API Hashing Resolver Pair Detection
 */
final class Triage {
    record Finding(long rva, String category, String name, String detail, boolean isCode) {}

    record FuncMetric(long rva, String name, int blocks, int insns, int cc, double avgInsnPerBb,
                      double flatteningScore, boolean hasOverlap, double uncommon3Gram, int uniqueCallers,
                      String exitMnemonic) {}

    record MetricsReport(List<FuncMetric> all, List<FuncMetric> flattened, List<FuncMetric> topComplex,
                         List<FuncMetric> topLargeBb, List<FuncMetric> overlapping, List<FuncMetric> uncommonCode,
                         List<FuncMetric> topApiCallers, List<String> apiHashSuspects) {}

    private record ByteSig(String category, String name, byte[] bytes) {}

    private static final List<ByteSig> SIGNATURES = List.of(
        new ByteSig("Crypto", "AES S-Box", hex("637c777bf26b6fc53001672bfed7ab76")),
        new ByteSig("Crypto", "AES Inverse S-Box", hex("52096ad53036a538bf40a39e81f3d7fb")),
        new ByteSig("Crypto", "ChaCha20 / Salsa20", "expand 32-byte k".getBytes(StandardCharsets.US_ASCII)),
        new ByteSig("Crypto", "ChaCha20 / Salsa20 (16B)", "expand 16-byte k".getBytes(StandardCharsets.US_ASCII)),
        new ByteSig("Crypto", "Base64 Alphabet", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".getBytes(StandardCharsets.US_ASCII)),
        new ByteSig("Hash", "SHA-256 K[0..3]", le32(0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5)),
        new ByteSig("Hash", "SHA-256 IV", le32(0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a)),
        new ByteSig("Hash", "SHA-1 IV", le32(0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476)),
        new ByteSig("Hash", "MD5 T[0..3]", le32(0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee)),
        new ByteSig("Hash", "CRC32 IEEE Polynomial", le32(0xedb88320)),
        new ByteSig("Hash", "CRC32C Castagnoli", le32(0x82f63b78)),
        new ByteSig("Crypto", "TEA / XXTEA Delta", le32(0x9e3779b9)),
        new ByteSig("Hash / Obf", "SplitMix64 Golden Ratio", le64(0x9E3779B97F4A7C15L)),
        new ByteSig("Hash / Obf", "SplitMix64 Mix1 (CodeDefender)", le64(0xBF58476D1CE4E5B9L)),
        new ByteSig("Hash / Obf", "SplitMix64 Mix2 (CodeDefender)", le64(0x94D049BB133111EBL)),
        new ByteSig("Hash / Obf", "MurmurHash3 fmix64", le64(0xFF51AFD7ED558CCDL)),
        new ByteSig("Hash", "FNV-1a 64-bit Offset", le64(0xcbf29ce484222325L)),
        new ByteSig("Hash / Obf", "FNV-1a 64-bit Prime (Threaded VM)", le64(0x00000100000001b3L)),
        new ByteSig("Hash", "FNV-1a 32-bit Offset", le32(0x811c9dc5)),
        new ByteSig("Hash / Obf", "FNV-1a 32-bit Prime", le32(0x01000193)),
        new ByteSig("Crypter / API Hash", "Metasploit ROR13 AmsiScanBuffer", le32(0x9550151e)),
        new ByteSig("Crypter / API Hash", "Metasploit ROR13 EtwEventWrite", le32(0x2047c3ee)),
        new ByteSig("Anti-Analysis", "CMSTPLUA UAC Elevation CLSID", "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}".getBytes(StandardCharsets.US_ASCII))
    );

    /** Common compiler-emitted x86/x64 mnemonic 3-grams (Blazytko 2023 statistical uncommon-code ground truth). */
    private static final Set<String> COMMON_X86_3GRAMS = buildCommonX863Grams();
    private static final Set<String> COMMON_ARM64_3GRAMS = buildCommonArm643Grams();

    private Triage() {}

    static MetricsReport analyzeMetrics(Analysis data) {
        Image image = data.image;
        Map<Long, Set<Long>> uniqueCallerMap = new HashMap<>();
        Map<Long, Integer> diskUniqueCallers = new HashMap<>();
        if (data.isDiskBackedXrefs()) {
            for (var top : data.diskXrefs.topCalledTargets()) {
                diskUniqueCallers.put(top.rva(), top.uniqueCallers());
            }
        } else {
            for (var e : data.incoming.entrySet()) {
                Set<Long> callers = new HashSet<>();
                for (var ref : e.getValue()) {
                    if ("call".equals(ref.kind())) {
                        var src = image.at(ref.from());
                        callers.add(src != null ? src.start() : ref.from());
                    }
                }
                if (!callers.isEmpty()) uniqueCallerMap.put(e.getKey(), callers);
            }
        }

        List<Image.Range> candidates = new ArrayList<>();
        for (var r : data.ordered) {
            if (!r.isFunction() || r.origin() == Image.Origin.EXAMPLE) continue;
            if (r.size() > 131072 || candidates.size() >= 2000) continue;
            candidates.add(r);
        }
        List<FuncMetric> metrics = candidates.parallelStream().map(r -> {
            var listing = Listing.decode(image, r);
            var rows = listing.rows();
            if (rows.isEmpty()) return null;
            var flow = Flow.build(listing, image);
            int blocks = flow.blocks().size();
            int cc = flow.cyclomaticComplexity();
            double avgInsn = flow.avgInsnsPerBlock();
            double flat = blocks >= 4 ? flow.flatteningScore() : 0.0;
            boolean overlap = hasInstructionOverlap(rows);
            double uncommon = uncommon3GramScore(rows, image.isa());
            int uCallers = data.isDiskBackedXrefs()
                ? diskUniqueCallers.getOrDefault(r.start(), data.incomingRefCount(r.start()))
                : uniqueCallerMap.getOrDefault(r.start(), Set.of()).size();
            String exitOp = rows.getLast().op();
            return new FuncMetric(r.start(), data.symbols.name(r.start()), blocks, rows.size(),
                cc, avgInsn, flat, overlap, uncommon, uCallers, exitOp);
        }).filter(Objects::nonNull).toList();

        int topK = Math.max(1, (int) Math.ceil(metrics.size() * 0.10));
        int cap = Math.min(topK, 25);

        List<FuncMetric> flattened = metrics.stream()
            .filter(m -> m.flatteningScore() >= 0.90 && m.blocks() >= 4)
            .sorted(Comparator.comparingDouble(FuncMetric::flatteningScore).reversed()
                .thenComparingInt(FuncMetric::blocks).reversed())
            .limit(25).toList();

        List<FuncMetric> topComplex = metrics.stream()
            .filter(m -> m.cc() >= 10)
            .sorted(Comparator.comparingInt(FuncMetric::cc).reversed())
            .limit(cap).toList();

        List<FuncMetric> topLargeBb = metrics.stream()
            .filter(m -> m.avgInsnPerBb() >= 20.0)
            .sorted(Comparator.comparingDouble(FuncMetric::avgInsnPerBb).reversed())
            .limit(cap).toList();

        List<FuncMetric> overlapping = metrics.stream()
            .filter(FuncMetric::hasOverlap)
            .limit(50).toList();

        List<FuncMetric> uncommonCode = metrics.stream()
            .filter(m -> m.insns() >= 12 && m.uncommon3Gram() >= 0.65)
            .sorted(Comparator.comparingDouble(FuncMetric::uncommon3Gram).reversed()
                .thenComparingInt(FuncMetric::insns).reversed())
            .limit(cap).toList();

        List<FuncMetric> topApiCallers = metrics.stream()
            .filter(m -> m.uniqueCallers() >= 3)
            .sorted(Comparator.comparingInt(FuncMetric::uniqueCallers).reversed())
            .limit(Math.min(Math.max(10, topK), 25)).toList();

        // Blazytko PlugX API Hashing Resolver Pair detection: top-frequency pair sharing near-identical caller counts (>= 6)
        List<String> apiHashSuspects = new ArrayList<>();
        if (topApiCallers.size() >= 2) {
            for (int i = 0; i < Math.min(5, topApiCallers.size() - 1); i++) {
                var a = topApiCallers.get(i);
                var b = topApiCallers.get(i + 1);
                if (a.uniqueCallers() >= 6 && Math.abs(a.uniqueCallers() - b.uniqueCallers()) <= Math.max(2, a.uniqueCallers() / 10)) {
                    Set<Long> ca = uniqueCallerMap.getOrDefault(a.rva(), Set.of());
                    Set<Long> cb = uniqueCallerMap.getOrDefault(b.rva(), Set.of());
                    long shared = ca.stream().filter(cb::contains).count();
                    if (shared >= Math.min(ca.size(), cb.size()) * 0.70) {
                        apiHashSuspects.add("%s (0x%08X, %d callers) + %s (0x%08X, %d callers) — %d shared callers"
                            .formatted(a.name(), a.rva(), a.uniqueCallers(), b.name(), b.rva(), b.uniqueCallers(), shared));
                    }
                }
            }
        }
        return new MetricsReport(List.copyOf(metrics), flattened, topComplex, topLargeBb,
            overlapping, uncommonCode, topApiCallers, List.copyOf(apiHashSuspects));
    }

    /** Universal Byte-Set instruction overlap check (Blazytko 2021): flags any byte occupied by >= 2 decoded instructions. */
    static boolean hasInstructionOverlap(List<Listing.Line> rows) {
        if (rows.size() < 2) return false;
        Set<Long> occupied = new HashSet<>(rows.size() * 4);
        for (var l : rows) {
            if (l.insn() != null && l.bytes().startsWith("eb ff")) return true;
            int len = l.insn() != null ? Math.max(1, l.insn().getLength()) : Math.max(1, (l.bytes().strip().length() + 1) / 3);
            for (int b = 0; b < len; b++) {
                if (!occupied.add(l.rva() + b)) return true;
            }
        }
        return false;
    }

    /** Blazytko (2023) normalized opcode 3-gram uncommon score in `[0.0, 1.0]`. */
    static double uncommon3GramScore(List<Listing.Line> rows, Image.Isa isa) {
        if (rows.size() < 3) return 0.0;
        Set<String> ground = isa == Image.Isa.ARM64 ? COMMON_ARM64_3GRAMS : COMMON_X86_3GRAMS;
        int total = 0, uncommon = 0;
        for (int i = 0; i + 2 < rows.size(); i++) {
            String k = normalizeOp(rows.get(i).op()) + ";" + normalizeOp(rows.get(i + 1).op())
                + ";" + normalizeOp(rows.get(i + 2).op());
            total++;
            if (!ground.contains(k)) uncommon++;
        }
        return total == 0 ? 0.0 : (double) uncommon / total;
    }

    private static String normalizeOp(String op) {
        if (op == null || op.isEmpty()) return "?";
        if (op.equals("je") || op.equals("jne") || op.equals("jz") || op.equals("jnz")
                || op.equals("jb") || op.equals("jae") || op.equals("jbe") || op.equals("ja")
                || op.equals("jl") || op.equals("jge") || op.equals("jle") || op.equals("jg")
                || op.equals("js") || op.equals("jns")) return "jcc";
        if (op.startsWith("cmov")) return "cmov";
        if (op.startsWith("set")) return "setcc";
        if (op.equals("movzx") || op.equals("movsx") || op.equals("movsxd")) return "movx";
        if (op.startsWith("b.")) return "b.cc";
        return op;
    }

    static List<Finding> scan(Analysis data) {
        List<Finding> out = new ArrayList<>();
        Image image = data.image;
        byte[] bytes = image.data();

        // 0. PE Header Spoofing & Kernel Raw-RWX Alignment Checks (x86matthew `SectionAlignment < 0x1000`)
        var peAnom = image.peHeaderAnomalies();
        if (peAnom.lowSectionAlignRwx()) {
            out.add(new Finding(image.entry(), "PE Spoof", "Low SectionAlignment (0x%X < 0x1000 — Kernel RWX Raw Map)".formatted(peAnom.sectionAlignment()),
                I18n.t("Windows 커널 MiBuildImageControlArea가 섹션 헤더를 무시하고 전체 파일을 단일 RWX로 1:1 매핑함 (원본 섹션 수=%d, SizeOfHeaders=0x%X)",
                    "Windows kernel ignores section headers and maps entire PE 1:1 as a single RWX region (rawSections=%d, SizeOfHeaders=0x%X)")
                    .formatted(peAnom.rawSectionCount(), peAnom.sizeOfHeaders()), true));
        }
        if (image.format() == Image.Format.PE && peAnom.rawSectionCount() == 0) {
            out.add(new Finding(image.entry(), "PE Spoof", "Sectionless PE (NumberOfSections == 0)",
                I18n.t("섹션 헤더 0개 실행 파일 — 헤더/파일 전체가 자체 수정 가능 RWX 코드로 매핑됨",
                    "Zero-section executable — raw file mapped as self-modifiable RWX image"), true));
        }
        if (image.format() == Image.Format.PE && (peAnom.sizeOfHeaders() == 0 || peAnom.epInHeader() || peAnom.epInFakeNxSection())) {
            out.add(new Finding(image.entry(), "PE Spoof", "Spoofed PE EntryPoint / Header Layout",
                "EP=0x%X, SizeOfHeaders=0x%X, epInHeader=%s, epInFakeNX=%s".formatted(
                    image.entry(), peAnom.sizeOfHeaders(), peAnom.epInHeader(), peAnom.epInFakeNxSection()), true));
        }
        if (peAnom.hasLlvmBitcode()) {
            out.add(new Finding(0L, "Compiler / IR", "Embedded LLVM Bitcode (.llvmbc)",
                I18n.t("clang-cl -flto 임베디드 LLVM 비트코드 섹션 탐지 — 원본 IR 추출 가능",
                    "Embedded LLVM bitcode section (.llvmbc) detected — whole-program IR extractable"), false));
        }

        // 1. Section entropy, EntryPoint anomaly, Stripped Imports, & .pdata pruning indicators
        Set<String> peStandard = Set.of(".text", ".rdata", ".data", ".pdata", ".reloc", ".rsrc", ".idata", ".edata",
            ".tls", ".bss", ".xdata", ".crt", ".gfids", ".00cfg", ".didat", ".sdata", ".srdata", ".rodata", ".pe_raw_rwx");
        Set<String> elfStandard = Set.of(".interp", ".hash", ".gnu.hash", ".dynsym", ".dynstr", ".gnu.version",
            ".gnu.version_r", ".gnu.version_d", ".rela.dyn", ".rela.plt", ".rel.dyn", ".rel.plt",
            ".init", ".plt", ".plt.got", ".plt.sec", ".text", ".fini", ".rodata", ".eh_frame_hdr", ".eh_frame",
            ".gcc_except_table", ".init_array", ".fini_array", ".preinit_array", ".ctors", ".dtors", ".jcr",
            ".dynamic", ".got", ".got.plt", ".data", ".data.rel.ro", ".bss", ".tdata", ".tbss", ".comment",
            ".shstrtab", ".symtab", ".strtab", ".note.gnu.property", ".note.gnu.build-id", ".note.abi-tag", ".gopclntab");
        Set<String> machoStandard = Set.of("__text", "__stubs", "__stub_helper", "__cstring", "__const",
            "__unwind_info", "__eh_frame", "__got", "__la_symbol_ptr", "__data", "__bss", "__common", "__gopclntab");
        var epSec = image.sectionAt(image.entry());
        if (epSec != null && !epSec.name().equalsIgnoreCase(".text") && !epSec.name().equalsIgnoreCase("__text")
                && !epSec.name().equalsIgnoreCase(".pe_raw_rwx")) {
            out.add(new Finding(image.entry(), "Protector", "EntryPoint Outside .text (" + epSec.name() + ")",
                I18n.t("EP=0x%08X resides in section %s (entropy=%.2f) — Stage-0 packer/protector stub 의심",
                    "EP=0x%08X resides in section %s (entropy=%.2f) — suspected Stage-0 packer/protector stub")
                    .formatted(image.entry(), epSec.name(), epSec.entropy(bytes)), true));
        }
        int importCount = data.symbols.pe.imports.size();
        if (image.format() == Image.Format.PE && importCount == 0) {
            out.add(new Finding(image.entry(), "Protector", "Zero-Import PE (Dynamic API Resolver)",
                I18n.t("PE Import Table이 완전히 비어 있음 — 런타임 PEB/LDR 해시 기반 API 바인딩(커스텀 팩커 스타일)",
                    "PE Import Table is empty — likely runtime PEB/LDR hash-based API resolution"), true));
        } else if (image.format() == Image.Format.PE && importCount <= 5) {
            out.add(new Finding(image.entry(), "Protector", "Minimal Bootstrap IAT (" + importCount + " APIs)",
                I18n.t("최소 부트스트랩 임포트만 유지됨 — 동적 섀도우 IAT / 암호화 임포트 로딩 의심",
                    "Minimal bootstrap imports only — suspected dynamic shadow IAT or encrypted import loader"), true));
        }
        // Check Job Object Memory-Limit & Anti-Debug import patterns
        Set<String> impLower = new HashSet<>();
        for (String n : data.symbols.pe.imports.values()) impLower.add(n.toLowerCase(Locale.ROOT));
        if ((impLower.stream().anyMatch(s -> s.contains("createjobobject"))
                && impLower.stream().anyMatch(s -> s.contains("setinformationjobobject")))
                || impLower.stream().anyMatch(s -> s.contains("ntsetinformationjobobject"))) {
            out.add(new Finding(image.entry(), "Anti-Debug", "Job Object Memory-Limit Anti-Debug",
                I18n.t("Create/SetInformationJobObject 임포트 탐지 — CoW SW BP 차단 가능 (OhMyBinary DR0–DR3 HWBP 폴백 자동 대응)",
                    "Job Object limit APIs imported — may block CoW SW INT3 breakpoints (use DR0-DR3 HWBP fallback)"), true));
        }
        if (impLower.stream().anyMatch(s -> s.contains("ntsetinformationthread") || s.contains("ntqueryinformationprocess")
                || s.contains("isdebuggerpresent") || s.contains("checkremotedebuggerpresent"))) {
            out.add(new Finding(image.entry(), "Anti-Debug", "Windows Anti-Debug API Imports",
                I18n.t("IsDebuggerPresent / NtQueryInformationProcess / NtSetInformationThread 등 안티디버그 API 참조",
                    "References IsDebuggerPresent / NtQueryInformationProcess / NtSetInformationThread anti-debug APIs"), true));
        }

        long unwindCount = image.ranges().stream().filter(r -> r.origin() == Image.Origin.UNWIND).count();
        Map<Long, Double> secEntropy = new HashMap<>();
        for (var sec : image.sections()) {
            double ent = sec.entropy(bytes);
            secEntropy.put(sec.rva(), ent);
            if (sec.rawSize() == 0 && sec.virtualSize() >= 4096
                    && (sec.name().equalsIgnoreCase(".text") || sec.name().equalsIgnoreCase(".rdata") || sec.name().equalsIgnoreCase(".pdata"))) {
                out.add(new Finding(sec.rva(), "Protector", "Virtual-Only Packed Section (" + sec.name() + ")",
                    I18n.t("RawSize=0 B, VirtualSize=%,d B — 런타임 언패킹 대상 (VMProtect / UPX / Themida 패커 시그니처)",
                        "RawSize=0 B, VirtualSize=%,d B — unpacked at runtime (VMProtect / UPX / Themida signature)").formatted(sec.virtualSize()),
                    sec.executable()));
            }
            if (ent >= 6.8 && sec.rawSize() >= 4096) {
                out.add(new Finding(sec.rva(), "Entropy", "High Entropy Section (" + sec.name() + ")",
                    I18n.t("entropy=%.2f  size=%,d B  perms=%s (packed/encrypted/obfuscated 가능)",
                        "entropy=%.2f  size=%,d B  perms=%s (likely packed/encrypted/obfuscated)").formatted(ent, sec.rawSize(), sec.perms()),
                    sec.executable()));
            }
            if (sec.name().equalsIgnoreCase(".pdata") && ent >= 6.5 && unwindCount == 0) {
                out.add(new Finding(sec.rva(), "Protector", "Encrypted / Pruned .pdata Table",
                    I18n.t(".pdata 엔트로피 %.2f, 유효 UNWIND 함수 0개 — 예외 메타데이터 암호화/제거 탐지",
                        ".pdata entropy %.2f with 0 valid UNWIND entries — encrypted or pruned unwind metadata").formatted(ent), false));
            }
            String lower = sec.name().toLowerCase(Locale.ROOT);
            boolean isKnownStd = switch (image.format()) {
                case ELF -> elfStandard.contains(lower) || lower.startsWith(".note.") || lower.startsWith(".gnu.");
                case MACHO -> machoStandard.contains(lower) || lower.startsWith("__objc_");
                default -> peStandard.contains(lower);
            };
            if (lower.contains("vmp") || lower.contains("themida") || lower.contains("tvm")
                    || lower.contains("enigma") || lower.contains("upx")
                    || (sec.name().isEmpty() && sec.executable())
                    || (!isKnownStd && !lower.isEmpty())) {
                out.add(new Finding(sec.rva(), "Protector", "Non-Standard Section \"" + sec.name() + "\"",
                    "RVA=0x%08X  size=%,d B  perms=%s  entropy=%.2f".formatted(sec.rva(), sec.rawSize(), sec.perms(), ent),
                    sec.executable()));
            }
        }

        // 2. FindCrypt & Hash / Obfuscator / Crypter constant signatures across all sections (parallelized & bounded)
        record SecSigJob(Image.SectionInfo sec, int base, int len, ByteSig sig) {}
        List<SecSigJob> sigJobs = new ArrayList<>();
        for (var sec : image.sections()) {
            int base = sec.rawOffset();
            int len = Math.min(Math.min(sec.rawSize(), 32 * 1024 * 1024), bytes.length - base);
            if (len < 4) continue;
            for (var sig : SIGNATURES) sigJobs.add(new SecSigJob(sec, base, len, sig));
        }
        List<Finding> cryptoFindings = sigJobs.parallelStream().flatMap(job -> {
            List<Finding> local = new ArrayList<>();
            int found = indexOf(bytes, job.base, job.len, job.sig.bytes);
            int hits = 0;
            while (found >= 0 && hits < 8) {
                long rva = job.sec.rva() + (found - job.base);
                local.add(new Finding(rva, job.sig.category, job.sig.name,
                    job.sec.name() + " +0x" + Long.toHexString(found - job.base) + " (" + job.sig.bytes.length + "B)",
                    job.sec.executable()));
                hits++;
                found = indexOf(bytes, found + job.sig.bytes.length, job.base + job.len - (found + job.sig.bytes.length), job.sig.bytes);
            }
            return local.stream();
        }).toList();
        out.addAll(cryptoFindings);

        // 3. Obfuscation & Anti-Analysis / Anti-Emulation / Anti-Cheat instruction scan
        int cdThunks = 0, callInt3 = 0, lahfStubs = 0, vmpEntries = 0, pushRetObf = 0, cetShadowOps = 0;
        int tebPebProbes = 0, ksdProbes = 0, branchlessJcc = 0, rdtscCount = 0, mxcsrCount = 0, fastfailCount = 0;
        int smswCount = 0, x87BcdCount = 0, overlapJmpCount = 0;
        int rdtscCpuidPairs = 0, hvInsns = 0, descTableChecks = 0, retSpoofChecks = 0, hwidIoctls = 0, fpremCount = 0;
        long firstCdThunk = -1, firstCallInt3 = -1, firstTeb = -1, firstKsd = -1, firstBjcc = -1, firstMxcsr = -1, firstVmpEntry = -1;
        long firstVmpHandler = -1, firstPushRet = -1, firstCet = -1, firstSmsw = -1, firstX87Bcd = -1, firstOverlap = -1;
        long firstRdtscCpuid = -1, firstHvInsn = -1, firstDescTable = -1, firstRetSpoof = -1, firstHwidIoctl = -1, firstFprem = -1;

        List<Image.Range> triageFuncs = new ArrayList<>();
        for (var r : data.ordered) {
            if (r.origin() == Image.Origin.GAP || r.origin() == Image.Origin.EXAMPLE) continue;
            if (r.size() == 16 && r.offset() + 16 <= bytes.length && matchCodeDefenderThunk(bytes, r.offset())) {
                if (firstCdThunk < 0) firstCdThunk = r.start();
                cdThunks++;
            }
            if (r.size() > 65536 || triageFuncs.size() >= 4000) continue;
            triageFuncs.add(r);
        }
        List<List<Listing.Line>> decodedRows = triageFuncs.parallelStream()
            .map(r -> Listing.decode(image, r).rows())
            .toList();
        for (int fi = 0; fi < triageFuncs.size(); fi++) {
            var r = triageFuncs.get(fi);
            int xmmOps = 0, indirectJumps = 0, hasLahf = 0;
            var rows = decodedRows.get(fi);
            for (int i = 0; i < rows.size(); i++) {
                var l = rows.get(i);
                String op = l.op();
                String args = l.args();
                if (op.equals("lahf") || op.equals("sahf")) hasLahf++;
                if (op.startsWith("p") && args.contains("xmm") || op.contains("msk") || op.equals("ptest")) xmmOps++;
                if (l.flow() == com.github.icedland.iced.x86.FlowControl.INDIRECT_BRANCH) {
                    indirectJumps++;
                    if (args.contains("[rsp-8]") || args.contains("[rsp-0x8]")) {
                        if (firstBjcc < 0) firstBjcc = l.rva();
                        branchlessJcc++;
                    }
                }
                if (args.contains("gs:[0x30]") || args.contains("gs:[0x60]")) {
                    if (firstTeb < 0) firstTeb = l.rva();
                    tebPebProbes++;
                }
                if (args.contains("0x7ffe0")) {
                    if (firstKsd < 0) firstKsd = l.rva();
                    ksdProbes++;
                }
                if (op.equals("rdtsc") || op.equals("rdtscp")) {
                    rdtscCount++;
                    // Detect `rdtsc; ... cpuid; ... rdtsc` hypervisor timing check within +/- 8 instructions
                    for (int k = i + 1; k < Math.min(rows.size(), i + 9); k++) {
                        if (rows.get(k).op().equals("cpuid")) {
                            if (firstRdtscCpuid < 0) firstRdtscCpuid = l.rva();
                            rdtscCpuidPairs++;
                            break;
                        }
                    }
                }
                if (op.equals("xsetbv") || op.equals("vmread") || op.equals("vmwrite") || op.equals("vmcall")
                        || op.equals("invept") || op.equals("invd") || op.equals("wbinvd") || op.equals("fyl2xp1")) {
                    if (firstHvInsn < 0) firstHvInsn = l.rva();
                    hvInsns++;
                }
                if (op.equals("sgdt") || op.equals("sidt")) {
                    if (firstDescTable < 0) firstDescTable = l.rva();
                    descTableChecks++;
                }
                if (op.equals("fprem") || op.equals("fprem1")) {
                    if (firstFprem < 0) firstFprem = l.rva();
                    fpremCount++;
                }
                if (op.equals("cmp") && args.contains("0x23ff")) {
                    if (firstRetSpoof < 0) firstRetSpoof = l.rva();
                    retSpoofChecks++;
                }
                if (args.contains("0x2d1400") || args.contains("0x7c088") || args.contains("0x170002")) {
                    if (firstHwidIoctl < 0) firstHwidIoctl = l.rva();
                    hwidIoctls++;
                }
                if (op.equals("stmxcsr") || op.equals("ldmxcsr")) {
                    if (firstMxcsr < 0) firstMxcsr = l.rva();
                    mxcsrCount++;
                }
                if (op.equals("int") && args.equals("0x29")) fastfailCount++;
                if (l.call() && i + 1 < rows.size() && rows.get(i + 1).op().equals("int3")) {
                    String imp = data.symbols.imported(l);
                    String tgtName = l.target() != -1 ? data.symbols.name(l.target()) : "";
                    boolean msvcNoreturn = (imp != null && (imp.contains("Throw") || imp.contains("exit") || imp.contains("abort")
                            || imp.contains("terminate") || imp.contains("invalid_parameter") || imp.contains("_Xlength")
                            || imp.contains("_Xout_of_range") || imp.contains("stack_chk")))
                        || tgtName.contains("gsfailure") || tgtName.contains("Throw") || tgtName.contains("abort");
                    var callSec = image.sectionAt(l.rva());
                    boolean inStdText = callSec != null && callSec.name().equalsIgnoreCase(".text")
                        && secEntropy.getOrDefault(callSec.rva(), 0.0) < 6.8;
                    boolean localTarget = l.target() != -1 && image.at(l.target()) != null;
                    boolean targetPopsRet = false;
                    if (localTarget) {
                        var tr = image.at(l.target());
                        if (tr.start() == l.target() && tr.size() >= 2 && tr.offset() + 2 <= bytes.length) {
                            int b0 = bytes[tr.offset()] & 0xff;
                            targetPopsRet = (b0 >= 0x58 && b0 <= 0x5f) || b0 == 0x9c || !inStdText;
                        }
                    }
                    if (!msvcNoreturn && (!inStdText || targetPopsRet)) {
                        if (firstCallInt3 < 0) firstCallInt3 = l.rva();
                        callInt3++;
                    }
                }
                if (op.equals("rdsspq") || op.equals("rdsspd")) {
                    if (firstCet < 0) firstCet = l.rva();
                    cetShadowOps++;
                }
                if (op.equals("smsw")) {
                    if (firstSmsw < 0) firstSmsw = l.rva();
                    smswCount++;
                }
                if (op.equals("fbld") || op.equals("fbstp")) {
                    if (firstX87Bcd < 0) firstX87Bcd = l.rva();
                    x87BcdCount++;
                }
                if (image.isa() == Image.Isa.X86 && l.bytes().startsWith("eb ff")) {
                    if (firstOverlap < 0) firstOverlap = l.rva();
                    overlapJmpCount++;
                }
                if (op.equals("push") && i + 1 < rows.size() && rows.get(i + 1).op().equals("ret")) {
                    if (firstPushRet < 0) firstPushRet = l.rva();
                    pushRetObf++;
                }
                if (op.equals("mov") && args.startsWith("qword ptr [rsp], 0x")
                        && i + 1 < rows.size() && rows.get(i + 1).call() && rows.get(i + 1).target() != -1) {
                    if (firstVmpEntry < 0) { firstVmpEntry = l.rva(); firstVmpHandler = rows.get(i + 1).target(); }
                    vmpEntries++;
                }
            }
            if (hasLahf >= 2) {
                lahfStubs++;
                if (lahfStubs <= 10) {
                    out.add(new Finding(r.start(), "Obfuscation", "Flag Manipulation Stub (lahf/sahf)",
                        data.symbols.name(r.start()) + I18n.t(" — VM/난독화 스타일 EFLAGS 주입 패턴", " — VM/obfuscator EFLAGS injection pattern"), true));
                }
            }
            if (xmmOps >= 12 || (indirectJumps >= 2 && rows.size() >= 30)) {
                out.add(new Finding(r.start(), "Obfuscation", "High XMM / Indirect-Branch Density",
                    "%s — XMM ops: %d, indirect jmp: %d (%d insns)".formatted(
                        data.symbols.name(r.start()), xmmOps, indirectJumps, rows.size()), true));
            }
        }
        if (rdtscCpuidPairs > 0) {
            out.add(new Finding(firstRdtscCpuid, "Anti-Emulation", "Hypervisor Timing Check (RDTSC + CPUID)",
                I18n.t(rdtscCpuidPairs + "개 위치 — Bare-metal/HV CPUID 사이클 델타 탐지 패턴 (에뮬레이터 일관 모델 적용)",
                    rdtscCpuidPairs + " sites — RDTSC+CPUID hypervisor timing check (handled by bare-metal emulator model)"), true));
        }
        if (hvInsns > 0) {
            out.add(new Finding(firstHvInsn, "Anti-Emulation", "HV / Cache / IET Probe (XSETBV/VMREAD/INVD/FYL2XP1)",
                I18n.t(hvInsns + "회 탐지 — 하이퍼바이저·에뮬레이션 감지 또는 EPT 후킹 특권 명령어",
                    hvInsns + " hits — hypervisor/emulation detection or EPT-hooking privileged instructions"), true));
        }
        if (descTableChecks > 0) {
            out.add(new Finding(firstDescTable, "Anti-Emulation", "Descriptor Table Check (SGDT/SIDT)",
                I18n.t(descTableChecks + "회 탐지 — WoW64/64비트 디스크립터 길이(6B vs 10B) 에뮬레이션 검증",
                    descTableChecks + " hits — SGDT/SIDT descriptor-size emulation check (modeled accurately 6B vs 10B)"), true));
        }
        if (fpremCount > 0) {
            out.add(new Finding(firstFprem, "Anti-Emulation", "80-bit x87 FPREM Precision Trap",
                I18n.t(fpremCount + "회 탐지 — EA/FACEIT 80비트 FPREM 절삭 안티에뮬레이션 트릭 (80-bit 정확 모델 적용)",
                    fpremCount + " hits — EA/FACEIT 80-bit FPREM truncation anti-emulation trap (modeled at 80-bit)"), true));
        }
        if (retSpoofChecks > 0) {
            out.add(new Finding(firstRetSpoof, "Anti-Cheat", "Return-Address Spoof Check (0x23FF / jmp [rbx])",
                I18n.t(retSpoofChecks + "회 탐지 — BattlEye 스타일 리턴 주소 스푸핑 가젯 검사",
                    retSpoofChecks + " hits — BattlEye-style return-address spoofing gadget signature check"), true));
        }
        if (hwidIoctls > 0) {
            out.add(new Finding(firstHwidIoctl, "Anti-Cheat", "HWID Storage / NIC IOCTL Probe",
                I18n.t(hwidIoctls + "회 탐지 — IOCTL 0x2D1400 / 0x7C088 / 0x170002 하드웨어 식별자 수집",
                    hwidIoctls + " hits — IOCTL 0x2D1400 / 0x7C088 / 0x170002 hardware ID query"), true));
        }
        if (tebPebProbes > 0) {
            out.add(new Finding(firstTeb, "Anti-Analysis", "TEB / PEB Direct Access (gs:[0x30/0x60])",
                I18n.t(tebPebProbes + "회 탐지 — TEB->Self / PEB 불투명 술어 또는 PEB-LDR API 워킹",
                    tebPebProbes + " hits — TEB->Self / PEB opaque predicate or PEB-LDR API walking"), true));
        }
        if (ksdProbes > 0) {
            out.add(new Finding(firstKsd, "Anti-Analysis", "KUSER_SHARED_DATA Probe (0x7FFE0xxx)",
                I18n.t(ksdProbes + "회 탐지 — NtMajorVersion 불투명 술어 / 안티에뮬레이션 환경 검증",
                    ksdProbes + " hits — NtMajorVersion opaque predicate / anti-emulation check"), true));
        }
        if (branchlessJcc > 0) {
            out.add(new Finding(firstBjcc, "Obfuscation", "Branchless Indirect JCC (jmp [rsp-8])",
                I18n.t(branchlessJcc + "개 분기 — `cmovcc + push + lea rsp,[rsp+8] + jmp [rsp-8]` 난독화 분기",
                    branchlessJcc + " branches — obfuscated `cmovcc + push + lea rsp,[rsp+8] + jmp [rsp-8]`"), true));
        }
        if (mxcsrCount > 0 || rdtscCount > 0 || fastfailCount > 0) {
            out.add(new Finding(firstMxcsr >= 0 ? firstMxcsr : image.entry(), "Anti-Analysis", "CPU / FPU / Timing Environment Checks",
                "RDTSC: %d, MXCSR(FPU): %d, __fastfail(int 29h): %d".formatted(rdtscCount, mxcsrCount, fastfailCount), true));
        }
        if (cdThunks > 0) {
            out.add(new Finding(firstCdThunk, "Obfuscation", "CodeDefender Thunk Pattern",
                I18n.t(cdThunks + "개 함수에서 `sub rsp, 28h; nop; call; nop; add rsp, 28h; ret` 탐지",
                    cdThunks + " functions match `sub rsp, 28h; nop; call; nop; add rsp, 28h; ret`"), true));
        }
        if (callInt3 > 0) {
            out.add(new Finding(firstCallInt3, "Obfuscation", "VM Dispatcher Pattern (call + int3)",
                I18n.t(callInt3 + "개 위치에서 `call <target>; int3` 패턴 탐지 (Tencent VM / VMProtect 스타일)",
                    callInt3 + " sites match `call <target>; int3` (VM dispatcher pattern)"), true));
        }
        if (vmpEntries > 0) {
            out.add(new Finding(firstVmpHandler >= 0 ? firstVmpHandler : firstVmpEntry, "Protector",
                "VM Entry Trampoline (mov [rsp], key; call)",
                I18n.t(vmpEntries + "개 VM 진입 스텁 탐지 (최초 진입 0x%08X → VM_ENTER 0x%08X · VMProtect 3.x 스타일)",
                    vmpEntries + " VM entry stubs detected (first 0x%08X -> VM_ENTER 0x%08X)")
                    .formatted(firstVmpEntry, firstVmpHandler), true));
        }
        if (pushRetObf > 0) {
            out.add(new Finding(firstPushRet, "Obfuscation", "Obfuscated PUSH+RET Transfer (PERSES / Packer)",
                I18n.t(pushRetObf + "개 위치에서 `push <target>; ret` 난독화 분기/호출 탐지 (정적 심볼릭 해제 권장)",
                    pushRetObf + " `push <target>; ret` indirect transfers detected (use Symbolic Deobf)"), true));
        }
        if (cetShadowOps > 0) {
            out.add(new Finding(firstCet, "Obfuscation", "CET Shadow-Stack VM Mitigation (rdsspq)",
                I18n.t(cetShadowOps + "회 탐지 — CET 호환 VM 디스패처 시그니처",
                    cetShadowOps + " hits — CET shadow-stack VM dispatcher signature"), true));
        }
        if (smswCount > 0) {
            out.add(new Finding(firstSmsw, "Anti-Emulation", "CR0 Paging Check via SMSW (Anti-Cheat)",
                I18n.t(smswCount + "회 탐지 — `smsw`로 64비트 롱모드 CR0 페이징 비트 확인 (정적/에뮬 모델 자동 우회)",
                    smswCount + " hits — CR0 paging check via `smsw` (handled by static/emulation engine)"), true));
        }
        if (x87BcdCount > 0) {
            out.add(new Finding(firstX87Bcd, "Anti-Emulation", "80-bit x87 BCD Precision Trap (FBLD/FBSTP)",
                I18n.t(x87BcdCount + "회 탐지 — 64비트 절삭 에뮬레이터 교란 트릭 (80-bit x87 모델링 적용)",
                    x87BcdCount + " hits — 80-bit x87 BCD anti-emulation trap (modeled at full 80-bit precision)"), true));
        }
        if (overlapJmpCount > 0) {
            out.add(new Finding(firstOverlap, "Anti-Disasm", "Overlapping Instruction Trick (jmp -1 / EB FF)",
                I18n.t(overlapJmpCount + "개 위치 탐지 — 재귀 하강 디어셈블러가 겹침 명령어를 자동 해소",
                    overlapJmpCount + " sites detected — resolved automatically by recursive-descent disassembler"), true));
        }

        // 4. Blazytko 5x Detection Suite (CFF, Cyclomatic Complexity, Large BB, Universal Overlap, 3-Gram Uncommon, API CallFreq)
        MetricsReport mr = analyzeMetrics(data);
        for (var m : mr.flattened()) {
            out.add(new Finding(m.rva(), "Blazytko CFF", "Control-Flow Flattening (score=%.2f)".formatted(m.flatteningScore()),
                "%s — %d blocks, CC=%d, %d insns (dominator back-edge dispatcher)".formatted(m.name(), m.blocks(), m.cc(), m.insns()), true));
        }
        for (var m : mr.overlapping()) {
            out.add(new Finding(m.rva(), "Overlap Garbage", "Instruction Byte Overlap (%s)".formatted(m.name()),
                "%d insns, CC=%d, AvgInsn=%.1f — mid-instruction overlap / anti-disasm junk".formatted(m.insns(), m.cc(), m.avgInsnPerBb()), true));
        }
        for (var m : mr.topComplex().stream().limit(10).toList()) {
            String tag = !m.hasOverlap() && m.cc() >= 25 ? "VM Init / Complex Logic" : "High Cyclomatic Complexity";
            out.add(new Finding(m.rva(), m.hasOverlap() ? "Overlap Garbage" : "Blazytko CC",
                tag + " (CC=" + m.cc() + ")",
                "%s — %d blocks, AvgInsn=%.1f, Flat=%.2f%s".formatted(
                    m.name(), m.blocks(), m.avgInsnPerBb(), m.flatteningScore(), m.hasOverlap() ? " [OVERLAP]" : ""), true));
        }
        for (var m : mr.topLargeBb().stream().limit(10).toList()) {
            String tag = !m.hasOverlap() && m.blocks() <= 2 ? "VM Handler / Unrolled Crypto" : "Large Basic Blocks";
            out.add(new Finding(m.rva(), m.hasOverlap() ? "Overlap Garbage" : "Blazytko BB",
                tag + " (Avg=%.1f insns/BB)".formatted(m.avgInsnPerBb()),
                "%s — %d blocks, %d insns, exit=%s%s".formatted(
                    m.name(), m.blocks(), m.insns(), m.exitMnemonic(), m.hasOverlap() ? " [OVERLAP]" : ""), true));
        }
        for (var m : mr.uncommonCode().stream().limit(10).toList()) {
            String cluster = (m.exitMnemonic().equals("jmp") || m.exitMnemonic().equals("ret")) ? " [threaded/handler-exit]" : "";
            out.add(new Finding(m.rva(), "3-Gram Uncommon", "Uncommon Opcode Distribution (%.0f%%)".formatted(m.uncommon3Gram() * 100.0),
                "%s — %d insns, exit=%s%s (MBA / Warbird / VM / Crypto suspect)".formatted(m.name(), m.insns(), m.exitMnemonic(), cluster), true));
        }
        for (var m : mr.topApiCallers().stream().limit(10).toList()) {
            out.add(new Finding(m.rva(), "API Candidate", "High Fan-In API (%d unique callers)".formatted(m.uniqueCallers()),
                "%s — %d B / %d insns (static-lib API or helper candidate)".formatted(m.name(), m.insns() * 4, m.insns()), true));
        }
        for (var s : mr.apiHashSuspects()) {
            long rva = mr.topApiCallers().isEmpty() ? image.entry() : mr.topApiCallers().getFirst().rva();
            out.add(new Finding(rva, "API Hashing", "API Hashing Resolver Pair Suspect", s, true));
        }

        // 5. Discovered MSVC C++ RTTI VTables, C++ EH (__wind/__unwind), and Go / Rust Runtime Metadata
        for (var vt : data.vtables) {
            out.add(new Finding(vt.vtableRva(), "C++ RTTI", "VTable: " + vt.className(),
                vt.methods().size() + " virtual methods (COL @ 0x%08X)".formatted(vt.colRva()), false));
        }
        if (data.cppEh != null && !data.cppEh.isEmpty()) {
            int ehCount = 0;
            for (var eh : data.cppEh.values()) {
                if (!eh.baseVtableRvas().isEmpty() || !eh.tryBlocks().isEmpty() || eh.unwindMap().size() >= 2) {
                    out.add(new Finding(eh.funcRva(), "C++ EH",
                        "MSVC FH%d Unwind (%d states, %d try)".formatted(eh.version(), eh.maxState(), eh.tryBlocks().size()),
                        data.symbols.name(eh.funcRva()) + (eh.baseVtableRvas().isEmpty() ? "" : " | mined base VTables: " + eh.baseVtableRvas().size()),
                        true));
                    if (++ehCount >= 20) break;
                }
            }
        }
        if (data.goRust != null) {
            if (data.goRust.isGo()) {
                out.add(new Finding(Math.max(0L, data.goRust.pclntabRva()), "Go Runtime",
                    "Go pclntab (%d funcs, %d types%s)".formatted(data.goRust.goFuncs().size(), data.goRust.goTypes().size(),
                        data.goRust.garbleSuspected() ? ", GARBLE FALLBACK" : ""),
                    "version=%s  pclntab=0x%08X".formatted(
                        data.goRust.goVersionHint() != null ? data.goRust.goVersionHint() : "unknown",
                        Math.max(0L, data.goRust.pclntabRva())), false));
            }
            if (data.goRust.isRust()) {
                out.add(new Finding(image.entry(), "Rust Runtime",
                    "Rust Binary (%d Trait VTables)".formatted(data.goRust.rustVTables().size()),
                    data.goRust.rustcHint() != null ? data.goRust.rustcHint() : "Rust markers detected", true));
                for (var rv : data.goRust.rustVTables().stream().limit(15).toList()) {
                    out.add(new Finding(rv.vtableRva(), "Rust VTable", rv.inferredLabel(),
                        "size=0x%X align=0x%X drop=0x%08X methods=%d".formatted(
                            rv.size(), rv.align(), rv.dropInPlaceRva(), rv.methods().size()), false));
                }
            }
        }
        return out;
    }

    private static Set<String> buildCommonX863Grams() {
        String[] g = {
            "push;mov;sub", "push;push;sub", "push;push;push", "push;sub;mov", "mov;sub;mov",
            "mov;mov;mov", "mov;mov;call", "mov;lea;call", "lea;mov;call", "lea;lea;call",
            "mov;call;mov", "mov;call;test", "mov;call;cmp", "call;test;jcc", "call;cmp;jcc",
            "call;mov;mov", "call;mov;test", "call;mov;cmp", "call;add;ret", "call;nop;add",
            "test;jcc;mov", "test;jcc;lea", "test;jcc;xor", "test;jcc;jmp", "test;jcc;call",
            "cmp;jcc;mov", "cmp;jcc;lea", "cmp;jcc;xor", "cmp;jcc;jmp", "cmp;jcc;call",
            "cmp;jcc;add", "cmp;jcc;sub", "mov;test;jcc", "mov;cmp;jcc", "movx;cmp;jcc",
            "movx;test;jcc", "mov;movx;cmp", "mov;movx;mov", "mov;add;mov",
            "add;cmp;jcc", "sub;cmp;jcc", "inc;cmp;jcc", "dec;jcc;mov", "add;mov;cmp",
            "mov;lea;mov", "lea;mov;mov", "xor;mov;call", "xor;lea;call", "mov;xor;call",
            "xor;add;pop", "xor;pop;ret", "mov;add;pop", "add;pop;ret", "add;pop;pop",
            "pop;pop;ret", "pop;pop;pop", "pop;ret;int3", "leave;ret;int3", "mov;pop;ret",
            "mov;leave;ret", "xor;leave;ret", "add;ret;int3", "jmp;mov;mov", "jmp;lea;mov",
            "mov;jmp;mov", "mov;jmp;lea", "call;jmp;mov", "mov;and;cmp", "mov;shr;and",
            "and;cmp;jcc", "and;test;jcc", "mov;shl;add", "shl;add;mov", "mov;imul;add",
            "mov;mov;add", "mov;mov;sub", "mov;mov;xor", "mov;mov;cmp", "mov;mov;test",
            "mov;mov;lea", "mov;mov;push", "push;mov;call", "push;push;call", "push;lea;call",
            "lea;push;call", "mov;push;call", "sub;mov;mov", "sub;mov;lea", "sub;lea;mov",
            "sub;xor;mov", "mov;xor;mov", "xor;mov;mov", "xor;cmp;jcc", "xor;test;jcc",
            "cmp;setcc;movx", "test;setcc;movx", "cmp;setcc;ret", "test;setcc;ret",
            "cmp;cmov;mov", "test;cmov;mov", "mov;cmp;cmov", "mov;test;cmov",
            "mov;mov;ret", "lea;add;pop", "mov;mov;pop", "call;mov;add", "call;xor;add",
            "mov;call;jmp", "call;add;pop", "mov;sub;jcc", "sub;jcc;mov", "mov;add;jcc",
            "add;jcc;mov", "nop;mov;mov", "endbr64;push;mov", "endbr64;sub;mov", "endbr64;mov;mov",
            "mov;movx;add", "movx;add;mov", "movx;mov;mov", "mov;cdqe;mov", "mov;cdqe;lea",
            "mov;sar;add", "mov;shr;mov", "mov;shl;mov", "mov;and;mov", "mov;or;mov",
            "mov;inc;cmp", "mov;dec;jcc", "add;mov;jmp", "mov;add;jmp", "inc;mov;cmp",
            "jcc;mov;mov", "jcc;lea;mov", "jcc;xor;mov", "jcc;mov;call", "jcc;lea;call",
            "jcc;xor;call", "jcc;mov;jmp", "jcc;add;pop", "jcc;pop;ret", "mov;call;add",
            "lea;call;mov", "lea;call;test", "lea;call;cmp", "xor;call;mov", "xor;call;test",
            "mov;mov;jmp", "sub;mov;call", "push;mov;mov", "mov;push;mov", "pop;mov;ret"
        };
        return Set.copyOf(Arrays.asList(g));
    }

    private static Set<String> buildCommonArm643Grams() {
        String[] g = {
            "stp;mov;sub", "stp;stp;mov", "sub;stp;mov", "mov;mov;bl", "adrp;add;bl",
            "adrp;add;mov", "ldr;cmp;b.cc", "ldr;cbz;ldr", "ldr;cbnz;ldr", "bl;mov;mov",
            "bl;cbz;mov", "bl;cbnz;mov", "bl;cmp;b.cc", "mov;bl;mov", "mov;bl;cbz",
            "mov;ldp;ret", "ldp;ldp;ret", "add;ldp;ret", "ldp;add;ret", "ldr;ldr;bl",
            "ldr;mov;bl", "str;ldr;ldr", "str;str;ldr", "mov;str;ldr", "add;cmp;b.cc",
            "sub;cmp;b.cc", "cmp;b.cc;mov", "cmp;b.cc;ldr", "cmp;b.cc;adrp", "cbz;mov;bl",
            "cbnz;mov;bl", "ldr;add;str", "ldr;sub;str", "mov;mov;mov", "ldr;ldr;ldr"
        };
        return Set.copyOf(Arrays.asList(g));
    }

    private static boolean matchCodeDefenderThunk(byte[] b, int o) {
        return (b[o] & 0xff) == 0x48 && (b[o + 1] & 0xff) == 0x83 && (b[o + 2] & 0xff) == 0xec
            && (b[o + 3] & 0xff) == 0x28 && (b[o + 4] & 0xff) == 0x90 && (b[o + 5] & 0xff) == 0xe8
            && (b[o + 10] & 0xff) == 0x90 && (b[o + 11] & 0xff) == 0x48 && (b[o + 12] & 0xff) == 0x83
            && (b[o + 13] & 0xff) == 0xc4 && (b[o + 14] & 0xff) == 0x28 && (b[o + 15] & 0xff) == 0xc3;
    }

    private static int indexOf(byte[] hay, int start, int len, byte[] needle) {
        int end = start + len - needle.length;
        for (int i = start; i <= end; i++) {
            boolean ok = true;
            for (int k = 0; k < needle.length; k++) {
                if (hay[i + k] != needle[k]) { ok = false; break; }
            }
            if (ok) return i;
        }
        return -1;
    }

    private static byte[] hex(String s) { return HexFormat.of().parseHex(s); }

    private static byte[] le32(int... vals) {
        var bb = ByteBuffer.allocate(vals.length * 4).order(ByteOrder.LITTLE_ENDIAN);
        for (int v : vals) bb.putInt(v);
        return bb.array();
    }

    private static byte[] le64(long... vals) {
        var bb = ByteBuffer.allocate(vals.length * 8).order(ByteOrder.LITTLE_ENDIAN);
        for (long v : vals) bb.putLong(v);
        return bb.array();
    }
}
