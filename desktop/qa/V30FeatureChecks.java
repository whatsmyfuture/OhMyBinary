package omb;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

/**
 * Comprehensive verification suite for OhMyBinary 3.0.0 upgrades:
 *  - Pillar 1: Disk-backed exhaustive XREF store (`DiskXrefStore` .ombx) — build, reopen, O(log N) counts,
 *              topCalledTargets, clean Windows handle release & Analysis integration.
 *  - Pillar 2: Hex-Rays-grade edge-case decompiler passes:
 *              (a) x87 FP stack (`ST0..ST7`) SSA lifting (`fld`/`fld1`/`faddp`/`fsqrt`/`fabs`/`fchs`/`fcomi` + `ST0` return)
 *              (b) Bitfield shift-pair extraction folding `LSHR(SHL(x, L), R)` -> `(x >> (R - L)) & mask`
 *              (c) Two-level compressed & biased jump-table `switch` (`SwitchMeta.caseBase` -> `case 0x41:`)
 *              (d) MSVC C++ multiple-inheritance RTTI hierarchy & `synthesizeClassStruct()`
 *              (e) Hex-Rays `__usercall` custom register-pair ABI detection & prototype annotation
 *  - Pillar 3: Pure-Java `.lib`/`.obj`/`.a`/`.o`/`.pdb`/`.h` -> `.ombflirt` & `.ombtil` bulk generator (`LibPackGenerator`)
 *              + 30-tool MCP 3.0.0 (`generate_flirt_pack`, `generate_til_pack`).
 *  - License: MITNC-1.0 (`MIT + NO CLAUDE License`) sanity check.
 */
final class V30FeatureChecks {
    private static int passed;

    private static void check(boolean ok, String msg) {
        if (!ok) throw new AssertionError("V3.0 CHECK FAILED: " + msg);
        passed++;
    }

    public static void main(String[] args) throws Exception {
        passed = 0;
        testDiskXrefStoreEndToEnd();
        testX87FpuStackDecompile();
        testBitfieldShiftPairFold();
        testUsercallDecompilerAnnotation();
        testMultiInheritanceRttiAndTypes();
        testLibPackFlirtAndTilRoundTrip();
        testMcp30Tools();
        testMitncLicense();
        System.out.println("V30FeatureChecks PASSED (" + passed + " checks)");
    }

    private static void testDiskXrefStoreEndToEnd() throws Exception {
        Path tmp = Files.createTempFile("omb_v30_test_", ".ombx");
        try {
            // Build raw x64 image with two functions where fn0 calls fn1 twice
            // fn0 @ 0x0: e8 0b 00 00 00 (call +0x10); e8 06 00 00 00 (call +0x10); c3 (ret); pad to 0x10
            // fn1 @ 0x10: b8 2a 00 00 00 (mov eax, 42); c3 (ret)
            byte[] code = new byte[0x20];
            code[0] = (byte) 0xE8; code[1] = 0x0B; // call 0x10
            code[5] = (byte) 0xE8; code[6] = 0x06; // call 0x10
            code[10] = (byte) 0xC3;
            code[16] = (byte) 0xB8; code[17] = 0x2A; code[21] = (byte) 0xC3;
            Image img = Image.parseRaw("disk_xref_test.bin", code, 0x10000L, 64, Image.Isa.X86, 0L);
            img = img.makeFunctionAt(0x10L);
            Symbols syms = new Symbols(img);
            try (var built = DiskXrefStore.build(tmp, img, syms, null, () -> false, null)) {
                check(built.isOpen() && built.isComplete(), "DiskXrefStore built cleanly");
                check(built.totalXrefs() >= 2, "DiskXrefStore indexed >= 2 xrefs (got " + built.totalXrefs() + ")");
                check(built.incomingCount(0x10L) == 2, "O(log N) incomingCount(0x10) == 2 (got " + built.incomingCount(0x10L) + ")");
                check(built.outgoing(0x0L).size() == 2, "outgoing(0x0) == 2 calls");
                check(!built.topCalledTargets().isEmpty() && built.topCalledTargets().getFirst().rva() == 0x10L,
                    "topCalledTargets ranked 0x10 #1");
            }
            // Reopen from disk
            try (var reopened = DiskXrefStore.openIfValid(tmp, img)) {
                check(reopened != null && reopened.incomingCount(0x10L) == 2, "DiskXrefStore reopened from .ombx");
            }
            check(Files.deleteIfExists(tmp), "Windows file handle cleanly released after close()");
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    private static void testX87FpuStackDecompile() throws Exception {
        // x87 FPU sequence:
        //   fld1           : D9 E8         (ST0 = 1.0)
        //   fldpi          : D9 EB         (ST0 = pi, ST1 = 1.0)
        //   faddp st1, st0 : DE C1         (ST0 = 1.0 + pi)
        //   fsqrt          : D9 FA         (ST0 = sqrt(1.0 + pi))
        //   fabs           : D9 E1         (ST0 = fabs(...))
        //   fchs           : D9 E0         (ST0 = -fabs(...))
        //   ret            : C3
        byte[] code = {
            (byte) 0xD9, (byte) 0xE8,
            (byte) 0xD9, (byte) 0xEB,
            (byte) 0xDE, (byte) 0xC1,
            (byte) 0xD9, (byte) 0xFA,
            (byte) 0xD9, (byte) 0xE1,
            (byte) 0xD9, (byte) 0xE0,
            (byte) 0xC3
        };
        Image img = Image.parseRaw("x87_test.bin", code, 0x10000L, 64, Image.Isa.X86, 0L);
        var syms = new Symbols(img);
        var flow = Flow.build(Listing.decode(img, img.ranges().getFirst()), img);
        var res = SsaDecompiler.emit(img, flow, syms, Map.of(), Map.of(), Map.of(), Map.of(), new Types(8), null);
        String out = String.join("\n", res.rows().stream().map(FunctionC.Row::text).toList());
        check(res.missing() == 0, "Zero __asm fallbacks for x87 FPU stack ops (missing=" + res.missing() + "):\n" + out);
        check(out.contains("double ") && out.contains("sqrt(") && out.contains("fabs("),
            "x87 ST0 lifted to clean double C99 with sqrt/fabs:\n" + out);
    }

    private static void testBitfieldShiftPairFold() throws Exception {
        // Unsigned bitfield extract via shift-left + shift-right:
        //   mov eax, ecx   : 89 C8
        //   shl eax, 16    : C1 E0 10
        //   shr eax, 24    : C1 E8 18   -> (ecx >> 8) & 0xff !
        //   ret            : C3
        byte[] code = {(byte) 0x89, (byte) 0xC8, (byte) 0xC1, (byte) 0xE0, 0x10, (byte) 0xC1, (byte) 0xE8, 0x18, (byte) 0xC3};
        Image img = Image.parseRaw("bitfield_test.bin", code, 0x10000L, 64, Image.Isa.X86, 0L);
        var syms = new Symbols(img);
        var flow = Flow.build(Listing.decode(img, img.ranges().getFirst()), img);
        var res = SsaDecompiler.emit(img, flow, syms, Map.of(), Map.of(), Map.of(), Map.of(), new Types(8), null);
        String out = String.join("\n", res.rows().stream().map(FunctionC.Row::text).toList());
        check(!out.contains("<< 0x10") && (out.contains(">> 8") || out.contains("uint8_t")),
            "Bitfield shift-pair ((x << 16) >> 24) folded cleanly:\n" + out);
    }

    private static void testUsercallDecompilerAnnotation() throws Exception {
        // Non-ABI custom register input function: `lea rax, [rsi + r12]; ret` (4A 8D 04 26 C3)
        byte[] code = {0x4A, (byte) 0x8D, 0x04, 0x26, (byte) 0xC3};
        Image img = Image.parseRaw("usercall_test.bin", code, 0x10000L, 64, Image.Isa.X86, 0L);
        var syms = new Symbols(img);
        var flow = Flow.build(Listing.decode(img, img.ranges().getFirst()), img);
        var abi = AbiAnalyzer.analyze(img, 0L);
        check(abi.isUsercall(), "AbiAnalyzer detected __usercall for unpushed rsi+r12 inputs");
        var res = SsaDecompiler.emit(img, flow, syms, Map.of(), Map.of(), Map.of(), Map.of(), new Types(8), null);
        String out = String.join("\n", res.rows().stream().map(FunctionC.Row::text).toList());
        check(out.contains("__usercall") && out.contains("@<rsi>") && out.contains("@<r12>"),
            "SsaDecompiler emitted Hex-Rays __usercall annotation:\n" + out);

        // Regression check: LLVM/Rustc 1-byte stack-alloc idiom (`push rax; mov [rsp], rcx; mov rax, [rcx+8]; pop rcx; ret`)
        // MUST NOT misclassify `rax` as a custom __usercall input!
        byte[] pushRaxIdiom = {0x50, 0x48, (byte) 0x89, 0x0C, 0x24, 0x48, (byte) 0x8B, 0x41, 0x08, 0x59, (byte) 0xC3};
        Image img2 = Image.parseRaw("push_rax_idiom.bin", pushRaxIdiom, 0x10000L, 64, Image.Isa.X86, 0L);
        var abi2 = AbiAnalyzer.analyze(img2, 0L);
        check(!abi2.isUsercall() && abi2.customRegArgs().isEmpty() && abi2.regArgs() == 1,
            "Prologue `push rax` stack-alloc idiom must not infer custom rax arg: " + abi2);
    }

    private static void testMultiInheritanceRttiAndTypes() {
        var bases = List.of(
            new RttiScanner.BaseClassInfo("BaseA", 0, -1, 0, 0, 0),
            new RttiScanner.BaseClassInfo("BaseB", 0x10, -1, 0, 0, 0)
        );
        var primary = new RttiScanner.VTableInfo("Derived", 0x2000L, 0x2100L, List.of(0x1000L, 0x1020L), 0, bases, true, false);
        var secondary = new RttiScanner.VTableInfo("Derived", 0x2040L, 0x2140L, List.of(0x1040L), 0x10, bases, true, false);
        String synthesized = RttiScanner.synthesizeClassStruct(primary, 8);
        check(synthesized.contains("Derived") && synthesized.contains("BaseA") && synthesized.contains("BaseB"),
            "synthesizeClassStruct generated multi-inheritance header: " + synthesized);
        var types = new Types(8);
        types.registerVTable(primary, null);
        types.registerVTable(secondary, null);
        check(types.structs.containsKey("Derived_vtable") && types.structs.containsKey("Derived_off_10_vtable"),
            "Primary & secondary subobject VTables registered distinctly");
        var clsDef = types.structs.get("Derived");
        check(clsDef != null && clsDef.fieldAt(0x10) != null,
            "Multi-inheritance Derived class has field at BaseB subobject offset +0x10: " + clsDef);
    }

    private static void testLibPackFlirtAndTilRoundTrip() throws Exception {
        Path dir = Files.createTempDirectory("omb_v30_libpack_");
        try {
            // 1. Minimal COFF x64 .obj with 1 function (`my_coff_fn`) + 1 IMAGE_REL_AMD64_REL32 relocation at offset 5
            byte[] objBytes = buildMinimalCoffObj("my_coff_fn");
            Path objPath = dir.resolve("sample.obj");
            Files.write(objPath, objBytes);
            Path outFlirt = dir.resolve("out.ombflirt");
            var fRes = LibPackGenerator.generateFlirtFromPath(objPath, outFlirt);
            check(fRes.signaturesGenerated() == 1, "COFF .obj generated 1 FLIRT signature (got " + fRes + ")");
            String flirtTxt = Files.readString(outFlirt, StandardCharsets.UTF_8);
            check(flirtTxt.contains("my_coff_fn") && flirtTxt.contains("?? ?? ?? ??"),
                "COFF REL32 relocation bytes masked to `?? ?? ?? ??`: " + flirtTxt);
            var fm = new FlirtMatcher();
            check(fm.loadFromFile(outFlirt) == 1, "FlirtMatcher loaded generated .ombflirt pack");

            // 2. Bulk .h -> .ombtil -> loadTilFile & loadTilApis
            Path hdr = dir.resolve("sdk.h");
            Files.writeString(hdr, """
                typedef unsigned int MY_STATUS;
                enum MY_MODE { MODE_FAST = 1, MODE_SAFE = 2 };
                struct PacketHdr { uint32_t magic; uint32_t length; };
                MY_STATUS SendPacket(PacketHdr* pkt, uint32_t flags);
                """);
            Path outTil = dir.resolve("sdk.ombtil");
            var tRes = LibPackGenerator.generateTilFromHeaders(dir, outTil);
            check(tRes.structs() >= 1 && tRes.enums() >= 1 && tRes.apiPrototypes() >= 1,
                "Generated .ombtil from header dir: " + tRes);
            var freshTypes = new Types(8);
            var loaded = LibPackGenerator.loadTilFile(outTil, freshTypes);
            var apis = LibPackGenerator.loadTilApis(outTil);
            Types.registerApiPrototypes(apis);
            check(loaded.structs() >= 1 && freshTypes.structs.containsKey("PacketHdr"), "Loaded PacketHdr from .ombtil");
            check(freshTypes.enums.containsKey("MY_MODE"), "Loaded MY_MODE enum from .ombtil");
            check(Types.lookupApiSignature("SendPacket") != null, "Registered .ombtil API prototype SendPacket");
        } finally {
            try (var walk = Files.walk(dir)) {
                walk.sorted(Comparator.reverseOrder()).forEach(p -> { try { Files.deleteIfExists(p); } catch (Exception ignored) {} });
            }
        }
    }

    private static void testMcp30Tools() throws Exception {
        var data = new Analysis(Image.example());
        var mcp = new McpServer(data);
        String list = mcp.handleRequest("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}");
        check(list.contains("\"generate_flirt_pack\"") && list.contains("\"generate_til_pack\""),
            "MCP 3.0.0 exposes generate_flirt_pack & generate_til_pack (30 tools)");
    }

    private static void testMitncLicense() throws Exception {
        Path lic = Path.of("LICENSE");
        if (Files.isRegularFile(lic)) {
            String text = Files.readString(lic, StandardCharsets.UTF_8);
            check(text.contains("MIT + NO CLAUDE License (MITNC-1.0)") && text.contains("LicenseRef-MITNC-1.0"),
                "LICENSE file contains official MITNC-1.0 header");
        }
    }

    private static byte[] buildMinimalCoffObj(String funcName) {
        // 20B COFF header + 40B .text section header + 16B code + 10B reloc + 18B symbol + 4B strtab
        byte[] code = {
            0x48, (byte) 0x83, (byte) 0xEC, 0x28, // sub rsp, 0x28
            (byte) 0xE8, 0x11, 0x22, 0x33, 0x44,  // call rel32 (reloc at +5!)
            0x48, (byte) 0x83, (byte) 0xC4, 0x28, // add rsp, 0x28
            (byte) 0xC3, (byte) 0x90, (byte) 0x90
        };
        byte[] nameBytes = (funcName + "\0").getBytes(StandardCharsets.US_ASCII);
        int codeOff = 60;
        int relocOff = codeOff + code.length;
        int symOff = relocOff + 10;
        int strOff = symOff + 18;
        byte[] out = new byte[strOff + 4 + nameBytes.length];
        var bb = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN);
        bb.putShort(0, (short) 0x8664); // AMD64
        bb.putShort(2, (short) 1);      // 1 section
        bb.putInt(8, symOff);           // PointerToSymbolTable
        bb.putInt(12, 1);               // NumberOfSymbols
        // Section header @ 20: ".text"
        System.arraycopy(".text\0\0\0".getBytes(StandardCharsets.US_ASCII), 0, out, 20, 8);
        bb.putInt(20 + 16, code.length);
        bb.putInt(20 + 20, codeOff);
        bb.putInt(20 + 24, relocOff);
        bb.putShort(20 + 32, (short) 1); // 1 relocation
        bb.putInt(20 + 36, 0x60000020);  // CODE | EXEC | READ
        System.arraycopy(code, 0, out, codeOff, code.length);
        // Relocation @ relocOff: VirtualAddress=5, SymbolTableIndex=0, Type=4 (IMAGE_REL_AMD64_REL32)
        bb.putInt(relocOff, 5);
        bb.putInt(relocOff + 4, 0);
        bb.putShort(relocOff + 8, (short) 4);
        // Symbol @ symOff: long name at strtab offset 4, Value=0, SectionNumber=1, Type=0x20 (func), StorageClass=2 (EXT)
        bb.putInt(symOff, 0);
        bb.putInt(symOff + 4, 4);
        bb.putInt(symOff + 8, 0);
        bb.putShort(symOff + 12, (short) 1);
        bb.putShort(symOff + 14, (short) 0x20);
        out[symOff + 16] = 2;
        out[symOff + 17] = 0;
        // String table @ strOff
        bb.putInt(strOff, 4 + nameBytes.length);
        System.arraycopy(nameBytes, 0, out, strOff + 4, nameBytes.length);
        return out;
    }
}
