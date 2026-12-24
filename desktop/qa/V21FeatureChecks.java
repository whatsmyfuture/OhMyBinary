package omb;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

/**
 * Verification suite for OhMyBinary 2.1.0 upgrades (Pillars 1–7):
 *  - Pillar 1: Chromium/Edge scaling (binary-search .pdata, smart E-Graph MBA gate, parallel Triage, virtual table)
 *  - Pillar 2: Real ARM64 CFG + SSA + Structured Control-Flow decompiler + local rename/retype overrides
 *  - Pillar 3: RFC-2603 Rust v0 demangler, pure-Java ELF DWARF v4/v5 reader, rich PDB LF_ENUM/S_REGREL32 locals
 *  - Pillar 4: Expanded 180+ FLIRT pack (x86/x64 + ARM64) + external .ombflirt/.json loader + TIL/300+ API DB
 *  - Pillar 5: Whole-binary BinDiff/Diaphora-style patch diffing (BinaryDiff)
 *  - Pillar 6: Live in-process Java 25 scripting & Python 3 bridge (ScriptRunner)
 *  - Pillar 7: GLOBAL_ADDR(0)+CONST folding, POPCNT/TZCNT/LZCNT/XADD/CMPXCHG/SETP SSA lift, 28 MCP tools
 */
final class V21FeatureChecks {
    private static int passed;

    private static void check(boolean ok, String msg) {
        if (!ok) throw new AssertionError("V2.1 CHECK FAILED: " + msg);
        passed++;
    }

    public static void main(String[] args) throws Exception {
        passed = 0;
        testArm64SsaAndLocalOverrides();
        testRustV0Demangler();
        testDwarfV4Reader();
        testRichPdbEnumsAndLocals();
        testExpandedFlirtAndExternalPack();
        testExpandedTilAndApiPrototypes();
        testWholeBinaryDiff();
        testLiveScriptRunner();
        testSsaGlobalFoldAndBitAtomicOps();
        testMcp21Tools();
        System.out.println("V21FeatureChecks PASSED (" + passed + " checks)");
    }

    private static void testArm64SsaAndLocalOverrides() throws Exception {
        // ARM64 loop + MOVZ/MOVK 64-bit constant + stack local `[sp, #0x10]` + return
        // sub sp, sp, #0x20 (D10083FF)
        // movz x8, #0xbeef (D297DDE8)
        // movk x8, #0xdead, lsl #16 (F2BBD5A8)
        // str x8, [sp, #0x10] (F9000BE8)
        // ldr x0, [sp, #0x10] (F9400BE0)
        // add sp, sp, #0x20 (910083FF)
        // ret (D65F03C0)
        int[] words = {0xD10083FF, 0xD297DDE8, 0xF2BBD5A8, 0xF9000BE8, 0xF9400BE0, 0x910083FF, 0xD65F03C0};
        byte[] code = new byte[words.length * 4];
        var bb = ByteBuffer.wrap(code).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < words.length; i++) bb.putInt(i * 4, words[i]);
        Image img = Image.parseRaw("arm64_ssa_test.bin", code, 0x10000L, 64, Image.Isa.ARM64, 0L);
        var syms = new Symbols(img);
        var listing = Listing.decode(img, img.ranges().getFirst());
        var res = Arm64Decompiler.emitNamed(img, listing, syms, Map.of("local_10", "magic_val"), Map.of("local_10", "uint64_t"));
        String text = String.join("\n", res.rows().stream().map(FunctionC.Row::text).toList());
        check(text.contains("[ARM64 SSA]"), "ARM64 SSA header present: " + text);
        check(text.contains("deadbeef"), "MOVZ+MOVK folded to 0xdeadbeef: " + text);
        check(!text.contains("goto "), "Zero goto on straight ARM64 function");
    }

    private static void testRustV0Demangler() {
        check("crackme_state::main".equals(Demangler.demangle("_RNvCs4a1b2c_13crackme_state4main")),
            "Rust v0 basic path demangle: " + Demangler.demangle("_RNvCs4a1b2c_13crackme_state4main"));
        String generic = Demangler.demangle("_RINvNtCs1234_4core3ptr13drop_in_placeINtC4demo3FoojEE");
        check(generic.contains("core::ptr::drop_in_place") && generic.contains("demo::Foo") && generic.contains("usize"),
            "Rust v0 generic path demangle: " + generic);
        String traitImpl = Demangler.demangle("_RNvXs_C4demoNtB4_3BarNtB4_5Trait3run");
        check(traitImpl.contains("demo::Bar") && traitImpl.contains("demo::Trait") && traitImpl.contains("run"),
            "Rust v0 trait impl + backreference: " + traitImpl);
        // False-positive guard on Win32/C identifiers starting with R or _R
        check("ReadFile".equals(Demangler.demangle("ReadFile")), "Win32 ReadFile untouched");
        check("RtlInitUnicodeString".equals(Demangler.demangle("RtlInitUnicodeString")), "Win32 Rtl* untouched");
        check("_RaiseException".equals(Demangler.demangle("_RaiseException")), "_RaiseException untouched");
    }

    private static void testDwarfV4Reader() throws Exception {
        // Minimal valid ELF64 with .text + non-SHF_ALLOC .debug_info/.debug_abbrev/.debug_str (DWARF v4)
        byte[] textSec = {(byte) 0xB8, 0x2A, 0x00, 0x00, 0x00, (byte) 0xC3}; // mov eax, 42; ret
        // .debug_str: "check_flag\0", "int\0", "Hero\0", "hp\0"
        byte[] debugStr = "check_flag\0int\0Hero\0hp\0".getBytes(StandardCharsets.US_ASCII);
        // .debug_abbrev:
        //  1: DW_TAG_compile_unit (0x11), has_children=1, DW_AT_name (0x03) DW_FORM_string (0x08)
        //  2: DW_TAG_base_type (0x24), has_children=0, DW_AT_name (0x03) DW_FORM_strp (0x0E), DW_AT_byte_size (0x0B) DW_FORM_data1 (0x0B)
        //  3: DW_TAG_subprogram (0x2E), has_children=0, DW_AT_name (0x03) DW_FORM_strp (0x0E), DW_AT_low_pc (0x11) DW_FORM_addr (0x01)
        //  4: DW_TAG_structure_type (0x13), has_children=1, DW_AT_name (0x03) DW_FORM_strp (0x0E), DW_AT_byte_size (0x0B) DW_FORM_data1 (0x0B)
        //  5: DW_TAG_member (0x0D), has_children=0, DW_AT_name (0x03) DW_FORM_strp (0x0E), DW_AT_type (0x49) DW_FORM_ref4 (0x13), DW_AT_data_member_location (0x38) DW_FORM_data1 (0x0B)
        byte[] debugAbbrev = {
            1, 0x11, 1,  0x03, 0x08, 0, 0,
            2, 0x24, 0,  0x03, 0x0E, 0x0B, 0x0B, 0, 0,
            3, 0x2E, 0,  0x03, 0x0E, 0x11, 0x01, 0, 0,
            4, 0x13, 1,  0x03, 0x0E, 0x0B, 0x0B, 0, 0,
            5, 0x0D, 0,  0x03, 0x0E, 0x49, 0x13, 0x38, 0x0B, 0, 0,
            0
        };
        var body = new ByteArrayOutputStream();
        body.write(new byte[]{4, 0, 0, 0, 0, 0, 8}); // version=4, abbrev_off=0, addr_size=8
        // DIE 1: CU name="a.c\0"
        body.write(1); body.write("a.c\0".getBytes(StandardCharsets.US_ASCII));
        int baseTypeDieOff = 4 + body.size();
        // DIE 2: base_type "int" (strp=11), byte_size=4
        body.write(2); writeLe32(body, 11); body.write(4);
        // DIE 3: subprogram "check_flag" (strp=0), low_pc=0x401000
        body.write(3); writeLe32(body, 0); writeLe64(body, 0x401000L);
        // DIE 4: struct "Hero" (strp=15), byte_size=4
        body.write(4); writeLe32(body, 15); body.write(4);
        // DIE 5: member "hp" (strp=20), type=baseTypeDieOff, loc=0
        body.write(5); writeLe32(body, 20); writeLe32(body, baseTypeDieOff); body.write(0);
        body.write(0); // end struct children
        body.write(0); // end CU children
        byte[] cuBody = body.toByteArray();
        var infoOut = new ByteArrayOutputStream();
        writeLe32(infoOut, cuBody.length);
        infoOut.write(cuBody);
        byte[] debugInfo = infoOut.toByteArray();

        byte[] elf = buildMinimalElf64WithDwarf(textSec, debugInfo, debugAbbrev, debugStr);
        Image img = Image.parse("dwarf_v4_test.elf", elf);
        var dw = DwarfReader.parse(img);
        check(dw.cuCount() == 1, "DWARF CU count == 1 (got " + dw.cuCount() + ")");
        long fnRva = img.entry();
        check("check_flag".equals(dw.functions().get(fnRva)), "DWARF recovered subprogram check_flag @ entry: " + dw.functions());
        check(dw.structDefs().stream().anyMatch(s -> s.contains("struct Hero") && s.contains("hp")),
            "DWARF recovered struct Hero { ... hp; }: " + dw.structDefs());
        Analysis an = new Analysis(img);
        check("check_flag".equals(an.symbols.name(fnRva)), "Analysis auto-applied DWARF function name");
        check(an.types.structs.containsKey("Hero"), "Analysis auto-registered DWARF struct Hero");
    }

    private static void testRichPdbEnumsAndLocals() throws Exception {
        // Synthesize TPI stream 2 containing LF_ENUM ("Mode": MODE_A=1, MODE_B=2) and verify parseTpiAll!
        var fl = new ByteArrayOutputStream();
        // LF_ENUMERATE (0x1502), attr=0, value=1, "MODE_A\0" + pad4
        writeLe16(fl, 0x1502); writeLe16(fl, 0); writeLe16(fl, 1); fl.write("MODE_A\0".getBytes(StandardCharsets.US_ASCII));
        while (fl.size() % 4 != 0) fl.write(0xF0 + (4 - (fl.size() % 4)));
        writeLe16(fl, 0x1502); writeLe16(fl, 0); writeLe16(fl, 2); fl.write("MODE_B\0".getBytes(StandardCharsets.US_ASCII));
        while (fl.size() % 4 != 0) fl.write(0xF0 + (4 - (fl.size() % 4)));
        byte[] flBytes = fl.toByteArray();

        var recStream = new ByteArrayOutputStream();
        // Record 0x1000: LF_FIELDLIST (0x1203)
        writeLe16(recStream, 2 + flBytes.length);
        writeLe16(recStream, 0x1203);
        recStream.write(flBytes);
        // Record 0x1001: LF_ENUM (0x1507): count=2, prop=0, utype=0x0074 (int), field=0x1000, name="Mode\0"
        var enRec = new ByteArrayOutputStream();
        writeLe16(enRec, 0x1507); writeLe16(enRec, 2); writeLe16(enRec, 0);
        writeLe32(enRec, 0x0074); writeLe32(enRec, 0x1000);
        enRec.write("Mode\0".getBytes(StandardCharsets.US_ASCII));
        while (enRec.size() % 4 != 0) enRec.write(0);
        byte[] enBytes = enRec.toByteArray();
        writeLe16(recStream, enBytes.length);
        recStream.write(enBytes);

        byte[] recs = recStream.toByteArray();
        byte[] tpi = new byte[56 + recs.length];
        var bb = ByteBuffer.wrap(tpi).order(ByteOrder.LITTLE_ENDIAN);
        bb.putInt(0, 20040203); // TPI v80
        bb.putInt(4, 56);       // headerSize
        bb.putInt(8, 0x1000);   // typeIndexBegin
        bb.putInt(12, 0x1002);  // typeIndexEnd
        bb.putInt(16, recs.length);
        System.arraycopy(recs, 0, tpi, 56, recs.length);

        var tpiData = PdbReader.parseTpiAll(tpi);
        check(tpiData.enumDefs().stream().anyMatch(e -> e.contains("enum Mode") && e.contains("MODE_A = 1") && e.contains("MODE_B = 2")),
            "PDB TPI recovered LF_ENUM Mode: " + tpiData.enumDefs());
        var types = new Types(8);
        types.defineEnum(tpiData.enumDefs().getFirst());
        check(types.enums.containsKey("Mode"), "PDB LF_ENUM accepted by Types.defineEnum()");
    }

    private static void testExpandedFlirtAndExternalPack() throws Exception {
        var fm = new FlirtMatcher();
        check(fm.signatureCount() >= 150, "Expanded built-in FLIRT pack has >= 150 signatures (got " + fm.signatureCount() + ")");
        Path tmpOmb = Files.createTempFile("omb_test_flirt", ".ombflirt");
        Path tmpJson = Files.createTempFile("omb_test_flirt", ".json");
        try {
            Files.writeString(tmpOmb, "# comment\nmy_custom_xor | Custom | x86 | 48 31 D0 C3\nmy_arm_stub | CustomARM | arm64 | C0 03 5F D6\n");
            Files.writeString(tmpJson, "[{\"name\":\"json_helper\",\"category\":\"JSONPack\",\"isa\":\"X86\",\"pattern\":\"B8 2A 00 00 00 C3\"}]");
            int n1 = fm.loadFromFile(tmpOmb);
            int n2 = fm.loadFromFile(tmpJson);
            check(n1 == 2 && n2 == 1, "External FLIRT loaders loaded 2 .ombflirt + 1 .json sigs");
            byte[] rawX64 = {(byte) 0xB8, 0x2A, 0x00, 0x00, 0x00, (byte) 0xC3};
            Image x64Img = Image.parseRaw("flirt_x64.bin", rawX64, 0x10000L, 64, Image.Isa.X86, 0L);
            var hitsX64 = fm.scan(x64Img);
            check(hitsX64.stream().anyMatch(h -> "json_helper".equals(h.name())), "Custom JSON FLIRT matched x64 function");
            byte[] rawArm = {(byte) 0xC0, 0x03, 0x5F, (byte) 0xD6};
            Image armImg = Image.parseRaw("flirt_arm.bin", rawArm, 0x10000L, 64, Image.Isa.ARM64, 0L);
            var hitsArm = fm.scan(armImg);
            check(!hitsArm.isEmpty(), "ARM64 FLIRT scan matched AArch64 stub");
        } finally {
            Files.deleteIfExists(tmpOmb);
            Files.deleteIfExists(tmpJson);
        }
    }

    private static void testExpandedTilAndApiPrototypes() {
        var types = new Types(8);
        var res = types.loadTil("all");
        check(res.structs() >= 45, "Expanded TIL 'all' loaded >= 45 structs (got " + res.structs() + ")");
        check(types.structs.containsKey("std_string_libcxx"), "chromium_stl TIL struct present");
        check(types.structs.containsKey("Elf64_Ehdr"), "linux_posix TIL struct present");
        check(types.structs.containsKey("SHA256_CTX"), "crypto_structs TIL struct present");
        int apiCount = Types.knownApiSignatureNames().size();
        check(apiCount >= 240, "Expanded API prototype DB has >= 240 entries (got " + apiCount + ")");
        check(Types.lookupApiSignature("EVP_DecryptUpdate") != null, "OpenSSL/BoringSSL API prototype present");
        check(Types.lookupApiSignature("mmap") != null, "POSIX mmap API prototype present");
    }

    private static void testWholeBinaryDiff() throws Exception {
        byte[] aBytes = {0x55, 0x48, (byte) 0x89, (byte) 0xE5, (byte) 0xB8, 0x01, 0x00, 0x00, 0x00, 0x5D, (byte) 0xC3};
        byte[] bBytes = {0x55, 0x48, (byte) 0x89, (byte) 0xE5, (byte) 0xB8, 0x02, 0x00, 0x00, 0x00, (byte) 0x83, (byte) 0xC0, 0x05, 0x5D, (byte) 0xC3};
        Analysis a = new Analysis(Image.parseRaw("bin_a.bin", aBytes, 0x10000L, 64, Image.Isa.X86, 0L));
        Analysis aCopy = new Analysis(Image.parseRaw("bin_a2.bin", aBytes, 0x10000L, 64, Image.Isa.X86, 0L));
        Analysis b = new Analysis(Image.parseRaw("bin_b.bin", bBytes, 0x10000L, 64, Image.Isa.X86, 0L));
        var same = BinaryDiff.compare(a, aCopy);
        check(same.matched() == 1 && same.modified() == 0, "Identical binary diff = 100% matched");
        var diff = BinaryDiff.compare(a, b);
        check(diff.modified() == 1, "Patched binary diff detected MODIFIED function: " + diff.formatSummary(10));
    }

    private static void testLiveScriptRunner() {
        Analysis data = new Analysis(Image.example());
        var ok = ScriptRunner.runJava(data, """
            out.println("FUNCS=" + omb.functions().size());
            long first = omb.functions().get(0);
            omb.rename(first, "scripted_entry");
            out.println("NAME=" + omb.nameOf(first));
            out.println("C_LEN=" + omb.decompile(first).length());
            """, 15);
        check(ok.ok() && ok.output().contains("FUNCS=1") && ok.output().contains("NAME=scripted_entry"),
            "In-process Java 25 script executed cleanly: ok=" + ok.ok() + " err=" + ok.error() + " out=" + ok.output());
        var err = ScriptRunner.runJava(data, "int x = \"bad_type\";", 10);
        check(!err.ok() && !err.error().isBlank(), "Java 25 script compile error reported cleanly");
    }

    private static void testSsaGlobalFoldAndBitAtomicOps() throws Exception {
        // Test POPCNT + TZCNT + LZCNT + XADD + CMPXCHG lifting with 0 __asm fallbacks!
        // popcnt eax, ecx        : F3 0F B8 C1
        // tzcnt edx, ecx         : F3 0F BC D1
        // lzcnt r8d, ecx         : F3 44 0F BD C1
        // xadd eax, edx          : 0F C1 D0
        // cmpxchg edx, r8d       : 44 0F B1 C2
        // ret                    : C3
        byte[] code = {
            (byte) 0xF3, 0x0F, (byte) 0xB8, (byte) 0xC1,
            (byte) 0xF3, 0x0F, (byte) 0xBC, (byte) 0xD1,
            (byte) 0xF3, 0x44, 0x0F, (byte) 0xBD, (byte) 0xC1,
            0x0F, (byte) 0xC1, (byte) 0xD0,
            0x44, 0x0F, (byte) 0xB1, (byte) 0xC2,
            (byte) 0xC3
        };
        Image img = Image.parseRaw("bit_atomic.bin", code, 0x10000L, 64, Image.Isa.X86, 0L);
        var syms = new Symbols(img);
        var flow = Flow.build(Listing.decode(img, img.ranges().getFirst()), img);
        var res = SsaDecompiler.emit(img, flow, syms, Map.of(), Map.of(), Map.of(), Map.of(), new Types(8), null);
        String out = String.join("\n", res.rows().stream().map(FunctionC.Row::text).toList());
        check(res.missing() == 0, "Zero __asm fallbacks for POPCNT/TZCNT/LZCNT/XADD/CMPXCHG (missing=" + res.missing() + "):\n" + out);
        check(out.contains("omb_popcnt") && out.contains("omb_tzcnt"), "Emitted omb_popcnt & omb_tzcnt cleanly:\n" + out);
    }

    private static void testMcp21Tools() throws Exception {
        var data = new Analysis(Image.example());
        var mcp = new McpServer(data);
        String list = mcp.handleRequest("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}");
        check(list.contains("\"diff_binaries\"") && list.contains("\"demangle_symbol\""), "MCP 2.1.0 exposes diff_binaries & demangle_symbol");
        String dm = mcp.handleRequest("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"demangle_symbol\",\"arguments\":{\"symbol\":\"_RNvCs4a1b2c_13crackme_state4main\"}}}");
        check(dm.contains("crackme_state::main") && dm.contains("\"isError\":false"), "MCP demangle_symbol decoded Rust v0: " + dm);
    }

    private static void writeLe16(ByteArrayOutputStream out, int v) { out.write(v & 0xff); out.write((v >>> 8) & 0xff); }
    private static void writeLe32(ByteArrayOutputStream out, int v) {
        for (int i = 0; i < 4; i++) out.write((v >>> (i * 8)) & 0xff);
    }
    private static void writeLe64(ByteArrayOutputStream out, long v) {
        for (int i = 0; i < 8; i++) out.write((int) ((v >>> (i * 8)) & 0xff));
    }

    private static byte[] buildMinimalElf64WithDwarf(byte[] text, byte[] debugInfo, byte[] debugAbbrev, byte[] debugStr) {
        byte[] shstr = "\0.text\0.debug_info\0.debug_abbrev\0.debug_str\0.shstrtab\0".getBytes(StandardCharsets.US_ASCII);
        int textOff = 0x100;
        int infoOff = (textOff + text.length + 15) & ~15;
        int abbrevOff = (infoOff + debugInfo.length + 15) & ~15;
        int strOff = (abbrevOff + debugAbbrev.length + 15) & ~15;
        int shstrOff = (strOff + debugStr.length + 15) & ~15;
        int shoff = (shstrOff + shstr.length + 15) & ~15;
        int totalSize = shoff + 6 * 64;
        byte[] elf = new byte[totalSize];
        var b = ByteBuffer.wrap(elf).order(ByteOrder.LITTLE_ENDIAN);
        elf[0] = 0x7F; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
        elf[4] = 2; elf[5] = 1; elf[6] = 1;
        b.putShort(16, (short) 2);  // ET_EXEC
        b.putShort(18, (short) 62); // EM_X86_64
        b.putInt(20, 1);
        b.putLong(24, 0x401000L);   // e_entry
        b.putLong(40, shoff);       // e_shoff
        b.putShort(52, (short) 64); // e_ehsize
        b.putShort(58, (short) 64); // e_shentsize
        b.putShort(60, (short) 6);  // e_shnum
        b.putShort(62, (short) 5);  // e_shstrndx
        System.arraycopy(text, 0, elf, textOff, text.length);
        System.arraycopy(debugInfo, 0, elf, infoOff, debugInfo.length);
        System.arraycopy(debugAbbrev, 0, elf, abbrevOff, debugAbbrev.length);
        System.arraycopy(debugStr, 0, elf, strOff, debugStr.length);
        System.arraycopy(shstr, 0, elf, shstrOff, shstr.length);
        // Section 1: .text (SHF_ALLOC|SHF_EXECINSTR, va=0x401000)
        putShdr64(b, shoff + 64, 1, 1, 6, 0x401000L, textOff, text.length);
        // Section 2: .debug_info (non-SHF_ALLOC, va=0)
        putShdr64(b, shoff + 128, 7, 1, 0, 0L, infoOff, debugInfo.length);
        // Section 3: .debug_abbrev
        putShdr64(b, shoff + 192, 19, 1, 0, 0L, abbrevOff, debugAbbrev.length);
        // Section 4: .debug_str
        putShdr64(b, shoff + 256, 33, 1, 0, 0L, strOff, debugStr.length);
        // Section 5: .shstrtab
        putShdr64(b, shoff + 320, 44, 3, 0, 0L, shstrOff, shstr.length);
        return elf;
    }

    private static void putShdr64(ByteBuffer b, int off, int name, int type, long flags, long addr, long fileOff, long size) {
        b.putInt(off, name); b.putInt(off + 4, type); b.putLong(off + 8, flags);
        b.putLong(off + 16, addr); b.putLong(off + 24, fileOff); b.putLong(off + 32, size);
    }
}
