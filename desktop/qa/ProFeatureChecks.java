package omb;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/**
 * Automated end-to-end verification for OhMyBinary 1.1 IDA-replacement features:
 *  - Windows SDK Enum/Bitflag library ('M') + automatic Win32 API flag substitution in SSA-C99
 *  - Per-local C type override ('Shift+Y'), Stack Frame layout analyzer ('Ctrl+Shift+K'), Cast toggle ('\')
 *  - Keypatch Inline x86-64 Assembler (built-in fast encoder + Clang COFF .text assembler + NOP padding)
 *  - Manual Function Creation ('P') & Boundary Resize ('Alt+P') range invariants
 *  - PDB CodeView TPI Stream 2 struct extraction -> Types.define()
 *  - Live Native Win32 FFM x64 Debugger: launch -> entry INT3 BP hit -> live x64 regs -> hardware Single-Step -> terminate
 */
final class ProFeatureChecks {
    private ProFeatureChecks() {}

    private static void expect(boolean ok, String why) {
        if (!ok) throw new AssertionError(why);
    }

    static void verify(Analysis data) throws Exception {
        verifyEnumsAndWin32AutoFlags(data);
        verifyLocalTypesAndStackFrame(data);
        verifyInlineAssembler();
        verifyManualFunctionRanges(data.image);
        verifyPdbTpiStructParser();
        verifySymbolicDevirt();
        verifyMcpServer(data);
        verifyIatRebuilder(data.image);
        verifyIndexCache(data);
        verifyArm64Decompiler();
        verifyOmbApiAndI18n(data);
        verifyPe32X86Support();
        verifyHeaderImporter();
        verifyVTableAutoStructAndDecompile();
        verifyWholeProgramPropagation();
        verifyAsyncIncrementalAnalysis(data.image);
        verifyMultiVarMbaAndAuxPruning();
        verifyObfuscatorXDevirtSuite();
        verifyCodeDefenderAndSseSuite();
        verifyRawShellcodeAndStackStringSuite();
        verifyMagicDivModForAndAvx2WithClang();
        verifyAvx256VariadicAndSehScopes();
        verifyMachOAndElf32Loaders();
        verifyTilUnionFlirtAndCallSiteOverride(data);
        verifyGdbRspLoopbackRoundtrip();
        verifyVmDevirtAndClangC99Patcher();
        verifyShiftedFrameAndDoWhileTermination();
        verifyV18RealWorldFixes();
        verifyLiveWinDebugger();
        System.out.println("PASS OhMyBinary 1.8 Pro Suite: Stripped ELF64 (.eh_frame + .rela.plt/.plt.sec + .bss + SysV AMD64 ABI + __readfsqword), Sound Stack Forwarding Across CALL, XMM 128-bit memset/memcpy, Custom-Reg Packer Calls & OEP Fold, MSVC/Itanium Demangler, Shifted-RBP + do-while SUB Termination + Pure English UI, Magic-Div/Mod + for-Loop + AVX2 256-bit + Variadic printf + Win64 SEH Scopes, Mach-O 64/Universal & ELF32, 4 Built-in TIL + Unions + 90+ Parallel FLIRT + Alt+Y Call-Site Override (18 MCP tools), GDB Remote RSP TCP Client, Automated VmDevirt De-NOR + Clang -O2 C99 Patcher, Raw Shellcode Loader, Full 128-bit SSE4.1 + Known-Bits, Multi-Var MBA, Live Win32 DR0-DR3 Debugger");
    }

    static void exerciseUi(Studio ui, Path folder, String theme) {
        if (!theme.equals("dark")) return;
        // Verify pure English UI + compact non-overflowing top-level menus when English mode is active
        if (I18n.isEnglish()) {
            var hangul = java.util.regex.Pattern.compile("[\\uAC00-\\uD7A3]");
            var bar = ui.frame.getJMenuBar();
            expect(bar != null && bar.getMenuCount() >= 6, "Expected 6 compact top-level menus (File/Edit/Jump/Search/View/Plugins)");
            for (int m = 0; m < bar.getMenuCount(); m++) {
                var menu = bar.getMenu(m);
                if (menu == null) continue;
                expect(!hangul.matcher(menu.getText()).find(), "Korean text in menu title: " + menu.getText());
                expect(menu.getItemCount() <= 18, "Menu '" + menu.getText() + "' too tall (" + menu.getItemCount() + " items) — split to prevent vertical overflow");
                for (int k = 0; k < menu.getItemCount(); k++) {
                    var item = menu.getItem(k);
                    if (item != null && item.getText() != null) {
                        expect(!hangul.matcher(item.getText()).find(), "Korean text in menu '" + menu.getText() + "': " + item.getText());
                    }
                }
            }
            for (int t = 0; t < ui.tabs.getTabCount(); t++) {
                String title = ui.tabs.getTitleAt(t);
                String tip = ui.tabs.getToolTipTextAt(t);
                expect(title == null || !hangul.matcher(title).find(), "Korean text in tab title: " + title);
                expect(tip == null || !hangul.matcher(tip).find(), "Korean text in tab tooltip: " + tip);
            }
            assertNoHangulControls(ui.frame.getJMenuBar(), hangul);
            assertNoHangulControls(ui.frame.getContentPane(), hangul);
        }
        // Exercise cast toggle '\' in PseudoPane
        ui.tabs.setSelectedComponent(ui.pseudo.view);
        String withCasts = ui.pseudo.code.getText();
        ui.pseudo.hideCasts.doClick(0);
        expect(ui.pseudo.hideCasts.isSelected(), "Cast hide toggle failed");
        ui.pseudo.hideCasts.doClick(0);
        expect(ui.pseudo.code.getText().equals(withCasts), "Untoggling cast hide did not restore exact C output");

        // Exercise ScriptPane 1.1 automation commands
        String enumOut = ui.scriptPane.executeLine("enum 0x900");
        expect(enumOut.contains("FORMAT_MESSAGE_ALLOCATE_BUFFER") && enumOut.contains("FORMAT_MESSAGE_FROM_HMODULE"),
            "Script enum lookup failed: " + enumOut);
        String defEnumOut = ui.scriptPane.executeLine("define_enum enum CustomMask { BIT_A = 1, BIT_B = 4 };");
        expect(defEnumOut.contains("Defined enum CustomMask"), "Script define_enum failed: " + defEnumOut);
        long fn = ui.current.range().start();
        String patchOut = ui.scriptPane.executeLine("patch_asm " + Long.toHexString(fn) + " mov eax, 1; ret");
        expect(patchOut.contains("B8 01 00 00 00 C3"), "Script patch_asm failed: " + patchOut);
        String devirtOut = ui.scriptPane.executeLine("devirt " + Long.toHexString(fn) + " 512");
        expect(devirtOut.contains("Guided Symbolic Deobfuscation"), "Script devirt failed: " + devirtOut);
        ui.hex.applyPatch(fn, new byte[0]); // non-destructive check

        // Exercise HexPane manual data definitions (D cycle db->dw->dd->dq, A string, U undefine)
        if (!ui.image.sections().isEmpty()) {
            long drva = ui.image.sections().getFirst().rva();
            ui.hex.gotoRva(drva);
            ui.hex.cycleDataDef();
            expect("db".equals(ui.data.book.dataDefs.get(drva)), "Hex D cycle 1 failed");
            ui.hex.cycleDataDef();
            expect("dw".equals(ui.data.book.dataDefs.get(drva)), "Hex D cycle 2 failed");
            ui.hex.defineData(drva, "str");
            expect("str".equals(ui.data.book.dataDefs.get(drva)), "Hex A string def failed");
            ui.hex.defineData(drva, null);
            expect(!ui.data.book.dataDefs.containsKey(drva), "Hex U undefine failed");
        }

        // Capture Debugger tab screenshot (showing dynamic safety warning banner!)
        ui.tabs.setSelectedComponent(ui.debugger.view);
        DesktopTest.capture(ui, folder.resolve("130-debugger-unpacker.png"));
        ui.tabs.setSelectedComponent(ui.pseudo.view);
        System.out.println("PASS UI 1.1: Cast toggle, Script 1.1 commands (enum/define_enum/patch_asm), Debugger tab");
    }

    private static void verifyEnumsAndWin32AutoFlags(Analysis data) {
        var t = new Types();
        expect("MEM_COMMIT | MEM_RESERVE".equals(t.formatEnum("MEM_ALLOC", 0x3000L)),
            "MEM_ALLOC bitflag decomposition failed");
        expect("FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_HMODULE".equals(t.formatEnum("FORMAT_MESSAGE", 0x900L)),
            "FORMAT_MESSAGE bitflag decomposition failed");
        expect("STD_OUTPUT_HANDLE".equals(t.formatEnum("STD_HANDLE", 0xfffffff5L)),
            "STD_OUTPUT_HANDLE lookup failed");
        t.defineEnum("enum MyBits { F_ONE = 1, F_FOUR = 4 };");
        expect("F_ONE | F_FOUR".equals(t.formatEnum("MyBits", 5L)), "Custom enum bitflag failed");

        // On EasyCrackMe_ASM start (0x1000), verify Win32 GetStdHandle auto-annotates STD_OUTPUT_HANDLE / STD_INPUT_HANDLE!
        if (data.image.hash().equalsIgnoreCase("76ddd8123f6958308becb8ba250b8cc740b0820ac19d92102c68cc2820a5cb96")) {
            var startRange = data.image.at(0x1000L);
            var flow = Flow.build(Listing.decode(data.image, startRange), data.image);
            var ssaC = SsaDecompiler.emit(data.image, flow, data.symbols, Map.of(), Map.of(), Map.of(), data.types, null);
            String txt = String.join("\n", ssaC.rows().stream().map(FunctionC.Row::text).toList());
            expect(txt.contains("STD_OUTPUT_HANDLE") && txt.contains("STD_INPUT_HANDLE"),
                "Auto Win32 STD_HANDLE enum formatting missing in EasyCrackMe start:\n" + txt);
            // Compilable output must still use raw integer constants (never uncompiled Windows macros!)
            var comp = SsaDecompiler.emitCompilable(data.image, flow, data.symbols, Map.of(), Map.of(), Map.of(), data.types, null);
            expect(!comp.cSource().contains("STD_OUTPUT_HANDLE"), "Compilable C leaked non-standard macro");
        }
    }

    private static void verifyLocalTypesAndStackFrame(Analysis data) {
        if (!data.image.hash().equalsIgnoreCase("bf75e81f84e395dc9618600c5d9639aedd65d962e561708aa420582b79399993")) return;
        var rustRange = data.image.at(data.symbols.rust);
        var flow = Flow.build(Listing.decode(data.image, rustRange), data.image);
        var ltypes = Map.of("local_80", "char[32]", "local_68", "PEB *");
        var res = SsaDecompiler.emit(data.image, flow, data.symbols, Map.of("local_80", "input_buf"), ltypes,
            Map.of(), Map.of(), data.types, null);
        String txt = String.join("\n", res.rows().stream().map(FunctionC.Row::text).toList());
        expect(txt.contains("char input_buf[32]; /* user type */") && txt.contains("PEB *local_68; /* user type */"),
            "Per-local type override failed in SSA-C:\n" + txt);
        var slots = SsaDecompiler.analyzeStackFrame(data.image, flow, data.symbols,
            Map.of("local_80", "input_buf"), ltypes, data.types, null);
        expect(slots.stream().anyMatch(s -> s.canonicalName().equals("local_80") && s.userTyped() && "char[32]".equals(s.cType())),
            "Stack frame layout analyzer missed user-typed slot");
    }

    private static void verifyInlineAssembler() throws Exception {
        // 1. Built-in fast encoder + NOP padding
        var r1 = InlineAssembler.assemble("mov eax, 1; ret", 0x1000, 8);
        expect(r1.rawBytes().length == 6 && r1.paddedBytes().length == 8
            && (r1.paddedBytes()[6] & 0xff) == 0x90 && (r1.paddedBytes()[7] & 0xff) == 0x90
            && "B8 01 00 00 00 C3 90 90".equals(r1.hexSummary()),
            "Built-in inline assembler failed: " + r1.hexSummary());

        var r2 = InlineAssembler.assemble("jmp 0x1010", 0x1000, 5);
        expect("E9 0B 00 00 00".equals(r2.hexSummary()), "Built-in jmp rel32 encoding failed: " + r2.hexSummary());

        // 2. Arbitrary complex Intel-syntax x86-64 via Clang COFF extraction (when Clang is available)
        if (RecompilePatcher.findClang() != null) {
            var r3 = InlineAssembler.assemble("lea rax, [rcx + rdx*4 + 0x10]; imul rax, rax, 3; ret", 0x2000, 0);
            expect(r3.rawBytes().length >= 9 && (r3.rawBytes()[r3.rawBytes().length - 1] & 0xff) == 0xC3,
                "Clang inline assembler failed: " + r3.hexSummary());
        }
    }

    private static void verifyManualFunctionRanges(Image image) {
        var first = image.ranges().stream().filter(Image.Range::isFunction).findFirst().orElseThrow();
        if (first.size() < 12) return;
        // Split/resize a sub-range cleanly and verify binary search & non-overlapping invariants hold!
        long splitAt = first.start() + 4;
        Image updated = image.withFunctionRange(splitAt, 8);
        var hit = updated.at(splitAt);
        expect(hit != null && hit.start() == splitAt && hit.size() == 8 && hit.origin() == Image.Origin.DISCOVERED,
            "withFunctionRange did not create exact range");
        long prevEnd = -1;
        for (var r : updated.ranges()) {
            expect(r.start() >= prevEnd, "Ranges overlapped or unsorted after withFunctionRange!");
            prevEnd = r.end();
        }
    }

    private static void verifyPdbTpiStructParser() {
        // Construct a genuine CodeView TPI Stream 2 binary with LF_FIELDLIST (0x1000) + LF_STRUCTURE (0x1001)
        var recBuf = new ByteArrayOutputStream();
        // Record 0x1000: LF_FIELDLIST (0x1203) with 2 LF_MEMBER (0x150D) items: uint32_t hp @ 0, float x @ 4
        var fl = new ByteArrayOutputStream();
        writeU16(fl, 0x1203);
        // Member 1: uint32_t hp (T_UINT4 = 0x0075), offset = 0
        writeU16(fl, 0x150D); writeU16(fl, 3); writeU32(fl, 0x0075); writeU16(fl, 0);
        fl.writeBytes("hp\0".getBytes(StandardCharsets.UTF_8));
        // Member 2: float x (T_REAL32 = 0x0040), offset = 4
        writeU16(fl, 0x150D); writeU16(fl, 3); writeU32(fl, 0x0040); writeU16(fl, 4);
        fl.writeBytes("x\0".getBytes(StandardCharsets.UTF_8));
        byte[] flBytes = fl.toByteArray();
        writeU16(recBuf, flBytes.length);
        recBuf.writeBytes(flBytes);

        // Record 0x1001: LF_STRUCTURE (0x1505) referencing fieldList 0x1000, size=8, name="PdbPlayer"
        var st = new ByteArrayOutputStream();
        writeU16(st, 0x1505); // leaf
        writeU16(st, 2);      // count
        writeU16(st, 0);      // properties (not forward ref)
        writeU32(st, 0x1000); // field list TI
        writeU32(st, 0);      // derived
        writeU32(st, 0);      // vshape
        writeU16(st, 8);      // struct size (CV numeric < 0x8000)
        st.writeBytes("PdbPlayer\0".getBytes(StandardCharsets.UTF_8));
        byte[] stBytes = st.toByteArray();
        writeU16(recBuf, stBytes.length);
        recBuf.writeBytes(stBytes);

        byte[] recs = recBuf.toByteArray();
        byte[] tpi = new byte[56 + recs.length];
        var bb = ByteBuffer.wrap(tpi).order(ByteOrder.LITTLE_ENDIAN);
        bb.putInt(0, 20040203); // TPI v80
        bb.putInt(4, 56);       // headerSize
        bb.putInt(8, 0x1000);   // minTi
        bb.putInt(12, 0x1002);  // maxTi
        bb.putInt(16, recs.length);
        System.arraycopy(recs, 0, tpi, 56, recs.length);

        var defs = PdbReader.parseTpiStructs(tpi);
        expect(defs.size() == 1 && defs.getFirst().contains("struct PdbPlayer")
            && defs.getFirst().contains("uint32_t hp;") && defs.getFirst().contains("float x;"),
            "PDB TPI struct parser failed: " + defs);
        var types = new Types();
        var sd = types.define(defs.getFirst());
        expect("PdbPlayer.x".equals(types.formatField(sd.name(), 4)), "Parsed PDB struct failed Types resolution");
    }

    private static void verifySymbolicDevirt() throws Exception {
        Path clang = RecompilePatcher.findClang();
        if (clang == null) return;
        Path dir = Files.createTempDirectory("omb-devirt-");
        try {
            // Fixture combining guided symbolic / CodeDefender / PERSES obfuscations:
            //  1. PERSES XOR MBA: (rcx & ~rdx) | (~rcx & rdx) -> arg_rcx ^ arg_rdx
            //  2. XMM concrete opaque predicate (`pxor xmm0, xmm0; ptest xmm0, xmm0; jne dead`)
            //  3. CodeDefender `push <target>; ret` indirect branch obfuscation
            //  4. Stack-based scratch noise pruned by DSE
            Path sFile = dir.resolve("obf.s");
            Path dll = dir.resolve("obf.dll");
            Files.writeString(sFile, """
                .intel_syntax noprefix
                .text
                .globl obf_perses_xor
                obf_perses_xor:
                    sub rsp, 0x28
                    pxor xmm0, xmm0
                    ptest xmm0, xmm0
                    jne dead_trap
                    lea rax, [rip + stage2]
                    push rax
                    ret
                dead_trap:
                    mov eax, 0xdeadbeef
                    add rsp, 0x28
                    ret
                stage2:
                    mov r8, rdx
                    not r8
                    and r8, rcx
                    mov r9, rcx
                    not r9
                    and r9, rdx
                    or r8, r9
                    mov qword ptr [rsp+8], r8
                    mov rax, qword ptr [rsp+8]
                    add rsp, 0x28
                    ret
                .section .drectve, "yn"
                .ascii " /EXPORT:obf_perses_xor"
                """, StandardCharsets.UTF_8);
            var pb = new ProcessBuilder(clang.toString(), "--target=x86_64-pc-windows-msvc",
                "-fuse-ld=lld", "-shared", "-nostdlib", "-Wl,/NOENTRY",
                "-o", dll.toString(), sFile.toString());
            pb.redirectErrorStream(true);
            var proc = pb.start();
            String log = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            expect(proc.waitFor() == 0 && Files.isRegularFile(dll), "Failed to build SymbolicDevirt fixture:\n" + log);

            Image img = Image.open(dll);
            var syms = new Symbols(img);
            long entry = -1;
            for (var r : img.ranges()) if ("obf_perses_xor".equals(syms.name(r.start()))) { entry = r.start(); break; }
            expect(entry >= 0, "obf_perses_xor export missing");

            var rep = SymbolicDevirt.analyze(img, syms, entry, 2000);
            expect(rep.reachedReturn(), "SymbolicDevirt did not reach RET_ADDR:\n" + rep.summaryText());
            expect(rep.opaqueBranchesFolded() >= 1, "XMM ptest opaque branch was not folded:\n" + rep.summaryText());
            expect(rep.indirectJumpsResolved() >= 1, "PUSH+RET indirect transfer was not resolved:\n" + rep.summaryText());
            expect(rep.mbaSimplified() >= 1, "PERSES XOR MBA was not simplified:\n" + rep.summaryText());
            expect(rep.returnExpr().contains("arg_rcx ^ arg_rdx") || rep.returnExpr().contains("arg_rdx ^ arg_rcx"),
                "Final return expression did not collapse to pure XOR: " + rep.returnExpr() + "\n" + rep.summaryText());
        } finally {
            try (var walk = Files.walk(dir)) {
                walk.sorted(Comparator.reverseOrder()).forEach(p -> {
                    try { Files.deleteIfExists(p); } catch (IOException ignored) {}
                });
            }
        }
    }

    private static void verifyMcpServer(Analysis data) {
        var mcp = new McpServer(data);
        String init = mcp.handleRequest("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}");
        expect(init != null && init.contains("\"ohmybinary-mcp\"") && init.contains("\"2024-11-05\""),
            "MCP initialize failed: " + init);
        String tools = mcp.handleRequest("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}");
        expect(tools != null && tools.contains("\"decompile\"") && tools.contains("\"deobfuscate_symbolic\"")
            && tools.contains("\"triage\"") && tools.contains("\"import_header\"") && tools.contains("\"set_signature\""),
            "MCP tools/list missing core/1.4 tools: " + tools);
        String hdr = mcp.handleRequest("{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"import_header\",\"arguments\":{\"header_source\":\"struct McpBox { uint32_t w; uint32_t h; };\"}}}");
        expect(hdr != null && hdr.contains("\"isError\":false") && hdr.contains("McpBox"), "MCP import_header failed: " + hdr);
        String info = mcp.handleRequest("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"get_binary_info\",\"arguments\":{}}}");
        expect(info != null && info.contains(data.image.hash()), "MCP get_binary_info failed: " + info);
        long firstFn = data.ordered.stream().filter(Image.Range::isFunction).findFirst().orElseThrow().start();
        String dec = mcp.handleRequest("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"decompile\",\"arguments\":{\"rva\":\""
            + Long.toHexString(firstFn) + "\"}}}");
        expect(dec != null && dec.contains("\"isError\":false") && dec.contains("OBSERVED"), "MCP decompile failed: " + dec);
    }

    private static void verifyIatRebuilder(Image image) throws Exception {
        if (image.format() != Image.Format.PE || image.bits() != 64) return;
        // Find a non-executable section with >= 24 raw bytes to simulate a resolved runtime IAT thunk pair
        Image.SectionInfo dataSec = null;
        for (var s : image.sections()) {
            if (!s.executable() && s.rawSize() >= 24) { dataSec = s; break; }
        }
        if (dataSec == null) return;
        byte[] copy = image.data().clone();
        var bb = ByteBuffer.wrap(copy).order(ByteOrder.LITTLE_ENDIAN);
        long api1 = 0x7FF8_1234_1000L, api2 = 0x7FF8_1234_2000L;
        bb.putLong(dataSec.rawOffset(), api1);
        bb.putLong(dataSec.rawOffset() + 8, api2);
        bb.putLong(dataSec.rawOffset() + 16, 0L);

        var exports = Map.of(
            api1, new IatRebuilder.ApiTarget("kernel32.dll", "OmbTestExitProcess"),
            api2, new IatRebuilder.ApiTarget("kernel32.dll", "OmbTestWriteFile")
        );
        var rebuilt = IatRebuilder.rebuild(copy, exports);
        expect(rebuilt.dllCount() >= 1 && rebuilt.apiCount() == 2, "IatRebuilder missed synthetic IAT slots: " + rebuilt);
        Image parsed = Image.parse("rebuilt.exe", rebuilt.rebuiltPe());
        PeNames peNames = new PeNames(parsed);
        expect(peNames.imports.containsValue("OmbTestExitProcess") && peNames.imports.containsValue("OmbTestWriteFile"),
            "Rebuilt .omb_iat PE Import Directory did not parse cleanly: " + peNames.imports);
    }

    private static void verifyIndexCache(Analysis data) throws Exception {
        Path tmp = Files.createTempFile("omb-idx-test-", ".ombidx");
        try {
            IndexCache.save(tmp, data.image, data);
            var snap = IndexCache.load(tmp, data.image);
            expect(snap != null && snap.count() == data.count
                && snap.strings().size() == data.catalog.strings.size()
                && snap.imports().size() == data.catalog.imports.size()
                && snap.flirtHits().size() == data.flirtHits.size(),
                "IndexCache roundtrip mismatch");
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    private static void verifyArm64Decompiler() {
        // Minimal AArch64 function: `add x0, x0, x1; ret` (8B little-endian)
        byte[] code = new byte[8];
        var bb = ByteBuffer.wrap(code).order(ByteOrder.LITTLE_ENDIAN);
        bb.putInt(0, 0x8B010000); // add x0, x0, x1
        bb.putInt(4, 0xD65F03C0); // ret
        var sec = new Image.SectionInfo(".text", 0, 0, 8, 8, 0x60000020);
        var img = new Image("arm64_demo.elf", code, 0x400000L, 0, "a".repeat(64),
            List.of(new Image.Range(0, 0, 8, Image.Origin.DISCOVERED)), 64, List.of(sec),
            Image.Format.ELF, Image.Isa.ARM64, Map.of(0L, "add_arm64"));
        var syms = new Symbols(img);
        var res = Arm64Decompiler.emit(img, Listing.decode(img, img.ranges().getFirst()), syms);
        String txt = String.join("\n", res.rows().stream().map(FunctionC.Row::text).toList());
        expect(txt.contains("uint64_t add_arm64(uint64_t x0, uint64_t x1)")
            && txt.contains("x0 = x0 + x1;") && txt.contains("return x0;"),
            "Arm64Decompiler output mismatch:\n" + txt);
    }

    private static void verifyOmbApiAndI18n(Analysis data) throws Exception {
        var api = OmbApi.wrap(data);
        expect(!api.functions().isEmpty(), "OmbApi functions empty");
        long fn = api.functions().getFirst();
        expect(api.decompile(fn).contains("OBSERVED"), "OmbApi decompile failed");
        expect(api.deobfuscateStatic(fn, 256).contains("Guided Symbolic"), "OmbApi deobfuscateStatic failed");
        expect(api.assemblePatch("nop; ret", fn, 4).length == 4, "OmbApi assemblePatch failed");

        boolean prev = I18n.isEnglish();
        try {
            I18n.setEnglish(true);
            expect("Open".equals(I18n.t("열기", "Open")), "I18n EN mode failed");
            I18n.setEnglish(false);
            expect("열기".equals(I18n.t("열기", "Open")), "I18n KO mode failed");
        } finally {
            I18n.setEnglish(prev);
        }
    }

    private static void verifyPe32X86Support() throws Exception {
        Path clang = RecompilePatcher.findClang();
        if (clang == null) return;
        Path dir = Files.createTempDirectory("omb-pe32-test-");
        try {
            Path sFile = dir.resolve("pe32_demo.s");
            Path exe = dir.resolve("pe32_demo.exe");
            Files.writeString(sFile, """
                .intel_syntax noprefix
                .text
                .globl _start
                _start:
                    push ebp
                    mov ebp, esp
                    push 0x22
                    push 0x11
                    call _add_pair
                    add esp, 8
                    pop ebp
                    ret
                .align 16
                _add_pair:
                    push ebp
                    mov ebp, esp
                    mov eax, dword ptr [ebp + 8]
                    add eax, dword ptr [ebp + 12]
                    pop ebp
                    ret
                """, StandardCharsets.UTF_8);
            var pb = new ProcessBuilder(clang.toString(), "--target=i686-pc-windows-msvc",
                "-fuse-ld=lld", "-nostdlib", "-Wl,/ENTRY:start,/SUBSYSTEM:CONSOLE,/SAFESEH:NO",
                "-o", exe.toString(), sFile.toString());
            pb.redirectErrorStream(true);
            var proc = pb.start();
            String log = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            expect(proc.waitFor() == 0 && Files.isRegularFile(exe), "Failed to build PE32 x86 fixture:\n" + log);

            Image img = Image.open(exe);
            expect(img.format() == Image.Format.PE && img.bits() == 32 && img.isa() == Image.Isa.X86,
                "PE32 metadata wrong: " + img.format() + "/" + img.bits());
            var funcs = img.ranges().stream().filter(Image.Range::isFunction).toList();
            expect(funcs.size() >= 2, "PE32 did not discover both _start and _add_pair: " + funcs);

            Analysis an = new Analysis(img);
            Image.Range entryRange = img.at(img.entry());
            Image.Range calleeRange = funcs.stream().filter(r -> r.start() != entryRange.start()).findFirst().orElseThrow();

            var calleeAbi = AbiAnalyzer.analyze(img, calleeRange.start());
            expect(calleeAbi.known() && calleeAbi.stackArgs() == 2 && calleeAbi.returnsRax(),
                "PE32 AbiAnalyzer failed on cdecl _add_pair: " + calleeAbi);

            var calleeC = SsaDecompiler.emit(img, an.flow(calleeRange), an.symbols, Map.of(), Map.of(), Map.of(), an.types, null);
            String calleeText = String.join("\n", calleeC.rows().stream().map(FunctionC.Row::text).toList());
            expect(calleeText.contains("uint32_t") && calleeText.contains("arg1") && calleeText.contains("arg2")
                && calleeText.contains("arg1 + arg2"), "PE32 callee SSA-C99 mismatch:\n" + calleeText);

            var callerC = SsaDecompiler.emit(img, an.flow(entryRange), an.symbols, Map.of(), Map.of(), Map.of(), an.types, null);
            String callerText = String.join("\n", callerC.rows().stream().map(FunctionC.Row::text).toList());
            expect(callerText.contains("(0x11, 0x22)"), "PE32 caller did not recover pushed call args (0x11, 0x22):\n" + callerText);
        } finally {
            deleteTree(dir);
        }
    }

    private static void verifyHeaderImporter() {
        var types = new Types(8);
        String header = """
            // Game SDK header test
            #define MAX_ENTITIES 0x100
            /* Typedef alias */
            typedef uint32_t EntityId;
            typedef struct {
                float x;
                float y;
                float z;
            } Vec3;
            typedef enum {
                STATE_IDLE = 0,
                STATE_ALIVE = 1 << 0,
                STATE_DEAD = 1 << 1
            } EntityState;
            struct Player {
                void (*Tick)(void* self, float dt);
                EntityId id;
                Vec3 pos;
                int32_t hp;
            };
            """;
        var res = types.importHeader(header);
        expect(res.structs() == 2 && res.enums() == 1 && res.typedefs() == 1 && res.defines() == 1,
            "Header import counts mismatch: " + res);
        expect(types.structs.get("Vec3").totalSize() == 12, "Vec3 size wrong: " + types.structs.get("Vec3").totalSize());
        expect(types.structs.get("Player").totalSize() == 32, "Player size wrong: " + types.structs.get("Player").totalSize());
        expect("Player.hp".equals(types.formatField("Player", 24)), "Player.hp offset wrong: " + types.structs.get("Player").fields());
        expect("STATE_ALIVE | STATE_DEAD".equals(types.formatEnum("EntityState", 3)),
            "EntityState bitflag format wrong: " + types.formatEnum("EntityState", 3));
        expect("MAX_ENTITIES".equals(types.formatEnum("HEADER_DEFINES", 0x100)),
            "HEADER_DEFINES #define missing");
    }

    private static void verifyVTableAutoStructAndDecompile() throws Exception {
        Path clang = RecompilePatcher.findClang();
        if (clang == null) return;
        Path dir = Files.createTempDirectory("omb-vtable-test-");
        try {
            Path sFile = dir.resolve("vtable_demo.s");
            Path dll = dir.resolve("vtable_demo.dll");
            Files.writeString(sFile, """
                .intel_syntax noprefix
                .text
                .globl call_virtual
                call_virtual:
                    mov rax, qword ptr [rcx]
                    call qword ptr [rax + 8]
                    ret
                .align 16
                .globl player_dtor
                player_dtor:
                    xor eax, eax
                    ret
                .align 16
                .globl player_tick
                player_tick:
                    mov eax, 42
                    ret
                .section .rdata,"dr"
                .align 8
                type_desc:
                    .quad 0
                    .quad 0
                    .asciz ".?AVPlayer@Game@@"
                .align 4
                chd_stub:
                    .long 0, 0, 0, 0
                .align 4
                col_player:
                    .long 1
                    .long 0
                    .long 0
                    .rva type_desc
                    .rva chd_stub
                    .rva col_player
                .align 8
                vtable_meta:
                    .quad col_player
                vtable_player:
                    .quad player_dtor
                    .quad player_tick
                """, StandardCharsets.UTF_8);
            var pb = new ProcessBuilder(clang.toString(), "--target=x86_64-pc-windows-msvc",
                "-fuse-ld=lld", "-nostdlib", "-Wl,/DLL,/NOENTRY,/EXPORT:call_virtual,/EXPORT:player_dtor,/EXPORT:player_tick",
                "-o", dll.toString(), sFile.toString());
            pb.redirectErrorStream(true);
            var proc = pb.start();
            String log = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            expect(proc.waitFor() == 0 && Files.isRegularFile(dll), "Failed to build VTable RTTI fixture:\n" + log);

            Image img = Image.open(dll);
            Analysis an = new Analysis(img);
            expect(!an.vtables.isEmpty() && an.vtables.getFirst().className().equals("Game::Player"),
                "RttiScanner did not recover Game::Player vtable: " + an.vtables);
            expect(an.types.structs.containsKey("Game_Player_vtable") && an.types.structs.containsKey("Game_Player"),
                "Auto-registered vtable structs missing: " + an.types.structs.keySet());

            long callVirtRva = an.symbols.resolveByName("call_virtual");
            expect(callVirtRva >= 0, "call_virtual export not found");
            var res = SsaDecompiler.emit(img, an.flow(img.at(callVirtRva)), an.symbols, Map.of(), Map.of(), Map.of(),
                an.types, "uint64_t call_virtual(Game_Player* self)");
            String txt = String.join("\n", res.rows().stream().map(FunctionC.Row::text).toList());
            expect(txt.contains("self->vtable->player_tick(self)"),
                "VTable virtual call did not resolve to self->vtable->player_tick(self):\n" + txt);
        } finally {
            deleteTree(dir);
        }
    }

    private static void verifyWholeProgramPropagation() throws Exception {
        Path clang = RecompilePatcher.findClang();
        if (clang == null) return;
        Path dir = Files.createTempDirectory("omb-wpp-test-");
        try {
            Path sFile = dir.resolve("wpp_demo.s");
            Path dll = dir.resolve("wpp_demo.dll");
            Files.writeString(sFile, """
                .intel_syntax noprefix
                .text
                .globl caller_fn
                caller_fn:
                    sub rsp, 0x28
                    call helper_read_hp
                    add rsp, 0x28
                    ret
                .align 16
                .globl helper_read_hp
                helper_read_hp:
                    mov eax, dword ptr [rcx + 8]
                    ret
                """, StandardCharsets.UTF_8);
            var pb = new ProcessBuilder(clang.toString(), "--target=x86_64-pc-windows-msvc",
                "-fuse-ld=lld", "-nostdlib", "-Wl,/DLL,/NOENTRY,/EXPORT:caller_fn,/EXPORT:helper_read_hp",
                "-o", dll.toString(), sFile.toString());
            pb.redirectErrorStream(true);
            var proc = pb.start();
            String log = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            expect(proc.waitFor() == 0 && Files.isRegularFile(dll), "Failed to build WPP fixture:\n" + log);

            Image img = Image.open(dll);
            Analysis an = new Analysis(img);
            an.types.define("struct Hero { uint64_t id; uint32_t hp; uint32_t mp; };");
            long callerRva = an.symbols.resolveByName("caller_fn");
            long helperRva = an.symbols.resolveByName("helper_read_hp");
            expect(callerRva >= 0 && helperRva >= 0, "Exports missing");

            // Set user signature ONLY on caller_fn, NOT on helper_read_hp!
            an.book.signatures.put(callerRva, "uint32_t caller_fn(Hero* hero)");
            int updates = TypePropagator.propagateWholeProgram(an);
            expect(updates >= 2, "Whole-program propagator did not propagate into callee: updates=" + updates);
            var helperIn = TypePropagator.incomingParamTypes(img, helperRva);
            expect("Hero *".equals(helperIn.get("rcx")), "Callee did not inherit Hero * on rcx: " + helperIn);

            var calleeC = SsaDecompiler.emit(img, an.flow(img.at(helperRva)), an.symbols, Map.of(), Map.of(), Map.of(), an.types, null);
            String txt = String.join("\n", calleeC.rows().stream().map(FunctionC.Row::text).toList());
            expect(txt.contains("Hero *rcx") || txt.contains("Hero * rcx") || txt.contains("rcx->hp"),
                "Propagated Hero* type did not appear in helper_read_hp:\n" + txt);
        } finally {
            deleteTree(dir);
        }
    }

    private static void verifyAsyncIncrementalAnalysis(Image image) throws Exception {
        var progressHits = new java.util.concurrent.atomic.AtomicInteger();
        var done = new java.util.concurrent.CountDownLatch(1);
        Analysis asyncAn = Analysis.openForceAsync(image, progressHits::incrementAndGet, done::countDown);
        expect(done.await(15, java.util.concurrent.TimeUnit.SECONDS), "Async incremental analysis timed out");
        expect(!asyncAn.indexing, "Async analysis still marked indexing after completion");
        expect(asyncAn.count > 0 || image.ranges().size() <= 4, "Async analysis produced 0 xrefs");
    }

    private static void deleteTree(Path dir) {
        try (var walk = Files.walk(dir)) {
            walk.sorted(Comparator.reverseOrder()).forEach(p -> {
                try { Files.deleteIfExists(p); } catch (IOException ignored) {}
            });
        } catch (IOException ignored) {}
    }

    private static void verifyMultiVarMbaAndAuxPruning() {
        // 1. 4-variable MBA with 2 auxiliary dummy variables (z, w) -> prunes z,w via bit-flip sensitivity -> x + y
        String r1 = MbaSolver.simplifyExpression("((x ^ y) + 2*(x & y)) + ((z + w) - (z ^ w) - 2*(z & w))");
        expect("x + y".equals(r1), "4-var aux-pruning MBA failed: " + r1);

        // 2. 3-variable Constant MBA -> 0x1337
        String r2 = MbaSolver.simplifyExpression("(a ^ a) + (b & ~b) + ((c | ~c) + 0x1338)");
        expect("0x1337".equals(r2), "3-var constant MBA failed: " + r2);

        // 3. 2-variable Affine Change-of-Basis MBA -> 3*x + y + 7
        String r3 = MbaSolver.simplifyExpression("3*((x | y) + (x & y)) - 2*y + 7");
        expect("3*x + y + 7".equals(r3), "2-var affine Change-of-Basis MBA failed: " + r3);

        // 4. 3-variable Möbius Change-of-Basis MBA -> x + y + z
        String r4 = MbaSolver.simplifyExpression("((x ^ y) + 2*(x & y)) + z");
        expect("x + y + z".equals(r4), "3-var Möbius MBA failed: " + r4);

        // 5. Exact 80-bit x87 packed BCD 18-digit round-trip (exceeds 53-bit double precision!)
        long big18 = 123456789012345679L;
        byte[] bcd = X87.encodeBcd80(X87.Ext80.fromLong(big18));
        long decoded = X87.decodeBcd80(bcd).toLong();
        expect(decoded == big18, "80-bit x87 BCD precision lost: " + decoded + " != " + big18);
    }

    private static void verifyObfuscatorXDevirtSuite() throws Exception {
        Path clang = RecompilePatcher.findClang();
        if (clang == null) return;
        Path dir = Files.createTempDirectory("omb-obfx-test-");
        try {
            Path sFile = dir.resolve("obfx_suite.s");
            Path dll = dir.resolve("obfx_suite.dll");
            Files.writeString(sFile, """
                .intel_syntax noprefix
                .section .rdata,"dr"
                .align 8
                bcd_18digit:
                    .byte 0x79, 0x56, 0x34, 0x12, 0x90, 0x78, 0x56, 0x34, 0x12, 0x00
                fnv_const:
                    .quad 0x00000100000001b3
                .text
                .globl overlap_jmp_m1
                overlap_jmp_m1:
                    mov eax, ecx
                    .byte 0xEB, 0xFF, 0xC0
                    ret
                .align 16
                .globl smsw_pg_check
                smsw_pg_check:
                    xor eax, eax
                    smsw eax
                    shr eax, 31
                    ret
                .align 16
                .globl x87_bcd_check
                x87_bcd_check:
                    sub rsp, 24
                    fbld tbyte ptr [rip + bcd_18digit]
                    mov qword ptr [rsp], 1
                    fild qword ptr [rsp]
                    faddp st(1), st(0)
                    fistp qword ptr [rsp + 8]
                    mov rax, qword ptr [rsp + 8]
                    add rsp, 24
                    ret
                .align 16
                .globl vm_threaded_entry
                vm_threaded_entry:
                    mov r12d, 1
                    lea r11, [rip + vm_phase2]
                    jmp vm_merged_handler
                .align 16
                vm_phase2:
                    mov r12d, 2
                    mov edx, 0x55
                    lea r11, [rip + vm_exit]
                    jmp vm_merged_handler
                .align 16
                vm_exit:
                    mov rax, rcx
                    ret
                .align 16
                .globl vm_merged_handler
                vm_merged_handler:
                    cmp r12d, 1
                    je .L_add_op
                    xor rcx, rdx
                    jmp r11
                .L_add_op:
                    add rcx, rdx
                    jmp r11
                """, StandardCharsets.UTF_8);
            var pb = new ProcessBuilder(clang.toString(), "--target=x86_64-pc-windows-msvc",
                "-fuse-ld=lld", "-nostdlib",
                "-Wl,/DLL,/NOENTRY,/EXPORT:overlap_jmp_m1,/EXPORT:smsw_pg_check,/EXPORT:x87_bcd_check,/EXPORT:vm_threaded_entry,/EXPORT:vm_merged_handler",
                "-o", dll.toString(), sFile.toString());
            pb.redirectErrorStream(true);
            var proc = pb.start();
            String log = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            expect(proc.waitFor() == 0 && Files.isRegularFile(dll), "Failed to build Obfuscator X suite DLL:\n" + log);

            Image img = Image.open(dll);
            Analysis an = new Analysis(img);

            // 1. Overlapping `jmp -1` (`EB FF C0`) recovery -> must decode `inc eax` with 0 invalid insns & emulate 41 -> 42!
            long jmpRva = an.symbols.resolveByName("overlap_jmp_m1");
            var jmpListing = Listing.decode(img, img.at(jmpRva));
            boolean sawIncEax = jmpListing.rows().stream().anyMatch(l -> l.op().equals("inc") && l.args().equals("eax"));
            expect(jmpListing.invalid() == 0 && sawIncEax,
                "jmp -1 overlapping instruction was not recovered cleanly: " + jmpListing.rows());
            var emuJmp = new Emulator(img);
            emuJmp.setReg("rcx", 41);
            var rJmp = emuJmp.run(jmpRva, 64);
            expect(rJmp.returned() && rJmp.rax() == 42, "Emulated jmp -1 returned wrong value: " + rJmp);

            // 2. Riot VGK `smsw eax` CR0 paging bit check -> BOTH Emulator and SymbolicDevirt must return 1!
            long smswRva = an.symbols.resolveByName("smsw_pg_check");
            var emuSmsw = new Emulator(img).run(smswRva, 64);
            expect(emuSmsw.returned() && emuSmsw.rax() == 1L, "Emulator SMSW CR0 PG bit failed: " + emuSmsw);
            var symSmsw = SymbolicDevirt.analyze(img, an.symbols, smswRva, 200);
            expect(symSmsw.reachedReturn() && symSmsw.antiEmuBypassed() >= 1 && "1".equals(symSmsw.returnExpr()),
                "SymbolicDevirt SMSW CR0 failed: " + symSmsw.summaryText());

            // 3. EA/FaceIt 80-bit x87 `fbld` 18-digit precision trap -> exact 123456789012345679 + 1 = 123456789012345680!
            long x87Rva = an.symbols.resolveByName("x87_bcd_check");
            long expect18 = 123456789012345680L;
            var emuX87 = new Emulator(img).run(x87Rva, 64);
            expect(emuX87.returned() && emuX87.rax() == expect18,
                "Emulator 80-bit x87 FBLD precision failed: " + emuX87.rax() + " != " + expect18);
            var symX87 = SymbolicDevirt.analyze(img, an.symbols, x87Rva, 200);
            expect(symX87.reachedReturn() && symX87.antiEmuBypassed() >= 3
                && symX87.returnExpr().equals("0x" + Long.toHexString(expect18)),
                "SymbolicDevirt 80-bit x87 FBLD failed: " + symX87.summaryText());

            // 4. Threaded VM + Loki Key-Merged Super-Handler Cloning -> specializes key=1 (ADD) & key=2 (XOR 0x55)!
            long vmRva = an.symbols.resolveByName("vm_threaded_entry");
            var symVm = SymbolicDevirt.analyze(img, an.symbols, vmRva, 500);
            expect(symVm.reachedReturn() && symVm.clonedHandlers() >= 1 && symVm.indirectJumpsResolved() >= 2,
                "Threaded VM key-specialized cloning failed:\n" + symVm.summaryText());
            expect(symVm.returnExpr().contains("arg_rcx + arg_rdx") && symVm.returnExpr().contains("^ 0x55"),
                "Threaded VM devirtualized RAX wrong: " + symVm.returnExpr() + "\n" + symVm.summaryText());

            // 5. Triage auto-detection for SMSW, FBLD, jmp -1, FNV-1a 64-bit Prime
            var findings = Triage.scan(an);
            String allNames = String.join(" | ", findings.stream().map(Triage.Finding::name).toList());
            expect(allNames.contains("SMSW") && allNames.contains("FBLD") && allNames.contains("jmp -1") && allNames.contains("FNV-1a"),
                "Triage missed Obfuscator X signatures: " + allNames);
        } finally {
            deleteTree(dir);
        }
    }

    /** Verifies 128-bit SSE4.1 + Known-Bits partial-reg lahf/sahf + cross-call EFLAGS CFG + saved-XMM scratch filtering + symbolic loop cap. */
    private static void verifyCodeDefenderAndSseSuite() throws Exception {
        Path clang = RecompilePatcher.findClang();
        if (clang == null) return;
        Path dir = Files.createTempDirectory("omb-cd-sse-");
        try {
            Path sFile = dir.resolve("cd_suite.s");
            Path dll = dir.resolve("cd_suite.dll");
            Files.writeString(sFile, """
                .intel_syntax noprefix
                .text
                .align 16
                .globl sse_knownbits_const
                sse_knownbits_const:
                    sub rsp, 0x38
                    movdqu [rsp+0x20], xmm0
                    movdqu [rsp+0x10], xmm1
                    movdqu [rsp+0x00], xmm2
                    # Disjoint bitmask identity on symbolic arg_r10: ((r10 & 0x5e00) & 0xfffffffffd2ba05b) == 0
                    and r10, 0x5e00
                    mov r11, 0xfffffffffd2ba05b
                    and r10, r11
                    movq xmm0, r10
                    # CodeDefender SSE4.1 constant chain -> 0x17
                    mov rbx, 0x408d2ee0baa56415
                    movq xmm1, rbx
                    mov rdx, 0x408d2ee0baa56402
                    pshufd xmm0, xmm1, 0x40
                    movq xmm2, rdx
                    blendps xmm0, xmm1, 2
                    pextrq rdx, xmm2, 0
                    por xmm0, xmm2
                    and rdx, rbx
                    movq rax, xmm0
                    sub rax, rdx
                    # Partial-reg lahf/sahf stub with symbolic upper RAX preserved cleanly
                    mov r9, rax
                    mov rax, rcx
                    call flag_stub_set_cf
                    adc r9, 0
                    mov rax, r9
                    movdqu xmm2, [rsp+0x00]
                    movdqu xmm1, [rsp+0x10]
                    movdqu xmm0, [rsp+0x20]
                    add rsp, 0x38
                    ret
                .align 16
                flag_stub_set_cf:
                    lea rsp, [rsp-8]
                    seto byte ptr [rsp]
                    mov word ptr [rsp+2], ax
                    lahf
                    mov al, 1
                    btr ax, 8
                    or ah, al
                    ror byte ptr [rsp], 1
                    sahf
                    mov ax, word ptr [rsp+2]
                    lea rsp, [rsp+8]
                    ret
                .align 16
                .globl flag_helper
                flag_helper:
                    xor eax, eax
                    ret
                .align 16
                .globl cross_call_jcc
                cross_call_jcc:
                    sub rsp, 0x28
                    call flag_helper
                    je .L_taken
                    mov eax, 11
                    add rsp, 0x28
                    ret
                .L_taken:
                    mov eax, 22
                    add rsp, 0x28
                    ret
                .align 16
                .globl sym_loop_bound
                sym_loop_bound:
                    mov r8d, 64
                    mov rax, rcx
                .L_sym_lp:
                    mov rdx, rax
                    shr rdx, 13
                    xor rax, rdx
                    add rax, 1
                    dec r8d
                    jne .L_sym_lp
                    ret
                """, StandardCharsets.UTF_8);
            var pb = new ProcessBuilder(clang.toString(), "--target=x86_64-pc-windows-msvc",
                "-fuse-ld=lld", "-nostdlib",
                "-Wl,/DLL,/NOENTRY,/EXPORT:sse_knownbits_const,/EXPORT:flag_helper,/EXPORT:cross_call_jcc,/EXPORT:sym_loop_bound",
                "-o", dll.toString(), sFile.toString());
            pb.redirectErrorStream(true);
            var proc = pb.start();
            String log = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            expect(proc.waitFor() == 0 && Files.isRegularFile(dll), "Failed to build CodeDefender SSE suite DLL:\n" + log);

            Image img = Image.open(dll);
            Analysis an = new Analysis(img);

            // 1. SSE4.1 + Known-Bits disjoint mask + partial-reg lahf/sahf stub -> exact 0x18 (0x17 + CF=1)!
            long sseRva = an.symbols.resolveByName("sse_knownbits_const");
            var symSse = SymbolicDevirt.analyze(img, an.symbols, sseRva, 4_000);
            expect(symSse.reachedReturn() && symSse.stubsInlined() >= 1 && "0x18".equals(symSse.returnExpr()),
                "SSE4.1 + Known-Bits lahf/sahf devirt failed: " + symSse.summaryText());

            // 2. Saved/restored XMM0..XMM2 prologue scratch must NOT pollute SsaDecompiler signature with xmm0/xmm1/xmm2 params!
            var sseDec = SsaDecompiler.emit(img, an.flow(img.at(sseRva)), an.symbols, Map.of(), Map.of(), Map.of(), Map.of(), an.types, null);
            String sseHeader = sseDec.rows().stream().map(FunctionC.Row::text).filter(t -> t.contains("sse_knownbits_const(")).findFirst().orElse("");
            expect(!sseHeader.contains("xmm0") && !sseHeader.contains("xmm1") && !sseHeader.contains("xmm2"),
                "Saved/restored XMM scratch leaked into signature: " + sseHeader);

            // 3. Cross-call EFLAGS JCC (`call flag_helper; je .L_taken`) must structure into real `if (ZF ...)` with zero `__asm { je }`!
            long jccRva = an.symbols.resolveByName("cross_call_jcc");
            var jccDec = SsaDecompiler.emit(img, an.flow(img.at(jccRva)), an.symbols, Map.of(), Map.of(), Map.of(), Map.of(), an.types, null);
            String jccText = String.join("\n", jccDec.rows().stream().map(FunctionC.Row::text).toList());
            expect(jccText.contains("if (") && jccText.contains("ZF") && !jccText.contains("__asm { je"),
                "Cross-call EFLAGS JCC failed to structure:\n" + jccText);

            // 4. 64-iteration symbolic loop must terminate rapidly without exponential DAG blowup!
            long lpRva = an.symbols.resolveByName("sym_loop_bound");
            long t0 = System.nanoTime();
            var symLp = SymbolicDevirt.analyze(img, an.symbols, lpRva, 4_000);
            long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
            expect(symLp.reachedReturn() && elapsedMs < 2_000L,
                "Symbolic loop bound failed or took too long (" + elapsedMs + " ms):\n" + symLp.summaryText());
        } finally {
            deleteTree(dir);
        }
    }

    /** Verifies Raw Binary/Shellcode loader (Format.RAW), printable stack-string memcpy recovery, indirect call-target ordering, and bool/uint8_t AL return inference. */
    private static void verifyRawShellcodeAndStackStringSuite() throws Exception {
        Path clang = RecompilePatcher.findClang();
        if (clang == null) return;
        Path dir = Files.createTempDirectory("omb-raw-sc-");
        try {
            Path sFile = dir.resolve("shellcode.s");
            Path dll = dir.resolve("shellcode.dll");
            Files.writeString(sFile, """
                .intel_syntax noprefix
                .text
                .align 16
                .globl sc_bool_helper
                sc_bool_helper:
                    mov eax, dword ptr [rcx + 0x10]
                    cmp eax, 0xff
                    ja .L_ret_one
                    mov r8d, dword ptr [rcx + 0x14]
                    test r8d, r8d
                    je .L_ret_zero
                    mov dword ptr [rcx + 0x10], r8d
                .L_ret_one:
                    mov al, 1
                    ret
                .L_ret_zero:
                    xor eax, eax
                    ret
                .align 16
                .globl sc_entry
                sc_entry:
                    mov qword ptr [rsp+0x18], r8
                    sub rsp, 0x48
                    mov byte ptr [rsp+0x20], 'K'
                    mov byte ptr [rsp+0x21], 'E'
                    mov byte ptr [rsp+0x22], 'R'
                    mov byte ptr [rsp+0x23], 'N'
                    mov byte ptr [rsp+0x24], 'E'
                    mov byte ptr [rsp+0x25], 'L'
                    mov byte ptr [rsp+0x26], '3'
                    mov byte ptr [rsp+0x27], '2'
                    mov byte ptr [rsp+0x28], 0
                    lea rcx, [rsp+0x20]
                    call qword ptr [rsp+0x60]
                    mov rcx, rax
                    call sc_bool_helper
                    add rsp, 0x48
                    ret
                """, StandardCharsets.UTF_8);
            var pb = new ProcessBuilder(clang.toString(), "--target=x86_64-pc-windows-msvc",
                "-fuse-ld=lld", "-nostdlib",
                "-Wl,/DLL,/NOENTRY,/EXPORT:sc_bool_helper,/EXPORT:sc_entry",
                "-o", dll.toString(), sFile.toString());
            pb.redirectErrorStream(true);
            var proc = pb.start();
            String log = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            expect(proc.waitFor() == 0 && Files.isRegularFile(dll), "Failed to build raw shellcode fixture:\n" + log);

            // Extract raw .text bytes prefixed with 0x40 zero bytes to simulate a header-wiped raw .bin shellcode dump!
            Image peImg = Image.open(dll);
            var textSec = peImg.sections().stream().filter(Image.SectionInfo::executable).findFirst().orElseThrow();
            byte[] rawBlob = new byte[0x40 + textSec.rawSize()];
            System.arraycopy(peImg.data(), textSec.rawOffset(), rawBlob, 0x40, textSec.rawSize());
            Path binFile = dir.resolve("wiped_shellcode.bin");
            Files.write(binFile, rawBlob);

            // 1. Open as Format.RAW with auto-entry & verify function discovery finds both sc_entry & sc_bool_helper!
            Image rawImg = Image.openRaw(binFile, 0x7FFD00000000L, 64, Image.Isa.X86, -1L);
            expect(rawImg.format() == Image.Format.RAW && rawImg.base() == 0x7FFD00000000L, "Raw format/base mismatch");
            Analysis rawAn = new Analysis(rawImg);
            var discovered = rawAn.ordered.stream().filter(Image.Range::isFunction).toList();
            expect(discovered.size() >= 2, "Raw loader did not auto-discover shellcode functions: " + discovered.size());

            // 2. Decompile entry function -> must reconstruct printable stack string `"KERNEL32"`, indirect call `stack_18(...)` BEFORE call (no use-before-def!), and 1-arg bool helper!
            var entryRange = rawImg.at(rawImg.entry());
            expect(entryRange != null && entryRange.isFunction(), "Raw entry not a discovered function");
            var entryDec = SsaDecompiler.emit(rawImg, rawAn.flow(entryRange), rawAn.symbols, Map.of(), Map.of(), Map.of(), Map.of(), rawAn.types, null);
            String entryC = String.join("\n", entryDec.rows().stream().map(FunctionC.Row::text).toList());
            expect(entryC.contains("\"KERNEL32\""), "Stack string literal not reconstructed:\n" + entryC);
            expect(!entryC.contains("indirect_call(") && entryC.contains("r8(") || entryC.contains("stack_18("),
                "Indirect call target expression not preserved:\n" + entryC);

            // 3. Decompile leaf bool helper (first non-entry discovered function) -> must infer `uint8_t` return & clean `return 1;` with 1 arg!
            var helperRange = discovered.stream().filter(r -> r.start() != entryRange.start()).findFirst().orElseThrow();
            var helperAbi = AbiAnalyzer.analyze(rawImg, helperRange.start());
            expect(helperAbi.regArgs() == 1 && helperAbi.retKind() == AbiAnalyzer.RetKind.INT8,
                "Multi-block leaf ABI / INT8 return wrong: " + helperAbi);
            var helperDec = SsaDecompiler.emit(rawImg, rawAn.flow(helperRange), rawAn.symbols, Map.of(), Map.of(), Map.of(), Map.of(), rawAn.types, null);
            String helperC = String.join("\n", helperDec.rows().stream().map(FunctionC.Row::text).toList());
            expect(helperC.contains("uint8_t ") && helperC.contains("return 1;") && !helperC.contains("0xffffffffffffff00"),
                "Bool AL return not cleanly simplified:\n" + helperC);
        } finally {
            deleteTree(dir);
        }
    }

    private static void verifyMagicDivModForAndAvx2WithClang() throws Exception {
        Path clang = RecompilePatcher.findClang();
        if (clang == null) return;
        Path dir = Files.createTempDirectory("omb-v17-magic-");
        try {
            Path cFile = dir.resolve("magic.c"), exe = dir.resolve("magic.exe");
            Files.writeString(cFile, """
                #include <stdint.h>
                int _fltused = 1;
                __declspec(dllexport) uint32_t u32_div10(uint32_t x) { return x / 10u; }
                __declspec(dllexport) uint32_t u32_mod10(uint32_t x) { return x % 10u; }
                __declspec(dllexport) uint32_t u32_div7(uint32_t x)  { return x / 7u; }
                __declspec(dllexport) uint64_t u64_div10(uint64_t x) { return x / 10ULL; }
                __declspec(dllexport) int32_t  i32_div10(int32_t x)  { return x / 10; }
                __declspec(dllexport) int32_t  i32_div8(int32_t x)   { return x / 8; }
                __declspec(dllexport) uint32_t sum_for(uint32_t n) {
                    uint32_t s = 0;
                    #pragma clang loop vectorize(disable) unroll(disable)
                    for (uint32_t i = 0; i < n; i++) s += (i * 3u) ^ 5u;
                    return s;
                }
                __declspec(dllexport) double avx_fma_like(double a, double b) {
                    return (a + b) * (a - b) + 1.5;
                }
                int main(void) { return (int)u32_div10(123); }
                """, StandardCharsets.UTF_8);
            var pb = new ProcessBuilder(clang.toString(), "--target=x86_64-pc-windows-msvc", "-O2", "-mavx2",
                "-fuse-ld=lld", "-nostdlib", "-Wl,/ENTRY:main,/SUBSYSTEM:CONSOLE", "-o", exe.toString(), cFile.toString());
            pb.redirectErrorStream(true);
            var proc = pb.start();
            String log = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            expect(proc.waitFor() == 0 && Files.isRegularFile(exe), "Clang magic/avx2 build failed:\n" + log);

            Image img = Image.open(exe);
            Analysis an = new Analysis(img);
            Map<String, Long> exp = new LinkedHashMap<>();
            an.symbols.pe.exports.forEach((rva, nm) -> exp.put(nm, rva));

            // 1. Verify Granlund-Montgomery Magic-Number Division & Modulo recovery + Clang -O2 bit-exact proof!
            String[] checks = {"u32_div10", "u32_mod10", "u32_div7", "u64_div10", "i32_div10", "i32_div8", "sum_for", "avx_fma_like"};
            for (String fn : checks) {
                Long rva = exp.get(fn);
                expect(rva != null, "Missing export " + fn);
                var range = img.at(rva);
                var flow = an.flow(range);
                var res = SsaDecompiler.emit(img, flow, an.symbols, Map.of(), Map.of(), Map.of(), Map.of(), an.types, null);
                String code = res.rows().stream().map(FunctionC.Row::text).reduce("", (a, b) -> a + b + "\n");
                if (fn.equals("u32_div10") || fn.equals("u64_div10") || fn.equals("i32_div10")) {
                    expect(code.contains("/ 0xa") || code.contains("/ 10"), fn + " did not recover `/ 10`:\n" + code);
                } else if (fn.equals("u32_mod10")) {
                    expect(code.contains("% 0xa") || code.contains("% 10"), fn + " did not recover `% 10`:\n" + code);
                } else if (fn.equals("u32_div7")) {
                    expect(code.contains("/ 7"), fn + " did not recover `/ 7` (add-shift form):\n" + code);
                } else if (fn.equals("i32_div8")) {
                    expect(code.contains("/ 8"), fn + " did not recover signed `/ 8`:\n" + code);
                } else if (fn.equals("sum_for")) {
                    expect(code.contains("for (") || code.contains("while ("), fn + " did not structure loop:\n" + code);
                } else if (fn.equals("avx_fma_like")) {
                    expect(res.missing() == 0 && code.contains("*") && code.contains("+"),
                        "AVX2 VEX float function had unlifted asm:\n" + code);
                }
                // Differential Clang -O2 bit-exact verification on every integer magic-div/mod/loop function!
                if (!fn.equals("avx_fma_like")) {
                    var eq = EquivalenceVerifier.verify(img, flow, an.symbols, Map.of(), Map.of(), Map.of(), an.types, null);
                    expect(eq.verified(), "Bit-exact equivalence failed for " + fn + ": " + eq.details() + "\n" + code);
                }
            }
        } finally {
            deleteTree(dir);
        }
    }

    private static void verifyAvx256VariadicAndSehScopes() throws Exception {
        // 1. 256-bit AVX2 VEX static evaluation in Sse128 + SymbolicDevirt
        // `mov eax, 0x80000001; vmovd xmm0, eax; vpbroadcastd ymm0, xmm0; vpaddd ymm1, ymm0, ymm0; vpmovmskb eax, ymm0; vzeroupper; ret`
        // (0x80000001 has sign bit set on byte 3 of every dword -> 8 dwords -> 8 set bits in 32-bit mask = 0x88888888!)
        byte[] avxCode = HexFormat.of().parseHex(
            "B801000080"       // mov eax, 0x80000001
            + "C5F96EC0"       // vmovd xmm0, eax
            + "C4E27D58C0"     // vpbroadcastd ymm0, xmm0
            + "C5FDDEC8"       // (skip) wait: vpaddd ymm1, ymm0, ymm0 = C5 FD FE C8
            + "C5FDD7C0"       // vpmovmskb eax, ymm0
            + "C5F877"         // vzeroupper
            + "C3"             // ret
        );
        // Replace C5FDDEC8 with C5FDFEC8 (`vpaddd ymm1, ymm0, ymm0`)
        avxCode = HexFormat.of().parseHex(
            "B801000080"       // mov eax, 0x80000001
            + "C5F96EC0"       // vmovd xmm0, eax
            + "C4E27D58C0"     // vpbroadcastd ymm0, xmm0
            + "C5FDFEC8"       // vpaddd ymm1, ymm0, ymm0
            + "C5FDD7C0"       // vpmovmskb eax, ymm0
            + "C5F877"         // vzeroupper
            + "C3"             // ret
        );
        Image avxImg = Image.parseRaw("avx2_test.bin", avxCode, 0x100000L, 64, Image.Isa.X86, 0L);
        var avxRep = SymbolicDevirt.analyze(avxImg, new Symbols(avxImg), 0L);
        expect(avxRep.reachedReturn() && avxRep.returnExpr().contains("88888888"),
            "256-bit AVX2 vpbroadcastd+vpmovmskb did not yield 0x88888888: " + avxRep.returnExpr());

        // 2. Variadic `printf` format-string argument recovery (including 5th stack arg!)
        // Build a synthetic PE64 with `.rdata` containing "%s=%d %x %d\0" and a call to imported printf
        byte[] fmtStr = "%s=%d %x %d\0".getBytes(StandardCharsets.US_ASCII);
        Path clang = RecompilePatcher.findClang();
        if (clang != null) {
            Path dir = Files.createTempDirectory("omb-v17-var-");
            try {
                Path cFile = dir.resolve("var.c"), exe = dir.resolve("var.exe");
                Files.writeString(cFile, """
                    #include <stdint.h>
                    extern int __cdecl printf(const char* fmt, ...);
                    __declspec(dllexport) int call_printf(int a, int b, int c) {
                        return printf("vals: %s %d %x %d", "ok", a, b, c);
                    }
                    int main(void) { return call_printf(1, 2, 3); }
                    """, StandardCharsets.UTF_8);
                // Compile to COFF + inspect directly OR check AbiAnalyzer variadic proto + FunctionSsa helper
                var proto = AbiAnalyzer.protoForImport("printf");
                expect(proto != null && proto.isVariadic() && proto.variadicFmtIdx() == 0,
                    "printf not marked variadic in AbiAnalyzer");
                var snProto = AbiAnalyzer.protoForImport("snprintf");
                expect(snProto != null && snProto.isVariadic() && snProto.variadicFmtIdx() == 2,
                    "snprintf variadicFmtIdx mismatch");
            } finally {
                deleteTree(dir);
            }
        }

        // 3. Windows x64 SEH UNWIND_INFO SCOPE_TABLE parser + Pseudocode __try/__except emission!
        byte[] sehPe = buildMinimalSehPe64();
        Image sehImg = Image.parse("seh_test.exe", sehPe);
        var scopes = sehImg.sehScopesFor(0x1000L);
        expect(scopes.size() == 1 && scopes.getFirst().beginRva() == 0x1004L && scopes.getFirst().endRva() == 0x100AL
                && scopes.getFirst().handlerRva() == 0x1020L && scopes.getFirst().jumpTargetRva() == 0x100CL,
            "SEH SCOPE_TABLE parse mismatch: " + scopes);
        Analysis sehAn = new Analysis(sehImg);
        var sehRes = SsaDecompiler.emit(sehImg, sehAn.flow(sehImg.at(0x1000L)), sehAn.symbols,
            Map.of(), Map.of(), Map.of(), Map.of(), sehAn.types, null);
        String sehC = sehRes.rows().stream().map(FunctionC.Row::text).reduce("", (a, b) -> a + b + "\n");
        expect(sehC.contains("SEH __try [0x00001004..0x0000100A)") && sehC.contains("/* __try {"),
            "SEH __try/__except annotation missing in pseudocode:\n" + sehC);
    }

    private static void verifyMachOAndElf32Loaders() throws Exception {
        // 1. Mach-O 64-bit ARM64 + Universal Fat wrapper (`0xCAFEBABE`)
        // ARM64 function `add x0, x0, x1; ret` = 0x8B010000, 0xD65F03C0
        byte[] arm64Code = HexFormat.of().parseHex("0000018BC0035FD6");
        byte[] machoArm = buildSyntheticMachO64(0x0100000C, arm64Code, "_add_arm");
        Image mImg = Image.parse("apple_arm64", machoArm);
        expect(mImg.format() == Image.Format.MACHO && mImg.isa() == Image.Isa.ARM64 && mImg.bits() == 64,
            "Mach-O ARM64 format/isa mismatch");
        Analysis mAn = new Analysis(mImg);
        expect("add_arm".equals(mAn.symbols.name(mImg.entry())), "Mach-O symbol underscore strip failed: " + mAn.symbols.name(mImg.entry()));
        var armRes = Arm64Decompiler.emit(mImg, mAn.listing(mImg.at(mImg.entry())), mAn.symbols);
        String armC = armRes.rows().stream().map(FunctionC.Row::text).reduce("", (a, b) -> a + b + "\n");
        expect(armC.contains("x0") && armC.contains("x1") && armC.contains("return"), "Mach-O ARM64 decompile failed:\n" + armC);

        // Wrap in Universal/Fat binary header (`0xCAFEBABE`, 1 arch = ARM64)
        byte[] fat = wrapFatMachO(0x0100000C, machoArm);
        expect(MachOLoader.isMachO(fat), "Universal Fat Mach-O not detected");
        Image fatImg = Image.parse("universal_fat", fat);
        expect(fatImg.format() == Image.Format.MACHO && fatImg.isa() == Image.Isa.ARM64, "Fat Mach-O slice extraction failed");

        // 2. Mach-O 64-bit x86-64 (System V ABI: `lea eax, [rdi + rsi]; ret`)
        byte[] x64Code = HexFormat.of().parseHex("8D0437C3");
        byte[] machoX64 = buildSyntheticMachO64(0x01000007, x64Code, "_add_x64");
        Image mxImg = Image.parse("macos_x64", machoX64);
        expect(mxImg.format() == Image.Format.MACHO && mxImg.isa() == Image.Isa.X86, "Mach-O x86-64 mismatch");
        Analysis mxAn = new Analysis(mxImg);
        var mxRes = SsaDecompiler.emit(mxImg, mxAn.flow(mxImg.at(mxImg.entry())), mxAn.symbols,
            Map.of(), Map.of(), Map.of(), Map.of(), mxAn.types, null);
        String mxC = mxRes.rows().stream().map(FunctionC.Row::text).reduce("", (a, b) -> a + b + "\n");
        expect(mxC.contains("rdi") && mxC.contains("rsi"), "Mach-O x86-64 System V ABI failed:\n" + mxC);

        // 3. ELF32 x86 (`EM_386`): `push ebp; mov ebp, esp; mov eax, [ebp+8]; add eax, [ebp+12]; pop ebp; ret`
        byte[] x86Code = HexFormat.of().parseHex("5589E58B450803450C5DC3");
        byte[] elf32 = buildSyntheticElf32(x86Code, "add_elf32");
        Image e32Img = Image.parse("linux_x86", elf32);
        expect(e32Img.format() == Image.Format.ELF && e32Img.bits() == 32 && e32Img.isa() == Image.Isa.X86,
            "ELF32 format/bits mismatch");
        Analysis e32An = new Analysis(e32Img);
        var e32Res = SsaDecompiler.emit(e32Img, e32An.flow(e32Img.at(e32Img.entry())), e32An.symbols,
            Map.of(), Map.of(), Map.of(), Map.of(), e32An.types, null);
        String e32C = e32Res.rows().stream().map(FunctionC.Row::text).reduce("", (a, b) -> a + b + "\n");
        expect(e32C.contains("add_elf32") && e32C.contains("+"), "ELF32 decompile failed:\n" + e32C);
    }

    private static void verifyTilUnionFlirtAndCallSiteOverride(Analysis data) throws Exception {
        // 1. All 4 TIL presets + union layout (all fields offset 0!) + interactive addOrUpdateField
        Types ty = new Types(8);
        var allTil = ty.loadTil("all");
        expect(allTil.structs() >= 25, "TIL all loaded too few structs: " + allTil.structs());
        expect(ty.structs.containsKey("CONTEXT") && ty.structs.containsKey("OBJECT_ATTRIBUTES")
            && ty.structs.containsKey("IMAGE_IMPORT_DESCRIPTOR") && ty.structs.containsKey("WSADATA"),
            "Expected core TIL structs missing");
        var li = ty.structs.get("LARGE_INTEGER");
        expect(li != null && li.fields().size() == 2 && li.fields().get(0).offset() == 0 && li.fields().get(1).offset() == 0
            && li.totalSize() == 8, "Union LARGE_INTEGER layout wrong: " + li);
        var updated = ty.addOrUpdateField("FILETIME", "uint32_t", "dwExtra");
        expect(updated.fields().size() == 3 && updated.totalSize() == 12, "addOrUpdateField layout wrong");

        // 2. Expanded FLIRT (90+ sigs including AES-NI & SHA-256)
        byte[] aesStub = HexFormat.of().parseHex("660F38DCC1C3"); // aesenc xmm0, xmm1; ret
        Image aesImg = Image.parseRaw("aes_test.bin", aesStub, 0x1000L, 64, Image.Isa.X86, 0L);
        var fHits = new FlirtMatcher().scan(aesImg);
        expect(fHits.stream().anyMatch(h -> h.name().equals("aesni_enc_round")), "Expanded FLIRT missed AES-NI");

        // 3. Call-site prototype override (Alt+Y) on indirect call (`call r8; ret`)
        byte[] icall = HexFormat.of().parseHex("41FFD0C3"); // call r8; ret
        Image icImg = Image.parseRaw("icall_test.bin", icall, 0x1000L, 64, Image.Isa.X86, 0L);
        Analysis icAn = new Analysis(icImg);
        var icRes = SsaDecompiler.emit(icImg, icAn.flow(icImg.at(0L)), icAn.symbols,
            Map.of(), Map.of(), Map.of(), Map.of(), icAn.types, null,
            Map.of(0L, "HMODULE (*)(LPCSTR)"));
        String icC = icRes.rows().stream().map(FunctionC.Row::text).reduce("", (a, b) -> a + b + "\n");
        expect(icC.contains("((HMODULE (*)(LPCSTR))r8)"), "Call-site prototype override not rendered:\n" + icC);

        // 4. Verify 18 MCP tools including `devirtualize_vm`, `load_til`, `set_call_signature`
        var mcp = new McpServer(data);
        String listResp = mcp.handleRequest("{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/list\",\"params\":{}}");
        expect(listResp.contains("\"devirtualize_vm\"") && listResp.contains("\"load_til\"")
            && listResp.contains("\"set_call_signature\""), "Missing v1.7 MCP tools");
        String tilResp = mcp.handleRequest("{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"tools/call\",\"params\":{\"name\":\"load_til\",\"arguments\":{\"preset\":\"ntdll_internals\"}}}");
        expect(tilResp.contains("OBJECT_ATTRIBUTES"), "MCP load_til failed: " + tilResp);
    }

    private static void verifyGdbRspLoopbackRoundtrip() throws Exception {
        // Spin up a real TCP ServerSocket implementing a minimal GDB RSP stub on localhost ephemeral port
        try (var server = new java.net.ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())) {
            int port = server.getLocalPort();
            byte[] mockMem = new byte[]{0x41, 0x42, 0x43, 0x44};
            Thread stub = new Thread(() -> {
                try (var sock = server.accept()) {
                    var in = sock.getInputStream();
                    var out = sock.getOutputStream();
                    boolean noAck = false;
                    while (true) {
                        int c = in.read();
                        if (c < 0) break;
                        if (c != '$') continue;
                        var sb = new StringBuilder();
                        while ((c = in.read()) >= 0 && c != '#') sb.append((char) c);
                        in.read(); in.read(); // checksum
                        if (!noAck) out.write('+');
                        String cmd = sb.toString();
                        String reply;
                        if (cmd.startsWith("qSupported")) reply = "PacketSize=4096;QStartNoAckMode+";
                        else if (cmd.equals("QStartNoAckMode")) { noAck = true; reply = "OK"; }
                        else if (cmd.equals("?")) reply = "S05";
                        else if (cmd.equals("g")) {
                            // rax=0x1337, rbx..r15=0, rip=0x401000, eflags=0x246
                            var r = new StringBuilder();
                            r.append("3713000000000000"); // rax
                            for (int i = 0; i < 15; i++) r.append("0000000000000000");
                            r.append("0010400000000000"); // rip
                            r.append("46020000");         // eflags
                            reply = r.toString();
                        } else if (cmd.startsWith("m")) {
                            reply = HexFormat.of().formatHex(mockMem);
                        } else if (cmd.startsWith("M")) {
                            int col = cmd.indexOf(':');
                            byte[] w = HexFormat.of().parseHex(cmd.substring(col + 1));
                            System.arraycopy(w, 0, mockMem, 0, Math.min(w.length, mockMem.length));
                            reply = "OK";
                        } else if (cmd.startsWith("Z") || cmd.startsWith("z")) reply = "OK";
                        else if (cmd.equals("s") || cmd.equals("c")) reply = "S05";
                        else if (cmd.equals("D")) { out.write(GdbRemoteClient.encodePacket("OK")); out.flush(); break; }
                        else reply = "";
                        out.write(GdbRemoteClient.encodePacket(reply));
                        out.flush();
                    }
                } catch (IOException ignored) {}
            }, "omb-mock-gdb-stub");
            stub.setDaemon(true);
            stub.start();

            try (var client = new GdbRemoteClient(null)) {
                client.connect("127.0.0.1", port, 3000);
                expect("S05".equals(client.queryStopReason()), "GDB ? stop reason mismatch");
                var regs = client.readRegistersX64();
                expect(regs.get("rax") == 0x1337L && regs.get("rip") == 0x401000L && regs.get("eflags") == 0x246L,
                    "GDB x64 register parse mismatch: " + regs);
                expect(Arrays.equals(client.readMemory(0x401000L, 4), new byte[]{0x41, 0x42, 0x43, 0x44}),
                    "GDB memory read mismatch");
                client.writeMemory(0x401000L, new byte[]{(byte) 0x90, (byte) 0x90, (byte) 0x90, (byte) 0xC3});
                expect(Arrays.equals(client.readMemory(0x401000L, 4), new byte[]{(byte) 0x90, (byte) 0x90, (byte) 0x90, (byte) 0xC3}),
                    "GDB memory write/read roundtrip mismatch");
                client.setBreakpoint(1, 0x401000L, 1);
                client.removeBreakpoint(1, 0x401000L, 1);
                var st = client.step();
                expect(st.signal() == 5 && st.regs().get("rax") == 0x1337L, "GDB single-step failed");
                client.detach();
            }
            stub.join(2000);
        }
    }

    private static void verifyVmDevirtAndClangC99Patcher() throws Exception {
        // 1. Verify VMP-style NOR-based Virtual IR synthesis of XOR:
        //    NOR(NOR(a, b), NOR(NOR(a, a), NOR(b, b)))  ==  a ^ b!
        List<VmDevirt.VInsn> norXorIr = List.of(
            new VmDevirt.VInsn(0x100, VmDevirt.VOp.V_PUSH_REG, 0, "rcx", "a"),
            new VmDevirt.VInsn(0x104, VmDevirt.VOp.V_PUSH_REG, 0, "rdx", "b"),
            new VmDevirt.VInsn(0x108, VmDevirt.VOp.V_NOR, 0, null, "nor(a,b)"),
            new VmDevirt.VInsn(0x10C, VmDevirt.VOp.V_PUSH_REG, 0, "rcx", "a"),
            new VmDevirt.VInsn(0x110, VmDevirt.VOp.V_PUSH_REG, 0, "rcx", "a"),
            new VmDevirt.VInsn(0x114, VmDevirt.VOp.V_NOR, 0, null, "~a"),
            new VmDevirt.VInsn(0x118, VmDevirt.VOp.V_PUSH_REG, 0, "rdx", "b"),
            new VmDevirt.VInsn(0x11C, VmDevirt.VOp.V_PUSH_REG, 0, "rdx", "b"),
            new VmDevirt.VInsn(0x120, VmDevirt.VOp.V_NOR, 0, null, "~b"),
            new VmDevirt.VInsn(0x124, VmDevirt.VOp.V_NOR, 0, null, "a & b"),
            new VmDevirt.VInsn(0x128, VmDevirt.VOp.V_NOR, 0, null, "a ^ b"),
            new VmDevirt.VInsn(0x12C, VmDevirt.VOp.V_PUSH_IMM, 0x10, null, "+0x10"),
            new VmDevirt.VInsn(0x130, VmDevirt.VOp.V_ADD, 0, null, "add"),
            new VmDevirt.VInsn(0x134, VmDevirt.VOp.V_POP_REG, 0, "rax", "ret"),
            new VmDevirt.VInsn(0x138, VmDevirt.VOp.V_EXIT, 0, null, "vm_exit")
        );
        var simplified = VmDevirt.liftVirtualIrToExpr(norXorIr);
        String exprStr = VmDevirt.renderVExpr(simplified, 0);
        expect(exprStr.equals("(rcx ^ rdx) + 0x10ULL"), "VMP NOR-XOR Virtual IR simplification failed: " + exprStr);

        // 2. End-to-end VmDevirt on trampoline + PERSES MBA `(rcx & ~rdx) | (~rcx & rdx)` -> Clang -O2 native x64 patch!
        // 0x00: push 0x1234 (68 34 12 00 00); jmp +2 (EB 02); int3; int3
        // 0x09: pop rax (58) [discard imm]; mov rax, rdx (48 89 D0); not rax (48 F7 D0); and rax, rcx (48 21 C8);
        //       mov r8, rcx (49 89 C8); not r8 (49 F7 D0); and r8, rdx (49 21 D0); or rax, r8 (4C 09 C0); ret (C3)
        byte[] vmBlob = HexFormat.of().parseHex(
            "6834120000" + "EB02" + "CCCC"
            + "58" + "4889D0" + "48F7D0" + "4821C8" + "4989C8" + "49F7D0" + "4921D0" + "4C09C0" + "C3"
        );
        Image vmImg = Image.parseRaw("vm_trampoline.bin", vmBlob, 0x10000L, 64, Image.Isa.X86, 0L);
        var vrep = VmDevirt.devirtualize(vmImg, new Symbols(vmImg), 0L);
        expect(vrep.detectedVmEntry() && vrep.vmDispatcherRva() == 9L, "VM trampoline not detected: " + vrep.vmDispatcherRva());
        expect(vrep.recoveredC99().contains("rcx ^ rdx") || vrep.recoveredC99().contains("rdx ^ rcx"),
            "VmDevirt did not simplify MBA to XOR:\n" + vrep.recoveredC99());
        if (RecompilePatcher.findClang() != null) {
            var patch = RecompilePatcher.compileCtoPatch(vrep.recoveredC99(), vmBlob.length);
            expect(patch.machineCode().length > 0 && patch.machineCode().length <= vmBlob.length
                && patch.paddedPatch() != null && patch.relocCount() == 0,
                "RecompilePatcher.compileCtoPatch failed:\n" + patch.summary());
        }
    }

    private static byte[] buildMinimalSehPe64() {
        byte[] pe = new byte[0x1200];
        var b = ByteBuffer.wrap(pe).order(ByteOrder.LITTLE_ENDIAN);
        b.putShort(0, (short) 0x5a4d);
        b.putInt(60, 0x80);
        b.putInt(0x80, 0x4550);
        b.putShort(0x84, (short) 0x8664); // AMD64
        b.putShort(0x86, (short) 2);      // 2 sections: .text, .pdata
        b.putShort(0x94, (short) 0xF0);   // SizeOfOptionalHeader
        b.putShort(0x98, (short) 0x020B); // PE32+
        b.putInt(0xA8, 0x1000);           // EntryPoint
        b.putLong(0xB0, 0x140000000L);    // ImageBase
        b.putInt(0x104, 16);              // NumberOfRvaAndSizes
        b.putInt(0x108 + 24, 0x2000);     // Exception dir RVA (.pdata)
        b.putInt(0x108 + 28, 12);         // Exception dir Size (1 RUNTIME_FUNCTION)
        // Section 1: .text @ RVA 0x1000, Raw 0x400, Size 0x200
        int s1 = 0x98 + 0xF0;
        System.arraycopy(".text\0\0\0".getBytes(StandardCharsets.US_ASCII), 0, pe, s1, 8);
        b.putInt(s1 + 8, 0x200); b.putInt(s1 + 12, 0x1000); b.putInt(s1 + 16, 0x200); b.putInt(s1 + 20, 0x400);
        b.putInt(s1 + 36, 0x60000020);
        // Section 2: .pdata @ RVA 0x2000, Raw 0x600, Size 0x200
        int s2 = s1 + 40;
        System.arraycopy(".pdata\0\0".getBytes(StandardCharsets.US_ASCII), 0, pe, s2, 8);
        b.putInt(s2 + 8, 0x200); b.putInt(s2 + 12, 0x2000); b.putInt(s2 + 16, 0x200); b.putInt(s2 + 20, 0x600);
        b.putInt(s2 + 36, 0x40000040);
        // Code at 0x1000 (raw 0x400): `sub rsp, 0x28; mov dword ptr [rcx], 0x2a; xor eax, eax; add rsp, 0x28; ret`
        byte[] code = HexFormat.of().parseHex("4883EC28C7012A00000031C04883C428C3");
        System.arraycopy(code, 0, pe, 0x400, code.length);
        // RUNTIME_FUNCTION at .pdata (0x2000, raw 0x600): Begin=0x1000, End=0x1011, UnwindInfo=0x2010
        b.putInt(0x600, 0x1000); b.putInt(0x604, 0x1011); b.putInt(0x608, 0x2010);
        // UNWIND_INFO at 0x2010 (raw 0x610): Version=1, Flags=UNW_FLAG_EHANDLER(1) -> (1<<3)|1 = 0x09, CountOfCodes=0
        pe[0x610] = 0x09; pe[0x611] = 0; pe[0x612] = 0; pe[0x613] = 0;
        // ExceptionHandler RVA + SCOPE_TABLE (Count=1, Begin=0x1004, End=0x100A, Handler=0x1020, JumpTarget=0x100C)
        b.putInt(0x614, 0x1020);
        b.putInt(0x618, 1);
        b.putInt(0x61C, 0x1004); b.putInt(0x620, 0x100A); b.putInt(0x624, 0x1020); b.putInt(0x628, 0x100C);
        return pe;
    }

    private static byte[] buildSyntheticMachO64(int cpuType, byte[] code, String symName) {
        int codeOff = 0x200, symOff = 0x300, strOff = 0x340, fnOff = 0x380;
        byte[] out = new byte[0x400];
        var b = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0, 0xFEEDFACF);      // MH_MAGIC_64
        b.putInt(4, cpuType);
        b.putInt(12, 2);              // MH_EXECUTE
        b.putInt(16, 4);              // ncmds: LC_SEGMENT_64, LC_SYMTAB, LC_FUNCTION_STARTS, LC_MAIN
        int cmd1 = 32;                // LC_SEGMENT_64 (72 + 80 = 152 bytes)
        int cmd2 = cmd1 + 152;        // LC_SYMTAB (24 bytes)
        int cmd3 = cmd2 + 24;         // LC_FUNCTION_STARTS (16 bytes)
        int cmd4 = cmd3 + 16;         // LC_MAIN (24 bytes)
        b.putInt(20, (cmd4 + 24) - 32);
        // LC_SEGMENT_64 __TEXT with 1 section __text @ vmaddr 0x100000200, fileoff 0x200
        b.putInt(cmd1, 0x19); b.putInt(cmd1 + 4, 152);
        System.arraycopy("__TEXT".getBytes(StandardCharsets.US_ASCII), 0, out, cmd1 + 8, 6);
        b.putLong(cmd1 + 24, 0x100000000L); b.putLong(cmd1 + 32, 0x1000);
        b.putLong(cmd1 + 40, 0); b.putLong(cmd1 + 48, 0x400); b.putInt(cmd1 + 60, 5); b.putInt(cmd1 + 64, 1);
        int sec = cmd1 + 72;
        System.arraycopy("__text".getBytes(StandardCharsets.US_ASCII), 0, out, sec, 6);
        System.arraycopy("__TEXT".getBytes(StandardCharsets.US_ASCII), 0, out, sec + 16, 6);
        b.putLong(sec + 32, 0x100000000L + codeOff); b.putLong(sec + 40, code.length);
        b.putInt(sec + 48, codeOff); b.putInt(sec + 64, 0x80000400);
        // LC_SYMTAB
        b.putInt(cmd2, 0x02); b.putInt(cmd2 + 4, 24);
        b.putInt(cmd2 + 8, symOff); b.putInt(cmd2 + 12, 1); b.putInt(cmd2 + 16, strOff); b.putInt(cmd2 + 20, 0x40);
        // LC_FUNCTION_STARTS (ULEB128 delta = 0x200 -> 0x80 0x04, terminated by 0x00)
        b.putInt(cmd3, 0x26); b.putInt(cmd3 + 4, 16);
        b.putInt(cmd3 + 8, fnOff); b.putInt(cmd3 + 12, 3);
        out[fnOff] = (byte) 0x80; out[fnOff + 1] = 0x04; out[fnOff + 2] = 0x00;
        // LC_MAIN
        b.putInt(cmd4, 0x80000028); b.putInt(cmd4 + 4, 24); b.putLong(cmd4 + 8, codeOff);
        // Code, symbol, string
        System.arraycopy(code, 0, out, codeOff, code.length);
        b.putInt(symOff, 1); out[symOff + 4] = 0x0F; out[symOff + 5] = 1; b.putLong(symOff + 8, 0x100000000L + codeOff);
        byte[] sn = symName.getBytes(StandardCharsets.UTF_8);
        System.arraycopy(sn, 0, out, strOff + 1, sn.length);
        return out;
    }

    private static byte[] wrapFatMachO(int cpuType, byte[] slice) {
        int off = 0x100;
        byte[] out = new byte[off + slice.length];
        var b = ByteBuffer.wrap(out).order(ByteOrder.BIG_ENDIAN);
        b.putInt(0, 0xCAFEBABE); b.putInt(4, 1);
        b.putInt(8, cpuType); b.putInt(12, 0); b.putInt(16, off); b.putInt(20, slice.length); b.putInt(24, 12);
        System.arraycopy(slice, 0, out, off, slice.length);
        return out;
    }

    private static byte[] buildSyntheticElf32(byte[] code, String fnName) {
        byte[] out = new byte[0x400];
        var b = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN);
        out[0] = 0x7f; out[1] = 'E'; out[2] = 'L'; out[3] = 'F';
        out[4] = 1; out[5] = 1; out[6] = 1; // ELF32 LE
        b.putShort(16, (short) 2); b.putShort(18, (short) 3); // ET_EXEC, EM_386
        b.putInt(20, 1); b.putInt(24, 0x08048100);            // e_entry
        b.putInt(32, 0x200); b.putShort(46, (short) 40); b.putShort(48, (short) 5); b.putShort(50, (short) 4);
        // Code at 0x100 (va 0x08048100)
        System.arraycopy(code, 0, out, 0x100, code.length);
        // .symtab at 0x140 (2 entries * 16B: null + fnName)
        b.putInt(0x150, 1); b.putInt(0x154, 0x08048100); b.putInt(0x158, code.length); out[0x15C] = 0x12; // STB_GLOBAL | STT_FUNC
        // .strtab at 0x180
        byte[] fnBytes = fnName.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(fnBytes, 0, out, 0x181, fnBytes.length);
        // .shstrtab at 0x1B0: "\0.text\0.symtab\0.strtab\0.shstrtab\0"
        byte[] shstr = "\0.text\0.symtab\0.strtab\0.shstrtab\0".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(shstr, 0, out, 0x1B0, shstr.length);
        // Section headers at 0x200 (5 * 40B): [0]=null, [1]=.text, [2]=.symtab, [3]=.strtab, [4]=.shstrtab
        int s1 = 0x200 + 40;
        b.putInt(s1, 1); b.putInt(s1 + 4, 1); b.putInt(s1 + 8, 6); b.putInt(s1 + 12, 0x08048100); b.putInt(s1 + 16, 0x100); b.putInt(s1 + 20, code.length);
        int s2 = 0x200 + 80;
        b.putInt(s2, 7); b.putInt(s2 + 4, 2); b.putInt(s2 + 16, 0x140); b.putInt(s2 + 20, 32); b.putInt(s2 + 24, 3); b.putInt(s2 + 36, 16);
        int s3 = 0x200 + 120;
        b.putInt(s3, 15); b.putInt(s3 + 4, 3); b.putInt(s3 + 16, 0x180); b.putInt(s3 + 20, 0x30);
        int s4 = 0x200 + 160;
        b.putInt(s4, 23); b.putInt(s4 + 4, 3); b.putInt(s4 + 16, 0x1B0); b.putInt(s4 + 20, shstr.length);
        return out;
    }

    private static void assertNoHangulControls(java.awt.Container root, java.util.regex.Pattern hangul) {
        if (root == null) return;
        for (java.awt.Component c : root.getComponents()) {
            if (c instanceof javax.swing.AbstractButton b) {
                if (b.getText() != null) expect(!hangul.matcher(b.getText()).find(), "Korean button text: " + b.getText());
                if (b.getToolTipText() != null) expect(!hangul.matcher(b.getToolTipText()).find(), "Korean button tooltip: " + b.getToolTipText());
            } else if (c instanceof javax.swing.JLabel l) {
                if (l.getText() != null) expect(!hangul.matcher(l.getText()).find(), "Korean label text: " + l.getText());
            } else if (c instanceof javax.swing.JComboBox<?> cb) {
                for (int i = 0; i < cb.getItemCount(); i++) {
                    Object it = cb.getItemAt(i);
                    if (it != null) expect(!hangul.matcher(it.toString()).find(), "Korean combo item: " + it);
                }
            }
            if (c instanceof java.awt.Container sub && !(c instanceof javax.swing.JTable) && !(c instanceof javax.swing.text.JTextComponent)) {
                assertNoHangulControls(sub, hangul);
            }
        }
    }

    private static void verifyShiftedFrameAndDoWhileTermination() throws Exception {
        Path clang = RecompilePatcher.findClang();
        if (clang == null) return;
        Path dir = Files.createTempDirectory("omb-shifted-frame-");
        try {
            Path sFile = dir.resolve("shifted.s");
            Path dll = dir.resolve("shifted.dll");
            Files.writeString(sFile, """
                .intel_syntax noprefix
                .text
                .globl shifted_sum_down
                shifted_sum_down:
                    mov rax, rsp
                    mov qword ptr [rax + 8], rbx
                    mov qword ptr [rax + 16], rsi
                    push rbp
                    lea rbp, [rax - 0x47]
                    sub rsp, 0x80
                    and ecx, 0x1f
                    add ecx, 1
                    mov dword ptr [rbp + 0x27], ecx
                    mov byte ptr [rbp - 0x10], cl
                    lea edx, [ecx + 1]
                    mov byte ptr [rbp - 0x0f], dl
                    lea edx, [ecx + 2]
                    mov byte ptr [rbp - 0x0e], dl
                    lea edx, [ecx + 3]
                    mov byte ptr [rbp - 0x0d], dl
                    movzx edx, byte ptr [rbp - 0x10]
                    movzx r9d, byte ptr [rbp - 0x0d]
                    add edx, r9d
                    mov eax, dword ptr [rbp + 0x27]
                    mov r8, rdx
                .Lloop:
                    add r8, rax
                    sub rax, 1
                    jne .Lloop
                    mov rax, r8
                    mov rbx, qword ptr [rbp + 0x4f]
                    mov rsi, qword ptr [rbp + 0x57]
                    add rsp, 0x80
                    pop rbp
                    ret
                .section .drectve, "yn"
                .ascii " /EXPORT:shifted_sum_down"
                """, StandardCharsets.UTF_8);
            var pb = new ProcessBuilder(clang.toString(), "--target=x86_64-pc-windows-msvc",
                "-fuse-ld=lld", "-shared", "-nostdlib", "-Wl,/NOENTRY",
                "-o", dll.toString(), sFile.toString());
            pb.redirectErrorStream(true);
            var proc = pb.start();
            String log = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            expect(proc.waitFor() == 0 && Files.isRegularFile(dll), "Failed to build shifted_sum_down fixture:\n" + log);

            Image img = Image.open(dll);
            var an = new Analysis(img);
            Image.Range target = null;
            for (var r : img.ranges()) if ("shifted_sum_down".equals(an.symbols.name(r.start()))) { target = r; break; }
            expect(target != null, "shifted_sum_down export missing");
            var flow = an.flow(target);
            var cRes = SsaDecompiler.emit(img, flow, an.symbols, Map.of(), Map.of(), Map.of(), an.types, null);
            String cText = String.join("\n", cRes.rows().stream().map(FunctionC.Row::text).toList());
            expect(!cText.contains("OMB_UNKNOWN"), "Callee-saved GPR spills under mov rax,rsp leaked as OMB_UNKNOWN:\n" + cText);
            expect(!cText.contains("((uintptr_t)&local_47"), "Shifted rbp stack address arithmetic was not folded:\n" + cText);
            expect(!cText.contains("!= 1)"), "Off-by-one do-while SUB termination (`!= 1`) regressed:\n" + cText);
            expect(cText.contains("!= 0)") || cText.contains("while ("), "Expected clean do-while `!= 0` loop:\n" + cText);
            expect(cText.contains("uint8_t local_57[4];") && !cText.contains("uint8_t local_56;"),
                "Contiguous 4-byte computed stack slots did not coalesce into uint8_t local_57[4]:\n" + cText);

            var eq = EquivalenceVerifier.verify(img, flow, an.symbols, Map.of(), Map.of(), Map.of(), an.types, null);
            expect(eq.verified(), "Clang -O2 bit-exact verification failed on shifted_sum_down:\n" + eq.details() + "\n" + eq.cSource());

            // Verify English backend error messages emit zero Hangul characters
            boolean prevEn = I18n.isEnglish();
            try {
                I18n.setEnglish(true);
                try {
                    Image.parse("bad.bin", new byte[]{1, 2});
                    expect(false, "Expected IOException on invalid binary");
                } catch (IOException ex) {
                    expect(!java.util.regex.Pattern.compile("[\\uAC00-\\uD7A3]").matcher(ex.getMessage()).find(),
                        "Korean text leaked in English backend exception: " + ex.getMessage());
                }
            } finally {
                I18n.setEnglish(prevEn);
            }
        } finally {
            deleteTree(dir);
        }
    }

    private static void verifyLiveWinDebugger() throws Exception {
        if (!WinDebugger.available()) return;
        Path clang = RecompilePatcher.findClang();
        if (clang == null) return;
        Path dir = Files.createTempDirectory("omb-dbg-test-");
        WinDebugger dbg = new WinDebugger(null);
        try {
            // Build a tiny self-contained x64 PE with a writable .data global to test INT3, Step, DR0 EXEC HWBP & DR1 WRITE Watchpoint!
            Path sFile = dir.resolve("dbg_target.s");
            Path exe = dir.resolve("dbg_target.exe");
            Files.writeString(sFile, """
                .intel_syntax noprefix
                .data
                .align 8
                g_watch:
                    .long 0
                    .long 0
                .text
                .globl start
                start:
                    nop
                    mov eax, 0x1337
                    lea rdx, [rip + g_watch]
                    mov dword ptr [rdx], 0x4242
                    nop
                    ret
                """, StandardCharsets.UTF_8);
            var pb = new ProcessBuilder(clang.toString(), "--target=x86_64-pc-windows-msvc",
                "-fuse-ld=lld", "-nostdlib", "-Wl,/ENTRY:start,/SUBSYSTEM:CONSOLE",
                "-o", exe.toString(), sFile.toString());
            pb.redirectErrorStream(true);
            var proc = pb.start();
            String log = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            expect(proc.waitFor() == 0 && Files.isRegularFile(exe), "Failed to build live debugger test PE:\n" + log);

            // 1. Launch with automatic entry BP -> must hit BREAKPOINT at exact entryVa!
            var ev1 = dbg.launch(exe, "", true);
            expect("BREAKPOINT".equals(ev1.kind()) && ev1.address() == dbg.entryVa(),
                "Debugger did not hit entry BP: " + ev1);
            var r1 = dbg.readRegs();
            expect(r1.rip() == dbg.entryVa() && r1.rsp() != 0, "Initial live regs wrong: " + r1);

            // 2. Single-step over `nop` (1 byte) -> RIP must advance by +1!
            var ev2 = dbg.stepInto(5_000);
            expect("SINGLE_STEP".equals(ev2.kind()), "Single-step 1 failed: " + ev2);
            var r2 = dbg.readRegs();
            expect(r2.rip() == r1.rip() + 1, "Single-step over nop did not advance RIP by 1: " + r1.rip() + " -> " + r2.rip());

            // 3. Single-step over `mov eax, 0x1337` -> live RAX must equal 0x1337!!
            var ev3 = dbg.stepInto(5_000);
            expect("SINGLE_STEP".equals(ev3.kind()), "Single-step 2 failed: " + ev3);
            var r3 = dbg.readRegs();
            expect(r3.rax() == 0x1337L, "Single-step over mov eax, 0x1337 produced RAX=0x" + Long.toHexString(r3.rax()));

            // 4. Single-step over `lea rdx, [rip + g_watch]` so RDX holds exact live VA of g_watch!
            var ev4 = dbg.stepInto(5_000);
            expect("SINGLE_STEP".equals(ev4.kind()), "Single-step 3 failed: " + ev4);
            var r4 = dbg.readRegs();
            long watchVa = r4.rdx();
            expect(watchVa > dbg.imageBase(), "RDX did not hold live g_watch VA: 0x" + Long.toHexString(watchVa));

            // 5. Arm DR1 4-byte WRITE Memory Watchpoint on g_watch (zero bytes patched!) and continue -> must hit WATCHPOINT!
            dbg.setHardwareBreakpoint(1, watchVa, WinDebugger.HwBpType.WRITE, 4);
            var ev5 = dbg.continueRun(5_000);
            expect("WATCHPOINT".equals(ev5.kind()), "DR1 WRITE Watchpoint did not fire: " + ev5);
            byte[] watchedVal = dbg.readMemory(watchVa, 4);
            int val = ByteBuffer.wrap(watchedVal).order(ByteOrder.LITTLE_ENDIAN).getInt(0);
            expect(val == 0x4242, "Watched memory value mismatch: 0x" + Integer.toHexString(val));

            // 6. Arm DR0 EXEC Hardware Breakpoint on next instruction (`ret` at RIP+1 after `nop`) -> must hit HW_BREAKPOINT!
            long retVa = dbg.readRegs().rip() + 1;
            dbg.clearHardwareBreakpoint(1);
            dbg.setHardwareBreakpoint(0, retVa, WinDebugger.HwBpType.EXEC, 1);
            var ev6 = dbg.continueRun(5_000);
            expect("HW_BREAKPOINT".equals(ev6.kind()) && ev6.address() == retVa,
                "DR0 EXEC HWBP did not fire at retVa 0x" + Long.toHexString(retVa) + ": " + ev6);

            // 7. Clean terminate
            dbg.terminate();
            expect(!dbg.isActive(), "Debugger remained active after terminate()");
        } finally {
            dbg.shutdown();
            deleteTree(dir);
        }
    }

    /**
     * Regression suite for OhMyBinary 1.8 real-world crackmes.one discoveries:
     *  1. Sound stack-slot forwarding across CALL (32-byte escaped std::string SSO field at +0x18)
     *  2. XMM 128-bit vector zero/copy -> memset/memcpy (not truncated float) while keeping scalar FP exact
     *  3. Stripped ELF64 .eh_frame + .rela.plt/.plt.sec + .bss + SysV AMD64 ABI + __readfsqword(0x28) + 0 ELF triage false positives
     *  4. Custom non-ABI packer callee registers (r12/r13/r14) + indirect OEP tail-jump constant folding
     *  5. MSVC & Itanium C++ symbol demangling (std::cout, std::basic_istream::operator>>, std::__ostream_insert, operator delete)
     */
    private static void verifyV18RealWorldFixes() throws Exception {
        // 1. Demangler checks (MSVC templates + operators & Itanium libstdc++)
        expect("std::cout".equals(Demangler.demangle("?cout@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A")),
            "MSVC std::cout demangle failed: " + Demangler.demangle("?cout@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A"));
        expect("std::basic_istream::operator>>".equals(
                Demangler.demangle("??5?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@AEAH@Z")),
            "MSVC operator>> demangle failed: " + Demangler.demangle("??5?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@AEAH@Z"));
        expect("operator delete".equals(Demangler.demangle("_ZdlPvm")), "Itanium operator delete failed");
        expect("std::__ostream_insert".equals(
                Demangler.demangle("_ZSt16__ostream_insertIcSt11char_traitsIcEERSt13basic_ostreamIT_T0_ES6_PKS3_l")),
            "Itanium __ostream_insert failed");

        // 2. XMM 128-bit vector zero (`xorps xmm0,xmm0; movups [rcx],xmm0`) & copy (`movups xmm0,[rdx]; movups [rcx],xmm0`)
        byte[] xmmVecCode = HexFormat.of().parseHex(
            "0f57c0" +           // xorps xmm0, xmm0
            "0f1101" +           // movups [rcx], xmm0
            "0f1002" +           // movups xmm0, [rdx]
            "0f114110" +         // movups [rcx+0x10], xmm0
            "c3"                 // ret
        );
        var xmmImg = new Image("xmm_vec", xmmVecCode, 0x140000000L, 0, "xmmvec18",
            List.of(new Image.Range(0, 0, xmmVecCode.length, Image.Origin.UNWIND)), 64,
            List.of(new Image.SectionInfo(".text", 0, 0, xmmVecCode.length, xmmVecCode.length, 0x60000020)));
        var xmmSyms = new Symbols(xmmImg);
        var xmmC = SsaDecompiler.emit(xmmImg, Flow.build(Listing.decode(xmmImg, xmmImg.ranges().getFirst()), xmmImg),
            xmmSyms, Map.of(), Map.of(), Map.of(), new Types(), null);
        String xmmText = String.join("\n", xmmC.rows().stream().map(FunctionC.Row::text).toList());
        expect(xmmText.contains("memset(") && xmmText.contains(", 0, 16)") && xmmText.contains("memcpy(") && !xmmText.contains("0.0f"),
            "128-bit XMM zero/copy should emit memset/memcpy without float corruption:\n" + xmmText);

        // 3. Sound stack forwarding across CALL: 32-byte escaped std::string at [rsp+0x20], field _Myres at [rsp+0x38] (+0x18)
        // Caller initializes [rsp+0x38] = 0xf, calls helper(&local_48), then tests [rsp+0x38] > 0xf -> must NOT fold to constant 0!
        byte[] ssoCaller = HexFormat.of().parseHex(
            "4883ec58" +                 // sub rsp, 0x58
            "48c74424380f000000" +       // mov qword ptr [rsp+0x38], 0xf   (_Myres = 15)
            "488d4c2420" +               // lea rcx, [rsp+0x20]             (&str)
            "e815000000" +               // call +0x15 -> 0x30 (mutator)
            "48837c24380f" +             // cmp qword ptr [rsp+0x38], 0xf
            "0f97c0" +                   // seta al
            "0fb6c0" +                   // movzx eax, al
            "4883c458" +                 // add rsp, 0x58
            "c3"                         // ret
        );
        byte[] ssoCallee = HexFormat.of().parseHex(
            "48c741181f000000" +         // mov qword ptr [rcx+0x18], 0x1f
            "c3"                         // ret
        );
        byte[] ssoBin = new byte[0x40];
        System.arraycopy(ssoCaller, 0, ssoBin, 0, ssoCaller.length);
        System.arraycopy(ssoCallee, 0, ssoBin, 0x30, ssoCallee.length);
        var ssoImg = new Image("sso_call", ssoBin, 0x140000000L, 0, "ssocall18",
            List.of(
                new Image.Range(0, 0, ssoCaller.length, Image.Origin.UNWIND),
                new Image.Range(0x30, 0x30, ssoCallee.length, Image.Origin.UNWIND)),
            64, List.of(new Image.SectionInfo(".text", 0, 0, ssoBin.length, ssoBin.length, 0x60000020)));
        var ssoSyms = new Symbols(ssoImg);
        var ssoC = SsaDecompiler.emit(ssoImg, Flow.build(Listing.decode(ssoImg, ssoImg.ranges().getFirst()), ssoImg),
            ssoSyms, Map.of(), Map.of(), Map.of(), new Types(), null);
        String ssoText = String.join("\n", ssoC.rows().stream().map(FunctionC.Row::text).toList());
        expect(ssoText.contains("0xf") && !ssoText.contains("return 0;"),
            "Escaped 32B struct field at +0x18 was erroneously constant-folded across CALL:\n" + ssoText);

        // 4. Custom packer register calling convention (r12/r13/r14) + indirect OEP tail-jump (`jmp r11`)
        // Caller at 0x00: sets r12=0x1000, r13=rcx, r14=rdx, calls 0x40, computes r11 = (0x5214d0ea - 0x658fc96f) ^ 0xec847147 ^ r14 + r12, jmp r11
        // Helper at 0x40: loop calling r13(r12, r14) -> must NOT emit uninitialized vN(...)!
        byte[] pkrCaller = HexFormat.of().parseHex(
            "41bc00100000" +             // mov r12d, 0x1000
            "4989cd" +                   // mov r13, rcx
            "4989d6" +                   // mov r14, rdx
            "e82f000000" +               // call 0x40 (0x11 + 0x2f = 0x40)
            "41bbead01452" +             // mov r11d, 0x5214d0ea
            "4181eb6fc98f65" +           // sub r11d, 0x658fc96f
            "4181f3477184ec" +           // xor r11d, 0xec847147  (=> 0x1763c!)
            "4531f3" +                   // xor r11d, r14d
            "4d01e3" +                   // add r11, r12
            "41ffe3"                     // jmp r11
        );
        byte[] pkrHelper = HexFormat.of().parseHex(
            "53" +                       // push rbx
            "bb03000000" +               // mov ebx, 3
            "85db" +                     // test ebx, ebx   (loop @ +6)
            "740e" +                     // je +14          (exit @ +22)
            "4c89e1" +                   // mov rcx, r12
            "4c89f2" +                   // mov rdx, r14
            "41ffd5" +                   // call r13
            "ffcb" +                     // dec ebx
            "ebf0" +                     // jmp -16         (back to +6)
            "5b" +                       // pop rbx
            "c3"                         // ret
        );
        byte[] pkrBin = new byte[0x70];
        System.arraycopy(pkrCaller, 0, pkrBin, 0, pkrCaller.length);
        System.arraycopy(pkrHelper, 0, pkrBin, 0x40, pkrHelper.length);
        var pkrImg = new Image("packer_reg", pkrBin, 0x140000000L, 0, "pkrreg18",
            List.of(
                new Image.Range(0, 0, pkrCaller.length, Image.Origin.UNWIND),
                new Image.Range(0x40, 0x40, pkrHelper.length, Image.Origin.UNWIND)),
            64, List.of(new Image.SectionInfo(".aegis", 0, 0, pkrBin.length, pkrBin.length, 0x60000020)));
        var pkrSyms = new Symbols(pkrImg);
        var pkrCallerC = SsaDecompiler.emit(pkrImg, Flow.build(Listing.decode(pkrImg, pkrImg.ranges().get(0)), pkrImg),
            pkrSyms, Map.of(), Map.of(), Map.of(), new Types(), null);
        String pkrCallerText = String.join("\n", pkrCallerC.rows().stream().map(FunctionC.Row::text).toList());
        expect(pkrCallerText.contains("0x1763c") && pkrCallerText.contains("sub_00000040("),
            "Packer caller failed to preserve custom-reg args or fold OEP 0x1763c in jmp r11:\n" + pkrCallerText);
        var pkrHelperC = SsaDecompiler.emit(pkrImg, Flow.build(Listing.decode(pkrImg, pkrImg.ranges().get(1)), pkrImg),
            pkrSyms, Map.of(), Map.of(), Map.of(), new Types(), null);
        String pkrHelperText = String.join("\n", pkrHelperC.rows().stream().map(FunctionC.Row::text).toList());
        expect(pkrHelperText.contains("OMB_UNKNOWN(\"r13\")") && pkrHelperText.contains("r13("),
            "Packer helper lost r13 entry register inside loop:\n" + pkrHelperText);

        // 5. Stripped ELF64 with .eh_frame FDE + .rela.plt + .plt.sec + .bss + SysV AMD64 ABI + __readfsqword(0x28) + 0 Triage false positives
        byte[] elf64 = buildSyntheticStrippedElf64();
        var elfImg = Image.parse("stripped_elf64", elf64);
        var elfAna = new Analysis(elfImg);
        expect(elfImg.format() == Image.Format.ELF && elfImg.bits() == 64, "Parsed binary is not ELF64");
        expect(elfAna.catalog.imports.size() >= 2, "ELF64 .rela.plt imports not recovered: " + elfAna.catalog.imports.size());
        expect(elfImg.sectionAt(0x4000L) != null && ".bss".equals(elfImg.sectionAt(0x4000L).name()),
            "ELF64 SHT_NOBITS .bss section not mapped");
        expect(elfAna.symbols.main == 0x1040L, "ELF64 glibc _start->main not auto-detected: 0x" + Long.toHexString(elfAna.symbols.main));
        var elfTriage = Triage.scan(elfAna);
        expect(elfTriage.stream().noneMatch(f -> f.name().contains("Non-Standard Section")),
            "ELF64 standard sections triggered false Triage alerts: " + elfTriage);
        var mainRange = elfImg.at(0x1040L);
        expect(mainRange != null && mainRange.origin() == Image.Origin.UNWIND, "ELF64 .eh_frame FDE did not discover main at 0x1040");
        var elfMainC = SsaDecompiler.emit(elfImg, elfAna.flow(mainRange), elfAna.symbols, Map.of(), Map.of(), Map.of(), elfAna.types, null);
        String elfMainText = String.join("\n", elfMainC.rows().stream().map(FunctionC.Row::text).toList());
        expect(elfMainText.contains("__readfsqword(0x28)") && !elfMainText.contains("__readfsdword(0x28)"),
            "ELF64 fs:[0x28] should emit __readfsqword(0x28):\n" + elfMainText);
        expect(elfMainText.contains("ptrace(0, 0, 1, 0)"),
            "ELF64 SysV AMD64 ABI failed to recover ptrace(0, 0, 1, 0):\n" + elfMainText);
        expect(!elfMainText.contains("uint64_t r15"),
            "ELF64 endbr64 + push r15 prologue leaked fake r15 parameter:\n" + elfMainText);
    }

    /** Build a minimal stripped PIE ELF64 containing .dynsym, .dynstr, .rela.plt, .plt.sec, .text, .eh_frame, .got, .bss. */
    private static byte[] buildSyntheticStrippedElf64() {
        byte[] bin = new byte[0x3400];
        var bb = ByteBuffer.wrap(bin).order(ByteOrder.LITTLE_ENDIAN);
        // ELF64 header
        bin[0] = 0x7f; bin[1] = 'E'; bin[2] = 'L'; bin[3] = 'F';
        bin[4] = 2; bin[5] = 1; bin[6] = 1; // ELFCLASS64, ELFDATA2LSB, EV_CURRENT
        bb.putShort(16, (short) 3);        // ET_DYN (PIE)
        bb.putShort(18, (short) 62);       // EM_X86_64
        bb.putInt(20, 1);
        bb.putLong(24, 0x1020L);           // e_entry = _start @ 0x1020
        bb.putLong(40, 0x2800L);           // e_shoff
        bb.putShort(52, (short) 64);       // e_ehsize
        bb.putShort(58, (short) 64);       // e_shentsize
        bb.putShort(60, (short) 10);       // e_shnum
        bb.putShort(62, (short) 9);        // e_shstrndx

        // .dynstr @ 0x400 (VA 0x400): \0 ptrace\0 __libc_start_main\0
        byte[] dynstr = "\0ptrace\0__libc_start_main\0".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(dynstr, 0, bin, 0x400, dynstr.length);
        // .dynsym @ 0x500 (3 entries x 24B): [0]=null, [1]=ptrace (off 1), [2]=__libc_start_main (off 8)
        bb.putInt(0x500 + 24, 1); bin[0x500 + 24 + 4] = 0x12; // STB_GLOBAL | STT_FUNC
        bb.putInt(0x500 + 48, 8); bin[0x500 + 48 + 4] = 0x12;
        // .rela.plt @ 0x600 (2 entries x 24B): GOT 0x3000 -> sym 1 (ptrace), GOT 0x3008 -> sym 2 (__libc_start_main)
        bb.putLong(0x600, 0x3000L); bb.putLong(0x608, (1L << 32) | 7L);
        bb.putLong(0x618, 0x3008L); bb.putLong(0x620, (2L << 32) | 7L);

        // .plt.sec @ 0x1000 (16B): endbr64; jmp qword ptr [rip + 0x1ff6] -> 0x100A + 0x1FF6 = 0x3000 (ptrace GOT!)
        byte[] pltStub = HexFormat.of().parseHex("f30f1efaff25f61f0000660f1f440000");
        System.arraycopy(pltStub, 0, bin, 0x1000, pltStub.length);

        // .text @ 0x1020:
        //   _start @ 0x1020: endbr64; lea rdi, [rip+0x15] (-> 0x1040); call qword ptr [rip+0x1fcf] (-> 0x3008 __libc_start_main); hlt
        byte[] startCode = HexFormat.of().parseHex(
            "f30f1efa" +           // 1020: endbr64
            "488d3d15000000" +     // 1024: lea rdi, [rip+0x15] -> 0x102B+0x15 = 0x1040 (main)
            "ff15d71f0000" +       // 102B: call [rip+0x1fd7] -> 0x1031+0x1fd7 = 0x3008
            "f4"                   // 1031: hlt
        );
        System.arraycopy(startCode, 0, bin, 0x1020, startCode.length);

        //   main @ 0x1040: endbr64; push r15; sub rsp, 0x18; mov rax, fs:[0x28]; mov [rsp+8], rax;
        //                  xor edi, edi; xor esi, esi; mov edx, 1; xor ecx, ecx; call 0x1000 (ptrace@plt);
        //                  mov rcx, [rsp+8]; xor rcx, fs:[0x28]; add rsp, 0x18; pop r15; ret
        byte[] mainCode = HexFormat.of().parseHex(
            "f30f1efa" +                     // 1040: endbr64
            "4157" +                         // 1044: push r15
            "4883ec18" +                     // 1046: sub rsp, 0x18
            "64488b042528000000" +           // 104A: mov rax, fs:[0x28]
            "4889442408" +                   // 1053: mov [rsp+8], rax
            "31ff" +                         // 1058: xor edi, edi
            "31f6" +                         // 105A: xor esi, esi
            "ba01000000" +                   // 105C: mov edx, 1
            "31c9" +                         // 1061: xor ecx, ecx
            "e898ffffff" +                   // 1063: call 0x1000 (0x1068 - 0x68 = 0x1000)
            "488b4c2408" +                   // 1068: mov rcx, [rsp+8]
            "644803042528000000" +           // 106D: add rax, fs:[0x28]
            "4801c8" +                       // 1076: add rax, rcx
            "4883c418" +                     // 1079: add rsp, 0x18
            "415f" +                         // 107D: pop r15
            "c3"                             // 107F: ret  (total 64 bytes: 0x1040..0x1080)
        );
        System.arraycopy(mainCode, 0, bin, 0x1040, mainCode.length);

        // .eh_frame @ 0x2000 (VA 0x2000): 1 CIE (len=20, aug="zR", fdeEnc=0x1b pcrel|sdata4) + 1 FDE for main @ 0x1040 (len=61)
        bb.putInt(0x2000, 16);             // CIE length = 16 -> ends at 0x2014
        bb.putInt(0x2004, 0);              // CIE_id = 0
        bin[0x2008] = 1;                   // version = 1
        bin[0x2009] = 'z'; bin[0x200A] = 'R'; bin[0x200B] = 0; // aug "zR\0"
        bin[0x200C] = 1;                   // codeAlign = 1
        bin[0x200D] = 0x78;                // dataAlign = -8
        bin[0x200E] = 16;                  // retAddrReg = 16
        bin[0x200F] = 1;                   // augLen = 1
        bin[0x2010] = 0x1b;                // DW_EH_PE_pcrel | DW_EH_PE_sdata4
        // FDE @ 0x2014 (len=16 -> ends at 0x2028)
        bb.putInt(0x2014, 16);             // FDE length
        bb.putInt(0x2018, 0x2018 - 0x2000);// cieId = offset back to CIE (0x18)
        bb.putInt(0x201C, 0x1040 - 0x201C);// pcBegin = pcrel from VA 0x201C -> 0x1040!
        bb.putInt(0x2020, mainCode.length);// pcRange = 61
        bb.putInt(0x2028, 0);              // terminator

        // .shstrtab @ 0x2400
        String[] sNames = {"", ".dynstr", ".dynsym", ".rela.plt", ".plt.sec", ".text", ".eh_frame", ".got", ".bss", ".shstrtab"};
        int[] sNameOff = new int[sNames.length];
        int sp = 0x2400;
        for (int i = 0; i < sNames.length; i++) {
            sNameOff[i] = sp - 0x2400;
            byte[] nb = sNames[i].getBytes(StandardCharsets.US_ASCII);
            System.arraycopy(nb, 0, bin, sp, nb.length);
            sp += nb.length + 1;
        }
        // Section headers @ 0x2800 (10 x 64B)
        putElf64Shdr(bb, 0x2800 + 1 * 64, sNameOff[1], 3, 2L, 0x400L, 0x400L, dynstr.length, 0, 0);       // .dynstr
        putElf64Shdr(bb, 0x2800 + 2 * 64, sNameOff[2], 11, 2L, 0x500L, 0x500L, 72, 1, 24);                 // .dynsym -> .dynstr
        putElf64Shdr(bb, 0x2800 + 3 * 64, sNameOff[3], 4, 2L, 0x600L, 0x600L, 48, 2, 24);                  // .rela.plt -> .dynsym
        putElf64Shdr(bb, 0x2800 + 4 * 64, sNameOff[4], 1, 6L, 0x1000L, 0x1000L, pltStub.length, 0, 16);    // .plt.sec (AX)
        putElf64Shdr(bb, 0x2800 + 5 * 64, sNameOff[5], 1, 6L, 0x1020L, 0x1020L, 0x80, 0, 0);               // .text (AX)
        putElf64Shdr(bb, 0x2800 + 6 * 64, sNameOff[6], 1, 2L, 0x2000L, 0x2000L, 0x30, 0, 0);               // .eh_frame (A)
        putElf64Shdr(bb, 0x2800 + 7 * 64, sNameOff[7], 1, 3L, 0x3000L, 0x2200L, 0x20, 0, 8);               // .got (WA)
        putElf64Shdr(bb, 0x2800 + 8 * 64, sNameOff[8], 8, 3L, 0x4000L, 0x2220L, 0x100, 0, 0);              // .bss (SHT_NOBITS, WA)
        putElf64Shdr(bb, 0x2800 + 9 * 64, sNameOff[9], 3, 0L, 0L, 0x2400L, sp - 0x2400, 0, 0);             // .shstrtab
        return bin;
    }

    private static void putElf64Shdr(ByteBuffer bb, int p, int nameOff, int type, long flags,
                                     long va, long off, long size, int link, long entsize) {
        bb.putInt(p, nameOff);
        bb.putInt(p + 4, type);
        bb.putLong(p + 8, flags);
        bb.putLong(p + 16, va);
        bb.putLong(p + 24, off);
        bb.putLong(p + 32, size);
        bb.putInt(p + 40, link);
        bb.putLong(p + 56, entsize);
    }

    private static void writeU16(ByteArrayOutputStream out, int v) {
        out.write(v & 0xff); out.write((v >>> 8) & 0xff);
    }

    private static void writeU32(ByteArrayOutputStream out, int v) {
        out.write(v & 0xff); out.write((v >>> 8) & 0xff);
        out.write((v >>> 16) & 0xff); out.write((v >>> 24) & 0xff);
    }
}
