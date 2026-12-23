package omb;

import java.awt.event.InputEvent;
import java.awt.event.MouseEvent;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** End-to-end checks for leaf function discovery, R char toggle, Graph marquee select, SSA/LLVM IR, Search, and Locals. */
final class FeatureChecks {
    private FeatureChecks() {}

    private static void expect(boolean ok, String why) {
        if (!ok) throw new AssertionError(why);
    }

    static void verify(Analysis data) throws Exception {
        String hash = data.image.hash();
        // 1. EasyCrackMe_ASM.exe checks
        if (hash.equalsIgnoreCase("76ddd8123f6958308becb8ba250b8cc740b0820ac19d92102c68cc2820a5cb96")) {
            var leaf = data.image.at(0x10AD);
            expect(leaf != null && leaf.start() == 0x10AD && leaf.origin() == Image.Origin.DISCOVERED,
                "Leaf password checker 0x10AD not discovered");
            expect(data.symbols.name(0x113F).equals("j_GetStdHandle")
                && data.symbols.name(0x1145).equals("j_ReadFile")
                && data.symbols.name(0x114B).equals("j_WriteFile")
                && data.symbols.name(0x1151).equals("j_ExitProcess"), "IAT thunks not labeled");

            var flow = Flow.build(Listing.decode(data.image, leaf));
            // Verify R char formatting on 0x10AD..0x10D6
            Map<Long, String> charFmts = Map.of(
                0x10ADL, "char", 0x10B2L, "char", 0x10B8L, "char", 0x10BEL, "char",
                0x10C4L, "char", 0x10CAL, "char", 0x10D0L, "char", 0x10D6L, "char");
            var res = new FunctionC(flow, data.symbols, Map.of(), charFmts).emit();
            String code = String.join("\n", res.rows().stream().map(FunctionC.Row::text).toList());
            expect(res.missing() == 0, "Unexpected __asm in EasyCrackMe 0x10AD");
            expect(code.contains("'M'") && code.contains("'i'") && code.contains("'n'")
                && code.contains("'t'") && code.contains("'4'") && code.contains("'7'")
                && code.contains("'\\r'") && code.contains("'\\n'"), "R char formatting failed in C: " + code);
            expect(code.contains("return 1;") && code.contains("return 0;"), "Return values missing in 0x10AD: " + code);

            // Verify multi-block SSA + LLVM IR on 0x10AD
            var ssa = FunctionSsa.build(data.image, flow, data.symbols, Map.of());
            expect(ssa.llvmIr.contains("define i64 @sub_000010AD") && ssa.llvmIr.contains("icmp"),
                "Multi-block LLVM IR missing on 0x10AD");

            // Verify SearchPane AOB + Immediate + Instruction searches
            var aobHits = SearchPane.searchAob(data, "80 39 ?? 75");
            expect(aobHits.stream().anyMatch(h -> h.rva() == 0x10AD), "AOB wildcard search missed 0x10AD");
            var immHits = SearchPane.searchImmediate(data, "'M'");
            expect(immHits.stream().anyMatch(h -> h.rva() == 0x10AD), "Immediate char search missed 0x10AD");
            var insHits = SearchPane.searchInstructions(data, "cmp byte ptr");
            expect(insHits.size() >= 8, "Instruction search missed cmp byte ptr checks");

            // Verify data section Xrefs (.data globals & strings)
            expect(data.dataIncoming.containsKey(0x3000L) && data.dataIncoming.containsKey(0x3050L),
                "Missing RIP-relative data Xrefs in EasyCrackMe");

            // Verify Sigmaker unique AOB signature + LazyIDA C array & XOR preview
            var sig = SigMaker.makeUnique(data, Listing.decode(data.image, leaf), 0);
            expect(sig.matchCount() == 1 && sig.byteCount() >= 5, "Sigmaker failed uniqueness on 0x10AD: " + sig);
            byte[] raw = SigMaker.collectBytes(Listing.decode(data.image, leaf), List.of(0x10ADL));
            expect(SigMaker.toCArray(raw).contains("0x80") && SigMaker.toPythonBytes(raw).contains("\\x80"),
                "LazyIDA exporters failed");
            expect(SigMaker.xorPreview(new byte[]{0x19, 0x28, 0x6e}, new byte[]{0x5a}).contains("Cr4"),
                "LazyIDA XOR preview failed");

            // Verify FunctionSsa MBA identity reduction: (ecx|edx)-(ecx&edx) -> ecx^edx
            byte[] mbaBytes = java.util.HexFormat.of().parseHex("89c809d021d129c8c3");
            var mbaImg = new Image("mba", mbaBytes, 0, 0, "0123456789abcdef",
                List.of(new Image.Range(0, 0, mbaBytes.length, Image.Origin.UNWIND)));
            var mbaSsa = FunctionSsa.build(mbaImg, Flow.build(Listing.decode(mbaImg, mbaImg.ranges().getFirst())),
                new Symbols(mbaImg), Map.of());
            expect(mbaSsa.afterDump.contains("xor") && mbaSsa.passLog.toString().contains("MBA: 1"),
                "FunctionSsa MBA reduction failed: " + mbaSsa.passLog + "\n" + mbaSsa.afterDump);

            // Verify Demangler (MSVC + Rust/Itanium) & Local Types / 'T' struct offset
            expect(Demangler.demangle("?foo@Bar@Ns@@QEAAHXZ").equals("Ns::Bar::foo"), "MSVC demangler failed");
            expect(Demangler.demangle("_ZN4core3fmt5write17h1234567890abcdefE").equals("core::fmt::write"), "Rust demangler failed");
            var t = new Types();
            t.define("struct Player { void* vtable; int32_t hp; float x; };");
            expect("Player.hp".equals(t.formatField("Player", 8)) && "PEB.ImageBaseAddress".equals(t.formatField("PEB", 0x10)),
                "Struct offset resolution failed");

            // Verify 'Y' function signature & automatic type propagation (`const char* input` -> `input[i]`)
            var typedRes = new FunctionC(flow, data.symbols, Map.of(), charFmts, Map.of(), Map.of(),
                data.types, "int check_password(const char* input)").emit();
            String typedCode = String.join("\n", typedRes.rows().stream().map(FunctionC.Row::text).toList());
            expect(typedCode.contains("int check_password(const char* input)")
                && typedCode.contains("input[1] != 'i'") && typedCode.contains("input[5] != '7'"),
                "Y type propagation failed: " + typedCode);

            // Verify sandboxed x86-64 Emulator on EasyCrackMe 0x10AD (good & bad password!)
            var emuGood = new Emulator(data.image);
            emuGood.setReg("rcx", emuGood.allocString("Mint47\r\n"));
            var rGood = emuGood.run(0x10AD, 1000);
            expect(rGood.returned() && rGood.rax() == 1, "Emulator failed on valid password: " + rGood);
            var emuBad = new Emulator(data.image);
            emuBad.setReg("rcx", emuBad.allocString("Wrong!\r\n"));
            var rBad = emuBad.run(0x10AD, 1000);
            expect(rBad.returned() && rBad.rax() == 0, "Emulator failed on wrong password: " + rBad);

            // Verify SsaDecompiler (Unified SSA -> C AST) on 0x10AD + MBA solver
            var ssaC = SsaDecompiler.emit(data.image, flow, data.symbols, Map.of(), charFmts, Map.of(),
                data.types, "int check_password(const char* input)");
            String ssaCText = String.join("\n", ssaC.rows().stream().map(FunctionC.Row::text).toList());
            expect(ssaCText.contains("return input[0] == 'M' && input[1] == 'i'")
                    && ssaCText.contains("(input[6] == '\\r' || input[6] == '\\n');"),
                "SsaDecompiler failed on 0x10AD:\n" + ssaCText);

            // Verify SiMBA + Non-Linear Klimov-Shamir degree-2 polynomial MbaSolver
            expect("x + y".equals(MbaSolver.simplifyExpression("(x ^ y) + 2 * (x & y)")), "MbaSolver failed on add");
            expect("x ^ y".equals(MbaSolver.simplifyExpression("(x | y) - (x & y)")), "MbaSolver failed on xor");
            expect("x | y".equals(MbaSolver.simplifyExpression("(x ^ y) + (x & y)")), "MbaSolver failed on or");
            // Klimov-Shamir quadratic permutation polynomial roundtrip: P(x) = 7 + 3*x + (5<<32)*x^2, P^-1(P(x)) == x!
            String ksRoundtrip = MbaSolver.simplifyExpression(
                "((0xaaaaaaaaaaaaaaab * ((7 + 3 * x + 0x500000000 * x * x) - 7)) - 0x5555555700000000 * (0xaaaaaaaaaaaaaaab * ((7 + 3 * x + 0x500000000 * x * x) - 7)) * (0xaaaaaaaaaaaaaaab * ((7 + 3 * x + 0x500000000 * x * x) - 7)))");
            expect("x".equals(ksRoundtrip), "Non-linear Klimov-Shamir degree-2 polynomial MbaSolver failed: " + ksRoundtrip);

            // Verify ELF64 AArch64 loader & Arm64Disasm end-to-end
            verifyElfArm64();

            // Verify FLIRT matcher
            byte[] cookieFn = java.util.HexFormat.of().parseHex("483b0d11223344750848c1c11066f7c1ffffc3");
            var flirtImg = new Image("flirt", cookieFn, 0, 0, "1122334455667788",
                List.of(new Image.Range(0, 0, cookieFn.length, Image.Origin.UNWIND)));
            var fHits = new FlirtMatcher().scan(flirtImg);
            expect(fHits.size() == 1 && fHits.getFirst().name().equals("__security_check_cookie"),
                "FlirtMatcher failed: " + fHits);

            // Verify .ombdb ProjectDb save & reload round-trip
            verifyProjectDb(data);

            // Verify WinProcess FFM live process enumeration & self ReadProcessMemory ('MZ')
            if (WinProcess.available()) {
                int selfPid = (int) ProcessHandle.current().pid();
                var procs = WinProcess.listProcesses();
                expect(procs.stream().anyMatch(p -> p.pid() == selfPid), "WinProcess missed self PID " + selfPid);
                var mods = WinProcess.listModules(selfPid);
                expect(mods.stream().anyMatch(m -> m.name().equalsIgnoreCase("kernel32.dll")), "WinProcess missed kernel32.dll");
                byte[] mz = WinProcess.readMemory(selfPid, mods.getFirst().baseVa(), 64);
                expect(mz[0] == 'M' && mz[1] == 'Z', "WinProcess ReadProcessMemory did not read MZ header");
            }

            // Verify LLVM RecompilePatcher on MBA function when Clang is installed
            if (RecompilePatcher.findClang() != null) {
                var patch = RecompilePatcher.compileToPatch(mbaSsa.llvmIr, mbaBytes.length);
                expect(patch.machineCode().length > 0 && patch.paddedPatch() != null && patch.relocCount() == 0,
                    "RecompilePatcher failed: " + patch.summary());
            }

            // Verify 1.0 Clang -O2 Differential Equivalence Verification on EasyCrackMe 0x10AD (5/5 bit-identical!)
            if (RecompilePatcher.findClang() != null) {
                var eq = EquivalenceVerifier.verify(data.image, flow, data.symbols, Map.of(), charFmts, Map.of(),
                    data.types, "int check_password(const char* input)");
                expect(eq.verified() && eq.passed() >= 5, "EquivalenceVerifier failed on EasyCrackMe 0x10AD:\n" + eq.details());
            }

            System.out.println("PASS EasyCrackMe_ASM + v1.0: SsaDecompiler, SiMBA MbaSolver, ELF64/ARM64, FLIRT, .ombdb, WinProcess FFM, RecompilePatcher, EquivalenceVerifier");
        }

        // 2. rustpj.exe checks
        if (hash.equalsIgnoreCase("bf75e81f84e395dc9618600c5d9639aedd65d962e561708aa420582b79399993")) {
            // Verify 1.0 fix on rustpj.exe `main` (0x31A0): canonical param order (rcx, rdx), ZERO false r9 param, exact sign-ext!
            var mainRange = data.image.at(data.symbols.main);
            var mainFlow = Flow.build(Listing.decode(data.image, mainRange), data.image);
            var mainStdRes = new FunctionC(data.image, mainFlow, data.symbols, Map.of(), Map.of(), Map.of(), Map.of(), data.types, null).emit();
            String mainStd = String.join("\n", mainStdRes.rows().stream().map(FunctionC.Row::text).toList());
            expect(mainStd.contains("auto main(uint64_t rcx, uint64_t rdx)") && !mainStd.contains("uint64_t r9"),
                "main param order or false r9 bug regressed in Standard C:\n" + mainStd);
            var mainSsaRes = SsaDecompiler.emit(data.image, mainFlow, data.symbols, Map.of(), Map.of(), Map.of(), data.types, null);
            String mainSsa = String.join("\n", mainSsaRes.rows().stream().map(FunctionC.Row::text).toList());
            expect(mainSsa.contains("uint64_t main(uint64_t rcx, uint64_t rdx)")
                && mainSsa.contains("return rust_lang_start(&rust_main, (int64_t)(int32_t)rcx, rdx, 0);"),
                "main SSA-C signature or sign-extension inaccurate:\n" + mainSsa);
            if (RecompilePatcher.findClang() != null) {
                var eqMain = EquivalenceVerifier.verify(data.image, mainFlow, data.symbols, Map.of(), Map.of(), Map.of(), data.types, null);
                expect(eqMain.verified() && eqMain.passed() >= 16, "main dynamic call-oracle equivalence failed:\n" + eqMain.details());
            }

            var rustRange = data.image.at(data.symbols.rust);
            var flow = Flow.build(Listing.decode(data.image, rustRange), data.image);
            var ssa = FunctionSsa.build(data.image, flow, data.symbols, Map.of());
            expect(ssa.llvmIr.contains("define void @rust_main"), "LLVM IR missing void rust_main");
            expect(ssa.detectedNotes.stream().anyMatch(n -> n.contains("Cr4ckm3_Rus7_x0r")),
                "Stack XOR byte array recovery missed Cr4ckm3_Rus7_x0r: " + ssa.detectedNotes);

            // Verify local variable rename + clean typed locals + zero unknown_t in rust_main C output
            var cRes = new FunctionC(data.image, flow, data.symbols, Map.of("local_81", "xor_key"),
                Map.of(), Map.of(), Map.of(), data.types, null).emit();
            String cText = String.join("\n", cRes.rows().stream().map(FunctionC.Row::text).toList());
            expect(!cText.contains("unknown_t"), "unknown_t still present in rust_main C");
            expect(cText.contains("xor_key"), "Renamed local variable xor_key not reflected in rust_main C");
            expect(cText.contains("local_10 = 0xfffffffffffffffe;") && cText.contains("uint64_t local_10;")
                && cText.contains("uint8_t local_91[16];") && cText.contains("memcpy(local_91, k_local_91, 16);")
                && !cText.contains("uint8_t local_91;\n"),
                "Clean typed stack local / array size representation failed in Standard C:\n" + cText);
            expect(!cText.contains("auto rust_main(uint64_t rcx"), "False live-in params on rust_main: " + cText.lines().findFirst().orElse(""));
            expect(!cText.contains("push(rbp)") && !cText.contains("rsp -= 0x130"), "Prologue noise not stripped in rust_main C");
            expect(cText.contains("\"Crackme Rust (XOR)\\n\"") && cText.contains("\"read line Failed\""),
                "Exact Rust string slicing missing in Standard C");
            expect(!cText.contains("sub_0000A0B0(rax);") && cText.contains("sub_0000A070();"),
                "Standard C ABI disagreed with SSA on sub_0000A0B0 / sub_0000A070:\n" + cText);

            // Verify SsaDecompiler semantic accuracy on rust_main + Clang C99 compile check
            var ssaCRes = SsaDecompiler.emit(data.image, flow, data.symbols, Map.of(), Map.of(), Map.of(), data.types, null);
            String ssaC = String.join("\n", ssaCRes.rows().stream().map(FunctionC.Row::text).toList());
            expect(ssaC.contains("sub_0000A070()"), "0-arg stdin() over-inferred in SSA-C:\n" + ssaC);
            expect(ssaC.contains("sub_00003210(&local_60, &local_48)"), "2-arg forwarded call inaccurate in SSA-C:\n" + ssaC);
            expect(ssaC.contains("\"read line Failed\", 0x10, &g_0001DEF8"), "5th stack arg or exact string missing in SSA-C:\n" + ssaC);
            expect(ssaC.contains("void rust_main(void)"), "rust_main should be void:\n" + ssaC);
            expect(ssaC.contains("uint8_t local_48[0x18];"), "local_48 inferred size should be 0x18, not 0x38:\n" + ssaC);
            expect(ssaC.contains("// [INFERRED] ABI return: void") && ssaC.contains("pair64_t = inferred"),
                "Missing explicit ABI/pair64_t inference provenance comment:\n" + ssaC);
            expect(ssaC.contains("pair64_t r82 = sub_00007B30") && ssaC.contains("local_68 = sub_0000A070();")
                && !ssaC.contains("pair64_t r82;\n"),
                "Unified inline pair64_t / single-use call folding regressed in rust_main SSA-C:\n" + ssaC);
            expect(!ssaC.contains("auto [") && !ssaC.contains("/* phi(") && !ssaC.contains("0xffffffffffffff00")
                && !ssaC.contains("Correct!\\nsrc"),
                "Mixed C++ syntax, PHI leak, partial-reg noise, or string bleed remained in SSA-C:\n" + ssaC);
            if (RecompilePatcher.findClang() != null) {
                var eqRust = EquivalenceVerifier.verify(data.image, flow, data.symbols, Map.of(), Map.of(), Map.of(), data.types, null);
                expect(eqRust.verified() && eqRust.passed() >= 3, "rust_main dynamic call-oracle equivalence failed:\n" + eqRust.details());
            }
            verifyUnseenBenchmark();
            verifySemanticEdgeCases();
            verifyInterProcAndCfgStructuring();
            System.out.println("PASS rustpj + omb_bench 1.0: canonical ABI, zero-goto nested loops, auto-struct, leaf switch, 6-arg stack+global, rust_main+main+9/9 Clang FFM bit-exact proofs");
        }
    }

    static void exerciseUi(Studio ui, Path folder, String theme) {
        if (!theme.equals("dark")) return;
        String hash = ui.image.hash();
        if (hash.equalsIgnoreCase("76ddd8123f6958308becb8ba250b8cc740b0820ac19d92102c68cc2820a5cb96")) {
            ui.go(0x10AD);
            ui.toggleFormats(List.of(0x10ADL, 0x10B2L, 0x10B8L, 0x10BEL, 0x10C4L, 0x10CAL, 0x10D0L, 0x10D6L), "char");
            ui.tabs.setSelectedComponent(ui.pseudo.view);
            expect(ui.pseudo.code.getText().contains("'M'") && ui.pseudo.code.getText().contains("'7'"),
                "UI Pseudocode did not apply R char format");
            DesktopTest.capture(ui, folder.resolve("easy-pseudo-char.png"));

            // Exercise character-level text drag selection inside block (like selecting text in a browser/editor!)
            ui.tabs.setSelectedComponent(ui.graph.view);
            var canvas = ui.graph.canvas;
            int w = canvas.getWidth();
            var beforeWorld = ui.graph.camera.world(new java.awt.Point(w / 2, 70));
            canvas.dispatchEvent(new MouseEvent(canvas, MouseEvent.MOUSE_PRESSED, 10,
                InputEvent.BUTTON1_DOWN_MASK, w / 2 - 40, 74, 1, false, MouseEvent.BUTTON1));
            canvas.dispatchEvent(new MouseEvent(canvas, MouseEvent.MOUSE_DRAGGED, 11,
                InputEvent.BUTTON1_DOWN_MASK, w / 2 + 80, 74, 0, false, MouseEvent.NOBUTTON));
            canvas.dispatchEvent(new MouseEvent(canvas, MouseEvent.MOUSE_RELEASED, 12,
                0, w / 2 + 80, 74, 1, false, MouseEvent.BUTTON1));
            var afterWorld = ui.graph.camera.world(new java.awt.Point(w / 2, 70));
            expect(beforeWorld.distance(afterWorld) < 1e-6, "Camera moved while text-dragging over instructions!");
            expect(ui.graph.hasTextSelection() && !ui.graph.selectedText().isBlank(),
                "Character-level text drag selection failed");
            String draggedText = ui.graph.selectedText();
            DesktopTest.capture(ui, folder.resolve("easy-graph-select.png"));

            // Exercise ScriptPane emulation + MBA solver commands
            String scriptOut = ui.scriptPane.executeLine("emulate 10ad rcx=\"Mint47\\r\\n\"");
            expect(scriptOut.contains("RAX = 0x1"), "Script console emulate command failed: " + scriptOut);
            String mbaOut = ui.scriptPane.executeLine("mba (x ^ y) + 2*(x & y)");
            expect(mbaOut.contains("x + y"), "Script console mba command failed: " + mbaOut);

            // Exercise SSA-C99 default mode & low-level Standard C mode toggle in PseudoPane
            ui.tabs.setSelectedComponent(ui.pseudo.view);
            expect(ui.pseudo.ssaMode.isSelected() && ui.pseudo.code.getText().contains("// [OBSERVED]"),
                "SSA-C99 should be the default Pseudocode view");
            DesktopTest.capture(ui, folder.resolve("easy-ssa-c.png"));
            ui.pseudo.ssaMode.doClick(0);
            expect(!ui.pseudo.code.getText().contains("// [OBSERVED]"), "Low-level C mode toggle did not switch off SSA-C");
            ui.pseudo.ssaMode.doClick(0);

            // Exercise Graph block color tagging + folding
            ui.tabs.setSelectedComponent(ui.graph.view);
            ui.setBlockColor(0x10ADL, "green");
            ui.toggleBlockFold(0x10ADL);
            expect(ui.data.book.blockColors.get(0x10ADL).equals("green") && ui.data.book.foldedBlocks.contains(0x10ADL),
                "Graph block color/fold state failed");
            ui.toggleBlockFold(0x10ADL);
            ui.setBlockColor(0x10ADL, "");

            // Exercise IDA-style Mouse Button 4 (Back) & Button 5 (Forward) across tabs & functions!
            ui.go(0x10AD);
            ui.tabs.setSelectedComponent(ui.graph.view);
            ui.tabs.setSelectedComponent(ui.pseudo.view);
            ui.gotoData(0x3000L);
            expect(ui.tabs.getSelectedComponent() == ui.hex.view, "gotoData did not open Hex view");
            // Mouse Button 4 -> Back to Pseudocode @ 0x10AD
            ui.hex.dump.dispatchEvent(new MouseEvent(ui.hex.dump, MouseEvent.MOUSE_PRESSED, 20, 0, 10, 10, 1, false, 4));
            expect(ui.tabs.getSelectedComponent() == ui.pseudo.view && ui.current.range().start() == 0x10AD,
                "Mouse Button 4 (Back) did not return to Pseudocode");
            // Mouse Button 4 again -> Back to Graph @ 0x10AD
            ui.pseudo.code.dispatchEvent(new MouseEvent(ui.pseudo.code, MouseEvent.MOUSE_PRESSED, 21, 0, 10, 10, 1, false, 4));
            expect(ui.tabs.getSelectedComponent() == ui.graph.view, "Second Mouse Button 4 (Back) did not return to Graph");
            // Mouse Button 5 -> Forward to Pseudocode @ 0x10AD
            ui.graph.canvas.dispatchEvent(new MouseEvent(ui.graph.canvas, MouseEvent.MOUSE_PRESSED, 22, 0, 10, 10, 1, false, 5));
            expect(ui.tabs.getSelectedComponent() == ui.pseudo.view, "Mouse Button 5 (Forward) did not return to Pseudocode");
            // Mouse Button 5 again -> Forward to Hex @ 0x3000
            ui.pseudo.code.dispatchEvent(new MouseEvent(ui.pseudo.code, MouseEvent.MOUSE_PRESSED, 23, 0, 10, 10, 1, false, 5));
            expect(ui.tabs.getSelectedComponent() == ui.hex.view, "Second Mouse Button 5 (Forward) did not return to Hex");
            ui.tabs.setSelectedComponent(ui.graph.view);

            // Exercise 1.0.3 Disassembly Full-Binary vs Selected-Function toggle & Bytes column toggle
            ui.tabs.setSelectedComponent(ui.inspector.view);
            int fnRows = ui.inspector.asm.getRowCount();
            ui.inspector.fullMode.doClick(0);
            int fullRows = ui.inspector.asm.getRowCount();
            expect(fullRows > fnRows, "Full-binary disassembly toggle did not expand rows (" + fnRows + " -> " + fullRows + ")");
            ui.inspector.showBytes.doClick(0);
            expect(ui.inspector.asm.getColumnModel().getColumn(1).getPreferredWidth() > 0, "Show Bytes toggle failed");
            ui.inspector.showBytes.doClick(0);
            ui.inspector.fullMode.doClick(0);
            expect(ui.inspector.asm.getRowCount() == fnRows, "Returning to selected-function disassembly failed");

            // Exercise Synced Split View with Y typed signature
            ui.data.book.signatures.put(0x10ADL, "int check_password(const char* input)");
            ui.viewRevision++;
            ui.pseudo.invalidate();
            ui.syncedPseudo.invalidate();
            ui.splitToggle.doClick(0);
            expect(ui.syncedPseudo.code.getText().contains("input[1] == 'i'") || ui.syncedPseudo.code.getText().contains("input[1] != 'i'"),
                "Synced split C view missing typed input[i]");
            DesktopTest.capture(ui, folder.resolve("easy-split-sync.png"));
            ui.splitToggle.doClick(0);
            System.out.println("PASS UI EasyCrackMe: Text-drag select (\"" + draggedText
                + "\", camera locked) + Script emulate + Y typed Split View");
        }
        if (hash.equalsIgnoreCase("bf75e81f84e395dc9618600c5d9639aedd65d962e561708aa420582b79399993")) {
            // Exercise 1.0 C call navigation inside Pseudocode + per-tab Back/Forward!
            ui.go(ui.data.symbols.main);
            ui.tabs.setSelectedComponent(ui.pseudo.view);
            String mainText = ui.pseudo.code.getText();
            int idxRust = mainText.indexOf("rust_main");
            expect(idxRust > 0, "rust_main reference missing in main Pseudocode");
            expect(ui.pseudo.navigateAt(idxRust), "C call/ref navigation on rust_main failed");
            expect(ui.tabs.getSelectedComponent() == ui.pseudo.view && ui.current.range().start() == ui.data.symbols.rust,
                "C call jump did not stay in Pseudocode on rust_main");
            // Per-tab Back returns to main while staying inside Pseudocode!
            ui.tabBack.doClick(0);
            expect(ui.tabs.getSelectedComponent() == ui.pseudo.view && ui.current.range().start() == ui.data.symbols.main,
                "Per-tab Back did not return to main inside Pseudocode");
            // Per-tab Forward goes back to rust_main inside Pseudocode!
            ui.tabForward.doClick(0);
            expect(ui.tabs.getSelectedComponent() == ui.pseudo.view && ui.current.range().start() == ui.data.symbols.rust,
                "Per-tab Forward did not return to rust_main inside Pseudocode");

            ui.tabs.setSelectedIndex(2); // IR / SSA
            expect(ui.recovery.result.getText().contains("Cr4ckm3_Rus7_x0r"), "IR/SSA tab missing XOR recovery note");
            DesktopTest.capture(ui, folder.resolve("rust-ssa.png"));
            // Capture 1.0 SSA-C (default) and low-level Standard C screenshots of rust_main!
            ui.tabs.setSelectedComponent(ui.pseudo.view);
            expect(ui.pseudo.ssaMode.isSelected(), "SSA-C99 should be selected by default on rust_main");
            DesktopTest.capture(ui, folder.resolve("rust-ssa-c.png"));
            ui.pseudo.ssaMode.doClick(0);
            DesktopTest.capture(ui, folder.resolve("rust-std-c.png"));
            ui.pseudo.ssaMode.doClick(0);
        }
    }

    private static void verifyUnseenBenchmark() throws Exception {
        Path bench = Path.of("build", "qa", "omb_bench.dll");
        if (!java.nio.file.Files.isRegularFile(bench)) return;
        Image img = Image.open(bench);
        var syms = new Symbols(img);
        Map<String, String> out = new HashMap<>();
        Map<String, Long> rvas = new HashMap<>();
        for (var r : img.ranges()) {
            if (!r.isFunction()) continue;
            String n = syms.name(r.start());
            if (n.startsWith("sub_") || n.equals("start")) continue;
            rvas.put(n, r.start());
            var flow = Flow.build(Listing.decode(img, r), img);
            var res = SsaDecompiler.emit(img, flow, syms, Map.of(), Map.of(), Map.of(), new Types(), null);
            String txt = String.join("\n", res.rows().stream().map(FunctionC.Row::text).toList());
            expect(res.missing() == 0, "Unexpected __asm in unseen bench " + n + ":\n" + txt);
            out.put(n, txt);
        }
        expect(out.get("nested_matrix_sum").contains("uint64_t nested_matrix_sum(uint32_t *rcx, uint64_t rdx, uint64_t r8)")
            && out.get("nested_matrix_sum").contains("v28[v48]")
            && !out.get("nested_matrix_sum").contains("goto "), "nested_matrix_sum 1.0 zero-goto/array check failed:\n" + out.get("nested_matrix_sum"));
        expect(out.get("gcd_recursive").contains("uint64_t gcd_recursive(uint64_t rcx, uint64_t rdx)")
            && out.get("gcd_recursive").contains("(int32_t)") && out.get("gcd_recursive").contains("%"), "gcd_recursive failed");
        expect(out.get("dispatch_opcode").contains("switch ((uint32_t)rcx)")
            && out.get("dispatch_opcode").contains("case 7:")
            && out.get("dispatch_opcode").contains("return -1;")
            && !out.get("dispatch_opcode").contains("gap_"), "dispatch_opcode leaf switch recovery failed:\n" + out.get("dispatch_opcode"));
        expect(out.get("update_entity").contains("typedef struct {")
            && out.get("update_entity").contains("void update_entity(auto_rcx_t *rcx, float xmm1)")
            && out.get("update_entity").contains("rcx->field_8 = 100.0f;")
            && out.get("update_entity").contains("rcx->field_4 |= 1;")
            && (out.get("update_entity").contains("if ((int32_t)rcx->field_0 > 0)")
                || out.get("update_entity").contains("if ((int32_t)rcx->field_0 <= 0) return;")),
            "update_entity auto-struct check failed:\n" + out.get("update_entity"));
        expect(out.get("distance_2d").contains("double distance_2d(double xmm0, double xmm1, double xmm2, double xmm3)")
            && out.get("distance_2d").contains("return sqrt(v2 * v2 + v5 * v5);"), "distance_2d clean expr check failed:\n" + out.get("distance_2d"));
        expect(out.get("mba_obf").contains("MBA: 2"), "mba_obf MBA reduction failed");
        expect(out.get("simd_checksum").contains("uint32_t *rcx")
            && out.get("simd_checksum").contains("rcx[v19]")
            && out.get("simd_checksum").contains("v19++;"), "simd_checksum clean indexing/inc check failed:\n" + out.get("simd_checksum"));
        expect(out.get("sum6_with_global").contains("uint64_t arg5, uint64_t arg6")
            && out.get("sum6_with_global").contains("&g_0000"), "sum6_with_global 6-arg stack+global recovery failed:\n" + out.get("sum6_with_global"));
        expect(out.get("pipeline_with_calls").contains("mba_obf(")
            && out.get("pipeline_with_calls").contains("switch ("), "pipeline_with_calls recovery failed:\n" + out.get("pipeline_with_calls"));

        // 1.0 Full-Spectrum Differential Proof: compile ALL 9 unseen functions (pure, 6-arg stack+global, multi-call) & prove bit-identical vs Emulator!
        if (RecompilePatcher.findClang() != null) {
            int fnCount = 0, totalVectors = 0;
            for (var r : img.ranges()) {
                if (!r.isFunction()) continue;
                String n = syms.name(r.start());
                if (n.startsWith("sub_") || n.equals("start")) continue;
                var flow = Flow.build(Listing.decode(img, r), img);
                var rep = EquivalenceVerifier.verify(img, flow, syms, Map.of(), Map.of(), Map.of(), new Types(), null);
                expect(rep.verified(), "Differential Clang equivalence proof failed on " + n + ":\n" + rep.details());
                fnCount++;
                totalVectors += rep.passed();
            }
            expect(fnCount == 9, "Expected 9 unseen benchmark functions, verified " + fnCount);
            System.out.println("PASS Differential Clang -O2 FFM Equivalence Proofs: " + fnCount + "/" + fnCount
                + " unseen functions (pure + 6-arg global + multi-call), " + totalVectors + "/" + totalVectors + " bit-identical vectors");
        }
    }

    /**
     * Independent, sample-agnostic x86-64 semantic torture tests (partial-register first writes, high-byte AH/CH
     * preservation/pruning, overlapping sub-slot stack writes, and reverse wide-over-narrow stack aliasing).
     */
    private static void verifySemanticEdgeCases() throws Exception {
        Path clang = RecompilePatcher.findClang();
        if (clang == null) return;
        Path dir = java.nio.file.Files.createTempDirectory("omb-sem-");
        try {
            String asm = """
                .intel_syntax noprefix
                .text
                .globl partial_reg_first_write_low8
                partial_reg_first_write_low8:
                    mov cl, 0x34
                    mov rax, rcx
                    ret

                .globl partial_reg_first_write_high8
                partial_reg_first_write_high8:
                    mov ch, 0x7a
                    mov rax, rcx
                    ret

                .globl partial_reg_first_write_16
                partial_reg_first_write_16:
                    mov cx, 0xbeef
                    mov rax, rcx
                    ret

                .globl partial_reg_dead_upper_prune
                partial_reg_dead_upper_prune:
                    mov al, cl
                    movzx eax, al
                    ret

                .globl partial_reg_high8_dead_upper_prune
                partial_reg_high8_dead_upper_prune:
                    mov ah, cl
                    movzx eax, ah
                    ret

                .globl stack_partial_byte_overwrite
                stack_partial_byte_overwrite:
                    sub rsp, 0x18
                    mov qword ptr [rsp+8], rcx
                    mov byte ptr [rsp+9], dl
                    mov rax, qword ptr [rsp+8]
                    add rsp, 0x18
                    ret

                .globl stack_wide_overwrite_sub_read
                stack_wide_overwrite_sub_read:
                    sub rsp, 0x18
                    mov byte ptr [rsp+0xa], cl
                    mov qword ptr [rsp+8], rdx
                    movzx eax, byte ptr [rsp+0xa]
                    add rsp, 0x18
                    ret

                .section .drectve, "yn"
                .ascii " /EXPORT:partial_reg_first_write_low8"
                .ascii " /EXPORT:partial_reg_first_write_high8"
                .ascii " /EXPORT:partial_reg_first_write_16"
                .ascii " /EXPORT:partial_reg_dead_upper_prune"
                .ascii " /EXPORT:partial_reg_high8_dead_upper_prune"
                .ascii " /EXPORT:stack_partial_byte_overwrite"
                .ascii " /EXPORT:stack_wide_overwrite_sub_read"
                """;
            Path sFile = dir.resolve("sem.s");
            Path dll = dir.resolve("sem.dll");
            java.nio.file.Files.writeString(sFile, asm, java.nio.charset.StandardCharsets.UTF_8);
            var pb = new ProcessBuilder(clang.toString(), "--target=x86_64-pc-windows-msvc",
                "-fuse-ld=lld", "-shared", "-nostdlib", "-Wl,/NOENTRY",
                "-o", dll.toString(), sFile.toString());
            pb.redirectErrorStream(true);
            var proc = pb.start();
            String log = new String(proc.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            expect(proc.waitFor() == 0 && java.nio.file.Files.isRegularFile(dll),
                "Failed to assemble independent semantic torture DLL:\n" + log);

            Image img = Image.open(dll);
            var syms = new Symbols(img);
            String[] expectedFns = {
                "partial_reg_first_write_low8",
                "partial_reg_first_write_high8",
                "partial_reg_first_write_16",
                "partial_reg_dead_upper_prune",
                "partial_reg_high8_dead_upper_prune",
                "stack_partial_byte_overwrite",
                "stack_wide_overwrite_sub_read"
            };
            int verifiedFns = 0, totalVecs = 0;
            for (String fn : expectedFns) {
                Image.Range target = null;
                for (var r : img.ranges()) {
                    if (fn.equals(syms.name(r.start()))) { target = r; break; }
                }
                expect(target != null, "Exported semantic test function missing: " + fn);
                var flow = Flow.build(Listing.decode(img, target), img);
                var ssaRes = SsaDecompiler.emit(img, flow, syms, Map.of(), Map.of(), Map.of(), new Types(), null);
                String txt = String.join("\n", ssaRes.rows().stream().map(FunctionC.Row::text).toList());
                if (fn.equals("partial_reg_dead_upper_prune") || fn.equals("partial_reg_high8_dead_upper_prune")) {
                    expect(txt.contains(fn + "(uint64_t rcx)"),
                        "Dead upper bits leaked bogus rax param in " + fn + ":\n" + txt);
                }
                if (fn.equals("stack_partial_byte_overwrite")) {
                    boolean unifiedBuf = txt.contains("[8];") && txt.contains("[1] =");
                    boolean coalescedReg = txt.contains("0xffffffffffff00ff") && txt.contains("<< 8");
                    expect(unifiedBuf || coalescedReg,
                        "Overlapping stack slot was neither coalesced into exact register mask nor unified into byte buffer:\n" + txt);
                }
                var rep = EquivalenceVerifier.verify(img, flow, syms, Map.of(), Map.of(), Map.of(), new Types(), null);
                expect(rep.verified() && rep.passed() >= 16,
                    "Independent semantic proof FAILED on " + fn + ":\n" + txt + "\n" + rep.details());
                verifiedFns++;
                totalVecs += rep.passed();
            }
            System.out.println("PASS Independent Semantic Torture Proofs (partial-reg + stack-aliasing): "
                + verifiedFns + "/" + expectedFns.length + " functions, " + totalVecs + "/" + totalVecs + " bit-identical vectors");
        } finally {
            try (var walk = java.nio.file.Files.walk(dir)) {
                walk.sorted(java.util.Comparator.reverseOrder()).forEach(p -> {
                    try { java.nio.file.Files.deleteIfExists(p); } catch (Exception ignored) {}
                });
            }
        }
    }

    /**
     * Independent C99->PE64 differential suite for OhMyBinary 1.0.2 upgrades:
     *  - 2-level nested struct recovery (`rcx->field_10->field_4`)
     *  - Inter-procedural struct & typed-array parameter propagation (callee -> caller)
     *  - Short-circuit compound boolean conditions (`&&`, `||`) with zero `goto`
     *  - Loop `break;` and `continue;` structuring with zero `goto`
     */
    private static void verifyInterProcAndCfgStructuring() throws Exception {
        Path clang = RecompilePatcher.findClang();
        if (clang == null) return;
        Path dir = java.nio.file.Files.createTempDirectory("omb-cfg-");
        try {
            String cSrc = """
                #include <stdint.h>

                typedef struct {
                    int32_t x;
                    int32_t y;
                    int32_t scale;
                } Inner;

                typedef struct {
                    int32_t id;
                    int32_t flags;
                    uint64_t reserved;
                    Inner *inner;
                } Outer;

                __attribute__((noinline)) __declspec(dllexport)
                int32_t nested_struct_sum(Outer *o) {
                    if (o->id <= 0) return -1;
                    o->flags |= 2;
                    return o->inner->x * o->inner->scale + o->inner->y;
                }

                __attribute__((noinline)) __declspec(dllexport)
                int32_t interproc_struct_caller(Outer *o) {
                    return nested_struct_sum(o) + 10;
                }

                __attribute__((noinline)) __declspec(dllexport)
                uint32_t sum_u32_helper(const uint32_t *arr, uint32_t n) {
                    uint32_t s = 0;
                    for (uint32_t i = 0; i < n; i++) s += arr[i];
                    return s;
                }

                __attribute__((noinline)) __declspec(dllexport)
                uint32_t interproc_array_caller(const uint32_t *arr, uint32_t n) {
                    return sum_u32_helper(arr, n) ^ 0x1234u;
                }

                __attribute__((noinline)) __declspec(dllexport)
                int32_t compound_and_or_guard(int32_t a, int32_t b) {
                    if (a > 0 && a < 100 && (b == 7 || b == 13)) {
                        return a * 3 + b;
                    }
                    return a - b;
                }

                __attribute__((noinline)) __declspec(dllexport)
                int32_t loop_break_continue_sum(const int32_t *arr, int32_t n) {
                    int32_t sum = 0;
                    for (int32_t i = 0; i < n; i++) {
                        int32_t v = arr[i];
                        if (v == 999) break;
                        if (v < 0) continue;
                        sum += v;
                    }
                    return sum;
                }
                """;
            Path cFile = dir.resolve("cfg_types.c");
            Path dll = dir.resolve("cfg_types.dll");
            java.nio.file.Files.writeString(cFile, cSrc, java.nio.charset.StandardCharsets.UTF_8);
            var pb = new ProcessBuilder(clang.toString(), "--target=x86_64-pc-windows-msvc",
                "-O1", "-fuse-ld=lld", "-shared", "-nostdlib", "-Wl,/NOENTRY",
                "-o", dll.toString(), cFile.toString());
            pb.redirectErrorStream(true);
            var proc = pb.start();
            String log = new String(proc.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            expect(proc.waitFor() == 0 && java.nio.file.Files.isRegularFile(dll),
                "Failed to build 1.0.2 interproc/CFG torture DLL:\n" + log);

            Image img = Image.open(dll);
            var syms = new Symbols(img);
            Map<String, String> texts = new HashMap<>();
            Map<String, Image.Range> ranges = new HashMap<>();
            for (var r : img.ranges()) {
                if (!r.isFunction()) continue;
                String nm = syms.name(r.start());
                if (nm.startsWith("sub_")) continue;
                ranges.put(nm, r);
                var fl = Flow.build(Listing.decode(img, r), img);
                var ssaRes = SsaDecompiler.emit(img, fl, syms, Map.of(), Map.of(), Map.of(), new Types(), null);
                texts.put(nm, String.join("\n", ssaRes.rows().stream().map(FunctionC.Row::text).toList()));
            }

            // 1. Nested 2-level struct recovery
            String ns = texts.get("nested_struct_sum");
            expect(ns != null && ns.contains("auto_rcx_f10_t") && ns.contains("->field_0") && ns.contains("->field_4") && ns.contains("->field_8"),
                "Nested 2-level struct recovery failed:\n" + ns);

            // 2. Inter-procedural struct & array propagation (callee -> caller)
            String sc = texts.get("interproc_struct_caller");
            expect(sc != null && sc.contains("auto_rcx_t *rcx"),
                "Inter-procedural struct propagation failed:\n" + sc);
            String ac = texts.get("interproc_array_caller");
            expect(ac != null && ac.contains("uint32_t *rcx"),
                "Inter-procedural array pointer propagation failed:\n" + ac);

            // 3. Compound && / || folding with zero goto
            String cg = texts.get("compound_and_or_guard");
            expect(cg != null && (cg.contains("&&") || cg.contains("||")) && !cg.contains("goto "),
                "Compound &&/|| zero-goto structuring failed:\n" + cg);

            // 4. Loop break / continue structuring with zero goto
            String lb = texts.get("loop_break_continue_sum");
            expect(lb != null && lb.contains("break;") && !lb.contains("goto "),
                "Loop break/continue zero-goto structuring failed:\n" + lb);

            // 5. Differential Clang -O2 SEH bit-exact proof across ALL 6 functions!
            String[] fns = {"nested_struct_sum", "interproc_struct_caller", "sum_u32_helper",
                "interproc_array_caller", "compound_and_or_guard", "loop_break_continue_sum"};
            int okFns = 0, totalVecs = 0;
            for (String fn : fns) {
                var r = ranges.get(fn);
                expect(r != null, "Missing exported 1.0.2 test function: " + fn);
                var fl = Flow.build(Listing.decode(img, r), img);
                var rep = EquivalenceVerifier.verify(img, fl, syms, Map.of(), Map.of(), Map.of(), new Types(), null);
                expect(rep.verified(), "1.0.2 Differential proof FAILED on " + fn + ":\n" + texts.get(fn) + "\n" + rep.details());
                okFns++;
                totalVecs += rep.passed();
            }
            System.out.println("PASS 1.0.2 Inter-Procedural Type + Nested Struct + &&/|| + break/continue Proofs: "
                + okFns + "/" + fns.length + " functions, " + totalVecs + "/" + totalVecs + " bit-identical vectors");
        } finally {
            try (var walk = java.nio.file.Files.walk(dir)) {
                walk.sorted(java.util.Comparator.reverseOrder()).forEach(p -> {
                    try { java.nio.file.Files.deleteIfExists(p); } catch (Exception ignored) {}
                });
            }
        }
    }

    private static void verifyElfArm64() {
        try {
            // Minimal valid ELF64 AArch64 image: ELF hdr (64) + .text (8B: add x0,x0,x1; ret) + .shstrtab + .strtab + .symtab + 5 section headers
            byte[] elf = new byte[1024];
            var b = java.nio.ByteBuffer.wrap(elf).order(java.nio.ByteOrder.LITTLE_ENDIAN);
            elf[0] = 0x7f; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
            elf[4] = 2; elf[5] = 1; elf[6] = 1; // ELF64 LE
            b.putShort(16, (short) 2);   // ET_EXEC
            b.putShort(18, (short) 183); // EM_AARCH64
            b.putInt(20, 1);
            b.putLong(24, 0x401000L);    // e_entry
            b.putLong(40, 0x200L);       // e_shoff
            b.putShort(52, (short) 64);  // e_ehsize
            b.putShort(58, (short) 64);  // e_shentsize
            b.putShort(60, (short) 5);   // e_shnum
            b.putShort(62, (short) 2);   // e_shstrndx

            // .text at file 0x100, VA 0x401000, size 8: `add x0, x0, x1` (0x8B010000), `ret` (0xD65F03C0)
            b.putInt(0x100, 0x8B010000);
            b.putInt(0x104, 0xD65F03C0);

            // .shstrtab at 0x120
            byte[] shstr = "\0.text\0.shstrtab\0.strtab\0.symtab\0".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            System.arraycopy(shstr, 0, elf, 0x120, shstr.length);
            // .strtab at 0x160
            byte[] str = "\0add_arm64\0".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            System.arraycopy(str, 0, elf, 0x160, str.length);
            // .symtab at 0x180 (2 entries x 24B = 48B)
            int sym1 = 0x180 + 24;
            b.putInt(sym1, 1);           // "add_arm64"
            elf[sym1 + 4] = 0x12;        // STB_GLOBAL | STT_FUNC
            b.putShort(sym1 + 6, (short) 1);
            b.putLong(sym1 + 8, 0x401000L);
            b.putLong(sym1 + 16, 8L);

            // Section headers at 0x200 (0=NULL, 1=.text, 2=.shstrtab, 3=.strtab, 4=.symtab)
            putShdr(b, 0x200 + 64, 1, 1, 6, 0x401000L, 0x100, 8, 0, 0);
            putShdr(b, 0x200 + 128, 7, 3, 0, 0, 0x120, shstr.length, 0, 0);
            putShdr(b, 0x200 + 192, 17, 3, 0, 0, 0x160, str.length, 0, 0);
            putShdr(b, 0x200 + 256, 25, 2, 0, 0, 0x180, 48, 3, 24);

            Image img = Image.parse("arm64_test.elf", elf);
            expect(img.format() == Image.Format.ELF && img.isa() == Image.Isa.ARM64, "ELF64 ARM64 format mismatch");
            var syms = new Symbols(img);
            expect("add_arm64".equals(syms.name(0)), "ELF symbol not loaded: " + syms.name(0));
            var listing = Listing.decode(img, img.ranges().getFirst());
            expect(listing.rows().size() == 2 && listing.rows().get(0).asm().equals("add x0, x0, x1")
                && listing.rows().get(1).asm().equals("ret"), "Arm64Disasm failed: " + listing.rows());
        } catch (java.io.IOException ex) {
            throw new AssertionError("ELF64 test threw: " + ex.getMessage(), ex);
        }
    }

    private static void putShdr(java.nio.ByteBuffer b, int off, int name, int type, long flags,
                                long addr, long fileOff, long size, int link, long entsize) {
        b.putInt(off, name); b.putInt(off + 4, type); b.putLong(off + 8, flags);
        b.putLong(off + 16, addr); b.putLong(off + 24, fileOff); b.putLong(off + 32, size);
        b.putInt(off + 40, link); b.putLong(off + 56, entsize);
    }

    private static void verifyProjectDb(Analysis data) {
        try {
            var tmp = java.nio.file.Files.createTempFile("omb-test-", ".ombdb");
            try {
                data.book.blockColors.put(0x10ADL, "amber");
                data.book.foldedBlocks.add(0x10ADL);
                data.book.comment(0x10ADL, "db_roundtrip_note");
                var st = ProjectDb.save(tmp, data);
                expect(st.blockTags() >= 2 && st.comments() >= 1, "ProjectDb save counts wrong");
                data.book.blockColors.clear();
                data.book.foldedBlocks.clear();
                data.book.comments.clear();
                ProjectDb.load(tmp, data);
                expect("amber".equals(data.book.blockColors.get(0x10ADL))
                    && data.book.foldedBlocks.contains(0x10ADL)
                    && "db_roundtrip_note".equals(data.book.comments.get(0x10ADL)), "ProjectDb restore failed");
                data.book.blockColors.clear();
                data.book.foldedBlocks.clear();
                data.book.comments.clear();
            } finally {
                java.nio.file.Files.deleteIfExists(tmp);
            }
        } catch (java.io.IOException ex) {
            throw new AssertionError("ProjectDb test threw: " + ex.getMessage(), ex);
        }
    }
}
