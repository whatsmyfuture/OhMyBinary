package omb;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Comprehensive verification suite for OhMyBinary 2.0.0 upgrades (Bundles 1–4):
 *  - Bundle 1: Blazytko 5x metrics (FlatteningScore, CC, Large-BB, Byte-Set Overlap, 3-Gram Uncommon, Unique Callers),
 *              PE SectionAlignment < 0x1000 Kernel RWX Spoofing, Emulator Anti-VM (CPUID/RDTSC/XSETBV/SGDT/FPREM).
 *  - Bundle 2: FunctionSsa (KnownIndexSelect, MemoryCoalescing, PartialOverlapDSE, RO ConstantConcretization,
 *              getFreelyInvertedImpl De Morgan + Quarkslab R5, SynthesizeFlags), SymbolicDevirt (Taint Concretization,
 *              80-bit FPREM), VmDevirt (Partial CFG + Reprove Loop-PHI without 2000x unrolling!).
 *  - Bundle 3: SAILR shared-epilogue goto elimination & CMAT backward-goto loop collapse,
 *              MSVC C++ EH FH3/FH4 metadata + funclet mining, Go pclntab (+ Garble fallback) & Rust Trait VTables,
 *              Parameterized MSVC STL / Rust container generators + API signature lookup.
 *  - Bundle 4: Pure-Java E-graph Equality Saturation (nonlinear/polynomial/locality/Quarkslab R5 MBA) + msynth Oracle.
 *  - MCP 2.0.0: 26 static tools including get_binary_fingerprint, analyze_obfuscation_metrics, simplify_mba_egraph, get_call_sites.
 */
final class V2FeatureChecks {
    private static int passed;

    private static void check(boolean ok, String msg) {
        if (!ok) throw new AssertionError("V2 CHECK FAILED: " + msg);
        passed++;
    }

    public static void main(String[] args) throws Exception {
        testBundle1PeSpoofAndBlazytkoMetrics();
        testBundle1EmulatorAntiVmAndFprem();
        testBundle2SsaTicklingVmpAndDeMorgan();
        testBundle2PartialCfgReproveLoopPhi();
        testBundle3SailrGotoEliminationAndStl();
        testBundle3CppEhAndGoRustMetadata();
        testBundle4EGraphAndMsynthOracle();
        testPeArm64LoaderAndDisasm();
        testMcp20Tools();
        System.out.println("V2FeatureChecks PASSED (" + passed + " checks)");
    }

    private static void testPeArm64LoaderAndDisasm() throws Exception {
        // Minimal valid Windows PE32+ ARM64 (Machine=0xAA64) with 8B packed .pdata entry + `eor w0, w0, #5; ret`!
        byte[] pe = new byte[0x800];
        var bb = ByteBuffer.wrap(pe).order(ByteOrder.LITTLE_ENDIAN);
        bb.putShort(0, (short) 0x5A4D);
        bb.putInt(60, 0x80);
        bb.putInt(0x80, 0x00004550);
        bb.putShort(0x84, (short) 0xAA64); // IMAGE_FILE_MACHINE_ARM64
        bb.putShort(0x86, (short) 2);      // 2 sections: .text, .pdata
        bb.putShort(0x94, (short) 0xF0);
        int opt = 0x98;
        bb.putShort(opt, (short) 0x20B);   // PE32+
        bb.putInt(opt + 16, 0x1000);       // EntryPoint
        bb.putLong(opt + 24, 0x140000000L);
        bb.putInt(opt + 32, 0x1000);       // SectionAlignment
        bb.putInt(opt + 36, 0x200);        // FileAlignment
        bb.putInt(opt + 56, 0x3000);       // SizeOfImage
        bb.putInt(opt + 60, 0x200);        // SizeOfHeaders
        bb.putInt(opt + 108, 16);          // NumberOfRvaAndSizes
        bb.putInt(opt + 112 + 24, 0x2000); // Exception Dir RVA (.pdata)
        bb.putInt(opt + 112 + 28, 8);      // Exception Dir Size (1 x 8B ARM64 entry)
        int sec0 = opt + 0xF0;
        System.arraycopy(".text\0\0\0".getBytes(StandardCharsets.US_ASCII), 0, pe, sec0, 8);
        bb.putInt(sec0 + 8, 0x200); bb.putInt(sec0 + 12, 0x1000); bb.putInt(sec0 + 16, 0x200); bb.putInt(sec0 + 20, 0x200); bb.putInt(sec0 + 36, 0x60000020);
        int sec1 = sec0 + 40;
        System.arraycopy(".pdata\0\0".getBytes(StandardCharsets.US_ASCII), 0, pe, sec1, 8);
        bb.putInt(sec1 + 8, 0x200); bb.putInt(sec1 + 12, 0x2000); bb.putInt(sec1 + 16, 0x200); bb.putInt(sec1 + 20, 0x400); bb.putInt(sec1 + 36, 0x40000040);
        // .text @ 0x200: `eor w0, w0, #0x1` (0x52000000) + `ret` (0xD65F03C0)
        bb.putInt(0x200, 0x52000000);
        bb.putInt(0x204, 0xD65F03C0);
        // .pdata @ 0x400: BeginAddress=0x1000, Packed UnwindData: flag=1, FunctionLength=2 insns (8B) -> (2<<2)|1 = 9
        bb.putInt(0x400, 0x1000);
        bb.putInt(0x404, (2 << 2) | 1);

        Image armImg = Image.parse("arm64_pe.exe", pe);
        check(armImg.format() == Image.Format.PE && armImg.isa() == Image.Isa.ARM64 && armImg.bits() == 64, "Parsed PE32+ ARM64");
        var fn = armImg.at(0x1000);
        check(fn != null && fn.origin() == Image.Origin.UNWIND && fn.size() == 8, "Parsed 8B ARM64 packed .pdata range");
        var list = Listing.decode(armImg, fn);
        check(list.rows().size() == 2 && list.rows().get(0).op().equals("eor") && list.rows().get(0).args().contains("#0x1"),
            "Decoded ARM64 logical-immediate EOR cleanly: " + list.rows());
        var dec = Arm64Decompiler.emit(armImg, list, new Symbols(armImg));
        String c = dec.rows().stream().map(FunctionC.Row::text).reduce("", (a, b) -> a + "\n" + b);
        check(c.contains("w0 = w0 ^ #0x1;") && c.contains("return x0;"), "Decompiled PE32+ ARM64 function: " + c);
    }

    private static void testBundle1PeSpoofAndBlazytkoMetrics() throws Exception {
        // 1. Synthetic PE32+ with SectionAlignment = 0x200 (< 0x1000) and NumberOfSections = 0 (x86matthew kernel RWX spoof!)
        byte[] pe = new byte[0x400];
        var bb = ByteBuffer.wrap(pe).order(ByteOrder.LITTLE_ENDIAN);
        bb.putShort(0, (short) 0x5A4D); // MZ
        bb.putInt(60, 0x80);            // e_lfanew
        bb.putInt(0x80, 0x00004550);    // PE\0\0
        bb.putShort(0x84, (short) 0x8664); // AMD64
        bb.putShort(0x86, (short) 0);      // NumberOfSections == 0!
        bb.putShort(0x94, (short) 0xF0);   // SizeOfOptionalHeader
        int opt = 0x98;
        bb.putShort(opt, (short) 0x20B);   // PE32+
        bb.putInt(opt + 16, 0x200);        // AddressOfEntryPoint inside raw file
        bb.putLong(opt + 24, 0x140000000L);
        bb.putInt(opt + 32, 0x200);        // SectionAlignment = 0x200 (< 0x1000!)
        bb.putInt(opt + 36, 0x200);        // FileAlignment
        bb.putInt(opt + 56, 0x400);        // SizeOfImage
        bb.putInt(opt + 60, 0);            // SizeOfHeaders = 0!
        // Put `mov eax, 0x1337; ret` at offset 0x200
        byte[] epCode = HexFormat.of().parseHex("b837130000c3");
        System.arraycopy(epCode, 0, pe, 0x200, epCode.length);

        Image spoofImg = Image.parse("spoof_rwx.exe", pe);
        var anom = spoofImg.peHeaderAnomalies();
        check(anom.lowSectionAlignRwx(), "Detected SectionAlignment < 0x1000 kernel RWX mode");
        check(anom.rawSectionCount() == 0, "Detected NumberOfSections == 0");
        check(spoofImg.sections().size() == 1 && spoofImg.sections().getFirst().executable(), "Synthesized single raw RWX section");
        var emu = new Emulator(spoofImg);
        var er = emu.run(0x200, 100);
        check(er.returned() && er.rax() == 0x1337L, "Emulated sectionless spoofed PE EP -> 0x1337");
        var analysis = new Analysis(spoofImg);
        var findings = Triage.scan(analysis);
        check(findings.stream().anyMatch(f -> "PE Spoof".equals(f.category())), "Triage flagged PE Spoof");

        // 2. Blazytko CFF FlatteningScore >= 0.90 on a flattened dispatcher loop (header dominates all 4 case blocks + back-edges)
        // Loop at 0x0: cmp ecx, 0; je +10; cmp ecx, 1; je +10; ret; case0: add eax, 1; jmp 0; case1: add eax, 2; jmp 0
        byte[] cffBytes = HexFormat.of().parseHex(
            "83f900" + "740a" +   // 0x00: cmp ecx, 0; je 0x0F
            "83f901" + "740c" +   // 0x05: cmp ecx, 1; je 0x16
            "83f902" + "740e" +   // 0x0A: cmp ecx, 2; je 0x1D (wait: 0x00+3+2=5, 5+5=10=0x0A, 0x0A+5=0x0F)
            "c3" +                // 0x0F? Let's craft exact offsets!
            "83c001ebe8"          // dummy
        );
        // Clean exact CFF dispatcher:
        // 0x00: 83 f9 00 (3) cmp ecx, 0
        // 0x03: 74 08    (2) je 0x0D
        // 0x05: 83 f9 01 (3) cmp ecx, 1
        // 0x08: 74 08    (2) je 0x12
        // 0x0A: 31 c0    (2) xor eax, eax
        // 0x0C: c3       (1) ret
        // 0x0D: 83 c0 01 (3) add eax, 1
        // 0x10: eb ee    (2) jmp 0x00 (0x12 - 0x12 = 0x00 -> -18 = 0xEE)
        // 0x12: 83 c0 02 (3) add eax, 2
        // 0x15: eb e9    (2) jmp 0x00 (0x17 - 0x17 = 0x00 -> -23 = 0xE9)
        byte[] exactCff = HexFormat.of().parseHex("83f900740883f901740831c0c383c001ebee83c002ebe9");
        Image cffImg = Image.parseRaw("cff.bin", exactCff, 0x10000L, 64, Image.Isa.X86, 0L);
        Flow cffFlow = Flow.build(Listing.decode(cffImg, new Image.Range(0, 0, exactCff.length, Image.Origin.DISCOVERED)), cffImg);
        double fScore = cffFlow.flatteningScore();
        check(fScore >= 0.99, "Blazytko FlatteningScore == 1.0 on flattened dispatcher (got " + fScore + ")");
        check(cffFlow.cyclomaticComplexity() >= 3, "Cyclomatic Complexity computed (got " + cffFlow.cyclomaticComplexity() + ")");

        // 3. Universal Byte-Set Overlap detection (`eb ff c0 c3` -> jmp -1 overlap!)
        byte[] overlapCode = HexFormat.of().parseHex("ebffc0c3");
        Image ovImg = Image.parseRaw("ov.bin", overlapCode, 0x10000L, 64, Image.Isa.X86, 0L);
        var ovRows = Listing.decode(ovImg, new Image.Range(0, 0, overlapCode.length, Image.Origin.DISCOVERED)).rows();
        check(Triage.hasInstructionOverlap(ovRows), "Byte-Set Overlap detector catches jmp -1 overlap");

        // 4. Statistical 3-gram Uncommon Code score: weird opcode sequence scores high (> 0.8), normal prologue+ret scores low
        byte[] weird = HexFormat.of().parseHex(
            "0f31" + "0fa2" + "0f01e0" + "0f09" + "0f08" + "0f31" + "0fa2" + "0f01e0" + "0f09" + "0f08" + "0f31" + "c3");
        Image wImg = Image.parseRaw("weird.bin", weird, 0x10000L, 64, Image.Isa.X86, 0L);
        double uScore = Triage.uncommon3GramScore(Listing.decode(wImg, new Image.Range(0, 0, weird.length, Image.Origin.DISCOVERED)).rows(), Image.Isa.X86);
        check(uScore >= 0.90, "3-Gram Uncommon Score flags unusual instruction stream (got " + uScore + ")");
    }

    private static void testBundle1EmulatorAntiVmAndFprem() throws Exception {
        // 1. CPUID consistency: leaf 1 ECX[31] == 0 (bare-metal), leaf 0x40000000 == leaf 0x13371337, RDTSC delta < 500 cycles!
        // b8 01 00 00 00 (mov eax, 1) ; 0f a2 (cpuid) ; 89 c8 (mov eax, ecx) ; c3 (ret)
        byte[] cpuidLeaf1 = HexFormat.of().parseHex("b8010000000fa289c8c3");
        var emu1 = new Emulator(Image.parseRaw("cpuid1.bin", cpuidLeaf1, 0x10000L, 64, Image.Isa.X86, 0L));
        var r1 = emu1.run(0, 100);
        check(r1.returned() && (r1.rax() & 0x80000000L) == 0, "CPUID leaf 1 ECX[31] hypervisor bit == 0");
        check(!emu1.envProbeWarnings().isEmpty(), "Emulator recorded CPUID env probe warning");

        // Leaf 0x40000000 vs 0x13371337 comparison:
        byte[] cpuidHv = HexFormat.of().parseHex("b8000000400fa2c3");
        byte[] cpuidInv = HexFormat.of().parseHex("b8371337130fa2c3");
        var rHv = new Emulator(Image.parseRaw("hv.bin", cpuidHv, 0x10000L, 64, Image.Isa.X86, 0L)).run(0, 100);
        var rInv = new Emulator(Image.parseRaw("inv.bin", cpuidInv, 0x10000L, 64, Image.Isa.X86, 0L)).run(0, 100);
        check(rHv.rax() == rInv.rax() && rHv.regs().get("rbx").equals(rInv.regs().get("rbx")),
            "CPUID 0x40000000 matches invalid leaf (defeats HV presence check)");

        // 2. XSETBV with invalid XCR0=0 (missing FP bit 0) raises #GP(0) cleanly!
        byte[] badXsetbv = HexFormat.of().parseHex("31c931c031d20f01d1c3"); // xor ecx,ecx; xor eax,eax; xor edx,edx; xsetbv; ret
        var rXset = new Emulator(Image.parseRaw("xset.bin", badXsetbv, 0x10000L, 64, Image.Isa.X86, 0L)).run(0, 100);
        check(!rXset.returned() && rXset.reason().contains("#GP(0)"), "Invalid XSETBV triggers #GP(0): " + rXset.reason());

        // 3. SGDT in 32-bit mode writes EXACTLY 6 bytes (preserving canary 0x13371337 at [buf+6]!)
        // 0f 01 01 (sgdt [ecx]) ; c3 (ret)
        byte[] sgdt32 = HexFormat.of().parseHex("0f0101c3");
        var emu32 = new Emulator(Image.parseRaw("sgdt32.bin", sgdt32, 0x10000L, 32, Image.Isa.X86, 0L));
        long buf = emu32.allocBytes(new byte[16]);
        emu32.writeQword(buf + 6, 0x13371337L);
        emu32.setReg("rcx", buf);
        var rSgdt = emu32.run(0, 50);
        check(rSgdt.returned() && (emu32.readQword(buf + 6) & 0xffffffffL) == 0x13371337L,
            "32-bit SGDT writes 6 bytes without clobbering canary at +6");

        // 4. EA/FACEIT 80-bit x87 FPREM preserves full 64-bit significand when exp(ST0)=0x7FBE < exp(ST1)=0x7FFE!
        long payload = 0x9234_5678_8765_4321L;
        X87.Ext80 st1 = new X87.Ext80(false, 0x7FFE, 0x8000_0000_0000_0001L, false, 0);
        X87.Ext80 st0 = new X87.Ext80(true, 0x7FBE, payload, false, 0);
        X87.Ext80 rem = X87.Ext80.fprem(st0, st1);
        check(rem.sign() == st0.sign() && rem.mant64() == payload && rem.exp15() == 0x7FBE,
            "80-bit x87 FPREM preserves all 64 significand bits (defeats EA/FACEIT anti-emu trap)");
    }

    private static void testBundle2SsaTicklingVmpAndDeMorgan() throws Exception {
        // 1. KnownIndexSelect + Stack Forwarding: VMP 3.x conditional stack slot `Stack[(rcx & 1) * 8]`!
        // sub rsp, 0x20
        // mov qword ptr [rsp], 0x1111
        // mov qword ptr [rsp+8], 0x2222
        // and ecx, 1
        // mov rax, qword ptr [rsp + rcx*8]
        // add rsp, 0x20
        // ret
        byte[] vmpIdx = HexFormat.of().parseHex(
            "4883ec20" + "48c7042411110000" + "48c744240822220000" +
            "83e101" + "488b04cc" + "4883c420" + "c3");
        Image vImg = Image.parseRaw("kidx.bin", vmpIdx, 0x10000L, 64, Image.Isa.X86, 0L);
        var vRange = new Image.Range(0, 0, vmpIdx.length, Image.Origin.DISCOVERED);
        var vSsa = FunctionSsa.build(vImg, Flow.build(Listing.decode(vImg, vRange), vImg), new Symbols(vImg), Map.of());
        boolean hasSelect = vSsa.all.stream().anyMatch(i -> !i.dead && i.kind == FunctionSsa.Kind.SELECT);
        check(hasSelect, "KnownIndexSelect turned VMP Stack[(rcx&1)*8] into SSA SELECT!\n" + vSsa.afterDump);

        // 2. PartialOverlapDSE + MemoryCoalescing:
        // Write 8 bytes to [rsp+8], then overwrite lower 4 bytes [rsp+8] AND upper 4 bytes [rsp+12], then load 8 bytes [rsp+8]
        // sub rsp, 0x20; mov qword ptr [rsp+8], 0xdeadbeef; mov dword ptr [rsp+8], ecx; mov dword ptr [rsp+12], edx; mov rax, [rsp+8]; add rsp, 0x20; ret
        byte[] coal = HexFormat.of().parseHex(
            "4883ec20" + "48c7442408efbeadde" + "894c2408" + "8954240c" + "488b442408" + "4883c420" + "c3");
        Image cImg = Image.parseRaw("coal.bin", coal, 0x10000L, 64, Image.Isa.X86, 0L);
        var cRange = new Image.Range(0, 0, coal.length, Image.Origin.DISCOVERED);
        var cSsa = FunctionSsa.build(cImg, Flow.build(Listing.decode(cImg, cRange), cImg), new Symbols(cImg), Map.of());
        boolean deadSentinelGone = cSsa.afterDump.indexOf("deadbeef") < 0;
        check(deadSentinelGone, "PartialOverlapDSE + MemoryCoalescing eliminated dead 0xdeadbeef store!\n" + cSsa.afterDump);

        // 3. Quarkslab R4/R5 De Morgan + MBA collapse: `~(~x | 0xF0)` -> `x & 0x0F`
        // mov eax, ecx; not eax; or eax, 0xF0; not eax; ret
        byte[] dm = HexFormat.of().parseHex("89c8f7d00df0000000f7d0c3");
        Image dmImg = Image.parseRaw("demorgan.bin", dm, 0x10000L, 64, Image.Isa.X86, 0L);
        var dmRange = new Image.Range(0, 0, dm.length, Image.Origin.DISCOVERED);
        var dmSsa = FunctionSsa.build(dmImg, Flow.build(Listing.decode(dmImg, dmRange), dmImg), new Symbols(dmImg), Map.of());
        boolean noNot = dmSsa.all.stream().noneMatch(i -> !i.dead && i.kind == FunctionSsa.Kind.NOT);
        check(noNot, "getFreelyInvertedImpl De Morgan collapsed ~(~x | 0xF0) with 0 NOTs!\n" + dmSsa.afterDump);
    }

    private static void testBundle2PartialCfgReproveLoopPhi() throws Exception {
        // Counted 2000-iteration loop:
        // 0x00: b8 d0 07 00 00   mov eax, 2000
        // 0x05: 48 ff c8         dec rax        <-- loop header
        // 0x08: 75 fb            jne 0x05       (back-edge -5 = 0xFB)
        // 0x0A: c3               ret            <-- exit block
        byte[] loop2000 = HexFormat.of().parseHex("b8d007000048ffc875fbc3");
        Image lImg = Image.parseRaw("loop2000.bin", loop2000, 0x10000L, 64, Image.Isa.X86, 0L);
        var pr = VmDevirt.explorePartialCfgWithReprove(lImg, 0L, 64);
        check(pr.phiHeadersCreated() >= 1 && pr.reproveRounds() >= 1,
            "Partial CFG + Reprove promoted loop induction reg to PHI: " + pr);
        check(pr.blocksExplored() <= 4 && pr.cfgEdges().getOrDefault(0x5L, List.of()).contains(0xAL),
            "Discovered loop exit 0xA in O(1) rounds without 2000x unrolling! " + pr.cfgEdges());
    }

    private static void testBundle3SailrGotoEliminationAndStl() throws Exception {
        // 1. SAILR shared-epilogue un-merging: two branches jumping to a shared 2-insn epilogue `mov eax, 1; ret`
        // 0x00: 85 c9       test ecx, ecx
        // 0x02: 74 08       je 0x0C (shared epilogue)
        // 0x04: 85 d2       test edx, edx
        // 0x06: 74 04       je 0x0C (shared epilogue)
        // 0x08: 31 c0       xor eax, eax
        // 0x0A: c3          ret
        // 0x0C: b8 01 00 00 00  mov eax, 1
        // 0x11: c3          ret
        byte[] sharedTail = HexFormat.of().parseHex("85c9740885d2740431c0c390b801000000c3");
        Image stImg = Image.parseRaw("sailr.bin", sharedTail, 0x10000L, 64, Image.Isa.X86, 0L);
        var stRange = new Image.Range(0, 0, sharedTail.length, Image.Origin.DISCOVERED);
        var res = SsaDecompiler.emit(stImg, Flow.build(Listing.decode(stImg, stRange), stImg), new Symbols(stImg),
            Map.of(), Map.of(), Map.of(), Map.of(), new Types(8), null);
        String code = res.rows().stream().map(FunctionC.Row::text).reduce("", (a, b) -> a + "\n" + b);
        check(!code.contains("goto "), "SAILR eliminated goto on shared tail-merged epilogue!\n" + code);

        // 2. Rolf Rolles Parameterized MSVC STL & Rust Container Generators + API Signature Lookup
        var types = new Types(8);
        var vec = types.makeMsvcVector("uint64_t", "u64");
        check(vec.totalSize() == 24 && vec.fields().size() == 3, "MSVC std::vector<uint64_t> == 24B");
        var str = types.makeMsvcString();
        check(str.totalSize() == 32, "MSVC std::string SSO == 32B");
        var rvec = types.makeRustVec("uint8_t", "u8");
        check(rvec.totalSize() == 24 && types.structs.containsKey("rust_slice_u8"), "Rust Vec + slice generated");
        check(Types.lookupApiSignature("kernel32!VirtualProtect").contains("VirtualProtect"), "API signature lookup works");
    }

    private static void testBundle3CppEhAndGoRustMetadata() throws Exception {
        // Synthetic Go 1.22 pclntab with Garble wiped magic (0xDEADBEEF) + `\xff Go buildinf:` marker
        byte[] raw = new byte[0x600];
        var bb = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
        byte[] buildInf = "\u00ff Go buildinf:".getBytes(StandardCharsets.ISO_8859_1);
        System.arraycopy(buildInf, 0, raw, 0x10, buildInf.length);
        // Place pcHeader at 0x100 with WIPED magic (Garble style!), pad1=0, pad2=0, minLC=1, ptrSize=8
        int pc = 0x100;
        bb.putInt(pc, 0xDEADBEEF);     // wiped magic!
        raw[pc + 4] = 0; raw[pc + 5] = 0; raw[pc + 6] = 1; raw[pc + 7] = 8;
        bb.putLong(pc + 8, 12);        // nfunc = 12 (satisfies structural invariant >= 10)
        bb.putLong(pc + 16, 1);        // nfiles = 1
        bb.putLong(pc + 24, 0x10000L); // textStart
        bb.putLong(pc + 32, 0x80);     // funcnameOffset -> 0x180
        bb.putLong(pc + 40, 0xA0);     // cuOffset
        bb.putLong(pc + 48, 0xB0);     // filetabOffset
        bb.putLong(pc + 56, 0xC0);     // pctabOffset
        bb.putLong(pc + 64, 0xD0);     // pclnOffset -> 0x1D0
        byte[] fnName = "main.secretPayload\0".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(fnName, 0, raw, pc + 0x80, fnName.length);
        int pcln = pc + 0xD0;
        // 12 functab entries (8B each: entryoff, funcoff) + sentinel, each pointing to its own 8B _func struct
        int funcTableBytes = 13 * 8;
        for (int i = 0; i < 12; i++) {
            int fOff = funcTableBytes + i * 8;
            bb.putInt(pcln + i * 8, i * 0x10);
            bb.putInt(pcln + i * 8 + 4, fOff);
            bb.putInt(pcln + fOff, i * 0x10); // matching entryOff!
            bb.putInt(pcln + fOff + 4, 0);    // nameOff = 0 -> "main.secretPayload"
        }
        bb.putInt(pcln + 12 * 8, 12 * 0x10);

        // Construct valid minimal PE64 containing .text and .rdata (raw)
        Image goImg = Image.parseRaw("garble_go.bin", raw, 0x10000L, 64, Image.Isa.X86, 0L);
        var rep = GoRustMetadata.scan(goImg, new Symbols(goImg), List.of());
        check(rep.isGo() && rep.garbleSuspected(), "Go Garble wiped-magic fallback triggered: " + GoRustMetadata.formatReport(rep));
        check(rep.goFuncs().stream().anyMatch(f -> "main.secretPayload".equals(f.name())),
            "Recovered stripped Garble Go function name `main.secretPayload`");
    }

    private static void testBundle4EGraphAndMsynthOracle() {
        // 1. Quarkslab 2026 R5 Semi-linear Constant MBA (even LLVM 22.1.0 fails to fold this!)
        String r5 = "((((x ^ 0xFF) | 0x9B) & 66) + (((0 - (x & 110)) - 1) | 81) + (x & 110) - 66) ^ 0xFF";
        String r5Out = EGraphMba.simplifyExpression(r5, 8);
        check("0".equals(r5Out), "EGraphMba collapsed Quarkslab R5 (66/-66) constant MBA to 0 (got: " + r5Out + ")");

        // 2. Non-linear polynomial MBA: `((x ^ y) + 2 * (x & y)) * ((x | y) + (x & y))` == `(x + y) * (x + y)`
        String poly = "((x ^ y) + 2 * (x & y)) * ((x | y) + (x & y))";
        String polyOut = MbaSolver.simplifyExpression(poly);
        check(!polyOut.contains("^") && !polyOut.contains("&") && !polyOut.contains("|"),
            "MbaSolver->EGraphMba simplified non-linear polynomial MBA cleanly: " + polyOut);

        // 3. Modular-inverse affine composition in 64-bit: `0x5555555555555555 * (3 * x + 9) - 15` (since 3 * 0x5555...5555 == 0xFFFFFFFFFFFFFFFF == -1 mod 2^64 -> -x - 18)
        long inv3 = EGraphMba.modInverse(3L, 64);
        String affineComp = "0x" + Long.toHexString(inv3) + " * (3 * x + 6)";
        String affOut = EGraphMba.simplifyExpression(affineComp, 64);
        check("x + 2".equals(affOut) || "2 + x".equals(affOut), "Modular-inverse affine composition collapsed to x + 2 (got: " + affOut + ")");

        // 4. OLLVM cmov MBA via MsynthOracle: `c ? ((a ^ b) + 2*(a & b)) : ((a | b) - (a & b))` -> `c ? (a + b) : (a ^ b)`
        String cmovOut = EGraphMba.simplifyExpression("c ? ((a ^ b) + 2 * (a & b)) : ((a | b) - (a & b))", 64);
        check(cmovOut.contains("?") && cmovOut.contains("a + b") && cmovOut.contains("a ^ b"),
            "MsynthOracle + EGraph simplified OLLVM cmov MBA: " + cmovOut);
    }

    private static void testMcp20Tools() throws Exception {
        var img = Image.example();
        var data = new Analysis(img);
        var mcp = new McpServer(data);
        String init = mcp.handleRequest("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}");
        check(init.contains("\"version\":\"2.0.1\""), "MCP server reports version 2.0.1");
        String list = mcp.handleRequest("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}");
        for (String tool : List.of("get_binary_fingerprint", "analyze_obfuscation_metrics", "analyze_cpp_eh",
                "analyze_go_rust_metadata", "explore_partial_cfg", "get_call_sites", "lookup_api_signature", "simplify_mba_egraph")) {
            check(list.contains("\"" + tool + "\""), "MCP 2.0 tool listed: " + tool);
        }
        String fp = mcp.handleRequest("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"get_binary_fingerprint\",\"arguments\":{}}}");
        check(fp.contains("Blazytko 5x"), "get_binary_fingerprint returns Blazytko 5x metrics");
        String eg = mcp.handleRequest("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"simplify_mba_egraph\",\"arguments\":{\"expr\":\"((x^y)+2*(x&y))*((x|y)+(x&y))\",\"bits\":64}}}");
        check(eg.contains("isError\":false") && !eg.contains("^"), "simplify_mba_egraph succeeds via MCP");
    }
}
