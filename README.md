# OhMyBinary

[![Release](https://img.shields.io/github/v/release/whatsmyfuture/OhMyBinary?color=2f81f7&label=Release)](https://github.com/whatsmyfuture/OhMyBinary/releases/latest)
[![Build & Release](https://img.shields.io/github/actions/workflow/status/whatsmyfuture/OhMyBinary/release.yml?label=CI%20Build)](https://github.com/whatsmyfuture/OhMyBinary/actions/workflows/release.yml)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0_(No_Claude)-red.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0078D6.svg)](#quick-start)

**A portable Windows reverse-engineering IDE featuring verified x86/x64 & ARM64 CFG/SSA-C99 decompilers (PE32/PE32+ · ELF32/ELF64 · Mach-O 64/Universal · Raw Shellcode `.bin`), disk-backed exhaustive `.ombx` XREFs scaling to 16.7M+ XREFs across 365 MB / 1.56M-function Chromium & Edge binaries, pure-Java `.lib`/`.obj`/`.a`/`.o`/`.pdb`/`.h` -> `.ombflirt` & `.ombtil` bulk compilers, x87 FP stack / bitfield / 2-level switch / multi-inheritance C++ RTTI / `__usercall` recovery, ELF DWARF (v2–v5) & PDB locals/enums, RFC-2603 Rust v0 demangler, whole-binary BinDiff, live Java 25 & Python 3 scripting, pure-Java E-Graph + `msynth` MBA simplifier, Blazytko 5x triage, 30-tool built-in static MCP server, and a native Win32 FFM x64 (auto HW-BP fallback) + GDB Remote RSP debugger.**

[English User Guide & Shortcuts](GUI_EN.md) · [한국어 README](README_KR.md) · [한국어 상세 가이드](GUI.md)

---

## Screenshots

### SSA-C99 Decompiler (`F5`) — Collapsible MSVC C++ EH (`Ctrl+Shift+U`), `[OBSERVED]`/`[INFERRED]` Provenance & Auto XOR Decode
![OhMyBinary 2.0.0 SSA-C99 Pseudocode with C++ EH](docs/img/pseudocode-dark.png)

### Synced Split View — Character-Selectable CFG Graph + Live SSA-C99 Pseudocode (`Ctrl+\`)
![OhMyBinary 2.0.0 Graph + SSA-C99 Split View](docs/img/split-view-dark.png)

### Blazytko 5x Obfuscation Triage (`Crypto / Triage`) — `xyvm #1` (`6,078` Funcs · `82,688` XREFs · `Exclude Overlap Garbage`)
![OhMyBinary 2.0.0 Blazytko 5x Obfuscation Triage](docs/img/triage-v2-dark.png)

### Windows PE32+ ARM64 (`0xAA64`) Decompiler — `ARMsRace.exe` (`2,494` Funcs · `ADRP` Strings & Win32 IAT Resolved)
![OhMyBinary 2.0.0 Windows PE32+ ARM64 Decompiler](docs/img/arm64-pe-dark.png)

### 100% Static Guided Symbolic Deobfuscator — CodeDefender `main` (`49,154` Insns -> `Hello World!\n`, Zero Execution)
![OhMyBinary 2.0.0 Guided Symbolic Deobfuscator](docs/img/symbolic-deobf-dark.png)

---

## Real Output Demos (v2.0.0 — 100% Static, Zero Execution)

### 1. Rust Crackme (`rustpj.exe`) — SSA-C99 + MSVC C++ EH FH3 Unwind Mining + Rust Trait VTables
From 139 x86-64 instructions (`220 -> 136` SSA nodes, `0` unlifted asm), OhMyBinary 2.0.0 recovers MSVC FH3 `__unwind` destructors & member offsets (`Ctrl+Shift+U`), exact Rust `&str` slices, 128-bit `{rax, rdx}` `pair64_t` returns, Rust `rustc` / Trait Object VTables (`4` found), and decodes the XOR stack buffer:

```c
// [-] C++ EH (FH3): maxState=2, 2 unwind actions, 0 try blocks, 0 base vtables
//   handler=0x0001BA6B  func=0x00002F20  minedDtors=2
//   __unwind state table:
//     [state 0 -> -1] unwind_00002F20_s0 @ 0x00003140 | dtors=sub_00002450 | offsets=+0xB8
//     [state 1 -> 0]  unwind_00002F20_s1 @ 0x00003170 | dtors=sub_00002340 | offsets=+0xD8
// [OBSERVED] SSA nodes: 220 -> 136 | Frame HWM: 0x138 B
// [INFERRED] Stack byte array [local_91..+17B]: 19 28 6e 39 31 37 69 05 08 2f 29 6d 05 22 6a 28 5a
// [INFERRED]   -> XOR key 0x5a (trailing byte) decodes to: "Cr4ckm3_Rus7_x0r"
void rust_main(void) {
    ...
    pair64_t r6 = sub_00002320("Crackme Rust (XOR)\n", 0x13);
    sub_0000A0B0(r6.rax, r6.rdx);
    static const uint8_t k_local_91[16] = { 0x19, 0x28, 0x6e, 0x39, ... };
    memcpy(local_91, k_local_91, 16);
    local_81 = 0x5a;
    ...
    if ((v157 & 1) != 0) {
        pair64_t r197 = sub_00002320("Correct!\n", 9);
        sub_0000A0B0(r197.rax, r197.rdx);
    } else {
        pair64_t r179 = sub_00002320("Wrong!\n", 7);
        sub_0000A0B0(r179.rax, r179.rdx);
    }
}
```

### 2. 100% Static Guided Symbolic Deobfuscation — CodeDefender `main` (11 KB) & `xyvm #1` Stage-0 Packer (5.25 MB)
Without executing a single instruction on the host OS, OhMyBinary's symbolic engine (`256-bit AVX2 + 128-bit SSE4.1 + KnownBits + Taint Concretization`) strips hundreds of opaque predicates to expose the exact original calls:

```text
=== Guided Symbolic Deobfuscation (CodeDefender main, 100% Static — Zero Execution) ===
Function: sub_0050CB7D (RVA 0x0050CB7D)
Lifted: 49,154 native insns  |  Opaque branches folded: 260  |  Flag/Thunk stubs inlined: 271
XMM/SSE concrete ops: 17776  |  DSE pruned: 755 B  |  Termination: CLEAN RETURN (RAX = 0)

uint64_t sub_0050CB7D(uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9) {
    v_ret0 = sub_00001A61(0x140002250 /* "Hello World!\n" */); // @0050F716
    return 0;
}
```

```text
=== Guided Symbolic Deobfuscation (xyvm #1 Stage-0 EP, 100% Static — Zero Execution) ===
Function: start (RVA 0x00509000)  |  Lifted: 4,000 insns  |  Opaque branches folded: 502
  @005090B1  v_ret0 = sub_00509651(0x8fecd63f)                         // PEB kernel32 hash lookup
  @005090CA  v_ret1 = sub_005096B7(v_ret0, 0x7946c61b)                 // VirtualProtect hash
  @005090F7  v_ret2 = indirect_call(0x14050a000, 0x88, 4, ...)         // VirtualProtect(..., PAGE_READWRITE)
  @00509190  v_ret8 = sub_00509651(0xcef6e822, ...)                    // PEB ntdll hash lookup
  @00509221  v_ret14 = indirect_call(0xfffffffffffffffe, 0x11, 0, 0)   // NtSetInformationThread(ThreadHideFromDebugger)
```

### 3. Windows PE32+ ARM64 (`0xAA64`) SSA Decompiler, Exhaustive `.ombx` Chromium/Edge Scale & E-Graph MBA (`v3.0.0`)
- **`ARMsRace.exe` (Windows ARM64 PE, 846 KB — Full CFG + SSA + Structured C99)**: Zero crashes across all **2,494 functions**, **1,980/2,494 (79.4%) zero-`goto`**, automatic `ADRP+ADD`/`LDR` string & IAT resolution, stack buffer promotion, and counted `for`-loop recovery (`sub_0001AB30` -> `"v6nw6qq5ci1b"` XOR `3 + 2` -> `s3kr3tt0fl4g`):
```c
// [ARM64 SSA] blocks: 8 | insns: 43 -> 32 SSA ops (8 pruned) | locals: 3
uint32_t sub_0001AB30(uint64_t x0) {
    int32_t local_20;
    uint32_t local_1c;
    const char *local_10;

    local_10 = "v6nw6qq5ci1b";
    local_1c = 3;
    for (local_20 = 0; local_20 < 12; local_20++) {
        if ((*(int8_t *)(x0 + (int64_t)local_20) ^ (local_1c + 2)) != local_10[local_20]) {
            return 0;
        }
    }
    return 1;
}
```
- **E-Graph Equality Saturation + `msynth` Oracle (`egraph` / `simplify_mba_egraph`)**:
  - Quarkslab R5 semi-linear constant MBA: `((((x ^ 0xFF) | 0x9B) & 66) + (((0 - (x & 110)) - 1) | 81) + (x & 110) - 66) ^ 0xFF` -> **`0`**
  - Non-linear polynomial MBA: `((x ^ y) + 2 * (x & y)) * ((x | y) + (x & y))` -> **`(x + y) * (x + y)`**
  - OLLVM `cmov` MBA: `c ? ((a ^ b) + 2 * (a & b)) : ((a | b) - (a & b))` -> **`c ? (a + b) : (a ^ b)`**

---

## Benchmarks (`v3.0.0` — Measured on Real Production, Toolchain & Obfuscated Binaries)

Measured on Windows 11 x64 (JDK 25, `-Xmx4g`, 100% static analysis):

### Production Chromium & Edge Scale (`304.5 MB` & `364.9 MB` — Exhaustive Disk-Backed `.ombx` XREFs)

| Stage / Metric | `chrome.dll` (304.5 MB · 629,432 code funcs) | `msedge.dll` (364.9 MB · 1,567,281 code funcs) | Notes (`v2.1.0` -> `v3.0.0`) |
| --- | ---: | ---: | --- |
| `Image.open` (PE32+ + `.pdata`) | **1,130 ms** (`679,810` ranges) | **1,225 ms** (`1,633,203` ranges) | Supports up to `1 GiB` / `4M` `.pdata` entries |
| **Cold `Analysis` + Exhaustive `.ombx`** | **9.89 s** (**`14,628,477`** XREFs · `441.5 MB` DB) | **11.53 s** (**`16,746,983`** XREFs · `502.3 MB` DB) | **100% exhaustive** (**36.6x / 41.9x** vs `400K` cap) |
| **Retained Heap (Full Binary + `.ombx`)** | **384 MB** (`complete=true`) | **790 MB** (`complete=true`) | Positional `FileChannel` I/O (zero RAM table bloat) |
| **Warm `.ombx` Reopen (`openIfValid`)** | **1.86 ms** (`14,628,477` XREFs ready) | **3.86 ms** (`16,746,983` XREFs ready) | SHA-256 + range-verified persistent cache |
| **1,000x Random Live XREF Queries** | **`31.6 µs/q`** in · **`26.8 µs/q`** out · **`40.8 µs/q`** cnt | **`371.8 µs/q`** in · **`845.6 µs/q`** out · **`170.9 µs/q`** cnt | Sub-millisecond B-tree fence + binary search |
| `RttiScanner` (Multi-Inheritance Hierarchy) | **198 ms** (`455` VTables · `451` hierarchies · `89` MI) | **553 ms** (`585` VTables) | Full base-class hierarchy + secondary subobject VTables |
| `FlirtMatcher` (225 built-in sigs) | **63 ms** (`122` hits) | **97 ms** (`5,537` hits) | 256-bucket dispatch + custom `.ombflirt` pack support |
| `Triage.scan` (Parallel FindCrypt/5x) | **4,203 ms** (`236` findings) | **5,291 ms** (`358` findings) | Uses `.ombx` precomputed Top-100 called targets |
| Decompile 10 Medium–Large Funcs | **10.29 s** (`1,067` lines · **99.91% C99**) | **1.82 s** (`1,355` lines · **99.56% C99**) | Only `1` / `6` asm fallbacks (`182 ms/func` Edge) |
| Virtual Function Table Filter | **247 ms** (`629,432` rows) | **348 ms** (`1,567,281` rows) | Zero `Object[][]` allocation (`AbstractTableModel`) |

### Pure-Java Bulk FLIRT & TIL Compilers (Real VS18 MSVC `14.52.37025` Toolchains)

| Input Artifact | Command / API | Measured `v3.0.0` Output |
| --- | --- | --- |
| **`libvcruntime.lib`** (2.35 MB · 63 `.obj`s) | `--gen-flirt` / `LibPackGenerator` | **50 ms** -> **572** relocation-masked `.ombflirt` signatures |
| **`libcmt.lib`** (6.5 MB · 1,060 `.obj`s) | `--gen-flirt` / `LibPackGenerator` | **30 ms** -> **568** relocation-masked `.ombflirt` signatures (`rustpj.exe` hits **`3 -> 17 (+14)`**) |
| **`libconcrt.amd64.pdb`** (2.4 MB PDB) | `--gen-til` / `LibPackGenerator` | **255 ms** -> **`1,024` structs + `378` enums** lossless `.ombtil` round-trip |

### Real-World Crackmes & Protected Binaries

| Target Binary | Format / Arch / Size | Measured `v3.0.0` Result |
| --- | --- | --- |
| **`ARMsRace.exe`** | PE32+ ARM64 (`0xAA64`, 846 KB) | **2,494 / 2,494** funcs decompiled (0 crashes), **1,980 (79.4%) zero-`goto`**, `for`-loop + `ADRP` string/IAT recovery -> flag `s3kr3tt0fl4g` |
| **`crackme-state`** | ELF64 Rust (448 KB) | **522 / 522 (100%)** RFC-2603 Rust v0 `_R...` symbols demangled + **144** Rust Trait VTables -> flag `S7HVH.` |
| **`Zero4.exe`** | PE32+ MSVC C++ (215 KB) | **781** funcs, **0** remaining `&loc_00000000 +` base-relative artifacts (`GLOBAL_ADDR` fold) -> flag recovered statically |
| **`rustpj.exe`** | PE32+ Rust (125 KB) | `220 -> 136` SSA nodes, `0` unlifted asm, FH3 `__unwind` destructors, XOR decode `"Cr4ckm3_Rus7_x0r"`, `BinaryDiff` 515 funcs in **85 ms** |
| **`ctsamplevmp.exe`** | PE32+ VMProtect (114.1 MB) | `4,128` funcs + `13,783` XREFs + Blazytko 5x in **6.8 s**; 13,990-insn VM func (`74,933 -> 33,803` SSA nodes, `10,632` MBAs folded) |
| **`xyvm #1` (`crackme.exe`)** | PE32+ VM/Packer (5.25 MB) | Static symbolic devirt folded **502** opaque branches -> exposed `VirtualProtect` + `NtSetInformationThread(0x11)` |

---

## Key Capabilities

- **Verified x86/x64 & ARM64 SSA-C99 Decompilers (`F5`)**: Supports **PE32**, **PE32+ (x86-64 & Windows ARM64 `0xAA64`)**, **ELF32/ELF64 (x86/x64/ARM64)**, **Mach-O 64-bit & Universal/Fat**, and **Headerless Raw Shellcode (`Format.RAW`)** up to **1 GiB / 4M `.pdata` entries**. Full **ARM64 CFG + Braun SSA + Structured C99** (`Arm64Ssa` + `Arm64Decompiler` with `for`/`while`/`do-while`/`if-else`, `ADRP+ADD`/`LDR` & `MOVZ+MOVK` folding, stack arrays, and live `N`/`Shift+Y` local overrides). x86/x64 SSA adds `POPCNT`/`TZCNT`/`LZCNT`/`XADD`/`CMPXCHG`/`SETP`, `GLOBAL_ADDR(g)+rva` base-relative folding, SAILR/CMAT `goto` elimination, Granlund-Montgomery magic division, MSVC C++ EH (FH3/FH4) unwind mining, Go `pclntab` + Rust Trait VTables, **7 built-in TIL libraries** (`chromium_stl`, `linux_posix`, `crypto_structs`, `win32_core`, `ntdll_internals`, `pe_loader`, `network_crypto`), **280+ Win32/NTDLL/OpenSSL/POSIX API prototypes**, and **225+ 256-bucket FLIRT signatures (x86/x64 + ARM64) + external `.ombflirt`/`.json` pack loader**.
- **Exhaustive Disk-Backed `.ombx` XREF Store, Hex-Rays Edge-Case Decompiler Passes & Bulk FLIRT/TIL Compilers (`v3.0.0`)**:
  - **Disk-Backed Exhaustive XREF Database (`DiskXrefStore` · `~/.ohmybinary/cache/<sha256>.ombx`)**: Removes the `32 MB / 400K` XREF cap automatically for large binaries (`>= 15K` funcs or `> 32 MB` code). Uses parallel zero-string iced-x86/ARM64 scanning, streaming external K-way merge-sort, positional `FileChannel` I/O (zero Windows `MappedByteBuffer` handle locks), precomputed Top-100 called targets, and sub-millisecond `incoming`/`outgoing`/`data` queries across **14.6M–16.7M+ XREFs**.
  - **Hex-Rays Edge-Case Decompiler Upgrades**: Full **x87 FP stack (`ST0..ST7`)** SSA lifting (`FLD`/`FILD`/`FLDZ`/`FLD1`/`FLDPI`/`FSTP`/`FADD`/`FSUB`/`FMUL`/`FDIV`/`FCHS`/`FABS`/`FSQRT`/`FCOMI` + `double` `ST0` return), **bitfield shift-pair extraction folding** (`(x << L) >> R` -> `(x >> (R - L)) & mask`), **2-level compressed / biased / ARM64 jump-table `switch` recovery** (`SwitchMeta` grouped `case` labels up to 512 cases), **MSVC C++ multiple & virtual inheritance RTTI hierarchy + secondary subobject VTable & class struct synthesis**, and **Hex-Rays `__usercall` custom register-pair prototype annotations** (`@<reg>` / `@<hi:lo>`).
  - **Automated Bulk `.lib`/`.obj`/`.a`/`.o`/`.pdb`/`.h` -> `.ombflirt` & `.ombtil` Pipeline (`LibPackGenerator` · `--gen-flirt` · `--gen-til` · `Types` tab · MCP)**: Pure-Java COFF (standard + BigObj + `LNK_NRELOC_OVFL`) / GNU AR / ELF relocatable object / PE+PDB relocation-masked FLIRT generator and bulk `.h`/`.hpp`/`.pdb` -> `# OMBTIL01` `.ombtil` compiler & loader.
- **Debug Info, Demangling, Whole-Binary Patch Diffing & Programmable Scripting**:
  - **Pure-Java ELF DWARF (v2–v5) Parser (`DwarfReader`)** + **Rich PDB (`PdbReader.loadRich`)**: Recovers DWARF subprograms, C prototypes, `DW_OP_fbreg` locals, structs & enums directly from non-`SHF_ALLOC` ELF `.debug_*` sections; PDB TPI+DBI now recovers `LF_ENUM`, `LF_UNION`, and per-function `S_REGREL32`/`S_BPREL32`/`S_LOCAL` stack variable names.
  - **Full RFC-2603 Rust v0 + MSVC + Itanium C++ Demangler (`Demangler`)**: Handles `_R...` crates, generics, trait impls, closures, punycode, and backreferences.
  - **Whole-Binary Patch Diffing (`BinaryDiff` · `DiffPane` `BinDiff Binary...` · `bindiff` · MCP `diff_binaries`)**: Multi-stage exact-symbol, relocation-masked normalized SHA-256, and call-graph/3-gram Jaccard function matcher classifying `MATCHED`, `MODIFIED`, `ADDED`, and `REMOVED` functions.
  - **Live In-Process Java 25 & Python 3 Scripting (`ScriptRunner` · `Script` tab)**: Compiles and executes real Java 25 scripts in memory via `javax.tools.JavaCompiler` with `OmbApi omb` & `out` pre-injected (works inside the standalone `OhMyBinary.exe` app-image!), plus an authenticated `127.0.0.1` loopback Python 3 bridge.
- **Pure-Java E-Graph Equality Saturation + `msynth` Oracle MBA Simplifier (`EGraphMba`)**: Handles linear, non-linear polynomial, modular-inverse affine composition, Quarkslab semi-linear constant MBAs (including cases where LLVM 22 fails to fold), recursive De Morgan NOT pushdown (`getFreelyInvertedImpl`), type-cast MBAs, and OLLVM `cmov` ternary MBAs with periodic E-graph resets, incremental 32-vector signature e-class learning, and randomized 64-bit equivalence verification.
- **100% Static Guided Symbolic, VMP SSA Passes & Partial CFG Devirtualizer (`IR / SSA` · `devirt` · `vmdevirt` · `partial_cfg` · `egraph`)**:
  - **VMP SSA Deobfuscation Passes**: Intra-block `MemoryCoalescing` (in-place byte-mask grouping) + backward `PartialOverlapDSE` + 2-stage `@__undef` pop-clobber barriers, `KnownIndexSelect` (2-value `KnownBits` indexed stack/SIB loads -> `SELECT`), read-only `.rdata` `ConstantConcretization`, and lightweight `SynthesizeFlags` predicate recovery.
  - **Partial CFG + `Reprove` Loop-PHI Explorer (`VmDevirt.explorePartialCfgWithReprove`)**: Explores obfuscated loops in O(1) rounds via induction-register PHI promotion and by-value next-PC slicing without unrolling thousands of iterations.
  - **256-bit AVX/AVX2 (`YMM0–YMM15`) + Full 128-bit SSE4.1 (`Sse128`) + 64-bit Carry-Aware `KnownBits` + Taint-Based Concretization**: Evaluates 130+ SIMD instructions with algebraic absorbing identities, concrete `RSP` byte forwarding, and `Clang -O2` C99 native patch compilation (`RecompilePatcher.compileCtoPatch`).
  - **Anti-Emulation & Anti-VM Hardened Static Emulator**: Exact **80-bit x87 `FPREM`** (preserves all 64 significand bits when `|ST0| < |ST1|`), `FBLD`/`FBSTP`/`FYL2XP1`/`FFREE`/`FINCSTP`, bare-metal consistent `CPUID` (`ECX[31]=0`, `0x40000000 == invalid leaf`), monotonic `RDTSC`/`RDTSCP`, Intel SDM `XSETBV` (`#GP(0)` validation), mode-accurate `SGDT`/`SIDT` (10B 64-bit vs 6B 32-bit), `INVD`/`WBINVD`, `SMSW` CR0 modeling, and `jmp -1` (`EB FF`) overlapping instruction recovery.
- **Blazytko 5x Obfuscation Triage & PE Spoofing Detection (`Crypto / Triage` · `Ctrl+Shift+T`)**: Computes Dominator-Tree **CFF `FlatteningScore` (`>= 0.90`)**, **Cyclomatic Complexity (`E - V + 2`)**, **Large Basic Block** average density, universal **Byte-Set Instruction Overlap** with one-click **"Exclude Overlap Garbage"** cross-filter, **x86/x64 & ARM64 3-Gram Uncommon Code** scoring, **Unique-Caller API Fan-In & API-Hashing Resolver Pair** detection, plus Windows kernel **`SectionAlignment < 0x1000` single-RWX PE header spoofing** (`NumberOfSections == 0` / fake RO/NX headers) and `.llvmbc` bitcode extraction.
- **Built-in 30-Tool Static MCP Server (`--mcp`)**: Zero-dependency JSON-RPC 2.0 stdio server (`generate_flirt_pack`, `generate_til_pack`, `diff_binaries`, `demangle_symbol`, `get_binary_fingerprint`, `analyze_obfuscation_metrics`, `analyze_cpp_eh`, `analyze_go_rust_metadata`, `explore_partial_cfg`, `get_call_sites`, `lookup_api_signature`, `simplify_mba_egraph`, line-sliced `decompile`, `deobfuscate_symbolic`, `devirtualize_vm`, `disassemble`, `xrefs`, `search_aob`, `triage`, `emulate_static`, `import_header`, `load_til`, `set_signature`, `set_call_signature`, and more).
- **Whole-Program Parallel Type & Signature Propagation (`Y`) + Large-Binary Performance**: Multi-core `parallelStream()` propagation, persistent disk index cache (`~/.ohmybinary/cache/<sha256>.ombidx`, `~15 ms` warm reload), non-blocking background multi-core incremental indexing, and `Clang -O2` bit-for-bit Differential Equivalence Proofs.
- **Interactive Reverse-Engineering Workflow**: Clickable `NavBar`, full-binary/function `Disassembly` toggle, character-selectable `Graph` with minimap, pinnable `Xrefs`, **`Load TIL` + `Gen STL/Rust` + `Import .h` + `+ Field` struct/union editor**, `Ctrl+Shift+U` C++ EH toggle, `Alt+Y` call-site prototype override, `Shift+Y` local retype, `Ctrl+Shift+K` Stack Frame editor, `\` cast toggle, `P`/`Alt+P` manual functions, `D`/`A`/`*`/`U` Hex data definitions, `Ctrl+Alt+K` Keypatch inline assembler, PDB DBI+TPI import, live `EN / KO` UI switcher, and `OmbApi` SDK.
- **Host-Safe Native Win32 x64 + GDB Remote RSP Debugger (`Ctrl+Shift+D`)**: Local Win32 Launch/Attach, software `INT3` BP with **automatic SW -> CPU `DR0–DR3` Hardware EXEC BP fallback** (defeats Job Object CoW memory-limit anti-debug), **CRC-stealth CPU `DR0–DR3` Hardware Breakpoints & Memory Watchpoints (`EXEC` / `WRITE` / `R/W`, 1/2/4/8B)**, target-induced `TARGET_SINGLE_STEP` classification, **pure-Java TCP GDB Remote Serial Protocol (RSP) client** for QEMU/Linux `gdbserver`/kernel stubs, `dbghelp` live symbol resolution, `PAGE_GUARD` OEP + built-in Scylla IAT Rebuilder, and live process dumper (`Ctrl+Shift+A`) — all dynamic actions gated by persistent safety banners and default-Cancel confirmations.

---

## Quick Start

### Download Portable Release
Download `OhMyBinary-3.0.0.zip` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/whatsmyfuture/OhMyBinary/releases/latest), extract the full folder, and launch `OhMyBinary.exe` (self-contained runtime, no external JDK needed).

### Headless Bulk FLIRT / TIL Pack Compilers (`--gen-flirt` / `--gen-til`)

```powershell
OhMyBinary.exe --gen-flirt "C:\path\to\libs\or\libcmt.lib" custom_msvc.ombflirt
OhMyBinary.exe --gen-til   "C:\path\to\sdk_headers_or.pdb"  custom_sdk.ombtil
```

### Build from Source (Windows 11 x64, JDK 25 + VS LLVM Clang/LLD)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\omb.ps1 test
powershell -NoProfile -ExecutionPolicy Bypass -File .\desktop.ps1 build
powershell -NoProfile -ExecutionPolicy Bypass -File .\desktop.ps1 run -File path\to\sample.exe
```

### Built-in MCP Server (Cursor / Antigravity / Any MCP 2024-11-05 Client)

```json
{
  "mcpServers": {
    "ohmybinary": {
      "command": "OhMyBinary.exe",
      "args": ["--mcp", "C:\\path\\to\\binary.exe"]
    }
  }
}
```

### Verification & Packaging

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\desktop.ps1 test -File "$HOME\Downloads\rustpj.exe"
powershell -NoProfile -ExecutionPolicy Bypass -File .\desktop.ps1 package -Destination release\OhMyBinary-3.0.0
powershell -NoProfile -ExecutionPolicy Bypass -File .\desktop\qa\PackageTest.ps1 -Archive release\OhMyBinary-3.0.0.zip
```

---

## Essential Shortcuts

| Key | Action | Key | Action |
| --- | --- | --- | --- |
| `Ctrl+Shift+O` | Open Raw Shellcode / `.bin` | `F5` / `Ctrl+\` | Pseudocode / Synced Split C |
| `Ctrl+K` / `F1` | Command Palette | `Space` | Toggle Disassembly / Graph |
| `Y` / `Shift+Y` / `Alt+Y` | Signature / Local Type / Force Call Cast | `M` / `T` | Enum Bitflag / Struct Offset |
| `R` / `H` / `\` / `Ctrl+Shift+U` | Char / Dec-Hex / Hide Casts / C++ EH Unwind | `P` / `Alt+P` | Make Function / Edit Bounds |
| `Ctrl+Alt+K` | Keypatch Inline Assembler | `Ctrl+Shift+K` | Stack Frame Viewer |
| `Shift+F1` | Local Types + `.h` Header Import | `Ctrl+Shift+D` | Live x64 Debugger (`DR0–DR3` HWBP) |

See [GUI_EN.md](GUI_EN.md) for the complete reference.

---

## Security Notice

All static analysis views (`Disassembly`, `Graph`, `Pseudocode`, `IR / SSA`, `Guided Symbolic Deobfuscator`, `Static Emulator`, `Triage`, `Hex`, and `--mcp` mode) never execute the analyzed binary on your host OS. Dynamic debugging and automated unpacking execute code on the host OS and should only be used inside an isolated VM/sandbox.

## Donate (Crypto)

If OhMyBinary saves you time in reverse engineering or deobfuscation, you can support ongoing development via crypto:

| Coin / Network | Address |
| --- | --- |
| **BTC** (Bitcoin) | `bc1q36esvffrdjy47ty7xthq90xsxjjwptq7j5ufe5` |
| **ETH / EVM** (ETH · USDT · USDC — ERC-20 / Base / Arbitrum / BSC) | `0x7C864955f63D9183e1Efb6A6ff7A4465237ffF53` |
| **XMR** (Monero) | `42hwSj3S8sjiNSk45u9juZMhUZzTxKwyrMgcyMbgbNBXARqt25BbZc3MJASy9VtVsFVBy9PVCkAurQT9ZJRCgXrC3nJjm5d` |
| **SOL** (Solana / USDC-SPL) | `GZgwAHDt1Mmc95E5J36BRBdii4orGYCxHNtYbaphD3mm` |
| **LTC** (Litecoin) | `ltc1qyddlstzhx2yvaw3u69n0twt6dasgk5dpag7fnk` |
| **TRX / USDT (TRC-20)** | `TAiKdLvXuPJCCYoReTPSEihnWFR2WJNDc2` |

## Development Note

This project was developed with AI assistance using **Gemini** and **ChatGPT**, with decompiler outputs, static symbolic deobfuscation passes, hardware debugger features, and UI workflows verified via automated tests and real binaries.

## License

Licensed under the **MIT + NO CLAUDE License (MITNC-1.0)** (`LicenseRef-MITNC-1.0`, source-available) — see [LICENSE](LICENSE).

- Free for personal, academic, and commercial use, modification, distribution, and resale for all non-Excluded parties under MIT-style terms.
- Explicitly excludes Anthropic, PBC, its affiliates, and Claude/Anthropic AI pipelines from all license grants and text-and-data-mining rights (EU Directive 2019/790 Art. 4(3)).
- Third-party runtime dependencies ([FlatLaf](desktop/THIRD-PARTY.txt) Apache-2.0, [iced-x86](desktop/THIRD-PARTY.txt) MIT, OpenJDK GPLv2+CPE) remain under their own respective licenses.
