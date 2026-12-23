# OhMyBinary

[![Release](https://img.shields.io/github/v/release/whatsmyfuture/OhMyBinary?color=2f81f7&label=Release)](https://github.com/whatsmyfuture/OhMyBinary/releases/latest)
[![Build & Release](https://img.shields.io/github/actions/workflow/status/whatsmyfuture/OhMyBinary/release.yml?label=CI%20Build)](https://github.com/whatsmyfuture/OhMyBinary/actions/workflows/release.yml)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0078D6.svg)](#quick-start)

**A portable Windows reverse-engineering IDE featuring a verified SSA-C99 & ARM64 decompiler (PE32/PE32+ · ELF32/ELF64 · Mach-O 64/Universal · Raw Shellcode `.bin`) with SAILR `goto`-elimination, MSVC C++ EH (FH3/FH4) & Go/Rust (`pclntab` + Garble fallback / Trait VTable) metadata recovery, a pure-Java E-Graph Equality Saturation + `msynth` MBA simplifier, Blazytko 5x obfuscation triage & kernel RWX PE spoof detection, Partial CFG + Reprove Loop-PHI devirtualization, 26-tool built-in static MCP server, and a native Win32 FFM x64 (auto HW-BP fallback) + GDB Remote RSP debugger.**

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

### 3. Windows PE32+ ARM64 (`0xAA64`) & Pure-Java E-Graph MBA Simplifier (`EGraphMba`)
- **`ARMsRace.exe` (Windows ARM64 PE, 846 KB)**: Loads 2,494 functions via 8-byte `.pdata`, 84 Win32 imports, and 20,984 XREFs; decompiles `sub_0001ABE0` (`GetStdHandle`, `WriteConsoleA`, `IsDebuggerPresent`, `ExitProcess`) and `sub_0001AB30` (`0` unlifted asm, `"v6nw6qq5ci1b"` XOR `3 + 2` -> `s3kr3tt0fl4g`).
- **E-Graph Equality Saturation + `msynth` Oracle (`egraph` / `simplify_mba_egraph`)**:
  - Quarkslab R5 semi-linear constant MBA: `((((x ^ 0xFF) | 0x9B) & 66) + (((0 - (x & 110)) - 1) | 81) + (x & 110) - 66) ^ 0xFF` -> **`0`**
  - Non-linear polynomial MBA: `((x ^ y) + 2 * (x & y)) * ((x | y) + (x & y))` -> **`(x + y) * (x + y)`**
  - OLLVM `cmov` MBA: `c ? ((a ^ b) + 2 * (a & b)) : ((a | b) - (a & b))` -> **`c ? (a + b) : (a ^ b)`**
- **114 MB VMProtect Stress Test (`ctsamplevmp.exe`)**: Parses 4,128 functions + 13,783 XREFs + full Blazytko 5x triage in **6.8 s**, and decompiles a 13,990-instruction (`74,933 -> 33,803` SSA nodes, `10,632` MBAs folded) protected function without OOM or hang.

---

## Key Capabilities

- **Verified SSA-C99 & ARM64 Decompiler (`F5`)**: Supports **PE32 (x86 `cdecl`/`stdcall`/`fastcall`/`thiscall`)**, **PE32+ (x86-64 & Windows ARM64 `0xAA64` with 8B `.pdata` & `ADRP` resolution)**, **ELF32 (x86)**, **ELF64 (x64 / ARM64)**, **Mach-O 64-bit & Universal/Fat (macOS/iOS x64 & Apple Silicon ARM64 with `LC_FUNCTION_STARTS`)**, and **Headerless Raw Shellcode (`Format.RAW`)**. Includes **SAILR shared-epilogue `goto` elimination & `CMAT` backward-goto loop collapse**, **Granlund-Montgomery magic-number division & linear-scale modulo (`/ 10`, `% 10`, `/ 7`, signed `/ 2^k`)**, **MSVC x64 C++ EH (FH3/FH4) unwind metadata + funclet mining** with collapsible `C++ EH` (`Ctrl+Shift+U`) banners, **Go `pclntab` (1.2–1.26 + Garble wiped-magic structural fallback) & `abi.Type`**, **Rust `rustc` + Trait Object VTable recovery**, **parameterized MSVC STL (`std::vector`/`list`/`map`/`string`/`wstring`/`shared_ptr`) & Rust (`Vec`/`slice`) layout generators (`Gen STL/Rust`)**, **Win64 SEH `__try`/`__except`/`__finally` scopes**, **variadic `printf`/`sprintf`/`snprintf` format-string arguments**, VEX 3-operand AVX/AVX2 scalar/packed ops, `Alt+Y` Call-Site Prototype Override, **4 built-in TIL libraries** + `union` + **240+ Win32/NtDll/WinHTTP/BCrypt/POSIX APIs** + **90+ parallel FLIRT signatures**.
- **Pure-Java E-Graph Equality Saturation + `msynth` Oracle MBA Simplifier (`EGraphMba`)**: Handles linear, non-linear polynomial, modular-inverse affine composition, Quarkslab semi-linear constant MBAs (including cases where LLVM 22 fails to fold), recursive De Morgan NOT pushdown (`getFreelyInvertedImpl`), type-cast MBAs, and OLLVM `cmov` ternary MBAs with periodic E-graph resets, incremental 32-vector signature e-class learning, and randomized 64-bit equivalence verification.
- **100% Static Guided Symbolic, VMP SSA Passes & Partial CFG Devirtualizer (`IR / SSA` · `devirt` · `vmdevirt` · `partial_cfg` · `egraph`)**:
  - **VMP SSA Deobfuscation Passes**: Intra-block `MemoryCoalescing` (in-place byte-mask grouping) + backward `PartialOverlapDSE` + 2-stage `@__undef` pop-clobber barriers, `KnownIndexSelect` (2-value `KnownBits` indexed stack/SIB loads -> `SELECT`), read-only `.rdata` `ConstantConcretization`, and lightweight `SynthesizeFlags` predicate recovery.
  - **Partial CFG + `Reprove` Loop-PHI Explorer (`VmDevirt.explorePartialCfgWithReprove`)**: Explores obfuscated loops in O(1) rounds via induction-register PHI promotion and by-value next-PC slicing without unrolling thousands of iterations.
  - **256-bit AVX/AVX2 (`YMM0–YMM15`) + Full 128-bit SSE4.1 (`Sse128`) + 64-bit Carry-Aware `KnownBits` + Taint-Based Concretization**: Evaluates 130+ SIMD instructions with algebraic absorbing identities, concrete `RSP` byte forwarding, and `Clang -O2` C99 native patch compilation (`RecompilePatcher.compileCtoPatch`).
  - **Anti-Emulation & Anti-VM Hardened Static Emulator**: Exact **80-bit x87 `FPREM`** (preserves all 64 significand bits when `|ST0| < |ST1|`), `FBLD`/`FBSTP`/`FYL2XP1`/`FFREE`/`FINCSTP`, bare-metal consistent `CPUID` (`ECX[31]=0`, `0x40000000 == invalid leaf`), monotonic `RDTSC`/`RDTSCP`, Intel SDM `XSETBV` (`#GP(0)` validation), mode-accurate `SGDT`/`SIDT` (10B 64-bit vs 6B 32-bit), `INVD`/`WBINVD`, `SMSW` CR0 modeling, and `jmp -1` (`EB FF`) overlapping instruction recovery.
- **Blazytko 5x Obfuscation Triage & PE Spoofing Detection (`Crypto / Triage` · `Ctrl+Shift+T`)**: Computes Dominator-Tree **CFF `FlatteningScore` (`>= 0.90`)**, **Cyclomatic Complexity (`E - V + 2`)**, **Large Basic Block** average density, universal **Byte-Set Instruction Overlap** with one-click **"Exclude Overlap Garbage"** cross-filter, **x86/x64 & ARM64 3-Gram Uncommon Code** scoring, **Unique-Caller API Fan-In & API-Hashing Resolver Pair** detection, plus Windows kernel **`SectionAlignment < 0x1000` single-RWX PE header spoofing** (`NumberOfSections == 0` / fake RO/NX headers) and `.llvmbc` bitcode extraction.
- **Built-in 26-Tool Static MCP Server (`--mcp`)**: Zero-dependency JSON-RPC 2.0 stdio server (`get_binary_fingerprint`, `analyze_obfuscation_metrics`, `analyze_cpp_eh`, `analyze_go_rust_metadata`, `explore_partial_cfg`, `get_call_sites`, `lookup_api_signature`, `simplify_mba_egraph`, line-sliced `decompile`, `deobfuscate_symbolic`, `devirtualize_vm`, `disassemble`, `xrefs`, `search_aob`, `triage`, `emulate_static`, `import_header`, `load_til`, `set_signature`, `set_call_signature`, and more).
- **Whole-Program Parallel Type & Signature Propagation (`Y`) + Large-Binary Performance**: Multi-core `parallelStream()` propagation, persistent disk index cache (`~/.ohmybinary/cache/<sha256>.ombidx`, `~15 ms` warm reload), non-blocking background multi-core incremental indexing, and `Clang -O2` bit-for-bit Differential Equivalence Proofs.
- **Interactive Reverse-Engineering Workflow**: Clickable `NavBar`, full-binary/function `Disassembly` toggle, character-selectable `Graph` with minimap, pinnable `Xrefs`, **`Load TIL` + `Gen STL/Rust` + `Import .h` + `+ Field` struct/union editor**, `Ctrl+Shift+U` C++ EH toggle, `Alt+Y` call-site prototype override, `Shift+Y` local retype, `Ctrl+Shift+K` Stack Frame editor, `\` cast toggle, `P`/`Alt+P` manual functions, `D`/`A`/`*`/`U` Hex data definitions, `Ctrl+Alt+K` Keypatch inline assembler, PDB DBI+TPI import, live `EN / KO` UI switcher, and `OmbApi` SDK.
- **Host-Safe Native Win32 x64 + GDB Remote RSP Debugger (`Ctrl+Shift+D`)**: Local Win32 Launch/Attach, software `INT3` BP with **automatic SW -> CPU `DR0–DR3` Hardware EXEC BP fallback** (defeats Job Object CoW memory-limit anti-debug), **CRC-stealth CPU `DR0–DR3` Hardware Breakpoints & Memory Watchpoints (`EXEC` / `WRITE` / `R/W`, 1/2/4/8B)**, target-induced `TARGET_SINGLE_STEP` classification, **pure-Java TCP GDB Remote Serial Protocol (RSP) client** for QEMU/Linux `gdbserver`/kernel stubs, `dbghelp` live symbol resolution, `PAGE_GUARD` OEP + built-in Scylla IAT Rebuilder, and live process dumper (`Ctrl+Shift+A`) — all dynamic actions gated by persistent safety banners and default-Cancel confirmations.

---

## Quick Start

### Download Portable Release
Download `OhMyBinary-2.0.1.zip` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/whatsmyfuture/OhMyBinary/releases/latest), extract the full folder, and launch `OhMyBinary.exe` (self-contained runtime, no external JDK needed).

### Build from Source (Windows 11 x64, JDK 25 + VS LLVM Clang/LLD)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\omb.ps1 test
powershell -NoProfile -ExecutionPolicy Bypass -File .\desktop.ps1 build
powershell -NoProfile -ExecutionPolicy Bypass -File .\desktop.ps1 run -File path\to\sample.exe
```

### Built-in MCP Server (Claude / Cursor / Antigravity)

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
powershell -NoProfile -ExecutionPolicy Bypass -File .\desktop.ps1 package -Destination release\OhMyBinary-2.0.1
powershell -NoProfile -ExecutionPolicy Bypass -File .\desktop\qa\PackageTest.ps1 -Archive release\OhMyBinary-2.0.1.zip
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

Licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — see [LICENSE](LICENSE).

- Modifications distributed as binaries **or** exposed over a network (e.g., cloud/SaaS API or hosted MCP wrappers) must make their complete corresponding source code available under AGPL-3.0.
- Third-party runtime dependencies ([FlatLaf](desktop/THIRD-PARTY.txt) Apache-2.0, [iced-x86](desktop/THIRD-PARTY.txt) MIT, OpenJDK GPLv2+CPE) are fully compatible with AGPL-3.0.
