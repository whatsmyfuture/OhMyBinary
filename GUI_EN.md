# OhMyBinary 3.0.0 — English User Guide & Shortcuts

OhMyBinary is a self-contained portable Windows x64 reverse-engineering IDE featuring verified x86/x64 & ARM64 CFG/SSA-C99 decompilers (PE32 / PE32+ / ELF32 / ELF64 / Mach-O 64 & Universal / Raw Shellcode), disk-backed exhaustive `.ombx` XREFs (16.7M+ XREFs on 365 MB `msedge.dll`), pure-Java `.lib`/`.obj`/`.a`/`.o`/`.pdb`/`.h` -> `.ombflirt` & `.ombtil` bulk compilers, x87 FP stack / bitfield / 2-level switch / multi-inheritance C++ RTTI / `__usercall` recovery, SAILR `goto` elimination, ELF DWARF (v2–v5) & PDB locals/enums, RFC-2603 Rust v0 demangler, whole-binary BinDiff, live Java 25 & Python 3 scripting, pure-Java E-Graph + `msynth` MBA simplification, Blazytko 5x triage, 30-tool built-in static MCP stdio server, and a native Win32 FFM x64 (auto HW-BP fallback) + GDB Remote RSP debugger.

---

## Core Shortcuts

| Shortcut | Action |
| --- | --- |
| `Ctrl+O` | Open binary (`PE32/PE32+`, `ELF32/ELF64`, `Mach-O 64/Universal`, or auto-prompt Raw Shellcode `.bin`) |
| `Ctrl+Shift+O` | Open Raw Binary / Shellcode (`.bin` / `.dmp` / `.sc`) with ISA, Base Address, and Entry Offset dialog |
| `Ctrl+K` / `F1` | Command Palette (search and run any action) |
| `Space` | Toggle between `Disassembly` and `Graph` (CFG) |
| `F5` | Open `Pseudocode` (SSA-C99 / ARM64 C) |
| `Ctrl+\` | Toggle side-by-side synced Split View (`Disassembly` or `Graph` + live `Pseudocode`) |
| `\` / `Ctrl+Shift+U` | Toggle redundant cast hiding / Toggle MSVC C++ EH `__wind`/`__unwind` metadata in `Pseudocode` |
| `Alt+Left` / `Alt+Right` / `Mouse4` / `Mouse5` / `Esc` | Global Back / Forward history |
| `Alt+Shift+Left` / `Alt+Shift+Right` | Per-tab Back / Forward history |
| `Ctrl+G` | Jump to address (RVA or VA) / Filter functions |
| `Ctrl+Shift+F` | Whole-binary search (wildcard AOB `80 39 ?? 75`, instructions, constants, strings) |
| `X` / `Alt+X` | Show incoming & outgoing Cross-References (pinnable, searchable, kind-filtered) |
| `F2` / `N` | Rename function or local stack variable at caret |
| `Y` / `Shift+Y` / `Alt+Y` | Set function signature (parallel propagation) / Local variable type / Force Call-Site Prototype (indirect cast) |
| `Ctrl+Shift+K` | Open interactive Stack Frame Layout editor |
| `R` / `H` / `M` | Toggle constant as `'char'`, decimal/hex, or Windows SDK Enum / Bitflag (`PAGE_EXECUTE_READWRITE`, etc.) |
| `T` / `Shift+F1` | Apply struct field offset / Open Local Types (`Load TIL`, `Import .h`, `+ Field` struct/union editor, RTTI VTables) |
| `P` / `Alt+P` | Make Function at cursor / Edit Function start & end bounds |
| `Ctrl+Alt+K` | Keypatch — inline x86-64 assembler patch with automatic NOP padding |
| `Ctrl+Alt+S` | Sigmaker — generate unique wildcard AOB signature |
| `D` / `A` / `*` / `U` | In `Hex / Data`: cycle `db/dw/dd/dq`, define ASCII string, define array, undefine |
| `Ctrl+;` / `Ctrl+B` | Edit address comment / Toggle bookmark (`Ctrl+Z` / `Ctrl+Y` undo/redo in Notes) |
| `Shift+F12` / `Ctrl+I` | Open Strings / Imports browser |
| `Ctrl+Shift+P` | Open Batch Automation & Static Emulation Script Console |
| `Ctrl+Shift+D` | Open Live Debugger (Win32 x64 `INT3`/`DR0–DR3` HWBP + TCP **GDB Remote RSP** for QEMU/Linux/Kernel) |
| `Ctrl+Shift+A` | Open Live Process Inspector & Module Memory Dumper |

### Graph Controls
- **Plain mouse wheel**: vertical scroll
- **`Ctrl` + mouse wheel**: pointer-centered zoom
- **Drag text inside a block**: character-level text selection (`Ctrl+C` copies exact snippet)
- **Drag block header**: reposition basic block
- **Drag background**: pan canvas
- **Minimap (bottom-right)**: click or drag to jump anywhere in large CFGs

---

## Script Console Commands (`Ctrl+Shift+P`)

```text
info                          # Binary metadata, sections, SHA-256
funcs [filter]                # List discovered/unwind functions
dis <rva> [limit]             # Disassemble function
ssac <rva>                    # Print SSA-C99 pseudocode
verify <rva>                  # Run Clang -O2 differential equivalence check
devirt <rva> [steps]          # Run 100% static Guided Symbolic Deobfuscator
vmdevirt <rva> [steps]        # Run 100% static Stack/Threaded VM Devirtualizer (De-NOR + C99)
recompile_c <rva>             # Devirtualize to C99 & compile Clang -O2 x64 native patch bytes
load_til <preset|all>         # Load built-in TIL (win32_core, ntdll_internals, pe_loader, network_crypto, chromium_stl, linux_posix, crypto_structs)
load_til_file <path.ombtil>   # Load a compiled portable .ombtil type library into Local Types
gen_flirt <in> <out.ombflirt> # Compile .lib/.obj/.a/.o/PE+PDB into relocation-masked .ombflirt pack
gen_til <in> <out.ombtil>     # Compile .h/.hpp directory or .pdb into portable .ombtil type library
disk_xrefs                    # Inspect active disk-backed exhaustive .ombx XREF store stats
bindiff <other_binary>        # Whole-binary patch diff (MATCHED/MODIFIED/ADDED/REMOVED functions)
callsig <rva> <C func ptr>    # Force call-site prototype cast (Alt+Y) on an indirect call RVA
mba <expr>                    # Simplify linear/nonlinear/polynomial MBA expression (SiMBA + E-Graph)
egraph <expr> [bits]          # Run pure-Java E-Graph Equality Saturation + msynth oracle directly
metrics [no-overlap]          # Run Blazytko 5x obfuscation & API fan-in metrics
cpp_eh [rva]                  # Inspect MSVC x64 C++ EH (FH3/FH4) unwind & mined destructors/VTables
go_rust                       # Scan Go pclntab (with Garble fallback) & Rust Trait Object VTables
partial_cfg <rva> [blocks]    # Run Tickling VMP Partial CFG + Reprove Loop-PHI explorer
callsites <rva> [limit]       # List call sites with SSA-recovered constant/global/string arguments
decrypt_strings <rva>         # Batch-emulate string decryptor call sites (with deduplication set)
api_sig <name>                # Lookup built-in Win32/ntdll API C prototype
stl_gen <kind> [T] [tag]      # Instantiate MSVC STL (vector/list/map/string/shared_ptr) or Rust Vec
import_header <path.h>        # Parse C/C++ structs, enums, typedefs, #defines
propagate_types               # Run whole-program type & signature propagation
sigtype <rva> <C signature>   # Set function signature + propagate across callgraph
ltype <rva> <slot> <type>     # Override local variable type
stack <rva>                   # Dump stack frame layout
enum <value>                  # Lookup matching Windows SDK enum / bitflag names
patch_asm <rva> <asm>         # Inline assemble & patch bytes into Hex buffer
make_func <rva>               # Define function at cursor RVA
emulate <rva> [reg=val...]    # 100% static sandboxed x86-64 emulation
for_funcs <filter> : <cmd>    # Batch-run any command across matching functions
```

---

## Built-in MCP Server (`--mcp`)

Connect Cursor, Antigravity, or any MCP 2024-11-05 client directly to OhMyBinary with zero paid external tools:

```json
{
  "mcpServers": {
    "ohmybinary": {
      "command": "OhMyBinary.exe",
      "args": ["--mcp", "C:\\path\\to\\target.exe"]
    }
  }
}
```

Available 30 **100% static** tools:
`get_binary_info`, `get_binary_fingerprint`, `list_functions`, `disassemble`, `decompile`, `deobfuscate_symbolic`, `devirtualize_vm`, `explore_partial_cfg`, `simplify_mba_egraph`, `xrefs`, `get_call_sites`, `search_aob`, `list_strings`, `triage`, `analyze_obfuscation_metrics`, `analyze_cpp_eh`, `analyze_go_rust_metadata`, `flirt_scan`, `generate_flirt_pack`, `emulate_static`, `rename_symbol`, `add_comment`, `import_header`, `load_til`, `generate_til_pack`, `lookup_api_signature`, `set_signature`, `set_call_signature`, `diff_binaries`, `demangle_symbol`.

---

## Host Safety Notice

- All static views (`Disassembly`, `Graph`, `Pseudocode`, `IR / SSA`, `Guided Symbolic Deobfuscator`, `Static Emulator`, `Triage`, `Hex`, and `--mcp` mode) **never execute** target binary code on your host OS.
- Dynamic tools (`Debugger`, `Auto-Unpack`, `Process Inspector`, and Clang SEH equivalence runner) are clearly marked `[Dynamic]` and guarded by persistent warning banners + default-Cancel confirmation dialogs. Only use dynamic execution inside an isolated VM/sandbox when inspecting untrusted or packed samples.
