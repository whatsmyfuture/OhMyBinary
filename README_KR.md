# OhMyBinary (한국어 안내)

[![Release](https://img.shields.io/github/v/release/whatsmyfuture/OhMyBinary?color=2f81f7&label=Release)](https://github.com/whatsmyfuture/OhMyBinary/releases/latest)
[![Build & Release](https://github.com/whatsmyfuture/OhMyBinary/actions/workflows/release.yml/badge.svg)](https://github.com/whatsmyfuture/OhMyBinary/actions/workflows/release.yml)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)

**365 MB · 156만 함수 크로미움/Edge급 대형 바이너리까지 확장된 PE32/PE32+ · ELF32/ELF64 · Mach-O 64/Universal · Raw 셸코드(`.bin`) x86/x64 & ARM64 CFG/SSA-C99 디컴파일러 · 순수 Java ELF DWARF(v2–v5) & PDB 지역변수/Enum · RFC-2603 Rust v0 디맹글러 · 전체 바이너리 BinDiff 패치 비교 · 내장 Java 25 & Python 3 실시간 스크립팅 · 순수 Java E-Graph + `msynth` MBA 단순화 · Blazytko 5종 트리아지 · 내장 28종 정적 MCP 서버 · Win32(자동 HW-BP 폴백) + GDB Remote RSP 디버거를 하나로 담은 Windows 포터블 리버싱 IDE.**

[English README](README.md) · [English User Guide](GUI_EN.md) · [한국어 상세 가이드 및 단축키](GUI.md)

![OhMyBinary 2.0.0 SSA-C99 Pseudocode with C++ EH](docs/img/pseudocode-dark.png)
![OhMyBinary 2.0.0 Blazytko 5x Obfuscation Triage](docs/img/triage-v2-dark.png)
![OhMyBinary 2.0.0 Windows PE32+ ARM64 Decompiler](docs/img/arm64-pe-dark.png)
![OhMyBinary 2.0.0 Guided Symbolic Deobfuscator](docs/img/symbolic-deobf-dark.png)

## 핵심 기능 요약
- **x86/x64 & ARM64 SSA-C99 디컴파일러 (`F5`) & 크로미움급 대용량 스케일링 (v2.1.0)**: PE32/PE32+(x64·Windows ARM64) · ELF32/ELF64 · Mach-O 64/Universal · Raw 셸코드 지원(최대 1 GiB · 400만 `.pdata` 엔트리). **ARM64 CFG + Braun SSA + 구조화 C99(`for`/`while`/`do-while`/`if-else`, `ADRP`/`MOVZ+MOVK` 폴딩, 스택 배열, `N`/`Shift+Y` 지역변수 오버라이드)**, 가상 `AbstractTableModel` 함수 목록(`msedge.dll` 156만 함수 0-할당 필터링), `O(log N)` `.pdata` 이진 탐색, `GLOBAL_ADDR+rva` 폴딩·`POPCNT`/`TZCNT`/`LZCNT`/`XADD`/`CMPXCHG`/`SETP` 리프팅, **225+ 256-버킷 FLIRT(x86/x64+ARM64) & 외부 `.ombflirt`/`.json` 로더**, **7종 TIL(`chromium_stl`/`linux_posix`/`crypto_structs` 포함) & 280+ API 프로토타입**.
- **디버그 정보·Rust v0 디맹글·전체 바이너리 패치 Diff·실시간 스크립팅 (v2.1.0)**: **순수 Java ELF DWARF(v2–v5) 파서(`DwarfReader`)** + **PDB `LF_ENUM`/`LF_UNION`·`S_REGREL32`/`S_BPREL32` 함수별 지역변수 복원**, **RFC-2603 Rust v0 디맹글러(`crackme-state` 522/522 100% 복원)**, **전체 바이너리 패치 비교(`BinaryDiff` · `DiffPane` `전체 바이너리 패치 Diff...` · `bindiff` · MCP `diff_binaries`)**, **내장 Java 25 인프로세스 컴파일러 + Python 3 루프백 브리지(`ScriptRunner`)**.
- **순수 Java E-Graph 동치 포화 + `msynth` 오라클 MBA 단순화 (`EGraphMba`)**: 비선형 다항식·모듈러 역원 아핀 합성·준선형 상수 MBA·재귀 De Morgan(`getFreelyInvertedImpl`)·타입 캐스트 및 OLLVM `cmov` MBA를 주기적 리셋 및 32-벡터 시그니처 학습으로 축약.
- **100% 정적 심볼릭·VMP SSA 패스 & Partial CFG 디버추얼라이저 (`IR / SSA` · `devirt` · `vmdevirt` · `partial_cfg` · `egraph`)**: `MemoryCoalescing` + `PartialOverlapDSE` + 2단계 `@__undef` 클로버, `KnownIndexSelect`, `.rdata` `ConstantConcretization`, `SynthesizeFlags`, **Partial CFG + `Reprove` Loop-PHI 탐색(반복 루프 비전개 O(1) 처리)**, 256비트 AVX2 + 128비트 SSE4.1(130+ SIMD) + Taint Concretization, Anti-VM 대응 정적 에뮬레이터(80비트 `FPREM`, `CPUID`/`RDTSC`/`XSETBV`/`SGDT`/`SIDT`/`INVD`), Clang `-O2` C99 네이티브 패치 컴파일러.
- **Blazytko 5종 난독화 트리아지 & PE RWX 스푸핑 탐지 (`Crypto / Triage`)**: Dominator-Tree **CFF `FlatteningScore`**, 순환 복잡도(**CC**), 대형 기본 블록(**AvgInsn/BB**), 바이트 집합 **Instruction Overlap** + **"Overlap 가비지 제외"** 교차 필터, x86/ARM64 **3-Gram 희귀 코드**, **API Fan-In / API Hashing 리졸버 쌍** 탐지, `SectionAlignment < 0x1000` 커널 RWX 스푸핑 PE 로드 및 `.llvmbc` 추출.
- **내장 28종 정적 MCP 서버 (`--mcp <binary>`)**: `diff_binaries`, `demangle_symbol`, `get_binary_fingerprint`, `analyze_obfuscation_metrics`, `analyze_cpp_eh`, `analyze_go_rust_metadata`, `explore_partial_cfg`, `get_call_sites`, `lookup_api_signature`, `simplify_mba_egraph`, 라인 슬라이싱 `decompile`, `deobfuscate_symbolic`, `devirtualize_vm`, `triage`, `emulate_static` 등 28종 JSON-RPC 2.0 stdio 도구.
- **보안 경고 게이트 Win32 x64 + GDB Remote RSP 디버거 (`Ctrl+Shift+D`)**: 로컬 `INT3` 실패(Job Object 메모리 제한) 시 **CPU `DR0–DR3` 하드웨어 EXEC BP 자동 폴백**, 타겟 유도 `TARGET_SINGLE_STEP` 분류, 순수 Java TCP **GDB Remote RSP** 클라이언트, `PAGE_GUARD` OEP / Scylla IAT 언패커.

## 실측 벤치마크 (`v2.1.0` — Windows 11 x64 · JDK 25 · `-Xmx4g`)

### 대형 상용 바이너리 (`chrome.dll` 304.5 MB · `msedge.dll` 364.9 MB)

| 단계 / 지표 | `chrome.dll` (304.5 MB · 629,432 함수) | `msedge.dll` (364.9 MB · 1,567,281 함수) | v2.1.0 개선 효과 |
| --- | ---: | ---: | --- |
| `Image.open` (PE32+ · `.pdata`) | **904 ms** (`521 MB`) | **1,923 ms** (`1,230 MB`) | 1 GiB · `.pdata` 400만 엔트리 지원 |
| `RttiScanner` (C++ RTTI) | **136 ms** (`455` VTable) | **553 ms** (`585` VTable) | `1 -> 455` / `0 -> 585` (64 MB 스캔) |
| `FlirtMatcher` (225개 시그니처) | **63 ms** (`122`건) | **97 ms** (`5,537`건) | **10.2x / 24.3x 가속** (256-버킷) |
| `Analysis(img)` (XREF·문자열) | **820 ms** (`400K` XREF) | **2,334 ms** (`400K` XREF) | `msedge.dll` **4.0x 가속** |
| `GoRustMetadata` (내장 Rust) | **512 ms** (`217` Trait VTable) | **1,715 ms** (`243` Trait VTable) | 크로미움/Edge Rust Trait VTable 탐지 |
| `Triage.scan` (병렬 트리아지) | **4,203 ms** (`236`건) | **5,291 ms** (`358`건) | 병렬 FindCrypt · Blazytko 5종 |
| 10개 중대형 함수 디컴파일 | **10.29 s** (`1,067`줄 · **99.91% C99**) | **1.82 s** (`1,355`줄 · **99.56% C99**) | asm 폴백 `1`건 / `6`건 (`182 ms/함수`) |
| `.pdata` SEH 1,000회 조회 | **30.5 ms** (`0.03 ms/회`) | **126.7 ms** (`0.13 ms/회`) | `O(log N)` 이진 탐색 |
| 가상 함수 테이블 필터링 | **247 ms** (`629,432`행) | **348 ms** (`1,567,281`행) | `Object[][]` 0-할당 (`AbstractTableModel`) |

### 실제 크랙미 · 난독화 샘플 검증

| 샘플 | 포맷 / 아키텍처 / 크기 | v2.1.0 실측 결과 |
| --- | --- | --- |
| **`ARMsRace.exe`** | PE32+ ARM64 (846 KB) | **2,494/2,494** 함수 크래시 0건 · **1,980개(79.4%) zero-`goto`** · `for` 루프 & `ADRP` 문자열 복원 (`s3kr3tt0fl4g`) |
| **`crackme-state`** | ELF64 Rust (448 KB) | **522/522 (100%)** Rust v0 `_R...` 심볼 라이브 디맹글 · 144 Trait VTable (`S7HVH.`) |
| **`Zero4.exe`** | PE32+ MSVC C++ (215 KB) | 781 함수 중 `&loc_00000000 +` 베이스 상대 잔여 **0건** (`GLOBAL_ADDR` 폴딩) |
| **`rustpj.exe`** | PE32+ Rust (125 KB) | `220 -> 136` SSA 노드 · asm 폴백 0 · `BinaryDiff` 515 함수 **85 ms** |
| **`ctsamplevmp.exe`** | PE32+ VMProtect (114.1 MB) | 4,128 함수 · Blazytko 5종 **6.8 s** · 13,990 명령 VM 함수 (`74,933 -> 33,803` SSA) |

## 빌드 및 실행

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\omb.ps1 test
powershell -NoProfile -ExecutionPolicy Bypass -File .\desktop.ps1 test -File "$HOME\Downloads\rustpj.exe"
powershell -NoProfile -ExecutionPolicy Bypass -File .\desktop.ps1 package -Destination release\OhMyBinary-2.1.0
```

## 후원 (Crypto)

OhMyBinary 개발을 응원하고 싶다면 아래 암호화폐 주소로 후원하실 수 있습니다.

| 코인 / 네트워크 | 주소 |
| --- | --- |
| **BTC** (Bitcoin) | `bc1q36esvffrdjy47ty7xthq90xsxjjwptq7j5ufe5` |
| **ETH / EVM** (ETH · USDT · USDC — ERC-20 / Base / Arbitrum / BSC) | `0x7C864955f63D9183e1Efb6A6ff7A4465237ffF53` |
| **XMR** (Monero) | `42hwSj3S8sjiNSk45u9juZMhUZzTxKwyrMgcyMbgbNBXARqt25BbZc3MJASy9VtVsFVBy9PVCkAurQT9ZJRCgXrC3nJjm5d` |
| **SOL** (Solana / USDC-SPL) | `GZgwAHDt1Mmc95E5J36BRBdii4orGYCxHNtYbaphD3mm` |
| **LTC** (Litecoin) | `ltc1qyddlstzhx2yvaw3u69n0twt6dasgk5dpag7fnk` |
| **TRX / USDT (TRC-20)** | `TAiKdLvXuPJCCYoReTPSEihnWFR2WJNDc2` |

## 개발 참고

이 프로젝트는 **Gemini**와 **ChatGPT**의 AI 보조를 받아 개발되었으며, 디컴파일러 출력·정적 심볼릭 디옵퓨스케이션·하드웨어 디버거·UI 동작은 자동화 테스트 및 실제 바이너리 기준으로 검증했습니다.

## 라이선스

**GNU Affero General Public License v3.0 (AGPL-3.0)** — 자세한 내용은 [LICENSE](LICENSE)를 참고하세요. 바이너리 배포뿐 아니라 네트워크/SaaS(호스팅 API·MCP 래핑 포함) 형태로 수정본을 제공하는 경우에도 전체 소스를 AGPL-3.0으로 공개해야 합니다.
