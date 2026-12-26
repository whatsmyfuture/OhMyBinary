# OhMyBinary (한국어 안내)

[![Release](https://img.shields.io/github/v/release/whatsmyfuture/OhMyBinary?color=2f81f7&label=Release)](https://github.com/whatsmyfuture/OhMyBinary/releases/latest)
[![Build & Release](https://github.com/whatsmyfuture/OhMyBinary/actions/workflows/release.yml/badge.svg)](https://github.com/whatsmyfuture/OhMyBinary/actions/workflows/release.yml)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0_(No_Claude)-red.svg)](LICENSE)

**365 MB · 156만 함수 크로미움/Edge급 대형 바이너리의 1,674만+ 전수 디스크 XREF(`.ombx`)까지 확장된 PE32/PE32+ · ELF32/ELF64 · Mach-O 64/Universal · Raw 셸코드(`.bin`) x86/x64 & ARM64 CFG/SSA-C99 디컴파일러 · 순수 Java `.lib`/`.obj`/`.a`/`.o`/`.pdb`/`.h` -> `.ombflirt`·`.ombtil` 자동 생성기 · x87 FPU 스택/비트필드/2단 압축 switch/다중상속 RTTI/`__usercall` 복원 · ELF DWARF(v2–v5) & PDB 지역변수/Enum · RFC-2603 Rust v0 디맹글러 · 전체 바이너리 BinDiff · 내장 Java 25 & Python 3 스크립팅 · 순수 Java E-Graph + `msynth` MBA 단순화 · Blazytko 5종 트리아지 · 내장 30종 정적 MCP 서버 · Win32(자동 HW-BP 폴백) + GDB Remote RSP 디버거를 하나로 담은 Windows 포터블 리버싱 IDE.**

[English README](README.md) · [English User Guide](GUI_EN.md) · [한국어 상세 가이드 및 단축키](GUI.md)

![OhMyBinary 2.0.0 SSA-C99 Pseudocode with C++ EH](docs/img/pseudocode-dark.png)
![OhMyBinary 2.0.0 Blazytko 5x Obfuscation Triage](docs/img/triage-v2-dark.png)
![OhMyBinary 2.0.0 Windows PE32+ ARM64 Decompiler](docs/img/arm64-pe-dark.png)
![OhMyBinary 2.0.0 Guided Symbolic Deobfuscator](docs/img/symbolic-deobf-dark.png)

## 핵심 기능 요약
- **디스크 기반 전수 XREF DB(`.ombx`) · Hex-Rays 엣지케이스 디컴파일러 · 자동 `.ombflirt`/`.ombtil` 컴파일러 (v3.0.0)**:
  - **`DiskXrefStore` (`.ombx`)**: 15,000 함수 또는 32 MB 초과 대형 바이너리에서 자동 활성화되어 기존 `400K` 상한을 철폐. 병렬 iced-x86/ARM64 스캔 + 외부 K-way 머지소트 + 위치 지정 `FileChannel` I/O(Windows 파일 락 0건)로 `chrome.dll` **1,462만 XREF(9.89 s, 384 MB 힙)** · `msedge.dll` **1,674만 XREF(11.53 s, 790 MB 힙)** 전수 색인 및 서브밀리초 조회(`31.6 µs/q`), 재오픈 **1.86~3.86 ms** 달성.
  - **Hex-Rays급 엣지케이스 디컴파일러**: **x87 FPU 스택(`ST0..ST7`)** SSA 리프팅(`fld`/`fild`/`faddp`/`fsqrt`/`fabs`/`fchs`/`fcomi` + `double` 반환), **비트필드 시프트 쌍 폴딩(`(x << L) >> R` -> `(x >> (R-L)) & mask`)**, **2단 압축·편향(bias)·ARM64 점프테이블 `switch` 복원(`SwitchMeta`, 최대 512 케이스)**, **MSVC C++ 다중/가상 상속 RTTI 계층 및 보조 서브오브젝트 VTable/클래스 구조체 합성**, **Hex-Rays 스타일 `__usercall` 커스텀 레지스터 프로토타입 주석(`@<reg>`)**.
  - **`LibPackGenerator` (`--gen-flirt` · `--gen-til` · `Types` 탭 · MCP)**: 순수 Java COFF(BigObj 포함)/AR/ELF `.lib`/`.obj`/`.a`/`.o` 및 PE+PDB 재배치 마스킹 `.ombflirt` 생성기 + 대량 `.h`/`.hpp`/`.pdb` -> `# OMBTIL01` `.ombtil` 컴파일러 & 로더.
- **x86/x64 & ARM64 SSA-C99 디컴파일러 (`F5`) & 크로미움급 대용량 스케일링**: PE32/PE32+(x64·Windows ARM64) · ELF32/ELF64 · Mach-O 64/Universal · Raw 셸코드 지원(최대 1 GiB · 400만 `.pdata` 엔트리). **ARM64 CFG + Braun SSA + 구조화 C99(`for`/`while`/`do-while`/`if-else`, `ADRP`/`MOVZ+MOVK` 폴딩, 스택 배열, `N`/`Shift+Y` 지역변수 오버라이드)**, 가상 `AbstractTableModel` 함수 목록(`msedge.dll` 156만 함수 0-할당 필터링), `O(log N)` `.pdata` 이진 탐색, `GLOBAL_ADDR+rva` 폴딩·`POPCNT`/`TZCNT`/`LZCNT`/`XADD`/`CMPXCHG`/`SETP` 리프팅, **225+ 256-버킷 FLIRT(x86/x64+ARM64) & 외부 `.ombflirt`/`.json` 로더**, **7종 TIL(`chromium_stl`/`linux_posix`/`crypto_structs` 포함) & 280+ API 프로토타입**.
- **디버그 정보·Rust v0 디맹글·전체 바이너리 패치 Diff·실시간 스크립팅**: **순수 Java ELF DWARF(v2–v5) 파서(`DwarfReader`)** + **PDB `LF_ENUM`/`LF_UNION`·`S_REGREL32`/`S_BPREL32` 함수별 지역변수 복원**, **RFC-2603 Rust v0 디맹글러(`crackme-state` 522/522 100% 복원)**, **전체 바이너리 패치 비교(`BinaryDiff` · `DiffPane` `전체 바이너리 패치 Diff...` · `bindiff` · MCP `diff_binaries`)**, **내장 Java 25 인프로세스 컴파일러 + Python 3 루프백 브리지(`ScriptRunner`)**.
- **순수 Java E-Graph 동치 포화 + `msynth` 오라클 MBA 단순화 (`EGraphMba`)**: 비선형 다항식·모듈러 역원 아핀 합성·준선형 상수 MBA·재귀 De Morgan(`getFreelyInvertedImpl`)·타입 캐스트 및 OLLVM `cmov` MBA를 주기적 리셋 및 32-벡터 시그니처 학습으로 축약.
- **100% 정적 심볼릭·VMP SSA 패스 & Partial CFG 디버추얼라이저 (`IR / SSA` · `devirt` · `vmdevirt` · `partial_cfg` · `egraph`)**: `MemoryCoalescing` + `PartialOverlapDSE` + 2단계 `@__undef` 클로버, `KnownIndexSelect`, `.rdata` `ConstantConcretization`, `SynthesizeFlags`, **Partial CFG + `Reprove` Loop-PHI 탐색(반복 루프 비전개 O(1) 처리)**, 256비트 AVX2 + 128비트 SSE4.1(130+ SIMD) + Taint Concretization, Anti-VM 대응 정적 에뮬레이터(80비트 `FPREM`, `CPUID`/`RDTSC`/`XSETBV`/`SGDT`/`SIDT`/`INVD`), Clang `-O2` C99 네이티브 패치 컴파일러.
- **Blazytko 5종 난독화 트리아지 & PE RWX 스푸핑 탐지 (`Crypto / Triage`)**: Dominator-Tree **CFF `FlatteningScore`**, 순환 복잡도(**CC**), 대형 기본 블록(**AvgInsn/BB**), 바이트 집합 **Instruction Overlap** + **"Overlap 가비지 제외"** 교차 필터, x86/ARM64 **3-Gram 희귀 코드**, **API Fan-In / API Hashing 리졸버 쌍** 탐지, `SectionAlignment < 0x1000` 커널 RWX 스푸핑 PE 로드 및 `.llvmbc` 추출.
- **내장 30종 정적 MCP 서버 (`--mcp <binary>`)**: `generate_flirt_pack`, `generate_til_pack`, `diff_binaries`, `demangle_symbol`, `get_binary_fingerprint`, `analyze_obfuscation_metrics`, `analyze_cpp_eh`, `analyze_go_rust_metadata`, `explore_partial_cfg`, `get_call_sites`, `lookup_api_signature`, `simplify_mba_egraph`, 라인 슬라이싱 `decompile`, `deobfuscate_symbolic`, `devirtualize_vm`, `triage`, `emulate_static` 등 30종 JSON-RPC 2.0 stdio 도구.
- **보안 경고 게이트 Win32 x64 + GDB Remote RSP 디버거 (`Ctrl+Shift+D`)**: 로컬 `INT3` 실패(Job Object 메모리 제한) 시 **CPU `DR0–DR3` 하드웨어 EXEC BP 자동 폴백**, 타겟 유도 `TARGET_SINGLE_STEP` 분류, 순수 Java TCP **GDB Remote RSP** 클라이언트, `PAGE_GUARD` OEP / Scylla IAT 언패커.

## 실측 벤치마크 (`v3.0.0` — Windows 11 x64 · JDK 25 · `-Xmx4g`)

### 대형 상용 바이너리 전수 `.ombx` 색인 (`chrome.dll` 304.5 MB · `msedge.dll` 364.9 MB)

| 단계 / 지표 | `chrome.dll` (304.5 MB · 629,432 코드 함수) | `msedge.dll` (364.9 MB · 1,567,281 코드 함수) | v3.0.0 개선 효과 |
| --- | ---: | ---: | --- |
| `Image.open` (PE32+ · `.pdata`) | **1,130 ms** (`679,810` 구간) | **1,225 ms** (`1,633,203` 구간) | 1 GiB · `.pdata` 400만 엔트리 지원 |
| **Cold `Analysis` + 전수 `.ombx`** | **9.89 s** (**`14,628,477`** XREF · `441.5 MB`) | **11.53 s** (**`16,746,983`** XREF · `502.3 MB`) | **100% 전수 색인** (`400K` 상한 대비 **36.6x / 41.9x**) |
| **유지 힙 (전체 바이너리 + `.ombx`)** | **384 MB** (`complete=true`) | **790 MB** (`complete=true`) | 위치 지정 `FileChannel` I/O (메모리 폭증 제거) |
| **Warm `.ombx` 재오픈** | **1.86 ms** (`14,628,477` XREF 즉시 조회) | **3.86 ms** (`16,746,983` XREF 즉시 조회) | SHA-256 · 범위 검증 영속 캐시 |
| **무작위 1,000회 XREF 조회** | **`31.6 µs/회`** in · **`26.8 µs/회`** out | **`371.8 µs/회`** in · **`845.6 µs/회`** out | 1,674만 건 디스크 DB 서브밀리초 검색 |
| `RttiScanner` (다중상속 계층) | **198 ms** (`455` VTable · `451` 계층 · `89` MI) | **553 ms** (`585` VTable) | 부모 계층·보조 서브오브젝트 VTable 복원 |
| `FlirtMatcher` (내장 225개) | **63 ms** (`122`건) | **97 ms** (`5,537`건) | 256-버킷 + 커스텀 `.ombflirt` 팩 로드 |
| 10개 중대형 함수 디컴파일 | **10.29 s** (`1,067`줄 · **99.91% C99**) | **1.82 s** (`1,355`줄 · **99.56% C99**) | asm 폴백 `1`건 / `6`건 (`182 ms/함수`) |
| 가상 함수 테이블 필터링 | **247 ms** (`629,432`행) | **348 ms** (`1,567,281`행) | `Object[][]` 0-할당 (`AbstractTableModel`) |

### 순수 Java 대량 FLIRT / TIL 생성기 (실제 VS18 MSVC `14.52.37025`)

| 입력 파일 | CLI / API | v3.0.0 실측 결과 |
| --- | --- | --- |
| **`libvcruntime.lib`** (2.35 MB · 63 `.obj`) | `--gen-flirt` | **50 ms** -> 재배치 마스킹 시그니처 **572개** |
| **`libcmt.lib`** (6.5 MB · 1,060 `.obj`) | `--gen-flirt` | **30 ms** -> 시그니처 **568개** (`rustpj.exe` 매칭 **`3 -> 17 (+14)`**) |
| **`libconcrt.amd64.pdb`** (2.4 MB PDB) | `--gen-til` | **255 ms** -> **구조체 `1,024`개 + Enum `378`개** 무손실 `.ombtil` |

### 실제 크랙미 · 난독화 샘플 검증

| 샘플 | 포맷 / 아키텍처 / 크기 | v3.0.0 실측 결과 |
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
powershell -NoProfile -ExecutionPolicy Bypass -File .\desktop.ps1 package -Destination release\OhMyBinary-3.0.0
OhMyBinary.exe --gen-flirt "C:\path\to\libcmt.lib" custom.ombflirt
OhMyBinary.exe --gen-til   "C:\path\to\sdk_headers_or.pdb" custom.ombtil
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

**MIT + NO CLAUDE License (MITNC-1.0)** (`LicenseRef-MITNC-1.0`, Source-Available) — 자세한 내용은 [LICENSE](LICENSE)를 참고하세요. 제외 대상(Anthropic, PBC 및 계열사·Claude 관련 수집/학습 파이프라인)을 제외한 모든 개인·기업·연구자에게 MIT 수준의 자유로운 사용·수정·배포·상업적 이용을 허용하며, 제외 대상에 대해서는 모든 저작권 및 텍스트·데이터 마이닝(EU 2019/790 Art. 4(3)) 권한을 유보합니다.
