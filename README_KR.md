# OhMyBinary (한국어 안내)

[![Release](https://img.shields.io/github/v/release/whatsmyfuture/OhMyBinary?color=2f81f7&label=Release)](https://github.com/whatsmyfuture/OhMyBinary/releases/latest)
[![Build & Release](https://github.com/whatsmyfuture/OhMyBinary/actions/workflows/release.yml/badge.svg)](https://github.com/whatsmyfuture/OhMyBinary/actions/workflows/release.yml)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)

**PE32/PE32+ · ELF32/ELF64 · Mach-O 64/Universal(x64·ARM64) · Raw 셸코드(`.bin`) SSA-C99 디컴파일러 · SAILR `goto` 제거 & MSVC C++ EH(FH3/FH4) / Go·Rust 메타데이터 복원 · 순수 Java E-Graph + `msynth` MBA 단순화 · Blazytko 5종 난독화/PE 스푸핑 트리아지 · Partial CFG + Reprove Loop-PHI 디버추얼라이저 · 내장 26종 정적 MCP 서버 · Win32(자동 HW-BP 폴백) + GDB Remote RSP 디버거를 하나로 담은 Windows 포터블 리버싱 IDE.**

[English README](README.md) · [English User Guide](GUI_EN.md) · [한국어 상세 가이드 및 단축키](GUI.md)

![OhMyBinary 2.0.0 SSA-C99 Pseudocode with C++ EH](docs/img/pseudocode-dark.png)
![OhMyBinary 2.0.0 Blazytko 5x Obfuscation Triage](docs/img/triage-v2-dark.png)
![OhMyBinary 2.0.0 Windows PE32+ ARM64 Decompiler](docs/img/arm64-pe-dark.png)
![OhMyBinary 2.0.0 Guided Symbolic Deobfuscator](docs/img/symbolic-deobf-dark.png)

## 핵심 기능 요약
- **SSA-C99 & ARM64 디컴파일러 (`F5`)**: PE32/PE32+(x64·**Windows ARM64 `0xAA64`**) · ELF32/ELF64 · Mach-O 64/Universal · Raw 셸코드(`.bin`, `Ctrl+Shift+O`) 지원. **SAILR 공유 에필로그 `goto` 제거 & `CMAT` 역방향 `goto` 루프 축약**, **MSVC C++ EH(FH3/FH4) 언와인드/소멸자·기반 VTable 복원 (`Ctrl+Shift+U` 접기/펼치기)**, **Go `pclntab`(1.2–1.26 + Garble 매직 삭제 구조 복구) & `abi.Type`**, **Rust `rustc` + Trait Object VTable 복원**, **파라미터화 MSVC STL/Rust 컨테이너 생성기(`Gen STL/Rust`)**, Granlund-Montgomery 매직 나눗셈·나머지, Win64 SEH, 가변 인자 `printf`, `Alt+Y` 호출 지점 강제 캐스트, `[OBSERVED]`/`[INFERRED]` 분리 표기.
- **순수 Java E-Graph 동치 포화 + `msynth` 오라클 MBA 단순화 (`EGraphMba`)**: 비선형 다항식·모듈러 역원 아핀 합성·준선형 상수 MBA·재귀 De Morgan(`getFreelyInvertedImpl`)·타입 캐스트 및 OLLVM `cmov` MBA를 주기적 리셋 및 32-벡터 시그니처 학습으로 축약.
- **100% 정적 심볼릭·VMP SSA 패스 & Partial CFG 디버추얼라이저 (`IR / SSA` · `devirt` · `vmdevirt` · `partial_cfg` · `egraph`)**: `MemoryCoalescing` + `PartialOverlapDSE` + 2단계 `@__undef` 클로버, `KnownIndexSelect`, `.rdata` `ConstantConcretization`, `SynthesizeFlags`, **Partial CFG + `Reprove` Loop-PHI 탐색(반복 루프 비전개 O(1) 처리)**, 256비트 AVX2 + 128비트 SSE4.1(130+ SIMD) + Taint Concretization, Anti-VM 대응 정적 에뮬레이터(80비트 `FPREM`, `CPUID`/`RDTSC`/`XSETBV`/`SGDT`/`SIDT`/`INVD`), Clang `-O2` C99 네이티브 패치 컴파일러.
- **Blazytko 5종 난독화 트리아지 & PE RWX 스푸핑 탐지 (`Crypto / Triage`)**: Dominator-Tree **CFF `FlatteningScore`**, 순환 복잡도(**CC**), 대형 기본 블록(**AvgInsn/BB**), 바이트 집합 **Instruction Overlap** + **"Overlap 가비지 제외"** 교차 필터, x86/ARM64 **3-Gram 희귀 코드**, **API Fan-In / API Hashing 리졸버 쌍** 탐지, `SectionAlignment < 0x1000` 커널 RWX 스푸핑 PE 로드 및 `.llvmbc` 추출.
- **내장 26종 정적 MCP 서버 (`--mcp <binary>`)**: `get_binary_fingerprint`, `analyze_obfuscation_metrics`, `analyze_cpp_eh`, `analyze_go_rust_metadata`, `explore_partial_cfg`, `get_call_sites`, `lookup_api_signature`, `simplify_mba_egraph`, 라인 슬라이싱 `decompile`, `deobfuscate_symbolic`, `devirtualize_vm`, `triage`, `emulate_static` 등 26종 JSON-RPC 2.0 stdio 도구.
- **보안 경고 게이트 Win32 x64 + GDB Remote RSP 디버거 (`Ctrl+Shift+D`)**: 로컬 `INT3` 실패(Job Object 메모리 제한) 시 **CPU `DR0–DR3` 하드웨어 EXEC BP 자동 폴백**, 타겟 유도 `TARGET_SINGLE_STEP` 분류, 순수 Java TCP **GDB Remote RSP** 클라이언트, `PAGE_GUARD` OEP / Scylla IAT 언패커.

## 빌드 및 실행

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\omb.ps1 test
powershell -NoProfile -ExecutionPolicy Bypass -File .\desktop.ps1 test -File "$HOME\Downloads\rustpj.exe"
powershell -NoProfile -ExecutionPolicy Bypass -File .\desktop.ps1 package -Destination release\OhMyBinary-2.0.1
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
