# OhMyBinary 3.0.0 · Windows 데스크톱 리버싱 IDE

**빠른 시작**: `OhMyBinary.exe`를 실행하거나 분석할 PE32/PE32+/ELF32/ELF64/Mach-O 64(Universal 포함) 또는 헤더 없는 Raw 셸코드(`.bin`/`.dmp`/`.sc`) 파일을 창에 끌어다 놓는다(`Ctrl+Shift+O`로 아키텍처·베이스·진입점 지정 가능). `RustSample.cmd`는 다운로드 폴더의 `rustpj.exe`를 읽기 전용으로 연다. ZIP 배포판은 전체 폴더(`app`, `runtime` 포함)를 유지한 채 실행한다.

> **보안 안내 (악성코드 메인 PC 분석 시)**
> `Disassembly`, `Graph`, `Pseudocode`, `IR / SSA`, `정적 심볼릭 해제`, `정적 에뮬레이션`, `Triage`, `Hex / Data`는 **100% 정적(Static) 분석**으로 대상 바이너리를 절대 실행하지 않는다.
> 반면 **`Debugger` 탭(실행/PID 연결)**, **`라이브 프로세스 도구`**, **`Clang -O2 등가성 검증` 네이티브 러너**는 호스트 OS와 상호작용하므로 모든 진입점에 상시 경고 배너와 명시적 실행 확인창(기본값: 취소)이 적용되어 있다. 악성코드·출처 불명 샘플은 반드시 VM/샌드박스 격리 환경에서만 동적 기능을 사용해야 한다.

## 3.0 핵심 엔진 및 기능

1. **100% 정적 Guided Symbolic & 자동 스택-VM 디버추얼라이저 (`IR / SSA` · `devirt` · `vmdevirt`)**
   - 대상 바이너리를 호스트에서 실행하지 않고 **콘크리트 스택 포인터(`RSP`) + 64비트 carry-aware Known-Bits + 256비트 AVX/AVX2 (`YMM0–15`) & 128비트 SSE4.1 평가기(130+ SIMD) + 바이트 단위 Load/Store 포워딩**으로 난독화 코드를 정적 축약한다.
   - **자동 VM 디버추얼라이저(`VmDevirt`) + Clang `-O2` C99 네이티브 패치 컴파일러(`RecompilePatcher.compileCtoPatch`)**: VM 진입 트램펄린 감지, VMP 스타일 `V_NOR`/`V_NAND` Virtual IR 대수 단순화(`NOT`/`AND`/`OR`/`XOR`), 복원 C99 → x86-64 COFF `.text` 패치 바이트 자동 생성.
   - **CodeDefender `main`(11 KB, 49,154개 명령 / 17,776 SSE 연산 / 271 스텁 / 260 불투명 분기)**을 ~100 ms 안에 `sub_00001A61("Hello World!\n"); return 0;`로 완전 정적 복원한다.
2. **SSA 기반 C99 & ARM64 디컴파일러 (`Pseudocode  F5`)**
   - **Granlund-Montgomery 매직 넘버 나눗셈·나머지 복원**(`/ 10`, `% 10`, `/ 7`, 부호 `/ 2^k` — Clang `-O2` 차등 등가성 검증 통과), `for`-루프 정규화, **Win64 SEH `UNWIND_INFO` `__try`/`__except`/`__finally` 범위 복원**, 가변 인자(`printf`/`snprintf`) 포맷 문자열 인자 복원, VEX 3-오퍼랜드 AVX/AVX2 스칼라·패킹 리프팅.
   - **Mach-O 64-bit / Universal Fat(macOS/iOS x64·ARM64 `LC_FUNCTION_STARTS`) · ELF32(x86) · Windows ARM64 PE · Raw 셸코드(`.bin`)** 지원, **x87 FPU 스택(`ST0..ST7`) · 비트필드 시프트 폴딩 · 2단 압축/편향 `switch` · 다중상속 RTTI · `__usercall` 프로토타입**, `Alt+Y` 호출 지점 강제 함수 포인터 캐스트, **7종 내장 TIL** + `union` + `+ Field` 필드 편집기 + **`Load .ombtil` / `Gen .ombtil`** + **280+ Win32/NtDll/OpenSSL/POSIX API** + **225+ 256-버킷 FLIRT & `--gen-flirt`** + 멀티코어 전역 타입 전파.
3. **실시간 수동 재분석 & Keypatch 인라인 어셈블러**
   - `P`(Make Function) / `Alt+P`(함수 시작·끝 경계 수정) 실시간 재색인
   - `Ctrl+Alt+K`(Keypatch): 내장 x86-64 인코더 + Clang COFF 어셈블러 + 자동 `0x90` NOP 패딩 비파괴 패치
4. **동적 분석 도구 (안전 경고 게이트 적용)**
   - **Windows x64 네이티브 + GDB Remote RSP 디버거 (`Debugger` · `Ctrl+Shift+D`)**: 로컬 Win32 `INT3`/CPU `DR0–DR3` 하드웨어 BP & 메모리 Watchpoint + **순수 Java TCP GDB Remote Serial Protocol(RSP) 클라이언트**(QEMU/Linux `gdbserver`/커널 스텁 지원), `dbghelp` 라이브 심볼 조회, `PAGE_GUARD` OEP + 내장 Scylla IAT 언패커 (모든 동적 진입점에 보안 경고 확인창 적용)
   - **Clang -O2 차등 재컴파일 등가성 검증 (`등가성 검증`)**: 복원된 C99를 SEH 격리 x64 러너로 검증(UI 실행 전 확인창)
   - **라이브 프로세스 검사 / 모듈 덤퍼 (`Ctrl+Shift+A`)**: 상시 안전 배너 표시 및 읽기 전용 메모리 덤프

## 주요 단축키

| 동작 | 단축키 |
|---|---|
| Raw 셸코드 / 헤더 없는 `.bin` 열기 | `Ctrl+Shift+O` |
| 명령 팔레트 · 전체 기능 검색 | `Ctrl+K` 또는 `F1` |
| 그래프 ↔ 디스어셈블리 전환 | `Space` |
| C 의사코드 / 캐스트 토글 / C++ EH 언와인드 / 스택 프레임 / C 분할 보기 | `F5`, `\`, `Ctrl+Shift+U`, `Ctrl+Shift+K`, `Ctrl+\` |
| 전체 뒤로 · 앞으로 / 탭별 뒤로 · 앞으로 | `Alt+Left/Right` (Mouse 4/5, `Esc`) · `Alt+Shift+Left/Right` |
| 심볼/변수 이름(`N`) · 함수 타입(`Y`) · 변수 타입(`Shift+Y`) · 호출 강제 캐스트(`Alt+Y`) · Xrefs(`X`) | `N` · `F2` · `Y` · `Shift+Y` · `Alt+Y` · `X` |
| 상수 문자(`'A'`) · 10진수 · 표준 Enum/플래그 · 구조체 오프셋 · 주석 | `R` · `H` · `M` · `T` · `;` |
| 함수 생성 · 함수 경계 수정 · Keypatch 어셈블리 패치 | `P` · `Alt+P` · `Ctrl+Alt+K` |
| 네이티브 x64 디버거 [동적] · 스크립트 콘솔 · 노트 Undo/Redo | `Ctrl+Shift+D` · `Ctrl+Shift+P` · `Ctrl+Z` / `Ctrl+Y` |

- **PE32 (x86 32비트) 완전 지원**: `cdecl`/`stdcall`/`fastcall`/`thiscall` 호출 규약 복원, `ESP`/`EBP` 프레임 추적, `PUSH` 인자 수집, `fs:[...]` 지원, x86 프롤로그 함수 탐색 및 x86-32 MSVC RTTI 탐지
- **C++ VTable 자동 구조체화 & `.h` 헤더 파일 일괄 임포터 (`Shift+F1`)**: MSVC RTTI에서 `Class_vtable`/`Class` 자동 생성 후 `this->vtable->Method(this)` 복원, `.h`/`.hpp` 파일의 `struct`/`enum`/`typedef`/`#define` 일괄 로드
- **디스크 기반 전수 XREF DB (`.ombx`) & 초대형 바이너리 백그라운드 증분 분석**: 15,000+ 함수 / 32 MB 초과 바이너리에서 자동 활성화되어 `chrome.dll` 1,462만 · `msedge.dll` 1,674만 XREF를 전수 색인(서브밀리초 조회), 함수 시그니처 변경 시 전체 콜그래프 병렬 전파
- **내장 30종 MCP 서버 (`--mcp <binary>`) & CLI 팩 생성기 (`--gen-flirt` / `--gen-til`)**: `OhMyBinary.exe --mcp <파일>` 실행으로 30종 정적 리버싱 도구(`generate_flirt_pack`, `generate_til_pack`, `diff_binaries`, `demangle_symbol`, `get_binary_fingerprint`, `analyze_obfuscation_metrics`, `analyze_cpp_eh`, `analyze_go_rust_metadata`, `explore_partial_cfg`, `get_call_sites`, `lookup_api_signature`, `simplify_mba_egraph` 포함)를 JSON-RPC 2.0 stdio로 연결
- **Blazytko 5종 난독화 트리아지 + E-Graph MBA + SAILR `goto` 제거 + MSVC C++ EH(FH3/FH4) + Go(`pclntab`/Garble)/Rust Trait VTable + 파라미터화 STL/Rust 생성기 (`Gen STL/Rust`)**
- **자동 언팩 + OEP/IAT 복구 (`Debugger` 탭)**: `PAGE_GUARD` OEP 포착 + 내장 Scylla `.omb_iat` Import Directory 재구축 (보안 경고 확인창 필수)
- **Hex 수동 데이터 정의 (`D`/`A`/`*`/`U`)**, **디스크 캐시 인덱스(`.ombidx`)**, **ARM64 전체 함수 디컴파일러**, **`EN / KO` UI 언어 전환**, **`OmbApi` 공개 SDK**

## 소스에서 빌드 및 검증

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\omb.ps1 test
powershell -NoProfile -ExecutionPolicy Bypass -File .\desktop.ps1 test -File "$HOME\Downloads\rustpj.exe"
powershell -NoProfile -ExecutionPolicy Bypass -File .\desktop.ps1 test -File "$HOME\Downloads\EasyCrackMe_ASM.exe"
powershell -NoProfile -ExecutionPolicy Bypass -File .\desktop.ps1 package -Destination release\OhMyBinary-3.0.0
powershell -NoProfile -ExecutionPolicy Bypass -File .\desktop\qa\PackageTest.ps1 -Archive release\OhMyBinary-3.0.0.zip
```
