package omb;

import java.io.IOException;
import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Consumer;

/**
 * Native Windows x64 Live Debugger powered by JDK 25 Foreign Function & Memory API (kernel32.dll + dbghelp.dll).
 * Runs all debug-session operations (CreateProcessW / DebugActiveProcess / WaitForDebugEvent / ContinueDebugEvent)
 * on one dedicated OS thread as required by the Win32 Debugging API.
 *
 * Supports:
 *  - Launch executable under debugger (`DEBUG_ONLY_THIS_PROCESS`) or Attach to live PID
 *  - Software Breakpoints (INT3 `0xCC` with automatic original byte restore + RIP rewind)
 *  - Hardware Breakpoints & Memory Watchpoints (`DR0`–`DR3`: EXEC / WRITE / READ_WRITE, 1/2/4/8B, CRC-stealth)
 *  - Hardware Single-Step (`EFlags |= 0x100` Trap Flag) & PAGE_GUARD OEP trapping
 *  - Live x64 Register Context (`RAX..R15`, `RIP`, `RSP`, `RBP`, `EFlags`, `DR0..DR3`, `DR7`) + `dbghelp` live symbols
 *  - Clean Detach (`DebugActiveProcessStop`) and Terminate (`TerminateProcess`)
 */
@SuppressWarnings("restricted")
final class WinDebugger {
    enum HwBpType {
        EXEC(0, "EXEC"),
        WRITE(1, "WRITE"),
        READ_WRITE(3, "R/W");
        final int dr7Cond;
        final String label;
        HwBpType(int dr7Cond, String label) { this.dr7Cond = dr7Cond; this.label = label; }
    }

    record HwBreakpoint(int slot, long va, HwBpType type, int sizeBytes) {}

    record Regs(long rip, long rsp, long rbp, long rax, long rbx, long rcx, long rdx,
                long rsi, long rdi, long r8, long r9, long r10, long r11,
                long r12, long r13, long r14, long r15, int eflags,
                long dr0, long dr1, long dr2, long dr3, long dr6, long dr7) {}

    record StopEvent(String kind, int pid, int tid, long address, int code, long imageBase, String detail) {}

    private static final int DEBUG_ONLY_THIS_PROCESS = 0x00000002;
    private static final int CREATE_NO_WINDOW = 0x08000000;
    private static final int DBG_CONTINUE = 0x00010002;
    private static final int DBG_EXCEPTION_NOT_HANDLED = 0x80010001;
    private static final int CONTEXT_CONTROL_INTEGER_DEBUG = 0x00100013;
    private static final int THREAD_GET_SET_CONTEXT = 0x0018;
    private static final int EXCEPTION_BREAKPOINT = 0x80000003;
    private static final int EXCEPTION_SINGLE_STEP = 0x80000004;
    private static final int EXCEPTION_GUARD_PAGE = 0x80000001;
    private static final int PAGE_EXECUTE_READ = 0x20;
    private static final int PAGE_GUARD = 0x100;
    private static final int EFLAGS_TF = 0x00000100;
    private static final int EFLAGS_RF = 0x00010000;
    private static final int SYMOPT_UNDNAME = 0x00000002;
    private static final int SYMOPT_DEFERRED_LOADS = 0x00000004;

    private static final MethodHandle CREATE_PROCESS_W;
    private static final MethodHandle DEBUG_ACTIVE_PROCESS;
    private static final MethodHandle DEBUG_ACTIVE_PROCESS_STOP;
    private static final MethodHandle WAIT_FOR_DEBUG_EVENT;
    private static final MethodHandle CONTINUE_DEBUG_EVENT;
    private static final MethodHandle OPEN_THREAD;
    private static final MethodHandle GET_THREAD_CONTEXT;
    private static final MethodHandle SET_THREAD_CONTEXT;
    private static final MethodHandle READ_MEMORY;
    private static final MethodHandle WRITE_MEMORY;
    private static final MethodHandle VIRTUAL_PROTECT_EX;
    private static final MethodHandle FLUSH_ICACHE;
    private static final MethodHandle TERMINATE_PROCESS;
    private static final MethodHandle CLOSE_HANDLE;
    private static final MethodHandle SYM_SET_OPTIONS;
    private static final MethodHandle SYM_INITIALIZE;
    private static final MethodHandle SYM_FROM_ADDR;
    private static final MethodHandle SYM_CLEANUP;
    private static final boolean AVAILABLE;

    static {
        MethodHandle cpw = null, dap = null, daps = null, wde = null, cde = null, ot = null,
            gtc = null, stc = null, rpm = null, wpm = null, vpe = null, fic = null, tp = null, ch = null;
        MethodHandle sso = null, si = null, sfa = null, sc = null;
        boolean ok = false;
        if (System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win")) {
            try {
                var linker = Linker.nativeLinker();
                var k32 = SymbolLookup.libraryLookup("kernel32.dll", Arena.global());
                cpw = linker.downcallHandle(k32.find("CreateProcessW").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT,
                        ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
                        ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS, ValueLayout.ADDRESS));
                dap = linker.downcallHandle(k32.find("DebugActiveProcess").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
                daps = linker.downcallHandle(k32.find("DebugActiveProcessStop").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
                wde = linker.downcallHandle(k32.find("WaitForDebugEvent").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
                cde = linker.downcallHandle(k32.find("ContinueDebugEvent").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
                ot = linker.downcallHandle(k32.find("OpenThread").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
                gtc = linker.downcallHandle(k32.find("GetThreadContext").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
                stc = linker.downcallHandle(k32.find("SetThreadContext").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
                rpm = linker.downcallHandle(k32.find("ReadProcessMemory").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
                        ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
                wpm = linker.downcallHandle(k32.find("WriteProcessMemory").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
                        ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
                vpe = linker.downcallHandle(k32.find("VirtualProtectEx").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
                        ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
                fic = linker.downcallHandle(k32.find("FlushInstructionCache").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG));
                tp = linker.downcallHandle(k32.find("TerminateProcess").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT));
                ch = linker.downcallHandle(k32.find("CloseHandle").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG));
                ok = true;
                // Optional dbghelp.dll live symbol lookup
                try {
                    var dbghelp = SymbolLookup.libraryLookup("dbghelp.dll", Arena.global());
                    sso = linker.downcallHandle(dbghelp.find("SymSetOptions").orElseThrow(),
                        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
                    si = linker.downcallHandle(dbghelp.find("SymInitialize").orElseThrow(),
                        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
                    sfa = linker.downcallHandle(dbghelp.find("SymFromAddr").orElseThrow(),
                        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
                            ValueLayout.ADDRESS, ValueLayout.ADDRESS));
                    sc = linker.downcallHandle(dbghelp.find("SymCleanup").orElseThrow(),
                        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG));
                } catch (Throwable ignored) {}
            } catch (Throwable ignored) {}
        }
        CREATE_PROCESS_W = cpw; DEBUG_ACTIVE_PROCESS = dap; DEBUG_ACTIVE_PROCESS_STOP = daps;
        WAIT_FOR_DEBUG_EVENT = wde; CONTINUE_DEBUG_EVENT = cde; OPEN_THREAD = ot;
        GET_THREAD_CONTEXT = gtc; SET_THREAD_CONTEXT = stc; READ_MEMORY = rpm;
        WRITE_MEMORY = wpm; VIRTUAL_PROTECT_EX = vpe; FLUSH_ICACHE = fic; TERMINATE_PROCESS = tp; CLOSE_HANDLE = ch;
        SYM_SET_OPTIONS = sso; SYM_INITIALIZE = si; SYM_FROM_ADDR = sfa; SYM_CLEANUP = sc;
        AVAILABLE = ok;
    }

    static boolean available() { return AVAILABLE; }

    private final ExecutorService dbgThread = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "omb-win-debugger");
        t.setDaemon(true);
        return t;
    });

    private volatile boolean active;
    private volatile boolean stopped;
    private int pid;
    private int stoppedTid;
    private long hProcess;
    private long imageBase;
    private long entryVa;
    private boolean seenInitialBp;
    private boolean symsReady;
    private long rearmBpVa = -1;
    private boolean userStepPending;
    private boolean jobLimitSuspected;
    private final Map<Long, Byte> breakpoints = new LinkedHashMap<>();
    private final Map<Long, Integer> swToHwFallback = new LinkedHashMap<>();
    private final HwBreakpoint[] hwBreakpoints = new HwBreakpoint[4];
    private final Set<Integer> threadIds = new LinkedHashSet<>();
    private final Consumer<String> logger;

    WinDebugger(Consumer<String> logger) {
        this.logger = logger != null ? logger : s -> {};
    }

    boolean isActive() { return active; }
    boolean isStopped() { return stopped; }
    boolean isJobLimitSuspected() { return jobLimitSuspected; }
    int pid() { return pid; }
    long imageBase() { return imageBase; }
    long entryVa() { return entryVa; }
    Set<Long> breakpointAddresses() { return Set.copyOf(breakpoints.keySet()); }

    List<HwBreakpoint> listHardwareBreakpoints() {
        List<HwBreakpoint> out = new ArrayList<>();
        for (var hb : hwBreakpoints) if (hb != null) out.add(hb);
        return List.copyOf(out);
    }

    @FunctionalInterface
    private interface DebugTask<T> { T run() throws Throwable; }

    private <T> T callOnDebugThread(DebugTask<T> task) throws IOException {
        if (!AVAILABLE) throw new IOException(I18n.t("Windows x64 네이티브 디버거 API를 사용할 수 없습니다.", "Windows x64 native debugger API is unavailable."));
        try {
            return dbgThread.submit(() -> {
                try {
                    return task.run();
                } catch (IOException io) {
                    throw io;
                } catch (Throwable t) {
                    throw new IOException(I18n.t("Win32 Debug API 오류: ", "Win32 Debug API error: ") + t.getMessage(), t);
                }
            }).get(15, TimeUnit.SECONDS);
        } catch (ExecutionException ex) {
            if (ex.getCause() instanceof IOException io) throw io;
            throw new IOException(I18n.t("디버거 실행 오류: ", "Debugger execution error: ") + ex.getCause().getMessage(), ex.getCause());
        } catch (TimeoutException te) {
            throw new IOException(I18n.t("디버거 응답 타임아웃 (15초)", "Debugger response timed out (15s)"));
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            throw new IOException(I18n.t("디버거 대기 중단됨", "Debugger wait interrupted"), ie);
        }
    }

    StopEvent launch(Path exe, String args, boolean stopAtEntry) throws IOException {
        return callOnDebugThread(() -> {
            cleanupSession();
            try (var arena = Arena.ofConfined()) {
                String cmdLine = "\"" + exe.toAbsolutePath() + "\"" + (args == null || args.isBlank() ? "" : " " + args);
                MemorySegment appSeg = allocWide(arena, exe.toAbsolutePath().toString());
                MemorySegment cmdSeg = allocWide(arena, cmdLine);
                MemorySegment si = arena.allocate(104, 8);
                si.set(ValueLayout.JAVA_INT, 0, 104);
                MemorySegment pi = arena.allocate(24, 8);

                int ok = (int) CREATE_PROCESS_W.invokeExact(appSeg, cmdSeg, MemorySegment.NULL, MemorySegment.NULL,
                    0, DEBUG_ONLY_THIS_PROCESS | CREATE_NO_WINDOW, MemorySegment.NULL, MemorySegment.NULL, si, pi);
                if (ok == 0) throw new IOException(I18n.t("CreateProcessW 실패: ", "CreateProcessW failed: ") + exe);

                hProcess = pi.get(ValueLayout.JAVA_LONG, 0);
                long hThread = pi.get(ValueLayout.JAVA_LONG, 8);
                pid = pi.get(ValueLayout.JAVA_INT, 16);
                stoppedTid = pi.get(ValueLayout.JAVA_INT, 20);
                threadIds.add(stoppedTid);
                if (hThread != 0) { int ignored = (int) CLOSE_HANDLE.invokeExact(hThread); }

                active = true;
                seenInitialBp = false;
                rearmBpVa = -1;
                logger.accept(I18n.t("프로세스 시작됨: PID=", "Process launched: PID=") + pid + " (" + exe.getFileName() + ")");

                return waitUntilBreak(stopAtEntry, 10_000);
            }
        });
    }

    StopEvent attach(int targetPid) throws IOException {
        return callOnDebugThread(() -> {
            cleanupSession();
            int ok = (int) DEBUG_ACTIVE_PROCESS.invokeExact(targetPid);
            if (ok == 0) {
                throw new IOException(I18n.t(
                    "DebugActiveProcess 실패 (PID=" + targetPid + ") — 권한 부족, 이미 디버깅 중, 또는 Job Object 메모리 상한 안티디버그(신규 스레드 차단) 가능. 디버거에서 직접 실행(Launch) 또는 DR0–DR3 HWBP를 사용하세요.",
                    "DebugActiveProcess failed (PID=" + targetPid + ") — access denied, already debugged, or Job Object memory-limit anti-debug blocking remote thread creation. Launch under debugger directly or use DR0–DR3 HWBP."));
            }
            pid = targetPid;
            active = true;
            seenInitialBp = false;
            rearmBpVa = -1;
            logger.accept(I18n.t("프로세스 연결됨: PID=", "Attached to process: PID=") + pid);
            StopEvent ev = waitUntilBreak(false, 10_000);
            if ("TIMEOUT".equals(ev.kind())) {
                jobLimitSuspected = true;
                logger.accept(I18n.t(
                    "[경고] Attach 후 초기 정지 타임아웃 — 대상이 Job Object 메모리 제한 안티디버그를 적용했을 수 있습니다. Launch 모드 + DR0–DR3 HWBP 권장.",
                    "[WARN] Attach break timed out — target may enforce Job Object memory-limit anti-debug. Prefer Launch mode + DR0–DR3 HWBP."));
            }
            return ev;
        });
    }

    StopEvent continueRun(int timeoutMs) throws IOException {
        return callOnDebugThread(() -> {
            if (!active || !stopped) throw new IOException(I18n.t("일시 정지된 디버그 세션이 없습니다.", "No paused debug session."));
            userStepPending = false;
            int ok = (int) CONTINUE_DEBUG_EVENT.invokeExact(pid, stoppedTid, DBG_CONTINUE);
            if (ok == 0) throw new IOException(I18n.t("ContinueDebugEvent 실패", "ContinueDebugEvent failed"));
            stopped = false;
            return waitUntilBreak(false, timeoutMs);
        });
    }

    StopEvent stepInto(int timeoutMs) throws IOException {
        return callOnDebugThread(() -> {
            if (!active || !stopped) throw new IOException(I18n.t("일시 정지된 디버그 세션이 없습니다.", "No paused debug session."));
            userStepPending = true;
            setTrapFlag(stoppedTid, true);
            int ok = (int) CONTINUE_DEBUG_EVENT.invokeExact(pid, stoppedTid, DBG_CONTINUE);
            if (ok == 0) throw new IOException(I18n.t("ContinueDebugEvent(step) 실패", "ContinueDebugEvent(step) failed"));
            stopped = false;
            return waitUntilBreak(false, timeoutMs);
        });
    }

    void setBreakpoint(long va) throws IOException {
        callOnDebugThread(() -> {
            if (!active || hProcess == 0) throw new IOException(I18n.t("활성 디버그 세션이 없습니다.", "No active debug session."));
            if (breakpoints.containsKey(va) || swToHwFallback.containsKey(va)) return null;
            byte[] orig = readMemRaw(va, 1);
            try {
                writeMemRaw(va, new byte[]{(byte) 0xCC});
                breakpoints.put(va, orig[0]);
                logger.accept(I18n.t("BP 설정: VA 0x%X (orig 0x%02X)", "BP set: VA 0x%X (orig 0x%02X)").formatted(va, orig[0] & 0xff));
            } catch (IOException writeErr) {
                // Job Object memory-limit anti-debug blocks CoW private page commit on image pages -> auto-fallback to DR0..DR3 HWBP!
                int freeSlot = -1;
                for (int s = 0; s < 4; s++) if (hwBreakpoints[s] == null) { freeSlot = s; break; }
                if (freeSlot >= 0) {
                    hwBreakpoints[freeSlot] = new HwBreakpoint(freeSlot, va, HwBpType.EXEC, 1);
                    applyHwBreakpointsAllThreads();
                    swToHwFallback.put(va, freeSlot);
                    jobLimitSuspected = true;
                    logger.accept(I18n.t(
                        "SW INT3 쓰기 차단됨(Job Object 메모리 제한/보호 페이지 의심) → DR%d HWBP 자동 폴백 설정 @ 0x%X",
                        "SW INT3 write blocked (suspected Job Object memory limit / CoW denial) -> auto-fallback to DR%d HWBP @ 0x%X")
                        .formatted(freeSlot, va));
                } else {
                    throw new IOException(I18n.t(
                        "SW INT3 쓰기 실패 및 여유 HWBP 슬롯(DR0–DR3) 없음: ",
                        "SW INT3 write failed and no free HWBP slot (DR0–DR3): ") + writeErr.getMessage(), writeErr);
                }
            }
            return null;
        });
    }

    void removeBreakpoint(long va) throws IOException {
        callOnDebugThread(() -> {
            if (!active || hProcess == 0) return null;
            Integer fbSlot = swToHwFallback.remove(va);
            if (fbSlot != null && fbSlot >= 0 && fbSlot < 4) {
                hwBreakpoints[fbSlot] = null;
                applyHwBreakpointsAllThreads();
                logger.accept(I18n.t("폴백 HWBP 해제: DR%d @ 0x%X", "Fallback HWBP cleared: DR%d @ 0x%X").formatted(fbSlot, va));
                return null;
            }
            Byte orig = breakpoints.remove(va);
            if (orig != null) {
                writeMemRaw(va, new byte[]{orig});
                logger.accept(I18n.t("BP 해제: VA 0x%X", "BP removed: VA 0x%X").formatted(va));
            }
            return null;
        });
    }

    /**
     * Set a hardware execution breakpoint or memory write/read-write watchpoint in CPU debug register DR0..DR3.
     * Modifies ZERO bytes of target code/memory (stealth against CRC/integrity checks).
     */
    void setHardwareBreakpoint(int slot, long va, HwBpType type, int sizeBytes) throws IOException {
        if (slot < 0 || slot > 3) throw new IllegalArgumentException(I18n.t("HWBP 슬롯은 0~3 (DR0..DR3)만 지원합니다.", "HWBP slot must be 0..3 (DR0..DR3)."));
        HwBpType t = type != null ? type : HwBpType.EXEC;
        int sz = t == HwBpType.EXEC ? 1 : switch (sizeBytes) {
            case 1, 2, 4, 8 -> sizeBytes;
            default -> throw new IllegalArgumentException(I18n.t("Watchpoint 크기는 1, 2, 4, 8 바이트만 지원합니다.", "Watchpoint size must be 1, 2, 4, or 8 bytes."));
        };
        callOnDebugThread(() -> {
            if (!active) throw new IOException(I18n.t("활성 디버그 세션이 없습니다.", "No active debug session."));
            hwBreakpoints[slot] = new HwBreakpoint(slot, va, t, sz);
            applyHwBreakpointsAllThreads();
            logger.accept(I18n.t("HWBP 설정: DR%d [%s %dB] @ 0x%X", "HWBP set: DR%d [%s %dB] @ 0x%X").formatted(slot, t.label, sz, va));
            return null;
        });
    }

    void clearHardwareBreakpoint(int slot) throws IOException {
        if (slot < 0 || slot > 3) throw new IllegalArgumentException(I18n.t("HWBP 슬롯은 0~3 (DR0..DR3)만 지원합니다.", "HWBP slot must be 0..3 (DR0..DR3)."));
        callOnDebugThread(() -> {
            hwBreakpoints[slot] = null;
            if (active) applyHwBreakpointsAllThreads();
            logger.accept(I18n.t("HWBP 해제: DR", "HWBP cleared: DR") + slot);
            return null;
        });
    }

    /** Resolve a live process VA via `dbghelp.dll` SymFromAddr (e.g. `ntdll!LdrpDoDebuggerBreak+0x30`), or null. */
    String resolveLiveSymbol(long va) throws IOException {
        if (SYM_FROM_ADDR == null || SYM_INITIALIZE == null) return null;
        return callOnDebugThread(() -> {
            if (!active || hProcess == 0 || va == 0) return null;
            if (!symsReady) {
                try {
                    if (SYM_SET_OPTIONS != null) {
                        int ignored = (int) SYM_SET_OPTIONS.invokeExact(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS);
                    }
                    int ok = (int) SYM_INITIALIZE.invokeExact(hProcess, MemorySegment.NULL, 1);
                    symsReady = ok != 0;
                } catch (Throwable ignored) { symsReady = false; }
            }
            if (!symsReady) return null;
            try (var arena = Arena.ofConfined()) {
                int maxName = 256;
                MemorySegment symInfo = arena.allocate(88 + maxName, 8);
                symInfo.set(ValueLayout.JAVA_INT, 0, 88);          // SizeOfStruct
                symInfo.set(ValueLayout.JAVA_INT, 0x50, maxName);  // MaxNameLen
                MemorySegment disp = arena.allocate(ValueLayout.JAVA_LONG);
                int ok = (int) SYM_FROM_ADDR.invokeExact(hProcess, va, disp, symInfo);
                if (ok == 0) return null;
                int nameLen = Math.min(maxName - 1, symInfo.get(ValueLayout.JAVA_INT, 0x4C));
                if (nameLen <= 0) return null;
                byte[] bytes = symInfo.asSlice(0x54, nameLen).toArray(ValueLayout.JAVA_BYTE);
                String name = new String(bytes, StandardCharsets.UTF_8);
                long d = disp.get(ValueLayout.JAVA_LONG, 0);
                return d == 0 ? name : (name + "+0x" + Long.toHexString(d));
            } catch (Throwable ignored) {
                return null;
            }
        });
    }

    Regs readRegs() throws IOException {
        return callOnDebugThread(() -> {
            if (!active || !stopped) throw new IOException(I18n.t("정지 상태에서만 레지스터를 읽을 수 있습니다.", "Registers can only be read while paused."));
            return readThreadRegs(stoppedTid);
        });
    }

    void setPageGuard(long va, long size) throws IOException {
        callOnDebugThread(() -> {
            if (!active || hProcess == 0) throw new IOException(I18n.t("활성 디버그 세션이 없습니다.", "No active debug session."));
            try (var arena = Arena.ofConfined()) {
                MemorySegment oldProt = arena.allocate(ValueLayout.JAVA_INT);
                int ok = (int) VIRTUAL_PROTECT_EX.invokeExact(hProcess, va, size, PAGE_EXECUTE_READ | PAGE_GUARD, oldProt);
                if (ok == 0) throw new IOException(I18n.t("VirtualProtectEx(PAGE_GUARD) 실패 @ 0x", "VirtualProtectEx(PAGE_GUARD) failed @ 0x") + Long.toHexString(va));
                logger.accept(I18n.t("PAGE_GUARD 트랩 설정: 0x%X (+0x%X B)", "PAGE_GUARD armed: 0x%X (+0x%X B)").formatted(va, size));
            }
            return null;
        });
    }

    byte[] readMemory(long va, int size) throws IOException {
        return callOnDebugThread(() -> {
            if (!active || hProcess == 0) throw new IOException(I18n.t("활성 디버그 세션이 없습니다.", "No active debug session."));
            return readMemRaw(va, Math.clamp(size, 1, 64 * 1024 * 1024));
        });
    }

    void detach() throws IOException {
        callOnDebugThread(() -> {
            if (!active) return null;
            Arrays.fill(hwBreakpoints, null);
            try { applyHwBreakpointsAllThreads(); } catch (IOException ignored) {}
            restoreAllBreakpoints();
            if (stopped) {
                int ignored = (int) CONTINUE_DEBUG_EVENT.invokeExact(pid, stoppedTid, DBG_CONTINUE);
                stopped = false;
            }
            int ignored = (int) DEBUG_ACTIVE_PROCESS_STOP.invokeExact(pid);
            cleanupHandlesOnly();
            logger.accept(I18n.t("디버거 분리 완료 (PID=", "Debugger detached (PID=") + pid + ")");
            return null;
        });
    }

    void terminate() throws IOException {
        callOnDebugThread(() -> {
            cleanupSession();
            logger.accept(I18n.t("디버그 대상 프로세스 종료됨", "Target process terminated."));
            return null;
        });
    }

    void shutdown() {
        if (dbgThread.isShutdown()) return;
        if (active) {
            try { terminate(); } catch (IOException | RuntimeException ignored) {}
        }
        dbgThread.shutdownNow();
    }

    private StopEvent waitUntilBreak(boolean setEntryBp, int timeoutMs) throws IOException {
        long deadline = System.currentTimeMillis() + Math.max(500, timeoutMs);
        try (var arena = Arena.ofConfined()) {
            MemorySegment ev = arena.allocate(176, 8);
            while (active) {
                long remain = deadline - System.currentTimeMillis();
                if (remain <= 0) {
                    return new StopEvent("TIMEOUT", pid, stoppedTid, 0, 0, imageBase, I18n.t("대기 시간 초과 — 실행 중", "Timed out — still running"));
                }
                int got = (int) WAIT_FOR_DEBUG_EVENT.invokeExact(ev, (int) Math.min(250, remain));
                if (got == 0) continue;

                int code = ev.get(ValueLayout.JAVA_INT, 0);
                int evPid = ev.get(ValueLayout.JAVA_INT, 4);
                int evTid = ev.get(ValueLayout.JAVA_INT, 8);
                stoppedTid = evTid;
                threadIds.add(evTid);

                switch (code) {
                    case 2 -> { // CREATE_THREAD_DEBUG_EVENT
                        threadIds.add(evTid);
                        try { applyHwBreakpointsToThread(evTid); } catch (IOException ignored) {}
                        int ignored = (int) CONTINUE_DEBUG_EVENT.invokeExact(evPid, evTid, DBG_CONTINUE);
                    }
                    case 4 -> { // EXIT_THREAD_DEBUG_EVENT
                        threadIds.remove(evTid);
                        int ignored = (int) CONTINUE_DEBUG_EVENT.invokeExact(evPid, evTid, DBG_CONTINUE);
                    }
                    case 3 -> { // CREATE_PROCESS_DEBUG_EVENT
                        long hFile = ev.get(ValueLayout.JAVA_LONG, 0x10);
                        long hp = ev.get(ValueLayout.JAVA_LONG, 0x18);
                        if (hProcess == 0 && hp != 0) hProcess = hp;
                        imageBase = ev.get(ValueLayout.JAVA_LONG, 0x28);
                        entryVa = ev.get(ValueLayout.JAVA_LONG, 0x40);
                        if (hFile != 0 && hFile != -1L) { int ignored = (int) CLOSE_HANDLE.invokeExact(hFile); }
                        logger.accept("CREATE_PROCESS  Base=0x%X  Entry=0x%X".formatted(imageBase, entryVa));
                        if (setEntryBp && entryVa != 0) {
                            try {
                                byte[] orig = readMemRaw(entryVa, 1);
                                writeMemRaw(entryVa, new byte[]{(byte) 0xCC});
                                breakpoints.put(entryVa, orig[0]);
                                logger.accept(I18n.t("진입점 BP 자동 설정: 0x%X", "Entry-point BP armed: 0x%X").formatted(entryVa));
                            } catch (IOException ignored) {}
                        }
                        try { applyHwBreakpointsToThread(evTid); } catch (IOException ignored) {}
                        int ignored = (int) CONTINUE_DEBUG_EVENT.invokeExact(evPid, evTid, DBG_CONTINUE);
                    }
                    case 6 -> { // LOAD_DLL_DEBUG_EVENT
                        long hFile = ev.get(ValueLayout.JAVA_LONG, 0x10);
                        long dllBase = ev.get(ValueLayout.JAVA_LONG, 0x18);
                        if (hFile != 0 && hFile != -1L) { int ignored = (int) CLOSE_HANDLE.invokeExact(hFile); }
                        logger.accept("LOAD_DLL  0x%X".formatted(dllBase));
                        int ignored = (int) CONTINUE_DEBUG_EVENT.invokeExact(evPid, evTid, DBG_CONTINUE);
                    }
                    case 8 -> { // OUTPUT_DEBUG_STRING_EVENT
                        long strPtr = ev.get(ValueLayout.JAVA_LONG, 0x10);
                        int unicode = Short.toUnsignedInt(ev.get(ValueLayout.JAVA_SHORT, 0x18));
                        int len = Math.min(256, Short.toUnsignedInt(ev.get(ValueLayout.JAVA_SHORT, 0x1A)));
                        if (strPtr != 0 && len > 0) {
                            try {
                                byte[] raw = readMemRaw(strPtr, unicode != 0 ? len * 2 : len);
                                String msg = new String(raw, unicode != 0 ? StandardCharsets.UTF_16LE : StandardCharsets.UTF_8).replace("\0", "");
                                logger.accept("DebugString: " + msg.strip());
                            } catch (IOException ignored) {}
                        }
                        int ignored = (int) CONTINUE_DEBUG_EVENT.invokeExact(evPid, evTid, DBG_CONTINUE);
                    }
                    case 5 -> { // EXIT_PROCESS_DEBUG_EVENT
                        int exitCode = ev.get(ValueLayout.JAVA_INT, 0x10);
                        int ignored = (int) CONTINUE_DEBUG_EVENT.invokeExact(evPid, evTid, DBG_CONTINUE);
                        cleanupHandlesOnly();
                        logger.accept("EXIT_PROCESS  code=0x%X".formatted(exitCode));
                        return new StopEvent("EXIT_PROCESS", evPid, evTid, 0, exitCode, imageBase,
                            I18n.t("프로세스 종료 (exit code = 0x", "Process exited (exit code = 0x") + Integer.toHexString(exitCode) + ")");
                    }
                    case 1 -> { // EXCEPTION_DEBUG_EVENT
                        int exCode = ev.get(ValueLayout.JAVA_INT, 0x10);
                        long exAddr = ev.get(ValueLayout.JAVA_LONG, 0x20);
                        if (exCode == EXCEPTION_BREAKPOINT) {
                            if (!seenInitialBp) {
                                seenInitialBp = true;
                                if (!breakpoints.isEmpty() || hasAnyHwBp()) {
                                    // Apply any pre-armed HWBP & skip loader initial BP when explicit BP is armed
                                    try { applyHwBreakpointsToThread(evTid); } catch (IOException ignored) {}
                                    int ignored = (int) CONTINUE_DEBUG_EVENT.invokeExact(evPid, evTid, DBG_CONTINUE);
                                    continue;
                                }
                                stopped = true;
                                return new StopEvent("INITIAL_BP", evPid, evTid, exAddr, exCode, imageBase,
                                    I18n.t("초기 로더 브레이크포인트 정지 @ 0x", "Stopped at initial loader breakpoint @ 0x") + Long.toHexString(exAddr));
                            }
                            if (breakpoints.containsKey(exAddr)) {
                                byte orig = breakpoints.get(exAddr);
                                writeMemRaw(exAddr, new byte[]{orig});
                                rewindRip(evTid, exAddr);
                                rearmBpVa = exAddr;
                                stopped = true;
                                String label = exAddr == entryVa ? I18n.t("진입점 BP", "Entry BP") : I18n.t("소프트웨어 BP", "Software BP");
                                logger.accept(label + I18n.t(" 적중 @ 0x%X (RVA 0x%X)", " hit @ 0x%X (RVA 0x%X)").formatted(exAddr, exAddr - imageBase));
                                return new StopEvent("BREAKPOINT", evPid, evTid, exAddr, exCode, imageBase,
                                    label + I18n.t(" 적중 @ 0x", " hit @ 0x") + Long.toHexString(exAddr));
                            }
                            stopped = true;
                            return new StopEvent("INT3", evPid, evTid, exAddr, exCode, imageBase,
                                I18n.t("INT3 정지 @ 0x", "INT3 stop @ 0x") + Long.toHexString(exAddr));
                        }
                        if (exCode == EXCEPTION_SINGLE_STEP) {
                            if (rearmBpVa >= 0 && breakpoints.containsKey(rearmBpVa)) {
                                writeMemRaw(rearmBpVa, new byte[]{(byte) 0xCC});
                                rearmBpVa = -1;
                            }
                            // Check DR6 bits 0..3 to detect Hardware Breakpoint / Memory Watchpoint hits!
                            Regs regs = readThreadRegs(evTid);
                            int dr6Mask = (int) (regs.dr6() & 0xFL);
                            if (dr6Mask != 0) {
                                int hitSlot = Integer.numberOfTrailingZeros(dr6Mask);
                                HwBreakpoint hb = (hitSlot >= 0 && hitSlot < 4) ? hwBreakpoints[hitSlot] : null;
                                // Clear DR6 status bits and set EFlags.RF for EXEC HWBP so continuing advances cleanly
                                boolean setRf = hb != null && hb.type() == HwBpType.EXEC;
                                modifyContext(evTid, ctx -> {
                                    ctx.set(ValueLayout.JAVA_LONG, 0x68, 0L);
                                    if (setRf) {
                                        int ef = ctx.get(ValueLayout.JAVA_INT, 0x44);
                                        ctx.set(ValueLayout.JAVA_INT, 0x44, ef | EFLAGS_RF);
                                    }
                                });
                                stopped = true;
                                String kind = (hb == null || hb.type() == HwBpType.EXEC) ? "HW_BREAKPOINT" : "WATCHPOINT";
                                String desc = hb != null
                                    ? I18n.t("DR%d %s[%dB] 적중 (watch=0x%X) @ RIP 0x%X", "DR%d %s[%dB] hit (watch=0x%X) @ RIP 0x%X").formatted(hitSlot, hb.type().label, hb.sizeBytes(), hb.va(), exAddr)
                                    : I18n.t("DR%d 하드웨어 BP 적중 @ 0x%X", "DR%d HWBP hit @ 0x%X").formatted(hitSlot, exAddr);
                                logger.accept(desc);
                                return new StopEvent(kind, evPid, evTid, exAddr, exCode, imageBase, desc);
                            }
                            boolean wasUserStep = userStepPending;
                            userStepPending = false;
                            stopped = true;
                            if (!wasUserStep) {
                                boolean highRip = Long.compareUnsigned(exAddr, 0x8000_0000_0000_0000L) >= 0;
                                String detail = highRip
                                    ? I18n.t("대상 자체 TF 싱글스텝 (상위 주소공간 0x%X — VEH/안티치트 스텔스 탐지 의심)", "Target-induced TF single-step (upper space 0x%X — suspected VEH/anti-cheat check)").formatted(exAddr)
                                    : I18n.t("대상 자체 Trap Flag 싱글스텝 @ 0x%X (안티디버그 TF 체크 가능)", "Target-induced Trap Flag single-step @ 0x%X (possible anti-debug TF check)").formatted(exAddr);
                                logger.accept(detail);
                                return new StopEvent("TARGET_SINGLE_STEP", evPid, evTid, exAddr, exCode, imageBase, detail);
                            }
                            return new StopEvent("SINGLE_STEP", evPid, evTid, exAddr, exCode, imageBase,
                                I18n.t("싱글 스텝 @ 0x", "Single step @ 0x") + Long.toHexString(exAddr));
                        }
                        if (exCode == EXCEPTION_GUARD_PAGE) {
                            stopped = true;
                            logger.accept(I18n.t("PAGE_GUARD 적중 (OEP 후보) @ 0x%X (RVA 0x%X)", "PAGE_GUARD hit (OEP candidate) @ 0x%X (RVA 0x%X)").formatted(exAddr, exAddr - imageBase));
                            return new StopEvent("GUARD_PAGE", evPid, evTid, exAddr, exCode, imageBase,
                                I18n.t("PAGE_GUARD 트랩 적중 @ 0x", "PAGE_GUARD trap hit @ 0x") + Long.toHexString(exAddr));
                        }
                        stopped = true;
                        logger.accept(I18n.t("예외 발생 0x%08X @ 0x%X", "Exception 0x%08X @ 0x%X").formatted(exCode, exAddr));
                        return new StopEvent("EXCEPTION", evPid, evTid, exAddr, exCode, imageBase,
                            I18n.t("예외 0x%08X @ 0x%X", "Exception 0x%08X @ 0x%X").formatted(exCode, exAddr));
                    }
                    default -> {
                        int ignored = (int) CONTINUE_DEBUG_EVENT.invokeExact(evPid, evTid, DBG_CONTINUE);
                    }
                }
            }
            return new StopEvent("STOPPED", pid, stoppedTid, 0, 0, imageBase, I18n.t("디버그 세션 종료", "Debug session ended"));
        } catch (IOException ex) { throw ex; }
        catch (Throwable t) { throw new IOException(I18n.t("WaitForDebugEvent 오류: ", "WaitForDebugEvent error: ") + t.getMessage(), t); }
    }

    private boolean hasAnyHwBp() {
        for (var hb : hwBreakpoints) if (hb != null) return true;
        return false;
    }

    private void applyHwBreakpointsAllThreads() throws IOException {
        if (threadIds.isEmpty() && stoppedTid > 0) threadIds.add(stoppedTid);
        IOException firstErr = null;
        for (int tid : List.copyOf(threadIds)) {
            try {
                applyHwBreakpointsToThread(tid);
            } catch (IOException ex) {
                if (tid == stoppedTid) firstErr = ex;
            }
        }
        if (firstErr != null) throw firstErr;
    }

    private void applyHwBreakpointsToThread(int tid) throws IOException {
        modifyContext(tid, ctx -> {
            long dr7 = ctx.get(ValueLayout.JAVA_LONG, 0x70);
            for (int slot = 0; slot < 4; slot++) {
                long clearMask = ~((3L << (2 * slot)) | (0xFL << (16 + 4 * slot)));
                dr7 &= clearMask;
                HwBreakpoint hb = hwBreakpoints[slot];
                long drOff = 0x48L + slot * 8L;
                if (hb != null) {
                    ctx.set(ValueLayout.JAVA_LONG, drOff, hb.va());
                    long lenEnc = switch (hb.sizeBytes()) {
                        case 2 -> 1L;
                        case 8 -> 2L;
                        case 4 -> 3L;
                        default -> 0L;
                    };
                    dr7 |= (1L << (2 * slot));                       // Local enable L_s
                    dr7 |= ((long) hb.type().dr7Cond << (16 + 4 * slot));
                    dr7 |= (lenEnc << (18 + 4 * slot));
                } else {
                    ctx.set(ValueLayout.JAVA_LONG, drOff, 0L);
                }
            }
            ctx.set(ValueLayout.JAVA_LONG, 0x68, 0L); // Clear DR6
            ctx.set(ValueLayout.JAVA_LONG, 0x70, dr7);
        });
    }

    private Regs readThreadRegs(int tid) throws IOException {
        try (var arena = Arena.ofConfined()) {
            long ht = (long) OPEN_THREAD.invokeExact(THREAD_GET_SET_CONTEXT, 0, tid);
            if (ht == 0) throw new IOException(I18n.t("OpenThread 실패 (TID=", "OpenThread failed (TID=") + tid + ")");
            try {
                MemorySegment ctx = arena.allocate(1232, 16);
                ctx.set(ValueLayout.JAVA_INT, 0x30, CONTEXT_CONTROL_INTEGER_DEBUG);
                int ok = (int) GET_THREAD_CONTEXT.invokeExact(ht, ctx);
                if (ok == 0) throw new IOException(I18n.t("GetThreadContext 실패", "GetThreadContext failed"));
                return new Regs(
                    ctx.get(ValueLayout.JAVA_LONG, 0xF8),
                    ctx.get(ValueLayout.JAVA_LONG, 0x98),
                    ctx.get(ValueLayout.JAVA_LONG, 0xA0),
                    ctx.get(ValueLayout.JAVA_LONG, 0x78),
                    ctx.get(ValueLayout.JAVA_LONG, 0x90),
                    ctx.get(ValueLayout.JAVA_LONG, 0x80),
                    ctx.get(ValueLayout.JAVA_LONG, 0x88),
                    ctx.get(ValueLayout.JAVA_LONG, 0xA8),
                    ctx.get(ValueLayout.JAVA_LONG, 0xB0),
                    ctx.get(ValueLayout.JAVA_LONG, 0xB8),
                    ctx.get(ValueLayout.JAVA_LONG, 0xC0),
                    ctx.get(ValueLayout.JAVA_LONG, 0xC8),
                    ctx.get(ValueLayout.JAVA_LONG, 0xD0),
                    ctx.get(ValueLayout.JAVA_LONG, 0xD8),
                    ctx.get(ValueLayout.JAVA_LONG, 0xE0),
                    ctx.get(ValueLayout.JAVA_LONG, 0xE8),
                    ctx.get(ValueLayout.JAVA_LONG, 0xF0),
                    ctx.get(ValueLayout.JAVA_INT, 0x44),
                    ctx.get(ValueLayout.JAVA_LONG, 0x48),
                    ctx.get(ValueLayout.JAVA_LONG, 0x50),
                    ctx.get(ValueLayout.JAVA_LONG, 0x58),
                    ctx.get(ValueLayout.JAVA_LONG, 0x60),
                    ctx.get(ValueLayout.JAVA_LONG, 0x68),
                    ctx.get(ValueLayout.JAVA_LONG, 0x70)
                );
            } finally {
                int ignored = (int) CLOSE_HANDLE.invokeExact(ht);
            }
        } catch (IOException ex) { throw ex; }
        catch (Throwable t) { throw new IOException(I18n.t("레지스터 조회 오류: ", "Register read error: ") + t.getMessage(), t); }
    }

    private void rewindRip(int tid, long newRip) throws IOException {
        modifyContext(tid, ctx -> ctx.set(ValueLayout.JAVA_LONG, 0xF8, newRip));
    }

    private void setTrapFlag(int tid, boolean on) throws IOException {
        modifyContext(tid, ctx -> {
            int ef = ctx.get(ValueLayout.JAVA_INT, 0x44);
            ctx.set(ValueLayout.JAVA_INT, 0x44, on ? (ef | EFLAGS_TF) : (ef & ~EFLAGS_TF));
        });
    }

    private void modifyContext(int tid, Consumer<MemorySegment> mutator) throws IOException {
        try (var arena = Arena.ofConfined()) {
            long ht = (long) OPEN_THREAD.invokeExact(THREAD_GET_SET_CONTEXT, 0, tid);
            if (ht == 0) throw new IOException(I18n.t("OpenThread 실패", "OpenThread failed"));
            try {
                MemorySegment ctx = arena.allocate(1232, 16);
                ctx.set(ValueLayout.JAVA_INT, 0x30, CONTEXT_CONTROL_INTEGER_DEBUG);
                if ((int) GET_THREAD_CONTEXT.invokeExact(ht, ctx) == 0) throw new IOException(I18n.t("GetThreadContext 실패", "GetThreadContext failed"));
                mutator.accept(ctx);
                if ((int) SET_THREAD_CONTEXT.invokeExact(ht, ctx) == 0) throw new IOException(I18n.t("SetThreadContext 실패", "SetThreadContext failed"));
            } finally {
                int ignored = (int) CLOSE_HANDLE.invokeExact(ht);
            }
        } catch (IOException ex) { throw ex; }
        catch (Throwable t) { throw new IOException(I18n.t("컨텍스트 수정 오류: ", "Context update error: ") + t.getMessage(), t); }
    }

    private byte[] readMemRaw(long va, int size) throws IOException {
        try (var arena = Arena.ofConfined()) {
            MemorySegment buf = arena.allocate(size, 8);
            MemorySegment readOut = arena.allocate(ValueLayout.JAVA_LONG);
            int ok = (int) READ_MEMORY.invokeExact(hProcess, va, buf, (long) size, readOut);
            long got = readOut.get(ValueLayout.JAVA_LONG, 0);
            if (ok == 0 || got <= 0) throw new IOException(I18n.t("ReadProcessMemory 실패 @ 0x", "ReadProcessMemory failed @ 0x") + Long.toHexString(va));
            return buf.asSlice(0, got).toArray(ValueLayout.JAVA_BYTE);
        } catch (IOException ex) { throw ex; }
        catch (Throwable t) { throw new IOException(I18n.t("메모리 읽기 오류: ", "Memory read error: ") + t.getMessage(), t); }
    }

    private void writeMemRaw(long va, byte[] bytes) throws IOException {
        try (var arena = Arena.ofConfined()) {
            MemorySegment buf = arena.allocateFrom(ValueLayout.JAVA_BYTE, bytes);
            MemorySegment written = arena.allocate(ValueLayout.JAVA_LONG);
            int ok = (int) WRITE_MEMORY.invokeExact(hProcess, va, buf, (long) bytes.length, written);
            if (ok == 0) throw new IOException(I18n.t("WriteProcessMemory 실패 @ 0x", "WriteProcessMemory failed @ 0x") + Long.toHexString(va));
            int ignored = (int) FLUSH_ICACHE.invokeExact(hProcess, va, (long) bytes.length);
        } catch (IOException ex) { throw ex; }
        catch (Throwable t) { throw new IOException(I18n.t("메모리 쓰기 오류: ", "Memory write error: ") + t.getMessage(), t); }
    }

    private void restoreAllBreakpoints() {
        for (var e : breakpoints.entrySet()) {
            try { writeMemRaw(e.getKey(), new byte[]{e.getValue()}); } catch (IOException ignored) {}
        }
        breakpoints.clear();
    }

    private void cleanupSession() {
        if (hProcess != 0) {
            restoreAllBreakpoints();
            try { int ignored = (int) TERMINATE_PROCESS.invokeExact(hProcess, 0); } catch (Throwable ignored) {}
            if (stopped && pid > 0) {
                try { int ignored = (int) CONTINUE_DEBUG_EVENT.invokeExact(pid, stoppedTid, DBG_EXCEPTION_NOT_HANDLED); } catch (Throwable ignored) {}
            }
        }
        cleanupHandlesOnly();
    }

    private void cleanupHandlesOnly() {
        if (hProcess != 0) {
            if (symsReady && SYM_CLEANUP != null) {
                try { int ignored = (int) SYM_CLEANUP.invokeExact(hProcess); } catch (Throwable ignored) {}
            }
            try { int ignored = (int) CLOSE_HANDLE.invokeExact(hProcess); } catch (Throwable ignored) {}
            hProcess = 0;
        }
        active = false;
        stopped = false;
        symsReady = false;
        rearmBpVa = -1;
        userStepPending = false;
        jobLimitSuspected = false;
        breakpoints.clear();
        swToHwFallback.clear();
        Arrays.fill(hwBreakpoints, null);
        threadIds.clear();
    }

    private static MemorySegment allocWide(Arena arena, String s) {
        char[] chars = s.toCharArray();
        MemorySegment seg = arena.allocate((long) (chars.length + 1) * 2, 2);
        for (int i = 0; i < chars.length; i++) seg.set(ValueLayout.JAVA_CHAR, (long) i * 2, chars[i]);
        seg.set(ValueLayout.JAVA_CHAR, (long) chars.length * 2, '\0');
        return seg;
    }
}
