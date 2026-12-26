package omb;

import com.github.icedland.iced.x86.FlowControl;
import com.github.icedland.iced.x86.Instruction;
import com.github.icedland.iced.x86.Mnemonic;
import com.github.icedland.iced.x86.OpKind;
import com.github.icedland.iced.x86.Register;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * CFG-aware inter-procedural Win64 & System V AMD64 ABI analyzer.
 * Recovers:
 *  - Integer register args (Win64: rcx, rdx, r8, r9; SysV AMD64: rdi, rsi, rdx, rcx, r8, r9) + XMM float args
 *  - Custom non-ABI register args for hand-written packer/shellcode stubs (e.g. unpushed r12..r15)
 *  - Stack args (Win64: [entry_rsp + 0x28..]; SysV AMD64: [entry_rsp + 0x08..])
 *  - Return convention: void, scalar RAX, 128-bit pair {RAX, RDX}, or scalar float/double XMM0
 */
final class AbiAnalyzer {
    enum RetKind { VOID, INT8, INT64, PAIR_128, FLOAT32, FLOAT64 }

    record AbiInfo(int regArgs, int stackArgs, boolean returnsRax, boolean returnsRdx,
                   RetKind retKind, boolean[] xmmArgSlots, boolean[] xmmArgIsDouble, int argRegMask,
                   List<String> customRegArgs, boolean known, List<String> customRetRegs) {
        AbiInfo {
            customRegArgs = customRegArgs == null ? List.of() : List.copyOf(customRegArgs);
            customRetRegs = customRetRegs == null ? List.of() : List.copyOf(customRetRegs);
        }
        AbiInfo(int regArgs, int stackArgs, boolean returnsRax, boolean returnsRdx, boolean known) {
            this(regArgs, stackArgs, returnsRax, returnsRdx,
                returnsRdx ? RetKind.PAIR_128 : (returnsRax ? RetKind.INT64 : RetKind.VOID),
                new boolean[8], new boolean[8], regArgs > 0 ? ((1 << Math.min(6, regArgs)) - 1) : 0, List.of(), known, List.of());
        }
        AbiInfo(int regArgs, int stackArgs, boolean returnsRax, boolean returnsRdx,
                RetKind retKind, boolean[] xmmArgSlots, boolean[] xmmArgIsDouble, boolean known) {
            this(regArgs, stackArgs, returnsRax, returnsRdx, retKind, xmmArgSlots, xmmArgIsDouble,
                regArgs > 0 ? ((1 << Math.min(6, regArgs)) - 1) : 0, List.of(), known, List.of());
        }
        AbiInfo(int regArgs, int stackArgs, boolean returnsRax, boolean returnsRdx,
                RetKind retKind, boolean[] xmmArgSlots, boolean[] xmmArgIsDouble, int argRegMask, boolean known) {
            this(regArgs, stackArgs, returnsRax, returnsRdx, retKind, xmmArgSlots, xmmArgIsDouble, argRegMask, List.of(), known, List.of());
        }
        AbiInfo(int regArgs, int stackArgs, boolean returnsRax, boolean returnsRdx,
                RetKind retKind, boolean[] xmmArgSlots, boolean[] xmmArgIsDouble, int argRegMask,
                List<String> customRegArgs, boolean known) {
            this(regArgs, stackArgs, returnsRax, returnsRdx, retKind, xmmArgSlots, xmmArgIsDouble, argRegMask, customRegArgs, known, List.of());
        }
        int totalArgs() { return regArgs + stackArgs; }
        boolean isVoid() { return retKind == RetKind.VOID; }
        boolean returnsXmm() { return retKind == RetKind.FLOAT32 || retKind == RetKind.FLOAT64; }

        /** True if this function uses non-standard register args, non-standard return regs, or sparse ABI register slots. */
        boolean isUsercall() {
            if (!customRegArgs.isEmpty() || !customRetRegs.isEmpty()) return true;
            return argRegMask != 0 && (argRegMask & (argRegMask + 1)) != 0;
        }

        /**
         * Format Hex-Rays-style `__usercall` prototype with explicit `@<reg>` / `@<hi:lo>` register annotations.
         * Example: `uint64_t __usercall sub_00401000@<rax>(uint64_t a1@<rsi>, uint64_t a2@<rbx>)`
         */
        String formatUsercallPrototype(String fnName, int ptrBits, boolean sysV64) {
            String name = (fnName == null || fnName.isBlank()) ? "sub_0" : fnName;
            String intTy = ptrBits == 32 ? "uint32_t" : "uint64_t";
            String retType;
            String retLoc;
            if (!customRetRegs.isEmpty()) {
                if (customRetRegs.size() >= 2) {
                    retType = ptrBits == 32 ? "uint64_t" : "__int128";
                    retLoc = "@<" + String.join(":", customRetRegs) + ">";
                } else {
                    retType = intTy;
                    retLoc = "@<" + customRetRegs.getFirst() + ">";
                }
            } else {
                switch (retKind) {
                    case VOID -> { retType = "void"; retLoc = ""; }
                    case INT8 -> { retType = "uint8_t"; retLoc = "@<al>"; }
                    case INT64 -> { retType = intTy; retLoc = ptrBits == 32 ? "@<eax>" : "@<rax>"; }
                    case PAIR_128 -> {
                        retType = ptrBits == 32 ? "uint64_t" : "__int128";
                        retLoc = ptrBits == 32 ? "@<edx:eax>" : "@<rdx:rax>";
                    }
                    case FLOAT32 -> { retType = "float"; retLoc = "@<xmm0>"; }
                    case FLOAT64 -> { retType = "double"; retLoc = "@<xmm0>"; }
                    default -> { retType = intTy; retLoc = ptrBits == 32 ? "@<eax>" : "@<rax>"; }
                }
            }

            List<String> params = new ArrayList<>();
            Set<String> emittedRegs = new HashSet<>();
            int argIdx = 0;
            String[] stdRegs = ptrBits == 32
                ? new String[]{"ecx", "edx"}
                : (sysV64 ? new String[]{"rdi", "rsi", "rdx", "rcx", "r8", "r9"} : new String[]{"rcx", "rdx", "r8", "r9"});
            for (int k = 0; k < stdRegs.length; k++) {
                if ((argRegMask & (1 << k)) == 0) continue;
                argIdx++;
                boolean useXmm = ptrBits != 32 && xmmArgSlots != null && k < xmmArgSlots.length && xmmArgSlots[k];
                if (useXmm) {
                    String ft = (xmmArgIsDouble != null && k < xmmArgIsDouble.length && xmmArgIsDouble[k]) ? "double" : "float";
                    params.add(ft + " a" + argIdx + "@<xmm" + k + ">");
                    emittedRegs.add("xmm" + k);
                } else {
                    params.add(intTy + " a" + argIdx + "@<" + stdRegs[k] + ">");
                    emittedRegs.add(stdRegs[k]);
                }
            }
            for (String cr : customRegArgs) {
                if (cr == null || cr.isBlank() || !emittedRegs.add(cr)) continue;
                argIdx++;
                params.add(intTy + " a" + argIdx + "@<" + cr + ">");
            }
            for (int s = 0; s < stackArgs; s++) {
                argIdx++;
                params.add(intTy + " a" + argIdx);
            }
            return retType + " __usercall " + name + retLoc + "(" + String.join(", ", params) + ")";
        }
    }

    record ImportProto(AbiInfo abi, String retType, String[] paramTypes, String[] paramEnums, int variadicFmtIdx) {
        ImportProto(AbiInfo abi, String retType, String[] paramTypes) {
            this(abi, retType, paramTypes, null, -1);
        }
        ImportProto(AbiInfo abi, String retType, String[] paramTypes, String[] paramEnums) {
            this(abi, retType, paramTypes, paramEnums, -1);
        }
        String enumGroup(int argIndex) {
            return (paramEnums != null && argIndex >= 0 && argIndex < paramEnums.length) ? paramEnums[argIndex] : null;
        }
        boolean isVariadic() { return variadicFmtIdx >= 0; }
    }

    private static ImportProto ip(int regArgs, int stackArgs, boolean retRax, String retType, String... params) {
        return new ImportProto(new AbiInfo(regArgs, stackArgs, retRax, false, true), retType, params, null, -1);
    }

    private static ImportProto ipv(int regArgs, int stackArgs, int fmtIdx, String retType, String... params) {
        return new ImportProto(new AbiInfo(regArgs, stackArgs, true, false, true), retType, params, null, fmtIdx);
    }

    private static ImportProto ipe(int regArgs, int stackArgs, boolean retRax, String retType,
                                   String[] params, String[] enums) {
        return new ImportProto(new AbiInfo(regArgs, stackArgs, retRax, false, true), retType, params, enums, -1);
    }

    private static final Map<String, ImportProto> WIN32_PROTOS = Map.ofEntries(
        // Kernel32 / Process / Thread / Memory / File / Console / Sync
        Map.entry("ExitProcess", ip(1, 0, false, "void", "uint32_t")),
        Map.entry("TerminateProcess", ip(2, 0, true, "int32_t", "void *", "uint32_t")),
        Map.entry("GetStdHandle", ipe(1, 0, true, "void *", new String[]{"uint32_t"}, new String[]{"STD_HANDLE"})),
        Map.entry("SetStdHandle", ipe(2, 0, true, "int32_t", new String[]{"uint32_t", "void *"}, new String[]{"STD_HANDLE", null})),
        Map.entry("ReadFile", ip(4, 1, true, "int32_t", "void *", "void *", "uint32_t", "uint32_t *", "void *")),
        Map.entry("WriteFile", ip(4, 1, true, "int32_t", "void *", "void *", "uint32_t", "uint32_t *", "void *")),
        Map.entry("WriteConsoleA", ip(4, 1, true, "int32_t", "void *", "char *", "uint32_t", "uint32_t *", "void *")),
        Map.entry("WriteConsoleW", ip(4, 1, true, "int32_t", "void *", "uint16_t *", "uint32_t", "uint32_t *", "void *")),
        Map.entry("ReadConsoleA", ip(4, 1, true, "int32_t", "void *", "char *", "uint32_t", "uint32_t *", "void *")),
        Map.entry("ReadConsoleW", ip(4, 1, true, "int32_t", "void *", "uint16_t *", "uint32_t", "uint32_t *", "void *")),
        Map.entry("CreateFileA", ipe(4, 3, true, "void *",
            new String[]{"char *", "uint32_t", "uint32_t", "void *", "uint32_t", "uint32_t", "void *"},
            new String[]{null, "GENERIC_ACCESS", "FILE_SHARE", null, "CREATE_DISP", null, null})),
        Map.entry("CreateFileW", ipe(4, 3, true, "void *",
            new String[]{"uint16_t *", "uint32_t", "uint32_t", "void *", "uint32_t", "uint32_t", "void *"},
            new String[]{null, "GENERIC_ACCESS", "FILE_SHARE", null, "CREATE_DISP", null, null})),
        Map.entry("DeleteFileA", ip(1, 0, true, "int32_t", "char *")),
        Map.entry("DeleteFileW", ip(1, 0, true, "int32_t", "uint16_t *")),
        Map.entry("GetFileSize", ip(2, 0, true, "uint32_t", "void *", "uint32_t *")),
        Map.entry("GetFileSizeEx", ip(2, 0, true, "int32_t", "void *", "int64_t *")),
        Map.entry("SetFilePointer", ip(4, 0, true, "uint32_t", "void *", "int32_t", "int32_t *", "uint32_t")),
        Map.entry("FlushFileBuffers", ip(1, 0, true, "int32_t", "void *")),
        Map.entry("CloseHandle", ip(1, 0, true, "int32_t", "void *")),
        Map.entry("GetLastError", ip(0, 0, true, "uint32_t")),
        Map.entry("SetLastError", ip(1, 0, false, "void", "uint32_t")),
        Map.entry("GetCurrentProcess", ip(0, 0, true, "void *")),
        Map.entry("GetCurrentThread", ip(0, 0, true, "void *")),
        Map.entry("GetCurrentProcessId", ip(0, 0, true, "uint32_t")),
        Map.entry("GetCurrentThreadId", ip(0, 0, true, "uint32_t")),
        Map.entry("OpenProcess", ipe(3, 0, true, "void *",
            new String[]{"uint32_t", "int32_t", "uint32_t"}, new String[]{"PROCESS_ACCESS", null, null})),
        Map.entry("ReadProcessMemory", ip(4, 1, true, "int32_t", "void *", "void *", "void *", "size_t", "size_t *")),
        Map.entry("WriteProcessMemory", ip(4, 1, true, "int32_t", "void *", "void *", "void *", "size_t", "size_t *")),
        Map.entry("CreateThread", ip(4, 2, true, "void *", "void *", "size_t", "void *", "void *", "uint32_t", "uint32_t *")),
        Map.entry("CreateRemoteThread", ip(4, 3, true, "void *", "void *", "void *", "size_t", "void *", "void *", "uint32_t", "uint32_t *")),
        Map.entry("ResumeThread", ip(1, 0, true, "uint32_t", "void *")),
        Map.entry("SuspendThread", ip(1, 0, true, "uint32_t", "void *")),
        Map.entry("WaitForSingleObject", ip(2, 0, true, "uint32_t", "void *", "uint32_t")),
        Map.entry("WaitForMultipleObjects", ip(4, 0, true, "uint32_t", "uint32_t", "void *", "int32_t", "uint32_t")),
        Map.entry("InitializeCriticalSection", ip(1, 0, false, "void", "void *")),
        Map.entry("EnterCriticalSection", ip(1, 0, false, "void", "void *")),
        Map.entry("LeaveCriticalSection", ip(1, 0, false, "void", "void *")),
        Map.entry("DeleteCriticalSection", ip(1, 0, false, "void", "void *")),
        Map.entry("GetProcessHeap", ip(0, 0, true, "void *")),
        Map.entry("HeapAlloc", ip(3, 0, true, "void *", "void *", "uint32_t", "size_t")),
        Map.entry("HeapReAlloc", ip(4, 0, true, "void *", "void *", "uint32_t", "void *", "size_t")),
        Map.entry("HeapFree", ip(3, 0, true, "int32_t", "void *", "uint32_t", "void *")),
        Map.entry("LocalAlloc", ip(2, 0, true, "void *", "uint32_t", "size_t")),
        Map.entry("LocalFree", ip(1, 0, true, "void *", "void *")),
        Map.entry("VirtualAlloc", ipe(4, 0, true, "void *",
            new String[]{"void *", "size_t", "uint32_t", "uint32_t"},
            new String[]{null, null, "MEM_ALLOC", "PAGE_PROTECT"})),
        Map.entry("VirtualAllocEx", ipe(4, 1, true, "void *",
            new String[]{"void *", "void *", "size_t", "uint32_t", "uint32_t"},
            new String[]{null, null, null, "MEM_ALLOC", "PAGE_PROTECT"})),
        Map.entry("VirtualProtect", ipe(4, 0, true, "int32_t",
            new String[]{"void *", "size_t", "uint32_t", "uint32_t *"},
            new String[]{null, null, "PAGE_PROTECT", null})),
        Map.entry("VirtualProtectEx", ipe(4, 1, true, "int32_t",
            new String[]{"void *", "void *", "size_t", "uint32_t", "uint32_t *"},
            new String[]{null, null, null, "PAGE_PROTECT", null})),
        Map.entry("VirtualFree", ipe(3, 0, true, "int32_t",
            new String[]{"void *", "size_t", "uint32_t"}, new String[]{null, null, "MEM_ALLOC"})),
        Map.entry("VirtualQuery", ip(3, 0, true, "size_t", "void *", "void *", "size_t")),
        Map.entry("VirtualQueryEx", ip(4, 0, true, "size_t", "void *", "void *", "void *", "size_t")),
        Map.entry("GetModuleHandleA", ip(1, 0, true, "void *", "char *")),
        Map.entry("GetModuleHandleW", ip(1, 0, true, "void *", "uint16_t *")),
        Map.entry("GetModuleFileNameA", ip(3, 0, true, "uint32_t", "void *", "char *", "uint32_t")),
        Map.entry("GetModuleFileNameW", ip(3, 0, true, "uint32_t", "void *", "uint16_t *", "uint32_t")),
        Map.entry("GetProcAddress", ip(2, 0, true, "void *", "void *", "char *")),
        Map.entry("LoadLibraryA", ip(1, 0, true, "void *", "char *")),
        Map.entry("LoadLibraryW", ip(1, 0, true, "void *", "uint16_t *")),
        Map.entry("LoadLibraryExA", ip(3, 0, true, "void *", "char *", "void *", "uint32_t")),
        Map.entry("LoadLibraryExW", ip(3, 0, true, "void *", "uint16_t *", "void *", "uint32_t")),
        Map.entry("FreeLibrary", ip(1, 0, true, "int32_t", "void *")),
        Map.entry("GetCommandLineA", ip(0, 0, true, "char *")),
        Map.entry("GetCommandLineW", ip(0, 0, true, "uint16_t *")),
        Map.entry("GetEnvironmentVariableA", ip(3, 0, true, "uint32_t", "char *", "char *", "uint32_t")),
        Map.entry("GetEnvironmentVariableW", ip(3, 0, true, "uint32_t", "uint16_t *", "uint16_t *", "uint32_t")),
        Map.entry("FormatMessageA", ipe(4, 3, true, "uint32_t",
            new String[]{"uint32_t", "void *", "uint32_t", "uint32_t", "char *", "uint32_t", "void *"},
            new String[]{"FORMAT_MESSAGE", null, null, null, null, null, null})),
        Map.entry("FormatMessageW", ipe(4, 3, true, "uint32_t",
            new String[]{"uint32_t", "void *", "uint32_t", "uint32_t", "uint16_t *", "uint32_t", "void *"},
            new String[]{"FORMAT_MESSAGE", null, null, null, null, null, null})),
        Map.entry("MultiByteToWideChar", ip(4, 2, true, "int32_t", "uint32_t", "uint32_t", "char *", "int32_t", "uint16_t *", "int32_t")),
        Map.entry("WideCharToMultiByte", ip(4, 4, true, "int32_t", "uint32_t", "uint32_t", "uint16_t *", "int32_t", "char *", "int32_t", "char *", "int32_t *")),
        Map.entry("Sleep", ip(1, 0, false, "void", "uint32_t")),
        Map.entry("GetTickCount", ip(0, 0, true, "uint32_t")),
        Map.entry("GetTickCount64", ip(0, 0, true, "uint64_t")),
        Map.entry("QueryPerformanceCounter", ip(1, 0, true, "int32_t", "int64_t *")),
        Map.entry("QueryPerformanceFrequency", ip(1, 0, true, "int32_t", "int64_t *")),
        Map.entry("IsDebuggerPresent", ip(0, 0, true, "int32_t")),
        Map.entry("CheckRemoteDebuggerPresent", ip(2, 0, true, "int32_t", "void *", "int32_t *")),
        Map.entry("OutputDebugStringA", ip(1, 0, false, "void", "char *")),
        Map.entry("OutputDebugStringW", ip(1, 0, false, "void", "uint16_t *")),
        Map.entry("AddVectoredExceptionHandler", ip(2, 0, true, "void *", "uint32_t", "void *")),
        Map.entry("RemoveVectoredExceptionHandler", ip(1, 0, true, "uint32_t", "void *")),
        Map.entry("SetUnhandledExceptionFilter", ip(1, 0, true, "void *", "void *")),
        Map.entry("RtlCaptureContext", ip(1, 0, false, "void", "void *")),
        Map.entry("RtlLookupFunctionEntry", ip(3, 0, true, "void *", "uint64_t", "uint64_t *", "void *")),
        Map.entry("RtlVirtualUnwind", ip(4, 4, true, "void *", "uint32_t", "uint64_t", "uint64_t", "void *", "void *", "void *", "uint64_t *", "void *")),
        Map.entry("CreateProcessA", ip(4, 6, true, "int32_t", "char *", "char *", "void *", "void *", "int32_t", "uint32_t", "void *", "char *", "void *", "void *")),
        Map.entry("CreateProcessW", ip(4, 6, true, "int32_t", "uint16_t *", "uint16_t *", "void *", "void *", "int32_t", "uint32_t", "void *", "uint16_t *", "void *", "void *")),
        // NtDll / Native API
        Map.entry("NtAllocateVirtualMemory", ipe(4, 2, true, "int32_t",
            new String[]{"void *", "void *", "uint64_t", "size_t *", "uint32_t", "uint32_t"},
            new String[]{null, null, null, null, "MEM_ALLOC", "PAGE_PROTECT"})),
        Map.entry("NtProtectVirtualMemory", ipe(4, 1, true, "int32_t",
            new String[]{"void *", "void *", "size_t *", "uint32_t", "uint32_t *"},
            new String[]{null, null, null, "PAGE_PROTECT", null})),
        Map.entry("NtQueryInformationProcess", ip(4, 1, true, "int32_t", "void *", "uint32_t", "void *", "uint32_t", "uint32_t *")),
        Map.entry("NtQuerySystemInformation", ip(4, 0, true, "int32_t", "uint32_t", "void *", "uint32_t", "uint32_t *")),
        Map.entry("NtClose", ip(1, 0, true, "int32_t", "void *")),
        // User32 / Advapi32
        Map.entry("MessageBoxA", ipe(4, 0, true, "int32_t",
            new String[]{"void *", "char *", "char *", "uint32_t"}, new String[]{null, null, null, "MB_FLAGS"})),
        Map.entry("MessageBoxW", ipe(4, 0, true, "int32_t",
            new String[]{"void *", "uint16_t *", "uint16_t *", "uint32_t"}, new String[]{null, null, null, "MB_FLAGS"})),
        Map.entry("FindWindowA", ip(2, 0, true, "void *", "char *", "char *")),
        Map.entry("FindWindowW", ip(2, 0, true, "void *", "uint16_t *", "uint16_t *")),
        Map.entry("GetAsyncKeyState", ip(1, 0, true, "int16_t", "int32_t")),
        Map.entry("RegOpenKeyExA", ip(4, 1, true, "int32_t", "void *", "char *", "uint32_t", "uint32_t", "void *")),
        Map.entry("RegOpenKeyExW", ip(4, 1, true, "int32_t", "void *", "uint16_t *", "uint32_t", "uint32_t", "void *")),
        Map.entry("RegQueryValueExA", ip(4, 2, true, "int32_t", "void *", "char *", "uint32_t *", "uint32_t *", "uint8_t *", "uint32_t *")),
        Map.entry("RegQueryValueExW", ip(4, 2, true, "int32_t", "void *", "uint16_t *", "uint32_t *", "uint32_t *", "uint8_t *", "uint32_t *")),
        Map.entry("RegCloseKey", ip(1, 0, true, "int32_t", "void *")),
        Map.entry("lstrlenA", ip(1, 0, true, "int32_t", "char *")),
        Map.entry("lstrlenW", ip(1, 0, true, "int32_t", "uint16_t *")),
        // UCRT / libc string, memory, stdio, stdlib
        Map.entry("malloc", ip(1, 0, true, "void *", "size_t")),
        Map.entry("calloc", ip(2, 0, true, "void *", "size_t", "size_t")),
        Map.entry("realloc", ip(2, 0, true, "void *", "void *", "size_t")),
        Map.entry("free", ip(1, 0, false, "void", "void *")),
        Map.entry("exit", ip(1, 0, false, "void", "int32_t")),
        Map.entry("_exit", ip(1, 0, false, "void", "int32_t")),
        Map.entry("abort", ip(0, 0, false, "void")),
        Map.entry("memcpy", ip(3, 0, true, "void *", "void *", "void *", "size_t")),
        Map.entry("memmove", ip(3, 0, true, "void *", "void *", "void *", "size_t")),
        Map.entry("memset", ip(3, 0, true, "void *", "void *", "int32_t", "size_t")),
        Map.entry("memcmp", ip(3, 0, true, "int32_t", "void *", "void *", "size_t")),
        Map.entry("memchr", ip(3, 0, true, "void *", "void *", "int32_t", "size_t")),
        Map.entry("strlen", ip(1, 0, true, "size_t", "char *")),
        Map.entry("strnlen", ip(2, 0, true, "size_t", "char *", "size_t")),
        Map.entry("wcslen", ip(1, 0, true, "size_t", "uint16_t *")),
        Map.entry("strcmp", ip(2, 0, true, "int32_t", "char *", "char *")),
        Map.entry("strncmp", ip(3, 0, true, "int32_t", "char *", "char *", "size_t")),
        Map.entry("_stricmp", ip(2, 0, true, "int32_t", "char *", "char *")),
        Map.entry("_wcsicmp", ip(2, 0, true, "int32_t", "uint16_t *", "uint16_t *")),
        Map.entry("wcscmp", ip(2, 0, true, "int32_t", "uint16_t *", "uint16_t *")),
        Map.entry("strcpy", ip(2, 0, true, "char *", "char *", "char *")),
        Map.entry("strncpy", ip(3, 0, true, "char *", "char *", "char *", "size_t")),
        Map.entry("strchr", ip(2, 0, true, "char *", "char *", "int32_t")),
        Map.entry("strstr", ip(2, 0, true, "char *", "char *", "char *")),
        Map.entry("atoi", ip(1, 0, true, "int32_t", "char *")),
        Map.entry("strtol", ip(3, 0, true, "int32_t", "char *", "char **", "int32_t")),
        Map.entry("strtoull", ip(3, 0, true, "uint64_t", "char *", "char **", "int32_t")),
        Map.entry("fopen", ip(2, 0, true, "void *", "char *", "char *")),
        Map.entry("fclose", ip(1, 0, true, "int32_t", "void *")),
        Map.entry("fread", ip(4, 0, true, "size_t", "void *", "size_t", "size_t", "void *")),
        Map.entry("fwrite", ip(4, 0, true, "size_t", "void *", "size_t", "size_t", "void *")),
        Map.entry("fgets", ip(3, 0, true, "char *", "char *", "int32_t", "void *")),
        Map.entry("puts", ip(1, 0, true, "int32_t", "char *")),
        Map.entry("printf", ipv(1, 0, 0, "int32_t", "char *")),
        Map.entry("wprintf", ipv(1, 0, 0, "int32_t", "uint16_t *")),
        Map.entry("fprintf", ipv(2, 0, 1, "int32_t", "void *", "char *")),
        Map.entry("fwprintf", ipv(2, 0, 1, "int32_t", "void *", "uint16_t *")),
        Map.entry("sprintf", ipv(2, 0, 1, "int32_t", "char *", "char *")),
        Map.entry("sprintf_s", ipv(3, 0, 2, "int32_t", "char *", "size_t", "char *")),
        Map.entry("snprintf", ipv(3, 0, 2, "int32_t", "char *", "size_t", "char *")),
        Map.entry("_snprintf", ipv(3, 0, 2, "int32_t", "char *", "size_t", "char *")),
        Map.entry("swprintf", ipv(3, 0, 2, "int32_t", "uint16_t *", "size_t", "uint16_t *")),
        Map.entry("wsprintfA", ipv(2, 0, 1, "int32_t", "char *", "char *")),
        Map.entry("wsprintfW", ipv(2, 0, 1, "int32_t", "uint16_t *", "uint16_t *")),
        Map.entry("scanf", ipv(1, 0, 0, "int32_t", "char *")),
        Map.entry("sscanf", ipv(2, 0, 1, "int32_t", "char *", "char *")),
        Map.entry("sscanf_s", ipv(2, 0, 1, "int32_t", "char *", "char *")),
        Map.entry("fscanf", ipv(2, 0, 1, "int32_t", "void *", "char *")),
        // Additional Kernel32 / Process / Thread / Injection / Registry / Crypto / WinHTTP / WinINet / POSIX
        Map.entry("QueueUserAPC", ip(3, 0, true, "uint32_t", "void *", "void *", "uint64_t")),
        Map.entry("GetThreadContext", ip(2, 0, true, "int32_t", "void *", "CONTEXT *")),
        Map.entry("SetThreadContext", ip(2, 0, true, "int32_t", "void *", "CONTEXT *")),
        Map.entry("OpenThread", ip(3, 0, true, "void *", "uint32_t", "int32_t", "uint32_t")),
        Map.entry("TerminateThread", ip(2, 0, true, "int32_t", "void *", "uint32_t")),
        Map.entry("GetExitCodeProcess", ip(2, 0, true, "int32_t", "void *", "uint32_t *")),
        Map.entry("GetExitCodeThread", ip(2, 0, true, "int32_t", "void *", "uint32_t *")),
        Map.entry("CreateToolhelp32Snapshot", ip(2, 0, true, "void *", "uint32_t", "uint32_t")),
        Map.entry("Process32FirstW", ip(2, 0, true, "int32_t", "void *", "void *")),
        Map.entry("Process32NextW", ip(2, 0, true, "int32_t", "void *", "void *")),
        Map.entry("Module32FirstW", ip(2, 0, true, "int32_t", "void *", "void *")),
        Map.entry("Module32NextW", ip(2, 0, true, "int32_t", "void *", "void *")),
        Map.entry("GetTempPathA", ip(2, 0, true, "uint32_t", "uint32_t", "char *")),
        Map.entry("GetTempPathW", ip(2, 0, true, "uint32_t", "uint32_t", "uint16_t *")),
        Map.entry("GetTempFileNameA", ip(4, 0, true, "uint32_t", "char *", "char *", "uint32_t", "char *")),
        Map.entry("GetSystemDirectoryA", ip(2, 0, true, "uint32_t", "char *", "uint32_t")),
        Map.entry("GetSystemDirectoryW", ip(2, 0, true, "uint32_t", "uint16_t *", "uint32_t")),
        Map.entry("GetWindowsDirectoryA", ip(2, 0, true, "uint32_t", "char *", "uint32_t")),
        Map.entry("GetWindowsDirectoryW", ip(2, 0, true, "uint32_t", "uint16_t *", "uint32_t")),
        Map.entry("SetErrorMode", ip(1, 0, true, "uint32_t", "uint32_t")),
        Map.entry("GetSystemInfo", ip(1, 0, false, "void", "SYSTEM_INFO *")),
        Map.entry("GetNativeSystemInfo", ip(1, 0, false, "void", "SYSTEM_INFO *")),
        Map.entry("CreateFileMappingA", ip(4, 2, true, "void *", "void *", "void *", "uint32_t", "uint32_t", "uint32_t", "char *")),
        Map.entry("CreateFileMappingW", ip(4, 2, true, "void *", "void *", "void *", "uint32_t", "uint32_t", "uint32_t", "uint16_t *")),
        Map.entry("MapViewOfFile", ip(4, 1, true, "void *", "void *", "uint32_t", "uint32_t", "uint32_t", "size_t")),
        Map.entry("UnmapViewOfFile", ip(1, 0, true, "int32_t", "void *")),
        Map.entry("FindFirstFileA", ip(2, 0, true, "void *", "char *", "void *")),
        Map.entry("FindFirstFileW", ip(2, 0, true, "void *", "uint16_t *", "void *")),
        Map.entry("FindNextFileA", ip(2, 0, true, "int32_t", "void *", "void *")),
        Map.entry("FindNextFileW", ip(2, 0, true, "int32_t", "void *", "void *")),
        Map.entry("FindClose", ip(1, 0, true, "int32_t", "void *")),
        Map.entry("CreateDirectoryA", ip(2, 0, true, "int32_t", "char *", "void *")),
        Map.entry("CreateDirectoryW", ip(2, 0, true, "int32_t", "uint16_t *", "void *")),
        Map.entry("CopyFileA", ip(3, 0, true, "int32_t", "char *", "char *", "int32_t")),
        Map.entry("MoveFileExA", ip(3, 0, true, "int32_t", "char *", "char *", "uint32_t")),
        Map.entry("GetFileAttributesA", ip(1, 0, true, "uint32_t", "char *")),
        Map.entry("GetFileAttributesW", ip(1, 0, true, "uint32_t", "uint16_t *")),
        Map.entry("DeviceIoControl", ip(4, 4, true, "int32_t", "void *", "uint32_t", "void *", "uint32_t", "void *", "uint32_t", "uint32_t *", "OVERLAPPED *")),
        Map.entry("CreateMutexA", ip(3, 0, true, "void *", "void *", "int32_t", "char *")),
        Map.entry("CreateMutexW", ip(3, 0, true, "void *", "void *", "int32_t", "uint16_t *")),
        Map.entry("CreateEventA", ip(4, 0, true, "void *", "void *", "int32_t", "int32_t", "char *")),
        Map.entry("SetEvent", ip(1, 0, true, "int32_t", "void *")),
        Map.entry("ReleaseMutex", ip(1, 0, true, "int32_t", "void *")),
        // Additional NtDll Native APIs
        Map.entry("NtFreeVirtualMemory", ip(4, 0, true, "int32_t", "void *", "void **", "size_t *", "uint32_t")),
        Map.entry("NtReadVirtualMemory", ip(4, 1, true, "int32_t", "void *", "void *", "void *", "size_t", "size_t *")),
        Map.entry("NtWriteVirtualMemory", ip(4, 1, true, "int32_t", "void *", "void *", "void *", "size_t", "size_t *")),
        Map.entry("NtSetInformationThread", ip(4, 0, true, "int32_t", "void *", "uint32_t", "void *", "uint32_t")),
        Map.entry("NtCreateSection", ip(4, 3, true, "int32_t", "void **", "uint32_t", "OBJECT_ATTRIBUTES *", "int64_t *", "uint32_t", "uint32_t", "void *")),
        Map.entry("NtMapViewOfSection", ip(4, 6, true, "int32_t", "void *", "void *", "void **", "uint64_t", "size_t", "int64_t *", "size_t *", "uint32_t", "uint32_t", "uint32_t")),
        Map.entry("NtUnmapViewOfSection", ip(2, 0, true, "int32_t", "void *", "void *")),
        Map.entry("NtCreateThreadEx", ip(4, 7, true, "int32_t", "void **", "uint32_t", "OBJECT_ATTRIBUTES *", "void *", "void *", "void *", "uint32_t", "size_t", "size_t", "size_t", "void *")),
        Map.entry("NtOpenProcess", ip(4, 0, true, "int32_t", "void **", "uint32_t", "OBJECT_ATTRIBUTES *", "CLIENT_ID *")),
        Map.entry("NtDelayExecution", ip(2, 0, true, "int32_t", "uint8_t", "int64_t *")),
        Map.entry("RtlInitUnicodeString", ip(2, 0, false, "void", "UNICODE_STRING *", "uint16_t *")),
        Map.entry("RtlCopyMemory", ip(3, 0, false, "void", "void *", "void *", "size_t")),
        Map.entry("RtlZeroMemory", ip(2, 0, false, "void", "void *", "size_t")),
        Map.entry("RtlDecompressBuffer", ip(4, 2, true, "int32_t", "uint16_t", "uint8_t *", "uint32_t", "uint8_t *", "uint32_t", "uint32_t *")),
        Map.entry("LdrLoadDll", ip(4, 0, true, "int32_t", "uint16_t *", "uint32_t *", "UNICODE_STRING *", "void **")),
        Map.entry("LdrGetProcedureAddress", ip(4, 0, true, "int32_t", "void *", "void *", "uint32_t", "void **")),
        // Additional Advapi32 / Service / Crypto / BCrypt / Crypt32
        Map.entry("RegCreateKeyExA", ip(4, 5, true, "int32_t", "void *", "char *", "uint32_t", "char *", "uint32_t", "uint32_t", "void *", "void **", "uint32_t *")),
        Map.entry("RegSetValueExA", ip(4, 2, true, "int32_t", "void *", "char *", "uint32_t", "uint32_t", "uint8_t *", "uint32_t")),
        Map.entry("RegSetValueExW", ip(4, 2, true, "int32_t", "void *", "uint16_t *", "uint32_t", "uint32_t", "uint8_t *", "uint32_t")),
        Map.entry("OpenSCManagerA", ip(3, 0, true, "void *", "char *", "char *", "uint32_t")),
        Map.entry("OpenSCManagerW", ip(3, 0, true, "void *", "uint16_t *", "uint16_t *", "uint32_t")),
        Map.entry("CreateServiceW", ip(4, 9, true, "void *", "void *", "uint16_t *", "uint16_t *", "uint32_t", "uint32_t", "uint32_t", "uint32_t", "uint16_t *", "uint16_t *", "uint32_t *", "uint16_t *", "uint16_t *", "uint16_t *")),
        Map.entry("StartServiceW", ip(3, 0, true, "int32_t", "void *", "uint32_t", "uint16_t **")),
        Map.entry("OpenProcessToken", ip(3, 0, true, "int32_t", "void *", "uint32_t", "void **")),
        Map.entry("AdjustTokenPrivileges", ip(4, 2, true, "int32_t", "void *", "int32_t", "void *", "uint32_t", "void *", "uint32_t *")),
        Map.entry("CryptAcquireContextA", ip(4, 1, true, "int32_t", "void **", "char *", "char *", "uint32_t", "uint32_t")),
        Map.entry("CryptCreateHash", ip(4, 1, true, "int32_t", "void *", "uint32_t", "void *", "uint32_t", "void **")),
        Map.entry("CryptHashData", ip(4, 0, true, "int32_t", "void *", "uint8_t *", "uint32_t", "uint32_t")),
        Map.entry("CryptDeriveKey", ip(4, 1, true, "int32_t", "void *", "uint32_t", "void *", "uint32_t", "void **")),
        Map.entry("CryptEncrypt", ip(4, 3, true, "int32_t", "void *", "void *", "int32_t", "uint32_t", "uint8_t *", "uint32_t *", "uint32_t")),
        Map.entry("CryptDecrypt", ip(4, 2, true, "int32_t", "void *", "void *", "int32_t", "uint32_t", "uint8_t *", "uint32_t *")),
        Map.entry("BCryptOpenAlgorithmProvider", ip(4, 0, true, "int32_t", "void **", "uint16_t *", "uint16_t *", "uint32_t")),
        Map.entry("BCryptGenerateSymmetricKey", ip(4, 3, true, "int32_t", "void *", "void **", "uint8_t *", "uint32_t", "uint8_t *", "uint32_t", "uint32_t")),
        Map.entry("BCryptEncrypt", ip(4, 6, true, "int32_t", "void *", "uint8_t *", "uint32_t", "void *", "uint8_t *", "uint32_t", "uint8_t *", "uint32_t", "uint32_t *", "uint32_t")),
        Map.entry("BCryptDecrypt", ip(4, 6, true, "int32_t", "void *", "uint8_t *", "uint32_t", "void *", "uint8_t *", "uint32_t", "uint8_t *", "uint32_t", "uint32_t *", "uint32_t")),
        Map.entry("BCryptGenRandom", ip(4, 0, true, "int32_t", "void *", "uint8_t *", "uint32_t", "uint32_t")),
        Map.entry("CryptUnprotectData", ip(4, 3, true, "int32_t", "DATA_BLOB *", "uint16_t **", "DATA_BLOB *", "void *", "void *", "uint32_t", "DATA_BLOB *")),
        Map.entry("CryptStringToBinaryA", ip(4, 3, true, "int32_t", "char *", "uint32_t", "uint32_t", "uint8_t *", "uint32_t *", "uint32_t *", "uint32_t *")),
        // WinHTTP / WinINet
        Map.entry("WinHttpOpen", ip(4, 1, true, "void *", "uint16_t *", "uint32_t", "uint16_t *", "uint16_t *", "uint32_t")),
        Map.entry("WinHttpConnect", ip(4, 0, true, "void *", "void *", "uint16_t *", "uint16_t", "uint32_t")),
        Map.entry("WinHttpOpenRequest", ip(4, 3, true, "void *", "void *", "uint16_t *", "uint16_t *", "uint16_t *", "uint16_t *", "uint16_t **", "uint32_t")),
        Map.entry("WinHttpSendRequest", ip(4, 3, true, "int32_t", "void *", "uint16_t *", "uint32_t", "void *", "uint32_t", "uint32_t", "uint64_t")),
        Map.entry("WinHttpReceiveResponse", ip(2, 0, true, "int32_t", "void *", "void *")),
        Map.entry("WinHttpReadData", ip(4, 0, true, "int32_t", "void *", "void *", "uint32_t", "uint32_t *")),
        Map.entry("WinHttpCloseHandle", ip(1, 0, true, "int32_t", "void *")),
        Map.entry("InternetOpenA", ip(4, 1, true, "void *", "char *", "uint32_t", "char *", "char *", "uint32_t")),
        Map.entry("InternetOpenUrlA", ip(4, 2, true, "void *", "void *", "char *", "char *", "uint32_t", "uint32_t", "uint64_t")),
        Map.entry("InternetReadFile", ip(4, 0, true, "int32_t", "void *", "void *", "uint32_t", "uint32_t *")),
        Map.entry("InternetCloseHandle", ip(1, 0, true, "int32_t", "void *")),
        Map.entry("URLDownloadToFileA", ip(4, 1, true, "int32_t", "void *", "char *", "char *", "uint32_t", "void *")),
        // Additional User32 / Shell32
        Map.entry("GetForegroundWindow", ip(0, 0, true, "void *")),
        Map.entry("SetWindowsHookExA", ip(4, 0, true, "void *", "int32_t", "void *", "void *", "uint32_t")),
        Map.entry("SetWindowsHookExW", ip(4, 0, true, "void *", "int32_t", "void *", "void *", "uint32_t")),
        Map.entry("CallNextHookEx", ip(4, 0, true, "int64_t", "void *", "int32_t", "uint64_t", "int64_t")),
        Map.entry("SendMessageA", ip(4, 0, true, "int64_t", "void *", "uint32_t", "uint64_t", "int64_t")),
        Map.entry("PostMessageA", ip(4, 0, true, "int32_t", "void *", "uint32_t", "uint64_t", "int64_t")),
        Map.entry("GetWindowThreadProcessId", ip(2, 0, true, "uint32_t", "void *", "uint32_t *")),
        Map.entry("ShellExecuteA", ip(4, 2, true, "void *", "void *", "char *", "char *", "char *", "char *", "int32_t")),
        Map.entry("ShellExecuteW", ip(4, 2, true, "void *", "void *", "uint16_t *", "uint16_t *", "uint16_t *", "uint16_t *", "int32_t")),
        // POSIX / ELF / Mach-O libc
        Map.entry("open", ip(3, 0, true, "int32_t", "char *", "int32_t", "uint32_t")),
        Map.entry("read", ip(3, 0, true, "int64_t", "int32_t", "void *", "size_t")),
        Map.entry("write", ip(3, 0, true, "int64_t", "int32_t", "void *", "size_t")),
        Map.entry("close", ip(1, 0, true, "int32_t", "int32_t")),
        Map.entry("mmap", ip(4, 2, true, "void *", "void *", "size_t", "int32_t", "int32_t", "int32_t", "int64_t")),
        Map.entry("mprotect", ip(3, 0, true, "int32_t", "void *", "size_t", "int32_t")),
        Map.entry("munmap", ip(2, 0, true, "int32_t", "void *", "size_t")),
        Map.entry("dlopen", ip(2, 0, true, "void *", "char *", "int32_t")),
        Map.entry("dlsym", ip(2, 0, true, "void *", "void *", "char *")),
        Map.entry("ptrace", ip(4, 0, true, "int64_t", "int32_t", "int32_t", "void *", "void *")),
        Map.entry("__stack_chk_fail", ip(0, 0, false, "void")),
        Map.entry("__libc_start_main", ip(6, 1, false, "void", "void *", "int32_t", "char **", "void *", "void *", "void *", "void *")),
        Map.entry("__cxa_atexit", ip(3, 0, true, "int32_t", "void *", "void *", "void *")),
        Map.entry("_Znwm", ip(1, 0, true, "void *", "size_t")),
        Map.entry("_Znam", ip(1, 0, true, "void *", "size_t")),
        Map.entry("_ZdlPv", ip(1, 0, false, "void", "void *")),
        Map.entry("_ZdlPvm", ip(2, 0, false, "void", "void *", "size_t")),
        Map.entry("_ZdaPv", ip(1, 0, false, "void", "void *")),
        Map.entry("_ZdaPvm", ip(2, 0, false, "void", "void *", "size_t")),
        Map.entry("operator new", ip(1, 0, true, "void *", "size_t")),
        Map.entry("operator delete", ip(2, 0, false, "void", "void *", "size_t")),
        Map.entry("std::operator<<", ip(2, 0, true, "void *", "void *", "char *")),
        Map.entry("std::operator>>", ip(2, 0, true, "void *", "void *", "void *")),
        Map.entry("std::ostream::operator<<", ip(2, 0, true, "void *", "void *", "int64_t")),
        Map.entry("std::istream::operator>>", ip(2, 0, true, "void *", "void *", "void *")),
        Map.entry("std::ostream::put", ip(2, 0, true, "void *", "void *", "int32_t")),
        Map.entry("std::ostream::flush", ip(1, 0, true, "void *", "void *")),
        Map.entry("std::__throw_bad_cast", ip(0, 0, false, "void")),
        Map.entry("std::__throw_length_error", ip(1, 0, false, "void", "char *")),
        Map.entry("std::__throw_logic_error", ip(1, 0, false, "void", "char *")),
        Map.entry("std::__throw_out_of_range", ip(1, 0, false, "void", "char *")),
        Map.entry("std::basic_istream::operator>>", ip(2, 0, true, "void *", "void *", "void *")),
        Map.entry("std::basic_ostream::operator<<", ip(2, 0, true, "void *", "void *", "void *")),
        Map.entry("execve", ip(3, 0, true, "int32_t", "char *", "char **", "char **")),
        Map.entry("fork", ip(0, 0, true, "int32_t")),
        Map.entry("system", ip(1, 0, true, "int32_t", "char *")),
        Map.entry("getenv", ip(1, 0, true, "char *", "char *")),
        Map.entry("pthread_create", ip(4, 0, true, "int32_t", "void *", "void *", "void *", "void *")),
        Map.entry("pthread_join", ip(2, 0, true, "int32_t", "void *", "void **")),
        // Winsock2
        Map.entry("WSAStartup", ip(2, 0, true, "int32_t", "uint16_t", "void *")),
        Map.entry("WSACleanup", ip(0, 0, true, "int32_t")),
        Map.entry("WSAGetLastError", ip(0, 0, true, "int32_t")),
        Map.entry("gethostname", ip(2, 0, true, "int32_t", "char *", "int32_t")),
        Map.entry("socket", ipe(3, 0, true, "uint64_t",
            new String[]{"int32_t", "int32_t", "int32_t"}, new String[]{"SOCKET_DOMAIN", "SOCKET_TYPE", null})),
        Map.entry("bind", ip(3, 0, true, "int32_t", "uint64_t", "void *", "int32_t")),
        Map.entry("listen", ip(2, 0, true, "int32_t", "uint64_t", "int32_t")),
        Map.entry("accept", ip(3, 0, true, "uint64_t", "uint64_t", "void *", "int32_t *")),
        Map.entry("connect", ip(3, 0, true, "int32_t", "uint64_t", "void *", "int32_t")),
        Map.entry("send", ip(4, 0, true, "int32_t", "uint64_t", "char *", "int32_t", "int32_t")),
        Map.entry("recv", ip(4, 0, true, "int32_t", "uint64_t", "char *", "int32_t", "int32_t")),
        Map.entry("closesocket", ip(1, 0, true, "int32_t", "uint64_t")),
        Map.entry("htons", ip(1, 0, true, "uint16_t", "uint16_t")),
        Map.entry("htonl", ip(1, 0, true, "uint32_t", "uint32_t")),
        Map.entry("inet_addr", ip(1, 0, true, "uint32_t", "char *")),
        Map.entry("getaddrinfo", ip(4, 0, true, "int32_t", "char *", "char *", "void *", "void **")),
        Map.entry("freeaddrinfo", ip(1, 0, false, "void", "void *"))
    );

    private static final Map<String, AbiInfo> CACHE = new ConcurrentHashMap<>();
    private static final Map<String, PeNames> PE_CACHE = new ConcurrentHashMap<>();

    private static PeNames peNames(Image image) {
        if (PE_CACHE.size() > 64) PE_CACHE.clear();
        return PE_CACHE.computeIfAbsent(image.hash(), k -> new PeNames(image));
    }

    private AbiAnalyzer() {}

    static ImportProto protoForImport(String name) {
        if (name == null) return null;
        String clean = name;
        if (clean.startsWith("__imp_")) clean = clean.substring(6);
        if (clean.startsWith("j_")) clean = clean.substring(2);
        if (clean.endsWith("@plt")) clean = clean.substring(0, clean.length() - 4);
        ImportProto hit = WIN32_PROTOS.get(clean);
        if (hit != null) return hit;
        String dem = Demangler.demangle(clean);
        if (!dem.equals(clean)) {
            hit = WIN32_PROTOS.get(dem);
            if (hit != null) return hit;
            if (dem.endsWith("::operator<<")) return WIN32_PROTOS.get("std::operator<<");
            if (dem.endsWith("::operator>>")) return WIN32_PROTOS.get("std::operator>>");
        }
        return null;
    }

    static AbiInfo forImport(String name) {
        return forImport(name, 64, false);
    }

    static AbiInfo forImport(String name, int bits) {
        return forImport(name, bits, false);
    }

    static AbiInfo forImport(String name, int bits, boolean sysV64) {
        ImportProto p = protoForImport(name);
        if (p == null) return null;
        if (bits == 32) {
            int total = p.abi().totalArgs();
            return new AbiInfo(0, total, p.abi().returnsRax(), false, p.abi().retKind(),
                new boolean[8], new boolean[8], 0, List.of(), true);
        }
        if (sysV64) {
            int total = p.abi().totalArgs();
            int reg = Math.min(6, total);
            int stk = Math.max(0, total - 6);
            int mask = reg > 0 ? ((1 << reg) - 1) : 0;
            return new AbiInfo(reg, stk, p.abi().returnsRax(), p.abi().returnsRdx(), p.abi().retKind(),
                new boolean[8], new boolean[8], mask, List.of(), true);
        }
        return p.abi();
    }

    static AbiInfo analyze(Image image, long funcRva) {
        if (image == null || image.isa() != Image.Isa.X86 || (image.bits() != 64 && image.bits() != 32)) {
            return new AbiInfo(0, 0, true, false, false);
        }
        return analyzeRec(image, funcRva, new HashSet<>(), 0);
    }

    private static AbiInfo analyzeRec(Image image, long funcRva, Set<Long> visiting, int depth) {
        String key = image.hash() + ":" + funcRva;
        AbiInfo cached = CACHE.get(key);
        if (cached != null) return cached;
        if (depth > 8 || !visiting.add(funcRva)) return new AbiInfo(0, 0, true, false, false);
        try {
            AbiInfo info = image.bits() == 32
                ? analyzeBody32(image, funcRva, visiting, depth)
                : analyzeBody(image, funcRva, visiting, depth);
            if (CACHE.size() > 8192) CACHE.clear();
            CACHE.put(key, info);
            return info;
        } finally {
            visiting.remove(funcRva);
        }
    }

    /** x86-32 (PE32) ABI analyzer supporting cdecl, stdcall (ret imm16), thiscall (ecx), and fastcall (ecx, edx). */
    private static AbiInfo analyzeBody32(Image image, long funcRva, Set<Long> visiting, int depth) {
        var range = image.at(funcRva);
        if (range == null || range.start() != funcRva || !range.isFunction() || range.size() > 64 * 1024) {
            return new AbiInfo(0, 0, true, false, false);
        }
        var listing = Listing.decode(image, range);
        var rows = listing.rows();
        if (rows.isEmpty()) return new AbiInfo(0, 0, false, false, true);
        if (rows.size() == 1 && rows.getFirst().flow() == FlowControl.INDIRECT_BRANCH) {
            long rel = rows.getFirst().relative();
            if (rel >= 0) {
                AbiInfo impAbi = forImport(peNames(image).imports.get(rel), 32);
                if (impAbi != null) return impAbi;
            }
            return new AbiInfo(0, 0, true, false, false);
        }
        var flow = Flow.build(listing, image);
        var blocks = flow.blocks();
        if (blocks.isEmpty()) return new AbiInfo(0, 0, false, false, true);

        Set<String> written = new HashSet<>();
        Set<String> readBeforeWrite = new HashSet<>();
        boolean[] xmmArg = new boolean[4];
        boolean[] xmmDouble = new boolean[4];
        int maxStackArg = 0;
        Long sp = 0L, fp = null;

        for (var line : blocks.getFirst().lines()) {
            Instruction ins = line.insn();
            if (ins == null) continue;
            int m = ins.getMnemonic();
            scanOperandReads(ins, written, readBeforeWrite, xmmArg, xmmDouble);
            maxStackArg = Math.max(maxStackArg, scanStackArg32(ins, sp, fp));
            if (line.call()) {
                clobberVolatiles(written);
            } else if (ins.getOpCount() > 0 && ins.getOpKind(0) == OpKind.REGISTER && modifiesOp0(m)) {
                int r0 = ins.getOpRegister(0);
                if (isFullOr32Write(r0, m, ins)) written.add(FunctionSsa.canonicalReg(r0));
            }
            fp = Effects.advanceFp(sp, fp, line);
            sp = Effects.advance(sp, line);
        }
        for (int bi = 1; bi < blocks.size(); bi++) {
            for (var line : blocks.get(bi).lines()) {
                Instruction ins = line.insn();
                if (ins == null) continue;
                if (ins.getFlowControl() == FlowControl.RETURN && ins.getOpCount() == 1) {
                    int k0 = ins.getOpKind(0);
                    if (k0 >= OpKind.IMMEDIATE8 && k0 <= OpKind.IMMEDIATE32) {
                        long imm = ins.getImmediate(0);
                        if (imm > 0 && imm <= 64 && (imm & 3) == 0) {
                            maxStackArg = Math.max(maxStackArg, (int) (imm / 4));
                        }
                    }
                }
            }
        }
        // Also check block 0 for stdcall `ret imm16`
        for (var line : blocks.getFirst().lines()) {
            Instruction ins = line.insn();
            if (ins != null && ins.getFlowControl() == FlowControl.RETURN && ins.getOpCount() == 1) {
                int k0 = ins.getOpKind(0);
                if (k0 >= OpKind.IMMEDIATE8 && k0 <= OpKind.IMMEDIATE32) {
                    long imm = ins.getImmediate(0);
                    if (imm > 0 && imm <= 64 && (imm & 3) == 0) {
                        maxStackArg = Math.max(maxStackArg, (int) (imm / 4));
                    }
                }
            }
        }

        int retPaths = 0, eaxPaths = 0, alOnlyPaths = 0;
        var preds = flow.predecessors();
        var rpo = flow.rpoOrder();
        int[] rpoPos = new int[blocks.size()];
        for (int idx = 0; idx < rpo.size(); idx++) rpoPos[rpo.get(idx)] = idx;
        for (int bi = 0; bi < blocks.size(); bi++) {
            var tail = blocks.get(bi).tail();
            if (tail.flow() == FlowControl.RETURN) {
                retPaths++;
                int[] retRes = traceReturnRegsInBlock(image, blocks, preds, rpoPos, bi, visiting, depth, 0);
                if (retRes[0] != 0) {
                    eaxPaths++;
                    if (retRes[0] == 8) alOnlyPaths++;
                }
            }
        }
        boolean retEax = retPaths > 0 && eaxPaths == retPaths;
        RetKind rk = !retEax ? RetKind.VOID : (alOnlyPaths == retPaths ? RetKind.INT8 : RetKind.INT64);
        int argMask = 0;
        if (readBeforeWrite.contains("rcx")) argMask |= 1;
        if (readBeforeWrite.contains("rdx")) argMask |= 2;
        int regArgs = (argMask & 2) != 0 ? 2 : ((argMask & 1) != 0 ? 1 : 0);
        return new AbiInfo(regArgs, maxStackArg, retEax, false, rk, new boolean[4], new boolean[4], argMask, true);
    }

    private static int scanStackArg32(Instruction ins, Long sp, Long fp) {
        if ((sp == null && fp == null) || ins.getMnemonic() == Mnemonic.LEA) return 0;
        for (int op = 0; op < ins.getOpCount(); op++) {
            if (ins.getOpKind(op) == OpKind.MEMORY) {
                if (op == 0 && isPureWriteOp(ins.getMnemonic(), ins)) continue;
                Long slot = resolveSlot(ins, sp, fp);
                if (slot != null && slot >= 4 && slot <= 0x40 && (slot & 3) == 0) {
                    return (int) (slot / 4);
                }
            }
        }
        return 0;
    }

    private static AbiInfo analyzeBody(Image image, long funcRva, Set<Long> visiting, int depth) {
        var range = image.at(funcRva);
        if (range == null || range.start() != funcRva || !range.isFunction()) {
            return new AbiInfo(0, 0, true, false, false);
        }
        if (range.size() > 64 * 1024) return new AbiInfo(0, 0, true, false, false);
        var listing = Listing.decode(image, range);
        var rows = listing.rows();
        if (rows.isEmpty()) return new AbiInfo(0, 0, false, false, true);
        boolean sysV64 = FunctionSsa.isSysV64(image);
        // Handle single-jump IAT / ELF CET PLT thunks (`[endbr64;] jmp qword ptr [rip + got]`)
        if (rows.size() <= 3) {
            for (var r0 : rows) {
                if (r0.op().equals("endbr64") || r0.op().equals("nop")) continue;
                if (r0.flow() == FlowControl.INDIRECT_BRANCH && r0.relative() >= 0) {
                    AbiInfo impAbi = forImport(peNames(image).imports.get(r0.relative()), 64, sysV64);
                    if (impAbi != null) return impAbi;
                }
                break;
            }
            if (rows.size() == 1 && rows.getFirst().flow() == FlowControl.INDIRECT_BRANCH) {
                return new AbiInfo(0, 0, true, false, false);
            }
        }

        var flow = Flow.build(listing, image);
        var blocks = flow.blocks();
        int n = blocks.size();
        if (n == 0) return new AbiInfo(0, 0, false, false, true);

        String[] argRegs = sysV64
            ? new String[]{"rdi", "rsi", "rdx", "rcx", "r8", "r9"}
            : new String[]{"rcx", "rdx", "r8", "r9"};
        String[] xRegs = sysV64
            ? new String[]{"xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7"}
            : new String[]{"xmm0", "xmm1", "xmm2", "xmm3"};
        int maxRegSlots = argRegs.length;
        int maxXmmSlots = xRegs.length;

        Set<String> savedPrologue = detectPrologueSavedGprs(blocks, sysV64);
        Set<Long> prologuePushRvas = detectProloguePushRvas(blocks, sysV64);
        Set<String> savedMemRegs = new HashSet<>();
        Set<Long> savedSlotRvas = detectSavedXmmPrologueRvas(blocks, sysV64, savedMemRegs);
        Set<String> allSavedPrologue = new HashSet<>(savedPrologue);
        allSavedPrologue.addAll(savedMemRegs);

        Set<String> written = new HashSet<>();
        Set<String> written8 = new HashSet<>();
        Set<String> written16 = new HashSet<>();
        Set<String> readBeforeWrite = new HashSet<>();
        Set<String> customReadBeforeWrite = new LinkedHashSet<>();
        boolean[] xmmArg = new boolean[8];
        boolean[] xmmDouble = new boolean[8];
        int maxStackArg = 0;
        Long sp = 0L, fp = null;

        // 1. Parameter analysis from entry block (plus non-called entry chains)
        for (int i = 0; i < blocks.getFirst().lines().size(); i++) {
            var line = blocks.getFirst().lines().get(i);
            Instruction ins = line.insn();
            if (ins == null) continue;
            int m = ins.getMnemonic();
            if (m == Mnemonic.ENDBR64 || m == Mnemonic.ENDBR32 || savedSlotRvas.contains(line.rva())
                    || prologuePushRvas.contains(line.rva())) {
                fp = Effects.advanceFp(sp, fp, line);
                sp = Effects.advance(sp, line);
                continue;
            }
            if (m == Mnemonic.PUSH && ins.getOp0Kind() == OpKind.REGISTER
                    && savedPrologue.contains(FunctionSsa.canonicalReg(ins.getOp0Register()))) {
                fp = Effects.advanceFp(sp, fp, line);
                sp = Effects.advance(sp, line);
                continue;
            }
            scanOperandReads(ins, written, written8, written16, readBeforeWrite, customReadBeforeWrite, allSavedPrologue, xmmArg, xmmDouble, sysV64);
            maxStackArg = Math.max(maxStackArg, scanStackArg(ins, sp, fp, sysV64));

            if (line.call()) {
                long tgt = line.target();
                if (tgt > 0) {
                    var sub = analyzeRec(image, tgt, visiting, depth + 1);
                    if (sub.known) {
                        for (int k = 0; k < Math.min(maxRegSlots, sub.regArgs); k++) {
                            if (k < maxXmmSlots && sub.xmmArgSlots[k]) {
                                if (!written.contains(xRegs[k])) {
                                    xmmArg[k] = true;
                                    xmmDouble[k] = sub.xmmArgIsDouble[k];
                                }
                            } else if (!written.contains(argRegs[k])) {
                                readBeforeWrite.add(argRegs[k]);
                            }
                        }
                        for (String cr : sub.customRegArgs) {
                            if (!written.contains(cr) && !allSavedPrologue.contains(cr)) customReadBeforeWrite.add(cr);
                        }
                    }
                }
                clobberVolatiles(written, sysV64);
            } else if (ins.getFlowControl() == FlowControl.UNCONDITIONAL_BRANCH
                    && line.target() != -1 && !range.contains(line.target())) {
                var sub = analyzeRec(image, line.target(), visiting, depth + 1);
                if (sub.known) {
                    for (int k = 0; k < Math.min(maxRegSlots, sub.regArgs); k++) {
                        if (k < maxXmmSlots && sub.xmmArgSlots[k]) {
                            if (!written.contains(xRegs[k])) { xmmArg[k] = true; xmmDouble[k] = sub.xmmArgIsDouble[k]; }
                        } else if (!written.contains(argRegs[k])) {
                            readBeforeWrite.add(argRegs[k]);
                        }
                    }
                    for (String cr : sub.customRegArgs) {
                        if (!written.contains(cr) && !allSavedPrologue.contains(cr)) customReadBeforeWrite.add(cr);
                    }
                    maxStackArg = Math.max(maxStackArg, sub.stackArgs);
                }
            } else {
                recordInstructionWrites(ins, written, written8, written16);
            }
            fp = Effects.advanceFp(sp, fp, line);
            sp = Effects.advance(sp, line);
        }

        var preds = flow.predecessors();
        var rpo = flow.rpoOrder();
        boolean entryHadCall = blocks.getFirst().lines().stream().anyMatch(Listing.Line::call);
        List<Set<String>> outWritten = new ArrayList<>(n);
        List<Set<String>> outWritten8 = new ArrayList<>(n);
        List<Set<String>> outWritten16 = new ArrayList<>(n);
        for (int bi = 0; bi < n; bi++) { outWritten.add(null); outWritten8.add(null); outWritten16.add(null); }
        outWritten.set(0, written);
        outWritten8.set(0, written8);
        outWritten16.set(0, written16);
        for (int bi : rpo) {
            if (bi == 0) continue;
            Set<String> inW = null, inW8 = null, inW16 = null;
            for (int p : preds.get(bi)) {
                Set<String> pw = outWritten.get(p);
                if (pw != null) {
                    if (inW == null) inW = new HashSet<>(pw); else inW.retainAll(pw);
                }
                Set<String> pw8 = outWritten8.get(p);
                if (pw8 != null) {
                    if (inW8 == null) inW8 = new HashSet<>(pw8); else inW8.retainAll(pw8);
                }
                Set<String> pw16 = outWritten16.get(p);
                if (pw16 != null) {
                    if (inW16 == null) inW16 = new HashSet<>(pw16); else inW16.retainAll(pw16);
                }
            }
            Set<String> blkWritten = inW != null ? inW : new HashSet<>(written);
            Set<String> blkWritten8 = inW8 != null ? inW8 : new HashSet<>(written8);
            Set<String> blkWritten16 = inW16 != null ? inW16 : new HashSet<>(written16);
            boolean hitCall = entryHadCall;
            for (var line : blocks.get(bi).lines()) {
                Instruction ins = line.insn();
                if (ins == null) continue;
                int m = ins.getMnemonic();
                if (savedSlotRvas.contains(line.rva())) continue;
                if (m == Mnemonic.POP && ins.getOp0Kind() == OpKind.REGISTER
                        && savedPrologue.contains(FunctionSsa.canonicalReg(ins.getOp0Register()))) continue;
                if (line.call()) {
                    if (ins.getOpCount() > 0 && ins.getOpKind(0) == OpKind.REGISTER) {
                        recordCustomRegRead(ins.getOpRegister(0), false, blkWritten, blkWritten8, blkWritten16, customReadBeforeWrite, allSavedPrologue, sysV64);
                    }
                    clobberVolatiles(blkWritten, sysV64);
                    hitCall = true;
                    continue;
                }
                if (!hitCall) {
                    scanOperandReads(ins, blkWritten, blkWritten8, blkWritten16, readBeforeWrite, customReadBeforeWrite, allSavedPrologue, xmmArg, xmmDouble, sysV64);
                } else {
                    scanCustomOperandReads(ins, blkWritten, blkWritten8, blkWritten16, customReadBeforeWrite, allSavedPrologue, sysV64);
                }
                recordInstructionWrites(ins, blkWritten, blkWritten8, blkWritten16);
            }
            outWritten.set(bi, blkWritten);
            outWritten8.set(bi, blkWritten8);
            outWritten16.set(bi, blkWritten16);
        }

        // 2. Per-block Return-Value analysis (RAX, RDX, XMM0 float/double)
        // A non-void function sets its return register on EVERY return path; an early `return;` without writing
        // rax/xmm0 (e.g. `if (e->hp <= 0) return;`) proves the function is void!
        int retPaths = 0;
        int raxPaths = 0, raxByteOnlyPaths = 0, raxBoolConstPaths = 0, rdxPaths = 0, xmmPaths = 0;
        int xmmRetBits = 0; // 32 = float, 64 = double
        int[] rpoPos = new int[n];
        for (int idx = 0; idx < rpo.size(); idx++) rpoPos[rpo.get(idx)] = idx;

        for (int bi = 0; bi < n; bi++) {
            var blk = blocks.get(bi);
            var tail = blk.tail();
            if (tail.flow() == FlowControl.RETURN) {
                retPaths++;
                int[] retRes = traceReturnRegsInBlock(image, blocks, preds, rpoPos, bi, visiting, depth, 0);
                if (retRes[0] != 0) {
                    raxPaths++;
                    if (retRes[0] == 8) raxByteOnlyPaths++;
                    else if (retRes[0] == 9) raxBoolConstPaths++;
                }
                if (retRes[1] != 0) rdxPaths++;
                if (retRes[2] > 0) { xmmPaths++; xmmRetBits = Math.max(xmmRetBits, retRes[2]); }
            } else if (tail.flow() == FlowControl.UNCONDITIONAL_BRANCH && tail.target() != -1 && !range.contains(tail.target())) {
                retPaths++;
                var sub = analyzeRec(image, tail.target(), visiting, depth + 1);
                if (sub.known) {
                    if (sub.returnsRax) {
                        raxPaths++;
                        if (sub.retKind == RetKind.INT8) raxByteOnlyPaths++;
                    }
                    if (sub.returnsRdx) rdxPaths++;
                    if (sub.retKind == RetKind.FLOAT64) { xmmPaths++; xmmRetBits = Math.max(xmmRetBits, 64); }
                    else if (sub.retKind == RetKind.FLOAT32) { xmmPaths++; xmmRetBits = Math.max(xmmRetBits, 32); }
                }
            } else if (tail.flow() == FlowControl.INDIRECT_BRANCH && tail.relative() >= 0) {
                String imp = peNames(image).imports.get(tail.relative());
                AbiInfo sub = forImport(imp, 64, sysV64);
                if (sub != null && sub.known) {
                    retPaths++;
                    if (sub.returnsRax) {
                        raxPaths++;
                        if (sub.retKind == RetKind.INT8) raxByteOnlyPaths++;
                    }
                    if (sub.returnsRdx) rdxPaths++;
                    if (sub.retKind == RetKind.FLOAT64) { xmmPaths++; xmmRetBits = Math.max(xmmRetBits, 64); }
                    else if (sub.retKind == RetKind.FLOAT32) { xmmPaths++; xmmRetBits = Math.max(xmmRetBits, 32); }
                }
            }
        }

        boolean returnsRax = retPaths > 0 && raxPaths == retPaths;
        boolean returnsRdx = retPaths > 0 && rdxPaths == retPaths;
        boolean returnsXmm = retPaths > 0 && xmmPaths == retPaths;

        int argMask = 0;
        for (int k = 0; k < maxRegSlots; k++) {
            if (readBeforeWrite.contains(argRegs[k]) || (k < maxXmmSlots && xmmArg[k])) {
                argMask |= (1 << k);
            }
        }
        if (maxStackArg > 0) argMask = (1 << maxRegSlots) - 1;

        int regArgs = 0;
        for (int k = maxRegSlots - 1; k >= 0; k--) {
            if ((argMask & (1 << k)) != 0) { regArgs = k + 1; break; }
        }
        if (maxStackArg > 0) regArgs = maxRegSlots;

        List<String> customList = List.copyOf(customReadBeforeWrite);
        List<String> customRets = List.of();
        if (retPaths > 0 && raxPaths == 0 && xmmPaths == 0) {
            customRets = detectCustomRetRegs(image, range, blocks, preds, rpoPos, allSavedPrologue, visiting, depth, sysV64);
        }
        if (retPaths == 0) return new AbiInfo(regArgs, maxStackArg, false, false, RetKind.VOID, xmmArg, xmmDouble, argMask, customList, true, List.of());
        RetKind rk;
        if (returnsXmm && !returnsRax) rk = xmmRetBits == 64 ? RetKind.FLOAT64 : RetKind.FLOAT32;
        else if (returnsRdx) rk = RetKind.PAIR_128;
        else if (returnsRax) rk = (raxByteOnlyPaths > 0 && (raxByteOnlyPaths + raxBoolConstPaths) == retPaths) ? RetKind.INT8 : RetKind.INT64;
        else if (returnsXmm) rk = xmmRetBits == 64 ? RetKind.FLOAT64 : RetKind.FLOAT32;
        else rk = RetKind.VOID;
        return new AbiInfo(regArgs, maxStackArg, returnsRax, returnsRdx, rk, xmmArg, xmmDouble, argMask, customList, true, customRets);
    }

    private static Set<Long> detectProloguePushRvas(List<Flow.Block> blocks, boolean sysV64) {
        if (blocks.isEmpty()) return Set.of();
        Set<Long> rvas = new HashSet<>();
        for (var l : blocks.getFirst().lines()) {
            Instruction ins = l.insn();
            if (ins == null) break;
            int m = ins.getMnemonic();
            if (m == Mnemonic.ENDBR64 || m == Mnemonic.ENDBR32 || m == Mnemonic.NOP) continue;
            if (m == Mnemonic.PUSH && ins.getOp0Kind() == OpKind.REGISTER) {
                String c = FunctionSsa.canonicalReg(ins.getOp0Register());
                // Skip both callee-saved prologue saves AND LLVM/Rustc/MSVC 1-byte stack-alloc idioms (`push rax` == `sub rsp, 8`)
                if (FunctionSsa.isCalleeSaved(c, sysV64) || c.equals("rax") || c.equals("r10") || c.equals("r11")) {
                    rvas.add(l.rva());
                }
            } else if (m == Mnemonic.SUB && ins.getOp0Kind() == OpKind.REGISTER
                    && (ins.getOp0Register() == Register.RSP || ins.getOp0Register() == Register.ESP)) {
                break;
            } else if (m != Mnemonic.MOV && m != Mnemonic.LEA) {
                break;
            }
        }
        return rvas;
    }

    private static List<String> detectCustomRetRegs(Image image, Image.Range range, List<Flow.Block> blocks,
                                                    List<List<Integer>> preds, int[] rpoPos, Set<String> savedPrologue,
                                                    Set<Long> visiting, int depth, boolean sysV64) {
        Set<String> common = null;
        for (int bi = 0; bi < blocks.size(); bi++) {
            var tail = blocks.get(bi).tail();
            Set<String> pathRets;
            if (tail.flow() == FlowControl.RETURN) {
                pathRets = traceCustomRetRegsInBlock(blocks, preds, rpoPos, bi, savedPrologue, sysV64, true, 0);
            } else if (tail.flow() == FlowControl.UNCONDITIONAL_BRANCH && tail.target() != -1 && !range.contains(tail.target())) {
                var sub = analyzeRec(image, tail.target(), visiting, depth + 1);
                pathRets = (sub.known && !sub.customRetRegs.isEmpty()) ? new LinkedHashSet<>(sub.customRetRegs) : Set.of();
            } else if (tail.flow() == FlowControl.INDIRECT_BRANCH && tail.relative() >= 0) {
                AbiInfo sub = forImport(peNames(image).imports.get(tail.relative()), 64, sysV64);
                if (sub != null && sub.known) pathRets = Set.of();
                else continue;
            } else {
                continue;
            }
            if (common == null) common = new LinkedHashSet<>(pathRets);
            else common.retainAll(pathRets);
            if (common.isEmpty()) return List.of();
        }
        return common == null ? List.of() : List.copyOf(common);
    }

    private static Set<String> traceCustomRetRegsInBlock(List<Flow.Block> blocks, List<List<Integer>> preds, int[] rpoPos,
                                                         int bi, Set<String> savedPrologue, boolean sysV64,
                                                         boolean inRetBlock, int hop) {
        if (hop > 6 || bi < 0) return Set.of();
        var lines = blocks.get(bi).lines();
        Set<String> liveOut = new LinkedHashSet<>();
        Set<String> readAfter = new HashSet<>();
        boolean hitCall = false;

        int startIdx = (inRetBlock && !lines.isEmpty() && lines.getLast().flow() == FlowControl.RETURN)
            ? lines.size() - 2 : lines.size() - 1;
        for (int i = startIdx; i >= 0; i--) {
            var line = lines.get(i);
            Instruction ins = line.insn();
            if (ins == null) continue;
            if (line.call()) {
                hitCall = true;
                // Volatiles clobbered across call; non-volatiles survive unless saved in prologue
                readAfter.add("rax"); readAfter.add("rcx"); readAfter.add("rdx");
                readAfter.add("r8"); readAfter.add("r9"); readAfter.add("r10"); readAfter.add("r11");
                if (sysV64) { readAfter.add("rdi"); readAfter.add("rsi"); }
                continue;
            }
            int m = ins.getMnemonic();
            if (ins.getOpCount() > 0 && ins.getOpKind(0) == OpKind.REGISTER && modifiesOp0(m)) {
                int r0 = ins.getOpRegister(0);
                String c = FunctionSsa.canonicalReg(r0);
                boolean isStackRestore = m == Mnemonic.POP
                    || (m == Mnemonic.MOV && ins.getOpCount() == 2 && ins.getOp1Kind() == OpKind.MEMORY
                        && (ins.getMemoryBase() == Register.RSP || ins.getMemoryBase() == Register.RBP)
                        && ins.getMemoryIndex() == Register.NONE);
                if (!isStackRestore && isFullOr32Write(r0, m, ins) && !readAfter.contains(c)
                        && isCustomRetCandidate(c, savedPrologue, sysV64, inRetBlock && !hitCall, m)) {
                    liveOut.add(c);
                }
            }
            // Record registers read by this instruction so earlier writes feeding it are not mistaken for live-out returns
            for (int op = 0; op < ins.getOpCount(); op++) {
                int kind = ins.getOpKind(op);
                if (kind == OpKind.MEMORY) {
                    if (ins.getMemoryBase() != Register.NONE) readAfter.add(FunctionSsa.canonicalReg(ins.getMemoryBase()));
                    if (ins.getMemoryIndex() != Register.NONE) readAfter.add(FunctionSsa.canonicalReg(ins.getMemoryIndex()));
                } else if (kind == OpKind.REGISTER && !(op == 0 && isPureWriteOp(m, ins))) {
                    readAfter.add(FunctionSsa.canonicalReg(ins.getOpRegister(op)));
                }
            }
        }

        if (!liveOut.isEmpty()) return liveOut;
        // If this return block was a bare epilogue (e.g. `add rsp, 0x20; ret`), check earlier predecessors
        List<Integer> earlier = new ArrayList<>();
        for (int p : preds.get(bi)) if (rpoPos[p] < rpoPos[bi]) earlier.add(p);
        if (earlier.isEmpty()) return Set.of();
        Set<String> merged = null;
        for (int p : earlier) {
            Set<String> sub = traceCustomRetRegsInBlock(blocks, preds, rpoPos, p, savedPrologue, sysV64, false, hop + 1);
            if (merged == null) merged = new LinkedHashSet<>(sub);
            else merged.retainAll(sub);
            if (merged.isEmpty()) return Set.of();
        }
        if (merged == null) return Set.of();
        merged.removeAll(readAfter);
        return merged;
    }

    private static boolean isCustomRetCandidate(String c, Set<String> savedPrologue, boolean sysV64,
                                                boolean directInRetBlock, int mnemonic) {
        if (c.equals("rax") || c.equals("rsp") || c.equals("rbp") || c.startsWith("xmm") || c.startsWith("reg_")) {
            return false;
        }
        if (savedPrologue.contains(c)) return false;
        if (FunctionSsa.isCalleeSaved(c, sysV64)) return true;
        // On SysV64, allow direct compute writes to rdi/rsi immediately before ret (custom ASM)
        if (sysV64 && directInRetBlock && (c.equals("rdi") || c.equals("rsi"))) {
            return mnemonic == Mnemonic.MOV || mnemonic == Mnemonic.LEA || mnemonic == Mnemonic.ADD
                || mnemonic == Mnemonic.SUB || mnemonic == Mnemonic.XOR || mnemonic == Mnemonic.OR
                || mnemonic == Mnemonic.AND || mnemonic == Mnemonic.IMUL || mnemonic == Mnemonic.MOVZX
                || mnemonic == Mnemonic.MOVSX || mnemonic == Mnemonic.MOVSXD;
        }
        return false;
    }

    private static void recordInstructionWrites(Instruction ins, Set<String> written, Set<String> written8, Set<String> written16) {
        int m = ins.getMnemonic();
        if (m == Mnemonic.CPUID) {
            written.add("rax"); written.add("rbx"); written.add("rcx"); written.add("rdx");
            return;
        }
        if (m == Mnemonic.RDTSC || m == Mnemonic.XGETBV) {
            written.add("rax"); written.add("rdx");
            return;
        }
        if (m == Mnemonic.RDTSCP) {
            written.add("rax"); written.add("rcx"); written.add("rdx");
            return;
        }
        if (m == Mnemonic.CDQ || m == Mnemonic.CQO) {
            written.add("rdx");
            return;
        }
        if (m == Mnemonic.CDQE || m == Mnemonic.CWDE) {
            written.add("rax");
            return;
        }
        if (m == Mnemonic.XCHG && ins.getOpCount() == 2) {
            if (ins.getOp0Kind() == OpKind.REGISTER && isFullOr32Write(ins.getOp0Register(), m, ins)) {
                written.add(FunctionSsa.canonicalReg(ins.getOp0Register()));
            }
            if (ins.getOp1Kind() == OpKind.REGISTER && isFullOr32Write(ins.getOp1Register(), m, ins)) {
                written.add(FunctionSsa.canonicalReg(ins.getOp1Register()));
            }
            return;
        }
        if (ins.getOpCount() > 0 && ins.getOpKind(0) == OpKind.REGISTER && modifiesOp0(m)) {
            int r0 = ins.getOpRegister(0);
            String c = FunctionSsa.canonicalReg(r0);
            int bits = FunctionSsa.regBits(r0);
            if (bits >= 32) {
                written.add(c);
            } else if (bits == 16 && (isPureWriteOp(m, ins) || m == Mnemonic.XOR || m == Mnemonic.SUB)) {
                written16.add(c);
                written8.add(c);
            } else if (bits == 8 && (isPureWriteOp(m, ins) || (m >= Mnemonic.SETA && m <= Mnemonic.SETS)
                    || m == Mnemonic.XOR || m == Mnemonic.SUB)) {
                written8.add(c);
            }
        }
    }

    private static Set<String> detectPrologueSavedGprs(List<Flow.Block> blocks, boolean sysV64) {
        if (blocks.isEmpty()) return Set.of();
        Set<String> pushed = new HashSet<>();
        for (var l : blocks.getFirst().lines()) {
            Instruction ins = l.insn();
            if (ins == null) break;
            int m = ins.getMnemonic();
            if (m == Mnemonic.ENDBR64 || m == Mnemonic.ENDBR32 || m == Mnemonic.NOP) continue;
            if (m == Mnemonic.PUSH && ins.getOp0Kind() == OpKind.REGISTER) {
                String c = FunctionSsa.canonicalReg(ins.getOp0Register());
                if (FunctionSsa.isCalleeSaved(c, sysV64)) pushed.add(c);
            } else if (m == Mnemonic.SUB && ins.getOp0Kind() == OpKind.REGISTER
                    && (ins.getOp0Register() == Register.RSP || ins.getOp0Register() == Register.ESP)) {
                break;
            } else if (m != Mnemonic.MOV && m != Mnemonic.LEA) {
                break;
            }
        }
        if (pushed.isEmpty()) return Set.of();
        Set<String> balanced = new HashSet<>();
        for (var b : blocks) {
            for (var l : b.lines()) {
                Instruction ins = l.insn();
                if (ins == null) continue;
                int m = ins.getMnemonic();
                if (m == Mnemonic.POP && ins.getOp0Kind() == OpKind.REGISTER) {
                    String c = FunctionSsa.canonicalReg(ins.getOp0Register());
                    if (pushed.contains(c)) balanced.add(c);
                } else if (m == Mnemonic.LEAVE && pushed.contains("rbp")) {
                    balanced.add("rbp");
                }
            }
        }
        return balanced;
    }

    private static boolean isXmmFullMove(int m) {
        return m == Mnemonic.MOVDQU || m == Mnemonic.MOVDQA || m == Mnemonic.MOVAPS
            || m == Mnemonic.MOVUPS || m == Mnemonic.MOVAPD || m == Mnemonic.MOVUPD;
    }

    private static Set<Long> detectSavedXmmPrologueRvas(List<Flow.Block> blocks, boolean sysV64, Set<String> savedMemRegsOut) {
        if (blocks.isEmpty()) return Set.of();
        Map<String, Long> saveRvaByReg = new HashMap<>();
        Set<String> touched = new HashSet<>();
        for (var l : blocks.getFirst().lines()) {
            Instruction ins = l.insn();
            if (ins == null || l.call()) break;
            int m = ins.getMnemonic();
            boolean xmmSave = isXmmFullMove(m) && ins.getOpCount() == 2 && ins.getOp0Kind() == OpKind.MEMORY && ins.getOp1Kind() == OpKind.REGISTER
                && ins.getOpRegister(1) >= Register.XMM0 && ins.getOpRegister(1) <= Register.XMM15;
            boolean gprSave = m == Mnemonic.MOV && ins.getOpCount() == 2 && ins.getOp0Kind() == OpKind.MEMORY && ins.getOp1Kind() == OpKind.REGISTER
                && FunctionSsa.regBits(ins.getOpRegister(1)) == 64 && FunctionSsa.isCalleeSaved(FunctionSsa.canonicalReg(ins.getOpRegister(1)), sysV64);
            if (xmmSave || gprSave) {
                String c = FunctionSsa.canonicalReg(ins.getOpRegister(1));
                if (!touched.contains(c)) { saveRvaByReg.put(c, l.rva()); touched.add(c); continue; }
            }
            for (int op = 0; op < ins.getOpCount(); op++) {
                if (ins.getOpKind(op) == OpKind.REGISTER) {
                    int r = ins.getOpRegister(op);
                    String c = FunctionSsa.canonicalReg(r);
                    if ((r >= Register.XMM0 && r <= Register.XMM15) || FunctionSsa.isCalleeSaved(c, sysV64)) touched.add(c);
                }
            }
        }
        if (saveRvaByReg.isEmpty()) return Set.of();
        Set<String> restored = new HashSet<>();
        for (var b : blocks) {
            for (var l : b.lines()) {
                Instruction ins = l.insn();
                if (ins == null) continue;
                int m = ins.getMnemonic();
                if ((isXmmFullMove(m) || m == Mnemonic.MOV) && ins.getOpCount() == 2
                        && ins.getOp0Kind() == OpKind.REGISTER && ins.getOp1Kind() == OpKind.MEMORY) {
                    String c = FunctionSsa.canonicalReg(ins.getOpRegister(0));
                    if (saveRvaByReg.containsKey(c)) restored.add(c);
                }
            }
        }
        Set<Long> out = new HashSet<>();
        for (var e : saveRvaByReg.entrySet()) {
            if (restored.contains(e.getKey())) {
                out.add(e.getValue());
                if (savedMemRegsOut != null) savedMemRegsOut.add(e.getKey());
            }
        }
        return out;
    }

    private static void clobberVolatiles(Set<String> written) {
        clobberVolatiles(written, false);
    }

    private static void clobberVolatiles(Set<String> written, boolean sysV64) {
        written.add("rax"); written.add("rcx"); written.add("rdx");
        written.add("r8"); written.add("r9"); written.add("r10"); written.add("r11");
        if (sysV64) {
            written.add("rdi"); written.add("rsi");
            for (int k = 0; k < 16; k++) written.add("xmm" + k);
        } else {
            for (int k = 0; k < 6; k++) written.add("xmm" + k);
        }
    }

    /** Returns int[3] = {writesRax(0/1), writesRdx(0/1), writesXmm0Bits(0/32/64)}. */
    private static int[] traceReturnRegsInBlock(Image image, List<Flow.Block> blocks, List<List<Integer>> preds,
                                                int[] rpoPos, int bi, Set<Long> visiting, int depth, int hop) {
        if (hop > 8 || bi < 0) return new int[]{0, 0, 0};
        var lines = blocks.get(bi).lines();
        int raxSet = 0, rdxSet = 0, xmmBits = 0;
        boolean raxKnown = false, rdxKnown = false, xmmKnown = false;
        boolean lowWrite = false;

        for (int i = lines.size() - 1; i >= 0; i--) {
            var line = lines.get(i);
            Instruction ins = line.insn();
            if (ins == null) continue;
            if (line.call()) {
                long tgt = line.target();
                if (tgt > 0) {
                    var sub = analyzeRec(image, tgt, visiting, depth + 1);
                    if (sub.known) {
                        if (!raxKnown) { raxSet = sub.returnsRax ? 1 : 0; raxKnown = true; }
                        if (!rdxKnown) { rdxSet = sub.returnsRdx ? 1 : 0; rdxKnown = true; }
                        if (!xmmKnown) {
                            xmmBits = sub.retKind == RetKind.FLOAT64 ? 64 : (sub.retKind == RetKind.FLOAT32 ? 32 : 0);
                            xmmKnown = true;
                        }
                    } else {
                        if (!raxKnown) { raxSet = 1; raxKnown = true; }
                        if (!rdxKnown) { rdxSet = 0; rdxKnown = true; }
                        if (!xmmKnown) { xmmBits = 0; xmmKnown = true; }
                    }
                } else {
                    if (!raxKnown) { raxSet = 1; raxKnown = true; }
                    if (!rdxKnown) { rdxSet = 0; rdxKnown = true; }
                    if (!xmmKnown) { xmmBits = 0; xmmKnown = true; }
                }
                break;
            }
            int m = ins.getMnemonic();
            if (ins.getOpCount() > 0 && ins.getOpKind(0) == OpKind.REGISTER && modifiesOp0(m)) {
                int r0 = ins.getOpRegister(0);
                String canon = FunctionSsa.canonicalReg(r0);
                boolean isRspCopy = m == Mnemonic.MOV && ins.getOpCount() == 2
                    && ins.getOpKind(1) == OpKind.REGISTER && ins.getOpRegister(1) == Register.RSP;
                if (canon.equals("rax") && !isRspCopy && !raxKnown) {
                    // AL alone does not kill the other 56 bits of an earlier full result;
                    // `xor eax, eax` / `mov eax, 0/1` (code 9) is compatible with a bool/uint8_t return path!
                    boolean isZeroOrOne = (m == Mnemonic.XOR && ins.getOpCount() == 2
                            && ins.getOpKind(1) == OpKind.REGISTER && ins.getOpRegister(0) == ins.getOpRegister(1))
                        || (m == Mnemonic.MOV && ins.getOpCount() == 2
                            && ins.getOpKind(1) >= OpKind.IMMEDIATE8 && ins.getOpKind(1) <= OpKind.IMMEDIATE32TO64
                            && (ins.getImmediate(1) == 0L || ins.getImmediate(1) == 1L));
                    boolean isBoolAlWrite = (r0 == Register.AL) && (
                        (m == Mnemonic.MOV && ins.getOpCount() == 2
                            && ins.getOpKind(1) >= OpKind.IMMEDIATE8 && ins.getOpKind(1) <= OpKind.IMMEDIATE32TO64)
                        || (m >= Mnemonic.SETA && m <= Mnemonic.SETS));
                    if (isBoolAlWrite) { raxSet = 8; raxKnown = true; }
                    else if (r0 == Register.AL) lowWrite = true;
                    else { raxSet = isZeroOrOne ? 9 : 64; raxKnown = true; }
                } else if (r0 == Register.RDX && !rdxKnown && m != Mnemonic.CQO && m != Mnemonic.CDQ
                        && m != Mnemonic.ADD && m != Mnemonic.MOVSXD) {
                    rdxSet = 1; rdxKnown = true;
                } else if (canon.equals("xmm0") && !xmmKnown) {
                    int fb = scalarFloatBits(m);
                    if (fb > 0) { xmmBits = fb; xmmKnown = true; }
                }
            }
            if (raxKnown && rdxKnown && xmmKnown) break;
        }

        if (!raxKnown || !rdxKnown || !xmmKnown) {
            List<Integer> earlier = new ArrayList<>();
            for (int p : preds.get(bi)) if (rpoPos[p] < rpoPos[bi]) earlier.add(p);
            if (!earlier.isEmpty()) {
                boolean allRax = true, allRdx = true, allXmm = true, allByte = true;
                int minXmmBits = 64;
                for (int p : earlier) {
                    int[] sub = traceReturnRegsInBlock(image, blocks, preds, rpoPos, p, visiting, depth, hop + 1);
                    if (sub[0] == 0) allRax = false;
                    if (sub[0] != 8) allByte = false;
                    if (sub[1] == 0) allRdx = false;
                    if (sub[2] == 0) allXmm = false;
                    else minXmmBits = Math.min(minXmmBits, sub[2]);
                }
                if (!raxKnown && allRax) raxSet = allByte ? 8 : 64;
                if (!rdxKnown && allRdx) rdxSet = 1;
                if (!xmmKnown && allXmm) xmmBits = minXmmBits;
            }
        }
        if (lowWrite && raxSet == 0) raxSet = 8;
        return new int[]{raxSet, rdxSet, xmmBits};
    }

    static int scalarFloatBits(int m) {
        return switch (m) {
            case Mnemonic.MOVSS, Mnemonic.ADDSS, Mnemonic.SUBSS, Mnemonic.MULSS, Mnemonic.DIVSS,
                 Mnemonic.SQRTSS, Mnemonic.MINSS, Mnemonic.MAXSS, Mnemonic.CVTSI2SS, Mnemonic.CVTSD2SS,
                 Mnemonic.UCOMISS, Mnemonic.COMISS,
                 Mnemonic.VMOVSS, Mnemonic.VADDSS, Mnemonic.VSUBSS, Mnemonic.VMULSS, Mnemonic.VDIVSS,
                 Mnemonic.VSQRTSS, Mnemonic.VMINSS, Mnemonic.VMAXSS, Mnemonic.VCVTSI2SS, Mnemonic.VCVTSD2SS,
                 Mnemonic.VUCOMISS, Mnemonic.VCOMISS -> 32;
            case Mnemonic.MOVSD, Mnemonic.ADDSD, Mnemonic.SUBSD, Mnemonic.MULSD, Mnemonic.DIVSD,
                 Mnemonic.SQRTSD, Mnemonic.MINSD, Mnemonic.MAXSD, Mnemonic.CVTSI2SD, Mnemonic.CVTSS2SD,
                 Mnemonic.UCOMISD, Mnemonic.COMISD,
                 Mnemonic.VMOVSD, Mnemonic.VADDSD, Mnemonic.VSUBSD, Mnemonic.VMULSD, Mnemonic.VDIVSD,
                 Mnemonic.VSQRTSD, Mnemonic.VMINSD, Mnemonic.VMAXSD, Mnemonic.VCVTSI2SD, Mnemonic.VCVTSS2SD,
                 Mnemonic.VUCOMISD, Mnemonic.VCOMISD -> 64;
            default -> 0;
        };
    }

    private static void scanOperandReads(Instruction ins, Set<String> written, Set<String> readBeforeWrite,
                                         boolean[] xmmArg, boolean[] xmmDouble) {
        scanOperandReads(ins, written, Set.of(), Set.of(), readBeforeWrite, null, Set.of(), xmmArg, xmmDouble, false);
    }

    private static void scanOperandReads(Instruction ins, Set<String> written, Set<String> written8, Set<String> written16,
                                         Set<String> readBeforeWrite, Set<String> customReadBeforeWrite,
                                         Set<String> savedPrologue, boolean[] xmmArg, boolean[] xmmDouble, boolean sysV64) {
        int m = ins.getMnemonic();
        if (isSelfZeroOrConstIdiom(m, ins)) return;
        int fb = scalarFloatBits(m);
        for (int op = 0; op < ins.getOpCount(); op++) {
            int kind = ins.getOpKind(op);
            if (kind == OpKind.MEMORY) {
                int base = ins.getMemoryBase(), idx = ins.getMemoryIndex();
                if (base != Register.NONE) {
                    recordRegRead(base, fb, written, readBeforeWrite, xmmArg, xmmDouble, sysV64);
                    if (customReadBeforeWrite != null) {
                        recordCustomRegRead(base, true, written, written8, written16, customReadBeforeWrite, savedPrologue, sysV64);
                    }
                }
                if (idx != Register.NONE) {
                    recordRegRead(idx, fb, written, readBeforeWrite, xmmArg, xmmDouble, sysV64);
                    if (customReadBeforeWrite != null) {
                        recordCustomRegRead(idx, true, written, written8, written16, customReadBeforeWrite, savedPrologue, sysV64);
                    }
                }
            } else if (kind == OpKind.REGISTER) {
                if (!((op == 0) && isPureWriteOp(m, ins))) {
                    int r = ins.getOpRegister(op);
                    recordRegRead(r, fb, written, readBeforeWrite, xmmArg, xmmDouble, sysV64);
                    if (customReadBeforeWrite != null) {
                        recordCustomRegRead(r, false, written, written8, written16, customReadBeforeWrite, savedPrologue, sysV64);
                    }
                }
            }
        }
    }

    private static void scanCustomOperandReads(Instruction ins, Set<String> written, Set<String> written8, Set<String> written16,
                                               Set<String> customReadBeforeWrite, Set<String> savedPrologue, boolean sysV64) {
        int m = ins.getMnemonic();
        if (isSelfZeroOrConstIdiom(m, ins)) return;
        for (int op = 0; op < ins.getOpCount(); op++) {
            int kind = ins.getOpKind(op);
            if (kind == OpKind.MEMORY) {
                if (ins.getMemoryBase() != Register.NONE) {
                    recordCustomRegRead(ins.getMemoryBase(), true, written, written8, written16, customReadBeforeWrite, savedPrologue, sysV64);
                }
                if (ins.getMemoryIndex() != Register.NONE) {
                    recordCustomRegRead(ins.getMemoryIndex(), true, written, written8, written16, customReadBeforeWrite, savedPrologue, sysV64);
                }
            } else if (kind == OpKind.REGISTER && !((op == 0) && isPureWriteOp(m, ins))) {
                recordCustomRegRead(ins.getOpRegister(op), false, written, written8, written16, customReadBeforeWrite, savedPrologue, sysV64);
            }
        }
    }

    private static boolean isSelfZeroOrConstIdiom(int m, Instruction ins) {
        if (ins.getOpCount() == 2 && ins.getOpKind(0) == OpKind.REGISTER && ins.getOpKind(1) == OpKind.REGISTER
                && ins.getOpRegister(0) == ins.getOpRegister(1)
                && (m == Mnemonic.XOR || m == Mnemonic.SUB || m == Mnemonic.XORPS
                    || m == Mnemonic.XORPD || m == Mnemonic.PXOR)) {
            return true;
        }
        if (ins.getOpCount() == 2 && ins.getOpKind(0) == OpKind.REGISTER
                && ins.getOpKind(1) >= OpKind.IMMEDIATE8 && ins.getOpKind(1) <= OpKind.IMMEDIATE32TO64) {
            if (m == Mnemonic.AND && ins.getImmediate(1) == 0L) return true;
            if (m == Mnemonic.OR) {
                long imm = ins.getImmediate(1);
                if (imm == -1L || imm == 0xFFFFFFFFL || imm == 0xFFL || imm == 0xFFFFL) return true;
            }
        }
        return false;
    }

    private static void recordCustomRegRead(int reg, boolean asMemAddr, Set<String> written, Set<String> written8,
                                            Set<String> written16, Set<String> customReadBeforeWrite,
                                            Set<String> savedPrologue, boolean sysV64) {
        String c = FunctionSsa.canonicalReg(reg);
        if (c.equals("rsp") || c.startsWith("reg_") || c.startsWith("xmm")) return;
        if (written.contains(c) || savedPrologue.contains(c)) return;
        int bits = asMemAddr ? 64 : FunctionSsa.regBits(reg);
        if (bits == 8 && written8.contains(c)) return;
        if (bits == 16 && written16.contains(c)) return;
        if (FunctionSsa.isCalleeSaved(c, sysV64)) {
            customReadBeforeWrite.add(c);
        } else if ((c.equals("rax") || c.equals("r10") || c.equals("r11")) && (asMemAddr || bits >= 32)) {
            customReadBeforeWrite.add(c);
        }
    }

    private static int scanStackArg(Instruction ins, Long sp, Long fp, boolean sysV64) {
        if ((sp == null && fp == null) || ins.getMnemonic()==Mnemonic.LEA) return 0;
        long baseOff = sysV64 ? 0x08L : 0x28L;
        long maxOff = baseOff + 0x20L;
        for (int op = 0; op < ins.getOpCount(); op++) {
            if (ins.getOpKind(op) == OpKind.MEMORY) {
                if (op==0 && isPureWriteOp(ins.getMnemonic(),ins)) continue;
                Long slot = resolveSlot(ins, sp, fp);
                if (slot != null && slot >= baseOff && slot <= maxOff && (slot & 7) == 0) {
                    return (int) ((slot - baseOff) / 8) + 1;
                }
            }
        }
        return 0;
    }

    private static void recordRegRead(int reg, int floatBits, Set<String> written, Set<String> readBeforeWrite,
                                      boolean[] xmmArg, boolean[] xmmDouble, boolean sysV64) {
        String c = FunctionSsa.canonicalReg(reg);
        boolean isIntArg = sysV64
            ? (c.equals("rdi") || c.equals("rsi") || c.equals("rdx") || c.equals("rcx") || c.equals("r8") || c.equals("r9"))
            : (c.equals("rcx") || c.equals("rdx") || c.equals("r8") || c.equals("r9"));
        if (isIntArg && !written.contains(c)) {
            readBeforeWrite.add(c);
        } else if (floatBits > 0 && c.startsWith("xmm") && c.length() == 4) {
            int idx = c.charAt(3) - '0';
            int maxXmm = sysV64 ? 8 : 4;
            if (idx >= 0 && idx < maxXmm && !written.contains(c)) {
                xmmArg[idx] = true;
                if (floatBits == 64) xmmDouble[idx] = true;
            }
        }
    }

    private static boolean isPureWriteOp(int m, Instruction ins) {
        if (m == Mnemonic.MOV || m == Mnemonic.LEA || m == Mnemonic.MOVZX || m == Mnemonic.MOVSX || m == Mnemonic.MOVSXD
                || m == Mnemonic.POP || m == Mnemonic.MOVAPS || m == Mnemonic.MOVUPS || m == Mnemonic.MOVAPD || m == Mnemonic.MOVUPD
                || m == Mnemonic.MOVDQA || m == Mnemonic.MOVDQU || m == Mnemonic.MOVSS || m == Mnemonic.MOVSD
                || m == Mnemonic.MOVD || m == Mnemonic.MOVQ || m == Mnemonic.CVTSI2SD || m == Mnemonic.CVTSI2SS
                || m == Mnemonic.CVTSS2SD || m == Mnemonic.CVTSD2SS || m == Mnemonic.CVTTSD2SI || m == Mnemonic.CVTTSS2SI
                || m == Mnemonic.VMOVAPS || m == Mnemonic.VMOVUPS || m == Mnemonic.VMOVAPD || m == Mnemonic.VMOVUPD
                || m == Mnemonic.VMOVDQA || m == Mnemonic.VMOVDQU || m == Mnemonic.VMOVSS || m == Mnemonic.VMOVSD
                || m == Mnemonic.VADDSS || m == Mnemonic.VADDSD || m == Mnemonic.VSUBSS || m == Mnemonic.VSUBSD
                || m == Mnemonic.VMULSS || m == Mnemonic.VMULSD || m == Mnemonic.VDIVSS || m == Mnemonic.VDIVSD
                || m == Mnemonic.VPXOR || m == Mnemonic.VXORPS || m == Mnemonic.VXORPD
                || (m >= Mnemonic.SETA && m <= Mnemonic.SETS)) {
            return true;
        }
        return (m == Mnemonic.XOR || m == Mnemonic.XORPS || m == Mnemonic.XORPD || m == Mnemonic.PXOR)
            && ins.getOpCount() == 2 && ins.getOpKind(0) == OpKind.REGISTER
            && ins.getOpKind(1) == OpKind.REGISTER && ins.getOpRegister(0) == ins.getOpRegister(1);
    }

    private static boolean modifiesOp0(int m) {
        return m != Mnemonic.CMP && m != Mnemonic.TEST && m != Mnemonic.PUSH
            && m != Mnemonic.BT && m != Mnemonic.UCOMISS && m != Mnemonic.UCOMISD
            && m != Mnemonic.COMISS && m != Mnemonic.COMISD && m != Mnemonic.NOP;
    }

    private static boolean isFullOr32Write(int reg, int m, Instruction ins) {
        int bits = FunctionSsa.regBits(reg);
        return bits >= 32;
    }

    private static Long resolveSlot(Instruction ins, Long sp, Long fp) {
        if (ins.getMemoryIndex() != Register.NONE) return null;
        int base = ins.getMemoryBase();
        if ((base == Register.RSP || base == Register.ESP) && sp != null) return sp + ins.getMemoryDisplacement64();
        if ((base == Register.RBP || base == Register.EBP) && fp != null) return fp + ins.getMemoryDisplacement64();
        return null;
    }
}
