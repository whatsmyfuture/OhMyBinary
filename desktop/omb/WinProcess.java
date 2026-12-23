package omb;

import java.io.IOException;
import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

/**
 * Native Windows x64 live process inspector & module memory dumper via JDK 25 Foreign Function & Memory API.
 * Enumerates running processes, loaded modules, and virtual memory regions, and dumps live PE modules
 * with section raw-offset realignment so unpacked in-memory images open directly in OhMyBinary.
 */
@SuppressWarnings("restricted")
final class WinProcess {
    record ProcInfo(int pid, int ppid, int threads, String name) {}
    record ModInfo(String name, long baseVa, int size, String path) {}
    record MemRegion(long baseVa, long size, int state, int protect, int type) {
        String protectText() {
            int p = protect & 0xff;
            return switch (p) {
                case 0x01 -> "---";
                case 0x02 -> "R--";
                case 0x04 -> "RW-";
                case 0x08 -> "RWC";
                case 0x10 -> "--X";
                case 0x20 -> "R-X";
                case 0x40 -> "RWX";
                case 0x80 -> "RWCX";
                default -> "0x" + Integer.toHexString(protect);
            };
        }
        String typeText() {
            return switch (type) {
                case 0x1000000 -> "IMAGE";
                case 0x40000 -> "MAPPED";
                case 0x20000 -> "PRIVATE";
                default -> "0x" + Integer.toHexString(type);
            };
        }
    }

    private static final int TH32CS_SNAPPROCESS = 0x00000002;
    private static final int TH32CS_SNAPMODULE = 0x00000008;
    private static final int TH32CS_SNAPMODULE32 = 0x00000010;
    private static final int PROCESS_VM_READ = 0x0010;
    private static final int PROCESS_QUERY_INFORMATION = 0x0400;
    private static final int PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private static final long INVALID_HANDLE = -1L;

    private static final MethodHandle CREATE_SNAPSHOT;
    private static final MethodHandle PROCESS32_FIRST;
    private static final MethodHandle PROCESS32_NEXT;
    private static final MethodHandle MODULE32_FIRST;
    private static final MethodHandle MODULE32_NEXT;
    private static final MethodHandle OPEN_PROCESS;
    private static final MethodHandle READ_MEMORY;
    private static final MethodHandle VIRTUAL_QUERY_EX;
    private static final MethodHandle CLOSE_HANDLE;
    private static final boolean AVAILABLE;

    static {
        MethodHandle snap = null, p1 = null, p2 = null, m1 = null, m2 = null, open = null, rpm = null, vqe = null, close = null;
        boolean ok = false;
        if (System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win")) {
            try {
                var linker = Linker.nativeLinker();
                var k32 = SymbolLookup.libraryLookup("kernel32.dll", Arena.global());
                snap = linker.downcallHandle(k32.find("CreateToolhelp32Snapshot").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
                p1 = linker.downcallHandle(k32.find("Process32FirstW").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
                p2 = linker.downcallHandle(k32.find("Process32NextW").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
                m1 = linker.downcallHandle(k32.find("Module32FirstW").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
                m2 = linker.downcallHandle(k32.find("Module32NextW").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
                open = linker.downcallHandle(k32.find("OpenProcess").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
                rpm = linker.downcallHandle(k32.find("ReadProcessMemory").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
                        ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
                vqe = linker.downcallHandle(k32.find("VirtualQueryEx").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
                        ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));
                close = linker.downcallHandle(k32.find("CloseHandle").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG));
                ok = true;
            } catch (Throwable ignored) {}
        }
        CREATE_SNAPSHOT = snap; PROCESS32_FIRST = p1; PROCESS32_NEXT = p2;
        MODULE32_FIRST = m1; MODULE32_NEXT = m2; OPEN_PROCESS = open;
        READ_MEMORY = rpm; VIRTUAL_QUERY_EX = vqe; CLOSE_HANDLE = close;
        AVAILABLE = ok;
    }

    private WinProcess() {}

    static boolean available() { return AVAILABLE; }

    static List<ProcInfo> listProcesses() throws IOException {
        requireAvailable();
        List<ProcInfo> out = new ArrayList<>();
        try (var arena = Arena.ofConfined()) {
            long h = (long) CREATE_SNAPSHOT.invokeExact(TH32CS_SNAPPROCESS, 0);
            if (h == INVALID_HANDLE || h == 0) throw new IOException(I18n.t("CreateToolhelp32Snapshot 실패", "CreateToolhelp32Snapshot failed"));
            try {
                // x64 PROCESSENTRY32W: size = 568 bytes (0x238)
                MemorySegment pe = arena.allocate(568, 8);
                pe.set(ValueLayout.JAVA_INT, 0, 568);
                if ((int) PROCESS32_FIRST.invokeExact(h, pe) != 0) {
                    do {
                        int pid = pe.get(ValueLayout.JAVA_INT, 8);
                        int threads = pe.get(ValueLayout.JAVA_INT, 28);
                        int ppid = pe.get(ValueLayout.JAVA_INT, 32);
                        String name = readWString(pe, 44, 260);
                        out.add(new ProcInfo(pid, ppid, threads, name));
                        pe.set(ValueLayout.JAVA_INT, 0, 568);
                    } while ((int) PROCESS32_NEXT.invokeExact(h, pe) != 0);
                }
            } finally {
                int ignored = (int) CLOSE_HANDLE.invokeExact(h);
            }
        } catch (IOException ex) { throw ex; }
        catch (Throwable t) { throw new IOException(I18n.t("프로세스 열거 오류: ", "Process enumeration error: ") + t.getMessage(), t); }
        out.sort(Comparator.comparing(ProcInfo::name, String.CASE_INSENSITIVE_ORDER).thenComparingInt(ProcInfo::pid));
        return out;
    }

    static List<ModInfo> listModules(int pid) throws IOException {
        requireAvailable();
        List<ModInfo> out = new ArrayList<>();
        try (var arena = Arena.ofConfined()) {
            long h = (long) CREATE_SNAPSHOT.invokeExact(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
            if (h == INVALID_HANDLE || h == 0) throw new IOException(I18n.t("모듈 스냅샷 실패 (권한 부족 또는 보호된 프로세스, PID=" + pid + ")", "Module snapshot failed (access denied or protected process, PID=" + pid + ")"));
            try {
                // x64 MODULEENTRY32W: size = 1080 bytes (0x438)
                MemorySegment me = arena.allocate(1080, 8);
                me.set(ValueLayout.JAVA_INT, 0, 1080);
                if ((int) MODULE32_FIRST.invokeExact(h, me) != 0) {
                    do {
                        long base = me.get(ValueLayout.JAVA_LONG, 0x18);
                        int size = me.get(ValueLayout.JAVA_INT, 0x20);
                        String name = readWString(me, 0x30, 256);
                        String path = readWString(me, 0x230, 260);
                        out.add(new ModInfo(name, base, size, path));
                        me.set(ValueLayout.JAVA_INT, 0, 1080);
                    } while ((int) MODULE32_NEXT.invokeExact(h, me) != 0);
                }
            } finally {
                int ignored = (int) CLOSE_HANDLE.invokeExact(h);
            }
        } catch (IOException ex) { throw ex; }
        catch (Throwable t) { throw new IOException(I18n.t("모듈 열거 오류: ", "Module enumeration error: ") + t.getMessage(), t); }
        return out;
    }

    static List<MemRegion> listMemoryRegions(int pid, int maxRegions) throws IOException {
        requireAvailable();
        List<MemRegion> out = new ArrayList<>();
        try (var arena = Arena.ofConfined()) {
            long hp = openReadHandle(pid);
            try {
                MemorySegment mbi = arena.allocate(48, 8);
                long addr = 0;
                while (out.size() < maxRegions) {
                    long got = (long) VIRTUAL_QUERY_EX.invokeExact(hp, addr, mbi, 48L);
                    if (got == 0) break;
                    long base = mbi.get(ValueLayout.JAVA_LONG, 0);
                    long size = mbi.get(ValueLayout.JAVA_LONG, 24);
                    int state = mbi.get(ValueLayout.JAVA_INT, 32);
                    int protect = mbi.get(ValueLayout.JAVA_INT, 36);
                    int type = mbi.get(ValueLayout.JAVA_INT, 40);
                    if (state == 0x1000 && (protect & 0x100) == 0 && (protect & 0xff) != 0x01) {
                        out.add(new MemRegion(base, size, state, protect, type));
                    }
                    long next = base + size;
                    if (size <= 0 || Long.compareUnsigned(next, addr) <= 0) break;
                    addr = next;
                }
            } finally {
                int ignored = (int) CLOSE_HANDLE.invokeExact(hp);
            }
        } catch (IOException ex) { throw ex; }
        catch (Throwable t) { throw new IOException(I18n.t("메모리 영역 조회 오류: ", "Memory region query error: ") + t.getMessage(), t); }
        return out;
    }

    static byte[] readMemory(int pid, long address, int size) throws IOException {
        requireAvailable();
        if (size <= 0 || size > 64 * 1024 * 1024) throw new IOException(I18n.t("읽기 크기 제한: 1B..64MiB", "Read size limit: 1B..64MiB"));
        byte[] result = new byte[size];
        try (var arena = Arena.ofConfined()) {
            long hp = openReadHandle(pid);
            try {
                int chunk = 64 * 1024;
                MemorySegment buf = arena.allocate(chunk, 8);
                MemorySegment readOut = arena.allocate(ValueLayout.JAVA_LONG);
                int totalOk = 0;
                for (int off = 0; off < size; off += chunk) {
                    int want = Math.min(chunk, size - off);
                    readOut.set(ValueLayout.JAVA_LONG, 0, 0L);
                    int ok = (int) READ_MEMORY.invokeExact(hp, address + off, buf, (long) want, readOut);
                    int got = (int) readOut.get(ValueLayout.JAVA_LONG, 0);
                    if (ok != 0 && got > 0) {
                        MemorySegment.copy(buf, ValueLayout.JAVA_BYTE, 0, result, off, Math.min(got, want));
                        totalOk += got;
                    }
                }
                if (totalOk == 0) throw new IOException(I18n.t("ReadProcessMemory 실패 (접근 거부 또는 미매핑 주소)", "ReadProcessMemory failed (access denied or unmapped address)"));
            } finally {
                int ignored = (int) CLOSE_HANDLE.invokeExact(hp);
            }
        } catch (IOException ex) { throw ex; }
        catch (Throwable t) { throw new IOException(I18n.t("메모리 읽기 오류: ", "Memory read error: ") + t.getMessage(), t); }
        return result;
    }

    /**
     * Dump a live PE module from process memory and realign PE section raw pointers/sizes
     * to VirtualAddress so the dumped image opens cleanly in OhMyBinary (even if unpacked in-memory).
     */
    static Image dumpModuleAsImage(int pid, ModInfo mod) throws IOException {
        byte[] raw = readMemory(pid, mod.baseVa(), mod.size());
        fixDumpedPeHeaders(raw, mod.baseVa());
        return Image.parse(mod.name() + " [dump:" + pid + "]", raw);
    }

    static void fixDumpedPeHeaders(byte[] mem, long runtimeBase) {
        if (mem.length < 0x100) return;
        var b = ByteBuffer.wrap(mem).order(ByteOrder.LITTLE_ENDIAN);
        if (b.getShort(0) != 0x5a4d) return;
        int pe = b.getInt(60);
        if (pe < 64 || pe + 24 > mem.length || b.getInt(pe) != 0x4550) return;
        int secCount = Short.toUnsignedInt(b.getShort(pe + 6));
        int optSize = Short.toUnsignedInt(b.getShort(pe + 20));
        int opt = pe + 24;
        int magic = Short.toUnsignedInt(b.getShort(opt));
        // Update ImageBase to actual runtime base
        if (magic == 0x20b && opt + 32 <= mem.length) b.putLong(opt + 24, runtimeBase);
        else if (magic == 0x10b && opt + 32 <= mem.length) b.putInt(opt + 28, (int) runtimeBase);
        // Align each section's PointerToRawData = VirtualAddress, SizeOfRawData = VirtualSize (clamped to dump length)
        for (int i = 0; i < secCount; i++) {
            int s = opt + optSize + i * 40;
            if (s + 40 > mem.length) break;
            long vSize = Integer.toUnsignedLong(b.getInt(s + 8));
            long vAddr = Integer.toUnsignedLong(b.getInt(s + 12));
            if (vAddr >= mem.length) continue;
            long fixedSize = Math.min(Math.max(vSize, Integer.toUnsignedLong(b.getInt(s + 16))), mem.length - vAddr);
            b.putInt(s + 16, (int) fixedSize);
            b.putInt(s + 20, (int) vAddr);
        }
    }

    private static long openReadHandle(int pid) throws Throwable {
        long hp = (long) OPEN_PROCESS.invokeExact(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 0, pid);
        if (hp == 0 || hp == INVALID_HANDLE) {
            hp = (long) OPEN_PROCESS.invokeExact(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        }
        if (hp == 0 || hp == INVALID_HANDLE) {
            throw new IOException(I18n.t("OpenProcess 실패 (PID=" + pid + ", 관리자 권한 필요 또는 보호 프로세스)", "OpenProcess failed (PID=" + pid + ", requires elevation or protected process)"));
        }
        return hp;
    }

    private static String readWString(MemorySegment seg, long offset, int maxChars) {
        var sb = new StringBuilder();
        for (int i = 0; i < maxChars; i++) {
            char c = seg.get(ValueLayout.JAVA_CHAR, offset + i * 2L);
            if (c == 0) break;
            sb.append(c);
        }
        return sb.toString();
    }

    private static void requireAvailable() throws IOException {
        if (!AVAILABLE) throw new IOException(I18n.t("Windows x64 네이티브 프로세스 API를 사용할 수 없습니다.", "Windows x64 native process API is unavailable."));
    }
}
