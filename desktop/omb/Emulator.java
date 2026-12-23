package omb;

import com.github.icedland.iced.x86.FlowControl;
import com.github.icedland.iced.x86.Instruction;
import com.github.icedland.iced.x86.MemorySize;
import com.github.icedland.iced.x86.Mnemonic;
import com.github.icedland.iced.x86.OpKind;
import com.github.icedland.iced.x86.Register;
import com.github.icedland.iced.x86.dec.ByteArrayCodeReader;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Sandboxed pure-Java x86-64 micro-emulator over a copy-on-write snapshot of Image memory.
 * Safely executes pure/crackme/constant-decryption functions without launching the target PE.
 */
final class Emulator {
    record Result(long rax, Map<String, Long> regs, int steps, boolean returned, String reason, List<String> trace) {}
    record CallOutcome(long rax, long rdx, long xmm0Bits, boolean handled) {}
    @FunctionalInterface interface CallHook { CallOutcome onCall(long targetRva, boolean isTail, Emulator emu); }

    private static final long STACK_TOP = 0x0000_0000_7FFF_F000L;
    private static final long SENTINEL_RET = 0x0000_DEAD_BEEF_0000L;
    private static final long HEAP_BASE = 0x0000_0000_6000_0000L;

    private final Image image;
    private final Map<String, Long> regs = new LinkedHashMap<>();
    private final long[] xmmLo = new long[16];
    private final long[] xmmHi = new long[16];
    private final X87 fpu = new X87();
    private final Map<Long, Byte> memOverlay = new HashMap<>();
    private final List<long[]> heapRanges = new ArrayList<>();
    private final Set<Long> writtenStackAddrs = new HashSet<>();
    private final Map<Integer, Long> pendingStackArgs = new TreeMap<>();
    private CallHook callHook;
    private long selfStartRva = -1, selfEndRva = -1;
    private boolean trackStackWrites;
    private boolean unmappedRead;
    private long heapPtr = HEAP_BASE;
    private long virtualTsc = 0x0000_0100_0000_0000L;
    private final List<String> envProbes = new ArrayList<>();
    private String faultReason;
    private boolean zf, cf, sf, of;

    Emulator(Image image) {
        this.image = image;
        for (String r : List.of("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")) {
            regs.put(r, 0L);
        }
        regs.put("rsp", STACK_TOP);
        regs.put("rbp", STACK_TOP);
    }

    void setReg(String name, long value) {
        regs.put(name.toLowerCase(Locale.ROOT), value);
    }

    long reg(String name) {
        return regs.getOrDefault(name.toLowerCase(Locale.ROOT), 0L);
    }

    /** Stage a Win64 incoming stack argument (`slotIdx = 0` -> `[entry_rsp + 0x28]`, `1` -> `+0x30`, ...). */
    void setStackArg(int slotIdx, long value) {
        pendingStackArgs.put(slotIdx, value);
    }

    /** Intercept calls/tail-calls leaving `[selfStart, selfEnd)` for deterministic oracle differential verification. */
    void setCallHook(CallHook hook, long selfStart, long selfEnd) {
        this.callHook = hook;
        this.selfStartRva = selfStart;
        this.selfEndRva = selfEnd;
    }

    void setXmmFloat(int idx, float value) {
        if (idx >= 0 && idx < xmmLo.length) xmmLo[idx] = Integer.toUnsignedLong(Float.floatToRawIntBits(value));
    }

    void setXmmDouble(int idx, double value) {
        if (idx >= 0 && idx < xmmLo.length) xmmLo[idx] = Double.doubleToRawLongBits(value);
    }

    float getXmmFloat(int idx) {
        return (idx >= 0 && idx < xmmLo.length) ? Float.intBitsToFloat((int) xmmLo[idx]) : 0f;
    }

    double getXmmDouble(int idx) {
        return (idx >= 0 && idx < xmmLo.length) ? Double.longBitsToDouble(xmmLo[idx]) : 0.0;
    }

    long getXmmBits(int idx) {
        return (idx >= 0 && idx < xmmLo.length) ? xmmLo[idx] : 0L;
    }

    boolean isStackAddr(long va) {
        return va >= STACK_TOP - 0x8000 && va <= STACK_TOP + 0x200;
    }

    boolean isHeapAddr(long va) {
        for (long[] r : heapRanges) if (va >= r[0] && va < r[1]) return true;
        return false;
    }

    boolean hitUnmappedRead() {
        return unmappedRead;
    }

    /** Anti-emulation / RASP environment probes observed during this emulation run (e.g. CPUID, RDTSC, XSETBV, SGDT, FPREM). */
    List<String> envProbeWarnings() {
        return List.copyOf(envProbes);
    }

    private void recordEnvProbe(String tag, long rva) {
        if (envProbes.size() < 64) {
            envProbes.add(tag + " @ 0x" + Long.toHexString(rva));
        }
    }

    long entryRsp() { return STACK_TOP - 8; }

    /** Number of contiguous bytes explicitly written by the function on the stack starting at `va` (up to `maxLen`). */
    int writtenContiguousLen(long va, int maxLen) {
        int n = 0;
        while (n < maxLen && writtenStackAddrs.contains(va + n)) n++;
        return n;
    }

    long readQword(long va) {
        return readMem(va, 8);
    }

    void writeQword(long va, long val) {
        writeMem(va, 8, val);
    }

    byte[] readBytes(long va, int len) {
        byte[] out = new byte[Math.max(0, len)];
        for (int i = 0; i < out.length; i++) out[i] = readByte(va + i);
        return out;
    }

    /** Allocate a NUL-terminated UTF-8 string in virtual heap memory and return its VA. */
    long allocString(String text) {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        long addr = heapPtr;
        for (int i = 0; i < bytes.length; i++) memOverlay.put(addr + i, bytes[i]);
        memOverlay.put(addr + bytes.length, (byte) 0);
        int span = Math.max(4096, bytes.length + 1);
        heapRanges.add(new long[]{addr, addr + span});
        heapPtr = (addr + span + 16) & ~15L;
        return addr;
    }

    /** Allocate raw bytes in virtual heap memory and return its VA. */
    long allocBytes(byte[] bytes) {
        long addr = heapPtr;
        for (int i = 0; i < bytes.length; i++) memOverlay.put(addr + i, bytes[i]);
        int span = Math.max(4096, bytes.length);
        heapRanges.add(new long[]{addr, addr + span});
        heapPtr = (addr + span + 16) & ~15L;
        return addr;
    }

    Result run(long startRva, int maxSteps) {
        long rip = image.base() + startRva;
        // Push sentinel return address onto virtual stack & populate Win64 stack args at [entry_rsp + 0x28 + k*8]
        long rsp = regs.get("rsp") - 8;
        regs.put("rsp", rsp);
        trackStackWrites = false;
        writeMem(rsp, 8, SENTINEL_RET);
        for (var e : pendingStackArgs.entrySet()) {
            writeMem(rsp + 0x28L + e.getKey() * 8L, 8, e.getValue());
        }
        trackStackWrites = true;

        List<String> trace = new ArrayList<>();
        int steps = 0;
        while (steps < maxSteps) {
            if (rip == SENTINEL_RET) {
                return new Result(regs.get("rax"), Map.copyOf(regs), steps, true, "RET to caller", trace);
            }
            long rva = rip - image.base();
            int raw = image.rawOffset(rva, 1);
            if (raw < 0) {
                return new Result(regs.get("rax"), Map.copyOf(regs), steps, false,
                    "Unmapped RIP 0x%X".formatted(rip), trace);
            }
            int avail = Math.min(15, image.data().length - raw);
            var reader = new ByteArrayCodeReader(image.data(), raw, avail);
            var dec = new com.github.icedland.iced.x86.dec.Decoder(image.bits(), reader, rip);
            Instruction ins = dec.decode();
            if (ins.isInvalid() || ins.getLength() < 1) {
                return new Result(regs.get("rax"), Map.copyOf(regs), steps, false,
                    "Invalid instruction at RVA 0x%X".formatted(rva), trace);
            }
            long nextRip = rip + ins.getLength();
            if (trace.size() < 200) {
                trace.add("%08X  %-8s  rax=%X rcx=%X rdx=%X".formatted(
                    rva, ins.toString(), regs.get("rax"), regs.get("rcx"), regs.get("rdx")));
            }
            steps++;
            virtualTsc += 42L; // Realistic bare-metal monotonic TSC progression (defeats 0-delta & huge-jump HV checks)
            faultReason = null;
            Long jumped = execute(ins, nextRip);
            if (jumped == null) {
                String why = faultReason != null
                    ? faultReason + " @ RVA 0x%X".formatted(rva)
                    : "Stopped at unsupported/external insn: " + ins + " @ RVA 0x%X".formatted(rva);
                return new Result(regs.get("rax"), Map.copyOf(regs), steps, false, why, trace);
            }
            rip = jumped;
        }
        return new Result(regs.get("rax"), Map.copyOf(regs), steps, false, "Step limit (" + maxSteps + ") reached", trace);
    }

    private Long execute(Instruction ins, long nextRip) {
        int m = ins.getMnemonic();
        if (m == Mnemonic.NOP || m == Mnemonic.ENDBR64 || m == Mnemonic.ENDBR32) return nextRip;
        // Riot VGK / kernel-mode anti-emulation: SMSW exposes CR0 PE/PG bits (0x80050033 in 64-bit long mode)
        if (m == Mnemonic.SMSW) {
            recordEnvProbe("SMSW(CR0)", nextRip - ins.getLength() - image.base());
            if (ins.getOp0Kind() == OpKind.MEMORY) writeMem(memAddr(ins, nextRip), 2, X87.CR0_LONG_MODE & 0xFFFFL);
            else {
                int b = opBits(ins, 0);
                writeReg(ins.getOpRegister(0), b == 16 ? (X87.CR0_LONG_MODE & 0xFFFFL) : X87.CR0_LONG_MODE);
            }
            return nextRip;
        }
        // Consistent bare-metal CPUID model (secret club anti-emulation checklist: ECX[31]=0, 0x40000000 == invalid leaf!)
        if (m == Mnemonic.CPUID) {
            long rva = nextRip - ins.getLength() - image.base();
            int leaf = (int) (regs.get("rax") & 0xffffffffL);
            recordEnvProbe("CPUID(0x" + Integer.toHexString(leaf) + ")", rva);
            virtualTsc += 78L; // Bare-metal CPUID cost (~120 cycles total incl. step, well below HV ~1200+ cycle threshold)
            switch (leaf) {
                case 0 -> { // Max basic leaf = 0x15, "GenuineIntel"
                    regs.put("rax", 0x15L);
                    regs.put("rbx", 0x756e6547L);
                    regs.put("rdx", 0x49656e69L);
                    regs.put("rcx", 0x6c65746eL);
                }
                case 1 -> { // ECX bit 31 (Hypervisor Present) strictly 0; standard SSE2/SSE4.2/AVX/OSXSAVE bits set
                    regs.put("rax", 0x000906EAL);
                    regs.put("rbx", 0x00100800L);
                    regs.put("rcx", 0x7FFAFBBFL); // bit 31 = 0 (bare-metal)
                    regs.put("rdx", 0xBFEBFBFFL);
                }
                case 0x80000000 -> {
                    regs.put("rax", 0x80000008L);
                    regs.put("rbx", 0L); regs.put("rcx", 0L); regs.put("rdx", 0L);
                }
                case 0x80000001 -> {
                    regs.put("rax", 0L); regs.put("rbx", 0L);
                    regs.put("rcx", 0x00000121L);
                    regs.put("rdx", 0x2C100800L);
                }
                default -> {
                    // Intel SDM: any out-of-range leaf (including 0x40000000 hypervisor leaf & 0x13371337 probe!)
                    // returns the exact same values as highest basic leaf (0x15) -> defeats 0x40000000 vs invalid-leaf check!
                    regs.put("rax", 0x00000002L);
                    regs.put("rbx", 0x000000D0L);
                    regs.put("rcx", 0x016E3600L);
                    regs.put("rdx", 0L);
                }
            }
            return nextRip;
        }
        // Monotonic bare-metal RDTSC / RDTSCP
        if (m == Mnemonic.RDTSC || m == Mnemonic.RDTSCP) {
            recordEnvProbe(m == Mnemonic.RDTSCP ? "RDTSCP" : "RDTSC", nextRip - ins.getLength() - image.base());
            regs.put("rax", virtualTsc & 0xffffffffL);
            regs.put("rdx", (virtualTsc >>> 32) & 0xffffffffL);
            if (m == Mnemonic.RDTSCP) regs.put("rcx", 0L);
            return nextRip;
        }
        // XSETBV: enforce Intel SDM XCR0 bit dependencies (ECX==0, bit 0 FP set, AVX->SSE); invalid -> #GP(0)
        if (m == Mnemonic.XSETBV) {
            long rva = nextRip - ins.getLength() - image.base();
            recordEnvProbe("XSETBV", rva);
            int ecx = (int) (regs.get("rcx") & 0xffffffffL);
            long xcr0 = ((regs.get("rdx") & 0xffffffffL) << 32) | (regs.get("rax") & 0xffffffffL);
            boolean validXcr0 = (ecx == 0) && ((xcr0 & 1L) != 0) && (((xcr0 & 4L) == 0) || ((xcr0 & 2L) != 0));
            if (!validXcr0) {
                faultReason = "#GP(0) invalid XSETBV (ecx=0x" + Integer.toHexString(ecx) + ", xcr0=0x" + Long.toHexString(xcr0) + ")";
                return null;
            }
            return nextRip;
        }
        // Mode-accurate SGDT / SIDT: 10 bytes in 64-bit mode, 6 bytes in 32-bit mode (prevents WoW64 canary corruption!)
        if (m == Mnemonic.SGDT || m == Mnemonic.SIDT) {
            recordEnvProbe(m == Mnemonic.SGDT ? "SGDT" : "SIDT", nextRip - ins.getLength() - image.base());
            long addr = memAddr(ins, nextRip);
            boolean is64 = image.bits() == 64;
            int limitVal = m == Mnemonic.SGDT ? 0x0057 : 0x0FFF;
            long baseVal = m == Mnemonic.SGDT ? 0xFFFFF800_00010000L : 0xFFFFF800_00020000L;
            writeMem(addr, 2, limitVal);
            if (is64) writeMem(addr + 2, 8, baseVal);
            else writeMem(addr + 2, 4, baseVal & 0xffffffffL);
            return nextRip;
        }
        if (m == Mnemonic.INVD || m == Mnemonic.WBINVD) {
            recordEnvProbe(m == Mnemonic.INVD ? "INVD" : "WBINVD", nextRip - ins.getLength() - image.base());
            return nextRip;
        }
        if (tryExecuteX87(ins, nextRip)) return nextRip;
        if (ins.getFlowControl() == FlowControl.RETURN) {
            long sp = regs.get("rsp");
            long retAddr = readMem(sp, 8);
            long imm = ins.getOpCount() == 1 ? ins.getImmediate(0) : 0;
            regs.put("rsp", sp + 8 + imm);
            return retAddr;
        }
        if (ins.getFlowControl() == FlowControl.UNCONDITIONAL_BRANCH
                || ins.getFlowControl() == FlowControl.INDIRECT_BRANCH) {
            if (ins.getFlowControl() == FlowControl.INDIRECT_BRANCH && callHook != null && ins.isIPRelativeMemoryOperand()) {
                long iatRva = ins.ipRelativeMemoryAddress() - image.base();
                var out = callHook.onCall(iatRva, true, this);
                if (out != null && out.handled()) {
                    regs.put("rax", out.rax());
                    regs.put("rdx", out.rdx());
                    xmmLo[0] = out.xmm0Bits();
                    long sp = regs.get("rsp");
                    long retAddr = readMem(sp, 8);
                    regs.put("rsp", sp + 8);
                    return retAddr;
                }
            }
            Long tgt = branchTarget(ins);
            if (tgt != null && callHook != null && ins.getFlowControl() == FlowControl.UNCONDITIONAL_BRANCH) {
                long tgtRva = tgt - image.base();
                if (tgtRva < selfStartRva || tgtRva >= selfEndRva) {
                    var out = callHook.onCall(tgtRva, true, this);
                    if (out != null && out.handled()) {
                        regs.put("rax", out.rax());
                        regs.put("rdx", out.rdx());
                        xmmLo[0] = out.xmm0Bits();
                        long sp = regs.get("rsp");
                        long retAddr = readMem(sp, 8);
                        regs.put("rsp", sp + 8);
                        return retAddr;
                    }
                }
            }
            return tgt;
        }
        if (ins.getFlowControl() == FlowControl.CONDITIONAL_BRANCH) {
            Boolean cond = evalCond(m);
            if (cond == null) return null;
            return cond ? branchTarget(ins) : nextRip;
        }
        if (ins.getFlowControl() == FlowControl.INDIRECT_CALL) {
            if (callHook != null && ins.isIPRelativeMemoryOperand()) {
                long iatRva = ins.ipRelativeMemoryAddress() - image.base();
                var out = callHook.onCall(iatRva, false, this);
                if (out != null && out.handled()) {
                    regs.put("rax", out.rax());
                    regs.put("rdx", out.rdx());
                    xmmLo[0] = out.xmm0Bits();
                    return nextRip;
                }
            }
            return null;
        }
        if (ins.getFlowControl() == FlowControl.CALL) {
            Long tgt = branchTarget(ins);
            if (tgt == null) return null;
            long tgtRva = tgt - image.base();
            if (callHook != null && (tgtRva < selfStartRva || tgtRva >= selfEndRva)) {
                var out = callHook.onCall(tgtRva, false, this);
                if (out != null && out.handled()) {
                    regs.put("rax", out.rax());
                    regs.put("rdx", out.rdx());
                    xmmLo[0] = out.xmm0Bits();
                    return nextRip;
                }
            }
            // Stop cleanly on external IAT calls rather than jumping into unmapped DLLs
            if (image.rawOffset(tgtRva, 1) < 0) return null;
            long sp = regs.get("rsp") - 8;
            regs.put("rsp", sp);
            boolean prevTrack = trackStackWrites;
            trackStackWrites = false;
            writeMem(sp, 8, nextRip);
            trackStackWrites = prevTrack;
            return tgt;
        }

        if (m == Mnemonic.PUSH) {
            long val = readOp(ins, 0, nextRip);
            long sp = regs.get("rsp") - 8;
            regs.put("rsp", sp);
            writeMem(sp, 8, val);
            return nextRip;
        }
        if (m == Mnemonic.POP) {
            long sp = regs.get("rsp");
            long val = readMem(sp, 8);
            regs.put("rsp", sp + 8);
            writeOp(ins, 0, val, nextRip);
            return nextRip;
        }
        if (m == Mnemonic.LEAVE) {
            long bp = regs.get("rbp");
            regs.put("rbp", readMem(bp, 8));
            regs.put("rsp", bp + 8);
            return nextRip;
        }
        if (m == Mnemonic.LEA) {
            writeOp(ins, 0, memAddr(ins, nextRip), nextRip);
            return nextRip;
        }
        if (m == Mnemonic.MOV) {
            writeOp(ins, 0, readOp(ins, 1, nextRip), nextRip);
            return nextRip;
        }
        if (m == Mnemonic.MOVZX) {
            int srcBits = opBits(ins, 1);
            writeOp(ins, 0, mask(readOp(ins, 1, nextRip), srcBits), nextRip);
            return nextRip;
        }
        if (m == Mnemonic.MOVSX || m == Mnemonic.MOVSXD) {
            int srcBits = opBits(ins, 1);
            writeOp(ins, 0, signExt(readOp(ins, 1, nextRip), srcBits), nextRip);
            return nextRip;
        }
        if (m == Mnemonic.CDQE) {
            regs.put("rax", signExt(regs.get("rax"), 32));
            return nextRip;
        }
        if (m == Mnemonic.CWDE) {
            regs.put("rax", signExt(regs.get("rax"), 16) & 0xffffffffL);
            return nextRip;
        }
        if (m == Mnemonic.CDQ) {
            regs.put("rdx", ((int) regs.get("rax").longValue() < 0) ? 0xffffffffL : 0L);
            return nextRip;
        }
        if (m == Mnemonic.CQO) {
            regs.put("rdx", regs.get("rax") < 0 ? -1L : 0L);
            return nextRip;
        }
        if (m == Mnemonic.BSWAP) {
            int bits = opBits(ins, 0);
            long v = readOp(ins, 0, nextRip);
            writeOp(ins, 0, bits == 32 ? Integer.toUnsignedLong(Integer.reverseBytes((int) v)) : Long.reverseBytes(v), nextRip);
            return nextRip;
        }
        if ((m == Mnemonic.DIV || m == Mnemonic.IDIV) && ins.getOpCount() == 1) {
            int bits = opBits(ins, 0);
            long div = mask(readOp(ins, 0, nextRip), bits);
            if (div == 0) return null;
            if (bits == 32) {
                if (m == Mnemonic.IDIV) {
                    long num = (regs.get("rdx") << 32) | (regs.get("rax") & 0xffffffffL);
                    int d = (int) div;
                    regs.put("rax", Integer.toUnsignedLong((int) (num / d)));
                    regs.put("rdx", Integer.toUnsignedLong((int) (num % d)));
                } else {
                    long num = (regs.get("rdx") << 32) | (regs.get("rax") & 0xffffffffL);
                    regs.put("rax", Long.divideUnsigned(num, div) & 0xffffffffL);
                    regs.put("rdx", Long.remainderUnsigned(num, div) & 0xffffffffL);
                }
            } else {
                long num = regs.get("rax");
                if (m == Mnemonic.IDIV) {
                    regs.put("rax", num / div);
                    regs.put("rdx", num % div);
                } else {
                    regs.put("rax", Long.divideUnsigned(num, div));
                    regs.put("rdx", Long.remainderUnsigned(num, div));
                }
            }
            return nextRip;
        }
        if ((m == Mnemonic.MUL || m == Mnemonic.IMUL) && ins.getOpCount() == 1) {
            int bits = opBits(ins, 0);
            long a = mask(regs.get("rax"), bits);
            long b = mask(readOp(ins, 0, nextRip), bits);
            if (bits == 32) {
                long p = m == Mnemonic.IMUL ? ((long) (int) a) * ((long) (int) b) : a * b;
                regs.put("rax", p & 0xffffffffL);
                regs.put("rdx", (p >>> 32) & 0xffffffffL);
            } else {
                long p = a * b;
                regs.put("rax", p);
                regs.put("rdx", m == Mnemonic.IMUL ? Math.multiplyHigh(a, b) : Math.unsignedMultiplyHigh(a, b));
            }
            return nextRip;
        }
        if (m == Mnemonic.MOVD || m == Mnemonic.MOVQ) {
            int bits = m == Mnemonic.MOVD ? 32 : 64;
            long val;
            if (ins.getOp1Kind() == OpKind.REGISTER && ins.getOp1Register() >= Register.XMM0 && ins.getOp1Register() <= Register.XMM15) {
                val = mask(xmmLo[ins.getOp1Register() - Register.XMM0], bits);
            } else {
                val = mask(readOp(ins, 1, nextRip), bits);
            }
            if (ins.getOp0Kind() == OpKind.REGISTER && ins.getOp0Register() >= Register.XMM0 && ins.getOp0Register() <= Register.XMM15) {
                int r = ins.getOp0Register() - Register.XMM0;
                xmmLo[r] = val; xmmHi[r] = 0;
            } else {
                writeOp(ins, 0, val, nextRip);
            }
            return nextRip;
        }
        if (m == Mnemonic.MOVDQA || m == Mnemonic.MOVDQU) {
            long lo, hi;
            if (ins.getOp1Kind() == OpKind.REGISTER) {
                int r = ins.getOp1Register() - Register.XMM0;
                lo = (r >= 0 && r < 16) ? xmmLo[r] : 0; hi = (r >= 0 && r < 16) ? xmmHi[r] : 0;
            } else {
                long a = memAddr(ins, nextRip);
                lo = readMem(a, 8); hi = readMem(a + 8, 8);
            }
            if (ins.getOp0Kind() == OpKind.REGISTER) {
                int r = ins.getOp0Register() - Register.XMM0;
                if (r >= 0 && r < 16) { xmmLo[r] = lo; xmmHi[r] = hi; }
            } else {
                long a = memAddr(ins, nextRip);
                writeMem(a, 8, lo); writeMem(a + 8, 8, hi);
            }
            return nextRip;
        }
        if (m == Mnemonic.PXOR && ins.getOp0Kind() == OpKind.REGISTER && ins.getOp1Kind() == OpKind.REGISTER) {
            int r0 = ins.getOp0Register() - Register.XMM0, r1 = ins.getOp1Register() - Register.XMM0;
            if (r0 >= 0 && r0 < 16 && r1 >= 0 && r1 < 16) {
                xmmLo[r0] ^= xmmLo[r1]; xmmHi[r0] ^= xmmHi[r1];
                return nextRip;
            }
        }
        // Scalar SSE / SSE2 floating-point instructions (float32 / float64)
        Long fpNext = executeScalarFloat(ins, m, nextRip);
        if (fpNext != null) return fpNext;
        if (m == Mnemonic.CMP) {
            int bits = opBits(ins, 0);
            long a = mask(readOp(ins, 0, nextRip), bits);
            long b = mask(readOp(ins, 1, nextRip), bits);
            updateSubFlags(a, b, mask(a - b, bits), bits);
            return nextRip;
        }
        if (m == Mnemonic.TEST) {
            int bits = opBits(ins, 0);
            long res = mask(readOp(ins, 0, nextRip) & readOp(ins, 1, nextRip), bits);
            updateLogicFlags(res, bits);
            return nextRip;
        }
        if (m == Mnemonic.NOT) {
            int bits = opBits(ins, 0);
            writeOp(ins, 0, mask(~readOp(ins, 0, nextRip), bits), nextRip);
            return nextRip;
        }
        if (m == Mnemonic.NEG) {
            int bits = opBits(ins, 0);
            long a = mask(readOp(ins, 0, nextRip), bits);
            long res = mask(-a, bits);
            updateSubFlags(0, a, res, bits);
            writeOp(ins, 0, res, nextRip);
            return nextRip;
        }
        if (m == Mnemonic.INC || m == Mnemonic.DEC) {
            int bits = opBits(ins, 0);
            long a = mask(readOp(ins, 0, nextRip), bits);
            long res = mask(m == Mnemonic.INC ? a + 1 : a - 1, bits);
            boolean oldCf = cf;
            if (m == Mnemonic.INC) updateAddFlags(a, 1, res, bits);
            else updateSubFlags(a, 1, res, bits);
            cf = oldCf;
            writeOp(ins, 0, res, nextRip);
            return nextRip;
        }
        if (m == Mnemonic.ADD || m == Mnemonic.SUB || m == Mnemonic.AND || m == Mnemonic.OR || m == Mnemonic.XOR
                || m == Mnemonic.SHL || m == Mnemonic.SAL || m == Mnemonic.SHR || m == Mnemonic.SAR
                || m == Mnemonic.ROL || m == Mnemonic.ROR || m == Mnemonic.IMUL) {
            int bits = opBits(ins, 0);
            if (m == Mnemonic.IMUL && ins.getOpCount() == 3) {
                long a = signExt(readOp(ins, 1, nextRip), bits);
                long b = signExt(readOp(ins, 2, nextRip), bits);
                writeOp(ins, 0, mask(a * b, bits), nextRip);
                return nextRip;
            }
            long a = mask(readOp(ins, 0, nextRip), bits);
            long b = mask(readOp(ins, 1, nextRip), bits);
            long res;
            switch (m) {
                case Mnemonic.ADD -> { res = mask(a + b, bits); updateAddFlags(a, b, res, bits); }
                case Mnemonic.SUB -> { res = mask(a - b, bits); updateSubFlags(a, b, res, bits); }
                case Mnemonic.AND -> { res = mask(a & b, bits); updateLogicFlags(res, bits); }
                case Mnemonic.OR -> { res = mask(a | b, bits); updateLogicFlags(res, bits); }
                case Mnemonic.XOR -> { res = mask(a ^ b, bits); updateLogicFlags(res, bits); }
                case Mnemonic.SHL, Mnemonic.SAL -> { res = mask(a << (b & (bits == 64 ? 63 : 31)), bits); updateLogicFlags(res, bits); }
                case Mnemonic.SHR -> { res = mask(a >>> (b & (bits == 64 ? 63 : 31)), bits); updateLogicFlags(res, bits); }
                case Mnemonic.SAR -> { res = mask(signExt(a, bits) >> (b & (bits == 64 ? 63 : 31)), bits); updateLogicFlags(res, bits); }
                case Mnemonic.ROL -> { int s = (int) (b % bits); res = mask((a << s) | (a >>> (bits - s)), bits); }
                case Mnemonic.ROR -> { int s = (int) (b % bits); res = mask((a >>> s) | (a << (bits - s)), bits); }
                case Mnemonic.IMUL -> res = mask(signExt(a, bits) * signExt(b, bits), bits);
                default -> { return null; }
            }
            writeOp(ins, 0, res, nextRip);
            return nextRip;
        }
        // CMOVcc / SETcc
        Boolean cmov = evalCmovCond(m);
        if (cmov != null) {
            if (cmov) writeOp(ins, 0, readOp(ins, 1, nextRip), nextRip);
            return nextRip;
        }
        Boolean setcc = evalSetCond(m);
        if (setcc != null) {
            writeOp(ins, 0, setcc ? 1L : 0L, nextRip);
            return nextRip;
        }
        return null;
    }

    private Long executeScalarFloat(Instruction ins, int m, long nextRip) {
        switch (m) {
            case Mnemonic.MOVSS, Mnemonic.MOVAPS, Mnemonic.MOVUPS -> {
                writeFloat32Op(ins, 0, readFloat32Op(ins, 1, nextRip), nextRip);
                return nextRip;
            }
            case Mnemonic.MOVSD, Mnemonic.MOVAPD, Mnemonic.MOVUPD -> {
                writeFloat64Op(ins, 0, readFloat64Op(ins, 1, nextRip), nextRip);
                return nextRip;
            }
            case Mnemonic.XORPS -> {
                if (ins.getOp0Kind() == OpKind.REGISTER && ins.getOp1Kind() == OpKind.REGISTER
                        && ins.getOp0Register() == ins.getOp1Register()) {
                    writeFloat32Op(ins, 0, 0f, nextRip);
                } else {
                    int a = Float.floatToRawIntBits(readFloat32Op(ins, 0, nextRip));
                    int b = Float.floatToRawIntBits(readFloat32Op(ins, 1, nextRip));
                    writeFloat32Op(ins, 0, Float.intBitsToFloat(a ^ b), nextRip);
                }
                return nextRip;
            }
            case Mnemonic.XORPD -> {
                if (ins.getOp0Kind() == OpKind.REGISTER && ins.getOp1Kind() == OpKind.REGISTER
                        && ins.getOp0Register() == ins.getOp1Register()) {
                    writeFloat64Op(ins, 0, 0.0, nextRip);
                } else {
                    long a = Double.doubleToRawLongBits(readFloat64Op(ins, 0, nextRip));
                    long b = Double.doubleToRawLongBits(readFloat64Op(ins, 1, nextRip));
                    writeFloat64Op(ins, 0, Double.longBitsToDouble(a ^ b), nextRip);
                }
                return nextRip;
            }
            case Mnemonic.ADDSS -> { writeFloat32Op(ins, 0, readFloat32Op(ins, 0, nextRip) + readFloat32Op(ins, 1, nextRip), nextRip); return nextRip; }
            case Mnemonic.SUBSS -> { writeFloat32Op(ins, 0, readFloat32Op(ins, 0, nextRip) - readFloat32Op(ins, 1, nextRip), nextRip); return nextRip; }
            case Mnemonic.MULSS -> { writeFloat32Op(ins, 0, readFloat32Op(ins, 0, nextRip) * readFloat32Op(ins, 1, nextRip), nextRip); return nextRip; }
            case Mnemonic.DIVSS -> { writeFloat32Op(ins, 0, readFloat32Op(ins, 0, nextRip) / readFloat32Op(ins, 1, nextRip), nextRip); return nextRip; }
            case Mnemonic.SQRTSS -> { writeFloat32Op(ins, 0, (float) Math.sqrt(readFloat32Op(ins, 1, nextRip)), nextRip); return nextRip; }
            case Mnemonic.MINSS -> { writeFloat32Op(ins, 0, Math.min(readFloat32Op(ins, 0, nextRip), readFloat32Op(ins, 1, nextRip)), nextRip); return nextRip; }
            case Mnemonic.MAXSS -> { writeFloat32Op(ins, 0, Math.max(readFloat32Op(ins, 0, nextRip), readFloat32Op(ins, 1, nextRip)), nextRip); return nextRip; }
            case Mnemonic.ADDSD -> { writeFloat64Op(ins, 0, readFloat64Op(ins, 0, nextRip) + readFloat64Op(ins, 1, nextRip), nextRip); return nextRip; }
            case Mnemonic.SUBSD -> { writeFloat64Op(ins, 0, readFloat64Op(ins, 0, nextRip) - readFloat64Op(ins, 1, nextRip), nextRip); return nextRip; }
            case Mnemonic.MULSD -> { writeFloat64Op(ins, 0, readFloat64Op(ins, 0, nextRip) * readFloat64Op(ins, 1, nextRip), nextRip); return nextRip; }
            case Mnemonic.DIVSD -> { writeFloat64Op(ins, 0, readFloat64Op(ins, 0, nextRip) / readFloat64Op(ins, 1, nextRip), nextRip); return nextRip; }
            case Mnemonic.SQRTSD -> { writeFloat64Op(ins, 0, Math.sqrt(readFloat64Op(ins, 1, nextRip)), nextRip); return nextRip; }
            case Mnemonic.MINSD -> { writeFloat64Op(ins, 0, Math.min(readFloat64Op(ins, 0, nextRip), readFloat64Op(ins, 1, nextRip)), nextRip); return nextRip; }
            case Mnemonic.MAXSD -> { writeFloat64Op(ins, 0, Math.max(readFloat64Op(ins, 0, nextRip), readFloat64Op(ins, 1, nextRip)), nextRip); return nextRip; }
            case Mnemonic.UCOMISS, Mnemonic.COMISS -> {
                float a = readFloat32Op(ins, 0, nextRip), b = readFloat32Op(ins, 1, nextRip);
                of = false; sf = false;
                if (Float.isNaN(a) || Float.isNaN(b)) { zf = true; cf = true; }
                else if (a < b) { zf = false; cf = true; }
                else if (a == b) { zf = true; cf = false; }
                else { zf = false; cf = false; }
                return nextRip;
            }
            case Mnemonic.UCOMISD, Mnemonic.COMISD -> {
                double a = readFloat64Op(ins, 0, nextRip), b = readFloat64Op(ins, 1, nextRip);
                of = false; sf = false;
                if (Double.isNaN(a) || Double.isNaN(b)) { zf = true; cf = true; }
                else if (a < b) { zf = false; cf = true; }
                else if (a == b) { zf = true; cf = false; }
                else { zf = false; cf = false; }
                return nextRip;
            }
            case Mnemonic.CVTSI2SS -> { writeFloat32Op(ins, 0, (float) signExt(readOp(ins, 1, nextRip), opBits(ins, 1)), nextRip); return nextRip; }
            case Mnemonic.CVTSI2SD -> { writeFloat64Op(ins, 0, (double) signExt(readOp(ins, 1, nextRip), opBits(ins, 1)), nextRip); return nextRip; }
            case Mnemonic.CVTSS2SD -> { writeFloat64Op(ins, 0, (double) readFloat32Op(ins, 1, nextRip), nextRip); return nextRip; }
            case Mnemonic.CVTSD2SS -> { writeFloat32Op(ins, 0, (float) readFloat64Op(ins, 1, nextRip), nextRip); return nextRip; }
            case Mnemonic.CVTTSS2SI, Mnemonic.CVTSS2SI -> { writeOp(ins, 0, (long) readFloat32Op(ins, 1, nextRip), nextRip); return nextRip; }
            case Mnemonic.CVTTSD2SI, Mnemonic.CVTSD2SI -> { writeOp(ins, 0, (long) readFloat64Op(ins, 1, nextRip), nextRip); return nextRip; }
            default -> { return null; }
        }
    }

    private float readFloat32Op(Instruction ins, int idx, long nextRip) {
        if (ins.getOpKind(idx) == OpKind.REGISTER) {
            int r = ins.getOpRegister(idx) - Register.XMM0;
            return (r >= 0 && r < 16) ? Float.intBitsToFloat((int) xmmLo[r]) : 0f;
        }
        return Float.intBitsToFloat((int) readMem(memAddr(ins, nextRip), 4));
    }

    private void writeFloat32Op(Instruction ins, int idx, float val, long nextRip) {
        long bits = Integer.toUnsignedLong(Float.floatToRawIntBits(val));
        if (ins.getOpKind(idx) == OpKind.REGISTER) {
            int r = ins.getOpRegister(idx) - Register.XMM0;
            if (r >= 0 && r < 16) xmmLo[r] = bits;
        } else {
            writeMem(memAddr(ins, nextRip), 4, bits);
        }
    }

    private double readFloat64Op(Instruction ins, int idx, long nextRip) {
        if (ins.getOpKind(idx) == OpKind.REGISTER) {
            int r = ins.getOpRegister(idx) - Register.XMM0;
            return (r >= 0 && r < 16) ? Double.longBitsToDouble(xmmLo[r]) : 0.0;
        }
        return Double.longBitsToDouble(readMem(memAddr(ins, nextRip), 8));
    }

    private void writeFloat64Op(Instruction ins, int idx, double val, long nextRip) {
        long bits = Double.doubleToRawLongBits(val);
        if (ins.getOpKind(idx) == OpKind.REGISTER) {
            int r = ins.getOpRegister(idx) - Register.XMM0;
            if (r >= 0 && r < 16) xmmLo[r] = bits;
        } else {
            writeMem(memAddr(ins, nextRip), 8, bits);
        }
    }

    private Long branchTarget(Instruction ins) {
        int kind = ins.getOp0Kind();
        if (kind == OpKind.NEAR_BRANCH64 || kind == OpKind.NEAR_BRANCH32 || kind == OpKind.NEAR_BRANCH16) {
            return ins.getNearBranchTarget();
        }
        if (kind == OpKind.REGISTER) return readReg(ins.getOp0Register());
        return null;
    }

    private Boolean evalCond(int m) {
        return switch (m) {
            case Mnemonic.JE -> zf;
            case Mnemonic.JNE -> !zf;
            case Mnemonic.JB -> cf;
            case Mnemonic.JAE -> !cf;
            case Mnemonic.JBE -> cf || zf;
            case Mnemonic.JA -> !cf && !zf;
            case Mnemonic.JL -> sf != of;
            case Mnemonic.JGE -> sf == of;
            case Mnemonic.JLE -> zf || (sf != of);
            case Mnemonic.JG -> !zf && (sf == of);
            case Mnemonic.JS -> sf;
            case Mnemonic.JNS -> !sf;
            default -> null;
        };
    }

    private Boolean evalCmovCond(int m) {
        return switch (m) {
            case Mnemonic.CMOVE -> zf;
            case Mnemonic.CMOVNE -> !zf;
            case Mnemonic.CMOVB -> cf;
            case Mnemonic.CMOVAE -> !cf;
            case Mnemonic.CMOVBE -> cf || zf;
            case Mnemonic.CMOVA -> !cf && !zf;
            case Mnemonic.CMOVL -> sf != of;
            case Mnemonic.CMOVGE -> sf == of;
            case Mnemonic.CMOVLE -> zf || (sf != of);
            case Mnemonic.CMOVG -> !zf && (sf == of);
            case Mnemonic.CMOVS -> sf;
            case Mnemonic.CMOVNS -> !sf;
            default -> null;
        };
    }

    private Boolean evalSetCond(int m) {
        return switch (m) {
            case Mnemonic.SETE -> zf;
            case Mnemonic.SETNE -> !zf;
            case Mnemonic.SETB -> cf;
            case Mnemonic.SETAE -> !cf;
            case Mnemonic.SETBE -> cf || zf;
            case Mnemonic.SETA -> !cf && !zf;
            case Mnemonic.SETL -> sf != of;
            case Mnemonic.SETGE -> sf == of;
            case Mnemonic.SETLE -> zf || (sf != of);
            case Mnemonic.SETG -> !zf && (sf == of);
            case Mnemonic.SETS -> sf;
            case Mnemonic.SETNS -> !sf;
            default -> null;
        };
    }

    private void updateLogicFlags(long res, int bits) {
        zf = res == 0;
        sf = signBit(res, bits);
        cf = false;
        of = false;
    }

    private void updateAddFlags(long a, long b, long res, int bits) {
        zf = res == 0;
        sf = signBit(res, bits);
        cf = Long.compareUnsigned(res, a) < 0;
        boolean sa = signBit(a, bits), sb = signBit(b, bits), sr = signBit(res, bits);
        of = (sa == sb) && (sr != sa);
    }

    private void updateSubFlags(long a, long b, long res, int bits) {
        zf = res == 0;
        sf = signBit(res, bits);
        cf = Long.compareUnsigned(a, b) < 0;
        boolean sa = signBit(a, bits), sb = signBit(b, bits), sr = signBit(res, bits);
        of = (sa != sb) && (sr != sa);
    }

    private static boolean signBit(long v, int bits) {
        return ((v >>> (bits - 1)) & 1L) != 0;
    }

    private long readOp(Instruction ins, int idx, long nextRip) {
        int kind = ins.getOpKind(idx);
        if (kind == OpKind.REGISTER) return readReg(ins.getOpRegister(idx));
        if (kind == OpKind.MEMORY) return readMem(memAddr(ins, nextRip), opBits(ins, idx) / 8);
        return ins.getImmediate(idx);
    }

    private void writeOp(Instruction ins, int idx, long val, long nextRip) {
        int kind = ins.getOpKind(idx);
        if (kind == OpKind.REGISTER) writeReg(ins.getOpRegister(idx), val);
        else if (kind == OpKind.MEMORY) writeMem(memAddr(ins, nextRip), opBits(ins, idx) / 8, val);
    }

    private long memAddr(Instruction ins, long nextRip) {
        if (ins.isIPRelativeMemoryOperand()) return ins.ipRelativeMemoryAddress();
        long addr = 0;
        int base = ins.getMemoryBase();
        int idx = ins.getMemoryIndex();
        if (base != Register.NONE) addr += readReg(base);
        if (idx != Register.NONE) addr += readReg(idx) * ins.getMemoryIndexScale();
        addr += ins.getMemoryDisplacement64();
        return addr;
    }

    private long readReg(int r) {
        String c = FunctionSsa.canonicalReg(r);
        long v = regs.getOrDefault(c, 0L);
        if (r == Register.AH || r == Register.BH || r == Register.CH || r == Register.DH) return (v >>> 8) & 0xffL;
        return mask(v, FunctionSsa.regBits(r));
    }

    private void writeReg(int r, long val) {
        String c = FunctionSsa.canonicalReg(r);
        int bits = FunctionSsa.regBits(r);
        if (bits == 64) { regs.put(c, val); return; }
        if (bits == 32) { regs.put(c, val & 0xffffffffL); return; }
        long cur = regs.getOrDefault(c, 0L);
        if (r == Register.AH || r == Register.BH || r == Register.CH || r == Register.DH) {
            regs.put(c, (cur & ~0xff00L) | ((val & 0xffL) << 8));
        } else {
            long m = mask(-1L, bits);
            regs.put(c, (cur & ~m) | (val & m));
        }
    }

    private byte readByte(long va) {
        Byte ov = memOverlay.get(va);
        if (ov != null) return ov;
        long rva = va - image.base();
        int raw = image.rawOffset(rva, 1);
        if (raw >= 0) return image.data()[raw];
        if (!isStackAddr(va) && !isHeapAddr(va)) unmappedRead = true;
        return 0;
    }

    private long readMem(long va, int size) {
        long res = 0;
        for (int i = 0; i < size; i++) res |= (Byte.toUnsignedLong(readByte(va + i)) << (i * 8));
        return res;
    }

    private void writeMem(long va, int size, long val) {
        for (int i = 0; i < size; i++) {
            memOverlay.put(va + i, (byte) ((val >>> (i * 8)) & 0xff));
            if (trackStackWrites && isStackAddr(va + i)) writtenStackAddrs.add(va + i);
        }
    }

    private boolean tryExecuteX87(Instruction ins, long nextRip) {
        int m = ins.getMnemonic();
        switch (m) {
            case Mnemonic.FNINIT, Mnemonic.FINIT, Mnemonic.FNCLEX, Mnemonic.FCLEX, Mnemonic.WAIT -> {
                if (m == Mnemonic.FNINIT || m == Mnemonic.FINIT) fpu.reset();
                return true;
            }
            case Mnemonic.FBLD -> {
                byte[] b10 = readBytes(memAddr(ins, nextRip), 10);
                fpu.push(X87.decodeBcd80(b10));
                return true;
            }
            case Mnemonic.FBSTP -> {
                byte[] b10 = X87.encodeBcd80(fpu.pop());
                long addr = memAddr(ins, nextRip);
                for (int i = 0; i < 10; i++) writeMem(addr + i, 1, b10[i] & 0xffL);
                return true;
            }
            case Mnemonic.FLD -> {
                if (ins.getOp0Kind() == OpKind.REGISTER) {
                    fpu.push(fpu.get(ins.getOpRegister(0) - Register.ST0));
                } else {
                    long addr = memAddr(ins, nextRip);
                    int ms = ins.getMemorySize();
                    if (ms == MemorySize.FLOAT80) fpu.push(X87.Ext80.fromBytes80(readBytes(addr, 10)));
                    else if (ms == MemorySize.FLOAT32) fpu.push(X87.Ext80.fromDouble(Float.intBitsToFloat((int) readMem(addr, 4))));
                    else fpu.push(X87.Ext80.fromDouble(Double.longBitsToDouble(readMem(addr, 8))));
                }
                return true;
            }
            case Mnemonic.FSTP, Mnemonic.FST -> {
                X87.Ext80 v = (m == Mnemonic.FSTP) ? fpu.pop() : fpu.get(0);
                if (ins.getOp0Kind() == OpKind.REGISTER) {
                    int idx = ins.getOpRegister(0) - Register.ST0;
                    fpu.set(m == Mnemonic.FSTP ? Math.max(0, idx - 1) : idx, v);
                } else {
                    long addr = memAddr(ins, nextRip);
                    int ms = ins.getMemorySize();
                    if (ms == MemorySize.FLOAT80) {
                        byte[] b10 = v.toBytes80();
                        for (int i = 0; i < 10; i++) writeMem(addr + i, 1, b10[i] & 0xffL);
                    } else if (ms == MemorySize.FLOAT32) {
                        writeMem(addr, 4, Integer.toUnsignedLong(Float.floatToRawIntBits((float) v.toDouble())));
                    } else {
                        writeMem(addr, 8, Double.doubleToRawLongBits(v.toDouble()));
                    }
                }
                return true;
            }
            case Mnemonic.FILD -> {
                long addr = memAddr(ins, nextRip);
                int bytes = opBits(ins, 0) / 8;
                fpu.push(X87.Ext80.fromLong(signExt(readMem(addr, bytes), bytes * 8)));
                return true;
            }
            case Mnemonic.FISTP, Mnemonic.FIST -> {
                X87.Ext80 v = (m == Mnemonic.FISTP) ? fpu.pop() : fpu.get(0);
                int bytes = opBits(ins, 0) / 8;
                writeMem(memAddr(ins, nextRip), bytes, v.toLong());
                return true;
            }
            case Mnemonic.FADD, Mnemonic.FADDP -> {
                int dst = (ins.getOpCount() >= 1 && ins.getOp0Kind() == OpKind.REGISTER) ? ins.getOpRegister(0) - Register.ST0 : 0;
                X87.Ext80 rhs = (ins.getOpCount() == 2 && ins.getOp1Kind() == OpKind.REGISTER)
                    ? fpu.get(ins.getOpRegister(1) - Register.ST0)
                    : (ins.getOpCount() == 1 && ins.getOp0Kind() == OpKind.MEMORY
                        ? X87.Ext80.fromDouble(ins.getMemorySize() == MemorySize.FLOAT32
                            ? Float.intBitsToFloat((int) readMem(memAddr(ins, nextRip), 4))
                            : Double.longBitsToDouble(readMem(memAddr(ins, nextRip), 8)))
                        : fpu.get(1));
                fpu.set(dst, X87.Ext80.add(fpu.get(dst), rhs));
                if (m == Mnemonic.FADDP) fpu.pop();
                return true;
            }
            case Mnemonic.FSUB, Mnemonic.FSUBP -> {
                int dst = (ins.getOpCount() >= 1 && ins.getOp0Kind() == OpKind.REGISTER) ? ins.getOpRegister(0) - Register.ST0 : 0;
                X87.Ext80 rhs = (ins.getOpCount() == 2 && ins.getOp1Kind() == OpKind.REGISTER)
                    ? fpu.get(ins.getOpRegister(1) - Register.ST0) : fpu.get(1);
                fpu.set(dst, X87.Ext80.sub(fpu.get(dst), rhs));
                if (m == Mnemonic.FSUBP) fpu.pop();
                return true;
            }
            case Mnemonic.FMUL, Mnemonic.FMULP -> {
                int dst = (ins.getOpCount() >= 1 && ins.getOp0Kind() == OpKind.REGISTER) ? ins.getOpRegister(0) - Register.ST0 : 0;
                X87.Ext80 rhs = (ins.getOpCount() == 2 && ins.getOp1Kind() == OpKind.REGISTER)
                    ? fpu.get(ins.getOpRegister(1) - Register.ST0) : fpu.get(1);
                fpu.set(dst, X87.Ext80.mul(fpu.get(dst), rhs));
                if (m == Mnemonic.FMULP) fpu.pop();
                return true;
            }
            case Mnemonic.FCHS -> { fpu.set(0, fpu.get(0).negate()); return true; }
            case Mnemonic.FABS -> { fpu.set(0, fpu.get(0).abs()); return true; }
            case Mnemonic.FPREM, Mnemonic.FPREM1 -> {
                recordEnvProbe("x87_FPREM", nextRip - ins.getLength() - image.base());
                fpu.set(0, X87.Ext80.fprem(fpu.get(0), fpu.get(1)));
                return true;
            }
            case Mnemonic.FYL2XP1 -> {
                recordEnvProbe("x87_FYL2XP1", nextRip - ins.getLength() - image.base());
                X87.Ext80 res = X87.Ext80.fyl2xp1(fpu.get(0), fpu.get(1));
                fpu.pop();
                fpu.set(0, res);
                return true;
            }
            case Mnemonic.FFREE, Mnemonic.FFREEP -> {
                int idx = (ins.getOpCount() >= 1 && ins.getOp0Kind() == OpKind.REGISTER) ? ins.getOpRegister(0) - Register.ST0 : 0;
                fpu.free(idx);
                if (m == Mnemonic.FFREEP) fpu.incstp();
                return true;
            }
            case Mnemonic.FINCSTP -> { fpu.incstp(); return true; }
            case Mnemonic.FXCH -> {
                int idx = (ins.getOpCount() >= 1 && ins.getOp0Kind() == OpKind.REGISTER) ? ins.getOpRegister(0) - Register.ST0 : 1;
                fpu.swap(idx);
                return true;
            }
            default -> { return false; }
        }
    }

    private static int opBits(Instruction ins, int idx) {
        int k = ins.getOpKind(idx);
        if (k == OpKind.REGISTER) return FunctionSsa.regBits(ins.getOpRegister(idx));
        if (k == OpKind.MEMORY) {
            return switch (ins.getMemorySize()) {
                case MemorySize.UINT8, MemorySize.INT8 -> 8;
                case MemorySize.UINT16, MemorySize.INT16 -> 16;
                case MemorySize.UINT32, MemorySize.INT32 -> 32;
                default -> 64;
            };
        }
        return 64;
    }

    private static long mask(long v, int bits) {
        return switch (bits) {
            case 8 -> v & 0xffL;
            case 16 -> v & 0xffffL;
            case 32 -> v & 0xffffffffL;
            default -> v;
        };
    }

    private static long signExt(long v, int bits) {
        if (bits >= 64) return v;
        int sh = 64 - bits;
        return (v << sh) >> sh;
    }
}
