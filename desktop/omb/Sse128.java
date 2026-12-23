package omb;

import com.github.icedland.iced.x86.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Bit-exact 128-bit SSE / SSE2 / SSSE3 / SSE4.1 static evaluator for {@link SymbolicDevirt}.
 * Covers all 95+ SIMD mnemonics observed in CodeDefender, VMP, and native MSVC/Clang binaries,
 * including memory loads/stores and algebraic self-identity axioms on unknown registers.
 */
final class Sse128 {
    interface Host {
        SymbolicDevirt.Expr evalMemAddr(Instruction ins, long nextPc);
        SymbolicDevirt.Expr readMem(long addr, int bytes);
        void writeMem(long addr, SymbolicDevirt.Expr val, int bytes);
        SymbolicDevirt.Expr readOp(Instruction ins, int opIdx, long nextPc);
        void writeOp(Instruction ins, int opIdx, SymbolicDevirt.Expr val, long nextPc);
        int opBits(Instruction ins, int opIdx);
        void setPtestFlags(boolean zf, boolean cf);
        void clearFlags();
    }

    private final long[] lo = new long[16];
    private final long[] hi = new long[16];
    private final boolean[] known = new boolean[16];
    // Upper 128-bit lanes of YMM0..YMM15 for full 256-bit AVX / AVX2 evaluation
    private final long[] ymmHiLo = new long[16];
    private final long[] ymmHiHi = new long[16];
    private final boolean[] ymmHiKnown = new boolean[16];

    Sse128() {
        java.util.Arrays.fill(known, true);
        java.util.Arrays.fill(ymmHiKnown, true);
    }

    static boolean isXmm(int reg) { return reg >= Register.XMM0 && reg <= Register.XMM15; }
    static boolean isYmm(int reg) { return reg >= Register.YMM0 && reg <= Register.YMM15; }
    static boolean isVec(int reg) { return isXmm(reg) || isYmm(reg); }
    static int xmmIndex(int reg) { return isXmm(reg) ? reg - Register.XMM0 : -1; }
    static int vecIndex(int reg) { return isXmm(reg) ? reg - Register.XMM0 : (isYmm(reg) ? reg - Register.YMM0 : -1); }

    long[] getYmm256(int idx) {
        if (idx < 0 || idx >= 16 || !known[idx] || !ymmHiKnown[idx]) return null;
        return new long[]{lo[idx], hi[idx], ymmHiLo[idx], ymmHiHi[idx]};
    }

    boolean tryStep(Instruction ins, long nextPc, Host h) {
        int mn = ins.getMnemonic();
        if (mn == Mnemonic.VZEROUPPER) {
            java.util.Arrays.fill(ymmHiLo, 0L);
            java.util.Arrays.fill(ymmHiHi, 0L);
            java.util.Arrays.fill(ymmHiKnown, true);
            return true;
        }
        if (mn == Mnemonic.VZEROALL) {
            java.util.Arrays.fill(lo, 0L); java.util.Arrays.fill(hi, 0L); java.util.Arrays.fill(known, true);
            java.util.Arrays.fill(ymmHiLo, 0L); java.util.Arrays.fill(ymmHiHi, 0L); java.util.Arrays.fill(ymmHiKnown, true);
            return true;
        }
        boolean touchesXmm = false, touchesYmm = false;
        for (int k = 0; k < ins.getOpCount(); k++) {
            if (ins.getOpKind(k) == OpKind.REGISTER) {
                int r = ins.getOpRegister(k);
                if (isXmm(r)) touchesXmm = true;
                else if (isYmm(r)) touchesYmm = true;
            }
        }
        if (!touchesXmm && !touchesYmm) return false;
        if (isVexAvxMnemonic(mn) || touchesYmm) {
            if (tryStepAvx(ins, nextPc, h)) return true;
        }
        if (!touchesXmm) return false;

        int d = ins.getOpCount() > 0 && ins.getOpKind(0) == OpKind.REGISTER ? xmmIndex(ins.getOpRegister(0)) : -1;
        int s = ins.getOpCount() > 1 && ins.getOpKind(1) == OpKind.REGISTER ? xmmIndex(ins.getOpRegister(1)) : -1;

        switch (mn) {
            // --- 128-bit moves (reg-reg, load, AND store!) ---
            case Mnemonic.MOVDQA, Mnemonic.MOVDQU, Mnemonic.MOVAPS, Mnemonic.MOVUPS,
                 Mnemonic.MOVAPD, Mnemonic.MOVUPD, Mnemonic.LDDQU -> {
                if (d >= 0 && s >= 0) {
                    lo[d] = lo[s]; hi[d] = hi[s]; known[d] = known[s];
                } else if (d >= 0 && ins.getOpKind(1) == OpKind.MEMORY) {
                    long[] mem = readMem128(ins, nextPc, h);
                    if (mem != null) { lo[d] = mem[0]; hi[d] = mem[1]; known[d] = true; }
                    else known[d] = false;
                } else if (s >= 0 && ins.getOpKind(0) == OpKind.MEMORY) {
                    writeMem128(ins, nextPc, h, s);
                }
                return true;
            }
            case Mnemonic.MOVQ, Mnemonic.MOVD -> {
                if (d >= 0) {
                    if (s >= 0) {
                        if (known[s]) { lo[d] = mn == Mnemonic.MOVD ? (lo[s] & 0xffffffffL) : lo[s]; hi[d] = 0; known[d] = true; }
                        else known[d] = false;
                    } else {
                        var src = h.readOp(ins, 1, nextPc);
                        if (src instanceof SymbolicDevirt.Const c) {
                            lo[d] = mn == Mnemonic.MOVD ? (c.val() & 0xffffffffL) : c.val();
                            hi[d] = 0;
                            known[d] = true;
                        } else known[d] = false;
                    }
                } else if (s >= 0) {
                    int b = mn == Mnemonic.MOVD ? 32 : 64;
                    if (known[s]) {
                        long v = mn == Mnemonic.MOVD ? (lo[s] & 0xffffffffL) : lo[s];
                        h.writeOp(ins, 0, new SymbolicDevirt.Const(v, b), nextPc);
                    } else {
                        h.writeOp(ins, 0, new SymbolicDevirt.Sym("xmm" + s + "_lo", b), nextPc);
                    }
                }
                return true;
            }
            case Mnemonic.MOVSS -> {
                if (d >= 0 && s >= 0) {
                    if (known[d] && known[s]) lo[d] = (lo[d] & 0xffffffff00000000L) | (lo[s] & 0xffffffffL);
                    else known[d] = false;
                } else if (d >= 0 && ins.getOpKind(1) == OpKind.MEMORY) {
                    var v = h.readOp(ins, 1, nextPc);
                    if (v instanceof SymbolicDevirt.Const c) { lo[d] = c.val() & 0xffffffffL; hi[d] = 0; known[d] = true; }
                    else known[d] = false;
                } else if (s >= 0 && ins.getOpKind(0) == OpKind.MEMORY) {
                    h.writeOp(ins, 0, known[s]
                        ? new SymbolicDevirt.Const(lo[s] & 0xffffffffL, 32)
                        : new SymbolicDevirt.Sym("xmm" + s + "_f32", 32), nextPc);
                }
                return true;
            }
            case Mnemonic.MOVSD -> {
                if (d >= 0 && s >= 0) {
                    if (known[d] && known[s]) lo[d] = lo[s];
                    else known[d] = false;
                } else if (d >= 0 && ins.getOpKind(1) == OpKind.MEMORY) {
                    var v = h.readOp(ins, 1, nextPc);
                    if (v instanceof SymbolicDevirt.Const c) { lo[d] = c.val(); hi[d] = 0; known[d] = true; }
                    else known[d] = false;
                } else if (s >= 0 && ins.getOpKind(0) == OpKind.MEMORY) {
                    h.writeOp(ins, 0, known[s]
                        ? new SymbolicDevirt.Const(lo[s], 64)
                        : new SymbolicDevirt.Sym("xmm" + s + "_f64", 64), nextPc);
                }
                return true;
            }
            case Mnemonic.MOVHLPS -> {
                if (d >= 0 && s >= 0) {
                    if (known[d] && known[s]) lo[d] = hi[s];
                    else known[d] = false;
                }
                return true;
            }
            case Mnemonic.MOVLHPS -> {
                if (d >= 0 && s >= 0) {
                    if (known[d] && known[s]) hi[d] = lo[s];
                    else known[d] = false;
                }
                return true;
            }

            // --- Bitwise ops with self-zeroing / absorbing-constant axioms ---
            case Mnemonic.PXOR, Mnemonic.XORPS, Mnemonic.XORPD -> {
                if (d >= 0) {
                    if (d == s) { lo[d] = 0; hi[d] = 0; known[d] = true; return true; }
                    long[] rhs = readSrc128(ins, 1, nextPc, h);
                    if (known[d] && rhs != null) { lo[d] ^= rhs[0]; hi[d] ^= rhs[1]; }
                    else known[d] = false;
                }
                return true;
            }
            case Mnemonic.PANDN, Mnemonic.ANDNPS, Mnemonic.ANDNPD -> {
                if (d >= 0) {
                    if (d == s) { lo[d] = 0; hi[d] = 0; known[d] = true; return true; }
                    long[] rhs = readSrc128(ins, 1, nextPc, h);
                    if ((rhs != null && rhs[0] == 0 && rhs[1] == 0) || (known[d] && lo[d] == -1L && hi[d] == -1L)) {
                        lo[d] = 0; hi[d] = 0; known[d] = true;
                    } else if (known[d] && rhs != null) {
                        lo[d] = (~lo[d]) & rhs[0]; hi[d] = (~hi[d]) & rhs[1];
                    } else known[d] = false;
                }
                return true;
            }
            case Mnemonic.PAND, Mnemonic.ANDPS, Mnemonic.ANDPD -> {
                if (d >= 0) {
                    long[] rhs = readSrc128(ins, 1, nextPc, h);
                    if ((rhs != null && rhs[0] == 0 && rhs[1] == 0) || (known[d] && lo[d] == 0 && hi[d] == 0)) {
                        lo[d] = 0; hi[d] = 0; known[d] = true;
                    } else if (known[d] && rhs != null) {
                        lo[d] &= rhs[0]; hi[d] &= rhs[1];
                    } else known[d] = false;
                }
                return true;
            }
            case Mnemonic.POR, Mnemonic.ORPS, Mnemonic.ORPD -> {
                if (d >= 0) {
                    long[] rhs = readSrc128(ins, 1, nextPc, h);
                    if ((rhs != null && rhs[0] == -1L && rhs[1] == -1L) || (known[d] && lo[d] == -1L && hi[d] == -1L)) {
                        lo[d] = -1L; hi[d] = -1L; known[d] = true;
                    } else if (known[d] && rhs != null) {
                        lo[d] |= rhs[0]; hi[d] |= rhs[1];
                    } else known[d] = false;
                }
                return true;
            }

            // --- Byte/Lane shifts ---
            case Mnemonic.PSRLDQ -> {
                if (d >= 0 && ins.getOpCount() >= 2) {
                    int cnt = (int) (ins.getImmediate(1) & 0xff);
                    if (cnt >= 16) { lo[d] = 0; hi[d] = 0; known[d] = true; }
                    else if (known[d]) {
                        if (cnt >= 8) { lo[d] = hi[d] >>> ((cnt - 8) * 8); hi[d] = 0; }
                        else if (cnt > 0) { lo[d] = (lo[d] >>> (cnt * 8)) | (hi[d] << ((8 - cnt) * 8)); hi[d] >>>= (cnt * 8); }
                    }
                }
                return true;
            }
            case Mnemonic.PSLLDQ -> {
                if (d >= 0 && ins.getOpCount() >= 2) {
                    int cnt = (int) (ins.getImmediate(1) & 0xff);
                    if (cnt >= 16) { lo[d] = 0; hi[d] = 0; known[d] = true; }
                    else if (known[d]) {
                        if (cnt >= 8) { hi[d] = lo[d] << ((cnt - 8) * 8); lo[d] = 0; }
                        else if (cnt > 0) { hi[d] = (hi[d] << (cnt * 8)) | (lo[d] >>> ((8 - cnt) * 8)); lo[d] <<= (cnt * 8); }
                    }
                }
                return true;
            }
            case Mnemonic.PSLLW, Mnemonic.PSLLD, Mnemonic.PSLLQ,
                 Mnemonic.PSRLW, Mnemonic.PSRLD, Mnemonic.PSRLQ,
                 Mnemonic.PSRAW, Mnemonic.PSRAD -> {
                if (d >= 0 && ins.getOpCount() >= 2) {
                    Long cnt = readShiftCount(ins, 1, nextPc, h);
                    if (cnt == null) { known[d] = false; return true; }
                    int laneBits = (mn == Mnemonic.PSLLW || mn == Mnemonic.PSRLW || mn == Mnemonic.PSRAW) ? 16
                        : (mn == Mnemonic.PSLLQ || mn == Mnemonic.PSRLQ ? 64 : 32);
                    boolean arith = (mn == Mnemonic.PSRAW || mn == Mnemonic.PSRAD);
                    if (!arith && Long.compareUnsigned(cnt, laneBits) >= 0) {
                        lo[d] = 0; hi[d] = 0; known[d] = true;
                        return true;
                    }
                    if (!known[d]) return true;
                    long[] r = evalLaneShift(mn, lo[d], hi[d], cnt);
                    lo[d] = r[0]; hi[d] = r[1];
                }
                return true;
            }

            // --- Compares with self-identity axioms ---
            case Mnemonic.PCMPEQB, Mnemonic.PCMPEQW, Mnemonic.PCMPEQD, Mnemonic.PCMPEQQ -> {
                if (d >= 0) {
                    if (d == s) { lo[d] = -1L; hi[d] = -1L; known[d] = true; return true; }
                    long[] rhs = readSrc128(ins, 1, nextPc, h);
                    if (known[d] && rhs != null) {
                        long[] r = evalBinaryLane(mn, lo[d], hi[d], rhs[0], rhs[1]);
                        lo[d] = r[0]; hi[d] = r[1];
                    } else known[d] = false;
                }
                return true;
            }
            case Mnemonic.PCMPGTB, Mnemonic.PCMPGTW, Mnemonic.PCMPGTD, Mnemonic.PCMPGTQ -> {
                if (d >= 0) {
                    if (d == s) { lo[d] = 0; hi[d] = 0; known[d] = true; return true; }
                    long[] rhs = readSrc128(ins, 1, nextPc, h);
                    if (known[d] && rhs != null) {
                        long[] r = evalBinaryLane(mn, lo[d], hi[d], rhs[0], rhs[1]);
                        lo[d] = r[0]; hi[d] = r[1];
                    } else known[d] = false;
                }
                return true;
            }
            case Mnemonic.PSUBB, Mnemonic.PSUBW, Mnemonic.PSUBD, Mnemonic.PSUBQ,
                 Mnemonic.PSUBSB, Mnemonic.PSUBSW, Mnemonic.PSUBUSB, Mnemonic.PSUBUSW -> {
                if (d >= 0) {
                    if (d == s) { lo[d] = 0; hi[d] = 0; known[d] = true; return true; }
                    long[] rhs = readSrc128(ins, 1, nextPc, h);
                    if (known[d] && rhs != null) {
                        long[] r = evalBinaryLane(mn, lo[d], hi[d], rhs[0], rhs[1]);
                        lo[d] = r[0]; hi[d] = r[1];
                    } else known[d] = false;
                }
                return true;
            }
            case Mnemonic.PMULDQ, Mnemonic.PMULUDQ, Mnemonic.PMULLD, Mnemonic.PMULLW,
                 Mnemonic.PMULHW, Mnemonic.PMULHUW, Mnemonic.PMADDWD -> {
                if (d >= 0) {
                    long[] rhs = readSrc128(ins, 1, nextPc, h);
                    if ((rhs != null && rhs[0] == 0 && rhs[1] == 0) || (known[d] && lo[d] == 0 && hi[d] == 0)) {
                        lo[d] = 0; hi[d] = 0; known[d] = true;
                        return true;
                    }
                    if (known[d] && rhs != null) {
                        long[] r = evalBinaryLane(mn, lo[d], hi[d], rhs[0], rhs[1]);
                        lo[d] = r[0]; hi[d] = r[1];
                    } else known[d] = false;
                }
                return true;
            }

            case Mnemonic.PSADBW -> {
                if (d >= 0) {
                    if (d == s) { lo[d] = 0; hi[d] = 0; known[d] = true; return true; }
                    long[] rhs = readSrc128(ins, 1, nextPc, h);
                    if (known[d] && rhs != null) {
                        long[] r = evalBinaryLane(mn, lo[d], hi[d], rhs[0], rhs[1]);
                        lo[d] = r[0]; hi[d] = r[1];
                    } else known[d] = false;
                }
                return true;
            }
            case Mnemonic.PSIGNB, Mnemonic.PSIGNW, Mnemonic.PSIGND -> {
                if (d >= 0) {
                    long[] rhs = readSrc128(ins, 1, nextPc, h);
                    if ((rhs != null && rhs[0] == 0 && rhs[1] == 0) || (known[d] && lo[d] == 0 && hi[d] == 0)) {
                        lo[d] = 0; hi[d] = 0; known[d] = true;
                        return true;
                    }
                    if (known[d] && rhs != null) {
                        long[] r = evalBinaryLane(mn, lo[d], hi[d], rhs[0], rhs[1]);
                        lo[d] = r[0]; hi[d] = r[1];
                    } else known[d] = false;
                }
                return true;
            }
            case Mnemonic.PMINUB, Mnemonic.PMINUW, Mnemonic.PMINUD -> {
                if (d >= 0) {
                    long[] rhs = readSrc128(ins, 1, nextPc, h);
                    if ((rhs != null && rhs[0] == 0 && rhs[1] == 0) || (known[d] && lo[d] == 0 && hi[d] == 0)) {
                        lo[d] = 0; hi[d] = 0; known[d] = true;
                        return true;
                    }
                    if (known[d] && rhs != null) {
                        long[] r = evalBinaryLane(mn, lo[d], hi[d], rhs[0], rhs[1]);
                        lo[d] = r[0]; hi[d] = r[1];
                    } else known[d] = false;
                }
                return true;
            }
            case Mnemonic.PMAXUB, Mnemonic.PMAXUW, Mnemonic.PMAXUD -> {
                if (d >= 0) {
                    long[] rhs = readSrc128(ins, 1, nextPc, h);
                    if ((rhs != null && rhs[0] == -1L && rhs[1] == -1L) || (known[d] && lo[d] == -1L && hi[d] == -1L)) {
                        lo[d] = -1L; hi[d] = -1L; known[d] = true;
                        return true;
                    }
                    if (known[d] && rhs != null) {
                        long[] r = evalBinaryLane(mn, lo[d], hi[d], rhs[0], rhs[1]);
                        lo[d] = r[0]; hi[d] = r[1];
                    } else known[d] = false;
                }
                return true;
            }
            // --- All other 2-operand binary lane ops ---
            case Mnemonic.PADDB, Mnemonic.PADDW, Mnemonic.PADDD, Mnemonic.PADDQ,
                 Mnemonic.PADDSB, Mnemonic.PADDSW, Mnemonic.PADDUSB, Mnemonic.PADDUSW,
                 Mnemonic.PMINSB, Mnemonic.PMINSW, Mnemonic.PMINSD,
                 Mnemonic.PMAXSB, Mnemonic.PMAXSW, Mnemonic.PMAXSD,
                 Mnemonic.PAVGB, Mnemonic.PAVGW,
                 Mnemonic.PACKSSWB, Mnemonic.PACKUSWB, Mnemonic.PACKSSDW, Mnemonic.PACKUSDW,
                 Mnemonic.PUNPCKLBW, Mnemonic.PUNPCKHBW, Mnemonic.PUNPCKLWD, Mnemonic.PUNPCKHWD,
                 Mnemonic.PUNPCKLDQ, Mnemonic.PUNPCKHDQ, Mnemonic.PUNPCKLQDQ, Mnemonic.PUNPCKHQDQ,
                 Mnemonic.PSHUFB -> {
                if (d >= 0) {
                    long[] rhs = readSrc128(ins, 1, nextPc, h);
                    if (known[d] && rhs != null) {
                        long[] r = evalBinaryLane(mn, lo[d], hi[d], rhs[0], rhs[1]);
                        lo[d] = r[0]; hi[d] = r[1];
                    } else known[d] = false;
                }
                return true;
            }

            // --- Unary / extending / horizontal ops (dst depends ONLY on src!) ---
            case Mnemonic.PHMINPOSUW -> {
                if (d >= 0) {
                    long[] rhs = readSrc128(ins, 1, nextPc, h);
                    if (rhs != null) {
                        int minVal = 0x10000, minIdx = 0;
                        for (int lane = 0; lane < 8; lane++) {
                            int w = (int) ((lane < 4 ? (rhs[0] >>> (lane * 16)) : (rhs[1] >>> ((lane - 4) * 16))) & 0xffffL);
                            if (w < minVal) { minVal = w; minIdx = lane; }
                        }
                        lo[d] = (minVal & 0xffffL) | ((long) minIdx << 16);
                        hi[d] = 0;
                        known[d] = true;
                    } else known[d] = false;
                }
                return true;
            }
            case Mnemonic.PABSB, Mnemonic.PABSW, Mnemonic.PABSD -> {
                if (d >= 0) {
                    long[] rhs = readSrc128(ins, 1, nextPc, h);
                    if (rhs != null) {
                        long[] r = evalAbs(mn, rhs[0], rhs[1]);
                        lo[d] = r[0]; hi[d] = r[1]; known[d] = true;
                    } else known[d] = false;
                }
                return true;
            }
            case Mnemonic.PMOVSXBW, Mnemonic.PMOVSXBD, Mnemonic.PMOVSXBQ,
                 Mnemonic.PMOVSXWD, Mnemonic.PMOVSXWQ, Mnemonic.PMOVSXDQ,
                 Mnemonic.PMOVZXBW, Mnemonic.PMOVZXBD, Mnemonic.PMOVZXBQ,
                 Mnemonic.PMOVZXWD, Mnemonic.PMOVZXWQ, Mnemonic.PMOVZXDQ -> {
                if (d >= 0) {
                    long[] rhs = readExtendSrc(mn, ins, 1, nextPc, h);
                    if (rhs != null) {
                        long[] r = evalExtend(mn, rhs[0]);
                        lo[d] = r[0]; hi[d] = r[1]; known[d] = true;
                    } else known[d] = false;
                }
                return true;
            }

            // --- 3-operand imm8 ops (shuffles, blends, align, mpsadbw) ---
            case Mnemonic.PSHUFD, Mnemonic.PSHUFLW, Mnemonic.PSHUFHW -> {
                if (d >= 0 && ins.getOpCount() >= 3) {
                    long[] rhs = readSrc128(ins, 1, nextPc, h);
                    if (rhs != null) {
                        int imm = (int) (ins.getImmediate(2) & 0xff);
                        long[] r = evalShuffle(mn, rhs[0], rhs[1], imm);
                        lo[d] = r[0]; hi[d] = r[1]; known[d] = true;
                    } else known[d] = false;
                }
                return true;
            }
            case Mnemonic.PBLENDW, Mnemonic.BLENDPS, Mnemonic.BLENDPD,
                 Mnemonic.SHUFPS, Mnemonic.SHUFPD, Mnemonic.PALIGNR, Mnemonic.MPSADBW -> {
                if (d >= 0 && ins.getOpCount() >= 3) {
                    long[] rhs = readSrc128(ins, 1, nextPc, h);
                    if (known[d] && rhs != null) {
                        int imm = (int) (ins.getImmediate(2) & 0xff);
                        long[] r = evalTernaryImm(mn, lo[d], hi[d], rhs[0], rhs[1], imm);
                        lo[d] = r[0]; hi[d] = r[1];
                    } else known[d] = false;
                }
                return true;
            }

            // --- Insert / Extract / Masks / Test ---
            case Mnemonic.PINSRB, Mnemonic.PINSRW, Mnemonic.PINSRD, Mnemonic.PINSRQ -> {
                if (d >= 0 && ins.getOpCount() >= 3) {
                    var val = h.readOp(ins, 1, nextPc);
                    if (known[d] && val instanceof SymbolicDevirt.Const c) {
                        int imm = (int) (ins.getImmediate(2) & 0xff);
                        byte[] buf = toBytes16(lo[d], hi[d]);
                        var bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN);
                        switch (mn) {
                            case Mnemonic.PINSRB -> buf[imm & 15] = (byte) c.val();
                            case Mnemonic.PINSRW -> bb.putShort((imm & 7) * 2, (short) c.val());
                            case Mnemonic.PINSRD -> bb.putInt((imm & 3) * 4, (int) c.val());
                            case Mnemonic.PINSRQ -> bb.putLong((imm & 1) * 8, c.val());
                            default -> {}
                        }
                        lo[d] = bb.getLong(0); hi[d] = bb.getLong(8);
                    } else known[d] = false;
                }
                return true;
            }
            case Mnemonic.PEXTRB, Mnemonic.PEXTRW, Mnemonic.PEXTRD, Mnemonic.PEXTRQ -> {
                if (s >= 0 && ins.getOpCount() >= 3) {
                    int b = h.opBits(ins, 0);
                    if (known[s]) {
                        int lane = (int) (ins.getImmediate(2) & 0xff);
                        long v = switch (mn) {
                            case Mnemonic.PEXTRQ -> (lane & 1) == 0 ? lo[s] : hi[s];
                            case Mnemonic.PEXTRD -> (((lane & 2) == 0 ? lo[s] : hi[s]) >>> ((lane & 1) * 32)) & 0xffffffffL;
                            case Mnemonic.PEXTRW -> (((lane & 4) == 0 ? lo[s] : hi[s]) >>> ((lane & 3) * 16)) & 0xffffL;
                            default -> (((lane & 8) == 0 ? lo[s] : hi[s]) >>> ((lane & 7) * 8)) & 0xffL;
                        };
                        h.writeOp(ins, 0, new SymbolicDevirt.Const(v, b), nextPc);
                    } else {
                        h.writeOp(ins, 0, new SymbolicDevirt.Sym("pextr", b), nextPc);
                    }
                }
                return true;
            }
            case Mnemonic.PMOVMSKB -> {
                int b = h.opBits(ins, 0);
                if (s >= 0 && known[s]) {
                    int m = 0;
                    for (int i = 0; i < 8; i++) if (((lo[s] >>> (i * 8 + 7)) & 1L) != 0) m |= (1 << i);
                    for (int i = 0; i < 8; i++) if (((hi[s] >>> (i * 8 + 7)) & 1L) != 0) m |= (1 << (i + 8));
                    h.writeOp(ins, 0, new SymbolicDevirt.Const(m, b), nextPc);
                } else h.writeOp(ins, 0, new SymbolicDevirt.Sym("pmovmskb", b), nextPc);
                return true;
            }
            case Mnemonic.MOVMSKPS -> {
                int b = h.opBits(ins, 0);
                if (s >= 0 && known[s]) {
                    int m = (((int) lo[s] < 0) ? 1 : 0) | (((int) (lo[s] >>> 32) < 0) ? 2 : 0)
                        | (((int) hi[s] < 0) ? 4 : 0) | (((int) (hi[s] >>> 32) < 0) ? 8 : 0);
                    h.writeOp(ins, 0, new SymbolicDevirt.Const(m, b), nextPc);
                } else h.writeOp(ins, 0, new SymbolicDevirt.Sym("movmskps", b), nextPc);
                return true;
            }
            case Mnemonic.MOVMSKPD -> {
                int b = h.opBits(ins, 0);
                if (s >= 0 && known[s]) {
                    int m = ((lo[s] < 0) ? 1 : 0) | ((hi[s] < 0) ? 2 : 0);
                    h.writeOp(ins, 0, new SymbolicDevirt.Const(m, b), nextPc);
                } else h.writeOp(ins, 0, new SymbolicDevirt.Sym("movmskpd", b), nextPc);
                return true;
            }
            case Mnemonic.PTEST -> {
                long[] rhs = readSrc128(ins, 1, nextPc, h);
                if (d >= 0 && known[d] && rhs != null) {
                    boolean zf = ((lo[d] & rhs[0]) | (hi[d] & rhs[1])) == 0;
                    boolean cf = (((~lo[d]) & rhs[0]) | ((~hi[d]) & rhs[1])) == 0;
                    h.setPtestFlags(zf, cf);
                } else if (rhs != null && rhs[0] == 0 && rhs[1] == 0) {
                    h.setPtestFlags(true, true);
                } else {
                    h.clearFlags();
                }
                return true;
            }
            default -> {
                if (d >= 0) known[d] = false;
                return true;
            }
        }
    }

    private long[] readSrc128(Instruction ins, int opIdx, long nextPc, Host h) {
        if (ins.getOpKind(opIdx) == OpKind.REGISTER) {
            int r = xmmIndex(ins.getOpRegister(opIdx));
            if (r >= 0 && known[r]) return new long[]{lo[r], hi[r]};
            return null;
        }
        if (ins.getOpKind(opIdx) == OpKind.MEMORY) return readMem128(ins, nextPc, h);
        return null;
    }

    private long[] readMem128(Instruction ins, long nextPc, Host h) {
        var addr = h.evalMemAddr(ins, nextPc);
        if (!(addr instanceof SymbolicDevirt.Const c)) return null;
        var l = h.readMem(c.val(), 8);
        var u = h.readMem(c.val() + 8, 8);
        if (l instanceof SymbolicDevirt.Const cl && u instanceof SymbolicDevirt.Const cu) {
            return new long[]{cl.val(), cu.val()};
        }
        return null;
    }

    private void writeMem128(Instruction ins, long nextPc, Host h, int s) {
        var addr = h.evalMemAddr(ins, nextPc);
        if (!(addr instanceof SymbolicDevirt.Const c)) return;
        if (known[s]) {
            h.writeMem(c.val(), new SymbolicDevirt.Const(lo[s], 64), 8);
            h.writeMem(c.val() + 8, new SymbolicDevirt.Const(hi[s], 64), 8);
        } else {
            h.writeMem(c.val(), new SymbolicDevirt.Sym("xmm" + s + "_lo", 64), 8);
            h.writeMem(c.val() + 8, new SymbolicDevirt.Sym("xmm" + s + "_hi", 64), 8);
        }
    }

    private Long readShiftCount(Instruction ins, int opIdx, long nextPc, Host h) {
        int kind = ins.getOpKind(opIdx);
        if (kind == OpKind.REGISTER) {
            int r = xmmIndex(ins.getOpRegister(opIdx));
            return (r >= 0 && known[r]) ? lo[r] : null;
        }
        if (kind == OpKind.MEMORY) {
            var addr = h.evalMemAddr(ins, nextPc);
            if (addr instanceof SymbolicDevirt.Const c && h.readMem(c.val(), 8) instanceof SymbolicDevirt.Const v) return v.val();
            return null;
        }
        return ins.getImmediate(opIdx) & 0xffL;
    }

    private long[] readExtendSrc(int mn, Instruction ins, int opIdx, long nextPc, Host h) {
        if (ins.getOpKind(opIdx) == OpKind.REGISTER) {
            int r = xmmIndex(ins.getOpRegister(opIdx));
            return (r >= 0 && known[r]) ? new long[]{lo[r], hi[r]} : null;
        }
        if (ins.getOpKind(opIdx) == OpKind.MEMORY) {
            int bytes = switch (mn) {
                case Mnemonic.PMOVSXBQ, Mnemonic.PMOVZXBQ -> 2;
                case Mnemonic.PMOVSXBD, Mnemonic.PMOVZXBD, Mnemonic.PMOVSXWQ, Mnemonic.PMOVZXWQ -> 4;
                default -> 8;
            };
            var addr = h.evalMemAddr(ins, nextPc);
            if (addr instanceof SymbolicDevirt.Const c && h.readMem(c.val(), bytes) instanceof SymbolicDevirt.Const v) {
                return new long[]{v.val(), 0L};
            }
        }
        return null;
    }

    private static long[] evalLaneShift(int mn, long dLo, long dHi, long rawCnt) {
        if (mn == Mnemonic.PSLLQ) {
            int c = (int) rawCnt;
            return new long[]{dLo << c, dHi << c};
        }
        if (mn == Mnemonic.PSRLQ) {
            int c = (int) rawCnt;
            return new long[]{dLo >>> c, dHi >>> c};
        }
        byte[] a = toBytes16(dLo, dHi), r = new byte[16];
        var ab = ByteBuffer.wrap(a).order(ByteOrder.LITTLE_ENDIAN);
        var rb = ByteBuffer.wrap(r).order(ByteOrder.LITTLE_ENDIAN);
        switch (mn) {
            case Mnemonic.PSLLW -> { int c = (int) rawCnt; for (int i = 0; i < 8; i++) rb.putShort(i * 2, (short) (ab.getShort(i * 2) << c)); }
            case Mnemonic.PSRLW -> { int c = (int) rawCnt; for (int i = 0; i < 8; i++) rb.putShort(i * 2, (short) (Short.toUnsignedInt(ab.getShort(i * 2)) >>> c)); }
            case Mnemonic.PSRAW -> { int c = (int) Math.min(Long.compareUnsigned(rawCnt, 15) > 0 ? 15 : rawCnt, 15); for (int i = 0; i < 8; i++) rb.putShort(i * 2, (short) (ab.getShort(i * 2) >> c)); }
            case Mnemonic.PSLLD -> { int c = (int) rawCnt; for (int i = 0; i < 4; i++) rb.putInt(i * 4, ab.getInt(i * 4) << c); }
            case Mnemonic.PSRLD -> { int c = (int) rawCnt; for (int i = 0; i < 4; i++) rb.putInt(i * 4, ab.getInt(i * 4) >>> c); }
            case Mnemonic.PSRAD -> { int c = (int) Math.min(Long.compareUnsigned(rawCnt, 31) > 0 ? 31 : rawCnt, 31); for (int i = 0; i < 4; i++) rb.putInt(i * 4, ab.getInt(i * 4) >> c); }
            default -> {}
        }
        return new long[]{rb.getLong(0), rb.getLong(8)};
    }

    private static long[] evalBinaryLane(int mn, long dLo, long dHi, long sLo, long sHi) {
        switch (mn) {
            case Mnemonic.PXOR -> { return new long[]{dLo ^ sLo, dHi ^ sHi}; }
            case Mnemonic.PAND -> { return new long[]{dLo & sLo, dHi & sHi}; }
            case Mnemonic.PANDN -> { return new long[]{(~dLo) & sLo, (~dHi) & sHi}; }
            case Mnemonic.POR -> { return new long[]{dLo | sLo, dHi | sHi}; }
            case Mnemonic.PADDQ -> { return new long[]{dLo + sLo, dHi + sHi}; }
            case Mnemonic.PSUBQ -> { return new long[]{dLo - sLo, dHi - sHi}; }
            case Mnemonic.PCMPEQQ -> { return new long[]{dLo == sLo ? -1L : 0L, dHi == sHi ? -1L : 0L}; }
            case Mnemonic.PCMPGTQ -> { return new long[]{dLo > sLo ? -1L : 0L, dHi > sHi ? -1L : 0L}; }
            case Mnemonic.PUNPCKLQDQ -> { return new long[]{dLo, sLo}; }
            case Mnemonic.PUNPCKHQDQ -> { return new long[]{dHi, sHi}; }
            case Mnemonic.PMULDQ -> { return new long[]{(long) (int) dLo * (long) (int) sLo, (long) (int) dHi * (long) (int) sHi}; }
            case Mnemonic.PMULUDQ -> { return new long[]{(dLo & 0xffffffffL) * (sLo & 0xffffffffL), (dHi & 0xffffffffL) * (sHi & 0xffffffffL)}; }
            default -> {}
        }
        byte[] a = toBytes16(dLo, dHi), b = toBytes16(sLo, sHi), r = new byte[16];
        var ab = ByteBuffer.wrap(a).order(ByteOrder.LITTLE_ENDIAN);
        var bb = ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN);
        var rb = ByteBuffer.wrap(r).order(ByteOrder.LITTLE_ENDIAN);
        switch (mn) {
            // Byte lanes
            case Mnemonic.PCMPEQB -> { for (int i = 0; i < 16; i++) r[i] = (byte) (a[i] == b[i] ? 0xff : 0); }
            case Mnemonic.PCMPGTB -> { for (int i = 0; i < 16; i++) r[i] = (byte) (a[i] > b[i] ? 0xff : 0); }
            case Mnemonic.PADDB   -> { for (int i = 0; i < 16; i++) r[i] = (byte) (a[i] + b[i]); }
            case Mnemonic.PSUBB   -> { for (int i = 0; i < 16; i++) r[i] = (byte) (a[i] - b[i]); }
            case Mnemonic.PADDSB  -> { for (int i = 0; i < 16; i++) r[i] = clampI8(a[i] + b[i]); }
            case Mnemonic.PSUBSB  -> { for (int i = 0; i < 16; i++) r[i] = clampI8(a[i] - b[i]); }
            case Mnemonic.PADDUSB -> { for (int i = 0; i < 16; i++) r[i] = clampU8((a[i] & 0xff) + (b[i] & 0xff)); }
            case Mnemonic.PSUBUSB -> { for (int i = 0; i < 16; i++) r[i] = clampU8((a[i] & 0xff) - (b[i] & 0xff)); }
            case Mnemonic.PMINSB  -> { for (int i = 0; i < 16; i++) r[i] = (byte) Math.min(a[i], b[i]); }
            case Mnemonic.PMAXSB  -> { for (int i = 0; i < 16; i++) r[i] = (byte) Math.max(a[i], b[i]); }
            case Mnemonic.PMINUB  -> { for (int i = 0; i < 16; i++) r[i] = (byte) Math.min(a[i] & 0xff, b[i] & 0xff); }
            case Mnemonic.PMAXUB  -> { for (int i = 0; i < 16; i++) r[i] = (byte) Math.max(a[i] & 0xff, b[i] & 0xff); }
            case Mnemonic.PAVGB   -> { for (int i = 0; i < 16; i++) r[i] = (byte) (((a[i] & 0xff) + (b[i] & 0xff) + 1) >>> 1); }
            case Mnemonic.PSIGNB  -> { for (int i = 0; i < 16; i++) r[i] = b[i] < 0 ? (byte) -a[i] : (b[i] == 0 ? 0 : a[i]); }
            case Mnemonic.PSHUFB  -> { for (int i = 0; i < 16; i++) r[i] = (b[i] & 0x80) != 0 ? 0 : a[b[i] & 15]; }
            case Mnemonic.PUNPCKLBW -> { for (int i = 0; i < 8; i++) { r[2 * i] = a[i]; r[2 * i + 1] = b[i]; } }
            case Mnemonic.PUNPCKHBW -> { for (int i = 0; i < 8; i++) { r[2 * i] = a[8 + i]; r[2 * i + 1] = b[8 + i]; } }
            case Mnemonic.PSADBW -> {
                int s0 = 0, s1 = 0;
                for (int i = 0; i < 8; i++) s0 += Math.abs((a[i] & 0xff) - (b[i] & 0xff));
                for (int i = 8; i < 16; i++) s1 += Math.abs((a[i] & 0xff) - (b[i] & 0xff));
                return new long[]{s0 & 0xffffL, s1 & 0xffffL};
            }
            // Word lanes
            case Mnemonic.PCMPEQW -> { for (int i = 0; i < 8; i++) rb.putShort(i * 2, (short) (ab.getShort(i * 2) == bb.getShort(i * 2) ? -1 : 0)); }
            case Mnemonic.PCMPGTW -> { for (int i = 0; i < 8; i++) rb.putShort(i * 2, (short) (ab.getShort(i * 2) > bb.getShort(i * 2) ? -1 : 0)); }
            case Mnemonic.PADDW   -> { for (int i = 0; i < 8; i++) rb.putShort(i * 2, (short) (ab.getShort(i * 2) + bb.getShort(i * 2))); }
            case Mnemonic.PSUBW   -> { for (int i = 0; i < 8; i++) rb.putShort(i * 2, (short) (ab.getShort(i * 2) - bb.getShort(i * 2))); }
            case Mnemonic.PADDSW  -> { for (int i = 0; i < 8; i++) rb.putShort(i * 2, clampI16(ab.getShort(i * 2) + bb.getShort(i * 2))); }
            case Mnemonic.PSUBSW  -> { for (int i = 0; i < 8; i++) rb.putShort(i * 2, clampI16(ab.getShort(i * 2) - bb.getShort(i * 2))); }
            case Mnemonic.PADDUSW -> { for (int i = 0; i < 8; i++) rb.putShort(i * 2, clampU16(Short.toUnsignedInt(ab.getShort(i * 2)) + Short.toUnsignedInt(bb.getShort(i * 2)))); }
            case Mnemonic.PSUBUSW -> { for (int i = 0; i < 8; i++) rb.putShort(i * 2, clampU16(Short.toUnsignedInt(ab.getShort(i * 2)) - Short.toUnsignedInt(bb.getShort(i * 2)))); }
            case Mnemonic.PMINSW  -> { for (int i = 0; i < 8; i++) rb.putShort(i * 2, (short) Math.min(ab.getShort(i * 2), bb.getShort(i * 2))); }
            case Mnemonic.PMAXSW  -> { for (int i = 0; i < 8; i++) rb.putShort(i * 2, (short) Math.max(ab.getShort(i * 2), bb.getShort(i * 2))); }
            case Mnemonic.PMINUW  -> { for (int i = 0; i < 8; i++) rb.putShort(i * 2, (short) Math.min(Short.toUnsignedInt(ab.getShort(i * 2)), Short.toUnsignedInt(bb.getShort(i * 2)))); }
            case Mnemonic.PMAXUW  -> { for (int i = 0; i < 8; i++) rb.putShort(i * 2, (short) Math.max(Short.toUnsignedInt(ab.getShort(i * 2)), Short.toUnsignedInt(bb.getShort(i * 2)))); }
            case Mnemonic.PAVGW   -> { for (int i = 0; i < 8; i++) rb.putShort(i * 2, (short) ((Short.toUnsignedInt(ab.getShort(i * 2)) + Short.toUnsignedInt(bb.getShort(i * 2)) + 1) >>> 1)); }
            case Mnemonic.PSIGNW  -> { for (int i = 0; i < 8; i++) { short x = ab.getShort(i * 2), y = bb.getShort(i * 2); rb.putShort(i * 2, y < 0 ? (short) -x : (y == 0 ? 0 : x)); } }
            case Mnemonic.PMULLW  -> { for (int i = 0; i < 8; i++) rb.putShort(i * 2, (short) (ab.getShort(i * 2) * bb.getShort(i * 2))); }
            case Mnemonic.PMULHW  -> { for (int i = 0; i < 8; i++) rb.putShort(i * 2, (short) ((ab.getShort(i * 2) * bb.getShort(i * 2)) >> 16)); }
            case Mnemonic.PMULHUW -> { for (int i = 0; i < 8; i++) rb.putShort(i * 2, (short) ((Short.toUnsignedInt(ab.getShort(i * 2)) * Short.toUnsignedInt(bb.getShort(i * 2))) >>> 16)); }
            case Mnemonic.PMADDWD -> { for (int i = 0; i < 4; i++) rb.putInt(i * 4, ab.getShort(i * 4) * bb.getShort(i * 4) + ab.getShort(i * 4 + 2) * bb.getShort(i * 4 + 2)); }
            case Mnemonic.PACKSSWB -> { for (int i = 0; i < 8; i++) { r[i] = clampI8(ab.getShort(i * 2)); r[8 + i] = clampI8(bb.getShort(i * 2)); } }
            case Mnemonic.PACKUSWB -> { for (int i = 0; i < 8; i++) { r[i] = clampU8(ab.getShort(i * 2)); r[8 + i] = clampU8(bb.getShort(i * 2)); } }
            case Mnemonic.PUNPCKLWD -> { for (int i = 0; i < 4; i++) { rb.putShort(i * 4, ab.getShort(i * 2)); rb.putShort(i * 4 + 2, bb.getShort(i * 2)); } }
            case Mnemonic.PUNPCKHWD -> { for (int i = 0; i < 4; i++) { rb.putShort(i * 4, ab.getShort(8 + i * 2)); rb.putShort(i * 4 + 2, bb.getShort(8 + i * 2)); } }
            // Dword lanes
            case Mnemonic.PCMPEQD -> { for (int i = 0; i < 4; i++) rb.putInt(i * 4, ab.getInt(i * 4) == bb.getInt(i * 4) ? -1 : 0); }
            case Mnemonic.PCMPGTD -> { for (int i = 0; i < 4; i++) rb.putInt(i * 4, ab.getInt(i * 4) > bb.getInt(i * 4) ? -1 : 0); }
            case Mnemonic.PADDD   -> { for (int i = 0; i < 4; i++) rb.putInt(i * 4, ab.getInt(i * 4) + bb.getInt(i * 4)); }
            case Mnemonic.PSUBD   -> { for (int i = 0; i < 4; i++) rb.putInt(i * 4, ab.getInt(i * 4) - bb.getInt(i * 4)); }
            case Mnemonic.PMINSD  -> { for (int i = 0; i < 4; i++) rb.putInt(i * 4, Math.min(ab.getInt(i * 4), bb.getInt(i * 4))); }
            case Mnemonic.PMAXSD  -> { for (int i = 0; i < 4; i++) rb.putInt(i * 4, Math.max(ab.getInt(i * 4), bb.getInt(i * 4))); }
            case Mnemonic.PMINUD  -> { for (int i = 0; i < 4; i++) { int x = ab.getInt(i * 4), y = bb.getInt(i * 4); rb.putInt(i * 4, Integer.compareUnsigned(x, y) <= 0 ? x : y); } }
            case Mnemonic.PMAXUD  -> { for (int i = 0; i < 4; i++) { int x = ab.getInt(i * 4), y = bb.getInt(i * 4); rb.putInt(i * 4, Integer.compareUnsigned(x, y) >= 0 ? x : y); } }
            case Mnemonic.PMULLD  -> { for (int i = 0; i < 4; i++) rb.putInt(i * 4, ab.getInt(i * 4) * bb.getInt(i * 4)); }
            case Mnemonic.PSIGND  -> { for (int i = 0; i < 4; i++) { int x = ab.getInt(i * 4), y = bb.getInt(i * 4); rb.putInt(i * 4, y < 0 ? -x : (y == 0 ? 0 : x)); } }
            case Mnemonic.PACKSSDW -> { for (int i = 0; i < 4; i++) { rb.putShort(i * 2, clampI16(ab.getInt(i * 4))); rb.putShort(8 + i * 2, clampI16(bb.getInt(i * 4))); } }
            case Mnemonic.PACKUSDW -> { for (int i = 0; i < 4; i++) { rb.putShort(i * 2, clampU16(ab.getInt(i * 4))); rb.putShort(8 + i * 2, clampU16(bb.getInt(i * 4))); } }
            case Mnemonic.PUNPCKLDQ -> { for (int i = 0; i < 2; i++) { rb.putInt(i * 8, ab.getInt(i * 4)); rb.putInt(i * 8 + 4, bb.getInt(i * 4)); } }
            case Mnemonic.PUNPCKHDQ -> { for (int i = 0; i < 2; i++) { rb.putInt(i * 8, ab.getInt(8 + i * 4)); rb.putInt(i * 8 + 4, bb.getInt(8 + i * 4)); } }
            default -> {}
        }
        return new long[]{rb.getLong(0), rb.getLong(8)};
    }

    private static long[] evalAbs(int mn, long sLo, long sHi) {
        byte[] a = toBytes16(sLo, sHi), r = new byte[16];
        var ab = ByteBuffer.wrap(a).order(ByteOrder.LITTLE_ENDIAN);
        var rb = ByteBuffer.wrap(r).order(ByteOrder.LITTLE_ENDIAN);
        switch (mn) {
            case Mnemonic.PABSB -> { for (int i = 0; i < 16; i++) r[i] = (byte) (a[i] < 0 ? -a[i] : a[i]); }
            case Mnemonic.PABSW -> { for (int i = 0; i < 8; i++) { short x = ab.getShort(i * 2); rb.putShort(i * 2, (short) (x < 0 ? -x : x)); } }
            case Mnemonic.PABSD -> { for (int i = 0; i < 4; i++) { int x = ab.getInt(i * 4); rb.putInt(i * 4, x < 0 ? -x : x); } }
            default -> {}
        }
        return new long[]{rb.getLong(0), rb.getLong(8)};
    }

    private static long[] evalExtend(int mn, long srcLo) {
        byte[] s = toBytes16(srcLo, 0L), r = new byte[16];
        var sb = ByteBuffer.wrap(s).order(ByteOrder.LITTLE_ENDIAN);
        var rb = ByteBuffer.wrap(r).order(ByteOrder.LITTLE_ENDIAN);
        switch (mn) {
            case Mnemonic.PMOVSXBW -> { for (int i = 0; i < 8; i++) rb.putShort(i * 2, s[i]); }
            case Mnemonic.PMOVZXBW -> { for (int i = 0; i < 8; i++) rb.putShort(i * 2, (short) (s[i] & 0xff)); }
            case Mnemonic.PMOVSXBD -> { for (int i = 0; i < 4; i++) rb.putInt(i * 4, s[i]); }
            case Mnemonic.PMOVZXBD -> { for (int i = 0; i < 4; i++) rb.putInt(i * 4, s[i] & 0xff); }
            case Mnemonic.PMOVSXBQ -> { for (int i = 0; i < 2; i++) rb.putLong(i * 8, s[i]); }
            case Mnemonic.PMOVZXBQ -> { for (int i = 0; i < 2; i++) rb.putLong(i * 8, s[i] & 0xffL); }
            case Mnemonic.PMOVSXWD -> { for (int i = 0; i < 4; i++) rb.putInt(i * 4, sb.getShort(i * 2)); }
            case Mnemonic.PMOVZXWD -> { for (int i = 0; i < 4; i++) rb.putInt(i * 4, Short.toUnsignedInt(sb.getShort(i * 2))); }
            case Mnemonic.PMOVSXWQ -> { for (int i = 0; i < 2; i++) rb.putLong(i * 8, sb.getShort(i * 2)); }
            case Mnemonic.PMOVZXWQ -> { for (int i = 0; i < 2; i++) rb.putLong(i * 8, Short.toUnsignedLong(sb.getShort(i * 2))); }
            case Mnemonic.PMOVSXDQ -> { for (int i = 0; i < 2; i++) rb.putLong(i * 8, sb.getInt(i * 4)); }
            case Mnemonic.PMOVZXDQ -> { for (int i = 0; i < 2; i++) rb.putLong(i * 8, Integer.toUnsignedLong(sb.getInt(i * 4))); }
            default -> {}
        }
        return new long[]{rb.getLong(0), rb.getLong(8)};
    }

    private static long[] evalShuffle(int mn, long sLo, long sHi, int imm) {
        byte[] src = toBytes16(sLo, sHi), dst = src.clone();
        var sb = ByteBuffer.wrap(src).order(ByteOrder.LITTLE_ENDIAN);
        var db = ByteBuffer.wrap(dst).order(ByteOrder.LITTLE_ENDIAN);
        if (mn == Mnemonic.PSHUFD) {
            for (int i = 0; i < 4; i++) db.putInt(i * 4, sb.getInt(((imm >>> (i * 2)) & 3) * 4));
        } else if (mn == Mnemonic.PSHUFLW) {
            for (int i = 0; i < 4; i++) db.putShort(i * 2, sb.getShort(((imm >>> (i * 2)) & 3) * 2));
        } else if (mn == Mnemonic.PSHUFHW) {
            for (int i = 0; i < 4; i++) db.putShort(8 + i * 2, sb.getShort(8 + ((imm >>> (i * 2)) & 3) * 2));
        }
        return new long[]{db.getLong(0), db.getLong(8)};
    }

    private static long[] evalTernaryImm(int mn, long dLo, long dHi, long sLo, long sHi, int imm) {
        if (mn == Mnemonic.BLENDPD) {
            return new long[]{((imm & 1) != 0 ? sLo : dLo), ((imm & 2) != 0 ? sHi : dHi)};
        }
        if (mn == Mnemonic.SHUFPD) {
            return new long[]{((imm & 1) == 0 ? dLo : dHi), ((imm & 2) == 0 ? sLo : sHi)};
        }
        byte[] a = toBytes16(dLo, dHi), b = toBytes16(sLo, sHi), r = new byte[16];
        var ab = ByteBuffer.wrap(a).order(ByteOrder.LITTLE_ENDIAN);
        var bb = ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN);
        var rb = ByteBuffer.wrap(r).order(ByteOrder.LITTLE_ENDIAN);
        switch (mn) {
            case Mnemonic.PBLENDW -> {
                for (int i = 0; i < 8; i++) rb.putShort(i * 2, ((imm >>> i) & 1) != 0 ? bb.getShort(i * 2) : ab.getShort(i * 2));
            }
            case Mnemonic.BLENDPS -> {
                for (int i = 0; i < 4; i++) rb.putInt(i * 4, ((imm >>> i) & 1) != 0 ? bb.getInt(i * 4) : ab.getInt(i * 4));
            }
            case Mnemonic.SHUFPS -> {
                rb.putInt(0, ab.getInt((imm & 3) * 4));
                rb.putInt(4, ab.getInt(((imm >>> 2) & 3) * 4));
                rb.putInt(8, bb.getInt(((imm >>> 4) & 3) * 4));
                rb.putInt(12, bb.getInt(((imm >>> 6) & 3) * 4));
            }
            case Mnemonic.PALIGNR -> {
                byte[] cat = new byte[32];
                System.arraycopy(b, 0, cat, 0, 16);
                System.arraycopy(a, 0, cat, 16, 16);
                for (int i = 0; i < 16; i++) r[i] = (imm + i < 32) ? cat[imm + i] : 0;
            }
            case Mnemonic.MPSADBW -> {
                int srcOff = (imm & 3) * 4;
                int dstOff = ((imm >>> 2) & 1) * 4;
                for (int j = 0; j < 8; j++) {
                    int sum = 0;
                    for (int k = 0; k < 4; k++) {
                        sum += Math.abs((a[dstOff + j + k] & 0xff) - (b[srcOff + k] & 0xff));
                    }
                    rb.putShort(j * 2, (short) sum);
                }
            }
            default -> {}
        }
        return new long[]{rb.getLong(0), rb.getLong(8)};
    }

    private static byte clampI8(int v) { return (byte) Math.max(-128, Math.min(127, v)); }
    private static byte clampU8(int v) { return (byte) Math.max(0, Math.min(255, v)); }
    private static short clampI16(int v) { return (short) Math.max(-32768, Math.min(32767, v)); }
    private static short clampU16(int v) { return (short) Math.max(0, Math.min(65535, v)); }

    private static byte[] toBytes16(long lo, long hi) {
        byte[] out = new byte[16];
        var bb = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN);
        bb.putLong(0, lo); bb.putLong(8, hi);
        return out;
    }

    // ==================== 256-bit AVX / AVX2 VEX Static Evaluator ====================

    private static boolean isVexAvxMnemonic(int mn) {
        return switch (mn) {
            case Mnemonic.VMOVDQA, Mnemonic.VMOVDQU, Mnemonic.VMOVAPS, Mnemonic.VMOVUPS,
                 Mnemonic.VMOVAPD, Mnemonic.VMOVUPD, Mnemonic.VLDDQU, Mnemonic.VMOVD, Mnemonic.VMOVQ,
                 Mnemonic.VPXOR, Mnemonic.VPAND, Mnemonic.VPANDN, Mnemonic.VPOR,
                 Mnemonic.VXORPS, Mnemonic.VXORPD, Mnemonic.VANDPS, Mnemonic.VANDPD, Mnemonic.VORPS, Mnemonic.VORPD,
                 Mnemonic.VPADDB, Mnemonic.VPADDW, Mnemonic.VPADDD, Mnemonic.VPADDQ,
                 Mnemonic.VPSUBB, Mnemonic.VPSUBW, Mnemonic.VPSUBD, Mnemonic.VPSUBQ,
                 Mnemonic.VPMULLD, Mnemonic.VPMULLW, Mnemonic.VPMULUDQ,
                 Mnemonic.VPCMPEQB, Mnemonic.VPCMPEQW, Mnemonic.VPCMPEQD, Mnemonic.VPCMPEQQ,
                 Mnemonic.VPCMPGTB, Mnemonic.VPCMPGTW, Mnemonic.VPCMPGTD, Mnemonic.VPCMPGTQ,
                 Mnemonic.VPSHUFB, Mnemonic.VPSHUFD, Mnemonic.VPSHUFLW, Mnemonic.VPSHUFHW,
                 Mnemonic.VPSLLD, Mnemonic.VPSRLD, Mnemonic.VPSLLQ, Mnemonic.VPSRLQ,
                 Mnemonic.VPALIGNR, Mnemonic.VPMOVMSKB,
                 Mnemonic.VPBROADCASTB, Mnemonic.VPBROADCASTW, Mnemonic.VPBROADCASTD, Mnemonic.VPBROADCASTQ,
                 Mnemonic.VEXTRACTI128, Mnemonic.VEXTRACTF128, Mnemonic.VINSERTI128, Mnemonic.VINSERTF128,
                 Mnemonic.VPERM2I128, Mnemonic.VPERM2F128, Mnemonic.VPTEST -> true;
            default -> false;
        };
    }

    private long[] readMem256(Instruction ins, long nextPc, Host h) {
        var addr = h.evalMemAddr(ins, nextPc);
        if (!(addr instanceof SymbolicDevirt.Const ca)) return null;
        long base = ca.val();
        long[] res = new long[4];
        for (int i = 0; i < 4; i++) {
            var q = h.readMem(base + i * 8L, 8);
            if (!(q instanceof SymbolicDevirt.Const c)) return null;
            res[i] = c.val();
        }
        return res;
    }

    private void writeMem256(Instruction ins, long nextPc, Host h, int idx) {
        var addr = h.evalMemAddr(ins, nextPc);
        if (!(addr instanceof SymbolicDevirt.Const ca)) return;
        long base = ca.val();
        if (known[idx]) {
            h.writeMem(base, new SymbolicDevirt.Const(lo[idx], 64), 8);
            h.writeMem(base + 8, new SymbolicDevirt.Const(hi[idx], 64), 8);
        } else {
            h.writeMem(base, new SymbolicDevirt.Sym("ymm" + idx + "_q0", 64), 8);
            h.writeMem(base + 8, new SymbolicDevirt.Sym("ymm" + idx + "_q1", 64), 8);
        }
        if (ymmHiKnown[idx]) {
            h.writeMem(base + 16, new SymbolicDevirt.Const(ymmHiLo[idx], 64), 8);
            h.writeMem(base + 24, new SymbolicDevirt.Const(ymmHiHi[idx], 64), 8);
        } else {
            h.writeMem(base + 16, new SymbolicDevirt.Sym("ymm" + idx + "_q2", 64), 8);
            h.writeMem(base + 24, new SymbolicDevirt.Sym("ymm" + idx + "_q3", 64), 8);
        }
    }

    private void clearUpper128(int d) {
        ymmHiLo[d] = 0L; ymmHiHi[d] = 0L; ymmHiKnown[d] = true;
    }

    private long[] readVecLane(Instruction ins, int opIdx, boolean wide256, long nextPc, Host h) {
        if (ins.getOpKind(opIdx) == OpKind.REGISTER) {
            int idx = vecIndex(ins.getOpRegister(opIdx));
            if (idx < 0 || !known[idx]) return null;
            if (!wide256) return new long[]{lo[idx], hi[idx]};
            if (!ymmHiKnown[idx]) return null;
            return new long[]{lo[idx], hi[idx], ymmHiLo[idx], ymmHiHi[idx]};
        }
        if (ins.getOpKind(opIdx) == OpKind.MEMORY) {
            return wide256 ? readMem256(ins, nextPc, h) : readMem128(ins, nextPc, h);
        }
        return null;
    }

    private boolean tryStepAvx(Instruction ins, long nextPc, Host h) {
        int mn = ins.getMnemonic();
        int op0Reg = ins.getOpCount() > 0 && ins.getOpKind(0) == OpKind.REGISTER ? ins.getOpRegister(0) : Register.NONE;
        int op1Reg = ins.getOpCount() > 1 && ins.getOpKind(1) == OpKind.REGISTER ? ins.getOpRegister(1) : Register.NONE;
        boolean wide = isYmm(op0Reg) || isYmm(op1Reg)
            || (ins.getOpCount() > 2 && ins.getOpKind(2) == OpKind.REGISTER && isYmm(ins.getOpRegister(2)));
        int d = vecIndex(op0Reg);
        int s1 = vecIndex(op1Reg);

        switch (mn) {
            case Mnemonic.VMOVDQA, Mnemonic.VMOVDQU, Mnemonic.VMOVAPS, Mnemonic.VMOVUPS,
                 Mnemonic.VMOVAPD, Mnemonic.VMOVUPD, Mnemonic.VLDDQU -> {
                if (d >= 0) {
                    long[] v = readVecLane(ins, 1, wide, nextPc, h);
                    if (v != null) {
                        lo[d] = v[0]; hi[d] = v[1]; known[d] = true;
                        if (wide) { ymmHiLo[d] = v[2]; ymmHiHi[d] = v[3]; ymmHiKnown[d] = true; }
                        else clearUpper128(d);
                    } else {
                        known[d] = false;
                        if (wide) ymmHiKnown[d] = false; else clearUpper128(d);
                    }
                } else if (s1 >= 0 && ins.getOpKind(0) == OpKind.MEMORY) {
                    if (isYmm(op1Reg)) writeMem256(ins, nextPc, h, s1);
                    else writeMem128(ins, nextPc, h, s1);
                }
                return true;
            }
            case Mnemonic.VMOVD, Mnemonic.VMOVQ -> {
                if (d >= 0) {
                    if (s1 >= 0) {
                        if (known[s1]) { lo[d] = mn == Mnemonic.VMOVD ? (lo[s1] & 0xffffffffL) : lo[s1]; hi[d] = 0; known[d] = true; }
                        else known[d] = false;
                    } else {
                        var src = h.readOp(ins, 1, nextPc);
                        if (src instanceof SymbolicDevirt.Const c) {
                            lo[d] = mn == Mnemonic.VMOVD ? (c.val() & 0xffffffffL) : c.val();
                            hi[d] = 0; known[d] = true;
                        } else known[d] = false;
                    }
                    clearUpper128(d);
                } else if (s1 >= 0) {
                    int b = mn == Mnemonic.VMOVD ? 32 : 64;
                    if (known[s1]) {
                        long v = mn == Mnemonic.VMOVD ? (lo[s1] & 0xffffffffL) : lo[s1];
                        h.writeOp(ins, 0, new SymbolicDevirt.Const(v, b), nextPc);
                    } else {
                        h.writeOp(ins, 0, new SymbolicDevirt.Sym("xmm" + s1 + "_lo", b), nextPc);
                    }
                }
                return true;
            }
            case Mnemonic.VPBROADCASTB, Mnemonic.VPBROADCASTW, Mnemonic.VPBROADCASTD, Mnemonic.VPBROADCASTQ -> {
                if (d < 0) return false;
                long rawVal;
                if (s1 >= 0) {
                    if (!known[s1]) { known[d] = false; if (wide) ymmHiKnown[d] = false; else clearUpper128(d); return true; }
                    rawVal = lo[s1];
                } else {
                    var mv = h.readOp(ins, 1, nextPc);
                    if (!(mv instanceof SymbolicDevirt.Const c)) {
                        known[d] = false; if (wide) ymmHiKnown[d] = false; else clearUpper128(d); return true;
                    }
                    rawVal = c.val();
                }
                long rep = switch (mn) {
                    case Mnemonic.VPBROADCASTB -> (rawVal & 0xffL) * 0x0101010101010101L;
                    case Mnemonic.VPBROADCASTW -> (rawVal & 0xffffL) * 0x0001000100010001L;
                    case Mnemonic.VPBROADCASTD -> (rawVal & 0xffffffffL) | ((rawVal & 0xffffffffL) << 32);
                    default -> rawVal;
                };
                lo[d] = rep; hi[d] = rep; known[d] = true;
                if (wide) { ymmHiLo[d] = rep; ymmHiHi[d] = rep; ymmHiKnown[d] = true; }
                else clearUpper128(d);
                return true;
            }
            case Mnemonic.VEXTRACTI128, Mnemonic.VEXTRACTF128 -> {
                if (s1 < 0) return false;
                int lane = ins.getImmediate8() & 1;
                boolean ok = lane == 0 ? known[s1] : ymmHiKnown[s1];
                long rLo = lane == 0 ? lo[s1] : ymmHiLo[s1];
                long rHi = lane == 0 ? hi[s1] : ymmHiHi[s1];
                if (d >= 0) {
                    if (ok) { lo[d] = rLo; hi[d] = rHi; known[d] = true; }
                    else known[d] = false;
                    clearUpper128(d);
                } else if (ins.getOpKind(0) == OpKind.MEMORY) {
                    var addr = h.evalMemAddr(ins, nextPc);
                    if (addr instanceof SymbolicDevirt.Const ca) {
                        h.writeMem(ca.val(), ok ? new SymbolicDevirt.Const(rLo, 64) : new SymbolicDevirt.Sym("ext_lo", 64), 8);
                        h.writeMem(ca.val() + 8, ok ? new SymbolicDevirt.Const(rHi, 64) : new SymbolicDevirt.Sym("ext_hi", 64), 8);
                    }
                }
                return true;
            }
            case Mnemonic.VINSERTI128, Mnemonic.VINSERTF128 -> {
                if (d < 0 || s1 < 0) return false;
                int lane = ins.getImmediate8() & 1;
                long[] ins128 = readVecLane(ins, 2, false, nextPc, h);
                if (known[s1] && ymmHiKnown[s1] && ins128 != null) {
                    if (lane == 0) {
                        lo[d] = ins128[0]; hi[d] = ins128[1]; ymmHiLo[d] = ymmHiLo[s1]; ymmHiHi[d] = ymmHiHi[s1];
                    } else {
                        lo[d] = lo[s1]; hi[d] = hi[s1]; ymmHiLo[d] = ins128[0]; ymmHiHi[d] = ins128[1];
                    }
                    known[d] = true; ymmHiKnown[d] = true;
                } else {
                    known[d] = false; ymmHiKnown[d] = false;
                }
                return true;
            }
            case Mnemonic.VPERM2I128, Mnemonic.VPERM2F128 -> {
                if (d < 0 || s1 < 0) return false;
                long[] a = readVecLane(ins, 1, true, nextPc, h);
                long[] b = readVecLane(ins, 2, true, nextPc, h);
                int imm = ins.getImmediate8() & 0xff;
                if (a != null && b != null) {
                    long[][] src = {{a[0], a[1]}, {a[2], a[3]}, {b[0], b[1]}, {b[2], b[3]}};
                    long[] l0 = (imm & 8) != 0 ? new long[]{0, 0} : src[imm & 3];
                    long[] l1 = (imm & 0x80) != 0 ? new long[]{0, 0} : src[(imm >>> 4) & 3];
                    lo[d] = l0[0]; hi[d] = l0[1]; ymmHiLo[d] = l1[0]; ymmHiHi[d] = l1[1];
                    known[d] = true; ymmHiKnown[d] = true;
                } else {
                    known[d] = false; ymmHiKnown[d] = false;
                }
                return true;
            }
            case Mnemonic.VPMOVMSKB -> {
                if (s1 < 0) return false;
                boolean is256 = isYmm(op1Reg);
                if (known[s1] && (!is256 || ymmHiKnown[s1])) {
                    int m0 = movmskb128(lo[s1], hi[s1]);
                    int m = is256 ? (m0 | (movmskb128(ymmHiLo[s1], ymmHiHi[s1]) << 16)) : m0;
                    h.writeOp(ins, 0, new SymbolicDevirt.Const(Integer.toUnsignedLong(m), h.opBits(ins, 0)), nextPc);
                } else {
                    h.writeOp(ins, 0, new SymbolicDevirt.Sym("vpmovmskb", h.opBits(ins, 0)), nextPc);
                }
                return true;
            }
            case Mnemonic.VPTEST -> {
                long[] a = readVecLane(ins, 0, wide, nextPc, h);
                long[] b = readVecLane(ins, 1, wide, nextPc, h);
                if (a != null && b != null) {
                    long zAcc = 0, cAcc = 0;
                    for (int i = 0; i < a.length; i++) {
                        zAcc |= (a[i] & b[i]);
                        cAcc |= (~a[i] & b[i]);
                    }
                    h.setPtestFlags(zAcc == 0, cAcc == 0);
                } else {
                    h.clearFlags();
                }
                return true;
            }
            default -> {}
        }

        // 3-operand VEX lane-wise integer & bitwise ops (128-bit and 256-bit)
        if (d < 0) return false;
        int sseEquiv = mapVexToSseBinary(mn);
        if (sseEquiv != Mnemonic.INVALID && ins.getOpCount() == 3 && s1 >= 0) {
            int s2 = ins.getOpKind(2) == OpKind.REGISTER ? vecIndex(ins.getOpRegister(2)) : -1;
            // Self-identity axioms for unknown registers (`vpxor ymm0, ymm1, ymm1 -> 0`)
            if (s2 == s1 && (sseEquiv == Mnemonic.PXOR || sseEquiv == Mnemonic.PANDN
                    || sseEquiv == Mnemonic.PSUBB || sseEquiv == Mnemonic.PSUBW
                    || sseEquiv == Mnemonic.PSUBD || sseEquiv == Mnemonic.PSUBQ
                    || sseEquiv == Mnemonic.PCMPGTB || sseEquiv == Mnemonic.PCMPGTW
                    || sseEquiv == Mnemonic.PCMPGTD || sseEquiv == Mnemonic.PCMPGTQ)) {
                lo[d] = 0; hi[d] = 0; known[d] = true;
                ymmHiLo[d] = 0; ymmHiHi[d] = 0; ymmHiKnown[d] = true;
                return true;
            }
            if (s2 == s1 && (sseEquiv == Mnemonic.PCMPEQB || sseEquiv == Mnemonic.PCMPEQW
                    || sseEquiv == Mnemonic.PCMPEQD || sseEquiv == Mnemonic.PCMPEQQ)) {
                lo[d] = -1L; hi[d] = -1L; known[d] = true;
                if (wide) { ymmHiLo[d] = -1L; ymmHiHi[d] = -1L; ymmHiKnown[d] = true; }
                else clearUpper128(d);
                return true;
            }
            long[] a = readVecLane(ins, 1, wide, nextPc, h);
            long[] b = readVecLane(ins, 2, wide, nextPc, h);
            if (a != null && b != null) {
                long[] r0 = evalBinaryLane(sseEquiv, a[0], a[1], b[0], b[1]);
                lo[d] = r0[0]; hi[d] = r0[1]; known[d] = true;
                if (wide) {
                    long[] r1 = evalBinaryLane(sseEquiv, a[2], a[3], b[2], b[3]);
                    ymmHiLo[d] = r1[0]; ymmHiHi[d] = r1[1]; ymmHiKnown[d] = true;
                } else clearUpper128(d);
            } else {
                known[d] = false;
                if (wide) ymmHiKnown[d] = false; else clearUpper128(d);
            }
            return true;
        }
        // VEX immediate shuffle (`vpshufd`, `vpshuflw`, `vpshufhw`)
        if ((mn == Mnemonic.VPSHUFD || mn == Mnemonic.VPSHUFLW || mn == Mnemonic.VPSHUFHW) && ins.getOpCount() == 3) {
            int sseSh = mn == Mnemonic.VPSHUFD ? Mnemonic.PSHUFD
                : (mn == Mnemonic.VPSHUFLW ? Mnemonic.PSHUFLW : Mnemonic.PSHUFHW);
            int imm = ins.getImmediate8() & 0xff;
            long[] a = readVecLane(ins, 1, wide, nextPc, h);
            if (a != null) {
                long[] r0 = evalShuffle(sseSh, a[0], a[1], imm);
                lo[d] = r0[0]; hi[d] = r0[1]; known[d] = true;
                if (wide) {
                    long[] r1 = evalShuffle(sseSh, a[2], a[3], imm);
                    ymmHiLo[d] = r1[0]; ymmHiHi[d] = r1[1]; ymmHiKnown[d] = true;
                } else clearUpper128(d);
            } else {
                known[d] = false;
                if (wide) ymmHiKnown[d] = false; else clearUpper128(d);
            }
            return true;
        }
        // VEX immediate shift (`vpslld`, `vpsrld`, `vpsllq`, `vpsrlq`)
        if ((mn == Mnemonic.VPSLLD || mn == Mnemonic.VPSRLD || mn == Mnemonic.VPSLLQ || mn == Mnemonic.VPSRLQ)
                && ins.getOpCount() == 3 && ins.getOpKind(2) == OpKind.IMMEDIATE8) {
            int sh = ins.getImmediate8() & 0xff;
            long[] a = readVecLane(ins, 1, wide, nextPc, h);
            if (a != null) {
                int sseShift = switch (mn) {
                    case Mnemonic.VPSLLD -> Mnemonic.PSLLD;
                    case Mnemonic.VPSRLD -> Mnemonic.PSRLD;
                    case Mnemonic.VPSLLQ -> Mnemonic.PSLLQ;
                    default -> Mnemonic.PSRLQ;
                };
                long[] r0 = evalShift128(sseShift, a[0], a[1], sh);
                lo[d] = r0[0]; hi[d] = r0[1]; known[d] = true;
                if (wide) {
                    long[] r1 = evalShift128(sseShift, a[2], a[3], sh);
                    ymmHiLo[d] = r1[0]; ymmHiHi[d] = r1[1]; ymmHiKnown[d] = true;
                } else clearUpper128(d);
            } else {
                known[d] = false;
                if (wide) ymmHiKnown[d] = false; else clearUpper128(d);
            }
            return true;
        }
        // VEX `vpalignr dst, s1, s2, imm8`
        if (mn == Mnemonic.VPALIGNR && ins.getOpCount() == 4) {
            int imm = ins.getImmediate8() & 0xff;
            long[] a = readVecLane(ins, 1, wide, nextPc, h);
            long[] b = readVecLane(ins, 2, wide, nextPc, h);
            if (a != null && b != null) {
                long[] r0 = evalTernaryImm(Mnemonic.PALIGNR, a[0], a[1], b[0], b[1], imm);
                lo[d] = r0[0]; hi[d] = r0[1]; known[d] = true;
                if (wide) {
                    long[] r1 = evalTernaryImm(Mnemonic.PALIGNR, a[2], a[3], b[2], b[3], imm);
                    ymmHiLo[d] = r1[0]; ymmHiHi[d] = r1[1]; ymmHiKnown[d] = true;
                } else clearUpper128(d);
            } else {
                known[d] = false;
                if (wide) ymmHiKnown[d] = false; else clearUpper128(d);
            }
            return true;
        }
        return false;
    }

    private static int movmskb128(long l, long h) {
        int m = 0;
        for (int i = 0; i < 8; i++) if (((l >>> (i * 8 + 7)) & 1L) != 0) m |= (1 << i);
        for (int i = 0; i < 8; i++) if (((h >>> (i * 8 + 7)) & 1L) != 0) m |= (1 << (8 + i));
        return m;
    }

    private static int mapVexToSseBinary(int mn) {
        return switch (mn) {
            case Mnemonic.VPXOR, Mnemonic.VXORPS, Mnemonic.VXORPD -> Mnemonic.PXOR;
            case Mnemonic.VPAND, Mnemonic.VANDPS, Mnemonic.VANDPD -> Mnemonic.PAND;
            case Mnemonic.VPANDN -> Mnemonic.PANDN;
            case Mnemonic.VPOR, Mnemonic.VORPS, Mnemonic.VORPD -> Mnemonic.POR;
            case Mnemonic.VPADDB -> Mnemonic.PADDB;
            case Mnemonic.VPADDW -> Mnemonic.PADDW;
            case Mnemonic.VPADDD -> Mnemonic.PADDD;
            case Mnemonic.VPADDQ -> Mnemonic.PADDQ;
            case Mnemonic.VPSUBB -> Mnemonic.PSUBB;
            case Mnemonic.VPSUBW -> Mnemonic.PSUBW;
            case Mnemonic.VPSUBD -> Mnemonic.PSUBD;
            case Mnemonic.VPSUBQ -> Mnemonic.PSUBQ;
            case Mnemonic.VPMULLD -> Mnemonic.PMULLD;
            case Mnemonic.VPMULLW -> Mnemonic.PMULLW;
            case Mnemonic.VPMULUDQ -> Mnemonic.PMULUDQ;
            case Mnemonic.VPCMPEQB -> Mnemonic.PCMPEQB;
            case Mnemonic.VPCMPEQW -> Mnemonic.PCMPEQW;
            case Mnemonic.VPCMPEQD -> Mnemonic.PCMPEQD;
            case Mnemonic.VPCMPEQQ -> Mnemonic.PCMPEQQ;
            case Mnemonic.VPCMPGTB -> Mnemonic.PCMPGTB;
            case Mnemonic.VPCMPGTW -> Mnemonic.PCMPGTW;
            case Mnemonic.VPCMPGTD -> Mnemonic.PCMPGTD;
            case Mnemonic.VPCMPGTQ -> Mnemonic.PCMPGTQ;
            case Mnemonic.VPSHUFB -> Mnemonic.PSHUFB;
            default -> Mnemonic.INVALID;
        };
    }

    private static long[] evalShift128(int sseShift, long l, long h, int sh) {
        byte[] out = new byte[16];
        var sb = ByteBuffer.wrap(toBytes16(l, h)).order(ByteOrder.LITTLE_ENDIAN);
        var db = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN);
        switch (sseShift) {
            case Mnemonic.PSLLD -> { for (int i = 0; i < 4; i++) db.putInt(i * 4, sh >= 32 ? 0 : sb.getInt(i * 4) << sh); }
            case Mnemonic.PSRLD -> { for (int i = 0; i < 4; i++) db.putInt(i * 4, sh >= 32 ? 0 : sb.getInt(i * 4) >>> sh); }
            case Mnemonic.PSLLQ -> { for (int i = 0; i < 2; i++) db.putLong(i * 8, sh >= 64 ? 0 : sb.getLong(i * 8) << sh); }
            case Mnemonic.PSRLQ -> { for (int i = 0; i < 2; i++) db.putLong(i * 8, sh >= 64 ? 0 : sb.getLong(i * 8) >>> sh); }
            default -> {}
        }
        return new long[]{db.getLong(0), db.getLong(8)};
    }
}
