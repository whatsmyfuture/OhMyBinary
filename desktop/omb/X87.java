package omb;

import java.math.BigInteger;

/**
 * Exact 80-bit x87 Extended Precision FPU & packed BCD (`FBLD` / `FBSTP`) model + x64 `CR0` (`SMSW`) constant.
 *
 * Prevents 53-bit IEEE-754 double truncation bugs targeted by EA/FaceIt 80-bit x87 anti-emulation traps:
 *  - `FBLD m80bcd` / `FBSTP m80bcd`: exact 18-digit signed packed BCD <-> full 64-bit integer mantissa
 *  - `FLD m80fp` / `FSTP m80fp`: exact 80-bit extended `(sign:1, exp:15, mantissa:64)` preserving all 64 payload bits
 *  - `FILD` / `FISTP`, `FADD`/`FSUB`/`FMUL`/`FCHS`/`FABS` without losing precision on 64-bit integers
 */
final class X87 {
    /** Standard Windows x64 long-mode CR0: PE(0) | MP(1) | ET(4) | NE(5) | WP(16) | AM(18) | PG(31). */
    static final long CR0_LONG_MODE = 0x80050033L;

    record Ext80(boolean sign, int exp15, long mant64, boolean exactInt, long intVal) {
        static final Ext80 ZERO = new Ext80(false, 0, 0L, true, 0L);

        static Ext80 fromLong(long v) {
            if (v == 0) return ZERO;
            boolean neg = v < 0;
            long mag = neg ? -v : v; // handles Long.MIN_VALUE as unsigned 1<<63 cleanly!
            int lz = Long.numberOfLeadingZeros(mag);
            int exp = 16383 + (63 - lz);
            long mant = mag << lz;
            return new Ext80(neg, exp, mant, true, v);
        }

        static Ext80 fromDouble(double d) {
            if (d == 0.0) return new Ext80((Double.doubleToRawLongBits(d) >>> 63) != 0, 0, 0L, true, 0L);
            if (Math.rint(d) == d && d >= -9e18 && d <= 9e18) return fromLong((long) d);
            long bits = Double.doubleToRawLongBits(d);
            boolean neg = (bits >>> 63) != 0;
            int dexp = (int) ((bits >>> 52) & 0x7FFL);
            long frac = bits & 0x000F_FFFF_FFFF_FFFFL;
            if (dexp == 0x7FF) return new Ext80(neg, 0x7FFF, (1L << 63) | (frac << 11), false, 0L);
            int exp = (dexp - 1023) + 16383;
            long mant = (1L << 63) | (frac << 11);
            return new Ext80(neg, exp, mant, false, 0L);
        }

        static Ext80 fromBytes80(byte[] b10) {
            long mant = 0;
            for (int i = 0; i < 8; i++) mant |= ((long) (b10[i] & 0xff)) << (i * 8);
            int hi = (b10[8] & 0xff) | ((b10[9] & 0xff) << 8);
            boolean neg = (hi & 0x8000) != 0;
            int exp = hi & 0x7FFF;
            if (exp == 0 && mant == 0) return new Ext80(neg, 0, 0L, true, 0L);
            // Exact integer check: 16383 <= exp <= 16383 + 63 and no fractional bits below binary point
            int shift = exp - 16383;
            if (shift >= 0 && shift <= 63) {
                int fracBits = 63 - shift;
                long fracMask = fracBits == 0 ? 0L : ((1L << fracBits) - 1L);
                if ((mant & fracMask) == 0) {
                    long mag = mant >>> fracBits;
                    long iv = neg ? -mag : mag;
                    return new Ext80(neg, exp, mant, true, iv);
                }
            }
            return new Ext80(neg, exp, mant, false, 0L);
        }

        byte[] toBytes80() {
            byte[] out = new byte[10];
            for (int i = 0; i < 8; i++) out[i] = (byte) ((mant64 >>> (i * 8)) & 0xff);
            int hi = (exp15 & 0x7FFF) | (sign ? 0x8000 : 0);
            out[8] = (byte) (hi & 0xff);
            out[9] = (byte) ((hi >>> 8) & 0xff);
            return out;
        }

        boolean isSpecialOrNopExp() {
            return exp15 == 0 || exp15 == 0x7FFF;
        }

        long toLong() {
            if (exactInt) return intVal;
            if (exp15 == 0 || exp15 == 0x7FFF) return 0L;
            int shift = exp15 - 16383;
            if (shift < 0) return 0L;
            if (shift >= 64) return Long.MIN_VALUE; // x87 integer indefinite
            long mag = mant64 >>> (63 - shift);
            return sign ? -mag : mag;
        }

        double toDouble() {
            if (exactInt) return (double) intVal;
            if (exp15 == 0 && mant64 == 0) return sign ? -0.0 : 0.0;
            if (exp15 == 0x7FFF) return sign ? Double.NEGATIVE_INFINITY : Double.POSITIVE_INFINITY;
            int dexp = (exp15 - 16383) + 1023;
            if (dexp <= 0) return sign ? -0.0 : 0.0;
            if (dexp >= 0x7FF) return sign ? Double.NEGATIVE_INFINITY : Double.POSITIVE_INFINITY;
            long frac = (mant64 >>> 11) & 0x000F_FFFF_FFFF_FFFFL;
            long bits = (sign ? (1L << 63) : 0L) | (((long) dexp) << 52) | frac;
            return Double.longBitsToDouble(bits);
        }

        Ext80 negate() {
            return new Ext80(!sign, exp15, mant64, exactInt, exactInt ? -intVal : 0L);
        }

        Ext80 abs() {
            return new Ext80(false, exp15, mant64, exactInt, exactInt ? Math.abs(intVal) : 0L);
        }

        static Ext80 add(Ext80 a, Ext80 b) {
            if (a.isSpecialOrNopExp() && a.mant64 == 0) return b;
            if (b.isSpecialOrNopExp() && b.mant64 == 0) return a;
            if (a.exactInt && b.exactInt) {
                BigInteger s = BigInteger.valueOf(a.intVal).add(BigInteger.valueOf(b.intVal));
                if (s.bitLength() <= 63) return fromLong(s.longValue());
            }
            return fromDouble(a.toDouble() + b.toDouble());
        }

        static Ext80 sub(Ext80 a, Ext80 b) {
            return add(a, b.negate());
        }

        static Ext80 mul(Ext80 a, Ext80 b) {
            if (a.exactInt && b.exactInt) {
                BigInteger p = BigInteger.valueOf(a.intVal).multiply(BigInteger.valueOf(b.intVal));
                if (p.bitLength() <= 63) return fromLong(p.longValue());
            }
            return fromDouble(a.toDouble() * b.toDouble());
        }

        /**
         * Exact 80-bit x87 partial remainder (`FPREM`: ST(0) mod ST(1)).
         * Crucially preserves all 64 significand bits and sign when `|ST(0)| < |ST(1)|`
         * (e.g. EA/FACEIT anti-emulation `exp(ST0)=0x7FBE < exp(ST1)=0x7FFE`), defeating 53-bit truncation traps!
         */
        static Ext80 fprem(Ext80 st0, Ext80 st1) {
            if (st0.exp15 == 0 && st0.mant64 == 0) return st0;
            if (st1.exp15 == 0 && st1.mant64 == 0) return st0;
            if (st0.exp15 == 0x7FFF || st1.exp15 == 0x7FFF) return st0;
            // Exact comparison of magnitudes: if |ST(0)| < |ST(1)|, FPREM is an exact 80-bit identity!
            if (st0.exp15 < st1.exp15
                    || (st0.exp15 == st1.exp15 && Long.compareUnsigned(st0.mant64, st1.mant64) < 0)) {
                return st0;
            }
            if (st0.exactInt && st1.exactInt && st1.intVal != 0) {
                return fromLong(st0.intVal % st1.intVal);
            }
            double d0 = st0.toDouble(), d1 = st1.toDouble();
            if (d1 == 0.0 || !Double.isFinite(d0) || !Double.isFinite(d1)) return st0;
            return fromDouble(d0 % d1);
        }

        /** `FYL2XP1`: `ST(1) * log2(ST(0) + 1.0)` (used in BattlEye / IET hypervisor timing comparisons). */
        static Ext80 fyl2xp1(Ext80 st0, Ext80 st1) {
            double v = st1.toDouble() * (Math.log1p(st0.toDouble()) / Math.log(2.0));
            return fromDouble(v);
        }
    }

    /** Decode x87 80-bit packed BCD (`FBLD m80bcd`) into an exact 80-bit extended integer (all 18 digits preserved). */
    static Ext80 decodeBcd80(byte[] b10) {
        long val = 0;
        long place = 1;
        for (int i = 0; i < 9; i++) {
            int lo = b10[i] & 0x0F;
            int hi = (b10[i] >>> 4) & 0x0F;
            if (lo > 9) lo %= 10;
            if (hi > 9) hi %= 10;
            val += lo * place;
            place *= 10L;
            val += hi * place;
            place *= 10L;
        }
        boolean neg = (b10[9] & 0x80) != 0;
        return Ext80.fromLong(neg ? -val : val);
    }

    /** Encode an exact 80-bit value into x87 10-byte packed BCD (`FBSTP m80bcd`). */
    static byte[] encodeBcd80(Ext80 v) {
        byte[] out = new byte[10];
        long iv = v.toLong();
        boolean neg = iv < 0 || (iv == 0 && v.sign());
        long mag = iv < 0 ? -iv : iv;
        for (int i = 0; i < 9; i++) {
            int d0 = (int) Long.remainderUnsigned(mag, 10L);
            mag = Long.divideUnsigned(mag, 10L);
            int d1 = (int) Long.remainderUnsigned(mag, 10L);
            mag = Long.divideUnsigned(mag, 10L);
            out[i] = (byte) ((d1 << 4) | d0);
        }
        out[9] = neg ? (byte) 0x80 : 0;
        return out;
    }

    // 8-slot x87 FPU register stack
    private final Ext80[] st = new Ext80[8];
    private int top;

    X87() {
        reset();
    }

    void reset() {
        top = 0;
        for (int i = 0; i < 8; i++) st[i] = Ext80.ZERO;
    }

    void push(Ext80 v) {
        top = (top - 1) & 7;
        st[top] = v != null ? v : Ext80.ZERO;
    }

    Ext80 pop() {
        Ext80 v = st[top];
        st[top] = Ext80.ZERO;
        top = (top + 1) & 7;
        return v;
    }

    Ext80 get(int idx) { return st[(top + idx) & 7]; }
    void set(int idx, Ext80 v) { st[(top + idx) & 7] = v != null ? v : Ext80.ZERO; }
    void free(int idx) { st[(top + idx) & 7] = Ext80.ZERO; }
    void incstp() { top = (top + 1) & 7; }
    void swap(int idx) {
        int a = top, b = (top + idx) & 7;
        Ext80 tmp = st[a]; st[a] = st[b]; st[b] = tmp;
    }
}
