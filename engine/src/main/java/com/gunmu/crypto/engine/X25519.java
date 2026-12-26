package com.gunmu.crypto.engine;

import java.math.BigInteger;

/** RFC 7748 X25519，纯 Java BigInteger 实现。 */
public final class X25519 {
    private static final BigInteger P = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));
    private static final BigInteger A24 = BigInteger.valueOf(121665);
    private static final byte[] BASEPOINT = new byte[32];
    private static final BigInteger TWO = BigInteger.valueOf(2);

    static {
        BASEPOINT[0] = 9;
    }

    private X25519() {
    }

    public static byte[] publicFromPrivate(byte[] privateKey) {
        return scalarMult(privateKey, BASEPOINT);
    }

    public static byte[] scalarMult(byte[] scalar, byte[] uCoordinate) {
        if (scalar.length != 32) throw new IllegalArgumentException("X25519 私钥必须 32 字节");
        if (uCoordinate.length != 32) throw new IllegalArgumentException("X25519 公钥必须 32 字节");
        byte[] k = scalar.clone();
        k[0] &= (byte) 248;
        k[31] &= 127;
        k[31] |= 64;
        byte[] ub = uCoordinate.clone();
        ub[31] &= 127;
        BigInteger kInt = fromLittleEndian(k);
        BigInteger x1 = fromLittleEndian(ub).mod(P);
        BigInteger x2 = BigInteger.ONE;
        BigInteger z2 = BigInteger.ZERO;
        BigInteger x3 = x1;
        BigInteger z3 = BigInteger.ONE;
        BigInteger swap = BigInteger.ZERO;
        for (int t = 254; t >= 0; t--) {
            BigInteger kt = kInt.testBit(t) ? BigInteger.ONE : BigInteger.ZERO;
            swap = swap.xor(kt);
            if (swap.testBit(0)) {
                BigInteger tmp = x2;
                x2 = x3;
                x3 = tmp;
                tmp = z2;
                z2 = z3;
                z3 = tmp;
            }
            swap = kt;
            BigInteger a = x2.add(z2).mod(P);
            BigInteger aa = a.multiply(a).mod(P);
            BigInteger b = x2.subtract(z2).mod(P);
            BigInteger bb = b.multiply(b).mod(P);
            BigInteger e = aa.subtract(bb).mod(P);
            BigInteger c = x3.add(z3).mod(P);
            BigInteger d = x3.subtract(z3).mod(P);
            BigInteger da = d.multiply(a).mod(P);
            BigInteger cb = c.multiply(b).mod(P);
            BigInteger x3n = da.add(cb);
            x3 = x3n.multiply(x3n).mod(P);
            BigInteger z3diff = da.subtract(cb).mod(P);
            BigInteger z3n = z3diff.multiply(z3diff).mod(P);
            z3 = x1.multiply(z3n).mod(P);
            x2 = aa.multiply(bb).mod(P);
            BigInteger z2n = e.multiply(aa.add(A24.multiply(e))).mod(P);
            z2 = z2n;
        }
        if (swap.testBit(0)) {
            BigInteger tmp = x2;
            x2 = x3;
            x3 = tmp;
            tmp = z2;
            z2 = z3;
            z3 = tmp;
        }
        BigInteger result = x2.multiply(z2.modPow(P.subtract(TWO), P)).mod(P);
        return toLittleEndian32(result);
    }

    private static BigInteger fromLittleEndian(byte[] b) {
        byte[] be = new byte[b.length];
        for (int i = 0; i < b.length; i++) be[b.length - 1 - i] = b[i];
        return new BigInteger(1, be);
    }

    private static byte[] toLittleEndian32(BigInteger v) {
        byte[] be = v.toByteArray();
        byte[] out = new byte[32];
        int n = Math.min(be.length, 32);
        for (int i = 0; i < n; i++) {
            out[i] = be[be.length - 1 - i];
        }
        return out;
    }
}
