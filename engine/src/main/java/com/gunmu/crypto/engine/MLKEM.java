package com.gunmu.crypto.engine;

import java.security.SecureRandom;

/**
 * ML-KEM-768（FIPS 203）纯 Java 实现。
 *
 * 该实现只提供 ML-KEM-768 一组参数：k=3、eta1=eta2=2、du=10、dv=4。
 * 它不依赖 Android 的 JCA/KEM 支持，因此 loader 也可以在旧版本 Android 上运行。
 */
public final class MLKEM {
    public static final int EK_BYTES = 1184;
    public static final int DK_BYTES = 2400;
    public static final int CT_BYTES = 1088;

    private static final int Q = 3329;
    private static final int N = 256;
    private static final int K = 3;
    private static final int ETA1 = 2;
    private static final int ETA2 = 2;
    private static final int DU = 10;
    private static final int DV = 4;
    private static final int POLY_BYTES = 384;
    private static final int DPK = 1152;
    private static final int[] ZETAS = new int[128];
    private static final int INV_N;

    static {
        for (int i = 1; i < 128; i++) {
            ZETAS[i] = modPow(17, bitReverse7(i), Q);
        }
        // Kyber 的 256 点 NTT 实际是 128 对系数（7 层蝶形），逆变换后需乘 1/128。
        INV_N = modPow(128, Q - 2, Q);
    }

    private MLKEM() {
    }

    public static byte[][] keygen(SecureRandom rng) {
        byte[] d = new byte[32];
        byte[] z = new byte[32];
        rng.nextBytes(d);
        rng.nextBytes(z);
        return keygenFrom(d, z);
    }

    public static byte[][] keygenFrom(byte[] d, byte[] z) {
        if (d.length != 32 || z.length != 32) throw new IllegalArgumentException("seed 必须 32 字节");
        byte[] kr = Sha3.sha3_512(CryptoUtil.concat(d, new byte[]{(byte) K}));
        byte[] rho = new byte[32];
        byte[] sigma = new byte[32];
        System.arraycopy(kr, 0, rho, 0, 32);
        System.arraycopy(kr, 32, sigma, 0, 32);

        int[][][] a = new int[K][K][];
        for (int i = 0; i < K; i++) {
            for (int j = 0; j < K; j++) {
                // A[i][j] <- SampleNTT(rho || j || i)
                a[i][j] = sampleNTT(rho, j, i);
            }
        }
        int[][] s = new int[K][];
        int[][] e = new int[K][];
        int nonce = 0;
        for (int i = 0; i < K; i++) {
            s[i] = sampleCBD(prf(sigma, nonce++), ETA1);
        }
        for (int i = 0; i < K; i++) {
            e[i] = sampleCBD(prf(sigma, nonce++), ETA1);
        }
        for (int i = 0; i < K; i++) {
            ntt(s[i]);
            ntt(e[i]);
        }
        int[][] t = new int[K][N];
        for (int i = 0; i < K; i++) {
            for (int j = 0; j < K; j++) {
                int[] prod = multiplyNTTs(a[i][j], s[j]);
                polyAdd(t[i], prod);
            }
            polyAdd(t[i], e[i]);
            polyReduce(t[i]);
        }
        byte[] ek = new byte[EK_BYTES];
        for (int i = 0; i < K; i++) {
            byte[] enc = byteEncode(t[i], 12);
            System.arraycopy(enc, 0, ek, i * POLY_BYTES, POLY_BYTES);
        }
        System.arraycopy(rho, 0, ek, K * POLY_BYTES, 32);

        byte[] sk = new byte[DK_BYTES];
        for (int i = 0; i < K; i++) {
            byte[] enc = byteEncode(s[i], 12);
            System.arraycopy(enc, 0, sk, i * POLY_BYTES, POLY_BYTES);
        }
        System.arraycopy(ek, 0, sk, DPK, EK_BYTES);
        byte[] h = Sha3.sha3_256(ek);
        System.arraycopy(h, 0, sk, DPK + EK_BYTES, 32);
        System.arraycopy(z, 0, sk, DPK + EK_BYTES + 32, 32);

        return new byte[][]{ek, sk};
    }

    /** 返回 {共享密钥 32 字节, 密文 1088 字节}。 */
    public static byte[][] encapsulate(byte[] ek, SecureRandom rng) {
        if (ek.length != EK_BYTES) throw new IllegalArgumentException("ML-KEM-768 ek 必须 1184 字节");
        byte[] m = new byte[32];
        rng.nextBytes(m);
        byte[] h = Sha3.sha3_256(ek);
        byte[] kr = Sha3.sha3_512(CryptoUtil.concat(m, h));
        byte[] shared = new byte[32];
        byte[] r = new byte[32];
        System.arraycopy(kr, 0, shared, 0, 32);
        System.arraycopy(kr, 32, r, 0, 32);
        byte[] ct = encryptPKE(ek, m, r);
        return new byte[][]{shared, ct};
    }

    public static byte[] decapsulate(byte[] sk, byte[] ct) {
        if (sk.length != DK_BYTES) throw new IllegalArgumentException("ML-KEM-768 dk 必须 2400 字节");
        if (ct.length != CT_BYTES) throw new IllegalArgumentException("ML-KEM-768 密文必须 1088 字节");
        byte[] dkPke = new byte[DPK];
        System.arraycopy(sk, 0, dkPke, 0, DPK);
        byte[] ek = new byte[EK_BYTES];
        System.arraycopy(sk, DPK, ek, 0, EK_BYTES);
        byte[] h = new byte[32];
        System.arraycopy(sk, DPK + EK_BYTES, h, 0, 32);
        byte[] z = new byte[32];
        System.arraycopy(sk, DPK + EK_BYTES + 32, z, 0, 32);

        byte[] m = decryptPKE(dkPke, ct);
        byte[] kr = Sha3.sha3_512(CryptoUtil.concat(m, h));
        byte[] shared = new byte[32];
        byte[] r = new byte[32];
        System.arraycopy(kr, 0, shared, 0, 32);
        System.arraycopy(kr, 32, r, 0, 32);
        byte[] ct2 = encryptPKE(ek, m, r);
        if (CryptoUtil.constantTimeEquals(ct, ct2)) {
            return shared;
        }
        return Sha3.shake256(CryptoUtil.concat(z, ct), 32);
    }

    private static byte[] encryptPKE(byte[] ek, byte[] m, byte[] coins) {
        int[][] t = new int[K][];
        for (int i = 0; i < K; i++) {
            t[i] = byteDecode(ek, i * POLY_BYTES, 12, N);
        }
        byte[] rho = new byte[32];
        System.arraycopy(ek, K * POLY_BYTES, rho, 0, 32);
        int[][][] at = new int[K][K][];
        for (int i = 0; i < K; i++) {
            for (int j = 0; j < K; j++) {
                // A^T[i][j] = A[j][i] = SampleNTT(rho || i || j)
                at[i][j] = sampleNTT(rho, i, j);
            }
        }
        int nonce = 0;
        int[][] y = new int[K][];
        for (int i = 0; i < K; i++) {
            y[i] = sampleCBD(prf(coins, nonce++), ETA1);
            ntt(y[i]);
        }
        int[][] e1 = new int[K][];
        for (int i = 0; i < K; i++) {
            e1[i] = sampleCBD(prf(coins, nonce++), ETA2);
        }
        int[] e2 = sampleCBD(prf(coins, nonce), ETA2);

        int[][] u = new int[K][N];
        for (int i = 0; i < K; i++) {
            for (int j = 0; j < K; j++) {
                int[] prod = multiplyNTTs(at[i][j], y[j]);
                polyAdd(u[i], prod);
            }
            invntt(u[i]);
            polyAdd(u[i], e1[i]);
            polyReduce(u[i]);
        }
        int[] v = new int[N];
        for (int i = 0; i < K; i++) {
            int[] prod = multiplyNTTs(t[i], y[i]);
            polyAdd(v, prod);
        }
        invntt(v);
        polyAdd(v, e2);
        int[] msgPoly = messagePoly(m);
        polyAdd(v, msgPoly);
        polyReduce(v);

        byte[] ct = new byte[CT_BYTES];
        int off = 0;
        for (int i = 0; i < K; i++) {
            int[] comp = new int[N];
            for (int j = 0; j < N; j++) comp[j] = compress(u[i][j], DU);
            byte[] enc = byteEncode(comp, DU);
            System.arraycopy(enc, 0, ct, off, enc.length);
            off += enc.length;
        }
        int[] vcomp = new int[N];
        for (int i = 0; i < N; i++) vcomp[i] = compress(v[i], DV);
        byte[] encV = byteEncode(vcomp, DV);
        System.arraycopy(encV, 0, ct, off, encV.length);
        return ct;
    }

    private static byte[] decryptPKE(byte[] dkPke, byte[] ct) {
        int[][] u = new int[K][];
        int off = 0;
        for (int i = 0; i < K; i++) {
            int[] comp = byteDecode(ct, off, DU, N);
            u[i] = new int[N];
            for (int j = 0; j < N; j++) u[i][j] = decompress(comp[j], DU);
            off += N * DU / 8;
        }
        int[] vComp = byteDecode(ct, off, DV, N);
        int[] v = new int[N];
        for (int i = 0; i < N; i++) v[i] = decompress(vComp[i], DV);
        int[][] s = new int[K][];
        for (int i = 0; i < K; i++) {
            s[i] = byteDecode(dkPke, i * POLY_BYTES, 12, N);
        }
        int[] acc = new int[N];
        for (int i = 0; i < K; i++) {
            ntt(u[i]);
            int[] prod = multiplyNTTs(s[i], u[i]);
            polyAdd(acc, prod);
        }
        invntt(acc);
        int[] w = new int[N];
        for (int i = 0; i < N; i++) {
            int val = v[i] - acc[i];
            val %= Q;
            if (val < 0) val += Q;
            w[i] = val;
        }
        return messageFromPoly(w);
    }

    private static int[] messagePoly(byte[] msg) {
        int[] p = new int[N];
        for (int i = 0; i < N; i++) {
            int bit = (msg[i >>> 3] >>> (i & 7)) & 1;
            p[i] = bit == 0 ? 0 : (Q + 1) / 2;
        }
        return p;
    }

    private static byte[] messageFromPoly(int[] w) {
        byte[] msg = new byte[32];
        for (int i = 0; i < N; i++) {
            int bit = compress(w[i], 1);
            if (bit != 0) msg[i >>> 3] |= (byte) (1 << (i & 7));
        }
        return msg;
    }

    private static byte[] prf(byte[] seed, int nonce) {
        byte[] in = CryptoUtil.concat(seed, new byte[]{(byte) nonce});
        return Sha3.shake256(in, 64 * ETA1);
    }

    private static int[] sampleCBD(byte[] buf, int eta) {
        int[] a = new int[N];
        for (int i = 0; i < N; i++) {
            int t = 0;
            int d = 0;
            for (int j = 0; j < eta; j++) {
                int b1 = (2 * i * eta + j);
                int b2 = (2 * i * eta + eta + j);
                t += (buf[b1 >>> 3] >>> (b1 & 7)) & 1;
                d += (buf[b2 >>> 3] >>> (b2 & 7)) & 1;
            }
            int v = t - d;
            if (v < 0) v += Q;
            a[i] = v;
        }
        return a;
    }

    private static int[] sampleNTT(byte[] rho, int x, int y) {
        byte[] seed = new byte[34];
        System.arraycopy(rho, 0, seed, 0, 32);
        seed[32] = (byte) x;
        seed[33] = (byte) y;
        Sha3.Shake128Stream stream = new Sha3.Shake128Stream(seed);
        int[] a = new int[N];
        int ctr = 0;
        while (ctr < N) {
            byte[] b = stream.squeeze(3);
            int d1 = ((b[0] & 0xff) | ((b[1] & 0xff) << 8)) & 0xfff;
            int d2 = (((b[1] & 0xff) >>> 4) | ((b[2] & 0xff) << 4)) & 0xfff;
            if (d1 < Q) a[ctr++] = d1;
            if (ctr < N && d2 < Q) a[ctr++] = d2;
        }
        return a;
    }

    private static int[] multiplyNTTs(int[] a, int[] b) {
        int[] r = new int[N];
        for (int i = 0; i < N / 4; i++) {
            int zeta = ZETAS[64 + i];
            baseMul(r, 4 * i, a, b, zeta);
            baseMul(r, 4 * i + 2, a, b, Q - zeta);
        }
        return r;
    }

    private static void baseMul(int[] r, int off, int[] a, int[] b, int zeta) {
        long a0 = a[off];
        long a1 = a[off + 1];
        long b0 = b[off];
        long b1 = b[off + 1];
        r[off] = (int) ((a0 * b0 + a1 * b1 * zeta) % Q);
        r[off + 1] = (int) ((a0 * b1 + a1 * b0) % Q);
    }

    private static void ntt(int[] a) {
        int k = 1;
        for (int len = 128; len >= 2; len >>= 1) {
            for (int start = 0; start < N; start += 2 * len) {
                int zeta = ZETAS[k++];
                for (int j = start; j < start + len; j++) {
                    int t = (zeta * a[j + len]) % Q;
                    int u = a[j];
                    int v = u - t;
                    if (v < 0) v += Q;
                    int w = u + t;
                    if (w >= Q) w -= Q;
                    a[j] = w;
                    a[j + len] = v;
                }
            }
        }
    }

    private static void invntt(int[] a) {
        int k = 127;
        for (int len = 2; len <= 128; len <<= 1) {
            for (int start = 0; start < N; start += 2 * len) {
                int zeta = ZETAS[k--];
                for (int j = start; j < start + len; j++) {
                    int t = a[j];
                    int u = a[j + len];
                    int sum = t + u;
                    if (sum >= Q) sum -= Q;
                    int diff = u - t;
                    if (diff < 0) diff += Q;
                    a[j] = sum;
                    a[j + len] = (int) ((long) zeta * diff % Q);
                }
            }
        }
        for (int i = 0; i < N; i++) {
            a[i] = (int) ((long) a[i] * INV_N % Q);
        }
    }

    private static void polyAdd(int[] a, int[] b) {
        for (int i = 0; i < N; i++) {
            int v = a[i] + b[i];
            a[i] = v >= Q ? v - Q : v;
        }
    }

    private static void polyReduce(int[] a) {
        for (int i = 0; i < N; i++) {
            int v = a[i] % Q;
            if (v < 0) v += Q;
            a[i] = v;
        }
    }

    private static int compress(int x, int d) {
        long v = (((long) x << d) + Q / 2) / Q;
        return (int) (v & ((1L << d) - 1));
    }

    private static int decompress(int y, int d) {
        return (int) (((long) y * Q + (1L << (d - 1))) >>> d);
    }

    private static byte[] byteEncode(int[] a, int d) {
        byte[] out = new byte[N * d / 8];
        int bitPos = 0;
        for (int i = 0; i < N; i++) {
            int x = a[i];
            for (int j = 0; j < d; j++) {
                if (((x >>> j) & 1) != 0) {
                    out[bitPos >>> 3] |= (byte) (1 << (bitPos & 7));
                }
                bitPos++;
            }
        }
        return out;
    }

    private static int[] byteDecode(byte[] b, int off, int d, int n) {
        int[] out = new int[n];
        int bitPos = 0;
        int mask = (1 << d) - 1;
        for (int i = 0; i < n; i++) {
            int val = 0;
            for (int j = 0; j < d; j++) {
                int pos = off * 8 + bitPos;
                int bit = (b[pos >>> 3] >>> (pos & 7)) & 1;
                val |= bit << j;
                bitPos++;
            }
            out[i] = val;
            if (d == 12) out[i] = val % Q;
            else out[i] = val & mask;
        }
        return out;
    }

    private static int bitReverse7(int x) {
        int r = 0;
        for (int i = 0; i < 7; i++) {
            r = (r << 1) | ((x >>> i) & 1);
        }
        return r;
    }

    private static int modPow(int base, int exp, int mod) {
        long result = 1;
        long b = base % mod;
        int e = exp;
        while (e > 0) {
            if ((e & 1) != 0) result = result * b % mod;
            b = b * b % mod;
            e >>= 1;
        }
        return (int) result;
    }

    // 供引擎自检使用
    public static byte[] polyMulForTest(byte[] aEnc, byte[] bEnc) {
        int[] a = byteDecode(aEnc, 0, 12, N);
        int[] b = byteDecode(bEnc, 0, 12, N);
        ntt(a);
        ntt(b);
        int[] c = multiplyNTTs(a, b);
        invntt(c);
        return byteEncode(c, 12);
    }

    public static byte[] nttRoundTripForTest(byte[] aEnc) {
        int[] a = byteDecode(aEnc, 0, 12, N);
        ntt(a);
        invntt(a);
        return byteEncode(a, 12);
    }
}
