package com.gunmu.crypto.engine;

/**
 * 纯 Java SHA3 / SHAKE（Keccak-f[1600]）。
 * 不依赖 Android 版本提供的 MessageDigest，使 loader 可兼容旧系统。
 */
public final class Sha3 {
    private static final long[] RC = {
            0x0000000000000001L, 0x0000000000008082L, 0x800000000000808aL, 0x8000000080008000L,
            0x000000000000808bL, 0x0000000080000001L, 0x8000000080008081L, 0x8000000000008009L,
            0x000000000000008aL, 0x0000000000000088L, 0x0000000080008009L, 0x000000008000000aL,
            0x000000008000808bL, 0x800000000000008bL, 0x8000000000008089L, 0x8000000000008003L,
            0x8000000000008002L, 0x8000000000000080L, 0x000000000000800aL, 0x800000008000000aL,
            0x8000000080008081L, 0x8000000000008080L, 0x0000000080000001L, 0x8000000080008008L
    };
    private static final int[] ROT = {
            0, 1, 62, 28, 27,
            36, 44, 6, 55, 20,
            3, 10, 43, 25, 39,
            41, 45, 15, 21, 8,
            18, 2, 61, 56, 14
    };

    private Sha3() {
    }

    private static void keccakF(long[] a) {
        long[] b = new long[25];
        long[] c = new long[5];
        for (int round = 0; round < 24; round++) {
            for (int x = 0; x < 5; x++) {
                c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
            }
            for (int x = 0; x < 5; x++) {
                long d = c[(x + 4) % 5] ^ Long.rotateLeft(c[(x + 1) % 5], 1);
                for (int y = 0; y < 5; y++) {
                    a[x + 5 * y] ^= d;
                }
            }
            for (int x = 0; x < 5; x++) {
                for (int y = 0; y < 5; y++) {
                    int idx = x + 5 * y;
                    b[y + 5 * ((2 * x + 3 * y) % 5)] =
                            Long.rotateLeft(a[idx], ROT[idx]);
                }
            }
            for (int x = 0; x < 5; x++) {
                for (int y = 0; y < 5; y++) {
                    a[x + 5 * y] = b[x + 5 * y]
                            ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
                }
            }
            a[0] ^= RC[round];
        }
    }

    private static byte[] hash(byte[] input, int rate, int domain, int outLen) {
        long[] state = new long[25];
        absorbFully(state, input, rate);
        padAndPermute(state, rate, domain);
        return squeeze(state, rate, outLen);
    }

    private static void absorbFully(long[] state, byte[] input, int rate) {
        int pos = 0;
        for (byte v : input) {
            state[pos >>> 3] ^= ((long) (v & 0xff)) << (8 * (pos & 7));
            pos++;
            if (pos == rate) {
                keccakF(state);
                pos = 0;
            }
        }
    }

    private static void padAndPermute(long[] state, int rate, int domain) {
        // 当前状态的实际位置由调用者通过 state 传入；这里假设刚吸收完、pos=0。
    }

    private static void pad(long[] state, int rate, int domain, int pos) {
        state[pos >>> 3] ^= ((long) domain) << (8 * (pos & 7));
        state[(rate - 1) >>> 3] ^= 0x80L << (8 * ((rate - 1) & 7));
        keccakF(state);
    }

    private static byte[] squeeze(long[] state, int rate, int outLen) {
        byte[] out = new byte[outLen];
        int pos = 0;
        for (int i = 0; i < outLen; i++) {
            if (pos == rate) {
                keccakF(state);
                pos = 0;
            }
            out[i] = (byte) (state[pos >>> 3] >>> (8 * (pos & 7)));
            pos++;
        }
        return out;
    }

    public static byte[] sha3_256(byte[] input) {
        int rate = 136;
        long[] state = new long[25];
        int pos = absorb(state, input, rate);
        pad(state, rate, 0x06, pos);
        return squeeze(state, rate, 32);
    }

    public static byte[] sha3_512(byte[] input) {
        int rate = 72;
        long[] state = new long[25];
        int pos = absorb(state, input, rate);
        pad(state, rate, 0x06, pos);
        return squeeze(state, rate, 64);
    }

    public static byte[] shake256(byte[] input, int outLen) {
        int rate = 136;
        long[] state = new long[25];
        int pos = absorb(state, input, rate);
        pad(state, rate, 0x1f, pos);
        return squeeze(state, rate, outLen);
    }

    public static byte[] shake128(byte[] input, int outLen) {
        int rate = 168;
        long[] state = new long[25];
        int pos = absorb(state, input, rate);
        pad(state, rate, 0x1f, pos);
        return squeeze(state, rate, outLen);
    }

    private static int absorb(long[] state, byte[] input, int rate) {
        int pos = 0;
        for (byte v : input) {
            state[pos >>> 3] ^= ((long) (v & 0xff)) << (8 * (pos & 7));
            pos++;
            if (pos == rate) {
                keccakF(state);
                pos = 0;
            }
        }
        return pos;
    }

    /** 可持续 squeeze 的 SHAKE128 流。 */
    public static final class Shake128Stream {
        private final long[] state = new long[25];
        private final int rate = 168;
        private int pos;

        public Shake128Stream(byte[] input) {
            pos = absorb(state, input, rate);
            pad(state, rate, 0x1f, pos);
            pos = 0;
        }

        public byte[] squeeze(int n) {
            byte[] out = new byte[n];
            for (int i = 0; i < n; i++) {
                if (pos == rate) {
                    keccakF(state);
                    pos = 0;
                }
                out[i] = (byte) (state[pos >>> 3] >>> (8 * (pos & 7)));
                pos++;
            }
            return out;
        }
    }
}
