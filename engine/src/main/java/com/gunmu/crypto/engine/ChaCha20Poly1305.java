package com.gunmu.crypto.engine;

import java.util.Arrays;

/** RFC 8439 ChaCha20-Poly1305 AEAD，纯 Java。 */
public final class ChaCha20Poly1305 {
    private ChaCha20Poly1305() {
    }

    private static int rotl(int v, int n) {
        return Integer.rotateLeft(v, n);
    }

    private static void quarterRound(int[] x, int a, int b, int c, int d) {
        x[a] += x[b];
        x[d] = rotl(x[d] ^ x[a], 16);
        x[c] += x[d];
        x[b] = rotl(x[b] ^ x[c], 12);
        x[a] += x[b];
        x[d] = rotl(x[d] ^ x[a], 8);
        x[c] += x[d];
        x[b] = rotl(x[b] ^ x[c], 7);
    }

    private static void block(byte[] key, int counter, byte[] nonce, byte[] out64) {
        int[] state = new int[16];
        state[0] = 0x61707865;
        state[1] = 0x3320646e;
        state[2] = 0x79622d32;
        state[3] = 0x6b206574;
        for (int i = 0; i < 8; i++) state[4 + i] = CryptoUtil.le32(key, i * 4);
        state[12] = counter;
        state[13] = CryptoUtil.le32(nonce, 0);
        state[14] = CryptoUtil.le32(nonce, 4);
        state[15] = CryptoUtil.le32(nonce, 8);
        int[] x = state.clone();
        for (int i = 0; i < 10; i++) {
            quarterRound(x, 0, 4, 8, 12);
            quarterRound(x, 1, 5, 9, 13);
            quarterRound(x, 2, 6, 10, 14);
            quarterRound(x, 3, 7, 11, 15);
            quarterRound(x, 0, 5, 10, 15);
            quarterRound(x, 1, 6, 11, 12);
            quarterRound(x, 2, 7, 8, 13);
            quarterRound(x, 3, 4, 9, 14);
        }
        for (int i = 0; i < 16; i++) {
            CryptoUtil.putLe32(out64, i * 4, x[i] + state[i]);
        }
    }

    private static byte[] poly1305(byte[] key32, byte[] msg) {
        final long mask26 = 0x3ffffffL;
        long r0 = CryptoUtil.le32(key32, 0) & mask26;
        long r1 = (CryptoUtil.le32(key32, 3) >> 2) & 0x3ffff03L;
        long r2 = (CryptoUtil.le32(key32, 6) >> 4) & 0x3ffc0ffL;
        long r3 = (CryptoUtil.le32(key32, 9) >> 6) & 0x3f03fffL;
        long r4 = (CryptoUtil.le32(key32, 12) >> 8) & 0x00fffffL;
        long s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
        long h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0;
        int off = 0;
        int len = msg.length;
        while (off + 16 <= len) {
            h0 += CryptoUtil.le32(msg, off) & 0xffffffffL & mask26;
            h1 += ((CryptoUtil.le32(msg, off + 3) & 0xffffffffL) >> 2) & mask26;
            h2 += ((CryptoUtil.le32(msg, off + 6) & 0xffffffffL) >> 4) & mask26;
            h3 += ((CryptoUtil.le32(msg, off + 9) & 0xffffffffL) >> 6) & mask26;
            h4 += ((CryptoUtil.le32(msg, off + 12) & 0xffffffffL) >> 8) | (1L << 24);
            long d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
            long d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
            long d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
            long d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
            long d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;
            long c = d0 >>> 26;
            h0 = d0 & mask26;
            d1 += c;
            c = d1 >>> 26;
            h1 = d1 & mask26;
            d2 += c;
            c = d2 >>> 26;
            h2 = d2 & mask26;
            d3 += c;
            c = d3 >>> 26;
            h3 = d3 & mask26;
            d4 += c;
            c = d4 >>> 26;
            h4 = d4 & mask26;
            h0 += c * 5;
            c = h0 >>> 26;
            h0 &= mask26;
            h1 += c;
            off += 16;
        }
        if (off < len) {
            byte[] buf = new byte[16];
            System.arraycopy(msg, off, buf, 0, len - off);
            buf[len - off] = 1;
            h0 += CryptoUtil.le32(buf, 0) & 0xffffffffL & mask26;
            h1 += ((CryptoUtil.le32(buf, 3) & 0xffffffffL) >> 2) & mask26;
            h2 += ((CryptoUtil.le32(buf, 6) & 0xffffffffL) >> 4) & mask26;
            h3 += ((CryptoUtil.le32(buf, 9) & 0xffffffffL) >> 6) & mask26;
            h4 += (CryptoUtil.le32(buf, 12) & 0xffffffffL) >> 8;
            long d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
            long d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
            long d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
            long d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
            long d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;
            long c = d0 >>> 26;
            h0 = d0 & mask26;
            d1 += c;
            c = d1 >>> 26;
            h1 = d1 & mask26;
            d2 += c;
            c = d2 >>> 26;
            h2 = d2 & mask26;
            d3 += c;
            c = d3 >>> 26;
            h3 = d3 & mask26;
            d4 += c;
            c = d4 >>> 26;
            h4 = d4 & mask26;
            h0 += c * 5;
            c = h0 >>> 26;
            h0 &= mask26;
            h1 += c;
        }
        // 完全进位
        long c = h1 >>> 26;
        h1 &= mask26;
        h2 += c;
        c = h2 >>> 26;
        h2 &= mask26;
        h3 += c;
        c = h3 >>> 26;
        h3 &= mask26;
        h4 += c;
        c = h4 >>> 26;
        h4 &= mask26;
        h0 += c * 5;
        c = h0 >>> 26;
        h0 &= mask26;
        h1 += c;

        // h + 5 与 2^130 比较
        long g0 = h0 + 5;
        c = g0 >>> 26;
        g0 &= mask26;
        long g1 = h1 + c;
        c = g1 >>> 26;
        g1 &= mask26;
        long g2 = h2 + c;
        c = g2 >>> 26;
        g2 &= mask26;
        long g3 = h3 + c;
        c = g3 >>> 26;
        g3 &= mask26;
        long g4 = h4 + c - (1L << 26);
        long select = (g4 >>> 63) - 1; // g4>=0 -> -1，选择 g
        long keep = ~select;
        h0 = (h0 & keep) | (g0 & select);
        h1 = (h1 & keep) | (g1 & select);
        h2 = (h2 & keep) | (g2 & select);
        h3 = (h3 & keep) | (g3 & select);
        h4 = (h4 & keep) | (g4 & select);

        h0 = (h0 | (h1 << 26)) & 0xffffffffL;
        h1 = ((h1 >>> 6) | (h2 << 20)) & 0xffffffffL;
        h2 = ((h2 >>> 12) | (h3 << 14)) & 0xffffffffL;
        h3 = ((h3 >>> 18) | (h4 << 8)) & 0xffffffffL;

        long f = h0 + (CryptoUtil.le32(key32, 16) & 0xffffffffL);
        h0 = f & 0xffffffffL;
        long carry = f >>> 32;
        f = h1 + (CryptoUtil.le32(key32, 20) & 0xffffffffL) + carry;
        h1 = f & 0xffffffffL;
        carry = f >>> 32;
        f = h2 + (CryptoUtil.le32(key32, 24) & 0xffffffffL) + carry;
        h2 = f & 0xffffffffL;
        carry = f >>> 32;
        f = h3 + (CryptoUtil.le32(key32, 28) & 0xffffffffL) + carry;
        h3 = f & 0xffffffffL;
        byte[] tag = new byte[16];
        CryptoUtil.putLe32(tag, 0, (int) h0);
        CryptoUtil.putLe32(tag, 4, (int) h1);
        CryptoUtil.putLe32(tag, 8, (int) h2);
        CryptoUtil.putLe32(tag, 12, (int) h3);
        return tag;
    }

    private static byte[] aeadMacData(byte[] aad, byte[] ciphertext) {
        int aadPad = (16 - (aad.length % 16)) % 16;
        int ctPad = (16 - (ciphertext.length % 16)) % 16;
        byte[] mac = new byte[aad.length + aadPad + ciphertext.length + ctPad + 16];
        int off = 0;
        System.arraycopy(aad, 0, mac, off, aad.length);
        off += aad.length + aadPad;
        System.arraycopy(ciphertext, 0, mac, off, ciphertext.length);
        off += ciphertext.length + ctPad;
        putLe64(mac, off, aad.length);
        putLe64(mac, off + 8, ciphertext.length);
        return mac;
    }

    private static void putLe64(byte[] b, int off, long v) {
        for (int i = 0; i < 8; i++) b[off + i] = (byte) (v >>> (8 * i));
    }

    public static byte[] encrypt(byte[] key, byte[] nonce, byte[] aad, byte[] plaintext) {
        if (key.length != 32) throw new IllegalArgumentException("ChaCha20 key 必须 32 字节");
        if (nonce.length != 12) throw new IllegalArgumentException("ChaCha20 nonce 必须 12 字节");
        if (aad == null) aad = new byte[0];
        byte[] polyKeyBlock = new byte[64];
        block(key, 0, nonce, polyKeyBlock);
        byte[] polyKey = Arrays.copyOf(polyKeyBlock, 32);
        byte[] out = new byte[plaintext.length + 16];
        byte[] stream = new byte[64];
        int counter = 1;
        int off = 0;
        while (off < plaintext.length) {
            block(key, counter++, nonce, stream);
            int n = Math.min(64, plaintext.length - off);
            for (int i = 0; i < n; i++) {
                out[off + i] = (byte) (plaintext[off + i] ^ stream[i]);
            }
            off += n;
        }
        byte[] tag = poly1305(polyKey, aeadMacData(aad, Arrays.copyOf(out, plaintext.length)));
        System.arraycopy(tag, 0, out, plaintext.length, 16);
        return out;
    }

    public static byte[] decrypt(byte[] key, byte[] nonce, byte[] aad, byte[] ciphertextWithTag)
            throws CryptoException {
        if (key.length != 32) throw new IllegalArgumentException("ChaCha20 key 必须 32 字节");
        if (nonce.length != 12) throw new IllegalArgumentException("ChaCha20 nonce 必须 12 字节");
        if (aad == null) aad = new byte[0];
        if (ciphertextWithTag.length < 16) throw new CryptoException("密文过短");
        int ctLen = ciphertextWithTag.length - 16;
        byte[] ct = Arrays.copyOf(ciphertextWithTag, ctLen);
        byte[] tag = Arrays.copyOfRange(ciphertextWithTag, ctLen, ciphertextWithTag.length);
        byte[] polyKeyBlock = new byte[64];
        block(key, 0, nonce, polyKeyBlock);
        byte[] polyKey = Arrays.copyOf(polyKeyBlock, 32);
        byte[] expected = poly1305(polyKey, aeadMacData(aad, ct));
        if (!CryptoUtil.constantTimeEquals(expected, tag)) {
            throw new CryptoException("ChaCha20-Poly1305 认证失败");
        }
        byte[] out = new byte[ctLen];
        byte[] stream = new byte[64];
        int counter = 1;
        int off = 0;
        while (off < ctLen) {
            block(key, counter++, nonce, stream);
            int n = Math.min(64, ctLen - off);
            for (int i = 0; i < n; i++) {
                out[off + i] = (byte) (ct[off + i] ^ stream[i]);
            }
            off += n;
        }
        return out;
    }

    public static byte[] poly1305ForTest(byte[] key32, byte[] msg) {
        return poly1305(key32, msg);
    }

    public static byte[] blockForTest(byte[] key, int counter, byte[] nonce) {
        byte[] out = new byte[64];
        block(key, counter, nonce, out);
        return out;
    }
}
