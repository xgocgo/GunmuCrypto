package com.gunmu.crypto.engine;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** RFC 5869 HKDF-SHA256。 */
public final class Hkdf {
    private Hkdf() {
    }

    public static byte[] hmacSha256(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA256 不可用", e);
        }
    }

    public static byte[] derive(byte[] ikm, byte[] salt, String info, int length) {
        if (length < 1 || length > 255 * 32) throw new IllegalArgumentException("bad hkdf length");
        byte[] realSalt = (salt == null || salt.length == 0) ? new byte[32] : salt;
        byte[] prk = hmacSha256(realSalt, ikm);
        byte[] infoBytes = info == null ? new byte[0] : CryptoUtil.utf8(info);
        byte[] out = new byte[length];
        byte[] t = new byte[0];
        int off = 0;
        int counter = 1;
        while (off < length) {
            byte[] input = CryptoUtil.concat(t, infoBytes, new byte[]{(byte) counter});
            t = hmacSha256(prk, input);
            int take = Math.min(t.length, length - off);
            System.arraycopy(t, 0, out, off, take);
            off += take;
            counter++;
        }
        return out;
    }
}
