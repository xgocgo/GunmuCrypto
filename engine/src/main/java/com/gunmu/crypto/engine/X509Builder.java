package com.gunmu.crypto.engine;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.TimeZone;

/** 生成自签名的 RSA-2048 签名证书，供“一键生成签名”使用。 */
public final class X509Builder {
    private X509Builder() {
    }

    public static X509Certificate selfSigned(KeyPair pair, String commonName) throws Exception {
        byte[] alg = seq(oid("1.2.840.113549.1.1.11"), new byte[]{0x05, 0x00});
        String cn = (commonName == null || commonName.isEmpty()) ? "GunmuCrypto" : commonName;
        byte[] name = seq(set(seq(oid("2.5.4.3"), utf8(cn))));
        long now = System.currentTimeMillis();
        byte[] notBefore = utcTime(new Date(now - 86_400_000L));
        byte[] notAfter = utcTime(new Date(now + 20L * 365 * 86_400_000L));
        byte[] validity = seq(notBefore, notAfter);
        byte[] serialBytes = new byte[16];
        new SecureRandom().nextBytes(serialBytes);
        serialBytes[0] &= 0x7f;
        BigInteger serial = new BigInteger(1, serialBytes);
        byte[] tbs = seq(
                der(0xa0, der(0x02, new byte[]{0x02})),
                der(0x02, serial.toByteArray()),
                alg,
                name,
                validity,
                name,
                pair.getPublic().getEncoded()
        );
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(pair.getPrivate());
        signer.update(tbs);
        byte[] sig = signer.sign();
        byte[] sigBits = new byte[sig.length + 1];
        sigBits[0] = 0;
        System.arraycopy(sig, 0, sigBits, 1, sig.length);
        byte[] cert = seq(tbs, alg, der(0x03, sigBits));
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return (X509Certificate) cf.generateCertificate(new java.io.ByteArrayInputStream(cert));
    }

    private static byte[] der(int tag, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        writeLength(out, content.length);
        out.write(content, 0, content.length);
        return out.toByteArray();
    }

    private static void writeLength(ByteArrayOutputStream out, int len) {
        if (len < 0x80) {
            out.write(len);
        } else if (len <= 0xff) {
            out.write(0x81);
            out.write(len);
        } else if (len <= 0xffff) {
            out.write(0x82);
            out.write((len >>> 8) & 0xff);
            out.write(len & 0xff);
        } else {
            out.write(0x83);
            out.write((len >>> 16) & 0xff);
            out.write((len >>> 8) & 0xff);
            out.write(len & 0xff);
        }
    }

    private static byte[] seq(byte[]... parts) {
        return der(0x30, concat(parts));
    }

    private static byte[] set(byte[]... parts) {
        return der(0x31, concat(parts));
    }

    private static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        byte[] out = new byte[n];
        int off = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, off, p.length);
            off += p.length;
        }
        return out;
    }

    private static byte[] utf8(String s) {
        return der(0x0c, s.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    private static byte[] utcTime(Date date) {
        SimpleDateFormat f = new SimpleDateFormat("yyMMddHHmmss'Z'");
        f.setTimeZone(TimeZone.getTimeZone("UTC"));
        return der(0x17, f.format(date).getBytes(java.nio.charset.StandardCharsets.US_ASCII));
    }

    private static byte[] oid(String dotted) {
        String[] parts = dotted.split("\\.");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(Integer.parseInt(parts[0]) * 40 + Integer.parseInt(parts[1]));
        for (int i = 2; i < parts.length; i++) {
            long v = Long.parseLong(parts[i]);
            if (v < 128) {
                out.write((int) v);
            } else {
                byte[] tmp = new byte[10];
                int n = 0;
                while (v > 0) {
                    tmp[n++] = (byte) (v & 0x7f);
                    v >>= 7;
                }
                for (int j = n - 1; j >= 0; j--) {
                    out.write(tmp[j] | (j == 0 ? 0 : 0x80));
                }
            }
        }
        return der(0x06, out.toByteArray());
    }
}
