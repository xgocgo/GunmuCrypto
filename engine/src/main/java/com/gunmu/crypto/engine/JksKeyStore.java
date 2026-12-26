package com.gunmu.crypto.engine;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** 读取 Java JKS（JDKKeyProtector）格式密钥库，纯 Java。 */
public final class JksKeyStore {
    private static final int MAGIC = 0xFEEDFEED;

    private JksKeyStore() {
    }

    private static final class RawEntry {
        int tag;
        String alias;
        byte[] key;
        List<X509Certificate> chain = new ArrayList<>();
    }

    public static KeystoreMaterial load(File file, char[] storePass, String alias,
                                        char[] keyPass) throws Exception {
        List<RawEntry> entries = read(file);
        RawEntry chosen = null;
        String want = alias == null ? "" : alias.trim();
        for (RawEntry e : entries) {
            if (e.tag != 1) continue;
            if (!want.isEmpty() && !e.alias.equalsIgnoreCase(want)) continue;
            chosen = e;
            break;
        }
        if (chosen == null) {
            StringBuilder all = new StringBuilder();
            for (RawEntry e : entries) {
                if (e.tag == 1) {
                    if (all.length() > 0) all.append(", ");
                    all.append(e.alias);
                }
            }
            throw new IllegalArgumentException("找不到该私钥 alias，可用私钥 alias: " + all);
        }
        if (storePass == null) storePass = new char[0];
        if (keyPass == null || keyPass.length == 0) keyPass = storePass;
        byte[] pkcs8 = decryptJksKey(chosen.key, keyPass);
        String alg = chosen.chain.isEmpty() ? "RSA" : chosen.chain.get(0).getPublicKey().getAlgorithm();
        PrivateKey key = privateKey(pkcs8, alg);
        return new KeystoreMaterial(key, chosen.chain, chosen.alias, "JKS");
    }

    private static List<RawEntry> read(File file) throws Exception {
        List<RawEntry> entries = new ArrayList<>();
        try (DataInputStream in = new DataInputStream(new FileInputStream(file))) {
            int magic = in.readInt();
            if (magic != MAGIC) throw new IllegalArgumentException("不是 JKS 密钥库");
            int version = in.readInt();
            if (version != 1 && version != 2) throw new IllegalArgumentException("JKS 版本不支持");
            int count = in.readInt();
            if (count < 0 || count > 10000) throw new IllegalArgumentException("JKS 条目异常");
            for (int i = 0; i < count; i++) {
                RawEntry e = new RawEntry();
                e.tag = in.readInt();
                e.alias = in.readUTF();
                in.readLong();
                if (e.tag == 1) {
                    int keyLen = in.readInt();
                    if (keyLen < 0 || keyLen > 16 * 1024 * 1024) throw new IllegalArgumentException("JKS 私钥长度异常");
                    e.key = new byte[keyLen];
                    in.readFully(e.key);
                    int certCount = in.readInt();
                    if (certCount < 0 || certCount > 100) throw new IllegalArgumentException("JKS 证书链异常");
                    for (int c = 0; c < certCount; c++) {
                        String type = in.readUTF();
                        int len = in.readInt();
                        if (len < 0 || len > 16 * 1024 * 1024) throw new IllegalArgumentException("JKS 证书长度异常");
                        byte[] cert = new byte[len];
                        in.readFully(cert);
                        e.chain.add(toCert(cert));
                    }
                } else if (e.tag == 2) {
                    String type = in.readUTF();
                    int len = in.readInt();
                    if (len < 0 || len > 16 * 1024 * 1024) throw new IllegalArgumentException("JKS 证书长度异常");
                    byte[] cert = new byte[len];
                    in.readFully(cert);
                    e.chain.add(toCert(cert));
                } else {
                    throw new IllegalArgumentException("未知 JKS 条目类型: " + e.tag);
                }
                entries.add(e);
            }
        }
        return entries;
    }

    private static X509Certificate toCert(byte[] der) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der));
    }

    private static PrivateKey privateKey(byte[] pkcs8, String alg) throws Exception {
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(pkcs8);
        String[] algs = {alg, "RSA", "EC", "DSA"};
        Exception last = null;
        for (String a : algs) {
            try {
                return KeyFactory.getInstance(a).generatePrivate(spec);
            } catch (Exception e) {
                last = e;
            }
        }
        throw last;
    }

    private static byte[] decryptJksKey(byte[] epki, char[] password) throws Exception {
        byte[] encryptedData = extractEncryptedData(epki);
        if (encryptedData.length < 40 + 8) throw new IllegalArgumentException("JKS 私钥数据过短");
        byte[] salt = new byte[20];
        System.arraycopy(encryptedData, 0, salt, 0, 20);
        int encLen = encryptedData.length - 40;
        byte[] encryptedKey = new byte[encLen];
        System.arraycopy(encryptedData, 20, encryptedKey, 0, encLen);
        byte[] checksum = new byte[20];
        System.arraycopy(encryptedData, 20 + encLen, checksum, 0, 20);
        byte[] passBytes = passwordBytes(password);
        int rounds = (encLen + 19) / 20;
        byte[] digest = salt;
        byte[] stream = new byte[encLen];
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        int off = 0;
        for (int i = 0; i < rounds; i++) {
            md.update(passBytes);
            md.update(digest);
            digest = md.digest();
            md.reset();
            int n = Math.min(20, encLen - off);
            System.arraycopy(digest, 0, stream, off, n);
            off += n;
        }
        byte[] plain = new byte[encLen];
        for (int i = 0; i < encLen; i++) plain[i] = (byte) (encryptedKey[i] ^ stream[i]);
        md.update(passBytes);
        md.update(plain);
        byte[] check = md.digest();
        if (!CryptoUtil.constantTimeEquals(check, checksum)) {
            throw new IllegalArgumentException("JKS 密钥口令错误（或 storepass/keypass 不一致）");
        }
        return plain;
    }

    private static byte[] passwordBytes(char[] password) {
        byte[] out = new byte[password.length * 2];
        int j = 0;
        for (char c : password) {
            out[j++] = (byte) (c >> 8);
            out[j++] = (byte) c;
        }
        return out;
    }

    private static byte[] extractEncryptedData(byte[] der) throws Exception {
        DerReader r = new DerReader(der, 0, der.length);
        r.expect(0x30);
        int seqEnd = r.pos + r.length();
        r.expect(0x30);
        int algLen = r.length();
        r.pos += algLen;
        r.expect(0x04);
        int len = r.length();
        if (r.pos + len > der.length) throw new IllegalArgumentException("JKS EPKI 越界");
        byte[] out = new byte[len];
        System.arraycopy(der, r.pos, out, 0, len);
        return out;
    }

    private static final class DerReader {
        final byte[] buf;
        int pos;
        final int end;

        DerReader(byte[] buf, int pos, int end) {
            this.buf = buf;
            this.pos = pos;
            this.end = end;
        }

        void expect(int tag) {
            if (pos >= end || (buf[pos] & 0xff) != tag) throw new IllegalArgumentException("DER 标识错误");
            pos++;
        }

        int length() {
            int b = buf[pos++] & 0xff;
            if (b < 0x80) return b;
            int n = b & 0x7f;
            if (n == 0 || n > 4) throw new IllegalArgumentException("DER 长度异常");
            int v = 0;
            for (int i = 0; i < n; i++) v = (v << 8) | (buf[pos++] & 0xff);
            return v;
        }
    }
}
