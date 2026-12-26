package com.gunmu.crypto.engine;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;

public final class KeystoreUtil {
    private KeystoreUtil() {
    }

    public static KeystoreMaterial load(File file, String storePass, String alias,
                                        String keyPass) throws Exception {
        if (!file.exists()) throw new IllegalArgumentException("密钥库文件不存在");
        byte[] head = new byte[4];
        try (FileInputStream in = new FileInputStream(file)) {
            int n = in.read(head);
            if (n < 4) throw new IllegalArgumentException("密钥库文件过短");
        }
        int magic = ((head[0] & 0xff) << 24) | ((head[1] & 0xff) << 16)
                | ((head[2] & 0xff) << 8) | (head[3] & 0xff);
        char[] sp = storePass == null ? new char[0] : storePass.toCharArray();
        char[] kp = (keyPass == null || keyPass.isEmpty()) ? sp : keyPass.toCharArray();
        if (magic == 0xFEEDFEED) {
            return JksKeyStore.load(file, sp, alias, kp);
        }
        try {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (FileInputStream in = new FileInputStream(file)) {
                ks.load(in, sp);
            }
            String chosen = null;
            String want = alias == null ? "" : alias.trim();
            Enumeration<String> en = ks.aliases();
            List<String> available = new ArrayList<>();
            while (en.hasMoreElements()) {
                String a = en.nextElement();
                if (!ks.isKeyEntry(a)) continue;
                available.add(a);
                if (chosen == null) chosen = a;
                if (!want.isEmpty() && a.equalsIgnoreCase(want)) chosen = a;
            }
            if (chosen == null) {
                throw new IllegalArgumentException("PKCS12 中找不到私钥 alias，可用 alias: " + available);
            }
            if (!want.isEmpty() && !chosen.equalsIgnoreCase(want)) {
                throw new IllegalArgumentException("找不到 alias " + want + "，可用 alias: " + available);
            }
            java.security.Key key = ks.getKey(chosen, kp);
            if (!(key instanceof PrivateKey)) throw new IllegalArgumentException("alias 不是私钥条目");
            Certificate[] chain = ks.getCertificateChain(chosen);
            if (chain == null || chain.length == 0) {
                Certificate c = ks.getCertificate(chosen);
                if (c == null) throw new IllegalArgumentException("找不到证书");
                chain = new Certificate[]{c};
            }
            List<X509Certificate> certs = new ArrayList<>();
            for (Certificate c : chain) certs.add((X509Certificate) c);
            return new KeystoreMaterial((PrivateKey) key, certs, chosen, "PKCS12");
        } catch (Exception e) {
            // 某些环境使用 .jks 扩展名但实际是 PKCS12，或 KeyStore 类型不支持；再尝试默认类型
            try {
                KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
                try (FileInputStream in = new FileInputStream(file)) {
                    ks.load(in, sp);
                }
                String chosen = null;
                Enumeration<String> en = ks.aliases();
                while (en.hasMoreElements()) {
                    String a = en.nextElement();
                    if (!ks.isKeyEntry(a)) continue;
                    if (chosen == null) chosen = a;
                    if (alias != null && !alias.trim().isEmpty() && a.equalsIgnoreCase(alias.trim())) {
                        chosen = a;
                    }
                }
                if (chosen == null) throw e;
                PrivateKey key = (PrivateKey) ks.getKey(chosen, kp);
                Certificate[] chain = ks.getCertificateChain(chosen);
                List<X509Certificate> certs = new ArrayList<>();
                if (chain != null) {
                    for (Certificate c : chain) certs.add((X509Certificate) c);
                } else {
                    certs.add((X509Certificate) ks.getCertificate(chosen));
                }
                return new KeystoreMaterial(key, certs, chosen, "KeyStore");
            } catch (Exception ignored) {
                throw e;
            }
        }
    }

    public static KeystoreMaterial generateRsa(int bits, String commonName) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(bits, new SecureRandom());
        KeyPair pair = gen.generateKeyPair();
        X509Certificate cert = X509Builder.selfSigned(pair, commonName);
        List<X509Certificate> chain = new ArrayList<>();
        chain.add(cert);
        return new KeystoreMaterial(pair.getPrivate(), chain, "generated", "GENERATED");
    }

    public static void saveRaw(File keyFile, File certFile, KeystoreMaterial material)
            throws Exception {
        File parent = keyFile.getParentFile();
        if (parent != null) parent.mkdirs();
        try (FileOutputStream out = new FileOutputStream(keyFile)) {
            out.write(material.privateKey.getEncoded());
        }
        try (FileOutputStream out = new FileOutputStream(certFile)) {
            out.write(material.cert().getEncoded());
        }
    }

    public static KeystoreMaterial loadRaw(File keyFile, File certFile) throws Exception {
        byte[] pkcs8;
        byte[] certDer;
        try (FileInputStream in = new FileInputStream(keyFile)) {
            pkcs8 = CryptoUtil.readAll(in);
        }
        try (FileInputStream in = new FileInputStream(certFile)) {
            certDer = CryptoUtil.readAll(in);
        }
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new ByteArrayInputStream(certDer));
        PrivateKey key = java.security.KeyFactory.getInstance("RSA")
                .generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(pkcs8));
        List<X509Certificate> chain = new ArrayList<>();
        chain.add(cert);
        return new KeystoreMaterial(key, chain, "default", "GENERATED");
    }
}
