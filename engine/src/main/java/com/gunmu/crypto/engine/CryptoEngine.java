package com.gunmu.crypto.engine;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

/** 对 DEX 容器进行多层对称加密，并可用 RSA / ECDH / ML-KEM 封装数据密钥。 */
public final class CryptoEngine {
    private static final Map<String, Scheme> SCHEMES = new LinkedHashMap<>();

    private static final class Scheme {
        final String[] layers;
        final String wrap;

        Scheme(String[] layers, String wrap) {
            this.layers = layers;
            this.wrap = wrap;
        }
    }

    static {
        SCHEMES.put("aes128gcm", new Scheme(new String[]{"aes-gcm-128"}, "raw"));
        SCHEMES.put("aes256gcm", new Scheme(new String[]{"aes-gcm-256"}, "raw"));
        SCHEMES.put("aes128ctrhmac", new Scheme(new String[]{"aes-ctr-hmac-128"}, "raw"));
        SCHEMES.put("aes256cbchmac", new Scheme(new String[]{"aes-cbc-hmac-256"}, "raw"));
        SCHEMES.put("chacha20", new Scheme(new String[]{"chacha20-poly1305"}, "raw"));
        SCHEMES.put("aes256gcm-rsa2048", new Scheme(new String[]{"aes-gcm-256"}, "rsa-oaep-2048"));
        SCHEMES.put("aes256gcm-rsa4096", new Scheme(new String[]{"aes-gcm-256"}, "rsa-oaep-4096"));
        SCHEMES.put("aes256gcm-ecdh", new Scheme(new String[]{"aes-gcm-256"}, "ecdh-p256"));
        SCHEMES.put("aes256gcm-mlkem768", new Scheme(new String[]{"aes-gcm-256"}, "mlkem768"));
        SCHEMES.put("aes256gcm-mlkem768-x25519",
                new Scheme(new String[]{"aes-gcm-256"}, "mlkem768-x25519"));
        SCHEMES.put("aes256gcm-chacha20",
                new Scheme(new String[]{"aes-gcm-256", "chacha20-poly1305"}, "raw"));
        SCHEMES.put("aes256gcm-rsa2048-chacha20",
                new Scheme(new String[]{"aes-gcm-256", "chacha20-poly1305"}, "rsa-oaep-2048"));
        SCHEMES.put("aes256gcm-mlkem768-chacha20",
                new Scheme(new String[]{"aes-gcm-256", "chacha20-poly1305"}, "mlkem768"));
        SCHEMES.put("aes128gcm-rsa2048", new Scheme(new String[]{"aes-gcm-128"}, "rsa-oaep-2048"));
    }

    private CryptoEngine() {
    }

    public static String[] schemeIds() {
        return SCHEMES.keySet().toArray(new String[0]);
    }

    public static Encrypted encrypt(byte[] plaintext, String schemeId, SecureRandom rng)
            throws Exception {
        Scheme scheme = SCHEMES.get(schemeId);
        if (scheme == null) throw new IllegalArgumentException("未知加密方案: " + schemeId);
        byte[] dek = new byte[32];
        rng.nextBytes(dek);
        Encrypted out = new Encrypted();
        out.methodId = schemeId;
        byte[] data = plaintext;
        for (int i = 0; i < scheme.layers.length; i++) {
            String id = scheme.layers[i];
            Encrypted.Layer layer = new Encrypted.Layer();
            layer.id = id;
            data = encryptLayer(data, id, dek, i, layer, rng);
            out.layers.add(layer);
        }
        out.payload = data;
        out.wrap = wrap(dek, scheme.wrap, rng);
        return out;
    }

    public static byte[] decrypt(byte[] payload, Encrypted meta) throws Exception {
        if (meta.wrap == null) throw new CryptoException("缺少密钥封装信息");
        byte[] dek = unwrap(meta.wrap);
        byte[] data = payload;
        for (int i = meta.layers.size() - 1; i >= 0; i--) {
            Encrypted.Layer layer = meta.layers.get(i);
            data = decryptLayer(data, layer.id, dek, i, layer);
        }
        return data;
    }

    private static int keyLength(String layerId) throws CryptoException {
        switch (layerId) {
            case "aes-gcm-128":
            case "aes-ctr-hmac-128":
                return 16;
            case "aes-gcm-256":
            case "aes-cbc-hmac-256":
            case "chacha20-poly1305":
                return 32;
            default:
                throw new CryptoException("未知加密层: " + layerId);
        }
    }

    private static byte[] encryptLayer(byte[] data, String id, byte[] dek, int index,
                                       Encrypted.Layer layer, SecureRandom rng) throws Exception {
        int keyLen = keyLength(id);
        byte[] key = Hkdf.derive(dek, null, "gm/enc/" + index + "/" + id, keyLen);
        if ("aes-gcm-128".equals(id) || "aes-gcm-256".equals(id)) {
            byte[] iv = new byte[12];
            rng.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(128, iv));
            layer.iv = iv;
            return cipher.doFinal(data);
        }
        if ("chacha20-poly1305".equals(id)) {
            byte[] nonce = new byte[12];
            rng.nextBytes(nonce);
            layer.iv = nonce;
            return ChaCha20Poly1305.encrypt(key, nonce, new byte[0], data);
        }
        if ("aes-cbc-hmac-256".equals(id) || "aes-ctr-hmac-128".equals(id)) {
            byte[] iv = new byte[16];
            rng.nextBytes(iv);
            byte[] encKey = key;
            byte[] macKey = Hkdf.derive(dek, null, "gm/mac/" + index + "/" + id, 32);
            Cipher cipher = Cipher.getInstance("aes-cbc-hmac-256".equals(id)
                    ? "AES/CBC/PKCS5Padding" : "AES/CTR/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(encKey, "AES"),
                    new IvParameterSpec(iv));
            byte[] ct = cipher.doFinal(data);
            layer.iv = iv;
            layer.mac = Hkdf.hmacSha256(macKey, CryptoUtil.concat(iv, ct));
            return ct;
        }
        throw new CryptoException("未知加密层: " + id);
    }

    private static byte[] decryptLayer(byte[] data, String id, byte[] dek, int index,
                                       Encrypted.Layer layer) throws Exception {
        int keyLen = keyLength(id);
        byte[] key = Hkdf.derive(dek, null, "gm/enc/" + index + "/" + id, keyLen);
        if ("aes-gcm-128".equals(id) || "aes-gcm-256".equals(id)) {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(128, layer.iv));
            return cipher.doFinal(data);
        }
        if ("chacha20-poly1305".equals(id)) {
            return ChaCha20Poly1305.decrypt(key, layer.iv, new byte[0], data);
        }
        if ("aes-cbc-hmac-256".equals(id) || "aes-ctr-hmac-128".equals(id)) {
            byte[] macKey = Hkdf.derive(dek, null, "gm/mac/" + index + "/" + id, 32);
            byte[] expected = Hkdf.hmacSha256(macKey, CryptoUtil.concat(layer.iv, data));
            if (!CryptoUtil.constantTimeEquals(expected, layer.mac)) {
                throw new CryptoException("HMAC 校验失败");
            }
            Cipher cipher = Cipher.getInstance("aes-cbc-hmac-256".equals(id)
                    ? "AES/CBC/PKCS5Padding" : "AES/CTR/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new IvParameterSpec(layer.iv));
            return cipher.doFinal(data);
        }
        throw new CryptoException("未知加密层: " + id);
    }

    private static Encrypted.Wrap wrap(byte[] dek, String type, SecureRandom rng)
            throws Exception {
        Encrypted.Wrap w = new Encrypted.Wrap();
        w.type = type;
        if ("raw".equals(type)) {
            w.sk = dek.clone();
            return w;
        }
        if ("rsa-oaep-2048".equals(type) || "rsa-oaep-4096".equals(type)) {
            int bits = "rsa-oaep-2048".equals(type) ? 2048 : 4096;
            KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
            gen.initialize(bits, rng);
            KeyPair pair = gen.generateKeyPair();
            w.sk = pair.getPrivate().getEncoded();
            w.wrapped = rsaOaep(pair.getPublic(), Cipher.ENCRYPT_MODE, dek);
            return w;
        }
        if ("ecdh-p256".equals(type)) {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
            gen.initialize(new ECGenParameterSpec("secp256r1"), rng);
            KeyPair staticPair = gen.generateKeyPair();
            KeyPair ephPair = gen.generateKeyPair();
            byte[] shared = ecdh(staticPair.getPrivate(), ephPair.getPublic());
            byte[] kek = Hkdf.derive(shared, null, "gm/wrap/ecdh-p256", 32);
            byte[][] wrapped = aesGcmWrap(kek, dek, rng);
            w.sk = staticPair.getPrivate().getEncoded();
            w.epk = ephPair.getPublic().getEncoded();
            w.iv = wrapped[0];
            w.wrapped = wrapped[1];
            return w;
        }
        if ("mlkem768".equals(type)) {
            byte[][] kp = MLKEM.keygen(rng);
            byte[][] encap = MLKEM.encapsulate(kp[0], rng);
            byte[] kek = Hkdf.derive(encap[0], null, "gm/wrap/mlkem768", 32);
            byte[][] wrapped = aesGcmWrap(kek, dek, rng);
            w.sk = kp[1];
            w.ct = encap[1];
            w.iv = wrapped[0];
            w.wrapped = wrapped[1];
            return w;
        }
        if ("mlkem768-x25519".equals(type)) {
            byte[][] kp = MLKEM.keygen(rng);
            byte[][] encap = MLKEM.encapsulate(kp[0], rng);
            byte[] xStaticSk = new byte[32];
            byte[] xEphSk = new byte[32];
            rng.nextBytes(xStaticSk);
            rng.nextBytes(xEphSk);
            byte[] xStaticPk = X25519.publicFromPrivate(xStaticSk);
            byte[] xEphPk = X25519.publicFromPrivate(xEphSk);
            byte[] xShared = X25519.scalarMult(xEphSk, xStaticPk);
            byte[] kek = Hkdf.derive(CryptoUtil.concat(encap[0], xShared), null,
                    "gm/wrap/mlkem768-x25519", 32);
            byte[][] wrapped = aesGcmWrap(kek, dek, rng);
            w.sk = CryptoUtil.concat(kp[1], xStaticSk);
            w.epk = xEphPk;
            w.ct = encap[1];
            w.iv = wrapped[0];
            w.wrapped = wrapped[1];
            return w;
        }
        throw new CryptoException("未知封装类型: " + type);
    }

    private static byte[] unwrap(Encrypted.Wrap w) throws Exception {
        if ("raw".equals(w.type)) {
            if (w.sk == null || w.sk.length != 32) throw new CryptoException("原始密钥长度错误");
            return w.sk;
        }
        if ("rsa-oaep-2048".equals(w.type) || "rsa-oaep-4096".equals(w.type)) {
            KeyFactory kf = KeyFactory.getInstance("RSA");
            PrivateKey key = kf.generatePrivate(new PKCS8EncodedKeySpec(w.sk));
            return rsaOaep(key, Cipher.DECRYPT_MODE, w.wrapped);
        }
        if ("ecdh-p256".equals(w.type)) {
            KeyFactory kf = KeyFactory.getInstance("EC");
            PrivateKey sk = kf.generatePrivate(new PKCS8EncodedKeySpec(w.sk));
            PublicKey epk = kf.generatePublic(new X509EncodedKeySpec(w.epk));
            byte[] shared = ecdh(sk, epk);
            byte[] kek = Hkdf.derive(shared, null, "gm/wrap/ecdh-p256", 32);
            return aesGcmUnwrap(kek, w.iv, w.wrapped);
        }
        if ("mlkem768".equals(w.type)) {
            byte[] shared = MLKEM.decapsulate(w.sk, w.ct);
            byte[] kek = Hkdf.derive(shared, null, "gm/wrap/mlkem768", 32);
            return aesGcmUnwrap(kek, w.iv, w.wrapped);
        }
        if ("mlkem768-x25519".equals(w.type)) {
            if (w.sk.length != MLKEM.DK_BYTES + 32) throw new CryptoException("混合密钥长度错误");
            byte[] kemSk = Arrays.copyOfRange(w.sk, 0, MLKEM.DK_BYTES);
            byte[] xStaticSk = Arrays.copyOfRange(w.sk, MLKEM.DK_BYTES, w.sk.length);
            byte[] kemShared = MLKEM.decapsulate(kemSk, w.ct);
            byte[] xShared = X25519.scalarMult(xStaticSk, w.epk);
            byte[] kek = Hkdf.derive(CryptoUtil.concat(kemShared, xShared), null,
                    "gm/wrap/mlkem768-x25519", 32);
            return aesGcmUnwrap(kek, w.iv, w.wrapped);
        }
        throw new CryptoException("未知封装类型: " + w.type);
    }

    private static byte[] rsaOaep(java.security.Key key, int mode, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPPadding");
        OAEPParameterSpec spec = new OAEPParameterSpec("SHA-256", "MGF1",
                MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
        cipher.init(mode, key, spec);
        return cipher.doFinal(data);
    }

    private static byte[] ecdh(PrivateKey sk, PublicKey pk) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(sk);
        ka.doPhase(pk, true);
        return ka.generateSecret();
    }

    private static byte[][] aesGcmWrap(byte[] kek, byte[] plain, SecureRandom rng)
            throws Exception {
        byte[] iv = new byte[12];
        rng.nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(kek, "AES"),
                new GCMParameterSpec(128, iv));
        return new byte[][]{iv, cipher.doFinal(plain)};
    }

    private static byte[] aesGcmUnwrap(byte[] kek, byte[] iv, byte[] wrapped) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(kek, "AES"),
                new GCMParameterSpec(128, iv));
        return cipher.doFinal(wrapped);
    }
}
