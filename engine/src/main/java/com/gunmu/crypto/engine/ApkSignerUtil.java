package com.gunmu.crypto.engine;

import com.android.apksig.ApkSigner;
import com.android.apksig.ApkVerifier;

import java.io.File;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public final class ApkSignerUtil {
    private ApkSignerUtil() {
    }

    public static void sign(File unsignedApk, File signedApk, KeystoreMaterial material,
                            int minSdk) throws Exception {
        PrivateKey key = material.privateKey;
        List<X509Certificate> chain = material.chain;
        ApkSigner.SignerConfig signerConfig =
                new ApkSigner.SignerConfig.Builder(material.alias, key, chain).build();
        ApkSigner signer = new ApkSigner.Builder(Collections.singletonList(signerConfig))
                .setInputApk(unsignedApk)
                .setOutputApk(signedApk)
                .setMinSdkVersion(Math.max(21, minSdk))
                .setV1SigningEnabled(true)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .setV4SigningEnabled(false)
                .setOtherSignersSignaturesPreserved(false)
                .build();
        signer.sign();
    }

    /** 读取 APK 的签名证书 SHA-256；失败返回 null。 */
    public static String signerCertSha256(File apk) {
        for (int min : new int[]{21, 24, 28, 29, 34}) {
            try {
                ApkVerifier.Result result = new ApkVerifier.Builder(apk)
                        .setMinCheckedPlatformVersion(min)
                        .build()
                        .verify();
                List<X509Certificate> certs = result.getSignerCertificates();
                if (certs != null && !certs.isEmpty()) {
                    return CryptoUtil.hex(java.security.MessageDigest.getInstance("SHA-256")
                            .digest(certs.get(0).getEncoded()));
                }
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    public static String sha256Cert(X509Certificate cert) throws Exception {
        return CryptoUtil.hex(java.security.MessageDigest.getInstance("SHA-256")
                .digest(cert.getEncoded()));
    }
}
