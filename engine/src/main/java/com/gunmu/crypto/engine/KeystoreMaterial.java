package com.gunmu.crypto.engine;

import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;

public final class KeystoreMaterial {
    public final PrivateKey privateKey;
    public final List<X509Certificate> chain;
    public final String alias;
    public final String source;

    public KeystoreMaterial(PrivateKey privateKey, List<X509Certificate> chain,
                            String alias, String source) {
        this.privateKey = privateKey;
        this.chain = new ArrayList<>(chain);
        this.alias = alias;
        this.source = source;
    }

    public X509Certificate cert() {
        return chain.get(0);
    }

    public String certSha256() {
        try {
            return CryptoUtil.hex(java.security.MessageDigest.getInstance("SHA-256")
                    .digest(cert().getEncoded()));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
