import com.gunmu.crypto.engine.*;

import java.io.File;
import java.security.SecureRandom;
import java.security.MessageDigest;

public class BuildTestApk {
    public static void main(String[] args) throws Exception {
        String method = args.length > 0 ? args[0] : "aes256gcm";
        File input = new File(args.length > 1 ? args[1] : "testapp/build/OriginalTest.apk");
        File outDir = new File("/tmp/gm_test");
        outDir.mkdirs();
        File unsigned = new File(outDir, "unsigned.apk");
        File signed = new File(outDir, "TestEncrypted.apk");
        byte[] loaderDex = CryptoUtil.readAll(new java.io.FileInputStream(
                "app/src/main/assets/loader.dex"));
        KeystoreMaterial signer = KeystoreUtil.load(
                new File("testapp/testkey.p12"), "123456", "test", "123456");
        ApkInspector.Info info = ApkInspector.inspect(input);
        System.out.println("apk=" + info.apkBytes + " dex=" + info.dexCount + "/" + info.dexUncompressed
                + " app=[" + info.originalApplication + "] resources=" + info.hasResources);
        DexContainer.Bundle bundle = DexContainer.fromApk(input);
        System.out.println("container=" + bundle.container.length + " dex=" + bundle.dexCount);
        long t0 = System.nanoTime();
        Encrypted enc = CryptoEngine.encrypt(bundle.container, method, new SecureRandom());
        enc.flags = Encrypted.FLAG_SIGNATURE_CHECK;
        enc.sigSha256 = CryptoUtil.fromHex(signer.certSha256());
        long encMs = (System.nanoTime() - t0) / 1_000_000;
        System.out.println("encrypted payload=" + enc.payload.length + " meta=" + enc.encodeMeta().length
                + " time=" + encMs + "ms");
        ApkPackager.PackResult pr = ApkPackager.packageApk(input, enc, loaderDex, unsigned);
        System.out.println("packed unsigned=" + unsigned.length() + " origApp=[" + pr.originalApplication
                + "] assets=" + pr.entryCount);
        t0 = System.nanoTime();
        ApkSignerUtil.sign(unsigned, signed, signer, 21);
        long signMs = (System.nanoTime() - t0) / 1_000_000;
        System.out.println("signed=" + signed.getAbsolutePath() + " size=" + signed.length()
                + " sign=" + signMs + "ms");
        String cert = ApkSignerUtil.signerCertSha256(signed);
        System.out.println("signed cert=" + cert + " matches=" + signer.certSha256().equals(cert));
        // 回读签名验证
        try {
            com.android.apksig.ApkVerifier.Result r =
                    new com.android.apksig.ApkVerifier.Builder(signed).build().verify();
            System.out.println("verified=" + r.isVerified() + " v1=" + r.isVerifiedUsingV1Scheme()
                    + " v2=" + r.isVerifiedUsingV2Scheme() + " v3=" + r.isVerifiedUsingV3Scheme());
        } catch (Throwable t) {
            System.out.println("verify error " + t);
        }
    }
}
