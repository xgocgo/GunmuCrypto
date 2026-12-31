import com.gunmu.crypto.engine.*;

import java.io.File;
import java.security.SecureRandom;

/** 开发期 CLI：和 App 使用同一套引擎，方便先在电脑上验证。 */
public class EncryptApkCli {
    public static void main(String[] args) throws Exception {
        if (args.length < 9) {
            System.out.println("usage: EncryptApkCli in.apk out.apk method keystore storePass alias keyPass minSdk flags");
            System.out.println("flags bits: 1 sig-check, 2 anti-debug, 4 debug-log, 8 vm, "
                    + "16 proxy, 32 root, 64 xposed, 128 multi-app, 256 secure-screen, "
                    + "512 user-CA, 1024 VPN, 2048 frida, 4096 test-mode");
            System.exit(1);
        }
        File input = new File(args[0]);
        File output = new File(args[1]);
        String method = args[2];
        KeystoreMaterial signer = KeystoreUtil.load(new File(args[3]), args[4], args[5], args[6]);
        int minSdk = Integer.parseInt(args[7]);
        int flags = Integer.parseInt(args[8]);
        File unsigned = new File(output.getParentFile(), output.getName() + ".unsigned");
        byte[] loaderDex = CryptoUtil.readAll(new java.io.FileInputStream(
                "app/src/main/assets/loader.dex"));
        DexContainer.Bundle bundle = DexContainer.fromApk(input);
        long t0 = System.nanoTime();
        Encrypted enc = CryptoEngine.encrypt(bundle.container, method, new SecureRandom());
        enc.flags = flags;
        enc.sigSha256 = CryptoUtil.fromHex(signer.certSha256());
        long encryptMs = (System.nanoTime() - t0) / 1_000_000;
        ApkPackager.PackResult pr = ApkPackager.packageApk(input, enc, loaderDex, unsigned);
        t0 = System.nanoTime();
        ApkSignerUtil.sign(unsigned, output, signer, minSdk);
        long signMs = (System.nanoTime() - t0) / 1_000_000;
        System.out.println("input=" + input.length() + " output=" + output.length()
                + " payload=" + enc.payload.length + " encrypt=" + encryptMs + "ms sign=" + signMs
                + "ms origApp=[" + pr.originalApplication + "] cert="
                + ApkSignerUtil.signerCertSha256(output));
    }
}
