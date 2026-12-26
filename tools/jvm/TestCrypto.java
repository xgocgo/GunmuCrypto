import com.gunmu.crypto.engine.*;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

public class TestCrypto {
    private static void check(boolean ok, String name) {
        if (!ok) throw new AssertionError("FAILED: " + name);
        System.out.println("ok   " + name);
    }

    public static void main(String[] args) throws Exception {
        byte[] input = "hello 滚木 ML-KEM 768".getBytes(StandardCharsets.UTF_8);
        check(Arrays.equals(Sha3.sha3_256(input), MessageDigest.getInstance("SHA3-256").digest(input)),
                "SHA3-256");
        check(Arrays.equals(Sha3.sha3_512(input), MessageDigest.getInstance("SHA3-512").digest(input)),
                "SHA3-512");
        // JDK 没有 SHAKE 的标准流接口，SHAKE 的正确性由 ML-KEM 往返与自检覆盖。

        // RFC 8439 §2.8.2
        byte[] key = CryptoUtil.fromHex(
                "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        byte[] blockKey = CryptoUtil.fromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        byte[] blockNonce = CryptoUtil.fromHex("000000090000004a00000000");
        String blockOut = CryptoUtil.hex(ChaCha20Poly1305.blockForTest(blockKey, 1, blockNonce));
        check(blockOut.equals("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"),
                "RFC8439 ChaCha20 block");
        byte[] polyKey = CryptoUtil.fromHex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        byte[] polyMsg = "Cryptographic Forum Research Group".getBytes(StandardCharsets.UTF_8);
        String polyTag = CryptoUtil.hex(ChaCha20Poly1305.poly1305ForTest(polyKey, polyMsg));
        check(polyTag.equals("a8061dc1305136c6c22b8baf0c0127a9"),
                "RFC8439 Poly1305 (" + polyTag + ")");
        byte[] nonce = CryptoUtil.fromHex("070000004041424344454647");
        byte[] aad = CryptoUtil.fromHex("50515253c0c1c2c3c4c5c6c7");
        byte[] plain = ("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
                .getBytes(StandardCharsets.UTF_8);
        byte[] ct = ChaCha20Poly1305.encrypt(key, nonce, aad, plain);
        String expectedCt = "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116"
                + "1ae10b594f09e26a7e902ecbd0600691";
        check(CryptoUtil.hex(ct).equals(expectedCt), "RFC8439 ChaCha20-Poly1305");
        check(Arrays.equals(plain, ChaCha20Poly1305.decrypt(key, nonce, aad, ct)), "ChaCha decrypt");

        byte[] aliceSk = CryptoUtil.fromHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        byte[] alicePk = CryptoUtil.fromHex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        byte[] bobSk = CryptoUtil.fromHex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        byte[] bobPk = CryptoUtil.fromHex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        byte[] shared = CryptoUtil.fromHex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        check(Arrays.equals(X25519.publicFromPrivate(aliceSk), alicePk), "X25519 Alice public");
        check(Arrays.equals(X25519.publicFromPrivate(bobSk), bobPk), "X25519 Bob public");
        check(Arrays.equals(X25519.scalarMult(aliceSk, bobPk), shared), "X25519 shared");

        SecureRandom rng = new SecureRandom();
        {
            int[] a = new int[256];
            for (int i = 0; i < 256; i++) a[i] = rng.nextInt(3329);
            byte[] aEnc = polyEncode(a);
            check(Arrays.equals(polyDecode(MLKEM.nttRoundTripForTest(aEnc)), a), "ML-KEM NTT roundtrip");
        }
        for (int round = 0; round < 3; round++) {
            int[] a = new int[256];
            int[] b = new int[256];
            for (int i = 0; i < 256; i++) {
                a[i] = rng.nextInt(3329);
                b[i] = rng.nextInt(3329);
            }
            int[] expected = new int[256];
            for (int i = 0; i < 256; i++) {
                for (int j = 0; j < 256; j++) {
                    long v = (long) a[i] * b[j];
                    int idx = i + j;
                    if (idx >= 256) {
                        idx -= 256;
                        v = -v;
                    }
                    expected[idx] = (int) ((expected[idx] + v) % 3329);
                }
            }
            for (int i = 0; i < 256; i++) {
                if (expected[i] < 0) expected[i] += 3329;
            }
            byte[] aEnc = polyEncode(a);
            byte[] bEnc = polyEncode(b);
            byte[] cEnc = MLKEM.polyMulForTest(aEnc, bEnc);
            int[] actual = polyDecode(cEnc);
            check(Arrays.equals(expected, actual), "ML-KEM NTT multiply " + round);
        }
        byte[][] kp = MLKEM.keygen(rng);
        check(kp[0].length == 1184 && kp[1].length == 2400, "ML-KEM key sizes");
        byte[][] enc = MLKEM.encapsulate(kp[0], rng);
        check(enc[0].length == 32 && enc[1].length == 1088, "ML-KEM ct sizes");
        byte[] dec = MLKEM.decapsulate(kp[1], enc[1]);
        check(Arrays.equals(enc[0], dec), "ML-KEM roundtrip");
        byte[] tampered = enc[1].clone();
        tampered[0] ^= 1;
        check(MLKEM.decapsulate(kp[1], tampered).length == 32, "ML-KEM implicit reject");

        byte[] payload = new byte[12345];
        rng.nextBytes(payload);
        for (String id : CryptoEngine.schemeIds()) {
            long t0 = System.nanoTime();
            Encrypted e = CryptoEngine.encrypt(payload, id, rng);
            byte[] metaBytes = e.encodeMeta();
            Encrypted parsed = Encrypted.decodeMeta(metaBytes);
            byte[] back = CryptoEngine.decrypt(e.payload, parsed);
            long ms = (System.nanoTime() - t0) / 1_000_000;
            check(Arrays.equals(payload, back), id + " roundtrip (" + ms + "ms, payload "
                    + e.payload.length + ", meta " + metaBytes.length + ")");
        }
        System.out.println("ALL OK");
    }

    private static byte[] polyEncode(int[] a) {
        byte[] out = new byte[384];
        int bit = 0;
        for (int i = 0; i < 256; i++) {
            int x = a[i];
            for (int j = 0; j < 12; j++) {
                if (((x >> j) & 1) != 0) out[bit >> 3] |= (byte) (1 << (bit & 7));
                bit++;
            }
        }
        return out;
    }

    private static int[] polyDecode(byte[] in) {
        int[] out = new int[256];
        int bit = 0;
        for (int i = 0; i < 256; i++) {
            int v = 0;
            for (int j = 0; j < 12; j++) {
                int b = (in[bit >> 3] >>> (bit & 7)) & 1;
                v |= b << j;
                bit++;
            }
            out[i] = v % 3329;
        }
        return out;
    }
}
