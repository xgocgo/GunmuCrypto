package com.gunmu.crypto.engine;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.Enumeration;
import java.util.Locale;
import java.util.regex.Pattern;
import java.util.zip.CRC32;
import java.util.zip.Deflater;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/** 把加密后的 DEX 载荷与轻量 loader 打进 APK。 */
public final class ApkPackager {
    public static final String LOADER_APP = "com.gunmu.crypto.loader.LoaderApp";
    private static final Pattern DEX_NAME = Pattern.compile("classes(\\d*)\\.dex");

    private ApkPackager() {
    }

    public static final class PackResult {
        public final File unsignedApk;
        public final String originalApplication;
        public final int entryCount;

        PackResult(File unsignedApk, String originalApplication, int entryCount) {
            this.unsignedApk = unsignedApk;
            this.originalApplication = originalApplication;
            this.entryCount = entryCount;
        }
    }

    public static PackResult packageApk(File inputApk, Encrypted enc, byte[] loaderDex,
                                        File unsignedApk) throws Exception {
        File parent = unsignedApk.getParentFile();
        if (parent != null) parent.mkdirs();
        try (ZipFile zip = new ZipFile(inputApk)) {
            ZipEntry manifestEntry = zip.getEntry("AndroidManifest.xml");
            if (manifestEntry == null) throw new IllegalArgumentException("APK 缺少 AndroidManifest.xml");
            byte[] manifest;
            try (InputStream in = zip.getInputStream(manifestEntry)) {
                manifest = CryptoUtil.readAll(in);
            }
            AxmlEditor.Result patched = AxmlEditor.patchApplicationName(manifest, LOADER_APP);
            enc.origApp = patched.originalApplication == null ? "" : patched.originalApplication;
            byte[] metaBytes = enc.encodeMeta();
            if (enc.payload == null) throw new IllegalArgumentException("缺少加密载荷");
            int count = 0;
            try (FileOutputStream fos = new FileOutputStream(unsignedApk);
                 ZipOutputStream out = new ZipOutputStream(fos)) {
                out.setLevel(Deflater.DEFAULT_COMPRESSION);
                Enumeration<? extends ZipEntry> en = zip.entries();
                while (en.hasMoreElements()) {
                    ZipEntry ze = en.nextElement();
                    String name = ze.getName();
                    if (ze.isDirectory()) continue;
                    if (DEX_NAME.matcher(name).matches()) continue;
                    if (isOldSignature(name)) continue;
                    if ("assets/gm/meta.bin".equals(name) || "assets/gm/payload.bin".equals(name)) continue;
                    byte[] data;
                    if ("AndroidManifest.xml".equals(name)) {
                        data = patched.xml;
                    } else {
                        try (InputStream in = zip.getInputStream(ze)) {
                            data = CryptoUtil.readAll(in);
                        }
                    }
                    ZipEntry ne = new ZipEntry(name);
                    ne.setTime(ze.getTime());
                    int method = ze.getMethod();
                    if (method != ZipEntry.STORED && method != ZipEntry.DEFLATED) {
                        method = ZipEntry.DEFLATED;
                    }
                    ne.setMethod(method);
                    if (method == ZipEntry.STORED) {
                        ne.setSize(data.length);
                        ne.setCompressedSize(data.length);
                        CRC32 crc = new CRC32();
                        crc.update(data);
                        ne.setCrc(crc.getValue());
                    }
                    out.putNextEntry(ne);
                    out.write(data);
                    out.closeEntry();
                    count++;
                }
                putBytes(out, "classes.dex", loaderDex, ZipEntry.DEFLATED);
                putBytes(out, "assets/gm/payload.bin", enc.payload, ZipEntry.STORED);
                putBytes(out, "assets/gm/meta.bin", metaBytes, ZipEntry.DEFLATED);
                count += 3;
            }
            return new PackResult(unsignedApk, enc.origApp, count);
        }
    }

    private static boolean isOldSignature(String name) {
        String up = name.toUpperCase(Locale.US);
        if (!up.startsWith("META-INF/")) return false;
        String leaf = up.substring("META-INF/".length());
        return leaf.equals("MANIFEST.MF")
                || leaf.endsWith(".SF")
                || leaf.endsWith(".RSA")
                || leaf.endsWith(".DSA")
                || leaf.endsWith(".EC");
    }

    private static void putBytes(ZipOutputStream out, String name, byte[] data, int method)
            throws Exception {
        ZipEntry ze = new ZipEntry(name);
        ze.setMethod(method);
        ze.setTime(System.currentTimeMillis());
        if (method == ZipEntry.STORED) {
            ze.setSize(data.length);
            ze.setCompressedSize(data.length);
            CRC32 crc = new CRC32();
            crc.update(data);
            ze.setCrc(crc.getValue());
        }
        out.putNextEntry(ze);
        out.write(data);
        out.closeEntry();
    }
}
