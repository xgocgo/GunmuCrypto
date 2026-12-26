package com.gunmu.crypto.engine;

import java.io.File;
import java.io.InputStream;
import java.util.Enumeration;
import java.util.Locale;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

public final class ApkInspector {
    private static final Pattern DEX_NAME = Pattern.compile("classes(\\d*)\\.dex");

    private ApkInspector() {
    }

    public static final class Info {
        public long apkBytes;
        public int dexCount;
        public long dexUncompressed;
        public long dexCompressed;
        public long nonDexCompressed;
        public int entryCount;
        public boolean hasNative;
        public boolean hasResources;
        public boolean hasAssets;
        public String originalApplication = "";
        public int minSdk = 21;
    }

    public static Info inspect(File apk) throws Exception {
        Info info = new Info();
        info.apkBytes = apk.length();
        try (ZipFile zip = new ZipFile(apk)) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry ze = en.nextElement();
                String name = ze.getName();
                if (ze.isDirectory()) continue;
                info.entryCount++;
                if (DEX_NAME.matcher(name).matches()) {
                    info.dexCount++;
                    info.dexUncompressed += ze.getSize();
                    info.dexCompressed += ze.getCompressedSize();
                } else if (isSignatureFile(name)) {
                    // 旧签名会在重打包时被移除
                } else if (name.startsWith("lib/") && name.endsWith(".so")) {
                    info.hasNative = true;
                    info.nonDexCompressed += ze.getCompressedSize();
                } else if (name.startsWith("res/") || "resources.arsc".equals(name)) {
                    info.hasResources = true;
                    info.nonDexCompressed += ze.getCompressedSize();
                } else if (name.startsWith("assets/")) {
                    info.hasAssets = true;
                    info.nonDexCompressed += ze.getCompressedSize();
                } else if ("AndroidManifest.xml".equals(name)) {
                    info.nonDexCompressed += ze.getCompressedSize();
                    try (InputStream in = zip.getInputStream(ze)) {
                        byte[] manifest = CryptoUtil.readAll(in);
                        AxmlEditor.Result r = AxmlEditor.patchApplicationName(manifest, null);
                        info.originalApplication = r.originalApplication == null ? "" : r.originalApplication;
                    } catch (Exception ignored) {
                    }
                } else {
                    info.nonDexCompressed += ze.getCompressedSize();
                }
            }
        }
        if (info.dexCount == 0) throw new IllegalArgumentException("APK 内没有 classes*.dex");
        return info;
    }

    private static boolean isSignatureFile(String name) {
        String up = name.toUpperCase(Locale.US);
        if (!up.startsWith("META-INF/")) return false;
        String leaf = up.substring("META-INF/".length());
        return leaf.equals("MANIFEST.MF")
                || leaf.endsWith(".SF")
                || leaf.endsWith(".RSA")
                || leaf.endsWith(".DSA")
                || leaf.endsWith(".EC");
    }
}
