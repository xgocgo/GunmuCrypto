package com.gunmu.crypto.engine;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/** 把 APK 根目录的 classes*.dex 合并成一个可加密容器。 */
public final class DexContainer {
    private static final Pattern DEX_NAME = Pattern.compile("classes(\\d*)\\.dex");

    private DexContainer() {
    }

    public static final class Entry {
        public final String name;
        public final byte[] data;

        public Entry(String name, byte[] data) {
            this.name = name;
            this.data = data;
        }
    }

    public static final class Bundle {
        public final byte[] container;
        public final int dexCount;
        public final long uncompressedBytes;
        public final long compressedBytes;
        public final List<String> dexNames = new ArrayList<>();

        public Bundle(byte[] container, int dexCount, long uncompressedBytes,
                      long compressedBytes, List<String> dexNames) {
            this.container = container;
            this.dexCount = dexCount;
            this.uncompressedBytes = uncompressedBytes;
            this.compressedBytes = compressedBytes;
            this.dexNames.addAll(dexNames);
        }
    }

    public static Bundle fromApk(File apk) throws IOException {
        List<Entry> entries = new ArrayList<>();
        long compressed = 0;
        long uncompressed = 0;
        try (ZipFile zip = new ZipFile(apk)) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry ze = en.nextElement();
                String name = ze.getName();
                if (ze.isDirectory()) continue;
                Matcher m = DEX_NAME.matcher(name);
                if (!m.matches()) continue;
                byte[] data;
                try (java.io.InputStream in = zip.getInputStream(ze)) {
                    data = CryptoUtil.readAll(in);
                }
                entries.add(new Entry(name, data));
                compressed += ze.getCompressedSize();
                uncompressed += data.length;
            }
        }
        if (entries.isEmpty()) throw new IOException("APK 内没有 classes*.dex");
        entries.sort((a, b) -> dexIndex(a.name) - dexIndex(b.name));
        byte[] container = encode(entries);
        List<String> names = new ArrayList<>();
        for (Entry e : entries) names.add(e.name);
        return new Bundle(container, entries.size(), uncompressed, compressed, names);
    }

    public static byte[] encode(List<Entry> entries) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(bos);
            out.writeInt(0x474D4458); // GMDX
            out.writeInt(1);
            out.writeInt(entries.size());
            for (Entry e : entries) {
                out.writeUTF(e.name);
                out.writeInt(e.data.length);
                out.write(e.data);
            }
            out.flush();
            return bos.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    public static List<Entry> decode(byte[] container) throws CryptoException {
        try {
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(container));
            int magic = in.readInt();
            if (magic != 0x474D4458) throw new CryptoException("DEX 容器标识不正确");
            int version = in.readInt();
            if (version != 1) throw new CryptoException("DEX 容器版本不支持");
            int count = in.readInt();
            if (count < 1 || count > 64) throw new CryptoException("DEX 数量异常");
            List<Entry> list = new ArrayList<>();
            for (int i = 0; i < count; i++) {
                String name = in.readUTF();
                if (!DEX_NAME.matcher(name).matches()) throw new CryptoException("DEX 名称异常");
                int len = in.readInt();
                if (len < 0 || len > 128 * 1024 * 1024) throw new CryptoException("DEX 过大");
                byte[] data = new byte[len];
                in.readFully(data);
                list.add(new Entry(name, data));
            }
            return list;
        } catch (CryptoException e) {
            throw e;
        } catch (Exception e) {
            throw new CryptoException("DEX 容器解析失败", e);
        }
    }

    private static int dexIndex(String name) {
        Matcher m = DEX_NAME.matcher(name);
        if (!m.matches()) return 99999;
        String n = m.group(1);
        if (n.isEmpty()) return 1;
        try {
            return Integer.parseInt(n);
        } catch (NumberFormatException e) {
            return 99999;
        }
    }
}
