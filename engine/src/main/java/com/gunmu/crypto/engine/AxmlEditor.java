package com.gunmu.crypto.engine;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * 足够的 Android 二进制 XML 编辑器：只改 manifest 的
 * application android:name，用于把入口换成 loader。
 */
public final class AxmlEditor {
    private static final int XML_TYPE = 0x0003;
    private static final int STRING_POOL_TYPE = 0x0001;
    private static final int RESOURCE_MAP_TYPE = 0x0180;
    private static final int START_ELEMENT_TYPE = 0x0102;
    private static final int TYPE_STRING = 0x03;
    private static final int ANDROID_ATTR_NAME = 0x01010003;
    private static final String ANDROID_NS = "http://schemas.android.com/apk/res/android";

    private AxmlEditor() {
    }

    public static final class Result {
        public final byte[] xml;
        public final String originalApplication;
        public final boolean hadApplicationName;

        Result(byte[] xml, String originalApplication, boolean hadApplicationName) {
            this.xml = xml;
            this.originalApplication = originalApplication;
            this.hadApplicationName = hadApplicationName;
        }
    }

    private static final class Chunk {
        int type;
        byte[] data;
        int offset;

        Chunk(int type, byte[] data, int offset) {
            this.type = type;
            this.data = data;
            this.offset = offset;
        }
    }

    private static final class Pool {
        boolean utf8;
        List<String> strings;
        int styleCount;
        byte[] styleOffsets;
        byte[] styleData;
    }

    public static String readApplicationName(byte[] xml) throws Exception {
        return patchApplicationName(xml, null).originalApplication;
    }

    public static Result patchApplicationName(byte[] xml, String newApplicationName)
            throws Exception {
        if (xml == null || xml.length < 8 || CryptoUtil.readU16(xml, 0) != XML_TYPE) {
            throw new IllegalArgumentException("不是 Android 二进制 XML");
        }
        int headerSize = CryptoUtil.readU16(xml, 2);
        int totalSize = CryptoUtil.readI32(xml, 4);
        if (totalSize > xml.length) totalSize = xml.length;
        List<Chunk> chunks = new ArrayList<>();
        int off = headerSize;
        int poolIndex = -1;
        int resMapIndex = -1;
        while (off + 8 <= totalSize) {
            int type = CryptoUtil.readU16(xml, off);
            int size = CryptoUtil.readI32(xml, off + 4);
            if (size < 8 || off + size > totalSize) throw new IllegalArgumentException("chunk 越界");
            byte[] data = new byte[size];
            System.arraycopy(xml, off, data, 0, size);
            chunks.add(new Chunk(type, data, off));
            if (type == STRING_POOL_TYPE && poolIndex < 0) poolIndex = chunks.size() - 1;
            if (type == RESOURCE_MAP_TYPE && resMapIndex < 0) resMapIndex = chunks.size() - 1;
            off += size;
        }
        if (poolIndex < 0) throw new IllegalArgumentException("缺少字符串池");

        Pool pool = parsePool(chunks.get(poolIndex).data);
        List<String> strings = pool.strings;
        int[] resIds = new int[0];
        if (resMapIndex >= 0) {
            byte[] rm = chunks.get(resMapIndex).data;
            int hs = CryptoUtil.readU16(rm, 2);
            int n = (rm.length - hs) / 4;
            resIds = new int[n];
            for (int i = 0; i < n; i++) resIds[i] = CryptoUtil.readI32(rm, hs + i * 4);
        }
        boolean resMapChanged = false;
        String original = null;
        boolean had = false;
        int appChunk = -1;
        int attrOffset = -1;
        int androidNsIndex = strings.indexOf(ANDROID_NS);
        int nameStringIndex = strings.indexOf("name");
        String newName = newApplicationName == null ? null : newApplicationName;
        int newNameIndex = -1;

        for (int ci = 0; ci < chunks.size(); ci++) {
            Chunk chunk = chunks.get(ci);
            if (chunk.type != START_ELEMENT_TYPE) continue;
            byte[] c = chunk.data;
            if (c.length < 36) continue;
            int hs = CryptoUtil.readU16(c, 2);
            int attrExt = hs;
            int nameIdx = CryptoUtil.readI32(c, attrExt + 4);
            if (nameIdx < 0 || nameIdx >= strings.size()) continue;
            if (!"application".equals(strings.get(nameIdx))) continue;
            appChunk = ci;
            int attrStart = CryptoUtil.readU16(c, attrExt + 8);
            int attrSize = CryptoUtil.readU16(c, attrExt + 10);
            int attrCount = CryptoUtil.readU16(c, attrExt + 12);
            int attrs = attrExt + attrStart;
            for (int i = 0; i < attrCount; i++) {
                int a = attrs + i * attrSize;
                if (a + 20 > c.length) break;
                int ns = CryptoUtil.readI32(c, a);
                int nm = CryptoUtil.readI32(c, a + 4);
                if (ns != androidNsIndex) continue;
                if (nm < 0 || nm >= strings.size() || !"name".equals(strings.get(nm))) continue;
                int raw = CryptoUtil.readI32(c, a + 8);
                int type = c[a + 15] & 0xff;
                int data = CryptoUtil.readI32(c, a + 16);
                if (raw >= 0 && raw < strings.size()) {
                    original = strings.get(raw);
                } else if (type == TYPE_STRING && data >= 0 && data < strings.size()) {
                    original = strings.get(data);
                }
                had = true;
                attrOffset = a;
                break;
            }
            break;
        }
        if (appChunk < 0) throw new IllegalArgumentException("manifest 中没有 application");
        if (newName != null) {
            if (androidNsIndex < 0) {
                androidNsIndex = strings.size();
                strings.add(ANDROID_NS);
            }
            if (nameStringIndex < 0) {
                nameStringIndex = strings.size();
                strings.add("name");
            }
            // 让 android:name 的字符串索引在资源映射里对应 0x01010003，
            // 否则平台 TypedArray 可能找不到这个属性。
            if (resMapIndex >= 0) {
                if (resIds.length <= nameStringIndex) {
                    int[] grown = new int[nameStringIndex + 1];
                    System.arraycopy(resIds, 0, grown, 0, resIds.length);
                    resIds = grown;
                }
                if (resIds[nameStringIndex] != ANDROID_ATTR_NAME) {
                    resIds[nameStringIndex] = ANDROID_ATTR_NAME;
                    resMapChanged = true;
                }
            }
            newNameIndex = strings.indexOf(newName);
            if (newNameIndex < 0) {
                newNameIndex = strings.size();
                strings.add(newName);
            }
            Chunk app = chunks.get(appChunk);
            byte[] c = app.data;
            int attrExt = CryptoUtil.readU16(c, 2);
            if (attrOffset >= 0) {
                CryptoUtil.writeI32(c, attrOffset + 8, newNameIndex);
                c[attrOffset + 12] = 8;
                c[attrOffset + 13] = 0;
                c[attrOffset + 14] = 0;
                c[attrOffset + 15] = TYPE_STRING;
                CryptoUtil.writeI32(c, attrOffset + 16, newNameIndex);
            } else {
                int attrStart = CryptoUtil.readU16(c, attrExt + 8);
                int attrSize = CryptoUtil.readU16(c, attrExt + 10);
                int attrCount = CryptoUtil.readU16(c, attrExt + 12);
                int attrsAbs = attrExt + attrStart;
                int newResId = nameStringIndex < resIds.length
                        ? resIds[nameStringIndex] : ANDROID_ATTR_NAME;
                int insertAt = attrCount;
                for (int i = 0; i < attrCount; i++) {
                    int a = attrsAbs + i * attrSize;
                    int nm = CryptoUtil.readI32(c, a + 4);
                    int rid = (nm >= 0 && nm < resIds.length) ? resIds[nm] : 0;
                    if (rid > newResId) {
                        insertAt = i;
                        break;
                    }
                }
                int newLen = c.length + attrSize;
                byte[] nc = new byte[newLen];
                int insertPos = attrsAbs + insertAt * attrSize;
                System.arraycopy(c, 0, nc, 0, insertPos);
                System.arraycopy(c, insertPos, nc, insertPos + attrSize, c.length - insertPos);
                int a = insertPos;
                CryptoUtil.writeI32(nc, a, androidNsIndex);
                CryptoUtil.writeI32(nc, a + 4, nameStringIndex);
                CryptoUtil.writeI32(nc, a + 8, newNameIndex);
                nc[a + 12] = 8;
                nc[a + 13] = 0;
                nc[a + 14] = 0;
                nc[a + 15] = TYPE_STRING;
                CryptoUtil.writeI32(nc, a + 16, newNameIndex);
                CryptoUtil.writeI32(nc, 4, newLen);
                CryptoUtil.writeU16(nc, attrExt + 12, attrCount + 1);
                // 如果 application 上存在 id/class/style 特殊属性索引，插入后顺延。
                for (int field = 14; field <= 18; field += 2) {
                    int v = CryptoUtil.readU16(nc, attrExt + field);
                    if (v != 0 && v > insertAt) {
                        CryptoUtil.writeU16(nc, attrExt + field, v + 1);
                    }
                }
                app.data = nc;
            }
        }

        if (newName == null) {
            // 仅读取时无需重建
            return new Result(xml, original, had);
        }

        pool.strings = strings;
        byte[] newPool = buildPool(pool);
        if (resMapChanged && resMapIndex >= 0) {
            chunks.get(resMapIndex).data = buildResourceMap(resIds);
        }
        int newTotal = headerSize + newPool.length;
        for (int i = 0; i < chunks.size(); i++) {
            if (i == poolIndex) continue;
            newTotal += chunks.get(i).data.length;
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(newTotal);
        byte[] header = new byte[headerSize];
        for (int i = 0; i < Math.min(headerSize, xml.length); i++) header[i] = xml[i];
        CryptoUtil.writeU16(header, 0, XML_TYPE);
        CryptoUtil.writeU16(header, 2, headerSize);
        CryptoUtil.writeI32(header, 4, newTotal);
        out.write(header, 0, header.length);
        out.write(newPool, 0, newPool.length);
        for (int i = 0; i < chunks.size(); i++) {
            if (i == poolIndex) continue;
            byte[] d = chunks.get(i).data;
            out.write(d, 0, d.length);
        }
        return new Result(out.toByteArray(), original, had);
    }

    private static Pool parsePool(byte[] c) throws Exception {
        Pool p = new Pool();
        int hdr = CryptoUtil.readU16(c, 2);
        int stringCount = CryptoUtil.readI32(c, 8);
        int styleCount = CryptoUtil.readI32(c, 12);
        int flags = CryptoUtil.readI32(c, 16);
        int stringsStart = CryptoUtil.readI32(c, 20);
        int stylesStart = CryptoUtil.readI32(c, 24);
        p.utf8 = (flags & 0x100) != 0;
        p.styleCount = styleCount;
        p.strings = new ArrayList<>(stringCount);
        if (stringCount < 0 || stringCount > 1000000) throw new IllegalArgumentException("字符串数量异常");
        int offs = hdr;
        for (int i = 0; i < stringCount; i++) {
            int so = CryptoUtil.readI32(c, offs + i * 4);
            int pos = stringsStart + so;
            p.strings.add(readString(c, pos, p.utf8));
        }
        if (styleCount > 0) {
            int so = offs + stringCount * 4;
            p.styleOffsets = new byte[styleCount * 4];
            System.arraycopy(c, so, p.styleOffsets, 0, p.styleOffsets.length);
            if (stylesStart > 0 && stylesStart < c.length) {
                p.styleData = new byte[c.length - stylesStart];
                System.arraycopy(c, stylesStart, p.styleData, 0, p.styleData.length);
            } else {
                p.styleData = new byte[0];
            }
        } else {
            p.styleOffsets = new byte[0];
            p.styleData = new byte[0];
        }
        return p;
    }

    private static String readString(byte[] c, int pos, boolean utf8) {
        if (utf8) {
            int[] len1 = readLen8(c, pos);
            pos += len1[1];
            int[] len2 = readLen8(c, pos);
            pos += len2[1];
            return new String(c, pos, len2[0], StandardCharsets.UTF_8);
        }
        int len = CryptoUtil.readU16(c, pos);
        pos += 2;
        if ((len & 0x8000) != 0) {
            len = ((len & 0x7fff) << 16) | CryptoUtil.readU16(c, pos);
            pos += 2;
        }
        char[] chars = new char[len];
        for (int i = 0; i < len; i++) {
            chars[i] = (char) CryptoUtil.readU16(c, pos);
            pos += 2;
        }
        return new String(chars);
    }

    /** 返回 {长度, 字节数}。 */
    private static int[] readLen8(byte[] c, int pos) {
        int b = c[pos] & 0xff;
        if ((b & 0x80) != 0) {
            return new int[]{((b & 0x7f) << 8) | (c[pos + 1] & 0xff), 2};
        }
        return new int[]{b, 1};
    }

    private static byte[] buildPool(Pool p) throws Exception {
        ByteArrayOutputStream stringsData = new ByteArrayOutputStream();
        int[] offsets = new int[p.strings.size()];
        for (int i = 0; i < p.strings.size(); i++) {
            offsets[i] = stringsData.size();
            String s = p.strings.get(i);
            if (p.utf8) {
                byte[] bytes = s.getBytes(StandardCharsets.UTF_8);
                writeLen8(stringsData, s.length());
                writeLen8(stringsData, bytes.length);
                stringsData.write(bytes, 0, bytes.length);
                stringsData.write(0);
            } else {
                int len = s.length();
                if (len < 0x8000) {
                    writeU16(stringsData, len);
                } else {
                    writeU16(stringsData, 0x8000 | ((len >>> 16) & 0x7fff));
                    writeU16(stringsData, len & 0xffff);
                }
                for (int j = 0; j < len; j++) {
                    writeU16(stringsData, s.charAt(j));
                }
                writeU16(stringsData, 0);
            }
        }
        byte[] strBytes = stringsData.toByteArray();
        int styleCount = p.styleCount;
        int stringsStart = 28 + 4 * (p.strings.size() + styleCount);
        int before = stringsStart + strBytes.length;
        int aligned = (before + 3) & ~3;
        byte[] padding = new byte[aligned - before];
        int stylesStart = styleCount > 0 ? aligned : 0;
        int total = 28 + 4 * (p.strings.size() + styleCount) + strBytes.length
                + padding.length + p.styleData.length;
        byte[] out = new byte[total];
        CryptoUtil.writeU16(out, 0, STRING_POOL_TYPE);
        CryptoUtil.writeU16(out, 2, 28);
        CryptoUtil.writeI32(out, 4, total);
        CryptoUtil.writeI32(out, 8, p.strings.size());
        CryptoUtil.writeI32(out, 12, styleCount);
        CryptoUtil.writeI32(out, 16, p.utf8 ? 0x100 : 0);
        CryptoUtil.writeI32(out, 20, stringsStart);
        CryptoUtil.writeI32(out, 24, styleCount > 0 ? stylesStart : 0);
        int pos = 28;
        for (int i = 0; i < offsets.length; i++) {
            CryptoUtil.writeI32(out, pos, offsets[i]);
            pos += 4;
        }
        if (styleCount > 0) {
            System.arraycopy(p.styleOffsets, 0, out, pos, p.styleOffsets.length);
        }
        System.arraycopy(strBytes, 0, out, stringsStart, strBytes.length);
        if (padding.length > 0) {
            // 已是零
        }
        if (p.styleData.length > 0) {
            System.arraycopy(p.styleData, 0, out, stylesStart, p.styleData.length);
        }
        return out;
    }

    private static byte[] buildResourceMap(int[] ids) {
        byte[] out = new byte[8 + ids.length * 4];
        CryptoUtil.writeU16(out, 0, RESOURCE_MAP_TYPE);
        CryptoUtil.writeU16(out, 2, 8);
        CryptoUtil.writeI32(out, 4, out.length);
        for (int i = 0; i < ids.length; i++) {
            CryptoUtil.writeI32(out, 8 + i * 4, ids[i]);
        }
        return out;
    }

    private static void writeLen8(ByteArrayOutputStream out, int len) {
        if (len < 0x80) {
            out.write(len);
        } else {
            out.write(0x80 | ((len >>> 8) & 0x7f));
            out.write(len & 0xff);
        }
    }

    private static void writeU16(ByteArrayOutputStream out, int v) {
        out.write(v & 0xff);
        out.write((v >>> 8) & 0xff);
    }
}
