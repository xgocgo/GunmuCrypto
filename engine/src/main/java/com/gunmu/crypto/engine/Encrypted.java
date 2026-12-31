package com.gunmu.crypto.engine;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/** 一次加密的载荷与 loader 需要的最小元数据。 */
public final class Encrypted {
    public static final int FLAG_SIGNATURE_CHECK = 1;
    public static final int FLAG_ANTI_DEBUG = 2;
    public static final int FLAG_DEBUG_LOG = 4;
    public static final int FLAG_ANTI_VM = 8;
    public static final int FLAG_ANTI_PROXY = 16;
    public static final int FLAG_ANTI_ROOT = 32;
    public static final int FLAG_ANTI_XPOSED = 64;
    public static final int FLAG_ANTI_MULTI = 128;
    public static final int FLAG_SECURE_SCREEN = 256;
    public static final int FLAG_ANTI_USER_CA = 512;
    public static final int FLAG_ANTI_VPN = 1024;
    public static final int FLAG_ANTI_FRIDA = 2048;
    public static final int FLAG_TEST_MODE = 4096;

    // 兼容旧名字
    public static final int FLAG_ANTI_CAPTURE = FLAG_ANTI_PROXY;
    public static final int FLAG_ANTI_HOOK = FLAG_ANTI_XPOSED;

    public String methodId = "";
    public byte[] payload;
    public final List<Layer> layers = new ArrayList<>();
    public Wrap wrap;
    public int flags;
    public byte[] sigSha256;
    public String origApp = "";

    public static final class Layer {
        public String id;
        public byte[] iv;
        public byte[] mac;

        public Layer() {
        }

        public Layer(String id, byte[] iv, byte[] mac) {
            this.id = id;
            this.iv = iv;
            this.mac = mac;
        }
    }

    public static final class Wrap {
        public String type;
        public byte[] sk;
        public byte[] epk;
        public byte[] ct;
        public byte[] iv;
        public byte[] wrapped;

        public Wrap() {
        }
    }

    public byte[] encodeMeta() {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(bos);
            out.write(new byte[]{'G', 'M', 'C', '1'});
            out.writeInt(1);
            out.writeUTF(methodId == null ? "" : methodId);
            out.writeInt(flags);
            out.writeBoolean(sigSha256 != null);
            if (sigSha256 != null) out.write(sigSha256);
            out.writeUTF(origApp == null ? "" : origApp);
            out.writeInt(layers.size());
            for (Layer layer : layers) {
                out.writeUTF(layer.id);
                writeBytes(out, layer.iv);
                writeBytes(out, layer.mac);
            }
            if (wrap == null) {
                out.writeUTF("");
            } else {
                out.writeUTF(wrap.type == null ? "" : wrap.type);
                writeBytes(out, wrap.sk);
                writeBytes(out, wrap.epk);
                writeBytes(out, wrap.ct);
                writeBytes(out, wrap.iv);
                writeBytes(out, wrap.wrapped);
            }
            out.flush();
            return bos.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    public static Encrypted decodeMeta(byte[] data) throws CryptoException {
        try {
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(data));
            byte[] magic = new byte[4];
            in.readFully(magic);
            if (magic[0] != 'G' || magic[1] != 'M' || magic[2] != 'C' || magic[3] != '1') {
                throw new CryptoException("元数据标识不正确");
            }
            int version = in.readInt();
            if (version != 1) throw new CryptoException("元数据版本不支持: " + version);
            Encrypted e = new Encrypted();
            e.methodId = in.readUTF();
            e.flags = in.readInt();
            if (in.readBoolean()) {
                e.sigSha256 = new byte[32];
                in.readFully(e.sigSha256);
            }
            e.origApp = in.readUTF();
            int count = in.readInt();
            if (count < 0 || count > 64) throw new CryptoException("层数异常");
            for (int i = 0; i < count; i++) {
                Layer layer = new Layer();
                layer.id = in.readUTF();
                layer.iv = readBytes(in);
                layer.mac = readBytes(in);
                e.layers.add(layer);
            }
            String type = in.readUTF();
            if (!type.isEmpty()) {
                Wrap w = new Wrap();
                w.type = type;
                w.sk = readBytes(in);
                w.epk = readBytes(in);
                w.ct = readBytes(in);
                w.iv = readBytes(in);
                w.wrapped = readBytes(in);
                e.wrap = w;
            }
            return e;
        } catch (CryptoException e) {
            throw e;
        } catch (Exception e) {
            throw new CryptoException("元数据解析失败", e);
        }
    }

    private static void writeBytes(DataOutputStream out, byte[] b) throws IOException {
        if (b == null) {
            out.writeInt(-1);
        } else {
            out.writeInt(b.length);
            out.write(b);
        }
    }

    private static byte[] readBytes(DataInputStream in) throws IOException, CryptoException {
        int len = in.readInt();
        if (len < 0) return null;
        if (len > 16 * 1024 * 1024) throw new CryptoException("字段过长");
        byte[] b = new byte[len];
        in.readFully(b);
        return b;
    }
}
