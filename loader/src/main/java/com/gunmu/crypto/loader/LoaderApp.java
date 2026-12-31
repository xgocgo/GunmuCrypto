package com.gunmu.crypto.loader;

import android.app.Activity;
import android.app.Application;
import android.content.ContentValues;
import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Debug;
import android.os.Environment;
import android.provider.MediaStore;
import android.util.Log;
import android.view.WindowManager;
import android.widget.Toast;

import com.gunmu.crypto.engine.CryptoEngine;
import com.gunmu.crypto.engine.CryptoUtil;
import com.gunmu.crypto.engine.DexContainer;
import com.gunmu.crypto.engine.Encrypted;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.security.MessageDigest;
import java.nio.charset.StandardCharsets;
import java.util.List;

import dalvik.system.BaseDexClassLoader;
import dalvik.system.DexClassLoader;

/**
 * 加密 APK 的入口。负责解密 DEX、把原始 DEX 合并进应用 ClassLoader，
 * 然后按需接管原 Application。
 */
public final class LoaderApp extends Application {
    private static final String TAG = "GmLoader";
    private static final boolean FORCE_DEBUG_LOG = false;
    private Application originalApplication;
    private boolean debugLog;
    private boolean secureScreen;
    private boolean testMode;
    private final StringBuilder debugBuf = new StringBuilder();
    private Uri debugUri;

    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(base);
        debugLog = false;
        try {
            byte[] metaBytes = readAsset("gm/meta.bin");
            byte[] payload = readAsset("gm/payload.bin");
            Encrypted meta = Encrypted.decodeMeta(metaBytes);
            debugLog = FORCE_DEBUG_LOG || (meta.flags & Encrypted.FLAG_DEBUG_LOG) != 0;
            if (debugLog) {
                try {
                    Toast.makeText(base, "GmLoader 启动", Toast.LENGTH_LONG).show();
                } catch (Throwable ignored) {
                }
                logStep("attachBaseContext entered: sdk=" + Build.VERSION.SDK_INT
                        + " pkg=" + getPackageName());
            }
            logStep("attach start: sdk=" + Build.VERSION.SDK_INT
                    + " pkg=" + getPackageName() + " method=" + meta.methodId
                    + " flags=" + meta.flags + " origApp=[" + meta.origApp + "]");
            if ((meta.flags & Encrypted.FLAG_SIGNATURE_CHECK) != 0) {
                try {
                    verifySignature(meta.sigSha256);
                    logStep("signature check ok: expected=" + CryptoUtil.hex(meta.sigSha256));
                } catch (Throwable sigErr) {
                    logStep("signature check FAILED: " + sigErr);
                    if (!debugLog) throw sigErr;
                }
            }
            exemptHiddenApi();
            runProtectionChecks(meta);
            byte[] plain = CryptoEngine.decrypt(payload, meta);
            logStep("decrypted payload: " + plain.length + " bytes");
            List<DexContainer.Entry> dexes = DexContainer.decode(plain);
            logStep("dex container: " + dexes.size() + " dex file(s)");
            File dexDir = getDir("gm_code", MODE_PRIVATE);
            File[] old = dexDir.listFiles();
            if (old != null) {
                for (File f : old) {
                    //noinspection ResultOfMethodCallIgnored
                    f.delete();
                }
            }
            StringBuilder dexPath = new StringBuilder();
            for (DexContainer.Entry entry : dexes) {
                File f = new File(dexDir, entry.name);
                try (FileOutputStream out = new FileOutputStream(f)) {
                    out.write(entry.data);
                }
                if (dexPath.length() > 0) dexPath.append(File.pathSeparator);
                dexPath.append(f.getAbsolutePath());
                logStep("wrote dex " + f.getAbsolutePath() + " (" + entry.data.length + " bytes)");
            }
            File optDir = getDir("gm_opt", MODE_PRIVATE);
            DexClassLoader loader = new DexClassLoader(dexPath.toString(),
                    optDir.getAbsolutePath(), null, getClassLoader());
            logStep("DexClassLoader created; parent=" + getClassLoader());
            appendDexElements(getClassLoader(), loader);
            logStep("dexElements appended");

            String orig = meta.origApp;
            if (orig != null && !orig.isEmpty() && !"android.app.Application".equals(orig)) {
                Class<?> clazz = Class.forName(orig, true, getClassLoader());
                Application app = (Application) clazz.getDeclaredConstructor().newInstance();
                attachOriginalApplication(app, base);
                originalApplication = app;
                logStep("original Application attached: " + orig);
            }
            logStep("loader complete");
            if (debugLog) {
                try {
                    Toast.makeText(base, "GmLoader 完成", Toast.LENGTH_LONG).show();
                } catch (Throwable ignored) {
                }
            }
        } catch (Throwable t) {
            Log.e(TAG, "loader failed", t);
            logStep("LOADER FAILED: " + stackTrace(t));
            try {
                Toast.makeText(base, "解密失败: " + t, Toast.LENGTH_LONG).show();
            } catch (Throwable ignored) {
            }
            throw new RuntimeException("GunmuCrypto loader failed", t);
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        if (secureScreen) registerSecureScreen();
        if (originalApplication != null) {
            originalApplication.onCreate();
        }
    }

    private void runProtectionChecks(Encrypted meta) {
        int flags = meta.flags;
        secureScreen = (flags & Encrypted.FLAG_SECURE_SCREEN) != 0;
        testMode = (flags & Encrypted.FLAG_TEST_MODE) != 0;
        logStep("protection checks start: flags=" + flags + " testMode=" + testMode);
        if ((flags & Encrypted.FLAG_ANTI_DEBUG) != 0) {
            reportDetection("检测到调试器", EnvGuard.detectDebugger(this));
        }
        if ((flags & Encrypted.FLAG_ANTI_VM) != 0) {
            reportDetection("检测到虚拟机/模拟器", EnvGuard.detectVm(this));
        }
        if ((flags & Encrypted.FLAG_ANTI_PROXY) != 0) {
            reportDetection("检测到系统代理/PAC", EnvGuard.detectProxy(this));
        }
        if ((flags & Encrypted.FLAG_ANTI_VPN) != 0) {
            reportDetection("检测到 VPN 网络", EnvGuard.detectVpn(this));
        }
        if ((flags & Encrypted.FLAG_ANTI_USER_CA) != 0) {
            reportDetection("检测到用户 CA 证书", EnvGuard.detectUserCa(this));
        }
        if ((flags & Encrypted.FLAG_ANTI_ROOT) != 0) {
            reportDetection("检测到 Root 环境", EnvGuard.detectRoot(this));
        }
        if ((flags & Encrypted.FLAG_ANTI_XPOSED) != 0) {
            reportDetection("检测到 Xposed/LSPosed", EnvGuard.detectXposed(this));
        }
        if ((flags & Encrypted.FLAG_ANTI_FRIDA) != 0) {
            reportDetection("检测到 Frida/Hook 环境", EnvGuard.detectFrida(this));
        }
        if ((flags & Encrypted.FLAG_ANTI_MULTI) != 0) {
            reportDetection("检测到多开/虚拟空间", EnvGuard.detectMulti(this));
        }
        logStep("protection checks complete; secureScreen=" + secureScreen);
    }

    private void reportDetection(String label, List<String> reasons) {
        if (reasons == null || reasons.isEmpty()) return;
        StringBuilder sb = new StringBuilder(label).append("：");
        for (int i = 0; i < reasons.size(); i++) {
            if (i > 0) sb.append(" | ");
            sb.append(reasons.get(i));
        }
        String message = sb.toString();
        if (testMode) {
            logStep("DETECTED (test mode, continue): " + message);
            return;
        }
        throw new SecurityException(message);
    }

    private void registerSecureScreen() {
        registerActivityLifecycleCallbacks(new ActivityLifecycleCallbacks() {
            @Override
            public void onActivityCreated(Activity activity, Bundle savedInstanceState) {
                secure(activity);
            }

            @Override
            public void onActivityStarted(Activity activity) {
                secure(activity);
            }

            @Override
            public void onActivityResumed(Activity activity) {
                secure(activity);
            }

            @Override
            public void onActivityPaused(Activity activity) {
            }

            @Override
            public void onActivityStopped(Activity activity) {
            }

            @Override
            public void onActivitySaveInstanceState(Activity activity, Bundle outState) {
            }

            @Override
            public void onActivityDestroyed(Activity activity) {
            }
        });
        logStep("FLAG_SECURE activity callback registered");
    }

    private static void secure(Activity activity) {
        try {
            activity.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        } catch (Throwable ignored) {
        }
    }

    private byte[] readAsset(String name) throws Exception {
        try (InputStream in = getAssets().open(name)) {
            return CryptoUtil.readAll(in);
        }
    }

    private void verifySignature(byte[] expected) throws Exception {
        if (expected == null || expected.length != 32) {
            throw new SecurityException("签名校验缺少预期值");
        }
        PackageManager pm = getPackageManager();
        PackageInfo pi;
        Signature[] sigs = null;
        if (Build.VERSION.SDK_INT >= 28) {
            pi = pm.getPackageInfo(getPackageName(), PackageManager.GET_SIGNING_CERTIFICATES);
            SigningInfo signInfo = pi.signingInfo;
            if (signInfo != null) {
                sigs = signInfo.getApkContentsSigners();
                if (sigs == null || sigs.length == 0) {
                    sigs = signInfo.getSigningCertificateHistory();
                }
            }
        } else {
            pi = pm.getPackageInfo(getPackageName(), PackageManager.GET_SIGNATURES);
        }
        if (sigs == null || sigs.length == 0) sigs = pi.signatures;
        if (sigs == null || sigs.length == 0) {
            try {
                PackageInfo legacy = pm.getPackageInfo(getPackageName(), PackageManager.GET_SIGNATURES);
                sigs = legacy.signatures;
            } catch (Throwable ignored) {
            }
        }
        if (sigs == null) throw new SecurityException("无法读取签名");
        logStep("signature check: found " + sigs.length + " cert(s)");
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        for (Signature sig : sigs) {
            byte[] digest = md.digest(sig.toByteArray());
            logStep("signature cert sha=" + CryptoUtil.hex(digest));
            if (CryptoUtil.constantTimeEquals(expected, digest)) {
                return;
            }
        }
        throw new SecurityException("APK 签名与打包时不一致");
    }

    private void attachOriginalApplication(Application app, Context base) throws Exception {
        try {
            Method attach = Application.class.getDeclaredMethod("attach", Context.class);
            attach.setAccessible(true);
            attach.invoke(app, base);
        } catch (NoSuchMethodException e) {
            Method attach = android.content.ContextWrapper.class
                    .getDeclaredMethod("attachBaseContext", Context.class);
            attach.setAccessible(true);
            attach.invoke(app, base);
        }
    }

    @SuppressWarnings("unchecked")
    private static void appendDexElements(ClassLoader target, ClassLoader source) throws Exception {
        Field pathListField = findField(BaseDexClassLoader.class, "pathList");
        pathListField.setAccessible(true);
        Object targetPathList = pathListField.get(target);
        Object sourcePathList = pathListField.get(source);
        Field elementsField = findField(targetPathList.getClass(), "dexElements");
        elementsField.setAccessible(true);
        Object[] targetElements = (Object[]) elementsField.get(targetPathList);
        Object[] sourceElements = (Object[]) elementsField.get(sourcePathList);
        Object[] merged = (Object[]) Array.newInstance(
                targetElements.getClass().getComponentType(),
                targetElements.length + sourceElements.length);
        System.arraycopy(targetElements, 0, merged, 0, targetElements.length);
        System.arraycopy(sourceElements, 0, merged, targetElements.length, sourceElements.length);
        elementsField.set(targetPathList, merged);
    }

    private static Field findField(Class<?> clazz, String name) throws NoSuchFieldException {
        Class<?> c = clazz;
        while (c != null) {
            try {
                return c.getDeclaredField(name);
            } catch (NoSuchFieldException ignored) {
                c = c.getSuperclass();
            }
        }
        throw new NoSuchFieldException(name + " in " + clazz.getName());
    }

    private void exemptHiddenApi() {
        try {
            Class<?> vm = Class.forName("dalvik.system.VMRuntime");
            Method getRuntime = vm.getDeclaredMethod("getRuntime");
            getRuntime.setAccessible(true);
            Object runtime = getRuntime.invoke(null);
            Method set = vm.getDeclaredMethod("setHiddenApiExemptions", String[].class);
            set.setAccessible(true);
            set.invoke(runtime, (Object) new String[]{"L"});
            logStep("hidden API exemptions set");
        } catch (Throwable t) {
            logStep("hidden API exemption failed: " + t);
        }
    }

    void logStep(String message) {
        Log.i(TAG, message);
        if (!debugLog) return;
        debugBuf.append(message).append('\n');
        writeDebugLog();
    }

    private void writeDebugLog() {
        if (!debugLog) return;
        try {
            if (debugUri == null) {
                ContentValues values = new ContentValues();
                values.put(MediaStore.Downloads.DISPLAY_NAME, "gm_loader_debug.txt");
                values.put(MediaStore.Downloads.MIME_TYPE, "text/plain");
                values.put(
                        MediaStore.Downloads.RELATIVE_PATH,
                        Environment.DIRECTORY_DOWNLOADS + "/DSH-Go"
                );
                values.put(MediaStore.Downloads.IS_PENDING, 1);
                debugUri = getContentResolver().insert(
                        MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
            }
            if (debugUri == null) return;
            // 先让文件可见，避免后续写入失败时文件仍是 pending 状态而看不到
            ContentValues visible = new ContentValues();
            visible.put(MediaStore.Downloads.IS_PENDING, 0);
            getContentResolver().update(debugUri, visible, null, null);
            byte[] bytes = debugBuf.toString().getBytes(StandardCharsets.UTF_8);
            try (OutputStream out = getContentResolver().openOutputStream(debugUri, "wt")) {
                if (out != null) out.write(bytes);
            }
        } catch (Throwable t) {
            Log.e(TAG, "writeDebugLog failed", t);
        }
        // 额外尝试直接写到共享下载目录（某些环境 MediaStore 在 attach 阶段不可用）
        try {
            File dir = new File(
                    Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
                    "DSH-Go");
            //noinspection ResultOfMethodCallIgnored
            dir.mkdirs();
            File direct = new File(dir, "gm_loader_debug.txt");
            byte[] bytes = debugBuf.toString().getBytes(StandardCharsets.UTF_8);
            try (FileOutputStream out = new FileOutputStream(direct)) {
                out.write(bytes);
            }
        } catch (Throwable ignored) {
        }
    }

    private static String stackTrace(Throwable t) {
        StringWriter sw = new StringWriter();
        PrintWriter pw = new PrintWriter(sw);
        t.printStackTrace(pw);
        pw.flush();
        return sw.toString();
    }
}
