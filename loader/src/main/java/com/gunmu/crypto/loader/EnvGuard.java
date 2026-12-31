package com.gunmu.crypto.loader;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.ProxyInfo;
import android.os.Build;
import android.os.Debug;
import android.os.Process;
import android.provider.Settings;
import android.net.Uri;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.net.NetworkInterface;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;

/**
 * 启动时的运行环境检测。所有检测都只读取本机信息，不发起网络请求。
 * 每个检测方法返回命中的原因；返回空列表表示未发现异常。
 */
final class EnvGuard {
    private static String mapsCache;
    private static String statusCache;

    private EnvGuard() {
    }

    static List<String> detectDebugger(LoaderApp app) {
        List<String> reasons = new ArrayList<>();
        try {
            if (Debug.isDebuggerConnected()) reasons.add("Debug.isDebuggerConnected");
            if (Debug.waitingForDebugger()) reasons.add("Debug.waitingForDebugger");
        } catch (Throwable t) {
            app.logStep("debugger check failed: " + t);
        }
        try {
            String tracer = tracerPid();
            if (!tracer.isEmpty() && !"0".equals(tracer)) {
                reasons.add("TracerPid=" + tracer);
            }
        } catch (Throwable t) {
            app.logStep("TracerPid check failed: " + t);
        }
        app.logStep("debugger indicators: " + reasons);
        return reasons;
    }

    static List<String> detectVm(LoaderApp app) {
        List<String> strong = new ArrayList<>();
        List<String> weak = new ArrayList<>();
        try {
            String qemu = sysProp("ro.kernel.qemu");
            if ("1".equals(qemu)) strong.add("ro.kernel.qemu=1");
            String bootQemu = sysProp("ro.boot.qemu");
            if ("1".equals(bootQemu)) strong.add("ro.boot.qemu=1");
            String qemuAvd = sysProp("ro.boot.qemu.avd_name");
            if (!qemuAvd.isEmpty()) strong.add("ro.boot.qemu.avd_name=" + qemuAvd);
            String qemuGles = sysProp("ro.kernel.qemu.gles");
            if (!qemuGles.isEmpty()) strong.add("ro.kernel.qemu.gles=" + qemuGles);
            String initQemu = sysProp("init.svc.qemu-props");
            if (!initQemu.isEmpty()) strong.add("init.svc.qemu-props=" + initQemu);

            String hardware = sysProp("ro.hardware");
            if (isEmulatorHardware(hardware)) strong.add("ro.hardware=" + hardware);
            String bootHardware = sysProp("ro.boot.hardware");
            if (isEmulatorHardware(bootHardware)) strong.add("ro.boot.hardware=" + bootHardware);
            if (isEmulatorHardware(Build.HARDWARE)) strong.add("Build.HARDWARE=" + Build.HARDWARE);

            String characteristics = lower(sysProp("ro.build.characteristics"));
            if (characteristics.contains("emulator")) {
                strong.add("ro.build.characteristics=" + characteristics);
            }

            String fingerprint = lower(Build.FINGERPRINT);
            if (fingerprint.startsWith("generic")
                    || containsAny(fingerprint, "emulator", "vbox86", "genymotion",
                    "bluestacks", "ldplayer", "memu", "mumu", "waydroid", "redroid",
                    "cuttlefish")) {
                strong.add("fingerprint=" + Build.FINGERPRINT);
            }

            String product = lower(Build.PRODUCT);
            if (containsAny(product, "sdk", "emulator", "vbox", "genymotion", "bluestacks",
                    "ldplayer", "memu", "mumu", "waydroid", "redroid", "cuttlefish")) {
                strong.add("product=" + Build.PRODUCT);
            }

            String model = lower(Build.MODEL);
            if (containsAny(model, "sdk built for", "emulator", "genymotion", "bluestacks",
                    "nox", "ldplayer", "memu", "mumu", "waydroid", "redroid",
                    "cuttlefish", "雷电", "夜神", "逍遥")) {
                strong.add("model=" + Build.MODEL);
            }

            String manufacturer = lower(Build.MANUFACTURER);
            String brand = lower(Build.BRAND);
            String device = lower(Build.DEVICE);
            if ("generic".equals(manufacturer) || "unknown".equals(manufacturer)) {
                weak.add("manufacturer=" + Build.MANUFACTURER);
            }
            if ("generic".equals(brand) || "unknown".equals(brand)) {
                weak.add("brand=" + Build.BRAND);
            }
            if ("generic".equals(device) || "emulator".equals(device) || "sdk".equals(device)) {
                strong.add("device=" + Build.DEVICE);
            }

            String[] files = {
                    "/dev/qemu_pipe", "/dev/socket/qemud", "/system/bin/qemu-props",
                    "/system/bin/nox-prop", "/system/bin/ldinit", "/system/bin/ttvm-props",
                    "/system/bin/genymotion-vbox-sf", "/system/lib/libdroid4x.so",
                    "/dev/vboxguest", "/sys/firmware/qemu_fw_cfg"
            };
            for (String path : files) {
                if (new File(path).exists()) strong.add("存在 " + path);
            }

            String[] dmiFiles = {
                    "/sys/class/dmi/id/product_name", "/sys/class/dmi/id/sys_vendor",
                    "/sys/class/dmi/id/board_name", "/sys/class/dmi/id/bios_vendor"
            };
            for (String path : dmiFiles) {
                String value = lower(readFile(path).trim());
                if (!value.isEmpty() && containsAny(value, "virtualbox", "vmware", "qemu",
                        "kvm", "xen", "bochs", "parallels", "google compute", "openstack")) {
                    strong.add(path + "=" + value);
                }
            }

            String cpuInfo = lower(readFile("/proc/cpuinfo"));
            if (containsAny(cpuInfo, "qemu", "kvm", "virtualbox", "vmware", "bochs", "xen")) {
                strong.add("cpuinfo 虚拟化标记");
            } else if (cpuInfo.contains("hypervisor")) {
                weak.add("cpuinfo hypervisor");
            }

            if (Build.SUPPORTED_ABIS != null) {
                for (String abi : Build.SUPPORTED_ABIS) {
                    if (abi.startsWith("x86")) {
                        weak.add("ABI=" + abi);
                        break;
                    }
                }
            }

            String cgroup = lower(readFile("/proc/1/cgroup"));
            if (containsAny(cgroup, "docker", "lxc", "kubepods", "podman")) {
                weak.add("容器 cgroup");
            }
        } catch (Throwable t) {
            app.logStep("VM check failed: " + t);
        }

        List<String> out = new ArrayList<>();
        if (!strong.isEmpty()) {
            out.addAll(strong);
        } else if (weak.size() >= 2) {
            out.addAll(weak);
        }
        app.logStep("VM indicators: strong=" + strong + " weak=" + weak + " -> " + out);
        return out;
    }

    static List<String> detectProxy(LoaderApp app) {
        List<String> reasons = new ArrayList<>();
        try {
            String proxyHost = System.getProperty("http.proxyHost", "");
            if (!proxyHost.isEmpty()) reasons.add("http.proxyHost=" + proxyHost);
            String httpsProxyHost = System.getProperty("https.proxyHost", "");
            if (!httpsProxyHost.isEmpty()) reasons.add("https.proxyHost=" + httpsProxyHost);
            String socksProxyHost = System.getProperty("socksProxyHost", "");
            if (!socksProxyHost.isEmpty()) reasons.add("socksProxyHost=" + socksProxyHost);
        } catch (Throwable t) {
            app.logStep("proxy property check failed: " + t);
        }

        try {
            ProxySelector selector = ProxySelector.getDefault();
            if (selector != null) {
                for (Proxy proxy : selector.select(new URI("https://example.com/"))) {
                    if (proxy.type() != Proxy.Type.DIRECT) {
                        reasons.add("ProxySelector=" + proxy.type() + " " + proxy.address());
                        break;
                    }
                }
            }
        } catch (Throwable t) {
            app.logStep("ProxySelector check failed: " + t);
        }

        try {
            String globalProxy = Settings.Global.getString(app.getContentResolver(), "http_proxy");
            if (globalProxy != null && !globalProxy.isEmpty()) {
                reasons.add("http_proxy=" + globalProxy);
            }
            String host = Settings.Global.getString(
                    app.getContentResolver(), "global_http_proxy_host");
            String port = Settings.Global.getString(
                    app.getContentResolver(), "global_http_proxy_port");
            if (host != null && !host.isEmpty()) {
                reasons.add("global_http_proxy=" + host + (port == null ? "" : ":" + port));
            }
            String pac = Settings.Global.getString(
                    app.getContentResolver(), "global_proxy_pac_url");
            if (pac != null && !pac.isEmpty()) {
                reasons.add("PAC=" + pac);
            }
        } catch (Throwable t) {
            app.logStep("global proxy setting check failed: " + t);
        }

        try {
            ConnectivityManager cm = (ConnectivityManager) app.getSystemService(
                    Context.CONNECTIVITY_SERVICE);
            if (cm != null) {
                if (Build.VERSION.SDK_INT >= 23) {
                    try {
                        ProxyInfo info = cm.getDefaultProxy();
                        if (info != null) {
                            String host = info.getHost();
                            int port = info.getPort();
                            Uri pac = info.getPacFileUrl();
                            if (host != null && !host.isEmpty()) {
                                reasons.add("默认代理=" + host + (port > 0 ? ":" + port : ""));
                            }
                            if (pac != null && pac.toString().length() > 0) {
                                reasons.add("默认 PAC=" + pac);
                            }
                        }
                    } catch (Throwable t) {
                        app.logStep("ConnectivityManager.getDefaultProxy failed: " + t);
                    }
                }
            }
        } catch (Throwable t) {
            app.logStep("ConnectivityManager check failed: " + t);
        }

        app.logStep("proxy indicators: " + reasons);
        return reasons;
    }

    static List<String> detectVpn(LoaderApp app) {
        List<String> reasons = new ArrayList<>();
        try {
            ConnectivityManager cm = (ConnectivityManager) app.getSystemService(
                    Context.CONNECTIVITY_SERVICE);
            if (cm != null) {
                try {
                    for (Network network : cm.getAllNetworks()) {
                        NetworkCapabilities caps = cm.getNetworkCapabilities(network);
                        if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                            reasons.add("VPN 网络");
                            break;
                        }
                    }
                } catch (Throwable t) {
                    app.logStep("VPN network check failed: " + t);
                }
            }
        } catch (Throwable t) {
            app.logStep("ConnectivityManager VPN check failed: " + t);
        }
        try {
            Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
            while (interfaces != null && interfaces.hasMoreElements()) {
                String name = interfaces.nextElement().getName().toLowerCase();
                if (name.startsWith("tun") || name.startsWith("wg")) {
                    reasons.add("VPN 网卡=" + name);
                }
            }
        } catch (Throwable t) {
            app.logStep("VPN interface check failed: " + t);
        }
        app.logStep("VPN indicators: " + reasons);
        return reasons;
    }

    static List<String> detectUserCa(LoaderApp app) {
        List<String> reasons = new ArrayList<>();
        try {
            KeyStore store = KeyStore.getInstance("AndroidCAStore");
            store.load(null, null);
            int userCerts = 0;
            Enumeration<String> aliases = store.aliases();
            while (aliases != null && aliases.hasMoreElements()) {
                if (aliases.nextElement().startsWith("user:")) userCerts++;
            }
            if (userCerts > 0) reasons.add("用户 CA " + userCerts + " 张");
        } catch (Throwable t) {
            app.logStep("user CA check failed: " + t);
        }
        app.logStep("user CA indicators: " + reasons);
        return reasons;
    }

    static List<String> detectRoot(LoaderApp app) {
        List<String> strong = new ArrayList<>();
        List<String> weak = new ArrayList<>();
        try {
            String[] paths = {
                    "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su",
                    "/data/local/su", "/data/local/bin/su", "/data/local/xbin/su",
                    "/system/sd/xbin/su", "/system/bin/failsafe/su", "/system/bin/daemonsu",
                    "/system/xbin/daemonsu", "/system/xbin/sugote", "/system/bin/magisk",
                    "/sbin/.magisk", "/data/adb/magisk", "/data/adb/modules",
                    "/data/adb/ksu", "/data/adb/ap", "/data/adb/apatch"
            };
            for (String path : paths) {
                if (new File(path).exists()) strong.add("存在 " + path);
            }
            String mountInfo = lower(readFile("/proc/self/mountinfo"));
            if (containsAny(mountInfo, "magisk", "kernelsu", "apatch")) {
                strong.add("mountinfo 中有 root 挂载");
            }
            String tags = lower(Build.TAGS);
            if (tags.contains("test-keys")) weak.add("Build.TAGS=test-keys");
            if ("1".equals(sysProp("ro.debuggable"))) weak.add("ro.debuggable=1");
            if ("0".equals(sysProp("ro.secure"))) weak.add("ro.secure=0");
        } catch (Throwable t) {
            app.logStep("root check failed: " + t);
        }
        List<String> out = new ArrayList<>();
        if (!strong.isEmpty()) {
            out.addAll(strong);
        } else if (weak.size() >= 2) {
            out.addAll(weak);
        }
        app.logStep("root indicators: strong=" + strong + " weak=" + weak + " -> " + out);
        return out;
    }

    static List<String> detectXposed(LoaderApp app) {
        List<String> reasons = new ArrayList<>();
        String[] classes = {
                "de.robv.android.xposed.XposedBridge",
                "de.robv.android.xposed.XposedHelpers",
                "de.robv.android.xposed.callbacks.XC_LoadPackage",
                "com.saurik.substrate.MS"
        };
        for (String name : classes) {
            try {
                Class.forName(name, false, app.getClassLoader());
                reasons.add("类 " + name);
            } catch (Throwable ignored) {
            }
        }
        try {
            for (StackTraceElement element : new Throwable().getStackTrace()) {
                String className = lower(element.getClassName());
                if (className.contains("xposed") || className.contains("substrate")) {
                    reasons.add("栈帧 " + element.getClassName());
                    break;
                }
            }
        } catch (Throwable t) {
            app.logStep("hook stack check failed: " + t);
        }
        try {
            String maps = lower(readFile("/proc/self/maps"));
            String[] markers = {
                    "xposed", "libsubstrate", "substrate"
            };
            for (String marker : markers) {
                if (maps.contains(marker)) {
                    reasons.add("maps 含 " + marker);
                    break;
                }
            }
        } catch (Throwable t) {
            app.logStep("xposed maps check failed: " + t);
        }
        app.logStep("Xposed indicators: " + reasons);
        return reasons;
    }

    static List<String> detectFrida(LoaderApp app) {
        List<String> reasons = new ArrayList<>();
        try {
            for (StackTraceElement element : new Throwable().getStackTrace()) {
                if (lower(element.getClassName()).contains("frida")) {
                    reasons.add("栈帧 " + element.getClassName());
                    break;
                }
            }
        } catch (Throwable t) {
            app.logStep("Frida stack check failed: " + t);
        }
        try {
            String maps = lower(readFile("/proc/self/maps"));
            String[] markers = {
                    "frida", "gum-js-loop", "gumjs", "libsandhook", "libdobby",
                    "libwhale", "libepic"
            };
            for (String marker : markers) {
                if (maps.contains(marker)) {
                    reasons.add("maps 含 " + marker);
                    break;
                }
            }
        } catch (Throwable t) {
            app.logStep("Frida maps check failed: " + t);
        }
        try {
            File[] tasks = new File("/proc/self/task").listFiles();
            if (tasks != null) {
                for (File task : tasks) {
                    String comm = lower(readFile(new File(task, "comm").getAbsolutePath()).trim());
                    if (comm.contains("gum-js-loop") || comm.contains("pool-frida")
                            || comm.contains("frida")) {
                        reasons.add("Frida 线程 " + comm);
                        break;
                    }
                }
            }
        } catch (Throwable t) {
            app.logStep("Frida thread check failed: " + t);
        }
        try {
            if (hasListeningPort("/proc/net/tcp", "69A2")
                    || hasListeningPort("/proc/net/tcp6", "69A2")
                    || hasListeningPort("/proc/net/tcp", "69A3")
                    || hasListeningPort("/proc/net/tcp6", "69A3")) {
                reasons.add("Frida 端口 27042/27043 在监听");
            }
        } catch (Throwable t) {
            app.logStep("Frida port check failed: " + t);
        }
        app.logStep("Frida indicators: " + reasons);
        return reasons;
    }

    static List<String> detectMulti(LoaderApp app) {
        List<String> reasons = new ArrayList<>();
        try {
            int packageUid = app.getPackageManager()
                    .getPackageInfo(app.getPackageName(), 0).applicationInfo.uid;
            int myUid = Process.myUid();
            if (packageUid != myUid) {
                reasons.add("UID 不一致: " + myUid + " != " + packageUid);
            }
        } catch (Throwable t) {
            app.logStep("multi uid check failed: " + t);
        }
        try {
            String pkg = app.getPackageName();
            String process = processName();
            if (!process.isEmpty() && !process.equals(pkg) && !process.startsWith(pkg + ":")) {
                reasons.add("进程名=" + process);
            }
        } catch (Throwable t) {
            app.logStep("multi process check failed: " + t);
        }
        try {
            String maps = lower(readFile("/proc/self/maps"));
            String[] markers = {
                    "virtualapp", "virtual-app", "excean", "parallelspace",
                    "parallel-space", "com.lbe", "lbe.parallel", "vphone", "bignox",
                    "x8sandbox", "vmos", "ludashi", "kaopu", "epic.so"
            };
            for (String marker : markers) {
                if (maps.contains(marker)) {
                    reasons.add("maps 含 " + marker);
                    break;
                }
            }
        } catch (Throwable t) {
            app.logStep("multi maps check failed: " + t);
        }
        app.logStep("multi-app indicators: " + reasons);
        return reasons;
    }

    private static String tracerPid() {
        if (statusCache == null) statusCache = readFile("/proc/self/status");
        for (String line : statusCache.split("\n")) {
            if (line.startsWith("TracerPid:")) {
                return line.substring("TracerPid:".length()).trim();
            }
        }
        return "";
    }

    private static String processName() {
        String cmdline = readFile("/proc/self/cmdline");
        int zero = cmdline.indexOf('\0');
        if (zero >= 0) cmdline = cmdline.substring(0, zero);
        return cmdline.trim();
    }

    private static boolean hasListeningPort(String path, String portHex) {
        String text = readFile(path);
        if (text.isEmpty()) return false;
        for (String line : text.split("\n")) {
            String[] fields = line.trim().split("\\s+");
            if (fields.length >= 4
                    && fields[1].endsWith(":" + portHex)
                    && "0A".equalsIgnoreCase(fields[3])) {
                return true;
            }
        }
        return false;
    }

    private static String sysProp(String key) {
        try {
            Class<?> clazz = Class.forName("android.os.SystemProperties");
            java.lang.reflect.Method get = clazz.getMethod(
                    "get", String.class, String.class);
            Object value = get.invoke(null, key, "");
            return value == null ? "" : value.toString();
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static boolean isEmulatorHardware(String hardware) {
        String hw = lower(hardware);
        return containsAny(hw, "goldfish", "ranchu", "qemu", "vbox86", "ttvm",
                "waydroid", "redroid", "cuttlefish", "cutf", "bluestacks", "nox",
                "ldplayer", "memu", "mumu", "vphone", "genymotion",
                "android_x86", "android-x86");
    }

    private static String readFile(String path) {
        try (FileInputStream in = new FileInputStream(path)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            int n;
            while ((n = in.read(buffer)) > 0) {
                out.write(buffer, 0, n);
                if (out.size() > 1_000_000) break;
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static String lower(String value) {
        return value == null ? "" : value.toLowerCase();
    }

    private static boolean containsAny(String text, String... needles) {
        for (String needle : needles) {
            if (text.contains(needle)) return true;
        }
        return false;
    }
}
