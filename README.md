# 滚木加密 · GunmuCrypto

**一个完全本地运行的 Android APK 加密 / 轻加固工具。**

把 APK 里的 `classes*.dex` 整体加密，塞进一个轻量 loader，再用你自己的签名重新打包导出。
从选择 APK、实测 14 种方案、给出三套推荐，到签名、导出、备份原文件，全部在手机上完成，**不需要联网，也不会上传任何 APK 或签名密钥**。

[⬇️ 下载 v1.3](https://github.com/xgocgo/GunmuCrypto/releases/latest) · [🐛 问题反馈](https://github.com/xgocgo/GunmuCrypto/issues)

![Android](https://img.shields.io/badge/Android-10%2B-3DDC84)
![Kotlin](https://img.shields.io/badge/Kotlin-Compose-7F52FF)
![ML--KEM--768](https://img.shields.io/badge/Post--Quantum-ML--KEM--768-1F6FEB)
![Offline](https://img.shields.io/badge/Network-Not%20Required-2EA043)

---

## 目录

- [为什么是它](#为什么是它)
- [界面预览](#界面预览)
- [隐私：完全本地](#隐私完全本地)
- [功能](#功能)
- [启动保护](#启动保护)
- [14 种加密方案](#14-种加密方案)
- [页面与流程](#页面与流程)
- [使用](#使用)
- [签名与覆盖安装](#签名与覆盖安装)
- [自动备份原文件](#自动备份原文件)
- [工作原理](#工作原理)
- [已知限制](#已知限制)
- [项目结构](#项目结构)
- [构建](#构建)
- [测试](#测试)
- [License](#license)

---

## 为什么是它

- **真·本地**：很多“APK 加固”服务要先上传包，再把包交给别人的服务器；滚木加密整个过程就在你的手机上，飞行模式也能跑。
- **不是黑盒**：14 种方案都能看到加密栈、安全评分、优缺点、实测耗时和输出体积，可以按包的大小和用途选，而不是只点一个“一键加密”。
- **有后量子方案**：内置纯 Java 的 ML-KEM-768，以及 ML-KEM-768 + X25519 混合封装；适合想提前体验后量子迁移的场景。
- **能覆盖安装**：导入原包的 JKS / PKCS12，工具会判断新签名是否和原包一致，导出后可以直接覆盖安装。
- **对原文件友好**：加密成功后自动把原文件改名为 `原名(备份).后缀`，避免“原包没了”的尴尬。
- **轻量、透明**：核心加密引擎和 APK 打包/签名都在仓库里，没有云端依赖。

> 滚木加密做的是**提高静态逆向成本**，不是 DRM。密钥最终会随加密包保存，运行时也能被提取；真正需要防盗的授权、付费校验，建议放在服务端。

## 界面预览

<p align="center">
  <img src="docs/screenshots/home-analysis.jpg" width="300" alt="分析页：自动分析与三套推荐">
  <br>
  <sub>分析页：自动分析 APK，并给出速度 / 体积 / 安全三套推荐</sub>
</p>

<table>
<tr>
<td align="center" width="50%">
  <a href="docs/screenshots/methods.jpg"><img src="docs/screenshots/methods.jpg" width="270" alt="方式页：搜索、排序、分类"></a>
  <br><sub>方式：搜索、分类筛选、正反排序</sub>
</td>
<td align="center" width="50%">
  <a href="docs/screenshots/method-detail.jpg"><img src="docs/screenshots/method-detail.jpg" width="270" alt="方案详情页"></a>
  <br><sub>每种方案都有独立详情页</sub>
</td>
</tr>
<tr>
<td align="center" width="50%">
  <a href="docs/screenshots/signature.jpg"><img src="docs/screenshots/signature.jpg" width="270" alt="签名页"></a>
  <br><sub>导入原包签名，判断能否覆盖安装</sub>
</td>
<td align="center" width="50%">
  <a href="docs/screenshots/home-empty.jpg"><img src="docs/screenshots/home-empty.jpg" width="270" alt="首页初始状态"></a>
  <br><sub>首页初始状态</sub>
</td>
</tr>
</table>

截图中的 APK 为测试样本，证书信息已打码。截图为 v1.1 界面；v1.3 在“加密配置”里新增了环境检测开关。

## 隐私：完全本地

这是一把本地工具，隐私不是“可选项”，而是默认行为：

- **没有 `INTERNET` 权限**。工具只声明了安装 APK 需要的 `REQUEST_INSTALL_PACKAGES`；源码里没有任何网络请求。
- **不接账号、不接广告、不接统计**。没有 Firebase、友盟、崩溃上报、云配置之类的 SDK。
- **APK 不出设备**。通过系统文件选择器读取原 APK，在应用缓存中分析、加密、打包、签名，再通过 MediaStore 写到 `Download/DSH-Go/`。
- **签名材料留在本机**。导入的 JKS / PKCS12、生成的默认 RSA-2048 密钥保存在应用私有目录；口令保存在应用私有 `SharedPreferences`。卸载应用会一并清除。（这是应用私有存储，不是硬件级保险箱；Root 后的设备仍可读取。）
- **关闭了系统自动备份**。`android:allowBackup="false"`，工具数据不会被系统自动备份到云端。
- **没有网络也能用**。以上分析、加密、签名、导出全部离线；断网、飞行模式都不影响功能。
- **调试日志也只在本机**。打开“调试日志”后只会写到 `Download/DSH-Go/gm_loader_debug.txt`。

需要注意：仓库里的 `keystore/` 是**构建/发布滚木加密这个工具自身**用的演示签名密钥，和你导入去加密 APK 的签名密钥无关；它不会被写入你导出的 APK。

## 功能

- **14 种加密方案**：五种对称方案、三类公钥混合、两类后量子封装，以及多层/级联组合。
- **后量子 & 混合加密**：纯 Java 实现的 ML-KEM-768（FIPS 203）、X25519、ECDH P-256、RSA-2048/4096、ChaCha20-Poly1305。
- **自动分析与三套推荐**：选包后在设备上实测 14 种方案，按“速度优先 / 体积优先 / 安全优先”各推荐一套；体积估算包含 loader、元数据和签名开销。
- **独立详情页**：每种方案都有详情页，显示加密栈、实测耗时、预估体积、相对安全评分、优缺点和适用场景。
- **搜索与排序**：按“加密时间 / 加密后大小 / 安全性”正序或反序排序；支持对称、混合、后量子、级联分类筛选。
- **自定义签名**：导入 JKS / PKCS12，或一键生成 RSA-2048 自签名；显示证书 SHA-256、主题、密钥算法，以及是否与原包签名一致。
- **覆盖安装原包**：新包与应用包名相同、签名一致时，Android 可以直接覆盖安装（仍需版本号不低于已安装版本）。
- **启动保护**：签名校验、反调试、虚拟机/模拟器检测、系统代理、VPN、自定义 CA、Root、Xposed、Frida、多开/虚拟空间检测、禁止截屏，全部独立开关；另有“测试模式”，命中只记录不拦截。
- **自动备份原文件**：详见下方[自动备份原文件](#自动备份原文件)。
- **导出**：默认保存到 `Download/DSH-Go/`，支持直接安装，也支持通过系统文件选择器“另存为”。
- **调试日志**：可选开关，会把 loader 每一步写进 `Download/DSH-Go/gm_loader_debug.txt`，方便反馈闪退问题。

## 启动保护

加密时可以在“加密配置”里选择启动保护。各检测是独立开关；命中任意一项会让加密后的 APK 在启动时抛出 `SecurityException`，界面表现为“解密失败：…”并停止启动。开启“测试模式”后，所有检测照常执行并写日志，但只记录不拦截。

| 开关 | 检测内容 |
| --- | --- |
| **反调试** | `Debug.isDebuggerConnected`、等待调试器、`/proc/self/status` 的 `TracerPid` |
| **虚拟机 / 模拟器检测** | `ro.kernel.qemu` / `ro.boot.qemu`、goldfish/ranchu 硬件、QEMU 设备文件、模拟器 fingerprint/product/model、DMI 和 `/proc/cpuinfo` 虚拟化标记、x86 ABI、容器 cgroup 等 |
| **系统代理 / PAC 检测** | `http.proxyHost` 等系统属性、`ProxySelector`、Android 全局 `http_proxy` / PAC、`ConnectivityManager.getDefaultProxy()` |
| **VPN 检测** | `ConnectivityManager` 的 VPN 传输网络、tun/wg 网卡 |
| **自定义 CA 检测** | `AndroidCAStore` 中用户安装的 CA 证书；抓包工具常会安装用户 CA，但很多正常手机也有，因此默认关闭 |
| **Root 检测** | `su` 二进制、Magisk / KernelSU / APatch 目录和挂载、`test-keys`、`ro.debuggable=1`、`ro.secure=0` |
| **Xposed / LSPosed 检测** | XposedBridge/XposedHelpers/Substrate 类、栈帧、`/proc/self/maps` 中的 Xposed/Substrate 标记 |
| **Frida / 通用 Hook 检测** | `/proc/self/maps` 中的 Frida/Gum/SandHook/Dobby/Whale/Epic 标记、Frida 线程名和默认端口 27042/27043 |
| **多开 / 虚拟空间检测** | UID 与 PackageManager 中的 UID 是否一致、进程名是否异常、VirtualApp/Parallel Space 等框架的 maps 标记 |
| **禁止截屏 / 录屏** | 通过 Activity 生命周期回调给加密后应用的每个窗口加 `FLAG_SECURE` |
| **测试模式** | 所有检测照常运行并写调试日志，但命中时只记录、继续启动；适合共存测试和定位误报 |

说明：

- 这些是**检测与拦截**，不是 TLS 双向认证。业务侧如果需要更强的抓包防护，建议再配合证书固定、请求签名和双向 TLS。
- 默认开启“虚拟机、系统代理、VPN、Root、Xposed、Frida、多开”七项；自定义 CA、禁止截屏、反调试、测试模式默认关闭，可在加密配置里调整。
- 检测是启发式的，越严格越可能把测试环境误判为风险环境。例如在模拟器里调试、开着 VPN、或为抓包安装过用户 CA 时，要先关闭对应开关。
- 所有检测只读取本机信息，不发起网络请求；loader 不会申请额外权限，目标 APK 没有 `ACCESS_NETWORK_STATE` 时会自动跳过需要该权限的 VPN 检查。

## 14 种加密方案

| 类别 | 方案 | 说明 |
| --- | --- | --- |
| 对称 | AES-128-GCM | 最快、最小；适合对性能敏感的普通包 |
| 对称 | AES-256-GCM | 标准强对称方案；速度和体积都很稳 |
| 对称 | AES-128-CTR + HMAC-SHA256 | 加密与完整性分开，经典组合 |
| 对称 | AES-256-CBC + HMAC-SHA256 | 经典 CBC + HMAC 方案 |
| 对称 | ChaCha20-Poly1305 | 不依赖 AES 硬件指令的 AEAD |
| 混合 | AES-256-GCM + RSA-2048 | 对称加密载荷，RSA-OAEP 封装密钥 |
| 混合 | AES-256-GCM + RSA-4096 | 更高安全强度，体积与耗时更大 |
| 混合 | AES-256-GCM + ECDH P-256 | 更现代的椭圆曲线密钥封装 |
| 后量子 | AES-256-GCM + ML-KEM-768 | FIPS 203 后量子密钥封装，纯 Java 实现 |
| 后量子 | AES-256-GCM + ML-KEM-768 + X25519 | 后量子 + 经典 ECDH 的混合封装 |
| 级联 | AES-256-GCM + ChaCha20 | 两种 AEAD 级联，规避单一算法假设 |
| 级联 | AES-256-GCM + RSA-2048 + ChaCha20 | 公钥封装 + 双层 AEAD |
| 级联 | AES-256-GCM + ML-KEM-768 + ChaCha20 | 后量子混合 + 双层 AEAD |
| 级联 | AES-128-GCM + RSA-2048 | 更轻量的公钥混合方案 |

安全评分是**相对工程评分**（80–98 区间），用于横向比较方案，不是经过评级机构认证的安全等级。
详情页里的耗时是设备上的实测值，具体会随 CPU、包大小和系统负载变化。

## 页面与流程

1. **分析**（首页）
   - 选择 APK；显示包名、版本、大小、DEX 数量、min/target SDK、原包签名。
   - 自动实测 14 种方案，给出三套推荐卡片。
   - 可以展开查看全部方案并跳转到详情/加密。
2. **方式**
   - 搜索 + 分类筛选。
   - 按时间、大小、安全评分正/反排序。
   - 点进任意方案查看完整详情。
3. **签名**
   - 查看当前导出使用的证书（SHA-256）。
   - 与原包签名比对，提示能否覆盖安装。
   - 导入 JKS / PKCS12，或生成新的 RSA-2048 签名。
4. **加密配置弹窗**
   - 显示方案摘要、预估体积与耗时。
   - 可选：签名校验、反调试、虚拟机/代理/Root/Hook/多开检测、禁止截屏、调试日志。
   - 执行后进入结果页：可安装、另存为，并显示原文件备份结果。

## 使用

1. 安装 [Release 里的 APK](https://github.com/xgocgo/GunmuCrypto/releases/latest)（需要 Android 10+）。
2. 打开工具，首页点“选择 APK”，选一个普通 APK。
3. 等待分析完成后查看三套推荐，或到“方式”页挑方案。
4. 若要覆盖安装，进入“签名”页导入原包使用的 JKS / PKCS12，确认显示“签名一致”。
5. 开始加密后，到结果页点“安装”即可；也可以“另存为”。

> 本工具只处理 `classes*.dex`，不改资源、assets 和 `.so`。详见[已知限制](#已知限制)。

## 签名与覆盖安装

- 导入格式：JKS、PKCS12（P12）。
- 需要填写：别名（alias）、storepass、keypass。
- 签名证书可以通过 SHA-256 与原包对比；工具只读取原包签名证书的摘要，不上传证书。
- 只有 **包名相同 + 签名一致 + 版本号不高于新包** 时，Android 才会把它当更新覆盖安装。
- 导入的签名材料保存在应用私有目录，卸载工具会清除。
- 没有导入时，工具会生成一个默认 RSA-2048 自签名密钥用于导出，方便先试用。

## 自动备份原文件

加密成功后，工具会按你的要求处理选中的原文件：

```
my_app.apk  →  my_app(备份).apk
```

- 优先使用 Android 的 DocumentsProvider 重命名接口，在原位置直接改名。
- 某些文件提供方不支持重命名时，会退化为把原 APK 复制一份到 `Download/DSH-Go/`，并在加密结果页明确提示。
- 只有加密和导出成功后才改名；如果中途失败，原文件保持不动。
- 这是一项本地文件操作，不涉及网络。

## 工作原理

```mermaid
flowchart LR
    A["原始 APK"] --> B["提取 classes*.dex"]
    B --> C["按所选方案逐层加密"]
    C --> D["生成 gm/payload.bin + gm/meta.bin"]
    D --> E["用 loader.dex 替换 classes.dex"]
    E --> F["重写 AndroidManifest: application android:name"]
    F --> G["v1/v2/v3 签名"]
    G --> H["导出加密 APK"]
    H --> I["启动时 loader 解密"]
    I --> J["写入应用私有目录 + DexClassLoader"]
    J --> K["合并 dexElements，启动原 Activity/Application"]
```

- DEX 容器：把原 APK 中全部 `classes*.dex` 按顺序编码成一个加密容器。
- 对称层：AES-GCM / ChaCha20-Poly1305 / CBC+HMAC / CTR+HMAC，按方案组合。
- 密钥封装：对称方案把 DEK 放进元数据；混合方案用 RSA-OAEP、ECDH P-256、ML-KEM-768 或 ML-KEM+X25519 封装 DEK。
- Manifest：用 `loader.dex` 替换 `classes.dex` 后，把 `<application android:name>` 指向 `com.gunmu.crypto.loader.LoaderApp`。
  - 这个属性按资源 ID 顺序写入；Android 14 对二进制 XML 的属性顺序是按资源 ID 读取的，顺序不对会找不到 Application 类。
- Loader：在 `attachBaseContext` 中读取 `assets/gm/meta.bin` 和 `payload.bin`，按开关执行签名校验、反调试、虚拟机/代理/Root/Hook/多开检测，再解密 DEX，写出到应用私有目录，通过 `DexClassLoader` + 反射合并 `dexElements`。
- 签名：使用内嵌的 `apksigner`（Android SDK 的 apksig 库）完成 v1 / v2 / v3 签名。

## 已知限制

- **只加密 DEX**。`resources.arsc`、`assets`、`.so` 原样保留；它不是对整个 APK 做全文件加密。
- **密钥最终在包内**。纯本地方案没有远端密钥服务，解密所需材料必须随 APK 走；目标只是提高静态逆袭成本，不是绝对防破解。
- **自定义 Application 的少数兼容问题**。原包如果有自定义 `Application`，loader 会手动实例化并转发；但 `getApplication()` 返回的仍是 loader，如果原代码强转成自己的 Application 类型，可能崩溃。
- **没有做 zipalign**。重打包后没有重新对齐 `resources.arsc` / `.so`；普通安装没问题，但部分对对齐敏感的包可能需要自行 zipalign 后再签名。
- **split APK**。目前只处理单个 APK 的 DEX；split 包请先合并，或只加密 base。
- **工具要求 Android 10+**（minSdk 29）。被加密包的 loader minSdk 为 21，但目前真机验证环境是 Android 14 / arm64；旧系统上如遇问题请带调试日志反馈。
- **安全评分是相对值**。用于选择方案，不代表第三方安全认证；RSA-4096、ML-KEM 等方案在低端设备上的分析耗时会明显更高。
- **loader 日志只在开启“调试日志”后产生**。日志里不会写密钥，但会包含包名、方案、签名证书摘要等元信息；分享到公开 issue 前请自行检查。
- **环境检测是启发式的**。Root、Hook、代理、用户 CA、模拟器都可能因为测试环境或厂商实现被命中；必要时先关闭对应开关再加密。

## 项目结构

```text
GunmuCrypto/
├── app/                    # Android App（Kotlin + Jetpack Compose）
│   ├── src/main/java/com/atlas/gunmucrypto/
│   │   ├── core/           # 分析、基准、签名管理、加密/导出流程
│   │   ├── data/           # 14 种方案目录与说明
│   │   └── ui/             # 首页、方式、详情、签名、加密弹窗
│   ├── src/main/assets/loader.dex
│   └── libs/apksigner.jar  # Android SDK apksig
├── engine/                 # 纯 Java 加密引擎与 APK 工具
│   └── src/main/java/com/gunmu/crypto/engine/
│       ├── CryptoEngine*   # 方案实现、ML-KEM、X25519、ChaCha20-Poly1305 等
│       ├── AxmlEditor      # 二进制 AndroidManifest 修改
│       ├── DexContainer    # DEX 合并/容器
│       ├── ApkPackager     # 重打包
│       ├── ApkSignerUtil   # v1/v2/v3 签名与证书摘要
│       └── KeystoreUtil    # JKS / PKCS12 / RSA 生成
├── loader/                 # 注入到加密包里的小 loader（Android Java）
├── tools/                  # 构建/测试脚本与 JVM CLI
├── testapp/                # 测试用目标 APK 源码
├── docs/screenshots/       # README 界面截图
├── keystore/               # 工具自身的演示构建签名
└── README.md
```

## 构建

需要：

- JDK 17
- Android SDK Platform 34、Build Tools 34
- Gradle 8.5

```bash
cd GunmuCrypto

# 普通环境使用自己的 Gradle 即可
gradle :app:assembleRelease
```

产物在 `app/build/outputs/apk/release/app-release.apk`。

> 仓库的 `gradle.properties` 里为 arm64 proot / 手机端构建预留了 `android.aapt2FromMavenOverride=/usr/bin/aapt2`（默认注释）；在普通电脑上不用管，在手机 proot 里构建时取消注释即可。
>
> `keystore/gunmucrypto.p12` 和 `keystore/keystore.properties` 是**工具自身的演示签名密钥**（口令也在 `keystore.properties` 里），方便复现构建；正式发布请换成自己的密钥。

重新生成 loader（需要 Android Build Tools 的 `d8`）：

```bash
bash tools/build_loader.sh
```

核心加密引擎的 JVM 自检：

```bash
bash tools/test_engine.sh
```

`testapp/testkey.p12` 是测试 APK 的签名密钥（alias `test`，store/key pass 均为 `123456`），仅用于测试。

## 测试

JVM 自检会验证：

- SHA3-256 / SHA3-512
- RFC 8439 ChaCha20、Poly1305、ChaCha20-Poly1305
- X25519 RFC 向量
- ML-KEM-768 NTT、密钥生成/封装/解封装往返、隐式拒绝
- 14 种方案的加解密往返

APK 结构还可以用 `apksigner verify` 和 `aapt2 dump badging` 检查。

在 Android 真机上测试大包前，建议先打开“调试日志”；如果 loader 启动失败（包括环境检测拦截），结果页或 `Download/DSH-Go/gm_loader_debug.txt` 会留下线索。

## License

[MIT](LICENSE)

---

### English (short)

**GunmuCrypto** is a fully offline Android tool that encrypts the DEX files of an APK, injects a tiny loader, and repackages/signs it with your own key. It supports 14 schemes including AES-GCM, ChaCha20-Poly1305, RSA, ECDH, ML-KEM-768, and hybrid post-quantum constructions. The loader can additionally run signature checks, anti-debugging, emulator/VM detection, proxy/VPN/user-CA capture detection, root/Xposed/Frida checks, multi-app detection, and FLAG_SECURE. All analysis, benchmarking, encryption, signing and export happen on-device. The app does **not** request the `INTERNET` permission and contains no analytics, ads, or cloud services; imported signing material stays in app-private storage. Tested on Android 14 (arm64).
