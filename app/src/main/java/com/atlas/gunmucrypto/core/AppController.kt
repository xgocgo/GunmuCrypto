package com.atlas.gunmucrypto.core

import android.content.ClipData
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.net.Uri
import android.os.Environment
import android.provider.DocumentsContract
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.widget.Toast
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.FileProvider
import com.atlas.gunmucrypto.data.MethodCatalog
import com.atlas.gunmucrypto.data.MethodInfo
import com.gunmu.crypto.engine.ApkInspector
import com.gunmu.crypto.engine.ApkPackager
import com.gunmu.crypto.engine.ApkSignerUtil
import com.gunmu.crypto.engine.CryptoEngine
import com.gunmu.crypto.engine.CryptoUtil
import com.gunmu.crypto.engine.DexContainer
import com.gunmu.crypto.engine.Encrypted
import com.gunmu.crypto.engine.KeystoreMaterial
import com.gunmu.crypto.engine.KeystoreUtil
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.security.SecureRandom
import java.security.interfaces.RSAPrivateKey
import java.util.Locale
import java.util.zip.Deflater

enum class AppTab(val label: String) {
    HOME("分析"),
    METHODS("方式"),
    SIGNATURE("签名"),
}

data class MethodMetric(
    val timeMs: Double,
    val sizeBytes: Long,
    val security: Int,
    val measured: Boolean,
    val payloadBytes: Long,
)

data class ApkInfo(
    val file: File,
    val sourceUri: Uri?,
    val displayName: String,
    val sizeBytes: Long,
    val packageName: String,
    val versionName: String,
    val versionCode: Long,
    val label: String,
    val minSdk: Int,
    val targetSdk: Int,
    val dexCount: Int,
    val dexUncompressed: Long,
    val dexCompressed: Long,
    val nonDexCompressed: Long,
    val hasNative: Boolean,
    val hasResources: Boolean,
    val hasAssets: Boolean,
    val originalApplication: String,
    val originalSignerSha: String?,
)

data class SignerUi(
    val alias: String,
    val source: String,
    val certSha256: String,
    val subject: String,
    val keyAlgorithm: String,
    val keyBits: Int,
    val material: KeystoreMaterial,
) {
    val sourceLabel: String
        get() = if (source == "GENERATED") "默认生成" else "已导入 · $source"
}

data class ImportRequest(
    val file: File,
    val displayName: String,
)

data class EncryptResult(
    val methodId: String,
    val methodName: String,
    val outputFile: File,
    val outputName: String,
    val savedUri: Uri?,
    val savedPath: String,
    val outputBytes: Long,
    val totalMs: Long,
    val coreMs: Long,
    val signatureCheck: Boolean,
    val antiDebug: Boolean,
    val debugLog: Boolean,
    val protectionFlags: Int,
    val certSha256: String,
    val compatibleWithOriginal: Boolean,
    val backupMessage: String?,
)

sealed interface EncryptFlow {
    data class Config(val methodId: String) : EncryptFlow
    data class Running(val methodId: String, val stage: String) : EncryptFlow
    data class Done(val result: EncryptResult) : EncryptFlow
    data class Failed(val methodId: String, val message: String) : EncryptFlow
}

class AppController(
    context: Context,
    private val scope: CoroutineScope,
) {
    val appContext: Context = context.applicationContext
    private val prefs = appContext.getSharedPreferences("gm_signer", Context.MODE_PRIVATE)
    private val io = Dispatchers.IO

    var tab by mutableStateOf(AppTab.HOME)
    var detailMethodId by mutableStateOf<String?>(null)
    var apkInfo by mutableStateOf<ApkInfo?>(null)
    val benchmarks = mutableStateMapOf<String, MethodMetric>()
    var analyzing by mutableStateOf(false)
    var analysisDone by mutableStateOf(false)
    var analysisProgress by mutableStateOf(0)
    var analysisTotal by mutableStateOf(MethodCatalog.all.size)
    var signer by mutableStateOf<SignerUi?>(null)
    var signerReady by mutableStateOf(false)
    var importRequest by mutableStateOf<ImportRequest?>(null)
    var encryptFlow by mutableStateOf<EncryptFlow?>(null)
    var lastResult by mutableStateOf<EncryptResult?>(null)

    var pendingMethodId: String? = null

    private var analysisJob: Job? = null
    private var currentContainer: ByteArray? = null
    private var loaderDex: ByteArray? = null
    private var loaderCompressedSize: Long = MethodInfo.LOADER_COMPRESSED

    init {
        runCatching {
            val bytes = appContext.assets.open("loader.dex").use { CryptoUtil.readAll(it) }
            loaderDex = bytes
            loaderCompressedSize = deflatedSize(bytes)
        }
        scope.launch { loadSignerInternal() }
    }

    // ---------- APK 分析 ----------

    fun onApkPicked(uri: Uri?) {
        if (uri == null) return
        analysisJob?.cancel()
        analysisJob = scope.launch {
            analyzing = true
            analysisDone = false
            analysisProgress = 0
            analysisTotal = MethodCatalog.all.size
            benchmarks.clear()
            apkInfo = null
            currentContainer = null
            try {
                val dest = File(appContext.cacheDir, "gm_input.apk")
                val displayName = withContext(io) { copyUriToFile(uri, dest) }
                val info = withContext(io) { inspectApk(dest, displayName, uri) }
                val container = withContext(io) { DexContainer.fromApk(dest).container }
                currentContainer = container
                apkInfo = info
                // 预热 JCA/纯 Java 路径，减少第一次测时的冷启动噪声
                withContext(io) {
                    val rng = SecureRandom()
                    for (id in listOf("aes256gcm", "aes128gcm", "chacha20")) {
                        runCatching { CryptoEngine.encrypt(ByteArray(2048), id, rng) }
                    }
                }
                for ((index, method) in MethodCatalog.all.withIndex()) {
                    ensureActive()
                    val metric = withContext(io) { measureMethod(method, container, info) }
                    benchmarks[method.id] = metric
                    analysisProgress = index + 1
                }
                analysisDone = true
                analyzing = false
                val pending = pendingMethodId
                if (pending != null && MethodCatalog.find(pending) != null) {
                    pendingMethodId = null
                    encryptFlow = EncryptFlow.Config(pending)
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                analyzing = false
                analysisDone = false
                toast("分析失败：${pretty(e)}")
            }
        }
    }

    private fun inspectApk(file: File, displayName: String, sourceUri: Uri?): ApkInfo {
        val pm = appContext.packageManager
        var pkg: PackageInfo? = null
        runCatching { pkg = pm.getPackageArchiveInfo(file.absolutePath, 0) }
        val app = pkg?.applicationInfo
        if (app != null) {
            app.sourceDir = file.absolutePath
            app.publicSourceDir = file.absolutePath
        }
        val label = runCatching {
            app?.let { pm.getApplicationLabel(it).toString() }
        }.getOrNull()?.takeIf { it.isNotBlank() }
            ?: pkg?.packageName
            ?: displayName.removeSuffix(".apk")
        val ins = ApkInspector.inspect(file)
        val signerSha = ApkSignerUtil.signerCertSha256(file)
        return ApkInfo(
            file = file,
            sourceUri = sourceUri,
            displayName = displayName,
            sizeBytes = file.length(),
            packageName = pkg?.packageName ?: "未知",
            versionName = pkg?.versionName ?: "",
            versionCode = pkg?.longVersionCode ?: 0L,
            label = label,
            minSdk = app?.minSdkVersion ?: 21,
            targetSdk = app?.targetSdkVersion ?: 34,
            dexCount = ins.dexCount,
            dexUncompressed = ins.dexUncompressed,
            dexCompressed = ins.dexCompressed,
            nonDexCompressed = ins.nonDexCompressed,
            hasNative = ins.hasNative,
            hasResources = ins.hasResources,
            hasAssets = ins.hasAssets,
            originalApplication = ins.originalApplication,
            originalSignerSha = signerSha,
        )
    }

    private fun measureMethod(method: MethodInfo, container: ByteArray, info: ApkInfo): MethodMetric {
        val rng = SecureRandom()
        val t0 = System.nanoTime()
        val enc = CryptoEngine.encrypt(container, method.id, rng)
        val coreMs = (System.nanoTime() - t0) / 1_000_000.0
        val metaCompressed = deflatedSize(enc.encodeMeta()) + 40
        val estSize = info.nonDexCompressed + loaderCompressedSize + enc.payload.size +
                metaCompressed + 64 + 8000
        return MethodMetric(
            timeMs = coreMs.coerceAtLeast(0.05),
            sizeBytes = estSize,
            security = method.score,
            measured = true,
            payloadBytes = enc.payload.size.toLong(),
        )
    }

    // ---------- 签名管理 ----------

    private suspend fun loadSignerInternal() {
        signerReady = false
        try {
            val loaded = withContext(io) { loadOrCreateSigner() }
            signer = toUi(loaded)
        } catch (e: Exception) {
            toast("签名初始化失败：${pretty(e)}")
        } finally {
            signerReady = true
        }
    }

    private fun loadOrCreateSigner(): KeystoreMaterial {
        val signDir = File(appContext.filesDir, "sign").apply { mkdirs() }
        val defaultKey = File(signDir, "default.pk8")
        val defaultCert = File(signDir, "default.der")
        val importedFile = File(signDir, "imported.store")
        if (prefs.getBoolean("imported", false) && importedFile.exists()) {
            runCatching {
                return KeystoreUtil.load(
                    importedFile,
                    prefs.getString("storePass", "") ?: "",
                    prefs.getString("alias", "") ?: "",
                    prefs.getString("keyPass", "") ?: "",
                )
            }
        }
        if (defaultKey.exists() && defaultCert.exists()) {
            runCatching { return KeystoreUtil.loadRaw(defaultKey, defaultCert) }
        }
        val material = KeystoreUtil.generateRsa(2048, "GunmuCrypto")
        KeystoreUtil.saveRaw(defaultKey, defaultCert, material)
        return material
    }

    private suspend fun getOrCreateSigner(): SignerUi {
        signer?.let { return it }
        val material = withContext(io) {
            val signDir = File(appContext.filesDir, "sign").apply { mkdirs() }
            val key = File(signDir, "default.pk8")
            val cert = File(signDir, "default.der")
            val m = (if (key.exists() && cert.exists()) {
                runCatching { KeystoreUtil.loadRaw(key, cert) }.getOrNull()
            } else null)
                ?: KeystoreUtil.generateRsa(2048, "GunmuCrypto").also {
                    KeystoreUtil.saveRaw(key, cert, it)
                }
            m
        }
        val ui = toUi(material)
        signer = ui
        signerReady = true
        return ui
    }

    private fun toUi(material: KeystoreMaterial): SignerUi {
        val cert = material.cert()
        val bits = (material.privateKey as? RSAPrivateKey)?.modulus?.bitLength() ?: 0
        return SignerUi(
            alias = material.alias,
            source = material.source,
            certSha256 = material.certSha256(),
            subject = cert.subjectDN.name,
            keyAlgorithm = material.privateKey.algorithm,
            keyBits = bits,
            material = material,
        )
    }

    fun onKeystorePicked(uri: Uri?) {
        if (uri == null) return
        scope.launch {
            try {
                val dest = File(appContext.cacheDir, "gm_keystore_import.tmp")
                val name = withContext(io) { copyUriToFile(uri, dest) }
                importRequest = ImportRequest(dest, name)
            } catch (e: Exception) {
                toast("读取密钥库失败：${pretty(e)}")
            }
        }
    }

    fun importSigner(storePass: String, alias: String, keyPass: String, onError: (String) -> Unit) {
        val request = importRequest ?: return
        scope.launch {
            try {
                val material = withContext(io) {
                    val loaded = KeystoreUtil.load(
                        request.file,
                        storePass,
                        alias,
                        keyPass,
                    )
                    val signDir = File(appContext.filesDir, "sign").apply { mkdirs() }
                    val dest = File(signDir, "imported.store")
                    request.file.copyTo(dest, overwrite = true)
                    prefs.edit()
                        .putBoolean("imported", true)
                        .putString("storePass", storePass)
                        .putString("alias", loaded.alias)
                        .putString("keyPass", keyPass)
                        .apply()
                    loaded
                }
                signer = toUi(material)
                signerReady = true
                importRequest = null
                toast("已切换签名：${material.alias}")
            } catch (e: Exception) {
                onError(pretty(e))
            }
        }
    }

    fun generateNewSigner() {
        scope.launch {
            try {
                val material = withContext(io) {
                    val m = KeystoreUtil.generateRsa(2048, "GunmuCrypto")
                    val signDir = File(appContext.filesDir, "sign").apply { mkdirs() }
                    KeystoreUtil.saveRaw(File(signDir, "default.pk8"), File(signDir, "default.der"), m)
                    prefs.edit().putBoolean("imported", false).apply()
                    m
                }
                signer = toUi(material)
                signerReady = true
                toast("已生成新的 RSA-2048 签名")
            } catch (e: Exception) {
                toast("生成签名失败：${pretty(e)}")
            }
        }
    }

    fun dismissImport() {
        importRequest = null
    }

    // ---------- 加密导出 ----------

    fun requestEncrypt(methodId: String) {
        if (apkInfo == null) {
            toast("请先选择 APK")
            return
        }
        encryptFlow = EncryptFlow.Config(methodId)
    }

    fun closeEncryptDialog() {
        if (encryptFlow is EncryptFlow.Running) return
        encryptFlow = null
    }

    fun startEncrypt(methodId: String, flags: Int) {
        val method = MethodCatalog.find(methodId) ?: return
        val info = apkInfo
        if (info == null || !info.file.exists()) {
            toast("请先选择 APK")
            return
        }
        encryptFlow = EncryptFlow.Running(methodId, "准备签名密钥")
        scope.launch {
            val start = System.nanoTime()
            try {
                val signerUi = getOrCreateSigner()
                val loader = loaderDex ?: throw IllegalStateException("loader.dex 资源缺失")
                val container = currentContainer ?: withContext(io) {
                    DexContainer.fromApk(info.file).also { currentContainer = it.container }.container
                }
                encryptFlow = EncryptFlow.Running(methodId, "加密 DEX")
                val encryptStart = System.nanoTime()
                val enc = withContext(io) { CryptoEngine.encrypt(container, methodId, SecureRandom()) }
                val coreMs = (System.nanoTime() - encryptStart) / 1_000_000L
                enc.flags = flags
                enc.sigSha256 = CryptoUtil.fromHex(signerUi.certSha256)

                encryptFlow = EncryptFlow.Running(methodId, "组装 APK")
                val outDir = File(appContext.filesDir, "output").apply { mkdirs() }
                val outName = buildOutputName(info.displayName, method)
                val signedFile = File(outDir, outName)
                val unsignedFile = File(outDir, "$outName.unsigned")
                withContext(io) {
                    ApkPackager.packageApk(info.file, enc, loader, unsignedFile)
                }

                encryptFlow = EncryptFlow.Running(methodId, "签名 APK")
                withContext(io) {
                    ApkSignerUtil.sign(
                        unsignedFile,
                        signedFile,
                        signerUi.material,
                        maxOf(21, info.minSdk),
                    )
                }
                withContext(io) { unsignedFile.delete() }

                encryptFlow = EncryptFlow.Running(methodId, "导出到 Download/DSH-Go")
                val savedUri = withContext(io) { saveToDownloads(signedFile, outName) }
                encryptFlow = EncryptFlow.Running(methodId, "备份原文件")
                val backupMessage = withContext(io) { backupOriginalFile(info) }
                val totalMs = (System.nanoTime() - start) / 1_000_000L
                val compatible = info.originalSignerSha != null &&
                        info.originalSignerSha.equals(signerUi.certSha256, ignoreCase = true)
                val result = EncryptResult(
                    methodId = methodId,
                    methodName = method.name,
                    outputFile = signedFile,
                    outputName = outName,
                    savedUri = savedUri,
                    savedPath = "Download/DSH-Go/$outName",
                    outputBytes = signedFile.length(),
                    totalMs = totalMs,
                    coreMs = coreMs,
                    signatureCheck = (flags and Encrypted.FLAG_SIGNATURE_CHECK) != 0,
                    antiDebug = (flags and Encrypted.FLAG_ANTI_DEBUG) != 0,
                    debugLog = (flags and Encrypted.FLAG_DEBUG_LOG) != 0,
                    protectionFlags = flags,
                    certSha256 = signerUi.certSha256,
                    compatibleWithOriginal = compatible,
                    backupMessage = backupMessage,
                )
                lastResult = result
                encryptFlow = EncryptFlow.Done(result)
            } catch (e: Exception) {
                encryptFlow = EncryptFlow.Failed(methodId, pretty(e))
            }
        }
    }

    fun installResult(result: EncryptResult) {
        try {
            if (!result.outputFile.exists()) {
                toast("安装包文件不存在")
                return
            }
            val uri = FileProvider.getUriForFile(
                appContext,
                "${appContext.packageName}.fileprovider",
                result.outputFile,
            )
            val intent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, "application/vnd.android.package-archive")
                clipData = ClipData.newRawUri("apk", uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            appContext.startActivity(intent)
        } catch (e: Exception) {
            toast("无法打开安装器：${pretty(e)}")
        }
    }

    fun saveResultAs(result: EncryptResult, uri: Uri?) {
        if (uri == null) return
        scope.launch {
            try {
                withContext(io) {
                    appContext.contentResolver.openOutputStream(uri)?.use { out ->
                        result.outputFile.inputStream().use { it.copyTo(out) }
                    } ?: error("无法写入目标位置")
                }
                toast("已另存为所选位置")
            } catch (e: Exception) {
                toast("另存为失败：${pretty(e)}")
            }
        }
    }

    private fun buildOutputName(displayName: String, method: MethodInfo): String {
        var base = displayName.trim().ifEmpty { "app.apk" }
        if (base.lowercase(Locale.ROOT).endsWith(".apk")) base = base.dropLast(4)
        base = base.take(50)
        val short = method.shortName.replace("+", "_")
            .replace("×", "x")
            .replace(" ", "")
            .replace("/", "_")
        return "${base}_${short}_加密.apk"
    }

    private fun backupOriginalFile(info: ApkInfo): String? {
        val backupName = backupNameFor(info.displayName)
        val sourceUri = info.sourceUri
        if (sourceUri != null) {
            try {
                if (DocumentsContract.isDocumentUri(appContext, sourceUri)) {
                    val newUri = DocumentsContract.renameDocument(
                        appContext.contentResolver,
                        sourceUri,
                        backupName,
                    )
                    if (newUri != null) {
                        return "原文件已自动重命名为 $backupName"
                    }
                }
            } catch (e: Throwable) {
                // 某些文件提供方不支持重命名，下面退化为另存一份备份
            }
        }
        return try {
            saveToDownloads(info.file, backupName)
            "原文件提供方不支持重命名，已另存备份 $backupName 到 Download/DSH-Go"
        } catch (e: Throwable) {
            "原文件重命名/备份失败：${pretty(e)}"
        }
    }

    private fun backupNameFor(displayName: String): String {
        val name = displayName.trim().ifEmpty { "app.apk" }
        val dot = name.lastIndexOf('.')
        return if (dot > 0) {
            name.substring(0, dot) + "(备份)" + name.substring(dot)
        } else {
            "$name(备份)"
        }
    }

    private fun saveToDownloads(file: File, name: String): Uri? {
        val resolver = appContext.contentResolver
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, name)
            put(MediaStore.Downloads.MIME_TYPE, "application/vnd.android.package-archive")
            put(
                MediaStore.Downloads.RELATIVE_PATH,
                Environment.DIRECTORY_DOWNLOADS + "/DSH-Go",
            )
            put(MediaStore.Downloads.IS_PENDING, 1)
        }
        val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            ?: error("无法在下载目录创建文件")
        try {
            resolver.openOutputStream(uri)?.use { out ->
                file.inputStream().use { it.copyTo(out) }
            } ?: error("无法写入下载目录")
            values.clear()
            values.put(MediaStore.Downloads.IS_PENDING, 0)
            resolver.update(uri, values, null, null)
            return uri
        } catch (e: Exception) {
            resolver.delete(uri, null, null)
            throw e
        }
    }

    private fun copyUriToFile(uri: Uri, dest: File): String {
        val name = queryDisplayName(uri) ?: uri.lastPathSegment?.substringAfterLast('/')
            ?: dest.name
        val parent = dest.parentFile
        if (parent != null) parent.mkdirs()
        appContext.contentResolver.openInputStream(uri)?.use { input ->
            dest.outputStream().use { output -> input.copyTo(output) }
        } ?: error("无法打开所选文件")
        return name
    }

    private fun queryDisplayName(uri: Uri): String? {
        var name: String? = null
        runCatching {
            appContext.contentResolver.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME),
                null,
                null,
                null,
            )?.use { c ->
                if (c.moveToFirst()) {
                    val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) name = c.getString(idx)
                }
            }
        }
        return name
    }

    private fun deflatedSize(data: ByteArray): Long {
        val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, true)
        return try {
            deflater.setInput(data)
            deflater.finish()
            val buf = ByteArray(4096)
            var total = 0L
            while (!deflater.finished()) {
                val n = deflater.deflate(buf)
                total += n
            }
            total
        } finally {
            deflater.end()
        }
    }

    private fun pretty(e: Throwable): String =
        e.message?.takeIf { it.isNotBlank() } ?: e.javaClass.simpleName

    private fun toast(text: String) {
        Toast.makeText(appContext, text, Toast.LENGTH_SHORT).show()
    }
}
