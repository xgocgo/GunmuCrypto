package com.atlas.gunmucrypto.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import com.atlas.gunmucrypto.core.AppController
import com.atlas.gunmucrypto.core.EncryptFlow
import com.atlas.gunmucrypto.core.EncryptResult
import com.atlas.gunmucrypto.data.MethodCatalog
import com.gunmu.crypto.engine.Encrypted

@Composable
fun EncryptDialog(controller: AppController) {
    val flow = controller.encryptFlow ?: return
    val methodId = when (flow) {
        is EncryptFlow.Config -> flow.methodId
        is EncryptFlow.Running -> flow.methodId
        is EncryptFlow.Done -> flow.result.methodId
        is EncryptFlow.Failed -> flow.methodId
    }
    val method = MethodCatalog.find(methodId)
    Dialog(
        onDismissRequest = {
            if (flow !is EncryptFlow.Running) controller.closeEncryptDialog()
        },
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .background(GmColors.Surface, RoundedCornerShape(24.dp))
                .border(1.dp, GmColors.Stroke, RoundedCornerShape(24.dp))
                .padding(20.dp),
        ) {
            when (flow) {
                is EncryptFlow.Config -> ConfigContent(controller, methodId)
                is EncryptFlow.Running -> RunningContent(method?.name ?: methodId, flow.stage)
                is EncryptFlow.Done -> DoneContent(controller, flow.result)
                is EncryptFlow.Failed -> FailedContent(controller, flow.message)
            }
        }
    }
}

@Composable
private fun ConfigContent(controller: AppController, methodId: String) {
    val method = MethodCatalog.find(methodId) ?: return
    var signatureCheck by remember(methodId) { mutableStateOf(true) }
    var antiDebug by remember(methodId) { mutableStateOf(false) }
    var debugLog by remember(methodId) { mutableStateOf(false) }
    val metric = if (controller.analysisDone) controller.benchmarks[methodId] else null
    val signer = controller.signer
    val info = controller.apkInfo
    val sameAsOriginal = info?.originalSignerSha != null && signer != null &&
            info.originalSignerSha.equals(signer.certSha256, ignoreCase = true)
    Column(
        modifier = Modifier
            .heightIn(max = 610.dp)
            .verticalScroll(rememberScrollState()),
    ) {
        Text("确认加密方案", color = GmColors.Text, fontSize = 18.sp, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(4.dp))
        Text(
            "导出会自动保存到 Download/DSH-Go/",
            color = GmColors.Muted,
            fontSize = 11.sp,
        )
        Spacer(Modifier.height(14.dp))
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(GmColors.Surface2, RoundedCornerShape(16.dp))
                .padding(13.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            ScoreRing(score = method.score, size = 46.dp)
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(method.name, color = GmColors.Text, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(2.dp))
                Text(method.tagline, color = GmColors.Muted, fontSize = 11.sp, lineHeight = 16.sp)
            }
        }
        Spacer(Modifier.height(10.dp))
        MetricRow(
            timeLabel = if (metric != null) fmtMs(metric.timeMs) else "≈${fmtMs(method.refTimeMs)}",
            sizeLabel = if (metric != null) fmtBytes(metric.sizeBytes) else "+${fmtBytes(method.refExtraBytes)}",
            timeCaption = if (metric != null) "实测加密耗时" else "参考 1MB 耗时",
            sizeCaption = if (metric != null) "预估输出大小" else "参考额外体积",
        )
        Spacer(Modifier.height(14.dp))
        Text("功能开关", color = GmColors.Text, fontSize = 13.sp, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(6.dp))
        ToggleLine(
            title = "APK 签名校验",
            desc = "启动时校验签名证书；之后用别的证书重签会拒绝启动",
            checked = signatureCheck,
            onChange = { signatureCheck = it },
        )
        ToggleLine(
            title = "反调试检测",
            desc = "检测到调试器连接时停止启动；做深度动态分析时再开",
            checked = antiDebug,
            onChange = { antiDebug = it },
        )
        ToggleLine(
            title = "调试日志",
            desc = "把 loader 解密/加载步骤写到 Download/DSH-Go/gm_loader_debug.txt",
            checked = debugLog,
            onChange = { debugLog = it },
        )
        Spacer(Modifier.height(10.dp))
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(GmColors.Surface2, RoundedCornerShape(14.dp))
                .padding(12.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("✒️", fontSize = 14.sp)
                Spacer(Modifier.width(7.dp))
                Text(
                    if (signer != null) "使用签名：${signer.alias} · ${signer.sourceLabel}"
                    else "将自动生成默认签名",
                    color = GmColors.Text,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }
            if (signer != null) {
                Spacer(Modifier.height(4.dp))
                Text(
                    shortSha(signer.certSha256, 20),
                    color = GmColors.Muted,
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                )
                if (info?.originalSignerSha != null && !sameAsOriginal) {
                    Spacer(Modifier.height(7.dp))
                    Text(
                        "⚠️ 当前签名与原包不一致：导出后需先卸载旧版才能安装（会清数据）。",
                        color = GmColors.Warn,
                        fontSize = 11.sp,
                        lineHeight = 16.sp,
                    )
                } else if (sameAsOriginal) {
                    Spacer(Modifier.height(7.dp))
                    Text(
                        "✅ 当前签名与原包一致，可直接覆盖安装。",
                        color = GmColors.Accent,
                        fontSize = 11.sp,
                    )
                }
            }
        }
        Spacer(Modifier.height(14.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            OutlineActionButton(
                text = "取消",
                onClick = { controller.closeEncryptDialog() },
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(10.dp))
            BigActionButton(
                text = "开始加密",
                onClick = {
                    var flags = 0
                    if (signatureCheck) flags = flags or Encrypted.FLAG_SIGNATURE_CHECK
                    if (antiDebug) flags = flags or Encrypted.FLAG_ANTI_DEBUG
                    if (debugLog) flags = flags or Encrypted.FLAG_DEBUG_LOG
                    controller.startEncrypt(methodId, flags)
                },
                modifier = Modifier.weight(1.3f),
                emoji = "🔐",
            )
        }
    }
}

@Composable
private fun ToggleLine(
    title: String,
    desc: String,
    checked: Boolean,
    onChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(title, color = GmColors.Text, fontSize = 12.sp, fontWeight = FontWeight.Medium)
            Text(desc, color = GmColors.Muted, fontSize = 10.sp, lineHeight = 14.sp)
        }
        Spacer(Modifier.width(8.dp))
        Switch(
            checked = checked,
            onCheckedChange = onChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = Color(0xFF03130B),
                checkedTrackColor = GmColors.Accent,
                uncheckedThumbColor = GmColors.Muted,
                uncheckedTrackColor = GmColors.Surface2,
                uncheckedBorderColor = GmColors.Stroke,
            ),
        )
    }
}

@Composable
private fun RunningContent(methodName: String, stage: String) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 16.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        CircularProgressIndicator(color = GmColors.Accent, trackColor = GmColors.Surface2)
        Spacer(Modifier.height(18.dp))
        Text("正在加密", color = GmColors.Muted, fontSize = 12.sp)
        Spacer(Modifier.height(4.dp))
        Text(methodName, color = GmColors.Text, fontSize = 16.sp, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(10.dp))
        Text(stage, color = GmColors.Accent, fontSize = 12.sp, fontWeight = FontWeight.Medium)
        Spacer(Modifier.height(6.dp))
        Text("请勿关闭本窗口", color = GmColors.Muted, fontSize = 10.sp)
    }
}

@Composable
private fun DoneContent(controller: AppController, result: EncryptResult) {
    val saveLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/vnd.android.package-archive"),
    ) { uri -> controller.saveResultAs(result, uri) }
    Column {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("✅", fontSize = 20.sp)
            Spacer(Modifier.width(8.dp))
            Text("加密完成", color = GmColors.Accent, fontSize = 18.sp, fontWeight = FontWeight.Bold)
        }
        Spacer(Modifier.height(4.dp))
        Text(result.methodName, color = GmColors.Text, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
        Spacer(Modifier.height(12.dp))
        Row {
            MetricCell(
                "⏱",
                "总耗时",
                fmtDuration(result.totalMs),
                Modifier.weight(1f),
            )
            Spacer(Modifier.width(8.dp))
            MetricCell(
                "📦",
                "输出大小",
                fmtBytes(result.outputBytes),
                Modifier.weight(1f),
            )
        }
        Spacer(Modifier.height(10.dp))
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(GmColors.Surface2, RoundedCornerShape(14.dp))
                .padding(12.dp),
        ) {
            Text("保存位置", color = GmColors.Muted, fontSize = 10.sp)
            Spacer(Modifier.height(2.dp))
            Text(result.savedPath, color = GmColors.Text, fontSize = 11.sp, lineHeight = 16.sp)
            Spacer(Modifier.height(7.dp))
            Text(
                if (result.compatibleWithOriginal) "✅ 签名与原包一致，可直接覆盖安装"
                else "⚠️ 签名与原包不一致，需先卸载旧版再安装",
                color = if (result.compatibleWithOriginal) GmColors.Accent else GmColors.Warn,
                fontSize = 11.sp,
                lineHeight = 16.sp,
            )
            Spacer(Modifier.height(5.dp))
            Text(
                "签名校验: ${if (result.signatureCheck) "开" else "关"} · 反调试: ${if (result.antiDebug) "开" else "关"}" +
                        if (result.debugLog) " · 调试日志: 开" else "",
                color = GmColors.Muted,
                fontSize = 10.sp,
            )
            if (result.backupMessage != null) {
                Spacer(Modifier.height(5.dp))
                Text(
                    result.backupMessage,
                    color = GmColors.Accent,
                    fontSize = 11.sp,
                    lineHeight = 16.sp,
                )
            }
            Text(
                "核心加密 ${result.coreMs} ms · 证书 ${shortSha(result.certSha256, 16)}",
                color = GmColors.Muted,
                fontSize = 10.sp,
                fontFamily = FontFamily.Monospace,
            )
        }
        Spacer(Modifier.height(14.dp))
        Row {
            BigActionButton(
                text = "安装",
                onClick = { controller.installResult(result) },
                modifier = Modifier.weight(1f),
                emoji = "📲",
            )
            Spacer(Modifier.width(8.dp))
            OutlineActionButton(
                text = "另存为…",
                onClick = { saveLauncher.launch(result.outputName) },
                modifier = Modifier.weight(1f),
                emoji = "💾",
            )
        }
        Spacer(Modifier.height(4.dp))
        TextButton(
            onClick = { controller.closeEncryptDialog() },
            modifier = Modifier.align(Alignment.End),
        ) {
            Text("完成", color = GmColors.Accent, fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
private fun FailedContent(controller: AppController, message: String) {
    Column {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("⚠️", fontSize = 19.sp)
            Spacer(Modifier.width(8.dp))
            Text("加密失败", color = GmColors.Danger, fontSize = 18.sp, fontWeight = FontWeight.Bold)
        }
        Spacer(Modifier.height(10.dp))
        Text(message, color = GmColors.Text.copy(alpha = 0.9f), fontSize = 12.sp, lineHeight = 18.sp)
        Spacer(Modifier.height(6.dp))
        Text("常见原因：原 APK 结构异常、密钥库口令不对、存储空间不足。", color = GmColors.Muted, fontSize = 10.sp)
        Spacer(Modifier.height(14.dp))
        BigActionButton(
            text = "关闭",
            onClick = { controller.closeEncryptDialog() },
            modifier = Modifier.fillMaxWidth(),
        )
    }
}
