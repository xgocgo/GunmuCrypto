package com.atlas.gunmucrypto.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.atlas.gunmucrypto.core.AppController
import com.atlas.gunmucrypto.data.MethodCatalog
import com.atlas.gunmucrypto.data.MethodInfo

@Composable
fun MethodDetailScreen(
    controller: AppController,
    methodId: String?,
    onBack: () -> Unit,
    onPickForMethod: (String) -> Unit,
) {
    val method = MethodCatalog.find(methodId)
    if (method == null) {
        Column(Modifier.fillMaxSize()) {
            GmHeader(title = "加密方式", onBack = onBack)
            Text("方案不存在", color = GmColors.Muted, modifier = Modifier.padding(24.dp))
        }
        return
    }
    val measuredMetric = if (controller.analysisDone) controller.benchmarks[method.id] else null
    val measured = measuredMetric != null
    val timeText = measuredMetric?.let { fmtMs(it.timeMs) } ?: "≈${fmtMs(method.refTimeMs)} / 1MB"
    val sizeText = measuredMetric?.let { fmtBytes(it.sizeBytes) } ?: "+${fmtBytes(method.refExtraBytes)}"
    val hasApk = controller.apkInfo != null

    Column(Modifier.fillMaxSize()) {
        GmHeader(
            title = method.name,
            subtitle = "${method.category} · 独立方案详情",
            onBack = onBack,
        )
        LazyColumn(
            modifier = Modifier.weight(1f),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                GmCard(background = GmColors.Card) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        ScoreRing(score = method.score, size = 60.dp)
                        Spacer(Modifier.width(14.dp))
                        Column(Modifier.weight(1f)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Pill(method.category, categoryColor(method.category))
                                if (method.pqHybrid) {
                                    Spacer(Modifier.width(6.dp))
                                    Pill("抗量子混合", GmColors.Accent)
                                }
                            }
                            Spacer(Modifier.height(6.dp))
                            Text(
                                method.tagline,
                                color = GmColors.Text,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.SemiBold,
                                lineHeight = 20.sp,
                            )
                            Spacer(Modifier.height(2.dp))
                            Text(
                                if (measured) "以下为当前 APK 实测/预估" else "以下为参考 1MB 包的估算",
                                color = GmColors.Muted,
                                fontSize = 10.sp,
                            )
                        }
                    }
                }
            }
            item {
                Row {
                    MetricCell(
                        "⏱",
                        if (measured) "加密耗时（实测）" else "加密耗时（参考）",
                        timeText,
                        Modifier.weight(1f),
                    )
                    Spacer(Modifier.width(10.dp))
                    MetricCell(
                        "📦",
                        if (measured) "预估输出大小" else "额外体积（参考）",
                        sizeText,
                        Modifier.weight(1f),
                    )
                }
            }
            item {
                Row {
                    MetricCell(
                        "🛡",
                        "安全评分",
                        "${method.score} / 100",
                        Modifier.weight(1f),
                    )
                    Spacer(Modifier.width(10.dp))
                    MetricCell(
                        "🧬",
                        "抗量子",
                        if (method.pqHybrid) "有 · 混合封装" else "无",
                        Modifier.weight(1f),
                    )
                }
            }
            item {
                GmCard(background = GmColors.Card) {
                    Column {
                        Text("方案说明", color = GmColors.Text, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                        Spacer(Modifier.height(8.dp))
                        Text(
                            method.description,
                            color = GmColors.Text.copy(alpha = 0.86f),
                            fontSize = 12.sp,
                            lineHeight = 19.sp,
                        )
                    }
                }
            }
            item {
                GmCard(background = GmColors.Card) {
                    Column {
                        Text("加密栈", color = GmColors.Text, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                        Spacer(Modifier.height(8.dp))
                        InfoLine("数据层", method.layers)
                        InfoLine("密钥封装", method.keyWrap)
                        InfoLine("输出元数据", "约 ${method.metaBytes} B（不含载荷压缩差异）")
                        InfoLine("目标包兼容", "loader 以纯 Java 实现，设计兼容 Android 5.0+")
                    }
                }
            }
            item {
                GmCard(background = GmColors.Card) {
                    Column {
                        Text("优点", color = GmColors.Accent, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                        Spacer(Modifier.height(6.dp))
                        method.pros.forEach { line ->
                            BulletLine("✅", line)
                        }
                        Spacer(Modifier.height(12.dp))
                        Text("注意", color = GmColors.Warn, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                        Spacer(Modifier.height(6.dp))
                        method.cons.forEach { line ->
                            BulletLine("⚠️", line)
                        }
                    }
                }
            }
            item {
                GmCard(background = GmColors.Card) {
                    Column {
                        Text("适合", color = GmColors.Blue, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                        Spacer(Modifier.height(6.dp))
                        Text(method.bestFor, color = GmColors.Text, fontSize = 12.sp, lineHeight = 19.sp)
                    }
                }
            }
            item {
                InfoBanner(
                    "安全评分是“算法强度 + 公钥封装 + 抗量子/级联加成”的工程化相对分，" +
                            "不是正式安全认证。任何方案里密钥最终都能在运行时被提取，混淆只是提高成本。",
                    tone = GmColors.Warn,
                )
            }
        }
        HorizontalDivider(color = GmColors.Stroke)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(GmColors.Bg)
                .navigationBarsPadding()
                .padding(horizontal = 16.dp, vertical = 10.dp),
        ) {
            BigActionButton(
                text = if (hasApk) "采用此方案并加密" else "选择 APK 并采用此方案",
                onClick = {
                    if (hasApk) controller.requestEncrypt(method.id)
                    else onPickForMethod(method.id)
                },
                modifier = Modifier.fillMaxWidth(),
                emoji = "🔐",
            )
        }
    }
}

@Composable
private fun InfoLine(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Text(label, color = GmColors.Muted, fontSize = 11.sp, modifier = Modifier.width(78.dp))
        Text(value, color = GmColors.Text, fontSize = 12.sp, lineHeight = 18.sp, modifier = Modifier.weight(1f))
    }
}

@Composable
private fun BulletLine(emoji: String, text: String) {
    Row(
        modifier = Modifier.padding(vertical = 3.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Text(emoji, fontSize = 11.sp)
        Spacer(Modifier.width(6.dp))
        Text(text, color = GmColors.Text.copy(alpha = 0.88f), fontSize = 12.sp, lineHeight = 18.sp)
    }
}
