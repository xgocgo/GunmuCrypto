package com.atlas.gunmucrypto.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.atlas.gunmucrypto.core.AppController
import com.atlas.gunmucrypto.core.ApkInfo
import com.atlas.gunmucrypto.core.MethodMetric
import com.atlas.gunmucrypto.data.MethodCatalog
import com.atlas.gunmucrypto.data.MethodInfo
import com.atlas.gunmucrypto.BuildConfig

@Composable
fun HomeScreen(
    controller: AppController,
    onPickApk: () -> Unit,
    onOpenMethod: (String) -> Unit,
    onGoMethods: () -> Unit,
) {
    val info = controller.apkInfo
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item { BrandHeader() }
        item {
            ApkCard(info = info, analyzing = controller.analyzing, onPick = onPickApk)
        }
        if (info != null && controller.analyzing) {
            item {
                AnalysisProgressCard(
                    progress = controller.analysisProgress,
                    total = controller.analysisTotal,
                )
            }
        }
        if (info != null && controller.analysisDone) {
            item {
                SectionTitle(
                    "自动推荐的三种方案",
                    "基于当前 APK 实测算出；速度 / 体积 / 安全各有侧重",
                )
            }
            val recs = recommendations(controller)
            items(recs.size) { index ->
                val rec = recs[index]
                RecommendationCard(
                    badge = rec.badge,
                    badgeEmoji = rec.emoji,
                    badgeColor = rec.color,
                    method = rec.method,
                    metric = rec.metric,
                    onUse = { controller.requestEncrypt(rec.method.id) },
                    onDetail = { onOpenMethod(rec.method.id) },
                )
            }
            item {
                InfoBanner(
                    "密钥/私钥仍会随 APK 保存，加密混淆的核心价值是提高静态逆向成本；" +
                            "真正需要防盗的授权、付费校验建议放在服务端。",
                )
            }
        }
        if (info == null) {
            item {
                GmCard(background = GmColors.Card) {
                    Column {
                        Text("先选一个 APK", color = GmColors.Text, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                        Spacer(Modifier.height(4.dp))
                        Text(
                            "会自动识别包信息、原签名、DEX 数量和是否需要自定义 Application，" +
                                    "再实测 14 种方案的耗时与输出体积，给出三套推荐。",
                            color = GmColors.Muted,
                            fontSize = 12.sp,
                            lineHeight = 18.sp,
                        )
                    }
                }
            }
        }
        item {
            SectionTitle("更多玩法", "每种方式都有独立详情页，可搜索、按耗时/体积/安全性排序")
            GmCard(onClick = onGoMethods, background = GmColors.Card) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(42.dp)
                            .clip(RoundedCornerShape(13.dp))
                            .background(GmColors.AccentDark),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text("🧪", fontSize = 20.sp)
                    }
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(
                            "全部 ${MethodCatalog.all.size} 种加密方式",
                            color = GmColors.Text,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            "对称 / 混合 / 后量子 / 级联",
                            color = GmColors.Muted,
                            fontSize = 12.sp,
                        )
                    }
                    Text("→", color = GmColors.Accent, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                }
            }
        }
    }
}

@Composable
private fun BrandHeader() {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 8.dp, bottom = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(46.dp)
                .clip(RoundedCornerShape(15.dp))
                .background(
                    Brush.linearGradient(
                        listOf(GmColors.Accent, Color(0xFF1C8F67)),
                    ),
                ),
            contentAlignment = Alignment.Center,
        ) {
            Text("🔐", fontSize = 22.sp)
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(
                "滚木加密",
                color = GmColors.Text,
                fontSize = 25.sp,
                fontWeight = FontWeight.ExtraBold,
                letterSpacing = (-0.5).sp,
            )
            Text(
                "APK 加密 · 混合方案 · 自定义签名",
                color = GmColors.Muted,
                fontSize = 12.sp,
            )
        }
        Pill("v${BuildConfig.VERSION_NAME}", GmColors.Accent)
    }
}

@Composable
private fun ApkCard(info: ApkInfo?, analyzing: Boolean, onPick: () -> Unit) {
    if (info == null) {
        GmCard {
            Column {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(44.dp)
                            .clip(RoundedCornerShape(14.dp))
                            .background(GmColors.Surface2),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text("📦", fontSize = 21.sp)
                    }
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text("选择要加密的 APK", color = GmColors.Text, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                        Text(
                            "原包建议 ≤ 10MB；普通单 APK 都可以",
                            color = GmColors.Muted,
                            fontSize = 12.sp,
                        )
                    }
                }
                Spacer(Modifier.height(14.dp))
                BigActionButton("选择 APK", onClick = onPick, modifier = Modifier.fillMaxWidth(), emoji = "📂")
            }
        }
        return
    }
    GmCard {
        Column {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(46.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(GmColors.AccentDark),
                    contentAlignment = Alignment.Center,
                ) {
                    Text("📦", fontSize = 21.sp)
                }
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        info.label.ifBlank { info.displayName },
                        color = GmColors.Text,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        "${info.packageName} · v${info.versionName.ifBlank { "-" }} (${info.versionCode})",
                        color = GmColors.Muted,
                        fontSize = 11.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Column(horizontalAlignment = Alignment.End) {
                    Text(fmtBytes(info.sizeBytes), color = GmColors.Accent, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                    Text(info.displayName, color = GmColors.Muted, fontSize = 10.sp, maxLines = 1)
                }
            }
            Spacer(Modifier.height(12.dp))
            Row {
                MetricCell(
                    emoji = "🧩",
                    label = "DEX",
                    value = "${info.dexCount} 个 · ${fmtBytes(info.dexUncompressed)}",
                    modifier = Modifier.weight(1f),
                )
                Spacer(Modifier.width(8.dp))
                MetricCell(
                    emoji = "📦",
                    label = "APK 体积",
                    value = fmtBytes(info.sizeBytes),
                    modifier = Modifier.weight(1f),
                )
            }
            Spacer(Modifier.height(8.dp))
            Row {
                MetricCell(
                    emoji = "🤖",
                    label = "min / target",
                    value = "${info.minSdk} / ${info.targetSdk}",
                    modifier = Modifier.weight(1f),
                )
                Spacer(Modifier.width(8.dp))
                MetricCell(
                    emoji = "🔏",
                    label = "原包签名",
                    value = shortSha(info.originalSignerSha),
                    modifier = Modifier.weight(1f),
                )
            }
            if (info.originalApplication.isNotBlank()) {
                Spacer(Modifier.height(10.dp))
                Pill("含自定义 Application", GmColors.Warn)
                Spacer(Modifier.height(4.dp))
                Text(
                    info.originalApplication,
                    color = GmColors.Muted,
                    fontSize = 11.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (analyzing) {
                Spacer(Modifier.height(12.dp))
                Text("正在重新分析…", color = GmColors.Warn, fontSize = 12.sp)
            }
            Spacer(Modifier.height(12.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                OutlineActionButton(
                    text = "更换 APK",
                    onClick = onPick,
                    modifier = Modifier.weight(1f),
                    emoji = "📂",
                )
                Spacer(Modifier.width(10.dp))
                Text(
                    "自动分析 · 14 种方案",
                    color = GmColors.Muted,
                    fontSize = 11.sp,
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}

@Composable
private fun AnalysisProgressCard(progress: Int, total: Int) {
    val fraction = if (total <= 0) 0f else (progress.toFloat() / total).coerceIn(0f, 1f)
    GmCard(background = GmColors.Card) {
        Column {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("⚡", fontSize = 16.sp)
                Spacer(Modifier.width(8.dp))
                Text(
                    "正在分析当前包并实测 ${MethodCatalog.all.size} 种方案",
                    color = GmColors.Text,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Spacer(Modifier.weight(1f))
                Text("$progress / $total", color = GmColors.Accent, fontSize = 12.sp, fontWeight = FontWeight.Bold)
            }
            Spacer(Modifier.height(10.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(6.dp)
                    .clip(RoundedCornerShape(50))
                    .background(GmColors.Surface2),
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth(fraction)
                        .height(6.dp)
                        .clip(RoundedCornerShape(50))
                        .background(GmColors.Accent),
                )
            }
        }
    }
}

private data class Recommendation(
    val emoji: String,
    val badge: String,
    val color: Color,
    val method: MethodInfo,
    val metric: MethodMetric,
)

private fun recommendations(controller: AppController): List<Recommendation> {
    val measured = MethodCatalog.all.mapNotNull { method ->
        controller.benchmarks[method.id]?.let { method to it }
    }
    if (measured.isEmpty()) return emptyList()
    val fastest = measured.minWithOrNull(
        compareBy<Pair<MethodInfo, MethodMetric>> { it.second.timeMs }
            .thenByDescending { it.second.security }
            .thenBy { it.second.sizeBytes },
    ) ?: return emptyList()
    val minSize = measured.minOf { it.second.sizeBytes }
    val nearMin = measured.filter { it.second.sizeBytes == minSize }
    val smallest = (nearMin.filter { it.first.id != fastest.first.id }
        .maxWithOrNull(compareBy<Pair<MethodInfo, MethodMetric>> { it.second.security }
            .thenByDescending { it.second.timeMs })
        ?: measured.filter { it.first.id != fastest.first.id }.minByOrNull { it.second.sizeBytes }
        ?: nearMin.first())
    val safest = measured.maxWithOrNull(
        compareBy<Pair<MethodInfo, MethodMetric>> { it.second.security }
            .thenByDescending { it.second.timeMs }
            .thenBy { it.second.sizeBytes },
    ) ?: fastest
    val list = mutableListOf<Recommendation>()
    list.add(
        Recommendation("⚡", "速度优先", GmColors.Warn, fastest.first, fastest.second),
    )
    list.add(Recommendation("📦", "体积优先", GmColors.Blue, smallest.first, smallest.second))
    list.add(Recommendation("🛡", "安全优先", GmColors.Accent, safest.first, safest.second))
    return list
}

@Composable
private fun RecommendationCard(
    badge: String,
    badgeEmoji: String,
    badgeColor: Color,
    method: MethodInfo,
    metric: MethodMetric,
    onUse: () -> Unit,
    onDetail: () -> Unit,
) {
    GmCard(background = GmColors.Card) {
        Column {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Row(
                    modifier = Modifier
                        .clip(RoundedCornerShape(50))
                        .background(badgeColor.copy(alpha = 0.12f))
                        .padding(horizontal = 9.dp, vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(badgeEmoji, fontSize = 12.sp)
                    Spacer(Modifier.width(4.dp))
                    Text(badge, color = badgeColor, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                }
                Spacer(Modifier.weight(1f))
                ScoreRing(score = metric.security)
            }
            Spacer(Modifier.height(10.dp))
            Text(
                method.name,
                color = GmColors.Text,
                fontSize = 15.sp,
                fontWeight = FontWeight.Bold,
            )
            Spacer(Modifier.height(3.dp))
            Text(method.tagline, color = GmColors.Muted, fontSize = 12.sp, lineHeight = 17.sp)
            Spacer(Modifier.height(12.dp))
            MetricRow(
                timeLabel = fmtMs(metric.timeMs),
                sizeLabel = fmtBytes(metric.sizeBytes),
                sizeCaption = "预估输出",
            )
            Spacer(Modifier.height(12.dp))
            Row {
                BigActionButton("采用", onClick = onUse, modifier = Modifier.weight(1f), emoji = "🔐")
                Spacer(Modifier.width(10.dp))
                OutlineActionButton("详情", onClick = onDetail, modifier = Modifier.weight(0.8f), emoji = "📄")
            }
        }
    }
}
