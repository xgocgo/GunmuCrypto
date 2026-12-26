package com.atlas.gunmucrypto.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.atlas.gunmucrypto.core.AppTab
import java.util.Locale
import kotlin.math.roundToInt

fun fmtMs(ms: Double): String = when {
    ms < 0.995 -> String.format(Locale.US, "%.2f ms", ms)
    ms < 10 -> String.format(Locale.US, "%.1f ms", ms)
    ms < 1000 -> String.format(Locale.US, "%.0f ms", ms)
    else -> String.format(Locale.US, "%.2f s", ms / 1000.0)
}

fun fmtBytes(bytes: Long): String {
    if (bytes < 1024) return "$bytes B"
    if (bytes < 1024 * 1024) return String.format(Locale.US, "%.1f KB", bytes / 1024.0)
    return String.format(Locale.US, "%.2f MB", bytes / 1048576.0)
}

fun fmtDuration(ms: Long): String {
    if (ms < 1000) return "$ms ms"
    return String.format(Locale.US, "%.2f s", ms / 1000.0)
}

fun shortSha(sha: String?, len: Int = 12): String {
    if (sha.isNullOrBlank()) return "未知"
    return if (sha.length <= len) sha else sha.take(len) + "…"
}

fun categoryColor(category: String): Color = when (category) {
    "对称" -> GmColors.Blue
    "混合" -> GmColors.Purple
    "后量子" -> GmColors.Accent
    "级联" -> GmColors.Warn
    else -> GmColors.Muted
}

@Composable
fun GmHeader(
    title: String,
    subtitle: String? = null,
    onBack: (() -> Unit)? = null,
    trailing: @Composable (() -> Unit)? = null,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 18.dp, end = 18.dp, top = 10.dp, bottom = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (onBack != null) {
            IconButton(
                onClick = onBack,
                modifier = Modifier
                    .size(38.dp)
                    .clip(CircleShape)
                    .background(GmColors.Surface2),
            ) {
                Icon(Icons.Default.ArrowBack, contentDescription = "返回", tint = GmColors.Text)
            }
            Spacer(Modifier.width(10.dp))
        }
        Column(Modifier.weight(1f)) {
            Text(
                title,
                color = GmColors.Text,
                fontSize = 21.sp,
                fontWeight = FontWeight.Bold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (subtitle != null) {
                Text(
                    subtitle,
                    color = GmColors.Muted,
                    fontSize = 12.sp,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
        if (trailing != null) {
            Spacer(Modifier.width(8.dp))
            trailing()
        }
    }
}

@Composable
fun GmCard(
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
    padding: Dp = 16.dp,
    background: Color = GmColors.Surface,
    content: @Composable () -> Unit,
) {
    val shape = RoundedCornerShape(20.dp)
    Box(
        modifier = modifier
            .clip(shape)
            .background(background)
            .border(1.dp, GmColors.Stroke, shape)
            .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier),
    ) {
        Box(Modifier.padding(padding)) { content() }
    }
}

@Composable
fun Pill(text: String, color: Color, modifier: Modifier = Modifier) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .background(color.copy(alpha = 0.14f))
            .border(1.dp, color.copy(alpha = 0.35f), RoundedCornerShape(50))
            .padding(horizontal = 8.dp, vertical = 3.dp),
    ) {
        Text(text, color = color, fontSize = 11.sp, fontWeight = FontWeight.Medium)
    }
}

@Composable
fun ScoreRing(score: Int, size: Dp = 46.dp) {
    val color = when {
        score >= 95 -> GmColors.Accent
        score >= 90 -> GmColors.Blue
        score >= 84 -> GmColors.Warn
        else -> GmColors.Muted
    }
    Box(
        modifier = Modifier.size(size),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(Modifier.matchParentSize()) {
            val stroke = 4.dp.toPx()
            val inset = stroke / 2
            drawArc(
                color = GmColors.Stroke,
                startAngle = -90f,
                sweepAngle = 360f,
                useCenter = false,
                topLeft = androidx.compose.ui.geometry.Offset(inset, inset),
                size = androidx.compose.ui.geometry.Size(size.toPx() - stroke, size.toPx() - stroke),
                style = Stroke(width = stroke, cap = StrokeCap.Round),
            )
            drawArc(
                color = color,
                startAngle = -90f,
                sweepAngle = 360f * (score.coerceIn(0, 100) / 100f),
                useCenter = false,
                topLeft = androidx.compose.ui.geometry.Offset(inset, inset),
                size = androidx.compose.ui.geometry.Size(size.toPx() - stroke, size.toPx() - stroke),
                style = Stroke(width = stroke, cap = StrokeCap.Round),
            )
        }
        Text(
            score.toString(),
            color = GmColors.Text,
            fontSize = if (size >= 46.dp) 13.sp else 11.sp,
            fontWeight = FontWeight.Bold,
        )
    }
}

@Composable
fun InfoBanner(
    text: String,
    modifier: Modifier = Modifier,
    tone: Color = GmColors.Blue,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(tone.copy(alpha = 0.08f))
            .border(1.dp, tone.copy(alpha = 0.24f), RoundedCornerShape(14.dp))
            .padding(12.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Text("ⓘ", color = tone, fontSize = 14.sp, fontWeight = FontWeight.Bold)
        Spacer(Modifier.width(8.dp))
        Text(text, color = GmColors.Text.copy(alpha = 0.9f), fontSize = 12.sp, lineHeight = 18.sp)
    }
}

@Composable
fun MetricRow(
    timeLabel: String,
    sizeLabel: String,
    modifier: Modifier = Modifier,
    timeCaption: String = "加密耗时",
    sizeCaption: String = "输出大小",
) {
    Row(modifier = modifier.fillMaxWidth()) {
        MetricCell("⏱", timeCaption, timeLabel, Modifier.weight(1f))
        Spacer(Modifier.width(10.dp))
        MetricCell("📦", sizeCaption, sizeLabel, Modifier.weight(1f))
    }
}

@Composable
fun MetricCell(
    emoji: String,
    label: String,
    value: String,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .background(GmColors.Surface2)
            .padding(horizontal = 12.dp, vertical = 10.dp),
    ) {
        Text("$emoji  $label", color = GmColors.Muted, fontSize = 11.sp)
        Spacer(Modifier.height(3.dp))
        Text(
            value,
            color = GmColors.Text,
            fontSize = 15.sp,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
fun SectionTitle(title: String, subtitle: String? = null) {
    Column(Modifier.padding(top = 20.dp, bottom = 10.dp)) {
        Text(title, color = GmColors.Text, fontSize = 16.sp, fontWeight = FontWeight.Bold)
        if (subtitle != null) {
            Spacer(Modifier.height(2.dp))
            Text(subtitle, color = GmColors.Muted, fontSize = 12.sp, lineHeight = 17.sp)
        }
    }
}

@Composable
fun BottomNavBar(selected: AppTab, onSelect: (AppTab) -> Unit) {
    Column {
        HorizontalDivider(color = GmColors.Stroke)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(GmColors.Surface)
                .navigationBarsPadding()
                .padding(horizontal = 8.dp, vertical = 6.dp),
        ) {
            NavItem(AppTab.HOME, Icons.Default.Home, selected, onSelect, Modifier.weight(1f))
            NavItem(AppTab.METHODS, Icons.Default.Lock, selected, onSelect, Modifier.weight(1f))
            NavItem(AppTab.SIGNATURE, Icons.Default.Build, selected, onSelect, Modifier.weight(1f))
        }
    }
}

@Composable
private fun NavItem(
    tab: AppTab,
    icon: ImageVector,
    selected: AppTab,
    onSelect: (AppTab) -> Unit,
    modifier: Modifier = Modifier,
) {
    val active = selected == tab
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .clickable { onSelect(tab) }
            .padding(vertical = 7.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Icon(
            icon,
            contentDescription = tab.label,
            tint = if (active) GmColors.Accent else GmColors.Muted,
            modifier = Modifier.size(22.dp),
        )
        Spacer(Modifier.height(2.dp))
        Text(
            tab.label,
            color = if (active) GmColors.Accent else GmColors.Muted,
            fontSize = 11.sp,
            fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
        )
    }
}

@Composable
fun BigActionButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    emoji: String? = null,
) {
    androidx.compose.material3.Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.height(48.dp),
        shape = RoundedCornerShape(15.dp),
        colors = androidx.compose.material3.ButtonDefaults.buttonColors(
            containerColor = GmColors.Accent,
            contentColor = Color(0xFF03130B),
            disabledContainerColor = GmColors.Surface2,
            disabledContentColor = GmColors.Muted,
        ),
    ) {
        if (emoji != null) {
            Text(emoji, fontSize = 15.sp)
            Spacer(Modifier.width(6.dp))
        }
        Text(text, fontWeight = FontWeight.Bold, fontSize = 14.sp)
    }
}

@Composable
fun OutlineActionButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    emoji: String? = null,
) {
    androidx.compose.material3.OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.height(44.dp),
        shape = RoundedCornerShape(14.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, GmColors.Stroke),
        colors = androidx.compose.material3.ButtonDefaults.outlinedButtonColors(
            contentColor = GmColors.Text,
            disabledContentColor = GmColors.Muted,
        ),
    ) {
        if (emoji != null) {
            Text(emoji, fontSize = 14.sp)
            Spacer(Modifier.width(5.dp))
        }
        Text(text, fontWeight = FontWeight.Medium, fontSize = 13.sp)
    }
}
