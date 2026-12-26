package com.atlas.gunmucrypto.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.atlas.gunmucrypto.core.AppController
import com.atlas.gunmucrypto.data.MethodCatalog
import com.atlas.gunmucrypto.data.MethodInfo

private data class SortOption(
    val key: String,
    val label: String,
    val emoji: String,
    val defaultAscending: Boolean,
)

private val sortOptions = listOf(
    SortOption("time", "加密时间", "⏱", true),
    SortOption("size", "加密后大小", "📦", true),
    SortOption("security", "安全性", "🛡", false),
)

@Composable
fun MethodsScreen(
    controller: AppController,
    onOpenMethod: (String) -> Unit,
) {
    var query by rememberSaveable { mutableStateOf("") }
    var sortField by rememberSaveable { mutableStateOf("security") }
    var ascending by rememberSaveable { mutableStateOf(false) }
    var category by rememberSaveable { mutableStateOf("全部") }

    val useMeasured = controller.analysisDone
    val filtered = remember(controller.benchmarks.toMap(), useMeasured, query, sortField, ascending, category) {
        val q = query.trim().lowercase()
        MethodCatalog.all
            .filter { category == "全部" || it.category == category }
            .filter { q.isEmpty() || it.searchText.contains(q) }
            .sortedWith { a, b ->
                val c = sortValue(a, sortField, controller, useMeasured)
                    .compareTo(sortValue(b, sortField, controller, useMeasured))
                if (c != 0) {
                    if (ascending) c else -c
                } else {
                    a.name.compareTo(b.name)
                }
            }
    }

    Column(Modifier.fillMaxSize()) {
        GmHeader(
            title = "加密方式",
            subtitle = "${MethodCatalog.all.size} 种 · 每种都有独立详情页",
        )
        Column(Modifier.padding(horizontal = 16.dp)) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                shape = RoundedCornerShape(16.dp),
                placeholder = { Text("搜索 AES、ChaCha、RSA、ML-KEM、混合…", fontSize = 13.sp) },
                leadingIcon = {
                    Icon(Icons.Default.Search, contentDescription = null, tint = GmColors.Muted)
                },
                trailingIcon = if (query.isNotEmpty()) {
                    {
                        IconButton(onClick = { query = "" }) {
                            Icon(Icons.Default.Close, contentDescription = "清空", tint = GmColors.Muted)
                        }
                    }
                } else null,
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = GmColors.Accent,
                    unfocusedBorderColor = GmColors.Stroke,
                    focusedContainerColor = GmColors.Surface,
                    unfocusedContainerColor = GmColors.Surface,
                    focusedTextColor = GmColors.Text,
                    unfocusedTextColor = GmColors.Text,
                    cursorColor = GmColors.Accent,
                    focusedPlaceholderColor = GmColors.Muted,
                    unfocusedPlaceholderColor = GmColors.Muted,
                ),
            )
            Spacer(Modifier.height(10.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                sortOptions.forEach { opt ->
                    val active = sortField == opt.key
                    SortChip(
                        text = "${opt.emoji} ${opt.label}" + if (active) {
                            if (ascending) " ↑" else " ↓"
                        } else "",
                        active = active,
                        activeColor = if (active) GmColors.Accent else GmColors.Muted,
                        onClick = {
                            if (active) {
                                ascending = !ascending
                            } else {
                                sortField = opt.key
                                ascending = opt.defaultAscending
                            }
                        },
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(7.dp),
            ) {
                MethodCatalog.categories.forEach { cat ->
                    SortChip(
                        text = cat,
                        active = category == cat,
                        activeColor = if (cat == "全部") GmColors.Accent else categoryColor(cat),
                        onClick = { category = cat },
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            val sortLabel = sortOptions.firstOrNull { it.key == sortField }?.label ?: ""
            val dirLabel = if (ascending) "正序" else "反序"
            Text(
                "共 ${filtered.size} 种 · $sortLabel $dirLabel · " +
                        if (useMeasured) "当前 APK 实测" else "参考 1MB，选包后按实际测算",
                color = GmColors.Muted,
                fontSize = 11.sp,
            )
            Spacer(Modifier.height(6.dp))
        }
        if (filtered.isEmpty()) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(32.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center,
            ) {
                Text("🔍", fontSize = 34.sp)
                Spacer(Modifier.height(8.dp))
                Text("没有匹配的加密方式", color = GmColors.Text, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(4.dp))
                Text("换个关键词，或切换类别试试", color = GmColors.Muted, fontSize = 12.sp)
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 26.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                items(filtered.size) { index ->
                    val method = filtered[index]
                    val metric = if (useMeasured) controller.benchmarks[method.id] else null
                    MethodRow(
                        method = method,
                        metric = metric,
                        measured = useMeasured && metric != null,
                        onClick = { onOpenMethod(method.id) },
                    )
                }
            }
        }
    }
}

private fun sortValue(
    method: MethodInfo,
    field: String,
    controller: AppController,
    useMeasured: Boolean,
): Double {
    val metric = if (useMeasured) controller.benchmarks[method.id] else null
    return when (field) {
        "time" -> metric?.timeMs ?: method.refTimeMs
        "size" -> (metric?.sizeBytes ?: method.refExtraBytes).toDouble()
        "security" -> (metric?.security ?: method.score).toDouble()
        else -> 0.0
    }
}

@Composable
private fun SortChip(
    text: String,
    active: Boolean,
    activeColor: Color,
    onClick: () -> Unit,
) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .background(if (active) activeColor.copy(alpha = 0.14f) else GmColors.Surface)
            .border(
                1.dp,
                if (active) activeColor.copy(alpha = 0.45f) else GmColors.Stroke,
                RoundedCornerShape(50),
            )
            .clickable(onClick = onClick)
            .padding(horizontal = 11.dp, vertical = 7.dp),
    ) {
        Text(
            text,
            color = if (active) activeColor else GmColors.Muted,
            fontSize = 12.sp,
            fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
        )
    }
}

@Composable
private fun MethodRow(
    method: MethodInfo,
    metric: com.atlas.gunmucrypto.core.MethodMetric?,
    measured: Boolean,
    onClick: () -> Unit,
) {
    val timeText = if (measured && metric != null) {
        "⏱ ${fmtMs(metric.timeMs)}"
    } else {
        "⏱ ≈${fmtMs(method.refTimeMs)}/MB"
    }
    val sizeText = if (measured && metric != null) {
        "📦 ${fmtBytes(metric.sizeBytes)}"
    } else {
        "📦 +${fmtBytes(method.refExtraBytes)}"
    }
    GmCard(onClick = onClick, padding = 13.dp, modifier = Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .width(4.dp)
                    .height(54.dp)
                    .clip(RoundedCornerShape(50))
                    .background(categoryColor(method.category)),
            )
            Spacer(Modifier.width(11.dp))
            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Pill(method.category, categoryColor(method.category))
                    if (method.pqHybrid) {
                        Spacer(Modifier.width(6.dp))
                        Pill("抗量子", GmColors.Accent)
                    }
                }
                Spacer(Modifier.height(5.dp))
                Text(
                    method.name,
                    color = GmColors.Text,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    method.tagline,
                    color = GmColors.Muted,
                    fontSize = 11.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.height(6.dp))
                Row {
                    Text(timeText, color = GmColors.Muted, fontSize = 10.sp)
                    Spacer(Modifier.width(10.dp))
                    Text(sizeText, color = GmColors.Muted, fontSize = 10.sp)
                }
            }
            Spacer(Modifier.width(8.dp))
            Column(horizontalAlignment = Alignment.End) {
                ScoreRing(score = method.score, size = 42.dp)
                Spacer(Modifier.height(2.dp))
                Text("安全分", color = GmColors.Muted, fontSize = 9.sp)
            }
        }
    }
}
