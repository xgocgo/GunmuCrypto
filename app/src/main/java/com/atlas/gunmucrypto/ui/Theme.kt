package com.atlas.gunmucrypto.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

object GmColors {
    val Bg = Color(0xFF080D12)
    val Surface = Color(0xFF101720)
    val Surface2 = Color(0xFF16212D)
    val Card = Color(0xFF111A24)
    val Stroke = Color(0xFF243244)
    val Accent = Color(0xFF32D583)
    val AccentDark = Color(0xFF0E3B26)
    val Text = Color(0xFFE8F0F7)
    val Muted = Color(0xFF91A4B8)
    val Warn = Color(0xFFF5B942)
    val Danger = Color(0xFFFF6B6B)
    val Blue = Color(0xFF6AAEFF)
    val Purple = Color(0xFFB48CF2)
    val Pink = Color(0xFFF58AB3)
}

@Composable
fun GunmuTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = darkColorScheme(
            primary = GmColors.Accent,
            onPrimary = Color(0xFF03130B),
            primaryContainer = GmColors.AccentDark,
            onPrimaryContainer = GmColors.Text,
            secondary = GmColors.Blue,
            onSecondary = Color(0xFF06121F),
            background = GmColors.Bg,
            onBackground = GmColors.Text,
            surface = GmColors.Surface,
            onSurface = GmColors.Text,
            surfaceVariant = GmColors.Surface2,
            onSurfaceVariant = GmColors.Muted,
            outline = GmColors.Stroke,
            error = GmColors.Danger,
            onError = Color(0xFF1A0505),
        ),
        content = content,
    )
}
