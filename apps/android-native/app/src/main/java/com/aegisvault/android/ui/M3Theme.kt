package com.aegisvault.android.ui

import androidx.compose.material3.ColorScheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.ui.graphics.Color

enum class M3Seed(val displayName: String, val swatch: Color) {
    INDIGO("靛蓝紫", Color(0xFF4F378B)),
    OCEAN("深海蓝", Color(0xFF0061A4)),
    SAGE("鼠尾草绿", Color(0xFF1E6B47)),
    TERRACOTTA("赤陶橙", Color(0xFF9A4522)),
}

data class M3Tokens(
    val primary: Color,
    val onPrimary: Color,
    val primaryContainer: Color,
    val onPrimaryContainer: Color,
    val secondaryContainer: Color,
    val onSecondaryContainer: Color,
    val tertiaryContainer: Color,
    val onTertiaryContainer: Color,
    val error: Color,
    val errorContainer: Color,
    val onErrorContainer: Color,
    val success: Color,
    val successContainer: Color,
    val surface: Color,
    val surfaceLowest: Color,
    val surfaceLow: Color,
    val surfaceContainer: Color,
    val surfaceHigh: Color,
    val outline: Color,
    val outlineVariant: Color,
    val text: Color,
    val textMuted: Color,
) {
    fun toColorScheme(dark: Boolean): ColorScheme = if (dark) {
        darkColorScheme(
            primary = primary,
            onPrimary = onPrimary,
            primaryContainer = primaryContainer,
            onPrimaryContainer = onPrimaryContainer,
            secondaryContainer = secondaryContainer,
            onSecondaryContainer = onSecondaryContainer,
            tertiaryContainer = tertiaryContainer,
            onTertiaryContainer = onTertiaryContainer,
            error = error,
            errorContainer = errorContainer,
            onErrorContainer = onErrorContainer,
            background = surface,
            surface = surface,
            surfaceVariant = surfaceHigh,
            outline = outline,
            outlineVariant = outlineVariant,
            onBackground = text,
            onSurface = text,
            onSurfaceVariant = textMuted,
        )
    } else {
        lightColorScheme(
            primary = primary,
            onPrimary = onPrimary,
            primaryContainer = primaryContainer,
            onPrimaryContainer = onPrimaryContainer,
            secondaryContainer = secondaryContainer,
            onSecondaryContainer = onSecondaryContainer,
            tertiaryContainer = tertiaryContainer,
            onTertiaryContainer = onTertiaryContainer,
            error = error,
            errorContainer = errorContainer,
            onErrorContainer = onErrorContainer,
            background = surface,
            surface = surface,
            surfaceVariant = surfaceHigh,
            outline = outline,
            outlineVariant = outlineVariant,
            onBackground = text,
            onSurface = text,
            onSurfaceVariant = textMuted,
        )
    }
}

fun m3Tokens(seed: M3Seed, dark: Boolean): M3Tokens = when (seed) {
    M3Seed.INDIGO -> if (!dark) M3Tokens(
        primary = Color(0xFF4F378B), onPrimary = Color.White,
        primaryContainer = Color(0xFFEADDFF), onPrimaryContainer = Color(0xFF21005D),
        secondaryContainer = Color(0xFFE8DEF8), onSecondaryContainer = Color(0xFF1D192B),
        tertiaryContainer = Color(0xFFFFD8E4), onTertiaryContainer = Color(0xFF31111D),
        error = Color(0xFFBA1A1A), errorContainer = Color(0xFFF9DEDC), onErrorContainer = Color(0xFF410E0B),
        success = Color(0xFF059669), successContainer = Color(0xFFD1FAE5),
        surface = Color(0xFFFEF7FF), surfaceLowest = Color.White,
        surfaceLow = Color(0xFFF7F2FA), surfaceContainer = Color(0xFFF3EDF7), surfaceHigh = Color(0xFFECE6F0),
        outline = Color(0xFF79747E), outlineVariant = Color(0xFFCAC4D0),
        text = Color(0xFF1D1B20), textMuted = Color(0xFF49454F),
    ) else M3Tokens(
        primary = Color(0xFFD0BCFF), onPrimary = Color(0xFF381E72),
        primaryContainer = Color(0xFF4F378B), onPrimaryContainer = Color(0xFFEADDFF),
        secondaryContainer = Color(0xFF4A4458), onSecondaryContainer = Color(0xFFE8DEF8),
        tertiaryContainer = Color(0xFF633B48), onTertiaryContainer = Color(0xFFFFD8E4),
        error = Color(0xFFFFB4AB), errorContainer = Color(0xFF8C1D18), onErrorContainer = Color(0xFFF9DEDC),
        success = Color(0xFF6EE7B7), successContainer = Color(0xFF064E3B),
        surface = Color(0xFF141218), surfaceLowest = Color(0xFF0F0D13),
        surfaceLow = Color(0xFF1D1B20), surfaceContainer = Color(0xFF211F26), surfaceHigh = Color(0xFF2B2930),
        outline = Color(0xFF938F99), outlineVariant = Color(0xFF49454F),
        text = Color(0xFFE6E0E9), textMuted = Color(0xFFCAC4D0),
    )

    M3Seed.OCEAN -> if (!dark) M3Tokens(
        primary = Color(0xFF0061A4), onPrimary = Color.White,
        primaryContainer = Color(0xFFD1E4FF), onPrimaryContainer = Color(0xFF001D36),
        secondaryContainer = Color(0xFFD7E3F7), onSecondaryContainer = Color(0xFF101C2B),
        tertiaryContainer = Color(0xFFF2DAFF), onTertiaryContainer = Color(0xFF251431),
        error = Color(0xFFBA1A1A), errorContainer = Color(0xFFFFDAD6), onErrorContainer = Color(0xFF410002),
        success = Color(0xFF059669), successContainer = Color(0xFFD1FAE5),
        surface = Color(0xFFF8F9FF), surfaceLowest = Color.White,
        surfaceLow = Color(0xFFF2F3FA), surfaceContainer = Color(0xFFECEEF4), surfaceHigh = Color(0xFFE6E8EE),
        outline = Color(0xFF73777F), outlineVariant = Color(0xFFC3C7CF),
        text = Color(0xFF191C20), textMuted = Color(0xFF43474E),
    ) else M3Tokens(
        primary = Color(0xFF9ECAFF), onPrimary = Color(0xFF003258),
        primaryContainer = Color(0xFF00497D), onPrimaryContainer = Color(0xFFD1E4FF),
        secondaryContainer = Color(0xFF3B4858), onSecondaryContainer = Color(0xFFD7E3F7),
        tertiaryContainer = Color(0xFF523F5F), onTertiaryContainer = Color(0xFFF2DAFF),
        error = Color(0xFFFFB4AB), errorContainer = Color(0xFF93000A), onErrorContainer = Color(0xFFFFDAD6),
        success = Color(0xFF6EE7B7), successContainer = Color(0xFF064E3B),
        surface = Color(0xFF111318), surfaceLowest = Color(0xFF0C0E13),
        surfaceLow = Color(0xFF191C20), surfaceContainer = Color(0xFF1D2024), surfaceHigh = Color(0xFF282A2F),
        outline = Color(0xFF8D9199), outlineVariant = Color(0xFF43474E),
        text = Color(0xFFE2E2E9), textMuted = Color(0xFFC3C7CF),
    )

    M3Seed.SAGE -> if (!dark) M3Tokens(
        primary = Color(0xFF1E6B47), onPrimary = Color.White,
        primaryContainer = Color(0xFFA8F2C7), onPrimaryContainer = Color(0xFF002112),
        secondaryContainer = Color(0xFFD5E8DA), onSecondaryContainer = Color(0xFF101F16),
        tertiaryContainer = Color(0xFFCBE6FF), onTertiaryContainer = Color(0xFF001E30),
        error = Color(0xFFBA1A1A), errorContainer = Color(0xFFFFDAD6), onErrorContainer = Color(0xFF410002),
        success = Color(0xFF059669), successContainer = Color(0xFFD1FAE5),
        surface = Color(0xFFF6FBF5), surfaceLowest = Color.White,
        surfaceLow = Color(0xFFF0F5EE), surfaceContainer = Color(0xFFEAEFE8), surfaceHigh = Color(0xFFE4EAE3),
        outline = Color(0xFF717972), outlineVariant = Color(0xFFC1C9C0),
        text = Color(0xFF181D19), textMuted = Color(0xFF414942),
    ) else M3Tokens(
        primary = Color(0xFF8CD5AC), onPrimary = Color(0xFF003821),
        primaryContainer = Color(0xFF005233), onPrimaryContainer = Color(0xFFA8F2C7),
        secondaryContainer = Color(0xFF394B3F), onSecondaryContainer = Color(0xFFD5E8DA),
        tertiaryContainer = Color(0xFF214B65), onTertiaryContainer = Color(0xFFCBE6FF),
        error = Color(0xFFFFB4AB), errorContainer = Color(0xFF93000A), onErrorContainer = Color(0xFFFFDAD6),
        success = Color(0xFF6EE7B7), successContainer = Color(0xFF064E3B),
        surface = Color(0xFF101511), surfaceLowest = Color(0xFF0B0F0C),
        surfaceLow = Color(0xFF181D19), surfaceContainer = Color(0xFF1C211D), surfaceHigh = Color(0xFF262B27),
        outline = Color(0xFF8B938B), outlineVariant = Color(0xFF414942),
        text = Color(0xFFE0E4DE), textMuted = Color(0xFFC1C9C0),
    )

    M3Seed.TERRACOTTA -> if (!dark) M3Tokens(
        primary = Color(0xFF9A4522), onPrimary = Color.White,
        primaryContainer = Color(0xFFFFDBCE), onPrimaryContainer = Color(0xFF380D00),
        secondaryContainer = Color(0xFFF5DDD5), onSecondaryContainer = Color(0xFF2B160E),
        tertiaryContainer = Color(0xFFF0E3A8), onTertiaryContainer = Color(0xFF221B00),
        error = Color(0xFFBA1A1A), errorContainer = Color(0xFFFFDAD6), onErrorContainer = Color(0xFF410002),
        success = Color(0xFF059669), successContainer = Color(0xFFD1FAE5),
        surface = Color(0xFFFFF8F6), surfaceLowest = Color.White,
        surfaceLow = Color(0xFFFDF1ED), surfaceContainer = Color(0xFFF7EBE7), surfaceHigh = Color(0xFFF1E5E1),
        outline = Color(0xFF85736D), outlineVariant = Color(0xFFD8C2BB),
        text = Color(0xFF221A17), textMuted = Color(0xFF53433E),
    ) else M3Tokens(
        primary = Color(0xFFFFB599), onPrimary = Color(0xFF5B1B00),
        primaryContainer = Color(0xFF7B2F0D), onPrimaryContainer = Color(0xFFFFDBCE),
        secondaryContainer = Color(0xFF5D4036), onSecondaryContainer = Color(0xFFF5DDD5),
        tertiaryContainer = Color(0xFF51471A), onTertiaryContainer = Color(0xFFF0E3A8),
        error = Color(0xFFFFB4AB), errorContainer = Color(0xFF93000A), onErrorContainer = Color(0xFFFFDAD6),
        success = Color(0xFF6EE7B7), successContainer = Color(0xFF064E3B),
        surface = Color(0xFF1A110E), surfaceLowest = Color(0xFF140C0A),
        surfaceLow = Color(0xFF221A17), surfaceContainer = Color(0xFF271E1B), surfaceHigh = Color(0xFF322824),
        outline = Color(0xFFA08D86), outlineVariant = Color(0xFF53433E),
        text = Color(0xFFF0DFDA), textMuted = Color(0xFFD8C2BB),
    )
}

fun brandBadge(title: String, url: String, category: String): Pair<Color, String> {
    if (category == "card") return Color(0xFFC8102E) to "卡"
    if (category == "note") return Color(0xFF0D9488) to "记"
    val h = "$title $url".lowercase()
    return when {
        "github" in h -> Color(0xFF24292F) to "G"
        "google" in h || "gmail" in h -> Color(0xFF1A73E8) to "G"
        "cloudflare" in h -> Color(0xFFF6821F) to "C"
        "steam" in h -> Color(0xFF1B2838) to "S"
        "figma" in h -> Color(0xFFA259FF) to "F"
        "notion" in h -> Color(0xFF191919) to "N"
        "wechat" in h || "微信" in h -> Color(0xFF07C160) to "微"
        "alipay" in h || "支付宝" in h -> Color(0xFF1677FF) to "支"
        "bilibili" in h || "b站" in h -> Color(0xFFFB7299) to "B"
        else -> {
            val palette = listOf(
                Color(0xFF4F46E5), Color(0xFF0EA5E9), Color(0xFF10B981),
                Color(0xFFF59E0B), Color(0xFFEC4899)
            )
            val idx = title.hashCode().let { if (it < 0) -it else it } % palette.size
            palette[idx] to (title.trim().firstOrNull()?.uppercase() ?: "?")
        }
    }
}
