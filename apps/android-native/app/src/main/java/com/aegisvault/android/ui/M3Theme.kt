package com.aegisvault.android.ui

import android.content.Context
import android.os.Build
import androidx.annotation.StringRes
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.ui.graphics.Color
import com.aegisvault.android.R

enum class M3Seed(@StringRes val displayNameRes: Int, val swatch: Color) {
    PURE_WHITE(R.string.theme_seed_pure_white, Color(0xFFFFFFFF)),
    DYNAMIC(R.string.theme_seed_dynamic, Color(0xFF5E6AD2)),
    OCEAN(R.string.theme_seed_ocean, Color(0xFF2563EB)),
    INDIGO(R.string.theme_seed_indigo, Color(0xFF5E6AD2)),
    SAGE(R.string.theme_seed_sage, Color(0xFF2E7D5B)),
    TERRACOTTA(R.string.theme_seed_terracotta, Color(0xFFA85D38)),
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
    val warning: Color,
    val digitAccent: Color,
    val symbolAccent: Color,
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

fun m3Tokens(seed: M3Seed, dark: Boolean, context: Context? = null): M3Tokens {
    val digitAcc = if (dark) Color(0xFF60A5FA) else Color(0xFF2563EB)
    val symAcc = if (dark) Color(0xFFFB923C) else Color(0xFFD97706)
    val warnAcc = if (dark) Color(0xFFFBBF24) else Color(0xFFD97706)

    if (seed == M3Seed.DYNAMIC && context != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        val dyn = if (dark) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        return M3Tokens(
            primary = dyn.primary, onPrimary = dyn.onPrimary,
            primaryContainer = dyn.primaryContainer, onPrimaryContainer = dyn.onPrimaryContainer,
            secondaryContainer = dyn.secondaryContainer, onSecondaryContainer = dyn.onSecondaryContainer,
            tertiaryContainer = dyn.tertiaryContainer, onTertiaryContainer = dyn.onTertiaryContainer,
            error = dyn.error, errorContainer = dyn.errorContainer, onErrorContainer = dyn.onErrorContainer,
            success = if (dark) Color(0xFF6EE7B7) else Color(0xFF059669),
            successContainer = if (dark) Color(0xFF064E3B) else Color(0xFFD1FAE5),
            warning = warnAcc, digitAccent = digitAcc, symbolAccent = symAcc,
            surface = dyn.surface, surfaceLowest = dyn.surfaceContainerLowest,
            surfaceLow = dyn.surfaceContainerLow, surfaceContainer = dyn.surfaceContainer,
            surfaceHigh = dyn.surfaceContainerHigh,
            outline = dyn.outline, outlineVariant = dyn.outlineVariant,
            text = dyn.onSurface, textMuted = dyn.onSurfaceVariant,
        )
    }

    return when (seed) {
        M3Seed.PURE_WHITE -> if (!dark) M3Tokens(
            primary = Color(0xFF24292F), onPrimary = Color.White,
            primaryContainer = Color(0xFFF3F4F6), onPrimaryContainer = Color(0xFF1F2328),
            secondaryContainer = Color(0xFFEAEEF2), onSecondaryContainer = Color(0xFF111827),
            tertiaryContainer = Color(0xFFEBF2FF), onTertiaryContainer = Color(0xFF1E40AF),
            error = Color(0xFFCF222E), errorContainer = Color(0xFFFFEBE9), onErrorContainer = Color(0xFF7F1D1D),
            success = Color(0xFF1A7F37), successContainer = Color(0xFFDCFCE7),
            warning = warnAcc, digitAccent = digitAcc, symbolAccent = symAcc,
            surface = Color(0xFFFFFFFF), surfaceLowest = Color(0xFFFFFFFF),
            surfaceLow = Color(0xFFF8F9FA), surfaceContainer = Color(0xFFF3F4F6), surfaceHigh = Color(0xFFE5E7EB),
            outline = Color(0xFFD0D7DE), outlineVariant = Color(0xFFE5E7EB),
            text = Color(0xFF1F2328), textMuted = Color(0xFF656D76),
        ) else M3Tokens(
            primary = Color(0xFFE6EDF3), onPrimary = Color(0xFF111317),
            primaryContainer = Color(0xFF21262D), onPrimaryContainer = Color(0xFFE6EDF3),
            secondaryContainer = Color(0xFF262C36), onSecondaryContainer = Color(0xFFF0F6FC),
            tertiaryContainer = Color(0xFF1B2C47), onTertiaryContainer = Color(0xFFDBEAFE),
            error = Color(0xFFF85149), errorContainer = Color(0xFF6E1A1A), onErrorContainer = Color(0xFFFFDAD6),
            success = Color(0xFF3FB950), successContainer = Color(0xFF0F3520),
            warning = warnAcc, digitAccent = digitAcc, symbolAccent = symAcc,
            surface = Color(0xFF111317), surfaceLowest = Color(0xFF0B0D10),
            surfaceLow = Color(0xFF16191F), surfaceContainer = Color(0xFF1B1F26), surfaceHigh = Color(0xFF222730),
            outline = Color(0xFF3B424F), outlineVariant = Color(0xFF292E37),
            text = Color(0xFFE6EDF3), textMuted = Color(0xFF8D96A0),
        )

        M3Seed.DYNAMIC, M3Seed.INDIGO -> if (!dark) M3Tokens(
            primary = Color(0xFF5E6AD2), onPrimary = Color.White,
            primaryContainer = Color(0xFFEEF0FC), onPrimaryContainer = Color(0xFF3C4599),
            secondaryContainer = Color(0xFFE6E9FA), onSecondaryContainer = Color(0xFF363F8E),
            tertiaryContainer = Color(0xFFF3E8FF), onTertiaryContainer = Color(0xFF4C1D95),
            error = Color(0xFFDC2626), errorContainer = Color(0xFFFEE2E2), onErrorContainer = Color(0xFF7F1D1D),
            success = Color(0xFF16804A), successContainer = Color(0xFFDCFCE7),
            warning = warnAcc, digitAccent = digitAcc, symbolAccent = symAcc,
            surface = Color(0xFFFAFAFD), surfaceLowest = Color.White,
            surfaceLow = Color(0xFFF3F4FA), surfaceContainer = Color(0xFFECEEF8), surfaceHigh = Color(0xFFE3E5F2),
            outline = Color(0xFFCACEE6), outlineVariant = Color(0xFFE3E5F2),
            text = Color(0xFF1B1D2A), textMuted = Color(0xFF63687E),
        ) else M3Tokens(
            primary = Color(0xFF8B95F2), onPrimary = Color(0xFF121429),
            primaryContainer = Color(0xFF232642), onPrimaryContainer = Color(0xFFE2E5FF),
            secondaryContainer = Color(0xFF282C4C), onSecondaryContainer = Color(0xFFEBEDFF),
            tertiaryContainer = Color(0xFF35284E), onTertiaryContainer = Color(0xFFF3E8FF),
            error = Color(0xFFF87171), errorContainer = Color(0xFF7F1D1D), onErrorContainer = Color(0xFFFEE2E2),
            success = Color(0xFF4ADE80), successContainer = Color(0xFF0E3320),
            warning = warnAcc, digitAccent = digitAcc, symbolAccent = symAcc,
            surface = Color(0xFF11121B), surfaceLowest = Color(0xFF0C0D14),
            surfaceLow = Color(0xFF161824), surfaceContainer = Color(0xFF1C1E2D), surfaceHigh = Color(0xFF232639),
            outline = Color(0xFF3D425E), outlineVariant = Color(0xFF2A2D42),
            text = Color(0xFFECEEF8), textMuted = Color(0xFF9499B3),
        )

        M3Seed.OCEAN -> if (!dark) M3Tokens(
            primary = Color(0xFF2563EB), onPrimary = Color.White,
            primaryContainer = Color(0xFFEBF2FF), onPrimaryContainer = Color(0xFF1E40AF),
            secondaryContainer = Color(0xFFE0ECFF), onSecondaryContainer = Color(0xFF1D4ED8),
            tertiaryContainer = Color(0xFFE8F4FD), onTertiaryContainer = Color(0xFF0C4A6E),
            error = Color(0xFFDC2626), errorContainer = Color(0xFFFEE2E2), onErrorContainer = Color(0xFF7F1D1D),
            success = Color(0xFF16804A), successContainer = Color(0xFFDCFCE7),
            warning = warnAcc, digitAccent = digitAcc, symbolAccent = symAcc,
            surface = Color(0xFFF9FBFE), surfaceLowest = Color.White,
            surfaceLow = Color(0xFFF1F5FB), surfaceContainer = Color(0xFFEAF0F9), surfaceHigh = Color(0xFFDFE7F3),
            outline = Color(0xFFC3D3E9), outlineVariant = Color(0xFFDFE7F3),
            text = Color(0xFF172030), textMuted = Color(0xFF5E6E85),
        ) else M3Tokens(
            primary = Color(0xFF60A5FA), onPrimary = Color(0xFF0B192C),
            primaryContainer = Color(0xFF1B2C47), onPrimaryContainer = Color(0xFFDBEAFE),
            secondaryContainer = Color(0xFF1E3352), onSecondaryContainer = Color(0xFFE0F2FE),
            tertiaryContainer = Color(0xFF253752), onTertiaryContainer = Color(0xFFDBEAFE),
            error = Color(0xFFF87171), errorContainer = Color(0xFF7F1D1D), onErrorContainer = Color(0xFFFEE2E2),
            success = Color(0xFF4ADE80), successContainer = Color(0xFF0E3320),
            warning = warnAcc, digitAccent = digitAcc, symbolAccent = symAcc,
            surface = Color(0xFF0E131D), surfaceLowest = Color(0xFF090D14),
            surfaceLow = Color(0xFF131A27), surfaceContainer = Color(0xFF182131), surfaceHigh = Color(0xFF1F2A3E),
            outline = Color(0xFF364866), outlineVariant = Color(0xFF253248),
            text = Color(0xFFE8F0FA), textMuted = Color(0xFF8E9FB8),
        )

        M3Seed.SAGE -> if (!dark) M3Tokens(
            primary = Color(0xFF2E7D5B), onPrimary = Color.White,
            primaryContainer = Color(0xFFE6F3EC), onPrimaryContainer = Color(0xFF1B523A),
            secondaryContainer = Color(0xFFDCEEE4), onSecondaryContainer = Color(0xFF164B34),
            tertiaryContainer = Color(0xFFE4F0FA), onTertiaryContainer = Color(0xFF174363),
            error = Color(0xFFCF2E2E), errorContainer = Color(0xFFFEE2E2), onErrorContainer = Color(0xFF7F1D1D),
            success = Color(0xFF1F7A4E), successContainer = Color(0xFFDCFCE7),
            warning = warnAcc, digitAccent = digitAcc, symbolAccent = symAcc,
            surface = Color(0xFFF8FBF9), surfaceLowest = Color.White,
            surfaceLow = Color(0xFFF0F6F2), surfaceContainer = Color(0xFFE9F2EC), surfaceHigh = Color(0xFFDCE7E0),
            outline = Color(0xFFC0D3C7), outlineVariant = Color(0xFFDCE7E0),
            text = Color(0xFF18241E), textMuted = Color(0xFF5B6E63),
        ) else M3Tokens(
            primary = Color(0xFF6BC49B), onPrimary = Color(0xFF0B2117),
            primaryContainer = Color(0xFF1C3329), onPrimaryContainer = Color(0xFFD8F3E5),
            secondaryContainer = Color(0xFF213B2F), onSecondaryContainer = Color(0xFFE2F8EC),
            tertiaryContainer = Color(0xFF1D3647), onTertiaryContainer = Color(0xFFD6ECF9),
            error = Color(0xFFF47A7A), errorContainer = Color(0xFF7F1D1D), onErrorContainer = Color(0xFFFEE2E2),
            success = Color(0xFF6BC49B), successContainer = Color(0xFF143627),
            warning = warnAcc, digitAccent = digitAcc, symbolAccent = symAcc,
            surface = Color(0xFF0F1613), surfaceLowest = Color(0xFF0A0F0D),
            surfaceLow = Color(0xFF141D19), surfaceContainer = Color(0xFF192520), surfaceHigh = Color(0xFF202F29),
            outline = Color(0xFF385045), outlineVariant = Color(0xFF273931),
            text = Color(0xFFE8F2EC), textMuted = Color(0xFF8EA69A),
        )

        M3Seed.TERRACOTTA -> if (!dark) M3Tokens(
            primary = Color(0xFFA85D38), onPrimary = Color.White,
            primaryContainer = Color(0xFFF6EBE3), onPrimaryContainer = Color(0xFF6C371D),
            secondaryContainer = Color(0xFFF0E3D8), onSecondaryContainer = Color(0xFF5E2F18),
            tertiaryContainer = Color(0xFFF5EFE0), onTertiaryContainer = Color(0xFF57441A),
            error = Color(0xFFC83232), errorContainer = Color(0xFFFDE8E8), onErrorContainer = Color(0xFF7F1D1D),
            success = Color(0xFF267A4F), successContainer = Color(0xFFE1F6E9),
            warning = warnAcc, digitAccent = digitAcc, symbolAccent = symAcc,
            surface = Color(0xFFFCFBF9), surfaceLowest = Color.White,
            surfaceLow = Color(0xFFF5F2ED), surfaceContainer = Color(0xFFEEE9E2), surfaceHigh = Color(0xFFE8E1D8),
            outline = Color(0xFFD4C9BC), outlineVariant = Color(0xFFE8E1D8),
            text = Color(0xFF26211D), textMuted = Color(0xFF73685F),
        ) else M3Tokens(
            primary = Color(0xFFDFA07A), onPrimary = Color(0xFF26140A),
            primaryContainer = Color(0xFF342821), onPrimaryContainer = Color(0xFFF7E7DC),
            secondaryContainer = Color(0xFF3C2E26), onSecondaryContainer = Color(0xFFFAEEE5),
            tertiaryContainer = Color(0xFF38301E), onTertiaryContainer = Color(0xFFF5E8C7),
            error = Color(0xFFF47A7A), errorContainer = Color(0xFF7F1D1D), onErrorContainer = Color(0xFFFEE2E2),
            success = Color(0xFF6BC49B), successContainer = Color(0xFF143627),
            warning = warnAcc, digitAccent = digitAcc, symbolAccent = symAcc,
            surface = Color(0xFF161311), surfaceLowest = Color(0xFF100E0C),
            surfaceLow = Color(0xFF1C1916), surfaceContainer = Color(0xFF231F1C), surfaceHigh = Color(0xFF2B2622),
            outline = Color(0xFF4D433C), outlineVariant = Color(0xFF362F2A),
            text = Color(0xFFF2ECE6), textMuted = Color(0xFFA69B91),
        )
    }
}

fun brandBadge(title: String, url: String, category: String): Pair<Color, String> {
    if (category == "card") return Color(0xFFC8102E) to "C"
    if (category == "note") return Color(0xFF0D9488) to "N"
    val h = "$title $url".lowercase()
    return when {
        "github" in h -> Color(0xFF24292F) to "G"
        "google" in h || "gmail" in h -> Color(0xFF1A73E8) to "G"
        "cloudflare" in h -> Color(0xFFF6821F) to "C"
        "steam" in h -> Color(0xFF1B2838) to "S"
        "figma" in h -> Color(0xFFA259FF) to "F"
        "notion" in h -> Color(0xFF191919) to "N"
        "discord" in h -> Color(0xFF5865F2) to "D"
        "openai" in h || "chatgpt" in h -> Color(0xFF10A37F) to "O"
        "wechat" in h || "微信" in h -> Color(0xFF07C160) to "W"
        "alipay" in h || "支付宝" in h -> Color(0xFF1677FF) to "A"
        "bilibili" in h || "b站" in h -> Color(0xFFFB7299) to "B"
        else -> {
            val palette = listOf(
                Color(0xFF6366F1), Color(0xFF0EA5E9), Color(0xFF10B981),
                Color(0xFFF59E0B), Color(0xFFEC4899)
            )
            val idx = title.hashCode().let { if (it < 0) -it else it } % palette.size
            palette[idx] to (title.trim().firstOrNull()?.uppercase() ?: "?")
        }
    }
}
