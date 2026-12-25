package com.aegisvault.android.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import com.aegisvault.android.R
import com.aegisvault.android.crypto.AegisCrypto
import kotlinx.coroutines.delay

/**
 * 1Password / Proton Pass-style syntax-colored monospace password display:
 * Letters -> neutral high contrast, Digits -> Cyan/Blue, Symbols -> Coral/Amber.
 */
@Composable
fun ColorCodedPasswordText(
    password: String,
    m3: M3Tokens,
    fontSize: TextUnit = 15.sp,
    modifier: Modifier = Modifier,
) {
    val annotated = remember(password, m3) {
        buildAnnotatedString {
            for (ch in password) {
                val color = when {
                    ch.isDigit() -> m3.digitAccent
                    !ch.isLetter() -> m3.symbolAccent
                    else -> m3.text
                }
                withStyle(
                    SpanStyle(
                        color = color,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = if (!ch.isLetter()) FontWeight.SemiBold else FontWeight.Medium,
                    )
                ) {
                    append(ch)
                }
            }
        }
    }
    Text(text = annotated, fontSize = fontSize, modifier = modifier)
}

/**
 * Smooth 60fps Canvas TOTP Countdown Ring.
 * Morphs cleanly from Primary -> Amber -> Error in the final 5 seconds.
 */
@Composable
fun TotpCountdownRing(
    secretBase32: String,
    m3: M3Tokens,
    modifier: Modifier = Modifier,
) {
    val validSecret = remember(secretBase32) { AegisCrypto.isValidTotpSecret(secretBase32) }
    if (!validSecret) {
        Column(modifier = modifier, verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text("动态 2FA 验证码", fontSize = 11.sp, color = m3.textMuted)
            Text(
                text = "无效的 TOTP Base32 密钥，请编辑修正",
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium,
                color = m3.error,
            )
        }
        return
    }

    var totpState by remember(secretBase32) { mutableStateOf(AegisCrypto.generateTotpSmooth(secretBase32)) }
    LaunchedEffect(secretBase32) {
        while (true) {
            totpState = AegisCrypto.generateTotpSmooth(secretBase32)
            delay(50) // 20-60fps silky sweep without battery drain
        }
    }
    val (code, remSecs, frac) = totpState
    val ringColor by animateColorAsState(
        targetValue = when {
            remSecs <= 5 -> m3.error
            remSecs <= 9 -> m3.warning
            else -> m3.primary
        },
        animationSpec = tween(250),
        label = "totpColor",
    )

    Row(
        modifier = modifier,
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Box(modifier = Modifier.size(40.dp), contentAlignment = Alignment.Center) {
            Canvas(modifier = Modifier.fillMaxSize()) {
                val stroke = Stroke(width = 3.2.dp.toPx(), cap = StrokeCap.Round)
                val pad = 3.dp.toPx()
                val arcSize = Size(size.width - pad * 2, size.height - pad * 2)
                drawArc(
                    color = m3.outlineVariant.copy(alpha = 0.45f),
                    startAngle = 0f,
                    sweepAngle = 360f,
                    useCenter = false,
                    topLeft = Offset(pad, pad),
                    size = arcSize,
                    style = stroke,
                )
                drawArc(
                    color = ringColor,
                    startAngle = -90f,
                    sweepAngle = 360f * frac,
                    useCenter = false,
                    topLeft = Offset(pad, pad),
                    size = arcSize,
                    style = stroke,
                )
            }
            Text(
                text = "${remSecs}s",
                fontSize = 10.5.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                color = if (remSecs <= 5) m3.error else m3.text,
            )
        }
        Column {
            Text(stringResource(R.string.totp_code_label), fontSize = 11.sp, color = m3.textMuted)
            Text(
                text = code,
                fontSize = 21.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                color = ringColor,
                letterSpacing = 1.5.sp,
            )
        }
    }
}

/**
 * Spring horizontal error-shake container with haptic feedback for failed login/biometrics.
 */
@Composable
fun ShakeErrorContainer(
    shakeTrigger: Int,
    modifier: Modifier = Modifier,
    content: @Composable BoxScope.() -> Unit,
) {
    val offsetX = remember { Animatable(0f) }
    val haptic = LocalHapticFeedback.current
    LaunchedEffect(shakeTrigger) {
        if (shakeTrigger > 0) {
            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
            for (target in listOf(-14f, 14f, -10f, 10f, -5f, 5f, 0f)) {
                offsetX.animateTo(
                    target,
                    animationSpec = spring(
                        dampingRatio = Spring.DampingRatioMediumBouncy,
                        stiffness = Spring.StiffnessHigh,
                    ),
                )
            }
        }
    }
    Box(modifier = modifier.offset(x = offsetX.value.dp), content = content)
}

/**
 * Animated Clipboard auto-clear progress banner ("已安全复制 · 18s 后清空" + instant wipe).
 */
@Composable
fun ClipboardProgressBanner(
    secondsRemaining: Int,
    m3: M3Tokens,
    onClearNow: () -> Unit,
) {
    if (secondsRemaining <= 0) return
    val progress = (secondsRemaining.toFloat() / 20f).coerceIn(0f, 1f)
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = m3.successContainer,
        modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 4.dp),
    ) {
        Column(modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Icon(Icons.Rounded.CheckCircle, null, tint = m3.success, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(8.dp))
                Text(
                    stringResource(R.string.clipboard_banner_countdown, secondsRemaining),
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium,
                    color = m3.success,
                    modifier = Modifier.weight(1f),
                )
                TextButton(
                    onClick = onClearNow,
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                    modifier = Modifier.height(26.dp),
                ) {
                    Text(stringResource(R.string.clipboard_clear_now), fontSize = 11.5.sp, color = m3.success)
                }
            }
            Spacer(Modifier.height(4.dp))
            LinearProgressIndicator(
                progress = { progress },
                color = m3.success,
                trackColor = m3.success.copy(alpha = 0.2f),
                modifier = Modifier.fillMaxWidth().height(3.dp).clip(RoundedCornerShape(99.dp)),
            )
        }
    }
}

/**
 * Large Type indexed character grid dialog for manually entering complex passwords on other devices.
 */
@Composable
fun LargeTypePasswordDialog(
    password: String,
    m3: M3Tokens,
    onDismiss: () -> Unit,
) {
    Dialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(24.dp),
            color = m3.surfaceLow,
            tonalElevation = 6.dp,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(modifier = Modifier.padding(20.dp)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        stringResource(R.string.large_type_title),
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Bold,
                        color = m3.text,
                        modifier = Modifier.weight(1f),
                    )
                    IconButton(onClick = onDismiss, modifier = Modifier.size(32.dp)) {
                        Icon(Icons.Rounded.Close, stringResource(R.string.action_close), tint = m3.textMuted)
                    }
                }
                Spacer(Modifier.height(12.dp))
                val chunks = password.toList().chunked(6)
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    chunks.forEachIndexed { rowIdx, chars ->
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            chars.forEachIndexed { colIdx, ch ->
                                val idx = rowIdx * 6 + colIdx + 1
                                val col = when {
                                    ch.isDigit() -> m3.digitAccent
                                    !ch.isLetter() -> m3.symbolAccent
                                    else -> m3.text
                                }
                                Column(
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    modifier = Modifier
                                        .weight(1f)
                                        .clip(RoundedCornerShape(10.dp))
                                        .background(m3.surfaceHigh)
                                        .padding(vertical = 8.dp),
                                ) {
                                    Text(
                                        ch.toString(),
                                        fontSize = 22.sp,
                                        fontFamily = FontFamily.Monospace,
                                        fontWeight = FontWeight.Bold,
                                        color = col,
                                    )
                                    Text("$idx", fontSize = 10.sp, color = m3.textMuted)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
