package com.aegisvault.android

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.aegisvault.android.crypto.AegisCrypto
import com.aegisvault.android.crypto.DerivedKeyRing
import com.aegisvault.android.crypto.EncryptedEnvelope
import com.aegisvault.android.crypto.WrappedVaultKey
import com.aegisvault.android.net.AccountLoginLockedException
import com.aegisvault.android.net.CloudVaultRecord
import com.aegisvault.android.net.CloudflareSyncClient
import com.aegisvault.android.net.PendingApprovalItem
import com.aegisvault.android.net.SecurityEventItem
import com.aegisvault.android.net.SessionRevokedException
import com.aegisvault.android.net.SyncClientException
import com.aegisvault.android.net.SyncConflictException
import com.aegisvault.android.net.SyncErrorCode
import com.aegisvault.android.net.UnauthorizedException
import com.aegisvault.android.security.AndroidSecurity
import com.aegisvault.android.sync.SyncMergeEngine
import com.aegisvault.android.ui.ClipboardProgressBanner
import com.aegisvault.android.ui.ColorCodedPasswordText
import com.aegisvault.android.ui.LargeTypePasswordDialog
import com.aegisvault.android.ui.M3Seed
import com.aegisvault.android.ui.M3Tokens
import com.aegisvault.android.ui.ShakeErrorContainer
import com.aegisvault.android.ui.TotpCountdownRing
import com.aegisvault.android.ui.brandBadge
import com.aegisvault.android.ui.m3Tokens
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

class MainActivity : FragmentActivity() {
    private var activeKeyRing: DerivedKeyRing? = null
    private var lockUiCallback: (() -> Unit)? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        // Enforce FLAG_SECURE at OS window layer (blocks screenshots, recording & recents thumbnail)
        AndroidSecurity.enableFlagSecure(this)

        setContent {
            val savedPrefs = remember { AndroidSecurity.loadThemePrefs(this) }
            var seed by remember {
                mutableStateOf(
                    M3Seed.entries.firstOrNull { it.name == savedPrefs.first } ?: M3Seed.PURE_WHITE
                )
            }
            var darkMode by remember { mutableStateOf(savedPrefs.second) }
            val tokens = remember(seed, darkMode) { m3Tokens(seed, darkMode, this) }

            MaterialTheme(colorScheme = tokens.toColorScheme(darkMode)) {
                AegisAndroidM3App(
                    activity = this,
                    seed = seed,
                    darkMode = darkMode,
                    m3 = tokens,
                    onThemeChange = { nextSeed, nextDark ->
                        seed = nextSeed
                        darkMode = nextDark
                        AndroidSecurity.saveThemePrefs(this, nextSeed.name, nextDark)
                    },
                    onKeyRingChanged = { activeKeyRing = it },
                    onRegisterLockCallback = { lockUiCallback = it },
                )
            }
        }
    }

    override fun onStop() {
        super.onStop()
        val persistent = AndroidSecurity.loadPersistentLogin(this)
        val requireBio = AndroidSecurity.loadRequireBiometricOnOpen(this)
        if (!persistent) {
            // Non-persistent mode: wipe RAM keys immediately on background
            activeKeyRing?.wipe()
            activeKeyRing = null
            lockUiCallback?.invoke()
        } else if (requireBio) {
            // Persistent + Face Unlock gate: lock UI so returning requires Face/PIN verification
            activeKeyRing?.wipe()
            activeKeyRing = null
            lockUiCallback?.invoke()
        }
        // Persistent + instant open: keep smooth in-RAM session; FLAG_SECURE protects recents thumbnail
    }

    override fun onDestroy() {
        super.onDestroy()
        activeKeyRing?.wipe()
        activeKeyRing = null
    }
}

private fun generateSecretKey(): String {
    val alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    val raw = ByteArray(30).also { java.security.SecureRandom().nextBytes(it) }
    val sb = StringBuilder("A3")
    for (i in raw.indices) {
        if (i % 6 == 0) sb.append('-')
        sb.append(alphabet[(raw[i].toInt() and 0xFF) % alphabet.length])
    }
    raw.fill(0)
    return sb.toString()
}

private fun normalizeOpenUrl(raw: String): String? {
    val trimmed = raw.trim()
    if (trimmed.isEmpty() || trimmed.contains(' ')) return null
    val lower = trimmed.lowercase()
    return when {
        lower.startsWith("https://") || lower.startsWith("http://") -> trimmed
        !trimmed.contains("://") && trimmed.contains('.') -> "https://$trimmed"
        else -> null
    }
}

private fun formatCardNumber(raw: String): String {
    val compact = raw.filter { !it.isWhitespace() && it != '-' }
    return if (compact.length >= 8 && compact.all { it.isDigit() }) {
        compact.chunked(4).joinToString(" ")
    } else {
        raw
    }
}

private fun relativeSyncLabel(context: Context, lastSyncMs: Long): String {
    if (lastSyncMs <= 0L) return context.getString(R.string.time_not_synced)
    val secs = ((System.currentTimeMillis() - lastSyncMs) / 1000L).coerceAtLeast(0L)
    return when {
        secs < 5 -> context.getString(R.string.time_just_now)
        secs < 60 -> context.getString(R.string.time_seconds_ago, secs)
        secs < 3600 -> context.getString(R.string.time_minutes_ago, secs / 60)
        else -> context.getString(R.string.time_hours_ago, secs / 3600)
    }
}

private fun localizedStrengthLabel(context: Context, score: Int): String = when (score) {
    0 -> context.getString(R.string.strength_very_weak)
    1 -> context.getString(R.string.strength_weak)
    2 -> context.getString(R.string.strength_fair)
    3 -> context.getString(R.string.strength_strong)
    else -> context.getString(R.string.strength_very_strong)
}

private fun localizedCrackTimeLabel(context: Context, bits: Int): String = when {
    bits < 34 -> context.getString(R.string.crack_time_seconds)
    bits < 48 -> context.getString(R.string.crack_time_hours)
    bits < 66 -> context.getString(R.string.crack_time_months_years)
    bits < 88 -> context.getString(R.string.crack_time_centuries)
    else -> context.getString(R.string.crack_time_millions_years)
}

private fun formatSyncError(context: Context, e: Throwable): String {
    if (e is SyncClientException) {
        return when (e.code) {
            SyncErrorCode.UNAUTHORIZED -> context.getString(R.string.err_sync_unauthorized)
            SyncErrorCode.SESSION_REVOKED -> context.getString(R.string.err_sync_session_revoked)
            SyncErrorCode.ACCOUNT_LOGIN_LOCKED -> context.getString(R.string.err_sync_account_locked)
            SyncErrorCode.ACCOUNT_ALREADY_EXISTS -> context.getString(R.string.err_sync_account_exists)
            SyncErrorCode.ACCOUNT_NOT_FOUND -> context.getString(R.string.err_sync_account_not_found)
            SyncErrorCode.INVALID_CREDENTIALS -> context.getString(R.string.err_sync_invalid_credentials)
            SyncErrorCode.SYNC_CONFLICT -> context.getString(R.string.err_sync_conflict)
            SyncErrorCode.SYNC_REJECTED -> context.getString(R.string.err_sync_rejected)
            SyncErrorCode.HTTP_ERROR -> {
                val status = e.httpStatus ?: 0
                val detail = e.serverDetail
                if (detail.isNullOrBlank()) {
                    context.getString(R.string.err_sync_http_plain, status)
                } else {
                    context.getString(R.string.err_sync_http, status, detail)
                }
            }
        }
    }
    return e.message?.takeIf { it.isNotBlank() } ?: context.getString(R.string.err_network_generic)
}

sealed class AndroidEditorTarget {
    data object NewService : AndroidEditorTarget()
    data class AppendAccount(val svc: AndroidServiceSummary) : AndroidEditorTarget()
    data class EditAccount(val svc: AndroidServiceSummary, val accountId: String) : AndroidEditorTarget()
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AegisAndroidM3App(
    activity: FragmentActivity,
    seed: M3Seed,
    darkMode: Boolean,
    m3: M3Tokens,
    onThemeChange: (M3Seed, Boolean) -> Unit,
    onKeyRingChanged: (DerivedKeyRing?) -> Unit,
    onRegisterLockCallback: (() -> Unit) -> Unit,
) {
    val scope = rememberCoroutineScope()
    var isRegisterMode by remember { mutableStateOf(false) }
    var email by remember { mutableStateOf(AndroidSecurity.loadEmail(activity)) }
    var serverUrl by remember { mutableStateOf(AndroidSecurity.loadServerUrl(activity)) }
    var showServerFieldOnAuth by remember { mutableStateOf(false) }
    var secretKey by remember { mutableStateOf(AndroidSecurity.loadSecretKeyHardware(activity) ?: "") }
    var masterPassword by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var toastMsg by remember { mutableStateOf<String?>(null) }
    var clipboardSeconds by remember { mutableIntStateOf(0) }

    // Persistent login + Face Unlock + Offline encrypted cache states
    var persistentLogin by remember { mutableStateOf(AndroidSecurity.loadPersistentLogin(activity)) }
    var requireBiometricOnOpen by remember { mutableStateOf(AndroidSecurity.loadRequireBiometricOnOpen(activity)) }
    var hasSavedKeyRing by remember { mutableStateOf(AndroidSecurity.hasKeyRingHardware(activity)) }
    var usePasswordFallback by remember { mutableStateOf(false) }
    var offlineMode by remember { mutableStateOf(false) }
    var lastSyncAtMs by remember { mutableLongStateOf(0L) }
    val initialOfflineCache = remember { AndroidSecurity.loadOfflineCache(activity) }
    var lastPullSince by remember { mutableLongStateOf(initialOfflineCache?.lastPullSince ?: 0L) }
    var saltB64 by remember { mutableStateOf(initialOfflineCache?.saltB64 ?: "") }
    var wrappedVaultKey by remember { mutableStateOf<WrappedVaultKey?>(initialOfflineCache?.wrappedVaultKey) }
    var authShakeCounter by remember { mutableIntStateOf(0) }
    var largeTypePassword by remember { mutableStateOf<String?>(null) }

    var ring by remember { mutableStateOf<DerivedKeyRing?>(null) }
    var token by remember { mutableStateOf<String?>(null) }
    var cachedRecords by remember { mutableStateOf<List<CloudVaultRecord>>(emptyList()) }
    var services by remember { mutableStateOf<List<AndroidServiceSummary>>(emptyList()) }
    var pendingApprovals by remember { mutableStateOf<List<PendingApprovalItem>>(emptyList()) }
    var securityEvents by remember { mutableStateOf<List<SecurityEventItem>>(emptyList()) }
    var sessionVersion by remember { mutableIntStateOf(1) }
    var loginLocked by remember { mutableStateOf(false) }
    var revokingAll by remember { mutableStateOf(false) }
    var unlockingLogin by remember { mutableStateOf(false) }

    // Navigation & Filters
    var selectedTab by remember { mutableIntStateOf(0) } // 0=Vault, 1=Approvals, 2=Audit, 3=Generator, 4=Settings
    var searchQuery by remember { mutableStateOf("") }
    var typeFilter by remember { mutableStateOf("all") } // all | login | card | note | fav | trash
    var detailSheetId by remember { mutableStateOf<String?>(null) }
    var editorTarget by remember { mutableStateOf<AndroidEditorTarget?>(null) }

    // Generator Pro state
    var genPassphraseMode by remember { mutableStateOf(false) }
    var genLength by remember { mutableIntStateOf(18) }
    var genUpper by remember { mutableStateOf(true) }
    var genLower by remember { mutableStateOf(true) }
    var genNum by remember { mutableStateOf(true) }
    var genSym by remember { mutableStateOf(true) }
    var genWordCount by remember { mutableIntStateOf(4) }
    var genCapitalize by remember { mutableStateOf(true) }
    var genPreview by remember { mutableStateOf(AegisCrypto.generatePassword(18, true, true, true, true)) }

    fun unlockWithKeyRing(unlockedRing: DerivedKeyRing, initialToken: String?, initialRecords: List<CloudVaultRecord>?) {
        val localCache = AndroidSecurity.loadOfflineCache(activity)
        val sameAccount = localCache != null && localCache.email.equals(email.trim(), ignoreCase = true)
        val localCached = if (sameAccount) localCache!!.records else emptyList()
        val nextCursor: Long
        val recs = if (initialRecords != null) {
            val mergeRes = mergeAuthenticatedRecords(localCached, initialRecords, unlockedRing)
            nextCursor = mergeRes.maxAcceptedUpdatedAt
            mergeRes.records
        } else {
            nextCursor = if (sameAccount) localCache!!.lastPullSince else 0L
            localCached
        }
        lastPullSince = nextCursor
        cachedRecords = recs
        services = parseSummaries(recs, unlockedRing)
        ring = unlockedRing
        token = initialToken
        offlineMode = (initialToken == null)
        onKeyRingChanged(unlockedRing)
        if (initialRecords != null) {
            lastSyncAtMs = System.currentTimeMillis()
            val canary = AegisCrypto.createCanary(unlockedRing)
            AndroidSecurity.saveOfflineCache(activity, email, saltB64, wrappedVaultKey, canary, recs, nextCursor)
        }
    }

    fun triggerHardwareUnlock() {
        val saved = AndroidSecurity.loadKeyRingHardware(activity)
        if (saved == null) {
            hasSavedKeyRing = false
            usePasswordFallback = true
            toastMsg = activity.getString(R.string.auth_err_local_cred_unavailable)
            return
        }
        unlockWithKeyRing(saved, null, null)
    }

    // Register background lock callback with MainActivity.onStop()
    LaunchedEffect(Unit) {
        onRegisterLockCallback {
            ring = null
            token = null
            detailSheetId = null
            editorTarget = null
            usePasswordFallback = false
            hasSavedKeyRing = AndroidSecurity.hasKeyRingHardware(activity)
        }
    }

    // Persistent Login instant startup (0.1s from hardware Keystore + offline encrypted cache!)
    LaunchedEffect(Unit) {
        if (ring == null && persistentLogin && AndroidSecurity.hasKeyRingHardware(activity)) {
            if (!requireBiometricOnOpen) {
                triggerHardwareUnlock()
            } else {
                val hwGated = AndroidSecurity.isKeyRingHardwareAuthGated(activity)
                AndroidSecurity.authenticateBiometric(
                    activity = activity,
                    title = if (hwGated) activity.getString(R.string.quick_unlock_prompt_title_hw) else activity.getString(R.string.quick_unlock_prompt_title_bio),
                    subtitle = email.ifBlank { activity.getString(R.string.quick_unlock_prompt_subtitle) },
                    requireHardwareStrong = hwGated,
                    onSuccess = { triggerHardwareUnlock() },
                    onError = { /* User can tap the button on screen to retry or switch to password */ },
                )
            }
        }
    }

    fun lockVaultOnRevocation(reason: String? = null) {
        val active = ring
        ring = null
        token = null
        active?.wipe()
        services = emptyList()
        pendingApprovals = emptyList()
        detailSheetId = null
        editorTarget = null
        offlineMode = false
        usePasswordFallback = true
        onKeyRingChanged(null)
        toastMsg = reason ?: activity.getString(R.string.auth_session_revoked_default)
    }

    /** Executes an authenticated Cloudflare API action with automatic 12h 401 token renewal (never on revocation!). */
    suspend fun <T> withValidToken(r: DerivedKeyRing, block: (CloudflareSyncClient, String) -> T): T {
        val client = CloudflareSyncClient(serverUrl)
        val currentTok = token ?: try {
            withContext(Dispatchers.IO) {
                client.authenticateWithRing(email, r)
            }.also {
                token = it
                offlineMode = false
            }
        } catch (e: AccountLoginLockedException) {
            lockVaultOnRevocation(activity.getString(R.string.auth_account_locked_renew))
            throw e
        }
        return try {
            withContext(Dispatchers.IO) { block(client, currentTok) }
        } catch (e: SessionRevokedException) {
            lockVaultOnRevocation()
            throw e
        } catch (_: UnauthorizedException) {
            val freshTok = try {
                withContext(Dispatchers.IO) { client.authenticateWithRing(email, r) }
            } catch (e: AccountLoginLockedException) {
                lockVaultOnRevocation(activity.getString(R.string.auth_account_locked_renew))
                throw e
            }
            token = freshTok
            offlineMode = false
            try {
                withContext(Dispatchers.IO) { block(client, freshTok) }
            } catch (e: SessionRevokedException) {
                lockVaultOnRevocation()
                throw e
            }
        }
    }

    // Live 1s ticker for clipboard countdown & TOTP refresh
    var tickSec by remember { mutableLongStateOf(0L) }
    LaunchedEffect(Unit) {
        while (true) {
            delay(1000)
            tickSec++
            if (clipboardSeconds > 0) clipboardSeconds--
        }
    }

    // Auto-clear toast after 3s
    LaunchedEffect(toastMsg) {
        if (toastMsg != null) {
            delay(3000)
            toastMsg = null
        }
    }

    fun copyTracked(label: String, secret: String) {
        AndroidSecurity.copySensitiveClipboard(activity, label, secret, 20)
        clipboardSeconds = 20
        toastMsg = activity.getString(R.string.clipboard_copied_toast, label)
    }

    // Seamless 3-second silent bidirectional background sync + 12h auto-renewal + PC approval listener!
    // Approval polling and vault sync run in INDEPENDENT try/catch blocks so an approval error never blocks vault sync.
    LaunchedEffect(ring, serverUrl) {
        val r = ring ?: return@LaunchedEffect
        val client = CloudflareSyncClient(serverUrl)
        while (true) {
            val activeTok = try {
                token ?: withContext(Dispatchers.IO) {
                    client.authenticateWithRing(email, r)
                }.also {
                    token = it
                    offlineMode = false
                }
            } catch (_: AccountLoginLockedException) {
                lockVaultOnRevocation(activity.getString(R.string.auth_account_locked_bg))
                return@LaunchedEffect
            } catch (_: Exception) {
                offlineMode = true
                delay(3000)
                continue
            }

            // 1. Independent PC approval polling (errors here NEVER skip vault sync!)
            try {
                val list = withContext(Dispatchers.IO) { client.fetchPendingApprovals(activeTok, r) }
                val hadNone = pendingApprovals.isEmpty()
                pendingApprovals = list
                if (hadNone && list.isNotEmpty() && selectedTab != 1) {
                    selectedTab = 1
                }
            } catch (_: SessionRevokedException) {
                lockVaultOnRevocation()
                return@LaunchedEffect
            } catch (_: UnauthorizedException) {
                token = null
                delay(500)
                continue
            } catch (_: Exception) {
                // Non-fatal: custom sync servers without approval routes still sync vault normally
            }

            // 2. Independent authenticated incremental vault pull (short-circuits on empty delta!)
            try {
                val currentCursor = lastPullSince
                val remoteRecs = withContext(Dispatchers.IO) { client.pullAllRecords(activeTok, currentCursor) }
                offlineMode = false
                lastSyncAtMs = System.currentTimeMillis()
                if (remoteRecs.isNotEmpty()) {
                    val currentLocal = cachedRecords
                    val currentServices = services
                    val computed = withContext(Dispatchers.Default) {
                        val mergeResult = mergeAuthenticatedRecords(currentLocal, remoteRecs, r)
                        val nextCursor = maxOf(currentCursor, mergeResult.maxAcceptedUpdatedAt)
                        val parsed = if (mergeResult.hasChanges) {
                            patchSummaries(
                                currentServices,
                                mergeResult.records,
                                mergeResult.changedItemIds,
                                r,
                            )
                        } else {
                            null
                        }
                        if (mergeResult.hasChanges || nextCursor > currentCursor) {
                            val canary = AegisCrypto.createCanary(r)
                            AndroidSecurity.saveOfflineCache(activity, email, saltB64, wrappedVaultKey, canary, mergeResult.records, nextCursor)
                        }
                        Triple(mergeResult.records, parsed, nextCursor)
                    }
                    lastPullSince = computed.third
                    if (computed.second != null) {
                        cachedRecords = computed.first
                        services = computed.second!!
                    }
                }
            } catch (_: SessionRevokedException) {
                lockVaultOnRevocation()
                return@LaunchedEffect
            } catch (_: UnauthorizedException) {
                token = null
                delay(500)
                continue
            } catch (_: Exception) {
                offlineMode = true
            }

            // 3. Independent Active Defense Security Radar polling
            try {
                val secResp = withContext(Dispatchers.IO) { client.fetchSecurityEvents(activeTok) }
                sessionVersion = secResp.sessionVersion
                loginLocked = secResp.loginLocked
                securityEvents = secResp.events
            } catch (_: SessionRevokedException) {
                lockVaultOnRevocation()
                return@LaunchedEffect
            } catch (_: UnauthorizedException) {
                token = null
                delay(500)
                continue
            } catch (_: Exception) {
                // Non-fatal if older Worker does not support /api/security/events yet
            }

            delay(3000)
        }
    }

    // ===== AUTH / REGISTER / FACE QUICK-UNLOCK SCREEN (M3 Elevated Card) =====
    if (ring == null) {
        if (persistentLogin && hasSavedKeyRing && !usePasswordFallback) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(m3.surface)
                    .statusBarsPadding()
                    .navigationBarsPadding()
                    .padding(24.dp),
                contentAlignment = Alignment.Center,
            ) {
                Surface(
                    shape = RoundedCornerShape(28.dp),
                    color = m3.surfaceLow,
                    border = BorderStroke(1.dp, m3.outlineVariant),
                    shadowElevation = 4.dp,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(28.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Box(
                            modifier = Modifier
                                .size(64.dp)
                                .clip(RoundedCornerShape(20.dp))
                                .background(m3.primaryContainer),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(Icons.Rounded.Face, null, tint = m3.onPrimaryContainer, modifier = Modifier.size(34.dp))
                        }
                        Spacer(Modifier.height(14.dp))
                        Text(stringResource(R.string.app_name), fontSize = 22.sp, fontWeight = FontWeight.Bold, color = m3.text)
                        Spacer(Modifier.height(4.dp))
                        Text(
                            email.ifBlank { stringResource(R.string.quick_unlock_ready) },
                            fontSize = 12.5.sp,
                            color = m3.textMuted,
                        )
                        Spacer(Modifier.height(22.dp))
                        Button(
                            onClick = {
                                if (!requireBiometricOnOpen) {
                                    triggerHardwareUnlock()
                                } else {
                                    val hwGated = AndroidSecurity.isKeyRingHardwareAuthGated(activity)
                                    AndroidSecurity.authenticateBiometric(
                                        activity = activity,
                                        title = if (hwGated) activity.getString(R.string.quick_unlock_prompt_title_hw) else activity.getString(R.string.quick_unlock_prompt_title_bio),
                                        subtitle = activity.getString(R.string.quick_unlock_prompt_subtitle),
                                        requireHardwareStrong = hwGated,
                                        onSuccess = { triggerHardwareUnlock() },
                                        onError = { err -> toastMsg = activity.getString(R.string.auth_err_verify_failed, err) },
                                    )
                                }
                            },
                            shape = RoundedCornerShape(999.dp),
                            modifier = Modifier.fillMaxWidth().height(50.dp),
                        ) {
                            Icon(Icons.Rounded.Face, null, modifier = Modifier.size(20.dp))
                            Spacer(Modifier.width(8.dp))
                            Text(
                                if (requireBiometricOnOpen) stringResource(R.string.quick_unlock_btn_bio) else stringResource(R.string.quick_unlock_btn_direct),
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                        Spacer(Modifier.height(10.dp))
                        TextButton(onClick = { usePasswordFallback = true }) {
                            Text(stringResource(R.string.quick_unlock_switch_account), color = m3.textMuted, fontSize = 12.5.sp)
                        }
                    }
                }
            }
            return
        }

        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(m3.surface)
                .statusBarsPadding()
                .navigationBarsPadding()
                .padding(20.dp),
            contentAlignment = Alignment.Center,
        ) {
            ShakeErrorContainer(
                shakeTrigger = authShakeCounter,
                modifier = Modifier.fillMaxWidth(),
            ) {
            Surface(
                shape = RoundedCornerShape(28.dp),
                color = m3.surfaceLow,
                border = BorderStroke(1.dp, m3.outlineVariant),
                shadowElevation = 4.dp,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier
                        .verticalScroll(rememberScrollState())
                        .padding(24.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Box(
                        modifier = Modifier
                            .size(56.dp)
                            .clip(RoundedCornerShape(18.dp))
                            .background(m3.primaryContainer),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(Icons.Rounded.VerifiedUser, null, tint = m3.onPrimaryContainer, modifier = Modifier.size(30.dp))
                    }
                    Spacer(Modifier.height(12.dp))
                    Text(stringResource(R.string.app_name), fontSize = 23.sp, fontWeight = FontWeight.Bold, color = m3.text)
                    Text(stringResource(R.string.auth_subtitle), fontSize = 12.sp, color = m3.textMuted)

                    Spacer(Modifier.height(16.dp))
                    // M3 Segmented Pill Switch
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = m3.surfaceContainer,
                        border = BorderStroke(1.dp, m3.outlineVariant),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(Modifier.padding(3.dp)) {
                            listOf(
                                false to stringResource(R.string.auth_tab_signin),
                                true to stringResource(R.string.auth_tab_register),
                            ).forEach { (reg, lbl) ->
                                val active = isRegisterMode == reg
                                Box(
                                    modifier = Modifier
                                        .weight(1f)
                                        .clip(RoundedCornerShape(999.dp))
                                        .background(if (active) m3.secondaryContainer else Color.Transparent)
                                        .clickable {
                                            isRegisterMode = reg
                                            toastMsg = null
                                            if (reg && secretKey.isBlank()) secretKey = generateSecretKey()
                                        }
                                        .padding(vertical = 9.dp),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Text(
                                        lbl,
                                        fontSize = 13.sp,
                                        fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                                        color = if (active) m3.onSecondaryContainer else m3.textMuted,
                                    )
                                }
                            }
                        }
                    }

                    Spacer(Modifier.height(14.dp))
                    OutlinedTextField(
                        value = email,
                        onValueChange = { email = it },
                        label = { Text(stringResource(R.string.auth_email_label)) },
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(10.dp))
                    if (isRegisterMode) {
                        OutlinedTextField(
                            value = secretKey,
                            onValueChange = { secretKey = it },
                            label = { Text(stringResource(R.string.auth_secret_key_label)) },
                            singleLine = true,
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier.fillMaxWidth(),
                            trailingIcon = {
                                TextButton(onClick = { copyTracked("Secret Key", secretKey) }) {
                                    Text(stringResource(R.string.action_copy), fontSize = 12.sp)
                                }
                            },
                        )
                    } else {
                        OutlinedTextField(
                            value = secretKey,
                            onValueChange = { secretKey = it },
                            label = { Text("Secret Key") },
                            visualTransformation = PasswordVisualTransformation(),
                            singleLine = true,
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = masterPassword,
                        onValueChange = { masterPassword = it },
                        label = { Text(stringResource(R.string.auth_master_password_label)) },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(6.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.End,
                    ) {
                        TextButton(onClick = { showServerFieldOnAuth = !showServerFieldOnAuth }) {
                            Text(
                                if (showServerFieldOnAuth) stringResource(R.string.auth_server_toggle_hide) else stringResource(R.string.auth_server_toggle_show),
                                fontSize = 11.5.sp,
                                color = m3.primary,
                            )
                        }
                    }
                    if (showServerFieldOnAuth) {
                        OutlinedTextField(
                            value = serverUrl,
                            onValueChange = {
                                if (it.trim().trimEnd('/') != serverUrl.trim().trimEnd('/')) {
                                    lastPullSince = 0L
                                }
                                serverUrl = it
                                AndroidSecurity.saveServerUrl(activity, it)
                            },
                            label = { Text(stringResource(R.string.auth_server_label)) },
                            singleLine = true,
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Spacer(Modifier.height(6.dp))
                    }

                    if (toastMsg != null) {
                        Spacer(Modifier.height(10.dp))
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = m3.errorContainer,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                toastMsg!!,
                                color = m3.onErrorContainer,
                                fontSize = 12.sp,
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                            )
                        }
                    }

                    Spacer(Modifier.height(18.dp))
                    Button(
                        onClick = {
                            if (email.isBlank() || secretKey.isBlank() || masterPassword.length < 8) {
                                toastMsg = activity.getString(R.string.auth_validation_missing)
                                return@Button
                            }
                            busy = true
                            toastMsg = null
                            scope.launch {
                                try {
                                    val client = CloudflareSyncClient(serverUrl)
                                    if (isRegisterMode) {
                                        val res = withContext(Dispatchers.IO) {
                                            client.registerAndAuthenticate(email, masterPassword, secretKey)
                                        }
                                        saltB64 = res.saltB64
                                        wrappedVaultKey = res.wrappedVaultKey
                                        AndroidSecurity.saveEmail(activity, email)
                                        AndroidSecurity.saveSecretKeyHardware(activity, secretKey)
                                        if (persistentLogin) {
                                            AndroidSecurity.saveKeyRingHardware(activity, res.ring)
                                            hasSavedKeyRing = true
                                        }
                                        masterPassword = ""
                                        usePasswordFallback = false
                                        unlockWithKeyRing(res.ring, res.token, res.records)
                                        toastMsg = activity.getString(R.string.auth_register_success)
                                    } else {
                                        try {
                                            val res = withContext(Dispatchers.IO) {
                                                client.authenticateAndPull(email, masterPassword, secretKey)
                                            }
                                            saltB64 = res.saltB64
                                            wrappedVaultKey = res.wrappedVaultKey
                                            AndroidSecurity.saveEmail(activity, email)
                                            AndroidSecurity.saveSecretKeyHardware(activity, secretKey)
                                            if (persistentLogin) {
                                                AndroidSecurity.saveKeyRingHardware(activity, res.ring)
                                                hasSavedKeyRing = true
                                            }
                                            masterPassword = ""
                                            usePasswordFallback = false
                                            unlockWithKeyRing(res.ring, res.token, res.records)
                                        } catch (lockedErr: AccountLoginLockedException) {
                                            throw lockedErr
                                        } catch (revokedErr: SessionRevokedException) {
                                            throw revokedErr
                                        } catch (cloudErr: Exception) {
                                            // Offline Encrypted Cache Fallback (v2 VaultKey DEK)!
                                            val cache = AndroidSecurity.loadOfflineCache(activity)
                                            val cleanEmail = email.trim().lowercase()
                                            val isAuthRejection = cloudErr is SyncClientException && (
                                                cloudErr.code == SyncErrorCode.INVALID_CREDENTIALS ||
                                                    cloudErr.code == SyncErrorCode.ACCOUNT_NOT_FOUND ||
                                                    cloudErr.code == SyncErrorCode.ACCOUNT_LOGIN_LOCKED ||
                                                    cloudErr.code == SyncErrorCode.SESSION_REVOKED
                                                )
                                            if (cache != null &&
                                                cache.email == cleanEmail &&
                                                cache.saltB64.isNotBlank() &&
                                                cache.wrappedVaultKey != null &&
                                                cache.canaryEnvelope != null &&
                                                !isAuthRejection
                                            ) {
                                                val localRing = withContext(Dispatchers.IO) {
                                                    val mk = AegisCrypto.deriveMasterKeys(
                                                        masterPassword,
                                                        secretKey,
                                                        AegisCrypto.b64Decode(cache.saltB64)
                                                    )
                                                    try {
                                                        val vk = AegisCrypto.unwrapVaultKey(cache.wrappedVaultKey, mk.kek, cleanEmail)
                                                        try {
                                                            AegisCrypto.createVaultKeyRing(mk, vk)
                                                        } finally {
                                                            vk.fill(0)
                                                        }
                                                    } finally {
                                                        mk.wipe()
                                                    }
                                                }
                                                if (AegisCrypto.verifyCanary(cache.canaryEnvelope, localRing)) {
                                                    saltB64 = cache.saltB64
                                                    wrappedVaultKey = cache.wrappedVaultKey
                                                    AndroidSecurity.saveEmail(activity, email)
                                                    AndroidSecurity.saveSecretKeyHardware(activity, secretKey)
                                                    if (persistentLogin) {
                                                        AndroidSecurity.saveKeyRingHardware(activity, localRing)
                                                        hasSavedKeyRing = true
                                                    }
                                                    masterPassword = ""
                                                    usePasswordFallback = false
                                                    unlockWithKeyRing(localRing, null, null)
                                                    toastMsg = activity.getString(R.string.auth_offline_unlocked)
                                                } else {
                                                    localRing.wipe()
                                                    throw IllegalStateException(activity.getString(R.string.auth_offline_invalid_credentials))
                                                }
                                            } else {
                                                throw cloudErr
                                            }
                                        }
                                    }
                                } catch (e: Exception) {
                                    authShakeCounter++
                                    toastMsg = formatSyncError(activity, e)
                                } finally {
                                    busy = false
                                }
                            }
                        },
                        enabled = !busy,
                        shape = RoundedCornerShape(999.dp),
                        modifier = Modifier.fillMaxWidth().height(48.dp),
                    ) {
                        val txt = when {
                            busy && isRegisterMode -> stringResource(R.string.auth_btn_registering)
                            busy -> stringResource(R.string.auth_btn_unlocking)
                            isRegisterMode -> stringResource(R.string.auth_btn_register)
                            else -> stringResource(R.string.auth_btn_signin)
                        }
                        Text(txt, fontWeight = FontWeight.SemiBold)
                    }

                    if (!isRegisterMode && (email.isNotBlank() || secretKey.isNotBlank())) {
                        Spacer(Modifier.height(4.dp))
                        TextButton(onClick = {
                            AndroidSecurity.clearAccountData(activity)
                            lastPullSince = 0L
                            hasSavedKeyRing = false
                            email = ""
                            secretKey = ""
                            masterPassword = ""
                            toastMsg = activity.getString(R.string.auth_clear_local_toast)
                        }) {
                            Text(stringResource(R.string.auth_clear_local_btn), color = m3.error, fontSize = 12.sp)
                        }
                    }

                    Spacer(Modifier.height(12.dp))
                    // Material You Dynamic Seed Dots + Dark/Light switch
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            M3Seed.entries.forEach { s ->
                                Box(
                                    modifier = Modifier
                                        .size(22.dp)
                                        .clip(CircleShape)
                                        .background(s.swatch)
                                        .border(
                                            width = if (seed == s) 2.5.dp else 1.dp,
                                            color = if (seed == s) m3.text else m3.outlineVariant,
                                            shape = CircleShape,
                                        )
                                        .clickable { onThemeChange(s, darkMode) }
                                )
                            }
                        }
                        IconButton(onClick = { onThemeChange(seed, !darkMode) }) {
                            Icon(
                                if (darkMode) Icons.Rounded.LightMode else Icons.Rounded.DarkMode,
                                null,
                                tint = m3.text,
                            )
                        }
                    }
                }
            }
            }
        }
        return
    }

    // ===== COMPUTED METRICS =====
    val nowMs = remember(tickSec) { System.currentTimeMillis() }
    val liveApprovals = remember(pendingApprovals, nowMs) {
        pendingApprovals.filter { it.expiresAt > nowMs }
    }
    val activeServices = remember(services) { services.filter { it.trashedAt == null } }
    val trashedServices = remember(services) { services.filter { it.trashedAt != null } }
    val weakServices = remember(activeServices) {
        activeServices.filter { it.category == "login" && it.accounts.any { a -> a.hasPassword && a.strengthScore <= 1 } }
    }
    val no2faServices = remember(activeServices) {
        activeServices.filter { it.category == "login" && it.accounts.any { a -> a.hasPassword && !a.hasTotp } }
    }
    val healthScore = remember(activeServices, weakServices, no2faServices) {
        val total = activeServices.count { it.category == "login" }
        if (total == 0) 100 else (100 - weakServices.size * 12 - no2faServices.size * 3).coerceIn(0, 100)
    }

    // ===== MAIN UNLOCKED M3 COMPACT SCAFFOLD =====
    Scaffold(
        containerColor = m3.surface,
        floatingActionButton = {
            if (selectedTab == 0) {
                FloatingActionButton(
                    onClick = { editorTarget = AndroidEditorTarget.NewService },
                    containerColor = m3.primaryContainer,
                    contentColor = m3.onPrimaryContainer,
                    shape = RoundedCornerShape(18.dp),
                ) {
                    Icon(Icons.Rounded.Add, stringResource(R.string.action_add_item))
                }
            }
        },
        bottomBar = {
            NavigationBar(
                containerColor = m3.surfaceContainer,
                tonalElevation = 0.dp,
            ) {
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    icon = { Icon(Icons.Rounded.Key, null) },
                    label = { Text(stringResource(R.string.nav_vault), fontSize = 11.sp) },
                    colors = NavigationBarItemDefaults.colors(
                        indicatorColor = m3.secondaryContainer,
                        selectedIconColor = m3.onSecondaryContainer,
                        selectedTextColor = m3.text,
                        unselectedIconColor = m3.textMuted,
                        unselectedTextColor = m3.textMuted,
                    ),
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = {
                        BadgedBox(
                            badge = {
                                if (liveApprovals.isNotEmpty()) {
                                    Badge(containerColor = Color(0xFFE11D48), contentColor = Color.White) {
                                        Text("${liveApprovals.size}")
                                    }
                                }
                            }
                        ) {
                                Icon(Icons.Rounded.Face, null)
                            }
                        },
                        label = { Text(stringResource(R.string.nav_approve), fontSize = 11.sp) },
                    colors = NavigationBarItemDefaults.colors(
                        indicatorColor = m3.secondaryContainer,
                        selectedIconColor = m3.onSecondaryContainer,
                        selectedTextColor = m3.text,
                        unselectedIconColor = m3.textMuted,
                        unselectedTextColor = m3.textMuted,
                    ),
                )
                val recentAlertsCount = remember(securityEvents, tickSec) {
                    val cutoff = System.currentTimeMillis() - 86_400_000L
                    securityEvents.count {
                        it.createdAt >= cutoff && it.eventType in setOf("honey_tripwire", "duress_triggered", "runtime_tamper")
                    }
                }
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    icon = {
                        BadgedBox(
                            badge = {
                                val badgeN = weakServices.size + recentAlertsCount
                                if (badgeN > 0) {
                                    Badge(containerColor = Color(0xFFE11D48), contentColor = Color.White) {
                                        Text("$badgeN")
                                    }
                                }
                            }
                        ) {
                            Icon(Icons.Rounded.Shield, null)
                        }
                    },
                    label = { Text(stringResource(R.string.nav_security), fontSize = 11.sp) },
                    colors = NavigationBarItemDefaults.colors(
                        indicatorColor = m3.secondaryContainer,
                        selectedIconColor = m3.onSecondaryContainer,
                        selectedTextColor = m3.text,
                        unselectedIconColor = m3.textMuted,
                        unselectedTextColor = m3.textMuted,
                    ),
                )
                NavigationBarItem(
                    selected = selectedTab == 3,
                    onClick = { selectedTab = 3 },
                    icon = { Icon(Icons.Rounded.Tune, null) },
                    label = { Text(stringResource(R.string.nav_generator), fontSize = 11.sp) },
                    colors = NavigationBarItemDefaults.colors(
                        indicatorColor = m3.secondaryContainer,
                        selectedIconColor = m3.onSecondaryContainer,
                        selectedTextColor = m3.text,
                        unselectedIconColor = m3.textMuted,
                        unselectedTextColor = m3.textMuted,
                    ),
                )
                NavigationBarItem(
                    selected = selectedTab == 4,
                    onClick = { selectedTab = 4 },
                    icon = { Icon(Icons.Rounded.Settings, null) },
                    label = { Text(stringResource(R.string.nav_settings), fontSize = 11.sp) },
                    colors = NavigationBarItemDefaults.colors(
                        indicatorColor = m3.secondaryContainer,
                        selectedIconColor = m3.onSecondaryContainer,
                        selectedTextColor = m3.text,
                        unselectedIconColor = m3.textMuted,
                        unselectedTextColor = m3.textMuted,
                    ),
                )
            }
        },
    ) { padding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .statusBarsPadding(),
        ) {
            Column(modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp, vertical = 10.dp)) {
                // Offline Encrypted Cache Indicator Banner
                if (offlineMode) {
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = m3.secondaryContainer,
                        modifier = Modifier.align(Alignment.CenterHorizontally).padding(bottom = 8.dp),
                    ) {
                        Text(
                            stringResource(R.string.vault_offline_banner),
                            color = m3.onSecondaryContainer,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 4.dp),
                        )
                    }
                }

                // Animated Clipboard Progress Countdown Banner
                AnimatedVisibility(
                    visible = clipboardSeconds > 0,
                    enter = fadeIn(tween(180)) + slideInVertically { -it / 2 },
                    exit = fadeOut(tween(180)) + slideOutVertically { -it / 2 },
                ) {
                    ClipboardProgressBanner(
                        secondsRemaining = clipboardSeconds,
                        m3 = m3,
                        onClearNow = {
                            AndroidSecurity.clearClipboardNow(activity)
                            clipboardSeconds = 0
                            toastMsg = activity.getString(R.string.clipboard_cleared_toast)
                        },
                    )
                }

                AnimatedContent(
                    targetState = selectedTab,
                    transitionSpec = { fadeIn(tween(180)) togetherWith fadeOut(tween(140)) },
                    label = "tabTransition",
                ) { activeTab ->
                when (activeTab) {
                    // ===== TAB 0: M3 VAULT LIST =====
                    0 -> {
                        // Pill Search Bar + Sync Icon
                        Surface(
                            shape = RoundedCornerShape(999.dp),
                            color = m3.surfaceHigh,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 14.dp, vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Icon(Icons.Rounded.Search, null, tint = m3.textMuted, modifier = Modifier.size(20.dp))
                                Spacer(Modifier.width(8.dp))
                                TextField(
                                    value = searchQuery,
                                    onValueChange = { searchQuery = it },
                                    placeholder = { Text(stringResource(R.string.vault_search_placeholder), fontSize = 13.sp, color = m3.textMuted) },
                                    singleLine = true,
                                    colors = TextFieldDefaults.colors(
                                        focusedContainerColor = Color.Transparent,
                                        unfocusedContainerColor = Color.Transparent,
                                        focusedIndicatorColor = Color.Transparent,
                                        unfocusedIndicatorColor = Color.Transparent,
                                    ),
                                    modifier = Modifier.weight(1f),
                                )
                                IconButton(
                                    onClick = {
                                        val r = ring ?: return@IconButton
                                        scope.launch {
                                            try {
                                                lastPullSince = 0L
                                                val recs = withValidToken(r) { client, t ->
                                                    client.pullAllRecords(t, 0L)
                                                }
                                                offlineMode = false
                                                lastSyncAtMs = System.currentTimeMillis()
                                                val currentLocal = cachedRecords
                                                val currentServices = services
                                                val (merged, parsed, nextCursor) = withContext(Dispatchers.Default) {
                                                    val mr = mergeAuthenticatedRecords(currentLocal, recs, r)
                                                    val p = patchSummaries(currentServices, mr.records, mr.changedItemIds, r)
                                                    val cursor = mr.maxAcceptedUpdatedAt
                                                    if (mr.hasChanges || cursor > 0L) {
                                                        AndroidSecurity.saveOfflineCache(activity, email, saltB64, wrappedVaultKey, AegisCrypto.createCanary(r), mr.records, cursor)
                                                    }
                                                    Triple(mr.records, p, cursor)
                                                }
                                                lastPullSince = nextCursor
                                                cachedRecords = merged
                                                services = parsed
                                                toastMsg = activity.getString(R.string.vault_sync_success, parsed.size)
                                            } catch (e: Exception) {
                                                offlineMode = true
                                                toastMsg = activity.getString(R.string.vault_sync_failed_offline, formatSyncError(activity, e))
                                            }
                                        }
                                    },
                                ) {
                                    Icon(Icons.Rounded.Sync, stringResource(R.string.action_sync), tint = m3.primary)
                                }
                            }
                        }

                        Spacer(Modifier.height(10.dp))
                        // Horizontal Filter Chips
                        Row(
                            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            listOf(
                                "all" to stringResource(R.string.vault_cat_all),
                                "login" to stringResource(R.string.vault_cat_login),
                                "card" to stringResource(R.string.vault_cat_card),
                                "note" to stringResource(R.string.vault_cat_note),
                                "fav" to stringResource(R.string.vault_cat_fav),
                                "trash" to if (trashedServices.isNotEmpty()) {
                                    stringResource(R.string.vault_cat_trash_count, trashedServices.size)
                                } else {
                                    stringResource(R.string.vault_cat_trash)
                                },
                            ).forEach { (key, lbl) ->
                                val active = typeFilter == key
                                Surface(
                                    shape = RoundedCornerShape(10.dp),
                                    color = if (active) m3.secondaryContainer else Color.Transparent,
                                    border = if (active) null else BorderStroke(1.dp, m3.outlineVariant),
                                    modifier = Modifier.clickable { typeFilter = key },
                                ) {
                                    Text(
                                        lbl,
                                        fontSize = 12.sp,
                                        fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                                        color = if (active) m3.onSecondaryContainer else m3.textMuted,
                                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 6.dp),
                                    )
                                }
                            }
                        }

                        Spacer(Modifier.height(12.dp))
                        val sourceList = if (typeFilter == "trash") trashedServices else activeServices
                        val filtered = sourceList.filter { svc ->
                            val matchType = when (typeFilter) {
                                "login" -> svc.category == "login"
                                "card" -> svc.category == "card"
                                "note" -> svc.category == "note"
                                "fav" -> svc.favorite
                                else -> true
                            }
                            val q = searchQuery.trim().lowercase()
                            val matchQ = q.isEmpty() || svc.title.lowercase().contains(q) ||
                                svc.url.lowercase().contains(q) ||
                                svc.accounts.any { it.username.lowercase().contains(q) }
                            matchType && matchQ
                        }

                        if (filtered.isEmpty()) {
                            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                    Text(stringResource(R.string.vault_empty_title), fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = m3.textMuted)
                                    Spacer(Modifier.height(4.dp))
                                    Text(stringResource(R.string.vault_empty_hint), fontSize = 12.sp, color = m3.textMuted)
                                }
                            }
                        } else {
                            LazyColumn(
                                verticalArrangement = Arrangement.spacedBy(10.dp),
                                contentPadding = PaddingValues(bottom = 84.dp),
                            ) {
                                items(filtered, key = { it.id }) { svc ->
                                    val (badgeCol, glyph) = brandBadge(svc.title, svc.url, svc.category)
                                    val isWeak = svc.category == "login" && svc.accounts.any { it.hasPassword && it.strengthScore <= 1 }
                                    val sub = svc.accounts.joinToString(" · ") { it.username.ifBlank { it.label } }
                                    val typeTag = when (svc.category) {
                                        "card" -> stringResource(R.string.vault_badge_card)
                                        "note" -> stringResource(R.string.vault_badge_note)
                                        else -> if (svc.accounts.size > 1) {
                                            stringResource(R.string.vault_badge_accounts_count, svc.accounts.size)
                                        } else {
                                            stringResource(R.string.vault_badge_login)
                                        }
                                    }

                                    Surface(
                                        shape = RoundedCornerShape(20.dp),
                                        color = m3.surfaceLow,
                                        modifier = Modifier.fillMaxWidth().clickable { detailSheetId = svc.id },
                                    ) {
                                        Row(
                                            modifier = Modifier.padding(14.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                        ) {
                                            Box(
                                                modifier = Modifier
                                                    .size(42.dp)
                                                    .clip(RoundedCornerShape(14.dp))
                                                    .background(badgeCol),
                                                contentAlignment = Alignment.Center,
                                            ) {
                                                Text(glyph, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                                            }
                                            Spacer(Modifier.width(12.dp))
                                            Column(Modifier.weight(1f)) {
                                                Row(verticalAlignment = Alignment.CenterVertically) {
                                                    Text(
                                                        svc.title,
                                                        fontWeight = FontWeight.SemiBold,
                                                        fontSize = 14.sp,
                                                        color = m3.text,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis,
                                                    )
                                                    if (svc.favorite) {
                                                        Spacer(Modifier.width(4.dp))
                                                        Text("★", color = Color(0xFFF59E0B), fontSize = 13.sp)
                                                    }
                                                }
                                                Text(
                                                    sub.ifBlank { svc.url.ifBlank { stringResource(R.string.vault_item_encrypted_fallback) } },
                                                    fontSize = 12.sp,
                                                    color = m3.textMuted,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                )
                                            }
                                            if (isWeak) {
                                                Box(Modifier.size(8.dp).clip(CircleShape).background(Color(0xFFF59E0B)))
                                                Spacer(Modifier.width(8.dp))
                                            }
                                            Surface(shape = RoundedCornerShape(8.dp), color = m3.surfaceHigh) {
                                                Text(
                                                    typeTag,
                                                    fontSize = 10.sp,
                                                    fontWeight = FontWeight.SemiBold,
                                                    color = m3.textMuted,
                                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                                                )
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // ===== TAB 1: WINDOWS PC BIOMETRIC APPROVAL CENTER =====
                    1 -> {
                        Text(stringResource(R.string.approvals_title), fontSize = 24.sp, fontWeight = FontWeight.Bold, color = m3.text)
                        Text(stringResource(R.string.approvals_subtitle), fontSize = 12.sp, color = m3.textMuted)
                        Spacer(Modifier.height(14.dp))

                        if (liveApprovals.isEmpty()) {
                            Surface(
                                shape = RoundedCornerShape(24.dp),
                                color = m3.surfaceLow,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Column(
                                    modifier = Modifier.padding(32.dp),
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                ) {
                                    Box(
                                        modifier = Modifier.size(56.dp).clip(CircleShape).background(m3.primaryContainer),
                                        contentAlignment = Alignment.Center,
                                    ) {
                                        Icon(Icons.Rounded.VerifiedUser, null, tint = m3.onPrimaryContainer, modifier = Modifier.size(30.dp))
                                    }
                                    Spacer(Modifier.height(12.dp))
                                    Text(stringResource(R.string.approvals_empty_title), fontWeight = FontWeight.SemiBold, color = m3.text)
                                    Spacer(Modifier.height(4.dp))
                                    Text(stringResource(R.string.approvals_empty_hint), fontSize = 12.sp, color = m3.textMuted)
                                }
                            }
                        } else {
                            LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                                items(liveApprovals, key = { it.requestId }) { req ->
                                    val remSec = ((req.expiresAt - nowMs) / 1000L).coerceAtLeast(0L)
                                    val progress = (remSec.toFloat() / 60f).coerceIn(0f, 1f)
                                    val resolvedTitle = when {
                                        req.isRemoteLogin -> stringResource(R.string.approval_remote_login_title)
                                        req.actionTitle.isNotBlank() -> req.actionTitle
                                        else -> stringResource(R.string.approval_default_title)
                                    }
                                    val resolvedDetail = when {
                                        req.isRemoteLogin -> stringResource(R.string.approval_remote_login_detail)
                                        else -> req.actionDetail
                                    }
                                    Surface(
                                        shape = RoundedCornerShape(24.dp),
                                        color = m3.surfaceLow,
                                        border = BorderStroke(1.dp, m3.primary),
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Column(Modifier.padding(18.dp)) {
                                            Row(verticalAlignment = Alignment.CenterVertically) {
                                                Icon(Icons.Rounded.LaptopWindows, null, tint = m3.primary)
                                                Spacer(Modifier.width(8.dp))
                                                Text(req.deviceName, fontWeight = FontWeight.Bold, fontSize = 15.sp, color = m3.text, modifier = Modifier.weight(1f))
                                                Surface(
                                                    shape = RoundedCornerShape(999.dp),
                                                    color = if (remSec <= 15L) m3.errorContainer else m3.primaryContainer,
                                                ) {
                                                    Text(
                                                        "${remSec}s",
                                                        fontSize = 11.5.sp,
                                                        fontWeight = FontWeight.Bold,
                                                        color = if (remSec <= 15L) m3.onErrorContainer else m3.onPrimaryContainer,
                                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 3.dp),
                                                    )
                                                }
                                            }
                                            Spacer(Modifier.height(8.dp))
                                            LinearProgressIndicator(
                                                progress = { progress },
                                                color = if (remSec <= 15L) m3.error else m3.primary,
                                                trackColor = m3.surfaceHigh,
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .height(4.dp)
                                                    .clip(RoundedCornerShape(999.dp)),
                                            )
                                            Spacer(Modifier.height(10.dp))
                                            if (req.isRemoteLogin) {
                                                Surface(
                                                    shape = RoundedCornerShape(8.dp),
                                                    color = m3.tertiaryContainer,
                                                    modifier = Modifier.padding(bottom = 6.dp),
                                                ) {
                                                    Text(
                                                        stringResource(R.string.approvals_remote_login_badge),
                                                        fontSize = 11.sp,
                                                        fontWeight = FontWeight.Bold,
                                                        color = m3.onTertiaryContainer,
                                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                                                    )
                                                }
                                            }
                                            Text(resolvedTitle, fontWeight = FontWeight.Bold, fontSize = 16.sp, color = m3.text)
                                            if (resolvedDetail.isNotBlank()) {
                                                Spacer(Modifier.height(4.dp))
                                                Text(resolvedDetail, fontSize = 12.sp, color = m3.textMuted)
                                            }
                                            Spacer(Modifier.height(16.dp))
                                            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                                Button(
                                                    onClick = {
                                                        val r = ring ?: return@Button
                                                        scope.launch {
                                                            try {
                                                                withValidToken(r) { client, t ->
                                                                    client.respondApproval(t, r, req, false)
                                                                }
                                                                pendingApprovals = pendingApprovals.filterNot { it.requestId == req.requestId }
                                                                toastMsg = activity.getString(R.string.approvals_rejected_toast)
                                                            } catch (e: Exception) {
                                                                toastMsg = formatSyncError(activity, e)
                                                            }
                                                        }
                                                    },
                                                    colors = ButtonDefaults.buttonColors(containerColor = m3.errorContainer, contentColor = m3.onErrorContainer),
                                                    shape = RoundedCornerShape(999.dp),
                                                    modifier = Modifier.weight(1f),
                                                ) {
                                                    Text(stringResource(R.string.action_reject), fontWeight = FontWeight.SemiBold)
                                                }
                                                Button(
                                                    onClick = {
                                                        val r = ring ?: return@Button
                                                        AndroidSecurity.authenticateBiometric(
                                                            activity = activity,
                                                            title = if (req.isRemoteLogin) activity.getString(R.string.approvals_prompt_remote_login) else activity.getString(R.string.approvals_prompt_action),
                                                            subtitle = resolvedTitle,
                                                            onSuccess = {
                                                                scope.launch {
                                                                    try {
                                                                        withValidToken(r) { client, t ->
                                                                            client.respondApproval(t, r, req, true)
                                                                        }
                                                                        pendingApprovals = pendingApprovals.filterNot { it.requestId == req.requestId }
                                                                        toastMsg = if (req.isRemoteLogin) {
                                                                            activity.getString(R.string.approvals_approved_remote_toast)
                                                                        } else {
                                                                            activity.getString(R.string.approvals_approved_action_toast)
                                                                        }
                                                                    } catch (e: Exception) {
                                                                        toastMsg = formatSyncError(activity, e)
                                                                    }
                                                                }
                                                            },
                                                            onError = { err -> toastMsg = activity.getString(R.string.auth_err_verify_failed, err) },
                                                        )
                                                    },
                                                    shape = RoundedCornerShape(999.dp),
                                                    modifier = Modifier.weight(1.5f),
                                                ) {
                                                    Icon(Icons.Rounded.Face, null, modifier = Modifier.size(18.dp))
                                                    Spacer(Modifier.width(6.dp))
                                                    Text(if (req.isRemoteLogin) stringResource(R.string.approvals_btn_approve_login) else stringResource(R.string.approvals_btn_approve_action), fontWeight = FontWeight.SemiBold)
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // ===== TAB 2: ACTIVE DEFENSE RADAR & WATCHTOWER AUDIT =====
                    2 -> {
                        val risks = (weakServices + no2faServices).distinctBy { it.id }
                        LazyColumn(
                            verticalArrangement = Arrangement.spacedBy(12.dp),
                            contentPadding = PaddingValues(bottom = 84.dp),
                        ) {
                            item {
                                Text(stringResource(R.string.security_title), fontSize = 24.sp, fontWeight = FontWeight.Bold, color = m3.text)
                            }
                            // 1. Health Score Card
                            item {
                                Surface(
                                    shape = RoundedCornerShape(24.dp),
                                    color = m3.primaryContainer,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Column(Modifier.padding(20.dp)) {
                                        Text(stringResource(R.string.security_health_score), fontSize = 12.sp, color = m3.onPrimaryContainer.copy(alpha = 0.8f))
                                        Row(verticalAlignment = Alignment.Bottom) {
                                            Text("$healthScore", fontSize = 36.sp, fontWeight = FontWeight.Bold, color = m3.onPrimaryContainer)
                                            Text(" / 100", fontSize = 15.sp, color = m3.onPrimaryContainer.copy(alpha = 0.7f), modifier = Modifier.padding(bottom = 6.dp))
                                        }
                                        Spacer(Modifier.height(4.dp))
                                        Text(
                                            stringResource(R.string.security_health_summary, weakServices.size, no2faServices.size, activeServices.size),
                                            fontSize = 12.sp,
                                            color = m3.onPrimaryContainer,
                                        )
                                    }
                                }
                            }
                            // 2. Remote Kill-Switch Card
                            item {
                                Surface(
                                    shape = RoundedCornerShape(24.dp),
                                    color = m3.errorContainer.copy(alpha = 0.72f),
                                    border = BorderStroke(1.dp, m3.error.copy(alpha = 0.45f)),
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Column(Modifier.padding(18.dp)) {
                                        Row(verticalAlignment = Alignment.CenterVertically) {
                                            Icon(Icons.Rounded.GppBad, null, tint = m3.onErrorContainer, modifier = Modifier.size(22.dp))
                                            Spacer(Modifier.width(8.dp))
                                            Text(stringResource(R.string.security_revoke_title), fontWeight = FontWeight.Bold, fontSize = 15.sp, color = m3.onErrorContainer, modifier = Modifier.weight(1f))
                                            Surface(shape = RoundedCornerShape(999.dp), color = m3.error) {
                                                Text(
                                                    stringResource(R.string.security_session_version, sessionVersion),
                                                    fontSize = 11.sp,
                                                    fontWeight = FontWeight.Bold,
                                                    color = Color.White,
                                                    modifier = Modifier.padding(horizontal = 9.dp, vertical = 2.dp),
                                                )
                                            }
                                        }
                                        Spacer(Modifier.height(6.dp))
                                        Text(
                                            stringResource(R.string.security_revoke_desc),
                                            fontSize = 12.sp,
                                            color = m3.onErrorContainer.copy(alpha = 0.9f),
                                        )
                                        Spacer(Modifier.height(12.dp))
                                        Button(
                                            onClick = {
                                                val r = ring ?: return@Button
                                                if (revokingAll) return@Button
                                                AndroidSecurity.authenticateBiometric(
                                                    activity = activity,
                                                    title = activity.getString(R.string.security_revoke_prompt_title),
                                                    subtitle = activity.getString(R.string.security_revoke_prompt_subtitle),
                                                    onSuccess = {
                                                        revokingAll = true
                                                        scope.launch {
                                                            try {
                                                                val dev = "Android (${android.os.Build.MODEL})"
                                                                val (nextSv, freshTok) = withValidToken(r) { client, t ->
                                                                    client.revokeAllOtherSessions(t, dev)
                                                                }
                                                                token = freshTok
                                                                sessionVersion = nextSv
                                                                loginLocked = true
                                                                try {
                                                                    val secResp = withContext(Dispatchers.IO) {
                                                                        CloudflareSyncClient(serverUrl).fetchSecurityEvents(freshTok)
                                                                    }
                                                                    securityEvents = secResp.events
                                                                    loginLocked = secResp.loginLocked
                                                                } catch (_: Exception) {}
                                                                toastMsg = activity.getString(R.string.security_revoke_success, nextSv)
                                                            } catch (e: Exception) {
                                                                toastMsg = activity.getString(R.string.security_revoke_failed, formatSyncError(activity, e))
                                                            } finally {
                                                                revokingAll = false
                                                            }
                                                        }
                                                    },
                                                    onError = { err -> toastMsg = activity.getString(R.string.auth_err_verify_failed, err) },
                                                )
                                            },
                                            enabled = !revokingAll,
                                            colors = ButtonDefaults.buttonColors(containerColor = m3.error, contentColor = Color.White),
                                            shape = RoundedCornerShape(999.dp),
                                            modifier = Modifier.fillMaxWidth().height(44.dp),
                                        ) {
                                            Icon(Icons.Rounded.PowerSettingsNew, null, modifier = Modifier.size(18.dp))
                                            Spacer(Modifier.width(6.dp))
                                            Text(if (revokingAll) stringResource(R.string.security_revoke_btn_busy) else stringResource(R.string.security_revoke_btn), fontWeight = FontWeight.Bold, fontSize = 13.sp)
                                        }
                                        if (loginLocked) {
                                            Spacer(Modifier.height(10.dp))
                                            OutlinedButton(
                                                onClick = {
                                                    val r = ring ?: return@OutlinedButton
                                                    if (unlockingLogin) return@OutlinedButton
                                                    AndroidSecurity.authenticateBiometric(
                                                        activity = activity,
                                                        title = activity.getString(R.string.security_unlock_prompt_title),
                                                        subtitle = activity.getString(R.string.security_unlock_prompt_subtitle),
                                                        onSuccess = {
                                                            unlockingLogin = true
                                                            scope.launch {
                                                                try {
                                                                    val dev = "Android (${android.os.Build.MODEL})"
                                                                    withValidToken(r) { client, t ->
                                                                        client.unlockAccountLogin(t, dev)
                                                                    }
                                                                    loginLocked = false
                                                                    try {
                                                                        val curTok = token
                                                                        if (curTok != null) {
                                                                            val secResp = withContext(Dispatchers.IO) {
                                                                                CloudflareSyncClient(serverUrl).fetchSecurityEvents(curTok)
                                                                            }
                                                                            securityEvents = secResp.events
                                                                            loginLocked = secResp.loginLocked
                                                                        }
                                                                    } catch (_: Exception) {}
                                                                    toastMsg = activity.getString(R.string.security_unlock_success)
                                                                } catch (e: Exception) {
                                                                    toastMsg = activity.getString(R.string.security_unlock_failed, formatSyncError(activity, e))
                                                                } finally {
                                                                    unlockingLogin = false
                                                                }
                                                            }
                                                        },
                                                        onError = { err -> toastMsg = activity.getString(R.string.auth_err_verify_failed, err) },
                                                    )
                                                },
                                                enabled = !unlockingLogin,
                                                shape = RoundedCornerShape(999.dp),
                                                modifier = Modifier.fillMaxWidth().height(42.dp),
                                            ) {
                                                Icon(Icons.Rounded.LockOpen, null, modifier = Modifier.size(18.dp))
                                                Spacer(Modifier.width(6.dp))
                                                Text(
                                                    if (unlockingLogin) stringResource(R.string.security_unlock_btn_busy) else stringResource(R.string.security_unlock_btn),
                                                    fontWeight = FontWeight.SemiBold,
                                                    fontSize = 12.5.sp,
                                                )
                                            }
                                        }
                                    }
                                }
                            }
                            // 3. Real-time Security Event Radar
                            item {
                                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(top = 4.dp)) {
                                    Text(stringResource(R.string.security_events_title), fontWeight = FontWeight.Bold, fontSize = 15.sp, color = m3.text, modifier = Modifier.weight(1f))
                                    Text(stringResource(R.string.security_events_subtitle), fontSize = 11.sp, color = m3.textMuted)
                                }
                            }
                            if (securityEvents.isEmpty()) {
                                item {
                                    Surface(shape = RoundedCornerShape(20.dp), color = m3.surfaceLow, modifier = Modifier.fillMaxWidth()) {
                                        Text(
                                            stringResource(R.string.security_events_empty),
                                            fontSize = 12.sp,
                                            color = m3.textMuted,
                                            modifier = Modifier.padding(16.dp),
                                        )
                                    }
                                }
                            } else {
                                items(securityEvents.take(15), key = { it.id }) { ev ->
                                    val (tagLabel, isCritical, isWarn) = when (ev.eventType) {
                                        "honey_tripwire" -> Triple(stringResource(R.string.event_honey_tripwire), true, false)
                                        "duress_triggered" -> Triple(stringResource(R.string.event_duress_triggered), true, false)
                                        "runtime_tamper" -> Triple(stringResource(R.string.event_runtime_tamper), true, false)
                                        "login_fail" -> Triple(stringResource(R.string.event_login_fail), false, true)
                                        "remote_revoke" -> Triple(stringResource(R.string.event_remote_revoke), false, true)
                                        "login_unlocked" -> Triple(stringResource(R.string.event_login_unlocked), false, false)
                                        "rekey_unlock" -> Triple(stringResource(R.string.event_rekey_unlock), false, false)
                                        else -> Triple(stringResource(R.string.event_login_ok), false, false)
                                    }
                                    val pillBg = when {
                                        isCritical -> m3.error
                                        isWarn -> m3.tertiaryContainer
                                        else -> m3.secondaryContainer
                                    }
                                    val pillFg = when {
                                        isCritical -> Color.White
                                        isWarn -> m3.onTertiaryContainer
                                        else -> m3.onSecondaryContainer
                                    }
                                    val geo = listOf(ev.ipCountry, ev.ipCity).filter { it.isNotBlank() && it != "Unknown" }.joinToString(" · ").ifBlank { stringResource(R.string.event_edge_node) }
                                    Surface(
                                        shape = RoundedCornerShape(18.dp),
                                        color = if (isCritical) m3.errorContainer.copy(alpha = 0.55f) else m3.surfaceLow,
                                        border = if (isCritical) BorderStroke(1.dp, m3.error) else null,
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Column(Modifier.padding(14.dp)) {
                                            Row(verticalAlignment = Alignment.CenterVertically) {
                                                Surface(shape = RoundedCornerShape(8.dp), color = pillBg) {
                                                    Text(
                                                        tagLabel,
                                                        fontSize = 10.5.sp,
                                                        fontWeight = FontWeight.Bold,
                                                        color = pillFg,
                                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                                                    )
                                                }
                                                Spacer(Modifier.width(8.dp))
                                                Text(
                                                    ev.deviceName.ifBlank { stringResource(R.string.device_unknown) },
                                                    fontSize = 12.sp,
                                                    fontWeight = FontWeight.SemiBold,
                                                    color = m3.text,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                    modifier = Modifier.weight(1f),
                                                )
                                                Text(relativeSyncLabel(activity, ev.createdAt), fontSize = 11.sp, color = m3.textMuted)
                                            }
                                            Spacer(Modifier.height(5.dp))
                                            Text(ev.detail, fontSize = 12.sp, color = m3.text)
                                            Text(stringResource(R.string.event_source_region, geo), fontSize = 11.sp, color = m3.textMuted)
                                        }
                                    }
                                }
                            }
                            // 4. Vault Password Risk List
                            item {
                                Text(stringResource(R.string.security_checkup_title), fontWeight = FontWeight.Bold, fontSize = 15.sp, color = m3.text, modifier = Modifier.padding(top = 6.dp))
                            }
                            if (risks.isEmpty()) {
                                item {
                                    Surface(shape = RoundedCornerShape(20.dp), color = m3.surfaceLow, modifier = Modifier.fillMaxWidth()) {
                                        Text(
                                            stringResource(R.string.security_checkup_healthy),
                                            color = m3.success,
                                            fontWeight = FontWeight.SemiBold,
                                            modifier = Modifier.padding(20.dp),
                                        )
                                    }
                                }
                            } else {
                                items(risks, key = { "risk-${it.id}" }) { svc ->
                                    val (col, glyph) = brandBadge(svc.title, svc.url, svc.category)
                                    val isWeak = weakServices.any { it.id == svc.id }
                                    Surface(shape = RoundedCornerShape(20.dp), color = m3.surfaceLow, modifier = Modifier.fillMaxWidth()) {
                                        Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                                            Box(
                                                Modifier.size(38.dp).clip(RoundedCornerShape(12.dp)).background(col),
                                                contentAlignment = Alignment.Center,
                                            ) {
                                                Text(glyph, color = Color.White, fontWeight = FontWeight.Bold)
                                            }
                                            Spacer(Modifier.width(12.dp))
                                            Column(Modifier.weight(1f)) {
                                                Text(svc.title, fontWeight = FontWeight.SemiBold, fontSize = 14.sp, color = m3.text)
                                                Text(
                                                    if (isWeak) stringResource(R.string.security_issue_weak) else stringResource(R.string.security_issue_no_2fa),
                                                    fontSize = 11.sp,
                                                    color = if (isWeak) m3.error else m3.textMuted,
                                                )
                                            }
                                            Button(
                                                onClick = { detailSheetId = svc.id },
                                                colors = ButtonDefaults.buttonColors(containerColor = m3.secondaryContainer, contentColor = m3.onSecondaryContainer),
                                                shape = RoundedCornerShape(999.dp),
                                                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 4.dp),
                                            ) {
                                                Text(stringResource(R.string.action_fix), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // ===== TAB 3: GENERATOR PRO =====
                    3 -> {
                        val regen = {
                            genPreview = if (genPassphraseMode) {
                                AegisCrypto.generatePassphrase(genWordCount, genCapitalize)
                            } else {
                                AegisCrypto.generatePassword(genLength, genUpper, genLower, genNum, genSym)
                            }
                        }
                        val (score, _, bits) = AegisCrypto.evaluateStrength(genPreview)
                        val lbl = localizedStrengthLabel(activity, score)
                        val crack = localizedCrackTimeLabel(activity, bits)

                        Column(modifier = Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                            Text(stringResource(R.string.gen_title), fontSize = 24.sp, fontWeight = FontWeight.Bold, color = m3.text)

                            // Mode Segmented Pill
                            Surface(
                                shape = RoundedCornerShape(999.dp),
                                color = m3.surfaceContainer,
                                border = BorderStroke(1.dp, m3.outlineVariant),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(Modifier.padding(3.dp)) {
                                    listOf(
                                        false to stringResource(R.string.gen_mode_random),
                                        true to stringResource(R.string.gen_mode_passphrase),
                                    ).forEach { (isPhrase, label) ->
                                        val active = genPassphraseMode == isPhrase
                                        Box(
                                            modifier = Modifier
                                                .weight(1f)
                                                .clip(RoundedCornerShape(999.dp))
                                                .background(if (active) m3.secondaryContainer else Color.Transparent)
                                                .clickable {
                                                    genPassphraseMode = isPhrase
                                                    regen()
                                                }
                                                .padding(vertical = 9.dp),
                                            contentAlignment = Alignment.Center,
                                        ) {
                                            Text(
                                                label,
                                                fontSize = 13.sp,
                                                fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                                                color = if (active) m3.onSecondaryContainer else m3.textMuted,
                                            )
                                        }
                                    }
                                }
                            }

                            // Output Card
                            Surface(shape = RoundedCornerShape(24.dp), color = m3.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                                    ColorCodedPasswordText(
                                        password = genPreview,
                                        m3 = m3,
                                        fontSize = 17.sp,
                                    )
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        OutlinedButton(
                                            onClick = { regen() },
                                            shape = RoundedCornerShape(999.dp),
                                            modifier = Modifier.weight(1f),
                                        ) {
                                            Icon(Icons.Rounded.Refresh, null, modifier = Modifier.size(16.dp))
                                            Spacer(Modifier.width(4.dp))
                                            Text(stringResource(R.string.action_refresh))
                                        }
                                        Button(
                                            onClick = { copyTracked(activity.getString(R.string.gen_copy_label), genPreview) },
                                            shape = RoundedCornerShape(999.dp),
                                            modifier = Modifier.weight(1.3f),
                                        ) {
                                            Icon(Icons.Rounded.ContentCopy, null, modifier = Modifier.size(16.dp))
                                            Spacer(Modifier.width(4.dp))
                                            Text(stringResource(R.string.gen_btn_copy))
                                        }
                                    }
                                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                        Text(stringResource(R.string.gen_entropy, bits, lbl), fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = m3.primary)
                                        Text(stringResource(R.string.gen_crack_time, crack), fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = m3.success)
                                    }
                                }
                            }

                            // Controls Card
                            Surface(shape = RoundedCornerShape(24.dp), color = m3.surfaceLow, modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    if (!genPassphraseMode) {
                                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                            Text(stringResource(R.string.gen_length), fontSize = 13.sp, fontWeight = FontWeight.Medium, color = m3.text)
                                            Text(stringResource(R.string.gen_length_value, genLength), fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, color = m3.primary)
                                        }
                                        Slider(
                                            value = genLength.toFloat(),
                                            onValueChange = { genLength = it.toInt(); regen() },
                                            valueRange = 10f..40f,
                                        )
                                        listOf(
                                            Triple(stringResource(R.string.gen_upper), genUpper) { v: Boolean -> genUpper = v; regen() },
                                            Triple(stringResource(R.string.gen_lower), genLower) { v: Boolean -> genLower = v; regen() },
                                            Triple(stringResource(R.string.gen_digits), genNum) { v: Boolean -> genNum = v; regen() },
                                            Triple(stringResource(R.string.gen_symbols), genSym) { v: Boolean -> genSym = v; regen() },
                                        ).forEach { (title, checked, onChange) ->
                                            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                                                Text(title, fontSize = 13.sp, color = m3.text)
                                                Switch(checked = checked, onCheckedChange = onChange)
                                            }
                                        }
                                    } else {
                                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                            Text(stringResource(R.string.gen_word_count), fontSize = 13.sp, fontWeight = FontWeight.Medium, color = m3.text)
                                            Text(stringResource(R.string.gen_word_count_value, genWordCount), fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, color = m3.primary)
                                        }
                                        Slider(
                                            value = genWordCount.toFloat(),
                                            onValueChange = { genWordCount = it.toInt(); regen() },
                                            valueRange = 3f..8f,
                                        )
                                        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                                            Text(stringResource(R.string.gen_capitalize), fontSize = 13.sp, color = m3.text)
                                            Switch(checked = genCapitalize, onCheckedChange = { genCapitalize = it; regen() })
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // ===== TAB 4: SETTINGS & SHIELD =====
                    4 -> {
                        var showSecurityDetails by remember { mutableStateOf(false) }
                        Column(modifier = Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            Text(stringResource(R.string.settings_title), fontSize = 24.sp, fontWeight = FontWeight.Bold, color = m3.text)

                            // Sync Health Status Dashboard (Feature F)
                            val syncAgeLbl = remember(tickSec, lastSyncAtMs) { relativeSyncLabel(activity, lastSyncAtMs) }
                            Surface(shape = RoundedCornerShape(22.dp), color = m3.surfaceLow, modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                                        Text(stringResource(R.string.settings_sync_panel_title), fontWeight = FontWeight.Bold, fontSize = 14.sp, color = m3.text)
                                        Surface(
                                            shape = RoundedCornerShape(999.dp),
                                            color = if (!offlineMode) m3.primaryContainer else m3.tertiaryContainer,
                                        ) {
                                            Text(
                                                if (!offlineMode) stringResource(R.string.settings_status_online) else stringResource(R.string.settings_status_offline),
                                                fontSize = 11.sp,
                                                fontWeight = FontWeight.Bold,
                                                color = if (!offlineMode) m3.onPrimaryContainer else m3.onTertiaryContainer,
                                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 3.dp),
                                            )
                                        }
                                    }
                                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                        Text(stringResource(R.string.settings_account_label), fontSize = 12.sp, color = m3.textMuted)
                                        Text(email.ifBlank { stringResource(R.string.settings_account_unbound) }, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = m3.text)
                                    }
                                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                        Text(stringResource(R.string.settings_cache_label), fontSize = 12.sp, color = m3.textMuted)
                                        Text(stringResource(R.string.settings_cache_value, activeServices.size, trashedServices.size), fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = m3.text)
                                    }
                                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                        Text(stringResource(R.string.settings_last_sync_label), fontSize = 12.sp, color = m3.textMuted)
                                        Text(syncAgeLbl, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = m3.primary)
                                    }
                                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                        Text(stringResource(R.string.settings_integrity_label), fontSize = 12.sp, color = m3.textMuted)
                                        Text(stringResource(R.string.settings_integrity_value), fontSize = 11.5.sp, fontWeight = FontWeight.Medium, color = m3.success)
                                    }
                                }
                            }

                            // Material You Theme Card
                            Surface(shape = RoundedCornerShape(22.dp), color = m3.surfaceLow, modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                                    Text(stringResource(R.string.settings_theme_title), fontWeight = FontWeight.Bold, fontSize = 14.sp, color = m3.text)
                                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                        M3Seed.entries.forEach { s ->
                                            val active = seed == s
                                            Column(
                                                horizontalAlignment = Alignment.CenterHorizontally,
                                                modifier = Modifier.clickable { onThemeChange(s, darkMode) },
                                            ) {
                                                Box(
                                                    modifier = Modifier
                                                        .size(34.dp)
                                                        .clip(CircleShape)
                                                        .background(s.swatch)
                                                        .border(if (active) 3.dp else 1.dp, if (active) m3.text else m3.outlineVariant, CircleShape),
                                                )
                                                Spacer(Modifier.height(4.dp))
                                                Text(stringResource(s.displayNameRes), fontSize = 11.sp, color = if (active) m3.primary else m3.textMuted)
                                            }
                                        }
                                    }
                                    HorizontalDivider(color = m3.outlineVariant.copy(alpha = 0.5f))
                                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                                        Text(stringResource(R.string.settings_dark_mode), fontSize = 13.5.sp, fontWeight = FontWeight.Medium, color = m3.text)
                                        Switch(checked = darkMode, onCheckedChange = { onThemeChange(seed, it) })
                                    }
                                }
                            }

                            // Persistent Login & Face Unlock Card
                            Surface(shape = RoundedCornerShape(22.dp), color = m3.surfaceLow, modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                                    Text(stringResource(R.string.settings_session_title), fontWeight = FontWeight.Bold, fontSize = 14.sp, color = m3.text)
                                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                                        Column(Modifier.weight(1f).padding(end = 10.dp)) {
                                            Text(stringResource(R.string.settings_stay_signed_in), fontSize = 13.5.sp, fontWeight = FontWeight.Medium, color = m3.text)
                                            Text(stringResource(R.string.settings_stay_signed_in_desc), fontSize = 11.sp, color = m3.textMuted)
                                        }
                                        Switch(
                                            checked = persistentLogin,
                                            onCheckedChange = { enabled ->
                                                persistentLogin = enabled
                                                AndroidSecurity.savePersistentLogin(activity, enabled)
                                                if (enabled) {
                                                    ring?.let {
                                                        AndroidSecurity.saveKeyRingHardware(activity, it)
                                                        hasSavedKeyRing = true
                                                    }
                                                    toastMsg = activity.getString(R.string.settings_stay_signed_in_on)
                                                } else {
                                                    AndroidSecurity.clearKeyRingHardware(activity)
                                                    hasSavedKeyRing = false
                                                    toastMsg = activity.getString(R.string.settings_stay_signed_in_off)
                                                }
                                            },
                                        )
                                    }
                                    if (persistentLogin) {
                                        HorizontalDivider(color = m3.outlineVariant.copy(alpha = 0.5f))
                                        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                                            Column(Modifier.weight(1f).padding(end = 10.dp)) {
                                                Text(stringResource(R.string.settings_require_bio), fontSize = 13.5.sp, fontWeight = FontWeight.Medium, color = m3.text)
                                                Text(stringResource(R.string.settings_require_bio_desc), fontSize = 11.sp, color = m3.textMuted)
                                            }
                                            Switch(
                                                checked = requireBiometricOnOpen,
                                                onCheckedChange = { enabled ->
                                                    val currentR = ring
                                                    if (enabled && currentR != null) {
                                                        AndroidSecurity.authenticateBiometric(
                                                            activity = activity,
                                                            title = activity.getString(R.string.settings_require_bio_prompt_title),
                                                            subtitle = activity.getString(R.string.settings_require_bio_prompt_subtitle),
                                                            requireHardwareStrong = true,
                                                            onSuccess = {
                                                                try {
                                                                    AndroidSecurity.saveKeyRingHardware(activity, currentR, requireHardwareAuth = true)
                                                                    requireBiometricOnOpen = true
                                                                    AndroidSecurity.saveRequireBiometricOnOpen(activity, true)
                                                                    hasSavedKeyRing = true
                                                                    toastMsg = activity.getString(R.string.settings_require_bio_on)
                                                                } catch (e: Exception) {
                                                                    toastMsg = activity.getString(R.string.settings_require_bio_failed, formatSyncError(activity, e))
                                                                }
                                                            },
                                                            onError = { err -> toastMsg = activity.getString(R.string.settings_require_bio_cancelled, err) },
                                                        )
                                                    } else {
                                                        requireBiometricOnOpen = false
                                                        AndroidSecurity.saveRequireBiometricOnOpen(activity, false)
                                                        currentR?.let {
                                                            AndroidSecurity.saveKeyRingHardware(activity, it, requireHardwareAuth = false)
                                                            hasSavedKeyRing = true
                                                        }
                                                        toastMsg = activity.getString(R.string.settings_require_bio_off)
                                                    }
                                                },
                                            )
                                        }
                                    }
                                }
                            }

                            // Custom Cloud Database / Sync Node URL Card
                            Surface(shape = RoundedCornerShape(22.dp), color = m3.surfaceLow, modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                    Text(stringResource(R.string.settings_server_title), fontWeight = FontWeight.Bold, fontSize = 14.sp, color = m3.text)
                                    Text(stringResource(R.string.settings_server_desc), fontSize = 11.5.sp, color = m3.textMuted)
                                    OutlinedTextField(
                                        value = serverUrl,
                                        onValueChange = { serverUrl = it },
                                        singleLine = true,
                                        shape = RoundedCornerShape(14.dp),
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        OutlinedButton(
                                            onClick = {
                                                serverUrl = AndroidSecurity.DEFAULT_SERVER_URL
                                                lastPullSince = 0L
                                                AndroidSecurity.saveServerUrl(activity, serverUrl)
                                                toastMsg = activity.getString(R.string.settings_server_reset_toast)
                                            },
                                            shape = RoundedCornerShape(999.dp),
                                            modifier = Modifier.weight(1f),
                                        ) {
                                            Text(stringResource(R.string.action_reset_default), fontSize = 12.sp)
                                        }
                                        Button(
                                            onClick = {
                                                lastPullSince = 0L
                                                AndroidSecurity.saveServerUrl(activity, serverUrl)
                                                val r = ring
                                                if (r != null) {
                                                    scope.launch {
                                                        try {
                                                            token = null
                                                            val recs = withValidToken(r) { client, t ->
                                                                client.pullAllRecords(t, 0L)
                                                            }
                                                            val mergeRes = SyncMergeEngine.mergeAuthenticatedRecordsWithCursor(emptyList(), recs, r)
                                                            lastPullSince = mergeRes.maxAcceptedUpdatedAt
                                                            cachedRecords = mergeRes.records
                                                            services = parseSummaries(mergeRes.records, r)
                                                            AndroidSecurity.saveOfflineCache(activity, email, saltB64, wrappedVaultKey, AegisCrypto.createCanary(r), mergeRes.records, lastPullSince)
                                                            toastMsg = activity.getString(R.string.settings_server_saved_synced, services.size)
                                                        } catch (e: Exception) {
                                                            toastMsg = activity.getString(R.string.settings_server_saved_sync_err, formatSyncError(activity, e))
                                                        }
                                                    }
                                                } else {
                                                    toastMsg = activity.getString(R.string.settings_server_saved)
                                                }
                                            },
                                            shape = RoundedCornerShape(999.dp),
                                            modifier = Modifier.weight(1.3f),
                                        ) {
                                            Text(stringResource(R.string.action_save_and_sync), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                        }
                                    }
                                }
                            }

                            // Active Protections Card (Plain Language)
                            Surface(shape = RoundedCornerShape(22.dp), color = m3.surfaceLow, modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Text(stringResource(R.string.settings_protection_title), fontWeight = FontWeight.Bold, fontSize = 14.sp, color = m3.text)
                                    listOf(
                                        stringResource(R.string.settings_prot_1),
                                        stringResource(R.string.settings_prot_2),
                                        stringResource(R.string.settings_prot_3),
                                        stringResource(R.string.settings_prot_4),
                                        stringResource(R.string.settings_prot_5),
                                        stringResource(R.string.settings_prot_6),
                                    ).forEach { line ->
                                        Row(verticalAlignment = Alignment.CenterVertically) {
                                            Icon(Icons.Rounded.CheckCircle, null, tint = m3.success, modifier = Modifier.size(16.dp))
                                            Spacer(Modifier.width(8.dp))
                                            Text(line, fontSize = 12.sp, color = m3.text)
                                        }
                                    }
                                    HorizontalDivider(
                                        color = m3.outlineVariant.copy(alpha = 0.5f),
                                        modifier = Modifier.padding(vertical = 4.dp),
                                    )
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clickable { showSecurityDetails = !showSecurityDetails },
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                    ) {
                                        Column(Modifier.weight(1f).padding(end = 8.dp)) {
                                            Text(stringResource(R.string.settings_sec_details_title), fontWeight = FontWeight.SemiBold, fontSize = 13.sp, color = m3.text)
                                            Text(stringResource(R.string.settings_sec_details_subtitle), fontSize = 11.sp, color = m3.textMuted)
                                        }
                                        Text(
                                            if (showSecurityDetails) stringResource(R.string.settings_sec_details_hide) else stringResource(R.string.settings_sec_details_show),
                                            fontSize = 12.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            color = m3.primary,
                                        )
                                    }
                                    AnimatedVisibility(visible = showSecurityDetails) {
                                        Surface(
                                            shape = RoundedCornerShape(14.dp),
                                            color = m3.surfaceContainer,
                                            modifier = Modifier.fillMaxWidth().padding(top = 4.dp),
                                        ) {
                                            Text(
                                                stringResource(R.string.settings_sec_details_body),
                                                fontSize = 11.5.sp,
                                                lineHeight = 18.sp,
                                                fontFamily = FontFamily.Monospace,
                                                color = m3.textMuted,
                                                modifier = Modifier.padding(12.dp),
                                            )
                                        }
                                    }
                                }
                            }

                            // Account Actions
                            OutlinedButton(
                                onClick = {
                                    ring?.wipe()
                                    ring = null
                                    token = null
                                    services = emptyList()
                                    onKeyRingChanged(null)
                                    toastMsg = activity.getString(R.string.settings_lock_toast)
                                },
                                shape = RoundedCornerShape(999.dp),
                                modifier = Modifier.fillMaxWidth().height(46.dp),
                            ) {
                                Text(stringResource(R.string.settings_lock_btn), fontWeight = FontWeight.SemiBold)
                            }
                            Button(
                                onClick = {
                                    ring?.wipe()
                                    ring = null
                                    token = null
                                    services = emptyList()
                                    pendingApprovals = emptyList()
                                    email = ""
                                    secretKey = ""
                                    masterPassword = ""
                                    AndroidSecurity.clearAccountData(activity)
                                    lastPullSince = 0L
                                    hasSavedKeyRing = false
                                    usePasswordFallback = true
                                    onKeyRingChanged(null)
                                    toastMsg = activity.getString(R.string.settings_logout_toast)
                                },
                                colors = ButtonDefaults.buttonColors(containerColor = m3.errorContainer, contentColor = m3.onErrorContainer),
                                shape = RoundedCornerShape(999.dp),
                                modifier = Modifier.fillMaxWidth().height(46.dp),
                            ) {
                                Text(stringResource(R.string.settings_logout_btn), fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                }
                }
            }

            // Large Type Password Dialog
            val ltPw = largeTypePassword
            if (ltPw != null) {
                LargeTypePasswordDialog(
                    password = ltPw,
                    m3 = m3,
                    onDismiss = { largeTypePassword = null },
                )
            }

            // Floating M3 Toast Snackbar
            if (toastMsg != null) {
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = Color(0xE81C1C1E),
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .padding(bottom = 16.dp, start = 20.dp, end = 20.dp),
                ) {
                    Text(
                        toastMsg!!,
                        color = Color.White,
                        fontSize = 12.sp,
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 9.dp),
                    )
                }
            }
        }
    }

    // ===== M3 DETAIL MODAL BOTTOM SHEET =====
    val activeDetailSvc = detailSheetId?.let { id -> services.firstOrNull { it.id == id } }
    if (activeDetailSvc != null && ring != null) {
        val currentRing = ring!!
        val decryptedObj = remember(activeDetailSvc.envelope) {
            try {
                JSONObject(AegisCrypto.decryptEnvelope(activeDetailSvc.envelope, currentRing))
            } catch (_: Exception) {
                null
            }
        }
        var selAccIdx by remember(activeDetailSvc.id) { mutableIntStateOf(0) }
        var showSecret by remember(activeDetailSvc.id) { mutableStateOf(false) }

        ModalBottomSheet(
            onDismissRequest = { detailSheetId = null },
            containerColor = m3.surfaceLow,
            shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
        ) {
            val (badgeCol, glyph) = brandBadge(activeDetailSvc.title, activeDetailSvc.url, activeDetailSvc.category)
            val accsArr = decryptedObj?.optJSONArray("accounts")
            val accObj = if (accsArr != null && accsArr.length() > 0) {
                accsArr.getJSONObject(selAccIdx.coerceIn(0, accsArr.length() - 1))
            } else null

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 32.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                // Header
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        Modifier.size(44.dp).clip(RoundedCornerShape(14.dp)).background(badgeCol),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(glyph, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 16.sp)
                    }
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(activeDetailSvc.title, fontWeight = FontWeight.Bold, fontSize = 17.sp, color = m3.text)
                        val safeUrl = remember(activeDetailSvc.url) { normalizeOpenUrl(activeDetailSvc.url) }
                        if (safeUrl != null) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.clickable {
                                    try {
                                        activity.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(safeUrl)))
                                    } catch (_: Exception) {
                                        toastMsg = activity.getString(R.string.detail_open_url_failed)
                                    }
                                },
                            ) {
                                Text(
                                    activeDetailSvc.url,
                                    fontSize = 12.sp,
                                    color = m3.primary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Spacer(Modifier.width(4.dp))
                                Icon(Icons.Rounded.OpenInNew, stringResource(R.string.action_open_url), tint = m3.primary, modifier = Modifier.size(13.dp))
                            }
                        } else {
                            Text(activeDetailSvc.url.ifBlank { stringResource(R.string.detail_encrypted_entry) }, fontSize = 12.sp, color = m3.textMuted)
                        }
                    }
                    IconButton(onClick = {
                        if (accObj != null) {
                            val accId = accObj.optString("id", "")
                            detailSheetId = null
                            editorTarget = AndroidEditorTarget.EditAccount(activeDetailSvc, accId)
                        }
                    }) {
                        Icon(Icons.Rounded.Edit, stringResource(R.string.action_edit), tint = m3.primary)
                    }
                    IconButton(onClick = {
                        val obj = decryptedObj ?: return@IconButton
                        val nextFav = !activeDetailSvc.favorite
                        val svcId = activeDetailSvc.id
                        val baseRev = activeDetailSvc.revision
                        val payloadStr = JSONObject(obj.toString()).apply {
                            put("favorite", nextFav)
                            put("updatedAt", System.currentTimeMillis())
                        }.toString()
                        val prevServices = services
                        // 0ms Optimistic UI update!
                        services = services.map { if (it.id == svcId) it.copy(favorite = nextFav) else it }
                        toastMsg = if (nextFav) activity.getString(R.string.detail_fav_added) else activity.getString(R.string.detail_fav_removed)
                        scope.launch {
                            try {
                                val currentCursor = lastPullSince
                                val recs = withValidToken(currentRing) { client, t ->
                                    val env = AegisCrypto.encryptEnvelope(payloadStr, svcId, currentRing)
                                    client.pushEnvelope(t, svcId, env, baseRev, false)
                                    client.pullAllRecords(t, currentCursor)
                                }
                                val currentLocal = cachedRecords
                                val currentServices = services
                                val (merged, parsed, nextCursor) = withContext(Dispatchers.Default) {
                                    val mr = mergeAuthenticatedRecords(currentLocal, recs, currentRing)
                                    val nextC = maxOf(currentCursor, mr.maxAcceptedUpdatedAt)
                                    val p = patchSummaries(currentServices, mr.records, mr.changedItemIds, currentRing)
                                    if (mr.hasChanges || nextC > currentCursor) {
                                        AndroidSecurity.saveOfflineCache(activity, email, saltB64, wrappedVaultKey, AegisCrypto.createCanary(currentRing), mr.records, nextC)
                                    }
                                    Triple(mr.records, p, nextC)
                                }
                                lastPullSince = nextCursor
                                cachedRecords = merged
                                services = parsed
                            } catch (e: Exception) {
                                services = prevServices
                                toastMsg = activity.getString(R.string.detail_sync_failed, formatSyncError(activity, e))
                            }
                        }
                    }) {
                        Icon(
                            if (activeDetailSvc.favorite) Icons.Rounded.Star else Icons.Rounded.StarOutline,
                            null,
                            tint = if (activeDetailSvc.favorite) Color(0xFFF59E0B) else m3.textMuted,
                        )
                    }
                    if (activeDetailSvc.trashedAt == null) {
                        IconButton(onClick = {
                            val obj = decryptedObj ?: return@IconButton
                            val now = System.currentTimeMillis()
                            val svcId = activeDetailSvc.id
                            val baseRev = activeDetailSvc.revision
                            val nextObj = JSONObject(obj.toString())
                            val arr = nextObj.optJSONArray("accounts")
                            val delId = accObj?.optString("id", "") ?: ""
                            val deletingSingleSub = arr != null && arr.length() > 1 && delId.isNotEmpty()
                            if (deletingSingleSub && arr != null) {
                                val keep = JSONArray()
                                for (i in 0 until arr.length()) {
                                    val a = arr.getJSONObject(i)
                                    if (a.optString("id", "") != delId) keep.put(a)
                                }
                                nextObj.put("accounts", keep)
                            } else {
                                nextObj.put("trashedAt", now)
                            }
                            nextObj.put("updatedAt", now)
                            val payloadStr = nextObj.toString()
                            val prevServices = services

                            // 0ms Optimistic UI update — closes sheet & hides deleted item INSTANTLY!
                            if (deletingSingleSub) {
                                selAccIdx = 0
                                services = services.map {
                                    if (it.id == svcId) it.copy(accounts = it.accounts.filterNot { a -> a.id == delId }) else it
                                }
                                toastMsg = activity.getString(R.string.detail_subaccount_deleted)
                            } else {
                                detailSheetId = null
                                services = services.map { if (it.id == svcId) it.copy(trashedAt = now) else it }
                                toastMsg = activity.getString(R.string.detail_moved_to_trash)
                            }

                            scope.launch {
                                try {
                                    val currentCursor = lastPullSince
                                    val recs = withValidToken(currentRing) { client, t ->
                                        val env = AegisCrypto.encryptEnvelope(payloadStr, svcId, currentRing)
                                        client.pushEnvelope(t, svcId, env, baseRev, false)
                                        client.pullAllRecords(t, currentCursor)
                                    }
                                    val currentLocal = cachedRecords
                                    val currentServices = services
                                    val (merged, parsed, nextCursor) = withContext(Dispatchers.Default) {
                                        val mr = mergeAuthenticatedRecords(currentLocal, recs, currentRing)
                                        val nextC = maxOf(currentCursor, mr.maxAcceptedUpdatedAt)
                                        val p = patchSummaries(currentServices, mr.records, mr.changedItemIds, currentRing)
                                        if (mr.hasChanges || nextC > currentCursor) {
                                            AndroidSecurity.saveOfflineCache(activity, email, saltB64, wrappedVaultKey, AegisCrypto.createCanary(currentRing), mr.records, nextC)
                                        }
                                        Triple(mr.records, p, nextC)
                                    }
                                    lastPullSince = nextCursor
                                    cachedRecords = merged
                                    services = parsed
                                } catch (e: Exception) {
                                    services = prevServices
                                    toastMsg = activity.getString(R.string.detail_delete_sync_failed, formatSyncError(activity, e))
                                }
                            }
                        }) {
                            Icon(Icons.Rounded.DeleteOutline, stringResource(R.string.action_delete), tint = m3.error)
                        }
                    }
                }

                // Trash Banner & Restore / Permanent Shred Controls
                if (activeDetailSvc.trashedAt != null) {
                    Surface(
                        shape = RoundedCornerShape(18.dp),
                        color = m3.errorContainer,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Text(
                                stringResource(R.string.detail_trash_notice),
                                fontSize = 12.sp,
                                color = m3.onErrorContainer,
                                fontWeight = FontWeight.Medium,
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                Button(
                                    onClick = {
                                        val obj = decryptedObj ?: return@Button
                                        val svcId = activeDetailSvc.id
                                        val baseRev = activeDetailSvc.revision
                                        val payloadStr = JSONObject(obj.toString()).apply {
                                            put("trashedAt", JSONObject.NULL)
                                            put("updatedAt", System.currentTimeMillis())
                                        }.toString()
                                        val prevServices = services
                                        // 0ms Optimistic UI update!
                                        detailSheetId = null
                                        services = services.map { if (it.id == svcId) it.copy(trashedAt = null) else it }
                                        toastMsg = activity.getString(R.string.detail_restored_toast)
                                        scope.launch {
                                            try {
                                                val currentCursor = lastPullSince
                                                val recs = withValidToken(currentRing) { client, t ->
                                                    val env = AegisCrypto.encryptEnvelope(payloadStr, svcId, currentRing)
                                                    client.pushEnvelope(t, svcId, env, baseRev, false)
                                                    client.pullAllRecords(t, currentCursor)
                                                }
                                                val currentLocal = cachedRecords
                                                val currentServices = services
                                                val (merged, parsed, nextCursor) = withContext(Dispatchers.Default) {
                                                    val mr = mergeAuthenticatedRecords(currentLocal, recs, currentRing)
                                                    val nextC = maxOf(currentCursor, mr.maxAcceptedUpdatedAt)
                                                    val p = patchSummaries(currentServices, mr.records, mr.changedItemIds, currentRing)
                                                    if (mr.hasChanges || nextC > currentCursor) {
                                                        AndroidSecurity.saveOfflineCache(activity, email, saltB64, wrappedVaultKey, AegisCrypto.createCanary(currentRing), mr.records, nextC)
                                                    }
                                                    Triple(mr.records, p, nextC)
                                                }
                                                lastPullSince = nextCursor
                                                cachedRecords = merged
                                                services = parsed
                                            } catch (e: Exception) {
                                                services = prevServices
                                                toastMsg = activity.getString(R.string.detail_restore_sync_failed, formatSyncError(activity, e))
                                            }
                                        }
                                    },
                                    shape = RoundedCornerShape(999.dp),
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Text(stringResource(R.string.detail_btn_restore), fontWeight = FontWeight.SemiBold)
                                }
                                Button(
                                    onClick = {
                                        val svcId = activeDetailSvc.id
                                        val baseRev = activeDetailSvc.revision
                                        val prevServices = services
                                        // 0ms Optimistic UI update!
                                        detailSheetId = null
                                        services = services.filterNot { it.id == svcId }
                                        toastMsg = activity.getString(R.string.detail_shredded_toast)
                                        scope.launch {
                                            try {
                                                val currentCursor = lastPullSince
                                                val recs = withValidToken(currentRing) { client, t ->
                                                    val shredPayload = """{"deleted":true,"shreddedAt":${System.currentTimeMillis()}}"""
                                                    val shredEnv = AegisCrypto.encryptEnvelope(shredPayload, svcId, currentRing)
                                                    client.pushEnvelope(t, svcId, shredEnv, baseRev, true)
                                                    client.pullAllRecords(t, currentCursor)
                                                }
                                                val currentLocal = cachedRecords
                                                val currentServices = services
                                                val (merged, parsed, nextCursor) = withContext(Dispatchers.Default) {
                                                    val mr = mergeAuthenticatedRecords(currentLocal, recs, currentRing)
                                                    val nextC = maxOf(currentCursor, mr.maxAcceptedUpdatedAt)
                                                    val p = patchSummaries(currentServices, mr.records, mr.changedItemIds, currentRing)
                                                    if (mr.hasChanges || nextC > currentCursor) {
                                                        AndroidSecurity.saveOfflineCache(activity, email, saltB64, wrappedVaultKey, AegisCrypto.createCanary(currentRing), mr.records, nextC)
                                                    }
                                                    Triple(mr.records, p, nextC)
                                                }
                                                lastPullSince = nextCursor
                                                cachedRecords = merged
                                                services = parsed
                                            } catch (e: Exception) {
                                                services = prevServices
                                                toastMsg = activity.getString(R.string.detail_shred_sync_failed, formatSyncError(activity, e))
                                            }
                                        }
                                    },
                                    colors = ButtonDefaults.buttonColors(containerColor = m3.error, contentColor = Color.White),
                                    shape = RoundedCornerShape(999.dp),
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Text(stringResource(R.string.detail_btn_shred), fontWeight = FontWeight.SemiBold)
                                }
                            }
                        }
                    }
                }

                // Multi-account switcher pills + "+ 追加子账号" button!
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    if (accsArr != null) {
                        for (i in 0 until accsArr.length()) {
                            val accItem = accsArr.getJSONObject(i)
                            val lbl = accItem.optString("label", "")
                                .ifBlank { accItem.optString("username", "") }
                                .ifBlank { "#${i + 1}" }
                            val sel = selAccIdx == i
                            Surface(
                                shape = RoundedCornerShape(999.dp),
                                color = if (sel) m3.secondaryContainer else m3.surfaceLowest,
                                modifier = Modifier.clickable { selAccIdx = i; showSecret = false },
                            ) {
                                Text(
                                    lbl,
                                    fontSize = 12.sp,
                                    fontWeight = if (sel) FontWeight.SemiBold else FontWeight.Normal,
                                    color = if (sel) m3.onSecondaryContainer else m3.textMuted,
                                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                                )
                            }
                        }
                    }
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = m3.primaryContainer,
                        modifier = Modifier.clickable {
                            detailSheetId = null
                            editorTarget = AndroidEditorTarget.AppendAccount(activeDetailSvc)
                        },
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Icon(Icons.Rounded.Add, null, tint = m3.onPrimaryContainer, modifier = Modifier.size(14.dp))
                            Spacer(Modifier.width(3.dp))
                            Text(stringResource(R.string.detail_btn_append_account), fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = m3.onPrimaryContainer)
                        }
                    }
                }

                // Fields Card
                if (accObj != null) {
                    val uname = accObj.optString("username", "")
                    val pw = accObj.optString("password", "")
                    val totpSec = accObj.optString("totpSecret", "")
                    val notes = accObj.optString("notes", "")
                    val (pwScore, _, _) = AegisCrypto.evaluateStrength(pw)
                    val strLbl = localizedStrengthLabel(activity, pwScore)

                    Surface(shape = RoundedCornerShape(20.dp), color = m3.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            val isCard = activeDetailSvc.category == "card"
                            val isNote = activeDetailSvc.category == "note"
                            if (uname.isNotBlank()) {
                                val displayUname = if (isCard) formatCardNumber(uname) else uname
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Column(Modifier.weight(1f)) {
                                        Text(
                                            if (isCard) stringResource(R.string.detail_card_number_label) else stringResource(R.string.detail_username_label),
                                            fontSize = 11.sp,
                                            color = m3.textMuted,
                                        )
                                        Text(
                                            displayUname,
                                            fontSize = if (isCard) 15.sp else 14.sp,
                                            fontFamily = if (isCard) FontFamily.Monospace else FontFamily.Default,
                                            fontWeight = FontWeight.Medium,
                                            color = m3.text,
                                        )
                                    }
                                    Surface(
                                        shape = RoundedCornerShape(999.dp),
                                        color = m3.surfaceLowest,
                                        modifier = Modifier.clickable {
                                            if (isCard) {
                                                copyTracked(activity.getString(R.string.detail_copy_card_number), uname.filter { !it.isWhitespace() && it != '-' })
                                            } else {
                                                copyTracked(activity.getString(R.string.detail_copy_username), uname)
                                            }
                                        },
                                    ) {
                                        Text(stringResource(R.string.action_copy), fontSize = 12.sp, color = m3.text, modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp))
                                    }
                                }
                            }
                            if (pw.isNotBlank()) {
                                HorizontalDivider(color = m3.outlineVariant.copy(alpha = 0.5f))
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Column(Modifier.weight(1f)) {
                                        Text(
                                            if (isCard) stringResource(R.string.detail_card_cvv_label) else stringResource(R.string.detail_password_strength_label, strLbl),
                                            fontSize = 11.sp,
                                            color = m3.textMuted,
                                        )
                                        if (showSecret) {
                                            ColorCodedPasswordText(password = pw, m3 = m3, fontSize = 14.5.sp)
                                        } else {
                                            Text(
                                                "••••••••••••••",
                                                fontFamily = FontFamily.Monospace,
                                                fontSize = 14.5.sp,
                                                color = m3.text,
                                            )
                                        }
                                    }
                                    IconButton(onClick = { showSecret = !showSecret }) {
                                        Icon(if (showSecret) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility, null, tint = m3.textMuted)
                                    }
                                    IconButton(onClick = { largeTypePassword = pw }) {
                                        Icon(Icons.Rounded.ZoomIn, stringResource(R.string.action_large_type), tint = m3.primary)
                                    }
                                    Button(
                                        onClick = { copyTracked(activity.getString(R.string.detail_copy_password), pw) },
                                        shape = RoundedCornerShape(999.dp),
                                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp),
                                    ) {
                                        Text(stringResource(R.string.action_copy), fontSize = 12.sp)
                                    }
                                }
                            }
                            if (totpSec.isNotBlank()) {
                                HorizontalDivider(color = m3.outlineVariant.copy(alpha = 0.5f))
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    TotpCountdownRing(
                                        secretBase32 = totpSec,
                                        m3 = m3,
                                        modifier = Modifier.weight(1f),
                                    )
                                    Surface(
                                        shape = RoundedCornerShape(999.dp),
                                        color = m3.surfaceLowest,
                                        modifier = Modifier.clickable {
                                            val (curCode, _) = AegisCrypto.generateTotp(totpSec)
                                            copyTracked(activity.getString(R.string.detail_copy_totp), curCode.replace(" ", ""))
                                        },
                                    ) {
                                        Text(stringResource(R.string.action_copy), fontSize = 12.sp, color = m3.text, modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp))
                                    }
                                }
                            }
                            val cfArr = accObj.optJSONArray("customFields")
                            if (cfArr != null && cfArr.length() > 0) {
                                for (i in 0 until cfArr.length()) {
                                    val cf = cfArr.getJSONObject(i)
                                    val fk = cf.optString("key", "")
                                    val fv = cf.optString("value", "")
                                    if (fk.isNotBlank() || fv.isNotBlank()) {
                                        HorizontalDivider(color = m3.outlineVariant.copy(alpha = 0.5f))
                                        Row(verticalAlignment = Alignment.CenterVertically) {
                                            Column(Modifier.weight(1f)) {
                                                Text(fk.ifBlank { stringResource(R.string.detail_custom_field_fallback) }, fontSize = 11.sp, color = m3.textMuted)
                                                Text(fv, fontFamily = FontFamily.Monospace, fontSize = 13.sp, color = m3.text)
                                            }
                                            Surface(
                                                shape = RoundedCornerShape(999.dp),
                                                color = m3.surfaceLowest,
                                                modifier = Modifier.clickable { copyTracked(fk.ifBlank { activity.getString(R.string.detail_custom_value_fallback) }, fv) },
                                            ) {
                                                Text(stringResource(R.string.action_copy), fontSize = 12.sp, color = m3.text, modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp))
                                            }
                                        }
                                    }
                                }
                            }
                            if (notes.isNotBlank()) {
                                HorizontalDivider(color = m3.outlineVariant.copy(alpha = 0.5f))
                                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                    ) {
                                        Text(if (isNote) stringResource(R.string.detail_note_body_label) else stringResource(R.string.detail_notes_label), fontSize = 11.sp, color = m3.textMuted)
                                        Surface(
                                            shape = RoundedCornerShape(999.dp),
                                            color = m3.surfaceLowest,
                                            modifier = Modifier.clickable { copyTracked(activity.getString(R.string.detail_copy_notes), notes) },
                                        ) {
                                            Text(stringResource(R.string.action_copy_all), fontSize = 11.5.sp, color = m3.primary, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp))
                                        }
                                    }
                                    Text(notes, fontSize = 13.5.sp, color = m3.text, lineHeight = 20.sp)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // ===== M3 UNIFIED CREATE / APPEND SUB-ACCOUNT / EDIT BOTTOM SHEET =====
    val curEditor = editorTarget
    if (curEditor != null && ring != null) {
        val currentRing = ring!!
        val existingSvc = when (curEditor) {
            is AndroidEditorTarget.NewService -> null
            is AndroidEditorTarget.AppendAccount -> curEditor.svc
            is AndroidEditorTarget.EditAccount -> curEditor.svc
        }
        val existingDecrypted = remember(curEditor) {
            existingSvc?.let {
                try {
                    JSONObject(AegisCrypto.decryptEnvelope(it.envelope, currentRing))
                } catch (_: Exception) {
                    null
                }
            }
        }
        val existingAccObj = remember(curEditor, existingDecrypted) {
            if (curEditor is AndroidEditorTarget.EditAccount && existingDecrypted != null) {
                val arr = existingDecrypted.optJSONArray("accounts")
                var found: JSONObject? = null
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        val a = arr.getJSONObject(i)
                        if (a.optString("id", "") == curEditor.accountId) {
                            found = a
                            break
                        }
                    }
                }
                found
            } else null
        }

        var newCategory by remember(curEditor) { mutableStateOf(existingSvc?.category ?: "login") }
        var newTitle by remember(curEditor) { mutableStateOf(existingSvc?.title ?: "") }
        var newUrl by remember(curEditor) { mutableStateOf(existingSvc?.url ?: "") }
        var newLabel by remember(curEditor) {
            mutableStateOf(
                when (curEditor) {
                    is AndroidEditorTarget.NewService -> ""
                    is AndroidEditorTarget.AppendAccount -> ""
                    is AndroidEditorTarget.EditAccount -> existingAccObj?.optString("label", "") ?: ""
                }
            )
        }
        var newUsername by remember(curEditor) { mutableStateOf(existingAccObj?.optString("username", "") ?: "") }
        var newPassword by remember(curEditor) { mutableStateOf(existingAccObj?.optString("password", "") ?: "") }
        var newTotp by remember(curEditor) { mutableStateOf(existingAccObj?.optString("totpSecret", "") ?: "") }
        var newNotes by remember(curEditor) { mutableStateOf(existingAccObj?.optString("notes", "") ?: "") }
        var newIsHoneypot by remember(curEditor) { mutableStateOf(existingSvc?.isHoneypot ?: false) }
        val customFields = remember(curEditor) {
            mutableStateListOf<Pair<String, String>>().apply {
                val cfArr = existingAccObj?.optJSONArray("customFields")
                if (cfArr != null) {
                    for (i in 0 until cfArr.length()) {
                        val o = cfArr.getJSONObject(i)
                        add(o.optString("key", "") to o.optString("value", ""))
                    }
                }
            }
        }
        var saving by remember { mutableStateOf(false) }

        ModalBottomSheet(
            onDismissRequest = { if (!saving) editorTarget = null },
            containerColor = m3.surfaceLow,
            shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 32.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                val sheetTitle = when (curEditor) {
                    is AndroidEditorTarget.NewService -> stringResource(R.string.editor_title_new)
                    is AndroidEditorTarget.AppendAccount -> stringResource(R.string.editor_title_append, existingSvc?.title ?: "")
                    is AndroidEditorTarget.EditAccount -> stringResource(R.string.editor_title_edit)
                }
                Text(sheetTitle, fontWeight = FontWeight.Bold, fontSize = 18.sp, color = m3.text)

                if (curEditor !is AndroidEditorTarget.AppendAccount) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(
                            "login" to stringResource(R.string.editor_cat_login),
                            "card" to stringResource(R.string.editor_cat_card),
                            "note" to stringResource(R.string.editor_cat_note),
                        ).forEach { (k, lbl) ->
                            val active = newCategory == k
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = if (active) m3.secondaryContainer else m3.surfaceLowest,
                                modifier = Modifier.clickable { newCategory = k },
                            ) {
                                Text(
                                    lbl,
                                    fontSize = 12.sp,
                                    fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                                    color = if (active) m3.onSecondaryContainer else m3.textMuted,
                                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 7.dp),
                                )
                            }
                        }
                    }

                    OutlinedTextField(
                        value = newTitle,
                        onValueChange = { newTitle = it },
                        label = { Text(stringResource(R.string.editor_field_title)) },
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = newUrl,
                        onValueChange = { newUrl = it },
                        label = { Text(stringResource(R.string.editor_field_url)) },
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }

                OutlinedTextField(
                    value = newLabel,
                    onValueChange = { newLabel = it },
                    label = { Text(stringResource(R.string.editor_field_label)) },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = newUsername,
                    onValueChange = { newUsername = it },
                    label = { Text(stringResource(R.string.editor_field_username)) },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = newPassword,
                    onValueChange = { newPassword = it },
                    label = { Text(stringResource(R.string.editor_field_password)) },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth(),
                    trailingIcon = {
                        IconButton(onClick = { newPassword = AegisCrypto.generatePassword(18, true, true, true, true) }) {
                            Icon(Icons.Rounded.Refresh, stringResource(R.string.action_generate_random))
                        }
                    },
                )
                OutlinedTextField(
                    value = newTotp,
                    onValueChange = { newTotp = it },
                    label = { Text(stringResource(R.string.editor_field_totp)) },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth(),
                )

                // Custom Encrypted Fields
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(stringResource(R.string.editor_custom_fields_title), fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = m3.textMuted)
                    TextButton(onClick = { customFields.add("" to "") }) {
                        Text(stringResource(R.string.action_add_field), fontSize = 12.sp, color = m3.primary)
                    }
                }
                customFields.forEachIndexed { idx, pair ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        OutlinedTextField(
                            value = pair.first,
                            onValueChange = { customFields[idx] = it to pair.second },
                            label = { Text(stringResource(R.string.editor_field_custom_key)) },
                            singleLine = true,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.weight(0.9f),
                        )
                        OutlinedTextField(
                            value = pair.second,
                            onValueChange = { customFields[idx] = pair.first to it },
                            label = { Text(stringResource(R.string.editor_field_custom_value)) },
                            singleLine = true,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.weight(1.2f),
                        )
                        IconButton(onClick = { customFields.removeAt(idx) }) {
                            Icon(Icons.Rounded.Close, stringResource(R.string.action_remove_field), tint = m3.error)
                        }
                    }
                }

                OutlinedTextField(
                    value = newNotes,
                    onValueChange = { newNotes = it },
                    label = { Text(stringResource(R.string.editor_field_notes)) },
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth(),
                )

                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = m3.surfaceLowest,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(stringResource(R.string.editor_honeypot_title), fontWeight = FontWeight.SemiBold, fontSize = 13.sp, color = m3.text)
                            Text(stringResource(R.string.editor_honeypot_desc), fontSize = 11.sp, color = m3.textMuted)
                        }
                        Switch(checked = newIsHoneypot, onCheckedChange = { newIsHoneypot = it })
                    }
                }

                Spacer(Modifier.height(6.dp))
                Button(
                    onClick = {
                        if (newTitle.isBlank()) {
                            toastMsg = activity.getString(R.string.editor_validation_title)
                            return@Button
                        }
                        saving = true
                        scope.launch {
                            try {
                                val now = System.currentTimeMillis()
                                val cfJson = JSONArray()
                                customFields.forEach { (k, v) ->
                                    if (k.isNotBlank() || v.isNotBlank()) {
                                        cfJson.put(JSONObject().put("key", k.trim()).put("value", v))
                                    }
                                }
                                val accId = if (curEditor is AndroidEditorTarget.EditAccount) {
                                    curEditor.accountId
                                } else {
                                    UUID.randomUUID().toString()
                                }
                                var historyJson = existingAccObj?.optJSONArray("passwordHistory") ?: JSONArray()
                                val oldPw = existingAccObj?.optString("password", "") ?: ""
                                if (oldPw.isNotEmpty() && newPassword.isNotEmpty() && oldPw != newPassword) {
                                    val nextHist = JSONArray()
                                    nextHist.put(JSONObject().put("password", oldPw).put("changedAt", now))
                                    for (i in 0 until minOf(historyJson.length(), 4)) {
                                        nextHist.put(historyJson.get(i))
                                    }
                                    historyJson = nextHist
                                }
                                val accJson = JSONObject()
                                    .put("id", accId)
                                    .put("label", newLabel.trim())
                                    .put("username", newUsername.trim())
                                    .put("password", newPassword)
                                    .put("totpSecret", newTotp.trim())
                                    .put("notes", newNotes)
                                    .put("customFields", cfJson)
                                    .put("passwordHistory", historyJson)
                                    .put("updatedAt", now)

                                val svcId = existingSvc?.id ?: UUID.randomUUID().toString()
                                val baseRev = existingSvc?.revision ?: 0L
                                val nextAccounts = JSONArray()
                                val oldAccs = existingDecrypted?.optJSONArray("accounts")
                                var replaced = false
                                if (oldAccs != null) {
                                    for (i in 0 until oldAccs.length()) {
                                        val a = oldAccs.getJSONObject(i)
                                        if (curEditor is AndroidEditorTarget.EditAccount && a.optString("id", "") == accId) {
                                            nextAccounts.put(accJson)
                                            replaced = true
                                        } else {
                                            nextAccounts.put(a)
                                        }
                                    }
                                }
                                if (!replaced) nextAccounts.put(accJson)

                                val svcJson = JSONObject()
                                    .put("id", svcId)
                                    .put("category", newCategory)
                                    .put("title", newTitle.trim())
                                    .put("url", newUrl.trim())
                                    .put("favorite", existingSvc?.favorite ?: false)
                                    .put("isHoneypot", newIsHoneypot)
                                    .put("trashedAt", JSONObject.NULL)
                                    .put("accounts", nextAccounts)
                                    .put("updatedAt", now)

                                val currentCursor = lastPullSince
                                val recs = withValidToken(currentRing) { client, t ->
                                    val encrypted = AegisCrypto.encryptEnvelope(svcJson.toString(), svcId, currentRing)
                                    client.pushEnvelope(t, svcId, encrypted, baseRev, false)
                                    client.pullAllRecords(t, currentCursor)
                                }
                                val currentLocal = cachedRecords
                                val currentServices = services
                                val (merged, parsed, nextCursor) = withContext(Dispatchers.Default) {
                                    val mr = mergeAuthenticatedRecords(currentLocal, recs, currentRing)
                                    val nextC = maxOf(currentCursor, mr.maxAcceptedUpdatedAt)
                                    val p = patchSummaries(currentServices, mr.records, mr.changedItemIds, currentRing)
                                    if (mr.hasChanges || nextC > currentCursor) {
                                        AndroidSecurity.saveOfflineCache(activity, email, saltB64, wrappedVaultKey, AegisCrypto.createCanary(currentRing), mr.records, nextC)
                                    }
                                    Triple(mr.records, p, nextC)
                                }
                                lastPullSince = nextCursor
                                cachedRecords = merged
                                services = parsed
                                editorTarget = null
                                toastMsg = activity.getString(R.string.editor_saved_toast)
                            } catch (ce: SyncConflictException) {
                                // Never silently overwrite newer edits from PC! Refresh latest cloud version and alert user.
                                try {
                                    val currentCursor = lastPullSince
                                    val latest = withValidToken(currentRing) { client, t ->
                                        val delta = client.pullAllRecords(t, currentCursor)
                                        val conflictedId = existingSvc?.id
                                        if (currentCursor > 0L && (delta.isEmpty() || (conflictedId != null && delta.none { it.itemId == conflictedId }))) {
                                            client.pullAllRecords(t, 0L)
                                        } else {
                                            delta
                                        }
                                    }
                                    val currentLocal = cachedRecords
                                    val currentServices = services
                                    val (merged, parsed, nextCursor) = withContext(Dispatchers.Default) {
                                        val mr = mergeAuthenticatedRecords(currentLocal, latest, currentRing)
                                        val nextC = maxOf(currentCursor, mr.maxAcceptedUpdatedAt)
                                        val p = patchSummaries(currentServices, mr.records, mr.changedItemIds, currentRing)
                                        if (mr.hasChanges || nextC > currentCursor) {
                                            AndroidSecurity.saveOfflineCache(activity, email, saltB64, wrappedVaultKey, AegisCrypto.createCanary(currentRing), mr.records, nextC)
                                        }
                                        Triple(mr.records, p, nextC)
                                    }
                                    lastPullSince = nextCursor
                                    cachedRecords = merged
                                    services = parsed
                                } catch (_: Exception) {}
                                editorTarget = null
                                toastMsg = formatSyncError(activity, ce)
                            } catch (e: Exception) {
                                toastMsg = activity.getString(R.string.editor_save_failed, formatSyncError(activity, e))
                            } finally {
                                saving = false
                            }
                        }
                    },
                    enabled = !saving,
                    shape = RoundedCornerShape(999.dp),
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                ) {
                    Text(if (saving) stringResource(R.string.editor_saving_btn) else stringResource(R.string.editor_save_btn), fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}
