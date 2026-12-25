package com.aegisvault.android

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.view.autofill.AutofillManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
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
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusDirection
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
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
import com.aegisvault.android.net.SyncConflictException
import com.aegisvault.android.net.UnauthorizedException
import com.aegisvault.android.security.AndroidSecurity
import com.aegisvault.android.security.ColdBackupBundle
import com.aegisvault.android.security.ColdBackupCodec
import com.aegisvault.android.sync.OutboxEntry
import com.aegisvault.android.sync.SyncBannerKind
import com.aegisvault.android.sync.SyncConflictNotice
import com.aegisvault.android.sync.WriteOutbox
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
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONArray
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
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

private fun relativeSyncLabel(lastSyncMs: Long): String {
    if (lastSyncMs <= 0L) return "尚未同步"
    val secs = ((System.currentTimeMillis() - lastSyncMs) / 1000L).coerceAtLeast(0L)
    return when {
        secs < 5 -> "刚刚"
        secs < 60 -> "${secs} 秒前"
        secs < 3600 -> "${secs / 60} 分钟前"
        else -> "${secs / 3600} 小时前"
    }
}

internal const val PLACEHOLDER_SERVER_HOST = "your-aegis-sync.workers.dev"
internal const val PASSPHRASE_MIN_WORDS = 4
internal const val PASSPHRASE_MAX_WORDS = 10

internal fun isPlaceholderServerUrl(url: String): Boolean {
    val trimmed = url.trim().lowercase()
    return trimmed.isEmpty() || trimmed.contains(PLACEHOLDER_SERVER_HOST)
}

internal fun unacknowledgedApprovals(
    liveApprovals: List<PendingApprovalItem>,
    dismissedIds: Set<String>,
): List<PendingApprovalItem> = liveApprovals.filter { it.requestId !in dismissedIds }

sealed class AndroidEditorTarget {
    data object NewService : AndroidEditorTarget()
    data class AppendAccount(val svc: AndroidServiceSummary) : AndroidEditorTarget()
    data class EditAccount(val svc: AndroidServiceSummary, val accountId: String) : AndroidEditorTarget()
}

sealed class AndroidPendingConfirm {
    data class AuthSwitchAccount(val accountEmail: String, val isLocalOnly: Boolean) : AndroidPendingConfirm()
    data class SettingsSignOut(val accountEmail: String, val isLocalOnly: Boolean) : AndroidPendingConfirm()
    data class DeleteSubAccount(
        val serviceId: String,
        val serviceTitle: String,
        val accountId: String,
        val accountLabel: String,
        val decryptedObjJson: String,
        val baseRevision: Long,
    ) : AndroidPendingConfirm()
    data class ShredService(
        val serviceId: String,
        val serviceTitle: String,
        val baseRevision: Long,
    ) : AndroidPendingConfirm()
}

data class PendingTrashUndo(
    val serviceId: String,
    val serviceTitle: String,
    val decryptedObjJson: String,
    val fallbackRevision: Long,
)

@Composable
private fun DestructiveConfirmDialog(
    confirm: AndroidPendingConfirm,
    m3: M3Tokens,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
) {
    val (title, body, confirmLabel) = when (confirm) {
        is AndroidPendingConfirm.AuthSwitchAccount -> {
            val acct = confirm.accountEmail.ifBlank { "当前账号" }
            val localWarn = if (confirm.isLocalOnly) {
                "\n\n警告：当前未配置同步服务器，清除本地数据后将无法从云端恢复。"
            } else {
                ""
            }
            Triple(
                "清除本机账号并切换？",
                "当前绑定账号：$acct\n\n此操作将清除本机保存的账号信息、Android Keystore 硬件托管密钥与离线密文缓存。$localWarn",
                "清除并切换",
            )
        }
        is AndroidPendingConfirm.SettingsSignOut -> {
            val acct = confirm.accountEmail.ifBlank { "当前账号" }
            val localWarn = if (confirm.isLocalOnly) {
                "\n\n警告：当前未配置同步服务器，退出并清除本地缓存可能导致数据丢失。"
            } else {
                ""
            }
            Triple(
                "退出当前账号？",
                "当前账号：$acct\n\n退出将擦除内存会话并彻底清除本机硬件密钥与离线密文缓存，下次需重新输入主密码与 Secret Key 登录。$localWarn",
                "退出并清除",
            )
        }
        is AndroidPendingConfirm.DeleteSubAccount -> {
            Triple(
                "删除该子账号？",
                "服务：${confirm.serviceTitle}\n子账号：${confirm.accountLabel}\n\n删除后将同步并永久移除此子账号，无法撤销。",
                "确认删除",
            )
        }
        is AndroidPendingConfirm.ShredService -> {
            Triple(
                "彻底粉碎销毁条目？",
                "服务：${confirm.serviceTitle}\n\n此操作将写入不可逆的粉碎墓碑并销毁密文，粉碎后无法恢复。",
                "彻底粉碎",
            )
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = m3.surfaceLow,
        icon = {
            Icon(Icons.Rounded.Warning, contentDescription = null, tint = m3.error)
        },
        title = {
            Text(title, fontWeight = FontWeight.Bold, color = m3.text)
        },
        text = {
            Text(body, fontSize = 13.sp, color = m3.textMuted, lineHeight = 19.sp)
        },
        dismissButton = {
            FilledTonalButton(onClick = onDismiss) {
                Text("取消", fontWeight = FontWeight.SemiBold)
            }
        },
        confirmButton = {
            TextButton(
                onClick = onConfirm,
                colors = ButtonDefaults.textButtonColors(contentColor = m3.error),
            ) {
                Text(confirmLabel, fontWeight = FontWeight.Bold)
            }
        },
    )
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
    var showServerFieldOnAuth by remember { mutableStateOf(isPlaceholderServerUrl(serverUrl)) }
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
    var pendingOutbox by remember { mutableStateOf<List<OutboxEntry>>(emptyList()) }
    var recentlySyncedCount by remember { mutableIntStateOf(0) }
    val syncMutex = remember { Mutex() }
    val reconnectTrigger = remember { Channel<Unit>(Channel.CONFLATED) }
    var pendingApprovals by remember { mutableStateOf<List<PendingApprovalItem>>(emptyList()) }
    var dismissedApprovalIds by remember { mutableStateOf<Set<String>>(emptySet()) }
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
    var pendingConfirm by remember { mutableStateOf<AndroidPendingConfirm?>(null) }
    var undoTrashState by remember { mutableStateOf<PendingTrashUndo?>(null) }
    var trashSyncJob by remember { mutableStateOf<Job?>(null) }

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

    // Cold Backup SAF export/import & Master Password Rotation state
    var pendingExportJson by remember { mutableStateOf<String?>(null) }
    var pendingBackupBundle by remember { mutableStateOf<ColdBackupBundle?>(null) }
    var pendingBackupForAuth by remember { mutableStateOf(false) }
    var backupMasterPw by remember { mutableStateOf("") }
    var backupSecretKey by remember { mutableStateOf("") }
    var showBackupMasterPw by remember { mutableStateOf(false) }
    var showBackupSecretKey by remember { mutableStateOf(false) }
    var backupImportBusy by remember { mutableStateOf(false) }

    var newMasterPw by remember { mutableStateOf("") }
    var confirmMasterPw by remember { mutableStateOf("") }
    var showNewMasterPw by remember { mutableStateOf(false) }
    var showConfirmMasterPw by remember { mutableStateOf(false) }
    var rekeySecretKeyInput by remember { mutableStateOf("") }
    var rekeyBusy by remember { mutableStateOf(false) }

    val exportBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json"),
    ) { uri: Uri? ->
        val payload = pendingExportJson
        pendingExportJson = null
        if (uri == null || payload == null) return@rememberLauncherForActivityResult
        scope.launch {
            try {
                withContext(Dispatchers.IO) {
                    activity.contentResolver.openOutputStream(uri)?.use { os ->
                        os.write(payload.toByteArray(Charsets.UTF_8))
                        os.flush()
                    } ?: throw IllegalStateException("无法写入所选文件")
                }
                toastMsg = "已导出 v2 加密冷备份（无明文，与 Windows 端完全互通）"
            } catch (e: Exception) {
                toastMsg = "导出失败：${e.message ?: "无法保存文件"}"
            }
        }
    }

    val importBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            try {
                val raw = withContext(Dispatchers.IO) {
                    activity.contentResolver.openInputStream(uri)?.use { ins ->
                        ins.bufferedReader(Charsets.UTF_8).readText()
                    } ?: throw IllegalStateException("无法读取所选备份文件")
                }
                val parsed = ColdBackupCodec.parseBundleJson(raw)
                backupMasterPw = ""
                backupSecretKey = AndroidSecurity.loadSecretKeyHardware(activity) ?: secretKey
                showBackupMasterPw = false
                showBackupSecretKey = false
                pendingBackupBundle = parsed
            } catch (e: Exception) {
                toastMsg = "读取冷备份失败：${e.message ?: "文件格式无效"}"
            }
        }
    }

    fun unlockWithKeyRing(unlockedRing: DerivedKeyRing, initialToken: String?, initialRecords: List<CloudVaultRecord>?) {
        val localCache = AndroidSecurity.loadOfflineCache(activity)
        val sameAccount = localCache != null && localCache.email.equals(email.trim(), ignoreCase = true)
        val localCached = if (sameAccount) localCache!!.records else emptyList()
        val outboxData = AndroidSecurity.loadWriteOutbox(activity)
        val loadedOutbox = if (outboxData != null && outboxData.email.equals(email.trim(), ignoreCase = true)) {
            outboxData.entries
        } else {
            emptyList()
        }
        val reconciledLocal = WriteOutbox.reconcileRecordsWithOutbox(localCached, loadedOutbox)
        val protectedIds = loadedOutbox.mapTo(HashSet()) { it.itemId }
        val nextCursor: Long
        val recs = if (initialRecords != null) {
            val mergeRes = mergeAuthenticatedRecords(
                reconciledLocal,
                initialRecords,
                unlockedRing,
                protectedItemIds = protectedIds,
            )
            nextCursor = mergeRes.maxAcceptedUpdatedAt
            mergeRes.records
        } else {
            nextCursor = if (sameAccount) localCache!!.lastPullSince else 0L
            reconciledLocal
        }
        lastPullSince = nextCursor
        pendingOutbox = loadedOutbox
        recentlySyncedCount = 0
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
            toastMsg = "本地硬件凭证不可用，请使用主密码登录"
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
            dismissedApprovalIds = emptySet()
            pendingExportJson = null
            pendingBackupBundle = null
            backupMasterPw = ""
            backupSecretKey = ""
            newMasterPw = ""
            confirmMasterPw = ""
            rekeySecretKeyInput = ""
            pendingConfirm = null
            undoTrashState = null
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
                    title = if (hwGated) "硬件 Keystore 身份验证解锁" else "扫脸 / 锁屏密码解锁 AegisVault",
                    subtitle = email.ifBlank { "验证后由系统硬件解封会话密钥" },
                    requireHardwareStrong = hwGated,
                    onSuccess = { triggerHardwareUnlock() },
                    onError = { err -> toastMsg = "验证未通过：$err" },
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
        dismissedApprovalIds = emptySet()
        detailSheetId = null
        editorTarget = null
        pendingExportJson = null
        pendingBackupBundle = null
        backupMasterPw = ""
        backupSecretKey = ""
        newMasterPw = ""
        confirmMasterPw = ""
        rekeySecretKeyInput = ""
        pendingConfirm = null
        undoTrashState = null
        offlineMode = false
        usePasswordFallback = true
        onKeyRingChanged(null)
        toastMsg = reason ?: "当前会话已被远程熔断吊销，已擦除内存密钥并锁定密码库"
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
            lockVaultOnRevocation("账号已处于安全锁定状态，无法自动续期，请先在受信任设备解除锁定或修改主密码")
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
                lockVaultOnRevocation("账号已处于安全锁定状态，无法自动续期，请先在受信任设备解除锁定或修改主密码")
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

    // Auto-clear toast after 5s when Undo action is available, otherwise 3s
    LaunchedEffect(toastMsg, undoTrashState) {
        if (toastMsg != null) {
            delay(if (undoTrashState != null) 5000L else 3000L)
            toastMsg = null
            undoTrashState = null
        }
    }

    // Auto-clear "synced" banner after 4s
    LaunchedEffect(recentlySyncedCount) {
        if (recentlySyncedCount > 0) {
            delay(4000)
            recentlySyncedCount = 0
        }
    }

    fun showConflictToast(conflicts: List<SyncConflictNotice>) {
        if (conflicts.isEmpty()) return
        val firstWithCopy = conflicts.firstOrNull { !it.conflictCopyTitle.isNullOrBlank() }
        toastMsg = when {
            conflicts.size == 1 && firstWithCopy != null ->
                "检测到多端冲突：已保留云端最新版本，离线修改已另存为「${firstWithCopy.conflictCopyTitle}」"
            conflicts.size > 1 && firstWithCopy != null ->
                "检测到 ${conflicts.size} 项多端冲突：已保留云端最新版本，并将离线修改另存为冲突副本"
            else ->
                "检测到多端冲突：云端已有更新版本，已保留云端最新记录"
        }
    }

    /**
     * Replays all queued encrypted outbox entries BEFORE pulling remote deltas.
     * Guarded by `syncMutex` so background loop, manual sync, and network callbacks never double-push.
     * Returns synced service count on success, or null if stopped by a network error.
     */
    suspend fun replayOutboxAndPull(
        r: DerivedKeyRing,
        fullPull: Boolean = false,
        showSyncedBannerOnFlush: Boolean = true,
    ): Int? = syncMutex.withLock {
        val hadOfflineBanner = offlineMode
        val startingOutbox = pendingOutbox
        val replayRes = WriteOutbox.replayOutbox(
            initialOutbox = startingOutbox,
            initialRecords = cachedRecords,
            ring = r,
            pushEntry = { entry ->
                withValidToken(r) { client, t ->
                    client.pushEnvelope(t, entry.itemId, entry.envelope, entry.baseRevision, entry.deleted)
                }
            },
            pullLatestForConflict = { conflictId ->
                val cursor = lastPullSince
                withValidToken(r) { client, t ->
                    val delta = client.pullAllRecords(t, cursor)
                    if (cursor > 0L && (delta.isEmpty() || delta.none { it.itemId == conflictId })) {
                        client.pullAllRecords(t, 0L)
                    } else {
                        delta
                    }
                }
            },
            onEntryAcknowledged = { pushed, acceptedRev ->
                val updated = WriteOutbox.acknowledgePushedEntry(pendingOutbox, pushed, acceptedRev)
                pendingOutbox = updated
                AndroidSecurity.saveWriteOutbox(activity, email, updated)
            },
            onEntryConflicted = { conflicted, conflictCopy ->
                var updated = WriteOutbox.removeByItemId(pendingOutbox, conflicted.itemId)
                if (conflictCopy != null) {
                    updated = WriteOutbox.coalesce(updated, conflictCopy)
                }
                pendingOutbox = updated
                AndroidSecurity.saveWriteOutbox(activity, email, updated)
            },
        )

        if (replayRes.conflicts.isNotEmpty()) {
            showConflictToast(replayRes.conflicts)
        }

        if (replayRes.stoppedByNetworkError) {
            offlineMode = true
            if (replayRes.changedItemIds.isNotEmpty() || replayRes.pulledServerRecords.isNotEmpty()) {
                val protectedIds = pendingOutbox.mapTo(HashSet()) { it.itemId }
                val currentServices = services
                val currentCursor = lastPullSince
                val computed = withContext(Dispatchers.Default) {
                    val mr = mergeAuthenticatedRecords(
                        replayRes.updatedRecords,
                        replayRes.pulledServerRecords,
                        r,
                        protectedItemIds = protectedIds,
                    )
                    val allChanged = LinkedHashSet<String>().apply {
                        addAll(replayRes.changedItemIds)
                        addAll(mr.changedItemIds)
                    }
                    val nextC = maxOf(currentCursor, mr.maxAcceptedUpdatedAt)
                    val parsed = if (allChanged.isNotEmpty()) {
                        patchSummaries(currentServices, mr.records, allChanged, r)
                    } else {
                        currentServices
                    }
                    AndroidSecurity.saveOfflineCache(
                        activity,
                        email,
                        saltB64,
                        wrappedVaultKey,
                        AegisCrypto.createCanary(r),
                        mr.records,
                        nextC,
                    )
                    Triple(mr.records, parsed, nextC)
                }
                lastPullSince = computed.third
                cachedRecords = computed.first
                services = computed.second
            }
            return@withLock null
        }

        val pullCursor = if (fullPull) 0L else lastPullSince
        val remoteRecs = withValidToken(r) { client, t ->
            client.pullAllRecords(t, pullCursor)
        }
        offlineMode = false
        lastSyncAtMs = System.currentTimeMillis()

        val combinedRemote = if (replayRes.pulledServerRecords.isEmpty()) {
            remoteRecs
        } else {
            val map = LinkedHashMap<String, CloudVaultRecord>()
            for (sr in replayRes.pulledServerRecords) map[sr.itemId] = sr
            for (sr in remoteRecs) map[sr.itemId] = sr
            map.values.toList()
        }

        val protectedIds = pendingOutbox.mapTo(HashSet()) { it.itemId }
        val currentServices = services
        val baseCursor = if (fullPull) 0L else lastPullSince
        val computed = withContext(Dispatchers.Default) {
            val mr = mergeAuthenticatedRecords(
                replayRes.updatedRecords,
                combinedRemote,
                r,
                protectedItemIds = protectedIds,
            )
            val allChanged = LinkedHashSet<String>().apply {
                addAll(replayRes.changedItemIds)
                addAll(mr.changedItemIds)
            }
            val nextC = if (fullPull) mr.maxAcceptedUpdatedAt else maxOf(baseCursor, mr.maxAcceptedUpdatedAt)
            val parsed = if (allChanged.isNotEmpty()) {
                patchSummaries(currentServices, mr.records, allChanged, r)
            } else {
                null
            }
            if (allChanged.isNotEmpty() || nextC > baseCursor || (fullPull && nextC > 0L)) {
                AndroidSecurity.saveOfflineCache(
                    activity,
                    email,
                    saltB64,
                    wrappedVaultKey,
                    AegisCrypto.createCanary(r),
                    mr.records,
                    nextC,
                )
            }
            Triple(mr.records, parsed, nextC)
        }
        lastPullSince = computed.third
        if (computed.second != null) {
            cachedRecords = computed.first
            services = computed.second!!
        }
        if (showSyncedBannerOnFlush && replayRes.syncedCount > 0 && pendingOutbox.isEmpty() && (hadOfflineBanner || startingOutbox.isNotEmpty())) {
            recentlySyncedCount = replayRes.syncedCount
        }
        services.size
    }

    /**
     * Unified local-first mutation path for editor save, favorite, delete, restore, and shred.
     * Immediately encrypts and persists changes locally, then syncs online or keeps queued for reconnect.
     */
    suspend fun commitLocalFirstMutation(
        r: DerivedKeyRing,
        itemId: String,
        payloadJson: String,
        baseRevision: Long,
        deleted: Boolean,
        onlineSuccessToast: String,
        offlineQueuedToast: String,
        onAfterLocalApply: () -> Unit = {},
    ) {
        val now = System.currentTimeMillis()
        val encrypted = withContext(Dispatchers.Default) {
            AegisCrypto.encryptEnvelope(payloadJson, itemId, r)
        }
        val entry = OutboxEntry(
            itemId = itemId,
            envelope = encrypted,
            baseRevision = baseRevision,
            deleted = deleted,
            updatedAt = now,
        )
        val nextOutbox = WriteOutbox.coalesce(pendingOutbox, entry)
        val nextRecords = WriteOutbox.applyEntryToRecords(cachedRecords, entry)
        val nextServices = withContext(Dispatchers.Default) {
            patchSummaries(services, nextRecords, setOf(itemId), r)
        }
        pendingOutbox = nextOutbox
        cachedRecords = nextRecords
        services = nextServices
        onAfterLocalApply()

        val cursorSnapshot = lastPullSince
        withContext(Dispatchers.IO) {
            AndroidSecurity.saveWriteOutbox(activity, email, nextOutbox)
            AndroidSecurity.saveOfflineCache(
                activity,
                email,
                saltB64,
                wrappedVaultKey,
                AegisCrypto.createCanary(r),
                nextRecords,
                cursorSnapshot,
            )
        }

        if (offlineMode) {
            toastMsg = offlineQueuedToast
            return
        }

        try {
            val count = replayOutboxAndPull(r, fullPull = false, showSyncedBannerOnFlush = false)
            if (count == null) {
                toastMsg = offlineQueuedToast
            } else if (toastMsg == null || !toastMsg!!.startsWith("检测到多端冲突")) {
                toastMsg = onlineSuccessToast
            }
        } catch (_: SessionRevokedException) {
            // Vault already locked by withValidToken
        } catch (_: AccountLoginLockedException) {
            // Vault already locked by withValidToken
        } catch (_: Exception) {
            offlineMode = true
            toastMsg = offlineQueuedToast
        }
    }

    fun restoreTrashedService(undo: PendingTrashUndo) {
        val currentRing = ring ?: return
        val svcId = undo.serviceId
        undoTrashState = null
        scope.launch {
            trashSyncJob?.join()
            val latestRev = services.firstOrNull { it.id == svcId }?.revision ?: undo.fallbackRevision
            val payloadStr = JSONObject(undo.decryptedObjJson).apply {
                put("trashedAt", JSONObject.NULL)
                put("updatedAt", System.currentTimeMillis())
            }.toString()
            commitLocalFirstMutation(
                r = currentRing,
                itemId = svcId,
                payloadJson = payloadStr,
                baseRevision = latestRev,
                deleted = false,
                onlineSuccessToast = "已从回收站还原",
                offlineQueuedToast = "已离线还原，联网后自动同步",
            )
        }
    }

    // Register Android ConnectivityManager callback while unlocked to trigger prompt outbox replay on reconnect
    DisposableEffect(ring, serverUrl) {
        if (ring == null) {
            onDispose { }
        } else {
            val cm = activity.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val callback = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    reconnectTrigger.trySend(Unit)
                }

                override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                    if (networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                        reconnectTrigger.trySend(Unit)
                    }
                }
            }
            val registered = try {
                cm?.registerDefaultNetworkCallback(callback)
                cm != null
            } catch (_: Exception) {
                false
            }
            onDispose {
                if (registered) {
                    try {
                        cm?.unregisterNetworkCallback(callback)
                    } catch (_: Exception) {}
                }
            }
        }
    }

    fun copyTracked(label: String, secret: String) {
        AndroidSecurity.copySensitiveClipboard(activity, label, secret, 20)
        clipboardSeconds = 20
        toastMsg = "已复制 $label（20s 后自动清空）"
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
                lockVaultOnRevocation("账号已处于安全锁定状态，已停止后台同步并锁定密码库")
                return@LaunchedEffect
            } catch (_: Exception) {
                offlineMode = true
                withTimeoutOrNull(3000L) { reconnectTrigger.receive() }
                continue
            }

            // 1. Independent PC approval polling (errors here NEVER skip vault sync!)
            try {
                val list = withContext(Dispatchers.IO) { client.fetchPendingApprovals(activeTok, r) }
                pendingApprovals = list
                if (dismissedApprovalIds.isNotEmpty()) {
                    val activeIds = list.map { it.requestId }.toSet()
                    dismissedApprovalIds = dismissedApprovalIds.intersect(activeIds)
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

            // 2. Replay queued encrypted outbox entries BEFORE pulling remote deltas
            try {
                val synced = replayOutboxAndPull(r, fullPull = false, showSyncedBannerOnFlush = true)
                if (synced == null) {
                    offlineMode = true
                }
            } catch (_: SessionRevokedException) {
                lockVaultOnRevocation()
                return@LaunchedEffect
            } catch (_: AccountLoginLockedException) {
                lockVaultOnRevocation("账号已处于安全锁定状态，已停止后台同步并锁定密码库")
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

            withTimeoutOrNull(3000L) { reconnectTrigger.receive() }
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
                        Text("AegisVault Pro", fontSize = 22.sp, fontWeight = FontWeight.Bold, color = m3.text)
                        Spacer(Modifier.height(4.dp))
                        Text(
                            email.ifBlank { "硬件加密持久化会话已就绪" },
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
                                        title = if (hwGated) "硬件 Keystore 身份验证解锁" else "扫脸 / 锁屏密码解锁 AegisVault",
                                        subtitle = "验证后立即解封本地硬件托管密钥",
                                        requireHardwareStrong = hwGated,
                                        onSuccess = { triggerHardwareUnlock() },
                                        onError = { err -> toastMsg = "验证未通过：$err" },
                                    )
                                }
                            },
                            shape = RoundedCornerShape(999.dp),
                            modifier = Modifier.fillMaxWidth().height(50.dp),
                        ) {
                            Icon(Icons.Rounded.Face, null, modifier = Modifier.size(20.dp))
                            Spacer(Modifier.width(8.dp))
                            Text(
                                if (requireBiometricOnOpen) "扫脸 / 锁屏密码解锁" else "一键进入密码库",
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                        if (toastMsg != null) {
                            Spacer(Modifier.height(12.dp))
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
                        Spacer(Modifier.height(10.dp))
                        TextButton(onClick = { usePasswordFallback = true }) {
                            Text("改用主密码登录 / 切换账号", color = m3.textMuted, fontSize = 12.5.sp)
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
                    Text("AegisVault Pro", fontSize = 23.sp, fontWeight = FontWeight.Bold, color = m3.text)
                    Text("Material Design 3 · 纯原生零知识密码库", fontSize = 12.sp, color = m3.textMuted)

                    Spacer(Modifier.height(16.dp))
                    // M3 Segmented Pill Switch
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = m3.surfaceContainer,
                        border = BorderStroke(1.dp, m3.outlineVariant),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(Modifier.padding(3.dp)) {
                            listOf(false to "登录已有账号", true to "注册新账号").forEach { (reg, lbl) ->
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
                        label = { Text("账号邮箱") },
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(10.dp))
                    if (isRegisterMode) {
                        OutlinedTextField(
                            value = secretKey,
                            onValueChange = { secretKey = it },
                            label = { Text("256-bit Secret Key（请务必备份）") },
                            singleLine = true,
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier.fillMaxWidth(),
                            trailingIcon = {
                                TextButton(onClick = { copyTracked("Secret Key", secretKey) }) {
                                    Text("复制", fontSize = 12.sp)
                                }
                            },
                        )
                    } else {
                        OutlinedTextField(
                            value = secretKey,
                            onValueChange = { secretKey = it },
                            label = { Text("256-bit Secret Key") },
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
                        label = { Text("主密码（至少 8 位）") },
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
                                if (showServerFieldOnAuth) "收起自定义数据库地址" else "自定义同步数据库地址",
                                fontSize = 11.5.sp,
                                color = m3.primary,
                            )
                        }
                    }
                    if (showServerFieldOnAuth) {
                        val isPlaceholderUrl = isPlaceholderServerUrl(serverUrl)
                        OutlinedTextField(
                            value = serverUrl,
                            onValueChange = {
                                if (it.trim().trimEnd('/') != serverUrl.trim().trimEnd('/')) {
                                    lastPullSince = 0L
                                }
                                serverUrl = it
                                AndroidSecurity.saveServerUrl(activity, it)
                            },
                            label = { Text("自定义同步服务器地址（支持自托管 / CF）") },
                            isError = isPlaceholderUrl,
                            supportingText = if (isPlaceholderUrl) {
                                {
                                    Text(
                                        "当前为默认占位地址（$PLACEHOLDER_SERVER_HOST），请先替换为您的实际同步服务器域名",
                                        fontSize = 11.5.sp,
                                    )
                                }
                            } else {
                                null
                            },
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
                            if (isPlaceholderServerUrl(serverUrl)) {
                                showServerFieldOnAuth = true
                                toastMsg = "请先将同步服务器地址替换为您的实际服务域名"
                                return@Button
                            }
                            if (email.isBlank() || secretKey.isBlank() || masterPassword.length < 8) {
                                toastMsg = "请填写邮箱、Secret Key 与至少 8 位主密码"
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
                                        toastMsg = "云端 v2 Ed25519 零知识账号注册成功！"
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
                                            if (cache != null &&
                                                cache.email == cleanEmail &&
                                                cache.saltB64.isNotBlank() &&
                                                cache.wrappedVaultKey != null &&
                                                cache.canaryEnvelope != null &&
                                                cloudErr.message?.contains("Invalid", ignoreCase = true) != true &&
                                                cloudErr.message?.contains("未找到") != true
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
                                                    toastMsg = "当前离线，已验证并解密本地 v2 加密缓存（联网自动同步）"
                                                } else {
                                                    localRing.wipe()
                                                    throw IllegalStateException("主密码或 Secret Key 不正确（离线校验失败）")
                                                }
                                            } else {
                                                throw cloudErr
                                            }
                                        }
                                    }
                                } catch (e: Exception) {
                                    authShakeCounter++
                                    toastMsg = e.message ?: "网络连接失败（请检查代理或网络）"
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
                            busy && isRegisterMode -> "正在注册并本地派生密钥..."
                            busy -> "正在 Argon2id 本地解密..."
                            isRegisterMode -> "注册零知识账号并进入"
                            else -> "登录并同步密码库"
                        }
                        Text(txt, fontWeight = FontWeight.SemiBold)
                    }

                    Spacer(Modifier.height(10.dp))
                    OutlinedButton(
                        onClick = {
                            pendingBackupForAuth = true
                            importBackupLauncher.launch(arrayOf("application/json", "text/plain", "*/*"))
                        },
                        enabled = !busy,
                        shape = RoundedCornerShape(999.dp),
                        modifier = Modifier.fillMaxWidth().height(44.dp),
                    ) {
                        Icon(Icons.Rounded.Restore, null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("从本地冷备份恢复 (.json)", fontSize = 13.sp, fontWeight = FontWeight.Medium)
                    }

                    if (!isRegisterMode && (email.isNotBlank() || secretKey.isNotBlank())) {
                        Spacer(Modifier.height(4.dp))
                        TextButton(onClick = {
                            pendingConfirm = AndroidPendingConfirm.AuthSwitchAccount(
                                accountEmail = email,
                                isLocalOnly = serverUrl.isBlank(),
                            )
                        }) {
                            Text("清除本机已存账号 / 切换账号", color = m3.error, fontSize = 12.sp)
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

            // Offline Cold Backup Restore Dialog (Auth screen / clean install)
            val authBackup = pendingBackupBundle
            if (authBackup != null && pendingBackupForAuth) {
                AlertDialog(
                    onDismissRequest = {
                        if (!backupImportBusy) {
                            pendingBackupBundle = null
                            backupMasterPw = ""
                            backupSecretKey = ""
                        }
                    },
                    title = { Text("从本地冷备份离线恢复", fontWeight = FontWeight.Bold) },
                    text = {
                        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Text(
                                "备份账号：${authBackup.meta.email}\n包含 ${authBackup.records.size} 条加密记录（aegis-cold-backup-v2）",
                                fontSize = 12.sp,
                                color = m3.textMuted,
                            )
                            OutlinedTextField(
                                value = backupSecretKey,
                                onValueChange = { backupSecretKey = it },
                                label = { Text("256-bit Secret Key") },
                                singleLine = true,
                                visualTransformation = if (showBackupSecretKey) VisualTransformation.None else PasswordVisualTransformation(),
                                trailingIcon = {
                                    IconButton(onClick = { showBackupSecretKey = !showBackupSecretKey }) {
                                        Icon(
                                            if (showBackupSecretKey) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                            contentDescription = null,
                                        )
                                    }
                                },
                                shape = RoundedCornerShape(14.dp),
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = backupMasterPw,
                                onValueChange = { backupMasterPw = it },
                                label = { Text("主密码") },
                                singleLine = true,
                                visualTransformation = if (showBackupMasterPw) VisualTransformation.None else PasswordVisualTransformation(),
                                trailingIcon = {
                                    IconButton(onClick = { showBackupMasterPw = !showBackupMasterPw }) {
                                        Icon(
                                            if (showBackupMasterPw) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                            contentDescription = null,
                                        )
                                    }
                                },
                                shape = RoundedCornerShape(14.dp),
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    },
                    confirmButton = {
                        Button(
                            enabled = !backupImportBusy && backupMasterPw.isNotEmpty() && backupSecretKey.isNotBlank(),
                            onClick = {
                                backupImportBusy = true
                                val pwInput = backupMasterPw
                                val skInput = backupSecretKey.trim()
                                scope.launch {
                                    try {
                                        val restored = withContext(Dispatchers.IO) {
                                            ColdBackupCodec.unlockBundle(authBackup, pwInput, skInput)
                                        }
                                        email = restored.email
                                        secretKey = skInput
                                        saltB64 = restored.saltB64
                                        wrappedVaultKey = restored.wrappedVaultKey
                                        if (authBackup.meta.serverUrl.isNotBlank()) {
                                            serverUrl = authBackup.meta.serverUrl
                                            AndroidSecurity.saveServerUrl(activity, authBackup.meta.serverUrl)
                                        }
                                        AndroidSecurity.saveEmail(activity, restored.email)
                                        AndroidSecurity.saveSecretKeyHardware(activity, skInput)
                                        if (persistentLogin) {
                                            AndroidSecurity.saveKeyRingHardware(activity, restored.ring)
                                            hasSavedKeyRing = true
                                        }
                                        AndroidSecurity.saveOfflineCache(
                                            activity,
                                            restored.email,
                                            restored.saltB64,
                                            restored.wrappedVaultKey,
                                            restored.canaryEnvelope,
                                            restored.records,
                                            0L,
                                        )
                                        backupMasterPw = ""
                                        backupSecretKey = ""
                                        masterPassword = ""
                                        pendingBackupBundle = null
                                        usePasswordFallback = false
                                        lastPullSince = 0L
                                        cachedRecords = restored.records
                                        services = parseSummaries(restored.records, restored.ring)
                                        ring = restored.ring
                                        token = null
                                        offlineMode = true
                                        onKeyRingChanged(restored.ring)
                                        toastMsg = "已从冷备份离线恢复 ${services.size} 条记录"
                                    } catch (e: Exception) {
                                        authShakeCounter++
                                        toastMsg = e.message ?: "冷备份解密失败，请检查主密码与 Secret Key"
                                    } finally {
                                        backupMasterPw = ""
                                        backupImportBusy = false
                                    }
                                }
                            },
                        ) {
                            Text(if (backupImportBusy) "正在解密..." else "离线恢复并解锁")
                        }
                    },
                    dismissButton = {
                        TextButton(
                            enabled = !backupImportBusy,
                            onClick = {
                                pendingBackupBundle = null
                                backupMasterPw = ""
                                backupSecretKey = ""
                            },
                        ) {
                            Text("取消")
                        }
                    },
                )
            }
        }
        val authConfirm = pendingConfirm
        if (authConfirm is AndroidPendingConfirm.AuthSwitchAccount) {
            DestructiveConfirmDialog(
                confirm = authConfirm,
                m3 = m3,
                onDismiss = { pendingConfirm = null },
                onConfirm = {
                    pendingConfirm = null
                    AndroidSecurity.clearAccountData(activity)
                    lastPullSince = 0L
                    pendingOutbox = emptyList()
                    recentlySyncedCount = 0
                    hasSavedKeyRing = false
                    email = ""
                    secretKey = ""
                    masterPassword = ""
                    toastMsg = "已清除本机保存的账号与硬件托管密钥"
                },
            )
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
                    Icon(Icons.Rounded.Add, "新建条目")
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
                    label = { Text("密码库", fontSize = 11.sp) },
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
                        label = { Text("批准", fontSize = 11.sp) },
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
                    label = { Text("安全", fontSize = 11.sp) },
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
                    label = { Text("生成", fontSize = 11.sp) },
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
                    label = { Text("设置", fontSize = 11.sp) },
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
                .padding(padding),
        ) {
            Column(modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp, vertical = 10.dp)) {
                // Offline Encrypted Cache & Pending Sync Indicator Banner
                val syncBanner = WriteOutbox.formatSyncBanner(
                    offlineMode = offlineMode,
                    pendingCount = pendingOutbox.size,
                    recentlySyncedCount = recentlySyncedCount,
                )
                if (syncBanner != null) {
                    val bannerBg = when (syncBanner.kind) {
                        SyncBannerKind.OFFLINE -> m3.secondaryContainer
                        SyncBannerKind.SYNCING -> m3.tertiaryContainer
                        SyncBannerKind.SYNCED -> m3.primaryContainer
                    }
                    val bannerFg = when (syncBanner.kind) {
                        SyncBannerKind.OFFLINE -> m3.onSecondaryContainer
                        SyncBannerKind.SYNCING -> m3.onTertiaryContainer
                        SyncBannerKind.SYNCED -> m3.onPrimaryContainer
                    }
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = bannerBg,
                        modifier = Modifier.align(Alignment.CenterHorizontally).padding(bottom = 8.dp),
                    ) {
                        Text(
                            syncBanner.text,
                            color = bannerFg,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 4.dp),
                        )
                    }
                }

                // Non-blocking dismissible banner for incoming desktop approval requests
                val unackApprovals = remember(liveApprovals, dismissedApprovalIds) {
                    unacknowledgedApprovals(liveApprovals, dismissedApprovalIds)
                }
                AnimatedVisibility(
                    visible = unackApprovals.isNotEmpty() && selectedTab != 1,
                    enter = fadeIn(tween(180)) + slideInVertically { -it / 2 },
                    exit = fadeOut(tween(180)) + slideOutVertically { -it / 2 },
                ) {
                    Surface(
                        shape = RoundedCornerShape(16.dp),
                        color = m3.primaryContainer,
                        border = BorderStroke(1.dp, m3.primary.copy(alpha = 0.25f)),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(bottom = 8.dp),
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Icon(
                                Icons.Rounded.NotificationsActive,
                                contentDescription = null,
                                tint = m3.onPrimaryContainer,
                                modifier = Modifier.size(18.dp),
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                "收到 ${unackApprovals.size} 条待处理桌面审批请求",
                                color = m3.onPrimaryContainer,
                                fontSize = 12.5.sp,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f),
                            )
                            TextButton(
                                onClick = { selectedTab = 1 },
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                            ) {
                                Text("查看", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                            }
                            IconButton(
                                onClick = {
                                    dismissedApprovalIds = dismissedApprovalIds + unackApprovals.map { it.requestId }
                                },
                                modifier = Modifier.size(28.dp),
                            ) {
                                Icon(
                                    Icons.Rounded.Close,
                                    contentDescription = "忽略提示",
                                    tint = m3.onPrimaryContainer,
                                    modifier = Modifier.size(16.dp),
                                )
                            }
                        }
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
                            toastMsg = "已立即清空剪贴板"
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
                                    placeholder = { Text("搜索密码、银行卡、安全笔记...", fontSize = 13.sp, color = m3.textMuted) },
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
                                                val syncedSize = replayOutboxAndPull(r, fullPull = true, showSyncedBannerOnFlush = true)
                                                if (syncedSize != null) {
                                                    if (toastMsg == null || !toastMsg!!.startsWith("检测到多端冲突")) {
                                                        toastMsg = "已从服务器同步 $syncedSize 条加密记录"
                                                    }
                                                } else {
                                                    toastMsg = "同步失败（当前显示离线加密缓存，待同步 ${pendingOutbox.size} 项）"
                                                }
                                            } catch (_: SessionRevokedException) {
                                                // Already locked
                                            } catch (_: AccountLoginLockedException) {
                                                // Already locked
                                            } catch (e: Exception) {
                                                offlineMode = true
                                                toastMsg = "同步失败（当前显示离线加密缓存）：${e.message}"
                                            }
                                        }
                                    },
                                ) {
                                    Icon(Icons.Rounded.Sync, "同步", tint = m3.primary)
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
                                "all" to "全部",
                                "login" to "登录",
                                "card" to "银行卡",
                                "note" to "笔记",
                                "fav" to "星标",
                                "trash" to if (trashedServices.isNotEmpty()) "回收站 (${trashedServices.size})" else "回收站",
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
                                    Text("暂无匹配条目", fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = m3.textMuted)
                                    Spacer(Modifier.height(4.dp))
                                    Text("点击右下角「+」新建或点右上角同步云端", fontSize = 12.sp, color = m3.textMuted)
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
                                        "card" -> "银行卡"
                                        "note" -> "笔记"
                                        else -> if (svc.accounts.size > 1) "${svc.accounts.size}号" else "登录"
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
                                                    sub.ifBlank { svc.url.ifBlank { "加密条目" } },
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
                        Text("电脑端协同审批", fontSize = 24.sp, fontWeight = FontWeight.Bold, color = m3.text)
                        Text("支持 Windows 一键免密登录授权与高敏操作审批（扫脸 / 锁屏验证）", fontSize = 12.sp, color = m3.textMuted)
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
                                    Text("暂无待审批的电脑端请求", fontWeight = FontWeight.SemiBold, color = m3.text)
                                    Spacer(Modifier.height(4.dp))
                                    Text("每 3 秒静默监听零知识同步中继队列", fontSize = 12.sp, color = m3.textMuted)
                                }
                            }
                        } else {
                            LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                                items(liveApprovals, key = { it.requestId }) { req ->
                                    val remSec = ((req.expiresAt - nowMs) / 1000L).coerceAtLeast(0L)
                                    val progress = (remSec.toFloat() / 60f).coerceIn(0f, 1f)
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
                                                        "X25519 端到端免密登录授权",
                                                        fontSize = 11.sp,
                                                        fontWeight = FontWeight.Bold,
                                                        color = m3.onTertiaryContainer,
                                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                                                    )
                                                }
                                            }
                                            Text(req.actionTitle, fontWeight = FontWeight.Bold, fontSize = 16.sp, color = m3.text)
                                            if (req.actionDetail.isNotBlank()) {
                                                Spacer(Modifier.height(4.dp))
                                                Text(req.actionDetail, fontSize = 12.sp, color = m3.textMuted)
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
                                                                toastMsg = "已拒绝该电脑端请求"
                                                            } catch (e: Exception) {
                                                                toastMsg = e.message
                                                            }
                                                        }
                                                    },
                                                    colors = ButtonDefaults.buttonColors(containerColor = m3.errorContainer, contentColor = m3.onErrorContainer),
                                                    shape = RoundedCornerShape(999.dp),
                                                    modifier = Modifier.weight(1f),
                                                ) {
                                                    Text("拒绝", fontWeight = FontWeight.SemiBold)
                                                }
                                                Button(
                                                    onClick = {
                                                        val r = ring ?: return@Button
                                                        AndroidSecurity.authenticateBiometric(
                                                            activity = activity,
                                                            title = if (req.isRemoteLogin) "扫脸授权电脑免密登录" else "扫脸 / 锁屏批准电脑请求",
                                                            subtitle = req.actionTitle,
                                                            onSuccess = {
                                                                scope.launch {
                                                                    try {
                                                                        withValidToken(r) { client, t ->
                                                                            client.respondApproval(t, r, req, true)
                                                                        }
                                                                        pendingApprovals = pendingApprovals.filterNot { it.requestId == req.requestId }
                                                                        toastMsg = if (req.isRemoteLogin) {
                                                                            "已通过 X25519 端到端通道安全放行电脑登录！"
                                                                        } else {
                                                                            "已签名批准电脑端请求！"
                                                                        }
                                                                    } catch (e: Exception) {
                                                                        toastMsg = e.message
                                                                    }
                                                                }
                                                            },
                                                            onError = { err -> toastMsg = "身份验证未通过：$err" },
                                                        )
                                                    },
                                                    shape = RoundedCornerShape(999.dp),
                                                    modifier = Modifier.weight(1.5f),
                                                ) {
                                                    Icon(Icons.Rounded.Face, null, modifier = Modifier.size(18.dp))
                                                    Spacer(Modifier.width(6.dp))
                                                    Text(if (req.isRemoteLogin) "扫脸放行登录" else "扫脸 / 锁屏批准", fontWeight = FontWeight.SemiBold)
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
                                Text("安全雷达与主动防御", fontSize = 24.sp, fontWeight = FontWeight.Bold, color = m3.text)
                            }
                            // 1. Health Score Card
                            item {
                                Surface(
                                    shape = RoundedCornerShape(24.dp),
                                    color = m3.primaryContainer,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Column(Modifier.padding(20.dp)) {
                                        Text("安全健康评分", fontSize = 12.sp, color = m3.onPrimaryContainer.copy(alpha = 0.8f))
                                        Row(verticalAlignment = Alignment.Bottom) {
                                            Text("$healthScore", fontSize = 36.sp, fontWeight = FontWeight.Bold, color = m3.onPrimaryContainer)
                                            Text(" / 100", fontSize = 15.sp, color = m3.onPrimaryContainer.copy(alpha = 0.7f), modifier = Modifier.padding(bottom = 6.dp))
                                        }
                                        Spacer(Modifier.height(4.dp))
                                        Text(
                                            "弱密码 ${weakServices.size} · 未开 2FA ${no2faServices.size} · 总条目 ${activeServices.size}",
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
                                            Text("远程一键熔断所有电脑", fontWeight = FontWeight.Bold, fontSize = 15.sp, color = m3.onErrorContainer, modifier = Modifier.weight(1f))
                                            Surface(shape = RoundedCornerShape(999.dp), color = m3.error) {
                                                Text(
                                                    "会话 v$sessionVersion",
                                                    fontSize = 11.sp,
                                                    fontWeight = FontWeight.Bold,
                                                    color = Color.White,
                                                    modifier = Modifier.padding(horizontal = 9.dp, vertical = 2.dp),
                                                )
                                            }
                                        }
                                        Spacer(Modifier.height(6.dp))
                                        Text(
                                            "怀疑电脑离身未锁屏或遭入侵？一键吊销全网会话版本并销毁电脑端快捷登录凭证，电脑将在 5 秒内强制擦除内存锁屏（本机保持在线）。",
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
                                                    title = "验证身份以执行远程一键熔断",
                                                    subtitle = "将立即踢下线所有 Windows 电脑会话",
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
                                                                toastMsg = "已触发全网远程熔断（v$nextSv）并锁定新设备登录！所有电脑端将在 5 秒内强制锁屏"
                                                            } catch (e: Exception) {
                                                                toastMsg = "熔断失败：${e.message}"
                                                            } finally {
                                                                revokingAll = false
                                                            }
                                                        }
                                                    },
                                                    onError = { err -> toastMsg = "身份验证未通过：$err" },
                                                )
                                            },
                                            enabled = !revokingAll,
                                            colors = ButtonDefaults.buttonColors(containerColor = m3.error, contentColor = Color.White),
                                            shape = RoundedCornerShape(999.dp),
                                            modifier = Modifier.fillMaxWidth().height(44.dp),
                                        ) {
                                            Icon(Icons.Rounded.PowerSettingsNew, null, modifier = Modifier.size(18.dp))
                                            Spacer(Modifier.width(6.dp))
                                            Text(if (revokingAll) "正在执行全网熔断..." else "扫脸 / 锁屏验证并一键熔断所有电脑", fontWeight = FontWeight.Bold, fontSize = 13.sp)
                                        }
                                        if (loginLocked) {
                                            Spacer(Modifier.height(10.dp))
                                            OutlinedButton(
                                                onClick = {
                                                    val r = ring ?: return@OutlinedButton
                                                    if (unlockingLogin) return@OutlinedButton
                                                    AndroidSecurity.authenticateBiometric(
                                                        activity = activity,
                                                        title = "验证身份以解除新设备登录锁定",
                                                        subtitle = "建议在确认安全后解除锁定，或优先修改主密码",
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
                                                                    toastMsg = "已解除账号登录锁定，新设备现可正常验证登录"
                                                                } catch (e: Exception) {
                                                                    toastMsg = "解除锁定失败：${e.message}"
                                                                } finally {
                                                                    unlockingLogin = false
                                                                }
                                                            }
                                                        },
                                                        onError = { err -> toastMsg = "身份验证未通过：$err" },
                                                    )
                                                },
                                                enabled = !unlockingLogin,
                                                shape = RoundedCornerShape(999.dp),
                                                modifier = Modifier.fillMaxWidth().height(42.dp),
                                            ) {
                                                Icon(Icons.Rounded.LockOpen, null, modifier = Modifier.size(18.dp))
                                                Spacer(Modifier.width(6.dp))
                                                Text(
                                                    if (unlockingLogin) "正在解除登录锁定..." else "当前已锁定新登录 · 点击解除锁定",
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
                                    Text("实时安全事件雷达", fontWeight = FontWeight.Bold, fontSize = 15.sp, color = m3.text, modifier = Modifier.weight(1f))
                                    Text("服务器实时审计", fontSize = 11.sp, color = m3.textMuted)
                                }
                            }
                            if (securityEvents.isEmpty()) {
                                item {
                                    Surface(shape = RoundedCornerShape(20.dp), color = m3.surfaceLow, modifier = Modifier.fillMaxWidth()) {
                                        Text(
                                            "暂无安全事件记录（登录、失败尝试、蜜罐或熔断操作均会实时推送到此）",
                                            fontSize = 12.sp,
                                            color = m3.textMuted,
                                            modifier = Modifier.padding(16.dp),
                                        )
                                    }
                                }
                            } else {
                                items(securityEvents.take(15), key = { it.id }) { ev ->
                                    val (tagLabel, isCritical, isWarn) = when (ev.eventType) {
                                        "honey_tripwire" -> Triple("蜜罐诱饵告警", true, false)
                                        "duress_triggered" -> Triple("胁迫密码触发", true, false)
                                        "runtime_tamper" -> Triple("运行时篡改拦截", true, false)
                                        "login_fail" -> Triple("密码/签名校验失败", false, true)
                                        "remote_revoke" -> Triple("远程一键熔断", false, true)
                                        "login_unlocked" -> Triple("手动解除登录锁定", false, false)
                                        "rekey_unlock" -> Triple("主密码轮换并解锁", false, false)
                                        else -> Triple("安全登录通过", false, false)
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
                                    val geo = listOf(ev.ipCountry, ev.ipCity).filter { it.isNotBlank() && it != "Unknown" }.joinToString(" · ").ifBlank { "边缘节点" }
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
                                                    ev.deviceName,
                                                    fontSize = 12.sp,
                                                    fontWeight = FontWeight.SemiBold,
                                                    color = m3.text,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                    modifier = Modifier.weight(1f),
                                                )
                                                Text(relativeSyncLabel(ev.createdAt), fontSize = 11.sp, color = m3.textMuted)
                                            }
                                            Spacer(Modifier.height(5.dp))
                                            Text(ev.detail, fontSize = 12.sp, color = m3.text)
                                            Text("来源地区：$geo", fontSize = 11.sp, color = m3.textMuted)
                                        }
                                    }
                                }
                            }
                            // 4. Vault Password Risk List
                            item {
                                Text("账密体检建议", fontWeight = FontWeight.Bold, fontSize = 15.sp, color = m3.text, modifier = Modifier.padding(top = 6.dp))
                            }
                            if (risks.isEmpty()) {
                                item {
                                    Surface(shape = RoundedCornerShape(20.dp), color = m3.surfaceLow, modifier = Modifier.fillMaxWidth()) {
                                        Text(
                                            "密码库健康状态优秀，未检测到弱密码风险！",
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
                                                    if (isWeak) "密码强度偏弱，建议升级" else "未开启 2FA 动态口令",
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
                                                Text("修复", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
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
                        val (_, lbl, bits) = AegisCrypto.evaluateStrength(genPreview)
                        val crack = AegisCrypto.crackTimeLabel(bits)

                        Column(modifier = Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                            Text("密码生成器 Pro", fontSize = 24.sp, fontWeight = FontWeight.Bold, color = m3.text)

                            // Mode Segmented Pill
                            Surface(
                                shape = RoundedCornerShape(999.dp),
                                color = m3.surfaceContainer,
                                border = BorderStroke(1.dp, m3.outlineVariant),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(Modifier.padding(3.dp)) {
                                    listOf(false to "随机字符密码", true to "易记密码短语").forEach { (isPhrase, label) ->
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
                                            Text("刷新")
                                        }
                                        Button(
                                            onClick = { copyTracked("强密码", genPreview) },
                                            shape = RoundedCornerShape(999.dp),
                                            modifier = Modifier.weight(1.3f),
                                        ) {
                                            Icon(Icons.Rounded.ContentCopy, null, modifier = Modifier.size(16.dp))
                                            Spacer(Modifier.width(4.dp))
                                            Text("安全复制")
                                        }
                                    }
                                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                        Text("密码熵：$bits bits ($lbl)", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = m3.primary)
                                        Text("破解耗时：$crack", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = m3.success)
                                    }
                                }
                            }

                            // Controls Card
                            Surface(shape = RoundedCornerShape(24.dp), color = m3.surfaceLow, modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    if (!genPassphraseMode) {
                                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                            Text("密码长度", fontSize = 13.sp, fontWeight = FontWeight.Medium, color = m3.text)
                                            Text("$genLength 位", fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, color = m3.primary)
                                        }
                                        Slider(
                                            value = genLength.toFloat(),
                                            onValueChange = { genLength = it.toInt(); regen() },
                                            valueRange = 10f..40f,
                                        )
                                        listOf(
                                            Triple("大写字母 A-Z", genUpper) { v: Boolean -> genUpper = v; regen() },
                                            Triple("小写字母 a-z", genLower) { v: Boolean -> genLower = v; regen() },
                                            Triple("数字 0-9", genNum) { v: Boolean -> genNum = v; regen() },
                                            Triple("特殊符号 !@#$", genSym) { v: Boolean -> genSym = v; regen() },
                                        ).forEach { (title, checked, onChange) ->
                                            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                                                Text(title, fontSize = 13.sp, color = m3.text)
                                                Switch(checked = checked, onCheckedChange = onChange)
                                            }
                                        }
                                    } else {
                                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                            Text("单词数量", fontSize = 13.sp, fontWeight = FontWeight.Medium, color = m3.text)
                                            Text("$genWordCount 词", fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, color = m3.primary)
                                        }
                                        Slider(
                                            value = genWordCount.toFloat(),
                                            onValueChange = {
                                                genWordCount = kotlin.math.round(it)
                                                    .toInt()
                                                    .coerceIn(PASSPHRASE_MIN_WORDS, PASSPHRASE_MAX_WORDS)
                                                regen()
                                            },
                                            valueRange = PASSPHRASE_MIN_WORDS.toFloat()..PASSPHRASE_MAX_WORDS.toFloat(),
                                        )
                                        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                                            Text("首字母大写", fontSize = 13.sp, color = m3.text)
                                            Switch(checked = genCapitalize, onCheckedChange = { genCapitalize = it; regen() })
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // ===== TAB 4: SETTINGS & SHIELD =====
                    4 -> {
                        Column(modifier = Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            Text("Android 安全与外观设置", fontSize = 24.sp, fontWeight = FontWeight.Bold, color = m3.text)

                            // Sync Health Status Dashboard (Feature F)
                            val syncAgeLbl = remember(tickSec, lastSyncAtMs) { relativeSyncLabel(lastSyncAtMs) }
                            Surface(shape = RoundedCornerShape(22.dp), color = m3.surfaceLow, modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                                        Text("同步健康状态面板", fontWeight = FontWeight.Bold, fontSize = 14.sp, color = m3.text)
                                        Surface(
                                            shape = RoundedCornerShape(999.dp),
                                            color = if (!offlineMode) m3.primaryContainer else m3.tertiaryContainer,
                                        ) {
                                            Text(
                                                if (!offlineMode) "云端在线" else "离线缓存",
                                                fontSize = 11.sp,
                                                fontWeight = FontWeight.Bold,
                                                color = if (!offlineMode) m3.onPrimaryContainer else m3.onTertiaryContainer,
                                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 3.dp),
                                            )
                                        }
                                    }
                                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                        Text("当前账号", fontSize = 12.sp, color = m3.textMuted)
                                        Text(email.ifBlank { "未绑定" }, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = m3.text)
                                    }
                                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                        Text("本地加密密文缓存", fontSize = 12.sp, color = m3.textMuted)
                                        Text("有效 ${activeServices.size} 条 · 回收站 ${trashedServices.size} 条", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = m3.text)
                                    }
                                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                        Text("上次成功同步", fontSize = 12.sp, color = m3.textMuted)
                                        Text(syncAgeLbl, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = m3.primary)
                                    }
                                    if (pendingOutbox.isNotEmpty()) {
                                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                            Text("待同步离线修改", fontSize = 12.sp, color = m3.textMuted)
                                            Text("${pendingOutbox.size} 项加密队列中", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = m3.onTertiaryContainer)
                                        }
                                    }
                                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                        Text("加密协议校验", fontSize = 12.sp, color = m3.textMuted)
                                        Text("严格 AAD · 防跨条移植已启用", fontSize = 11.5.sp, fontWeight = FontWeight.Medium, color = m3.success)
                                    }
                                }
                            }

                            // Material You Theme Card
                            Surface(shape = RoundedCornerShape(22.dp), color = m3.surfaceLow, modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                                    Text("Material You 动态取色", fontWeight = FontWeight.Bold, fontSize = 14.sp, color = m3.text)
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
                                                Text(s.displayName, fontSize = 11.sp, color = if (active) m3.primary else m3.textMuted)
                                            }
                                        }
                                    }
                                    HorizontalDivider(color = m3.outlineVariant.copy(alpha = 0.5f))
                                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                                        Text("深色模式", fontSize = 13.5.sp, fontWeight = FontWeight.Medium, color = m3.text)
                                        Switch(checked = darkMode, onCheckedChange = { onThemeChange(seed, it) })
                                    }
                                }
                            }

                            // Persistent Login & Face Unlock Card
                            Surface(shape = RoundedCornerShape(22.dp), color = m3.surfaceLow, modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                                    Text("持久化登录与扫脸认证", fontWeight = FontWeight.Bold, fontSize = 14.sp, color = m3.text)
                                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                                        Column(Modifier.weight(1f).padding(end = 10.dp)) {
                                            Text("保持持久化登录", fontSize = 13.5.sp, fontWeight = FontWeight.Medium, color = m3.text)
                                            Text("由 Android Keystore 硬件芯片加密托管会话密钥，手机打开即用免每次输主密码", fontSize = 11.sp, color = m3.textMuted)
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
                                                    toastMsg = "已开启手机端硬件加密持久化登录"
                                                } else {
                                                    AndroidSecurity.clearKeyRingHardware(activity)
                                                    hasSavedKeyRing = false
                                                    toastMsg = "已关闭持久化登录（后台将自动擦除会话）"
                                                }
                                            },
                                        )
                                    }
                                    if (persistentLogin) {
                                        HorizontalDivider(color = m3.outlineVariant.copy(alpha = 0.5f))
                                        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                                            Column(Modifier.weight(1f).padding(end = 10.dp)) {
                                                Text("打开 App 时需系统硬件认证", fontSize = 13.5.sp, fontWeight = FontWeight.Medium, color = m3.text)
                                                Text("开启后将由 Android Keystore TEE 硬件芯片强制门控（未通过生物识别或锁屏密码，底层密钥拒绝解封）", fontSize = 11.sp, color = m3.textMuted)
                                            }
                                            Switch(
                                                checked = requireBiometricOnOpen,
                                                onCheckedChange = { enabled ->
                                                    val currentR = ring
                                                    if (enabled && currentR != null) {
                                                        AndroidSecurity.authenticateBiometric(
                                                            activity = activity,
                                                            title = "启用 Keystore 硬件认证门控",
                                                            subtitle = "验证强生物识别或锁屏密码以封存硬件受保护密钥",
                                                            requireHardwareStrong = true,
                                                            onSuccess = {
                                                                try {
                                                                    AndroidSecurity.saveKeyRingHardware(activity, currentR, requireHardwareAuth = true)
                                                                    requireBiometricOnOpen = true
                                                                    AndroidSecurity.saveRequireBiometricOnOpen(activity, true)
                                                                    hasSavedKeyRing = true
                                                                    toastMsg = "已启用 Android Keystore 硬件用户认证门控"
                                                                } catch (e: Exception) {
                                                                    toastMsg = "硬件密钥封装失败：${e.message}"
                                                                }
                                                            },
                                                            onError = { err -> toastMsg = "未通过认证，保持原设置：$err" },
                                                        )
                                                    } else {
                                                        requireBiometricOnOpen = false
                                                        AndroidSecurity.saveRequireBiometricOnOpen(activity, false)
                                                        currentR?.let {
                                                            AndroidSecurity.saveKeyRingHardware(activity, it, requireHardwareAuth = false)
                                                            hasSavedKeyRing = true
                                                        }
                                                        toastMsg = "已切换为打开即用"
                                                    }
                                                },
                                            )
                                        }
                                    }
                                }
                            }

                            // System Autofill Status & Setup Card
                            val lifecycleOwner = LocalLifecycleOwner.current
                            val autofillManager = remember(activity) {
                                activity.getSystemService(AutofillManager::class.java)
                            }
                            var autofillSupported by remember(autofillManager) {
                                mutableStateOf(autofillManager?.isAutofillSupported == true)
                            }
                            var autofillEnabled by remember(autofillManager) {
                                mutableStateOf(autofillManager?.hasEnabledAutofillServices() == true)
                            }
                            DisposableEffect(lifecycleOwner, autofillManager) {
                                val observer = LifecycleEventObserver { _, event ->
                                    if (event == Lifecycle.Event.ON_RESUME) {
                                        autofillSupported = autofillManager?.isAutofillSupported == true
                                        autofillEnabled = autofillManager?.hasEnabledAutofillServices() == true
                                    }
                                }
                                lifecycleOwner.lifecycle.addObserver(observer)
                                onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
                            }
                            Surface(shape = RoundedCornerShape(22.dp), color = m3.surfaceLow, modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                    Row(
                                        Modifier.fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                    ) {
                                        Text("系统自动填充服务", fontWeight = FontWeight.Bold, fontSize = 14.sp, color = m3.text)
                                        Surface(
                                            shape = RoundedCornerShape(999.dp),
                                            color = if (autofillEnabled) m3.successContainer else m3.tertiaryContainer,
                                        ) {
                                            Text(
                                                when {
                                                    !autofillSupported -> "设备不支持"
                                                    autofillEnabled -> "已启用"
                                                    else -> "未启用"
                                                },
                                                fontSize = 11.sp,
                                                fontWeight = FontWeight.Bold,
                                                color = if (autofillEnabled) m3.success else m3.onTertiaryContainer,
                                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 3.dp),
                                            )
                                        }
                                    }
                                    Text(
                                        if (autofillEnabled) {
                                            "AegisVault 已设为当前系统自动填充服务，支持生物识别解锁填充、手动搜索选号与新登录自动保存。"
                                        } else {
                                            "启用后可在其他 App 和浏览器中一键填充账号密码，并在提交新登录时加密保存到密码库。"
                                        },
                                        fontSize = 11.5.sp,
                                        color = m3.textMuted,
                                    )
                                    Button(
                                        onClick = {
                                            try {
                                                val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
                                                    data = Uri.parse("package:${activity.packageName}")
                                                }
                                                activity.startActivity(intent)
                                            } catch (_: Exception) {
                                                toastMsg = "无法直接打开系统自动填充设置，请在系统设置中手动选择 AegisVault"
                                            }
                                        },
                                        enabled = autofillSupported,
                                        shape = RoundedCornerShape(999.dp),
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Text(
                                            if (autofillEnabled) "管理或切换系统自动填充服务" else "一键开启系统自动填充",
                                            fontSize = 12.5.sp,
                                            fontWeight = FontWeight.SemiBold,
                                        )
                                    }
                                }
                            }

                            // Custom Cloud Database / Sync Node URL Card
                            Surface(shape = RoundedCornerShape(22.dp), color = m3.surfaceLow, modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                    Text("自定义同步服务器地址", fontWeight = FontWeight.Bold, fontSize = 14.sp, color = m3.text)
                                    Text("支持任意兼容 v2 协议的自托管服务器（VPS / Docker / Cloudflare Workers，3 秒无感同步）", fontSize = 11.5.sp, color = m3.textMuted)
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
                                                toastMsg = "已恢复默认同步节点"
                                            },
                                            shape = RoundedCornerShape(999.dp),
                                            modifier = Modifier.weight(1f),
                                        ) {
                                            Text("恢复默认", fontSize = 12.sp)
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
                                                            val mergeRes = mergeAuthenticatedRecords(emptyList(), recs, r)
                                                            lastPullSince = mergeRes.maxAcceptedUpdatedAt
                                                            cachedRecords = mergeRes.records
                                                            services = parseSummaries(mergeRes.records, r)
                                                            AndroidSecurity.saveOfflineCache(activity, email, saltB64, wrappedVaultKey, AegisCrypto.createCanary(r), mergeRes.records, lastPullSince)
                                                            toastMsg = "自定义同步地址已保存并同步 ${services.size} 条记录"
                                                        } catch (e: Exception) {
                                                            toastMsg = "地址已保存，同步提示：${e.message}"
                                                        }
                                                    }
                                                } else {
                                                    toastMsg = "自定义同步地址已保存"
                                                }
                                            },
                                            shape = RoundedCornerShape(999.dp),
                                            modifier = Modifier.weight(1.3f),
                                        ) {
                                            Text("保存并同步", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                        }
                                    }
                                }
                            }

                            // Master Password Rotation Card (v2 instant VaultKey re-wrap)
                            Surface(shape = RoundedCornerShape(22.dp), color = m3.surfaceLow, modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                    Text("修改主密码（v2 原位密钥轮换）", fontWeight = FontWeight.Bold, fontSize = 14.sp, color = m3.text)
                                    Text(
                                        "生成全新随机盐值并重封 256-bit VaultKey，无需重加密密码库条目；轮换后立即刷新当前会话并吊销其他设备的旧会话",
                                        fontSize = 11.5.sp,
                                        color = m3.textMuted,
                                    )
                                    val cachedHwSk = remember(ring, email) { AndroidSecurity.loadSecretKeyHardware(activity) }
                                    if (cachedHwSk.isNullOrBlank()) {
                                        OutlinedTextField(
                                            value = rekeySecretKeyInput,
                                            onValueChange = { rekeySecretKeyInput = it },
                                            label = { Text("当前 256-bit Secret Key") },
                                            singleLine = true,
                                            visualTransformation = PasswordVisualTransformation(),
                                            shape = RoundedCornerShape(14.dp),
                                            modifier = Modifier.fillMaxWidth(),
                                        )
                                    }
                                    OutlinedTextField(
                                        value = newMasterPw,
                                        onValueChange = { newMasterPw = it },
                                        label = { Text("新主密码（至少 8 位）") },
                                        singleLine = true,
                                        visualTransformation = if (showNewMasterPw) VisualTransformation.None else PasswordVisualTransformation(),
                                        trailingIcon = {
                                            IconButton(onClick = { showNewMasterPw = !showNewMasterPw }) {
                                                Icon(
                                                    if (showNewMasterPw) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                                    contentDescription = null,
                                                )
                                            }
                                        },
                                        shape = RoundedCornerShape(14.dp),
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                    if (newMasterPw.isNotEmpty()) {
                                        val (score, label, bits) = AegisCrypto.evaluateStrength(newMasterPw)
                                        val barColor = when (score) {
                                            0, 1 -> m3.error
                                            2 -> Color(0xFFF59E0B)
                                            else -> m3.success
                                        }
                                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                            LinearProgressIndicator(
                                                progress = { ((score + 1) / 5f).coerceIn(0.15f, 1f) },
                                                color = barColor,
                                                trackColor = m3.surfaceContainer,
                                                modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(999.dp)),
                                            )
                                            Text(
                                                "密码强度：$label（约 $bits bit · 预计破解：${AegisCrypto.crackTimeLabel(bits)}）",
                                                fontSize = 11.sp,
                                                color = barColor,
                                            )
                                        }
                                    }
                                    OutlinedTextField(
                                        value = confirmMasterPw,
                                        onValueChange = { confirmMasterPw = it },
                                        label = { Text("确认新主密码") },
                                        singleLine = true,
                                        visualTransformation = if (showConfirmMasterPw) VisualTransformation.None else PasswordVisualTransformation(),
                                        trailingIcon = {
                                            IconButton(onClick = { showConfirmMasterPw = !showConfirmMasterPw }) {
                                                Icon(
                                                    if (showConfirmMasterPw) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                                    contentDescription = null,
                                                )
                                            }
                                        },
                                        shape = RoundedCornerShape(14.dp),
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                    val pwMismatch = confirmMasterPw.isNotEmpty() && newMasterPw != confirmMasterPw
                                    if (pwMismatch) {
                                        Text("两次输入的新主密码不一致", fontSize = 11.5.sp, color = m3.error)
                                    }
                                    Button(
                                        enabled = !rekeyBusy && newMasterPw.length >= 8 && newMasterPw == confirmMasterPw,
                                        onClick = {
                                            val currentRing = ring ?: return@Button
                                            val resolvedSk = AndroidSecurity.loadSecretKeyHardware(activity)?.takeIf { it.isNotBlank() }
                                                ?: rekeySecretKeyInput.trim()
                                            if (resolvedSk.isBlank()) {
                                                toastMsg = "缺少 Secret Key，请填写后重试"
                                                return@Button
                                            }
                                            val pwToApply = newMasterPw
                                            AndroidSecurity.authenticateBiometric(
                                                activity = activity,
                                                title = "验证身份以轮换主密码",
                                                subtitle = "将重新派生主密钥并同步更新云端认证公钥",
                                                requireHardwareStrong = false,
                                                onSuccess = {
                                                    rekeyBusy = true
                                                    scope.launch {
                                                        try {
                                                            val res = if (serverUrl.isNotBlank()) {
                                                                withValidToken(currentRing) { client, tok ->
                                                                    client.rekeyMasterPassword(
                                                                        email = email,
                                                                        currentRing = currentRing,
                                                                        currentToken = tok,
                                                                        newMasterPassword = pwToApply,
                                                                        secretKey = resolvedSk,
                                                                        deviceName = "Android",
                                                                    )
                                                                }
                                                            } else {
                                                                withContext(Dispatchers.IO) {
                                                                    CloudflareSyncClient(AndroidSecurity.DEFAULT_SERVER_URL)
                                                                        .rekeyLocalOnly(email, currentRing, pwToApply, resolvedSk)
                                                                }
                                                            }
                                                            val oldRing = ring
                                                            ring = res.newRing
                                                            saltB64 = res.newSaltB64
                                                            wrappedVaultKey = res.newWrappedVaultKey
                                                            token = res.freshToken
                                                            offlineMode = (res.freshToken == null)
                                                            if (res.sessionVersion > 0) sessionVersion = res.sessionVersion
                                                            loginLocked = false
                                                            onKeyRingChanged(res.newRing)
                                                            if (persistentLogin) {
                                                                val hwGated = AndroidSecurity.isKeyRingHardwareAuthGated(activity)
                                                                AndroidSecurity.saveKeyRingHardware(activity, res.newRing, requireHardwareAuth = hwGated)
                                                                hasSavedKeyRing = true
                                                            }
                                                            AndroidSecurity.saveOfflineCache(
                                                                activity,
                                                                email,
                                                                res.newSaltB64,
                                                                res.newWrappedVaultKey,
                                                                AegisCrypto.createCanary(res.newRing),
                                                                cachedRecords,
                                                                lastPullSince,
                                                            )
                                                            oldRing?.wipe()
                                                            newMasterPw = ""
                                                            confirmMasterPw = ""
                                                            rekeySecretKeyInput = ""
                                                            toastMsg = if (res.synced) {
                                                                "主密码已轮换并同步云端，旧会话已自动失效"
                                                            } else {
                                                                "主密码已在本地轮换并更新硬件缓存"
                                                            }
                                                        } catch (e: Exception) {
                                                            toastMsg = "主密码轮换失败：${e.message ?: "请检查网络后重试"}"
                                                        } finally {
                                                            rekeyBusy = false
                                                        }
                                                    }
                                                },
                                                onError = { err -> toastMsg = "身份验证未通过：$err" },
                                            )
                                        },
                                        shape = RoundedCornerShape(999.dp),
                                        modifier = Modifier.fillMaxWidth().height(44.dp),
                                    ) {
                                        Text(
                                            if (rekeyBusy) "正在 Argon2id 派生并同步..." else "验证身份并轮换主密码",
                                            fontSize = 13.sp,
                                            fontWeight = FontWeight.SemiBold,
                                        )
                                    }
                                }
                            }

                            // Encrypted Cold Backup Export & Import Card (v2, SAF)
                            Surface(shape = RoundedCornerShape(22.dp), color = m3.surfaceLow, modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                    Text("加密冷备份导出与导入 (v2)", fontWeight = FontWeight.Bold, fontSize = 14.sp, color = m3.text)
                                    Text(
                                        "采用系统存储访问框架（SAF）导出或导入 aegis-cold-backup-v2 密文文件，不含任何明文密码，与 Windows 桌面端完全互通",
                                        fontSize = 11.5.sp,
                                        color = m3.textMuted,
                                    )
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Button(
                                            onClick = {
                                                val currentRing = ring ?: return@Button
                                                val wvk = wrappedVaultKey
                                                if (wvk == null || saltB64.isBlank()) {
                                                    toastMsg = "当前缺少 VaultKey 封装元数据，请先完成一次联网同步"
                                                    return@Button
                                                }
                                                AndroidSecurity.authenticateBiometric(
                                                    activity = activity,
                                                    title = "验证身份以导出加密冷备份",
                                                    subtitle = "仅导出 v2 双层加密密文，不包含任何明文密码",
                                                    requireHardwareStrong = false,
                                                    onSuccess = {
                                                        pendingExportJson = ColdBackupCodec.exportBundleJson(
                                                            email = email,
                                                            saltB64 = saltB64,
                                                            serverUrl = serverUrl,
                                                            wrappedVaultKey = wvk,
                                                            canaryEnvelope = AegisCrypto.createCanary(currentRing),
                                                            records = cachedRecords,
                                                            lastPullSince = lastPullSince,
                                                            localOnly = offlineMode,
                                                        )
                                                        exportBackupLauncher.launch("aegis-vault-v2-backup.json")
                                                    },
                                                    onError = { err -> toastMsg = "身份验证未通过：$err" },
                                                )
                                            },
                                            shape = RoundedCornerShape(999.dp),
                                            modifier = Modifier.weight(1f),
                                        ) {
                                            Icon(Icons.Rounded.Download, null, modifier = Modifier.size(16.dp))
                                            Spacer(Modifier.width(6.dp))
                                            Text("导出冷备份", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                        }
                                        OutlinedButton(
                                            onClick = {
                                                pendingBackupForAuth = false
                                                importBackupLauncher.launch(arrayOf("application/json", "text/plain", "*/*"))
                                            },
                                            shape = RoundedCornerShape(999.dp),
                                            modifier = Modifier.weight(1f),
                                        ) {
                                            Icon(Icons.Rounded.Upload, null, modifier = Modifier.size(16.dp))
                                            Spacer(Modifier.width(6.dp))
                                            Text("导入冷备份", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                        }
                                    }
                                }
                            }

                            // Shield Status Card
                            Surface(shape = RoundedCornerShape(22.dp), color = m3.surfaceLow, modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Text("Android 纯原生安全盾牌", fontWeight = FontWeight.Bold, fontSize = 14.sp, color = m3.text)
                                    listOf(
                                        "100% 纯原生 Kotlin + Jetpack Compose（0 WebView）",
                                        "FLAG_SECURE 已启用（彻底屏蔽截屏、录屏与后台缩略图）",
                                        "Android Keystore 硬件 AES-256-GCM 加密托管密钥与持久化会话",
                                        "优先扫脸解锁 + 锁屏密码回退（签发电脑 X25519 免密登录）",
                                        "离线三层密文缓存已就绪（断网可查，联网自动 12h 续期同步）",
                                        "Android 13+ 敏感剪贴板隐藏预览 + 20 秒自动清空",
                                    ).forEach { line ->
                                        Row(verticalAlignment = Alignment.CenterVertically) {
                                            Icon(Icons.Rounded.CheckCircle, null, tint = m3.success, modifier = Modifier.size(16.dp))
                                            Spacer(Modifier.width(8.dp))
                                            Text(line, fontSize = 12.sp, color = m3.text)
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
                                    toastMsg = "已锁定并擦除内存密钥"
                                },
                                shape = RoundedCornerShape(999.dp),
                                modifier = Modifier.fillMaxWidth().height(46.dp),
                            ) {
                                Text("仅锁定（保留硬件密钥）", fontWeight = FontWeight.SemiBold)
                            }
                            Button(
                                onClick = {
                                    pendingConfirm = AndroidPendingConfirm.SettingsSignOut(
                                        accountEmail = email,
                                        isLocalOnly = serverUrl.isBlank(),
                                    )
                                },
                                colors = ButtonDefaults.buttonColors(containerColor = m3.errorContainer, contentColor = m3.onErrorContainer),
                                shape = RoundedCornerShape(999.dp),
                                modifier = Modifier.fillMaxWidth().height(46.dp),
                            ) {
                                Text("退出当前账号（清除本机密钥）", fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                }
                }
            }

            // Settings Cold Backup Import Merge vs Replace Confirmation Dialog
            val settingsBackup = pendingBackupBundle
            val currentUnlockedRing = ring
            if (settingsBackup != null && !pendingBackupForAuth && currentUnlockedRing != null) {
                val sameVaultKey = remember(settingsBackup, currentUnlockedRing) {
                    settingsBackup.meta.canaryEnvelope?.let { AegisCrypto.verifyCanary(it, currentUnlockedRing) } == true
                }
                AlertDialog(
                    onDismissRequest = {
                        if (!backupImportBusy) {
                            pendingBackupBundle = null
                            backupMasterPw = ""
                            backupSecretKey = ""
                        }
                    },
                    title = { Text("确认导入加密冷备份", fontWeight = FontWeight.Bold) },
                    text = {
                        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Text(
                                "备份账号：${settingsBackup.meta.email}\n包含 ${settingsBackup.records.size} 条加密记录。\n请选择「合并」以保留现有条目，或选择「替换」以覆盖本地密码库。",
                                fontSize = 12.sp,
                                color = m3.textMuted,
                            )
                            if (sameVaultKey) {
                                Surface(
                                    shape = RoundedCornerShape(10.dp),
                                    color = m3.primaryContainer,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(
                                        "已验证与当前密码库密钥一致，可直接安全导入",
                                        fontSize = 11.5.sp,
                                        color = m3.onPrimaryContainer,
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                    )
                                }
                            } else {
                                Text(
                                    "该备份来自不同的密钥或账号，请输入备份对应的主密码与 Secret Key 以解包校验：",
                                    fontSize = 11.5.sp,
                                    color = m3.error,
                                )
                                OutlinedTextField(
                                    value = backupSecretKey,
                                    onValueChange = { backupSecretKey = it },
                                    label = { Text("备份 Secret Key") },
                                    singleLine = true,
                                    visualTransformation = if (showBackupSecretKey) VisualTransformation.None else PasswordVisualTransformation(),
                                    trailingIcon = {
                                        IconButton(onClick = { showBackupSecretKey = !showBackupSecretKey }) {
                                            Icon(
                                                if (showBackupSecretKey) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                                contentDescription = null,
                                            )
                                        }
                                    },
                                    shape = RoundedCornerShape(12.dp),
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                OutlinedTextField(
                                    value = backupMasterPw,
                                    onValueChange = { backupMasterPw = it },
                                    label = { Text("备份主密码") },
                                    singleLine = true,
                                    visualTransformation = if (showBackupMasterPw) VisualTransformation.None else PasswordVisualTransformation(),
                                    trailingIcon = {
                                        IconButton(onClick = { showBackupMasterPw = !showBackupMasterPw }) {
                                            Icon(
                                                if (showBackupMasterPw) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                                contentDescription = null,
                                            )
                                        }
                                    },
                                    shape = RoundedCornerShape(12.dp),
                                    modifier = Modifier.fillMaxWidth(),
                                )
                            }
                        }
                    },
                    confirmButton = {
                        val credsReady = sameVaultKey || (backupMasterPw.isNotEmpty() && backupSecretKey.isNotBlank())
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(
                                enabled = !backupImportBusy && credsReady,
                                colors = ButtonDefaults.outlinedButtonColors(contentColor = m3.error),
                                onClick = {
                                    backupImportBusy = true
                                    val pwInput = backupMasterPw
                                    val skInput = backupSecretKey.trim()
                                    scope.launch {
                                        try {
                                            if (sameVaultKey) {
                                                val verified = withContext(Dispatchers.IO) {
                                                    settingsBackup.records.mapNotNull { rec ->
                                                        val ins = inspectAuthenticatedRecord(rec, currentUnlockedRing) ?: return@mapNotNull null
                                                        if (ins.first) rec.copy(deleted = true) else rec
                                                    }
                                                }
                                                cachedRecords = verified
                                                services = parseSummaries(verified, currentUnlockedRing)
                                                lastPullSince = 0L
                                                AndroidSecurity.saveOfflineCache(
                                                    activity,
                                                    email,
                                                    saltB64,
                                                    wrappedVaultKey,
                                                    AegisCrypto.createCanary(currentUnlockedRing),
                                                    verified,
                                                    0L,
                                                )
                                                toastMsg = "已替换本地密码库（共 ${services.size} 条有效记录）"
                                            } else {
                                                val restored = withContext(Dispatchers.IO) {
                                                    ColdBackupCodec.unlockBundle(settingsBackup, pwInput, skInput)
                                                }
                                                val oldRing = ring
                                                email = restored.email
                                                secretKey = skInput
                                                saltB64 = restored.saltB64
                                                wrappedVaultKey = restored.wrappedVaultKey
                                                if (settingsBackup.meta.serverUrl.isNotBlank()) {
                                                    serverUrl = settingsBackup.meta.serverUrl
                                                    AndroidSecurity.saveServerUrl(activity, settingsBackup.meta.serverUrl)
                                                }
                                                AndroidSecurity.saveEmail(activity, restored.email)
                                                AndroidSecurity.saveSecretKeyHardware(activity, skInput)
                                                if (persistentLogin) {
                                                    val hwGated = AndroidSecurity.isKeyRingHardwareAuthGated(activity)
                                                    AndroidSecurity.saveKeyRingHardware(activity, restored.ring, requireHardwareAuth = hwGated)
                                                    hasSavedKeyRing = true
                                                }
                                                AndroidSecurity.saveOfflineCache(
                                                    activity,
                                                    restored.email,
                                                    restored.saltB64,
                                                    restored.wrappedVaultKey,
                                                    restored.canaryEnvelope,
                                                    restored.records,
                                                    0L,
                                                )
                                                ring = restored.ring
                                                token = null
                                                offlineMode = true
                                                lastPullSince = 0L
                                                cachedRecords = restored.records
                                                services = parseSummaries(restored.records, restored.ring)
                                                onKeyRingChanged(restored.ring)
                                                oldRing?.wipe()
                                                toastMsg = "已切换并替换为冷备份密码库（${services.size} 条有效记录）"
                                            }
                                            pendingBackupBundle = null
                                            backupMasterPw = ""
                                            backupSecretKey = ""
                                        } catch (e: Exception) {
                                            toastMsg = "替换导入失败：${e.message ?: "请检查主密码与 Secret Key"}"
                                        } finally {
                                            backupMasterPw = ""
                                            backupImportBusy = false
                                        }
                                    }
                                },
                            ) {
                                Text("替换")
                            }
                            Button(
                                enabled = !backupImportBusy && credsReady,
                                onClick = {
                                    backupImportBusy = true
                                    val pwInput = backupMasterPw
                                    val skInput = backupSecretKey.trim()
                                    scope.launch {
                                        try {
                                            val incoming = withContext(Dispatchers.IO) {
                                                if (sameVaultKey) {
                                                    settingsBackup.records
                                                } else {
                                                    val src = ColdBackupCodec.unlockBundle(settingsBackup, pwInput, skInput)
                                                    try {
                                                        ColdBackupCodec.reencryptLiveRecordsForTarget(
                                                            src.records,
                                                            src.ring,
                                                            currentUnlockedRing,
                                                        )
                                                    } finally {
                                                        src.ring.wipe()
                                                    }
                                                }
                                            }
                                            val mergeRes = mergeAuthenticatedRecords(cachedRecords, incoming, currentUnlockedRing)
                                            cachedRecords = mergeRes.records
                                            services = parseSummaries(mergeRes.records, currentUnlockedRing)
                                            AndroidSecurity.saveOfflineCache(
                                                activity,
                                                email,
                                                saltB64,
                                                wrappedVaultKey,
                                                AegisCrypto.createCanary(currentUnlockedRing),
                                                mergeRes.records,
                                                lastPullSince,
                                            )
                                            pendingBackupBundle = null
                                            backupMasterPw = ""
                                            backupSecretKey = ""
                                            toastMsg = "已合并冷备份：新增/更新 ${mergeRes.changedItemIds.size} 条记录"
                                        } catch (e: Exception) {
                                            toastMsg = "合并导入失败：${e.message ?: "请检查主密码与 Secret Key"}"
                                        } finally {
                                            backupMasterPw = ""
                                            backupImportBusy = false
                                        }
                                    }
                                },
                            ) {
                                Text(if (backupImportBusy) "处理中..." else "合并")
                            }
                        }
                    },
                    dismissButton = {
                        TextButton(
                            enabled = !backupImportBusy,
                            onClick = {
                                pendingBackupBundle = null
                                backupMasterPw = ""
                                backupSecretKey = ""
                            },
                        ) {
                            Text("取消")
                        }
                    },
                )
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
                val activeUndo = undoTrashState
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = Color(0xE81C1C1E),
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .padding(bottom = 16.dp, start = 20.dp, end = 20.dp),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.padding(
                            start = 16.dp,
                            end = if (activeUndo != null) 8.dp else 16.dp,
                            top = if (activeUndo != null) 4.dp else 9.dp,
                            bottom = if (activeUndo != null) 4.dp else 9.dp,
                        ),
                    ) {
                        Text(
                            toastMsg!!,
                            color = Color.White,
                            fontSize = 12.sp,
                            modifier = Modifier.weight(1f, fill = false),
                        )
                        if (activeUndo != null) {
                            Spacer(Modifier.width(8.dp))
                            TextButton(
                                onClick = { restoreTrashedService(activeUndo) },
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 2.dp),
                            ) {
                                Text(
                                    "撤销",
                                    color = Color(0xFF93C5FD),
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Bold,
                                )
                            }
                        }
                    }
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
                                        toastMsg = "无法打开浏览器链接"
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
                                Icon(Icons.AutoMirrored.Rounded.OpenInNew, "打开网址", tint = m3.primary, modifier = Modifier.size(13.dp))
                            }
                        } else {
                            Text(activeDetailSvc.url.ifBlank { "零知识三层加密条目" }, fontSize = 12.sp, color = m3.textMuted)
                        }
                    }
                    IconButton(onClick = {
                        if (accObj != null) {
                            val accId = accObj.optString("id", "")
                            detailSheetId = null
                            editorTarget = AndroidEditorTarget.EditAccount(activeDetailSvc, accId)
                        }
                    }) {
                        Icon(Icons.Rounded.Edit, "编辑此号", tint = m3.primary)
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
                        scope.launch {
                            commitLocalFirstMutation(
                                r = currentRing,
                                itemId = svcId,
                                payloadJson = payloadStr,
                                baseRevision = baseRev,
                                deleted = false,
                                onlineSuccessToast = if (nextFav) "已加入星标" else "已取消星标",
                                offlineQueuedToast = if (nextFav) "已离线加入星标，联网后自动同步" else "已离线取消星标，联网后自动同步",
                            )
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
                            val arr = obj.optJSONArray("accounts")
                            val delId = accObj?.optString("id", "") ?: ""
                            val deletingSingleSub = arr != null && arr.length() > 1 && delId.isNotEmpty()
                            if (deletingSingleSub) {
                                val accLabel = accObj?.optString("label", "")
                                    ?.ifBlank { accObj.optString("username", "") }
                                    ?.ifBlank { "#${selAccIdx + 1}" }
                                    ?: "#${selAccIdx + 1}"
                                pendingConfirm = AndroidPendingConfirm.DeleteSubAccount(
                                    serviceId = svcId,
                                    serviceTitle = activeDetailSvc.title,
                                    accountId = delId,
                                    accountLabel = accLabel,
                                    decryptedObjJson = obj.toString(),
                                    baseRevision = baseRev,
                                )
                                return@IconButton
                            }

                            val nextObj = JSONObject(obj.toString()).apply {
                                put("trashedAt", now)
                                put("updatedAt", now)
                            }
                            val payloadStr = nextObj.toString()
                            undoTrashState = PendingTrashUndo(
                                serviceId = svcId,
                                serviceTitle = activeDetailSvc.title,
                                decryptedObjJson = obj.toString(),
                                fallbackRevision = baseRev,
                            )

                            trashSyncJob = scope.launch {
                                commitLocalFirstMutation(
                                    r = currentRing,
                                    itemId = svcId,
                                    payloadJson = payloadStr,
                                    baseRevision = baseRev,
                                    deleted = false,
                                    onlineSuccessToast = "已将「${activeDetailSvc.title}」移入回收站",
                                    offlineQueuedToast = "已离线将「${activeDetailSvc.title}」移入回收站，联网后自动同步",
                                    onAfterLocalApply = { detailSheetId = null },
                                )
                            }
                        }) {
                            Icon(Icons.Rounded.DeleteOutline, "删除", tint = m3.error)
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
                                "此条目位于回收站中，您可以立即还原或彻底粉碎销毁（不可恢复）",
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
                                        scope.launch {
                                            commitLocalFirstMutation(
                                                r = currentRing,
                                                itemId = svcId,
                                                payloadJson = payloadStr,
                                                baseRevision = baseRev,
                                                deleted = false,
                                                onlineSuccessToast = "已从回收站还原",
                                                offlineQueuedToast = "已离线还原，联网后自动同步",
                                                onAfterLocalApply = { detailSheetId = null },
                                            )
                                        }
                                    },
                                    shape = RoundedCornerShape(999.dp),
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Text("还原条目", fontWeight = FontWeight.SemiBold)
                                }
                                Button(
                                    onClick = {
                                        pendingConfirm = AndroidPendingConfirm.ShredService(
                                            serviceId = activeDetailSvc.id,
                                            serviceTitle = activeDetailSvc.title,
                                            baseRevision = activeDetailSvc.revision,
                                        )
                                    },
                                    colors = ButtonDefaults.buttonColors(containerColor = m3.error, contentColor = Color.White),
                                    shape = RoundedCornerShape(999.dp),
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Text("彻底粉碎销毁", fontWeight = FontWeight.SemiBold)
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
                            Text("追加子账号", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = m3.onPrimaryContainer)
                        }
                    }
                }

                // Fields Card
                if (accObj != null) {
                    val uname = accObj.optString("username", "")
                    val pw = accObj.optString("password", "")
                    val totpSec = accObj.optString("totpSecret", "")
                    val notes = accObj.optString("notes", "")
                    val (_, strLbl, _) = AegisCrypto.evaluateStrength(pw)

                    Surface(shape = RoundedCornerShape(20.dp), color = m3.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            val isCard = activeDetailSvc.category == "card"
                            val isNote = activeDetailSvc.category == "note"
                            if (uname.isNotBlank()) {
                                val displayUname = if (isCard) formatCardNumber(uname) else uname
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Column(Modifier.weight(1f)) {
                                        Text(
                                            if (isCard) "银行卡号（每 4 位分组显示）" else "用户名 / 账号",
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
                                                copyTracked("纯数字卡号", uname.filter { !it.isWhitespace() && it != '-' })
                                            } else {
                                                copyTracked("用户名", uname)
                                            }
                                        },
                                    ) {
                                        Text("复制", fontSize = 12.sp, color = m3.text, modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp))
                                    }
                                }
                            }
                            if (pw.isNotBlank()) {
                                HorizontalDivider(color = m3.outlineVariant.copy(alpha = 0.5f))
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Column(Modifier.weight(1f)) {
                                        Text(
                                            if (isCard) "PIN / 安全码 (CVV)" else "密码 · 强度：$strLbl",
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
                                        Icon(Icons.Rounded.ZoomIn, "大字模式", tint = m3.primary)
                                    }
                                    Button(
                                        onClick = { copyTracked("密码", pw) },
                                        shape = RoundedCornerShape(999.dp),
                                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp),
                                    ) {
                                        Text("复制", fontSize = 12.sp)
                                    }
                                }
                            }
                            if (totpSec.isNotBlank()) {
                                val totpValid = AegisCrypto.isValidTotpSecret(totpSec)
                                HorizontalDivider(color = m3.outlineVariant.copy(alpha = 0.5f))
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    TotpCountdownRing(
                                        secretBase32 = totpSec,
                                        m3 = m3,
                                        modifier = Modifier.weight(1f),
                                    )
                                    if (totpValid) {
                                        Surface(
                                            shape = RoundedCornerShape(999.dp),
                                            color = m3.surfaceLowest,
                                            modifier = Modifier.clickable {
                                                val (curCode, _) = AegisCrypto.generateTotp(totpSec)
                                                copyTracked("验证码", curCode.replace(" ", ""))
                                            },
                                        ) {
                                            Text("复制", fontSize = 12.sp, color = m3.text, modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp))
                                        }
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
                                                Text(fk.ifBlank { "自定义字段" }, fontSize = 11.sp, color = m3.textMuted)
                                                Text(fv, fontFamily = FontFamily.Monospace, fontSize = 13.sp, color = m3.text)
                                            }
                                            Surface(
                                                shape = RoundedCornerShape(999.dp),
                                                color = m3.surfaceLowest,
                                                modifier = Modifier.clickable { copyTracked(fk.ifBlank { "字段值" }, fv) },
                                            ) {
                                                Text("复制", fontSize = 12.sp, color = m3.text, modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp))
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
                                        Text(if (isNote) "安全笔记正文" else "加密备注", fontSize = 11.sp, color = m3.textMuted)
                                        Surface(
                                            shape = RoundedCornerShape(999.dp),
                                            color = m3.surfaceLowest,
                                            modifier = Modifier.clickable { copyTracked("加密笔记全文", notes) },
                                        ) {
                                            Text("复制全文", fontSize = 11.5.sp, color = m3.primary, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp))
                                        }
                                    }
                                    Text(notes, fontSize = 13.5.sp, color = m3.text, lineHeight = 20.sp)
                                }
                            }
                        }
                    }

                    // Collapsible Password History Card (up to 5 recent entries with timestamps & copy)
                    val histEntries = remember(accObj) {
                        val arr = accObj.optJSONArray("passwordHistory")
                        val list = mutableListOf<Pair<String, Long>>()
                        if (arr != null) {
                            for (i in 0 until arr.length()) {
                                val hObj = arr.optJSONObject(i) ?: continue
                                val hp = hObj.optString("password", "")
                                val ts = hObj.optLong("changedAt", 0L)
                                if (hp.isNotEmpty()) list.add(hp to ts)
                            }
                        }
                        list.sortedByDescending { it.second }.take(5)
                    }
                    if (histEntries.isNotEmpty()) {
                        var historyExpanded by remember(activeDetailSvc.id, selAccIdx) { mutableStateOf(false) }
                        val dateFmt = remember { SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()) }
                        Surface(
                            shape = RoundedCornerShape(20.dp),
                            color = m3.surfaceContainer,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable { historyExpanded = !historyExpanded },
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    ) {
                                        Icon(Icons.Rounded.History, null, tint = m3.primary, modifier = Modifier.size(18.dp))
                                        Text(
                                            "历史密码记录 (${histEntries.size})",
                                            fontSize = 13.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            color = m3.text,
                                        )
                                    }
                                    Icon(
                                        if (historyExpanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                        contentDescription = if (historyExpanded) "收起" else "展开",
                                        tint = m3.textMuted,
                                    )
                                }
                                AnimatedVisibility(visible = historyExpanded) {
                                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                        histEntries.forEach { (histPw, changedAt) ->
                                            HorizontalDivider(color = m3.outlineVariant.copy(alpha = 0.5f))
                                            Row(verticalAlignment = Alignment.CenterVertically) {
                                                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                                    ColorCodedPasswordText(password = histPw, m3 = m3, fontSize = 13.5.sp)
                                                    Text(
                                                        if (changedAt > 0L) dateFmt.format(Date(changedAt)) else "—",
                                                        fontSize = 11.sp,
                                                        color = m3.textMuted,
                                                    )
                                                }
                                                Surface(
                                                    shape = RoundedCornerShape(999.dp),
                                                    color = m3.surfaceLowest,
                                                    modifier = Modifier.clickable { copyTracked("历史密码", histPw) },
                                                ) {
                                                    Text(
                                                        "复制",
                                                        fontSize = 12.sp,
                                                        color = m3.text,
                                                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                                                    )
                                                }
                                            }
                                        }
                                    }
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
            val focusManager = LocalFocusManager.current
            val isLogin = newCategory == "login"
            val isCard = newCategory == "card"
            val isNote = newCategory == "note"
            val totpError = AegisCrypto.validateTotpError(newTotp)

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 32.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                val sheetTitle = when (curEditor) {
                    is AndroidEditorTarget.NewService -> "新建保险库条目（双端加密同步）"
                    is AndroidEditorTarget.AppendAccount -> "为「${existingSvc?.title}」追加子账号"
                    is AndroidEditorTarget.EditAccount -> "编辑子账号"
                }
                Text(sheetTitle, fontWeight = FontWeight.Bold, fontSize = 18.sp, color = m3.text)

                if (curEditor !is AndroidEditorTarget.AppendAccount) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf("login" to "登录账号", "card" to "银行卡", "note" to "安全笔记").forEach { (k, lbl) ->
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
                        label = {
                            Text(
                                when (newCategory) {
                                    "card" -> "卡片名称（如 招商银行信用卡）*"
                                    "note" -> "笔记标题（如 恢复代码 / 密钥备忘）*"
                                    else -> "名称（如 GitHub / Google）*"
                                }
                            )
                        },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
                        keyboardActions = KeyboardActions(onNext = { focusManager.moveFocus(FocusDirection.Down) }),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    if (isLogin || newUrl.isNotBlank()) {
                        OutlinedTextField(
                            value = newUrl,
                            onValueChange = { newUrl = it },
                            label = { Text("网址 / 域名（可选）") },
                            singleLine = true,
                            keyboardOptions = KeyboardOptions(
                                keyboardType = KeyboardType.Uri,
                                imeAction = ImeAction.Next,
                            ),
                            keyboardActions = KeyboardActions(onNext = { focusManager.moveFocus(FocusDirection.Down) }),
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }

                if (!isNote || newLabel.isNotBlank()) {
                    OutlinedTextField(
                        value = newLabel,
                        onValueChange = { newLabel = it },
                        label = {
                            Text(if (isCard) "持卡人 / 卡片标签（可选）" else "子账户标签（如 主力号 / 工作号 / 小号）")
                        },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
                        keyboardActions = KeyboardActions(onNext = { focusManager.moveFocus(FocusDirection.Down) }),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                if (!isNote || newUsername.isNotBlank()) {
                    OutlinedTextField(
                        value = newUsername,
                        onValueChange = { newUsername = it },
                        label = { Text(if (isCard) "银行卡号" else "用户名 / 邮箱") },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(
                            keyboardType = if (isCard) KeyboardType.Number else KeyboardType.Email,
                            imeAction = ImeAction.Next,
                        ),
                        keyboardActions = KeyboardActions(onNext = { focusManager.moveFocus(FocusDirection.Down) }),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                if (!isNote || newPassword.isNotBlank()) {
                    OutlinedTextField(
                        value = newPassword,
                        onValueChange = { newPassword = it },
                        label = { Text(if (isCard) "PIN / 安全码 (CVV)" else "密码") },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(
                            keyboardType = if (isCard) KeyboardType.Number else KeyboardType.Password,
                            imeAction = ImeAction.Next,
                        ),
                        keyboardActions = KeyboardActions(onNext = { focusManager.moveFocus(FocusDirection.Down) }),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                        trailingIcon = if (isLogin) {
                            {
                                IconButton(onClick = { newPassword = AegisCrypto.generatePassword(18, true, true, true, true) }) {
                                    Icon(Icons.Rounded.Refresh, "随机生成")
                                }
                            }
                        } else null,
                    )
                }
                if (isLogin || newTotp.isNotBlank()) {
                    OutlinedTextField(
                        value = newTotp,
                        onValueChange = { raw ->
                            val trimmed = raw.trim()
                            newTotp = if (trimmed.startsWith("otpauth://", ignoreCase = true)) {
                                AegisCrypto.parseTotpSecret(trimmed).getOrElse { raw }
                            } else {
                                raw
                            }
                        },
                        label = { Text("2FA TOTP 密钥或 otpauth:// 链接（可选）") },
                        singleLine = true,
                        isError = totpError != null,
                        supportingText = totpError?.let { err ->
                            { Text(err, color = m3.error, fontSize = 11.sp) }
                        },
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Ascii,
                            imeAction = ImeAction.Next,
                        ),
                        keyboardActions = KeyboardActions(onNext = { focusManager.moveFocus(FocusDirection.Down) }),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }

                if (isNote) {
                    OutlinedTextField(
                        value = newNotes,
                        onValueChange = { newNotes = it },
                        label = { Text("安全笔记正文（支持多行编辑）") },
                        singleLine = false,
                        minLines = 6,
                        maxLines = 12,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }

                // Custom Encrypted Fields
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("自定义加密字段", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = m3.textMuted)
                    TextButton(onClick = { customFields.add("" to "") }) {
                        Text("+ 添加字段", fontSize = 12.sp, color = m3.primary)
                    }
                }
                customFields.forEachIndexed { idx, pair ->
                    val isLastCustomField = idx == customFields.lastIndex && isNote
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        OutlinedTextField(
                            value = pair.first,
                            onValueChange = { customFields[idx] = it to pair.second },
                            label = { Text("字段名") },
                            singleLine = true,
                            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
                            keyboardActions = KeyboardActions(onNext = { focusManager.moveFocus(FocusDirection.Next) }),
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.weight(0.9f),
                        )
                        OutlinedTextField(
                            value = pair.second,
                            onValueChange = { customFields[idx] = pair.first to it },
                            label = { Text("字段值") },
                            singleLine = true,
                            keyboardOptions = KeyboardOptions(
                                imeAction = if (isLastCustomField) ImeAction.Done else ImeAction.Next,
                            ),
                            keyboardActions = KeyboardActions(
                                onNext = { focusManager.moveFocus(FocusDirection.Down) },
                                onDone = { focusManager.clearFocus() },
                            ),
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.weight(1.2f),
                        )
                        IconButton(onClick = { customFields.removeAt(idx) }) {
                            Icon(Icons.Rounded.Close, "删除字段", tint = m3.error)
                        }
                    }
                }

                if (!isNote) {
                    OutlinedTextField(
                        value = newNotes,
                        onValueChange = { newNotes = it },
                        label = { Text("加密备注（可选，支持多行）") },
                        singleLine = false,
                        minLines = 3,
                        maxLines = 6,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }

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
                            Text("设为蜜罐诱饵条目", fontWeight = FontWeight.SemiBold, fontSize = 13.sp, color = m3.text)
                            Text("电脑端有人查看或复制该条目时，将立即锁屏擦除内存并向手机雷达发送告警", fontSize = 11.sp, color = m3.textMuted)
                        }
                        Switch(checked = newIsHoneypot, onCheckedChange = { newIsHoneypot = it })
                    }
                }

                Spacer(Modifier.height(6.dp))
                Button(
                    onClick = {
                        if (newTitle.isBlank()) {
                            toastMsg = "请输入名称"
                            return@Button
                        }
                        val parsedTotp = AegisCrypto.parseTotpSecret(newTotp)
                        if (parsedTotp.isFailure) {
                            toastMsg = parsedTotp.exceptionOrNull()?.message ?: "无效的 TOTP 密钥"
                            return@Button
                        }
                        val normalizedTotp = parsedTotp.getOrDefault("")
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
                                    .put("totpSecret", normalizedTotp)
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

                                commitLocalFirstMutation(
                                    r = currentRing,
                                    itemId = svcId,
                                    payloadJson = svcJson.toString(),
                                    baseRevision = baseRev,
                                    deleted = false,
                                    onlineSuccessToast = "已三层加密保存并同步至双端！",
                                    offlineQueuedToast = "已离线三层加密保存，联网后自动同步",
                                    onAfterLocalApply = { editorTarget = null },
                                )
                            } catch (e: Exception) {
                                toastMsg = "保存失败：${e.message}"
                            } finally {
                                saving = false
                            }
                        }
                    },
                    enabled = !saving,
                    shape = RoundedCornerShape(999.dp),
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                ) {
                    Text(if (saving) "正在三层加密并同步..." else "保存并同步双端", fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }

    // ===== WORKSPACE DESTRUCTIVE CONFIRMATION DIALOG =====
    val activeConfirm = pendingConfirm
    if (activeConfirm != null) {
        DestructiveConfirmDialog(
            confirm = activeConfirm,
            m3 = m3,
            onDismiss = { pendingConfirm = null },
            onConfirm = {
                pendingConfirm = null
                when (activeConfirm) {
                    is AndroidPendingConfirm.SettingsSignOut -> {
                        ring?.wipe()
                        ring = null
                        token = null
                        services = emptyList()
                        pendingApprovals = emptyList()
                        detailSheetId = null
                        editorTarget = null
                        undoTrashState = null
                        email = ""
                        secretKey = ""
                        masterPassword = ""
                        AndroidSecurity.clearAccountData(activity)
                        lastPullSince = 0L
                        pendingOutbox = emptyList()
                        recentlySyncedCount = 0
                        hasSavedKeyRing = false
                        usePasswordFallback = true
                        onKeyRingChanged(null)
                        toastMsg = "已退出当前账号并彻底清除本机密钥与离线缓存"
                    }
                    is AndroidPendingConfirm.DeleteSubAccount -> {
                        val currentRing = ring ?: return@DestructiveConfirmDialog
                        val now = System.currentTimeMillis()
                        val svcId = activeConfirm.serviceId
                        val delId = activeConfirm.accountId
                        val baseRev = activeConfirm.baseRevision
                        val nextObj = JSONObject(activeConfirm.decryptedObjJson)
                        val arr = nextObj.optJSONArray("accounts")
                        if (arr != null) {
                            val keep = JSONArray()
                            for (i in 0 until arr.length()) {
                                val a = arr.getJSONObject(i)
                                if (a.optString("id", "") != delId) keep.put(a)
                            }
                            nextObj.put("accounts", keep)
                        }
                        nextObj.put("updatedAt", now)
                        val payloadStr = nextObj.toString()

                        scope.launch {
                            commitLocalFirstMutation(
                                r = currentRing,
                                itemId = svcId,
                                payloadJson = payloadStr,
                                baseRevision = baseRev,
                                deleted = false,
                                onlineSuccessToast = "已删除该子账号",
                                offlineQueuedToast = "已离线删除该子账号，联网后自动同步",
                            )
                        }
                    }
                    is AndroidPendingConfirm.ShredService -> {
                        val currentRing = ring ?: return@DestructiveConfirmDialog
                        val svcId = activeConfirm.serviceId
                        val baseRev = activeConfirm.baseRevision
                        val shredPayload = """{"deleted":true,"shreddedAt":${System.currentTimeMillis()}}"""

                        scope.launch {
                            commitLocalFirstMutation(
                                r = currentRing,
                                itemId = svcId,
                                payloadJson = shredPayload,
                                baseRevision = baseRev,
                                deleted = true,
                                onlineSuccessToast = "已彻底粉碎销毁该条目",
                                offlineQueuedToast = "已离线粉碎销毁，联网后自动同步",
                                onAfterLocalApply = { detailSheetId = null },
                            )
                        }
                    }
                    is AndroidPendingConfirm.AuthSwitchAccount -> Unit
                }
            },
        )
    }
}
