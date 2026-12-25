package com.aegisvault.android.autofill

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import com.aegisvault.android.net.CloudflareSyncClient
import com.aegisvault.android.security.AndroidSecurity
import com.aegisvault.android.ui.M3Seed
import com.aegisvault.android.ui.M3Tokens
import com.aegisvault.android.ui.brandBadge
import com.aegisvault.android.ui.m3Tokens
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Dedicated FLAG_SECURE activity for Android Autofill biometric unlock, manual vault picker,
 * and locked credential save confirmation.
 */
class AutofillAuthActivity : FragmentActivity() {

    companion object {
        const val EXTRA_MODE = "aegis_autofill_mode"
        const val EXTRA_USERNAME_IDS = "aegis_autofill_username_ids"
        const val EXTRA_PASSWORD_IDS = "aegis_autofill_password_ids"
        const val EXTRA_WEB_DOMAIN = "aegis_autofill_web_domain"
        const val EXTRA_PACKAGE_NAME = "aegis_autofill_package_name"
        const val EXTRA_SAVE_TOKEN = "aegis_autofill_save_token"

        const val MODE_UNLOCK_FILL = "unlock_fill"
        const val MODE_PICKER = "picker"
        const val MODE_SAVE = "save"
    }

    private sealed interface UiState {
        data class Loading(val message: String) : UiState
        data class Picker(val entries: List<AutofillCredentialEntry>, val targetLabel: String) : UiState
        data class Error(val message: String) : UiState
    }

    private var uiState by mutableStateOf<UiState>(UiState.Loading("正在准备 AegisVault 自动填充..."))
    private var usernameIds: List<AutofillId> = emptyList()
    private var passwordIds: List<AutofillId> = emptyList()
    private var webDomain: String = ""
    private var targetPackageName: String = ""
    private var saveToken: String? = null
    private var saveConsumed: Boolean = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        AndroidSecurity.enableFlagSecure(this)

        val mode = intent.getStringExtra(EXTRA_MODE).orEmpty()
        usernameIds = readAutofillIds(intent, EXTRA_USERNAME_IDS)
        passwordIds = readAutofillIds(intent, EXTRA_PASSWORD_IDS)
        webDomain = intent.getStringExtra(EXTRA_WEB_DOMAIN).orEmpty()
        targetPackageName = intent.getStringExtra(EXTRA_PACKAGE_NAME).orEmpty()
        saveToken = intent.getStringExtra(EXTRA_SAVE_TOKEN)

        setContent {
            val savedPrefs = remember { AndroidSecurity.loadThemePrefs(this) }
            val seed = remember(savedPrefs) {
                M3Seed.entries.firstOrNull { it.name == savedPrefs.first } ?: M3Seed.PURE_WHITE
            }
            val darkMode = savedPrefs.second
            val tokens = remember(seed, darkMode) { m3Tokens(seed, darkMode, this) }

            MaterialTheme(colorScheme = tokens.toColorScheme(darkMode)) {
                AutofillAuthScreen(
                    m3 = tokens,
                    state = uiState,
                    onSelectEntry = { entry -> returnSelectedDataset(entry) },
                    onCancel = { cancelAndFinish() },
                )
            }
        }

        when (mode) {
            MODE_UNLOCK_FILL -> startUnlockForFill()
            MODE_PICKER -> startManualPicker()
            MODE_SAVE -> startLockedSave()
            else -> cancelAndFinish()
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        uiState = UiState.Loading("")
        if (!saveConsumed) {
            AutofillPendingSaveStore.discard(saveToken)
        }
    }

    private fun readAutofillIds(intent: Intent, key: String): List<AutofillId> {
        val list = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableArrayListExtra(key, AutofillId::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableArrayListExtra(key)
        }
        return list?.toList().orEmpty()
    }

    private fun startUnlockForFill() {
        uiState = UiState.Loading("正在验证生物识别或锁屏密码...")
        AndroidSecurity.authenticateBiometric(
            activity = this,
            title = "解锁 AegisVault 自动填充",
            subtitle = "验证生物识别或锁屏密码以读取本地加密凭证",
            requireHardwareStrong = true,
            onSuccess = { loadAndReturnOrPick(autoReturnMatches = true) },
            onError = { cancelAndFinish() },
        )
    }

    private fun startManualPicker() {
        val unlockedRing = AndroidSecurity.loadKeyRingHardware(this)
        if (unlockedRing != null) {
            loadEntriesWithRing(unlockedRing, autoReturnMatches = false)
            return
        }
        if (AndroidSecurity.isKeyRingHardwareAuthGated(this)) {
            uiState = UiState.Loading("正在验证生物识别以打开密码库...")
            AndroidSecurity.authenticateBiometric(
                activity = this,
                title = "解锁 AegisVault 密码库",
                subtitle = "验证身份后即可搜索并填充任意账号",
                requireHardwareStrong = true,
                onSuccess = { loadAndReturnOrPick(autoReturnMatches = false) },
                onError = { cancelAndFinish() },
            )
        } else {
            uiState = UiState.Error("请先在 AegisVault 中登录并开启持久化登录")
        }
    }

    private fun loadAndReturnOrPick(autoReturnMatches: Boolean) {
        val ring = AndroidSecurity.loadKeyRingHardware(this)
        if (ring == null) {
            uiState = UiState.Error("未能解封硬件密钥，请重试或在主应用中解锁")
            return
        }
        loadEntriesWithRing(ring, autoReturnMatches)
    }

    private fun loadEntriesWithRing(ring: com.aegisvault.android.crypto.DerivedKeyRing, autoReturnMatches: Boolean) {
        uiState = UiState.Loading("正在解密本地凭证...")
        lifecycleScope.launch {
            val allActive = withContext(Dispatchers.Default) {
                try {
                    val cache = AndroidSecurity.loadOfflineCache(this@AutofillAuthActivity)
                    if (cache == null) emptyList() else AutofillVaultHelper.extractActiveEntries(cache.records, ring)
                } finally {
                    ring.wipe()
                }
            }

            if (autoReturnMatches) {
                val queryKey = AutofillVaultHelper.queryKeyFor(webDomain, targetPackageName)
                val matched = AutofillVaultHelper.filterMatchingEntries(allActive, queryKey)
                if (matched.isNotEmpty()) {
                    val response = AegisAutofillService.buildUnlockedFillResponse(
                        context = this@AutofillAuthActivity,
                        matchedEntries = matched,
                        usernameIds = usernameIds,
                        passwordIds = passwordIds,
                        webDomain = webDomain,
                        packageName = targetPackageName,
                    )
                    if (response != null) {
                        val reply = Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, response)
                        setResult(Activity.RESULT_OK, reply)
                        finish()
                        return@launch
                    }
                }
            }

            val label = webDomain.ifBlank { targetPackageName }.ifBlank { "当前应用" }
            uiState = UiState.Picker(entries = allActive, targetLabel = label)
        }
    }

    private fun returnSelectedDataset(entry: AutofillCredentialEntry) {
        val dataset = AegisAutofillService.buildCredentialDataset(
            context = this,
            entry = entry,
            usernameIds = usernameIds,
            passwordIds = passwordIds,
        )
        uiState = UiState.Loading("")
        if (dataset != null) {
            val reply = Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset)
            setResult(Activity.RESULT_OK, reply)
        } else {
            setResult(Activity.RESULT_CANCELED)
        }
        finish()
    }

    private fun startLockedSave() {
        uiState = UiState.Loading("请验证身份以保存登录凭证...")
        AndroidSecurity.authenticateBiometric(
            activity = this,
            title = "保存凭证到 AegisVault",
            subtitle = "验证生物识别或锁屏密码以加密保存并同步",
            requireHardwareStrong = true,
            onSuccess = { performLockedSave() },
            onError = {
                AutofillPendingSaveStore.discard(saveToken)
                cancelAndFinish()
            },
        )
    }

    private fun performLockedSave() {
        uiState = UiState.Loading("正在三层加密并保存凭证...")
        lifecycleScope.launch {
            val outcome = withContext(Dispatchers.IO) {
                saveConsumed = true
                val cred = AutofillPendingSaveStore.consume(saveToken)
                val cache = AndroidSecurity.loadOfflineCache(this@AutofillAuthActivity)
                val ring = AndroidSecurity.loadKeyRingHardware(this@AutofillAuthActivity)
                if (cred == null || cache == null || ring == null) {
                    ring?.wipe()
                    return@withContext null
                }
                try {
                    val client = CloudflareSyncClient(AndroidSecurity.loadServerUrl(this@AutofillAuthActivity))
                    AutofillVaultHelper.persistAndSyncCredential(
                        cache = cache,
                        ring = ring,
                        cred = cred,
                        client = client,
                        saveCache = { updated ->
                            AndroidSecurity.saveOfflineCache(
                                context = this@AutofillAuthActivity,
                                email = updated.email,
                                saltB64 = updated.saltB64,
                                wrappedVaultKey = updated.wrappedVaultKey,
                                canaryEnvelope = updated.canaryEnvelope,
                                records = updated.records,
                                lastPullSince = updated.lastPullSince,
                            )
                        },
                    )
                } finally {
                    ring.wipe()
                }
            }

            if (outcome != null && outcome.savedLocally) {
                val msg = when {
                    outcome.unchanged -> "AegisVault 已存在相同凭证：${outcome.title}"
                    outcome.syncedToCloud -> "已加密保存并同步至云端：${outcome.title}"
                    else -> "已加密保存至本地离线缓存：${outcome.title}"
                }
                Toast.makeText(this@AutofillAuthActivity, msg, Toast.LENGTH_SHORT).show()
                setResult(Activity.RESULT_OK)
            } else {
                Toast.makeText(this@AutofillAuthActivity, "未能保存凭证，请稍后重试", Toast.LENGTH_SHORT).show()
                setResult(Activity.RESULT_CANCELED)
            }
            finish()
        }
    }

    private fun cancelAndFinish() {
        uiState = UiState.Loading("")
        setResult(Activity.RESULT_CANCELED)
        finish()
    }

    @Composable
    private fun AutofillAuthScreen(
        m3: M3Tokens,
        state: UiState,
        onSelectEntry: (AutofillCredentialEntry) -> Unit,
        onCancel: () -> Unit,
    ) {
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = m3.surface,
        ) {
            when (state) {
                is UiState.Loading -> {
                    Box(
                        modifier = Modifier.fillMaxSize().padding(24.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(14.dp),
                        ) {
                            CircularProgressIndicator(color = m3.primary)
                            Text(state.message, color = m3.text, fontSize = 14.sp)
                            TextButton(onClick = onCancel) {
                                Text("取消", color = m3.textMuted)
                            }
                        }
                    }
                }

                is UiState.Error -> {
                    Box(
                        modifier = Modifier.fillMaxSize().padding(24.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Icon(Icons.Rounded.Lock, contentDescription = null, tint = m3.error, modifier = Modifier.size(36.dp))
                            Text(state.message, color = m3.text, fontSize = 14.sp)
                            TextButton(onClick = onCancel) {
                                Text("关闭", color = m3.primary, fontWeight = FontWeight.SemiBold)
                            }
                        }
                    }
                }

                is UiState.Picker -> {
                    var query by remember { mutableStateOf("") }
                    val filtered = remember(state.entries, query) {
                        AutofillVaultHelper.searchEntries(state.entries, query)
                    }

                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .statusBarsPadding()
                            .padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    "选择 AegisVault 凭证",
                                    fontSize = 19.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = m3.text,
                                )
                                Text(
                                    "目标：${state.targetLabel}",
                                    fontSize = 12.sp,
                                    color = m3.textMuted,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            IconButton(onClick = onCancel) {
                                Icon(Icons.Rounded.Close, contentDescription = "关闭", tint = m3.textMuted)
                            }
                        }

                        OutlinedTextField(
                            value = query,
                            onValueChange = { query = it },
                            placeholder = { Text("搜索服务名称、域名或账号", fontSize = 13.sp) },
                            leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, tint = m3.textMuted) },
                            singleLine = true,
                            shape = RoundedCornerShape(16.dp),
                            modifier = Modifier.fillMaxWidth(),
                        )

                        if (filtered.isEmpty()) {
                            Box(
                                modifier = Modifier.fillMaxSize(),
                                contentAlignment = Alignment.Center,
                            ) {
                                Column(
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    verticalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Icon(Icons.Rounded.Key, contentDescription = null, tint = m3.textMuted, modifier = Modifier.size(32.dp))
                                    Text(
                                        if (state.entries.isEmpty()) "密码库暂无可用登录凭证" else "未找到匹配的凭证",
                                        color = m3.textMuted,
                                        fontSize = 13.5.sp,
                                    )
                                }
                            }
                        } else {
                            LazyColumn(
                                modifier = Modifier.fillMaxSize(),
                                contentPadding = PaddingValues(bottom = 24.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                items(filtered, key = { "${it.serviceId}:${it.accountId}:${it.username}" }) { item ->
                                    val (badgeColor, badgeChar) = remember(item.title, item.url) {
                                        brandBadge(item.title, item.url, "login")
                                    }
                                    Surface(
                                        shape = RoundedCornerShape(16.dp),
                                        color = m3.surfaceLow,
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clickable { onSelectEntry(item) },
                                    ) {
                                        Row(
                                            modifier = Modifier.padding(14.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                        ) {
                                            Box(
                                                modifier = Modifier
                                                    .size(38.dp)
                                                    .clip(CircleShape)
                                                    .background(badgeColor),
                                                contentAlignment = Alignment.Center,
                                            ) {
                                                Text(
                                                    badgeChar,
                                                    color = Color.White,
                                                    fontWeight = FontWeight.Bold,
                                                    fontSize = 15.sp,
                                                )
                                            }
                                            Spacer(Modifier.width(12.dp))
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text(
                                                    item.title,
                                                    fontSize = 14.5.sp,
                                                    fontWeight = FontWeight.SemiBold,
                                                    color = m3.text,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                )
                                                Spacer(Modifier.height(2.dp))
                                                Text(
                                                    item.username.ifBlank { item.url.ifBlank { "AegisVault 凭证" } },
                                                    fontSize = 12.sp,
                                                    color = m3.textMuted,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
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
