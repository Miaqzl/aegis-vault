package com.aegisvault.android.autofill

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.Field
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.Presentations
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import com.aegisvault.android.net.CloudflareSyncClient
import com.aegisvault.android.security.AndroidSecurity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicInteger

/**
 * Android System AutofillService for AegisVault Pro v2.
 * Supports biometric-gated unlock prompts, domain/package matching, manual vault picker fallback,
 * SaveInfo attachment, and encrypted v2 credential saving + cloud sync.
 */
class AegisAutofillService : AutofillService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private data class ParsedForm(
        val usernameIds: MutableList<AutofillId> = mutableListOf(),
        val passwordIds: MutableList<AutofillId> = mutableListOf(),
        var webDomain: String = "",
        var packageName: String = "",
        var usernameValue: String = "",
        var passwordValue: String = "",
    )

    override fun onDestroy() {
        super.onDestroy()
        serviceScope.cancel()
    }

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null || cancellationSignal.isCanceled) {
            callback.onSuccess(null)
            return
        }

        val form = ParsedForm(packageName = structure.activityComponent?.packageName.orEmpty())
        for (i in 0 until structure.windowNodeCount) {
            traverseNode(structure.getWindowNodeAt(i).rootViewNode, form)
        }
        val hasFormFields = form.usernameIds.isNotEmpty() || form.passwordIds.isNotEmpty()
        val cache = AndroidSecurity.loadOfflineCache(this)
        val ring = AndroidSecurity.loadKeyRingHardware(this)
        val authGated = AndroidSecurity.isKeyRingHardwareAuthGated(this)

        when (AutofillVaultHelper.decideFillAction(hasFormFields, ring != null, authGated, cache != null)) {
            AutofillFillDecision.NONE -> {
                ring?.wipe()
                callback.onSuccess(null)
                return
            }

            AutofillFillDecision.REQUIRE_AUTH -> {
                val authResponse = buildAuthFillResponse(
                    context = this,
                    usernameIds = form.usernameIds,
                    passwordIds = form.passwordIds,
                    webDomain = form.webDomain,
                    packageName = form.packageName,
                )
                if (!cancellationSignal.isCanceled) {
                    callback.onSuccess(authResponse)
                }
                return
            }

            AutofillFillDecision.PROVIDE_DATASETS -> {
                val activeRing = ring ?: run {
                    callback.onSuccess(null)
                    return
                }
                val activeCache = cache ?: run {
                    activeRing.wipe()
                    callback.onSuccess(null)
                    return
                }
                try {
                    val allEntries = AutofillVaultHelper.extractActiveEntries(activeCache.records, activeRing)
                    val queryKey = AutofillVaultHelper.queryKeyFor(form.webDomain, form.packageName)
                    val matched = AutofillVaultHelper.filterMatchingEntries(allEntries, queryKey)
                    val response = buildUnlockedFillResponse(
                        context = this,
                        matchedEntries = matched,
                        usernameIds = form.usernameIds,
                        passwordIds = form.passwordIds,
                        webDomain = form.webDomain,
                        packageName = form.packageName,
                    )
                    if (!cancellationSignal.isCanceled) {
                        callback.onSuccess(response)
                    }
                } catch (_: Exception) {
                    if (!cancellationSignal.isCanceled) {
                        callback.onSuccess(null)
                    }
                } finally {
                    activeRing.wipe()
                }
            }
        }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val form = ParsedForm()
        for (ctx in request.fillContexts) {
            val structure = ctx.structure ?: continue
            val pkg = structure.activityComponent?.packageName.orEmpty()
            if (pkg.isNotBlank()) form.packageName = pkg
            for (i in 0 until structure.windowNodeCount) {
                traverseNode(structure.getWindowNodeAt(i).rootViewNode, form)
            }
        }

        if (form.passwordValue.isBlank() && form.usernameValue.isBlank()) {
            callback.onSuccess()
            return
        }

        val cache = AndroidSecurity.loadOfflineCache(this)
        if (cache == null) {
            callback.onFailure("请先登录 AegisVault 后再保存登录凭证")
            return
        }

        val cred = ExtractedSaveCredential(
            username = form.usernameValue.trim(),
            password = form.passwordValue,
            webDomain = form.webDomain.trim(),
            packageName = form.packageName.trim(),
        )

        val ring = AndroidSecurity.loadKeyRingHardware(this)
        if (ring != null) {
            serviceScope.launch {
                try {
                    val client = CloudflareSyncClient(AndroidSecurity.loadServerUrl(this@AegisAutofillService))
                    AutofillVaultHelper.persistAndSyncCredential(
                        cache = cache,
                        ring = ring,
                        cred = cred,
                        client = client,
                        saveCache = { updated ->
                            AndroidSecurity.saveOfflineCache(
                                context = this@AegisAutofillService,
                                email = updated.email,
                                saltB64 = updated.saltB64,
                                wrappedVaultKey = updated.wrappedVaultKey,
                                canaryEnvelope = updated.canaryEnvelope,
                                records = updated.records,
                                lastPullSince = updated.lastPullSince,
                            )
                        },
                    )
                    callback.onSuccess()
                } catch (e: Exception) {
                    callback.onFailure(e.message ?: "保存凭证失败")
                } finally {
                    ring.wipe()
                }
            }
            return
        }

        if (AndroidSecurity.isKeyRingHardwareAuthGated(this)) {
            val token = AutofillPendingSaveStore.put(cred)
            val saveIntent = Intent(this, AutofillAuthActivity::class.java).apply {
                putExtra(AutofillAuthActivity.EXTRA_MODE, AutofillAuthActivity.MODE_SAVE)
                putExtra(AutofillAuthActivity.EXTRA_SAVE_TOKEN, token)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val pending = createPendingIntent(this, saveIntent)
                callback.onSuccess(pending.intentSender)
            } else {
                // API 26-27 lack SaveCallback.onSuccess(IntentSender); launch unlock activity gracefully.
                try {
                    saveIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    startActivity(saveIntent)
                    callback.onSuccess()
                } catch (_: Exception) {
                    AutofillPendingSaveStore.discard(token)
                    callback.onFailure("请先在 AegisVault 中解锁生物识别后再保存凭证")
                }
            }
            return
        }

        callback.onFailure("请先在 AegisVault 中开启持久化登录以保存凭证")
    }

    private fun traverseNode(node: AssistStructure.ViewNode?, out: ParsedForm) {
        if (node == null) return
        if (!node.webDomain.isNullOrBlank() && out.webDomain.isBlank()) {
            out.webDomain = node.webDomain.orEmpty()
        }
        val aid = node.autofillId
        if (aid != null) {
            val hints = node.autofillHints?.map { it.lowercase() }.orEmpty()
            val idEntry = node.idEntry?.lowercase().orEmpty()
            val hintText = node.hint?.lowercase().orEmpty()
            val isPass = hints.any { it == View.AUTOFILL_HINT_PASSWORD || "password" in it } ||
                "password" in idEntry || "passwd" in idEntry || "密码" in hintText
            val isUser = hints.any {
                it == View.AUTOFILL_HINT_USERNAME || it == View.AUTOFILL_HINT_EMAIL_ADDRESS ||
                    "user" in it || "email" in it
            } || "username" in idEntry || "email" in idEntry || "账号" in hintText || "邮箱" in hintText

            val textVal = node.autofillValue?.takeIf { it.isText }?.textValue?.toString()
                ?: node.text?.toString()

            if (isPass) {
                out.passwordIds.add(aid)
                if (!textVal.isNullOrBlank()) {
                    out.passwordValue = textVal
                }
            } else if (isUser) {
                out.usernameIds.add(aid)
                if (!textVal.isNullOrBlank()) {
                    out.usernameValue = textVal
                }
            }
        }
        for (i in 0 until node.childCount) {
            traverseNode(node.getChildAt(i), out)
        }
    }

    companion object {
        private val pendingRequestCode = AtomicInteger(1000)

        private fun nextRequestCode(): Int = pendingRequestCode.incrementAndGet()

        private fun createPendingIntent(context: Context, intent: Intent): PendingIntent {
            val flags = PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_IMMUTABLE
            return PendingIntent.getActivity(context, nextRequestCode(), intent, flags)
        }

        private fun createFormIntent(
            context: Context,
            mode: String,
            usernameIds: List<AutofillId>,
            passwordIds: List<AutofillId>,
            webDomain: String,
            packageName: String,
        ): Intent = Intent(context, AutofillAuthActivity::class.java).apply {
            putExtra(AutofillAuthActivity.EXTRA_MODE, mode)
            putParcelableArrayListExtra(AutofillAuthActivity.EXTRA_USERNAME_IDS, ArrayList(usernameIds))
            putParcelableArrayListExtra(AutofillAuthActivity.EXTRA_PASSWORD_IDS, ArrayList(passwordIds))
            putExtra(AutofillAuthActivity.EXTRA_WEB_DOMAIN, webDomain)
            putExtra(AutofillAuthActivity.EXTRA_PACKAGE_NAME, packageName)
        }

        internal fun buildSaveInfo(
            usernameIds: List<AutofillId>,
            passwordIds: List<AutofillId>,
        ): SaveInfo? {
            if (passwordIds.isEmpty()) return null
            val saveType = SaveInfo.SAVE_DATA_TYPE_PASSWORD or
                if (usernameIds.isNotEmpty()) SaveInfo.SAVE_DATA_TYPE_USERNAME else 0
            val builder = SaveInfo.Builder(saveType, passwordIds.toTypedArray())
                .setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE)
            if (usernameIds.isNotEmpty()) {
                builder.setOptionalIds(usernameIds.toTypedArray())
            }
            return builder.build()
        }

        internal fun buildAuthFillResponse(
            context: Context,
            usernameIds: List<AutofillId>,
            passwordIds: List<AutofillId>,
            webDomain: String,
            packageName: String,
        ): FillResponse? {
            val allIds = (usernameIds + passwordIds).distinct().toTypedArray()
            if (allIds.isEmpty()) return null
            val authIntent = createFormIntent(
                context = context,
                mode = AutofillAuthActivity.MODE_UNLOCK_FILL,
                usernameIds = usernameIds,
                passwordIds = passwordIds,
                webDomain = webDomain,
                packageName = packageName,
            )
            val presentation = RemoteViews(context.packageName, android.R.layout.simple_list_item_2).apply {
                setTextViewText(android.R.id.text1, "解锁 AegisVault 自动填充")
                setTextViewText(android.R.id.text2, "点击验证生物识别或锁屏密码")
            }
            val builder = FillResponse.Builder()
            val intentSender = createPendingIntent(context, authIntent).intentSender
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val presentations = Presentations.Builder()
                    .setMenuPresentation(presentation)
                    .build()
                builder.setAuthentication(allIds, intentSender, presentations)
            } else {
                @Suppress("DEPRECATION")
                builder.setAuthentication(allIds, intentSender, presentation)
            }
            buildSaveInfo(usernameIds, passwordIds)?.let { builder.setSaveInfo(it) }
            return builder.build()
        }

        internal fun buildCredentialDataset(
            context: Context,
            entry: AutofillCredentialEntry,
            usernameIds: List<AutofillId>,
            passwordIds: List<AutofillId>,
        ): Dataset? {
            if (entry.username.isBlank() && entry.password.isBlank()) return null
            val presentation = RemoteViews(context.packageName, android.R.layout.simple_list_item_2).apply {
                setTextViewText(android.R.id.text1, entry.title)
                setTextViewText(android.R.id.text2, entry.username.ifBlank { "AegisVault 凭证" })
            }
            return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val presentations = Presentations.Builder()
                    .setMenuPresentation(presentation)
                    .build()
                val ds = Dataset.Builder(presentations)
                var hasField = false
                if (entry.username.isNotBlank()) {
                    for (uid in usernameIds) {
                        ds.setField(
                            uid,
                            Field.Builder().setValue(AutofillValue.forText(entry.username)).build(),
                        )
                        hasField = true
                    }
                }
                if (entry.password.isNotBlank()) {
                    for (pid in passwordIds) {
                        ds.setField(
                            pid,
                            Field.Builder().setValue(AutofillValue.forText(entry.password)).build(),
                        )
                        hasField = true
                    }
                }
                if (hasField) ds.build() else null
            } else {
                buildLegacyCredentialDataset(entry, usernameIds, passwordIds, presentation)
            }
        }

        @Suppress("DEPRECATION")
        private fun buildLegacyCredentialDataset(
            entry: AutofillCredentialEntry,
            usernameIds: List<AutofillId>,
            passwordIds: List<AutofillId>,
            presentation: RemoteViews,
        ): Dataset? {
            val ds = Dataset.Builder()
            var hasField = false
            if (entry.username.isNotBlank()) {
                for (uid in usernameIds) {
                    ds.setValue(uid, AutofillValue.forText(entry.username), presentation)
                    hasField = true
                }
            }
            if (entry.password.isNotBlank()) {
                for (pid in passwordIds) {
                    ds.setValue(pid, AutofillValue.forText(entry.password), presentation)
                    hasField = true
                }
            }
            return if (hasField) ds.build() else null
        }

        internal fun buildPickerDataset(
            context: Context,
            usernameIds: List<AutofillId>,
            passwordIds: List<AutofillId>,
            webDomain: String,
            packageName: String,
        ): Dataset? {
            val allIds = (usernameIds + passwordIds).distinct()
            if (allIds.isEmpty()) return null
            val pickerIntent = createFormIntent(
                context = context,
                mode = AutofillAuthActivity.MODE_PICKER,
                usernameIds = usernameIds,
                passwordIds = passwordIds,
                webDomain = webDomain,
                packageName = packageName,
            )
            val presentation = RemoteViews(context.packageName, android.R.layout.simple_list_item_2).apply {
                setTextViewText(android.R.id.text1, "在 AegisVault 中搜索...")
                setTextViewText(android.R.id.text2, "手动选择密码库中的其他账号")
            }
            val intentSender = createPendingIntent(context, pickerIntent).intentSender
            return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val presentations = Presentations.Builder()
                    .setMenuPresentation(presentation)
                    .build()
                val ds = Dataset.Builder(presentations)
                ds.setAuthentication(intentSender)
                for (id in allIds) {
                    ds.setField(id, Field.Builder().build())
                }
                ds.build()
            } else {
                buildLegacyPickerDataset(allIds, intentSender, presentation)
            }
        }

        @Suppress("DEPRECATION")
        private fun buildLegacyPickerDataset(
            allIds: List<AutofillId>,
            intentSender: android.content.IntentSender,
            presentation: RemoteViews,
        ): Dataset {
            val ds = Dataset.Builder()
            ds.setAuthentication(intentSender)
            for (id in allIds) {
                ds.setValue(id, null, presentation)
            }
            return ds.build()
        }

        internal fun buildUnlockedFillResponse(
            context: Context,
            matchedEntries: List<AutofillCredentialEntry>,
            usernameIds: List<AutofillId>,
            passwordIds: List<AutofillId>,
            webDomain: String,
            packageName: String,
        ): FillResponse? {
            val responseBuilder = FillResponse.Builder()
            var added = 0

            for (entry in matchedEntries) {
                val ds = buildCredentialDataset(context, entry, usernameIds, passwordIds)
                if (ds != null) {
                    responseBuilder.addDataset(ds)
                    added++
                }
            }

            val pickerDataset = buildPickerDataset(context, usernameIds, passwordIds, webDomain, packageName)
            if (pickerDataset != null) {
                responseBuilder.addDataset(pickerDataset)
                added++
            }

            buildSaveInfo(usernameIds, passwordIds)?.let { responseBuilder.setSaveInfo(it) }
            return if (added > 0) responseBuilder.build() else null
        }
    }
}
