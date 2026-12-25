package com.aegisvault.android.autofill

import android.app.assist.AssistStructure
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
import android.service.autofill.SaveRequest
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import com.aegisvault.android.crypto.AegisCrypto
import com.aegisvault.android.security.AndroidSecurity
import org.json.JSONObject

/**
 * Android System AutofillService for AegisVault Pro v2.
 * Matches requesting app package name / webDomain against locally decrypted v2 ciphertexts
 * (zero plaintext persisted on disk; key ring unsealed on-demand via Android Keystore).
 */
class AegisAutofillService : AutofillService() {

    private data class ParsedForm(
        val usernameIds: MutableList<AutofillId> = mutableListOf(),
        val passwordIds: MutableList<AutofillId> = mutableListOf(),
        var webDomain: String = "",
        var packageName: String = "",
    )

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess(null)
            return
        }

        val form = ParsedForm(packageName = structure.activityComponent?.packageName.orEmpty())
        for (i in 0 until structure.windowNodeCount) {
            traverseNode(structure.getWindowNodeAt(i).rootViewNode, form)
        }
        if (form.usernameIds.isEmpty() && form.passwordIds.isEmpty()) {
            callback.onSuccess(null)
            return
        }

        // Load hardware-sealed v2 VaultKeyRing (only when non-auth-gated or unlocked within 15s TEE window)
        val ring = AndroidSecurity.loadKeyRingHardware(this)
        val cache = AndroidSecurity.loadOfflineCache(this)
        if (ring == null || cache == null) {
            callback.onSuccess(null)
            return
        }

        try {
            val queryKey = form.webDomain.ifBlank { form.packageName }.lowercase()
            val responseBuilder = FillResponse.Builder()
            var added = 0

            for (rec in cache.records) {
                if (rec.deleted || rec.itemId != rec.envelope.itemId) continue
                val obj = try {
                    JSONObject(AegisCrypto.decryptEnvelopeForItem(rec.envelope, rec.itemId, ring))
                } catch (_: Exception) {
                    continue
                }
                if (obj.optBoolean("deleted", false) || obj.optBoolean("isHoneypot", false)) continue
                if (!obj.isNull("trashedAt") && obj.optLong("trashedAt", -1L) > 0) continue

                val title = obj.optString("title", "")
                val url = obj.optString("url", "").lowercase()
                val matched = matchesTarget(queryKey, title.lowercase(), url)
                if (!matched) continue

                val accounts = obj.optJSONArray("accounts") ?: continue
                for (ai in 0 until accounts.length()) {
                    val acc = accounts.getJSONObject(ai)
                    val user = acc.optString("username", "")
                    val pass = acc.optString("password", "")
                    if (user.isBlank() && pass.isBlank()) continue

                    val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_2).apply {
                        setTextViewText(android.R.id.text1, title)
                        setTextViewText(android.R.id.text2, user.ifBlank { "AegisVault 凭证" })
                    }
                    val dataset = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        val presentations = Presentations.Builder()
                            .setMenuPresentation(presentation)
                            .build()
                        val ds = Dataset.Builder(presentations)
                        var hasField = false
                        if (user.isNotBlank()) {
                            for (uid in form.usernameIds) {
                                ds.setField(
                                    uid,
                                    Field.Builder().setValue(AutofillValue.forText(user)).build(),
                                )
                                hasField = true
                            }
                        }
                        if (pass.isNotBlank()) {
                            for (pid in form.passwordIds) {
                                ds.setField(
                                    pid,
                                    Field.Builder().setValue(AutofillValue.forText(pass)).build(),
                                )
                                hasField = true
                            }
                        }
                        if (hasField) ds.build() else null
                    } else {
                        buildLegacyDataset(form, user, pass, presentation)
                    }
                    if (dataset != null) {
                        responseBuilder.addDataset(dataset)
                        added++
                    }
                }
            }

            if (added > 0) {
                callback.onSuccess(responseBuilder.build())
            } else {
                callback.onSuccess(null)
            }
        } catch (_: Exception) {
            callback.onSuccess(null)
        } finally {
            ring.wipe()
        }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        callback.onSuccess()
    }

    @Suppress("DEPRECATION")
    private fun buildLegacyDataset(
        form: ParsedForm,
        user: String,
        pass: String,
        presentation: RemoteViews,
    ): Dataset? {
        val ds = Dataset.Builder()
        var hasField = false
        if (user.isNotBlank()) {
            for (uid in form.usernameIds) {
                ds.setValue(uid, AutofillValue.forText(user), presentation)
                hasField = true
            }
        }
        if (pass.isNotBlank()) {
            for (pid in form.passwordIds) {
                ds.setValue(pid, AutofillValue.forText(pass), presentation)
                hasField = true
            }
        }
        return if (hasField) ds.build() else null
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

            if (isPass) {
                out.passwordIds.add(aid)
            } else if (isUser) {
                out.usernameIds.add(aid)
            }
        }
        for (i in 0 until node.childCount) {
            traverseNode(node.getChildAt(i), out)
        }
    }

    private fun matchesTarget(query: String, titleLower: String, urlLower: String): Boolean {
        if (query.isBlank()) return false
        val host = query
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
            .removePrefix("www.")
        val segments = host.split('.').filter { it.length >= 3 && it !in setOf("com", "org", "net", "app", "android") }
        return segments.any { seg -> seg in urlLower || seg in titleLower }
    }
}
