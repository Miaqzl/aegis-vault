package com.aegisvault.android.autofill

import com.aegisvault.android.crypto.AegisCrypto
import com.aegisvault.android.crypto.DerivedKeyRing
import com.aegisvault.android.mergeAuthenticatedRecords
import com.aegisvault.android.net.CloudVaultRecord
import com.aegisvault.android.net.CloudflareSyncClient
import com.aegisvault.android.net.SyncConflictException
import com.aegisvault.android.security.OfflineVaultCache
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

data class AutofillCredentialEntry(
    val serviceId: String,
    val title: String,
    val url: String,
    val accountId: String,
    val label: String,
    val username: String,
    val password: String,
)

data class ExtractedSaveCredential(
    val username: String,
    val password: String,
    val webDomain: String,
    val packageName: String,
)

enum class AutofillFillDecision {
    NONE,
    REQUIRE_AUTH,
    PROVIDE_DATASETS,
}

data class SaveCandidateResult(
    val record: CloudVaultRecord,
    val baseRevision: Long,
    val isUnchanged: Boolean,
    val title: String,
)

data class SaveSyncOutcome(
    val savedLocally: Boolean,
    val syncedToCloud: Boolean,
    val unchanged: Boolean,
    val title: String,
    val errorMessage: String? = null,
)

/**
 * In-memory one-time store for pending autofill save credentials when the hardware key ring is locked.
 * Never persists plaintext to disk or serializes passwords into cross-process Intent extras.
 */
object AutofillPendingSaveStore {
    private const val TTL_MS = 5 * 60 * 1000L

    private data class StoredEntry(
        val credential: ExtractedSaveCredential,
        val createdAtMs: Long,
    )

    private val entries = ConcurrentHashMap<String, StoredEntry>()

    fun put(credential: ExtractedSaveCredential, nowMs: Long = System.currentTimeMillis()): String {
        pruneExpired(nowMs)
        val token = UUID.randomUUID().toString()
        entries[token] = StoredEntry(credential, nowMs)
        return token
    }

    fun consume(token: String?, nowMs: Long = System.currentTimeMillis()): ExtractedSaveCredential? {
        pruneExpired(nowMs)
        if (token.isNullOrBlank()) return null
        return entries.remove(token)?.credential
    }

    fun discard(token: String?) {
        if (!token.isNullOrBlank()) {
            entries.remove(token)
        }
    }

    fun clearAll() {
        entries.clear()
    }

    private fun pruneExpired(nowMs: Long) {
        val it = entries.entries.iterator()
        while (it.hasNext()) {
            val e = it.next()
            if (nowMs - e.value.createdAtMs > TTL_MS) {
                it.remove()
            }
        }
    }
}

object AutofillVaultHelper {
    private val IGNORED_HOST_SEGMENTS = setOf("com", "org", "net", "app", "android")

    fun decideFillAction(
        hasFormFields: Boolean,
        ringLoaded: Boolean,
        isHardwareAuthGated: Boolean,
        hasOfflineCache: Boolean,
    ): AutofillFillDecision {
        if (!hasFormFields || !hasOfflineCache) return AutofillFillDecision.NONE
        if (ringLoaded) return AutofillFillDecision.PROVIDE_DATASETS
        if (isHardwareAuthGated) return AutofillFillDecision.REQUIRE_AUTH
        return AutofillFillDecision.NONE
    }

    fun queryKeyFor(webDomain: String, packageName: String): String =
        webDomain.trim().ifBlank { packageName.trim() }.lowercase()

    fun matchesTarget(query: String, titleLower: String, urlLower: String): Boolean {
        if (query.isBlank()) return false
        val host = query
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
            .removePrefix("www.")
        val segments = host.split('.').filter { it.length >= 3 && it !in IGNORED_HOST_SEGMENTS }
        return segments.any { seg -> seg in urlLower || seg in titleLower }
    }

    /**
     * Decrypts active, non-deleted, non-trashed, non-honeypot vault entries from encrypted records.
     * Matches the strict filtering invariant from AegisAutofillService.
     */
    fun extractActiveEntries(
        records: List<CloudVaultRecord>,
        ring: DerivedKeyRing,
    ): List<AutofillCredentialEntry> {
        val out = mutableListOf<AutofillCredentialEntry>()
        for (rec in records) {
            if (rec.deleted || rec.itemId != rec.envelope.itemId) continue
            val obj = try {
                JSONObject(AegisCrypto.decryptEnvelopeForItem(rec.envelope, rec.itemId, ring))
            } catch (_: Exception) {
                continue
            }
            if (obj.optBoolean("deleted", false) || obj.optBoolean("isHoneypot", false)) continue
            if (!obj.isNull("trashedAt") && obj.optLong("trashedAt", -1L) > 0L) continue

            val serviceId = obj.optString("id", rec.itemId)
            val title = obj.optString("title", "").ifBlank { "未命名条目" }
            val url = obj.optString("url", "")
            val accounts = obj.optJSONArray("accounts") ?: continue
            for (ai in 0 until accounts.length()) {
                val acc = accounts.optJSONObject(ai) ?: continue
                val user = acc.optString("username", "")
                val pass = acc.optString("password", "")
                if (user.isBlank() && pass.isBlank()) continue
                out.add(
                    AutofillCredentialEntry(
                        serviceId = serviceId,
                        title = title,
                        url = url,
                        accountId = acc.optString("id", ""),
                        label = acc.optString("label", ""),
                        username = user,
                        password = pass,
                    )
                )
            }
        }
        return out
    }

    fun filterMatchingEntries(
        entries: List<AutofillCredentialEntry>,
        queryKey: String,
    ): List<AutofillCredentialEntry> {
        if (queryKey.isBlank()) return emptyList()
        return entries.filter { entry ->
            matchesTarget(queryKey, entry.title.lowercase(), entry.url.lowercase())
        }
    }

    fun searchEntries(
        entries: List<AutofillCredentialEntry>,
        searchQuery: String,
    ): List<AutofillCredentialEntry> {
        val q = searchQuery.trim().lowercase()
        if (q.isEmpty()) return entries
        return entries.filter { entry ->
            q in entry.title.lowercase() ||
                q in entry.url.lowercase() ||
                q in entry.username.lowercase() ||
                q in entry.label.lowercase()
        }
    }

    fun deriveDefaultTitle(webDomain: String, packageName: String): String {
        val domain = webDomain.trim()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
            .removePrefix("www.")
        if (domain.isNotBlank()) return domain
        val pkg = packageName.trim()
        if (pkg.isNotBlank()) {
            val segments = pkg.split('.').filter { it.length >= 2 && it.lowercase() !in IGNORED_HOST_SEGMENTS }
            val best = segments.lastOrNull() ?: pkg
            return best.replaceFirstChar { if (it.isLowerCase()) it.titlecase() else it.toString() }
        }
        return "自动填充登录"
    }

    fun deriveDefaultUrl(webDomain: String, packageName: String): String {
        val domain = webDomain.trim()
        if (domain.isNotBlank()) {
            return if (domain.startsWith("http://", ignoreCase = true) || domain.startsWith("https://", ignoreCase = true)) {
                domain
            } else {
                "https://$domain"
            }
        }
        return packageName.trim()
    }

    /**
     * Builds an encrypted v2 vault record for saving or updating a captured autofill credential.
     * Follows the exact v2 item JSON schema from MainActivity.kt (including passwordHistory up to 5 items).
     */
    fun buildSaveCandidate(
        existingRecords: List<CloudVaultRecord>,
        ring: DerivedKeyRing,
        cred: ExtractedSaveCredential,
        nowMs: Long = System.currentTimeMillis(),
    ): SaveCandidateResult {
        val cleanUser = cred.username.trim()
        val cleanPass = cred.password
        val queryKey = queryKeyFor(cred.webDomain, cred.packageName)

        var matchedRec: CloudVaultRecord? = null
        var matchedObj: JSONObject? = null

        if (queryKey.isNotBlank()) {
            for (rec in existingRecords) {
                if (rec.deleted || rec.itemId != rec.envelope.itemId) continue
                val obj = try {
                    JSONObject(AegisCrypto.decryptEnvelopeForItem(rec.envelope, rec.itemId, ring))
                } catch (_: Exception) {
                    continue
                }
                if (obj.optBoolean("deleted", false) || obj.optBoolean("isHoneypot", false)) continue
                if (!obj.isNull("trashedAt") && obj.optLong("trashedAt", -1L) > 0L) continue

                val titleLower = obj.optString("title", "").lowercase()
                val urlLower = obj.optString("url", "").lowercase()
                if (matchesTarget(queryKey, titleLower, urlLower)) {
                    matchedRec = rec
                    matchedObj = obj
                    break
                }
            }
        }

        val svcId = matchedRec?.itemId ?: UUID.randomUUID().toString()
        val baseRev = matchedRec?.revision ?: 0L
        val title = matchedObj?.optString("title", "")?.takeIf { it.isNotBlank() }
            ?: deriveDefaultTitle(cred.webDomain, cred.packageName)
        val url = matchedObj?.optString("url", "")?.takeIf { it.isNotBlank() }
            ?: deriveDefaultUrl(cred.webDomain, cred.packageName)
        val category = matchedObj?.optString("category", "login")?.takeIf { it.isNotBlank() } ?: "login"
        val favorite = matchedObj?.optBoolean("favorite", false) ?: false

        val nextAccounts = JSONArray()
        val oldAccs = matchedObj?.optJSONArray("accounts")
        var replaced = false
        var unchanged = false

        if (oldAccs != null) {
            for (i in 0 until oldAccs.length()) {
                val acc = oldAccs.getJSONObject(i)
                val existingUser = acc.optString("username", "").trim()
                val sameUser = cleanUser.isNotBlank() && existingUser.equals(cleanUser, ignoreCase = true)
                if (!replaced && sameUser) {
                    val oldPw = acc.optString("password", "")
                    if (oldPw == cleanPass) {
                        unchanged = true
                        nextAccounts.put(acc)
                    } else {
                        var historyJson = acc.optJSONArray("passwordHistory") ?: JSONArray()
                        if (oldPw.isNotEmpty() && cleanPass.isNotEmpty()) {
                            val nextHist = JSONArray()
                            nextHist.put(JSONObject().put("password", oldPw).put("changedAt", nowMs))
                            for (hi in 0 until minOf(historyJson.length(), 4)) {
                                nextHist.put(historyJson.get(hi))
                            }
                            historyJson = nextHist
                        }
                        val updatedAcc = JSONObject()
                            .put("id", acc.optString("id", UUID.randomUUID().toString()))
                            .put("label", acc.optString("label", "主力号"))
                            .put("username", cleanUser)
                            .put("password", cleanPass)
                            .put("totpSecret", acc.optString("totpSecret", ""))
                            .put("notes", acc.optString("notes", ""))
                            .put("customFields", acc.optJSONArray("customFields") ?: JSONArray())
                            .put("passwordHistory", historyJson)
                            .put("updatedAt", nowMs)
                        nextAccounts.put(updatedAcc)
                    }
                    replaced = true
                } else {
                    nextAccounts.put(acc)
                }
            }
        }

        if (!replaced) {
            val newAcc = JSONObject()
                .put("id", UUID.randomUUID().toString())
                .put("label", if (nextAccounts.length() == 0) "主力号" else "自动填充")
                .put("username", cleanUser)
                .put("password", cleanPass)
                .put("totpSecret", "")
                .put("notes", "")
                .put("customFields", JSONArray())
                .put("passwordHistory", JSONArray())
                .put("updatedAt", nowMs)
            nextAccounts.put(newAcc)
        }

        val svcJson = JSONObject()
            .put("id", svcId)
            .put("category", category)
            .put("title", title)
            .put("url", url)
            .put("favorite", favorite)
            .put("isHoneypot", false)
            .put("trashedAt", JSONObject.NULL)
            .put("accounts", nextAccounts)
            .put("updatedAt", nowMs)

        val encrypted = AegisCrypto.encryptEnvelope(svcJson.toString(), svcId, ring)
        val record = CloudVaultRecord(
            itemId = svcId,
            envelope = encrypted,
            revision = baseRev + 1L,
            deleted = false,
            updatedAt = nowMs,
        )
        return SaveCandidateResult(
            record = record,
            baseRevision = baseRev,
            isUnchanged = unchanged,
            title = title,
        )
    }

    /**
     * Encrypts and persists a captured credential into the local offline cache and pushes it to
     * the cloud sync server when online (with anti-rollback merge and SyncConflictException recovery).
     */
    fun persistAndSyncCredential(
        cache: OfflineVaultCache,
        ring: DerivedKeyRing,
        cred: ExtractedSaveCredential,
        client: CloudflareSyncClient?,
        saveCache: (OfflineVaultCache) -> Unit,
        nowMs: Long = System.currentTimeMillis(),
    ): SaveSyncOutcome {
        if (cred.password.isBlank() && cred.username.isBlank()) {
            return SaveSyncOutcome(
                savedLocally = false,
                syncedToCloud = false,
                unchanged = true,
                title = deriveDefaultTitle(cred.webDomain, cred.packageName),
            )
        }

        val candidate = buildSaveCandidate(cache.records, ring, cred, nowMs)
        if (candidate.isUnchanged) {
            return SaveSyncOutcome(
                savedLocally = true,
                syncedToCloud = false,
                unchanged = true,
                title = candidate.title,
            )
        }

        val localMerge = mergeAuthenticatedRecords(cache.records, listOf(candidate.record), ring)
        val canary = cache.canaryEnvelope ?: AegisCrypto.createCanary(ring)
        var currentCache = cache.copy(
            canaryEnvelope = canary,
            records = localMerge.records,
        )
        // Always persist encrypted local cache immediately so offline saves are never lost.
        saveCache(currentCache)

        if (client == null || cache.email.isBlank()) {
            return SaveSyncOutcome(
                savedLocally = true,
                syncedToCloud = false,
                unchanged = false,
                title = candidate.title,
            )
        }

        return try {
            val token = client.authenticateWithRing(cache.email, ring)
            try {
                client.pushEnvelope(token, candidate.record.itemId, candidate.record.envelope, candidate.baseRevision, false)
                val pulled = client.pullAllRecords(token, currentCache.lastPullSince)
                val mr = mergeAuthenticatedRecords(currentCache.records, pulled, ring)
                val nextCursor = maxOf(currentCache.lastPullSince, mr.maxAcceptedUpdatedAt)
                currentCache = currentCache.copy(records = mr.records, lastPullSince = nextCursor)
                saveCache(currentCache)
                SaveSyncOutcome(
                    savedLocally = true,
                    syncedToCloud = true,
                    unchanged = false,
                    title = candidate.title,
                )
            } catch (_: SyncConflictException) {
                // Mirror MainActivity conflict recovery: pull latest server version, merge, re-apply, and retry once.
                val delta = client.pullAllRecords(token, currentCache.lastPullSince)
                val latest = if (currentCache.lastPullSince > 0L &&
                    (delta.isEmpty() || delta.none { it.itemId == candidate.record.itemId })
                ) {
                    client.pullAllRecords(token, 0L)
                } else {
                    delta
                }
                val refreshed = mergeAuthenticatedRecords(cache.records, latest, ring)
                val refreshedCursor = maxOf(currentCache.lastPullSince, refreshed.maxAcceptedUpdatedAt)
                val retryNow = maxOf(nowMs + 1L, System.currentTimeMillis())
                val retryCandidate = buildSaveCandidate(refreshed.records, ring, cred, retryNow)
                if (retryCandidate.isUnchanged) {
                    currentCache = currentCache.copy(records = refreshed.records, lastPullSince = refreshedCursor)
                    saveCache(currentCache)
                    return SaveSyncOutcome(
                        savedLocally = true,
                        syncedToCloud = true,
                        unchanged = true,
                        title = retryCandidate.title,
                    )
                }
                client.pushEnvelope(
                    token,
                    retryCandidate.record.itemId,
                    retryCandidate.record.envelope,
                    retryCandidate.baseRevision,
                    false,
                )
                val afterRetry = client.pullAllRecords(token, refreshedCursor)
                val mergedAfter = mergeAuthenticatedRecords(refreshed.records, afterRetry, ring)
                val finalCursor = maxOf(refreshedCursor, mergedAfter.maxAcceptedUpdatedAt)
                currentCache = currentCache.copy(records = mergedAfter.records, lastPullSince = finalCursor)
                saveCache(currentCache)
                SaveSyncOutcome(
                    savedLocally = true,
                    syncedToCloud = true,
                    unchanged = false,
                    title = retryCandidate.title,
                )
            }
        } catch (e: Exception) {
            SaveSyncOutcome(
                savedLocally = true,
                syncedToCloud = false,
                unchanged = false,
                title = candidate.title,
                errorMessage = e.message,
            )
        }
    }
}
