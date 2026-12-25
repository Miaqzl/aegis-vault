package com.aegisvault.android

import com.aegisvault.android.crypto.AegisCrypto
import com.aegisvault.android.crypto.DerivedKeyRing
import com.aegisvault.android.crypto.EncryptedEnvelope
import com.aegisvault.android.net.CloudVaultRecord
import org.json.JSONObject
import java.util.UUID

data class AndroidAccountSummary(
    val id: String,
    val label: String,
    val username: String,
    val hasPassword: Boolean,
    val strengthScore: Int,
    val hasTotp: Boolean,
)

data class AndroidServiceSummary(
    val id: String,
    val category: String,
    val title: String,
    val url: String,
    val favorite: Boolean,
    val isHoneypot: Boolean = false,
    val trashedAt: Long?,
    val accounts: List<AndroidAccountSummary>,
    val envelope: EncryptedEnvelope,
    val revision: Long,
    val updatedAt: Long = 0L,
)

data class MergeResult(
    val records: List<CloudVaultRecord>,
    val changedItemIds: Set<String>,
    val maxAcceptedUpdatedAt: Long = 0L,
) {
    val hasChanges: Boolean get() = changedItemIds.isNotEmpty()
}

typealias EnvelopeDecryptor = (EncryptedEnvelope, String, DerivedKeyRing) -> String

private val SUMMARY_COMPARATOR: Comparator<AndroidServiceSummary> =
    compareByDescending<AndroidServiceSummary> { it.updatedAt }.thenBy { it.id }

/**
 * Inspects an encrypted CloudVaultRecord by authenticating its inner JSON payload.
 * Returns Pair(isGenuineShreddedTombstone, authenticatedInnerUpdatedAtMs), or null if tampered / fake-deleted.
 */
internal fun inspectAuthenticatedRecord(
    rec: CloudVaultRecord,
    ring: DerivedKeyRing,
    decryptor: EnvelopeDecryptor = AegisCrypto::decryptEnvelopeForItem,
): Pair<Boolean, Long>? {
    if (rec.itemId != rec.envelope.itemId) return null
    return try {
        val obj = JSONObject(decryptor(rec.envelope, rec.itemId, ring))
        if (obj.optBoolean("deleted", false)) {
            Pair(true, obj.optLong("shreddedAt", 0L))
        } else {
            // Anti-fake-delete: reject if malicious server flipped outer `deleted = true` on a live item
            if (rec.deleted) null else Pair(false, obj.optLong("updatedAt", 0L))
        }
    } catch (_: Exception) {
        null
    }
}

/**
 * Merges incoming remote records against locally authenticated records with anti-rollback
 * and anti-fake-delete enforcement (mirrors Windows `VaultSession::merge_cloud_records_with_changes`).
 *
 * Short-circuits decryption when a remote record matches the local envelope and `deleted` flag
 * without advancing `revision`. Never short-circuits when `sr.deleted != existing.deleted` so
 * fake server-flipped deletions on live envelopes always fall through to authenticated inspection.
 */
internal fun mergeAuthenticatedRecords(
    local: List<CloudVaultRecord>,
    remote: List<CloudVaultRecord>,
    ring: DerivedKeyRing,
    decryptor: EnvelopeDecryptor = AegisCrypto::decryptEnvelopeForItem,
    protectedItemIds: Set<String> = emptySet(),
): MergeResult {
    if (remote.isEmpty()) {
        return MergeResult(local, emptySet(), 0L)
    }
    val map = LinkedHashMap<String, CloudVaultRecord>()
    for (r in local) map[r.itemId] = r
    val changedIds = LinkedHashSet<String>()
    var maxAcceptedUpdatedAt = 0L

    for (sr in remote) {
        if (sr.itemId != sr.envelope.itemId) continue
        if (sr.itemId in protectedItemIds) continue
        val existing = map[sr.itemId]
        if (existing != null &&
            sr.envelope == existing.envelope &&
            sr.deleted == existing.deleted &&
            sr.revision <= existing.revision
        ) {
            if (sr.updatedAt > maxAcceptedUpdatedAt) {
                maxAcceptedUpdatedAt = sr.updatedAt
            }
            continue
        }

        val (srShred, srInnerTs) = inspectAuthenticatedRecord(sr, ring, decryptor) ?: continue
        val normalized = if (srShred) sr.copy(deleted = true) else sr
        var rejectedRollback = false
        val take = if (existing == null) {
            true
        } else {
            val exMeta = inspectAuthenticatedRecord(existing, ring, decryptor)
            if (exMeta == null) {
                true
            } else {
                val (exShred, exInnerTs) = exMeta
                when {
                    srInnerTs < exInnerTs -> {
                        rejectedRollback = true
                        false // Anti-rollback!
                    }
                    srInnerTs > exInnerTs -> true
                    srShred && !exShred -> true
                    else -> normalized.revision > existing.revision
                }
            }
        }
        if (rejectedRollback) continue
        if (sr.updatedAt > maxAcceptedUpdatedAt) {
            maxAcceptedUpdatedAt = sr.updatedAt
        }
        if (take) {
            map[sr.itemId] = normalized
            changedIds.add(sr.itemId)
        }
    }
    return MergeResult(map.values.toList(), changedIds, maxAcceptedUpdatedAt)
}

internal fun parseSummaryRecord(
    rec: CloudVaultRecord,
    ring: DerivedKeyRing,
    decryptor: EnvelopeDecryptor = AegisCrypto::decryptEnvelopeForItem,
): AndroidServiceSummary? {
    if (rec.deleted || rec.itemId != rec.envelope.itemId) return null
    return try {
        val obj = JSONObject(decryptor(rec.envelope, rec.itemId, ring))
        if (obj.optBoolean("deleted", false)) return null
        val trashedAt = if (obj.isNull("trashedAt")) null else obj.optLong("trashedAt", -1L).takeIf { it > 0 }
        val accsJson = obj.optJSONArray("accounts")
        val accounts = mutableListOf<AndroidAccountSummary>()
        if (accsJson != null) {
            for (i in 0 until accsJson.length()) {
                val a = accsJson.getJSONObject(i)
                val pw = a.optString("password", "")
                val (score, _, _) = AegisCrypto.evaluateStrength(pw)
                accounts.add(
                    AndroidAccountSummary(
                        id = a.optString("id", UUID.randomUUID().toString()),
                        label = a.optString("label", "#${i + 1}"),
                        username = a.optString("username", ""),
                        hasPassword = pw.isNotEmpty(),
                        strengthScore = score,
                        hasTotp = a.optString("totpSecret", "").isNotBlank(),
                    )
                )
            }
        }
        AndroidServiceSummary(
            id = obj.getString("id"),
            category = obj.optString("category", "login"),
            title = obj.getString("title"),
            url = obj.optString("url", ""),
            favorite = obj.optBoolean("favorite", false),
            isHoneypot = obj.optBoolean("isHoneypot", false),
            trashedAt = trashedAt,
            accounts = accounts,
            envelope = rec.envelope,
            revision = rec.revision,
            updatedAt = obj.optLong("updatedAt", rec.updatedAt),
        )
    } catch (_: Exception) {
        null
    }
}

internal fun parseSummaries(
    records: List<CloudVaultRecord>,
    ring: DerivedKeyRing,
    decryptor: EnvelopeDecryptor = AegisCrypto::decryptEnvelopeForItem,
): List<AndroidServiceSummary> {
    return records
        .mapNotNull { rec -> parseSummaryRecord(rec, ring, decryptor) }
        .sortedWith(SUMMARY_COMPARATOR)
}

/**
 * Incrementally updates, inserts, or removes only `changedItemIds` in `existing` summaries,
 * preserving descending `updatedAt` order. Returns `existing` without decryption when `changedItemIds` is empty.
 */
internal fun patchSummaries(
    existing: List<AndroidServiceSummary>,
    records: List<CloudVaultRecord>,
    changedItemIds: Set<String>,
    ring: DerivedKeyRing,
    decryptor: EnvelopeDecryptor = AegisCrypto::decryptEnvelopeForItem,
): List<AndroidServiceSummary> {
    if (changedItemIds.isEmpty()) return existing
    val out = existing.filterTo(ArrayList(existing.size)) { it.id !in changedItemIds }
    for (rec in records) {
        if (rec.itemId in changedItemIds) {
            val summary = parseSummaryRecord(rec, ring, decryptor)
            if (summary != null) {
                out.add(summary)
            }
        }
    }
    out.sortWith(SUMMARY_COMPARATOR)
    return out
}
