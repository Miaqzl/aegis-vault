package com.aegisvault.android.sync

import com.aegisvault.android.crypto.AegisCrypto
import com.aegisvault.android.crypto.DerivedKeyRing
import com.aegisvault.android.net.CloudVaultRecord
import org.json.JSONObject

data class MergeRecordsResult(
    val records: List<CloudVaultRecord>,
    val changed: Boolean,
    val maxAcceptedUpdatedAt: Long,
)

object SyncMergeEngine {
    /**
     * Inspects an encrypted CloudVaultRecord by authenticating its inner JSON payload.
     * Returns Pair(isGenuineShreddedTombstone, authenticatedInnerUpdatedAtMs), or null if tampered / fake-deleted.
     */
    fun inspectAuthenticatedRecord(rec: CloudVaultRecord, ring: DerivedKeyRing): Pair<Boolean, Long>? {
        if (rec.itemId != rec.envelope.itemId) return null
        return try {
            val obj = JSONObject(AegisCrypto.decryptEnvelopeForItem(rec.envelope, rec.itemId, ring))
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
     * and anti-fake-delete enforcement (mirrors Windows `VaultSession::merge_cloud_records_with_cursor`).
     *
     * Short-circuits immediately on empty remote lists and NEVER advances [MergeRecordsResult.maxAcceptedUpdatedAt]
     * from undecryptable, tampered, fake-deleted, or rollback records.
     */
    fun mergeAuthenticatedRecordsWithCursor(
        local: List<CloudVaultRecord>,
        remote: List<CloudVaultRecord>,
        ring: DerivedKeyRing,
        protectedItemIds: Set<String> = emptySet(),
    ): MergeRecordsResult {
        if (remote.isEmpty()) {
            return MergeRecordsResult(records = local, changed = false, maxAcceptedUpdatedAt = 0L)
        }

        val map = LinkedHashMap<String, CloudVaultRecord>()
        for (r in local) map[r.itemId] = r

        var changed = false
        var maxAcceptedUpdatedAt = 0L

        for (sr in remote) {
            if (sr.itemId in protectedItemIds) continue
            val (srShred, srInnerTs) = inspectAuthenticatedRecord(sr, ring) ?: continue
            val normalized = if (srShred) sr.copy(deleted = true) else sr
            val existing = map[sr.itemId]

            var rejectedRollback = false
            val take = if (existing == null) {
                true
            } else {
                val exMeta = inspectAuthenticatedRecord(existing, ring)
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
                changed = true
            }
        }

        return MergeRecordsResult(
            records = map.values.toList(),
            changed = changed,
            maxAcceptedUpdatedAt = maxAcceptedUpdatedAt,
        )
    }
}
