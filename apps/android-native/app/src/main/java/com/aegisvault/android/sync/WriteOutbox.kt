package com.aegisvault.android.sync

import com.aegisvault.android.crypto.AegisCrypto
import com.aegisvault.android.crypto.DerivedKeyRing
import com.aegisvault.android.crypto.EncryptedEnvelope
import com.aegisvault.android.net.AccountLoginLockedException
import com.aegisvault.android.net.CloudVaultRecord
import com.aegisvault.android.net.SessionRevokedException
import com.aegisvault.android.net.SyncConflictException
import org.json.JSONObject
import java.util.UUID

/**
 * Single encrypted pending write entry persisted in `vault_outbox_v2.json`.
 * Stores ONLY `EncryptedEnvelope` ciphertext — never plaintext secrets.
 */
data class OutboxEntry(
    val itemId: String,
    val envelope: EncryptedEnvelope,
    val baseRevision: Long,
    val deleted: Boolean,
    val updatedAt: Long,
)

data class OutboxFileData(
    val email: String,
    val entries: List<OutboxEntry>,
)

data class SyncConflictNotice(
    val originalItemId: String,
    val conflictCopyItemId: String?,
    val conflictCopyTitle: String?,
    val serverRevision: Long,
)

data class OutboxReplayResult(
    val remainingOutbox: List<OutboxEntry>,
    val updatedRecords: List<CloudVaultRecord>,
    val changedItemIds: Set<String>,
    val syncedCount: Int,
    val conflicts: List<SyncConflictNotice>,
    val pulledServerRecords: List<CloudVaultRecord>,
    val stoppedByNetworkError: Boolean,
)

enum class SyncBannerKind {
    OFFLINE,
    SYNCING,
    SYNCED,
}

data class SyncBannerState(
    val kind: SyncBannerKind,
    val text: String,
)

object WriteOutbox {
    private const val CONFLICT_COPY_SUFFIX = " (冲突副本)"

    /**
     * Coalesces repeated offline mutations for the same `itemId`.
     * Preserves the original synced `baseRevision` while replacing the queued
     * `envelope`, `deleted` flag, and `updatedAt` with the newest payload.
     */
    fun coalesce(existing: List<OutboxEntry>, incoming: OutboxEntry): List<OutboxEntry> {
        val out = ArrayList<OutboxEntry>(existing.size + 1)
        var merged = false
        for (entry in existing) {
            if (entry.itemId == incoming.itemId) {
                out.add(
                    entry.copy(
                        envelope = incoming.envelope,
                        deleted = incoming.deleted,
                        updatedAt = maxOf(entry.updatedAt, incoming.updatedAt),
                    )
                )
                merged = true
            } else {
                out.add(entry)
            }
        }
        if (!merged) {
            out.add(incoming)
        }
        return out
    }

    /**
     * Updates the in-memory outbox after `pushed` succeeded with `acceptedRevision`.
     * If a newer local edit for the same `itemId` arrived while `pushed` was in flight,
     * keeps the newer entry and advances its `baseRevision` to `acceptedRevision`.
     */
    fun acknowledgePushedEntry(
        current: List<OutboxEntry>,
        pushed: OutboxEntry,
        acceptedRevision: Long,
    ): List<OutboxEntry> {
        val out = ArrayList<OutboxEntry>(current.size)
        for (entry in current) {
            if (entry.itemId != pushed.itemId) {
                out.add(entry)
            } else if (entry.envelope != pushed.envelope || entry.deleted != pushed.deleted) {
                out.add(entry.copy(baseRevision = acceptedRevision))
            }
        }
        return out
    }

    /** Removes any queued entry matching `itemId`. */
    fun removeByItemId(current: List<OutboxEntry>, itemId: String): List<OutboxEntry> =
        current.filterNot { it.itemId == itemId }

    /**
     * Applies a queued local mutation immediately to `records` so local UI reads and
     * persisted offline cache reflect pending changes without waiting for network sync.
     */
    fun applyEntryToRecords(
        records: List<CloudVaultRecord>,
        entry: OutboxEntry,
        revisionOverride: Long? = null,
    ): List<CloudVaultRecord> {
        val map = LinkedHashMap<String, CloudVaultRecord>(records.size + 1)
        for (r in records) {
            map[r.itemId] = r
        }
        val existingRev = map[entry.itemId]?.revision ?: entry.baseRevision
        map[entry.itemId] = CloudVaultRecord(
            itemId = entry.itemId,
            envelope = entry.envelope,
            revision = revisionOverride ?: existingRev,
            deleted = entry.deleted,
            updatedAt = entry.updatedAt,
        )
        return map.values.toList()
    }

    /**
     * Reconciles cached records with persisted outbox entries on startup/unlock so
     * pending offline changes are never lost even if the process died between writes.
     */
    fun reconcileRecordsWithOutbox(
        records: List<CloudVaultRecord>,
        outbox: List<OutboxEntry>,
    ): List<CloudVaultRecord> {
        var acc = records
        for (entry in outbox) {
            acc = applyEntryToRecords(acc, entry)
        }
        return acc
    }

    /**
     * Creates an encrypted conflict copy for a conflicting live offline mutation.
     * Decryption and re-encryption happen strictly in RAM; only ciphertext is returned.
     * Returns null when the entry is a shredded tombstone (`deleted == true`) or cannot be parsed.
     */
    fun buildConflictCopy(
        entry: OutboxEntry,
        ring: DerivedKeyRing,
        nowMs: Long = System.currentTimeMillis(),
        newItemId: String = UUID.randomUUID().toString(),
    ): Pair<OutboxEntry, String>? {
        if (entry.deleted) return null
        return try {
            val plain = AegisCrypto.decryptEnvelopeForItem(entry.envelope, entry.itemId, ring)
            val obj = JSONObject(plain)
            if (obj.optBoolean("deleted", false)) return null
            val rawTitle = obj.optString("title", "未命名条目").ifBlank { "未命名条目" }
            val copyTitle = if (rawTitle.endsWith(CONFLICT_COPY_SUFFIX)) {
                rawTitle
            } else {
                rawTitle + CONFLICT_COPY_SUFFIX
            }
            obj.put("id", newItemId)
            obj.put("title", copyTitle)
            obj.put("updatedAt", nowMs)
            val copyEnvelope = AegisCrypto.encryptEnvelope(obj.toString(), newItemId, ring)
            Pair(
                OutboxEntry(
                    itemId = newItemId,
                    envelope = copyEnvelope,
                    baseRevision = 0L,
                    deleted = false,
                    updatedAt = nowMs,
                ),
                copyTitle,
            )
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Replays queued outbox entries in chronological order (FIFO by `updatedAt`).
     *
     * - `SessionRevokedException` and `AccountLoginLockedException` are immediately rethrown
     *   without retrying so the caller locks the vault.
     * - `SyncConflictException` pulls the latest server records, removes the conflicting entry
     *   from the outbox, preserves live offline edits as a newly encrypted conflict copy,
     *   and continues processing.
     * - Any other exception (e.g. network failure) stops replay cleanly while retaining
     *   all remaining unsent entries.
     */
    suspend fun replayOutbox(
        initialOutbox: List<OutboxEntry>,
        initialRecords: List<CloudVaultRecord>,
        ring: DerivedKeyRing,
        pushEntry: suspend (OutboxEntry) -> Long,
        pullLatestForConflict: suspend (String) -> List<CloudVaultRecord>,
        onOutboxChanged: (List<OutboxEntry>) -> Unit = {},
        onEntryAcknowledged: (OutboxEntry, Long) -> Unit = { _, _ -> },
        onEntryConflicted: (OutboxEntry, OutboxEntry?) -> Unit = { _, _ -> },
        nowMsProvider: () -> Long = System::currentTimeMillis,
        newIdProvider: () -> String = { UUID.randomUUID().toString() },
    ): OutboxReplayResult {
        if (initialOutbox.isEmpty()) {
            return OutboxReplayResult(
                remainingOutbox = emptyList(),
                updatedRecords = initialRecords,
                changedItemIds = emptySet(),
                syncedCount = 0,
                conflicts = emptyList(),
                pulledServerRecords = emptyList(),
                stoppedByNetworkError = false,
            )
        }

        var workingOutbox = initialOutbox.sortedBy { it.updatedAt }
        var workingRecords = initialRecords
        val changedIds = LinkedHashSet<String>()
        val conflicts = ArrayList<SyncConflictNotice>()
        val pulledOnConflict = LinkedHashMap<String, CloudVaultRecord>()
        var syncedCount = 0
        var stoppedByNetworkError = false

        val queue = ArrayDeque(workingOutbox)
        while (queue.isNotEmpty()) {
            val entry = queue.removeFirst()
            try {
                val acceptedRev = pushEntry(entry)
                workingOutbox = acknowledgePushedEntry(workingOutbox, entry, acceptedRev)
                workingRecords = applyEntryToRecords(workingRecords, entry, revisionOverride = acceptedRev)
                changedIds.add(entry.itemId)
                syncedCount++
                onEntryAcknowledged(entry, acceptedRev)
                onOutboxChanged(workingOutbox)
            } catch (e: SessionRevokedException) {
                throw e
            } catch (e: AccountLoginLockedException) {
                throw e
            } catch (ce: SyncConflictException) {
                // Remove conflicting entry first so server version can be merged cleanly.
                workingOutbox = removeByItemId(workingOutbox, entry.itemId)
                val conflictCopyPair = buildConflictCopy(
                    entry = entry,
                    ring = ring,
                    nowMs = nowMsProvider(),
                    newItemId = newIdProvider(),
                )
                if (conflictCopyPair != null) {
                    val (copyEntry, copyTitle) = conflictCopyPair
                    workingOutbox = coalesce(workingOutbox, copyEntry)
                    workingRecords = applyEntryToRecords(workingRecords, copyEntry)
                    changedIds.add(copyEntry.itemId)
                    queue.addLast(copyEntry)
                    conflicts.add(
                        SyncConflictNotice(
                            originalItemId = entry.itemId,
                            conflictCopyItemId = copyEntry.itemId,
                            conflictCopyTitle = copyTitle,
                            serverRevision = ce.serverRevision,
                        )
                    )
                    onEntryConflicted(entry, copyEntry)
                } else {
                    conflicts.add(
                        SyncConflictNotice(
                            originalItemId = entry.itemId,
                            conflictCopyItemId = null,
                            conflictCopyTitle = null,
                            serverRevision = ce.serverRevision,
                        )
                    )
                    onEntryConflicted(entry, null)
                }
                onOutboxChanged(workingOutbox)

                try {
                    val latest = pullLatestForConflict(entry.itemId)
                    for (sr in latest) {
                        pulledOnConflict[sr.itemId] = sr
                    }
                } catch (e: SessionRevokedException) {
                    throw e
                } catch (e: AccountLoginLockedException) {
                    throw e
                } catch (_: Exception) {
                    stoppedByNetworkError = true
                    break
                }
            } catch (_: Exception) {
                stoppedByNetworkError = true
                break
            }
        }

        return OutboxReplayResult(
            remainingOutbox = workingOutbox,
            updatedRecords = workingRecords,
            changedItemIds = changedIds,
            syncedCount = syncedCount,
            conflicts = conflicts,
            pulledServerRecords = pulledOnConflict.values.toList(),
            stoppedByNetworkError = stoppedByNetworkError,
        )
    }

    /** Formats the top sync/offline indicator pill banner. */
    fun formatSyncBanner(
        offlineMode: Boolean,
        pendingCount: Int,
        recentlySyncedCount: Int,
    ): SyncBannerState? = when {
        offlineMode && pendingCount > 0 -> SyncBannerState(
            kind = SyncBannerKind.OFFLINE,
            text = "离线加密缓存模式 · $pendingCount 项待同步 · 联网后自动双向同步",
        )
        offlineMode -> SyncBannerState(
            kind = SyncBannerKind.OFFLINE,
            text = "离线加密缓存模式 · 联网后自动双向同步",
        )
        pendingCount > 0 -> SyncBannerState(
            kind = SyncBannerKind.SYNCING,
            text = "正在自动同步 $pendingCount 项本地加密修改...",
        )
        recentlySyncedCount > 0 -> SyncBannerState(
            kind = SyncBannerKind.SYNCED,
            text = "已同步 · $recentlySyncedCount 项离线修改已上传至云端",
        )
        else -> null
    }
}
