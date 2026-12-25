package com.aegisvault.android

import com.aegisvault.android.crypto.AegisCrypto
import com.aegisvault.android.crypto.DerivedKeyRing
import com.aegisvault.android.net.AccountLoginLockedException
import com.aegisvault.android.net.CloudVaultRecord
import com.aegisvault.android.net.CloudflareSyncClient
import com.aegisvault.android.net.SessionRevokedException
import com.aegisvault.android.net.SyncConflictException
import com.aegisvault.android.security.AndroidSecurity
import com.aegisvault.android.sync.OutboxEntry
import com.aegisvault.android.sync.SyncBannerKind
import com.aegisvault.android.sync.WriteOutbox
import kotlinx.coroutines.runBlocking
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.IOException

class WriteOutboxTest {

    private fun testRing(): DerivedKeyRing = DerivedKeyRing(
        authEd25519Seed = ByteArray(32) { (it + 7).toByte() },
        approvalMacKey = ByteArray(32) { (it + 39).toByte() },
        vaultKey = ByteArray(32) { (it + 71).toByte() },
    )

    private fun livePayload(
        id: String,
        title: String,
        password: String,
        updatedAt: Long,
        favorite: Boolean = false,
        trashedAt: Long? = null,
    ): String {
        val acc = JSONObject()
            .put("id", "$id-acc-1")
            .put("label", "主力号")
            .put("username", "alice@example.com")
            .put("password", password)
            .put("totpSecret", "")
        return JSONObject()
            .put("id", id)
            .put("category", "login")
            .put("title", title)
            .put("url", "https://example.com")
            .put("favorite", favorite)
            .put("isHoneypot", false)
            .put("trashedAt", trashedAt ?: JSONObject.NULL)
            .put("accounts", JSONArray().put(acc))
            .put("updatedAt", updatedAt)
            .toString()
    }

    private fun makeOutboxEntry(
        ring: DerivedKeyRing,
        itemId: String,
        title: String,
        password: String,
        baseRevision: Long,
        updatedAt: Long,
        deleted: Boolean = false,
    ): OutboxEntry {
        val payload = if (deleted) {
            """{"deleted":true,"shreddedAt":$updatedAt}"""
        } else {
            livePayload(itemId, title, password, updatedAt)
        }
        val env = AegisCrypto.encryptEnvelope(payload, itemId, ring)
        return OutboxEntry(
            itemId = itemId,
            envelope = env,
            baseRevision = baseRevision,
            deleted = deleted,
            updatedAt = updatedAt,
        )
    }

    @Test
    fun outboxSerializationStoresOnlyCiphertextAndRecoversFromBackup() {
        val ring = testRing()
        val tempFile = File.createTempFile("aegis_outbox_test_", ".json")
        val bakFile = File(tempFile.parentFile, "${tempFile.name}.bak")
        try {
            val secretPass = "UltraSecret#OfflinePass999!"
            val entry1 = makeOutboxEntry(ring, "svc-1", "GitHub", secretPass, baseRevision = 2L, updatedAt = 1000L)
            AndroidSecurity.saveWriteOutboxToFile(tempFile, "User@Example.COM", listOf(entry1))

            val rawJson = tempFile.readText(Charsets.UTF_8)
            assertFalse("Plaintext password must never appear in outbox file", rawJson.contains(secretPass))
            assertFalse("Plaintext title must never appear in outbox file", rawJson.contains("GitHub"))
            assertTrue("Outbox must contain itemId", rawJson.contains("svc-1"))

            val loaded = AndroidSecurity.loadWriteOutboxFromFile(tempFile)
            assertNotNull(loaded)
            assertEquals("user@example.com", loaded!!.email)
            assertEquals(1, loaded.entries.size)
            assertEquals(entry1, loaded.entries[0])

            // Second write rotates first version into .bak
            val entry2 = makeOutboxEntry(ring, "svc-2", "Stripe", "AnotherSecret#42", baseRevision = 0L, updatedAt = 2000L)
            AndroidSecurity.saveWriteOutboxToFile(tempFile, "user@example.com", listOf(entry1, entry2))
            assertTrue("Backup file should exist after second atomic write", bakFile.exists())

            // Corrupt primary file and verify atomic fallback recovery from .bak
            tempFile.writeText("{corrupted-truncated-json", Charsets.UTF_8)
            val recovered = AndroidSecurity.loadWriteOutboxFromFile(tempFile)
            assertNotNull("Must recover from .bak when primary is corrupted", recovered)
            assertEquals(1, recovered!!.entries.size)
            assertEquals("svc-1", recovered.entries[0].itemId)

            // Verify cleanup removes primary, .bak, and .tmp
            val tmpFile = File(tempFile.parentFile, "${tempFile.name}.tmp").apply { writeText("tmp") }
            AndroidSecurity.clearWriteOutboxFiles(tempFile)
            assertFalse(tempFile.exists())
            assertFalse(bakFile.exists())
            assertFalse(tmpFile.exists())
        } finally {
            AndroidSecurity.clearWriteOutboxFiles(tempFile)
            ring.wipe()
        }
    }

    @Test
    fun coalescingPreservesOriginalBaseRevisionAndUpdatesEnvelopeAndDeletedFlag() {
        val ring = testRing()
        try {
            val edit1 = makeOutboxEntry(ring, "svc-a", "Bank v1", "Pass1!", baseRevision = 5L, updatedAt = 1000L)
            val edit2 = makeOutboxEntry(ring, "svc-a", "Bank v2", "Pass2!", baseRevision = 6L, updatedAt = 2000L)
            val other = makeOutboxEntry(ring, "svc-b", "Email", "MailPass!", baseRevision = 1L, updatedAt = 1500L)
            val shred = makeOutboxEntry(ring, "svc-a", "", "", baseRevision = 9L, updatedAt = 3000L, deleted = true)

            var outbox = WriteOutbox.coalesce(emptyList(), edit1)
            outbox = WriteOutbox.coalesce(outbox, other)
            outbox = WriteOutbox.coalesce(outbox, edit2)

            assertEquals(2, outbox.size)
            val coalescedA = outbox.first { it.itemId == "svc-a" }
            assertEquals("Original synced baseRevision must be preserved", 5L, coalescedA.baseRevision)
            assertEquals(edit2.envelope, coalescedA.envelope)
            assertFalse(coalescedA.deleted)
            assertEquals(2000L, coalescedA.updatedAt)

            // Subsequent offline shred replaces envelope & sets deleted=true while keeping baseRevision=5L
            outbox = WriteOutbox.coalesce(outbox, shred)
            val shreddedA = outbox.first { it.itemId == "svc-a" }
            assertEquals(5L, shreddedA.baseRevision)
            assertTrue(shreddedA.deleted)
            assertEquals(shred.envelope, shreddedA.envelope)
            assertEquals(3000L, shreddedA.updatedAt)

            // Concurrent edit during in-flight push: acknowledgePushedEntry keeps newer edit with bumped baseRevision
            val newerEditB = makeOutboxEntry(ring, "svc-b", "Email v2", "MailPass2!", baseRevision = 1L, updatedAt = 4000L)
            val outboxWithNewerB = WriteOutbox.coalesce(outbox, newerEditB)
            val afterAckB = WriteOutbox.acknowledgePushedEntry(outboxWithNewerB, other, acceptedRevision = 2L)
            val remainingB = afterAckB.firstOrNull { it.itemId == "svc-b" }
            assertNotNull("Newer local edit made during in-flight push must be kept", remainingB)
            assertEquals(2L, remainingB!!.baseRevision)
            assertEquals(newerEditB.envelope, remainingB.envelope)
        } finally {
            ring.wipe()
        }
    }

    @Test
    fun replayOrdersEntriesChronologicallyAndReplaysBeforePullingWithMockWebServer() = runBlocking {
        val ring = testRing()
        val server = MockWebServer()
        server.start()
        try {
            val eLate = makeOutboxEntry(ring, "svc-late", "Second", "P2!", baseRevision = 0L, updatedAt = 2000L)
            val eEarly = makeOutboxEntry(ring, "svc-early", "First", "P1!", baseRevision = 1L, updatedAt = 1000L)

            // Server accepts push 1 (rev 2), push 2 (rev 1)
            server.enqueue(
                MockResponse().setBody(
                    JSONObject().put(
                        "accepted",
                        JSONArray().put(JSONObject().put("itemId", "svc-early").put("revision", 2L))
                    ).toString()
                )
            )
            server.enqueue(
                MockResponse().setBody(
                    JSONObject().put(
                        "accepted",
                        JSONArray().put(JSONObject().put("itemId", "svc-late").put("revision", 1L))
                    ).toString()
                )
            )

            val client = CloudflareSyncClient(server.url("/").toString())
            val res = WriteOutbox.replayOutbox(
                initialOutbox = listOf(eLate, eEarly),
                initialRecords = emptyList(),
                ring = ring,
                pushEntry = { entry ->
                    client.pushEnvelope("tok-1", entry.itemId, entry.envelope, entry.baseRevision, entry.deleted)
                },
                pullLatestForConflict = { emptyList() },
            )

            assertFalse(res.stoppedByNetworkError)
            assertTrue(res.remainingOutbox.isEmpty())
            assertEquals(2, res.syncedCount)
            assertTrue(res.conflicts.isEmpty())

            val req1 = JSONObject(server.takeRequest().body.readUtf8()).getJSONArray("items").getJSONObject(0)
            val req2 = JSONObject(server.takeRequest().body.readUtf8()).getJSONArray("items").getJSONObject(0)
            assertEquals("Earlier updatedAt entry must replay first", "svc-early", req1.getString("itemId"))
            assertEquals(1L, req1.getLong("baseRevision"))
            assertEquals("svc-late", req2.getString("itemId"))
            assertEquals(0L, req2.getLong("baseRevision"))

            val recEarly = res.updatedRecords.first { it.itemId == "svc-early" }
            val recLate = res.updatedRecords.first { it.itemId == "svc-late" }
            assertEquals(2L, recEarly.revision)
            assertEquals(1L, recLate.revision)
        } finally {
            server.shutdown()
            ring.wipe()
        }
    }

    @Test
    fun replayConflictPullsServerVersionAndPreservesOfflineEditAsConflictCopy() = runBlocking {
        val ring = testRing()
        try {
            val offlineEntry = makeOutboxEntry(
                ring = ring,
                itemId = "svc-shared",
                title = "GitHub",
                password = "AndroidOfflinePassword!1",
                baseRevision = 3L,
                updatedAt = 5000L,
            )
            val serverPayload = livePayload("svc-shared", "GitHub (Windows)", "WindowsOnlinePassword!2", updatedAt = 6000L)
            val serverRecord = CloudVaultRecord(
                itemId = "svc-shared",
                envelope = AegisCrypto.encryptEnvelope(serverPayload, "svc-shared", ring),
                revision = 4L,
                deleted = false,
                updatedAt = 6000L,
            )

            val pushedIds = mutableListOf<String>()
            val res = WriteOutbox.replayOutbox(
                initialOutbox = listOf(offlineEntry),
                initialRecords = listOf(
                    CloudVaultRecord("svc-shared", offlineEntry.envelope, 3L, false, 5000L)
                ),
                ring = ring,
                pushEntry = { entry ->
                    pushedIds.add(entry.itemId)
                    if (entry.itemId == "svc-shared") {
                        throw SyncConflictException(4L, "conflict")
                    }
                    1L
                },
                pullLatestForConflict = { listOf(serverRecord) },
                nowMsProvider = { 7000L },
                newIdProvider = { "svc-shared-conflict-copy" },
            )

            assertFalse(res.stoppedByNetworkError)
            assertTrue("Outbox should be empty after conflict copy is pushed", res.remainingOutbox.isEmpty())
            assertEquals(listOf("svc-shared", "svc-shared-conflict-copy"), pushedIds)
            assertEquals(1, res.conflicts.size)
            assertEquals("svc-shared-conflict-copy", res.conflicts[0].conflictCopyItemId)
            assertEquals("GitHub (冲突副本)", res.conflicts[0].conflictCopyTitle)
            assertEquals(1, res.pulledServerRecords.size)

            // Merge pulled server record into updatedRecords — both server version AND conflict copy must exist!
            val merged = mergeAuthenticatedRecords(res.updatedRecords, res.pulledServerRecords, ring)
            val summaries = parseSummaries(merged.records, ring)
            assertEquals(2, summaries.size)
            val serverSummary = summaries.first { it.id == "svc-shared" }
            val copySummary = summaries.first { it.id == "svc-shared-conflict-copy" }
            assertEquals("GitHub (Windows)", serverSummary.title)
            assertEquals(4L, serverSummary.revision)
            assertEquals("GitHub (冲突副本)", copySummary.title)
            assertEquals(1L, copySummary.revision)

            // Verify conflict copy decrypts cleanly with Android's offline password intact
            val copyDecrypted = JSONObject(AegisCrypto.decryptEnvelopeForItem(copySummary.envelope, copySummary.id, ring))
            assertEquals(
                "AndroidOfflinePassword!1",
                copyDecrypted.getJSONArray("accounts").getJSONObject(0).getString("password"),
            )
        } finally {
            ring.wipe()
        }
    }

    @Test
    fun replayStopsImmediatelyOnSessionRevokedOrAccountLockedWithoutRetrying() = runBlocking {
        val ring = testRing()
        try {
            val e1 = makeOutboxEntry(ring, "svc-1", "One", "P1!", 0L, 1000L)
            val e2 = makeOutboxEntry(ring, "svc-2", "Two", "P2!", 0L, 2000L)

            var calls = 0
            var caughtRevoked = false
            try {
                WriteOutbox.replayOutbox(
                    initialOutbox = listOf(e1, e2),
                    initialRecords = emptyList(),
                    ring = ring,
                    pushEntry = {
                        calls++
                        throw SessionRevokedException("revoked")
                    },
                    pullLatestForConflict = { emptyList() },
                )
            } catch (_: SessionRevokedException) {
                caughtRevoked = true
            }
            assertTrue(caughtRevoked)
            assertEquals("Must stop immediately without retrying remaining entries", 1, calls)

            calls = 0
            var caughtLocked = false
            try {
                WriteOutbox.replayOutbox(
                    initialOutbox = listOf(e1, e2),
                    initialRecords = emptyList(),
                    ring = ring,
                    pushEntry = {
                        calls++
                        throw AccountLoginLockedException("locked")
                    },
                    pullLatestForConflict = { emptyList() },
                )
            } catch (_: AccountLoginLockedException) {
                caughtLocked = true
            }
            assertTrue(caughtLocked)
            assertEquals(1, calls)

            // Network error stops gracefully and retains unsent entries
            val netRes = WriteOutbox.replayOutbox(
                initialOutbox = listOf(e1, e2),
                initialRecords = emptyList(),
                ring = ring,
                pushEntry = { throw IOException("offline") },
                pullLatestForConflict = { emptyList() },
            )
            assertTrue(netRes.stoppedByNetworkError)
            assertEquals(2, netRes.remainingOutbox.size)
        } finally {
            ring.wipe()
        }
    }

    @Test
    fun mergeAuthenticatedRecordsProtectsQueuedOutboxItemsFromConcurrentPulls() {
        val ring = testRing()
        try {
            val localQueuedEntry = makeOutboxEntry(ring, "svc-queued", "Local Offline Edit", "NewPass!", 1L, 5000L)
            val localQueuedRec = CloudVaultRecord("svc-queued", localQueuedEntry.envelope, 1L, false, 5000L)

            val remoteNewerTs = CloudVaultRecord(
                itemId = "svc-queued",
                envelope = AegisCrypto.encryptEnvelope(
                    livePayload("svc-queued", "Server Record", "ServerPass!", 9999L),
                    "svc-queued",
                    ring,
                ),
                revision = 2L,
                deleted = false,
                updatedAt = 9999L,
            )
            val remoteOther = CloudVaultRecord(
                itemId = "svc-other",
                envelope = AegisCrypto.encryptEnvelope(
                    livePayload("svc-other", "Other Item", "OtherPass!", 4000L),
                    "svc-other",
                    ring,
                ),
                revision = 1L,
                deleted = false,
                updatedAt = 4000L,
            )

            val mergeRes = mergeAuthenticatedRecords(
                local = listOf(localQueuedRec),
                remote = listOf(remoteNewerTs, remoteOther),
                ring = ring,
                protectedItemIds = setOf("svc-queued"),
            )

            assertEquals(setOf("svc-other"), mergeRes.changedItemIds)
            assertEquals(4000L, mergeRes.maxAcceptedUpdatedAt)
            val keptQueued = mergeRes.records.first { it.itemId == "svc-queued" }
            assertEquals("Queued local item must not be overwritten by pull", localQueuedEntry.envelope, keptQueued.envelope)
        } finally {
            ring.wipe()
        }
    }

    @Test
    fun syncBannerFormattingReflectsOfflinePendingSyncingAndSyncedStates() {
        val offlineEmpty = WriteOutbox.formatSyncBanner(offlineMode = true, pendingCount = 0, recentlySyncedCount = 0)
        assertNotNull(offlineEmpty)
        assertEquals(SyncBannerKind.OFFLINE, offlineEmpty!!.kind)
        assertEquals("离线加密缓存模式 · 联网后自动双向同步", offlineEmpty.text)

        val offlinePending = WriteOutbox.formatSyncBanner(offlineMode = true, pendingCount = 3, recentlySyncedCount = 0)
        assertNotNull(offlinePending)
        assertEquals(SyncBannerKind.OFFLINE, offlinePending!!.kind)
        assertTrue(offlinePending.text.contains("3 项待同步"))

        val syncing = WriteOutbox.formatSyncBanner(offlineMode = false, pendingCount = 2, recentlySyncedCount = 0)
        assertNotNull(syncing)
        assertEquals(SyncBannerKind.SYNCING, syncing!!.kind)
        assertTrue(syncing.text.contains("2 项"))

        val synced = WriteOutbox.formatSyncBanner(offlineMode = false, pendingCount = 0, recentlySyncedCount = 2)
        assertNotNull(synced)
        assertEquals(SyncBannerKind.SYNCED, synced!!.kind)
        assertTrue(synced.text.contains("已同步"))

        val idle = WriteOutbox.formatSyncBanner(offlineMode = false, pendingCount = 0, recentlySyncedCount = 0)
        assertNull(idle)
    }
}
