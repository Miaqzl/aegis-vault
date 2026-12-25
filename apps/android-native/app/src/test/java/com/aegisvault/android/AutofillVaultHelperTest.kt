package com.aegisvault.android

import com.aegisvault.android.autofill.AutofillFillDecision
import com.aegisvault.android.autofill.AutofillPendingSaveStore
import com.aegisvault.android.autofill.AutofillVaultHelper
import com.aegisvault.android.autofill.ExtractedSaveCredential
import com.aegisvault.android.crypto.AegisCrypto
import com.aegisvault.android.crypto.DerivedKeyRing
import com.aegisvault.android.net.CloudVaultRecord
import com.aegisvault.android.net.CloudflareSyncClient
import com.aegisvault.android.security.OfflineVaultCache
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

class AutofillVaultHelperTest {

    private fun testRing(): DerivedKeyRing = DerivedKeyRing(
        authEd25519Seed = ByteArray(32) { (it + 7).toByte() },
        approvalMacKey = ByteArray(32) { (it + 39).toByte() },
        vaultKey = ByteArray(32) { (it + 71).toByte() },
    )

    private fun makeServiceRecord(
        ring: DerivedKeyRing,
        itemId: String,
        title: String,
        url: String,
        accounts: List<Triple<String, String, String>>,
        revision: Long = 1L,
        updatedAt: Long = 1000L,
        outerDeleted: Boolean = false,
        innerDeleted: Boolean = false,
        isHoneypot: Boolean = false,
        trashedAt: Long? = null,
    ): CloudVaultRecord {
        val accsJson = JSONArray()
        for ((id, user, pass) in accounts) {
            accsJson.put(
                JSONObject()
                    .put("id", id)
                    .put("label", "主力号")
                    .put("username", user)
                    .put("password", pass)
                    .put("totpSecret", "")
                    .put("notes", "")
                    .put("customFields", JSONArray())
                    .put("passwordHistory", JSONArray())
                    .put("updatedAt", updatedAt)
            )
        }
        val payload = JSONObject()
            .put("id", itemId)
            .put("category", "login")
            .put("title", title)
            .put("url", url)
            .put("favorite", false)
            .put("isHoneypot", isHoneypot)
            .put("deleted", innerDeleted)
            .put("trashedAt", trashedAt ?: JSONObject.NULL)
            .put("accounts", accsJson)
            .put("updatedAt", updatedAt)
        val env = AegisCrypto.encryptEnvelope(payload.toString(), itemId, ring)
        return CloudVaultRecord(
            itemId = itemId,
            envelope = env,
            revision = revision,
            deleted = outerDeleted,
            updatedAt = updatedAt,
        )
    }

    @Test
    fun decideFillActionReturnsRequireAuthWhenHardwareGatedAndLocked() {
        assertEquals(
            AutofillFillDecision.REQUIRE_AUTH,
            AutofillVaultHelper.decideFillAction(
                hasFormFields = true,
                ringLoaded = false,
                isHardwareAuthGated = true,
                hasOfflineCache = true,
            ),
        )
        assertEquals(
            AutofillFillDecision.PROVIDE_DATASETS,
            AutofillVaultHelper.decideFillAction(
                hasFormFields = true,
                ringLoaded = true,
                isHardwareAuthGated = true,
                hasOfflineCache = true,
            ),
        )
        assertEquals(
            AutofillFillDecision.NONE,
            AutofillVaultHelper.decideFillAction(
                hasFormFields = true,
                ringLoaded = false,
                isHardwareAuthGated = false,
                hasOfflineCache = true,
            ),
        )
        assertEquals(
            AutofillFillDecision.NONE,
            AutofillVaultHelper.decideFillAction(
                hasFormFields = false,
                ringLoaded = true,
                isHardwareAuthGated = true,
                hasOfflineCache = true,
            ),
        )
        assertEquals(
            AutofillFillDecision.NONE,
            AutofillVaultHelper.decideFillAction(
                hasFormFields = true,
                ringLoaded = false,
                isHardwareAuthGated = true,
                hasOfflineCache = false,
            ),
        )
    }

    @Test
    fun extractActiveEntriesExcludesDeletedTrashedAndHoneypotItems() {
        val ring = testRing()
        try {
            val active = makeServiceRecord(
                ring, "svc-active", "GitHub", "https://github.com",
                listOf(Triple("a1", "alice@github.com", "secret-1")),
            )
            val honeypot = makeServiceRecord(
                ring, "svc-honey", "GitHub Decoy", "https://github.com",
                listOf(Triple("a2", "decoy@github.com", "decoy-pw")),
                isHoneypot = true,
            )
            val trashed = makeServiceRecord(
                ring, "svc-trash", "GitHub Old", "https://github.com",
                listOf(Triple("a3", "old@github.com", "old-pw")),
                trashedAt = 123456L,
            )
            val innerDeleted = makeServiceRecord(
                ring, "svc-del-in", "GitHub Deleted", "https://github.com",
                listOf(Triple("a4", "del@github.com", "del-pw")),
                innerDeleted = true,
            )
            val outerDeleted = makeServiceRecord(
                ring, "svc-del-out", "GitHub Outer", "https://github.com",
                listOf(Triple("a5", "out@github.com", "out-pw")),
                outerDeleted = true,
            )
            val mismatched = active.copy(itemId = "svc-mismatched")

            val entries = AutofillVaultHelper.extractActiveEntries(
                listOf(active, honeypot, trashed, innerDeleted, outerDeleted, mismatched),
                ring,
            )
            assertEquals(1, entries.size)
            assertEquals("svc-active", entries[0].serviceId)
            assertEquals("alice@github.com", entries[0].username)
        } finally {
            ring.wipe()
        }
    }

    @Test
    fun filterMatchingAndManualSearchWorkForMatchedAndUnmatchedApps() {
        val ring = testRing()
        try {
            val gh = makeServiceRecord(
                ring, "svc-gh", "GitHub", "https://github.com",
                listOf(Triple("a1", "dev@example.com", "pw1")),
            )
            val notion = makeServiceRecord(
                ring, "svc-notion", "Notion Workspace", "https://www.notion.so",
                listOf(Triple("a2", "writer@example.com", "pw2")),
            )
            val active = AutofillVaultHelper.extractActiveEntries(listOf(gh, notion), ring)

            val matched = AutofillVaultHelper.filterMatchingEntries(active, "github.com")
            assertEquals(1, matched.size)
            assertEquals("GitHub", matched[0].title)

            val unmatched = AutofillVaultHelper.filterMatchingEntries(active, "com.unknown.bankapp")
            assertTrue(unmatched.isEmpty())

            val allPicker = AutofillVaultHelper.searchEntries(active, "")
            assertEquals(2, allPicker.size)

            val searched = AutofillVaultHelper.searchEntries(active, "writer")
            assertEquals(1, searched.size)
            assertEquals("Notion Workspace", searched[0].title)
        } finally {
            ring.wipe()
        }
    }

    @Test
    fun buildSaveCandidateCreatesNewUpdatesExistingWithHistoryAndSkipsUnchanged() {
        val ring = testRing()
        try {
            // 1. Create brand new entry
            val credNew = ExtractedSaveCredential(
                username = "alice@example.com",
                password = "initial-password",
                webDomain = "example.org",
                packageName = "com.android.chrome",
            )
            val created = AutofillVaultHelper.buildSaveCandidate(emptyList(), ring, credNew, nowMs = 5000L)
            assertFalse(created.isUnchanged)
            assertEquals(0L, created.baseRevision)
            assertEquals(1L, created.record.revision)
            val createdJson = JSONObject(AegisCrypto.decryptEnvelopeForItem(created.record.envelope, created.record.itemId, ring))
            assertEquals("example.org", createdJson.getString("title"))
            assertEquals("https://example.org", createdJson.getString("url"))
            assertEquals(1, createdJson.getJSONArray("accounts").length())

            // 2. Identical credential -> unchanged
            val unchanged = AutofillVaultHelper.buildSaveCandidate(listOf(created.record), ring, credNew, nowMs = 6000L)
            assertTrue(unchanged.isUnchanged)

            // 3. Updated password -> preserves passwordHistory
            val credUpdated = credNew.copy(password = "rotated-password")
            val updated = AutofillVaultHelper.buildSaveCandidate(listOf(created.record), ring, credUpdated, nowMs = 7000L)
            assertFalse(updated.isUnchanged)
            assertEquals(created.record.itemId, updated.record.itemId)
            assertEquals(1L, updated.baseRevision)
            assertEquals(2L, updated.record.revision)
            val updatedJson = JSONObject(AegisCrypto.decryptEnvelopeForItem(updated.record.envelope, updated.record.itemId, ring))
            val updatedAcc = updatedJson.getJSONArray("accounts").getJSONObject(0)
            assertEquals("rotated-password", updatedAcc.getString("password"))
            val hist = updatedAcc.getJSONArray("passwordHistory")
            assertEquals(1, hist.length())
            assertEquals("initial-password", hist.getJSONObject(0).getString("password"))

            // 4. Different username on same domain -> appends second account
            val credSecond = credNew.copy(username = "bob@example.com", password = "bob-password")
            val appended = AutofillVaultHelper.buildSaveCandidate(listOf(updated.record), ring, credSecond, nowMs = 8000L)
            val appendedJson = JSONObject(AegisCrypto.decryptEnvelopeForItem(appended.record.envelope, appended.record.itemId, ring))
            assertEquals(2, appendedJson.getJSONArray("accounts").length())
        } finally {
            ring.wipe()
        }
    }

    @Test
    fun persistAndSyncCredentialHandlesOnlinePushConflictRetryAndOfflineFallback() {
        val ring = testRing()
        val server = MockWebServer()
        server.start()
        try {
            val existing = makeServiceRecord(
                ring, "svc-github", "GitHub", "https://github.com",
                listOf(Triple("a1", "alice", "old-pw")),
                revision = 1L,
                updatedAt = 1000L,
            )
            val newerServerRecord = makeServiceRecord(
                ring, "svc-github", "GitHub", "https://github.com",
                listOf(Triple("a1", "alice", "server-pw")),
                revision = 2L,
                updatedAt = 2000L,
            )

            // Sequence: challenge -> verify -> push (conflict!) -> pull (returns rev 2) -> retry push (accepted rev 3) -> pull (empty)
            server.enqueue(MockResponse().setBody(JSONObject().put("challenge", "ch-1").toString()))
            server.enqueue(MockResponse().setBody(JSONObject().put("token", "tok-1").toString()))
            server.enqueue(
                MockResponse().setBody(
                    JSONObject().put(
                        "conflicts",
                        JSONArray().put(JSONObject().put("itemId", "svc-github").put("serverRevision", 2L)),
                    ).toString(),
                ),
            )
            server.enqueue(
                MockResponse().setBody(
                    JSONObject().put(
                        "items",
                        JSONArray().put(
                            JSONObject()
                                .put("itemId", newerServerRecord.itemId)
                                .put("envelope", newerServerRecord.envelope.toJson())
                                .put("revision", newerServerRecord.revision)
                                .put("deleted", false)
                                .put("updatedAt", newerServerRecord.updatedAt),
                        ),
                    ).toString(),
                ),
            )
            server.enqueue(
                MockResponse().setBody(
                    JSONObject().put(
                        "accepted",
                        JSONArray().put(JSONObject().put("itemId", "svc-github").put("revision", 3L)),
                    ).toString(),
                ),
            )
            server.enqueue(MockResponse().setBody(JSONObject().put("items", JSONArray()).toString()))

            var savedCache: OfflineVaultCache? = null
            val initialCache = OfflineVaultCache(
                email = "user@aegis.local",
                saltB64 = "SALT",
                wrappedVaultKey = null,
                canaryEnvelope = AegisCrypto.createCanary(ring),
                records = listOf(existing),
                lastPullSince = 1000L,
            )
            val client = CloudflareSyncClient(server.url("/").toString())
            val outcome = AutofillVaultHelper.persistAndSyncCredential(
                cache = initialCache,
                ring = ring,
                cred = ExtractedSaveCredential("alice", "new-pw-from-app", "github.com", "com.github.android"),
                client = client,
                saveCache = { savedCache = it },
                nowMs = 3000L,
            )

            assertTrue(outcome.savedLocally)
            assertTrue(outcome.syncedToCloud)
            assertFalse(outcome.unchanged)
            assertNotNull(savedCache)

            // Verify offline fallback still persists encrypted local cache
            var offlineSaved: OfflineVaultCache? = null
            val offlineOutcome = AutofillVaultHelper.persistAndSyncCredential(
                cache = initialCache,
                ring = ring,
                cred = ExtractedSaveCredential("newuser", "offline-pw", "offline.example", "com.offline.app"),
                client = null,
                saveCache = { offlineSaved = it },
                nowMs = 4000L,
            )
            assertTrue(offlineOutcome.savedLocally)
            assertFalse(offlineOutcome.syncedToCloud)
            assertNotNull(offlineSaved)
            assertEquals(2, offlineSaved!!.records.size)
        } finally {
            server.shutdown()
            ring.wipe()
        }
    }

    @Test
    fun pendingSaveStoreConsumesOnceAndDiscardsCleanly() {
        AutofillPendingSaveStore.clearAll()
        val cred = ExtractedSaveCredential("u", "p", "site.com", "com.site")
        val token = AutofillPendingSaveStore.put(cred, nowMs = 1000L)
        assertEquals(cred, AutofillPendingSaveStore.consume(token, nowMs = 2000L))
        assertNull(AutofillPendingSaveStore.consume(token, nowMs = 2000L))

        val token2 = AutofillPendingSaveStore.put(cred, nowMs = 1000L)
        AutofillPendingSaveStore.discard(token2)
        assertNull(AutofillPendingSaveStore.consume(token2, nowMs = 2000L))
    }
}
