package com.aegisvault.android

import com.aegisvault.android.crypto.AegisCrypto
import com.aegisvault.android.crypto.DerivedKeyRing
import com.aegisvault.android.net.CloudVaultRecord
import com.aegisvault.android.net.CloudflareSyncClient
import com.aegisvault.android.security.AndroidSecurity
import com.aegisvault.android.sync.SyncMergeEngine
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.MessageDigest

class SyncCursorTest {

    private fun testRing(): DerivedKeyRing = DerivedKeyRing(
        authEd25519Seed = ByteArray(32) { (it + 1).toByte() },
        approvalMacKey = ByteArray(32) { (it + 33).toByte() },
        vaultKey = ByteArray(32) { (it + 65).toByte() },
    )

    private fun makeRecord(
        ring: DerivedKeyRing,
        itemId: String,
        outerUpdatedAt: Long,
        revision: Long,
        innerUpdatedAt: Long = outerUpdatedAt,
        deleted: Boolean = false,
    ): CloudVaultRecord {
        val payload = if (deleted) {
            JSONObject().put("deleted", true).put("shreddedAt", innerUpdatedAt)
        } else {
            JSONObject()
                .put("id", itemId)
                .put("title", "Service $itemId")
                .put("updatedAt", innerUpdatedAt)
                .put("accounts", JSONArray())
        }
        val env = AegisCrypto.encryptEnvelope(payload.toString(), itemId, ring)
        return CloudVaultRecord(
            itemId = itemId,
            envelope = env,
            revision = revision,
            deleted = deleted,
            updatedAt = outerUpdatedAt,
        )
    }

    @Test
    fun pullAllRecordsSendsIncrementalSinceCursor() {
        val ring = testRing()
        val server = MockWebServer()
        server.start()
        try {
            val rec1 = makeRecord(ring, "svc-1", 1000L, 1L)
            val rec2 = makeRecord(ring, "svc-2", 2500L, 1L)

            val firstItems = JSONArray().apply {
                for (r in listOf(rec1, rec2)) {
                    put(
                        JSONObject()
                            .put("itemId", r.itemId)
                            .put("envelope", r.envelope.toJson())
                            .put("revision", r.revision)
                            .put("deleted", r.deleted)
                            .put("updatedAt", r.updatedAt)
                    )
                }
            }
            server.enqueue(MockResponse().setBody(JSONObject().put("items", firstItems).put("serverTime", 999999L).toString()))
            server.enqueue(MockResponse().setBody(JSONObject().put("items", JSONArray()).put("serverTime", 999999L).toString()))

            val client = CloudflareSyncClient(server.url("/").toString())

            val pulled1 = client.pullAllRecords("tok-1", 0L)
            assertEquals(2, pulled1.size)
            val req1Body = JSONObject(server.takeRequest().body.readUtf8())
            assertEquals(0L, req1Body.getLong("since"))

            val merge1 = SyncMergeEngine.mergeAuthenticatedRecordsWithCursor(emptyList(), pulled1, ring)
            assertTrue(merge1.changed)
            assertEquals(2500L, merge1.maxAcceptedUpdatedAt)

            val pulled2 = client.pullAllRecords("tok-1", merge1.maxAcceptedUpdatedAt)
            assertTrue(pulled2.isEmpty())
            val req2Body = JSONObject(server.takeRequest().body.readUtf8())
            assertEquals(2500L, req2Body.getLong("since"))

            val merge2 = SyncMergeEngine.mergeAuthenticatedRecordsWithCursor(merge1.records, pulled2, ring)
            assertFalse(merge2.changed)
            assertEquals(0L, merge2.maxAcceptedUpdatedAt)
        } finally {
            server.shutdown()
            ring.wipe()
        }
    }

    @Test
    fun authenticatedRequestSignsEncodedPathWithPrefixAndTrailingSlash() {
        val server = MockWebServer()
        server.start()
        try {
            server.enqueue(
                MockResponse().setBody(
                    JSONObject().put("items", JSONArray()).put("serverTime", 999999L).toString()
                )
            )
            val token = "tok-sign-check"
            val client = CloudflareSyncClient(server.url("/custom/prefix/").toString())

            val pulled = client.pullAllRecords(token, 42L)
            assertTrue(pulled.isEmpty())

            val recorded = server.takeRequest()
            assertEquals("/custom/prefix/api/sync/pull", recorded.path)
            assertEquals("Bearer $token", recorded.getHeader("Authorization"))

            val ts = recorded.getHeader("X-Aegis-Timestamp")
            val nonce = recorded.getHeader("X-Aegis-Nonce")
            val sig = recorded.getHeader("X-Aegis-Signature")
            assertNotNull(ts)
            assertNotNull(nonce)
            assertNotNull(sig)

            val rawBody = recorded.body.readUtf8()
            val bodyHash = AegisCrypto.b64Encode(
                MessageDigest.getInstance("SHA-256").digest(rawBody.toByteArray(Charsets.UTF_8))
            )
            val expectedSig = AegisCrypto.hmacSha256B64(
                "aegis-req-key:$token",
                "POST|/custom/prefix/api/sync/pull|$ts|$nonce|$bodyHash"
            )
            assertEquals(expectedSig, sig)
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun mergeNeverAdvancesCursorOnRollbackFakeDeleteOrTamperedRecord() {
        val ring = testRing()
        try {
            val currentLocal = listOf(makeRecord(ring, "svc-1", 2000L, 2L, innerUpdatedAt = 2000L))
            val rollbackRec = makeRecord(ring, "svc-1", 999999L, 99L, innerUpdatedAt = 1000L)
            val fakeDeleteRec = makeRecord(ring, "svc-1", 888888L, 100L, innerUpdatedAt = 2000L, deleted = false)
                .copy(deleted = true)
            val tamperedRec = makeRecord(ring, "svc-bad", 777777L, 1L, innerUpdatedAt = 3000L).let {
                it.copy(envelope = it.envelope.copy(ciphertext = "AAAA"))
            }

            val malRes = SyncMergeEngine.mergeAuthenticatedRecordsWithCursor(
                currentLocal,
                listOf(rollbackRec, fakeDeleteRec, tamperedRec),
                ring,
            )
            assertFalse(malRes.changed)
            assertEquals(0L, malRes.maxAcceptedUpdatedAt)
            assertEquals(1, malRes.records.size)
            assertEquals(2L, malRes.records[0].revision)

            val validUpdate = makeRecord(ring, "svc-1", 4500L, 3L, innerUpdatedAt = 4000L)
            val okRes = SyncMergeEngine.mergeAuthenticatedRecordsWithCursor(
                currentLocal,
                listOf(validUpdate),
                ring,
            )
            assertTrue(okRes.changed)
            assertEquals(4500L, okRes.maxAcceptedUpdatedAt)
        } finally {
            ring.wipe()
        }
    }

    @Test
    fun offlineCachePersistsLastPullSinceAndResetsCursor() {
        val ring = testRing()
        val tempFile = File.createTempFile("aegis_cache_test_", ".json")
        try {
            val rec = makeRecord(ring, "svc-cache-1", 3210L, 1L)
            val canary = AegisCrypto.createCanary(ring)
            val wvk = AegisCrypto.wrapVaultKey(ring.vaultKey, ring.approvalMacKey, "user@aegis.local")

            AndroidSecurity.saveOfflineCacheToFile(tempFile, "user@aegis.local", "SALT", wvk, canary, listOf(rec), 3210L)
            val loaded = AndroidSecurity.loadOfflineCacheFromFile(tempFile)
            assertNotNull(loaded)
            assertEquals(3210L, loaded!!.lastPullSince)
            assertNotNull(loaded.wrappedVaultKey)
            assertEquals(1, loaded.records.size)

            AndroidSecurity.resetOfflineCacheCursorInFile(tempFile)
            val afterReset = AndroidSecurity.loadOfflineCacheFromFile(tempFile)
            assertNotNull(afterReset)
            assertEquals(0L, afterReset!!.lastPullSince)
            assertEquals(1, afterReset.records.size)
        } finally {
            tempFile.delete()
            File(tempFile.parentFile, "${tempFile.name}.bak").delete()
            ring.wipe()
        }
    }
}
