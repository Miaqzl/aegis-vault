package com.aegisvault.android

import com.aegisvault.android.crypto.AegisCrypto
import com.aegisvault.android.net.AccountLoginLockedException
import com.aegisvault.android.net.CloudflareSyncClient
import com.aegisvault.android.net.SessionRevokedException
import com.aegisvault.android.net.SyncClientException
import com.aegisvault.android.net.SyncErrorCode
import com.aegisvault.android.net.UnauthorizedException
import com.aegisvault.android.net.isServerUnavailableError
import com.aegisvault.android.net.normalizeBackupServerUrl
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

class BackupServerFailoverTest {

    @Test
    fun unavailableClassifierOnlyMatchesForceMajeureOutages() {
        assertTrue(isServerUnavailableError(IOException("Connection refused")))
        assertTrue(isServerUnavailableError(SyncClientException(SyncErrorCode.HTTP_ERROR, httpStatus = 503)))
        assertTrue(isServerUnavailableError(SyncClientException(SyncErrorCode.HTTP_ERROR, httpStatus = 502)))
        assertTrue(isServerUnavailableError(SyncClientException(SyncErrorCode.HTTP_ERROR, httpStatus = 408)))
        assertTrue(isServerUnavailableError(SyncClientException(SyncErrorCode.HTTP_ERROR, httpStatus = 429)))

        // Security / auth errors must NEVER trigger failover
        assertFalse(isServerUnavailableError(UnauthorizedException("expired")))
        assertFalse(isServerUnavailableError(SessionRevokedException("revoked")))
        assertFalse(isServerUnavailableError(AccountLoginLockedException("locked")))
        assertFalse(isServerUnavailableError(SyncClientException(SyncErrorCode.INVALID_CREDENTIALS)))
        assertFalse(isServerUnavailableError(SyncClientException(SyncErrorCode.ACCOUNT_NOT_FOUND, httpStatus = 404)))
        assertFalse(isServerUnavailableError(SyncClientException(SyncErrorCode.HTTP_ERROR, httpStatus = 403)))
    }

    @Test
    fun normalizeBackupServerUrlFiltersBlankAndDuplicateUrls() {
        assertNull(normalizeBackupServerUrl("https://primary.example", ""))
        assertNull(normalizeBackupServerUrl("https://primary.example/", "https://primary.example"))
        assertEquals(
            "https://backup.example",
            normalizeBackupServerUrl("https://primary.example/", "  https://backup.example/  "),
        )
    }

    @Test
    fun mirrorPushReconcilesBackupConflictRevisionAndMirrorsDeletes() {
        val salt = AegisCrypto.randomBytes(32)
        val saltB64 = AegisCrypto.b64Encode(salt)
        val master = AegisCrypto.deriveMasterKeys("StrongMaster#2026!", "A3-TEST-KEY-2026", salt)
        val vk = AegisCrypto.generateVaultKey()
        val wrappedVk = AegisCrypto.wrapVaultKey(vk, master.kek, "user@aegis.dev")
        val ring = AegisCrypto.createVaultKeyRing(master, vk)
        val envSave = AegisCrypto.encryptEnvelope("""{"title":"GitHub","updatedAt":1000}""", "item-1", ring)
        val envDelete = AegisCrypto.encryptEnvelope("""{"deleted":true,"shreddedAt":2000}""", "item-2", ring)

        val receivedPushes = mutableListOf<Triple<String, Long, Boolean>>()
        var item1PushCount = 0
        var registered = false

        val server = MockWebServer()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val body = JSONObject(request.body.readUtf8().ifBlank { "{}" })
                return when (request.path) {
                    "/api/auth/challenge" -> {
                        if (!registered) {
                            MockResponse().setResponseCode(404).setBody("""{"error":"Account not found"}""")
                        } else {
                            MockResponse().setResponseCode(200).setBody("""{"challenge":"nonce-1"}""")
                        }
                    }
                    "/api/auth/register" -> {
                        registered = true
                        MockResponse().setResponseCode(200).setBody("""{"token":"bk-tok-1"}""")
                    }
                    "/api/sync/push" -> {
                        val item = body.getJSONArray("items").getJSONObject(0)
                        val itemId = item.getString("itemId")
                        val baseRev = item.getLong("baseRevision")
                        val deleted = item.getBoolean("deleted")
                        receivedPushes.add(Triple(itemId, baseRev, deleted))
                        if (itemId == "item-1" && item1PushCount++ == 0) {
                            MockResponse().setResponseCode(200).setBody(
                                JSONObject()
                                    .put("accepted", JSONArray())
                                    .put("conflicts", JSONArray().put(JSONObject().put("itemId", itemId).put("serverRevision", 7L)))
                                    .toString()
                            )
                        } else {
                            MockResponse().setResponseCode(200).setBody(
                                JSONObject()
                                    .put("accepted", JSONArray().put(JSONObject().put("itemId", itemId).put("revision", baseRev + 1)))
                                    .put("conflicts", JSONArray())
                                    .toString()
                            )
                        }
                    }
                    else -> MockResponse().setResponseCode(404).setBody("""{"error":"Not found"}""")
                }
            }
        }
        server.start()
        try {
            val client = CloudflareSyncClient(server.url("/").toString().trimEnd('/'))
            val tok = client.authenticateOrRegisterWithRing("user@aegis.dev", saltB64, wrappedVk, ring)
            assertEquals("bk-tok-1", tok)
            assertTrue(registered)

            // Upload with conflict retry (baseRev 1 -> conflict serverRev 7 -> retry 7 -> accepted 8)
            val rev1 = client.mirrorPushEnvelope(tok, "item-1", envSave, baseRevision = 1L, deleted = false)
            assertEquals(8L, rev1)

            // Delete tombstone mirrored with deleted=true
            val rev2 = client.mirrorPushEnvelope(tok, "item-2", envDelete, baseRevision = 2L, deleted = true)
            assertEquals(3L, rev2)

            assertEquals(
                listOf(
                    Triple("item-1", 1L, false),
                    Triple("item-1", 7L, false),
                    Triple("item-2", 2L, true),
                ),
                receivedPushes,
            )
        } finally {
            server.shutdown()
            master.wipe()
            vk.fill(0)
            ring.wipe()
        }
    }
}
