package com.aegisvault.android

import com.aegisvault.android.crypto.AegisCrypto
import com.aegisvault.android.net.CloudVaultRecord
import com.aegisvault.android.net.CloudflareSyncClient
import com.aegisvault.android.security.COLD_BACKUP_FORMAT_V2
import com.aegisvault.android.security.ColdBackupCodec
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class ColdBackupAndRekeyTest {

    @Test
    fun coldBackupV2RoundtripAndWindowsSchemaCompatibility() {
        val email = "backup-user@example.com"
        val masterPw = "Correct-Horse-Battery-Staple-99!"
        val secretKey = "A3-ABCDEF-123456-GHIJKL-789012-MNOPQR"
        val salt = AegisCrypto.randomBytes(32)
        val saltB64 = AegisCrypto.b64Encode(salt)
        val master = AegisCrypto.deriveMasterKeys(masterPw, secretKey, salt)
        val vk = AegisCrypto.generateVaultKey()
        val wrappedVk = AegisCrypto.wrapVaultKey(vk, master.kek, email)
        val ring = AegisCrypto.createVaultKeyRing(master, vk)
        master.wipe()
        vk.fill(0)

        try {
            val itemId = "svc-github-001"
            val plainPayload = JSONObject()
                .put("id", itemId)
                .put("title", "GitHub")
                .put("url", "https://github.com")
                .put("updatedAt", 1700000100000L)
                .put("secretNote", "TOP-SECRET-PLAINTEXT-VALUE")
                .toString()
            val env = AegisCrypto.encryptEnvelope(plainPayload, itemId, ring)
            val rec = CloudVaultRecord(
                itemId = itemId,
                envelope = env,
                revision = 3L,
                deleted = false,
                updatedAt = 1700000100000L,
            )

            val rawJson = ColdBackupCodec.exportBundleJson(
                email = email,
                saltB64 = saltB64,
                serverUrl = "https://sync.example.com",
                wrappedVaultKey = wrappedVk,
                canaryEnvelope = AegisCrypto.createCanary(ring),
                records = listOf(rec),
                lastPullSince = 1700000100000L,
                exportedAtMs = 1700000200000L,
            )

            // Zero-knowledge guarantee: never leak plaintext password or item secrets
            assertFalse(rawJson.contains(masterPw))
            assertFalse(rawJson.contains("TOP-SECRET-PLAINTEXT-VALUE"))
            assertFalse(rawJson.contains("GitHub"))

            // Verify Windows ColdBackupBundle camelCase schema compatibility
            val root = JSONObject(rawJson)
            assertEquals(COLD_BACKUP_FORMAT_V2, root.getString("format"))
            assertEquals(1700000200000L, root.getLong("exportedAt"))
            val meta = root.getJSONObject("meta")
            assertEquals(email, meta.getString("email"))
            assertEquals(saltB64, meta.getString("saltB64"))
            assertTrue(meta.has("wrappedVaultKey"))
            assertTrue(meta.has("canaryEnvelope"))
            assertEquals(1, root.getJSONArray("records").length())
            assertFalse(root.getJSONArray("records").getJSONObject(0).getBoolean("dirty"))

            val parsed = ColdBackupCodec.parseBundleJson(rawJson)
            val restored = ColdBackupCodec.unlockBundle(parsed, masterPw, secretKey)
            try {
                assertEquals(email, restored.email)
                assertEquals(0, restored.rejectedCount)
                assertEquals(1, restored.records.size)
                assertArrayEquals(ring.vaultKey, restored.ring.vaultKey)
                val decrypted = AegisCrypto.decryptEnvelopeForItem(restored.records[0].envelope, itemId, restored.ring)
                assertTrue(decrypted.contains("TOP-SECRET-PLAINTEXT-VALUE"))
            } finally {
                restored.ring.wipe()
            }
        } finally {
            ring.wipe()
        }
    }

    @Test
    fun coldBackupRejectsWrongCredentialsInvalidFormatAndTamperedRecords() {
        val email = "tamper-test@example.com"
        val masterPw = "Valid-Master-Password-42!"
        val secretKey = "A3-111111-222222-333333-444444-555555"
        val salt = AegisCrypto.randomBytes(32)
        val saltB64 = AegisCrypto.b64Encode(salt)
        val master = AegisCrypto.deriveMasterKeys(masterPw, secretKey, salt)
        val vk = AegisCrypto.generateVaultKey()
        val wrappedVk = AegisCrypto.wrapVaultKey(vk, master.kek, email)
        val ring = AegisCrypto.createVaultKeyRing(master, vk)
        master.wipe()
        vk.fill(0)

        try {
            val itemId = "svc-bank"
            val env = AegisCrypto.encryptEnvelope("""{"id":"$itemId","title":"Bank","updatedAt":1000}""", itemId, ring)
            // Fake-delete attack: outer deleted=true on a live inner payload
            val fakeDeletedRec = CloudVaultRecord(itemId, env, revision = 1L, deleted = true, updatedAt = 1000L)
            val rawJson = ColdBackupCodec.exportBundleJson(
                email = email,
                saltB64 = saltB64,
                serverUrl = "",
                wrappedVaultKey = wrappedVk,
                canaryEnvelope = AegisCrypto.createCanary(ring),
                records = listOf(fakeDeletedRec),
            )

            // Reject wrong format
            try {
                ColdBackupCodec.parseBundleJson(rawJson.replace(COLD_BACKUP_FORMAT_V2, "aegis-cold-backup-v1"))
                fail("Expected unsupported format to be rejected")
            } catch (_: IllegalArgumentException) {
            }

            val parsed = ColdBackupCodec.parseBundleJson(rawJson)

            // Reject wrong master password
            try {
                ColdBackupCodec.unlockBundle(parsed, "Wrong-Master-Password-00!", secretKey)
                fail("Expected wrong password to fail")
            } catch (_: SecurityException) {
            }

            // Reject wrong Secret Key
            try {
                ColdBackupCodec.unlockBundle(parsed, masterPw, "A3-999999-888888-777777-666666-555555")
                fail("Expected wrong secret key to fail")
            } catch (_: SecurityException) {
            }

            // Valid credentials reject tampered fake-deleted record
            val restored = ColdBackupCodec.unlockBundle(parsed, masterPw, secretKey)
            try {
                assertEquals(1, restored.rejectedCount)
                assertTrue(restored.records.isEmpty())
            } finally {
                restored.ring.wipe()
            }
        } finally {
            ring.wipe()
        }
    }

    @Test
    fun coldBackupCrossVaultMergeReencryptsLiveRecords() {
        val saltA = AegisCrypto.randomBytes(32)
        val masterA = AegisCrypto.deriveMasterKeys("Password-Alpha-1!", "A3-AAAAAA-BBBBBB-CCCCCC-DDDDDD-EEEEEE", saltA)
        val vkA = AegisCrypto.generateVaultKey()
        val ringA = AegisCrypto.createVaultKeyRing(masterA, vkA)
        masterA.wipe(); vkA.fill(0)

        val saltB = AegisCrypto.randomBytes(32)
        val masterB = AegisCrypto.deriveMasterKeys("Password-Beta-2!", "A3-111111-222222-333333-444444-555555", saltB)
        val vkB = AegisCrypto.generateVaultKey()
        val ringB = AegisCrypto.createVaultKeyRing(masterB, vkB)
        masterB.wipe(); vkB.fill(0)

        try {
            val itemId = "item-cross-1"
            val envA = AegisCrypto.encryptEnvelope("""{"id":"$itemId","title":"Imported","updatedAt":5000}""", itemId, ringA)
            val recA = CloudVaultRecord(itemId, envA, revision = 1L, deleted = false, updatedAt = 5000L)

            val reencrypted = ColdBackupCodec.reencryptLiveRecordsForTarget(listOf(recA), ringA, ringB)
            assertEquals(1, reencrypted.size)
            val decryptedByB = AegisCrypto.decryptEnvelopeForItem(reencrypted[0].envelope, itemId, ringB)
            assertTrue(decryptedByB.contains("Imported"))
        } finally {
            ringA.wipe()
            ringB.wipe()
        }
    }

    @Test
    fun rekeyMasterPasswordVerifiesChallengeSignatureAndRotatesCredentials() {
        val email = "rekey-user@example.com"
        val oldPw = "Old-Master-Password-123!"
        val newPw = "New-Strong-Master-Password-456!"
        val secretKey = "A3-REKEY1-234567-89ABCD-EFGHJK-LMNPQR"

        val oldSalt = AegisCrypto.randomBytes(32)
        val oldSaltB64 = AegisCrypto.b64Encode(oldSalt)
        val oldMaster = AegisCrypto.deriveMasterKeys(oldPw, secretKey, oldSalt)
        val oldAuthPubB64 = AegisCrypto.b64Encode(oldMaster.authPubKey)
        val vk = AegisCrypto.generateVaultKey()
        val oldRing = AegisCrypto.createVaultKeyRing(oldMaster, vk)
        oldMaster.wipe()
        vk.fill(0)

        val preRekeyEnv = AegisCrypto.encryptEnvelope("""{"id":"item-1","title":"PreRekey"}""", "item-1", oldRing)

        val server = MockWebServer()
        val challengeNonce = "challenge-rekey-nonce-abc123"
        server.enqueue(
            MockResponse()
                .setResponseCode(200)
                .setBody(JSONObject().put("challenge", challengeNonce).toString())
        )
        server.enqueue(
            MockResponse()
                .setResponseCode(200)
                .setBody(
                    JSONObject()
                        .put("ok", true)
                        .put("instantRewrap", true)
                        .put("sessionVersion", 4)
                        .put("loginLocked", false)
                        .put("token", "fresh-rotated-session-token-v4")
                        .toString()
                )
        )
        server.start()

        try {
            val client = CloudflareSyncClient(server.url("/").toString())
            val res = client.rekeyMasterPassword(
                email = email,
                currentRing = oldRing,
                currentToken = "stale-old-token-v3",
                newMasterPassword = newPw,
                secretKey = secretKey,
                deviceName = "Android-Test",
            )
            try {
                // Verify challenge request
                val req1 = server.takeRequest()
                assertEquals("/api/auth/challenge", req1.path)
                val body1 = JSONObject(req1.body.readUtf8())
                assertEquals(email, body1.getString("email"))

                // Verify rekey request
                val req2 = server.takeRequest()
                assertEquals("/api/auth/rekey", req2.path)
                assertEquals("Bearer stale-old-token-v3", req2.getHeader("Authorization"))
                assertTrue(!req2.getHeader("X-Aegis-Signature").isNullOrBlank())

                val body2 = JSONObject(req2.body.readUtf8())
                val currentSig = body2.getString("currentSignature")
                assertTrue(
                    "Server must be able to verify currentSignature with old Ed25519 public key",
                    AegisCrypto.verifyAuthChallenge(oldAuthPubB64, email, challengeNonce, currentSig)
                )
                assertNotEquals(oldSaltB64, body2.getString("newSaltB64"))
                assertNotEquals(oldAuthPubB64, body2.getString("newAuthPubKey"))
                assertEquals("Android-Test", body2.getString("deviceName"))

                // Verify rotated result
                assertTrue(res.synced)
                assertEquals("fresh-rotated-session-token-v4", res.freshToken)
                assertEquals(4, res.sessionVersion)
                assertArrayEquals(oldRing.vaultKey, res.newRing.vaultKey)

                // Verify newWrappedVaultKey unwraps with new master password + new salt to same vaultKey
                val verifyMaster = AegisCrypto.deriveMasterKeys(newPw, secretKey, AegisCrypto.b64Decode(res.newSaltB64))
                try {
                    val unwrapped = AegisCrypto.unwrapVaultKey(res.newWrappedVaultKey, verifyMaster.kek, email)
                    try {
                        assertArrayEquals(oldRing.vaultKey, unwrapped)
                    } finally {
                        unwrapped.fill(0)
                    }
                } finally {
                    verifyMaster.wipe()
                }

                // Verify existing encrypted item decrypts with rotated ring without re-encryption
                val decrypted = AegisCrypto.decryptEnvelopeForItem(preRekeyEnv, "item-1", res.newRing)
                assertTrue(decrypted.contains("PreRekey"))
            } finally {
                res.newRing.wipe()
            }
        } finally {
            oldRing.wipe()
            server.shutdown()
        }
    }
}
