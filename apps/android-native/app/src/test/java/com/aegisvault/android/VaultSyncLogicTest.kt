package com.aegisvault.android

import com.aegisvault.android.crypto.DerivedKeyRing
import com.aegisvault.android.crypto.EncryptedEnvelope
import com.aegisvault.android.net.CloudVaultRecord
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger

class VaultSyncLogicTest {
    private val testRing = DerivedKeyRing(
        authEd25519Seed = ByteArray(32) { 1 },
        approvalMacKey = ByteArray(32) { 2 },
        vaultKey = ByteArray(32) { 3 },
    )

    private fun fakeEnvelope(itemId: String, payloadJson: String, nonceSeed: Int): EncryptedEnvelope {
        val b64 = Base64.getEncoder().encodeToString(payloadJson.toByteArray(Charsets.UTF_8))
        return EncryptedEnvelope(
            v = 2,
            alg = "XCHACHA20P1305+AES256GCMSIV",
            itemId = itemId,
            innerNonce = "inner-$nonceSeed",
            outerNonce = "outer-$nonceSeed",
            ciphertext = b64,
        )
    }

    private fun countingDecryptor(counter: AtomicInteger): EnvelopeDecryptor = { env, expectedItemId, _ ->
        counter.incrementAndGet()
        require(env.itemId == expectedItemId) { "Item ID mismatch" }
        String(Base64.getDecoder().decode(env.ciphertext), Charsets.UTF_8)
    }

    private fun livePayload(id: String, title: String, updatedAt: Long, favorite: Boolean = false): String =
        """{"id":"$id","category":"login","title":"$title","url":"https://$id.example.com","favorite":$favorite,"isHoneypot":false,"trashedAt":null,"accounts":[{"id":"$id-acc-0","label":"主力号","username":"user@example.com","password":"S3cure!Pass#2026","totpSecret":""}],"updatedAt":$updatedAt}"""

    private fun shredPayload(shreddedAt: Long): String =
        """{"deleted":true,"shreddedAt":$shreddedAt}"""

    @Test
    fun idlePollSkipsDecryptionAndSkipsParseSummaries() {
        val n = 50
        val local = (0 until n).map { i ->
            val id = "svc-%03d".format(i)
            val ts = 1000L + i
            CloudVaultRecord(
                itemId = id,
                envelope = fakeEnvelope(id, livePayload(id, "Service $i", ts), i),
                revision = 1L,
                deleted = false,
                updatedAt = ts,
            )
        }
        val decrypts = AtomicInteger(0)
        val decryptor = countingDecryptor(decrypts)

        val initialSummaries = parseSummaries(local, testRing, decryptor)
        assertEquals(n, initialSummaries.size)
        decrypts.set(0)

        val remote = local.map { it.copy() }
        val mergeResult = mergeAuthenticatedRecords(local, remote, testRing, decryptor)
        assertFalse("Idle poll must report zero changes", mergeResult.hasChanges)
        assertTrue(mergeResult.changedItemIds.isEmpty())
        assertEquals("Idle poll merge must perform 0 decryptions", 0, decrypts.get())

        val summariesAfter = if (mergeResult.hasChanges) {
            patchSummaries(initialSummaries, mergeResult.records, mergeResult.changedItemIds, testRing, decryptor)
        } else {
            initialSummaries
        }
        assertEquals(initialSummaries, summariesAfter)
        assertEquals("Idle poll total decryptions must be 0", 0, decrypts.get())
    }

    @Test
    fun fakeDeleteFlipIsNeverShortCircuitedAndIsRejected() {
        val id = "svc-security-1"
        val envNew = fakeEnvelope(id, livePayload(id, "GitHub", 2000L), 2)
        val envOld = fakeEnvelope(id, livePayload(id, "GitHub Old", 1000L), 1)
        val local = listOf(
            CloudVaultRecord(
                itemId = id,
                envelope = envNew,
                revision = 2L,
                deleted = false,
                updatedAt = 2000L,
            )
        )

        val decrypts = AtomicInteger(0)
        val decryptor = countingDecryptor(decrypts)

        val rollback = listOf(
            CloudVaultRecord(itemId = id, envelope = envOld, revision = 99L, deleted = false, updatedAt = 999_999L)
        )
        val rollbackRes = mergeAuthenticatedRecords(local, rollback, testRing, decryptor)
        assertFalse(rollbackRes.hasChanges)
        assertEquals(envNew, rollbackRes.records[0].envelope)

        decrypts.set(0)
        val fakeDelete = listOf(
            CloudVaultRecord(itemId = id, envelope = envNew, revision = 2L, deleted = true, updatedAt = 999_999L)
        )
        val fakeDeleteRes = mergeAuthenticatedRecords(local, fakeDelete, testRing, decryptor)
        assertFalse("Fake delete flip must be rejected", fakeDeleteRes.hasChanges)
        assertFalse("Local record must remain live", fakeDeleteRes.records[0].deleted)
        assertEquals("Fake delete must not short-circuit", 1, decrypts.get())

        val genuineShred = listOf(
            CloudVaultRecord(itemId = id, envelope = fakeEnvelope(id, shredPayload(3000L), 3), revision = 3L, deleted = true, updatedAt = 3000L)
        )
        val shredRes = mergeAuthenticatedRecords(local, genuineShred, testRing, decryptor)
        assertTrue(shredRes.hasChanges)
        assertEquals(setOf(id), shredRes.changedItemIds)
        assertTrue(shredRes.records[0].deleted)
    }

    @Test
    fun kChangedRecordsPatchSummariesMatchesFullParseSummaries() {
        val n = 30
        val local = (0 until n).map { i ->
            val id = "svc-%03d".format(i)
            val ts = 1000L + i * 10L
            CloudVaultRecord(
                itemId = id,
                envelope = fakeEnvelope(id, livePayload(id, "Item $i", ts), i),
                revision = 1L,
                deleted = false,
                updatedAt = ts,
            )
        }
        val decrypts = AtomicInteger(0)
        val decryptor = countingDecryptor(decrypts)
        val initialSummaries = parseSummaries(local, testRing, decryptor)

        val remote = local.toMutableList()
        remote[5] = CloudVaultRecord("svc-005", fakeEnvelope("svc-005", livePayload("svc-005", "Item 5 Starred", 9000L, favorite = true), 105), 2L, false, 9000L)
        remote[12] = CloudVaultRecord("svc-012", fakeEnvelope("svc-012", livePayload("svc-012", "Item 12 Edited", 9100L), 112), 2L, false, 9100L)
        remote[20] = CloudVaultRecord("svc-020", fakeEnvelope("svc-020", shredPayload(9200L), 120), 2L, true, 9200L)
        remote.add(CloudVaultRecord("svc-new", fakeEnvelope("svc-new", livePayload("svc-new", "Brand New", 9300L), 200), 1L, false, 9300L))

        decrypts.set(0)
        val mergeResult = mergeAuthenticatedRecords(local, remote, testRing, decryptor)
        assertEquals(setOf("svc-005", "svc-012", "svc-020", "svc-new"), mergeResult.changedItemIds)
        assertTrue(decrypts.get() <= 8)

        decrypts.set(0)
        val patched = patchSummaries(initialSummaries, mergeResult.records, mergeResult.changedItemIds, testRing, decryptor)
        assertEquals(3, decrypts.get())

        val full = parseSummaries(mergeResult.records, testRing, decryptor)
        assertEquals(full, patched)
        assertEquals("svc-new", patched[0].id)
    }
}
