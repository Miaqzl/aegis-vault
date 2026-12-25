package com.aegisvault.android

import com.aegisvault.android.crypto.AegisCrypto
import com.aegisvault.android.net.PendingApprovalItem
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UiInteractionLogicTest {
    @Test
    fun detectsPlaceholderDefaultServerUrlAndAllowsRealHost() {
        assertTrue(isPlaceholderServerUrl("https://your-aegis-sync.workers.dev"))
        assertTrue(isPlaceholderServerUrl("  https://YOUR-AEGIS-SYNC.WORKERS.DEV/  "))
        assertTrue(isPlaceholderServerUrl(""))
        assertTrue(isPlaceholderServerUrl("   "))

        assertFalse(isPlaceholderServerUrl("https://vault.example.com"))
        assertFalse(isPlaceholderServerUrl("https://aegis-sync.my-domain.workers.dev"))
    }

    @Test
    fun passphraseSliderBoundsMatchGeneratePassphraseWordCount() {
        assertEquals(4, PASSPHRASE_MIN_WORDS)
        assertEquals(10, PASSPHRASE_MAX_WORDS)

        for (count in PASSPHRASE_MIN_WORDS..PASSPHRASE_MAX_WORDS) {
            val phrase = AegisCrypto.generatePassphrase(count, capitalize = true)
            // Format is word1-word2-...-wordN-<2-digit-suffix>
            val parts = phrase.split('-')
            assertEquals(count + 1, parts.size)
        }
    }

    @Test
    fun approvalBannerTracksUnacknowledgedApprovalsAndSupportsDismissal() {
        val req1 = PendingApprovalItem(
            requestId = "req-1",
            deviceName = "Windows PC",
            actionTitle = "Remote Unlock",
            actionDetail = "Desktop login approval",
            challengeNonce = "nonce1",
            actionDigest = "digest1",
            expiresAt = 60_000L,
        )
        val req2 = req1.copy(requestId = "req-2")

        // New approval is visible when not dismissed
        val initial = unacknowledgedApprovals(listOf(req1), emptySet())
        assertEquals(listOf("req-1"), initial.map { it.requestId })

        // Dismissing req-1 hides the banner for req-1
        val afterDismiss = unacknowledgedApprovals(listOf(req1), setOf("req-1"))
        assertTrue(afterDismiss.isEmpty())

        // A subsequent new approval req-2 re-surfaces the banner
        val withNewReq = unacknowledgedApprovals(listOf(req1, req2), setOf("req-1"))
        assertEquals(listOf("req-2"), withNewReq.map { it.requestId })
    }
}
