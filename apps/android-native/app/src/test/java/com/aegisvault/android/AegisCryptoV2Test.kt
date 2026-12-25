package com.aegisvault.android

import com.aegisvault.android.crypto.AegisCrypto
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Verifies exact byte-for-byte cross-platform v2 cryptographic parity across:
 *   * TypeScript (@aegis/crypto-core v2)
 *   * Rust (apps/native-win/src/crypto.rs)
 *   * Kotlin (apps/android-native AegisCrypto.kt)
 */
class AegisCryptoV2Test {

    @Test
    fun crossPlatformV2KdfAndEd25519VectorParity() {
        val salt = ByteArray(32) { (it + 5).toByte() }
        val mk = AegisCrypto.deriveMasterKeys(
            "MyStrongPass123!",
            "A3-ABCDEF-123456-GHIJKL-789012-MNOPQR",
            salt,
        )
        try {
            assertEquals("ufqkZSwlLH3rliGEds5/9PVx8jQsHmT7XGEAz3+Ttsg=", AegisCrypto.b64Encode(mk.authEd25519Seed))
            assertEquals("8DLvTP+1PFYGyT+V6c64LP0jXuFuVR1pJWCNzjjs9l0=", AegisCrypto.b64Encode(mk.authPubKey))
            assertEquals("t5eABHVh4oTWJWy67c5OF+8gpFT4N6Y4rouzZvNAI9I=", AegisCrypto.b64Encode(mk.approvalMacKey))
            assertEquals("ZAfrh9NsTCNiOjQigKIwfYQCzoYkC4AmUxfuZMsDqyI=", AegisCrypto.b64Encode(mk.kek))

            val sig = AegisCrypto.signAuthChallenge(mk.authEd25519Seed, "vector@aegis.dev", "FIXED_V2_CHALLENGE_2026")
            assertEquals(
                "tLfxHDVlGF+NNmZRhdbK2KdWa7mPsPB2RZKro50WHrQJjlWkPzznSbPZZoike28Ey2V9uLumFQ+vYdVWIg8OBA==",
                sig,
            )
            assertTrue(
                AegisCrypto.verifyAuthChallenge(
                    AegisCrypto.b64Encode(mk.authPubKey),
                    "vector@aegis.dev",
                    "FIXED_V2_CHALLENGE_2026",
                    sig,
                )
            )
            assertFalse(
                AegisCrypto.verifyAuthChallenge(
                    AegisCrypto.b64Encode(mk.authPubKey),
                    "other@aegis.dev",
                    "FIXED_V2_CHALLENGE_2026",
                    sig,
                )
            )
        } finally {
            mk.wipe()
        }
    }

    @Test
    fun v2VaultKeyWrapAndDualAeadEnvelopeTamperRejection() {
        val salt = AegisCrypto.randomBytes(32)
        val mk = AegisCrypto.deriveMasterKeys("VaultPass#2026!", "A3-ABCDEF-123456-GHIJKL-789012-MNOPQR", salt)
        val vk = AegisCrypto.generateVaultKey()
        val wrapped = AegisCrypto.wrapVaultKey(vk, mk.kek, "alice@aegis.dev")
        val unwrapped = AegisCrypto.unwrapVaultKey(wrapped, mk.kek, "ALICE@AEGIS.DEV")
        assertArrayEquals(vk, unwrapped)

        val ring = AegisCrypto.createVaultKeyRing(mk, unwrapped)
        try {
            val env = AegisCrypto.encryptEnvelope("""{"title":"GitHub","pw":"UltraSecret#9"}""", "item-A", ring)
            assertEquals(2, env.v)
            assertEquals("XCHACHA20P1305+AES256GCMSIV", env.alg)
            assertEquals("""{"title":"GitHub","pw":"UltraSecret#9"}""", AegisCrypto.decryptEnvelopeForItem(env, "item-A", ring))

            // Cross-item transplant rejected
            val transplantFailed = runCatching { AegisCrypto.decryptEnvelopeForItem(env, "item-B", ring) }.isFailure
            assertTrue(transplantFailed)
        } finally {
            ring.wipe()
            mk.wipe()
            vk.fill(0)
            unwrapped.fill(0)
        }
    }
}
