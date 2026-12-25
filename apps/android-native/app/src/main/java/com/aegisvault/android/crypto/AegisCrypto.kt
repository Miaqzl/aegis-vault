package com.aegisvault.android.crypto

import org.bouncycastle.crypto.digests.Blake3Digest
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.engines.ChaCha7539Engine
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.macs.Poly1305
import org.bouncycastle.crypto.modes.GCMBlockCipher
import org.bouncycastle.crypto.modes.GCMSIVBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.ParametersWithIV
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.math.ec.rfc7748.X25519
import org.json.JSONObject
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

data class WrappedVaultKey(
    val v: Int = 2,
    val alg: String = "XCHACHA20P1305",
    val nonce: String,
    val ciphertext: String,
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("v", v)
        put("alg", alg)
        put("nonce", nonce)
        put("ciphertext", ciphertext)
    }

    companion object {
        fun fromJson(obj: JSONObject): WrappedVaultKey = WrappedVaultKey(
            v = obj.getInt("v"),
            alg = obj.getString("alg"),
            nonce = obj.getString("nonce"),
            ciphertext = obj.getString("ciphertext"),
        )
    }
}

data class MasterDerivedKeys(
    val authEd25519Seed: ByteArray,
    val authPubKey: ByteArray,
    val approvalMacKey: ByteArray,
    val kek: ByteArray,
) {
    fun wipe() {
        authEd25519Seed.fill(0)
        approvalMacKey.fill(0)
        kek.fill(0)
    }
}

/** 96-byte unlocked runtime key ring (Auth Ed25519 seed || Approval MAC key || Random 256-bit VaultKey DEK). */
data class DerivedKeyRing(
    val authEd25519Seed: ByteArray,
    val approvalMacKey: ByteArray,
    val vaultKey: ByteArray,
) {
    fun wipe() {
        authEd25519Seed.fill(0)
        approvalMacKey.fill(0)
        vaultKey.fill(0)
    }
}

data class EncryptedEnvelope(
    val v: Int = 2,
    val alg: String = "XCHACHA20P1305+AES256GCMSIV",
    val itemId: String,
    val innerNonce: String,
    val outerNonce: String,
    val ciphertext: String,
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("v", v)
        put("alg", alg)
        put("itemId", itemId)
        put("innerNonce", innerNonce)
        put("outerNonce", outerNonce)
        put("ciphertext", ciphertext)
    }

    companion object {
        fun fromJson(obj: JSONObject): EncryptedEnvelope = EncryptedEnvelope(
            v = obj.getInt("v"),
            alg = obj.getString("alg"),
            itemId = obj.getString("itemId"),
            innerNonce = obj.getString("innerNonce"),
            outerNonce = obj.getString("outerNonce"),
            ciphertext = obj.getString("ciphertext"),
        )
    }
}

/**
 * Byte-for-byte compatible Kotlin implementation of AegisVault Pro v2 pure-standard cipher suite:
 *   * KDF: Argon2id (64MiB/3/4) + HKDF-SHA-512
 *   * Auth: Asymmetric Ed25519 challenge-response (zero password-equivalent secrets in D1)
 *   * Envelope: Random 256-bit VaultKey (DEK) wrapped by KEK via XChaCha20-Poly1305
 *   * Item Cascade: Per-item HKDF -> XChaCha20-Poly1305 (24B nonce) -> AES-256-GCM-SIV (RFC 8452, 12B nonce)
 */
object AegisCrypto {
    private val rng = SecureRandom()

    fun randomBytes(len: Int): ByteArray = ByteArray(len).also { rng.nextBytes(it) }
    fun b64Encode(b: ByteArray): String = java.util.Base64.getEncoder().encodeToString(b)
    fun b64Decode(s: String): ByteArray = java.util.Base64.getDecoder().decode(s.trim())

    private fun blake3Xof(key: ByteArray?, outLen: Int, vararg inputs: ByteArray): ByteArray {
        val digest = Blake3Digest(256)
        if (key != null) {
            digest.init(org.bouncycastle.crypto.params.Blake3Parameters.key(key))
        }
        for (inp in inputs) digest.update(inp, 0, inp.size)
        val out = ByteArray(outLen)
        digest.doOutput(out, 0, outLen)
        return out
    }

    private fun normalizeSecretKey(sk: String): String =
        sk.trim().uppercase().filter { it in 'A'..'Z' || it in '0'..'9' }

    fun deriveMasterKeys(masterPassword: String, secretKey: String, salt: ByteArray): MasterDerivedKeys {
        require(masterPassword.isNotEmpty() && secretKey.isNotEmpty() && salt.size >= 16) { "Invalid KDF inputs" }
        val normSk = normalizeSecretKey(secretKey)
        val combined = "$masterPassword|aegis-v2|$normSk".toByteArray(Charsets.UTF_8)
        val kdfSalt = blake3Xof(null, 32, salt, "aegis-argon2-salt-v2".toByteArray(Charsets.UTF_8))

        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withMemoryAsKB(65536)
            .withIterations(3)
            .withParallelism(4)
            .withSalt(kdfSalt)
            .build()
        val gen = Argon2BytesGenerator()
        gen.init(params)
        val masterSeed = ByteArray(64)
        gen.generateBytes(combined, masterSeed)

        fun expand(info: String): ByteArray {
            val hkdf = HKDFBytesGenerator(SHA512Digest())
            hkdf.init(HKDFParameters(masterSeed, salt, info.toByteArray(Charsets.UTF_8)))
            return ByteArray(32).also { hkdf.generateBytes(it, 0, 32) }
        }

        val authSeed = expand("aegis-vault:v2:auth-ed25519")
        val authPub = Ed25519PrivateKeyParameters(authSeed, 0).generatePublicKey().encoded
        val approvalMacKey = expand("aegis-vault:v2:approval-mac")
        val kek = expand("aegis-vault:v2:vault-kek")

        combined.fill(0)
        kdfSalt.fill(0)
        masterSeed.fill(0)
        return MasterDerivedKeys(authSeed, authPub, approvalMacKey, kek)
    }

    fun generateVaultKey(): ByteArray = randomBytes(32)

    fun wrapVaultKey(vaultKey: ByteArray, kek: ByteArray, email: String): WrappedVaultKey {
        val nonce = randomBytes(24)
        val aad = "aegis-vault:v2:wrap-vk|${email.trim().lowercase()}".toByteArray(Charsets.UTF_8)
        val ct = xChaChaEncrypt(kek, nonce, aad, vaultKey)
        return WrappedVaultKey(
            v = 2,
            alg = "XCHACHA20P1305",
            nonce = b64Encode(nonce),
            ciphertext = b64Encode(ct),
        )
    }

    fun unwrapVaultKey(wrapped: WrappedVaultKey, kek: ByteArray, email: String): ByteArray {
        if (wrapped.v != 2 || wrapped.alg != "XCHACHA20P1305") {
            throw SecurityException("Unsupported VaultKey wrap format")
        }
        val nonce = b64Decode(wrapped.nonce)
        val ct = b64Decode(wrapped.ciphertext)
        if (nonce.size != 24 || ct.size != 48 ||
            b64Encode(nonce) != wrapped.nonce || b64Encode(ct) != wrapped.ciphertext
        ) {
            throw SecurityException("Invalid VaultKey wrap encoding")
        }
        val aad = "aegis-vault:v2:wrap-vk|${email.trim().lowercase()}".toByteArray(Charsets.UTF_8)
        val vk = xChaChaDecrypt(kek, nonce, aad, ct)
        if (vk.size != 32) {
            vk.fill(0)
            throw SecurityException("Unexpected unwrapped VaultKey length")
        }
        return vk
    }

    fun createVaultKeyRing(master: MasterDerivedKeys, vaultKey: ByteArray): DerivedKeyRing =
        DerivedKeyRing(
            authEd25519Seed = master.authEd25519Seed.copyOf(),
            approvalMacKey = master.approvalMacKey.copyOf(),
            vaultKey = vaultKey.copyOf(),
        )

    fun getAuthPublicKeyB64(authEd25519Seed: ByteArray): String =
        b64Encode(Ed25519PrivateKeyParameters(authEd25519Seed, 0).generatePublicKey().encoded)

    /** Signs zero-knowledge Ed25519 challenge: utf8("aegis-auth-v2|" + email + "|" + challenge). */
    fun signAuthChallenge(authEd25519Seed: ByteArray, email: String, challenge: String): String {
        val signer = Ed25519Signer()
        signer.init(true, Ed25519PrivateKeyParameters(authEd25519Seed, 0))
        val msg = "aegis-auth-v2|${email.trim().lowercase()}|$challenge".toByteArray(Charsets.UTF_8)
        signer.update(msg, 0, msg.size)
        return b64Encode(signer.generateSignature())
    }

    fun verifyAuthChallenge(pubKeyB64: String, email: String, challenge: String, sigB64: String): Boolean = try {
        val pub = b64Decode(pubKeyB64)
        val sig = b64Decode(sigB64)
        if (pub.size != 32 || sig.size != 64) {
            false
        } else {
            val verifier = Ed25519Signer()
            verifier.init(false, Ed25519PublicKeyParameters(pub, 0))
            val msg = "aegis-auth-v2|${email.trim().lowercase()}|$challenge".toByteArray(Charsets.UTF_8)
            verifier.update(msg, 0, msg.size)
            verifier.verifySignature(sig)
        }
    } catch (_: Exception) {
        false
    }

    // ===== Layer 1: XChaCha20-Poly1305 (RFC 8439 + HChaCha20) =====
    private fun hChaCha20(key: ByteArray, nonce16: ByteArray): ByteArray {
        val state = IntArray(16)
        state[0] = 0x61707865; state[1] = 0x3320646e; state[2] = 0x79622d32; state[3] = 0x6b206574
        val kb = ByteBuffer.wrap(key).order(ByteOrder.LITTLE_ENDIAN)
        for (i in 0 until 8) state[4 + i] = kb.int
        val nb = ByteBuffer.wrap(nonce16).order(ByteOrder.LITTLE_ENDIAN)
        for (i in 0 until 4) state[12 + i] = nb.int

        fun rotl(v: Int, c: Int) = (v shl c) or (v ushr (32 - c))
        fun qr(a: Int, b: Int, c: Int, d: Int) {
            state[a] += state[b]; state[d] = rotl(state[d] xor state[a], 16)
            state[c] += state[d]; state[b] = rotl(state[b] xor state[c], 12)
            state[a] += state[b]; state[d] = rotl(state[d] xor state[a], 8)
            state[c] += state[d]; state[b] = rotl(state[b] xor state[c], 7)
        }
        repeat(10) {
            qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
            qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
        }
        val out = ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN)
        for (i in 0 until 4) out.putInt(state[i])
        for (i in 12 until 16) out.putInt(state[i])
        return out.array()
    }

    private fun poly1305Tag(subkey: ByteArray, nonce12: ByteArray, aad: ByteArray, ct: ByteArray): ByteArray {
        val chacha = ChaCha7539Engine()
        chacha.init(true, ParametersWithIV(KeyParameter(subkey), nonce12))
        val polyKey = ByteArray(64)
        chacha.processBytes(ByteArray(64), 0, 64, polyKey, 0)
        val mac = Poly1305()
        mac.init(KeyParameter(polyKey.copyOfRange(0, 32)))
        fun updatePadded(b: ByteArray) {
            mac.update(b, 0, b.size)
            val rem = b.size % 16
            if (rem != 0) mac.update(ByteArray(16 - rem), 0, 16 - rem)
        }
        updatePadded(aad)
        updatePadded(ct)
        val lens = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
            .putLong(aad.size.toLong()).putLong(ct.size.toLong()).array()
        mac.update(lens, 0, 16)
        val tag = ByteArray(16)
        mac.doFinal(tag, 0)
        polyKey.fill(0)
        return tag
    }

    private fun xChaChaEncrypt(key: ByteArray, nonce24: ByteArray, aad: ByteArray, plain: ByteArray): ByteArray {
        val subkey = hChaCha20(key, nonce24.copyOfRange(0, 16))
        val nonce12 = ByteArray(12).also { System.arraycopy(nonce24, 16, it, 4, 8) }
        val chacha = ChaCha7539Engine()
        chacha.init(true, ParametersWithIV(KeyParameter(subkey), nonce12))
        chacha.processBytes(ByteArray(64), 0, 64, ByteArray(64), 0)
        val ct = ByteArray(plain.size)
        chacha.processBytes(plain, 0, plain.size, ct, 0)
        val tag = poly1305Tag(subkey, nonce12, aad, ct)
        subkey.fill(0)
        return ct + tag
    }

    private fun xChaChaDecrypt(key: ByteArray, nonce24: ByteArray, aad: ByteArray, ctWithTag: ByteArray): ByteArray {
        if (ctWithTag.size < 16) throw SecurityException("Ciphertext too short")
        val ct = ctWithTag.copyOfRange(0, ctWithTag.size - 16)
        val tag = ctWithTag.copyOfRange(ctWithTag.size - 16, ctWithTag.size)
        val subkey = hChaCha20(key, nonce24.copyOfRange(0, 16))
        val nonce12 = ByteArray(12).also { System.arraycopy(nonce24, 16, it, 4, 8) }
        val expected = poly1305Tag(subkey, nonce12, aad, ct)
        var diff = 0
        for (i in 0 until 16) diff = diff or (expected[i].toInt() xor tag[i].toInt())
        if (diff != 0) {
            subkey.fill(0)
            throw SecurityException("Inner XChaCha20-Poly1305 authentication failed")
        }
        val chacha = ChaCha7539Engine()
        chacha.init(false, ParametersWithIV(KeyParameter(subkey), nonce12))
        chacha.processBytes(ByteArray(64), 0, 64, ByteArray(64), 0)
        val plain = ByteArray(ct.size)
        chacha.processBytes(ct, 0, ct.size, plain, 0)
        subkey.fill(0)
        return plain
    }

    // ===== Layer 2: AES-256-GCM-SIV (RFC 8452, Nonce-Misuse Resistant) =====
    private fun aesGcmSivProcess(encrypt: Boolean, key: ByteArray, nonce12: ByteArray, aad: ByteArray, input: ByteArray): ByteArray {
        val siv = GCMSIVBlockCipher(AESEngine.newInstance())
        siv.init(encrypt, AEADParameters(KeyParameter(key), 128, nonce12, aad))
        val out = ByteArray(siv.getOutputSize(input.size))
        val len = siv.processBytes(input, 0, input.size, out, 0)
        val finalLen = siv.doFinal(out, len)
        return out.copyOf(len + finalLen)
    }

    private fun aesGcmProcess(encrypt: Boolean, key: ByteArray, nonce12: ByteArray, aad: ByteArray, input: ByteArray): ByteArray {
        val gcm = GCMBlockCipher.newInstance(AESEngine.newInstance())
        gcm.init(encrypt, AEADParameters(KeyParameter(key), 128, nonce12, aad))
        val out = ByteArray(gcm.getOutputSize(input.size))
        val len = gcm.processBytes(input, 0, input.size, out, 0)
        val finalLen = gcm.doFinal(out, len)
        return out.copyOf(len + finalLen)
    }

    private fun deriveItemKeys(vaultKey: ByteArray, itemId: String): Pair<ByteArray, ByteArray> {
        val salt = itemId.toByteArray(Charsets.UTF_8)
        fun expand(info: String): ByteArray {
            val hkdf = HKDFBytesGenerator(SHA512Digest())
            hkdf.init(HKDFParameters(vaultKey, salt, info.toByteArray(Charsets.UTF_8)))
            return ByteArray(32).also { hkdf.generateBytes(it, 0, 32) }
        }
        return expand("aegis-vault:v2:item-xchacha") to expand("aegis-vault:v2:item-aes-gcm-siv")
    }

    fun encryptEnvelope(plaintextJson: String, itemId: String, ring: DerivedKeyRing): EncryptedEnvelope {
        require(itemId.isNotEmpty()) { "itemId required" }
        val (innerKey, outerKey) = deriveItemKeys(ring.vaultKey, itemId)
        val innerNonce = randomBytes(24)
        val outerNonce = randomBytes(12)
        val inB64 = b64Encode(innerNonce)
        val outB64 = b64Encode(outerNonce)

        val plainBytes = plaintextJson.toByteArray(Charsets.UTF_8)
        var l1: ByteArray? = null
        try {
            val innerAad = "aegis-envelope:v2:inner:$itemId:$inB64".toByteArray(Charsets.UTF_8)
            l1 = xChaChaEncrypt(innerKey, innerNonce, innerAad, plainBytes)
            val outerAad = "aegis-envelope:v2:outer:$itemId:$inB64.$outB64".toByteArray(Charsets.UTF_8)
            val l2 = aesGcmSivProcess(true, outerKey, outerNonce, outerAad, l1)
            return EncryptedEnvelope(
                v = 2,
                alg = "XCHACHA20P1305+AES256GCMSIV",
                itemId = itemId,
                innerNonce = inB64,
                outerNonce = outB64,
                ciphertext = b64Encode(l2),
            )
        } finally {
            innerKey.fill(0)
            outerKey.fill(0)
            plainBytes.fill(0)
            l1?.fill(0)
        }
    }

    fun decryptEnvelope(env: EncryptedEnvelope, ring: DerivedKeyRing): String =
        decryptEnvelopeForItem(env, env.itemId, ring)

    fun decryptEnvelopeForItem(env: EncryptedEnvelope, expectedItemId: String, ring: DerivedKeyRing): String {
        val unifiedErr = "Decryption authentication failed"
        if (env.v != 2 ||
            env.alg != "XCHACHA20P1305+AES256GCMSIV" ||
            expectedItemId.isEmpty() ||
            env.itemId != expectedItemId
        ) {
            throw SecurityException(unifiedErr)
        }
        val innerNonce: ByteArray
        val outerNonce: ByteArray
        val l2: ByteArray
        try {
            innerNonce = b64Decode(env.innerNonce)
            outerNonce = b64Decode(env.outerNonce)
            l2 = b64Decode(env.ciphertext)
        } catch (_: Exception) {
            throw SecurityException(unifiedErr)
        }

        if (innerNonce.size != 24 ||
            outerNonce.size != 12 ||
            l2.size < 32 ||
            b64Encode(innerNonce) != env.innerNonce ||
            b64Encode(outerNonce) != env.outerNonce ||
            b64Encode(l2) != env.ciphertext
        ) {
            throw SecurityException(unifiedErr)
        }

        val (innerKey, outerKey) = deriveItemKeys(ring.vaultKey, expectedItemId)
        var l1: ByteArray? = null
        var plain: ByteArray? = null
        try {
            val outerAad = "aegis-envelope:v2:outer:$expectedItemId:${env.innerNonce}.${env.outerNonce}".toByteArray(Charsets.UTF_8)
            l1 = aesGcmSivProcess(false, outerKey, outerNonce, outerAad, l2)
            val innerAad = "aegis-envelope:v2:inner:$expectedItemId:${env.innerNonce}".toByteArray(Charsets.UTF_8)
            plain = xChaChaDecrypt(innerKey, innerNonce, innerAad, l1)
            return String(plain, Charsets.UTF_8)
        } catch (_: Exception) {
            throw SecurityException(unifiedErr)
        } finally {
            innerKey.fill(0)
            outerKey.fill(0)
            l1?.fill(0)
            plain?.fill(0)
        }
    }

    fun hmacSha256B64(keyStr: String, msg: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(keyStr.toByteArray(Charsets.UTF_8), "HmacSHA256"))
        return b64Encode(mac.doFinal(msg.toByteArray(Charsets.UTF_8)))
    }

    fun sha256B64(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
        return b64Encode(digest)
    }

    fun computeEnvelopeActionDigest(env: EncryptedEnvelope): String =
        sha256B64("env-v2|${env.itemId}|${env.innerNonce}|${env.outerNonce}|${env.ciphertext}")

    fun computeRemoteLoginActionDigest(winPubB64: String, hmacSig: String): String =
        sha256B64("x25519-login-v2|${winPubB64.trim()}|${hmacSig.trim()}")

    fun computePayloadDigest(payload: String?): String =
        sha256B64(payload ?: "")

    fun signApprovalDecisionV2(
        approvalMacKey: ByteArray,
        requestId: String,
        challengeNonce: String,
        decision: String,
        actionDigest: String,
        payloadDigest: String,
    ): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(approvalMacKey, "HmacSHA256"))
        val payload = "aegis-approval-v2|$requestId|$challengeNonce|$decision|$actionDigest|$payloadDigest"
        return b64Encode(mac.doFinal(payload.toByteArray(Charsets.UTF_8)))
    }

    fun createCanary(ring: DerivedKeyRing): EncryptedEnvelope =
        encryptEnvelope("""{"magic":"AEGIS_VAULT_OK_V2"}""", "__canary__", ring)

    fun verifyCanary(env: EncryptedEnvelope, ring: DerivedKeyRing): Boolean = try {
        decryptEnvelopeForItem(env, "__canary__", ring).contains("AEGIS_VAULT_OK_V2")
    } catch (_: Exception) {
        false
    }

    fun verifyRemoteLoginRequest(
        approvalMacKey: ByteArray,
        winPubB64: String,
        challengeNonce: String,
        hmacSigB64: String,
    ): Boolean = try {
        val expectedBytes = b64Decode(hmacSigB64)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(approvalMacKey, "HmacSHA256"))
        val msg = "aegis-remote-login-req-v2|${winPubB64.trim()}|${challengeNonce.trim()}"
        val actual = mac.doFinal(msg.toByteArray(Charsets.UTF_8))
        if (actual.size != expectedBytes.size) false else {
            var diff = 0
            for (i in actual.indices) diff = diff or (actual[i].toInt() xor expectedBytes[i].toInt())
            diff == 0
        }
    } catch (_: Exception) {
        false
    }

    /** Wraps ONLY the 32-byte `vaultKey` via ephemeral X25519 ECDH + HKDF-SHA-512 + AES-256-GCM (v2). */
    fun wrapVaultKeyForRemoteLogin(
        ring: DerivedKeyRing,
        winPubB64: String,
        challengeNonce: String,
    ): String {
        val winPub = b64Decode(winPubB64)
        if (winPub.size != 32) throw SecurityException("Invalid desktop X25519 public key length")
        val andPriv = ByteArray(32)
        val andPub = ByteArray(32)
        val shared = ByteArray(32)
        val wrapKey = ByteArray(32)
        try {
            X25519.generatePrivateKey(rng, andPriv)
            X25519.generatePublicKey(andPriv, 0, andPub, 0)
            X25519.calculateAgreement(andPriv, 0, winPub, 0, shared, 0)
            if (shared.all { it == 0.toByte() }) throw SecurityException("Rejected low-order X25519 public key")

            val hkdf = HKDFBytesGenerator(SHA512Digest())
            hkdf.init(
                HKDFParameters(
                    shared,
                    challengeNonce.trim().toByteArray(Charsets.UTF_8),
                    "aegis-remote-login-wrap-v2".toByteArray(Charsets.UTF_8),
                )
            )
            hkdf.generateBytes(wrapKey, 0, 32)

            val nonce = randomBytes(12)
            val aad = "aegis-remote-login-aad-v2|${challengeNonce.trim()}".toByteArray(Charsets.UTF_8)
            val ct = aesGcmProcess(true, wrapKey, nonce, aad, ring.vaultKey)
            return JSONObject()
                .put("v", 2)
                .put("andPubKeyB64", b64Encode(andPub))
                .put("nonceB64", b64Encode(nonce))
                .put("wrappedKeyB64", b64Encode(ct))
                .toString()
        } finally {
            andPriv.fill(0); shared.fill(0); wrapKey.fill(0)
        }
    }

    private const val BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    private fun decodeBase32Strict(secretBase32: String): ByteArray? {
        val cleaned = secretBase32
            .filter { !it.isWhitespace() && it != '-' }
            .trimEnd('=')
            .uppercase()
        if (cleaned.isEmpty()) return null
        var bits = 0
        var value = 0
        val keyList = ArrayList<Byte>()
        for (ch in cleaned) {
            val pos = BASE32_ALPHABET.indexOf(ch)
            if (pos < 0) return null
            value = (value shl 5) or pos
            bits += 5
            if (bits >= 8) {
                keyList.add(((value ushr (bits - 8)) and 0xff).toByte())
                bits -= 8
            }
        }
        return if (keyList.isEmpty()) null else keyList.toByteArray()
    }

    /**
     * Parses either a raw Base32 secret or an `otpauth://totp/...` URI into a normalized uppercase
     * Base32 secret. Blank input succeeds with "".
     */
    fun parseTotpSecret(raw: String): Result<String> {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return Result.success("")

        val candidate = if (trimmed.startsWith("otpauth://", ignoreCase = true)) {
            if (!trimmed.startsWith("otpauth://totp/", ignoreCase = true)) {
                return Result.failure(IllegalArgumentException("仅支持 otpauth://totp/ 格式的 2FA 链接"))
            }
            val qIdx = trimmed.indexOf('?')
            if (qIdx < 0 || qIdx + 1 >= trimmed.length) {
                return Result.failure(IllegalArgumentException("otpauth:// 链接中缺少 secret 参数"))
            }
            val query = trimmed.substring(qIdx + 1).substringBefore('#')
            var extracted: String? = null
            for (pair in query.split('&')) {
                val eq = pair.indexOf('=')
                if (eq > 0) {
                    val k = pair.substring(0, eq)
                    if (k.equals("secret", ignoreCase = true)) {
                        val v = pair.substring(eq + 1)
                        extracted = try {
                            java.net.URLDecoder.decode(v, "UTF-8")
                        } catch (_: Exception) {
                            v
                        }
                        break
                    }
                }
            }
            extracted ?: return Result.failure(IllegalArgumentException("otpauth:// 链接中缺少 secret 参数"))
        } else {
            trimmed
        }

        val decoded = decodeBase32Strict(candidate)
            ?: return Result.failure(IllegalArgumentException("无效的 Base32 密钥（仅允许 A-Z、2-7）"))
        decoded.fill(0)

        val normalized = candidate
            .filter { !it.isWhitespace() && it != '-' }
            .trimEnd('=')
            .uppercase()
        return Result.success(normalized)
    }

    fun isValidTotpSecret(raw: String): Boolean {
        val parsed = parseTotpSecret(raw).getOrNull() ?: return false
        return parsed.isNotEmpty()
    }

    fun validateTotpError(raw: String): String? {
        if (raw.isBlank()) return null
        return parseTotpSecret(raw).exceptionOrNull()?.message
    }

    /** Returns Triple(formattedCode "123 456", secondsRemaining, exactRemainingFraction 0f..1f). */
    fun generateTotpSmooth(secretBase32: String): Triple<String, Int, Float> {
        val normalized = parseTotpSecret(secretBase32).getOrNull()
        if (normalized.isNullOrEmpty()) return Triple("------", 30, 1f)
        val keyBytes = decodeBase32Strict(normalized) ?: return Triple("------", 30, 1f)
        val ms = System.currentTimeMillis()
        val secs = ms / 1000L
        val counter = secs / 30L
        val remMs = 30_000L - (ms % 30_000L)
        val remSecs = ((remMs + 999L) / 1000L).toInt().coerceIn(1, 30)
        val frac = (remMs.toFloat() / 30_000f).coerceIn(0f, 1f)
        val msg = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(counter).array()
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(keyBytes, "HmacSHA1"))
        val hash = mac.doFinal(msg)
        keyBytes.fill(0)
        val offset = hash[hash.size - 1].toInt() and 0x0f
        val bin = ((hash[offset].toInt() and 0x7f) shl 24) or
            ((hash[offset + 1].toInt() and 0xff) shl 16) or
            ((hash[offset + 2].toInt() and 0xff) shl 8) or
            (hash[offset + 3].toInt() and 0xff)
        val code = (bin % 1_000_000).toString().padStart(6, '0')
        return Triple("${code.substring(0, 3)} ${code.substring(3)}", remSecs, frac)
    }

    fun generateTotp(secretBase32: String): Pair<String, Int> {
        val (c, r, _) = generateTotpSmooth(secretBase32)
        return c to r
    }

    fun generatePassword(length: Int, upper: Boolean, lower: Boolean, numbers: Boolean, symbols: Boolean): String {
        val pools = mutableListOf<String>()
        if (upper) pools.add("ABCDEFGHJKLMNPQRSTUVWXYZ")
        if (lower) pools.add("abcdefghijkmnopqrstuvwxyz")
        if (numbers) pools.add("23456789")
        if (symbols) pools.add("!@#$%^&*()-_=+[]{}")
        if (pools.isEmpty()) {
            pools.add("abcdefghijkmnopqrstuvwxyz")
            pools.add("23456789")
        }
        val all = pools.joinToString("")
        val target = length.coerceIn(8, 64)
        val chars = ArrayList<Char>(target)
        for (p in pools) chars.add(p[rng.nextInt(p.length)])
        while (chars.size < target) chars.add(all[rng.nextInt(all.length)])
        for (i in chars.size - 1 downTo 1) {
            val j = rng.nextInt(i + 1)
            val tmp = chars[i]; chars[i] = chars[j]; chars[j] = tmp
        }
        return chars.joinToString("")
    }

    /** Expanded Diceware wordlist (256 distinct memorable words, 8 bits/word + optional digit salt). */
    private val DICE_WORDS = arrayOf(
        "acorn", "alder", "amber", "anchor", "apricot", "arch", "arrow", "aspen",
        "atlas", "aurora", "autumn", "badge", "bamboo", "banjo", "barley", "basalt",
        "beacon", "berry", "birch", "bison", "bloom", "boulder", "breeze", "bridge",
        "brook", "cactus", "cairn", "canopy", "canyon", "carve", "cascade", "cedar",
        "chalice", "chapel", "chime", "cinder", "cipher", "citadel", "clover", "cobalt",
        "comet", "compass", "copper", "coral", "cosmos", "crane", "crater", "crest",
        "crimson", "crystal", "cypress", "dagger", "dawn", "delta", "desert", "dolphin",
        "drift", "dune", "eagle", "echo", "eclipse", "elder", "ember", "emerald",
        "falcon", "fathom", "fern", "fiddle", "fjord", "flame", "flint", "flora",
        "forest", "forge", "fossil", "foxglove", "frost", "galaxy", "garnet", "geyser",
        "glacier", "glade", "glimmer", "granite", "grove", "harbor", "harvest", "hawk",
        "hazel", "hearth", "heather", "helium", "heron", "hollow", "horizon", "humble",
        "icicle", "indigo", "inlet", "iris", "island", "ivory", "jade", "jaguar",
        "jasper", "juniper", "kayak", "kelp", "kernel", "kestrel", "kindle", "kingdom",
        "lagoon", "lantern", "larch", "laurel", "lavender", "ledge", "lemur", "lichen",
        "lilac", "linden", "lotus", "lunar", "lynx", "magnet", "magpie", "maple",
        "marble", "marsh", "meadow", "mercury", "mesa", "meteor", "mineral", "mirage",
        "monarch", "monsoon", "moss", "myrtle", "nebula", "nectar", "nettle", "nimbus",
        "nomad", "nordic", "nutmeg", "oasis", "obsidian", "ocean", "ochre", "olive",
        "onyx", "opal", "orbit", "orchard", "orchid", "oriole", "osprey", "otter",
        "palace", "panther", "papyrus", "parch", "pebble", "pelican", "pendant", "peony",
        "pepper", "perch", "petal", "phantom", "phoenix", "pillar", "pine", "pioneer",
        "planet", "plover", "plume", "polar", "poplar", "portal", "prairie", "prism",
        "puffin", "pulse", "puma", "pyramid", "quarry", "quartz", "quiver", "radiant",
        "rain", "rapids", "raven", "redwood", "reef", "relic", "ridge", "ripple",
        "river", "robin", "rowan", "ruby", "runic", "saffron", "sage", "salmon",
        "sapphire", "saturn", "savanna", "scarlet", "scepter", "scroll", "sequoia", "shadow",
        "shale", "shelter", "sierra", "signal", "silver", "skylark", "slate", "solstice",
        "sonnet", "sparrow", "spire", "spruce", "starling", "summit", "sundial", "sycamore",
        "talon", "tundra", "tempest", "thistle", "timber", "topaz", "torch", "trident",
        "tulip", "tundra", "twilight", "umber", "valley", "velvet", "verbena", "vermilion",
        "vertex", "vesper", "voyager", "walnut", "warden", "willow", "wisteria", "zephyr",
    )

    fun generatePassphrase(wordCount: Int, capitalize: Boolean): String {
        val n = wordCount.coerceIn(4, 10)
        val numSuffix = 10 + rng.nextInt(90)
        val words = (0 until n).map {
            val w = DICE_WORDS[rng.nextInt(DICE_WORDS.size)]
            if (capitalize) w.replaceFirstChar { c -> c.uppercase() } else w
        }
        return words.joinToString("-") + "-$numSuffix"
    }

    /** Pattern-aware password strength evaluation penalizing common dictionary words & sequential runs. */
    fun evaluateStrength(pw: String): Triple<Int, String, Int> {
        if (pw.isEmpty()) return Triple(0, "Very weak", 0)
        val lower = pw.lowercase()
        val commonPenalty = listOf("password", "123456", "qwerty", "admin", "letmein", "welcome", "aegis")
            .any { it in lower }
        val uniqueRatio = pw.toSet().size.toDouble() / pw.length.toDouble()
        var charset = 0.0
        if (pw.any { it in 'a'..'z' }) charset += 26.0
        if (pw.any { it in 'A'..'Z' }) charset += 26.0
        if (pw.any { it in '0'..'9' }) charset += 10.0
        if (pw.any { !it.isLetterOrDigit() }) charset += 32.0
        var bits = kotlin.math.round(pw.length * kotlin.math.log2(charset.coerceAtLeast(1.0)) * uniqueRatio.coerceIn(0.4, 1.0)).toInt()
        if (commonPenalty) bits = (bits * 0.45).toInt()
        val (score, label) = when {
            bits < 34 || pw.length < 8 -> 0 to "Very weak"
            bits < 48 -> 1 to "Weak"
            bits < 66 -> 2 to "Fair"
            bits < 88 -> 3 to "Strong"
            else -> 4 to "Very strong"
        }
        return Triple(score, label, bits)
    }

    fun crackTimeLabel(bits: Int): String = when {
        bits < 34 -> "Seconds"
        bits < 48 -> "Hours"
        bits < 66 -> "Months to years"
        bits < 88 -> "Centuries"
        else -> "Millions of years+"
    }
}
