package com.aegisvault.android.crypto

import android.util.Base64
import org.bouncycastle.crypto.digests.Blake3Digest
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.engines.ChaCha7539Engine
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.macs.Poly1305
import org.bouncycastle.crypto.modes.GCMBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.ParametersWithIV
import org.bouncycastle.math.ec.rfc7748.X25519
import org.json.JSONObject
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

data class DerivedKeyRing(
    val authKey: ByteArray,
    val innerKey: ByteArray,
    val customKey: ByteArray,
    val outerKey: ByteArray,
) {
    fun wipe() {
        authKey.fill(0)
        innerKey.fill(0)
        customKey.fill(0)
        outerKey.fill(0)
    }
}

data class EncryptedEnvelope(
    val v: Int = 1,
    val alg: String = "XCHACHA20P1305+CUSTOMMIX+AES256GCM",
    val itemId: String,
    val innerNonce: String,
    val customTweak: String,
    val outerNonce: String,
    val ciphertext: String,
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("v", v)
        put("alg", alg)
        put("itemId", itemId)
        put("innerNonce", innerNonce)
        put("customTweak", customTweak)
        put("outerNonce", outerNonce)
        put("ciphertext", ciphertext)
    }

    companion object {
        fun fromJson(obj: JSONObject): EncryptedEnvelope = EncryptedEnvelope(
            v = obj.getInt("v"),
            alg = obj.getString("alg"),
            itemId = obj.getString("itemId"),
            innerNonce = obj.getString("innerNonce"),
            customTweak = obj.getString("customTweak"),
            outerNonce = obj.getString("outerNonce"),
            ciphertext = obj.getString("ciphertext"),
        )
    }
}

/**
 * Byte-for-byte compatible Kotlin implementation of AegisVault's 3-layer zero-knowledge cipher suite:
 * Argon2id (64MiB/3/4) + HKDF-SHA-512 -> XChaCha20-Poly1305 -> CustomMix -> AES-256-GCM.
 */
object AegisCrypto {
    private val rng = SecureRandom()

    fun randomBytes(len: Int): ByteArray = ByteArray(len).also { rng.nextBytes(it) }
    fun b64Encode(b: ByteArray): String = Base64.encodeToString(b, Base64.NO_WRAP)
    fun b64Decode(s: String): ByteArray = Base64.decode(s, Base64.DEFAULT)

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
        sk.trim().uppercase().filter { it.isLetterOrDigit() }

    fun deriveKeyRing(masterPassword: String, secretKey: String, salt: ByteArray): DerivedKeyRing {
        val normSk = normalizeSecretKey(secretKey)
        val combined = "$masterPassword|aegis-v1|$normSk".toByteArray(Charsets.UTF_8)
        val kdfSalt = blake3Xof(null, 32, salt, "aegis-argon2-salt-v1".toByteArray(Charsets.UTF_8))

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

        val ring = DerivedKeyRing(
            authKey = expand("aegis-vault:v1:auth-key"),
            innerKey = expand("aegis-vault:v1:xchacha-inner"),
            customKey = expand("aegis-vault:v1:custom-mix"),
            outerKey = expand("aegis-vault:v1:aesgcm-outer"),
        )
        combined.fill(0)
        kdfSalt.fill(0)
        masterSeed.fill(0)
        return ring
    }

    // ===== Layer 2: CustomMix (Dynamic S-Box + 4-round balanced Feistel + BLAKE3 whitening) =====
    private fun deriveDynamicSBox(key: ByteArray, tweak: ByteArray): Pair<ByteArray, ByteArray> {
        val sbox = ByteArray(256) { it.toByte() }
        val prng = blake3Xof(key, 512, "aegis-custom-sbox-v1".toByteArray(Charsets.UTF_8), tweak)
        for (i in 255 downTo 1) {
            val r16 = ((prng[i * 2].toInt() and 0xff) shl 8) or (prng[i * 2 + 1].toInt() and 0xff)
            val j = r16 % (i + 1)
            val tmp = sbox[i]
            sbox[i] = sbox[j]
            sbox[j] = tmp
        }
        val inv = ByteArray(256)
        for (i in 0 until 256) inv[sbox[i].toInt() and 0xff] = i.toByte()
        prng.fill(0)
        return sbox to inv
    }

    private fun feistelMask(half: ByteArray, outLen: Int, round: Byte, key: ByteArray, tweak: ByteArray): ByteArray =
        blake3Xof(key, outLen, "aegis-feistel-v1".toByteArray(Charsets.UTF_8), byteArrayOf(round), tweak, half)

    fun customMixEncrypt(data: ByteArray, key: ByteArray, tweak: ByteArray): ByteArray {
        if (data.isEmpty()) return ByteArray(0)
        val (sbox, inv) = deriveDynamicSBox(key, tweak)
        val buf = data.copyOf()
        for (i in buf.indices) buf[i] = sbox[buf[i].toInt() and 0xff]

        if (buf.size >= 2) {
            val mid = buf.size / 2
            for (r in 0 until 4) {
                if (r % 2 == 0) {
                    val right = buf.copyOfRange(mid, buf.size)
                    val mask = feistelMask(right, mid, r.toByte(), key, tweak)
                    for (i in 0 until mid) buf[i] = (buf[i].toInt() xor mask[i].toInt()).toByte()
                    mask.fill(0)
                } else {
                    val left = buf.copyOfRange(0, mid)
                    val mask = feistelMask(left, buf.size - mid, r.toByte(), key, tweak)
                    for (i in 0 until (buf.size - mid)) buf[mid + i] = (buf[mid + i].toInt() xor mask[i].toInt()).toByte()
                    mask.fill(0)
                }
            }
        }
        val whiten = blake3Xof(key, buf.size, "aegis-whiten-v1".toByteArray(Charsets.UTF_8), tweak)
        for (i in buf.indices) buf[i] = (buf[i].toInt() xor whiten[i].toInt()).toByte()
        sbox.fill(0); inv.fill(0); whiten.fill(0)
        return buf
    }

    fun customMixDecrypt(data: ByteArray, key: ByteArray, tweak: ByteArray): ByteArray {
        if (data.isEmpty()) return ByteArray(0)
        val (sbox, inv) = deriveDynamicSBox(key, tweak)
        val buf = data.copyOf()
        val whiten = blake3Xof(key, buf.size, "aegis-whiten-v1".toByteArray(Charsets.UTF_8), tweak)
        for (i in buf.indices) buf[i] = (buf[i].toInt() xor whiten[i].toInt()).toByte()

        if (buf.size >= 2) {
            val mid = buf.size / 2
            for (r in 3 downTo 0) {
                if (r % 2 == 0) {
                    val right = buf.copyOfRange(mid, buf.size)
                    val mask = feistelMask(right, mid, r.toByte(), key, tweak)
                    for (i in 0 until mid) buf[i] = (buf[i].toInt() xor mask[i].toInt()).toByte()
                    mask.fill(0)
                } else {
                    val left = buf.copyOfRange(0, mid)
                    val mask = feistelMask(left, buf.size - mid, r.toByte(), key, tweak)
                    for (i in 0 until (buf.size - mid)) buf[mid + i] = (buf[mid + i].toInt() xor mask[i].toInt()).toByte()
                    mask.fill(0)
                }
            }
        }
        for (i in buf.indices) buf[i] = inv[buf[i].toInt() and 0xff]
        sbox.fill(0); inv.fill(0); whiten.fill(0)
        return buf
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
        // Skip block 0 (used for Poly1305 key)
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

    // ===== Layer 3: AES-256-GCM =====
    private fun aesGcmProcess(encrypt: Boolean, key: ByteArray, nonce12: ByteArray, aad: ByteArray, input: ByteArray): ByteArray {
        val gcm = GCMBlockCipher.newInstance(AESEngine.newInstance())
        gcm.init(encrypt, AEADParameters(KeyParameter(key), 128, nonce12, aad))
        val out = ByteArray(gcm.getOutputSize(input.size))
        val len = gcm.processBytes(input, 0, input.size, out, 0)
        val finalLen = gcm.doFinal(out, len)
        return out.copyOf(len + finalLen)
    }

    fun encryptEnvelope(plaintextJson: String, itemId: String, ring: DerivedKeyRing): EncryptedEnvelope {
        val innerNonce = randomBytes(24)
        val customTweak = randomBytes(24)
        val outerNonce = randomBytes(12)
        val inB64 = b64Encode(innerNonce)
        val twB64 = b64Encode(customTweak)
        val outB64 = b64Encode(outerNonce)

        val innerAad = "aegis-envelope:v1:inner:$itemId:$inB64".toByteArray(Charsets.UTF_8)
        val plainBytes = plaintextJson.toByteArray(Charsets.UTF_8)
        val l1 = xChaChaEncrypt(ring.innerKey, innerNonce, innerAad, plainBytes)
        val l2 = customMixEncrypt(l1, ring.customKey, customTweak)
        val outerAad = "aegis-envelope:v1:outer:$itemId:$inB64.$twB64.$outB64".toByteArray(Charsets.UTF_8)
        val l3 = aesGcmProcess(true, ring.outerKey, outerNonce, outerAad, l2)

        plainBytes.fill(0); l1.fill(0); l2.fill(0)
        return EncryptedEnvelope(
            itemId = itemId,
            innerNonce = inB64,
            customTweak = twB64,
            outerNonce = outB64,
            ciphertext = b64Encode(l3),
        )
    }

    fun decryptEnvelope(env: EncryptedEnvelope, ring: DerivedKeyRing): String =
        decryptEnvelopeForItem(env, env.itemId, ring)

    /**
     * Strictly verifies version, algorithm whitelist, cross-item identity (`expectedItemId == env.itemId`),
     * canonical Base64 and exact nonce/tweak byte lengths before slicing, and returns a single unified
     * error message so no layer-distinguishing oracle is exposed.
     */
    fun decryptEnvelopeForItem(env: EncryptedEnvelope, expectedItemId: String, ring: DerivedKeyRing): String {
        val unifiedErr = "解密认证失败"
        if (env.v != 1 ||
            env.alg != "XCHACHA20P1305+CUSTOMMIX+AES256GCM" ||
            expectedItemId.isEmpty() ||
            env.itemId != expectedItemId
        ) {
            throw SecurityException(unifiedErr)
        }
        val innerNonce: ByteArray
        val customTweak: ByteArray
        val outerNonce: ByteArray
        val l3: ByteArray
        try {
            innerNonce = b64Decode(env.innerNonce)
            customTweak = b64Decode(env.customTweak)
            outerNonce = b64Decode(env.outerNonce)
            l3 = b64Decode(env.ciphertext)
        } catch (_: Exception) {
            throw SecurityException(unifiedErr)
        }

        if (innerNonce.size != 24 ||
            customTweak.size != 24 ||
            outerNonce.size != 12 ||
            l3.size < 32 ||
            b64Encode(innerNonce) != env.innerNonce ||
            b64Encode(customTweak) != env.customTweak ||
            b64Encode(outerNonce) != env.outerNonce ||
            b64Encode(l3) != env.ciphertext
        ) {
            throw SecurityException(unifiedErr)
        }

        var l2: ByteArray? = null
        var l1: ByteArray? = null
        var plain: ByteArray? = null
        try {
            val outerAad = "aegis-envelope:v1:outer:$expectedItemId:${env.innerNonce}.${env.customTweak}.${env.outerNonce}".toByteArray(Charsets.UTF_8)
            l2 = aesGcmProcess(false, ring.outerKey, outerNonce, outerAad, l3)
            l1 = customMixDecrypt(l2, ring.customKey, customTweak)
            val innerAad = "aegis-envelope:v1:inner:$expectedItemId:${env.innerNonce}".toByteArray(Charsets.UTF_8)
            plain = xChaChaDecrypt(ring.innerKey, innerNonce, innerAad, l1)
            return String(plain, Charsets.UTF_8)
        } catch (_: Exception) {
            throw SecurityException(unifiedErr)
        } finally {
            l2?.fill(0)
            l1?.fill(0)
            plain?.fill(0)
        }
    }

    fun computeAuthVerifier(authKey: ByteArray, email: String): String {
        val tag = blake3Xof(
            authKey,
            32,
            "aegis-auth-verifier:".toByteArray(Charsets.UTF_8),
            email.trim().lowercase().toByteArray(Charsets.UTF_8),
        )
        return b64Encode(tag)
    }

    fun hmacSha256B64(keyStr: String, msg: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(keyStr.toByteArray(Charsets.UTF_8), "HmacSHA256"))
        return b64Encode(mac.doFinal(msg.toByteArray(Charsets.UTF_8)))
    }

    fun signAuthChallenge(authKey: ByteArray, email: String, challenge: String): String {
        val verifier = computeAuthVerifier(authKey, email)
        return hmacSha256B64(verifier, "aegis-challenge:$challenge")
    }

    fun sha256B64(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
        return b64Encode(digest)
    }

    /** Canonical SHA-256 digest of a standard 3-layer encrypted approval action envelope. */
    fun computeEnvelopeActionDigest(env: EncryptedEnvelope): String =
        sha256B64("env-v1|${env.itemId}|${env.innerNonce}|${env.customTweak}|${env.outerNonce}|${env.ciphertext}")

    /** Canonical SHA-256 digest of an X25519 remote login request envelope. */
    fun computeRemoteLoginActionDigest(winPubB64: String, hmacSig: String): String =
        sha256B64("x25519-login-v1|${winPubB64.trim()}|${hmacSig.trim()}")

    /** Canonical SHA-256 digest of an optional approver response payload (e.g. X25519 wrapped keys). */
    fun computePayloadDigest(payload: String?): String =
        sha256B64(payload ?: "")

    /**
     * Cryptographically signs a phone approval decision (v2) using authKey, strictly binding
     * requestId, challengeNonce, decision, actionDigest, AND payloadDigest so even a compromised
     * relay server CANNOT swap the displayed action or tamper with the X25519 response payload.
     */
    fun signApprovalDecisionV2(
        authKey: ByteArray,
        requestId: String,
        challengeNonce: String,
        decision: String,
        actionDigest: String,
        payloadDigest: String,
    ): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(authKey, "HmacSHA256"))
        val payload = "aegis-approval-v2|$requestId|$challengeNonce|$decision|$actionDigest|$payloadDigest"
        return b64Encode(mac.doFinal(payload.toByteArray(Charsets.UTF_8)))
    }

    /** Creates an offline verification canary matching Windows (`__canary__` / `AEGIS_VAULT_OK_V1`). */
    fun createCanary(ring: DerivedKeyRing): EncryptedEnvelope =
        encryptEnvelope("""{"magic":"AEGIS_VAULT_OK_V1"}""", "__canary__", ring)

    fun verifyCanary(env: EncryptedEnvelope, ring: DerivedKeyRing): Boolean = try {
        decryptEnvelope(env, ring).contains("AEGIS_VAULT_OK_V1")
    } catch (_: Exception) {
        false
    }

    /**
     * Constant-time verification of a Windows 1-click remote login request's ephemeral X25519 public key.
     * Prevents even a compromised Cloudflare relay from substituting its own public key.
     */
    fun verifyRemoteLoginRequest(
        authKey: ByteArray,
        winPubB64: String,
        challengeNonce: String,
        hmacSigB64: String,
    ): Boolean {
        return try {
            val expectedBytes = b64Decode(hmacSigB64.trim())
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(authKey, "HmacSHA256"))
            val msg = "aegis-remote-login-req-v1|${winPubB64.trim()}|${challengeNonce.trim()}"
            val actual = mac.doFinal(msg.toByteArray(Charsets.UTF_8))
            if (actual.size != expectedBytes.size) return false
            var diff = 0
            for (i in actual.indices) diff = diff or (actual[i].toInt() xor expectedBytes[i].toInt())
            diff == 0
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Wraps the 96-byte vault decryption keys (`innerKey || customKey || outerKey`) for the Windows PC
     * using ephemeral X25519 ECDH + HKDF-SHA-512 + AES-256-GCM.
     * Byte-for-byte compatible with Rust `crypto::unwrap_remote_login_keys`.
     */
    fun wrapKeysForRemoteLogin(
        ring: DerivedKeyRing,
        winPubB64: String,
        challengeNonce: String,
    ): String {
        val winPub = b64Decode(winPubB64.trim())
        if (winPub.size != 32) throw SecurityException("电脑端 X25519 公钥长度无效")

        val andPriv = ByteArray(32)
        val andPub = ByteArray(32)
        val shared = ByteArray(32)
        val wrapKey = ByteArray(32)
        val plain = ByteArray(96)
        try {
            X25519.generatePrivateKey(rng, andPriv)
            X25519.generatePublicKey(andPriv, 0, andPub, 0)
            X25519.calculateAgreement(andPriv, 0, winPub, 0, shared, 0)
            if (shared.all { it == 0.toByte() }) {
                throw SecurityException("安全拦截：低阶 X25519 公钥")
            }

            val hkdf = HKDFBytesGenerator(SHA512Digest())
            hkdf.init(
                HKDFParameters(
                    shared,
                    challengeNonce.trim().toByteArray(Charsets.UTF_8),
                    "aegis-remote-login-wrap-v1".toByteArray(Charsets.UTF_8),
                )
            )
            hkdf.generateBytes(wrapKey, 0, 32)

            System.arraycopy(ring.innerKey, 0, plain, 0, 32)
            System.arraycopy(ring.customKey, 0, plain, 32, 32)
            System.arraycopy(ring.outerKey, 0, plain, 64, 32)

            val nonce = randomBytes(12)
            val aad = "aegis-remote-login-aad-v1|${challengeNonce.trim()}".toByteArray(Charsets.UTF_8)
            val ct = aesGcmProcess(true, wrapKey, nonce, aad, plain)

            return JSONObject()
                .put("v", 1)
                .put("andPubKeyB64", b64Encode(andPub))
                .put("nonceB64", b64Encode(nonce))
                .put("wrappedKeysB64", b64Encode(ct))
                .toString()
        } finally {
            andPriv.fill(0)
            shared.fill(0)
            wrapKey.fill(0)
            plain.fill(0)
        }
    }

    /** RFC 6238 TOTP (6 digits, 30s period, HMAC-SHA-1). Returns Pair(code, secondsRemaining). */
    fun generateTotp(secretBase32: String): Pair<String, Int> {
        val alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        var bits = 0
        var value = 0
        val keyList = ArrayList<Byte>()
        for (ch in secretBase32.uppercase()) {
            val pos = alpha.indexOf(ch)
            if (pos >= 0) {
                value = (value shl 5) or pos
                bits += 5
                if (bits >= 8) {
                    keyList.add(((value ushr (bits - 8)) and 0xff).toByte())
                    bits -= 8
                }
            }
        }
        if (keyList.isEmpty()) return Pair("------", 30)
        val secs = System.currentTimeMillis() / 1000L
        val counter = secs / 30L
        val rem = (30 - (secs % 30)).toInt()
        val msg = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(counter).array()
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(keyList.toByteArray(), "HmacSHA1"))
        val hash = mac.doFinal(msg)
        val offset = hash[hash.size - 1].toInt() and 0x0f
        val bin = ((hash[offset].toInt() and 0x7f) shl 24) or
            ((hash[offset + 1].toInt() and 0xff) shl 16) or
            ((hash[offset + 2].toInt() and 0xff) shl 8) or
            (hash[offset + 3].toInt() and 0xff)
        val code = (bin % 1_000_000).toString().padStart(6, '0')
        return Pair("${code.substring(0, 3)} ${code.substring(3)}", rem)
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
        val target = length.coerceIn(8, 48)
        val chars = ArrayList<Char>(target)
        for (p in pools) {
            chars.add(p[rng.nextInt(p.length)])
        }
        while (chars.size < target) {
            chars.add(all[rng.nextInt(all.length)])
        }
        for (i in chars.size - 1 downTo 1) {
            val j = rng.nextInt(i + 1)
            val tmp = chars[i]
            chars[i] = chars[j]
            chars[j] = tmp
        }
        return chars.joinToString("")
    }

    fun generatePassphrase(wordCount: Int, capitalize: Boolean): String {
        val words = arrayOf(
            "amber", "anchor", "bamboo", "beacon", "breeze", "canyon", "cedar", "cipher",
            "cobalt", "comet", "coral", "crystal", "delta", "dolphin", "ember", "falcon",
            "fjord", "forest", "galaxy", "glacier", "harbor", "horizon", "indigo", "island",
            "jasper", "kestrel", "lagoon", "lantern", "marble", "meadow", "meteor", "nebula",
            "obsidian", "onyx", "orchid", "osprey", "pebble", "phoenix", "prism", "quartz",
            "raven", "ripple", "saffron", "sequoia", "silver", "solstice", "summit", "timber",
            "topaz", "velvet", "vermilion", "voyager", "willow", "zephyr"
        )
        val n = wordCount.coerceIn(3, 8)
        return (0 until n).joinToString("-") {
            val w = words[rng.nextInt(words.size)]
            if (capitalize) w.replaceFirstChar { c -> c.uppercase() } else w
        }
    }

    /** Returns Triple(score0to4, label, entropyBits). */
    fun evaluateStrength(pw: String): Triple<Int, String, Int> {
        if (pw.isEmpty()) return Triple(0, "极弱", 0)
        var charset = 0.0
        if (pw.any { it in 'a'..'z' }) charset += 26.0
        if (pw.any { it in 'A'..'Z' }) charset += 26.0
        if (pw.any { it in '0'..'9' }) charset += 10.0
        if (pw.any { !it.isLetterOrDigit() }) charset += 32.0
        val bits = kotlin.math.round(pw.length * kotlin.math.log2(charset.coerceAtLeast(1.0))).toInt()
        val (score, label) = when {
            bits < 36 || pw.length < 8 -> 0 to "极弱"
            bits < 52 -> 1 to "较弱"
            bits < 72 -> 2 to "一般"
            bits < 96 -> 3 to "强"
            else -> 4 to "极强"
        }
        return Triple(score, label, bits)
    }

    fun crackTimeLabel(bits: Int): String = when {
        bits < 45 -> "数小时内"
        bits < 65 -> "数十年"
        bits < 85 -> "数千年"
        else -> "数百万年以上"
    }
}
