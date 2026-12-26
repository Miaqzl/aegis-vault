package com.aegisvault.android.net

import com.aegisvault.android.crypto.AegisCrypto
import com.aegisvault.android.crypto.DerivedKeyRing
import com.aegisvault.android.crypto.EncryptedEnvelope
import com.aegisvault.android.crypto.WrappedVaultKey
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

data class CloudVaultRecord(
    val itemId: String,
    val envelope: EncryptedEnvelope,
    val revision: Long,
    val deleted: Boolean,
    val updatedAt: Long,
)

data class PendingApprovalItem(
    val requestId: String,
    val deviceName: String,
    val actionTitle: String,
    val actionDetail: String,
    val challengeNonce: String,
    val actionDigest: String,
    val expiresAt: Long,
    val isRemoteLogin: Boolean = false,
    val remoteWinPubKeyB64: String? = null,
)

data class AuthLoginResult(
    val ring: DerivedKeyRing,
    val token: String,
    val saltB64: String,
    val wrappedVaultKey: WrappedVaultKey,
    val records: List<CloudVaultRecord>,
)

data class SecurityEventItem(
    val id: String,
    val eventType: String,
    val deviceName: String,
    val ipCountry: String,
    val ipCity: String,
    val detail: String,
    val createdAt: Long,
)

data class SecurityEventsResponse(
    val sessionVersion: Int,
    val events: List<SecurityEventItem>,
    val loginLocked: Boolean = false,
)

data class RekeyResult(
    val newRing: DerivedKeyRing,
    val newSaltB64: String,
    val newWrappedVaultKey: WrappedVaultKey,
    val freshToken: String?,
    val sessionVersion: Int,
    val synced: Boolean,
)

enum class SyncErrorCode {
    UNAUTHORIZED,
    SESSION_REVOKED,
    ACCOUNT_LOGIN_LOCKED,
    ACCOUNT_ALREADY_EXISTS,
    ACCOUNT_NOT_FOUND,
    INVALID_CREDENTIALS,
    SYNC_CONFLICT,
    SYNC_REJECTED,
    HTTP_ERROR,
}

open class SyncClientException(
    val code: SyncErrorCode,
    val httpStatus: Int? = null,
    val serverDetail: String? = null,
    message: String = serverDetail ?: code.name,
    cause: Throwable? = null,
) : IllegalStateException(message, cause)

class UnauthorizedException(detail: String? = null) :
    SyncClientException(SyncErrorCode.UNAUTHORIZED, httpStatus = 401, serverDetail = detail)

class SessionRevokedException(detail: String? = null) :
    SyncClientException(SyncErrorCode.SESSION_REVOKED, httpStatus = 401, serverDetail = detail)

class AccountLoginLockedException(detail: String? = null, val lockedAt: Long? = null) :
    SyncClientException(SyncErrorCode.ACCOUNT_LOGIN_LOCKED, httpStatus = 423, serverDetail = detail)

class SyncConflictException(val serverRevision: Long, detail: String? = null) :
    SyncClientException(SyncErrorCode.SYNC_CONFLICT, serverDetail = detail)

/**
 * Returns true only for force-majeure server availability outages (network/DNS/timeout/TLS IO errors
 * or HTTP 408/429/5xx). Never returns true for 401/revoked, 403, 404, 423, or credential errors.
 */
fun isServerUnavailableError(e: Throwable): Boolean {
    if (e is java.io.IOException) return true
    if (e is SyncClientException && e.code == SyncErrorCode.HTTP_ERROR) {
        val status = e.httpStatus ?: return true
        return status == 408 || status == 429 || status >= 500
    }
    return false
}

fun normalizeBackupServerUrl(primaryUrl: String, backupUrl: String): String? {
    val primary = primaryUrl.trim().trimEnd('/')
    val backup = backupUrl.trim().trimEnd('/')
    if (backup.isEmpty() || backup.equals(primary, ignoreCase = true)) return null
    return backup
}

/**
 * Hardened OkHttp client for AegisVault Pro v2:
 * Ed25519 asymmetric zero-knowledge auth + VaultKey DEK + HMAC-SHA-256 anti-replay headers.
 */
class CloudflareSyncClient(private val baseUrl: String) {
    private val jsonType = "application/json; charset=utf-8".toMediaType()
    private val client = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .build()

    private fun postJson(path: String, body: JSONObject, token: String? = null): JSONObject {
        val requestUrl = "${baseUrl.trimEnd('/')}$path".toHttpUrl()
        val rawBody = body.toString()
        val reqBuilder = Request.Builder()
            .url(requestUrl)
            .post(rawBody.toRequestBody(jsonType))
            .header("User-Agent", "AegisVault-Android/2.5 (PureKotlin-V2)")

        if (token != null) {
            val ts = System.currentTimeMillis().toString()
            val nonce = AegisCrypto.b64Encode(AegisCrypto.randomBytes(24))
            val bodyHash = AegisCrypto.b64Encode(
                MessageDigest.getInstance("SHA-256").digest(rawBody.toByteArray(Charsets.UTF_8))
            )
            val urlPath = requestUrl.encodedPath
            val sig = AegisCrypto.hmacSha256B64(
                "aegis-req-key:$token",
                "POST|$urlPath|$ts|$nonce|$bodyHash"
            )
            reqBuilder
                .header("Authorization", "Bearer $token")
                .header("X-Aegis-Timestamp", ts)
                .header("X-Aegis-Nonce", nonce)
                .header("X-Aegis-Signature", sig)
        }

        client.newCall(reqBuilder.build()).execute().use { resp ->
            val text = resp.body?.string() ?: "{}"
            val json = try { JSONObject(text) } catch (_: Exception) { JSONObject() }
            if (resp.code == 401) {
                val detail = json.optString("error", "").ifBlank { null }
                if (json.optBoolean("revoked", false)) throw SessionRevokedException(detail)
                throw UnauthorizedException(detail)
            }
            if (resp.code == 423 && json.optBoolean("locked", false)) {
                val detail = json.optString("error", "").ifBlank { null }
                val lockedAt = if (json.has("lockedAt") && !json.isNull("lockedAt")) json.optLong("lockedAt") else null
                throw AccountLoginLockedException(detail, lockedAt)
            }
            if (!resp.isSuccessful) {
                val detail = json.optString("error", "").ifBlank { null }
                throw SyncClientException(SyncErrorCode.HTTP_ERROR, httpStatus = resp.code, serverDetail = detail)
            }
            return json
        }
    }

    /** Silently authenticates using Ed25519 private seed in an existing DerivedKeyRing. */
    fun authenticateWithRing(email: String, ring: DerivedKeyRing): String {
        val cleanEmail = email.trim().lowercase()
        val ch = postJson("/api/auth/challenge", JSONObject().put("email", cleanEmail))
        val sig = AegisCrypto.signAuthChallenge(ring.authEd25519Seed, cleanEmail, ch.getString("challenge"))
        val ver = postJson("/api/auth/verify", JSONObject().put("email", cleanEmail).put("signature", sig))
        return ver.getString("token")
    }

    /**
     * Authenticates an existing account on a sync node (such as a newly configured backup server),
     * automatically registering the same zero-knowledge Ed25519 identity + wrapped VaultKey on 404.
     */
    fun authenticateOrRegisterWithRing(
        email: String,
        saltB64: String,
        wrappedVaultKey: WrappedVaultKey?,
        ring: DerivedKeyRing,
    ): String {
        return try {
            authenticateWithRing(email, ring)
        } catch (e: SyncClientException) {
            val isMissing = e.code == SyncErrorCode.ACCOUNT_NOT_FOUND ||
                e.httpStatus == 404 ||
                e.serverDetail?.contains("not found", ignoreCase = true) == true
            if (!isMissing || saltB64.isBlank() || wrappedVaultKey == null) throw e
            val cleanEmail = email.trim().lowercase()
            val authPubKey = AegisCrypto.getAuthPublicKeyB64(ring.authEd25519Seed)
            val reg = postJson(
                "/api/auth/register",
                JSONObject()
                    .put("email", cleanEmail)
                    .put("saltB64", saltB64)
                    .put("authPubKey", authPubKey)
                    .put("wrappedVaultKey", wrappedVaultKey.toJson()),
            )
            reg.optString("token", "").ifBlank { authenticateWithRing(cleanEmail, ring) }
        }
    }

    /**
     * Mirrors an upload or delete (`deleted = true`) to a backup server, automatically reconciling
     * independent backup revision numbers on conflict so authoritative writes stay mirrored.
     */
    fun mirrorPushEnvelope(
        token: String,
        itemId: String,
        envelope: EncryptedEnvelope,
        baseRevision: Long = 0L,
        deleted: Boolean = false,
    ): Long {
        return try {
            pushEnvelope(token, itemId, envelope, baseRevision, deleted)
        } catch (ce: SyncConflictException) {
            pushEnvelope(token, itemId, envelope, ce.serverRevision, deleted)
        }
    }

    /** Mirrors an already-derived master password rotation onto a backup server. */
    fun mirrorRekeyToBackup(
        email: String,
        currentRing: DerivedKeyRing,
        currentToken: String,
        newSaltB64: String,
        newRing: DerivedKeyRing,
        newWrappedVk: WrappedVaultKey,
        deviceName: String = "Android",
    ) {
        val cleanEmail = email.trim().lowercase()
        val ch = postJson("/api/auth/challenge", JSONObject().put("email", cleanEmail))
        val challenge = ch.getString("challenge")
        val currentSignature = AegisCrypto.signAuthChallenge(currentRing.authEd25519Seed, cleanEmail, challenge)
        val newAuthPubKey = AegisCrypto.getAuthPublicKeyB64(newRing.authEd25519Seed)
        postJson(
            "/api/auth/rekey",
            JSONObject()
                .put("currentSignature", currentSignature)
                .put("newSaltB64", newSaltB64)
                .put("newAuthPubKey", newAuthPubKey)
                .put("newWrappedVaultKey", newWrappedVk.toJson())
                .put("deviceName", deviceName),
            currentToken,
        )
    }

    fun registerAndAuthenticate(email: String, masterPassword: String, secretKey: String): AuthLoginResult {
        val cleanEmail = email.trim().lowercase()
        val salt = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
        val saltB64 = AegisCrypto.b64Encode(salt)
        val master = AegisCrypto.deriveMasterKeys(masterPassword, secretKey, salt)
        val vk = AegisCrypto.generateVaultKey()
        val wrappedVk = AegisCrypto.wrapVaultKey(vk, master.kek, cleanEmail)
        val ring = AegisCrypto.createVaultKeyRing(master, vk)
        val authPubKey = AegisCrypto.b64Encode(master.authPubKey)
        master.wipe()
        vk.fill(0)
        try {
            try {
                postJson(
                    "/api/auth/register",
                    JSONObject()
                        .put("email", cleanEmail)
                        .put("saltB64", saltB64)
                        .put("authPubKey", authPubKey)
                        .put("wrappedVaultKey", wrappedVk.toJson())
                )
            } catch (e: SyncClientException) {
                if (e.httpStatus == 409 || e.serverDetail?.contains("already", ignoreCase = true) == true) {
                    throw SyncClientException(SyncErrorCode.ACCOUNT_ALREADY_EXISTS, httpStatus = 409, cause = e)
                }
                throw e
            }
            val token = authenticateWithRing(cleanEmail, ring)
            return AuthLoginResult(ring, token, saltB64, wrappedVk, emptyList())
        } catch (e: Exception) {
            ring.wipe()
            throw e
        }
    }

    fun authenticateAndPull(email: String, masterPassword: String, secretKey: String): AuthLoginResult {
        val cleanEmail = email.trim().lowercase()
        val ch = try {
            postJson("/api/auth/challenge", JSONObject().put("email", cleanEmail))
        } catch (e: AccountLoginLockedException) {
            throw e
        } catch (e: SyncClientException) {
            if (e.httpStatus == 404 || e.serverDetail?.contains("not found", ignoreCase = true) == true) {
                throw SyncClientException(SyncErrorCode.ACCOUNT_NOT_FOUND, httpStatus = 404, cause = e)
            }
            throw e
        }
        val saltB64 = ch.getString("saltB64")
        val salt = AegisCrypto.b64Decode(saltB64)
        val wrappedVk = WrappedVaultKey.fromJson(ch.getJSONObject("wrappedVaultKey"))
        val master = AegisCrypto.deriveMasterKeys(masterPassword, secretKey, salt)
        val vk = try {
            AegisCrypto.unwrapVaultKey(wrappedVk, master.kek, cleanEmail)
        } catch (e: Exception) {
            master.wipe()
            throw SyncClientException(SyncErrorCode.INVALID_CREDENTIALS, cause = e)
        }
        val ring = AegisCrypto.createVaultKeyRing(master, vk)
        master.wipe()
        vk.fill(0)
        try {
            val sig = AegisCrypto.signAuthChallenge(ring.authEd25519Seed, cleanEmail, ch.getString("challenge"))
            val ver = postJson("/api/auth/verify", JSONObject().put("email", cleanEmail).put("signature", sig))
            val token = ver.getString("token")
            val records = pullAllRecords(token, 0L)
            return AuthLoginResult(ring, token, saltB64, wrappedVk, records)
        } catch (e: Exception) {
            ring.wipe()
            throw e
        }
    }

    fun pullAllRecords(token: String, since: Long = 0L): List<CloudVaultRecord> {
        val pull = postJson("/api/sync/pull", JSONObject().put("since", since.coerceAtLeast(0L)), token)
        val arr = pull.getJSONArray("items")
        val records = mutableListOf<CloudVaultRecord>()
        for (i in 0 until arr.length()) {
            val item = arr.getJSONObject(i)
            val itemId = item.getString("itemId")
            val env = EncryptedEnvelope.fromJson(item.getJSONObject("envelope"))
            if (itemId != env.itemId) continue
            records.add(
                CloudVaultRecord(
                    itemId = itemId,
                    envelope = env,
                    revision = item.optLong("revision", 1L),
                    deleted = item.optBoolean("deleted", false),
                    updatedAt = item.optLong("updatedAt", 0L),
                )
            )
        }
        return records
    }

    fun pushEnvelope(
        token: String,
        itemId: String,
        envelope: EncryptedEnvelope,
        baseRevision: Long = 0L,
        deleted: Boolean = false,
    ): Long {
        val itemObj = JSONObject()
            .put("itemId", itemId)
            .put("envelope", envelope.toJson())
            .put("baseRevision", baseRevision)
            .put("deleted", deleted)
        val res = postJson("/api/sync/push", JSONObject().put("items", org.json.JSONArray().put(itemObj)), token)

        val conflicts = res.optJSONArray("conflicts")
        if (conflicts != null && conflicts.length() > 0) {
            val serverRev = conflicts.getJSONObject(0).optLong("serverRevision", baseRevision + 1)
            throw SyncConflictException(serverRev)
        }
        val accepted = res.optJSONArray("accepted")
        if (accepted != null && accepted.length() > 0) {
            return accepted.getJSONObject(0).optLong("revision", baseRevision + 1)
        }
        throw SyncClientException(SyncErrorCode.SYNC_REJECTED)
    }

    fun fetchPendingApprovals(token: String, ring: DerivedKeyRing): List<PendingApprovalItem> {
        val res = postJson("/api/approval/pending", JSONObject(), token)
        val arr = res.optJSONArray("requests") ?: return emptyList()
        val out = mutableListOf<PendingApprovalItem>()
        for (i in 0 until arr.length()) {
            val r = arr.getJSONObject(i)
            try {
                val envObj = r.getJSONObject("actionEnvelope")
                val challengeNonce = r.getString("challengeNonce")
                if (envObj.optString("alg") == "X25519-REMOTE-LOGIN-V2") {
                    val winPubB64 = envObj.optString("winPubKeyB64", "")
                    val hmacSig = envObj.optString("hmacSig", "")
                    if (winPubB64.isNotBlank() &&
                        AegisCrypto.verifyRemoteLoginRequest(ring.approvalMacKey, winPubB64, challengeNonce, hmacSig)
                    ) {
                        out.add(
                            PendingApprovalItem(
                                requestId = r.getString("requestId"),
                                deviceName = r.optString("deviceName", "Windows PC"),
                                actionTitle = "",
                                actionDetail = "",
                                challengeNonce = challengeNonce,
                                actionDigest = AegisCrypto.computeRemoteLoginActionDigest(winPubB64, hmacSig),
                                expiresAt = r.getLong("expiresAt"),
                                isRemoteLogin = true,
                                remoteWinPubKeyB64 = winPubB64,
                            )
                        )
                    }
                    continue
                }
                val env = EncryptedEnvelope.fromJson(envObj)
                val decrypted = JSONObject(AegisCrypto.decryptEnvelope(env, ring))
                out.add(
                    PendingApprovalItem(
                        requestId = r.getString("requestId"),
                        deviceName = r.optString("deviceName", "Windows PC"),
                        actionTitle = decrypted.optString("title", ""),
                        actionDetail = decrypted.optString("detail", ""),
                        challengeNonce = challengeNonce,
                        actionDigest = AegisCrypto.computeEnvelopeActionDigest(env),
                        expiresAt = r.getLong("expiresAt"),
                    )
                )
            } catch (_: Exception) {}
        }
        return out
    }

    fun respondApproval(token: String, ring: DerivedKeyRing, item: PendingApprovalItem, approve: Boolean) {
        val decision = if (approve) "approved" else "denied"
        val wrappedPayload: String? = if (approve && item.isRemoteLogin && !item.remoteWinPubKeyB64.isNullOrBlank()) {
            AegisCrypto.wrapVaultKeyForRemoteLogin(ring, item.remoteWinPubKeyB64, item.challengeNonce)
        } else {
            null
        }
        val payloadDigest = AegisCrypto.computePayloadDigest(wrappedPayload)
        val sig = if (approve) {
            AegisCrypto.signApprovalDecisionV2(
                ring.approvalMacKey,
                item.requestId,
                item.challengeNonce,
                decision,
                item.actionDigest,
                payloadDigest,
            )
        } else {
            ""
        }
        val body = JSONObject()
            .put("requestId", item.requestId)
            .put("decision", decision)
            .put("approverSignature", sig)
        if (wrappedPayload != null) {
            body.put("approverPayload", wrappedPayload)
        }
        postJson("/api/approval/respond", body, token)
    }

    fun revokeAllOtherSessions(token: String, deviceName: String): Pair<Int, String> {
        val res = postJson("/api/security/revoke-all", JSONObject().put("deviceName", deviceName), token)
        return Pair(res.optInt("sessionVersion", 1), res.getString("token"))
    }

    fun unlockAccountLogin(token: String, deviceName: String) {
        postJson("/api/security/unlock-login", JSONObject().put("deviceName", deviceName), token)
    }

    /**
     * Rotates the master password in-place without re-encrypting vault items:
     * 1. Generates a fresh 32-byte salt and derives new KEK + Ed25519 auth keypair.
     * 2. Re-wraps the existing 32-byte `vaultKey` DEK under the new KEK.
     * 3. Signs a fresh `/api/auth/challenge` with the CURRENT Ed25519 private seed.
     * 4. Calls `/api/auth/rekey` with the Bearer token + HMAC headers, receiving a fresh session token
     *    and bumped `sessionVersion` (also clears any server-side login lock).
     */
    fun rekeyMasterPassword(
        email: String,
        currentRing: DerivedKeyRing,
        currentToken: String,
        newMasterPassword: String,
        secretKey: String,
        deviceName: String = "Android",
    ): RekeyResult {
        require(newMasterPassword.length >= 8) { "新主密码至少需要 8 位字符" }
        require(secretKey.isNotBlank()) { "缺少 Secret Key，无法重新派生主密钥" }
        val cleanEmail = email.trim().lowercase()

        val ch = postJson("/api/auth/challenge", JSONObject().put("email", cleanEmail))
        val challenge = ch.getString("challenge")
        val currentSignature = AegisCrypto.signAuthChallenge(currentRing.authEd25519Seed, cleanEmail, challenge)

        val newSalt = AegisCrypto.randomBytes(32)
        val newSaltB64 = AegisCrypto.b64Encode(newSalt)
        val newMaster = try {
            AegisCrypto.deriveMasterKeys(newMasterPassword, secretKey, newSalt)
        } finally {
            newSalt.fill(0)
        }
        val newWrappedVk: WrappedVaultKey
        val newAuthPubKey: String
        val newRing: DerivedKeyRing
        try {
            newWrappedVk = AegisCrypto.wrapVaultKey(currentRing.vaultKey, newMaster.kek, cleanEmail)
            newAuthPubKey = AegisCrypto.b64Encode(newMaster.authPubKey)
            newRing = AegisCrypto.createVaultKeyRing(newMaster, currentRing.vaultKey)
        } finally {
            newMaster.wipe()
        }

        try {
            val res = postJson(
                "/api/auth/rekey",
                JSONObject()
                    .put("currentSignature", currentSignature)
                    .put("newSaltB64", newSaltB64)
                    .put("newAuthPubKey", newAuthPubKey)
                    .put("newWrappedVaultKey", newWrappedVk.toJson())
                    .put("deviceName", deviceName),
                currentToken,
            )
            val freshToken = res.getString("token")
            val nextSessionVersion = res.optInt("sessionVersion", 1)
            return RekeyResult(
                newRing = newRing,
                newSaltB64 = newSaltB64,
                newWrappedVaultKey = newWrappedVk,
                freshToken = freshToken,
                sessionVersion = nextSessionVersion,
                synced = true,
            )
        } catch (e: Exception) {
            newRing.wipe()
            throw e
        }
    }

    /** Offline/local-only master password rotation when no sync server is configured. */
    fun rekeyLocalOnly(
        email: String,
        currentRing: DerivedKeyRing,
        newMasterPassword: String,
        secretKey: String,
    ): RekeyResult {
        require(newMasterPassword.length >= 8) { "新主密码至少需要 8 位字符" }
        require(secretKey.isNotBlank()) { "缺少 Secret Key，无法重新派生主密钥" }
        val cleanEmail = email.trim().lowercase()
        val newSalt = AegisCrypto.randomBytes(32)
        val newSaltB64 = AegisCrypto.b64Encode(newSalt)
        val newMaster = try {
            AegisCrypto.deriveMasterKeys(newMasterPassword, secretKey, newSalt)
        } finally {
            newSalt.fill(0)
        }
        try {
            val newWrappedVk = AegisCrypto.wrapVaultKey(currentRing.vaultKey, newMaster.kek, cleanEmail)
            val newRing = AegisCrypto.createVaultKeyRing(newMaster, currentRing.vaultKey)
            return RekeyResult(
                newRing = newRing,
                newSaltB64 = newSaltB64,
                newWrappedVaultKey = newWrappedVk,
                freshToken = null,
                sessionVersion = 0,
                synced = false,
            )
        } finally {
            newMaster.wipe()
        }
    }

    fun fetchSecurityEvents(token: String): SecurityEventsResponse {
        val res = postJson("/api/security/events", JSONObject(), token)
        val sv = res.optInt("sessionVersion", 1)
        val locked = res.optBoolean("loginLocked", false)
        val arr = res.optJSONArray("events") ?: return SecurityEventsResponse(sv, emptyList(), locked)
        val out = mutableListOf<SecurityEventItem>()
        for (i in 0 until arr.length()) {
            val e = arr.getJSONObject(i)
            out.add(
                SecurityEventItem(
                    id = e.optString("id", "$i"),
                    eventType = e.optString("eventType", "login_ok"),
                    deviceName = e.optString("deviceName", ""),
                    ipCountry = e.optString("ipCountry", "Unknown"),
                    ipCity = e.optString("ipCity", ""),
                    detail = e.optString("detail", ""),
                    createdAt = e.optLong("createdAt", 0L),
                )
            )
        }
        return SecurityEventsResponse(sv, out, locked)
    }
}
