package com.aegisvault.android.net

import com.aegisvault.android.crypto.AegisCrypto
import com.aegisvault.android.crypto.DerivedKeyRing
import com.aegisvault.android.crypto.EncryptedEnvelope
import com.aegisvault.android.crypto.WrappedVaultKey
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.net.URL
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
        val fullUrl = "${baseUrl.trimEnd('/')}$path"
        val rawBody = body.toString()
        val reqBuilder = Request.Builder()
            .url(fullUrl)
            .post(rawBody.toRequestBody(jsonType))
            .header("User-Agent", "AegisVault-Android/2.5 (PureKotlin-V2)")

        if (token != null) {
            val ts = System.currentTimeMillis().toString()
            val nonce = AegisCrypto.b64Encode(AegisCrypto.randomBytes(24))
            val bodyHash = AegisCrypto.b64Encode(
                MessageDigest.getInstance("SHA-256").digest(rawBody.toByteArray(Charsets.UTF_8))
            )
            val urlPath = URL(fullUrl).path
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
