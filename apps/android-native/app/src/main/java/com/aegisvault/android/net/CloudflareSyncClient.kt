package com.aegisvault.android.net

import com.aegisvault.android.crypto.AegisCrypto
import com.aegisvault.android.crypto.DerivedKeyRing
import com.aegisvault.android.crypto.EncryptedEnvelope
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

class UnauthorizedException(message: String) : IllegalStateException(message)
class SessionRevokedException(message: String) : IllegalStateException(message)
class AccountLoginLockedException(message: String, val lockedAt: Long? = null) : IllegalStateException(message)
class SyncConflictException(val serverRevision: Long, message: String) : IllegalStateException(message)

/**
 * Hardened OkHttp client with strict HTTPS/TLS 1.2+ and HMAC-SHA-256 anti-replay headers
 * matching our Cloudflare Worker (respects OS VPN/proxy while keeping strict cert verification).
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
            .header("User-Agent", "AegisVault-Android/2.0 (PureKotlin-ZeroWebView)")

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
                val baseMsg = json.optString("error", "HTTP 401 Unauthorized")
                if (json.optBoolean("revoked", false)) {
                    throw SessionRevokedException(baseMsg)
                }
                throw UnauthorizedException(baseMsg)
            }
            if (resp.code == 423 && json.optBoolean("locked", false)) {
                val baseMsg = json.optString("error", "账号已因安全熔断锁定新设备登录")
                val lockedAt = if (json.has("lockedAt") && !json.isNull("lockedAt")) json.optLong("lockedAt") else null
                throw AccountLoginLockedException(baseMsg, lockedAt)
            }
            if (!resp.isSuccessful) {
                throw IllegalStateException(json.optString("error", "HTTP ${resp.code}"))
            }
            return json
        }
    }

    /** Silently authenticates using an existing DerivedKeyRing (for persistent login & 12h auto-renewal). */
    fun authenticateWithRing(email: String, ring: DerivedKeyRing): String {
        val cleanEmail = email.trim().lowercase()
        val ch = postJson("/api/auth/challenge", JSONObject().put("email", cleanEmail))
        val sig = AegisCrypto.signAuthChallenge(ring.authKey, cleanEmail, ch.getString("challenge"))
        val ver = postJson("/api/auth/verify", JSONObject().put("email", cleanEmail).put("signature", sig))
        return ver.getString("token")
    }

    fun registerAndAuthenticate(email: String, masterPassword: String, secretKey: String): AuthLoginResult {
        val cleanEmail = email.trim().lowercase()
        val salt = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
        val saltB64 = AegisCrypto.b64Encode(salt)
        val ring = AegisCrypto.deriveKeyRing(masterPassword, secretKey, salt)
        try {
            val verifier = AegisCrypto.computeAuthVerifier(ring.authKey, cleanEmail)
            try {
                postJson(
                    "/api/auth/register",
                    JSONObject()
                        .put("email", cleanEmail)
                        .put("saltB64", saltB64)
                        .put("authVerifier", verifier)
                )
            } catch (e: Exception) {
                if (e.message?.contains("already", ignoreCase = true) == true || e.message?.contains("409") == true) {
                    throw IllegalStateException("该邮箱已在云端注册，请切换到「登录已有账号」")
                }
                throw e
            }
            val token = authenticateWithRing(cleanEmail, ring)
            return AuthLoginResult(ring, token, saltB64, emptyList())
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
            throw AccountLoginLockedException(
                "该账号已因远程熔断或胁迫触发被锁定登录，请先在受信任设备上修改主密码或手动解除锁定",
                e.lockedAt
            )
        } catch (e: Exception) {
            if (e.message?.contains("not found", ignoreCase = true) == true || e.message?.contains("404") == true) {
                throw IllegalStateException("云端未找到该账号：请先在电脑端点击「云同步」，或在此切换到「注册新账号」")
            }
            throw e
        }
        val saltB64 = ch.getString("saltB64")
        val salt = AegisCrypto.b64Decode(saltB64)
        val ring = AegisCrypto.deriveKeyRing(masterPassword, secretKey, salt)
        try {
            val sig = AegisCrypto.signAuthChallenge(ring.authKey, cleanEmail, ch.getString("challenge"))
            val ver = postJson("/api/auth/verify", JSONObject().put("email", cleanEmail).put("signature", sig))
            val token = ver.getString("token")
            val records = pullAllRecords(token, 0L)
            return AuthLoginResult(ring, token, saltB64, records)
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
            // Reject cross-item envelope transplant if outer record itemId mismatches envelope.itemId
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

    /**
     * Pushes an encrypted envelope with optimistic concurrency (`baseRevision`).
     * Never silently overwrites newer edits from another device: throws [SyncConflictException]
     * so the UI refreshes the latest cloud version and prevents accidental data loss.
     */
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
            throw SyncConflictException(
                serverRev,
                "检测到另一台设备刚刚更新了该条目，已自动同步最新版本，请核对后再保存"
            )
        }
        val accepted = res.optJSONArray("accepted")
        if (accepted != null && accepted.length() > 0) {
            return accepted.getJSONObject(0).optLong("revision", baseRevision + 1)
        }
        throw IllegalStateException("云端同步未接受该条记录，请重试")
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
                if (envObj.optString("alg") == "X25519-REMOTE-LOGIN-V1") {
                    val winPubB64 = envObj.optString("winPubKeyB64", "")
                    val hmacSig = envObj.optString("hmacSig", "")
                    if (winPubB64.isNotBlank() &&
                        AegisCrypto.verifyRemoteLoginRequest(ring.authKey, winPubB64, challengeNonce, hmacSig)
                    ) {
                        out.add(
                            PendingApprovalItem(
                                requestId = r.getString("requestId"),
                                deviceName = r.optString("deviceName", "Windows PC"),
                                actionTitle = "Windows 电脑请求一键免密登录",
                                actionDetail = "验证扫脸或锁屏密码后，将通过 X25519 端到端加密通道安全放行电脑端解锁（Cloudflare 无法窥探）",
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
                        actionTitle = decrypted.optString("title", "电脑端高敏操作请求"),
                        actionDetail = decrypted.optString("detail", ""),
                        challengeNonce = challengeNonce,
                        actionDigest = AegisCrypto.computeEnvelopeActionDigest(env),
                        expiresAt = r.getLong("expiresAt"),
                    )
                )
            } catch (_: Exception) {
                // Skip undecryptable or unauthenticated foreign request
            }
        }
        return out
    }

    fun respondApproval(token: String, ring: DerivedKeyRing, item: PendingApprovalItem, approve: Boolean) {
        val decision = if (approve) "approved" else "denied"
        val wrappedPayload: String? = if (approve && item.isRemoteLogin && !item.remoteWinPubKeyB64.isNullOrBlank()) {
            AegisCrypto.wrapKeysForRemoteLogin(ring, item.remoteWinPubKeyB64, item.challengeNonce)
        } else {
            null
        }
        val payloadDigest = AegisCrypto.computePayloadDigest(wrappedPayload)
        val sig = if (approve) {
            AegisCrypto.signApprovalDecisionV2(
                ring.authKey,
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

    /** Active Defense: Remote Kill-Switch — revokes all other sessions (Windows PCs) within seconds. */
    fun revokeAllOtherSessions(token: String, deviceName: String): Pair<Int, String> {
        val res = postJson(
            "/api/security/revoke-all",
            JSONObject().put("deviceName", deviceName),
            token,
        )
        return Pair(res.optInt("sessionVersion", 1), res.getString("token"))
    }

    /** Active Defense: Explicit recovery unlock on a surviving trusted session after remote revoke. */
    fun unlockAccountLogin(token: String, deviceName: String) {
        postJson(
            "/api/security/unlock-login",
            JSONObject().put("deviceName", deviceName),
            token,
        )
    }

    /** Active Defense: Fetch recent Cloudflare edge security audit events & current session version. */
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
                    deviceName = e.optString("deviceName", "未知设备"),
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
