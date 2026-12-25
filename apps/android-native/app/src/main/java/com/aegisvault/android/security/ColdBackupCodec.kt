package com.aegisvault.android.security

import com.aegisvault.android.crypto.AegisCrypto
import com.aegisvault.android.crypto.DerivedKeyRing
import com.aegisvault.android.crypto.EncryptedEnvelope
import com.aegisvault.android.crypto.WrappedVaultKey
import com.aegisvault.android.inspectAuthenticatedRecord
import com.aegisvault.android.net.CloudVaultRecord
import org.json.JSONArray
import org.json.JSONObject

const val COLD_BACKUP_FORMAT_V2 = "aegis-cold-backup-v2"

data class ColdBackupMeta(
    val email: String,
    val saltB64: String,
    val serverUrl: String,
    val localOnly: Boolean,
    val allowInsecureLocal: Boolean,
    val wrappedVaultKey: WrappedVaultKey?,
    val autoSync: Boolean,
    val requirePhoneApproval: Boolean,
    val metaPolicyMac: String?,
    val duressHash: String?,
    val lastPullSince: Long,
    val canaryEnvelope: EncryptedEnvelope?,
)

data class ColdBackupBundle(
    val format: String,
    val exportedAt: Long,
    val meta: ColdBackupMeta,
    val records: List<CloudVaultRecord>,
)

data class ColdBackupRestoreResult(
    val ring: DerivedKeyRing,
    val email: String,
    val saltB64: String,
    val wrappedVaultKey: WrappedVaultKey,
    val canaryEnvelope: EncryptedEnvelope,
    val records: List<CloudVaultRecord>,
    val rejectedCount: Int,
)

/**
 * Interoperable `aegis-cold-backup-v2` encrypted backup codec.
 *
 * Schema matches Windows `ColdBackupBundle` (`apps/native-win/src/models.rs`) field-for-field.
 * Zero plaintext items or master passwords are ever serialized.
 */
object ColdBackupCodec {

    fun exportBundleJson(
        email: String,
        saltB64: String,
        serverUrl: String,
        wrappedVaultKey: WrappedVaultKey,
        canaryEnvelope: EncryptedEnvelope,
        records: List<CloudVaultRecord>,
        lastPullSince: Long = 0L,
        localOnly: Boolean = false,
        exportedAtMs: Long = System.currentTimeMillis(),
    ): String {
        val metaObj = JSONObject()
            .put("email", email.trim().lowercase())
            .put("saltB64", saltB64)
            .put("serverUrl", serverUrl.trim())
            .put("localOnly", localOnly)
            .put("allowInsecureLocal", false)
            .put("wrappedVaultKey", wrappedVaultKey.toJson())
            .put("autoSync", true)
            .put("requirePhoneApproval", false)
            .put("metaPolicyMac", JSONObject.NULL)
            .put("duressHash", JSONObject.NULL)
            .put("lastPullSince", lastPullSince.coerceAtLeast(0L))
            .put("canaryEnvelope", canaryEnvelope.toJson())

        val recArr = JSONArray()
        for (r in records) {
            recArr.put(
                JSONObject()
                    .put("itemId", r.itemId)
                    .put("envelope", r.envelope.toJson())
                    .put("revision", r.revision)
                    .put("deleted", r.deleted)
                    .put("updatedAt", r.updatedAt)
                    .put("dirty", false)
            )
        }

        val root = JSONObject()
            .put("format", COLD_BACKUP_FORMAT_V2)
            .put("exportedAt", exportedAtMs)
            .put("meta", metaObj)
            .put("records", recArr)
        return root.toString(2)
    }

    fun parseBundleJson(rawJson: String): ColdBackupBundle {
        val root = try {
            JSONObject(rawJson)
        } catch (e: Exception) {
            throw IllegalArgumentException("备份文件不是有效的 JSON 格式", e)
        }
        val format = root.optString("format", "")
        if (format != COLD_BACKUP_FORMAT_V2) {
            throw IllegalArgumentException("不支持的备份格式：$format（仅支持 $COLD_BACKUP_FORMAT_V2）")
        }
        val metaObj = root.optJSONObject("meta")
            ?: throw IllegalArgumentException("备份文件缺少 meta 元数据")
        val email = metaObj.optString("email", "").trim().lowercase()
        val saltB64 = metaObj.optString("saltB64", "").trim()
        if (email.isEmpty() || saltB64.isEmpty()) {
            throw IllegalArgumentException("备份文件缺少邮箱或盐值元数据")
        }
        val wrappedVk = metaObj.optJSONObject("wrappedVaultKey")?.let { WrappedVaultKey.fromJson(it) }
            ?: throw IllegalArgumentException("备份文件缺少 wrappedVaultKey")
        val canary = metaObj.optJSONObject("canaryEnvelope")?.let { EncryptedEnvelope.fromJson(it) }
            ?: throw IllegalArgumentException("备份文件缺少 canaryEnvelope 校验信封")

        val meta = ColdBackupMeta(
            email = email,
            saltB64 = saltB64,
            serverUrl = metaObj.optString("serverUrl", ""),
            localOnly = metaObj.optBoolean("localOnly", false),
            allowInsecureLocal = metaObj.optBoolean("allowInsecureLocal", false),
            wrappedVaultKey = wrappedVk,
            autoSync = metaObj.optBoolean("autoSync", true),
            requirePhoneApproval = metaObj.optBoolean("requirePhoneApproval", false),
            metaPolicyMac = metaObj.optString("metaPolicyMac", "").takeIf { !metaObj.isNull("metaPolicyMac") && it.isNotEmpty() },
            duressHash = metaObj.optString("duressHash", "").takeIf { !metaObj.isNull("duressHash") && it.isNotEmpty() },
            lastPullSince = metaObj.optLong("lastPullSince", 0L).coerceAtLeast(0L),
            canaryEnvelope = canary,
        )

        val arr = root.optJSONArray("records") ?: JSONArray()
        val records = ArrayList<CloudVaultRecord>(arr.length())
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            val itemId = o.getString("itemId")
            val env = EncryptedEnvelope.fromJson(o.getJSONObject("envelope"))
            records.add(
                CloudVaultRecord(
                    itemId = itemId,
                    envelope = env,
                    revision = o.optLong("revision", 1L),
                    deleted = o.optBoolean("deleted", false),
                    updatedAt = o.optLong("updatedAt", 0L),
                )
            )
        }

        return ColdBackupBundle(
            format = format,
            exportedAt = root.optLong("exportedAt", 0L),
            meta = meta,
            records = records,
        )
    }

    /**
     * Unwraps VaultKey, verifies the canary envelope, and authenticates all records
     * (rejecting tampered envelopes or fake deletions). Wipes intermediate KDF material immediately.
     */
    fun unlockBundle(
        bundle: ColdBackupBundle,
        masterPassword: String,
        secretKey: String,
    ): ColdBackupRestoreResult {
        val wrappedVk = bundle.meta.wrappedVaultKey
            ?: throw IllegalArgumentException("备份文件缺少 wrappedVaultKey")
        val canary = bundle.meta.canaryEnvelope
            ?: throw IllegalArgumentException("备份文件缺少 canaryEnvelope")
        val salt = try {
            AegisCrypto.b64Decode(bundle.meta.saltB64)
        } catch (e: Exception) {
            throw IllegalArgumentException("备份文件盐值编码无效", e)
        }
        val master = AegisCrypto.deriveMasterKeys(masterPassword, secretKey, salt)
        val vk: ByteArray
        try {
            vk = try {
                AegisCrypto.unwrapVaultKey(wrappedVk, master.kek, bundle.meta.email)
            } catch (e: Exception) {
                throw SecurityException("主密码或 Secret Key 无法解包备份密钥", e)
            }
        } catch (e: Exception) {
            master.wipe()
            throw e
        }

        val ring = try {
            AegisCrypto.createVaultKeyRing(master, vk)
        } finally {
            master.wipe()
            vk.fill(0)
        }

        if (!AegisCrypto.verifyCanary(canary, ring)) {
            ring.wipe()
            throw SecurityException("备份校验信封（Canary）验证失败，文件可能已损坏或密钥不匹配")
        }

        val verified = ArrayList<CloudVaultRecord>(bundle.records.size)
        var rejected = 0
        for (rec in bundle.records) {
            val inspected = inspectAuthenticatedRecord(rec, ring)
            if (inspected == null) {
                rejected++
                continue
            }
            val (isShredded, _) = inspected
            verified.add(if (isShredded) rec.copy(deleted = true) else rec)
        }

        return ColdBackupRestoreResult(
            ring = ring,
            email = bundle.meta.email,
            saltB64 = bundle.meta.saltB64,
            wrappedVaultKey = wrappedVk,
            canaryEnvelope = canary,
            records = verified,
            rejectedCount = rejected,
        )
    }

    /**
     * Re-encrypts authenticated live records from `sourceRing` under `targetRing` so backups
     * from a different vault key can be merged cleanly without leaking plaintext to disk.
     */
    fun reencryptLiveRecordsForTarget(
        sourceRecords: List<CloudVaultRecord>,
        sourceRing: DerivedKeyRing,
        targetRing: DerivedKeyRing,
    ): List<CloudVaultRecord> {
        val out = ArrayList<CloudVaultRecord>(sourceRecords.size)
        for (rec in sourceRecords) {
            val inspected = inspectAuthenticatedRecord(rec, sourceRing) ?: continue
            val (isShredded, _) = inspected
            if (isShredded || rec.deleted) continue
            val plainJson = AegisCrypto.decryptEnvelopeForItem(rec.envelope, rec.itemId, sourceRing)
            val reencrypted = AegisCrypto.encryptEnvelope(plainJson, rec.itemId, targetRing)
            out.add(
                CloudVaultRecord(
                    itemId = rec.itemId,
                    envelope = reencrypted,
                    revision = rec.revision,
                    deleted = false,
                    updatedAt = rec.updatedAt,
                )
            )
        }
        return out
    }
}
