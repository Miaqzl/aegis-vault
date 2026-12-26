package com.aegisvault.android.security

import android.app.Activity
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.view.WindowManager
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.aegisvault.android.R
import com.aegisvault.android.crypto.AegisCrypto
import com.aegisvault.android.crypto.DerivedKeyRing
import com.aegisvault.android.crypto.EncryptedEnvelope
import com.aegisvault.android.crypto.WrappedVaultKey
import com.aegisvault.android.net.CloudVaultRecord
import com.aegisvault.android.sync.OutboxEntry
import com.aegisvault.android.sync.OutboxFileData
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

data class OfflineVaultCache(
    val email: String,
    val saltB64: String,
    val wrappedVaultKey: WrappedVaultKey?,
    val canaryEnvelope: EncryptedEnvelope?,
    val records: List<CloudVaultRecord>,
    val lastPullSince: Long = 0L,
)

object AndroidSecurity {
    private const val KEYSTORE_ALIAS = "aegis_vault_hw_secret_key_v2"
    private const val KEYSTORE_AUTH_ALIAS = "aegis_vault_hw_auth_key_v2"
    private const val PREF_NAME = "aegis_hw_vault_v2"
    private const val KEY_BLOB = "sk_hw_blob"
    private const val RING_BLOB = "ring_hw_blob_v2"
    private const val RING_AUTH_BLOB = "ring_hw_auth_blob_v2"
    private const val OFFLINE_CACHE_FILE = "vault_cache_v2.json"
    private const val WRITE_OUTBOX_FILE = "vault_outbox_v2.json"

    private const val UI_PREF_NAME = "aegis_ui_prefs_v2"
    val DEFAULT_SERVER_URL: String = com.aegisvault.android.BuildConfig.DEFAULT_SERVER_URL

    fun enableFlagSecure(activity: Activity) {
        activity.window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
    }

    /**
     * Copies secret with Android 13+ EXTRA_IS_SENSITIVE flag and hash-checked 20s auto-clear:
     * NEVER clobbers newer text copied by the user from another app!
     */
    fun copySensitiveClipboard(context: Context, label: String, secret: String, clearAfterSec: Long = 20) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val expectedHash = AegisCrypto.sha256B64(secret)
        val clip = ClipData.newPlainText(label, secret)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        cm.setPrimaryClip(clip)
        Handler(Looper.getMainLooper()).postDelayed({
            try {
                val curText = cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString()
                if (curText != null && AegisCrypto.sha256B64(curText) == expectedHash) {
                    clearClipboardNow(context)
                }
            } catch (_: Exception) {}
        }, clearAfterSec * 1000)
    }

    fun clearClipboardNow(context: Context) {
        try {
            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                cm.clearPrimaryClip()
            } else {
                cm.setPrimaryClip(ClipData.newPlainText("", ""))
            }
        } catch (_: Exception) {}
    }

    fun authenticateBiometric(
        activity: FragmentActivity,
        title: String,
        subtitle: String,
        requireHardwareStrong: Boolean = false,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ) {
        val authenticators = if (requireHardwareStrong && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL
        } else {
            BiometricManager.Authenticators.BIOMETRIC_WEAK or BiometricManager.Authenticators.DEVICE_CREDENTIAL
        }
        val bm = BiometricManager.from(activity)
        if (bm.canAuthenticate(authenticators) != BiometricManager.BIOMETRIC_SUCCESS) {
            onError(activity.getString(R.string.auth_err_biometric_unavailable))
            return
        }
        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(activity, executor, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                onSuccess()
            }
            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                onError(errString.toString())
            }
        })
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setAllowedAuthenticators(authenticators)
            .build()
        prompt.authenticate(info)
    }

    private fun getOrCreateKeystoreKey(alias: String, requireUserAuth: Boolean): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
        if (requireUserAuth) {
            builder.setUserAuthenticationRequired(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(
                    15,
                    KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
                )
            } else {
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(15)
            }
        }
        gen.init(builder.build())
        return gen.generateKey()
    }

    private fun encryptWithKeystore(plain: ByteArray, alias: String = KEYSTORE_ALIAS, requireUserAuth: Boolean = false): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKeystoreKey(alias, requireUserAuth))
        val ct = cipher.doFinal(plain)
        return Base64.encodeToString(cipher.iv, Base64.NO_WRAP) + "." + Base64.encodeToString(ct, Base64.NO_WRAP)
    }

    private fun decryptWithKeystore(packed: String, alias: String = KEYSTORE_ALIAS, requireUserAuth: Boolean = false): ByteArray? {
        val parts = packed.split(".")
        if (parts.size != 2) return null
        val iv = Base64.decode(parts[0], Base64.NO_WRAP)
        val ct = Base64.decode(parts[1], Base64.NO_WRAP)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKeystoreKey(alias, requireUserAuth), GCMParameterSpec(128, iv))
        return cipher.doFinal(ct)
    }

    fun saveSecretKeyHardware(context: Context, secretKey: String) {
        val bytes = secretKey.toByteArray(Charsets.UTF_8)
        try {
            val packed = encryptWithKeystore(bytes)
            context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().putString(KEY_BLOB, packed).commit()
        } finally {
            bytes.fill(0)
        }
    }

    fun loadSecretKeyHardware(context: Context): String? {
        val packed = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).getString(KEY_BLOB, null) ?: return null
        return try {
            val plain = decryptWithKeystore(packed) ?: return null
            val str = String(plain, Charsets.UTF_8)
            plain.fill(0)
            str
        } catch (_: Exception) {
            null
        }
    }

    /** Seals 96-byte v2 VaultKeyRing (`authEd25519Seed || approvalMacKey || vaultKey`) in Android Keystore. */
    fun saveKeyRingHardware(context: Context, ring: DerivedKeyRing, requireHardwareAuth: Boolean = false) {
        val raw = ByteArray(96)
        try {
            System.arraycopy(ring.authEd25519Seed, 0, raw, 0, 32)
            System.arraycopy(ring.approvalMacKey, 0, raw, 32, 32)
            System.arraycopy(ring.vaultKey, 0, raw, 64, 32)
            val sp = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit()
            if (requireHardwareAuth) {
                val packed = encryptWithKeystore(raw, KEYSTORE_AUTH_ALIAS, requireUserAuth = true)
                sp.putString(RING_AUTH_BLOB, packed).remove(RING_BLOB).commit()
            } else {
                val packed = encryptWithKeystore(raw, KEYSTORE_ALIAS, requireUserAuth = false)
                sp.putString(RING_BLOB, packed).remove(RING_AUTH_BLOB).commit()
            }
        } finally {
            raw.fill(0)
        }
    }

    fun isKeyRingHardwareAuthGated(context: Context): Boolean =
        !context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).getString(RING_AUTH_BLOB, null).isNullOrBlank()

    fun loadKeyRingHardware(context: Context): DerivedKeyRing? {
        val sp = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val authPacked = sp.getString(RING_AUTH_BLOB, null)
        val (packed, alias, reqAuth) = if (!authPacked.isNullOrBlank()) {
            Triple(authPacked, KEYSTORE_AUTH_ALIAS, true)
        } else {
            val plainPacked = sp.getString(RING_BLOB, null) ?: return null
            Triple(plainPacked, KEYSTORE_ALIAS, false)
        }
        return try {
            val raw = decryptWithKeystore(packed, alias, reqAuth) ?: return null
            if (raw.size != 96) {
                raw.fill(0)
                return null
            }
            val ring = DerivedKeyRing(
                authEd25519Seed = raw.copyOfRange(0, 32),
                approvalMacKey = raw.copyOfRange(32, 64),
                vaultKey = raw.copyOfRange(64, 96),
            )
            raw.fill(0)
            ring
        } catch (_: Exception) {
            null
        }
    }

    fun hasKeyRingHardware(context: Context): Boolean {
        val sp = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        return !sp.getString(RING_AUTH_BLOB, null).isNullOrBlank() ||
            !sp.getString(RING_BLOB, null).isNullOrBlank()
    }

    fun clearKeyRingHardware(context: Context) {
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit()
            .remove(RING_BLOB)
            .remove(RING_AUTH_BLOB)
            .commit()
    }

    fun saveEmail(context: Context, email: String) {
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
            .edit().putString("saved_email", email.trim().lowercase()).commit()
    }

    fun loadEmail(context: Context): String =
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).getString("saved_email", "") ?: ""

    fun saveThemePrefs(context: Context, seedName: String, darkMode: Boolean) {
        context.getSharedPreferences(UI_PREF_NAME, Context.MODE_PRIVATE)
            .edit().putString("m3_seed", seedName).putBoolean("m3_dark", darkMode).commit()
    }

    fun loadThemePrefs(context: Context): Pair<String, Boolean> {
        val sp = context.getSharedPreferences(UI_PREF_NAME, Context.MODE_PRIVATE)
        return Pair(sp.getString("m3_seed", "PURE_WHITE") ?: "PURE_WHITE", sp.getBoolean("m3_dark", false))
    }

    fun saveServerUrl(context: Context, url: String) {
        val clean = url.trim().ifBlank { DEFAULT_SERVER_URL }
        val prev = loadServerUrl(context)
        context.getSharedPreferences(UI_PREF_NAME, Context.MODE_PRIVATE)
            .edit().putString("server_url", clean).commit()
        if (prev.trimEnd('/') != clean.trimEnd('/')) {
            resetOfflineCacheCursor(context)
        }
    }

    fun loadServerUrl(context: Context): String =
        context.getSharedPreferences(UI_PREF_NAME, Context.MODE_PRIVATE)
            .getString("server_url", DEFAULT_SERVER_URL)?.takeIf { it.isNotBlank() } ?: DEFAULT_SERVER_URL

    fun saveBackupServerUrl(context: Context, url: String) {
        val clean = url.trim().trimEnd('/')
        context.getSharedPreferences(UI_PREF_NAME, Context.MODE_PRIVATE)
            .edit().putString("backup_server_url", clean).commit()
    }

    fun loadBackupServerUrl(context: Context): String =
        context.getSharedPreferences(UI_PREF_NAME, Context.MODE_PRIVATE)
            .getString("backup_server_url", "")?.trim().orEmpty()

    fun savePersistentLogin(context: Context, enabled: Boolean) {
        context.getSharedPreferences(UI_PREF_NAME, Context.MODE_PRIVATE)
            .edit().putBoolean("persistent_login", enabled).commit()
    }

    fun loadPersistentLogin(context: Context): Boolean =
        context.getSharedPreferences(UI_PREF_NAME, Context.MODE_PRIVATE).getBoolean("persistent_login", true)

    fun saveRequireBiometricOnOpen(context: Context, enabled: Boolean) {
        context.getSharedPreferences(UI_PREF_NAME, Context.MODE_PRIVATE)
            .edit().putBoolean("require_biometric_on_open", enabled).commit()
    }

    fun loadRequireBiometricOnOpen(context: Context): Boolean =
        context.getSharedPreferences(UI_PREF_NAME, Context.MODE_PRIVATE).getBoolean("require_biometric_on_open", false)

    /** Crash-safe atomic write with fsync + backup rotation. */
    private fun atomicWriteFile(file: File, text: String) {
        val tmp = File(file.parentFile, "${file.name}.tmp")
        val bak = File(file.parentFile, "${file.name}.bak")
        if (file.exists()) {
            try { file.copyTo(bak, overwrite = true) } catch (_: Exception) {}
        }
        FileOutputStream(tmp).use { fos ->
            fos.write(text.toByteArray(Charsets.UTF_8))
            fos.fd.sync()
        }
        if (!tmp.renameTo(file)) {
            file.writeText(text, Charsets.UTF_8)
            tmp.delete()
        }
    }

    fun saveOfflineCache(
        context: Context,
        email: String,
        saltB64: String,
        wrappedVaultKey: WrappedVaultKey?,
        canaryEnvelope: EncryptedEnvelope?,
        records: List<CloudVaultRecord>,
        lastPullSince: Long = 0L,
    ) {
        saveOfflineCacheToFile(
            File(context.filesDir, OFFLINE_CACHE_FILE),
            email,
            saltB64,
            wrappedVaultKey,
            canaryEnvelope,
            records,
            lastPullSince,
        )
    }

    internal fun saveOfflineCacheToFile(
        file: File,
        email: String,
        saltB64: String,
        wrappedVaultKey: WrappedVaultKey?,
        canaryEnvelope: EncryptedEnvelope?,
        records: List<CloudVaultRecord>,
        lastPullSince: Long = 0L,
    ) {
        try {
            val arr = JSONArray()
            for (r in records) {
                arr.put(
                    JSONObject()
                        .put("itemId", r.itemId)
                        .put("envelope", r.envelope.toJson())
                        .put("revision", r.revision)
                        .put("deleted", r.deleted)
                        .put("updatedAt", r.updatedAt)
                )
            }
            val root = JSONObject()
                .put("email", email.trim().lowercase())
                .put("saltB64", saltB64)
                .put("updatedAt", System.currentTimeMillis())
                .put("lastPullSince", lastPullSince.coerceAtLeast(0L))
                .put("records", arr)
            if (wrappedVaultKey != null) root.put("wrappedVaultKey", wrappedVaultKey.toJson())
            if (canaryEnvelope != null) root.put("canaryEnvelope", canaryEnvelope.toJson())
            atomicWriteFile(file, root.toString())
        } catch (_: Exception) {}
    }

    fun resetOfflineCacheCursor(context: Context) {
        resetOfflineCacheCursorInFile(File(context.filesDir, OFFLINE_CACHE_FILE))
    }

    internal fun resetOfflineCacheCursorInFile(file: File) {
        try {
            if (!file.exists()) return
            val root = JSONObject(file.readText(Charsets.UTF_8))
            root.put("lastPullSince", 0L)
            atomicWriteFile(file, root.toString())
        } catch (_: Exception) {}
    }

    fun loadOfflineCache(context: Context): OfflineVaultCache? =
        loadOfflineCacheFromFile(File(context.filesDir, OFFLINE_CACHE_FILE))

    internal fun loadOfflineCacheFromFile(file: File): OfflineVaultCache? {
        val candidates = listOf(file, File(file.parentFile, "${file.name}.bak"))
        for (cand in candidates) {
            if (!cand.exists()) continue
            try {
                val root = JSONObject(cand.readText(Charsets.UTF_8))
                val email = root.optString("email", "")
                val saltB64 = root.optString("saltB64", "")
                val lastPullSince = root.optLong("lastPullSince", 0L).coerceAtLeast(0L)
                val wvk = root.optJSONObject("wrappedVaultKey")?.let { WrappedVaultKey.fromJson(it) }
                val canary = root.optJSONObject("canaryEnvelope")?.let { EncryptedEnvelope.fromJson(it) }
                val arr = root.optJSONArray("records") ?: JSONArray()
                val recs = ArrayList<CloudVaultRecord>(arr.length())
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    recs.add(
                        CloudVaultRecord(
                            itemId = o.getString("itemId"),
                            envelope = EncryptedEnvelope.fromJson(o.getJSONObject("envelope")),
                            revision = o.optLong("revision", 1L),
                            deleted = o.optBoolean("deleted", false),
                            updatedAt = o.optLong("updatedAt", 0L),
                        )
                    )
                }
                return OfflineVaultCache(email, saltB64, wvk, canary, recs, lastPullSince)
            } catch (_: Exception) {
                continue
            }
        }
        return null
    }

    fun saveWriteOutbox(context: Context, email: String, entries: List<OutboxEntry>) {
        saveWriteOutboxToFile(File(context.filesDir, WRITE_OUTBOX_FILE), email, entries)
    }

    internal fun saveWriteOutboxToFile(file: File, email: String, entries: List<OutboxEntry>) {
        try {
            val arr = JSONArray()
            for (e in entries) {
                arr.put(
                    JSONObject()
                        .put("itemId", e.itemId)
                        .put("envelope", e.envelope.toJson())
                        .put("baseRevision", e.baseRevision)
                        .put("deleted", e.deleted)
                        .put("updatedAt", e.updatedAt)
                )
            }
            val root = JSONObject()
                .put("email", email.trim().lowercase())
                .put("updatedAt", System.currentTimeMillis())
                .put("entries", arr)
            atomicWriteFile(file, root.toString())
        } catch (_: Exception) {}
    }

    fun loadWriteOutbox(context: Context): OutboxFileData? =
        loadWriteOutboxFromFile(File(context.filesDir, WRITE_OUTBOX_FILE))

    internal fun loadWriteOutboxFromFile(file: File): OutboxFileData? {
        val candidates = listOf(file, File(file.parentFile, "${file.name}.bak"))
        for (cand in candidates) {
            if (!cand.exists()) continue
            try {
                val root = JSONObject(cand.readText(Charsets.UTF_8))
                val email = root.optString("email", "")
                val arr = root.optJSONArray("entries") ?: JSONArray()
                val out = ArrayList<OutboxEntry>(arr.length())
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    val itemId = o.getString("itemId")
                    val env = EncryptedEnvelope.fromJson(o.getJSONObject("envelope"))
                    if (itemId != env.itemId) continue
                    out.add(
                        OutboxEntry(
                            itemId = itemId,
                            envelope = env,
                            baseRevision = o.optLong("baseRevision", 0L),
                            deleted = o.optBoolean("deleted", false),
                            updatedAt = o.optLong("updatedAt", 0L),
                        )
                    )
                }
                return OutboxFileData(email = email, entries = out)
            } catch (_: Exception) {
                continue
            }
        }
        return null
    }

    fun clearWriteOutbox(context: Context) {
        clearWriteOutboxFiles(File(context.filesDir, WRITE_OUTBOX_FILE))
    }

    internal fun clearWriteOutboxFiles(file: File) {
        try {
            file.delete()
            File(file.parentFile, "${file.name}.bak").delete()
            File(file.parentFile, "${file.name}.tmp").delete()
        } catch (_: Exception) {}
    }

    fun clearOfflineCache(context: Context) {
        try {
            File(context.filesDir, OFFLINE_CACHE_FILE).delete()
            File(context.filesDir, "$OFFLINE_CACHE_FILE.bak").delete()
            File(context.filesDir, "$OFFLINE_CACHE_FILE.tmp").delete()
        } catch (_: Exception) {}
        clearWriteOutbox(context)
    }

    fun clearAccountData(context: Context) {
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().clear().commit()
        clearOfflineCache(context)
        clearWriteOutbox(context)
        try {
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (ks.containsAlias(KEYSTORE_ALIAS)) ks.deleteEntry(KEYSTORE_ALIAS)
            if (ks.containsAlias(KEYSTORE_AUTH_ALIAS)) ks.deleteEntry(KEYSTORE_AUTH_ALIAS)
        } catch (_: Exception) {}
        clearClipboardNow(context)
    }
}
