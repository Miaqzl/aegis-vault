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
import com.aegisvault.android.crypto.DerivedKeyRing
import com.aegisvault.android.crypto.EncryptedEnvelope
import com.aegisvault.android.net.CloudVaultRecord
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

data class OfflineVaultCache(
    val email: String,
    val saltB64: String,
    val canaryEnvelope: EncryptedEnvelope?,
    val records: List<CloudVaultRecord>,
    val lastPullSince: Long = 0L,
)

object AndroidSecurity {
    private const val KEYSTORE_ALIAS = "aegis_vault_hw_secret_key_v1"
    private const val KEYSTORE_AUTH_ALIAS = "aegis_vault_hw_auth_key_v2"
    private const val PREF_NAME = "aegis_hw_vault"
    private const val KEY_BLOB = "sk_hw_blob"
    private const val RING_BLOB = "ring_hw_blob"
    private const val RING_AUTH_BLOB = "ring_hw_auth_blob"
    private const val OFFLINE_CACHE_FILE = "vault_cache.json"

    private const val UI_PREF_NAME = "aegis_ui_prefs"
    val DEFAULT_SERVER_URL: String = com.aegisvault.android.BuildConfig.DEFAULT_SERVER_URL

    /** Blocks screenshots, screen recording, and hides recent-apps thumbnail preview. */
    fun enableFlagSecure(activity: Activity) {
        activity.window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
    }

    /** Copies secret with Android 13+ EXTRA_IS_SENSITIVE flag and auto-clears after 20s. */
    fun copySensitiveClipboard(context: Context, label: String, secret: String, clearAfterSec: Long = 20) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText(label, secret)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        cm.setPrimaryClip(clip)
        Handler(Looper.getMainLooper()).postDelayed({
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    cm.clearPrimaryClip()
                } else {
                    cm.setPrimaryClip(ClipData.newPlainText("", ""))
                }
            } catch (_: Exception) {}
        }, clearAfterSec * 1000)
    }

    /**
     * Triggers BiometricPrompt.
     * - When `requireHardwareStrong` is true (unlocking a Keystore TEE user-auth-gated key),
     *   uses BIOMETRIC_STRONG | DEVICE_CREDENTIAL so the OS Keystore TEE strictly authorizes decryption.
     * - Otherwise uses BIOMETRIC_WEAK | DEVICE_CREDENTIAL to prioritize 2D Face Unlock + Screen PIN.
     */
    fun authenticateBiometric(
        activity: FragmentActivity,
        title: String,
        subtitle: String,
        requireHardwareStrong: Boolean = false,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ) {
        val authenticators = if (requireHardwareStrong) {
            BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL
        } else {
            BiometricManager.Authenticators.BIOMETRIC_WEAK or BiometricManager.Authenticators.DEVICE_CREDENTIAL
        }
        val bm = BiometricManager.from(activity)
        val canAuth = bm.canAuthenticate(authenticators)
        if (canAuth != BiometricManager.BIOMETRIC_SUCCESS) {
            onError("当前设备未设置生物识别或锁屏密码，请先在系统安全设置中开启")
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

    /**
     * Seals 128-byte DerivedKeyRing into Android Keystore hardware AES-256-GCM.
     * When `requireHardwareAuth` is true, seals under `KEYSTORE_AUTH_ALIAS` (TEE-enforced
     * `setUserAuthenticationRequired(true)`) and deletes the non-auth blob so decryption is
     * mathematically blocked by the Android OS Keystore until the user authenticates.
     */
    fun saveKeyRingHardware(context: Context, ring: DerivedKeyRing, requireHardwareAuth: Boolean = false) {
        val raw = ByteArray(128)
        try {
            System.arraycopy(ring.authKey, 0, raw, 0, 32)
            System.arraycopy(ring.innerKey, 0, raw, 32, 32)
            System.arraycopy(ring.customKey, 0, raw, 64, 32)
            System.arraycopy(ring.outerKey, 0, raw, 96, 32)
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
            if (raw.size != 128) {
                raw.fill(0)
                return null
            }
            val ring = DerivedKeyRing(
                authKey = raw.copyOfRange(0, 32),
                innerKey = raw.copyOfRange(32, 64),
                customKey = raw.copyOfRange(64, 96),
                outerKey = raw.copyOfRange(96, 128),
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
            .edit()
            .putString("saved_email", email.trim().lowercase())
            .commit()
    }

    fun loadEmail(context: Context): String {
        return context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
            .getString("saved_email", "") ?: ""
    }

    fun saveThemePrefs(context: Context, seedName: String, darkMode: Boolean) {
        context.getSharedPreferences(UI_PREF_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString("m3_seed", seedName)
            .putBoolean("m3_dark", darkMode)
            .commit()
    }

    fun loadThemePrefs(context: Context): Pair<String, Boolean> {
        val sp = context.getSharedPreferences(UI_PREF_NAME, Context.MODE_PRIVATE)
        return Pair(sp.getString("m3_seed", "INDIGO") ?: "INDIGO", sp.getBoolean("m3_dark", false))
    }

    fun saveServerUrl(context: Context, url: String) {
        val clean = url.trim().ifBlank { DEFAULT_SERVER_URL }
        val prev = loadServerUrl(context)
        context.getSharedPreferences(UI_PREF_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString("server_url", clean)
            .commit()
        if (prev.trimEnd('/') != clean.trimEnd('/')) {
            resetOfflineCacheCursor(context)
        }
    }

    fun loadServerUrl(context: Context): String {
        return context.getSharedPreferences(UI_PREF_NAME, Context.MODE_PRIVATE)
            .getString("server_url", DEFAULT_SERVER_URL)
            ?.takeIf { it.isNotBlank() } ?: DEFAULT_SERVER_URL
    }

    /** Persistent Login defaults to TRUE on personal mobile devices as requested. */
    fun savePersistentLogin(context: Context, enabled: Boolean) {
        context.getSharedPreferences(UI_PREF_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean("persistent_login", enabled)
            .commit()
    }

    fun loadPersistentLogin(context: Context): Boolean =
        context.getSharedPreferences(UI_PREF_NAME, Context.MODE_PRIVATE)
            .getBoolean("persistent_login", true)

    fun saveRequireBiometricOnOpen(context: Context, enabled: Boolean) {
        context.getSharedPreferences(UI_PREF_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean("require_biometric_on_open", enabled)
            .commit()
    }

    fun loadRequireBiometricOnOpen(context: Context): Boolean =
        context.getSharedPreferences(UI_PREF_NAME, Context.MODE_PRIVATE)
            .getBoolean("require_biometric_on_open", false)

    /**
     * Saves 100% encrypted 3-layer ciphertexts locally (zero plaintext) so Android works offline
     * and opens instantly on startup before cloud sync completes.
     */
    fun saveOfflineCache(
        context: Context,
        email: String,
        saltB64: String,
        canaryEnvelope: EncryptedEnvelope?,
        records: List<CloudVaultRecord>,
        lastPullSince: Long = 0L,
    ) {
        saveOfflineCacheToFile(
            File(context.filesDir, OFFLINE_CACHE_FILE),
            email,
            saltB64,
            canaryEnvelope,
            records,
            lastPullSince,
        )
    }

    internal fun saveOfflineCacheToFile(
        file: File,
        email: String,
        saltB64: String,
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
            if (canaryEnvelope != null) {
                root.put("canaryEnvelope", canaryEnvelope.toJson())
            }
            file.writeText(root.toString(), Charsets.UTF_8)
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
            file.writeText(root.toString(), Charsets.UTF_8)
        } catch (_: Exception) {}
    }

    fun loadOfflineCache(context: Context): OfflineVaultCache? =
        loadOfflineCacheFromFile(File(context.filesDir, OFFLINE_CACHE_FILE))

    internal fun loadOfflineCacheFromFile(file: File): OfflineVaultCache? {
        return try {
            if (!file.exists()) return null
            val root = JSONObject(file.readText(Charsets.UTF_8))
            val email = root.optString("email", "")
            val saltB64 = root.optString("saltB64", "")
            val lastPullSince = root.optLong("lastPullSince", 0L).coerceAtLeast(0L)
            val canaryObj = root.optJSONObject("canaryEnvelope")
            val canary = canaryObj?.let { EncryptedEnvelope.fromJson(it) }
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
            OfflineVaultCache(email, saltB64, canary, recs, lastPullSince)
        } catch (_: Exception) {
            null
        }
    }

    fun clearOfflineCache(context: Context) {
        try {
            val f = File(context.filesDir, OFFLINE_CACHE_FILE)
            if (f.exists()) f.delete()
        } catch (_: Exception) {}
    }

    fun clearAccountData(context: Context) {
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().clear().commit()
        clearOfflineCache(context)
        try {
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (ks.containsAlias(KEYSTORE_ALIAS)) {
                ks.deleteEntry(KEYSTORE_ALIAS)
            }
            if (ks.containsAlias(KEYSTORE_AUTH_ALIAS)) {
                ks.deleteEntry(KEYSTORE_AUTH_ALIAS)
            }
        } catch (_: Exception) {}
        try {
            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("", ""))
        } catch (_: Exception) {}
    }
}
