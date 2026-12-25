package com.aegisvault.android

import com.aegisvault.android.net.AccountLoginLockedException
import com.aegisvault.android.net.SessionRevokedException
import com.aegisvault.android.net.SyncClientException
import com.aegisvault.android.net.SyncConflictException
import com.aegisvault.android.net.SyncErrorCode
import com.aegisvault.android.net.UnauthorizedException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

class LocalizationAndErrorsTest {

    private fun parseStringsXml(file: File): Map<String, String> {
        assertTrue("Expected strings file at ${file.absolutePath}", file.exists())
        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(file)
        val nodes = doc.getElementsByTagName("string")
        val map = linkedMapOf<String, String>()
        for (i in 0 until nodes.length) {
            val elem = nodes.item(i)
            val name = elem.attributes.getNamedItem("name")?.nodeValue ?: continue
            map[name] = elem.textContent ?: ""
        }
        return map
    }

    private fun resDir(): File {
        val candidates = listOf(
            File("src/main/res"),
            File("app/src/main/res"),
        )
        return candidates.firstOrNull { it.isDirectory }
            ?: error("Could not locate Android res directory from ${File(".").absolutePath}")
    }

    @Test
    fun englishAndChineseStringResourcesHaveExactKeyParity() {
        val res = resDir()
        val en = parseStringsXml(File(res, "values/strings.xml"))
        val zh = parseStringsXml(File(res, "values-zh-rCN/strings.xml"))

        assertTrue("English strings.xml should not be empty", en.isNotEmpty())
        assertTrue("Chinese strings.xml should not be empty", zh.isNotEmpty())

        val missingInZh = en.keys - zh.keys
        val missingInEn = zh.keys - en.keys
        assertEquals("Keys missing in values-zh-rCN/strings.xml", emptySet<String>(), missingInZh)
        assertEquals("Keys missing in values/strings.xml", emptySet<String>(), missingInEn)

        for ((k, v) in en) {
            assertTrue("English value for '$k' must not be blank", v.isNotBlank())
        }
        for ((k, v) in zh) {
            assertTrue("Chinese value for '$k' must not be blank", v.isNotBlank())
        }
    }

    @Test
    fun everydayStringResourcesExcludeRawCryptoAndOsJargon() {
        val res = resDir()
        val files = listOf(
            "values/strings.xml" to parseStringsXml(File(res, "values/strings.xml")),
            "values-zh-rCN/strings.xml" to parseStringsXml(File(res, "values-zh-rCN/strings.xml")),
        )
        val forbidden = listOf(
            "Argon2id",
            "XChaCha20",
            "Poly1305",
            "AES-256-GCM",
            "Ed25519",
            "X25519",
            "FLAG_SECURE",
            "Keystore TEE",
            "0 WebView",
            "DPAPI",
            "WDA_EXCLUDEFROMCAPTURE",
            "CryptProtectMemory",
            "VirtualLock",
            "GF(256)",
        )
        for ((label, map) in files) {
            for ((key, value) in map) {
                if (key.startsWith("settings_sec_details_")) continue
                for (term in forbidden) {
                    assertFalse(
                        "Everyday resource $label:$key must not contain raw jargon '$term': $value",
                        value.contains(term, ignoreCase = true),
                    )
                }
            }
        }
    }

    @Test
    fun syncExceptionsExposeTypedErrorCodes() {
        val unauth = UnauthorizedException("expired")
        assertEquals(SyncErrorCode.UNAUTHORIZED, unauth.code)
        assertEquals(401, unauth.httpStatus)
        assertEquals("expired", unauth.serverDetail)

        val revoked = SessionRevokedException("session_revoked")
        assertEquals(SyncErrorCode.SESSION_REVOKED, revoked.code)
        assertEquals(401, revoked.httpStatus)

        val locked = AccountLoginLockedException("locked", lockedAt = 12345L)
        assertEquals(SyncErrorCode.ACCOUNT_LOGIN_LOCKED, locked.code)
        assertEquals(423, locked.httpStatus)
        assertEquals(12345L, locked.lockedAt)

        val conflict = SyncConflictException(serverRevision = 9L, detail = "stale")
        assertEquals(SyncErrorCode.SYNC_CONFLICT, conflict.code)
        assertEquals(9L, conflict.serverRevision)

        val notFound = SyncClientException(SyncErrorCode.ACCOUNT_NOT_FOUND, httpStatus = 404)
        assertEquals(SyncErrorCode.ACCOUNT_NOT_FOUND, notFound.code)
        assertEquals(404, notFound.httpStatus)
    }
}
