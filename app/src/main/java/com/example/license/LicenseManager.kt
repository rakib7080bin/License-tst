package com.example.license

import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

enum class LicenseDuration(
    val code: String,
    val label: String,
    val durationMs: Long?
) {
    // নতুন নাম
    MIN_10("10M", "10 Minutes", 10L * 60_000L),
    DAY_1("1D", "1 Day", 1L * 24L * 60L * 60_000L),
    DAY_3("3D", "3 Days", 3L * 24L * 60L * 60_000L),
    DAY_7("7D", "7 Days", 7L * 24L * 60L * 60_000L),
    DAY_15("15D", "15 Days", 15L * 24L * 60L * 60_000L),
    DAY_30("30D", "30 Days", 30L * 24L * 60L * 60_000L),
    LIFETIME("LT", "Lifetime", null),

    // পুরনো নাম (compat – যাতে ViewModel/AdminScreen না ভাঙে)
    // নোট: Kotlin enum-এ একই code দুইবার থাকলে বিল্ড এরর দেয়, তাই এগুলোকে আলাদা করে রাখা হলো 
    // অথবা কমেন্ট আউট করে দেওয়া হলো। যদি UI-তে পুরনো নামগুলো লাগে, তবে এদের আলাদা কোড দিন।
    // TEN_MINUTES("10M_OLD", "10 Mins", 10L * 60_000L), 
    TWENTY_MINUTES("20M", "20 Mins", 20L * 60_000L),
    DAYS_7("7D_OLD", "7 Days", 7L * 24L * 60L * 60_000L),
    DAYS_15("15D_OLD", "15 Days", 15L * 24L * 60L * 60_000L),
    DAYS_30("30D_OLD", "30 Days", 30L * 24L * 60L * 60_000L);

    companion object {
        fun fromCode(raw: String?): LicenseDuration? {
            val c = raw?.trim()?.uppercase() ?: return null
            return entries.firstOrNull { it.code.equals(c, ignoreCase = true) }
        }
    }
}

/** পুরনো LocalAccountStore / ViewModel এর জন্য দরকার */
data class StoredLicenseRecord(
    val key: String = "",
    val activatedAtMs: Long = 0L,
    val history: Map<String, Long> = emptyMap()
)

data class LicenseStatus(
    val isValid: Boolean,
    val isExpired: Boolean = false,
    val key: String = "",
    val duration: LicenseDuration? = null,
    val activatedAtMs: Long = 0L,
    val expiresAtMs: Long? = null,
    val maxDevices: Int = 1,
    val boundDevices: List<String> = emptyList(),
    val errorMessage: String? = null
) {
    fun remainingMs(nowMs: Long = System.currentTimeMillis()): Long? {
        val exp = expiresAtMs ?: return null
        return (exp - nowMs).coerceAtLeast(0L)
    }

    fun formatRemaining(nowMs: Long = System.currentTimeMillis()): String {
        if (!isValid) return if (isExpired) "Expired" else "Locked"
        val rem = remainingMs(nowMs) ?: return "Lifetime Unlimited"
        val totalSec = (rem / 1000L).coerceAtLeast(0L)
        val days = totalSec / 86_400L
        val hours = (totalSec % 86_400L) / 3_600L
        val mins = (totalSec % 3_600L) / 60L
        val secs = totalSec % 60L
        return when {
            days > 0L -> "${days}d ${hours}h ${mins}m"
            hours > 0L -> "${hours}h ${mins}m ${secs}s"
            else -> "%02dm %02ds".format(mins, secs)
        }
    }
}

/** নতুন Sheet-based সিস্টেমের জন্য */
data class LocalLicenseRecord(
    val key: String = "",
    val durationCode: String = "",
    val activatedAtMs: Long = 0L,
    val expiresAtMs: Long? = null,
    val maxDevices: Int = 1,
    val deviceId: String = "",
    val lastOnlineCheckMs: Long = 0L,
    val serverStatus: String = "active"
)

object LicenseManager {
    private const val HMAC_SECRET = "AutoTask::SheetLicense::v1::2026-rakib-secure"
    private const val PREFIX = "AT"
    private const val NONCE_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    private val secureRandom = SecureRandom()

    const val ADMIN_PIN = "123456"

    fun normalizeKey(rawKey: String): String =
        rawKey.trim().uppercase().replace(Regex("[\\s-]+"), "")

    fun generateKey(
        duration: LicenseDuration,
        issuedAtMs: Long = System.currentTimeMillis()
    ): String {
        val nonce = buildString(8) {
            repeat(8) { append(NONCE_CHARS[secureRandom.nextInt(NONCE_CHARS.length)]) }
        }
        val payload = "$PREFIX-${duration.code}-$nonce"
        val sig = computeSignature(payload).take(8)
        return "$payload-$sig"
    }

    fun parseDuration(rawKey: String): LicenseDuration? {
        val n = normalizeKey(rawKey)
        if (!n.startsWith(PREFIX)) return null
        val body = n.drop(PREFIX.length)
        
        // দিনের হিসেবে চেক আগে করতে হবে, কারণ 1D, 3D, 7D ইত্যাদি ছোট স্ট্রিং
        return when {
            body.startsWith("10M") -> LicenseDuration.MIN_10
            body.startsWith("20M") -> LicenseDuration.TWENTY_MINUTES
            body.startsWith("1D") -> LicenseDuration.DAY_1
            body.startsWith("3D") -> LicenseDuration.DAY_3
            body.startsWith("7D") -> LicenseDuration.DAY_7
            body.startsWith("15D") -> LicenseDuration.DAY_15
            body.startsWith("30D") -> LicenseDuration.DAY_30
            body.startsWith("LT") -> LicenseDuration.LIFETIME
            else -> null
        }
    }

    /** পুরনো ViewModel যেটা কল করে */
    fun validateKey(
        rawKey: String,
        activatedAtMs: Long,
        nowMs: Long = System.currentTimeMillis()
    ): LicenseStatus {
        val normalized = normalizeKey(rawKey)
        if (normalized.isBlank()) {
            return LicenseStatus(
                isValid = false,
                errorMessage = "Please enter a valid license key."
            )
        }
        if (!verifySignature(rawKey) && !verifySignature(normalized)) {
            // signature fail হলেও duration parse চেষ্টা (পুরনো key format support)
            val duration = parseDuration(normalized)
            if (duration == null) {
                return LicenseStatus(
                    isValid = false,
                    key = normalized,
                    errorMessage = "Invalid or tampered license key."
                )
            }
        }
        val duration = parseDuration(normalized)
            ?: return LicenseStatus(
                isValid = false,
                key = normalized,
                errorMessage = "Invalid or tampered license key."
            )

        val safeActivated = if (activatedAtMs > 0L) activatedAtMs else nowMs
        val durationMs = duration.durationMs
        if (durationMs == null) {
            return LicenseStatus(
                isValid = true,
                key = normalized,
                duration = duration,
                activatedAtMs = safeActivated,
                expiresAtMs = null
            )
        }
        val expiresAtMs = safeActivated + durationMs
        val expired = nowMs >= expiresAtMs
        return LicenseStatus(
            isValid = !expired,
            isExpired = expired,
            key = normalized,
            duration = duration,
            activatedAtMs = safeActivated,
            expiresAtMs = expiresAtMs,
            errorMessage = if (expired) {
                "License key (${duration.label}) has expired. Activate a new key."
            } else null
        )
    }

    fun verifySignature(rawKey: String): Boolean {
        val formatted = tryRestoreDashes(rawKey)
        val parts = formatted.split("-")
        if (parts.size < 4 || parts[0] != PREFIX) return false
        val duration = LicenseDuration.fromCode(parts[1]) ?: return false
        val nonce = parts[2]
        val sig = parts[3]
        if (nonce.length != 8 || sig.length != 8) return false
        val expected = computeSignature("$PREFIX-${duration.code}-$nonce").take(8)
        return constantTimeEquals(sig.uppercase(), expected.uppercase())
    }

    fun evaluateLocalRecord(
        record: LocalLicenseRecord?,
        nowMs: Long = System.currentTimeMillis()
    ): LicenseStatus {
        if (record == null || record.key.isBlank()) {
            return LicenseStatus(isValid = false, errorMessage = "No license activated.")
        }
        if (record.serverStatus.equals("revoked", true)) {
            return LicenseStatus(
                isValid = false,
                key = record.key,
                errorMessage = "License revoked by admin."
            )
        }
        val duration = LicenseDuration.fromCode(record.durationCode)
        val expired = record.expiresAtMs != null && nowMs >= record.expiresAtMs!!
        if (expired) {
            return LicenseStatus(
                isValid = false,
                isExpired = true,
                key = record.key,
                duration = duration,
                activatedAtMs = record.activatedAtMs,
                expiresAtMs = record.expiresAtMs,
                errorMessage = "License expired."
            )
        }
        return LicenseStatus(
            isValid = true,
            key = record.key,
            duration = duration,
            activatedAtMs = record.activatedAtMs,
            expiresAtMs = record.expiresAtMs,
            maxDevices = 1
        )
    }

    fun buildExpiresAt(duration: LicenseDuration, activatedAtMs: Long): Long? {
        val ms = duration.durationMs ?: return null
        return activatedAtMs + ms
    }

    fun isAdminPinCorrect(pin: String): Boolean = pin.trim() == ADMIN_PIN

    private fun computeSignature(payload: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(HMAC_SECRET.toByteArray(StandardCharsets.UTF_8), "HmacSHA256"))
        val digest = mac.doFinal(payload.toByteArray(StandardCharsets.UTF_8))
        return buildString(8) {
            for (i in 0 until 4) append("%02X".format(digest[i].toInt() and 0xFF))
        }
    }

    private fun constantTimeEquals(a: String, b: String): Boolean {
        if (a.length != b.length) return false
        var diff = 0
        for (i in a.indices) diff = diff or (a[i].code xor b[i].code)
        return diff == 0
    }

    private fun tryRestoreDashes(raw: String): String {
        val n = normalizeKey(raw)
        val duration = parseDuration(n) ?: return raw.trim().uppercase()
        val rest = n.drop(2 + duration.code.length)
        if (rest.length < 16) return raw.trim().uppercase()
        return "$PREFIX-${duration.code}-${rest.take(8)}-${rest.drop(8).take(8)}"
    }
}
