package com.example.data

import android.content.Context
import android.provider.Settings
import android.util.Log
import com.example.license.LicenseDuration
import com.example.license.LicenseManager
import com.example.license.LocalLicenseRecord
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.TimeUnit

class SheetLicenseRepository(private val context: Context) {

    companion object {
        private const val TAG = "SheetLicense"

        // <<< এখানে আপনার Apps Script Web App URL বসাবেন >>>
        const val SHEET_WEB_APP_URL = "https://script.google.com/macros/s/AKfycbwUZIqwof943eo9R5O3hIkJBxhoBE6g0CZPdnIRGwtx7V7tRMY6gpaggKb2MTxXAmWegw/exec"

        private val JSON_TYPE = "application/json; charset=utf-8".toMediaType()
    }

    private val client = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(25, TimeUnit.SECONDS)
        .followRedirects(true)
        .followSslRedirects(true)
        .build()

    fun getDeviceId(): String {
        return try {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
                ?.takeIf { it.isNotBlank() && it != "9774d56d682e549c" }
                ?: java.util.UUID.randomUUID().toString()
        } catch (_: Exception) {
            java.util.UUID.randomUUID().toString()
        }
    }

    data class Result(val success: Boolean, val message: String, val record: LocalLicenseRecord? = null)
    data class GenResult(val success: Boolean, val message: String, val key: String? = null)
    data class RemoteKey(
        val key: String,
        val duration: String,
        val maxDevices: Int,
        val devices: List<String>,
        val status: String,
        val createdAt: String,
        val note: String
    )

    suspend fun activateKey(rawKey: String): Result = withContext(Dispatchers.IO) {
        val key = LicenseManager.normalizeKey(rawKey)
        if (key.isBlank()) return@withContext Result(false, "Enter a license key.")
        if (!LicenseManager.verifySignature(rawKey)) return@withContext Result(false, "Invalid key.")
        val duration = LicenseManager.parseDuration(rawKey)
            ?: return@withContext Result(false, "Unknown duration.")

        val deviceId = getDeviceId()
        val payload = JSONObject()
            .put("action", "activate")
            .put("key", key)
            .put("deviceId", deviceId)
            .put("maxDevices", 1)
            .put("durationCode", duration.code)

        when (val resp = post(payload)) {
            is Resp.Ok -> {
                if (resp.json.optString("status") == "ok") {
                    val activatedAt = resp.json.optLong("activatedAtMs", System.currentTimeMillis())
                    val expiresAt = if (resp.json.has("expiresAtMs") && !resp.json.isNull("expiresAtMs"))
                        resp.json.optLong("expiresAtMs")
                    else LicenseManager.buildExpiresAt(duration, activatedAt)
                    val record = LocalLicenseRecord(
                        key = key,
                        durationCode = duration.code,
                        activatedAtMs = activatedAt,
                        expiresAtMs = expiresAt,
                        maxDevices = 1,
                        deviceId = deviceId,
                        lastOnlineCheckMs = System.currentTimeMillis(),
                        serverStatus = "active"
                    )
                    Result(true, resp.json.optString("message", "Activated"), record)
                } else Result(false, resp.json.optString("message", "Activation failed"))
            }
            is Resp.Err -> Result(false, resp.message)
        }
    }

    suspend fun validateOnline(record: LocalLicenseRecord): Result = withContext(Dispatchers.IO) {
        if (record.key.isBlank()) return@withContext Result(false, "No key")
        val payload = JSONObject()
            .put("action", "validate")
            .put("key", record.key)
            .put("deviceId", record.deviceId.ifBlank { getDeviceId() })

        when (val resp = post(payload)) {
            is Resp.Ok -> {
                if (resp.json.optString("status") == "ok") {
                    val serverStatus = resp.json.optString("serverStatus", "active")
                    val updated = record.copy(
                        lastOnlineCheckMs = System.currentTimeMillis(),
                        serverStatus = serverStatus
                    )
                    if (serverStatus == "revoked")
                        Result(false, "License revoked by admin.", updated)
                    else
                        Result(true, "Valid", updated)
                } else Result(false, resp.json.optString("message", "Check failed"))
            }
            is Resp.Err -> Result(false, resp.message)
        }
    }

    suspend fun adminGenerateKey(
        duration: LicenseDuration,
        adminPin: String,
        note: String = ""
    ): GenResult = withContext(Dispatchers.IO) {
        if (!LicenseManager.isAdminPinCorrect(adminPin))
            return@withContext GenResult(false, "Wrong Admin PIN")
        val key = LicenseManager.generateKey(duration)
        val payload = JSONObject()
            .put("action", "generate")
            .put("key", LicenseManager.normalizeKey(key))
            .put("durationCode", duration.code)
            .put("maxDevices", 1)
            .put("adminPin", adminPin)
            .put("note", note)
        when (val resp = post(payload)) {
            is Resp.Ok -> if (resp.json.optString("status") == "ok")
                GenResult(true, "Key saved to Sheet", key)
            else GenResult(false, resp.json.optString("message", "Failed"))
            is Resp.Err -> GenResult(false, resp.message)
        }
    }

    suspend fun adminRevokeKey(rawKey: String, adminPin: String): GenResult =
        withContext(Dispatchers.IO) {
            if (!LicenseManager.isAdminPinCorrect(adminPin))
                return@withContext GenResult(false, "Wrong Admin PIN")
            val payload = JSONObject()
                .put("action", "revoke")
                .put("key", LicenseManager.normalizeKey(rawKey))
                .put("adminPin", adminPin)
            when (val resp = post(payload)) {
                is Resp.Ok -> if (resp.json.optString("status") == "ok")
                    GenResult(true, "Key REVOKED", LicenseManager.normalizeKey(rawKey))
                else GenResult(false, resp.json.optString("message", "Failed"))
                is Resp.Err -> GenResult(false, resp.message)
            }
        }

    suspend fun adminReactivateKey(rawKey: String, adminPin: String): GenResult =
        withContext(Dispatchers.IO) {
            if (!LicenseManager.isAdminPinCorrect(adminPin))
                return@withContext GenResult(false, "Wrong Admin PIN")
            val payload = JSONObject()
                .put("action", "reactivate")
                .put("key", LicenseManager.normalizeKey(rawKey))
                .put("adminPin", adminPin)
            when (val resp = post(payload)) {
                is Resp.Ok -> if (resp.json.optString("status") == "ok")
                    GenResult(true, "Key RE-ACTIVATED", LicenseManager.normalizeKey(rawKey))
                else GenResult(false, resp.json.optString("message", "Failed"))
                is Resp.Err -> GenResult(false, resp.message)
            }
        }

    suspend fun adminListKeys(adminPin: String): Pair<Boolean, List<RemoteKey>> =
        withContext(Dispatchers.IO) {
            if (!LicenseManager.isAdminPinCorrect(adminPin)) return@withContext false to emptyList()
            val payload = JSONObject().put("action", "list").put("adminPin", adminPin)
            when (val resp = post(payload)) {
                is Resp.Ok -> {
                    if (resp.json.optString("status") != "ok") return@withContext false to emptyList()
                    val arr = resp.json.optJSONArray("keys") ?: JSONArray()
                    val list = mutableListOf<RemoteKey>()
                    for (i in 0 until arr.length()) {
                        val o = arr.optJSONObject(i) ?: continue
                        val devArr = o.optJSONArray("devices") ?: JSONArray()
                        val devices = (0 until devArr.length()).map { devArr.optString(it) }
                        list.add(
                            RemoteKey(
                                key = o.optString("key"),
                                duration = o.optString("duration"),
                                maxDevices = 1,
                                devices = devices,
                                status = o.optString("status"),
                                createdAt = o.optString("createdAt"),
                                note = o.optString("note")
                            )
                        )
                    }
                    true to list
                }
                is Resp.Err -> false to emptyList()
            }
        }

    private sealed class Resp {
        data class Ok(val json: JSONObject) : Resp()
        data class Err(val message: String) : Resp()
    }

    private fun post(payload: JSONObject): Resp {
        if (SHEET_WEB_APP_URL.contains("YOUR_SCRIPT_ID")) {
            return Resp.Err("Web App URL not set")
        }
        return try {
            val body = payload.toString().toRequestBody(JSON_TYPE)
            val request = Request.Builder()
                .url(SHEET_WEB_APP_URL)
                .post(body)
                .header("Content-Type", "application/json")
                .build()
            client.newCall(request).execute().use { response ->
                val text = response.body?.string().orEmpty()
                if (!response.isSuccessful) return Resp.Err("HTTP ${response.code}")
                val json = try { JSONObject(text) } catch (_: Exception) {
                    return Resp.Err("Invalid server response")
                }
                Resp.Ok(json)
            }
        } catch (e: Exception) {
            Log.e(TAG, "net", e)
            Resp.Err("Network: ${e.message}")
        }
    }
}
