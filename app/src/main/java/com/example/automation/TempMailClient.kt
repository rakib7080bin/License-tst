package com.example.automation

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import okhttp3.Cookie
import okhttp3.CookieJar
import okhttp3.HttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener
import java.io.IOException
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import kotlin.math.min
import kotlin.math.pow

data class TempMailSession(
    val email: String,
    val token: String = "",
    val hiddenEmail: String = ""
)

/**
 * Dual Temp Mail API client integrating ONLY:
 * 1. Temp.tf (https://temp.tf) — GET /api/account & POST /api/check
 * 2. Priyo Mail (https://priyo.email) — Laravel Livewire session + CSRF + snapshots
 *
 * Uses per-mailbox sticky HTTP proxies from MailProxyPool with automatic failover
 * and auto-rotation on 403/407/429/5xx or proxy transport errors.
 */
class TempMailClient(
    private val client: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(12, TimeUnit.SECONDS)
        .readTimeout(12, TimeUnit.SECONDS)
        .writeTimeout(12, TimeUnit.SECONDS)
        .build(),
    val proxyPool: MailProxyPool = MailProxyPool()
) {
    enum class MailServiceFilter {
        ANY,
        META_ONLY,
        MUSE_ONLY
    }

    enum class TempMailProvider {
        TEMPTF,
        PRIYO
    }

    companion object {
        const val TEMPTF_BASE_URL = "https://temp.tf"
        const val TEMPTF_CREATE_URL = "$TEMPTF_BASE_URL/api/account?providers=high.edu.pl&dot=0&plus=0"
        const val TEMPTF_CHECK_URL = "$TEMPTF_BASE_URL/api/check"

        const val PRIYO_BASE_URL = "https://priyo.email"
        const val PRIYO_UPDATE_URL = "$PRIYO_BASE_URL/livewire/update"

        private const val TEMPTF_USER_AGENT =
            "Mozilla/5.0 (Linux; Android 12; itel S665L Build/SP1A.210812.016) " +
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/153.0.8010.39 Mobile Safari/537.36"

        private const val PRIYO_USER_AGENT =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) " +
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"

        private val TEMPTF_DOMAINS = setOf(
            "temp.tf",
            "high.edu.pl",
            "edu.pl"
        )

        val PRIYO_DOMAINS: List<String> = listOf(
            "priyo.email", "usm.ovh", "insgrmail.site", "auth2fa.com", "priyomail.org",
            "priyo.edu.pl", "teligmail.site", "timail.site", "tmre.site",
            "pkmail.site", "priyomail.nl", "dpl.ovh", "idf.ovh", "frm.ovh",
            "bdm.ovh", "mpk.ovh", "kpl.ovh", "iplv.ovh", "priyo-mail.com",
            "priyomail.top", "priyomail.in", "kanonmail.com", "priyomail.site",
            "oky.ovh", "priyomail.us", "priyomail.ovh", "priyo.ovh",
            "ukm.ovh", "oku.ovh", "sgm.ovh", "maild.site", "mailf.site",
            "mailio.site", "mailn.site", "mailp.site", "temptomail.org",
            "priyoemail.site", "okymail.site", "pmail.site", "mailtelig.site",
            "teliemail.site", "dv2.host", "dple.top", "lotari.top",
            "priyop.top", "priyor.biz", "priyor.top", "sgmo.top",
            "tplo.top", "priyotv.one", "bpl.ovh", "mailp.org"
        )

        const val DEFAULT_POLL_INTERVAL_MS = 250L
        private const val MUSE_LOGIN_CODE_GRACE_MS = 0L
        private const val MUSE_META_FALLBACK_GRACE_MS = 2_500L
        private const val MUSE_SIGNUP_CONFIRM_FALLBACK_MS = 20_000L
        private const val MAX_RETRIES = 4
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()

        // Priyo HTML extraction regexes
        private val PRIYO_CSRF_ATTR_REGEX = Regex("""csrf=["']([^"']+)["']""", RegexOption.IGNORE_CASE)
        private val PRIYO_CSRF_META_REGEX = Regex(
            """<meta[^>]+name=["']csrf-token["'][^>]+content=["']([^"']+)["']""",
            RegexOption.IGNORE_CASE
        )
        private val PRIYO_CSRF_META_ALT_REGEX = Regex(
            """<meta[^>]+content=["']([^"']+)["'][^>]+name=["']csrf-token["']""",
            RegexOption.IGNORE_CASE
        )
        private val PRIYO_SNAPSHOT_REGEX = Regex("""wire:snapshot=["']([^"']+)["']""")

        // Temp.tf HTML & plain-text OTP regexes (including all 7 patterns from temp.tf spec)
        private val TEMPTF_HTML_OTP_REGEXES = listOf(
            Regex("""Confirmation code[:\s]*<[^>]*>?\s*(\d{6})""", RegexOption.IGNORE_CASE),
            Regex(""">\s*(\d{6})\s*<[^>]*>\s*</"""),
            Regex("""letter-spacing:\s*2px;[^>]*>\s*(\d{6})""", RegexOption.IGNORE_CASE),
            Regex("""font-size:\s*2[0-9]px[^>]*>\s*(\d{6})""", RegexOption.IGNORE_CASE),
            Regex("""Confirm.*?(\d{6})""", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)),
            Regex("""code[:\s]+(\d{6})""", RegexOption.IGNORE_CASE)
        )

        private val CONTEXTUAL_CODE_REGEX = Regex(
            "(?:code(?:\\s+is)?|otp|passcode|login\\s+code|sign[-\\s]?in\\s+code|one[-\\s]?time\\s+(?:code|passcode)|verification(?:\\s+code)?|confirm(?:ation)?(?:\\s+code)?|6[-\\s]?digit\\s+code(?:\\s+is)?|fb[-:\\s]|pin)[:\\s#-]*(\\d{6}|\\d{3}[\\s-]\\d{3}|\\d(?:\\s+\\d){5})(?!\\d)",
            RegexOption.IGNORE_CASE
        )
        private val PREFIX_CODE_REGEX = Regex(
            "(?<!\\d)(\\d{6}|\\d{3}[\\s-]\\d{3}|\\d(?:\\s+\\d){5})\\s+is\\s+your\\s+(?:confirmation|verification|security|login|meta|muse|one[-\\s]?time)\\b",
            RegexOption.IGNORE_CASE
        )
        private val HEX_COLOR_REGEX = Regex("#[0-9a-f]{6}\\b", RegexOption.IGNORE_CASE)
        private val SIX_DIGIT_REGEX = Regex("\\b\\d{6}\\b")
        private val GROUPED_3_3_REGEX = Regex("(?<!\\d)(\\d{3})[\\s-]+(\\d{3})(?!\\d)")
        private val SPLIT_SIX_DIGIT_REGEX = Regex("(?<!\\d)(\\d)\\s+(\\d)\\s+(\\d)\\s+(\\d)\\s+(\\d)\\s+(\\d)(?!\\d)")
        private val STYLE_TAG_REGEX = Regex("<style[\\s\\S]*?</style>", RegexOption.IGNORE_CASE)
        private val SCRIPT_TAG_REGEX = Regex("<script[\\s\\S]*?</script>", RegexOption.IGNORE_CASE)
        private val HTML_TAG_REGEX = Regex("<[^>]*>")
        private val NUMERIC_ENTITY_REGEX = Regex("&#(\\d+);")
        private val HEX_ENTITY_REGEX = Regex("&#x([0-9a-fA-F]+);")
        private val ZERO_WIDTH_REGEX = Regex("[\\u200B-\\u200D\\uFEFF\\u00AD]")
        private val WHITESPACE_REGEX = Regex("\\s+")
        private val META_WORD_REGEX = Regex("\\bmeta\\b")
        private val MUSE_WORD_REGEX = Regex("\\bmuse\\b")
    }

    private class InMemoryPriyoCookieJar : CookieJar {
        private val store = ConcurrentHashMap<String, Cookie>()

        override fun saveFromResponse(url: HttpUrl, cookies: List<Cookie>) {
            val now = System.currentTimeMillis()
            for (c in cookies) {
                val key = "${c.name}|${c.domain}|${c.path}"
                if (c.expiresAt <= now && c.persistent) {
                    store.remove(key)
                } else {
                    store[key] = c
                }
            }
        }

        override fun loadForRequest(url: HttpUrl): List<Cookie> {
            val now = System.currentTimeMillis()
            val out = ArrayList<Cookie>(store.size)
            val iter = store.entries.iterator()
            while (iter.hasNext()) {
                val c = iter.next().value
                if (c.persistent && c.expiresAt <= now) {
                    iter.remove()
                } else if (c.matches(url)) {
                    out.add(c)
                }
            }
            return out
        }
    }

    private class PriyoSessionState(
        val cookieJar: InMemoryPriyoCookieJar = InMemoryPriyoCookieJar(),
        @Volatile var csrf: String = "",
        @Volatile var randomSnapshot: String = "",
        @Volatile var changeSnapshot: String = "",
        @Volatile var inboxSnapshot: String = "",
        @Volatile var email: String = ""
    )

    private val random = SecureRandom()
    private val stateLock = Any()
    private val dynamicDomainsCache = LinkedHashSet<String>()
    private val sessionProviderByEmail = ConcurrentHashMap<String, TempMailProvider>()
    private val priyoSessionsByEmail = ConcurrentHashMap<String, PriyoSessionState>()
    private var providerCursor = 0

    fun setProxyEnabled(enabled: Boolean) {
        proxyPool.isEnabled = enabled
    }

    fun isProxyEnabled(): Boolean = proxyPool.isEnabled

    fun proxyCount(): Int = proxyPool.proxyCount

    fun getProviderForEmail(email: String): TempMailProvider? {
        val clean = email.trim().lowercase()
        sessionProviderByEmail[clean]?.let { return it }
        val domain = clean.substringAfter('@', "")
        return when {
            domain.isBlank() -> null
            TEMPTF_DOMAINS.any { it.equals(domain, ignoreCase = true) } -> TempMailProvider.TEMPTF
            PRIYO_DOMAINS.any { it.equals(domain, ignoreCase = true) } -> TempMailProvider.PRIYO
            else -> null
        }
    }

    fun isTempMailDomain(email: String): Boolean {
        val clean = email.trim().lowercase()
        if (sessionProviderByEmail.containsKey(clean)) return true
        val domain = clean.substringAfter('@', "")
        if (domain.isBlank()) return false
        val inDynamic = synchronized(stateLock) {
            dynamicDomainsCache.any { it.equals(domain, ignoreCase = true) }
        }
        return inDynamic ||
            TEMPTF_DOMAINS.any { it.equals(domain, ignoreCase = true) } ||
            PRIYO_DOMAINS.any { it.equals(domain, ignoreCase = true) }
    }

    private fun registerEmailSession(email: String, provider: TempMailProvider) {
        val clean = email.trim().lowercase()
        sessionProviderByEmail[clean] = provider
        val domain = clean.substringAfter('@', "")
        if (domain.contains('.')) {
            synchronized(stateLock) {
                dynamicDomainsCache.add(domain)
            }
        }
    }

    private suspend fun interruptibleSleep(ms: Long, isAborted: () -> Boolean): Boolean {
        val endAt = System.currentTimeMillis() + ms.coerceAtLeast(0L)
        while (System.currentTimeMillis() < endAt) {
            if (isAborted()) return false
            val rem = endAt - System.currentTimeMillis()
            delay(min(60L, rem.coerceAtLeast(1L)))
        }
        return !isAborted()
    }

    private suspend fun executeHttpWithRetry(
        stickyKey: String?,
        cookieJar: CookieJar? = null,
        maxRetries: Int = MAX_RETRIES,
        isAborted: () -> Boolean,
        buildRequest: () -> Request
    ): Pair<Int, String> {
        var lastError: Throwable? = null
        for (attempt in 0..maxRetries) {
            if (isAborted()) throw CancellationException("Aborted")
            try {
                val useDirectFallback = attempt == maxRetries &&
                    proxyPool.isEnabled &&
                    (lastError is RateLimitHttpException || lastError is IOException)
                val base = if (useDirectFallback) {
                    client
                } else {
                    proxyPool.clientForRequest(client, stickyKey).first
                }
                val httpClient = if (cookieJar != null && base.cookieJar !== cookieJar) {
                    base.newBuilder().cookieJar(cookieJar).build()
                } else {
                    base
                }
                val result = withContext(Dispatchers.IO) {
                    val req = buildRequest()
                    httpClient.newCall(req).execute().use { resp ->
                        val code = resp.code
                        if (code == 429 || code == 502 || code == 503 || code == 529 || code == 407 ||
                            (code == 403 && proxyPool.isEnabled)
                        ) {
                            val retryAfterSec = resp.header("Retry-After")?.toLongOrNull() ?: 0L
                            throw RateLimitHttpException(
                                code = code,
                                retryAfterMs = (retryAfterSec * 1000L).coerceIn(0L, 12_000L),
                                message = "HTTP $code from Temp Mail API"
                            )
                        }
                        if (code in listOf(400, 401, 403, 404)) {
                            throw NonRetryableHttpException("HTTP $code ${resp.message} for ${req.url}")
                        }
                        if (!resp.isSuccessful && code != 419) {
                            throw IllegalStateException("HTTP $code ${resp.message} for ${req.url}")
                        }
                        code to (resp.body?.string() ?: "")
                    }
                }
                return result
            } catch (e: CancellationException) {
                throw e
            } catch (e: NonRetryableHttpException) {
                throw e
            } catch (e: Throwable) {
                lastError = e
                val rotated = if (proxyPool.isEnabled && proxyPool.proxyCount > 1) {
                    when {
                        e is RateLimitHttpException && (e.code == 429 || e.code == 403) -> {
                            proxyPool.rotateStickyProxy(stickyKey, cooldownMs = 65_000L)
                            true
                        }
                        e is RateLimitHttpException || e is IOException -> {
                            proxyPool.rotateStickyProxy(stickyKey, cooldownMs = 30_000L)
                            true
                        }
                        else -> false
                    }
                } else {
                    false
                }
                if (attempt < maxRetries) {
                    val jitter = random.nextInt(140).toLong()
                    val backoff = when {
                        rotated -> 110L + jitter
                        e is RateLimitHttpException && e.code == 429 -> {
                            maxOf(e.retryAfterMs, (900.0 * 2.0.pow(attempt.toDouble())).toLong() + jitter)
                        }
                        else -> 320L * (attempt + 1) + jitter
                    }
                    if (!interruptibleSleep(backoff, isAborted)) {
                        throw CancellationException("Aborted")
                    }
                }
            }
        }
        throw lastError ?: IllegalStateException("Temp Mail API request failed")
    }

    // -------------------------------------------------------------------------
    // Temp.tf Implementation (https://temp.tf)
    // -------------------------------------------------------------------------

    private fun Request.Builder.addTempTfHeaders(includeJsonOrigin: Boolean = false): Request.Builder {
        header("User-Agent", TEMPTF_USER_AGENT)
        header("sec-ch-ua-platform", "\"Android\"")
        header("sec-ch-ua", "\"Android WebView\";v=\"153\", \"Not_A Brand\";v=\"8\", \"Chromium\";v=\"153\"")
        header("sec-ch-ua-mobile", "?1")
        header("X-Requested-With", "mark.via.gp")
        header("Sec-Fetch-Site", "same-origin")
        header("Sec-Fetch-Mode", "cors")
        header("Sec-Fetch-Dest", "empty")
        header("Referer", "$TEMPTF_BASE_URL/")
        header("Accept-Language", "en-US,en;q=0.9")
        header("Accept", "application/json")
        if (includeJsonOrigin) {
            header("Content-Type", "application/json")
            header("Origin", TEMPTF_BASE_URL)
        }
        return this
    }

    private suspend fun createTempTfSession(
        stickyKey: String,
        isAborted: () -> Boolean
    ): TempMailSession {
        val (_, body) = executeHttpWithRetry(
            stickyKey = stickyKey,
            maxRetries = 3,
            isAborted = isAborted
        ) {
            Request.Builder()
                .url(TEMPTF_CREATE_URL)
                .get()
                .addTempTfHeaders(includeJsonOrigin = false)
                .build()
        }
        val json = JSONObject(body)
        val email = json.optString("email", "").trim()
        if (!email.contains("@")) {
            throw IllegalStateException("Temp.tf did not return a valid email: $body")
        }
        registerEmailSession(email, TempMailProvider.TEMPTF)
        return TempMailSession(email = email, token = email, hiddenEmail = "")
    }

    private suspend fun fetchTempTfMessages(
        email: String,
        isAborted: () -> Boolean
    ): List<JSONObject> {
        if (!email.contains("@")) return emptyList()
        val payload = JSONObject().apply {
            put("email", email)
            put("wait", false)
        }.toString()
        val (_, body) = executeHttpWithRetry(
            stickyKey = email,
            maxRetries = MAX_RETRIES,
            isAborted = isAborted
        ) {
            Request.Builder()
                .url(TEMPTF_CHECK_URL)
                .post(payload.toRequestBody(JSON_MEDIA_TYPE))
                .addTempTfHeaders(includeJsonOrigin = true)
                .build()
        }
        val root = runCatching { JSONObject(body) }.getOrNull() ?: return emptyList()
        val dataArr = root.optJSONArray("data") ?: return emptyList()
        val out = ArrayList<JSONObject>(dataArr.length())
        for (i in 0 until dataArr.length()) {
            val raw = dataArr.optJSONObject(i) ?: continue
            val subject = raw.optString("subject", "")
            val msgBody = raw.optString("body", raw.optString("content", raw.optString("text", "")))
            val from = raw.optString("from", raw.optString("sender", ""))
            val id = raw.optString("id", "").ifBlank {
                "tf_${(subject + "|" + from + "|" + msgBody.take(160)).hashCode()}"
            }
            val normalized = JSONObject(raw.toString()).apply {
                put("id", id)
                put("subject", subject)
                if (from.isNotBlank()) put("from", from)
                put("body", msgBody)
                if (optString("html").isBlank() && msgBody.contains("<")) {
                    put("html", msgBody)
                }
                if (optString("text").isBlank()) {
                    put("text", if (msgBody.contains("<")) stripHtml(msgBody) else msgBody)
                }
            }
            out.add(normalized)
        }
        return out
    }

    // -------------------------------------------------------------------------
    // Priyo Mail Implementation (https://priyo.email — Livewire + CSRF + Session)
    // -------------------------------------------------------------------------

    private fun decodeHtmlEntitiesInSnapshot(raw: String): String =
        raw.replace("&quot;", "\"")
            .replace("&amp;", "&")
            .replace("&#039;", "'")
            .replace("&#39;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">")

    private suspend fun loadPriyoHomepage(
        state: PriyoSessionState,
        stickyKey: String,
        isAborted: () -> Boolean
    ): Boolean {
        val (_, html) = executeHttpWithRetry(
            stickyKey = stickyKey,
            cookieJar = state.cookieJar,
            maxRetries = 3,
            isAborted = isAborted
        ) {
            Request.Builder()
                .url("$PRIYO_BASE_URL/")
                .get()
                .header("User-Agent", PRIYO_USER_AGENT)
                .header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
                .header("Accept-Language", "en-US,en;q=0.9")
                .header("Referer", "$PRIYO_BASE_URL/")
                .build()
        }
        if (html.isBlank()) return false

        val csrfMatch = PRIYO_CSRF_ATTR_REGEX.find(html)
            ?: PRIYO_CSRF_META_REGEX.find(html)
            ?: PRIYO_CSRF_META_ALT_REGEX.find(html)
        if (csrfMatch != null) {
            state.csrf = csrfMatch.groupValues[1]
        }

        var foundAnySnapshot = false
        for (snapMatch in PRIYO_SNAPSHOT_REGEX.findAll(html)) {
            val decoded = decodeHtmlEntitiesInSnapshot(snapMatch.groupValues[1])
            val parsed = runCatching { JSONObject(decoded) }.getOrNull() ?: continue
            val name = parsed.optJSONObject("memo")?.optString("name", "").orEmpty()
            foundAnySnapshot = true
            when {
                name.contains("random-account", ignoreCase = true) -> {
                    state.randomSnapshot = decoded
                }
                name.contains("change-account", ignoreCase = true) -> {
                    state.changeSnapshot = decoded
                }
                name.contains("inbox-message", ignoreCase = true) -> {
                    state.inboxSnapshot = decoded
                    val emailVal = parsed.optJSONObject("data")?.optString("email", "").orEmpty().trim()
                    if (emailVal.contains("@")) {
                        state.email = emailVal
                    }
                }
            }
        }
        return foundAnySnapshot || state.csrf.isNotBlank()
    }

    private suspend fun postPriyoLivewireUpdate(
        state: PriyoSessionState,
        payload: JSONObject,
        stickyKey: String,
        isAborted: () -> Boolean
    ): JSONObject {
        val (code, respBody) = executeHttpWithRetry(
            stickyKey = stickyKey,
            cookieJar = state.cookieJar,
            maxRetries = MAX_RETRIES,
            isAborted = isAborted
        ) {
            Request.Builder()
                .url(PRIYO_UPDATE_URL)
                .post(payload.toString().toRequestBody(JSON_MEDIA_TYPE))
                .header("User-Agent", PRIYO_USER_AGENT)
                .header("Accept", "application/json, text/plain, */*")
                .header("Accept-Language", "en-US,en;q=0.9")
                .header("Content-Type", "application/json")
                .header("x-livewire", "1")
                .header("origin", PRIYO_BASE_URL)
                .header("referer", "$PRIYO_BASE_URL/")
                .build()
        }
        if (code == 419) {
            // CSRF session expired — caller refreshes homepage and retries
            return JSONObject().put("__csrf_expired", true)
        }
        return runCatching { JSONObject(respBody) }.getOrElse { JSONObject() }
    }

    private fun buildLivewireComponentPayload(
        csrf: String,
        snapshot: String,
        updates: JSONObject = JSONObject(),
        method: String,
        params: JSONArray = JSONArray()
    ): JSONObject {
        val callObj = JSONObject().apply {
            put("method", method)
            put("params", params)
            put("metadata", JSONObject())
        }
        val compObj = JSONObject().apply {
            put("snapshot", snapshot)
            put("updates", updates)
            put("calls", JSONArray().put(callObj))
        }
        return JSONObject().apply {
            put("_token", csrf)
            put("components", JSONArray().put(compObj))
        }
    }

    private suspend fun createPriyoSession(
        stickyKey: String,
        isAborted: () -> Boolean
    ): TempMailSession {
        val state = PriyoSessionState()
        if (!loadPriyoHomepage(state, stickyKey, isAborted)) {
            throw IllegalStateException("Priyo Mail homepage failed to load")
        }
        if (state.randomSnapshot.isBlank()) {
            throw IllegalStateException("Priyo Mail random-account snapshot not found")
        }

        val randomPayload = buildLivewireComponentPayload(
            csrf = state.csrf,
            snapshot = state.randomSnapshot,
            method = "random"
        )
        postPriyoLivewireUpdate(state, randomPayload, stickyKey, isAborted)

        // Reload homepage in the same session to obtain the assigned email & fresh inbox snapshot
        loadPriyoHomepage(state, stickyKey, isAborted)
        val createdEmail = state.email.trim()
        if (!createdEmail.contains("@")) {
            throw IllegalStateException("Priyo Mail did not assign a valid email address")
        }

        registerEmailSession(createdEmail, TempMailProvider.PRIYO)
        priyoSessionsByEmail[createdEmail.lowercase()] = state
        return TempMailSession(email = createdEmail, token = "priyo:$createdEmail", hiddenEmail = "")
    }

    suspend fun setCustomPriyoEmail(
        fullEmail: String,
        isAborted: () -> Boolean = { false }
    ): TempMailSession? {
        if (!fullEmail.contains("@")) return null
        val username = fullEmail.substringBefore("@").trim()
        val domain = fullEmail.substringAfter("@").trim()
        if (username.isBlank() || domain.isBlank()) return null

        val state = priyoSessionsByEmail[fullEmail.lowercase()] ?: PriyoSessionState()
        val stickyKey = "priyo_${fullEmail.lowercase()}"
        if (!loadPriyoHomepage(state, stickyKey, isAborted) || state.changeSnapshot.isBlank()) {
            return null
        }

        val updates = JSONObject().apply {
            put("username", username)
            put("domain", domain)
        }
        val payload = buildLivewireComponentPayload(
            csrf = state.csrf,
            snapshot = state.changeSnapshot,
            updates = updates,
            method = "changeEmailAddress"
        )
        postPriyoLivewireUpdate(state, payload, stickyKey, isAborted)
        loadPriyoHomepage(state, stickyKey, isAborted)
        val assigned = state.email.trim().ifBlank { fullEmail.trim() }
        registerEmailSession(assigned, TempMailProvider.PRIYO)
        priyoSessionsByEmail[assigned.lowercase()] = state
        return TempMailSession(email = assigned, token = "priyo:$assigned", hiddenEmail = "")
    }

    private fun unwrapPriyoMessagesFromSnapshot(snapshotStr: String): List<JSONObject> {
        if (snapshotStr.isBlank()) return emptyList()
        val parsed = runCatching { JSONObject(snapshotStr) }.getOrNull() ?: return emptyList()
        val rawMessages = parsed.optJSONObject("data")?.opt("messages") ?: return emptyList()

        val collected = ArrayList<JSONObject>()
        fun collectObjects(node: Any?, depth: Int) {
            if (node == null || depth > 5) return
            when (node) {
                is JSONObject -> {
                    if (node.has("id") || node.has("subject") || node.has("sender_email") || node.has("content") || node.has("body")) {
                        collected.add(node)
                    }
                }
                is JSONArray -> {
                    for (i in 0 until node.length()) {
                        val elem = node.opt(i)
                        if (elem is JSONObject) {
                            collectObjects(elem, depth + 1)
                        } else if (elem is JSONArray) {
                            // Livewire tuples store the item value at index 0 and metadata at index 1
                            val head = elem.opt(0)
                            if (head is JSONObject && (head.has("id") || head.has("subject") || head.has("content") || head.has("body"))) {
                                collected.add(head)
                            } else {
                                collectObjects(elem, depth + 1)
                            }
                        }
                    }
                }
            }
        }
        collectObjects(rawMessages, 0)

        return collected.mapNotNull { obj ->
            val id = obj.opt("id")?.takeUnless { it == JSONObject.NULL }?.toString()?.trim().orEmpty()
            val subject = obj.optString("subject", "")
            val senderName = obj.optString("sender_name", obj.optString("from_name", ""))
            val senderEmail = obj.optString("sender_email", obj.optString("from_mail", obj.optString("from", "")))
            val content = obj.optString("content", "").ifBlank { obj.optString("body", "") }
            if (id.isBlank() && subject.isBlank() && content.isBlank()) return@mapNotNull null

            val combinedFrom = when {
                senderName.isNotBlank() && senderEmail.isNotBlank() -> "$senderName <$senderEmail>"
                senderEmail.isNotBlank() -> senderEmail
                else -> senderName
            }
            JSONObject().apply {
                put("id", id.ifBlank { "priyo_${(subject + "|" + senderEmail + "|" + content.take(120)).hashCode()}" })
                put("subject", subject)
                put("from", combinedFrom)
                if (senderName.isNotBlank()) put("from_name", senderName)
                if (senderEmail.isNotBlank()) put("from_mail", senderEmail)
                put("body", content)
                if (content.contains("<")) {
                    put("html", content)
                    put("text", stripHtml(content))
                } else {
                    put("text", content)
                }
            }
        }
    }

    private suspend fun fetchPriyoMessages(
        email: String,
        isAborted: () -> Boolean
    ): List<JSONObject> {
        val clean = email.trim().lowercase()
        val state = priyoSessionsByEmail.computeIfAbsent(clean) {
            PriyoSessionState(email = email)
        }
        if (state.inboxSnapshot.isBlank() || state.csrf.isBlank()) {
            loadPriyoHomepage(state, clean, isAborted)
        }
        if (state.inboxSnapshot.isBlank()) return emptyList()

        suspend fun dispatchFetch(): JSONObject {
            val payload = buildLivewireComponentPayload(
                csrf = state.csrf,
                snapshot = state.inboxSnapshot,
                method = "__dispatch",
                params = JSONArray().put("fetchMessages").put(JSONObject())
            )
            return postPriyoLivewireUpdate(state, payload, clean, isAborted)
        }

        var resp = dispatchFetch()
        if (resp.optBoolean("__csrf_expired")) {
            if (loadPriyoHomepage(state, clean, isAborted) && state.inboxSnapshot.isNotBlank()) {
                resp = dispatchFetch()
            } else {
                return emptyList()
            }
        }

        val updatedSnap = resp.optJSONArray("components")
            ?.optJSONObject(0)
            ?.optString("snapshot", "")
            .orEmpty()
        if (updatedSnap.isNotBlank()) {
            state.inboxSnapshot = updatedSnap
        }
        return unwrapPriyoMessagesFromSnapshot(state.inboxSnapshot)
    }

    // -------------------------------------------------------------------------
    // Unified Dual-Provider Public API (Temp.tf + Priyo Mail)
    // -------------------------------------------------------------------------

    suspend fun generateRealTempMail(
        preferMailTm: Boolean = true,
        isAborted: () -> Boolean = { false }
    ): TempMailSession = generateRealTempMailForAttempt(attempt = if (preferMailTm) 0 else 1, isAborted = isAborted)

    suspend fun generateRealTempMailForAttempt(
        attempt: Int,
        isAborted: () -> Boolean = { false }
    ): TempMailSession {
        if (isAborted()) throw CancellationException("Aborted")
        val order = synchronized(stateLock) {
            val pick = Math.floorMod(providerCursor + attempt, 2)
            providerCursor = (providerCursor + 1) % 1024
            if (pick == 0) {
                listOf(TempMailProvider.TEMPTF, TempMailProvider.PRIYO)
            } else {
                listOf(TempMailProvider.PRIYO, TempMailProvider.TEMPTF)
            }
        }

        var lastError: Throwable? = null
        for ((idx, provider) in order.withIndex()) {
            if (isAborted()) throw CancellationException("Aborted")
            val stickyKey = "${provider.name.lowercase()}_create_${attempt}_$idx"
            try {
                return when (provider) {
                    TempMailProvider.TEMPTF -> createTempTfSession(stickyKey, isAborted)
                    TempMailProvider.PRIYO -> createPriyoSession(stickyKey, isAborted)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                lastError = e
            }
        }
        throw lastError ?: IllegalStateException("Failed to create Temp.tf or Priyo Mail inbox")
    }

    suspend fun generateRandomEmail(isAborted: () -> Boolean = { false }): TempMailSession =
        generateRealTempMailForAttempt(attempt = 0, isAborted = isAborted)

    private suspend fun fetchMessagesForSession(
        email: String,
        token: String,
        isAborted: () -> Boolean
    ): List<JSONObject> {
        val provider = when {
            token.startsWith("priyo:", ignoreCase = true) -> TempMailProvider.PRIYO
            else -> getProviderForEmail(email) ?: if (priyoSessionsByEmail.containsKey(email.trim().lowercase())) {
                TempMailProvider.PRIYO
            } else {
                TempMailProvider.TEMPTF
            }
        }
        return when (provider) {
            TempMailProvider.PRIYO -> fetchPriyoMessages(email, isAborted)
            TempMailProvider.TEMPTF -> fetchTempTfMessages(email, isAborted)
        }
    }

    private fun mailIdOf(obj: JSONObject): String? {
        val raw = obj.opt("id") ?: obj.opt("mail_id") ?: obj.opt("_id") ?: return null
        if (raw == JSONObject.NULL) return null
        val s = raw.toString().trim()
        return s.ifEmpty { null }
    }

    suspend fun getInboxMailIds(
        email: String,
        token: String = "",
        isAborted: () -> Boolean = { false }
    ): List<String> {
        if (email.isBlank()) return emptyList()
        return try {
            fetchMessagesForSession(email, token, isAborted).mapNotNull { mailIdOf(it) }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Throwable) {
            emptyList()
        }
    }

    suspend fun waitForCode(
        email: String,
        token: String = "",
        timeoutMs: Long = 120_000L,
        excludeIds: Set<String> = emptySet(),
        serviceFilter: MailServiceFilter = MailServiceFilter.ANY,
        isAborted: () -> Boolean = { false }
    ): String? {
        val pollStartMs = System.currentTimeMillis()
        val deadline = pollStartMs + timeoutMs
        val checkedNoCodeIds = HashSet<String>()

        while (System.currentTimeMillis() < deadline) {
            if (isAborted()) return null
            try {
                val sortedMails = fetchMessagesForSession(email, token, isAborted)
                val freshItems = sortedMails.filter { item ->
                    val id = mailIdOf(item)
                    id == null || (!excludeIds.contains(id) && !checkedNoCodeIds.contains(id))
                }

                // Pass 1: Exact service-matched emails (strictly Muse or strictly Meta)
                for (detail in freshItems) {
                    if (matchesServiceFilter(detail, serviceFilter)) {
                        extractSixDigitCode(detail)?.let { return it }
                    }
                }

                val elapsedMs = System.currentTimeMillis() - pollStartMs

                // Pass 2: Immediate non-conflicting fallback + Meta Login Code ('Use code XXXXXX to log in') used by Muse AI
                for (detail in freshItems) {
                    val id = mailIdOf(detail)
                    val code = extractSixDigitCode(detail)
                    val allowFallback = when (serviceFilter) {
                        MailServiceFilter.ANY -> true
                        MailServiceFilter.MUSE_ONLY ->
                            (!hasMetaSignal(detail) && isGenericOtpEmail(detail)) ||
                                (elapsedMs >= MUSE_LOGIN_CODE_GRACE_MS &&
                                    isMetaLoginCodeMail(detail) &&
                                    !isMetaSignupConfirmMail(detail))
                        MailServiceFilter.META_ONLY -> !hasMuseSignal(detail) && isGenericOtpEmail(detail)
                    }
                    if (allowFallback && code != null) {
                        return code
                    }
                    val hasBodyContent = detail.optString("text").isNotBlank() ||
                        detail.optString("html").isNotBlank() ||
                        detail.optString("body").isNotBlank()
                    if (id != null && code == null && hasBodyContent) {
                        checkedNoCodeIds.add(id)
                    }
                }

                // Pass 3: Fallback to remaining Meta-delivered emails on Muse AI after brief grace
                if (serviceFilter == MailServiceFilter.MUSE_ONLY &&
                    elapsedMs >= MUSE_META_FALLBACK_GRACE_MS
                ) {
                    val prioritized = freshItems.sortedBy { item ->
                        when {
                            hasMuseSignal(item) -> 0
                            isMetaLoginCodeMail(item) -> 1
                            !isMetaSignupConfirmMail(item) -> 2
                            else -> 3
                        }
                    }
                    for (detail in prioritized) {
                        if (isMetaSignupConfirmMail(detail) && elapsedMs < MUSE_SIGNUP_CONFIRM_FALLBACK_MS) {
                            continue
                        }
                        if (isTargetServiceMail(detail) || isGenericOtpEmail(detail)) {
                            extractSixDigitCode(detail)?.let { return it }
                        }
                    }
                }
            } catch (e: CancellationException) {
                return null
            } catch (_: Throwable) {
                // Keep polling until deadline
            }

            val remaining = deadline - System.currentTimeMillis()
            if (remaining <= 0L) break
            val interval = DEFAULT_POLL_INTERVAL_MS + random.nextInt(60).toLong()
            if (!interruptibleSleep(min(interval, remaining), isAborted)) {
                return null
            }
        }
        return null
    }

    private fun stripHtml(html: String?): String {
        if (html.isNullOrBlank()) return ""
        return html
            .replace(STYLE_TAG_REGEX, " ")
            .replace(SCRIPT_TAG_REGEX, " ")
            .replace(HTML_TAG_REGEX, " ")
            .replace(WHITESPACE_REGEX, " ")
            .trim()
    }

    private fun decodeBasicEntities(str: String): String {
        return str
            .replace("&nbsp;", " ", ignoreCase = true)
            .replace("&zwnj;", "", ignoreCase = true)
            .replace("&zwj;", "", ignoreCase = true)
            .replace("&shy;", "", ignoreCase = true)
            .replace("&lt;", "<", ignoreCase = true)
            .replace("&gt;", ">", ignoreCase = true)
            .replace("&quot;", "\"", ignoreCase = true)
            .replace("&#39;", "'", ignoreCase = true)
            .replace("&apos;", "'", ignoreCase = true)
            .replace(HEX_ENTITY_REGEX) { match ->
                val code = match.groupValues[1].toIntOrNull(16)
                if (code != null && code in 1..0xFFFF) code.toChar().toString() else match.value
            }
            .replace(NUMERIC_ENTITY_REGEX) { match ->
                val code = match.groupValues[1].toIntOrNull()
                if (code != null && code in 1..0xFFFF) code.toChar().toString() else match.value
            }
            .replace(ZERO_WIDTH_REGEX, "")
            .replace("&amp;", "&", ignoreCase = true)
    }

    private fun buildNormalizedMailHeader(mail: JSONObject): String = listOf(
        mail.optString("from"),
        mail.optString("from_mail"),
        mail.optString("from_name"),
        mail.optString("sender_email"),
        mail.optString("sender_name"),
        mail.optString("sender"),
        mail.optString("subject")
    ).filter { it.isNotBlank() }.joinToString(" ").lowercase()

    private fun buildNormalizedMailAll(mail: JSONObject): String = listOf(
        mail.optString("from"),
        mail.optString("from_mail"),
        mail.optString("from_name"),
        mail.optString("sender_email"),
        mail.optString("sender_name"),
        mail.optString("sender"),
        mail.optString("subject"),
        mail.optString("preview"),
        mail.optString("text"),
        stripHtml(mail.optString("body")),
        stripHtml(mail.optString("html"))
    ).filter { it.isNotBlank() }.joinToString(" ").lowercase()

    internal fun hasMetaSignal(mail: JSONObject): Boolean {
        val header = buildNormalizedMailHeader(mail)
        val combined = buildNormalizedMailAll(mail)
        val explicitMuseHeader = header.contains("muse.ai") ||
            header.contains("muse ai") ||
            header.contains("@muse") ||
            MUSE_WORD_REGEX.containsMatchIn(header)
        val strongMetaSender = header.contains("facebook") ||
            header.contains("facebookmail") ||
            header.contains("accountscenter") ||
            header.contains("meta.ai") ||
            header.contains("@meta.com") ||
            header.contains("meta ai") ||
            header.contains("meta account") ||
            header.contains("instagram")
        if (strongMetaSender) return true
        if (explicitMuseHeader) return false
        val strongMetaBody = combined.contains("facebookmail") ||
            combined.contains("accountscenter.meta.com") ||
            combined.contains("meta.ai") ||
            combined.contains("meta ai") ||
            combined.contains("meta account") ||
            combined.contains("confirm your meta") ||
            combined.contains("enter this code on meta") ||
            (combined.contains("facebook") && !combined.contains("muse"))
        if (strongMetaBody) return true
        return !hasMuseSignal(mail) && META_WORD_REGEX.containsMatchIn(combined)
    }

    internal fun hasMuseSignal(mail: JSONObject): Boolean {
        val header = buildNormalizedMailHeader(mail)
        val combined = buildNormalizedMailAll(mail)
        return header.contains("muse.ai") ||
            header.contains("muse ai") ||
            header.contains("@muse") ||
            MUSE_WORD_REGEX.containsMatchIn(header) ||
            combined.contains("muse.ai") ||
            combined.contains("muse ai") ||
            combined.contains("sign in to muse") ||
            combined.contains("welcome to muse") ||
            combined.contains("muse verification") ||
            MUSE_WORD_REGEX.containsMatchIn(combined)
    }

    private fun isGenericOtpEmail(mail: JSONObject): Boolean {
        val combined = buildNormalizedMailAll(mail)
        return combined.contains("one-time") ||
            combined.contains("passcode") ||
            combined.contains("login code") ||
            combined.contains("to log in") ||
            combined.contains("log in to your meta") ||
            combined.contains("sign-in code") ||
            combined.contains("verification code") ||
            combined.contains("confirmation code") ||
            combined.contains("security code") ||
            combined.contains("6-digit code") ||
            combined.contains("confirm your account") ||
            combined.contains("confirm your email") ||
            combined.contains("your code is") ||
            combined.contains("code is") ||
            combined.contains("enter the code") ||
            combined.contains("enter this code") ||
            combined.contains("code to sign up") ||
            combined.contains("otp")
    }

    internal fun isMetaLoginCodeMail(mail: JSONObject): Boolean {
        if (isMetaSignupConfirmMail(mail)) return false
        val combined = buildNormalizedMailAll(mail)
        if (combined.contains("meta confirmation code") ||
            combined.contains("enter this code on meta")
        ) {
            return false
        }
        return combined.contains("login code") ||
            combined.contains("to log in") ||
            combined.contains("log in to your meta") ||
            combined.contains("sign-in code") ||
            combined.contains("sign in to muse") ||
            combined.contains("one-time passcode") ||
            combined.contains("verification code")
    }

    internal fun isMetaSignupConfirmMail(mail: JSONObject): Boolean {
        if (hasMuseSignal(mail)) return false
        val combined = buildNormalizedMailAll(mail)
        return combined.contains("confirm your email address") ||
            combined.contains("for your new meta account")
    }

    internal fun matchesServiceFilter(mail: JSONObject, filter: MailServiceFilter): Boolean {
        val header = buildNormalizedMailHeader(mail)
        return when (filter) {
            MailServiceFilter.MUSE_ONLY -> {
                val explicitMetaSender = header.contains("facebook") ||
                    header.contains("facebookmail") ||
                    header.contains("accountscenter") ||
                    header.contains("meta.ai") ||
                    header.contains("@meta.com") ||
                    header.contains("meta account") ||
                    header.contains("meta ai")
                if (explicitMetaSender && !header.contains("muse")) return false
                hasMuseSignal(mail) && !hasMetaSignal(mail)
            }
            MailServiceFilter.META_ONLY -> {
                if (header.contains("muse.ai") || header.contains("muse ai")) return false
                hasMetaSignal(mail) && !hasMuseSignal(mail)
            }
            MailServiceFilter.ANY -> isTargetServiceMail(mail)
        }
    }

    private fun isTargetServiceMail(mail: JSONObject): Boolean {
        val combined = buildNormalizedMailAll(mail)
        return combined.contains("meta ai") ||
            combined.contains("meta.ai") ||
            combined.contains("muse ai") ||
            combined.contains("muse.ai") ||
            combined.contains("facebook") ||
            combined.contains("facebookmail") ||
            combined.contains("accountscenter") ||
            combined.contains("confirm your account") ||
            combined.contains("confirmation code") ||
            combined.contains("verification") ||
            combined.contains("code") ||
            META_WORD_REGEX.containsMatchIn(combined) ||
            MUSE_WORD_REGEX.containsMatchIn(combined)
    }

    internal fun extractSixDigitCode(mail: JSONObject): String? {
        val rawBody = mail.optString("body")
        val rawHtml = mail.optString("html")
        val rawContent = mail.optString("content")
        for (rawHtmlCandidate in listOf(rawHtml, rawBody, rawContent)) {
            if (rawHtmlCandidate.contains("<")) {
                extractTempTfHtmlOtp(rawHtmlCandidate)?.let { return it }
            }
        }
        val candidates = listOf(
            mail.optString("subject"),
            mail.optString("preview"),
            mail.optString("text"),
            rawBody,
            stripHtml(rawHtml),
            stripHtml(rawContent)
        )
        for (rawField in candidates) {
            extractContextualSixDigitCode(rawField)?.let { return it }
        }
        for (rawField in candidates) {
            extractSixDigitCodeFromText(rawField)?.let { return it }
        }
        return null
    }

    private fun extractTempTfHtmlOtp(rawHtml: String): String? {
        if (rawHtml.isBlank()) return null
        val cleanHtml = decodeBasicEntities(rawHtml).replace(HEX_COLOR_REGEX, " ")
        for (regex in TEMPTF_HTML_OTP_REGEXES) {
            val match = regex.find(cleanHtml)
            val code = match?.groupValues?.getOrNull(1)?.trim()
            if (code != null && code.length == 6 && code.all { it.isDigit() }) {
                return code
            }
        }
        return null
    }

    private fun normalizeFieldForCodeScan(rawField: String): String {
        val normalized = if (rawField.contains("<") && rawField.contains(">")) {
            stripHtml(rawField)
        } else {
            rawField
        }
        return decodeBasicEntities(normalized)
    }

    private fun extractContextualSixDigitCode(rawField: String): String? {
        if (rawField.isBlank()) return null
        if (rawField.contains("<")) {
            extractTempTfHtmlOtp(rawField)?.let { return it }
        }
        val field = normalizeFieldForCodeScan(rawField)
        val prefix = PREFIX_CODE_REGEX.find(field)
        if (prefix != null) {
            val digits = prefix.groupValues[1].filter { it.isDigit() }
            if (digits.length == 6) return digits
        }
        val contextual = CONTEXTUAL_CODE_REGEX.find(field)
        if (contextual != null) {
            val digits = contextual.groupValues[1].filter { it.isDigit() }
            if (digits.length == 6) return digits
        }
        return null
    }

    internal fun extractSixDigitCodeFromText(rawField: String): String? {
        if (rawField.isBlank()) return null
        if (rawField.contains("<")) {
            extractTempTfHtmlOtp(rawField)?.let { return it }
        }
        val field = normalizeFieldForCodeScan(rawField)
        extractContextualSixDigitCode(field)?.let { return it }
        val strippedColors = field.replace(HEX_COLOR_REGEX, " ")
        val direct6 = SIX_DIGIT_REGEX.find(strippedColors)
        if (direct6 != null) {
            return direct6.value
        }
        val grouped33 = GROUPED_3_3_REGEX.find(strippedColors)
        if (grouped33 != null) {
            return grouped33.groupValues[1] + grouped33.groupValues[2]
        }
        val split6 = SPLIT_SIX_DIGIT_REGEX.find(strippedColors)
        if (split6 != null) {
            return (1..6).joinToString("") { split6.groupValues[it] }
        }
        return null
    }

    private class NonRetryableHttpException(message: String) : RuntimeException(message)

    private class RateLimitHttpException(
        val code: Int,
        val retryAfterMs: Long,
        message: String
    ) : RuntimeException(message)
}
