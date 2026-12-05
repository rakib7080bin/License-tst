package com.example.automation

import android.content.Context
import android.webkit.WebViewDatabase
import androidx.webkit.ProxyConfig
import androidx.webkit.ProxyController
import androidx.webkit.WebViewFeature
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.Authenticator
import okhttp3.Credentials
import okhttp3.OkHttpClient
import java.net.InetSocketAddress
import java.net.Proxy
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.resume

data class MailProxyEntry(
    val host: String,
    val port: Int,
    val username: String,
    val password: String
) {
    val label: String get() = "$host:$port"
}

/**
 * Unified HTTP proxy pool for both Temp Mail API requests (Priyo Mail & Temp.tf)
 * and Android WebView automation traffic, with per-tab proxy slots coupled to device rotation.
 */
class MailProxyPool(
    rawProxiesText: String = RAW_PROXIES
) {
    companion object {
        const val TAB_SLOT_COUNT = 4
        const val RAW_PROXIES = """
45.158.195.216:13292:867253762012384537:bil1zVFRDCAO
64.40.158.172:13292:122714001967889177:aCmyjvTFCpeJ
45.158.193.42:19247:264456768323163729954:idDlCdb1qLif
45.81.27.241:63281:935618689547617651:3SXDmVFQWSZE
45.81.26.223:13292:907002226072654233:OCrewUHuZhQj
45.158.194.31:19247:416302268112601992738:UDbGG4JMkDY5
104.234.73.102:63281:13550815589570803:h7KeSWT2ox4F
45.158.192.130:63281:42385795985201907:mxsKHvCgraXV
45.158.195.36:13292:840616269131027225:owmlUq69tt2i
104.234.73.238:13292:27764228955309081:KnhyoN7Zl2zM
45.81.27.111:13292:921426759499682201:zrtMsOFMmHbD
50.114.75.85:63281:69681830797920115:ae7kCecsHwiG
45.81.26.20:13292:879917488136308505:kRaUO4c0wlkQ
45.158.194.90:19247:420620598720860065826:fSxz7VlTLwWZ
45.81.26.210:13292:895419635632836121:0OCOxvcwwwna
50.114.75.180:63281:83201309271152627:XbUtgTJSujiW
45.158.195.89:13292:853072219993184921:ndJA7TP4nzUk
104.234.73.82:13292:1760626703069209:QyplNvCIeqSL
45.81.26.21:19247:3382413301264408871458:GrjuEUiThGC9
45.158.195.9:13292:839971813658091161:P2ulJPLHDN80
45.81.26.168:13292:894356108021761305:MkgjDgJBmrvE
104.234.73.107:13292:13568600477684633:Jjn0apUVZQhU
45.158.195.124:63281:853744671567887859:eR0xTWAc4sde
45.158.193.44:63281:68804948760974323:dC0LXkjckY6o
45.158.194.72:63281:109176738606542835:aWtIj9eWMil5
50.114.75.174:63281:82997055623992563:D5727b5d3N5O
"""

        fun parseProxies(raw: String): List<MailProxyEntry> =
            raw.lineSequence()
                .map { it.trim() }
                .filter { it.isNotEmpty() && !it.startsWith("#") }
                .mapNotNull { line ->
                    val parts = line.split(':', limit = 4)
                    if (parts.size < 4) return@mapNotNull null
                    val host = parts[0].trim()
                    val port = parts[1].trim().toIntOrNull() ?: return@mapNotNull null
                    val user = parts[2].trim()
                    val pass = parts[3].trim()
                    if (host.isBlank() || port !in 1..65535) return@mapNotNull null
                    MailProxyEntry(host = host, port = port, username = user, password = pass)
                }
                .toList()
    }

    val proxies: List<MailProxyEntry> = parseProxies(rawProxiesText)
    val proxyCount: Int get() = proxies.size

    @Volatile
    var isEnabled: Boolean = false
        set(value) {
            field = value
            publishDeviceProxyLabel()
        }

    private val stickyByKey = ConcurrentHashMap<String, Int>()
    private val threadStickyIndex = ThreadLocal<Int?>()
    private val cooldownUntilByIndex = ConcurrentHashMap<Int, Long>()
    private val nextCursor = AtomicInteger(0)

    private val deviceProxyLock = Any()
    private val tabProxyIndices = IntArray(TAB_SLOT_COUNT) { idx ->
        if (proxies.isEmpty()) -1 else (idx * 6) % proxies.size
    }

    @Volatile
    private var activeDeviceProxyIndex: Int = if (proxies.isNotEmpty()) tabProxyIndices[0] else -1

    @Volatile
    private var deviceProxyRotationCount: Int = 0

    @Volatile
    private var lastAppliedWebViewSignature: String = ""

    private val _activeDeviceProxyLabel = MutableStateFlow("Direct")
    val activeDeviceProxyLabelFlow: StateFlow<String> = _activeDeviceProxyLabel.asStateFlow()

    @Volatile
    private var primaryBaseClientRef: OkHttpClient? = null
    private val primaryClientCache = ConcurrentHashMap<Int, OkHttpClient>()

    private fun safeTab(tabIndex: Int): Int = tabIndex.coerceIn(0, TAB_SLOT_COUNT - 1)

    private fun publishDeviceProxyLabel() {
        val entry = currentDeviceProxy()
        _activeDeviceProxyLabel.value = entry?.label ?: "Direct"
    }

    fun currentDeviceProxy(): MailProxyEntry? {
        if (!isEnabled || proxies.isEmpty()) return null
        val now = System.currentTimeMillis()
        synchronized(deviceProxyLock) {
            val cur = activeDeviceProxyIndex
            if (cur in proxies.indices) {
                val blockedUntil = cooldownUntilByIndex[cur] ?: 0L
                if (blockedUntil <= now) {
                    return proxies[cur]
                }
            }
            val chosen = pickHealthyIndex(excludeIndex = cur.takeIf { it in proxies.indices }, nowMs = now)
            activeDeviceProxyIndex = chosen
            return proxies.getOrNull(chosen)
        }
    }

    fun currentDeviceProxyLabel(): String =
        currentDeviceProxy()?.label ?: if (isEnabled && proxies.isNotEmpty()) proxies.first().label else "Direct"

    /**
     * Returns the proxy currently assigned to the specified tab slot (0..3).
     * Each tab keeps its own independent proxy slot so multi-tab device rotations stay isolated.
     */
    fun currentTabProxy(tabIndex: Int): MailProxyEntry? {
        if (!isEnabled || proxies.isEmpty()) return null
        val safeIdx = safeTab(tabIndex)
        val now = System.currentTimeMillis()
        synchronized(deviceProxyLock) {
            val cur = tabProxyIndices[safeIdx]
            if (cur in proxies.indices) {
                val blockedUntil = cooldownUntilByIndex[cur] ?: 0L
                if (blockedUntil <= now) {
                    return proxies[cur]
                }
            }
            val otherTabIndices = buildOtherTabIndices(safeIdx, cur)
            val chosen = pickHealthyIndexExcluding(otherTabIndices, nowMs = now)
            tabProxyIndices[safeIdx] = chosen
            return proxies.getOrNull(chosen)
        }
    }

    fun currentTabProxyLabel(tabIndex: Int): String =
        currentTabProxy(tabIndex)?.label ?: "Direct"

    fun rotateDeviceProxy(cooldownMs: Long = 90_000L): MailProxyEntry? {
        return rotateTabProxy(tabIndex = 0, cooldownMs = cooldownMs)
    }

    /**
     * Rotates the proxy assigned specifically to [tabIndex] (coupled with its device fingerprint rotation),
     * puts the previous proxy on cooldown, and synchronizes WebView's active proxy cursor to this tab.
     */
    fun rotateTabProxy(tabIndex: Int, cooldownMs: Long = 90_000L): MailProxyEntry? {
        if (proxies.isEmpty()) {
            publishDeviceProxyLabel()
            return null
        }
        val safeIdx = safeTab(tabIndex)
        val now = System.currentTimeMillis()
        val chosenEntry = synchronized(deviceProxyLock) {
            val prevIdx = tabProxyIndices[safeIdx].takeIf { it in proxies.indices }
                ?: activeDeviceProxyIndex.takeIf { it in proxies.indices }
            if (prevIdx != null && cooldownMs > 0L) {
                cooldownUntilByIndex[prevIdx] = now + cooldownMs
            }
            val avoid = buildOtherTabIndices(safeIdx, prevIdx)
            val nextIdx = pickHealthyIndexExcluding(avoid, nowMs = now)
            tabProxyIndices[safeIdx] = nextIdx
            activeDeviceProxyIndex = nextIdx
            deviceProxyRotationCount++
            lastAppliedWebViewSignature = ""
            if (isEnabled) proxies.getOrNull(nextIdx) else null
        }
        publishDeviceProxyLabel()
        return chosenEntry
    }

    private fun buildOtherTabIndices(targetTab: Int, extraExclude: Int?): Set<Int> {
        val out = HashSet<Int>(TAB_SLOT_COUNT + 1)
        if (extraExclude != null && extraExclude in proxies.indices) {
            out.add(extraExclude)
        }
        for (i in tabProxyIndices.indices) {
            if (i != targetTab && tabProxyIndices[i] in proxies.indices) {
                out.add(tabProxyIndices[i])
            }
        }
        return out
    }

    fun findProxyForAuthHost(host: String?, tabIndex: Int? = null): MailProxyEntry? {
        if (!isEnabled || proxies.isEmpty()) return null
        val cleanHost = host?.trim()?.lowercase().orEmpty()
        val preferred = if (tabIndex != null) currentTabProxy(tabIndex) else currentDeviceProxy()
        if (cleanHost.isBlank()) return preferred
        if (preferred != null && preferred.host.equals(cleanHost, ignoreCase = true)) {
            return preferred
        }
        return proxies.firstOrNull { it.host.equals(cleanHost, ignoreCase = true) } ?: preferred
    }

    fun buildWebViewProxyConfig(entry: MailProxyEntry): ProxyConfig =
        ProxyConfig.Builder()
            .addProxyRule("${entry.host}:${entry.port}")
            .addBypassRule("localhost")
            .addBypassRule("127.0.0.1")
            .addBypassRule("::1")
            .build()

    fun applyWebViewProxyAsync(
        context: Context,
        forceReapply: Boolean = false,
        onApplied: (() -> Unit)? = null
    ) {
        val supported = runCatching {
            WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)
        }.getOrDefault(false)
        if (!supported) {
            onApplied?.invoke()
            return
        }
        val appCtx = context.applicationContext
        val entry = currentDeviceProxy()
        val targetSig = if (entry != null) "${entry.host}:${entry.port}" else "OFF"
        if (!forceReapply && targetSig == lastAppliedWebViewSignature) {
            onApplied?.invoke()
            return
        }
        TabThreadPool.runOnUiThread {
            runCatching {
                WebViewDatabase.getInstance(appCtx).clearHttpAuthUsernamePassword()
            }
            val exec = Executor { cmd -> TabThreadPool.runOnUiThread { cmd.run() } }
            val controller = runCatching { ProxyController.getInstance() }.getOrNull()
            if (controller == null) {
                onApplied?.invoke()
                return@runOnUiThread
            }
            if (entry == null) {
                runCatching {
                    controller.clearProxyOverride(exec) {
                        lastAppliedWebViewSignature = "OFF"
                        publishDeviceProxyLabel()
                        onApplied?.invoke()
                    }
                }.onFailure {
                    lastAppliedWebViewSignature = "OFF"
                    onApplied?.invoke()
                }
            } else {
                val cfg = buildWebViewProxyConfig(entry)
                runCatching {
                    controller.setProxyOverride(cfg, exec) {
                        lastAppliedWebViewSignature = targetSig
                        publishDeviceProxyLabel()
                        onApplied?.invoke()
                    }
                }.onFailure {
                    onApplied?.invoke()
                }
            }
        }
    }

    suspend fun syncWebViewProxy(
        context: Context,
        forceReapply: Boolean = false,
        timeoutMs: Long = 1_500L
    ): MailProxyEntry? {
        val entry = currentDeviceProxy()
        val supported = runCatching {
            WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)
        }.getOrDefault(false)
        if (!supported) return entry
        val targetSig = if (entry != null) "${entry.host}:${entry.port}" else "OFF"
        if (!forceReapply && targetSig == lastAppliedWebViewSignature) {
            return entry
        }
        withTimeoutOrNull(timeoutMs) {
            suspendCancellableCoroutine<Unit> { cont ->
                applyWebViewProxyAsync(context, forceReapply = forceReapply) {
                    if (cont.isActive) cont.resume(Unit)
                }
            }
        }
        return entry
    }

    suspend fun syncWebViewProxyForTab(
        context: Context,
        tabIndex: Int,
        forceReapply: Boolean = false,
        timeoutMs: Long = 1_500L
    ): MailProxyEntry? {
        val safeIdx = safeTab(tabIndex)
        val entry = currentTabProxy(safeIdx)
        if (entry != null) {
            synchronized(deviceProxyLock) {
                val idx = tabProxyIndices[safeIdx]
                if (idx in proxies.indices) {
                    activeDeviceProxyIndex = idx
                }
            }
            publishDeviceProxyLabel()
        }
        return syncWebViewProxy(context, forceReapply = forceReapply, timeoutMs = timeoutMs)
    }

    fun currentStickyProxy(stickyKey: String? = null): MailProxyEntry? {
        if (!isEnabled || proxies.isEmpty()) return null
        val idx = resolveStickyIndex(stickyKey)
        return proxies.getOrNull(idx)
    }

    fun rotateStickyProxy(stickyKey: String? = null, cooldownMs: Long = 60_000L): MailProxyEntry? {
        if (proxies.isEmpty()) return null
        val normalizedKey = stickyKey?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
        val prevIdx = normalizedKey?.let { stickyByKey[it] } ?: threadStickyIndex.get()
        val now = System.currentTimeMillis()
        if (prevIdx != null && prevIdx in proxies.indices && cooldownMs > 0L) {
            cooldownUntilByIndex[prevIdx] = now + cooldownMs
        }
        val nextIdx = pickHealthyIndex(excludeIndex = prevIdx, nowMs = now)
        threadStickyIndex.set(nextIdx)
        if (normalizedKey != null) {
            stickyByKey[normalizedKey] = nextIdx
        }
        return proxies.getOrNull(nextIdx)
    }

    fun clientForRequest(
        baseClient: OkHttpClient,
        stickyKey: String? = null
    ): Pair<OkHttpClient, MailProxyEntry?> {
        if (!isEnabled || proxies.isEmpty()) {
            return baseClient to null
        }
        val idx = resolveStickyIndex(stickyKey)
        val entry = proxies.getOrNull(idx) ?: return baseClient to null
        val proxiedClient = getOrBuildProxiedClient(baseClient, idx, entry)
        return proxiedClient to entry
    }

    private fun resolveStickyIndex(stickyKey: String?): Int {
        val normalizedKey = stickyKey?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
        val now = System.currentTimeMillis()
        val existing = normalizedKey?.let { stickyByKey[it] } ?: threadStickyIndex.get()
        if (existing != null && existing in proxies.indices) {
            val blockedUntil = cooldownUntilByIndex[existing] ?: 0L
            if (blockedUntil <= now) {
                threadStickyIndex.set(existing)
                if (normalizedKey != null) stickyByKey[normalizedKey] = existing
                return existing
            }
        }
        val chosen = pickHealthyIndex(excludeIndex = existing, nowMs = now)
        threadStickyIndex.set(chosen)
        if (normalizedKey != null) {
            stickyByKey[normalizedKey] = chosen
        }
        return chosen
    }

    private fun pickHealthyIndex(excludeIndex: Int?, nowMs: Long): Int {
        val size = proxies.size
        if (size <= 1) return 0
        val start = Math.floorMod(nextCursor.getAndIncrement(), size)
        for (offset in 0 until size) {
            val candidate = (start + offset) % size
            if (candidate == excludeIndex) continue
            val blockedUntil = cooldownUntilByIndex[candidate] ?: 0L
            if (blockedUntil <= nowMs) {
                return candidate
            }
        }
        // If all proxies are currently cooling down, pick the one whose cooldown expires soonest
        return (0 until size)
            .filter { it != excludeIndex }
            .minByOrNull { cooldownUntilByIndex[it] ?: 0L }
            ?: (start % size)
    }

    private fun pickHealthyIndexExcluding(excludeIndices: Set<Int>, nowMs: Long): Int {
        val size = proxies.size
        if (size <= 1) return 0
        val start = Math.floorMod(nextCursor.getAndIncrement(), size)
        // Pass 1: Prefer a proxy neither on cooldown nor actively held by another tab
        for (offset in 0 until size) {
            val candidate = (start + offset) % size
            if (excludeIndices.contains(candidate)) continue
            val blockedUntil = cooldownUntilByIndex[candidate] ?: 0L
            if (blockedUntil <= nowMs) {
                return candidate
            }
        }
        // Pass 2: Any proxy off cooldown (even if shared)
        for (offset in 0 until size) {
            val candidate = (start + offset) % size
            val blockedUntil = cooldownUntilByIndex[candidate] ?: 0L
            if (blockedUntil <= nowMs) {
                return candidate
            }
        }
        return (0 until size)
            .filter { !excludeIndices.contains(it) }
            .minByOrNull { cooldownUntilByIndex[it] ?: 0L }
            ?: (start % size)
    }

    private fun getOrBuildProxiedClient(
        baseClient: OkHttpClient,
        index: Int,
        entry: MailProxyEntry
    ): OkHttpClient {
        if (primaryBaseClientRef == null) {
            synchronized(this) {
                if (primaryBaseClientRef == null) {
                    primaryBaseClientRef = baseClient
                }
            }
        }
        if (primaryBaseClientRef === baseClient) {
            return primaryClientCache.computeIfAbsent(index) {
                buildProxiedClient(baseClient, entry)
            }
        }
        return buildProxiedClient(baseClient, entry)
    }

    private fun buildProxiedClient(baseClient: OkHttpClient, entry: MailProxyEntry): OkHttpClient {
        val proxy = Proxy(Proxy.Type.HTTP, InetSocketAddress(entry.host, entry.port))
        val authenticator = Authenticator { _, response ->
            if (response.request.header("Proxy-Authorization") != null) {
                null
            } else {
                val credential = Credentials.basic(entry.username, entry.password)
                response.request.newBuilder()
                    .header("Proxy-Authorization", credential)
                    .build()
            }
        }
        return baseClient.newBuilder()
            .proxy(proxy)
            .proxyAuthenticator(authenticator)
            .build()
    }
}
