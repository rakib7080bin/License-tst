package com.example.viewmodel

import android.annotation.SuppressLint
import android.content.Context
import android.net.Uri
import android.provider.Settings
import android.webkit.WebView
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import com.example.auth.AdminAccessPolicy
import com.example.auth.AuthenticatedUser
import com.example.automation.TabThreadPool
import com.example.automation.TempMailClient
import com.example.automation.WebViewAutomationEngine
import com.example.data.CloudLicense
import com.example.data.LocalAccountStore
import com.example.data.SheetLicenseRepository
import com.example.data.TelegramConfigRepository
import com.example.extensions.ExtensionManager
import com.example.extensions.InstalledExtension
import com.example.license.LicenseDuration
import com.example.license.LicenseManager
import com.example.license.LicenseStatus
import com.example.license.LocalLicenseRecord
import com.example.license.StoredLicenseRecord
import com.example.model.AutomationLogEntry
import com.example.model.AutomationStep
import com.example.model.Country2Fa
import com.example.model.RunnerTabUiState
import com.example.model.SavedAccountRecord
import com.example.model.TelegramChannelConfig
import com.example.model.UiState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalCoroutinesApi::class)
class MainViewModel(
    val deviceId: String,
    private val telegramConfigRepository: TelegramConfigRepository,
    private val localAccountStore: LocalAccountStore,
    val extensionManager: ExtensionManager,
    val currentUser: AuthenticatedUser = AuthenticatedUser(),
    private val sheetLicenseRepo: SheetLicenseRepository? = null,
    appContextParam: Context? = null
) : ViewModel() {

    private val _activeTabIndex = MutableStateFlow(0)
    val activeTabIndex: StateFlow<Int> = _activeTabIndex.asStateFlow()

    private val _tabStates = MutableStateFlow(
        List(TAB_COUNT) { idx -> RunnerTabUiState(tabIndex = idx, title = "Tab ${idx + 1}") }
    )
    val tabStates: StateFlow<List<RunnerTabUiState>> = _tabStates.asStateFlow()

    val anyTabRunning: StateFlow<Boolean> = _tabStates
        .map { tabs -> tabs.any { it.isRunning } }
        .stateIn(viewModelScope, SharingStarted.Eagerly, false)

    val totalCompletedCount: StateFlow<Int> = _tabStates
        .map { tabs -> tabs.sumOf { it.completedCount } }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), 0)

    private val _tabWebViewEpochs = MutableStateFlow(List(TAB_COUNT) { 0 })
    val tabWebViewEpochs: StateFlow<List<Int>> = _tabWebViewEpochs.asStateFlow()

    private var logSequence = 0L
    private val tabJobs = arrayOfNulls<Job>(TAB_COUNT)
    private var batchStartJob: Job? = null

    private val sharedTempMailClient = TempMailClient()
    private val tabThreadPool = TabThreadPool(TAB_COUNT)

    private val engines: List<WebViewAutomationEngine> = List(TAB_COUNT) { idx ->
        WebViewAutomationEngine(
            tempMailClient = sharedTempMailClient,
            profileName = "autotask_tab_${idx + 1}",
            allowSharedCookieWipe = {
                _tabStates.value.withIndex().none { (otherIdx, st) ->
                    otherIdx != idx &&
                        st.isRunning &&
                        st.currentStep != AutomationStep.OPEN_META &&
                        st.currentStep != AutomationStep.STARTING &&
                        st.currentStep != AutomationStep.CLEAR_AND_NEXT
                }
            },
            onRequestWebViewRebuild = { requestWebViewRebuild(idx) },
            tabDispatcher = tabThreadPool.dispatcherForTab(idx)
        )
    }

    // Admin tab always visible; actions use ADMIN_PIN via Sheet API
    val isAdmin: StateFlow<Boolean> = MutableStateFlow(true).asStateFlow()

    private val _remoteKeys = MutableStateFlow<List<SheetLicenseRepository.RemoteKey>>(emptyList())
    val remoteKeys: StateFlow<List<SheetLicenseRepository.RemoteKey>> = _remoteKeys.asStateFlow()

    private val _licenseBusy = MutableStateFlow(false)
    val licenseBusy: StateFlow<Boolean> = _licenseBusy.asStateFlow()

    // Keep CloudLicense type so AdminScreen / MainActivity compile.
    // Sheet keys live in remoteKeys; list UI can be wired later.
    val issuedLicensesState: StateFlow<UiState<List<CloudLicense>>> =
        MutableStateFlow<UiState<List<CloudLicense>>>(UiState.Success(emptyList())).asStateFlow()

    val savedPassword: StateFlow<String> = localAccountStore.accountPassword
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), "")

    val selectedCountry: StateFlow<Country2Fa> = localAccountStore.selectedCountry
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), Country2Fa.BD)

    val joinedTelegramUrl: StateFlow<String> = localAccountStore.joinedTelegramUrl
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), "")

    val telegramConfig: StateFlow<TelegramChannelConfig> =
        telegramConfigRepository.observeTelegramConfig(currentUser.uid)
            .catch { emit(TelegramChannelRepositoryFallback) }
            .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), TelegramChannelRepositoryFallback)

    val hasJoinedTelegramChannel: StateFlow<Boolean> = combine(
        telegramConfig,
        joinedTelegramUrl
    ) { config, joinedUrl ->
        val currentUrl = config.normalizedJoinUrl()
        currentUrl.isNotBlank() && joinedUrl.equals(currentUrl, ignoreCase = true)
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), false)

    val savedAccounts: StateFlow<List<SavedAccountRecord>> = localAccountStore.savedAccounts
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    private val _mailProxyEnabled = MutableStateFlow(false)
    val mailProxyEnabled: StateFlow<Boolean> = _mailProxyEnabled.asStateFlow()

    val activeProxyLabel: StateFlow<String> = sharedTempMailClient.proxyPool.activeDeviceProxyLabelFlow

    @Volatile
    private var appContext: Context? = null

    @Volatile
    private var hasLocalProxyOverride = false

    val extensions: StateFlow<List<InstalledExtension>> = extensionManager.extensions

    private val _extensionNotice = MutableStateFlow<Pair<String, Boolean>?>(null)
    val extensionNotice: StateFlow<Pair<String, Boolean>?> = _extensionNotice.asStateFlow()

    private val _isImportingExtension = MutableStateFlow(false)
    val isImportingExtension: StateFlow<Boolean> = _isImportingExtension.asStateFlow()

    private val _localLicense = MutableStateFlow<LocalLicenseRecord?>(null)
    private val _activeLicenseRecord = MutableStateFlow(StoredLicenseRecord()) // compat mirror

    private val licenseTickerMs = flow {
        while (true) {
            emit(System.currentTimeMillis())
            delay(1_000L)
        }
    }

    val licenseStatus: StateFlow<LicenseStatus> = combine(
        _localLicense,
        licenseTickerMs
    ) { record, nowMs ->
        LicenseManager.evaluateLocalRecord(record, nowMs)
    }.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5000),
        LicenseStatus(isValid = false, errorMessage = "Activate a valid license key to unlock automation.")
    )

    private val _licenseNotice = MutableStateFlow<Pair<String, Boolean>?>(null)
    val licenseNotice: StateFlow<Pair<String, Boolean>?> = _licenseNotice.asStateFlow()

    private val _generatedLicenseKey = MutableStateFlow<String?>(null)
    val generatedLicenseKey: StateFlow<String?> = _generatedLicenseKey.asStateFlow()

    @Volatile
    private var hasLocalLicenseOverride = false

    init {
        if (appContextParam != null) {
            appContext = appContextParam
        }
        sharedTempMailClient.setProxyEnabled(false)
        viewModelScope.launch {
            extensionManager.ensureDefaultExtensionsSeeded()
        }
        viewModelScope.launch {
            extensionManager.revision.drop(1).collect {
                engines.forEach { it.refreshExtensionScripts() }
            }
        }
        viewModelScope.launch {
            localAccountStore.mailProxyEnabled
                .catch { }
                .collect { persistedEnabled ->
                    if (!hasLocalProxyOverride) {
                        _mailProxyEnabled.value = persistedEnabled
                        sharedTempMailClient.setProxyEnabled(persistedEnabled)
                        appContext?.let { ctx ->
                            sharedTempMailClient.proxyPool.applyWebViewProxyAsync(ctx, forceReapply = true)
                        }
                    }
                }
        }
        // Load sheet license from SharedPreferences (no LocalAccountStore API change needed)
        viewModelScope.launch {
            val rec = loadLocalLicenseFromPrefs()
            if (!hasLocalLicenseOverride && rec != null) {
                _localLicense.value = rec
                _activeLicenseRecord.value = StoredLicenseRecord(
                    key = rec.key,
                    activatedAtMs = rec.activatedAtMs,
                    history = mapOf(rec.key to rec.activatedAtMs)
                )
            }
        }
        viewModelScope.launch {
            licenseStatus.collect { status ->
                if (!status.isValid && _tabStates.value.any { it.isRunning }) {
                    stopAllTabs()
                    val msg = status.errorMessage ?: "License expired — automation stopped."
                    _licenseNotice.value = msg to true
                    appendTabLog(_activeTabIndex.value, msg, isError = true)
                }
            }
        }
        // Fast poll for admin revoke (~2 seconds)
        viewModelScope.launch {
            loadRemoteKeys(LicenseManager.ADMIN_PIN)
            while (true) {
                delay(2000L)
                val rec = _localLicense.value ?: continue
                if (rec.key.isBlank()) continue
                val repo = sheetLicenseRepo ?: continue
                val result = repo.validateOnline(rec)
                if (result.record != null) {
                    _localLicense.value = result.record
                    runCatching { saveLocalLicenseToPrefs(result.record) }
                    if (result.record.serverStatus.equals("revoked", true)) {
                        stopAllTabs()
                        _licenseNotice.value = "License revoked by admin." to true
                        appendTabLog(_activeTabIndex.value, "License revoked by admin.", isError = true)
                    }
                }
            }
        }
    }

    private suspend fun revokeLocalLicenseAndStop(reason: String) {
        stopAllTabs()
        hasLocalLicenseOverride = true
        _localLicense.value = null
        _activeLicenseRecord.value = StoredLicenseRecord()
        _licenseNotice.value = reason to true
        appendTabLog(_activeTabIndex.value, reason, isError = true)
        runCatching { clearLocalLicensePrefs() }
        runCatching { localAccountStore.clearActivatedLicense() }
    }

    private fun isCurrentlyAdmin(): Boolean = true

    fun currentLicenseStatus(nowMs: Long = System.currentTimeMillis()): LicenseStatus =
        LicenseManager.evaluateLocalRecord(_localLicense.value, nowMs)

    fun generateLicenseKey(
        duration: LicenseDuration,
        maxDevices: Int = 1,
        note: String = ""
    ): String {
        val repo = sheetLicenseRepo
        if (repo == null) {
            _licenseNotice.value = "Sheet license not configured." to true
            return ""
        }
        viewModelScope.launch {
            _licenseBusy.value = true
            val result = repo.adminGenerateKey(duration, LicenseManager.ADMIN_PIN, note)
            if (result.success && result.key != null) {
                _generatedLicenseKey.value = result.key
                _licenseNotice.value = "Generated ${duration.label} key: ${result.key}" to false
                loadRemoteKeys(LicenseManager.ADMIN_PIN)
            } else {
                _licenseNotice.value = result.message to true
            }
            _licenseBusy.value = false
        }
        return _generatedLicenseKey.value.orEmpty()
    }

    fun revokeCloudLicense(keyCode: String) {
        val repo = sheetLicenseRepo ?: return
        viewModelScope.launch {
            _licenseBusy.value = true
            val result = repo.adminRevokeKey(keyCode, LicenseManager.ADMIN_PIN)
            _licenseNotice.value = result.message to !result.success
            loadRemoteKeys(LicenseManager.ADMIN_PIN)
            _licenseBusy.value = false
        }
    }

    fun deleteCloudLicense(keyCode: String) {
        revokeCloudLicense(keyCode)
    }

    fun reactivateLicenseKey(keyCode: String) {
        val repo = sheetLicenseRepo ?: return
        viewModelScope.launch {
            _licenseBusy.value = true
            val result = repo.adminReactivateKey(keyCode, LicenseManager.ADMIN_PIN)
            _licenseNotice.value = result.message to !result.success
            loadRemoteKeys(LicenseManager.ADMIN_PIN)
            _licenseBusy.value = false
        }
    }

    fun loadRemoteKeys(adminPin: String = LicenseManager.ADMIN_PIN) {
        val repo = sheetLicenseRepo ?: return
        viewModelScope.launch {
            val (ok, list) = repo.adminListKeys(adminPin)
            if (ok) _remoteKeys.value = list
        }
    }

    fun saveTelegramConfig(title: String, url: String, description: String, requireJoin: Boolean) {
        viewModelScope.launch {
            val result = telegramConfigRepository.saveTelegramConfig(
                title = title,
                url = url,
                description = description,
                requireJoinBeforeRun = requireJoin,
                adminUid = currentUser.uid
            )
            result.onSuccess {
                _licenseNotice.value = "Telegram channel config saved." to false
            }.onFailure { err ->
                _licenseNotice.value = (err.localizedMessage ?: "Failed to save Telegram config") to true
            }
        }
    }

    fun activateLicenseKey(rawKey: String): Boolean {
        val repo = sheetLicenseRepo
        if (repo == null) {
            _licenseNotice.value = "Sheet license not configured." to true
            return false
        }
        viewModelScope.launch {
            _licenseBusy.value = true
            val result = repo.activateKey(rawKey)
            if (result.success && result.record != null) {
                hasLocalLicenseOverride = true
                _localLicense.value = result.record
                _activeLicenseRecord.value = StoredLicenseRecord(
                    key = result.record.key,
                    activatedAtMs = result.record.activatedAtMs,
                    history = mapOf(result.record.key to result.record.activatedAtMs)
                )
                runCatching { saveLocalLicenseToPrefs(result.record) }
                runCatching {
                    localAccountStore.saveActivatedLicense(result.record.key, result.record.activatedAtMs)
                }
                _licenseNotice.value = result.message to false
                appendTabLog(_activeTabIndex.value, "License activated.", isError = false)
            } else {
                _licenseNotice.value = result.message to true
            }
            _licenseBusy.value = false
        }
        return true
    }

    fun deactivateLicense() {
        if (anyTabRunning.value) stopAllTabs()
        hasLocalLicenseOverride = true
        _localLicense.value = null
        _activeLicenseRecord.value = StoredLicenseRecord()
        _licenseNotice.value = "License deactivated on this device." to false
        viewModelScope.launch {
            runCatching { clearLocalLicensePrefs() }
            runCatching { localAccountStore.clearActivatedLicense() }
        }
    }

    fun clearLicenseNotice() {
        _licenseNotice.value = null
    }

    fun importExtension(uri: Uri, displayName: String? = null) {
        viewModelScope.launch {
            _isImportingExtension.value = true
            try {
                val res = extensionManager.installFromUri(uri, displayName)
                res.onSuccess { ext ->
                    _extensionNotice.value = "Installed \"${ext.name}\" v${ext.version} across all 4 tabs." to false
                    appendTabLog(_activeTabIndex.value, "Extension installed: ${ext.name} v${ext.version} (active on all 4 tabs).", isError = false)
                }.onFailure { err ->
                    _extensionNotice.value = (err.localizedMessage ?: "Failed to install extension archive.") to true
                }
            } finally {
                _isImportingExtension.value = false
            }
        }
    }

    fun installBundledHalper() {
        viewModelScope.launch {
            _isImportingExtension.value = true
            try {
                val res = extensionManager.installBundledHalper()
                res.onSuccess { ext ->
                    _extensionNotice.value = "Installed \"${ext.name}\" v${ext.version} across all 4 tabs." to false
                    appendTabLog(_activeTabIndex.value, "Bundled extension installed: ${ext.name} v${ext.version}.", isError = false)
                }.onFailure { err ->
                    _extensionNotice.value = (err.localizedMessage ?: "Failed to install bundled extension.") to true
                }
            } finally {
                _isImportingExtension.value = false
            }
        }
    }

    fun toggleExtension(extId: String, enabled: Boolean) {
        viewModelScope.launch {
            extensionManager.toggleExtension(extId, enabled)
            val extName = extensions.value.firstOrNull { it.id == extId }?.name ?: extId
            _extensionNotice.value = (if (enabled) "Enabled \"$extName\" on all 4 tabs." else "Paused \"$extName\".") to false
            appendTabLog(_activeTabIndex.value, if (enabled) "Extension enabled on all 4 tabs: $extName" else "Extension disabled: $extName", isError = false)
        }
    }

    fun removeExtension(extId: String) {
        viewModelScope.launch {
            val extName = extensions.value.firstOrNull { it.id == extId }?.name ?: extId
            extensionManager.removeExtension(extId)
            _extensionNotice.value = "Removed \"$extName\"." to false
        }
    }

    fun clearExtensionNotice() {
        _extensionNotice.value = null
    }

    fun markTelegramChannelJoined(normalizedUrl: String) {
        if (normalizedUrl.isBlank()) return
        viewModelScope.launch {
            localAccountStore.markTelegramJoined(normalizedUrl)
            appendTabLog(_activeTabIndex.value, "Opened Telegram channel: $normalizedUrl", isError = false)
        }
    }

    fun selectTab(tabIndex: Int) {
        if (tabIndex in engines.indices) {
            _activeTabIndex.value = tabIndex
        }
    }

    fun setGridCompactMode(compact: Boolean) {
        engines.forEach { it.setGridCompactMode(compact) }
    }

    private fun requestWebViewRebuild(tabIndex: Int) {
        _tabWebViewEpochs.update { list ->
            list.mapIndexed { idx, epoch -> if (idx == tabIndex) epoch + 1 else epoch }
        }
    }

    fun attachWebView(tabIndex: Int, webView: WebView) {
        appContext = webView.context.applicationContext
        val engine = engines.getOrNull(tabIndex) ?: return
        engine.attachWebView(
            wv = webView,
            onUrlChanged = { url ->
                updateTab(tabIndex) { it.copy(currentWebUrl = url) }
            },
            onRendererGone = {
                appendTabLog(tabIndex, "WebView renderer restarted by OS; recovering cleanly...", isError = true)
                requestWebViewRebuild(tabIndex)
            }
        )
        updateTab(tabIndex) { it.copy(isIsolatedProfile = engine.isProfileIsolated()) }
    }

    fun detachWebView(tabIndex: Int, webView: WebView) {
        engines.getOrNull(tabIndex)?.detachWebView(webView)
    }

    fun updatePassword(password: String) {
        viewModelScope.launch {
            localAccountStore.savePassword(password)
        }
    }

    fun updateCountry(country: Country2Fa) {
        viewModelScope.launch {
            localAccountStore.saveCountry(country)
        }
    }

    fun setMailProxyEnabled(enabled: Boolean) {
        hasLocalProxyOverride = true
        _mailProxyEnabled.value = enabled
        sharedTempMailClient.setProxyEnabled(enabled)
        appContext?.let { ctx ->
            sharedTempMailClient.proxyPool.applyWebViewProxyAsync(ctx, forceReapply = true)
        }
        val activeProxy = sharedTempMailClient.proxyPool.currentTabProxyLabel(_activeTabIndex.value)
        appendTabLog(
            _activeTabIndex.value,
            if (enabled) {
                "Proxy ON (${sharedTempMailClient.proxyCount()} IPs • Tab ${_activeTabIndex.value + 1} $activeProxy + Priyo/Temp.tf)"
            } else {
                "Proxy OFF (Direct connection — WebView & Priyo/Temp.tf)"
            },
            isError = false
        )
        viewModelScope.launch {
            localAccountStore.saveMailProxyEnabled(enabled)
        }
    }

    fun startTab(tabIndex: Int, passwordInput: String, country: Country2Fa) {
        if (tabIndex !in engines.indices) return
        if (_tabStates.value[tabIndex].isRunning) return

        val license = currentLicenseStatus()
        if (!license.isValid) {
            val errMsg = license.errorMessage ?: "Activate a valid license key before starting automation."
            _licenseNotice.value = errMsg to true
            appendTabLog(tabIndex, errMsg, isError = true)
            return
        }

        val cleanPwd = passwordInput.trim()
        if (cleanPwd.length < 6) {
            appendTabLog(tabIndex, "Password must be at least 6 characters before starting.", isError = true)
            return
        }

        val engine = engines[tabIndex]
        updateTab(tabIndex) {
            it.copy(
                isRunning = true,
                currentStep = AutomationStep.STARTING,
                lastError = null
            )
        }
        val isolationLabel = if (engine.isProfileIsolated()) "isolated profile" else "shared session"
        appendTabLog(
            tabIndex,
            "Tab ${tabIndex + 1} started [${engine.currentDeviceLabel()}] (${country.displayName} ${country.dialCode}, $isolationLabel).",
            isError = false
        )

        synchronized(tabJobs) {
            tabJobs[tabIndex]?.cancel()
            val launchedJob = viewModelScope.launch(tabThreadPool.dispatcherForTab(tabIndex)) {
                val currentJob = coroutineContext[Job]
                localAccountStore.savePassword(cleanPwd)
                localAccountStore.saveCountry(country)
                try {
                    engine.runAutomationLoop(
                        password = cleanPwd,
                        country = country,
                        onStepChanged = { step ->
                            updateTab(tabIndex) { it.copy(currentStep = step) }
                        },
                        onLog = { msg, err ->
                            appendTabLog(tabIndex, msg, err)
                        },
                        onAccountCompleted = { record ->
                            localAccountStore.upsertSavedAccount(record)
                            updateTab(tabIndex) { it.copy(completedCount = it.completedCount + 1) }
                        }
                    )
                } finally {
                    synchronized(tabJobs) {
                        if (tabJobs[tabIndex] === currentJob) {
                            tabJobs[tabIndex] = null
                            updateTab(tabIndex) { it.copy(isRunning = false, currentStep = AutomationStep.IDLE) }
                        }
                    }
                }
            }
            tabJobs[tabIndex] = launchedJob
        }
    }

    fun stopTab(tabIndex: Int) {
        if (tabIndex !in engines.indices) return
        engines[tabIndex].requestStop()
        synchronized(tabJobs) {
            tabJobs[tabIndex]?.cancel()
            tabJobs[tabIndex] = null
        }
        updateTab(tabIndex) { it.copy(isRunning = false, currentStep = AutomationStep.IDLE) }
        appendTabLog(tabIndex, "Tab ${tabIndex + 1} stopped by user.", isError = false)
    }

    fun startAllTabs(passwordInput: String, country: Country2Fa) {
        val license = currentLicenseStatus()
        if (!license.isValid) {
            val errMsg = license.errorMessage ?: "Activate a valid license key before starting automation."
            _licenseNotice.value = errMsg to true
            appendTabLog(_activeTabIndex.value, errMsg, isError = true)
            return
        }
        val cleanPwd = passwordInput.trim()
        if (cleanPwd.length < 6) {
            appendTabLog(_activeTabIndex.value, "Password must be at least 6 characters before starting.", isError = true)
            return
        }
        batchStartJob?.cancel()
        batchStartJob = viewModelScope.launch(kotlinx.coroutines.Dispatchers.Default) {
            for (idx in engines.indices) {
                if (!_tabStates.value[idx].isRunning) {
                    TabThreadPool.runOnUiThread {
                        startTab(idx, cleanPwd, country)
                    }
                    if (idx < engines.lastIndex) {
                        delay(TabThreadPool.STAGGERED_TAB_LAUNCH_DELAY_MS)
                    }
                }
            }
        }
    }

    fun stopAllTabs() {
        batchStartJob?.cancel()
        batchStartJob = null
        for (i in engines.indices) {
            val hasJob = synchronized(tabJobs) { tabJobs[i] != null }
            if (_tabStates.value[i].isRunning || hasJob) {
                stopTab(i)
            }
        }
    }

    fun wipeTabSession(tabIndex: Int) {
        if (tabIndex !in engines.indices) return
        if (_tabStates.value[tabIndex].isRunning) return
        viewModelScope.launch(tabThreadPool.dispatcher) {
            engines[tabIndex].wipeSessionAndCookies { msg ->
                appendTabLog(tabIndex, msg, isError = false)
            }
            updateTab(tabIndex) { it.copy(lastError = null) }
        }
    }

    fun clearTabLogs(tabIndex: Int) {
        if (tabIndex !in engines.indices) return
        updateTab(tabIndex) { it.copy(logs = emptyList()) }
    }

    fun clearSavedAccounts() {
        viewModelScope.launch {
            localAccountStore.clearSavedAccounts()
            appendTabLog(_activeTabIndex.value, "Cleared saved accounts from vault.", isError = false)
        }
    }

    private val logTimeFormat = SimpleDateFormat("HH:mm:ss", Locale.US)

    private inline fun updateTab(tabIndex: Int, crossinline transform: (RunnerTabUiState) -> RunnerTabUiState) {
        _tabStates.update { current ->
            current.mapIndexed { idx, item ->
                if (idx == tabIndex) transform(item) else item
            }
        }
    }

    @Synchronized
    private fun appendTabLog(tabIndex: Int, message: String, isError: Boolean) {
        if (tabIndex !in engines.indices) return
        val ts = logTimeFormat.format(Date())
        val entry = AutomationLogEntry(
            id = ++logSequence,
            timestamp = ts,
            message = message,
            isError = isError
        )
        _tabStates.update { current ->
            current.mapIndexed { idx, tab ->
                if (idx != tabIndex) {
                    tab
                } else {
                    val updatedLogs = if (tab.logs.size >= 60) {
                        tab.logs.drop(tab.logs.size - 59) + entry
                    } else {
                        tab.logs + entry
                    }
                    tab.copy(
                        logs = updatedLogs,
                        lastError = if (isError) message else tab.lastError
                    )
                }
            }
        }
    }


    private fun licensePrefs() =
        appContext?.getSharedPreferences("sheet_license_v1", Context.MODE_PRIVATE)

    private fun loadLocalLicenseFromPrefs(): LocalLicenseRecord? {
        val p = licensePrefs() ?: return null
        val key = p.getString("key", null)?.takeIf { it.isNotBlank() } ?: return null
        val exp = p.getLong("expiresAtMs", -1L)
        return LocalLicenseRecord(
            key = key,
            durationCode = p.getString("durationCode", "7D") ?: "7D",
            activatedAtMs = p.getLong("activatedAtMs", 0L),
            expiresAtMs = if (exp > 0L) exp else null,
            maxDevices = 1,
            deviceId = p.getString("deviceId", "") ?: "",
            lastOnlineCheckMs = p.getLong("lastOnlineCheckMs", 0L),
            serverStatus = p.getString("serverStatus", "active") ?: "active"
        )
    }

    private fun saveLocalLicenseToPrefs(record: LocalLicenseRecord) {
        val ed = licensePrefs()?.edit() ?: return
        ed.putString("key", record.key)
        ed.putString("durationCode", record.durationCode)
        ed.putLong("activatedAtMs", record.activatedAtMs)
        if (record.expiresAtMs != null) ed.putLong("expiresAtMs", record.expiresAtMs)
        else ed.remove("expiresAtMs")
        ed.putString("deviceId", record.deviceId)
        ed.putLong("lastOnlineCheckMs", record.lastOnlineCheckMs)
        ed.putString("serverStatus", record.serverStatus)
        ed.apply()
    }

    private fun clearLocalLicensePrefs() {
        licensePrefs()?.edit()?.clear()?.apply()
    }

    override fun onCleared() {
        batchStartJob?.cancel()
        synchronized(tabJobs) {
            for (i in tabJobs.indices) {
                tabJobs[i]?.cancel()
                tabJobs[i] = null
            }
        }
        engines.forEach { runCatching { it.dispose() } }
        tabThreadPool.shutdown()
        super.onCleared()
    }

    companion object {
        const val TAB_COUNT = 4
        private val TelegramChannelRepositoryFallback = TelegramConfigRepository.DEFAULT_TELEGRAM_CONFIG

        @SuppressLint("HardwareIds")
        fun resolveDeviceId(context: Context): String {
            val raw = Settings.Secure.getString(
                context.applicationContext.contentResolver,
                Settings.Secure.ANDROID_ID
            ) ?: "android-unknown"
            val digest = MessageDigest.getInstance("SHA-256")
                .digest(raw.toByteArray(Charsets.UTF_8))
            val hex = digest.joinToString("") { "%02x".format(it) }.take(20)
            return "DEV-$hex"
        }

        fun provideFactory(
            context: Context,
            currentUser: AuthenticatedUser = AuthenticatedUser()
        ): ViewModelProvider.Factory = viewModelFactory {
            initializer {
                val appContext = context.applicationContext
                MainViewModel(
                    deviceId = resolveDeviceId(appContext),
                    telegramConfigRepository = TelegramConfigRepository(appContext),
                    localAccountStore = LocalAccountStore(appContext),
                    extensionManager = ExtensionManager.getInstance(appContext),
                    currentUser = currentUser,
                    sheetLicenseRepo = SheetLicenseRepository(appContext),
                    appContextParam = appContext
                )
            }
        }
    }
}
