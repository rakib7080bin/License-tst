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

    // PIN-based admin: tab always visible; actions gated by PIN inside AdminScreen
    val isAdmin: StateFlow<Boolean> = MutableStateFlow(true).asStateFlow()

    private val _remoteKeys = MutableStateFlow<List<SheetLicenseRepository.RemoteKey>>(emptyList())
    val remoteKeys: StateFlow<List<SheetLicenseRepository.RemoteKey>> = _remoteKeys.asStateFlow()

    private val _licenseBusy = MutableStateFlow(false)
    val licenseBusy: StateFlow<Boolean> = _licenseBusy.asStateFlow()

    val issuedLicensesState: StateFlow<UiState<List<SheetLicenseRepository.RemoteKey>>> =
        _remoteKeys
            .map { UiState.Success(it) as UiState<List<SheetLicenseRepository.RemoteKey>> }
            .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), UiState.Success(emptyList()))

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

    private val _licenseNotice = MutableStateFlow<Pair<String, Boolean>?>(null)
    val licenseNotice: StateFlow<Pair<String, Boolean>?> = _licenseNotice.asStateFlow()

    private val _generatedLicenseKey = MutableStateFlow<String?>(null)
    val generatedLicenseKey: StateFlow<String?> = _generatedLicenseKey.asStateFlow()

    private val _localLicense = MutableStateFlow<LocalLicenseRecord?>(null)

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
        // Load sheet license from disk
        viewModelScope.launch {
            localAccountStore.localLicenseRecord
                .catch { }
                .collect { rec ->
                    _localLicense.value = rec
                }
        }
        // Auto-stop when license becomes invalid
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
        viewModelScope.launch {
            loadRemoteKeys(LicenseManager.ADMIN_PIN)
        }
        // Fast online poll (~2s) so admin revoke hits quickly
        viewModelScope.launch {
            while (true) {
                delay(2000L)
                val rec = _localLicense.value ?: continue
                if (rec.key.isBlank()) continue
                val repo = sheetLicenseRepo ?: continue
                val result = repo.validateOnline(rec)
                if (result.record != null) {
                    _localLicense.value = result.record
                    localAccountStore.saveLicenseRecord(result.record)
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
        _localLicense.value = null
        _licenseNotice.value = reason to true
        appendTabLog(_activeTabIndex.value, reason, isError = true)
        localAccountStore.clearLicenseRecord()
    }

    fun currentLicenseStatus(nowMs: Long = System.currentTimeMillis()): LicenseStatus =
        LicenseManager.evaluateLocalRecord(_localLicense.value, nowMs)

    fun generateLicenseKeyWithPin(duration: LicenseDuration, adminPin: String): String {
        val repo = sheetLicenseRepo
        if (repo == null) {
            _licenseNotice.value = "Sheet license not configured." to true
            return ""
        }
        // sync-style trigger; actual network in coroutine
        viewModelScope.launch {
            _licenseBusy.value = true
            val result = repo.adminGenerateKey(duration, adminPin)
            if (result.success && result.key != null) {
                _generatedLicenseKey.value = result.key
                _licenseNotice.value = "Generated ${duration.label}: ${result.key}" to false
            } else {
                _licenseNotice.value = (result.message) to true
            }
            _licenseBusy.value = false
        }
        return _generatedLicenseKey.value.orEmpty()
    }

    // Compat overload used by old AdminScreen signature (duration, maxDevices, note)
    fun generateLicenseKey(duration: LicenseDuration, maxDevices: Int = 1, note: String = ""): String {
        return generateLicenseKeyWithPin(duration, LicenseManager.ADMIN_PIN)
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
                localAccountStore.saveLicenseRecord(result.record)
                _localLicense.value = result.record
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
        viewModelScope.launch {
            localAccountStore.clearLicenseRecord()
            _localLicense.value = null
            _licenseNotice.value = "License cleared on this device." to false
        }
    }

    fun refreshLicenseOnline() {
        val rec = _localLicense.value ?: return
        val repo = sheetLicenseRepo ?: return
        viewModelScope.launch {
            _licenseBusy.value = true
            val result = repo.validateOnline(rec)
            if (result.record != null) {
                localAccountStore.saveLicenseRecord(result.record)
                _localLicense.value = result.record
            }
            _licenseNotice.value = result.message to !result.success
            _licenseBusy.value = false
        }
    }

    fun revokeCloudLicense(keyCode: String, adminPin: String = LicenseManager.ADMIN_PIN) {
        val repo = sheetLicenseRepo ?: return
        viewModelScope.launch {
            _licenseBusy.value = true
            val result = repo.adminRevokeKey(keyCode, adminPin)
            _licenseNotice.value = result.message to !result.success
            _licenseBusy.value = false
            loadRemoteKeys(adminPin)
        }
    }

    fun reactivateLicenseKey(keyCode: String, adminPin: String = LicenseManager.ADMIN_PIN) {
        val repo = sheetLicenseRepo ?: return
        viewModelScope.launch {
            _licenseBusy.value = true
            val result = repo.adminReactivateKey(keyCode, adminPin)
            _licenseNotice.value = result.message to !result.success
            _licenseBusy.value = false
            loadRemoteKeys(adminPin)
        }
    }

    fun deleteCloudLicense(keyCode: String) {
        // treat delete as revoke for sheet system
        revokeCloudLicense(keyCode, LicenseManager.ADMIN_PIN)
    }

    fun loadRemoteKeys(adminPin: String = LicenseManager.ADMIN_PIN) {
        val repo = sheetLicenseRepo ?: return
        viewModelScope.launch {
            val (ok, list) = repo.adminListKeys(adminPin)
            if (ok) _remoteKeys.value = list
        }
    }

    fun clearLicenseNotice() {
        _licenseNotice.value = null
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
