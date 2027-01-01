package app.kalan

import android.app.Application
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.File
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL

const val AUTO_ID = "AUTO"

/** Which servers the automatic mode is allowed to choose from. */
enum class Profile(val label: String) {
    BALANCED("متعادل"), SPEED("سرعت"), LATENCY("کم‌تأخیر"), STEALTH("پنهان‌کاری")
}

enum class Status { Disconnected, Connecting, Connected }
class VpnViewModel(app: Application) : AndroidViewModel(app) {
    init { CrashReporter.note(app, "4a-vm-ctor-start") }
    private val prefs = app.getSharedPreferences("kalan", 0)
    private val connectivity = app.getSystemService(ConnectivityManager::class.java)
    private val physicalNetworkRequest = NetworkRequest.Builder()
        .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        .build()
    @Volatile private var networkRefreshJob: Job? = null
    private val physicalNetworkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = schedulePhysicalNetworkRefresh()
        override fun onLost(network: Network) = schedulePhysicalNetworkRefresh()
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = schedulePhysicalNetworkRefresh()
        override fun onLinkPropertiesChanged(network: Network, props: android.net.LinkProperties) = schedulePhysicalNetworkRefresh()
    }
    @Volatile private var operatorSpeedNetworkKey: String? = null
    init { CrashReporter.note(app, "4b-before-GoBackend") }
    private val backend = GoBackend(app)
    init { CrashReporter.note(app, "4c-after-GoBackend") }
    private val tunnel = KTunnel()
    @Volatile private var wireGuardJob: Job? = null

    // Declared before init{} on purpose: init uses them.
    val candFlow = MutableStateFlow<List<Server>>(emptyList())
    private var cand: List<Server> = emptyList()
        set(v) { field = v; candFlow.value = v }
    private var lastRank = 0L
    private var lastMemoryDelays: Map<String, Int> = emptyMap()
    private var autoFailStreak = 0
    @Volatile private var autoRotateArmed = false
    @Volatile private var rotationInProgress = false
    @Volatile private var rotationJob: Job? = null
    @Volatile private var poolJob: Job? = null
    @Volatile private var pingJob: Job? = null
    @Volatile private var speedJob: Job? = null
    @Volatile private var subJob: Job? = null
    @Volatile private var verifyJob: Job? = null
    // Callers of refreshPool/testPings/refreshSubscriptions run on several dispatchers, so the
    // busy-check and busy-set must be one atomic step (a plain read-then-write let two callers in).
    // Each guard is released only after the job's ownership check, so a replacement job can
    // never be reset by the job it replaced.
    private val poolStartGuard = java.util.concurrent.atomic.AtomicBoolean(false)
    private val pingStartGuard = java.util.concurrent.atomic.AtomicBoolean(false)
    private val subStartGuard = java.util.concurrent.atomic.AtomicBoolean(false)
    /** Identifies the newest connect() attempt so an older watchdog cannot clear a newer one. */
    private val connectAttempt = java.util.concurrent.atomic.AtomicLong()
    @Volatile private var reconnecting = false
    @Volatile private var cleanScanBusy = false
    @Volatile private var disconnectToken = 0L
    @Volatile private var suppressAutoRotate = false
    val subs = MutableStateFlow<List<Subscriptions.Sub>>(emptyList())
    val subsBusy = MutableStateFlow(false)
    val feedbackEnabled = MutableStateFlow(prefs.getBoolean("feedback_enabled", false))
    /** True while automatic next-batch rotation/testing is in progress; pressing the power button stops it. */
    val autoRotating = MutableStateFlow(false)
    /** True while bulk real-HTTP(S) tests of public candidates are running on this phone. */
    val localTesting = MutableStateFlow(false)
    /** KALAN VPN progressive single-country (DE) 8 slots for the active operator/network. */
    val slotCards = OperatorSlotEngine.cards
    val scanningSlots = OperatorSlotEngine.scanning
    val operatorInfo = OperatorSlotEngine.operator
    val scanProgress = OperatorSlotEngine.progress
    @Volatile private var autoConnectWaitJob: Job? = null

    val servers = MutableStateFlow(loadServers())
    val pings = MutableStateFlow<Map<String, Int>>(emptyMap())
    val pinging = MutableStateFlow(false)
    val selectedId = MutableStateFlow<String?>(prefs.getString("sel", AUTO_ID) ?: AUTO_ID)
    val country = MutableStateFlow(
        prefs.getString("country", DEFAULT_COUNTRY)?.trim()?.uppercase()
            ?.takeIf { c -> c.matches(Regex("^[A-Z]{2}$")) } ?: DEFAULT_COUNTRY
    )
    /** Transport preference: auto (operator score) | fast (lowest latency) | stealth (SS/CDN/UDP buckets first). */
    val transportMode = MutableStateFlow(
        prefs.getString("transport_mode", "auto")?.takeIf { it in setOf("auto", "fast", "stealth") } ?: "auto"
    )
    val status = MutableStateFlow(Status.Disconnected)
    val error = MutableStateFlow<String?>(null)
    val since = MutableStateFlow(0L)

    val pool = MutableStateFlow<List<Server>>(emptyList())
    val backup = MutableStateFlow<List<Server>>(emptyList())
    val poolBusy = MutableStateFlow(false)

    /** ids whose latency was measured through a real proxy (backend or in-tunnel test); everything else is only a TCP ping. */
    val poolSource = MutableStateFlow("")
    /** Age/expiry/version of the latest verified signed pool, shown as a freshness warning in the UI. */
    val poolMeta = MutableStateFlow(PoolMeta())
    /** Last discovery cycle (sources answered, rotated batch, queue sizes) for transparency in the UI. */
    val poolReport = MutableStateFlow(DiscoveryReport())
    /** server id -> ms measured FROM THIS PHONE's network (TCP+TLS handshake); -1 blocked, 0 not probeable. Operator-specific. */
    val localMs = MutableStateFlow<Map<String, Int>>(emptyMap())
    val profile = MutableStateFlow(try { Profile.valueOf(prefs.getString("profile", "BALANCED") ?: "BALANCED") } catch (_: Exception) { Profile.BALANCED })
    val announce = MutableStateFlow<Announce?>(null)
    val exitCountries = MutableStateFlow<Map<String, String>>(emptyMap())
    val pendingLink = MutableStateFlow(prefs.getString("pending_link", null))
    val diag = MutableStateFlow<List<Check>?>(null)
    val diagTitle = MutableStateFlow("")
    val diagBusy = MutableStateFlow(false)
    val real = MutableStateFlow<Set<String>>(emptySet())
    val scores = MutableStateFlow<Map<String, Int>>(emptyMap())
    val speedResult = MutableStateFlow<String?>(null)
    val speedBusy = MutableStateFlow(false)

    init {
        // SAEEDVPN_OPERATOR_RELATIVE_REAL_SPEED_V2
        loadOperatorSpeedCache()
        try { CleanIp.reload(getApplication<Application>()) } catch (_: Exception) {}
        subs.value = Subscriptions.load(getApplication<Application>())
        registerPhysicalNetworkMonitor()
        refreshSubscriptions()
        // Queue bundled already-tested DE seeds before any long network refresh so the first
        // scan batch always has candidates even when every public source is filtered.
        // Bundled seeds/active-pool parsing + SQLite queueing is off the main
        // thread: first frame must not wait for it. The scanner re-queues
        // bundled seeds itself before its first batch, and refreshFromStore
        // runs again when this finishes, so ready slots appear a beat later
        // at worst — never blocked by this work.
        viewModelScope.launch(Dispatchers.IO) {
            // Heavy cache loads (signature verify + large selection queries)
            // stay off the main thread: first frame shows slots from the
            // refreshFromStore scheduled below, then this fills the
            // pools/backlog. Scanner re-queues bundled seeds itself.
            try { loadPoolCache() } catch (_: Exception) {}
            try { localProbeAndRank() } catch (_: Exception) {}
            try { BundledSeeds.queue(getApplication()) } catch (_: Exception) {}
            try { ActivePool.loadBundled(getApplication()) } catch (_: Exception) {}
            try { OperatorSlotEngine.refreshFromStore(getApplication()) } catch (_: Exception) {}
        }
        // Fast first display: cached state is refreshed off the main thread (SQLite reads),
        // then real seed testing IMMEDIATELY. Backend/source discovery runs separately.
        refreshPings(); PoolRepo.schedule(getApplication())
        try { ActivePool.loadBundledLite(getApplication()) } catch (_: Exception) {}
        viewModelScope.launch(Dispatchers.IO) {
            try { OperatorSlotEngine.refreshFromStore(getApplication()) } catch (_: Exception) {}
        }
        viewModelScope.launch { OperatorSlotEngine.scanning.collect { localTesting.value = it } }
        viewModelScope.launch { OperatorSlotEngine.progress.collect { poolReport.value = PoolRepo.lastReport } }
        // Real sing-box testing MUST start immediately from the bundled DE seeds.
        // Active Pool is an optional async booster: it never blocks the first scan.
        viewModelScope.launch(Dispatchers.IO) {
            startOperatorScan(maxBatches = 12, stopWhenFull = false)
        }
        viewModelScope.launch {
            try {
                val snap = ActivePool.warm(getApplication())
                if (snap.entries.isNotEmpty()) {
                    ActivePool.queue(getApplication())
                    OperatorSlotEngine.refreshFromStore(getApplication())
                }
            } catch (_: Throwable) {}
        }
        viewModelScope.launch { refreshPool(verifyAfter = true) }
        viewModelScope.launch { Engine.status.collect {
            status.value = it
            if (it == Status.Connected) { autoFailStreak = 0; autoRotating.value = false; autoRotateArmed = false }
            if (it == Status.Disconnected) {
                lastRank = 0L
                // The local verifier shares the process-wide libbox core, so it cannot run
                // while our tunnel is up. Resume scanning immediately after disconnect.
                viewModelScope.launch {
                    delay(1_200)
                    if (Engine.status.value == Status.Disconnected && !Engine.wireGuardSession &&
                        !OperatorSlotEngine.scanning.value && !autoRotating.value &&
                        !OperatorSlotEngine.allFull()) {
                        startOperatorScan(maxBatches = 6, stopWhenFull = false)
                    }
                }
            }
        } }
        viewModelScope.launch { Engine.error.collect { if (it != null) { handleEngineError(it); Engine.error.value = null } } }
        viewModelScope.launch { Engine.since.collect { if (it > 0) since.value = it } }
        // Persistence inside onDelays (SQLite inserts, JSON re-serialization, store refresh)
        // is heavy and runs up to ~24x per batch: keep the flow collection on main, but do
        // the work on IO so a urltest batch can never jank or ANR the UI.
        viewModelScope.launch {
            Engine.delays.collect { m -> withContext(Dispatchers.IO) { onDelays(m) } }
        }
        // While open: keep the signed pool fresh and continue filling slots when disconnected;
        // when connected collect fresh candidates passively (no second sing-box core).
        viewModelScope.launch(Dispatchers.IO) {
            var tick = 0
            while (true) {
                delay(120_000)
                tick++
                try {
                    // Renew BEFORE expiry even during a long connected session:
                    // refreshPool only updates the cache/meta (tunnel untouched),
                    // so reconnects never hit an expired signed pool.
                    if (!poolBusy.value && PoolRepo.signedPoolExpiringSoon()) {
                        refreshPool()
                    }
                    // Hourly conditional refresh of the remote active pool (ETag: cheap 304 when unchanged).
                    if (tick % 30 == 0) {
                        try { ActivePool.warm(getApplication()) } catch (_: Exception) {}
                    }
                    if (Engine.status.value == Status.Disconnected && !poolBusy.value && !Engine.speedCompareBusy.value) {
                        refreshPool()
                        if (country.value != "POOL") refreshPings()
                        // Pool 1 screening never stops for good: fill while slots are
                        // empty, and keep hunting challengers every ~30 min (tick is
                        // 2 min) even when the ready pool 2 slots are already filled.
                        if (!OperatorSlotEngine.scanning.value && !autoRotating.value &&
                            (!OperatorSlotEngine.allFull() || tick % 15 == 0)) {
                            startOperatorScan(maxBatches = 4, stopWhenFull = false)
                        }
                    } else if (Engine.status.value == Status.Connected && tick % 6 == 0 &&
                        !Engine.speedCompareBusy.value && !poolBusy.value) {
                        PassiveDiscovery.runOnce(getApplication<Application>())
                    }
                    // Auto clean-IP maintenance for CDN hosts (~hourly, only when eligible).
                    if (tick % 30 == 0 && !cleanScanBusy) {
                        try {
                            val anyCdn = (servers.value + pool.value + backup.value + cand)
                                .distinctBy { it.id }.any { CleanIp.eligibleHost(it) != null }
                            if (anyCdn) scanCleanIps()
                        } catch (_: Exception) {}
                    }
                    poolMeta.value = BackendClient.poolMeta
                } catch (_: Exception) {}
            }
        }
    }

    private fun updatePoolMeta() {
        poolMeta.value = BackendClient.poolMeta
    }

    private fun applyPool(all: List<Pair<Server, Int>>) {
        pings.value = pings.value + all.associate { it.first.id to it.second }
        val half = MAX_POOL_SIZE / 2
        pool.value = all.take(half).map { it.first }
        backup.value = all.drop(half).take(MAX_POOL_SIZE - half).map { it.first }
    }

    private fun loadPoolCache() {
        updatePoolMeta()
        val app = getApplication<Application>()
        val all = PoolRepo.loadCache(app).take(SIGNED_CACHE_SIZE)
        cand = all.map { it.first }
        applyPool(all)
        val locallyProven = try { LocalStore.provenIds(app) } catch (_: Exception) { emptySet() }
        real.value = all.map { it.first.id }.filter { it in locallyProven || it in PoolRepo.verifiedIds }.toSet()
        if (PoolRepo.verified) {
            scores.value = PoolRepo.scores
            exitCountries.value = PoolRepo.countries
        }
        poolSource.value = PoolRepo.source
        poolReport.value = PoolRepo.lastReport
        updatePoolMeta()
        OperatorSlotEngine.refreshFromStore(app)
    }

    /** The leading hot+standby entries actually covered by sing-box URL tests (reserve stays out). */
    private fun testedPrefix(): List<Server> {
        val g = Engine.group
        if (g.isEmpty()) return emptyList()
        val n = Engine.testedCount.coerceIn(1, g.size)
        return g.take(n)
    }

    /** Only positive sing-box URL-test results are eligible for the active pool. */
    private fun onDelays(m: Map<String, Int>) {
        if (m.isEmpty()) return
        // Engine.delays contains only sing-box urltest outcomes. pings may also contain
        // preliminary TCP/TLS measurements and must never be treated as proof of a working proxy.
        val tested = Engine.delays.value
        if (tested.isEmpty()) return
        if (tested != lastMemoryDelays) {
            val previouslySeen = lastMemoryDelays
            lastMemoryDelays = tested
            val app = getApplication<Application>()
            val netKey = try { NetProbe.networkKey(app) } catch (_: Exception) { null }
            val reasonsNow = Engine.failureReasons.value
            val speedsNow = Engine.speedByServer.value
            val groupNow = Engine.group
            for ((id, ms) in tested) {
                // Only a newly arrived/changed outcome counts as one EWMA sample; StatsHandler
                // emits the whole map on every group update and would otherwise double-count.
                if (previouslySeen[id] == ms) continue
                val good = ms in 1..MAX_USABLE_DELAY_MS
                if (ms > 0) {
                    ServerMemory.recordSuccess(app, id, ms,
                        detail = "عبور واقعی HTTPS از داخل تونل",
                        networkKey = netKey, speedMbps = speedsNow[id] ?: 0.0, p90Ms = ms)
                } else {
                    ServerMemory.recordFailure(app, id,
                        reason = reasonsNow[id] ?: "آزمون واقعی HTTPS داخل تونل ناموفق بود",
                        networkKey = netKey)
                }
                // Persist the in-tunnel outcome in the same SQLite store that drives selection.
                // Without this, a failed batch stayed "untested" and the very same dead rows were
                // selected again on the next automatic rotation.
                val srv = groupNow.firstOrNull { it.id == id }
                if (srv != null) {
                    try {
                        LocalStore.recordResult(
                            app, srv, netKey ?: "unknown", good,
                            if (good) ms else 0, if (good) (speedsNow[id] ?: 0.0) else 0.0,
                            null, null,
                            if (good) "" else (reasonsNow[id] ?: "tunnel_https_failed"),
                            System.currentTimeMillis()
                        )
                    } catch (_: Exception) {}
                }
                if (!good) {
                    try { LocalStore.removeOperatorScore(app, netKey ?: "unknown", id) } catch (_: Exception) {}
                }
            }
            if (tested.values.any { it !in 1..MAX_USABLE_DELAY_MS }) {
                OperatorSlotEngine.refreshFromStore(app)
            }
        }
        pings.value = pings.value + tested
        // Only a positive URL-test result fast enough for real traffic counts as proxy-proven.
        // Timeouts (<= 0) and dead-slow nodes (> MAX_USABLE_DELAY_MS, e.g. 10 s) are failures.
        val usable = tested.filterValues { it in 1..MAX_USABLE_DELAY_MS }
        val unusableIds = tested.keys - usable.keys
        real.value = (real.value - unusableIds) + usable.keys

        val now = System.currentTimeMillis()
        val testedGroup = testedPrefix()
        val roundComplete = testedGroup.isNotEmpty() && testedGroup.all {
            tested.containsKey(it.id) || it.id in Engine.invalidIds
        }
        val settled = testedGroup.size <= 1 || now - Engine.startedAt >= TEST_SETTLE_MS
        // The old fixed 16 s wait and a 20 s rank throttle stalled replacement; ranking is now
        // allowed as soon as every tested (hot+standby) candidate has an outcome and the short
        // hot-group settle window has elapsed.
        if (!roundComplete || !settled || now - lastRank < 3_000L) return

        lastRank = now
        val live = testedGroup
            .filter { (tested[it.id] ?: -1) in 1..MAX_USABLE_DELAY_MS }
            .sortedBy { tested[it.id] ?: Int.MAX_VALUE }
        val selected = live.take(READY_POOL_SIZE).map { it to (tested[it.id] ?: 0) }

        if (selected.isNotEmpty()) {
            autoFailStreak = 0
            autoRotateArmed = false
            // A partial fresh set is valid: never pad it with failed or merely TCP-reachable nodes.
            cand = selected.map { it.first }
            applyPool(selected)
            real.value = real.value + selected.map { it.first.id }
            PoolRepo.saveCache(getApplication(), selected, real.value)
            val hadLocal = cand.any { it.id !in PoolRepo.verifiedIds }
            poolSource.value = when {
                PoolRepo.verified && hadLocal -> "verified+local · phone-tested"
                PoolRepo.verified -> "verified · phone-tested"
                else -> "local · phone-tested"
            }
        } else {
            // All candidates completed a real in-tunnel test and failed: remove them visibly,
            // quarantine them, stop the dead tunnel and rotate to the next batch.
            val failedIds = testedGroup.map { it.id }
            val count = testedGroup.size
            real.value = emptySet()
            if (selectedId.value != AUTO_ID) {
                selectedId.value = AUTO_ID
                prefs.edit().putString("sel", AUTO_ID).apply()
            }
            cand = emptyList()
            pool.value = emptyList()
            backup.value = emptyList()
            OperatorSlotEngine.refreshFromStore(getApplication())
            rotateToNextBatch(
                failedIds,
                "آزمون واقعی داخل تونل تمام شد؛ هیچ‌یک از $count کانفیگ فعلی عبور HTTPS نداشت. فهرست مردود کنار گذاشته شد."
            )
        }
    }

    /** Called when the service could not verify real HTTPS through the freshly built tunnel. */
    private fun handleEngineError(message: String) {
        if (!message.contains("عبور واقعی HTTPS") || !message.contains("تأیید نشد")) {
            error.value = message
            return
        }
        if (suppressAutoRotate) return
        val failedIds = testedPrefix().map { it.id }.ifEmpty { Engine.group.map { it.id } }
        if (failedIds.isNotEmpty()) {
            val failedSet = failedIds.toSet()
            val app = getApplication<Application>()
            val key = try { NetProbe.networkKey(app) } catch (_: Exception) { "unknown" }
            cand = cand.filter { it.id !in failedSet }
            pool.value = pool.value.filter { it.id !in failedSet }
            backup.value = backup.value.filter { it.id !in failedSet }
            for (id in failedIds) {
                try { LocalStore.removeOperatorScore(app, key, id) } catch (_: Exception) {}
            }
            OperatorSlotEngine.refreshFromStore(app)
        }
        real.value = real.value - failedIds.toSet()
        rotateToNextBatch(failedIds, message)
    }

    /**
     * Quarantines a failed batch, stops any dead tunnel and automatically tries the next
     * un-cooled batch from the local backlog. Up to three consecutive automatic rotations are
     * allowed (four batches, enough to cover every reachable candidate on typical networks);
     * after that the user is told to try again later (which also resets the counter).
     */
    private fun rotateToNextBatch(failedIds: Collection<String>, message: String) {
        if (suppressAutoRotate) return
        // A live tunnel is never stopped by rotation: failover happens inside the running
        // sing-box core via its dual urltest oracles, so the user sees no disconnection.
        if (Engine.status.value == Status.Connected) return
        val app = getApplication<Application>()
        val netKey = try { NetProbe.networkKey(app) } catch (_: Exception) { "unknown" }
        if (failedIds.isNotEmpty()) {
            ServerMemory.recordDead(app, failedIds, cooldownMs = 10 * 60_000L)
            val known = (servers.value + Engine.group + OperatorSlotEngine.cards.value.flatMap { it.slots }.map { it.server })
                .distinctBy { it.id }.associateBy { it.id }
            val reasons = Engine.failureReasons.value
            reportFailureFeedback(failedIds.mapNotNull { id ->
                val proto = known[id]?.protocol ?: return@mapNotNull null
                val why = reasons[id].orEmpty()
                val category = when {
                    why.contains("too-slow", true) -> "too_slow"
                    why.contains("HTTP", true) -> "https_failed"
                    why.contains("timeout", true) || why.contains("Timeout", true) -> "timeout"
                    else -> "tunnel_failed"
                }
                proto to category
            })
            val observed = Engine.delays.value
            for (id in failedIds) {
                try { LocalStore.removeOperatorScore(app, netKey, id) } catch (_: Exception) {}
                if (observed.containsKey(id)) continue
                val srv = known[id] ?: continue
                try {
                    LocalStore.recordResult(app, srv, netKey, false, 0, 0.0, null, null,
                        reasons[id] ?: "tunnel_https_failed", System.currentTimeMillis())
                } catch (_: Exception) {}
            }
            OperatorSlotEngine.refreshFromStore(app)
        }
        stopActiveTunnel()
        if (autoFailStreak >= 12) {
            autoFailStreak = 0
            autoRotateArmed = false
            autoRotating.value = false
            error.value = "$message\n۱۲ دستهٔ پیاپی ناموفق بود؛ چند دقیقه بعد دوباره تازه‌سازی یا اتصال بزنید."
            return
        }
        autoFailStreak++
        autoRotateArmed = true
        autoRotating.value = true
        error.value = "$message\nاسکنر اپراتور در حال پر کردن جایگاه‌ها با کاندیدهای تازه است… برای توقف «قطع و توقف» را بزنید."
        autoConnectWaitJob?.cancel()
        autoConnectWaitJob = viewModelScope.launch {
            val deadline = System.currentTimeMillis() + 90_000L
            var sawScan = OperatorSlotEngine.scanning.value
            try {
                if (Engine.status.value == Status.Disconnected && !Engine.wireGuardSession) {
                    OperatorSlotEngine.start(app, viewModelScope, maxBatches = 4, stopWhenFull = false)
                }
                val waitStart = System.currentTimeMillis()
                while (autoRotateArmed && !suppressAutoRotate && System.currentTimeMillis() < deadline) {
                    if (OperatorSlotEngine.scanning.value) sawScan = true
                    val hasSlots = OperatorSlotEngine.cards.value.any { it.slots.isNotEmpty() }
                    if (hasSlots) break
                    if (sawScan && !OperatorSlotEngine.scanning.value) break
                    if (!sawScan && !OperatorSlotEngine.scanning.value &&
                        System.currentTimeMillis() - waitStart > 1_800L) break
                    delay(250)
                }
                val hasSlots = OperatorSlotEngine.cards.value.any { it.slots.isNotEmpty() }
                if (autoRotateArmed && !suppressAutoRotate && !hasSlots) {
                    autoRotateArmed = false
                    autoRotating.value = false
                    error.value = "$message\nدر این دور سرور جایگزین تأییدشده‌ای پیدا نشد؛ چند دقیقه بعد دوباره تازه‌سازی کنید."
                } else if (autoRotateArmed && !suppressAutoRotate &&
                    Engine.status.value == Status.Disconnected && !Engine.wireGuardSession) {
                    autoRotateArmed = false
                    autoRotating.value = false
                    connect()
                }
            } catch (_: CancellationException) {
            } catch (_: Exception) {
                autoRotating.value = false
            }
        }
    }

    /** Stops the wireGuard/sing-box session without clearing the armed automatic rotation. */
    private fun stopActiveTunnel() {
        if (Engine.wireGuardSession) { disconnect(); return }
        if (Engine.status.value != Status.Disconnected) {
            try {
                getApplication<Application>().startService(
                    Intent(getApplication(), KalanVpnService::class.java).setAction(KalanVpnService.ACTION_STOP)
                )
            } catch (_: Exception) {}
        }
    }

    /** Unified refresh: signed backend seed + rotated public/subscription discovery -> LocalStore selection. */
    fun refreshPool(
        reportEmpty: Boolean = false, forceLocal: Boolean = reportEmpty,
        autoConnect: Boolean = false, fastBackend: Boolean = false, verifyAfter: Boolean = false
    ) {
        if (!poolStartGuard.compareAndSet(false, true)) return
        poolBusy.value = true
        refreshSubscriptions()
        val app = getApplication<Application>()
        poolJob = viewModelScope.launch(Dispatchers.IO) {
            val myJob = coroutineContext[Job]
            try {
                val best = PoolRepo.refresh(app, netIfVpn(), forceLocal, fastBackend).take(SIGNED_CACHE_SIZE)
                poolSource.value = PoolRepo.source
                updatePoolMeta()
                announce.value = BackendClient.announce
                exitCountries.value = PoolRepo.countries
                poolReport.value = PoolRepo.lastReport
                if (best.isNotEmpty()) {
                    // Only servers really tested on this phone or admitted from the signed backend
                    // keep their proven flag when a fresh selection replaces the visible pool.
                    val refreshedIds = best.map { it.first.id }.toSet()
                    val locallyProven = try { LocalStore.provenIds(app) } catch (_: Exception) { emptySet() }
                    val provenFresh = refreshedIds.filter { it in locallyProven || it in PoolRepo.verifiedIds }.toSet()
                    real.value = (real.value - refreshedIds) + provenFresh
                    pings.value = pings.value - refreshedIds
                    // While the tunnel is up the running core owns Engine.delays: dropping live
                    // urltest results here would delete them and race an unnecessary reload.
                    if (Engine.status.value == Status.Disconnected) {
                        Engine.delays.value = Engine.delays.value - refreshedIds
                    }
                    val probed = PoolRepo.lastProbeResults
                    if (probed.isNotEmpty()) {
                        pings.value = pings.value + probed
                        localMs.value = (localMs.value - probed.keys) + probed
                    }
                    pings.value = pings.value + best.associate { it.first.id to it.second }.filterValues { it > 0 }
                    cand = best.map { it.first }
                    scores.value = PoolRepo.scores
                    applyPool(best)
                    PoolRepo.saveCache(app, best, real.value)
                    val trustedReady = best.filter { it.first.id in PoolRepo.verifiedIds }
                    if (trustedReady.isNotEmpty()) Notifier.show(app, trustedReady.take(6))
                    if (probed.isNotEmpty()) rankForThisNetwork(probed) else localProbeAndRank()
                    if (autoConnect && autoRotateArmed && Engine.status.value == Status.Disconnected) {
                        autoRotateArmed = false
                        connect()
                    }
                } else {
                    val locallyProven = try { LocalStore.provenIds(app) } catch (_: Exception) { emptySet() }
                    val proven = (pool.value + backup.value).distinctBy { it.id }
                        .filter { it.id in locallyProven && (pings.value[it.id] ?: 0) > 0 }
                        .map { it to (pings.value[it.id] ?: 0) }
                    if (proven.isNotEmpty()) {
                        cand = proven.map { it.first }
                        applyPool(proven)
                    } else {
                        cand = emptyList()
                        pool.value = emptyList()
                        backup.value = emptyList()
                    }
                    if (autoConnect) autoFailStreak = 0
                    error.value = when (PoolRepo.source) {
                        "not_configured" -> "تازه‌سازی: بک‌اند امضاشده هنوز پیکربندی نشده است؛ سرورهای عمومی فقط پس از آزمون واقعی قابل قبول‌اند."
                        "unreachable" -> "هیچ سروری از شبکهٔ فعلی در دسترس نبود (بک‌اند/منابع عمومی مسدود یا قطع هستند)؛ چند لحظه بعد دوباره تازه‌سازی کنید."
                        else -> "هیچ سرور تازه و قابل‌آزمایشی دریافت نشد؛ سرورهای تأییدنشده حذف شدند."
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (reportEmpty) error.value = "تازه‌سازی ناموفق بود: ${e.javaClass.simpleName}"
            } finally {
                if (autoConnect) { autoRotateArmed = false; autoRotating.value = false }
                updatePoolMeta()
                if (poolJob === myJob) {
                    poolBusy.value = false
                    poolJob = null
                }
                // Released only after the ownership check above, and before the store refresh,
                // so the next caller can never be reset by the job it replaced.
                poolStartGuard.set(false)
                OperatorSlotEngine.refreshFromStore(app)
            }
            if (verifyAfter && !autoConnect && Engine.status.value == Status.Disconnected && !Engine.wireGuardSession) {
                triggerLocalVerification()
            }
        }
    }

    /** Starts the operator-first scanner (real HTTPS + exit IP + relative speed) while disconnected. */
    private fun triggerLocalVerification() {
        if (Engine.status.value != Status.Disconnected || Engine.wireGuardSession) return
        if (OperatorSlotEngine.scanning.value) return
        startOperatorScan(maxBatches = 12, stopWhenFull = false)
    }

    private fun startOperatorScan(maxBatches: Int = 12, stopWhenFull: Boolean = false) {
        val app = getApplication<Application>()
        if (Engine.status.value != Status.Disconnected || Engine.wireGuardSession) return
        if (OperatorSlotEngine.scanning.value) return
        OperatorSlotEngine.refreshFromStore(app)
        OperatorSlotEngine.start(app, viewModelScope, maxBatches, stopWhenFull)
    }

    /** Manual refresh: immediately resumes progressive scanning and pulls fresh sources. */
    fun refreshSlots() {
        if (Engine.status.value != Status.Disconnected || Engine.wireGuardSession) return
        if (OperatorSlotEngine.scanning.value) return
        val app = getApplication<Application>()
        try { BundledSeeds.queue(app) } catch (_: Exception) {}
        // Manual refresh: bypass every source backoff for the discovery fallback path.
        AdvancedPoolFetcher.forceSourcesFor(30_000L)
        OperatorSlotEngine.refreshFromStore(app)
        startOperatorScan(maxBatches = 12, stopWhenFull = false)
        refreshPool(reportEmpty = false, forceLocal = true, verifyAfter = false)
    }

    private fun loadServers(): List<Server> {
        val list = mutableListOf<Server>()
        try {
            val a = JSONArray(getApplication<Application>().assets.open("servers.json").bufferedReader().readText())
            for (i in 0 until a.length()) {
                val o = a.getJSONObject(i)
                LinkParser.parse(o.getString("country"), o.getString("link"), o.optString("name").ifBlank { null })?.let(list::add)
            }
        } catch (_: Exception) {}
        try {
            val a = JSONArray(prefs.getString("user", "[]"))
            for (i in 0 until a.length()) {
                val o = a.getJSONObject(i)
                LinkParser.parse(o.getString("c"), o.getString("l"))?.let(list::add)
            }
        } catch (_: Exception) {}
        try { list.addAll(Subscriptions.servers(getApplication())) } catch (_: Exception) {}
        return list.distinctBy { it.id }
    }

    fun addServer(c: String, link: String) {
        val s = LinkParser.parse(c, link) ?: run { error.value = "لینک یا کانفیگ نامعتبر است"; return }
        if (servers.value.any { it.id == s.id }) { error.value = "این سرور قبلاً اضافه شده"; return }
        val a = JSONArray(prefs.getString("user", "[]")).put(JSONObject().put("c", c).put("l", link.trim()))
        prefs.edit().putString("user", a.toString()).apply()
        servers.value = servers.value + s
        refreshPings()
    }

    /** Opt-in (or opt-out) of raw, untested public lists. Turning it off wipes the untested pool from memory. */
    fun setUntested(on: Boolean) {
        PoolRepo.setAllowUntested(getApplication(), on)
        if (!on) {
            cand = emptyList(); pool.value = emptyList(); backup.value = emptyList()
            real.value = emptySet(); scores.value = emptyMap()
            if (selectedId.value != AUTO_ID && (servers.value).none { it.id == selectedId.value }) select(AUTO_ID)
        }
        refreshPool()
    }

    fun setCountry(c: String) { country.value = c; prefs.edit().putString("country", c).apply() }
    fun setTransportMode(mode: String) {
        val m = mode.takeIf { it in setOf("auto", "fast", "stealth") } ?: "auto"
        transportMode.value = m
        prefs.edit().putString("transport_mode", m).apply()
    }
    fun cycleTransportMode() = setTransportMode(
        when (transportMode.value) { "auto" -> "fast"; "fast" -> "stealth"; else -> "auto" }
    )
    /** Anti-censorship bucket rank: SS first (operator requirement), then CDN-fronted, then UDP, then the rest. */
    private fun transportBucketRank(s: Server): Int {
        val raw = s.raw.lowercase()
        return when {
            s.protocol.equals("Shadowsocks", ignoreCase = true) -> 0
            s.protocol.equals("Trojan", ignoreCase = true) ||
                raw.contains("type=ws") || raw.contains("type=httpupgrade") -> 1
            s.protocol.equals("Hysteria2", ignoreCase = true) ||
                s.protocol.equals("TUIC", ignoreCase = true) -> 2
            else -> 3
        }
    }
    fun select(id: String) { if (status.value == Status.Disconnected) { selectedId.value = id; prefs.edit().putString("sel", id).apply() } }
    fun dismissError() { error.value = null }
    fun fail(m: String) { error.value = m }
    /** Deep links from other apps must survive process death; cleared once the dialog is handled. */
    fun setPendingLink(link: String?) {
        pendingLink.value = link
        prefs.edit().putString("pending_link", link).apply()
    }

    /**
     * Manual "تست پینگ": measures from this phone on the active physical network (the SIM /
     * Wi-Fi actually carrying data, never through our own VPN). For TLS/Trojan/VMess links
     * this is TCP + TLS handshake; Reality is TCP reachability; UDP protocols
     * (Hysteria2/WireGuard) are not measurable by TCP ping and stay "—".
     * Results are stored per operator/network key so ranking uses this operator's numbers.
     */
    fun testPings() {
        val targets = (servers.value + pool.value + backup.value + cand).distinctBy { it.id }
        if (targets.isEmpty()) return
        // Atomic check-and-set: refreshPings() is called from main, IO and the tick loop.
        if (!pingStartGuard.compareAndSet(false, true)) return
        pinging.value = true
        pingJob?.cancel()
        pingJob = viewModelScope.launch(Dispatchers.IO) {
            val myJob = coroutineContext[Job]
            try {
                val app = getApplication<Application>()
                val net = netIfVpn()
                val key = NetProbe.networkKey(app)
                val res = NetProbe.probeDetails(targets, net).mapValues { it.value.ms }
                pings.value = pings.value + res
                localMs.value = (localMs.value - res.keys) + res.filterValues { it > 0 }
                if (key != "none" && key != "unknown") {
                    val merged = NetProbe.load(app, key).orEmpty() + res
                    NetProbe.save(app, key, merged)
                }
            } catch (_: CancellationException) {
                // cancelled by disconnect or a newer test
            } finally {
                if (pingJob === myJob) {
                    pinging.value = false
                    pingJob = null
                }
                pingStartGuard.set(false)
            }
        }
    }

    fun refreshPings() = testPings()

    /** While the VPN is up, measure on the real network instead of through our own tunnel. */
    // Always use an explicit physical network for direct probes and backend HTTPS.
    private fun netIfVpn() = PoolRepo.underlying(getApplication())

    // SAEEDVPN_VIEWMODEL_NETWORK_REFRESH_V1
    private fun registerPhysicalNetworkMonitor() {
        try {
            connectivity.registerNetworkCallback(physicalNetworkRequest, physicalNetworkCallback)
        } catch (_: Exception) {
            // Pool refresh still has a best-effort ConnectivityManager fallback.
        }
    }

    private fun schedulePhysicalNetworkRefresh() {
        networkRefreshJob?.cancel()
        networkRefreshJob = viewModelScope.launch(Dispatchers.IO) {
            delay(700L) // let Android finish publishing the new physical network and LinkProperties
            val app = getApplication<Application>()
            val newKey = NetProbe.networkKey(app)
            val prevKey = operatorSpeedNetworkKey
            if (newKey == prevKey) return@launch
            val wasConnected = Engine.status.value == Status.Connected

            operatorSpeedNetworkKey = newKey
            localMs.value = NetProbe.load(app, newKey).orEmpty()
            try { CleanIp.reload(app) } catch (_: Exception) {}
            Engine.speedByServer.value = emptyMap()
            Engine.operatorSpeedMbps.value = 0.0
            Engine.speedCompareDone.value = false
            Engine.speedCompareMessage.value = "شبکه تغییر کرد؛ آزمون‌ها و رتبه‌بندی با اتصال جدید دوباره انجام می‌شوند."

            if (Engine.status.value == Status.Disconnected) Engine.delays.value = emptyMap()
            OperatorSlotEngine.refreshFromStore(app)
            if (newKey != "none" && newKey != "unknown") {
                refreshSubscriptions()
                refreshPool()
                localProbeAndRank()
                if (Engine.status.value == Status.Disconnected && !Engine.wireGuardSession) {
                    startOperatorScan(maxBatches = 10, stopWhenFull = false)
                }
            }
            // Wi-Fi <-> mobile handover (or SIM switch) usually kills existing TCP sessions.
            // A fresh tunnel on the new underlay reuses the verified pool/selection and is much
            // faster than waiting for the dead sockets to time out. The token prevents
            // reconnecting if the user pressed stop while the handover was being handled.
            if (wasConnected && !reconnecting && prevKey != null && newKey != "none" && newKey != "unknown") {
                reconnecting = true
                try {
                    disconnect()
                    val token = disconnectToken
                    delay(900L)
                    if (disconnectToken == token && Engine.status.value == Status.Disconnected) connect()
                } finally {
                    reconnecting = false
                }
            }
        }
    }

    private fun ping(s: Server): Int = PoolRepo.ping(s, 2000, netIfVpn())

    fun connect() {
        try { CleanIp.reload(getApplication<Application>()) } catch (_: Exception) {}
        val app = getApplication<Application>()
        autoConnectWaitJob?.cancel(); autoConnectWaitJob = null
        OperatorSlotEngine.stop()
        suppressAutoRotate = false
        autoRotateArmed = false
        autoRotating.value = false
        rotationJob?.cancel(); rotationJob = null
        rotationInProgress = false
        error.value = null
        // Slot refresh + config building are SQLite/JSON heavy: run them off the main thread.
        // connect() is also reachable from background coroutines (auto-rotate, pool refresh).
        viewModelScope.launch(Dispatchers.IO) { doConnect(app) }
    }

    /** Builds the config and starts KalanVpnService. Always runs on Dispatchers.IO. */
    private fun doConnect(app: Application) {
        OperatorSlotEngine.refreshFromStore(app)
        val allSlots = OperatorSlotEngine.cards.value.flatMap { it.slots }
        val selectedTab = country.value.trim().uppercase()
        val tabCc = countryInfo(selectedTab)?.code ?: DEFAULT_COUNTRY
        val id = selectedId.value ?: AUTO_ID
        val manualScore = if (id == AUTO_ID) null else allSlots.firstOrNull { it.server.id == id }
        val chosen = manualScore?.server
        if (id != AUTO_ID && chosen == null) {
            selectedId.value = AUTO_ID
            prefs.edit().putString("sel", AUTO_ID).apply()
        }
        val manual = if (id != AUTO_ID) chosen else null
        // Manual picks are pinned to their verified slot country; AUTO stays inside the
        // selected country tab. This is what stops "DE selected, GB connected".
        val targetCc = manualScore?.country?.trim()?.uppercase()?.takeIf { cc -> cc.matches(Regex("^[A-Z]{2}$")) } ?: tabCc
        val eligible = allSlots
            .filter { targetCc.isEmpty() || it.country == targetCc }
            .sortedWith(compareByDescending<OperatorSlotScore> { it.total }
                .thenByDescending { it.speed }.thenByDescending { it.stability })
        if (manual != null && manual.protocol == "WireGuard") {
            Engine.countryCode = targetCc
            connectWireGuard(manual)
            return
        }

        // Visible slots first, then verified backlog as invisible warm failover
        // depth inside the same core (display stays at two logical slots).
        val backlog = try { OperatorSlotEngine.backlogServers(app, CORE_POOL_SIZE) } catch (_: Exception) { emptyList() }
            .filter { targetCc.isEmpty() || it.country.equals(targetCc, ignoreCase = true) }
        // Diversify protocols in the warm group: carriers block protocols
        // selectively (e.g. Reality-only failure on MCI), so the core's
        // urltest must have Trojan/WS/Hysteria2 alternatives ready to pick.
        val orderedEligible = when (transportMode.value) {
            "fast" -> eligible.sortedWith(
                compareBy<OperatorSlotScore> { if (it.latencyMs > 0) it.latencyMs else Int.MAX_VALUE }
                    .thenByDescending { it.downloadMbps }
                    .thenByDescending { it.total }
            )
            "stealth" -> eligible.sortedBy { transportBucketRank(it.server) }
            else -> eligible
        }
        val group: List<Server> = diversify(
            (listOfNotNull(manual) + orderedEligible.map { it.server } + backlog)
                .distinctBy { serverEndpointKey(it) }
        ).take(CORE_POOL_SIZE)
        if (group.isEmpty()) {
            val countryName = countryInfo(targetCc)?.name ?: targetCc
            error.value = if (targetCc.isNotEmpty())
                "برای خروجی $countryName هنوز سرور تأییدشده‌ای نداریم؛ اسکنر اپراتور در حال آزمایش کاندیدهاست؛ چند لحظه بعد دوباره تلاش کنید."
            else "اسکنر اپراتور ${OperatorSlotEngine.operator.value.labelFa} در حال آزمایش کاندیدهاست؛ چند لحظه بعد دوباره دکمهٔ اتصال را بزنید."
            startOperatorScan(maxBatches = 12, stopWhenFull = false)
            return
        }
        Engine.countryCode = targetCc

        val built = try {
            SingBoxConfig.build(group, manual?.id, SplitTunnel.load(app))
        } catch (e: Exception) { error.value = "ساخت کانفیگ ناموفق: ${e.message}"; return }
        Engine.group = built.used
        Engine.testedCount = built.testedCount
        Engine.delays.value = emptyMap()
        Engine.failureReasons.value = emptyMap()
        lastRank = 0L
        lastMemoryDelays = emptyMap()
        Engine.active.value = null
        Engine.wireGuardSession = false
        status.value = Status.Connecting
        val i = Intent(app, KalanVpnService::class.java)
            .setAction(KalanVpnService.ACTION_START).putExtra(KalanVpnService.EXTRA_CONFIG, built.json)
        try {
            ContextCompat.startForegroundService(app, i)
        } catch (e: Exception) {
            // targetSdk 36 throws ForegroundServiceStartNotAllowedException when a background
            // coroutine (auto-rotate / pool refresh) tries to start the service: surface the
            // error and reset BOTH status flows so the UI never sticks on "در حال اتصال…".
            val msg = "شروع سرویس اتصال ممکن نشد: ${e.message ?: e.javaClass.simpleName}"
            Engine.error.value = msg
            error.value = msg
            Engine.status.value = Status.Disconnected
            status.value = Status.Disconnected
            return
        }
        // Engine.status cannot be flipped to Connecting here: KalanVpnService.onStartCommand
        // only starts the engine while Engine.status is still Disconnected (it sets Connecting
        // itself). If the service never picks the intent up (goForeground() failed and it
        // stopped itself), the optimistic status above would stick forever - clear it.
        val attempt = connectAttempt.incrementAndGet()
        viewModelScope.launch {
            delay(3_000)
            if (attempt == connectAttempt.get() && status.value == Status.Connecting &&
                Engine.status.value == Status.Disconnected
            ) status.value = Status.Disconnected
        }
    }

    private fun diversify(l: List<Server>, size: Int = 6): List<Server> {
        val head = mutableListOf<Server>()
        val perProto = HashMap<String, Int>()
        for (s in l) {
            if (head.size >= size) break
            val n = perProto.getOrDefault(s.protocol, 0)
            if (n < 3) { head.add(s); perProto[s.protocol] = n + 1 }
        }
        return head + l.filter { it !in head }
    }

    // SAEEDVPN_12_PRINCIPLES_V3: operator-aware, privacy-preserving ranking integration.
    /**
     * Re-orders only the next-connection candidate set using this network's measurements,
     * signed backend quality and measured tunnel throughput. A running tunnel is never shuffled.
     */
    private fun rankForThisNetwork(res: Map<String, Int>) {
        if (res.isEmpty()) return
        localMs.value = localMs.value + res
        val currentNetworkKey = NetProbe.networkKey(getApplication())
        if (operatorSpeedNetworkKey != currentNetworkKey) {
            // A Wi-Fi/cellular change invalidates in-memory speed comparisons from the old network.
            operatorSpeedNetworkKey = currentNetworkKey
            Engine.speedByServer.value = emptyMap()
            Engine.operatorSpeedMbps.value = 0.0
            Engine.speedCompareDone.value = false
        }
        val show = res.filter { it.value > 0 && it.key !in real.value }
        if (show.isNotEmpty()) pings.value = pings.value + show
        if (Engine.status.value != Status.Disconnected) return
        val all = (pool.value + backup.value + cand).distinctBy { it.id }
        val reachable = all.filter { res[it.id] != -1 || it.id in real.value }
        if (reachable.isEmpty()) {
            if (all.isNotEmpty()) {
                pool.value = emptyList()
                backup.value = emptyList()
                cand = emptyList()
                error.value = "هیچ‌یک از سرورهای فعلی از شبکهٔ این تلفن در دسترس نبود (فیلترشده یا مسدود). در حال تازه‌سازی…"
            }
            return
        }
        val ranked = NetworkIntelligence.rank(
            candidates = reachable,
            profile = profile.value,
            localLatencyMs = res,
            localSpeedMbps = Engine.speedByServer.value,
            backendScores = PoolRepo.scores,
            backendMetrics = PoolRepo.metrics,
            operatorBaselineMbps = Engine.operatorSpeedMbps.value,
            limit = MAX_POOL_SIZE,
            memory = ServerMemory.snapshot(getApplication())
        )
        if (ranked.isEmpty()) return
        cand = ranked
        val half = MAX_POOL_SIZE / 2
        pool.value = ranked.take(half)
        backup.value = ranked.drop(half).take(MAX_POOL_SIZE - half)
    }

    /** On every app start: show the cached ranking for this network instantly, then re-probe from the phone itself. */
    fun localProbeAndRank() {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val app = getApplication<Application>()
                val key = NetProbe.networkKey(app)
                NetProbe.load(app, key)?.let { rankForThisNetwork(it) }
                val all = (pool.value + backup.value + cand)
                    .distinctBy { serverEndpointKey(it) }.take(MAX_POOL_SIZE)
                if (all.isEmpty()) return@launch
                val res = NetProbe.probe(all, netIfVpn())
                NetProbe.save(app, key, res)
                rankForThisNetwork(res)
            } catch (_: Exception) {}
        }
    }

    fun setProfile(p: Profile) { profile.value = p; prefs.edit().putString("profile", p.name).apply() }

    private fun isStealth(s: Server) = s.raw.contains("security=reality") || s.raw.contains("security=tls") || s.protocol == "Trojan"

    /**
     * Profile-aware ranking combines signed backend measurements with phone-local latency
     * and measured throughput. The sing-box URL-test remains the final live selector.
     */
    private fun pickByProfile(all: List<Server>): List<Server> {
        val candidates = if (profile.value == Profile.STEALTH) {
            val stealth = all.filter { isStealth(it) }
            if (stealth.size >= 3) stealth else all
        } else all
        val ranked = NetworkIntelligence.rank(
            candidates = candidates,
            profile = profile.value,
            localLatencyMs = localMs.value,
            localSpeedMbps = Engine.speedByServer.value,
            backendScores = PoolRepo.scores,
            backendMetrics = PoolRepo.metrics,
            operatorBaselineMbps = Engine.operatorSpeedMbps.value,
            limit = MAX_POOL_SIZE,
            memory = ServerMemory.snapshot(getApplication())
        )
        return ranked
    }

    fun runDiagnostics(leak: Boolean) {
        if (diagBusy.value) return
        diagBusy.value = true
        diagTitle.value = if (leak) "تست نشت" else "عیب‌یابی اتصال"
        diag.value = emptyList()
        viewModelScope.launch(Dispatchers.IO) {
            diag.value = try { if (leak) Diagnostics.leakTest(getApplication()) else Diagnostics.run(getApplication()) }
            catch (e: Exception) { listOf(Check("خطا", false, e.message ?: "نامشخص")) }
            diagBusy.value = false
        }
    }

    fun exportPool(): File? = BackendClient.exportPool(getApplication())

    fun importPool(text: String) {
        val err = BackendClient.importPool(getApplication(), text)
        error.value = err ?: "فهرست سرورهای تأییدشده با موفقیت وارد شد"
        if (err == null) refreshPool()
    }

    /** Apply Android per-app routing to WireGuard's own Interface configuration.
     *  The WireGuard tunnel library maps these keys to Builder.addAllowed/DisallowedApplication.
     */
    private fun withWireGuardSplitTunnel(raw: String): String {
        val split = SplitTunnel.load(getApplication())
        if (split.mode == "off") return raw
        val key = if (split.mode == "include") "IncludedApplications" else "ExcludedApplications"
        val other = if (split.mode == "include") "ExcludedApplications" else "IncludedApplications"
        val packages = (if (split.mode == "include") split.packages + getApplication<Application>().packageName
                        else split.packages - getApplication<Application>().packageName)
            .filter { it.matches(Regex("^[A-Za-z0-9_]+(?:\\.[A-Za-z0-9_]+)+$")) }
            .distinct().sorted()
        if (split.mode == "include" && packages.isEmpty())
            throw IllegalStateException("فهرست برنامه‌های مجاز برای تونل خالی است")
        if (!raw.contains(Regex("(?im)^\\s*\\[Interface]\\s*$")))
            throw IllegalArgumentException("بخش [Interface] در کانفیگ WireGuard پیدا نشد")
        val lines = raw.lineSequence().filterNot {
            it.trim().substringBefore('=').trim().equals(key, true) ||
                it.trim().substringBefore('=').trim().equals(other, true)
        }.toMutableList()
        val header = lines.indexOfFirst { it.trim().equals("[Interface]", true) }
        if (header < 0) throw IllegalArgumentException("بخش [Interface] در کانفیگ WireGuard نامعتبر است")
        lines.add(header + 1, "$key = ${packages.joinToString(", ")}")
        return lines.joinToString("\n")
    }

    private fun connectWireGuard(s: Server) {
        wireGuardJob?.cancel()
        Engine.wireGuardSession = true
        Engine.status.value = Status.Connecting
        Engine.since.value = 0L
        Engine.error.value = null
        status.value = Status.Connecting
        // Promote the service so the WG session gets a persistent notification: an unpromoted
        // background process holding only a GoBackend is killed at any time and the tunnel
        // silently drops. Best effort — a refusal never blocks the tunnel itself.
        try {
            ContextCompat.startForegroundService(
                getApplication(),
                Intent(getApplication(), KalanVpnService::class.java).setAction(KalanVpnService.ACTION_KEEPALIVE)
            )
        } catch (_: Throwable) {}
        wireGuardJob = viewModelScope.launch(Dispatchers.IO) {
            var raised = false
            try {
                val wgConfig = withWireGuardSplitTunnel(s.raw)
                backend.setState(tunnel, Tunnel.State.UP, Config.parse(ByteArrayInputStream(wgConfig.toByteArray())))
                raised = true
                ensureActive() // setState is blocking; observe cancellation immediately after it returns.
                val deadline = android.os.SystemClock.elapsedRealtime() + 20_000L
                var working = false
                while (android.os.SystemClock.elapsedRealtime() < deadline) {
                    ensureActive()
                    if (TunnelVerifier.check()) { working = true; break }
                    delay(1200)
                }
                ensureActive()
                if (!working) throw IllegalStateException("تونل WireGuard بالا آمد، اما عبور واقعی HTTPS تأیید نشد")
                since.value = System.currentTimeMillis()
                Engine.since.value = since.value
                Engine.status.value = Status.Connected
                status.value = Status.Connected
            } catch (e: CancellationException) {
                if (raised) try { backend.setState(tunnel, Tunnel.State.DOWN, null) } catch (_: Exception) {}
                stopKeepAlive()
                Engine.wireGuardSession = false
                Engine.status.value = Status.Disconnected
                Engine.since.value = 0L
                status.value = Status.Disconnected
                throw e
            } catch (e: Exception) {
                if (raised) try { backend.setState(tunnel, Tunnel.State.DOWN, null) } catch (_: Exception) {}
                stopKeepAlive()
                Engine.wireGuardSession = false
                Engine.status.value = Status.Disconnected
                Engine.since.value = 0L
                error.value = "اتصال ناموفق: ${e.message ?: "خطای نامشخص"}"
                status.value = Status.Disconnected
            }
        }
    }

    /** Tears down the WireGuard keep-alive foreground notification (safe if never started). */
    private fun stopKeepAlive() {
        try {
            // startForegroundService, not startService: this may run while the app is in the
            // background (QS tile), where startService throws IllegalStateException — and the
            // service promotes itself again before stopping, so the 5 s budget is always met.
            ContextCompat.startForegroundService(
                getApplication(),
                Intent(getApplication(), KalanVpnService::class.java).setAction(KalanVpnService.ACTION_UNKEEPALIVE)
            )
        } catch (_: Throwable) {}
    }

    fun disconnect() {
        disconnectToken++
        suppressAutoRotate = true
        Engine.error.value = null
        // Stop EVERYTHING that can keep testing in the background: automatic rotation, pool
        // refresh/local probing and the manual ping batch. This makes the power button a real
        // "stop" even while the tunnel is still in its 24-second verification loop.
        autoFailStreak = 0
        autoRotateArmed = false
        autoRotating.value = false
        autoConnectWaitJob?.cancel(); autoConnectWaitJob = null
        OperatorSlotEngine.stop()
        rotationJob?.cancel(); rotationJob = null
        rotationInProgress = false
        poolJob?.cancel(); poolJob = null
        poolBusy.value = false
        pingJob?.cancel(); pingJob = null
        pinging.value = false
        verifyJob?.cancel(); verifyJob = null
        speedJob?.cancel(); speedJob = null
        speedBusy.value = false
        error.value = null
        if (Engine.wireGuardSession) {
            // Capture before resetting: WireGuard sessions never reach KalanVpnService.stopEngine(),
            // so usage must be recorded here (same >=3 s guard Stats.record applies). Zeroing
            // `since` makes the record idempotent — a later stopEngine (e.g. via the QS tile)
            // sees since==0 and can never double-count this session.
            val wgStart = Engine.since.value
            val wgUp = Engine.upTotal.value
            val wgDown = Engine.downTotal.value
            if (wgStart > 0) Engine.since.value = 0L
            wireGuardJob?.cancel()
            wireGuardJob = null
            Engine.wireGuardSession = false
            Engine.status.value = Status.Disconnected
            Engine.since.value = 0L
            Engine.active.value = null
            status.value = Status.Disconnected
            viewModelScope.launch(Dispatchers.IO) {
                try { backend.setState(tunnel, Tunnel.State.DOWN, null) } catch (_: Exception) {}
                stopKeepAlive()
                if (wgStart > 0) {
                    try {
                        Stats.record(getApplication(), Session(wgStart, System.currentTimeMillis() - wgStart, wgUp, wgDown))
                    } catch (_: Throwable) {}
                }
            }
            return
        }
        // Send the stop action immediately; KalanVpnService now cancels its startup thread
        // instead of queueing the stop behind the blocking verification loop.
        val stopIntent = Intent(getApplication(), KalanVpnService::class.java).setAction(KalanVpnService.ACTION_STOP)
        val stopped = try {
            getApplication<Application>().startService(stopIntent)
            true
        } catch (e: Exception) {
            // Background start is blocked on API 26+ (auto-rotate / pool-refresh coroutines call
            // disconnect() while the app is not visible). A tunnel can only be up while the
            // service is already in the foreground, so startForegroundService is legal there and
            // the 5 s budget is already met — try it before giving up.
            try {
                ContextCompat.startForegroundService(getApplication(), stopIntent)
                true
            } catch (e2: Exception) {
                // Neither intent left the app: reporting "disconnected" here would be a fake
                // status while the tunnel may still be routing traffic. Keep the real status.
                Engine.error.value = "ارسال دستور توقف ناموفق بود: ${e2.message ?: e2.javaClass.simpleName}"
                false
            }
        }
        if (stopped) {
            Engine.status.value = Status.Disconnected
            Engine.since.value = 0L
            Engine.active.value = null
            status.value = Status.Disconnected
        }
    }

    private fun loadOperatorSpeedCache() {
        try {
            val key = NetProbe.networkKey(getApplication())
            operatorSpeedNetworkKey = key
            val raw = prefs.getString("operator_speed_${key}", null) ?: return
            val report = JSONObject(raw)
            if (System.currentTimeMillis() - report.optLong("time") > 30 * 60_000L) return
            val baseline = report.optDouble("baseline_mbps", 0.0)
            if (baseline <= 0.0) return
            val speedObject = report.optJSONObject("speeds_mbps") ?: return
            val values = speedObject.keys().asSequence()
                .associateWith { speedObject.optDouble(it, 0.0) }
                .filterValues { it > 0.0 }
            Engine.operatorSpeedMbps.value = baseline
            Engine.speedByServer.value = values
            Engine.speedCompareDone.value = values.isNotEmpty()
            Engine.speedCompareMessage.value = "نتیجه آزمون واقعی همین شبکه · اعتبار حداکثر ۳۰ دقیقه"
        } catch (_: Exception) {}
    }

    /** Remove old measurements before loading a refreshed candidate pool. */
    fun clearOperatorSpeedResults() {
        try {
            val key = NetProbe.networkKey(getApplication())
            operatorSpeedNetworkKey = key
            prefs.edit().remove("operator_speed_${key}").apply()
        } catch (_: Exception) {}
        Engine.speedByServer.value = emptyMap()
        Engine.operatorSpeedMbps.value = 0.0
        Engine.speedCompareDone.value = false
        Engine.speedCompareMessage.value = null
    }

    /** Compare every exact sing-box outbound against direct throughput on this phone's current carrier/network. */
    fun compareSpeedWithOperator() {
        if (Engine.speedCompareBusy.value) return
        if (status.value != Status.Connected) {
            error.value = "برای سنجش سرعت هر سرور، ابتدا VPN را در حالت خودکار متصل کنید"
            return
        }
        if (Engine.wireGuardSession) {
            error.value = "مقایسه چندسروری برای WireGuard پشتیبانی نمی‌شود؛ از استخر خودکار sing-box استفاده کنید"
            return
        }
        if (Engine.group.size < 2) {
            error.value = "کمتر از دو سرور در گروه اتصال است؛ ابتدا استخر را تازه‌سازی و با حالت خودکار وصل شوید"
            return
        }
        Engine.speedCompareDone.value = false
        Engine.speedByServer.value = emptyMap()
        Engine.operatorSpeedMbps.value = 0.0
        Engine.speedCompareMessage.value = "آماده‌سازی سنجش مستقیم اپراتور و تک‌تک سرورها…"
        val intent = Intent(getApplication(), KalanVpnService::class.java)
            .setAction(KalanVpnService.ACTION_COMPARE_SPEED)
        try {
            ContextCompat.startForegroundService(getApplication(), intent)
        } catch (e: Exception) {
            error.value = "شروع سنجش سرعت ناموفق بود: ${e.message ?: e.javaClass.simpleName}"
        }
    }

    /** Real download speed measured through the currently selected tunnel. */
    fun speedTest() {
        if (speedBusy.value || status.value != Status.Connected) return
        speedBusy.value = true
        speedResult.value = null
        speedJob?.cancel()
        speedJob = viewModelScope.launch(Dispatchers.IO) {
            val myJob = coroutineContext[Job]
            try {
                val mbps = measureTunnelSpeed()
                if (mbps < 0.05) throw IllegalStateException("داده کافی دریافت نشد")
                speedResult.value = "%.1f Mbps".format(java.util.Locale.US, mbps)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                speedResult.value = "تست ناموفق: ${e.message ?: "اتصال ناپایدار"}"
            } finally {
                if (speedJob === myJob) {
                    speedBusy.value = false
                    speedJob = null
                }
            }
        }
    }

    private fun httpDownload(url: String, maxBytes: Long, connectMs: Int, readMs: Int, onBytes: (Long) -> Unit) {
        var c: HttpURLConnection? = null
        try {
            c = URL(url).openConnection() as HttpURLConnection
            c.connectTimeout = connectMs
            c.readTimeout = readMs
            c.instanceFollowRedirects = false
            c.useCaches = false
            c.setRequestProperty("Cache-Control", "no-cache, no-store")
            c.setRequestProperty("Accept-Encoding", "identity")
            c.setRequestProperty("User-Agent", "KARA-VPN/3.0")
            if (c.responseCode !in 200..299) return
            c.inputStream.use { inp ->
                val buf = ByteArray(64 * 1024)
                var got = 0L
                while (got < maxBytes) {
                    val n = try {
                        inp.read(buf, 0, minOf(buf.size.toLong(), maxBytes - got).toInt())
                    } catch (_: Exception) { -1 }
                    if (n < 0) break
                    if (n > 0) { got += n; onBytes(n.toLong()) }
                }
            }
        } catch (_: Exception) {
            // measured bytes are already reported through onBytes
        } finally {
            try { c?.disconnect() } catch (_: Throwable) {}
        }
    }

    /** Two parallel streams against Cloudflare's speed endpoint, with range-request fallbacks. */
    private fun measureTunnelSpeed(): Double {
        val lock = Any()
        var total = 0L
        val started = System.nanoTime()
        val urls = listOf(
            "https://speed.cloudflare.com/__down?bytes=3500000&saeed=" + System.nanoTime(),
            "https://speed.cloudflare.com/__down?bytes=3500000&saeed=" + System.nanoTime()
        )
        val threads = urls.map { url ->
            Thread {
                httpDownload(url, 3_500_000L, 6000, 7000) { n -> synchronized(lock) { total += n } }
            }.apply { isDaemon = true; start() }
        }
        for (t in threads) {
            try { t.join(9_000L) } catch (_: InterruptedException) { Thread.currentThread().interrupt() }
        }
        val sec = (System.nanoTime() - started) / 1e9
        val measured = synchronized(lock) { total }
        if (sec > 0.1 && measured >= 256 * 1024) return measured * 8.0 / sec / 1e6

        // Fallback: single range request on independent hosts (some carriers block speed.cloudflare.com).
        val fallbacks = listOf(
            "https://speed.hetzner.de/100MB.bin" to 2_000_000L,
            "https://proof.ovh.net/files/100Mb.dat" to 2_000_000L,
            "https://cdn.jsdelivr.net/npm/three@0.160.0/build/three.min.js" to 700_000L
        )
        for ((rawUrl, bytes) in fallbacks) {
            var got = 0L
            val t0 = System.nanoTime()
            var c: HttpURLConnection? = null
            try {
                val sep = if (rawUrl.contains('?')) "&" else "?"
                c = URL(rawUrl + sep + "saeed=" + System.nanoTime()).openConnection() as HttpURLConnection
                c.connectTimeout = 6000
                c.readTimeout = 7000
                c.instanceFollowRedirects = false
                c.useCaches = false
                c.setRequestProperty("Cache-Control", "no-cache, no-store")
                c.setRequestProperty("Accept-Encoding", "identity")
                c.setRequestProperty("User-Agent", "KARA-VPN/3.0")
                if (rawUrl.contains("hetzner") || rawUrl.contains("ovh")) c.setRequestProperty("Range", "bytes=0-" + (bytes - 1))
                if (c.responseCode !in 200..299) continue
                c.inputStream.use { inp ->
                    val buf = ByteArray(64 * 1024)
                    while (got < bytes) {
                        val n = try {
                            inp.read(buf, 0, minOf(buf.size.toLong(), bytes - got).toInt())
                        } catch (_: Exception) { -1 }
                        if (n < 0) break
                        if (n > 0) got += n
                    }
                }
            } catch (_: Exception) {
            } finally {
                try { c?.disconnect() } catch (_: Throwable) {}
            }
            val el = (System.nanoTime() - t0) / 1e9
            if (el > 0.1 && got >= 128 * 1024) return got * 8.0 / el / 1e6
        }
        return 0.0
    }

    // ---- Subscriptions, clean-IP scanning and optional anonymous feedback ----

    fun refreshSubscriptions() {
        val app = getApplication<Application>()
        if (Subscriptions.load(app).isEmpty()) {
            subs.value = emptyList()
            return
        }
        // Atomic check-and-set: refreshPool, init and addSub call this from different threads.
        if (!subStartGuard.compareAndSet(false, true)) return
        subJob = viewModelScope.launch(Dispatchers.IO) {
            subsBusy.value = true
            try {
                val before = servers.value.map { it.id }.toSet()
                val fresh = Subscriptions.refresh(app, netIfVpn())
                val merged = loadServers()
                servers.value = merged
                subs.value = Subscriptions.load(app)
                if (fresh.any { it.id !in before }) testPings()
            } catch (_: CancellationException) {
            } catch (_: Exception) {
            } finally {
                subsBusy.value = false
                subStartGuard.set(false)
            }
        }
    }

    fun addSub(url: String) {
        val app = getApplication<Application>()
        val err = Subscriptions.add(app, url)
        if (err != null) { error.value = err; return }
        subs.value = Subscriptions.load(app)
        servers.value = loadServers()
        refreshSubscriptions()
    }

    fun removeSub(url: String) {
        val app = getApplication<Application>()
        Subscriptions.remove(app, url)
        subs.value = Subscriptions.load(app)
        servers.value = loadServers()
    }

    /** Scans Cloudflare edge IPs from this phone's network for CDN-fronted TLS servers. */
    fun scanCleanIps() {
        if (cleanScanBusy) { notifyEvent("اسکن IP تمیز از قبل در حال اجراست…"); return }
        val app = getApplication<Application>()
        val all = (servers.value + pool.value + backup.value + cand).distinctBy { it.id }
        val hosts = all.mapNotNull { CleanIp.eligibleHost(it) }.distinct().take(3)
        if (hosts.isEmpty()) {
            notifyEvent("سرور ws/httpupgrade/grpc با TLS برای اسکن IP تمیز پیدا نشد")
            return
        }
        cleanScanBusy = true
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val net = netIfVpn()
                notifyEvent("در حال اسکن ${hosts.size} دامنه روی IPهای کلادفلر…")
                val parts = mutableListOf<String>()
                for (h in hosts) {
                    val hit = CleanIp.scan(app, h, net)
                    if (hit != null) parts.add("${h.take(22)} → ${hit.first} (${hit.second}ms)")
                }
                if (parts.isEmpty()) notifyEvent("هیچ IP تمیزی برای دامنه‌های CDN پیدا نشد")
                else {
                    // SingBoxConfig reads CleanIp.current directly on the next connect/local test.
                    notifyEvent("IP تمیز ذخیره شد: " + parts.joinToString(" · "))
                }
            } catch (_: CancellationException) {
            } catch (e: Exception) {
                notifyEvent("اسکن IP ناموفق بود: ${e.javaClass.simpleName}")
            } finally {
                cleanScanBusy = false
            }
        }
    }

    private fun notifyEvent(text: String) {
        Engine.event.value = text
        viewModelScope.launch {
            delay(7000L)
            if (Engine.event.value == text) Engine.event.value = null
        }
    }

    fun setFeedbackEnabled(on: Boolean) {
        feedbackEnabled.value = on
        prefs.edit().putBoolean("feedback_enabled", on).apply()
    }

    private fun reportFailureFeedback(items: List<Pair<String, String>>) {
        if (!feedbackEnabled.value || items.isEmpty()) return
        val grouped = items.groupingBy { it }.eachCount().entries.take(50)
            .map { Triple(it.key.first, it.key.second, it.value.coerceIn(1, 1000)) }
        val app = getApplication<Application>()
        viewModelScope.launch(Dispatchers.IO) {
            try { BackendClient.sendFeedback(app, grouped, netIfVpn()) } catch (_: Exception) {}
        }
    }

    override fun onCleared() {
        autoConnectWaitJob?.cancel()
        OperatorSlotEngine.stop()
        networkRefreshJob?.cancel()
        try { connectivity.unregisterNetworkCallback(physicalNetworkCallback) } catch (_: Exception) {}
        super.onCleared()
    }
}
