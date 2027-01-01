package app.kalan

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit

/**
 * Everything about finding, caching and refreshing servers.
 *
 * The pipeline has one source of truth (LocalStore SQLite):
 *   - signed backend pool (when fresh & valid) is added as a verified seed;
 *   - public lists + user subscriptions are discovered through AdvancedPoolFetcher with rotation;
 *   - this phone's TCP/TLS probes and real sing-box tests enrich every candidate;
 *   - selection prefers real proven servers, then reachable signed rows, then fresh rotated rows.
 * When the backend is stale or dead, local discovery/verification keeps working independently.
 */
object PoolRepo {
    /** server id -> backend quality score (0..100); only filled when the pool came from a verified backend. */
    @Volatile var scores: Map<String, Int> = emptyMap()
    /** true when the last pool was tested end-to-end and signed by the backend (not just TCP-pinged). */
    @Volatile var verified: Boolean = false
    /** server id -> ISO country code of the EXIT address (as measured by the backend), and measured quality details. */
    @Volatile var countries: Map<String, String> = emptyMap()
    @Volatile var metrics: Map<String, Metric> = emptyMap()
    /** IDs admitted only from a successfully verified signed backend pool. */
    @Volatile var verifiedIds: Set<String> = emptySet()
    /** "verified" | "verified+local" | "local" | "not_configured" | "unreachable" — why the pool looks the way it does. */
    @Volatile var source: String = ""
    /** true when the signed pool currently served came from the authenticated cache PAST its
     *  valid_until (the deliberate 24h offline grace): signature-valid but expired. Additive
     *  marker only — `verified` and `source` keep their original meaning for every consumer. */
    @Volatile var signedStale: Boolean = false

    private const val LOCAL_REFRESH_MS = 15 * 60 * 1000L
    private const val LOCAL_CACHE_MAX_AGE_MS = 12 * 60 * 60 * 1000L
    /** Signed pool/cache is refreshed proactively once this close to valid_until. */
    private const val RENEW_BEFORE_EXPIRY_MS = 60 * 60 * 1000L
    private const val LOCAL_BACKLOG = 360
    private const val LOCAL_FILE = "local_pool_v1.json"
    /** Candidates from public raw lists, already TCP-probed on this phone and still awaiting an in-tunnel test. */
    @Volatile private var localCached: List<Pair<Server, Int>> = emptyList()
    @Volatile private var localFetchedAt: Long = 0L
    /** Latest phone-side TCP/TLS probe results (only reachable IDs) for the current refresh. */
    @Volatile var lastProbeResults: Map<String, Int> = emptyMap()
    /** Number of phone-probed local candidates kept in the backlog after the last successful local fetch. */
    @Volatile var lastLocalBacklog: Int = 0
    @Volatile var lastRefreshAt: Long = 0L
    /** Set once the signed backend seed was fetched/probed and queued, so the scanner can start with it. */
    @Volatile var backendReadyAt: Long = 0L
    /** Last discovery cycle report (sources ok/failed, rotated batch sizes) for UI/diagnostics. */
    @Volatile var lastReport: DiscoveryReport = DiscoveryReport()

    private fun limitPool(rows: List<Pair<Server, Int>>, limit: Int = SIGNED_CACHE_SIZE): List<Pair<Server, Int>> =
        rows.asSequence()
            .filter { it.first.host.isNotBlank() && it.first.port in 1..65535 && it.second >= 0 }
            .distinctBy { serverEndpointKey(it.first) }
            .take(limit)
            .toList()

    /** Local-first is ON by default: every phone probes public sources itself and only trusts in-tunnel verified servers. */
    fun allowUntested(ctx: Context): Boolean {
        val p = ctx.getSharedPreferences("kalan", 0)
        return if (p.contains("local_first")) p.getBoolean("local_first", true) else true
    }

    fun setAllowUntested(ctx: Context, on: Boolean) {
        ctx.getSharedPreferences("kalan", 0).edit().remove("untested").putBoolean("local_first", on).apply()
        if (!on) {
            localCached = emptyList()
            localFetchedAt = 0L
            clearLocal(ctx)
        }
    }

    private fun localFile(ctx: Context) = File(ctx.filesDir, LOCAL_FILE)

    private fun clearLocal(ctx: Context) {
        try { localFile(ctx).delete() } catch (_: Exception) {}
        try { LocalStore.clearPublic(ctx) } catch (_: Exception) {}
    }

    /** Last good phone-tested servers from SQLite; migrates the old JSON backlog once if present. */
    private fun loadLocal(ctx: Context): Pair<List<Pair<Server, Int>>, Long>? {
        try {
            val legacyFile = localFile(ctx)
            if (legacyFile.isFile) {
                val doc = try { JSONObject(legacyFile.readText()) } catch (_: Exception) { null }
                if (doc != null) {
                    val rows = doc.optJSONArray("servers")
                    if (rows != null) {
                        val migrated = mutableListOf<Pair<Server, Int>>()
                        for (i in 0 until rows.length()) {
                            val o = rows.optJSONObject(i) ?: continue
                            val raw = o.optString("link", "")
                            if (raw.isBlank()) continue
                            val s = LinkParser.parse("POOL", raw) ?: continue
                            migrated.add(s to o.optInt("ping", 1))
                        }
                        if (migrated.isNotEmpty()) {
                            LocalStore.upsert(ctx, limitPool(migrated, LOCAL_BACKLOG), source = "public", priority = 1,
                                networkKey = NetProbe.networkKey(ctx), origin = "legacy")
                            LocalStore.setMeta(ctx, "local_fetched_at",
                                (doc.optLong("savedAt", System.currentTimeMillis())).toString())
                        }
                    }
                    try { legacyFile.delete() } catch (_: Exception) {}
                }
            }
            val now = System.currentTimeMillis()
            val backlog = LocalStore.selectForPool(ctx, LOCAL_BACKLOG, allowPublic = true, now = now)
            if (backlog.isEmpty()) return null
            return backlog to now
        } catch (_: Exception) { return null }
    }

    private suspend fun localCandidates(ctx: Context, net: Network?, force: Boolean): List<Pair<Server, Int>> {
        val now = System.currentTimeMillis()
        if (!force && localCached.isNotEmpty() && now - localFetchedAt in 0 until LOCAL_REFRESH_MS) {
            lastLocalBacklog = localCached.size
            lastReport = AdvancedPoolFetcher.lastReport.copy(fromCache = true)
            return localCached
        }
        val fresh = try { AdvancedPoolFetcher.fetchAndFilter(ctx, net, forceSources = force) } catch (_: Exception) { emptyList() }
        lastReport = AdvancedPoolFetcher.lastReport
        if (fresh.isNotEmpty()) {
            val limited = limitPool(fresh, LOCAL_BACKLOG)
            localCached = limited
            localFetchedAt = now
            lastLocalBacklog = limited.size
            try { LocalStore.setMeta(ctx, "local_fetched_at", now.toString()) } catch (_: Exception) {}
            return limited
        }
        if (localCached.isNotEmpty() && now - localFetchedAt <= LOCAL_CACHE_MAX_AGE_MS) {
            lastReport = AdvancedPoolFetcher.lastReport.copy(fromCache = true)
            return localCached
        }
        return emptyList()
    }

    /** The real (non-VPN) network. While our own VPN is up, pings must be bound to it or every server would look "reachable". */
    fun underlying(ctx: Context): Network? {
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        val active = cm.activeNetwork
        if (active != null) {
            val caps = cm.getNetworkCapabilities(active)
            if (caps != null &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return active
        }
        return cm.allNetworks.mapNotNull { n ->
            val caps = cm.getNetworkCapabilities(n) ?: return@mapNotNull null
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@mapNotNull null
            n to caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        }.maxByOrNull { if (it.second) 1 else 0 }?.first
    }

    fun ping(s: Server, timeoutMs: Int = 2000, net: Network? = null): Int {
        // UDP protocols cannot be meaningfully ranked by TCP connect or ICMP reachability.
        if (s.protocol == "WireGuard" || s.protocol == "Hysteria2" || s.protocol == "TUIC") return 0
        return try {
            val addr = if (net != null) net.getByName(s.host) else InetAddress.getByName(s.host)
            val t = System.nanoTime()
            Socket().use { sock ->
                net?.bindSocket(sock)
                sock.connect(InetSocketAddress(addr, s.port), timeoutMs)
                ((System.nanoTime() - t) / 1_000_000).toInt()
            }
        } catch (_: Exception) { -1 }
    }

    /**
     * Unified refresh: signed backend seed + rotated local discovery, then selection from the
     * local candidate store. Never depends on the backend alone.
     */
    suspend fun refresh(
        ctx: Context, net: Network? = null, forceLocal: Boolean = false, fastBackend: Boolean = false
    ): List<Pair<Server, Int>> = withContext(Dispatchers.IO) {
        val physicalNetwork = net ?: underlying(ctx)
        val now = System.currentTimeMillis()
        lastRefreshAt = now

        try { LocalStore.purgeForeignVerified(ctx) } catch (_: Exception) {}
        // 1) Signed backend is an optional verified seed for every measured-exit
        // country the backend publishes (manifest per-country pools). Rows are
        // grouped by their measured exit in BackendClient; unknown exits are
        // still accepted so newer backend countries work without an app update.
        val bk = if (fastBackend) BackendClient.loadVerifiedCachedPool(ctx)
                 else BackendClient.fetchPool(ctx, physicalNetwork)
        val allowedBk = bk.orEmpty().filter { (s, _) ->
            isSupportedCountry(countries[s.id]) ||
                countries[s.id].orEmpty().uppercase().matches(Regex("^[A-Z]{2}$"))
        }
        val signedRaw: List<Pair<Server, Int>> = if (allowedBk.isNotEmpty()) {
            verified = true
            source = "verified"
            verifiedIds = allowedBk.map { it.first.id }.toSet()
            limitPool(allowedBk)
        } else {
            verified = false
            signedStale = false
            scores = emptyMap()
            countries = emptyMap()
            metrics = emptyMap()
            verifiedIds = emptySet()
            emptyList()
        }

        // Optimistic seeding BEFORE any phone-side probing: backend-verified
        // servers enter the candidate store + operator scores immediately using
        // backend ping/score, so slots fill on open instead of after a long
        // scan. Phone probing below only refines/replaces these seeds.
        // Seeding is skipped when a real phone-measured score already exists.
        val probeKey = NetProbe.scanKey(ctx)
        val netKeyOrNull = probeKey
        if (signedRaw.isNotEmpty()) {
            try {
                LocalStore.upsert(ctx, signedRaw, source = "verified", priority = 3,
                    networkKey = probeKey, origin = "backend")
                for ((srv, backendPing) in signedRaw) {
                    val cc = countries[srv.id]?.uppercase()
                        ?: srv.country.uppercase()
                    if (cc.length != 2 || backendPing <= 0) continue
                    if (LocalStore.hasOperatorScore(ctx, probeKey, srv.id)) continue
                    val m = metrics[srv.id]
                    val total = (scores[srv.id] ?: 50).coerceIn(1, 100)
                    val speed100 = if (m != null && m.speed > 0.0)
                        (m.speed * 10.0).toInt().coerceIn(1, 100) else 50
                    val stability100 = if (m != null && m.uptime > 0.0)
                        (m.uptime * 100).toInt().coerceIn(1, 100) else 70
                    LocalStore.saveOperatorScore(ctx, probeKey, srv.copy(country = cc), cc,
                        total, total, speed100, stability100,
                        backendPing, m?.speed ?: 0.0, "", ok = true)
                }
            } catch (_: Exception) {}
        }

        // Probe signed servers from this phone's network; keep only reachable ones as signed seeds.
        val cachedProbe = NetProbe.load(ctx, probeKey).orEmpty()
        val toProbe = signedRaw.map { it.first }.filter { cachedProbe[it.id] == null }
        val freshDetails = if (toProbe.isNotEmpty()) NetProbe.probeDetails(toProbe, physicalNetwork) else emptyMap()
        val freshProbe = freshDetails.mapValues { it.value.ms }
        if (freshProbe.isNotEmpty()) {
            NetProbe.save(ctx, probeKey, cachedProbe + freshProbe)
        }
        if (freshDetails.isNotEmpty()) {
            for ((id, d) in freshDetails) {
                if (d.ms == -1) {
                    val why = d.reason.ifBlank { "probe_failed" }
                    try { ServerMemory.recordFailure(ctx, id, reason = why, networkKey = netKeyOrNull) } catch (_: Exception) {}
                }
            }
        }
        val signedProbe = cachedProbe + freshProbe
        val signedReachable = signedRaw
            .filter { (signedProbe[it.first.id] ?: 0) != -1 }
            .map { s ->
                val localPing = signedProbe[s.first.id] ?: 0
                s.first to (if (localPing > 0) localPing else s.second)
            }
        if (signedReachable.isNotEmpty()) {
            try {
                LocalStore.upsert(ctx, signedReachable, source = "verified", priority = 3,
                    networkKey = probeKey,
                    origin = "backend")
            } catch (_: Exception) {}
        }

        // 2) Signed servers are primary for their measured-exit countries.
        // Public/subscription discovery runs whenever no reachable signed seed
        // exists, on explicit manual refresh, or as the rescue path even if the
        // user had disabled raw lists while the backend has no usable pool.
        if (forceLocal) {
            try { AdvancedPoolFetcher.forceSourcesFor(30_000L) } catch (_: Exception) {}
        }
        val userAllowsPublic = allowUntested(ctx)
        val signedReady = signedReachable.isNotEmpty()
        val allowPublic = userAllowsPublic || !signedReady
        // Even with a working signed backend, keep discovering from fresh sources until the
        // operator slots can be filled from real verified servers. A single reachable
        // signed row must not starve the rest of the slots / rotation pool.
        val targetSlots = try { OperatorSlotEngine.SLOTS_PER_COUNTRY } catch (_: Throwable) { 8 }
        val signedShortfall = signedReachable.size < targetSlots
        // Explicit manual refresh always attempts fresh sources (bypassing source backoff),
        // even when the signed backend has seeds; periodic refresh only runs discovery
        // while signed seeds are insufficient or public lists are allowed.
        val runDiscovery = forceLocal || (allowPublic && (!signedReady || signedShortfall))
        val discovered = if (runDiscovery) {
            try { localCandidates(ctx, physicalNetwork, forceLocal) } catch (_: Exception) { emptyList() }
        } else emptyList()
        if (!runDiscovery) lastReport = DiscoveryReport()
        backendReadyAt = System.currentTimeMillis()

        val probeMap = HashMap<String, Int>()
        for ((id, ms) in signedProbe) if (ms > 0) probeMap[id] = ms
        for ((s, ms) in discovered) if (ms > 0) probeMap[s.id] = ms
        lastProbeResults = probeMap

        // 3) One selection path over LocalStore (real proven > signed > fresh rotated > retry).
        val selected = try {
            LocalStore.selectForPool(ctx, SIGNED_CACHE_SIZE, allowPublic = allowPublic, now = System.currentTimeMillis())
        } catch (_: Exception) { emptyList() }

        val result: List<Pair<Server, Int>> = when {
            selected.isNotEmpty() -> {
                val hasLocal = selected.any { it.first.id !in verifiedIds }
                source = when {
                    verified && hasLocal -> "verified+local"
                    verified -> "verified"
                    else -> "local"
                }
                selected
            }
            signedReachable.isNotEmpty() -> {
                source = "verified"
                limitPool(signedReachable, SIGNED_CACHE_SIZE)
            }
            else -> {
                source = if (BackendClient.isConfigured(ctx)) "unreachable" else "not_configured"
                emptyList()
            }
        }
        // Re-arm the periodic auto-refresh at the end of every refresh cycle (the KEEP
        // policy makes this idempotent), so no teardown path — app closed, Quick Settings
        // tile disconnect, tunnel stop — can leave the background refresh loop dead.
        // Note: a BootReceiver would still need a <receiver> entry in the manifest.
        try { schedule(ctx) } catch (_: Exception) {}
        result
    }

    fun loadCache(ctx: Context): List<Pair<Server, Int>> {
        return try {
            val legacy = ctx.getSharedPreferences("kalan", 0)
            legacy.edit().remove("poolc").remove("poolc_verified").remove("poolc_saved_at").apply()

            val allowPublic = allowUntested(ctx)
            val loadedSigned = BackendClient.loadVerifiedCachedPool(ctx)
            val signed = loadedSigned.orEmpty().filter { (s, _) ->
                isSupportedCountry(countries[s.id]) ||
                    countries[s.id].orEmpty().uppercase().matches(Regex("^[A-Z]{2}$"))
            }
            // If the cached signed pool has no usable exit, public/local discovery is the
            // rescue path even when the user had switched raw lists off earlier.
            val allowPublicSelection = allowPublic || signed.isEmpty()
            if (signed.isNotEmpty()) {
                verified = true
                verifiedIds = signed.map { it.first.id }.toSet()
                try {
                    LocalStore.upsert(ctx, limitPool(signed), source = "verified", priority = 3,
                        networkKey = "", origin = "backend")
                } catch (_: Exception) {}
            } else {
                verified = false
                signedStale = false
                verifiedIds = emptySet()
                scores = emptyMap()
                countries = emptyMap()
                metrics = emptyMap()
            }

            val selected = try {
                LocalStore.selectForPool(ctx, SIGNED_CACHE_SIZE, allowPublic = allowPublicSelection, now = System.currentTimeMillis())
            } catch (_: Exception) { emptyList() }
            if (selected.isNotEmpty()) {
                val hasLocal = selected.any { it.first.id !in verifiedIds }
                source = when {
                    verified && hasLocal -> "verified+local"
                    verified -> "verified"
                    allowPublic -> "local"
                    else -> "local"
                }
                return selected
            }
            if (signed.isNotEmpty()) {
                source = "verified"
                return limitPool(signed)
            }
            if (allowPublic) {
                val localSaved = loadLocal(ctx)
                if (localSaved != null && localSaved.first.isNotEmpty()) {
                    verified = false
                    verifiedIds = emptySet()
                    source = "local"
                    return limitPool(localSaved.first)
                }
            }
            verified = false
            verifiedIds = emptySet()
            source = if (BackendClient.isConfigured(ctx)) "unreachable" else "not_configured"
            emptyList()
        } catch (_: Exception) {
            verified = false
            verifiedIds = emptySet()
            source = if (BackendClient.isConfigured(ctx)) "unreachable" else "not_configured"
            emptyList()
        }
    }

    /**
     * Saves tested servers. Signed servers come from [verifiedIds]; public selections stay in
     * LocalStore with their real-test history. An empty list must never wipe the local backlog.
     */
    fun saveCache(ctx: Context, all: List<Pair<Server, Int>>, provenIds: Set<String> = verifiedIds) {
        val legacy = ctx.getSharedPreferences("kalan", 0)
        legacy.edit().remove("poolc").remove("poolc_verified").remove("poolc_saved_at").apply()
        if (all.isEmpty()) {
            verifiedIds = emptySet()
            SecurePoolStore.clear(ctx)
            return
        }
        val trusted = limitPool(all.filter { it.first.id in verifiedIds })
        if (trusted.isNotEmpty()) {
            SecurePoolStore.save(ctx, trusted)
            try {
                LocalStore.upsert(ctx, trusted, source = "verified", priority = 3,
                    networkKey = NetProbe.scanKey(ctx), origin = "backend")
            } catch (_: Exception) {}
        }
        val publicSelected = limitPool(all.filter { it.first.id !in verifiedIds })
        if (publicSelected.isNotEmpty()) {
            try {
                LocalStore.upsert(ctx, publicSelected, source = "public", priority = 1,
                    networkKey = NetProbe.scanKey(ctx))
            } catch (_: Exception) {}
        }
    }

    /** True when the signed manifest/pool cache is within one hour of its valid_until. */
    fun signedPoolExpiringSoon(nowMs: Long = System.currentTimeMillis()): Boolean {
        val validUntilSec = BackendClient.poolMeta.validUntil
        if (validUntilSec <= 0L) return false
        val remainingMs = validUntilSec * 1000L - nowMs
        return remainingMs <= RENEW_BEFORE_EXPIRY_MS
    }

    /** Runs every ~15 minutes (Android's minimum) even when the app is closed, and survives reboots. */
    fun schedule(ctx: Context) {
        val req = PeriodicWorkRequestBuilder<PoolWorker>(15, TimeUnit.MINUTES)
            .setConstraints(Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .setRequiresBatteryNotLow(true)
                .build())
            .setBackoffCriteria(BackoffPolicy.LINEAR, 5, TimeUnit.MINUTES).build()
        WorkManager.getInstance(ctx).enqueueUniquePeriodicWork("kalan-pool", ExistingPeriodicWorkPolicy.KEEP, req)
    }
}

class PoolWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        // The running tunnel owns the process-wide sing-box core, so while connected we only
        // do lightweight source discovery + TCP queueing (no second core). On disconnect the
        // operator scanner consumes this fresh queue immediately.
        if (Engine.status.value != Status.Disconnected || Engine.wireGuardSession) {
            try { PassiveDiscovery.runOnce(applicationContext) } catch (_: Exception) {}
            return Result.success()
        }
        return try {
            val app = applicationContext
            val now = System.currentTimeMillis()
            val dueRefresh = PoolRepo.lastRefreshAt == 0L ||
                now - PoolRepo.lastRefreshAt > 45 * 60_000L ||
                PoolRepo.signedPoolExpiringSoon(now)
            if (dueRefresh) {
                val best = PoolRepo.refresh(app).take(SIGNED_CACHE_SIZE)
                if (best.isNotEmpty()) {
                    PoolRepo.saveCache(app, best)
                    val signedReady = best.filter { it.first.id in PoolRepo.verifiedIds }
                    if (signedReady.isNotEmpty()) Notifier.show(app, signedReady.take(6))
                }
            }
            // Real sing-box tests through a temporary loopback proxy (no VpnService/TUN).
            BackgroundTester.runOnce(app) { isStopped }
            Result.success()
        } catch (e: Exception) { Result.retry() }
    }
}
