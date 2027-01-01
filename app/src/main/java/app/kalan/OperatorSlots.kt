package app.kalan

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.telephony.TelephonyManager
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.delay
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.roundToInt

/** One really verified server in an operator's top list. All percentages are 1..100. */
data class OperatorSlotScore(
    val server: Server,
    val country: String,
    val total: Int,
    val quality: Int,
    val speed: Int,
    val stability: Int,
    val latencyMs: Int = 0,
    val downloadMbps: Double = 0.0,
    val exitIp: String = "",
    val updatedAt: Long = 0L,
    val tests: Int = 1,
    val okTests: Int = 1,
    /** True when shown from the always-ready backup pool (pool 2), not yet phone-verified on this network. */
    val readyPool: Boolean = false
)

/** Two visible logical slots for Germany (the single allowed exit country). */
data class CountrySlots(val country: Country, val slots: List<OperatorSlotScore>)

data class OperatorIdentity(
    val key: String,
    val labelFa: String,
    val shortFa: String,
    val cellular: Boolean,
    val wifi: Boolean,
    val code: String
)

data class OperatorScanProgress(
    val batches: Int = 0,
    val tested: Int = 0,
    val passed: Int = 0,
    val queued: Int = 0,
    val message: String = ""
)

/** Detects the active Iranian carrier / Wi-Fi without storing or uploading raw identifiers. */
object OperatorDetector {
    fun current(ctx: Context): OperatorIdentity {
        val key = try { NetProbe.scanKey(ctx) } catch (_: Exception) { "net:default" }
        val net = try { PoolRepo.underlying(ctx) } catch (_: Exception) { null }
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        var caps = net?.let { cm?.getNetworkCapabilities(it) }
        if (caps == null) {
            // Fallback: any physical network's caps (underlying can be null
            // during VPN transitions); transport must win over telephony SIM data.
            try {
                caps = cm?.allNetworks?.firstNotNullOfOrNull { n ->
                    val c = cm.getNetworkCapabilities(n)
                    if (c != null && !c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) c else null
                }
            } catch (_: Exception) {}
        }
        val cellular = caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true
        val wifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        val eth = caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true
        var rawCodes = ""
        var rawNames = ""
        try {
            // DATA subscription's registered network only: plain
            // TelephonyManager.networkOperator reports the VOICE registration,
            // which on dual-SIM phones can be the other carrier (MCI voice
            // while Irancell carries data) — that mislabelled Irancell as MCI.
            val tm = NetProbe.dataTelephony(ctx)
            rawCodes = tm?.networkOperator.orEmpty()
            rawNames = tm?.networkOperatorName.orEmpty()
        } catch (_: Exception) {}
        val code = rawCodes.filter { it.isDigit() }.take(6)
        val lowerName = rawNames.lowercase(Locale.US)
        // Transport first; carrier identity only from the registered network
        // while cellular is actually the underlying transport.
        val label = when {
            !cellular && wifi -> "وای‌فای"
            !cellular && eth -> "شبکه ثابت"
            cellular && code == "43211" -> "همراه اول"
            cellular && (code == "43235" || code == "43270" || code == "43271") -> "ایرانسل"
            cellular && code == "43220" -> "رایتل"
            cellular && (lowerName.contains("mci") || lowerName.contains("hamrah") || rawNames.contains("همراه")) -> "همراه اول"
            cellular && (lowerName.contains("irancell") || lowerName.contains("mtn") || rawNames.contains("ایرانسل")) -> "ایرانسل"
            cellular && (lowerName.contains("rightel") || rawNames.contains("رایتل")) -> "رایتل"
            cellular && rawNames.isNotBlank() -> rawNames.trim().take(20)
            cellular -> "سیم‌کارت ایران"
            wifi -> "وای‌فای"
            eth -> "شبکه ثابت"
            else -> "شبکه فعلی"
        }
        val short = when (label) {
            "همراه اول" -> "MCI"
            "ایرانسل" -> "Irancell"
            "رایتل" -> "Rightel"
            "وای‌فای" -> "Wi-Fi"
            else -> label
        }
        return OperatorIdentity(key, label, short, cellular, wifi, code)
    }
}

/** Measures the direct carrier/wifi throughput baseline used only for relative speed percentages. */
object OperatorBaseline {
    private const val PREFS = "kalan"
    private const val VALID_MS = 30 * 60_000L

    fun cached(ctx: Context, key: String): Double {
        if (key.isBlank() || key == "none" || key == "unknown") return 0.0
        return try {
            val prefs = ctx.getSharedPreferences(PREFS, 0)
            val now = System.currentTimeMillis()
            // A fresh real speed comparison made while connected is the strongest baseline.
            prefs.getString("operator_speed_$key", null)?.let { raw ->
                val o = JSONObject(raw)
                val t = o.optLong("time", 0L)
                val mbps = o.optDouble("baseline_mbps", 0.0)
                if (now - t in 0..VALID_MS && mbps.isFinite() && mbps > 0.05) return mbps
            }
            prefs.getString("op_baseline_$key", null)?.let { raw ->
                val o = JSONObject(raw)
                val t = o.optLong("t", 0L)
                val mbps = o.optDouble("mbps", 0.0)
                if (now - t in 0..VALID_MS && mbps.isFinite() && mbps > 0.05) return mbps
            }
            0.0
        } catch (_: Exception) { 0.0 }
    }

    fun ensure(ctx: Context, net: Network?): Double {
        val key = try { NetProbe.scanKey(ctx) } catch (_: Exception) { "net:default" }
        val old = cached(ctx, key)
        if (old > 0.05) return old
        val measured = measure(ctx, net)
        if (measured > 0.05 && key.isNotBlank()) {
            try {
                val o = JSONObject().put("t", System.currentTimeMillis()).put("mbps", measured)
                ctx.getSharedPreferences(PREFS, 0).edit().putString("op_baseline_$key", o.toString()).apply()
            } catch (_: Exception) {}
        }
        return measured
    }

    private fun measure(ctx: Context, net: Network?): Double {
        val targets = listOf(
            "https://speed.cloudflare.com/__down?bytes=1000000&kalan=${System.nanoTime()}",
            "https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css?kalan=${System.nanoTime()}"
        )
        for (url in targets) {
            var c: HttpURLConnection? = null
            try {
                c = (net?.openConnection(URL(url)) ?: URL(url).openConnection()) as HttpURLConnection
                c.connectTimeout = 4_500
                c.readTimeout = 6_500
                c.instanceFollowRedirects = false
                c.useCaches = false
                c.setRequestProperty("Cache-Control", "no-cache, no-store")
                c.setRequestProperty("Accept-Encoding", "identity")
                c.setRequestProperty("User-Agent", "KARA-VPN/3.0")
                if (c.responseCode !in 200..299) continue
                val limit = 1_000_000
                val started = System.nanoTime()
                var got = 0
                c.inputStream.use { inp ->
                    val buf = ByteArray(16 * 1024)
                    while (got < limit) {
                        val n = try { inp.read(buf, 0, minOf(buf.size, limit - got)) } catch (_: Exception) { -1 }
                        if (n < 0) break
                        if (n > 0) got += n
                        if ((System.nanoTime() - started) / 1_000_000L > 7_000L) break
                    }
                }
                val sec = (System.nanoTime() - started) / 1e9
                if (sec > 0.12 && got >= 32_768) return got * 8.0 / sec / 1e6
            } catch (_: Exception) {
            } finally {
                try { c?.disconnect() } catch (_: Throwable) {}
            }
        }
        return 0.0
    }
}

/**
 * Progressive, operator-first scanning engine.
 *
 * Funnel per cycle:
 *   1. discovery queue from all public sources/subscriptions (SQLite, rotated by last_test_at)
 *   2. fast parallel real sing-box URL-test batches (48-72 candidates per batch, split into
 *      2-3 groups of at most 24 so mobile carriers are not overloaded)
 *   3. only HTTPS passers get the heavier quality verification: real exit IP + country trace,
 *      second HTTPS probe, 128 KiB download and TCP/TLS reachability already proven
 *   4. scores are computed relative to THIS operator's direct baseline and saved per network key
 *   5. top 8 per allowed country (Germany only) are exposed immediately as slots; failed slots vanish
 *      and are replaced as soon as the scanner verifies a better candidate.
 */
object OperatorSlotEngine {
    const val SLOTS_PER_COUNTRY = 2
    private const val IPTG = '\u200c'
    const val SCORE_MAX_AGE_MS = 12 * 3600_000L
    private const val SCAN_BATCH_WIFI = 72
    private const val SCAN_BATCH_CELL = 48
    // First batch is one parallel urltest group (24) with a short timeout so
    // verified DE slots appear within ~6 s without extra wall-clock wait.
    private const val FAST_BATCH_SIZE = 24
    private const val FAST_TIMEOUT_MS = 6_000
    private const val PAGE_TIMEOUT_MS = 12_000
    // 6s probe cap matches the 5s usability ceiling: a probe that needs longer
    // would be rejected as too_slow anyway, and an 11s cap made every quality
    // check wait out its slowest failing target (awaitAll) before displaying.
    private const val QUALITY_TIMEOUT_MS = 6_000
    val cards = MutableStateFlow<List<CountrySlots>>(emptyList())
    val scanning = MutableStateFlow(false)
    val operator = MutableStateFlow(OperatorIdentity("unknown", "شبکه فعلی", "شبکه", false, false, ""))
    val progress = MutableStateFlow(OperatorScanProgress())

    private val lock = AtomicBoolean(false)
    @Volatile private var scanJob: Job? = null
    private const val REPLACE_MARGIN = 5
    private const val SLOT_RETEST_MS = 5 * 60_000L

    private val slotOrder = compareByDescending<OperatorSlotScore> { it.total }
        .thenByDescending { it.quality }
        .thenByDescending { it.speed }
        .thenByDescending { it.stability }
        .thenByDescending { it.updatedAt }

    private fun allowed(code: String?): Boolean =
        code != null && code.trim().uppercase().matches(Regex("^[A-Z]{2}$"))

    /** Death-prediction factor from on-device memory: decaying success pulls a
     *  dying server down before it actually fails; an open breaker or a tail
     *  latency spike vs the remembered baseline penalizes it further. */
    private fun deathAdjusted(sc: OperatorSlotScore, mem: Map<String, ServerMemoryEntry>): Double {
        val e = mem[sc.server.id] ?: return sc.total.toDouble()
        if (e.samples < 3) return sc.total.toDouble()
        var f = 0.55 + 0.45 * ServerMemory.effectiveSuccessRate(e)
        if (e.cooldownUntil > System.currentTimeMillis()) f *= 0.5
        if (e.p90Ms > 0 && sc.latencyMs > 0) {
            val ratio = sc.latencyMs / e.p90Ms
            if (ratio > 2.0) f *= 0.75 else if (ratio > 1.5) f *= 0.9
        }
        return sc.total * f
    }

    fun refreshFromStore(ctx: Context) {
        try {
            val op = OperatorDetector.current(ctx)
            operator.value = op
            val now = System.currentTimeMillis()
            // Read a small lookahead so rank 6..N remain a hidden internal backlog. Empty
            // slots fill immediately; a healthy incumbent is only replaced by a clearly
            // better challenger (>= REPLACE_MARGIN total points) to avoid visual churn.
            val rows = LocalStore.operatorTop(ctx.applicationContext, op.key, SLOTS_PER_COUNTRY + 8, now, SCORE_MAX_AGE_MS)
            val memory = try { ServerMemory.snapshot(ctx.applicationContext, op.key) } catch (_: Exception) { emptyMap() }
            val by = rows.groupBy { it.country }
            val previous = cards.value.associateBy { it.country.code }
            // Catalog countries first, then any extra measured-exit countries
            // actually present in the store (newer backends publish more).
            val extraCountries = by.keys
                .filter { it.uppercase() !in SUPPORTED_COUNTRY_CODES }
                .sortedByDescending { by[it]?.size ?: 0 }
                .mapNotNull { countryInfo(it) }
            cards.value = (COUNTRIES + extraCountries).map { c ->
                // Servers the running core's urltest just proved dead must not keep
                // occupying slots (free servers die silently mid-session).
                val deadIds = Engine.delays.value.filterValues { it <= 0 }.keys
                val available = (by[c.code] ?: emptyList())
                    .filter { it.server.id !in deadIds }
                    .sortedWith(compareByDescending<OperatorSlotScore> { deathAdjusted(it, memory) }.then(slotOrder))
                val byId = available.associateBy { it.server.id }
                val chosen = ArrayList<OperatorSlotScore>()
                val prevSlots = previous[c.code]?.slots.orEmpty().take(SLOTS_PER_COUNTRY)
                for (old in prevSlots) {
                    val fresh = byId[old.server.id] ?: continue
                    chosen.add(fresh)
                }
                val rest = available.filter { cand -> chosen.none { it.server.id == cand.server.id } }
                    .toMutableList()
                while (chosen.size < SLOTS_PER_COUNTRY && rest.isNotEmpty()) {
                    chosen.add(rest.removeAt(0))
                }
                var changed = true
                while (changed && rest.isNotEmpty() && chosen.isNotEmpty()) {
                    changed = false
                    val weakestIdx = chosen.indices.minByOrNull { chosen[it].total } ?: break
                    val weakest = chosen[weakestIdx]
                    val challenger = rest.firstOrNull() ?: break
                    if (challenger.total >= weakest.total + REPLACE_MARGIN) {
                        chosen[weakestIdx] = challenger
                        rest.removeAt(0)
                        changed = true
                    }
                }
                // Ready pool (pool 2): pool 1 screening runs continuously (backend
                // collector + on-device scanner); these fallbacks guarantee the two
                // visible slots are filled on entry whenever any phone-verified or
                // backend-verified DE server exists. Entries are flagged readyPool so
                // the UI never claims phone-local verification for them, and the
                // scanner keeps re-testing/challenging them like any candidate.
                if (chosen.size < SLOTS_PER_COUNTRY) {
                    val haveIds = chosen.map { it.server.id }.toHashSet()
                    val haveEp = chosen.map { serverEndpointKey(it.server) }.toHashSet()
                    fun tryAddReady(sc: OperatorSlotScore) {
                        if (chosen.size >= SLOTS_PER_COUNTRY) return
                        if (sc.server.id in haveIds || serverEndpointKey(sc.server) in haveEp) return
                        haveIds.add(sc.server.id); haveEp.add(serverEndpointKey(sc.server))
                        chosen.add(sc)
                    }
                    try {
                        for (cand in LocalStore.recentSuccesses(ctx.applicationContext, 12)) {
                            if (chosen.size >= SLOTS_PER_COUNTRY) break
                            if (cand.server.id in deadIds) continue
                            val cc = cand.country.uppercase(Locale.US)
                            if (cc != c.code || cand.exitIp.isBlank() || cand.lastLatencyMs <= 0) continue
                            if (cand.lastOkAt < now - 24 * 3600_000L) continue
                            val s = cand.server.copy(country = cc)
                            val r = LocalProbeResult(true, cand.lastLatencyMs, cand.downloadMbps,
                                cand.exitIp, cc, "", "ready pool: recent phone-verified",
                                probesOk = 2, probesTotal = 2)
                            tryAddReady(scores(s, r, 0.0).copy(readyPool = true, updatedAt = cand.lastOkAt))
                        }
                    } catch (_: Exception) {}
                    try {
                      if (c.code == "DE") { // bundled active pool is DE-only seed data
                        val snapAt = ActivePool.last.generated.takeIf { it > 0 }?.times(1000L) ?: 0L
                        for (e in ActivePool.best(ctx.applicationContext, 24)) {
                            if (chosen.size >= SLOTS_PER_COUNTRY) break
                            if (e.server.id in deadIds) continue
                            val total = (e.score.roundToInt() - 5).coerceIn(1, 100)
                            tryAddReady(OperatorSlotScore(
                                server = e.server.copy(country = "DE"), country = "DE",
                                total = total, quality = total, speed = 50, stability = total,
                                latencyMs = e.delayMs.coerceAtLeast(0), downloadMbps = 0.0,
                                exitIp = "", updatedAt = snapAt, tests = 1, okTests = 1,
                                readyPool = true
                            ))
                        }
                      }
                    } catch (_: Exception) {}
                    try {
                        val signedAt = BackendClient.poolMeta.generated.takeIf { it > 0 }?.times(1000L) ?: 0L
                        val signed = BackendClient.loadVerifiedCachedPool(ctx.applicationContext).orEmpty()
                            .filter { it.first.country.equals(c.code, ignoreCase = true) }
                        for ((srv, ms) in signed) {
                            if (chosen.size >= SLOTS_PER_COUNTRY) break
                            if (ms <= 0) continue // unknown backend delay must not become a fake 1ms
                            if (srv.id in deadIds) continue
                            val r = LocalProbeResult(true, ms, 0.0, "", c.code, "",
                                "ready pool: signed backend pool", probesOk = 1, probesTotal = 1)
                            val sc = scores(srv.copy(country = c.code), r, 0.0)
                            tryAddReady(sc.copy(
                                total = (sc.total - 5).coerceIn(1, 100),
                                quality = (sc.quality - 5).coerceIn(1, 100),
                                readyPool = true, updatedAt = signedAt
                            ))
                        }
                    } catch (_: Exception) {}
                }
                CountrySlots(c, chosen.sortedWith(slotOrder).take(SLOTS_PER_COUNTRY))
            }
        } catch (_: Exception) {}
    }

    /** Top verified servers for AutoConnect / the quick settings tile; no general pool is exposed in the UI. */
    fun topServers(ctx: Context, limit: Int = MAX_POOL_SIZE): List<Server> {
        return try {
            refreshFromStore(ctx)
            cards.value.flatMap { it.slots }
                .sortedWith(slotOrder)
                .map { it.server }.distinctBy { serverEndpointKey(it) }.take(limit)
        } catch (_: Exception) { emptyList() }
    }

    /** Verified backlog beyond the two visible slots, fed into the core as warm failover depth. */
    fun backlogServers(ctx: Context, limit: Int = CORE_POOL_SIZE): List<Server> {
        return try {
            val op = OperatorDetector.current(ctx)
            val now = System.currentTimeMillis()
            val out = ArrayList<Server>()
            val seen = HashSet<String>()
            fun add(s: Server) {
                if (out.size >= limit) return
                if (seen.add(serverEndpointKey(s))) out.add(s)
            }
            val backlogMemory = try { ServerMemory.snapshot(ctx.applicationContext, op.key) } catch (_: Exception) { emptyMap() }
            LocalStore.operatorTop(ctx.applicationContext, op.key, limit + SLOTS_PER_COUNTRY, now, SCORE_MAX_AGE_MS)
                .sortedWith(compareByDescending<OperatorSlotScore> { deathAdjusted(it, backlogMemory) }.then(slotOrder))
                .forEach { add(it.server) }
            // Cold carrier (no scores for this network yet): fall back to recent
            // phone-verified successes and the backend-verified active pool so
            // the core still gets a full warm group to urltest-select from.
            if (out.size < limit) {
                try {
                    for (cand in LocalStore.recentSuccesses(ctx.applicationContext, 24)) {
                        if (out.size >= limit) break
                        if (!allowed(cand.country)) continue
                        add(cand.server)
                    }
                } catch (_: Exception) {}
            }
            if (out.size < limit) {
                try {
                    for (e in ActivePool.best(ctx.applicationContext, limit)) {
                        add(e.server.copy(country = "DE")) // bundled active pool is DE seed data
                    }
                } catch (_: Exception) {}
            }
            out
        } catch (_: Exception) { emptyList() }
    }

    fun allFull(): Boolean = cards.value.isNotEmpty() && cards.value.all { it.slots.size >= SLOTS_PER_COUNTRY }

    fun start(ctx: Context, scope: CoroutineScope, maxBatches: Int = 12, stopWhenFull: Boolean = false) {
        val app = ctx.applicationContext
        refreshFromStore(app)
        if (scanning.value) return
        if (Engine.status.value != Status.Disconnected || Engine.wireGuardSession) return
        val op = OperatorDetector.current(app)
        if (op.key.isBlank()) {
            progress.value = OperatorScanProgress(message = "شبکه فعالی برای اسکن پیدا نشد")
            return
        }
        // Foreground and WorkManager scans share one lock so two local cores never run together.
        if (!lock.compareAndSet(false, true)) return
        scanning.value = true
        val job = scope.launch(Dispatchers.IO, start = CoroutineStart.LAZY) {
            try {
                // Continuous screening until connect/cancel: pass after pass
                // (scanner itself stops instantly when the tunnel comes up).
                while (true) {
                    try {
                        scanOnceInternal(app, maxBatches, stopWhenFull) { Engine.status.value != Status.Disconnected || Engine.wireGuardSession }
                    } catch (e: CancellationException) {
                        break
                    } catch (_: Throwable) {}
                    if (Engine.status.value != Status.Disconnected || Engine.wireGuardSession) break
                    delay(5_000)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Throwable) {
                // Never let an unexpected failure escape into the caller's scope: it would reach
                // the CoroutineExceptionHandler and could take the process down. invokeOnCompletion
                // below still releases the lock and the scanning flag.
            }
        }
        // SINGLE release point for the lock: invokeOnCompletion runs exactly once, including
        // when cancel() lands before the LAZY body ever executes — the old `finally { lock }`
        // never ran in that case and the scanner stayed bricked until process restart.
        // Releasing anywhere else (stop(), start()'s catch) could clear a NEWER job's lock.
        job.invokeOnCompletion {
            lock.set(false)
            if (scanJob === job) {
                scanJob = null
                scanning.value = false
            }
        }
        scanJob = job
        try {
            job.start()
        } catch (_: Throwable) {
            scanJob = null
            scanning.value = false
            try { job.cancel() } catch (_: Throwable) {}
        }
    }

    fun stop() {
        try { scanJob?.cancel() } catch (_: Throwable) {}
        scanJob = null
        scanning.value = false
    }

    /** WorkManager / tests / old BackgroundTester entry point. */
    suspend fun scanOnce(
        ctx: Context, maxBatches: Int = 2, stopWhenFull: Boolean = false,
        shouldStop: () -> Boolean = { false }
    ): Int {
        if (!lock.compareAndSet(false, true)) return 0
        return try {
            scanOnceInternal(ctx.applicationContext, maxBatches, stopWhenFull, shouldStop)
        } finally {
            lock.set(false)
        }
    }

    private fun isInfra(reason: String): Boolean =
        reason == "batch_no_results" || reason == "local_proxy_not_ready" || reason == "config_invalid" ||
            reason == "vpn_active" || reason == "cancelled" || reason == "unsupported_wireguard" ||
            reason.startsWith("batch_error") || reason.startsWith("proxy_error") || reason.startsWith("local_test_error")

    /**
     * Score from real tests only, relative to this operator:
     *   35% real HTTPS + distinct exit success, 30% relative tunnel speed,
     *   20% real in-tunnel latency quality, 15% stability (repeat probe success).
     * Raw numbers stay internal; the UI only receives quality/speed/stability percentages.
     */
    private fun scores(s: Server, r: LocalProbeResult, baselineMbps: Double): OperatorSlotScore {
        val latency = r.latencyMs.coerceIn(1, MAX_USABLE_DELAY_MS)
        val latencyScore = (100.0 - ((latency - 80).coerceAtLeast(0) / 2420.0) * 100.0).coerceIn(1.0, 100.0)
        val probeRatio = if (r.probesTotal > 0) (r.probesOk.toDouble() / r.probesTotal).coerceIn(0.0, 1.0) else 1.0
        val successPct = (probeRatio * 100.0).coerceIn(1.0, 100.0)
        val speed = when {
            r.downloadMbps >= 0.05 && baselineMbps > 0.05 ->
                (r.downloadMbps / baselineMbps * 100.0).coerceIn(1.0, 100.0)
            r.downloadMbps >= 0.05 ->
                (r.downloadMbps / 12.0 * 100.0).coerceIn(1.0, 100.0)
            else -> 22.0
        }
        val stability = (0.65 * successPct + 0.35 * latencyScore).coerceIn(1.0, 100.0)
        val quality = (0.45 * successPct + 0.35 * latencyScore + 0.20 * speed).coerceIn(1.0, 100.0)
        val total = (0.35 * successPct + 0.30 * speed + 0.20 * latencyScore + 0.15 * stability)
            .coerceIn(1.0, 100.0)
        val verifiedCc = r.country.orEmpty().uppercase(Locale.US)
        return OperatorSlotScore(
            server = s.copy(country = verifiedCc), country = verifiedCc,
            total = total.roundToInt().coerceIn(1, 100),
            quality = quality.roundToInt().coerceIn(1, 100),
            speed = speed.roundToInt().coerceIn(1, 100),
            stability = stability.roundToInt().coerceIn(1, 100),
            latencyMs = r.latencyMs, downloadMbps = r.downloadMbps,
            exitIp = r.exitIp.orEmpty(), updatedAt = System.currentTimeMillis()
        )
    }

    private fun recordFailure(ctx: Context, s: Server, key: String, reason: String, now: Long) {
        try { LocalStore.recordResult(ctx, s, key, false, 0, 0.0, null, null, reason.take(160), now) } catch (_: Exception) {}
        try { LocalStore.removeOperatorScore(ctx, key, s.id) } catch (_: Exception) {}
        try { ServerMemory.recordFailure(ctx, s.id, reason = reason.take(160), now = now, networkKey = key) } catch (_: Exception) {}
    }

    /** Migrates real local-test successes from older installs so verified cards appear instantly. */
    private fun backfillLegacy(ctx: Context, key: String, baseline: Double) {
        try {
            val now = System.currentTimeMillis()
            val rows = LocalStore.recentSuccesses(ctx, 300)
            var changed = false
            for (c in rows) {
                if (c.lastOkAt < now - SCORE_MAX_AGE_MS) continue
                if (LocalStore.hasOperatorScore(ctx, key, c.server.id)) continue
                val cc = c.country.uppercase(Locale.US)
                if (!allowed(cc) || c.exitIp.isBlank() || c.lastLatencyMs <= 0) continue
                val s = c.server.copy(country = cc)
                val r = LocalProbeResult(true, c.lastLatencyMs, c.downloadMbps, c.exitIp, cc, "",
                    "real HTTPS verified", probesOk = 2, probesTotal = 2)
                val sc = scores(s, r, baseline)
                LocalStore.saveOperatorScore(ctx, key, s, cc, sc.total, sc.quality, sc.speed, sc.stability,
                    sc.latencyMs, sc.downloadMbps, c.exitIp, ok = true, now = c.lastOkAt)
                changed = true
            }
            if (changed) refreshFromStore(ctx)
        } catch (_: Exception) {}
    }

    private fun sourceRepKey(origin: String) = "src_" + Integer.toHexString(origin.hashCode())

    private fun sourceReputation(ctx: Context, origin: String): Double {
        return try {
            val p = ctx.getSharedPreferences("kalan_source_rep", Context.MODE_PRIVATE)
            val ok = p.getInt(sourceRepKey(origin) + "_ok", 0)
            val tot = p.getInt(sourceRepKey(origin) + "_tot", 0)
            (ok + 1).toDouble() / (tot + 2).toDouble()
        } catch (_: Exception) { 0.5 }
    }

    private fun recordSourceResult(ctx: Context, origin: String, ok: Boolean) {
        if (origin.isBlank()) return
        try {
            val p = ctx.getSharedPreferences("kalan_source_rep", Context.MODE_PRIVATE)
            val k = sourceRepKey(origin)
            p.edit()
                .putInt(k + "_tot", p.getInt(k + "_tot", 0) + 1)
                .putInt(k + "_ok", p.getInt(k + "_ok", 0) + if (ok) 1 else 0)
                .apply()
        } catch (_: Exception) {}
    }

    /** Round-robin mix of sources (best reputation first), quarantining dead sources. */
    private fun interleaveByOrigin(ctx: Context, cands: List<LocalCandidate>): List<LocalCandidate> {
        if (cands.size <= 1) return cands
        val groups = cands.groupBy { it.origin.ifBlank { it.source } }
        if (groups.size <= 1) return cands
        fun totals(origin: String): Int = try {
            ctx.getSharedPreferences("kalan_source_rep", Context.MODE_PRIVATE).getInt(sourceRepKey(origin) + "_tot", 0)
        } catch (_: Exception) { 0 }
        val live = groups.entries.filter { (origin, _) ->
            val tot = totals(origin)
            tot < 10 || sourceReputation(ctx, origin) >= 0.05
        }.ifEmpty { groups.entries }
        val ordered = live.sortedByDescending { sourceReputation(ctx, it.key) }
        val iters = ordered.map { it.value.iterator() }
        val out = ArrayList<LocalCandidate>(cands.size)
        var added = true
        while (added) {
            added = false
            for (it in iters) if (it.hasNext()) { out.add(it.next()); added = true }
        }
        if (out.size < cands.size) {
            val seen = out.mapTo(HashSet()) { it.server.id }
            out.addAll(cands.filter { it.server.id !in seen })
        }
        return out
    }

    private suspend fun scanOnceInternal(
        app: Context, maxBatches: Int, stopWhenFull: Boolean, shouldStop: () -> Boolean
    ): Int {
        if (Engine.status.value != Status.Disconnected || Engine.wireGuardSession) return 0
        val startKey = try { NetProbe.scanKey(app) } catch (_: Exception) { "net:default" }
        val op = OperatorDetector.current(app)
        operator.value = op
        // Highest priority queue entries: bundled seeds verified when the build was produced.
        try { BundledSeeds.queue(app, startKey) } catch (_: Exception) {}
        refreshFromStore(app)
        val net = try { PoolRepo.underlying(app) } catch (_: Exception) { null }
        // Cached baseline only on the scan path: measuring a fresh 1MB baseline
        // here blocked the very first test batch for up to ~20s on cold cache.
        // scores() already falls back gracefully when baseline is 0.
        val baseline = try { OperatorBaseline.cached(app, startKey) } catch (_: Exception) { 0.0 }
        backfillLegacy(app, startKey, baseline)
        refreshFromStore(app)
        val directIp = try { TunnelVerifier.exitTrace(net, 4_000)?.ip } catch (_: Exception) { null }
        val caps = net?.let { app.getSystemService(ConnectivityManager::class.java)?.getNetworkCapabilities(it) }
        val cellular = caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true
        val batchSize = if (cellular) SCAN_BATCH_CELL else SCAN_BATCH_WIFI
        val shards = if (batchSize > 48) 3 else 2
        val job = currentCoroutineContext()[Job]
        fun stopped(): Boolean = shouldStop() || job?.isActive == false ||
            Engine.status.value != Status.Disconnected || Engine.wireGuardSession

        var batches = 0
        var testedTotal = 0
        var passedTotal = 0
        var emptyBatches = 0
        var discoveryRequested = false
        progress.value = OperatorScanProgress(0, 0, 0, LocalStore.queueCount(app),
            "آماده‌سازی خوراک اپراتور ${op.labelFa}…")
        try {
            while (batches < maxBatches) {
                if (stopped()) break
                if (NetProbe.scanKey(app) != startKey) break
                refreshFromStore(app)
                val readyNow = try {
                    LocalStore.operatorTop(app, startKey, READY_POOL_SIZE, System.currentTimeMillis(), SCORE_MAX_AGE_MS).size
                } catch (_: Exception) { 0 }
                if (passedTotal > 0 && readyNow >= READY_LOW_WATERMARK && batches >= 1) break
                if (allFull() && passedTotal > 0 && stopWhenFull) break

                val activeId = Engine.active.value?.takeIf { Engine.status.value == Status.Connected }
                // Already-verified slot servers are NOT retested on refresh:
                // they stay protected incumbents. Only slots the live core just
                // proved dead (delays<=0) become eligible again for eviction.
                val deadNow = Engine.delays.value.filterValues { it <= 0 }.keys
                val exclude = cards.value.flatMap { row ->
                    row.slots.filter { it.server.id !in deadNow }.map { it.server.id }
                }.toSet() + (activeId?.let { setOf(it) } ?: emptySet())
                var queue = try { LocalStore.scanQueue(app, batchSize, exclude) } catch (_: Exception) { emptyList() }
                // Discovery must never gate testing: bundled seeds + active pool are
                // already queued at startup. Fetch only when the queue is empty, or
                // after at least one batch ran without filling the slots, and never
                // wait unbounded (a slow/blocked mirror or a WorkManager cycle holding
                // the discovery lock previously stalled the first batch for minutes).
                val needsDiscovery = queue.isEmpty() ||
                    (!discoveryRequested && batches >= 1 && (!allFull() || passedTotal == 0))
                if (needsDiscovery && !discoveryRequested) {
                    discoveryRequested = true
                    try { withTimeoutOrNull(12_000L) { AdvancedPoolFetcher.fetchAndFilter(app, net) } } catch (_: Exception) {}
                    if (stopped()) break
                    queue = try { LocalStore.scanQueue(app, batchSize, exclude) } catch (_: Exception) { emptyList() }
                }
                if (queue.isEmpty()) {
                    emptyBatches++
                    if (emptyBatches >= 2) break
                    continue
                }
                val fast = batches == 0
                val picked = queue.take(if (fast) minOf(FAST_BATCH_SIZE, batchSize) else batchSize)
                // Mixed-source batch: round-robin across origins so one dead
                // source cannot starve the whole batch (reputation-ordered).
                val mixed = interleaveByOrigin(app, picked)
                // Carrier-learned ordering: protocol/port classes that survive
                // on THIS carrier go first (e.g. Trojan/WS on MCI after Reality
                // keeps failing). Fast batch guarantees non-VLESS presence.
                val bySurvival = mixed.sortedByDescending {
                    ContextualRanker.classSurvival(app, it.server.protocol, ActivePool.portClassOf(it.server.port), startKey)
                }
                val batch = if (fast) {
                    val nonVless = bySurvival.filter { !it.server.protocol.equals("VLESS", true) }
                    val vless = bySurvival.filter { it.server.protocol.equals("VLESS", true) }
                    if (nonVless.isEmpty()) bySurvival else (nonVless.take(6) + vless).take(bySurvival.size)
                } else bySurvival
                val originById = picked.associate { it.server.id to it.origin.ifBlank { it.source } }
                progress.value = OperatorScanProgress(batches + 1, testedTotal, passedTotal,
                    LocalStore.queueCount(app), "دسته ${batches + 1}: آزمایش هم‌زمان ${batch.size} کاندید…")
                var results = try {
                    LocalSingBoxTester.testBatch(app, batch.map { it.server },
                        if (fast) FAST_TIMEOUT_MS else PAGE_TIMEOUT_MS,
                        shouldStop = { stopped() }, shards = if (fast) 1 else shards)
                } catch (_: Throwable) { emptyList() }
                if (stopped()) break
                // Robust fallback: if the temporary multi-group URL-test core reports an
                // infrastructure failure (e.g. a libbox group/control-channel hiccup), test a
                // few candidates with the proven single-candidate tester instead of giving up.
                if (results.isEmpty() || results.all { isInfra(it.second.reason) }) {
                    val fallback = ArrayList<Pair<Server, LocalProbeResult>>()
                    // If the multi-group batch failed for an infra reason, do not collapse the
                    // whole batch to a single sequential probe; test a wider slice anyway.
                    for (cand in batch.take(6)) {
                        if (stopped()) break
                        val one = try {
                            LocalSingBoxTester.test(app, cand.server, directIp, QUALITY_TIMEOUT_MS) { stopped() }
                        } catch (_: Throwable) {
                            LocalProbeResult(false, 0, 0.0, null, null, "local_test_error", "")
                        }
                        if (stopped()) break
                        if (!isInfra(one.reason)) fallback.add(cand.server to one)
                    }
                    if (fallback.isNotEmpty()) results = fallback
                }
                if (stopped()) break
                if (results.isEmpty()) {
                    emptyBatches++
                    if (emptyBatches >= 2) break
                    continue
                }
                batches++
                var resultsUsable = 0
                var batchPassed = 0
                var qualityAttempts = 0
                // Surface the best candidates first: HTTPS passers, then DE/443/Reality hints,
                // then lowest URL-test delay. Each verified server is refreshed into the UI
                // immediately inside the loop below while the rest of the batch continues.
                val orderedResults = results.sortedWith(
                    compareByDescending<Pair<Server, LocalProbeResult>> { if (it.second.ok) 1 else 0 }
                        .thenByDescending { CandidatePriority.score(it.first) }
                        .thenBy { if (it.second.latencyMs > 0) it.second.latencyMs else Int.MAX_VALUE }
                )
                for ((srv, rr) in orderedResults) {
                    if (stopped()) break
                    if (isInfra(rr.reason)) continue
                    resultsUsable++
                    testedTotal++
                    if (!rr.ok) {
                        recordFailure(app, srv, startKey, rr.reason.ifBlank { "batch_https_failed" }, System.currentTimeMillis())
                        recordSourceResult(app, originById[srv.id].orEmpty(), false)
                        try {
                            ContextualRanker.record(app, srv.id, false, profile = startKey)
                            ContextualRanker.recordClass(app, srv.protocol, ActivePool.portClassOf(srv.port), false, startKey)
                        } catch (_: Exception) {}
                        continue
                    }
                    // Heavy verification only for real HTTPS passers: exit IP, country, second probe, speed.
                    // Single-tester fallback results already carry the real exit trace, so reuse them.
                    // Cap serial quality spins per batch: each one restarts the temp core,
                    // so unbounded passers were a main reason a batch took minutes.
                    val qualityCap = if (passedTotal <= 0) 10 else 6
                    if (rr.exitIp == null && qualityAttempts >= qualityCap) continue
                    if (rr.exitIp == null) qualityAttempts++
                    val qr = if (rr.exitIp != null) rr else try {
                        LocalSingBoxTester.test(app, srv, directIp, QUALITY_TIMEOUT_MS) { stopped() }
                    } catch (_: Throwable) {
                        LocalProbeResult(false, 0, 0.0, null, null, "local_test_error", "")
                    }
                    if (stopped()) break
                    if (isInfra(qr.reason)) continue
                    val now = System.currentTimeMillis()
                    val exitIp = qr.exitIp?.trim().orEmpty()
                    val cc = qr.country?.trim()?.uppercase(Locale.US).orEmpty()
                    val reason = when {
                        !qr.ok -> qr.reason.ifBlank { "real_https_failed" }
                        exitIp.isBlank() -> "exit_ip_unreadable"
                        !directIp.isNullOrBlank() && exitIp == directIp -> "exit_ip_same"
                        !allowed(cc) -> "country_not_allowed:${cc.ifBlank { "?" }}"
                        else -> ""
                    }
                    if (reason.isNotEmpty()) {
                        recordFailure(app, srv, startKey, reason, now)
                        recordSourceResult(app, originById[srv.id].orEmpty(), false)
                        try {
                            ContextualRanker.record(app, srv.id, false, profile = startKey)
                            ContextualRanker.recordClass(app, srv.protocol, ActivePool.portClassOf(srv.port), false, startKey)
                        } catch (_: Exception) {}
                        continue
                    }
                    if (NetProbe.scanKey(app) != startKey) break
                    val sc = scores(srv, qr.copy(country = cc, exitIp = exitIp), baseline)
                    try {
                        LocalStore.recordResult(app, srv, startKey, true, qr.latencyMs, qr.downloadMbps,
                            exitIp, cc, "", now)
                        LocalStore.saveOperatorScore(app, startKey, srv, cc, sc.total, sc.quality, sc.speed,
                            sc.stability, sc.latencyMs, sc.downloadMbps, exitIp, ok = true, now = now)
                        recordSourceResult(app, originById[srv.id].orEmpty(), true)
                        ServerMemory.recordSuccess(app, srv.id, qr.latencyMs,
                            detail = "عبور واقعی HTTPS + IP خروجی ${sc.country}",
                            now = now, networkKey = startKey, speedMbps = qr.downloadMbps, p90Ms = qr.latencyMs)
                        ContextualRanker.record(app, srv.id, true, qr.latencyMs, profile = startKey)
                        ContextualRanker.recordClass(app, srv.protocol, ActivePool.portClassOf(srv.port), true, startKey)
                    } catch (_: Exception) {}
                    batchPassed++
                    passedTotal++
                    refreshFromStore(app)
                    progress.value = OperatorScanProgress(batches, testedTotal, passedTotal,
                        LocalStore.queueCount(app), "سرور جدید ${cc} تأیید و در جایگاه‌ها نمایش داده شد")
                    // Both slots filled: stop burning sequential quality tests on
                    // remaining passers; challengers come from later screening cycles.
                    if (allFull()) break
                }
                emptyBatches = if (resultsUsable == 0) emptyBatches + 1 else 0
                if (emptyBatches >= 2) break
                progress.value = OperatorScanProgress(batches, testedTotal, passedTotal,
                    LocalStore.queueCount(app), if (batchPassed > 0) "$batchPassed سرور جدید در این دسته تأیید شد" else "دستهٔ ${batches} کامل شد؛ ادامهٔ اسکن…")
            }
        } catch (_: Throwable) {
        } finally {
            refreshFromStore(app)
            val msg = if (passedTotal > 0) "$passedTotal سرور جدید تأیید شد" else if (testedTotal > 0) "سرور جدیدی تأیید نشد" else "کاندید تازه‌ای برای آزمایش نبود"
            progress.value = progress.value.copy(tested = testedTotal, passed = passedTotal,
                queued = LocalStore.queueCount(app), message = msg)
        }
        return testedTotal
    }
}
