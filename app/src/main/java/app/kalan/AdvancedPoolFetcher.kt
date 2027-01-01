package app.kalan

import android.content.Context
import android.net.Network
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicBoolean

/** What one discovery cycle did; shown in the UI and diagnostics so the pipeline is never a black box. */
data class DiscoveryReport(
    val round: Int = 0,
    val sourcesOk: Int = 0,
    val sourcesTotal: Int = 0,
    val fetchedLinks: Int = 0,
    val parsed: Int = 0,
    val probeBudget: Int = 0,
    val reachable: Int = 0,
    val tcpFailed: Int = 0,
    val queued: Int = 0,
    val fromCache: Boolean = false,
    val notModified: Int = 0
) {
    fun summaryFa(): String {
        if (sourcesTotal <= 0) return ""
        val base = "چرخه $round · منابع پاسخگو $sourcesOk/$sourcesTotal · $queued کاندید از $parsed کانفیگ" +
            " · تست TCP موفق $reachable / ناموفق $tcpFailed"
        val sync = if (notModified > 0) " · $notModified منبع بدون تغییر (304)" else ""
        return (if (fromCache) "$base · از حافظه موقت" else base) + sync
    }
}

/**
 * One discovery pipeline for the whole app:
 *
 *   sources -> parallel fetch with mirrors/backoff -> parse + protocol support filter
 *   -> deterministic rotation over the WHOLE list -> phone-side TCP/TLS probe
 *   -> SQLite candidate queue (including UDP protocols) -> real sing-box tester ranks the rest.
 *
 * Every refresh uses a new seeded shuffle so different slices of large public lists are examined
 * instead of the same first N lines. Hysteria2/TUIC are kept and handed to the real local tester
 * because TCP ping cannot measure them. Real results and cooldowns finally decide the pool.
 */
object AdvancedPoolFetcher {
    private const val PER_SOURCE_LINKS = 10_000
    // Keep a larger fallback queue: TCP-reachable candidates are proven/denied by the real
    // sing-box tester, not discarded by a short prefilter.
    private const val PROBE_BUDGET = 480
    private const val MAX_UDP_CANDIDATES = 48
    private const val PING_TIMEOUT_MS = 3_000
    private const val MAX_PING_MS = 5_000
    private const val MAX_RESULTS = 360
    // All three curated DE sources are polled in parallel; each internally races up to 6 mirrors
    // in a round, with ETag / Last-Modified validation synced to each upstream publish cadence.
    private const val FETCH_CONCURRENCY = 8
    private const val PROBE_CONCURRENCY = 24
    // Connected-state light discovery: never saturate the carrier NAT / DPI while a tunnel is up.
    private const val PROBE_CONCURRENCY_LIGHT = 12
    private const val PROBE_BUDGET_LIGHT = 120
    private const val MAX_RESULTS_LIGHT = 120

    @Volatile var lastReport: DiscoveryReport = DiscoveryReport()
        private set

    /** One discovery cycle at a time even when app startup, WorkManager and scanner all ask. */
    private val discoveryLock = Mutex()

    /** Manual refresh grants a short window in which source backoff is bypassed for every fetch. */
    @Volatile private var forceSourcesUntil = 0L

    fun forceSourcesFor(ms: Long = 30_000L) {
        forceSourcesUntil = System.currentTimeMillis() + ms.coerceIn(1_000L, 300_000L)
    }

    private fun usesTcpProbe(s: Server): Boolean =
        s.protocol != "Hysteria2" && s.protocol != "TUIC" && s.protocol != "WireGuard"

    suspend fun fetchAndFilter(
        ctx: Context, net: Network?, forceSources: Boolean = false, light: Boolean = false
    ): List<Pair<Server, Int>> =
        discoveryLock.withLock {
        withContext(Dispatchers.IO) {
        val round = ((LocalStore.getMeta(ctx, "discovery_round", "0").toIntOrNull() ?: 0) + 1) % 1_000_000
        try { LocalStore.setMeta(ctx, "discovery_round", round.toString()) } catch (_: Exception) {}

        val probeBudget = if (light) PROBE_BUDGET_LIGHT else PROBE_BUDGET
        val udpBudget = if (light) 0 else MAX_UDP_CANDIDATES
        val probeConcurrency = if (light) PROBE_CONCURRENCY_LIGHT else PROBE_CONCURRENCY
        val maxResults = if (light) MAX_RESULTS_LIGHT else MAX_RESULTS
        val defs = SourceRegistry.all(ctx)
        if (defs.isEmpty()) {
            lastReport = DiscoveryReport(round = round)
            return@withContext emptyList()
        }

        // Stage 1: 8 source-discovery workers poll due sources in parallel (each source races
        // up to 6 mirrors per round, with ETag/Last-Modified sync and health-based backoff).
        // Manual refresh bypasses backoff for all sources.
        val forced = forceSources || System.currentTimeMillis() < forceSourcesUntil
        val fetchSem = Semaphore(FETCH_CONCURRENCY)
        val results: List<SourceResult> = coroutineScope {
            defs.map { def ->
                async {
                    fetchSem.withPermit {
                        withContext(Dispatchers.IO) {
                            SourceRegistry.fetch(ctx, def, net, PER_SOURCE_LINKS, force = forced)
                        }
                    }
                }
            }.awaitAll()
        }
        val working = results.filter { it.links.isNotEmpty() }
        val fetchedLinks = working.sumOf { it.links.size }
        val notModified = results.count { it.notModified }

        // Stage 2: parse, validate against the bundled sing-box, dedupe by endpoint. Subscriptions win.
        val seenEndpoints = HashSet<String>()
        val defById = HashMap<String, SourceDef>()
        val rank = HashMap<String, Int>()
        val sourceLists = ArrayList<Pair<SourceDef, List<Server>>>()
        var parsedCount = 0
        for (result in working.sortedByDescending { it.def.priority }) {
            val list = ArrayList<Server>()
            val seenLinks = HashSet<String>()
            val sourceHint = result.def.name + " " + result.def.url
            for (raw in result.links) {
                if (!seenLinks.add(raw)) continue
                val s = LinkParser.parse("POOL", raw) ?: continue
                if (s.protocol == "WireGuard") continue
                if (!SingBoxConfig.supported(s)) continue
                val key = serverEndpointKey(s)
                if (!seenEndpoints.add(key)) continue
                rank[s.id] = CandidatePriority.score(s, sourceHint)
                list.add(s)
                defById[s.id] = result.def
            }
            if (list.isNotEmpty()) {
                parsedCount += list.size
                sourceLists.add(result.def to list)
            }
        }

        if (sourceLists.isEmpty()) {
            lastReport = DiscoveryReport(
                round = round, sourcesOk = working.size, sourcesTotal = defs.size,
                fetchedLinks = fetchedLinks, parsed = 0
            )
            return@withContext emptyList()
        }

        // Stage 3: seeded shuffle keeps rotation across cycles, then rank puts DE-labeled,
        // port-443, VLESS/Reality/TLS candidates at the front of every source's queue.
        val shuffledLists = sourceLists.map { (def, list) ->
            val seed = 0x5DEECE66DL xor (round.toLong() * 0x9E3779B9L) xor def.id.hashCode().toLong()
            def to list.shuffled(java.util.Random(seed)).sortedByDescending { rank[it.id] ?: 0 }
        }
        val tcpPicked = ArrayList<Server>()
        val udpPicked = ArrayList<Server>()
        var index = 0
        while (tcpPicked.size + udpPicked.size < probeBudget) {
            var any = false
            for ((_, list) in shuffledLists) {
                if (index >= list.size) continue
                any = true
                val s = list[index]
                if (usesTcpProbe(s)) {
                    tcpPicked.add(s)
                } else if (udpPicked.size < udpBudget) {
                    udpPicked.add(s)
                }
                if (tcpPicked.size + udpPicked.size >= probeBudget) break
            }
            if (!any) break
            index++
        }

        // Stage 4: TCP/TLS reachability from THIS phone's network. UDP protocols are kept for the real tester.
        val probeDetails = if (tcpPicked.isNotEmpty()) {
            NetProbe.probeDetails(tcpPicked.toList(), net, PING_TIMEOUT_MS, probeConcurrency)
        } else emptyMap()
        val accepted = ArrayList<Triple<Server, Int, SourceDef>>()
        var reachable = 0
        var tcpFailed = 0
        for (s in tcpPicked) {
            val d = probeDetails[s.id]
            val ms = d?.ms ?: -1
            if (ms in 1..MAX_PING_MS) {
                val def = defById[s.id] ?: continue
                accepted.add(Triple(s, ms, def))
                reachable++
            } else {
                tcpFailed++
            }
        }
        for (s in udpPicked) {
            val def = defById[s.id] ?: continue
            accepted.add(Triple(s, 0, def))
        }

        // Stage 5: persist the reachable batch in the local candidate queue (real-test history is preserved).
        val probeKey = NetProbe.scanKey(ctx)
        for ((group, rows) in accepted.groupBy { it.third to (100 + (rank[it.first.id] ?: 0)) }) {
            val def = group.first
            val priority = group.second
            try {
                LocalStore.upsert(
                    ctx,
                    rows.map { it.first to it.second },
                    source = "public",
                    priority = priority,
                    networkKey = probeKey,
                    origin = def.name
                )
            } catch (_: Exception) {}
        }
        try { LocalStore.prune(ctx, System.currentTimeMillis()) } catch (_: Exception) {}

        lastReport = DiscoveryReport(
            round = round,
            sourcesOk = working.size,
            sourcesTotal = defs.size,
            fetchedLinks = fetchedLinks,
            parsed = parsedCount,
            probeBudget = tcpPicked.size + udpPicked.size,
            reachable = reachable,
            tcpFailed = tcpFailed,
            queued = accepted.size,
            notModified = notModified
        )
        accepted.map { it.first to it.second }
            .sortedBy { if (it.second > 0) it.second else 1_500 }
            .take(maxResults)
        }
    }
}

/** Lightweight source discovery + TCP queueing that is safe even while the VPN tunnel is up. */
object PassiveDiscovery {
    private val busy = AtomicBoolean(false)

    suspend fun runOnce(ctx: Context, net: Network? = null): Int {
        if (!busy.compareAndSet(false, true)) return 0
        return try {
            AdvancedPoolFetcher.fetchAndFilter(
                ctx.applicationContext,
                net ?: PoolRepo.underlying(ctx.applicationContext),
                forceSources = false,
                light = true
            ).size
        } catch (_: Throwable) {
            0
        } finally {
            busy.set(false)
        }
    }
}
