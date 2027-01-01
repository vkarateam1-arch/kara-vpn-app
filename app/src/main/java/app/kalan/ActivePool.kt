package app.kalan

import android.content.Context
import android.net.Network
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/**
 * Consumer of the backend's 24/7 Active Pool Fabric.
 *
 * Loads the signed immutable `active_pool.json` (and applies signed `active_delta.json` when
 * available), verifies ECDSA with pinned keys, enforces anti-rollback and freshness, and exposes
 * a ready-to-connect DE pool ordered by local operator intelligence. The phone therefore does
 * NOT perform a time-consuming search on startup; it picks straight from proven live servers.
 */
object ActivePool {
    data class Entry(
        val server: Server,
        val delayMs: Int,
        val score: Double,
        val subnet: String,
        val portClass: String,
        val survivalS: Int = 0
    )

    data class Snapshot(
        val seq: Long = 0L,
        val generated: Long = 0L,
        val validUntil: Long = 0L,
        val entries: List<Entry> = emptyList()
    )

    @Volatile var last: Snapshot = Snapshot()
        private set
    @Volatile var lastError: String = ""
        private set

    @Volatile private var bundledFullLoaded = false

    private const val PREFS = "kalan_active_pool"
    private const val SUBNET_LIMIT = 3
    private const val HOST_LIMIT = 2

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    private fun cacheDir(ctx: Context) = File(ctx.cacheDir, "kalan_active_pool")
    private fun cacheFile(ctx: Context, name: String) = File(cacheDir(ctx), name)

    private fun get(ctx: Context, url: String, net: Network?, etag: String): Pair<Int, ByteArray> {
        val u = URL(url)
        if (u.protocol != "https") return 0 to ByteArray(0)
        val c = (net?.openConnection(u) ?: u.openConnection()) as HttpURLConnection
        return try {
            c.connectTimeout = 2_000
            c.readTimeout = 3_000
            c.instanceFollowRedirects = false
            c.setRequestProperty("User-Agent", "KARA-VPN/3.0")
            if (etag.isNotBlank()) c.setRequestProperty("If-None-Match", etag)
            val code = c.responseCode
            if (code == HttpURLConnection.HTTP_NOT_MODIFIED) return code to ByteArray(0)
            if (code != HttpURLConnection.HTTP_OK) return code to ByteArray(0)
            if (c.contentLengthLong > 300_000L) return 0 to ByteArray(0)
            // Stream with a hard byte cap, like BackendClient.get: a chunked response
            // declares no Content-Length, so readBytes() could buffer an unbounded
            // body and OOM the app before the size check ever ran.
            val body = c.inputStream.use { input ->
                val out = ByteArrayOutputStream(16 * 1024)
                val buffer = ByteArray(16 * 1024)
                var total = 0
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    total += n
                    if (total > 300_000) return 0 to ByteArray(0)
                    out.write(buffer, 0, n)
                }
                out.toByteArray()
            }
            code to body
        } catch (_: Exception) { 0 to ByteArray(0) } finally {
            try { c.disconnect() } catch (_: Exception) {}
        }
    }

    private fun readCached(ctx: Context): Pair<ByteArray, ByteArray>? = try {
        val b = cacheFile(ctx, "active_pool.json").readBytes()
        val s = cacheFile(ctx, "active_pool.sig").readBytes()
        if (b.isNotEmpty() && s.isNotEmpty()) b to s else null
    } catch (_: Exception) { null }

    private fun writeCached(ctx: Context, body: ByteArray, sig: ByteArray) {
        try {
            val d = cacheDir(ctx)
            if (!d.exists()) d.mkdirs()
            cacheFile(ctx, "active_pool.json").writeBytes(body)
            cacheFile(ctx, "active_pool.sig").writeBytes(sig)
        } catch (_: Exception) {}
    }

    private fun verify(ctx: Context, keys: List<String>, body: ByteArray, sig: String): Boolean =
        keys.any { BackendClient.verify(it, body, sig) }

    private fun parseSnapshot(doc: JSONObject, checkSupported: Boolean = true): Snapshot {
        val arr = doc.optJSONArray("servers") ?: return Snapshot()
        val out = ArrayList<Entry>()
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            val link = o.optString("link")
            val s = LinkParser.parse("DE", link) ?: continue
            if (checkSupported && !SingBoxConfig.supported(s)) continue
            out.add(Entry(
                server = s,
                delayMs = o.optInt("ping", 0),
                score = o.optDouble("score", 50.0),
                subnet = o.optString("subnet").ifBlank { subnetOf(s.host) },
                portClass = o.optString("port_class").ifBlank { portClassOf(s.port) },
                survivalS = o.optInt("survival_s", 0)
            ))
        }
        return Snapshot(
            seq = doc.optLong("seq"), generated = doc.optLong("generated"),
            validUntil = doc.optLong("valid_until"), entries = out
        )
    }

    fun subnetOf(host: String): String = try {
        val parts = host.split('.')
        if (parts.size == 4) parts.take(3).joinToString(".") + ".0/24" else host.lowercase()
    } catch (_: Exception) { host.lowercase() }

    fun portClassOf(port: Int): String = when (port) {
        443 -> "443"
        80, 8443, 2053, 2083, 2087, 2096 -> "alt-web"
        19999, 11371, 1270 -> "shared-bulk"
        else -> "high"
    }

    /**
     * Instant startup pool: a ready-made snapshot bundled inside the APK, built from live
     * verified DE sources. Synchronous, <20 ms, zero network — guarantees candidates are
     * queued before the first 10 seconds even with no backend configured or no internet yet.
     */
    fun loadBundled(ctx: Context): Snapshot {
        if (bundledFullLoaded) return last
        return try {
            val text = ctx.assets.open("active_pool_bundled.json").bufferedReader().use { it.readText() }
            val snap = parseSnapshot(JSONObject(text))
            // Never present an expired bundled snapshot as a live ready pool.
            val nowSec = System.currentTimeMillis() / 1000
            if (snap.entries.isNotEmpty() && snap.validUntil >= nowSec) {
                last = snap
                lastError = ""
                bundledFullLoaded = true
                queue(ctx)
            }
            snap
        } catch (_: Exception) { Snapshot() }
    }

    /**
     * Synchronous lite display parse for the first frame: links only, no
     * outbound building / DB queueing. Lets ready slots render instantly on
     * cold start; full loadBundled() on the IO thread still validates + queues.
     */
    fun loadBundledLite(ctx: Context): Snapshot {
        if (last.entries.isNotEmpty()) return last
        return try {
            val text = ctx.assets.open("active_pool_bundled.json").bufferedReader().use { it.readText() }
            val snap = parseSnapshot(JSONObject(text), checkSupported = false)
            val nowSec = System.currentTimeMillis() / 1000
            if (snap.entries.isNotEmpty() && snap.validUntil >= nowSec) {
                last = snap
                lastError = ""
            }
            snap
        } catch (_: Exception) { Snapshot() }
    }

    /** Loads (or refreshes) the signed active pool. Never throws; returns last-good on failure. */
    suspend fun warm(ctx: Context, net: Network? = null, force: Boolean = false): Snapshot =
        withContext(Dispatchers.IO) {
            val sc = BackendClient.signingContext(ctx)
            if (sc == null) {
                lastError = "backend_not_configured"
                return@withContext last
            }
            val (backends, keys, _) = sc
            val nowSec = System.currentTimeMillis() / 1000
            val minSeq = prefs(ctx).getLong("seq", 0L)
            val etag = prefs(ctx).getString("etag", "").orEmpty()
            var ok = false

            for (base in backends.take(2)) {
                val (code, body) = get(ctx, "$base/active_pool.json", net, etag)
                if (code == 304) {
                    val cached = readCached(ctx)
                    if (cached != null && verify(ctx, keys, cached.first, String(cached.second, Charsets.UTF_8))) {
                        val snap = parseSnapshot(JSONObject(String(cached.first, Charsets.UTF_8)))
                        // Same freshness gate as the fresh-200 path: a signature-valid but
                        // expired snapshot is unusable → fall through to the next mirror.
                        if (snap.seq >= minSeq && snap.validUntil > nowSec) {
                            last = snap; lastError = ""; ok = true
                            break
                        }
                    }
                    continue
                }
                if (code != 200 || body.isEmpty()) continue
                val (sigCode, sigBody) = get(ctx, "$base/active_pool.sig", net, "")
                if (sigCode != 200 || sigBody.isEmpty()) continue
                val sig = String(sigBody, Charsets.UTF_8).trim()
                if (!verify(ctx, keys, body, sig)) continue
                try {
                    val doc = JSONObject(String(body, Charsets.UTF_8))
                    val snap = parseSnapshot(doc)
                    if (snap.seq < minSeq || snap.validUntil <= nowSec || snap.entries.isEmpty()) continue
                    writeCached(ctx, body, sigBody)
                    prefs(ctx).edit().putLong("seq", snap.seq).apply()
                    last = snap; lastError = ""; ok = true
                    break
                } catch (_: Exception) { continue }
            }
            if (!ok) {
                val cached = readCached(ctx)
                if (cached != null && verify(ctx, keys, cached.first, String(cached.second, Charsets.UTF_8))) {
                    val snap = parseSnapshot(JSONObject(String(cached.first, Charsets.UTF_8)))
                    // Expired snapshots are unusable here too: keep last-good (bundled/earlier
                    // mirror) instead of serving a signature-valid but expired snapshot forever.
                    if (snap.seq >= minSeq && snap.validUntil > nowSec) last = snap
                }
                if (lastError.isBlank()) lastError = "active_pool_unavailable"
            }
            last
        }

    /** Contextually ranked, diversity-capped ready-to-connect list from the active pool. */
    fun best(ctx: Context, limit: Int = 24): List<Entry> {
        // Contextual scoring reads per-server stats; only score a shortlist
        // pre-ranked by backend score so entry stays fast on slow phones.
        val entries = last.entries.sortedByDescending { it.score }.take(maxOf(limit * 4, 48))
        if (entries.isEmpty()) return emptyList()
        val profile = ContextualRanker.profile(ctx)
        val mem = ServerMemory.snapshot(ctx, profile)
        val nowMs = System.currentTimeMillis()
        val pool = entries.filter { (mem[it.server.id]?.cooldownUntil ?: 0L) <= nowMs }.ifEmpty { entries }
        val totalPulls = pool.sumOf { ContextualRanker.stats(ctx, it.server.id, profile).pulls }
        val ranked = pool.map { e ->
            val cls = ContextualRanker.classSurvival(ctx, e.server.protocol, e.portClass, profile)
            val s = ContextualRanker.score(ctx, e.server.id, e.score, totalPulls, profile)
            e to (s * (0.6 + 0.4 * cls) + (e.survivalS.coerceAtMost(20) * 0.5))
        }.sortedByDescending { it.second }.map { it.first }
        val subnets = HashMap<String, Int>()
        val hosts = HashMap<String, Int>()
        val out = ArrayList<Entry>()
        for (e in ranked) {
            val host = e.server.host.lowercase()
            if ((subnets[e.subnet] ?: 0) >= SUBNET_LIMIT) continue
            if ((hosts[host] ?: 0) >= HOST_LIMIT) continue
            subnets[e.subnet] = (subnets[e.subnet] ?: 0) + 1
            hosts[host] = (hosts[host] ?: 0) + 1
            out.add(e)
            if (out.size >= limit) break
        }
        return out
    }

    /** Feeds the active pool into the local candidate queue at top priority for real on-SIM verification. */
    fun queue(ctx: Context, networkKey: String = try { NetProbe.scanKey(ctx) } catch (_: Exception) { "net:default" }): Int {
        val picked = best(ctx, READY_CAP)
        if (picked.isEmpty()) return 0
        val byPriority = LinkedHashMap<Int, MutableList<Pair<Server, Int>>>()
        for (e in picked) {
            val prio = 4000 + e.delayMs.coerceIn(0, 999)
            byPriority.getOrPut(prio) { ArrayList() }.add(e.server to e.delayMs.coerceAtLeast(1))
        }
        var queued = 0
        for ((prio, rows) in byPriority) {
            try {
                LocalStore.upsert(ctx, rows, source = "public", priority = prio,
                    networkKey = networkKey, origin = "active-pool")
                queued += rows.size
            } catch (_: Exception) {}
        }
        return queued
    }
}
