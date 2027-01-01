package app.kalan

import android.content.Context
import android.net.Network
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.Callable
import java.util.concurrent.Executors

/** One place that feeds server candidates into the pipeline (bundled list or user subscription). */
data class SourceDef(
    val id: String,
    val name: String,
    val url: String,
    val kind: String,
    val priority: Int,
    val intervalMinutes: Int = 60,
    val format: String = "auto"
)

data class SourceHealth(
    val lastTry: Long = 0L,
    val lastOk: Long = 0L,
    val failStreak: Int = 0,
    val lastCount: Int = 0,
    val lastMirror: Int = 0,
    val lastError: String = ""
)

data class SourceResult(
    val def: SourceDef,
    val links: List<String>,
    val error: String = "",
    val mirror: Int = 0,
    val notModified: Boolean = false
)

/**
 * Source registry with per-source health, mirror fallback and backoff.
 *
 * Every source is fetched through the same path: the ORIGINAL url always first and alone,
 * then jsDelivr/Fastly/Gcore/TestingCF CDN twins for raw GitHub files, and the anonymous
 * URL proxies strictly last as a final fallback — a first-response-wins race must never
 * let a proxy answer while the canonical source is reachable. A source that keeps failing
 * is temporarily skipped instead of slowing every refresh, and recovers on its own when
 * the backoff ends.
 */
object SourceRegistry {
    private const val PREFS = "kalan_sources"
    // Multiple independent CDN families: if raw GitHub + jsDelivr are filtered on an Iranian
    // carrier, the next batch of mirrors is still tried. Full URL proxies are last-resort twins.
    private const val MIRROR_HOSTS =
        "cdn.jsdelivr.net,fastly.jsdelivr.net,testingcf.jsdelivr.net,gcore.jsdelivr.net,cdn.jsdmirror.com"
    private const val URL_PROXIES =
        "https://ghproxy.net/,https://gh-proxy.com/,https://ghfast.top/,https://github.moeyy.xyz/,https://mirror.ghproxy.com/"
    /** Up to 6 mirrors race per source in each round; later rounds cover the remaining mirrors. */
    const val SOURCE_WORKERS = 6
    private const val MAX_MIRROR_ROUNDS = 3
    private val RAW_RE = Regex("^https://raw\\.githubusercontent\\.com/([^/]+)/([^/]+)/(?:refs/heads/)?([^/]+)/(.+)$")
    private val GH_RAW_RE = Regex("^https://github\\.com/([^/]+)/([^/]+)/raw/(?:refs/heads/)?([^/]+)/(.+)$")

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun idOf(url: String): String = "s_" + Integer.toHexString(url.hashCode())

    fun builtin(ctx: Context): List<SourceDef> = try {
        val arr = JSONArray(ctx.assets.open("repos.json").bufferedReader().readText())
        (0 until arr.length()).mapNotNull { i ->
            val o = arr.optJSONObject(i) ?: return@mapNotNull null
            val url = o.optString("url").trim()
            if (!url.startsWith("https://")) return@mapNotNull null
            SourceDef(
                id = idOf(url),
                name = o.optString("name").ifBlank { url.substringAfter("githubusercontent.com/", url.take(40)) },
                url = url,
                kind = "public",
                priority = o.optInt("priority", 1),
                intervalMinutes = o.optInt("interval_minutes", 60),
                format = o.optString("format").ifBlank { "auto" }
            )
        }
    } catch (_: Exception) { emptyList() }

    /** Bundled public lists plus the user's own subscriptions, fetched and ranked by one pipeline. */
    fun all(ctx: Context): List<SourceDef> {
        val out = builtin(ctx).toMutableList()
        try {
            var n = 0
            for (sub in Subscriptions.load(ctx)) {
                n++
                if (out.any { it.url == sub.url }) continue
                out.add(SourceDef(idOf(sub.url), "اشتراک کاربر $n", sub.url, "subscription", 2))
            }
        } catch (_: Exception) {}
        return out
    }

    /** Original URL plus CDN mirrors for raw GitHub files. */
    fun mirrorUrls(url: String): List<String> {
        if (!url.startsWith("https://")) return emptyList()
        val out = ArrayList<String>()
        out.add(url)
        val m = RAW_RE.find(url) ?: GH_RAW_RE.find(url)
        if (m != null) {
            val user = m.groupValues[1]
            val repo = m.groupValues[2]
            val branch = m.groupValues[3]
            val path = m.groupValues[4]
            for (host in MIRROR_HOSTS.split(',')) {
                out.add("https://$host/gh/$user/$repo@$branch/$path")
            }
            out.add("https://raw.gitmirror.com/$user/$repo/$branch/$path")
            for (prefix in URL_PROXIES.split(',')) {
                out.add(prefix + url)
            }
        }
        return out.distinct()
    }

    fun health(ctx: Context, id: String): SourceHealth = try {
        val raw = prefs(ctx).getString("h_$id", null)
        if (raw.isNullOrBlank()) SourceHealth()
        else {
            val o = JSONObject(raw)
            SourceHealth(
                lastTry = o.optLong("t", 0L),
                lastOk = o.optLong("ok", 0L),
                failStreak = o.optInt("f", 0),
                lastCount = o.optInt("n", 0),
                lastMirror = o.optInt("m", 0),
                lastError = o.optString("e", "")
            )
        }
    } catch (_: Exception) { SourceHealth() }

    private fun saveHealth(ctx: Context, id: String, h: SourceHealth) {
        try {
            val o = JSONObject()
                .put("t", h.lastTry).put("ok", h.lastOk).put("f", h.failStreak)
                .put("n", h.lastCount).put("m", h.lastMirror).put("e", h.lastError.take(120))
            prefs(ctx).edit().putString("h_$id", o.toString()).apply()
        } catch (_: Exception) {}
    }

    private fun backoffMs(failStreak: Int): Long =
        (5L * 60_000L * failStreak.coerceIn(1, 12)).coerceAtMost(60L * 60_000L)

    fun isBackedOff(ctx: Context, def: SourceDef, now: Long = System.currentTimeMillis()): Boolean {
        val h = health(ctx, def.id)
        return h.failStreak >= 1 && h.lastTry > 0L && now - h.lastTry < backoffMs(h.failStreak)
    }

    fun fetch(ctx: Context, def: SourceDef, net: Network?, maxLinks: Int, force: Boolean = false): SourceResult {
        val now = System.currentTimeMillis()
        val h = health(ctx, def.id)
        if (!force && isBackedOff(ctx, def, now)) {
            return SourceResult(def, emptyList(), "backoff", h.lastMirror)
        }
        // Upstream-synchronised polling: skip sources whose upstream repo is not due for a new
        // publish yet, and use ETag / Last-Modified so unchanged repos answer 304 for ~0 data.
        if (!force && !SourceSync.due(ctx, def, now)) {
            return SourceResult(def, emptyList(), "synced_wait", h.lastMirror)
        }
        val sync = try {
            SourceSync.fetch(ctx, def, net, maxLinks, force)
        } catch (_: Exception) { SourceSync.FetchResult() }
        if (sync.links.isNotEmpty()) {
            saveHealth(ctx, def.id, SourceHealth(
                lastTry = now, lastOk = now, failStreak = 0,
                lastCount = sync.links.size, lastMirror = sync.mirror, lastError = ""
            ))
            return SourceResult(def, sync.links, "", sync.mirror, sync.notModified)
        }
        val mirrors = mirrorUrls(def.url)
        if (mirrors.isEmpty()) {
            saveHealth(ctx, def.id, h.copy(lastTry = now, failStreak = (h.failStreak + 1).coerceAtMost(20), lastError = "invalid_url"))
            return SourceResult(def, emptyList(), "invalid_url")
        }
        val preferred = h.lastMirror.coerceIn(0, mirrors.lastIndex)
        fun attempt(idx: Int): Pair<Int, List<String>>? {
            val links = try {
                Pools.fetch(mirrors[idx], net, connectTimeoutMs = 2_500, readTimeoutMs = 9_000, maxLinks = maxLinks)
            } catch (_: Exception) { emptyList() }
            return if (links.isEmpty()) null else idx to links
        }
        fun succeed(idx: Int, links: List<String>): SourceResult {
            saveHealth(ctx, def.id, SourceHealth(
                lastTry = now, lastOk = now, failStreak = 0,
                lastCount = links.size, lastMirror = idx, lastError = ""
            ))
            return SourceResult(def, links, "", idx)
        }
        fun isProxy(idx: Int): Boolean = URL_PROXIES.split(',').any { mirrors[idx].startsWith(it) }
        // (a) The ORIGINAL url is always tried first and alone, so a first-response-wins
        // race can never let an anonymous proxy answer while the canonical source works.
        attempt(0)?.let { (idx, links) -> return succeed(idx, links) }
        // (b) Fallbacks only after the original failed: each mirror URL is tried once,
        // CDN twins are raced in rounds and the URL proxies are strictly last so they
        // can never shadow the original or the CDN family.
        val rest = mirrors.indices.filter { it != 0 }
        val fallbackOrder = (listOf(preferred) + rest).distinct()
        val twins = fallbackOrder.filter { it != 0 && !isProxy(it) }
        val proxies = fallbackOrder.filter { isProxy(it) }
        // Up to 6 mirrors race per round; the total number of attempted mirrors stays
        // capped exactly as before (SOURCE_WORKERS * MAX_MIRROR_ROUNDS).
        for (indices in (twins + proxies).take(SOURCE_WORKERS * MAX_MIRROR_ROUNDS).chunked(SOURCE_WORKERS)) {
            val pool = Executors.newFixedThreadPool(indices.size) { r ->
                Thread(r, "kalan-source-worker").apply { isDaemon = true }
            }
            try {
                val tasks: List<Callable<Pair<Int, List<String>>>> = indices.map { idx ->
                    Callable { attempt(idx) ?: throw IllegalStateException("empty mirror") }
                }
                val (idx, links) = pool.invokeAny(tasks)
                return succeed(idx, links)
            } catch (_: Exception) {
                // Every mirror of this round failed; try the next mirror family.
            } finally {
                pool.shutdownNow()
            }
        }
        saveHealth(ctx, def.id, h.copy(
            lastTry = now,
            failStreak = (h.failStreak + 1).coerceAtMost(20),
            lastMirror = (preferred + 1) % mirrors.size,
            lastError = "no_response"
        ))
        return SourceResult(def, emptyList(), "no_response", h.lastMirror)
    }

    fun healthyCount(ctx: Context, defs: List<SourceDef> = all(ctx)): Int =
        defs.count { health(ctx, it.id).lastOk > 0L }
}
