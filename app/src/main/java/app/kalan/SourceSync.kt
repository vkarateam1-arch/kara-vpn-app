package app.kalan

import android.content.Context
import android.net.Network
import java.io.File
import java.security.MessageDigest

/**
 * Upstream-synchronised source polling.
 *
 * Each built-in source declares the cadence at which its upstream repository publishes a new
 * list (RadarHub 6h, 0xRadikal 15m, Au1rxx 1h). We poll right after that cadence with a small
 * deterministic jitter, send conditional HTTP headers (ETag / Last-Modified) so an unchanged
 * upstream answers 304 and costs almost no data, and keep a last-good disk copy for 304 replies.
 *
 * This makes our candidate pool move in lockstep with the upstream repos without hammering them.
 */
object SourceSync {
    private const val PREFS = "kalan_source_sync"
    private const val CACHE_DIR = "kalan_source_sync"

    data class State(
        val etag: String = "",
        val lastModified: String = "",
        val lastChecked: Long = 0L,
        val lastChanged: Long = 0L,
        val lastCount: Int = 0,
        val hash: String = "",
        val lastMirror: Int = 0
    )

    data class FetchResult(
        val links: List<String> = emptyList(),
        val notModified: Boolean = false,
        val changed: Boolean = false,
        val mirror: Int = 0,
        val status: Int = 0,
        val error: String = ""
    )

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    private fun cacheDir(ctx: Context) = File(ctx.cacheDir, CACHE_DIR)
    private fun cacheFile(ctx: Context, id: String) = File(cacheDir(ctx), "s_$id.txt")

    private fun deterministicJitter(id: String): Long = ((id.hashCode().toLong() and 0xffffL) % 61L) * 1_000L

    fun state(ctx: Context, id: String): State = try {
        val raw = prefs(ctx).getString("st_$id", null)
        if (raw.isNullOrBlank()) State()
        else {
            val o = org.json.JSONObject(raw)
            State(
                etag = o.optString("e"), lastModified = o.optString("lm"),
                lastChecked = o.optLong("c"), lastChanged = o.optLong("ch"),
                lastCount = o.optInt("n"), hash = o.optString("h"), lastMirror = o.optInt("m")
            )
        }
    } catch (_: Exception) { State() }

    private fun save(ctx: Context, id: String, s: State) {
        try {
            val o = org.json.JSONObject()
                .put("e", s.etag).put("lm", s.lastModified)
                .put("c", s.lastChecked).put("ch", s.lastChanged)
                .put("n", s.lastCount).put("h", s.hash).put("m", s.lastMirror)
            prefs(ctx).edit().putString("st_$id", o.toString()).apply()
        } catch (_: Exception) {}
    }

    private fun readCache(ctx: Context, id: String): List<String> = try {
        cacheFile(ctx, id).readLines().map { it.trim() }.filter { it.isNotEmpty() }
    } catch (_: Exception) { emptyList() }

    private fun writeCache(ctx: Context, id: String, links: List<String>) {
        try {
            val dir = cacheDir(ctx)
            if (!dir.exists()) dir.mkdirs()
            cacheFile(ctx, id).writeText(links.joinToString("\n"))
        } catch (_: Exception) {}
    }

    fun nextPollAt(ctx: Context, def: SourceDef): Long {
        val s = state(ctx, def.id)
        val cadenceMs = def.intervalMinutes.coerceIn(1, 1440) * 60_000L
        return if (s.lastChecked <= 0L) 0L else s.lastChecked + cadenceMs + deterministicJitter(def.id)
    }

    fun due(ctx: Context, def: SourceDef, now: Long = System.currentTimeMillis(), force: Boolean = false): Boolean =
        force || now >= nextPollAt(ctx, def)

    private fun header(h: Map<String, List<String>>, name: String): String =
        h.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.value?.firstOrNull().orEmpty()

    private fun hashOf(links: List<String>): String = try {
        val md = MessageDigest.getInstance("SHA-256")
        for (l in links) md.update(l.toByteArray(Charsets.UTF_8))
        md.digest().take(12).joinToString("") { "%02x".format(it.toInt() and 0xff) }
    } catch (_: Exception) { "" }

    /**
     * Polls one source via its last-working mirror first, with ETag / Last-Modified validation.
     * On 304 the cached links are returned unchanged; on 200 the cache and validators are updated.
     */
    fun fetch(
        ctx: Context, def: SourceDef, net: Network?, maxLinks: Int, force: Boolean = false
    ): FetchResult {
        val mirrors = SourceRegistry.mirrorUrls(def.url)
        if (mirrors.isEmpty()) return FetchResult(error = "invalid_url")
        val s0 = state(ctx, def.id)
        // The ORIGINAL url (mirrorUrls index 0) always goes first: a sticky lastMirror that
        // happened to be an anonymous URL proxy must never be preferred while the canonical
        // source is reachable (same contract SourceRegistry documents). The last-working
        // mirror is only the second choice, then the rest — deduplicated.
        val preferred = s0.lastMirror.coerceIn(0, mirrors.lastIndex)
        val ordered = (listOf(0) + listOf(preferred).filter { it != 0 } +
            mirrors.indices.filter { it != 0 && it != preferred })
            .take(SourceRegistry.SOURCE_WORKERS * 2)
        var lastStatus = 0
        for (idx in ordered) {
            val s = state(ctx, def.id)
            val conditional = idx == s.lastMirror
            val headers = HashMap<String, String>()
            if (conditional) {
                if (s.etag.isNotBlank()) headers["If-None-Match"] = s.etag
                if (s.lastModified.isNotBlank()) headers["If-Modified-Since"] = s.lastModified
            }
            var code = 0
            var respHeaders: Map<String, List<String>> = emptyMap()
            val links = try {
                Pools.fetch(mirrors[idx], net, 2_500, 9_000, maxLinks, headers) { c, h ->
                    code = c
                    respHeaders = h
                }
            } catch (_: Exception) { emptyList() }
            lastStatus = code
            if (code == 304) {
                val cached = readCache(ctx, def.id)
                if (cached.isNotEmpty()) {
                    save(ctx, def.id, s.copy(lastChecked = System.currentTimeMillis(), lastCount = cached.size, lastMirror = idx))
                    return FetchResult(cached, notModified = true, changed = false, mirror = idx, status = 304)
                }
                // 304 without a local copy: retry this mirror unconditionally.
                continue
            }
            if (links.isNotEmpty()) {
                val now = System.currentTimeMillis()
                val hash = hashOf(links)
                val changed = hash != s.hash
                writeCache(ctx, def.id, links)
                save(ctx, def.id, State(
                    etag = header(respHeaders, "ETag"),
                    lastModified = header(respHeaders, "Last-Modified"),
                    lastChecked = now,
                    lastChanged = if (changed) now else s.lastChanged,
                    lastCount = links.size,
                    hash = hash,
                    lastMirror = idx
                ))
                return FetchResult(links, notModified = false, changed = changed, mirror = idx, status = 200)
            }
        }
        return FetchResult(status = lastStatus, error = if (lastStatus == 304) "empty_cache" else "no_response")
    }

    /** Compact upstream-sync status for Diagnostics, showing cadence + last change. */
    fun summaryFa(ctx: Context, defs: List<SourceDef>): String {
        val now = System.currentTimeMillis()
        return defs.joinToString(" · ") { d ->
            val s = state(ctx, d.id)
            val min = d.intervalMinutes
            val waitMin = ((nextPollAt(ctx, d) - now) / 60_000L).coerceAtLeast(0L)
            val count = if (s.lastCount > 0) "${s.lastCount} لینک" else "هنوز نشده"
            "${d.name} (هر ${min}d، بعدی ${waitMin}d، $count)"
        }
    }
}
