package app.kalan

import android.content.Context

/**
 * Built-in snapshot of German-exit candidates that were exercised with real sing-box HTTPS
 * probes when this source package was assembled. They are queued before any public feed so a
 * blocked GitHub/CDN on an Iranian carrier can never leave the scanner with an empty queue.
 *
 * A bundled link is NOT trusted as verified: it only receives a very high test priority. The
 * phone still has to pass the same real HTTPS + distinct exit IP + DE country gate before it can
 * appear in one of the two logical slots, and failed seeds are cooled down like any other candidate.
 */
object BundledSeeds {
    private const val ASSET = "seeds_de.txt"
    private const val PRIORITY_BASE = 5000

    @Volatile private var cached: List<String>? = null

    fun links(ctx: Context): List<String> {
        cached?.let { return it }
        val list = try {
            ctx.assets.open(ASSET).bufferedReader().use { r ->
                r.readLines().map { it.trim() }
                    .filter { it.isNotEmpty() && !it.startsWith("#") && it.length <= 16_384 }
            }
        } catch (_: Exception) { emptyList() }
        cached = list
        return list
    }

    /** Upserts valid bundled seeds into the candidate queue with top priority. */
    fun queue(ctx: Context, networkKey: String = try { NetProbe.scanKey(ctx) } catch (_: Exception) { "net:default" }): Int {
        val byPriority = LinkedHashMap<Int, MutableList<Server>>()
        for (raw in links(ctx)) {
            val s = try { LinkParser.parse("DE", raw) } catch (_: Exception) { null } ?: continue
            if (s.protocol == "WireGuard" || s.port !in 1..65535) continue
            if (!SingBoxConfig.supported(s)) continue
            val priority = PRIORITY_BASE + CandidatePriority.score(s, "Germany")
            byPriority.getOrPut(priority) { ArrayList() }.add(s)
        }
        var queued = 0
        for ((priority, servers) in byPriority) {
            try {
                LocalStore.upsert(
                    ctx, servers.map { it to 0 },
                    source = "public", priority = priority,
                    networkKey = networkKey, origin = "bundled-seed"
                )
                queued += servers.size
            } catch (_: Exception) {}
        }
        return queued
    }
}
