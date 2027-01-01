package app.kalan

import android.content.Context
import org.json.JSONObject
import java.util.Calendar

/** Per-server experience accumulated from real tests on this device and network. */
data class ServerMemoryEntry(
    val successRate: Double = 0.7,
    val latencyMs: Double = 0.0,
    val p90Ms: Double = 0.0,
    val jitterMs: Double = 0.0,
    val speedMbps: Double = 0.0,
    val samples: Int = 0,
    val failures: Int = 0,
    val recentDisconnects: Int = 0,
    val cooldownUntil: Long = 0L,
    val lastTestAt: Long = 0L,
    val lastDetail: String = "",
    val peakSuccessRate: Double = 0.7,
    val offPeakSuccessRate: Double = 0.7
)

/**
 * Device-local reliability memory and circuit breaker, scoped to the current network/operator.
 *
 * Only measurements obtained on this device are stored. Nothing is uploaded. Every result
 * keeps EWMA success, latency, p90-tail latency, measured speed, recent disconnects, the
 * sanitized rejection reason and the last test time. Time-of-day (evening peak vs off-peak)
 * success rates are tracked separately so the same operator can rank differently at 21:00
 * and 03:00. A server whose breaker is open is not removed; it is strongly deprioritised until
 * its cooldown ends, so the next ranking can still fall back to it.
 */
object ServerMemory {
    private const val PREFS = "kalan_memory"
    private const val KEY = "stats_v2"
    private const val MAX_PER_NETWORK = 400
    private const val MAX_NETWORKS = 8
    private const val ALPHA = 0.3
    private const val FAIL_THRESHOLD = 3
    private const val BASE_COOLDOWN_MS = 60_000L
    private const val MAX_COOLDOWN_MS = 15 * 60_000L

    @Volatile
    private var cache: Map<String, Map<String, ServerMemoryEntry>>? = null

    private fun network(ctx: Context, explicit: String?): String {
        val key = explicit ?: NetProbe.networkKey(ctx)
        return if (key.isBlank() || key == "unknown" || key == "none") "default" else key
    }

    /** Evening busy hour (18:00–23:59 local) is treated as the congestion band. */
    fun isPeakTime(now: Long = System.currentTimeMillis()): Boolean {
        return try {
            val cal = Calendar.getInstance()
            cal.timeInMillis = now
            cal.get(Calendar.HOUR_OF_DAY) in 18..23
        } catch (_: Exception) { false }
    }

    /** Blends the current time-of-day band with overall EWMA reliability. */
    fun effectiveSuccessRate(e: ServerMemoryEntry, now: Long = System.currentTimeMillis()): Double {
        val band = if (isPeakTime(now)) e.peakSuccessRate else e.offPeakSuccessRate
        return (band * 0.65 + e.successRate * 0.35).coerceIn(0.0, 1.0)
    }

    @Synchronized
    private fun all(ctx: Context): Map<String, Map<String, ServerMemoryEntry>> {
        cache?.let { return it }
        val loaded = load(ctx)
        cache = loaded
        return loaded
    }

    @Synchronized
    fun snapshot(ctx: Context, networkKey: String? = null): Map<String, ServerMemoryEntry> =
        all(ctx)[network(ctx, networkKey)].orEmpty()

    @Synchronized
    fun recordSuccess(
        ctx: Context, id: String, latencyMs: Int, detail: String = "عبور واقعی HTTPS",
        now: Long = System.currentTimeMillis(), networkKey: String? = null,
        speedMbps: Double = 0.0, p90Ms: Int? = null
    ) {
        val peak = isPeakTime(now)
        update(ctx, network(ctx, networkKey), now) { current ->
            val old = current[id] ?: ServerMemoryEntry()
            val latency = if (latencyMs > 0) {
                if (old.latencyMs > 0.0) old.latencyMs * (1 - ALPHA) + latencyMs * ALPHA else latencyMs.toDouble()
            } else old.latencyMs
            val jitter = if (latencyMs > 0 && old.latencyMs > 0.0) {
                old.jitterMs * (1 - ALPHA) + kotlin.math.abs(latencyMs - old.latencyMs) * ALPHA
            } else old.jitterMs
            val tailSample = (p90Ms?.takeIf { it > 0 } ?: latencyMs).toDouble()
            val p90 = if (tailSample > 0.0) {
                val biased = maxOf(tailSample, latency)
                if (old.p90Ms > 0.0) old.p90Ms * 0.7 + biased * 0.3 else biased
            } else old.p90Ms
            val speed = if (speedMbps.isFinite() && speedMbps > 0.0) {
                if (old.speedMbps > 0.0) old.speedMbps * 0.7 + speedMbps * 0.3 else speedMbps
            } else old.speedMbps
            val success = (old.successRate * (1 - ALPHA) + ALPHA).coerceIn(0.0, 1.0)
            current[id] = old.copy(
                successRate = success,
                latencyMs = latency,
                p90Ms = p90,
                jitterMs = jitter,
                speedMbps = speed,
                samples = (old.samples + 1).coerceAtMost(1_000_000),
                failures = 0,
                recentDisconnects = (old.recentDisconnects - 1).coerceAtLeast(0),
                cooldownUntil = 0L,
                lastTestAt = now,
                lastDetail = detail.take(120),
                peakSuccessRate = if (peak) (old.peakSuccessRate * (1 - ALPHA) + ALPHA).coerceIn(0.0, 1.0) else old.peakSuccessRate,
                offPeakSuccessRate = if (!peak) (old.offPeakSuccessRate * (1 - ALPHA) + ALPHA).coerceIn(0.0, 1.0) else old.offPeakSuccessRate
            )
        }
    }

    @Synchronized
    fun recordFailure(
        ctx: Context, id: String, reason: String = "پاسخ نامعتبر",
        now: Long = System.currentTimeMillis(), networkKey: String? = null
    ) {
        val peak = isPeakTime(now)
        update(ctx, network(ctx, networkKey), now) { current ->
            val old = current[id] ?: ServerMemoryEntry()
            val failures = (old.failures + 1).coerceAtMost(20)
            val cooldown = if (failures >= FAIL_THRESHOLD) {
                val factor = 1L shl (failures - FAIL_THRESHOLD).coerceAtMost(10)
                now + (BASE_COOLDOWN_MS * factor).coerceAtMost(MAX_COOLDOWN_MS)
            } else old.cooldownUntil
            val decayed = (old.successRate * (1 - ALPHA)).coerceIn(0.0, 1.0)
            current[id] = old.copy(
                successRate = decayed,
                samples = (old.samples + 1).coerceAtMost(1_000_000),
                failures = failures,
                recentDisconnects = (old.recentDisconnects + 1).coerceAtMost(20),
                peakSuccessRate = if (peak) (old.peakSuccessRate * (1 - ALPHA)).coerceIn(0.0, 1.0) else old.peakSuccessRate,
                offPeakSuccessRate = if (!peak) (old.offPeakSuccessRate * (1 - ALPHA)).coerceIn(0.0, 1.0) else old.offPeakSuccessRate,
                cooldownUntil = cooldown,
                lastTestAt = now,
                lastDetail = reason.take(120)
            )
        }
    }

    @Synchronized
    fun recordDead(
        ctx: Context, ids: Collection<String>, cooldownMs: Long = 15 * 60_000L,
        reason: String = "دستهٔ ناموفق در تست تونل",
        now: Long = System.currentTimeMillis(), networkKey: String? = null
    ) {
        if (ids.isEmpty()) return
        val peak = isPeakTime(now)
        update(ctx, network(ctx, networkKey), now) { current ->
            val target = now + cooldownMs
            for (id in ids) {
                val old = current[id] ?: ServerMemoryEntry()
                val decayed = (old.successRate * 0.5).coerceIn(0.0, 1.0)
                current[id] = old.copy(
                    successRate = decayed,
                    samples = (old.samples + 1).coerceAtMost(1_000_000),
                    failures = maxOf(old.failures + 1, FAIL_THRESHOLD),
                    recentDisconnects = (old.recentDisconnects + 1).coerceAtMost(20),
                    peakSuccessRate = if (peak) (old.peakSuccessRate * 0.5).coerceIn(0.0, 1.0) else old.peakSuccessRate,
                    offPeakSuccessRate = if (!peak) (old.offPeakSuccessRate * 0.5).coerceIn(0.0, 1.0) else old.offPeakSuccessRate,
                    cooldownUntil = maxOf(old.cooldownUntil, target),
                    lastTestAt = now,
                    lastDetail = reason.take(120)
                )
            }
        }
    }

    /** Most recent failures on this network, for the diagnostics screen. */
    fun recentRejections(ctx: Context, limit: Int = 5): List<Pair<String, ServerMemoryEntry>> =
        snapshot(ctx).entries
            .filter { it.value.lastTestAt > 0L && !it.value.lastDetail.startsWith("عبور واقعی") }
            .sortedByDescending { it.value.lastTestAt }
            .take(limit)
            .map { it.key to it.value }

    @Synchronized
    fun reset(ctx: Context) {
        cache = emptyMap()
        ctx.getSharedPreferences(PREFS, 0).edit().remove(KEY).apply()
    }

    private fun update(ctx: Context, net: String, now: Long, mutate: (MutableMap<String, ServerMemoryEntry>) -> Unit) {
        val root = all(ctx).mapValues { it.value.toMutableMap() }.toMutableMap()
        val current = root[net]?.toMutableMap() ?: mutableMapOf()
        mutate(current)
        val trimmedCurrent = current.entries
            .sortedByDescending { it.value.lastTestAt }
            .take(MAX_PER_NETWORK)
            .associate { it.key to it.value }
        root[net] = trimmedCurrent.toMutableMap()
        val trimmedRoot = root.entries
            .sortedByDescending { entry -> entry.value.values.maxOfOrNull { it.lastTestAt } ?: 0L }
            .take(MAX_NETWORKS)
            .associate { it.key to it.value }
        cache = trimmedRoot
        val json = JSONObject()
        for ((netKey, entries) in trimmedRoot) {
            val netObj = JSONObject()
            for ((id, e) in entries) {
                netObj.put(id, JSONObject()
                    .put("r", e.successRate)
                    .put("l", e.latencyMs)
                    .put("p", e.p90Ms)
                    .put("j", e.jitterMs)
                    .put("s", e.speedMbps)
                    .put("n", e.samples)
                    .put("f", e.failures)
                    .put("x", e.recentDisconnects)
                    .put("c", e.cooldownUntil)
                    .put("t", e.lastTestAt)
                    .put("d", e.lastDetail.take(120))
                    .put("pk", e.peakSuccessRate)
                    .put("op", e.offPeakSuccessRate))
            }
            json.put(netKey, netObj)
        }
        try {
            ctx.getSharedPreferences(PREFS, 0).edit().putString(KEY, json.toString()).apply()
        } catch (_: Exception) {}
    }

    private fun load(ctx: Context): Map<String, Map<String, ServerMemoryEntry>> {
        return try {
            val raw = ctx.getSharedPreferences(PREFS, 0).getString(KEY, null) ?: return emptyMap()
            val root = JSONObject(raw)
            val out = HashMap<String, Map<String, ServerMemoryEntry>>()
            for (netKey in root.keys()) {
                val netObj = root.optJSONObject(netKey) ?: continue
                val entries = HashMap<String, ServerMemoryEntry>()
                for (id in netObj.keys()) {
                    val o = netObj.optJSONObject(id) ?: continue
                    entries[id] = ServerMemoryEntry(
                        successRate = o.optDouble("r", 0.7).coerceIn(0.0, 1.0),
                        latencyMs = o.optDouble("l", 0.0).takeIf { it.isFinite() && it >= 0.0 } ?: 0.0,
                        p90Ms = o.optDouble("p", 0.0).takeIf { it.isFinite() && it >= 0.0 } ?: 0.0,
                        jitterMs = o.optDouble("j", 0.0).takeIf { it.isFinite() && it >= 0.0 } ?: 0.0,
                        speedMbps = o.optDouble("s", 0.0).takeIf { it.isFinite() && it >= 0.0 } ?: 0.0,
                        samples = o.optInt("n", 0).coerceAtLeast(0),
                        failures = o.optInt("f", 0).coerceAtLeast(0),
                        recentDisconnects = o.optInt("x", 0).coerceAtLeast(0),
                        cooldownUntil = o.optLong("c", 0L).coerceAtLeast(0L),
                        lastTestAt = o.optLong("t", 0L).coerceAtLeast(0L),
                        lastDetail = o.optString("d", "").take(120),
                        peakSuccessRate = o.optDouble("pk", 0.7).coerceIn(0.0, 1.0),
                        offPeakSuccessRate = o.optDouble("op", 0.7).coerceIn(0.0, 1.0)
                    )
                }
                out[netKey] = entries
            }
            out
        } catch (_: Exception) {
            emptyMap()
        }
    }
}
