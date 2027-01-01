package app.kalan

import android.content.Context
import org.json.JSONObject
import kotlin.math.ln
import kotlin.math.sqrt

/**
 * Local last-mile intelligence for the Active Pool Fabric (T0).
 *
 * Learns which protocols / ports / specific servers actually survive on THIS SIM/operator,
 * instead of trusting static heuristics. Only aggregate pass/fail + latency counters are stored
 * on-device; no traffic content, URLs or credentials ever leave the phone.
 *
 * Wire-ready shape for a future opt-in multi-vantage telemetry mesh:
 *   {link_hash, operator_hash, ok, rtt_ms, ts}
 */
object ContextualRanker {
    private const val PREFS = "kalan_contextual_ranker"
    private const val EXPLORATION_C = 6.0
    private const val EWMA_ALPHA = 0.3

    data class Stats(
        val pulls: Int = 0,
        val ok: Int = 0,
        val ewma: Double = 0.0,
        val lastMs: Int = 0
    )

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    private fun key(profile: String, id: String) = "p_" + Integer.toHexString(profile.hashCode()) + "_" + id

    fun profile(ctx: Context): String = try {
        OperatorDetector.current(ctx).key.ifBlank { NetProbe.scanKey(ctx) }
    } catch (_: Exception) { "net:default" }

    fun stats(ctx: Context, id: String, profile: String = profile(ctx)): Stats = try {
        val raw = prefs(ctx).getString(key(profile, id), null)
        if (raw.isNullOrBlank()) Stats()
        else {
            val o = JSONObject(raw)
            Stats(o.optInt("n"), o.optInt("ok"), o.optDouble("e", 0.0), o.optInt("ms"))
        }
    } catch (_: Exception) { Stats() }

    fun record(ctx: Context, id: String, ok: Boolean, latencyMs: Int = 0,
               profile: String = profile(ctx)) {
        try {
            val s = stats(ctx, id, profile)
            val nextEwma = (1 - EWMA_ALPHA) * s.ewma + EWMA_ALPHA * (if (ok) 1.0 else 0.0)
            val o = JSONObject().put("n", s.pulls + 1)
                .put("ok", s.ok + (if (ok) 1 else 0))
                .put("e", nextEwma)
                .put("ms", if (ok && latencyMs > 0) latencyMs else s.lastMs)
            prefs(ctx).edit().putString(key(profile, id), o.toString()).apply()
        } catch (_: Exception) {}
    }

    /** Contextual UCB1/Thompson-style bonus: proven servers win, unseen ones still get explored. */
    fun score(ctx: Context, id: String, baseScore: Double, totalPulls: Int,
              profile: String = profile(ctx)): Double {
        val s = stats(ctx, id, profile)
        val explore = EXPLORATION_C * sqrt(ln((totalPulls + 1).toDouble()) / (s.pulls + 1))
        val local = if (s.pulls == 0) 0.65 else s.ewma   // neutral prior
        return baseScore * (0.45 + 0.55 * local) + explore * 10.0
    }

    /** Learned survival rate for a protocol/port class on this operator (0..1, neutral prior 0.7). */
    fun classSurvival(ctx: Context, proto: String, portClass: String,
                      profile: String = profile(ctx)): Double {
        return try {
            val raw = prefs(ctx).getString("cls_" + Integer.toHexString(profile.hashCode()), null) ?: return 0.7
            val o = JSONObject(raw)
            val k = "$proto|$portClass"
            val c = o.optJSONObject(k) ?: return 0.7
            val n = c.optInt("n")
            if (n < 3) 0.7 else c.optDouble("e", 0.7)
        } catch (_: Exception) { 0.7 }
    }

    fun recordClass(ctx: Context, proto: String, portClass: String, ok: Boolean,
                    profile: String = profile(ctx)) {
        try {
            val pk = "cls_" + Integer.toHexString(profile.hashCode())
            val root = JSONObject(prefs(ctx).getString(pk, "{}"))
            val k = "$proto|$portClass"
            val c = root.optJSONObject(k) ?: JSONObject()
            val e = (1 - EWMA_ALPHA) * c.optDouble("e", 0.7) + EWMA_ALPHA * (if (ok) 1.0 else 0.0)
            root.put(k, JSONObject().put("n", c.optInt("n") + 1).put("e", e))
            prefs(ctx).edit().putString(pk, root.toString()).apply()
        } catch (_: Exception) {}
    }
}
