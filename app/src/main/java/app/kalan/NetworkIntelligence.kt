package app.kalan

import kotlin.math.max
import kotlin.math.min
import kotlin.math.sqrt

/**
 * Device-local network intelligence.
 *
 * Only measurements obtained on this device are consumed. No identifiers or measurements
 * are transmitted by this class. It ranks candidates for the NEXT connection only; it never
 * changes a running sing-box selector or tunnel.
 */
object NetworkIntelligence {
    private fun clamp01(value: Double): Double = value.coerceIn(0.0, 1.0)

    private fun normalizedSpeed(mbps: Double, ceiling: Double): Double =
        if (mbps.isFinite() && mbps > 0.0) clamp01(mbps / ceiling) else 0.0

    private fun protocolPreference(server: Server): Double {
        val raw = server.raw.lowercase()
        return when {
            server.protocol == "VLESS" && raw.contains("security=reality") -> 1.0
            server.protocol == "Trojan" || raw.contains("security=tls") -> 0.75
            server.protocol == "Hysteria2" -> 0.65
            server.protocol == "VMess" -> 0.45
            server.protocol == "Shadowsocks" -> 0.35
            else -> 0.25
        }
    }

    /**
     * Ranks a candidate pool from real backend quality plus this phone's network-specific
     * observations. A negative local latency is a measured failure; zero means not measured.
     */
    fun rank(
        candidates: List<Server>,
        profile: Profile,
        localLatencyMs: Map<String, Int>,
        localSpeedMbps: Map<String, Double>,
        backendScores: Map<String, Int>,
        backendMetrics: Map<String, Metric>,
        operatorBaselineMbps: Double = 0.0,
        limit: Int = 12,
        memory: Map<String, ServerMemoryEntry> = emptyMap(),
        now: Long = System.currentTimeMillis()
    ): List<Server> {
        if (candidates.isEmpty() || limit <= 0) return emptyList()

        val unique = candidates.distinctBy { it.id }
        // -1 is an observed failure; zero/null means this protocol was not locally probeable.
        // If every candidate failed, return no candidates instead of resurrecting dead entries.
        val source = unique.filter { localLatencyMs[it.id] != -1 }
        if (source.isEmpty()) return emptyList()

        fun score(server: Server): Double {
            val metric = backendMetrics[server.id]
            val backend = (backendScores[server.id] ?: 50).coerceIn(0, 100) / 100.0
            val localMs = localLatencyMs[server.id] ?: 0
            val remembered = memory[server.id]
            val rememberedMs = remembered?.latencyMs ?: 0.0
            val latency = when {
                localMs > 0 -> clamp01(1.0 - (localMs - 80.0) / 1420.0)
                metric != null && metric.ping > 0 -> clamp01(1.0 - (metric.ping - 80.0) / 1420.0)
                rememberedMs > 0.0 -> clamp01(1.0 - (rememberedMs - 80.0) / 1420.0)
                else -> 0.35
            }
            // Tail latency (p90) and recent disconnects observed on THIS network are penalised
            // separately from the average so a jittery node does not outrank a stable one.
            val p90 = remembered?.p90Ms?.takeIf { it.isFinite() && it > 0.0 } ?: 0.0
            val tailPenalty = if (p90 > 0.0) clamp01((p90 - 1_800.0) / 4_200.0) else 0.0
            // Jitter (EWMA of |Δlatency| from real samples on this device) penalised
            // separately: a steady 300ms node beats a swinging 150–900ms node.
            val jitter = remembered?.jitterMs?.takeIf { it.isFinite() && it > 0.0 } ?: 0.0
            val jitterPenalty = if (jitter > 0.0) clamp01((jitter - 30.0) / 300.0) * 0.20 else 0.0
            val latencyScore = clamp01(latency - tailPenalty * 0.35 - jitterPenalty)

            val localSpeed = localSpeedMbps[server.id] ?: 0.0
            val rememberedSpeed = remembered?.speedMbps?.takeIf { it.isFinite() && it > 0.0 } ?: 0.0
            val baseline = operatorBaselineMbps.takeIf { it.isFinite() && it > 0.0 } ?: 0.0
            // Speed is the fraction of this phone's direct-network baseline achieved by this tunnel.
            // Backend throughput and fixed global ceilings are deliberately not substitutes for
            // live baseline; only when no baseline exists yet do we use a weak remembered-EWMA signal.
            val speed = when {
                baseline > 0.0 && localSpeed.isFinite() && localSpeed > 0.0 ->
                    normalizedSpeed(localSpeed, baseline)
                baseline > 0.0 && rememberedSpeed > 0.0 ->
                    normalizedSpeed(rememberedSpeed, baseline) * 0.85
                rememberedSpeed > 0.0 -> clamp01(rememberedSpeed / 20.0) * 0.55
                else -> 0.0
            }
            val loss = metric?.loss?.takeIf { it.isFinite() }?.coerceIn(0.0, 1.0) ?: 0.25
            val uptime = metric?.uptime?.takeIf { it.isFinite() }?.coerceIn(0.0, 1.0) ?: 0.75
            val stability = clamp01((1.0 - loss) * 0.65 + uptime * 0.35)
            val protocol = protocolPreference(server)

            val base = when (profile) {
                Profile.SPEED -> backend * 0.15 + latencyScore * 0.10 + speed * 0.55 + stability * 0.10 + protocol * 0.10
                Profile.LATENCY -> backend * 0.15 + latencyScore * 0.50 + speed * 0.10 + stability * 0.15 + protocol * 0.10
                Profile.STEALTH -> backend * 0.20 + latencyScore * 0.15 + speed * 0.10 + stability * 0.15 + protocol * 0.40
                Profile.BALANCED -> backend * 0.30 + latencyScore * 0.20 + speed * 0.20 + stability * 0.20 + protocol * 0.10
            }
            // Time-of-day and per-network/operator EWMA reliability from real tests on this device.
            // A server that worked well at 03:00 but fails at the 21:00 carrier peak is down-ranked.
            val bandSuccess = if (remembered != null) {
                ServerMemory.effectiveSuccessRate(remembered, now)
            } else 0.72
            val reliability = (bandSuccess - 0.72) * 0.34
            val failurePenalty = ((remembered?.failures ?: 0).coerceAtMost(5)) * 0.025
            val disconnectPenalty = ((remembered?.recentDisconnects ?: 0).coerceAtMost(5)) * 0.045
            val staleMemoryPenalty = if (remembered != null && remembered.lastTestAt > 0L &&
                now - remembered.lastTestAt > 12 * 3600_000L) 0.025 else 0.0
            // UCB-style exploration: favour lightly-sampled candidates until they have been observed.
            val samples = remembered?.samples ?: 0
            val exploration = 0.05 / sqrt((samples + 1).toDouble())
            var adjusted = clamp01(base + reliability + exploration -
                failurePenalty - disconnectPenalty - staleMemoryPenalty)
            // Circuit breaker: an open breaker deprioritises, never hides, the server.
            val breakerOpen = remembered != null && now < remembered.cooldownUntil
            if (breakerOpen) adjusted *= 0.25
            return adjusted
        }

        val sorted = source.sortedWith(
            compareByDescending<Server> { score(it) }
                .thenBy { localLatencyMs[it.id]?.takeIf { ms -> ms > 0 } ?: Int.MAX_VALUE }
                .thenBy { it.id }
        )

        // First pass: avoid filling the primary set with one protocol or one host.
        val selected = mutableListOf<Server>()
        val protocolCounts = mutableMapOf<String, Int>()
        val hostCounts = mutableMapOf<String, Int>()
        for (server in sorted) {
            if (selected.size >= limit) break
            val protocolCount = protocolCounts[server.protocol] ?: 0
            val hostCount = hostCounts[server.host.lowercase()] ?: 0
            if (protocolCount >= 3 || hostCount >= 2) continue
            selected += server
            protocolCounts[server.protocol] = protocolCount + 1
            hostCounts[server.host.lowercase()] = hostCount + 1
        }

        // Second pass relaxes diversity limits only if needed; it never duplicates a server.
        if (selected.size < min(limit, sorted.size)) {
            val selectedIds = selected.mapTo(mutableSetOf()) { it.id }
            sorted.asSequence().filter { it.id !in selectedIds }
                .take(limit - selected.size).forEach(selected::add)
        }
        return selected
    }
}
