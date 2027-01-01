package app.kalan

/**
 * On-device discovery ranking only. It never verifies or admits a server by itself: it only
 * decides which public candidates reach the real sing-box tester first, so a German
 * VLESS/Reality/TLS endpoint on port 443 is tested before a random foreign node.
 */
object CandidatePriority {
    const val DE_BONUS = 1000
    private val DE_WORDS = Regex("(?i)(germany|deutschland|german|frankfurt|berlin|nuremberg|nurnberg|آلمان)")
    private val DE_TOKEN = Regex("(?i)(^|[^a-z])de([^a-z]|$)")

    fun isDeHint(text: String): Boolean {
        if (text.isBlank()) return false
        if (text.contains("🇩🇪")) return true
        if (DE_WORDS.containsMatchIn(text)) return true
        return DE_TOKEN.containsMatchIn(text)
    }

    /** Higher = test sooner. Pure heuristic from the share link and its source name/URL. */
    fun score(s: Server, sourceHint: String = ""): Int {
        val raw = s.raw.lowercase()
        var p = 0
        if (isDeHint(s.name) || isDeHint(sourceHint)) p += DE_BONUS
        p += when (s.port) {
            443 -> 180
            8443, 2053, 2083, 2087, 2096 -> 90
            else -> 0
        }
        p += when {
            s.protocol == "VLESS" && raw.contains("security=reality") -> 150
            s.protocol == "VLESS" && raw.contains("security=tls") -> 130
            s.protocol == "Trojan" -> 95
            s.protocol == "Hysteria2" -> 85
            s.protocol == "VLESS" -> 65
            s.protocol == "VMess" -> 40
            s.protocol == "TUIC" -> 30
            s.protocol == "Shadowsocks" -> 20
            else -> 0
        }
        if (raw.contains("xtls-rprx-vision")) p += 25
        if (raw.contains("security=none")) p -= 20
        if (s.host.isBlank()) p -= 10
        return p.coerceIn(0, 5000)
    }
}
