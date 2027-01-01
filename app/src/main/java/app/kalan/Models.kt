package app.kalan

data class Country(val code: String, val name: String, val flag: String)

/** Supported measured-exit countries, in display/preference order (DE first). */
val COUNTRIES = listOf(
    Country("DE", "آلمان", "🇩🇪"),
    Country("US", "آمریکا", "🇺🇸"),
    Country("NL", "هلند", "🇳🇱"),
    Country("GB", "انگلستان", "🇬🇧"),
    Country("CA", "کانادا", "🇨🇦"),
    Country("FR", "فرانسه", "🇫🇷"),
    Country("CH", "سوئیس", "🇨🇭"),
    Country("AT", "اتریش", "🇦🇹"),
    Country("PL", "لهستان", "🇵🇱"),
    Country("SE", "سوئد", "🇸🇪"),
    Country("MX", "مکزیک", "🇲🇽")
)

/** Every exit country the app/UI accepts from signed pools and local discovery. */
val SUPPORTED_COUNTRY_CODES: Set<String> = COUNTRIES.map { it.code }.toSet()

fun isSupportedCountry(code: String?): Boolean =
    code != null && COUNTRIES.any { it.code.equals(code.trim(), ignoreCase = true) }

fun countryInfo(code: String?): Country? {
    val cc = code?.trim()?.uppercase() ?: return null
    if (cc.length != 2) return null
    // Unknown-but-valid measured exits (published by newer backends) still get a tab.
    return COUNTRIES.firstOrNull { it.code == cc } ?: Country(cc, cc, "🌐")
}
data class Server(val id: String, val country: String, val name: String, val protocol: String,
                  val raw: String, val host: String, val port: Int)

/** Single-country focus: KALAN UI exposes exactly two logical connection slots. */
const val MAX_POOL_SIZE = 2

/** Preferred/default exit country (tab fallback); all SUPPORTED_COUNTRY_CODES are allowed. */
const val DEFAULT_COUNTRY = "DE"

/** Legacy alias kept for older call sites: the preferred default country. */
const val ALLOWED_COUNTRY = DEFAULT_COUNTRY

/** Public support mailbox shown in About. Set it before release (see docs/SUPPORT_AND_STATUS.md). */
const val SUPPORT_EMAIL = ""

/**
 * Single source of truth for the fake-DNS range: the address handed to the sing-box `tun`
 * inbound (and therefore the address VpnService reports as the VPN DNS server). The previous
 * copy of `172.19.` lived in Diagnostics and could silently drift from LinkParser's tun
 * address, turning every leak test into a false "DNS outside the tunnel".
 */
const val TUN_DNS_SERVER = "172.19.0.1"

/** The /16 containing [TUN_DNS_SERVER]; Diagnostics.leakTest matches live TUN DNS against it. */
val TUN_DNS_PREFIX: String = run {
    val o = TUN_DNS_SERVER.split('.')
    "${o.getOrElse(0) { "172" }}.${o.getOrElse(1) { "19" }}."
}

/**
 * Warm servers actually fed into the running core. Deliberately larger than the
 * two visible slots: display size and failover depth are different concerns.
 */
const val CORE_POOL_SIZE = 8

/**
 * Ready/backup watermark: how many verified or backend-verified servers the
 * device keeps ready so the user never runs dry between scan cycles.
 * Signed cache capacity and scanner refill target; display stays at 2 slots.
 */
const val READY_POOL_SIZE = 24
const val READY_LOW_WATERMARK = 16
const val READY_CAP = 48

/**
 * Signed-pool storage cap on device. Three independent backend pipelines each publish up to 72
 * servers from disjoint sources; keeping all of them gives the on-device ranker (and the
 * reachability probe, which is what actually decides for an Iranian mobile network) the full
 * fleet to choose the core's eight warm slots from.
 */
const val SIGNED_CACHE_SIZE = 216

/**
 * Largest in-tunnel URL-test delay still treated as a usable VPN server. Public free nodes on
 * Iranian mobile carriers frequently complete the first HTTPS handshake in 2.5–4.5 s; rejecting
 * everything above 2.5 s left the slots empty. 5 s is the admission ceiling, while ranking
 * and auto-switch still prefer the fastest servers.
 */
const val MAX_USABLE_DELAY_MS = 5_000

/** Maximum silence before a URL-test group is judged; hot group results usually settle in seconds. */
const val TEST_SETTLE_MS = 6_000L

/**
 * The connection core keeps two warm sets inside one tunnel: a hot set tested
 * aggressively (4s urltest) and a standby set tested continuously (30s), so
 * failover never waits for a cold attempt. The UI exposes only two logical
 * slots (MAX_POOL_SIZE); the rest of CORE_POOL_SIZE is invisible warm depth.
 */
const val HOT_GROUP_SIZE = 4
const val STANDBY_GROUP_SIZE = CORE_POOL_SIZE - HOT_GROUP_SIZE

fun serverEndpointKey(s: Server): String =
    "${s.protocol.lowercase()}|${s.host.trim('[', ']').lowercase()}|${s.port}"


/** Age/freshness metadata of the currently verified signed backend pool. */
const val POOL_STALE_AFTER_SECONDS = 90 * 60L
const val POOL_EXPIRY_WARN_SECONDS = 30 * 60L

data class PoolMeta(
    val generated: Long = 0L,
    val validUntil: Long = 0L,
    val seq: Long = 0L,
    val version: Int = 0,
    val vantages: List<String> = emptyList(),
    val servers: Int = 0,
    val verifiedAtMs: Long = 0L
) {
    fun ageSeconds(nowSec: Long = System.currentTimeMillis() / 1000): Long =
        if (generated > 0L) (nowSec - generated).coerceAtLeast(0L) else 0L

    fun remainingSeconds(nowSec: Long = System.currentTimeMillis() / 1000): Long =
        if (validUntil > 0L) validUntil - nowSec else 0L

    fun expired(nowSec: Long = System.currentTimeMillis() / 1000): Boolean =
        validUntil > 0L && remainingSeconds(nowSec) <= 0L

    fun stale(nowSec: Long = System.currentTimeMillis() / 1000): Boolean =
        generated > 0L && (expired(nowSec) || ageSeconds(nowSec) >= POOL_STALE_AFTER_SECONDS ||
            remainingSeconds(nowSec) in 0..POOL_EXPIRY_WARN_SECONDS)

    /** Human-readable Persian summary for the banner and diagnostics. */
    fun summary(nowSec: Long = System.currentTimeMillis() / 1000): String {
        if (generated <= 0L) return "استخر امضاشده هنوز دریافت نشده است"
        fun span(seconds: Long): String {
            val s = seconds.coerceAtLeast(0L)
            return when {
                s < 60 -> "$s ثانیه"
                s < 3600 -> "${s / 60} دقیقه"
                else -> "${s / 3600} ساعت و ${(s % 3600) / 60} دقیقه"
            }
        }
        val remaining = remainingSeconds(nowSec)
        val expiry = if (remaining <= 0L) "منقضی شده" else "${span(remaining)} دیگر"
        val tag = if (stale(nowSec)) {
            if (expired(nowSec)) "هشدار: استخر امضاشده منقضی شده است" else "هشدار: استخر امضاشده قدیمی/نزدیک انقضا است"
        } else "استخر تازه"
        return "$tag · سن: ${span(ageSeconds(nowSec))} · انقضا: $expiry" +
            " · نسخه $version · seq $seq" +
            (if (vantages.isNotEmpty()) " · vantage: ${vantages.joinToString("، ")}" else "")
    }
}
