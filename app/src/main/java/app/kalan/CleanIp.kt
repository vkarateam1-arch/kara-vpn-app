package app.kalan

import android.content.Context
import android.net.Network
import android.net.Uri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Clean-IP scanner for CDN-fronted servers (VLESS/VMess/Trojan over ws/httpupgrade/grpc with TLS).
 *
 * When an Iranian carrier blocks a CDN domain or its resolved edge IP, a different Cloudflare
 * anycast address in the same network often still answers with a valid certificate for the same
 * SNI. The scan tests candidate edge IPs from the phone's own physical network (never through our
 * tunnel), keeps the fastest one per host/network and lets [SingBoxConfig] swap only the outbound
 * `server` address while keeping the original SNI and Host header.
 */
object CleanIp {
    /** Best IP per original host name for the current physical network; read by SingBoxConfig. */
    @Volatile
    var current: Map<String, String> = emptyMap()
        private set

    private val prefsName = "kalan"

    /** Cloudflare edge ranges (anycast); a few sample addresses from each announced block. */
    private val candidates: List<String> = mutableListOf<String>().apply {
        val octets = listOf("10.10", "50.20", "120.40", "200.60", "230.90")
        for (third in 16..27) for (sfx in octets.take(3)) add("104.$third.$sfx")
        for (third in 64..67) for (sfx in octets.take(3)) add("172.$third.$sfx")
        for (third in 158..159) for (sfx in octets.take(4)) add("162.$third.$sfx")
        addAll(listOf(
            "141.101.70.10", "141.101.90.20", "141.101.110.30",
            "108.162.200.10", "108.162.220.20", "108.162.240.30",
            "173.245.50.10", "173.245.55.20", "173.245.60.30",
            "188.114.98.10", "188.114.102.20", "188.114.108.30",
            "190.93.242.10", "190.93.248.20",
            "198.41.130.10", "198.41.160.20", "198.41.200.30",
            "103.31.5.10", "103.31.6.20", "131.0.73.10", "131.0.74.20"
        ))
    }.distinct().take(96)

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(prefsName, Context.MODE_PRIVATE)

    /** Stored-map cap per network key: the scan can run ~hourly and hosts churn over months. */
    private const val MAX_STORED_IPS = 64

    private fun read(ctx: Context, key: String): Map<String, String> = try {
        val raw = prefs(ctx).getString("clean_ip_$key", null) ?: return emptyMap()
        val o = JSONObject(raw)
        o.keys().asSequence().associateWith { o.optString(it) }.filterValues { it.isNotBlank() }
    } catch (_: Exception) { emptyMap() }

    /** Loads the stored clean IP map for the current physical network. */
    fun reload(ctx: Context) {
        current = try { read(ctx, NetProbe.networkKey(ctx)) } catch (_: Exception) { emptyMap() }
    }

    private fun save(ctx: Context, host: String, ip: String) {
        try {
            val key = NetProbe.networkKey(ctx)
            if (key == "none" || key == "unknown") return
            val merged = read(ctx, key) + (host to ip)
            // Bounded storage: keep the most recently added entries only, so the per-network
            // map cannot grow without limit while connected / across hourly scan cycles.
            val capped = LinkedHashMap<String, String>()
            for ((k, v) in merged.entries.toList().takeLast(MAX_STORED_IPS)) capped[k] = v
            val o = JSONObject()
            capped.forEach { (k, v) -> o.put(k, v) }
            prefs(ctx).edit().putString("clean_ip_$key", o.toString()).apply()
            if (key == NetProbe.networkKey(ctx)) current = capped
        } catch (_: Exception) {}
    }

    /** Returns the domain host when this server can be routed through a replacement CDN edge IP. */
    fun eligibleHost(s: Server): String? {
        val host = s.host.trim('[', ']')
        if (host.isBlank() || host.matches(Regex("^[0-9.]+$")) || host.contains(':')) return null
        return try {
            when (s.protocol) {
                "VMess" -> {
                    val j = JSONObject(LinkParser.b64(s.raw.removePrefix("vmess://")))
                    val net = j.optString("net")
                    if (j.optString("tls") == "tls" && net in setOf("ws", "httpupgrade", "grpc")) host else null
                }
                "VLESS", "Trojan" -> {
                    val u = Uri.parse(s.raw)
                    val sec = u.getQueryParameter("security")
                    val type = u.getQueryParameter("type")
                    if (sec == "tls" && type in setOf("ws", "httpupgrade", "grpc")) host else null
                }
                else -> null
            }
            // Throwable (not Exception): server.raw is external input and deeply nested JSON
            // can raise a StackOverflowError, which must degrade to "not eligible" instead of
            // escaping this parser boundary.
        } catch (_: Throwable) { null }
    }

    private data class Hit(val ip: String, val ms: Int)

    private fun probe(ip: String, sni: String, net: Network?, timeoutMs: Int): Hit? {
        // Without a physical network the socket would ride the default route — which is the
        // VPN tunnel while connected — so a "clean" IP measured through our own proxy is
        // meaningless. Only probe when the caller bound a real network.
        if (net == null) return null
        var raw: Socket? = null
        var tls: SSLSocket? = null
        return try {
            val t0 = System.nanoTime()
            val s = Socket()
            raw = s
            net.bindSocket(s)
            s.connect(InetSocketAddress(ip, 443), timeoutMs)
            s.soTimeout = timeoutMs
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val t = factory.createSocket(s, sni, 443, true) as SSLSocket
            tls = t
            try {
                val params = t.sslParameters
                params.endpointIdentificationAlgorithm = "HTTPS"
                t.sslParameters = params
            } catch (_: Throwable) {}
            t.startHandshake()
            val ms = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L).toInt()
            if (ms in 1..4000) Hit(ip, ms) else null
        } catch (_: Exception) {
            null
        } finally {
            try { tls?.close() } catch (_: Throwable) {}
            try { raw?.close() } catch (_: Throwable) {}
        }
    }

    /**
     * Scans candidate edge IPs for [sni] on the phone's physical [net] and stores the fastest
     * valid TLS endpoint for [host]. Returns the winning IP or null when none passed.
     */
    suspend fun scan(ctx: Context, host: String, net: Network?, timeoutMs: Int = 1200): Pair<String, Int>? =
        withContext(Dispatchers.IO) {
            // No physical network: probing would silently go through the default route (our own
            // tunnel while connected) and store a proxy-measured "clean IP". Skip instead.
            if (net == null) return@withContext null
            val sem = Semaphore(24)
            val hits = coroutineScope {
                candidates.map { ip ->
                    async { sem.withPermit { probe(ip, host, net, timeoutMs) } }
                }.awaitAll().filterNotNull()
            }
            val best = hits.minByOrNull { it.ms } ?: return@withContext null
            save(ctx, host, best.ip)
            best.ip to best.ms
        }
}
