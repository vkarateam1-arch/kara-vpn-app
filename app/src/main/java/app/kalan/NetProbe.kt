package app.kalan

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.Uri
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Operator-aware ranking WITHOUT any server-side data about the user: every phone probes the candidate servers from its
 * OWN network (TCP connect + TLS handshake with the server's SNI, which is what most blockers act on) and remembers the
 * result per network/operator. Result per server: >0 = reachable from here (ms), -1 = blocked/unreachable, 0 = not probeable.
 */
object NetProbe {
    // Invalid TLS certificates are accepted only when the imported share link explicitly opts in
    // to insecure TLS. Otherwise the platform trust store is used for the reachability handshake.
    // SCOPE: this trust override is used ONLY for the liveness handshake in probeOne(). Ranking
    // consumes only ProbeDetail.ms (>0 reachable / -1 failed / 0 not probeable); the reason string
    // is recorded only when ms == -1 (PoolRepo.refresh), and a failed handshake still reports the
    // TCP connect time as ms > 0, so an insecure-only server is never discarded nor "trusted"
    // because of this flag — it only avoids a tls_handshake_failed reason and (slightly) lengthens
    // the reported ms by completing the handshake. It never authorises app/curl-style traffic.
    private val explicitlyInsecureTrust = arrayOf<TrustManager>(object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {}
        override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {}
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    })

    private fun allowsInsecureTls(s: Server): Boolean = try {
        val u = Uri.parse(s.raw)
        listOf("insecure", "allowInsecure", "allow_insecure").any { u.getQueryParameter(it) == "1" }
    } catch (_: Exception) { false }

    /**
     * SAEEDVPN_12_PRINCIPLES_V3
     * Per-install salted network bucket. Raw carrier identifiers and DNS addresses are never
     * stored in the preference key. This is a best-effort network grouping key, not a promise
     * of exact operator/SIM detection (Android and dual-SIM implementations vary).
     */
    /** Telephony manager pinned to the active DATA subscription (dual-SIM correct). */
    fun dataTelephony(ctx: Context): TelephonyManager? {
        val tm = ctx.getSystemService(TelephonyManager::class.java)
        return try {
            val subId = SubscriptionManager.getDefaultDataSubscriptionId()
            if (subId != SubscriptionManager.INVALID_SUBSCRIPTION_ID) tm.createForSubscriptionId(subId)
            else tm
        } catch (_: Exception) { tm }
    }

    fun networkKey(ctx: Context): String {
        return try {
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        val network = PoolRepo.underlying(ctx) ?: return "none"
        val caps = cm.getNetworkCapabilities(network)
        val cellular = caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true
        val wifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        val transport = when {
            cellular -> "cell"
            wifi -> "wifi"
            else -> "net"
        }
        val operator = if (cellular) {
            // Data-subscription registered network only (never simOperator).
            dataTelephony(ctx)?.networkOperator.orEmpty()
        } else ""
        // Stable bucket: transport + registered operator only. DNS/interface
        // lists churn between calls (DHCP, VPN transitions) and were flipping
        // the key mid-scan, orphaning freshly saved scores so refresh/connect
        // appeared to do nothing.
        val material = "$transport|$operator"
        val prefs = ctx.getSharedPreferences("kalan", Context.MODE_PRIVATE)
        var salt = prefs.getString("network_key_salt_v3", null)
        if (salt.isNullOrBlank()) {
            val bytes = ByteArray(32).also { SecureRandom().nextBytes(it) }
            salt = bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }
            prefs.edit().putString("network_key_salt_v3", salt).commit()
        }
        val digest = java.security.MessageDigest.getInstance("SHA-256")
            .digest("$salt|$material".toByteArray(Charsets.UTF_8))
            .take(16).joinToString("") { "%02x".format(it.toInt() and 0xff) }
        "$transport:$digest"
        } catch (_: Exception) { "unknown" }
    }

    /**
     * Operator/network bucket for the scanner. Even on devices where Android reports no
     * validated underlying network (VPN UI race, unusual OEM telephony stack) discovery must
     * still run, so unknown/none collapse into one local fallback bucket instead of aborting.
     */
    fun scanKey(ctx: Context): String {
        val key = try { networkKey(ctx) } catch (_: Exception) { "unknown" }
        return if (key.isBlank() || key == "none" || key == "unknown") "net:default" else key
    }

    private fun isReality(s: Server): Boolean = try {
        Uri.parse(s.raw).getQueryParameter("security")?.equals("reality", ignoreCase = true) == true
    } catch (_: Exception) { s.raw.contains("security=reality", ignoreCase = true) }

    private fun tlsName(s: Server): String? {
        if (s.protocol == "Hysteria2" || s.protocol == "TUIC" || s.protocol == "WireGuard" || isReality(s)) return null
        return try {
            when (s.protocol) {
                "Trojan" -> Uri.parse(s.raw).getQueryParameter("sni") ?: s.host
                "VMess" -> {
                    val j = JSONObject(LinkParser.b64(s.raw.removePrefix("vmess://")))
                    if (!j.optString("tls").equals("tls", true)) null
                    else j.optString("sni").ifBlank { j.optString("host").ifBlank { s.host } }
                }
                else -> {
                    val u = Uri.parse(s.raw)
                    if (!u.getQueryParameter("security").equals("tls", true)) null
                    else u.getQueryParameter("sni") ?: u.getQueryParameter("peer") ?: s.host
                }
            }
        } catch (_: Exception) { null }
    }

    data class ProbeDetail(val ms: Int, val reason: String)

    private fun probeOne(s: Server, net: Network?, timeoutMs: Int = 3000): ProbeDetail {
        if (s.protocol == "Hysteria2" || s.protocol == "TUIC" || s.protocol == "WireGuard") return ProbeDetail(0, "")
        // No physical network was handed to us: the default route would be our own VPN tunnel
        // while connected, so every server would look reachable (and be measured THROUGH the
        // proxy). Report 0 = "not probeable" instead of a bogus measurement; callers already
        // treat 0 as "no measurement" (never as a success or a failure).
        if (net == null) return ProbeDetail(0, "unprobeable")
        // Prefilter is ONLY a queue size guard: a successful TCP connect is enough to keep
        // the candidate for the real sing-box test. A failed plain SSLSocket/SNI handshake
        // (Reality, uTLS, self-signed cert, record_fragment, DPI) must NOT discard a proxy
        // that sing-box could still run; before this fix the strict TLS gate rejected almost
        // every public server and left only 5-6 candidates out of thousands.
        val reality = isReality(s)
        var sock: Socket? = null
        var tcpMs = 0
        val t0 = System.nanoTime()
        return try {
            val addr = if (net != null) net.getByName(s.host) else InetAddress.getByName(s.host)
            val s0 = Socket()
            sock = s0
            net?.bindSocket(s0)
            s0.connect(InetSocketAddress(addr, s.port), timeoutMs)
            tcpMs = maxOf(1, ((System.nanoTime() - t0) / 1_000_000).toInt())
            s0.soTimeout = timeoutMs
            val sni = if (reality) null else tlsName(s)
            if (sni != null) {
                try {
                    val factory = if (allowsInsecureTls(s)) {
                        val sc = SSLContext.getInstance("TLS")
                        sc.init(null, explicitlyInsecureTrust, SecureRandom())
                        sc.socketFactory
                    } else {
                        SSLSocketFactory.getDefault() as SSLSocketFactory
                    }
                    factory.createSocket(s0, sni, s.port, true).use { tlsSocket ->
                        (tlsSocket as SSLSocket).startHandshake()
                    }
                } catch (e: Exception) {
                    // Keep the TCP-reachable candidate and let sing-box decide.
                    return ProbeDetail(tcpMs, "tls_handshake_failed:" + e.javaClass.simpleName)
                }
            }
            ProbeDetail(maxOf(1, ((System.nanoTime() - t0) / 1_000_000).toInt()), "")
        } catch (e: Exception) {
            ProbeDetail(-1, "tcp_failed:" + e.javaClass.simpleName)
        } finally {
            try { sock?.close() } catch (_: Exception) {}
        }
    }

    suspend fun probeDetails(
        servers: List<Server>, net: Network?, timeoutMs: Int = 2500, concurrency: Int = 12
    ): Map<String, ProbeDetail> =
        withContext(Dispatchers.IO) {
            val sem = Semaphore(concurrency.coerceIn(1, 64))
            coroutineScope {
                servers.map { s ->
                    async { sem.withPermit { s.id to probeOne(s, net, timeoutMs) } }
                }.awaitAll()
            }.toMap()
        }

    suspend fun probe(servers: List<Server>, net: Network?): Map<String, Int> =
        probeDetails(servers, net).mapValues { it.value.ms }

    fun save(ctx: Context, key: String, res: Map<String, Int>) {
        if (key == "none" || key == "unknown") return
        val r = JSONObject()
        res.forEach { (k, v) -> r.put(k, v) }
        ctx.getSharedPreferences("kalan", 0).edit().putString("probe_$key", JSONObject().put("t", System.currentTimeMillis()).put("r", r).toString()).apply()
    }

    fun load(ctx: Context, key: String, maxAgeMs: Long = 20 * 60_000L): Map<String, Int>? = try {
        val o = JSONObject(ctx.getSharedPreferences("kalan", 0).getString("probe_$key", null) ?: "")
        if (System.currentTimeMillis() - o.getLong("t") > maxAgeMs) null
        else { val r = o.getJSONObject("r"); r.keys().asSequence().associateWith { r.getInt(it) } }
    } catch (_: Exception) { null }
}
