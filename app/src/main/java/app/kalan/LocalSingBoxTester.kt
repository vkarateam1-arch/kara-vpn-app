package app.kalan

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import io.nekohasekai.libbox.CommandClient
import io.nekohasekai.libbox.CommandClientHandler
import io.nekohasekai.libbox.CommandClientOptions
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.ConnectionEvents
import io.nekohasekai.libbox.ConnectionOwner
import io.nekohasekai.libbox.ExchangeContext
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LocalDNSTransport
import io.nekohasekai.libbox.LogIterator
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.OutboundGroupIterator
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.SetupOptions
import io.nekohasekai.libbox.StatusMessage
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.SystemProxyStatus
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.net.NetworkInterface as JNetworkInterface

/** Process-wide libbox setup shared by the VPN service and the background local proxy tester. */
object LibboxRuntime {
    @Volatile private var done = false

    @Synchronized
    fun ensure(ctx: Context) {
        if (done) return
        val app = ctx.applicationContext
        val o = SetupOptions()
        o.basePath = app.filesDir.path
        o.workingPath = (app.getExternalFilesDir(null) ?: app.filesDir).path
        o.tempPath = app.cacheDir.path
        o.logMaxLines = 500
        o.fixAndroidStack = Build.VERSION.SDK_INT in 31..33
        Libbox.setup(o)
        done = true
    }
}

data class LocalProbeResult(
    val ok: Boolean,
    val latencyMs: Int,
    val downloadMbps: Double,
    val exitIp: String?,
    val country: String?,
    val reason: String,
    val detail: String,
    val probesOk: Int = 0,
    val probesTotal: Int = 2
)

/**
 * Runs a real sing-box core with a temporary loopback mixed inbound and one candidate
 * outbound, WITHOUT creating a VpnService/TUN or showing a VPN icon. Only used while the
 * real VPN is disconnected, so ordinary HTTPS from the app process can be proxied through
 * the candidate and the same core/protocol implementation is exercised as in the VPN.
 */
object LocalSingBoxTester {
    private const val SAMPLE_BYTES = 131_072
    /** Libbox CommandServer is process-wide; never let two temporary test cores overlap. */
    private val coreLock = Mutex()

    private class Handler : CommandServerHandler {
        override fun serviceStop() {}
        override fun serviceReload() {}
        override fun getSystemProxyStatus(): SystemProxyStatus {
            val s = SystemProxyStatus()
            s.available = false
            s.enabled = false
            return s
        }
        override fun setSystemProxyEnabled(enabled: Boolean) {}
        override fun writeDebugMessage(message: String) {}
    }

    private class LocalPlatform(private val ctx: Context) : PlatformInterface {
        override fun localDNSTransport(): LocalDNSTransport =
            LocalResolver { listOfNotNull(PoolRepo.underlying(ctx)) }

        override fun usePlatformAutoDetectInterfaceControl(): Boolean = false
        override fun autoDetectInterfaceControl(fd: Int) {}

        override fun openTun(options: TunOptions): Int =
            throw IllegalStateException("local test proxy does not create a TUN")

        override fun useProcFS(): Boolean = false
        override fun findConnectionOwner(
            ipProtocol: Int, sourceAddress: String, sourcePort: Int,
            destinationAddress: String, destinationPort: Int
        ): ConnectionOwner = throw Exception("unsupported")

        override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
            try {
                val net = PoolRepo.underlying(ctx) ?: return
                val cm = ctx.getSystemService(ConnectivityManager::class.java)
                val name = cm.getLinkProperties(net)?.interfaceName ?: return
                val index = try { JNetworkInterface.getByName(name)?.index ?: -1 } catch (_: Exception) { -1 }
                if (index <= 0) return
                val caps = cm.getNetworkCapabilities(net)
                val metered = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) != true
                listener.updateDefaultInterface(name, index, metered, false)
            } catch (_: Throwable) {}
        }

        override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {}
        override fun getInterfaces(): NetworkInterfaceIterator = InterfaceArray(emptyList())
        override fun underNetworkExtension(): Boolean = false
        override fun includeAllNetworks(): Boolean = false
        override fun readWIFIState(): WIFIState? = null
        override fun systemCertificates(): StringIterator = StringArray(emptyList())
        override fun clearDNSCache() {}
        override fun sendNotification(notification: io.nekohasekai.libbox.Notification) {}
    }

    private data class HttpProbe(val ok: Boolean, val ms: Int, val reason: String)

    private fun configFor(server: Server, port: Int): JSONObject? {
        val ob = SingBoxConfig.outboundForTest(server, "s0") ?: return null
        val ruleRoute = JSONObject()
            .put("inbound", JSONArray().put("in"))
            .put("action", "route")
            .put("outbound", "s0")
        return JSONObject()
            .put("log", JSONObject().put("level", "error"))
            .put("dns", JSONObject()
                .put("servers", JSONArray().put(JSONObject().put("type", "local").put("tag", "local")))
                .put("final", "local")
                .put("strategy", "ipv4_only"))
            .put("inbounds", JSONArray().put(
                JSONObject().put("type", "mixed").put("tag", "in")
                    .put("listen", "127.0.0.1").put("listen_port", port)
            ))
            .put("outbounds", JSONArray()
                .put(ob)
                .put(JSONObject().put("type", "direct").put("tag", "direct")))
            .put("route", JSONObject()
                .put("rules", JSONArray()
                    .put(ruleRoute)
                    .put(JSONObject().put("action", "sniff"))
                    .put(JSONObject().put("protocol", "dns").put("action", "hijack-dns"))
                    .put(JSONObject().put("network", "udp").put("port", 443).put("action", "reject")))
                .put("final", "direct")
                .put("default_domain_resolver", "local"))
    }

    private fun openProxy(port: Int, url: String, connectTimeout: Int, readTimeout: Int): HttpURLConnection {
        val proxy = Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", port))
        val c = URL(url).openConnection(proxy) as HttpURLConnection
        c.connectTimeout = connectTimeout
        c.readTimeout = readTimeout
        c.instanceFollowRedirects = false
        c.useCaches = false
        c.setRequestProperty("Cache-Control", "no-cache, no-store")
        c.setRequestProperty("User-Agent", "KARA-VPN/3.0")
        return c
    }

    private fun probe(port: Int, url: String, expected: Int, timeoutMs: Int): HttpProbe {
        var c: HttpURLConnection? = null
        val t0 = System.nanoTime()
        return try {
            c = openProxy(port, url, timeoutMs, timeoutMs)
            val code = c.responseCode
            if (code == expected || code in 200..299 && expected == 200) {
                HttpProbe(true, ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L).toInt(), "")
            } else HttpProbe(false, 0, "HTTP_$code")
        } catch (e: Exception) {
            HttpProbe(false, 0, e.javaClass.simpleName + (e.message?.let { ":${it.take(60)}" } ?: ""))
        } finally {
            try { c?.disconnect() } catch (_: Throwable) {}
        }
    }

    private fun body(port: Int, url: String, timeoutMs: Int, maxChars: Int = 8192): String? {
        var c: HttpURLConnection? = null
        return try {
            c = openProxy(port, url, timeoutMs, timeoutMs)
            if (c.responseCode !in 200..299) return null
            c.inputStream.bufferedReader().use { r ->
                val sb = StringBuilder()
                val buf = CharArray(1024)
                while (sb.length < maxChars) {
                    val n = r.read(buf, 0, minOf(buf.size, maxChars - sb.length))
                    if (n < 0) break
                    sb.append(buf, 0, n)
                }
                sb.toString()
            }
        } catch (_: Exception) { null } finally {
            try { c?.disconnect() } catch (_: Throwable) {}
        }
    }

    /**
     * Reads the candidate's real exit IP + country through the temporary loopback proxy.
     * Cloudflare trace plus independent IP+country JSON providers are queried in parallel so
     * a blocked Cloudflare endpoint on the carrier path does not hide a working proxy's country.
     */
    private fun readExit(port: Int, timeoutMs: Int): Pair<String, String?>? {
        val urls = listOf(
            "https://cp.cloudflare.com/cdn-cgi/trace",
            "https://1.1.1.1/cdn-cgi/trace",
            "https://www.cloudflare.com/cdn-cgi/trace",
            "https://1.0.0.1/cdn-cgi/trace"
        ) + TunnelVerifier.exitJsonUrls
        val perTry = timeoutMs.coerceIn(1_600, 6_000)
        val pool = Executors.newFixedThreadPool(minOf(urls.size, 8))
        try {
            val futures = urls.map { url ->
                pool.submit(Callable {
                    try {
                        val text = body(port, url, perTry, 4096) ?: return@Callable null
                        if (url.contains("/cdn-cgi/trace")) {
                            val ip = Regex("(?m)^ip=([^\\r\\n]+)$").find(text)?.groupValues?.get(1)?.trim()
                            if (ip.isNullOrBlank()) null
                            else ip to Regex("(?m)^loc=([A-Za-z]{2})$").find(text)?.groupValues?.get(1)?.uppercase()
                        } else {
                            TunnelVerifier.parseExitJson(text)
                        }
                    } catch (_: Exception) { null }
                })
            }
            val deadline = System.currentTimeMillis() + perTry + 1_500L
            var ipOnly: Pair<String, String?>? = null
            for (f in futures) {
                val remaining = deadline - System.currentTimeMillis()
                if (remaining <= 0L) break
                val res = try { f.get(remaining, TimeUnit.MILLISECONDS) } catch (_: Exception) { null } ?: continue
                if (!res.second.isNullOrBlank()) return res
                if (ipOnly == null) ipOnly = res
            }
            return ipOnly
        } finally {
            pool.shutdownNow()
        }
    }

    private fun downloadMbps(port: Int, bytes: Int, timeoutMs: Int): Double {
        val deadline = System.currentTimeMillis() + timeoutMs.coerceAtLeast(2_000)
        var best = 0.0
        for (target in TunnelVerifier.downloadTargets) {
            val remaining = deadline - System.currentTimeMillis()
            if (remaining < 1_200) break
            val perTry = minOf(remaining, 2_800L).toInt()
            val mbps = downloadOnce(port, target, bytes, perTry)
            if (mbps > best) best = mbps
            if (best >= 0.05) return best
        }
        return best
    }

    private fun downloadOnce(port: Int, target: TunnelVerifier.DownloadTarget, bytes: Int, timeoutMs: Int): Double {
        var c: HttpURLConnection? = null
        var total = 0
        val t0 = System.nanoTime()
        try {
            val sep = if (target.url.contains('?')) "&" else "?"
            val url = target.url + sep + "saeed=local-" + System.nanoTime()
            c = openProxy(port, url, minOf(timeoutMs, 4_000), timeoutMs)
            c.setRequestProperty("Accept-Encoding", "identity")
            if (target.useRange) c.setRequestProperty("Range", "bytes=0-" + (bytes - 1))
            if (c.responseCode !in 200..299) return 0.0
            c.inputStream.use { inp ->
                val buf = ByteArray(16 * 1024)
                while (total < bytes) {
                    val n = try {
                        inp.read(buf, 0, minOf(buf.size, bytes - total))
                    } catch (_: Exception) { -1 }
                    if (n < 0) break
                    if (n > 0) total += n
                }
            }
        } catch (_: Exception) {
            // Keep whatever part of the sample was already received.
        } finally {
            try { c?.disconnect() } catch (_: Throwable) {}
        }
        val sec = (System.nanoTime() - t0) / 1e9
        if (sec <= 0.05 || total < 8_192) return 0.0
        if (total < (bytes * 0.8).toInt() && sec < 0.8) return 0.0
        return total * 8.0 / sec / 1e6
    }

    private fun waitPort(port: Int, timeoutMs: Int = 6000): Boolean {
        val end = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < end) {
            try {
                Socket().use { it.connect(InetSocketAddress("127.0.0.1", port), 250) }
                return true
            } catch (_: Exception) {
                try { Thread.sleep(120) } catch (_: InterruptedException) { return false }
            }
        }
        return false
    }

    private fun freePort(): Int = try {
        ServerSocket(0, 0, InetAddress.getByName("127.0.0.1")).use { it.localPort }
    } catch (_: Exception) { 24000 + (System.nanoTime() % 1000).toInt() }

    private fun failure(reason: String, detail: String = reason, latencyMs: Int = 0) =
        LocalProbeResult(false, latencyMs, 0.0, null, null, reason, detail, 0, 2)

    suspend fun test(
        ctx: Context, server: Server, directIp: String?,
        timeoutMs: Int = 4500, shouldStop: () -> Boolean = { false }
    ): LocalProbeResult = coreLock.withLock {
        testInternal(ctx, server, directIp, timeoutMs, shouldStop)
    }

    private suspend fun testInternal(
        ctx: Context, server: Server, directIp: String?,
        timeoutMs: Int = 4500, shouldStop: () -> Boolean = { false }
    ): LocalProbeResult =
        withContext(Dispatchers.IO) {
            fun stopped() = shouldStop() || Engine.status.value != Status.Disconnected || Engine.wireGuardSession
            // Never run a second local core while the real VPN is connecting/connected, and
            // never create a VpnService/TUN/notification from this path.
            if (Engine.status.value != Status.Disconnected || Engine.wireGuardSession) {
                return@withContext failure("vpn_active")
            }
            if (server.protocol == "WireGuard") return@withContext failure("unsupported_wireguard")
            // Parsing/constructing the config JSON must never escape as an Error
            // (StackOverflowError from deeply nested input, OutOfMemoryError): those bypass
            // `catch (e: Exception)` below and would kill the worker process.
            val cfg = try { configFor(server, freePort()) } catch (_: Throwable) { null }
                ?: return@withContext failure("config_invalid")
            val port = try {
                cfg.getJSONArray("inbounds").getJSONObject(0).getInt("listen_port")
            } catch (_: Throwable) {
                return@withContext failure("config_invalid")
            }
            var srv: CommandServer? = null
            var reloaded = false
            var gateHeld = false
            try {
                if (Engine.status.value != Status.Disconnected || Engine.wireGuardSession) {
                    return@withContext failure("vpn_active")
                }
                LibboxRuntime.ensure(ctx)
                // libbox has exactly ONE process-wide `command.sock`; never bind while the
                // tunnel core owns it (its close() would unlink our socket and vice versa).
                if (!LibboxGate.tryAcquire(LibboxGate.TESTER_WAIT_MS)) {
                    return@withContext failure("vpn_active", "هستهٔ تونل مشغول است؛ چند لحظه بعد دوباره")
                }
                gateHeld = true
                // Re-check AFTER taking the gate: the tunnel sets Connecting *before* it claims
                // the gate, so Disconnected here proves no tunnel core is starting right now.
                if (Engine.status.value != Status.Disconnected || Engine.wireGuardSession) {
                    return@withContext failure("vpn_active")
                }
                val s = CommandServer(Handler(), LocalPlatform(ctx))
                srv = s
                s.start()
                val ov = OverrideOptions()
                ov.includePackage = StringArray(emptyList())
                ov.excludePackage = StringArray(emptyList())
                s.startOrReloadService(cfg.toString(), ov)
                reloaded = true
                if (!waitPort(port)) return@withContext failure("local_proxy_not_ready")
                if (stopped()) return@withContext failure("cancelled")
                // Real HTTPS through the candidate, testing several connectivity-check endpoints
                // in parallel. Requiring cp.cloudflare.com alone rejected working proxies on
                // carriers where that host is blocked; now any reachable 204/200 endpoint passes
                // and the real exit-IP check remains the final gate.
                val probeTargets = listOf(
                    "https://cp.cloudflare.com/generate_204" to 204,
                    "https://www.gstatic.com/generate_204" to 204,
                    "https://www.google.com/generate_204" to 204,
                    "https://www.msftconnecttest.com/connecttest.txt" to 200
                )
                val probeResults = coroutineScope {
                    // awaitAll tail is bounded by the slowest target: primary
                    // canaries get the full budget, fallbacks only 3s.
                    probeTargets.mapIndexed { idx, (url, expected) ->
                        async(Dispatchers.IO) {
                            probe(port, url, expected, if (idx < 2) timeoutMs else minOf(timeoutMs, 3_000))
                        }
                    }.awaitAll()
                }
                if (stopped()) return@withContext failure("cancelled")
                val okProbes = probeResults.filter { it.ok }
                if (okProbes.isEmpty()) {
                    return@withContext failure("https_failed:" + probeResults.joinToString(",") { it.reason.ifBlank { "no_response" }.take(32) })
                }
                val probesOk = okProbes.size.coerceAtMost(2)
                val latency = (okProbes.map { it.ms }.sum().toDouble() / okProbes.size).toInt().coerceAtLeast(1)
                if (latency > MAX_USABLE_DELAY_MS) {
                    return@withContext failure("too_slow:${latency}ms", "میانگین ${latency}ms بیش از حد مجاز", latency)
                }
                if (stopped()) return@withContext failure("cancelled")
                val exit = readExit(port, timeoutMs)
                    ?: return@withContext failure("exit_ip_unreadable", "IP خروجی از داخل پروکسی موقت خوانده نشد", latency)
                val exitIp = exit.first
                val country = exit.second
                if (exitIp.isBlank()) {
                    return@withContext failure("exit_ip_unreadable", "پاسخ ارائه‌دهنده فاقد IP بود", latency)
                }
                if (!directIp.isNullOrBlank() && directIp == exitIp) {
                    return@withContext failure("exit_ip_same", "IP خروجی $exitIp با IP مستقیم یکی است", latency)
                }
                if (stopped()) return@withContext failure("cancelled")
                // Two real HTTPS probes and a verified distinct exit IP prove the proxy path.
                // The sample download is best-effort: public speed hosts are blocked/throttled
                // on some carriers and must not turn a working proxy into a false failure.
                val mbps = downloadMbps(port, SAMPLE_BYTES, 5_000).takeIf { it >= 0.05 } ?: 0.0
                val speedText = if (mbps > 0.0) " · دانلود ${"%.1f".format(java.util.Locale.US, mbps)} Mbps" else ""
                val detail = "HTTPS ${okProbes.size}× OK · ${latency}ms · IP $exitIp" +
                    (country?.let { " ($it)" } ?: "") + speedText
                LocalProbeResult(true, latency, mbps, exitIp, country, "", detail, probesOk, 2)
            } catch (e: Exception) {
                failure("proxy_error:${e.javaClass.simpleName}", "خطای هستهٔ محلی: ${e.message?.take(160) ?: ""}")
            } catch (t: Throwable) {
                // Errors (StackOverflowError/OutOfMemoryError from deep JSON or the core) must
                // not escape this boundary and kill the process; finally still closes the core.
                failure("proxy_error:${t.javaClass.simpleName}", "خطای هستهٔ محلی: ${t.message?.take(160) ?: ""}")
            } finally {
                try { if (reloaded) srv?.closeService() } catch (_: Throwable) {}
                try { srv?.close() } catch (_: Throwable) {}
                if (gateHeld) { LibboxGate.release(); gateHeld = false }
            }
        }

    private class BatchHandler(private val expectedGroups: Set<String>) : CommandClientHandler {
        private val lock = Any()
        private val delays = HashMap<Int, Int>()
        private val seen = HashSet<String>()

        override fun clearLogs() {}
        override fun connected() {}
        override fun disconnected(message: String) {}
        override fun initializeClashMode(modeList: StringIterator, currentMode: String) {}
        override fun setDefaultLogLevel(level: Int) {}
        override fun updateClashMode(newMode: String) {}
        override fun writeConnectionEvents(events: ConnectionEvents) {}
        override fun writeLogs(messageList: LogIterator) {
            // Same loopback shipping as the tunnel service — lets us compare the
            // no-TUN test core's logs against the tunnel core's during diagnosis.
            try {
                val sb = StringBuilder()
                while (messageList.hasNext()) sb.append(messageList.next()).append('\n')
                if (sb.isNotEmpty()) CrashReporter.log("TESTER " + sb)
            } catch (_: Throwable) {}
        }
        override fun writeStatus(message: StatusMessage) {}
        override fun writeGroups(message: OutboundGroupIterator) {
            try {
                while (message.hasNext()) {
                    val g = message.next()
                    val tag = g.getTag()
                    if (tag !in expectedGroups) continue
                    val items = g.getItems()
                    synchronized(lock) {
                        var any = false
                        while (items.hasNext()) {
                            val item = items.next()
                            val idx = item.getTag().removePrefix("s").toIntOrNull() ?: continue
                            delays[idx] = item.getURLTestDelay()
                            any = true
                        }
                        if (any) seen.add(tag)
                    }
                }
            } catch (_: Throwable) {}
        }

        fun snapshot(): Pair<Map<Int, Int>, Set<String>> = synchronized(lock) {
            delays.toMap() to seen.toSet()
        }
    }

    /**
     * Bulk real HTTPS verification without creating a TUN: one temporary sing-box core holds
     * one to three URL-test groups of at most 24 candidates each (48-72 total), triggered
     * a few hundred milliseconds apart so sing-box probes the whole batch in parallel. Positive
     * delays (<= MAX_USABLE_DELAY_MS) are genuine proxy successes. Exit IP / country / speed
     * are verified separately only on these passers so heavy probes are never spent on dead
     * candidates.
     */
    /** URL-test group size is deliberately modest: 24 parallel TLS tunnels is far more reliable on mobile carriers than 48–64. */
    private const val MAX_GROUP_ITEMS = 24

    suspend fun testBatch(
        ctx: Context, servers: List<Server>, timeoutMs: Int = 12_000,
        shouldStop: () -> Boolean = { false }, shards: Int = 1
    ): List<Pair<Server, LocalProbeResult>> = coreLock.withLock {
        testBatchInternal(ctx, servers, timeoutMs, shards, shouldStop)
    }

    private suspend fun testBatchInternal(
        ctx: Context, servers: List<Server>, timeoutMs: Int,
        shards: Int, shouldStop: () -> Boolean
    ): List<Pair<Server, LocalProbeResult>> = withContext(Dispatchers.IO) {
        fun stopped() = shouldStop() || Engine.status.value != Status.Disconnected || Engine.wireGuardSession
        if (stopped()) return@withContext emptyList()
        // Shared with the catch/finally below, so declared before the JSON-building try:
        // deeply nested share-link JSON must not escape as an Error (StackOverflowError /
        // OutOfMemoryError) and kill the worker process.
        val outbounds = JSONArray()
        val ordered = ArrayList<Server>()
        val groupTags = ArrayList<String>()
        var srv: CommandServer? = null
        var cli: CommandClient? = null
        var reloaded = false
        var gateHeld = false
        try {
            val groupsRequested = shards.coerceIn(1, 3)
            val maxItems = MAX_GROUP_ITEMS * groupsRequested
            for (s in servers) {
                if (ordered.size >= maxItems) break
                if (s.protocol == "WireGuard") continue
                val tag = "s" + ordered.size
                val ob = SingBoxConfig.outboundForTest(s, tag) ?: continue
                outbounds.put(ob)
                ordered.add(s)
            }
            if (ordered.isEmpty()) return@withContext emptyList()
            if (ordered.size == 1) {
                val only = ordered[0]
                return@withContext listOf(only to testInternal(ctx, only, null, minOf(timeoutMs, 6_000), shouldStop))
            }
            // Split into 1..3 URL-test groups (at most 24 per group).
            val groupCount = minOf(groupsRequested, (ordered.size + 15) / 16).coerceAtLeast(1)
            val perGroup = ((ordered.size + groupCount - 1) / groupCount).coerceIn(1, MAX_GROUP_ITEMS)
            var start = 0
            var gi = 0
            while (start < ordered.size) {
                val end = minOf(start + perGroup, ordered.size)
                val members = JSONArray()
                for (i in start until end) members.put("s$i")
                val gtag = "g$gi"
                val batchUrls = listOf(
                    "https://cp.cloudflare.com/generate_204",
                    "https://www.gstatic.com/generate_204",
                    "https://www.google.com/generate_204"
                )
                outbounds.put(JSONObject()
                    .put("type", "urltest").put("tag", gtag)
                    .put("outbounds", members)
                    .put("url", batchUrls[gi % batchUrls.size])
                    .put("interval", "600s").put("tolerance", 1))
                groupTags.add(gtag)
                start = end
                gi++
                if (gi >= 3) break
            }
            outbounds.put(JSONObject().put("type", "direct").put("tag", "direct"))
        } catch (_: Throwable) {
            // Deeply nested/oversized JSON from a share link must not escape as an Error.
            return@withContext emptyList()
        }
        val cfg = JSONObject()
            .put("log", JSONObject().put("level", "error"))
            .put("dns", JSONObject()
                .put("servers", JSONArray().put(JSONObject().put("type", "local").put("tag", "local")))
                .put("final", "local").put("strategy", "ipv4_only"))
            .put("outbounds", outbounds)
            .put("route", JSONObject().put("final", groupTags.first()).put("default_domain_resolver", "local"))
        try {
            LibboxRuntime.ensure(ctx)
            // Same single process-wide `command.sock` as the tunnel core: never overlap.
            if (!LibboxGate.tryAcquire(LibboxGate.TESTER_WAIT_MS)) {
                return@withContext ordered.map { it to failure("vpn_active", "هستهٔ تونل مشغول است؛ چند لحظه بعد دوباره") }
            }
            gateHeld = true
            if (Engine.status.value != Status.Disconnected || Engine.wireGuardSession) {
                return@withContext ordered.map { it to failure("vpn_active") }
            }
            val s = CommandServer(Handler(), LocalPlatform(ctx))
            srv = s
            s.start()
            val ov = OverrideOptions()
            ov.includePackage = StringArray(emptyList())
            ov.excludePackage = StringArray(emptyList())
            s.startOrReloadService(cfg.toString(), ov)
            reloaded = true
            val handler = BatchHandler(groupTags.toSet())
            val opt = CommandClientOptions()
            opt.addCommand(Libbox.CommandGroup)
            // Same as the tunnel client: without CommandLog writeLogs() never fires and the
            // no-TUN core stays silent during diagnosis.
            opt.addCommand(Libbox.CommandLog)
            opt.setStatusInterval(1_000_000_000L)
            val c = CommandClient(handler, opt)
            c.connect()
            cli = c
            val warmup = System.currentTimeMillis() + 350L
            while (System.currentTimeMillis() < warmup) {
                if (stopped()) return@withContext emptyList()
                Thread.sleep(50)
            }
            for ((i, gtag) in groupTags.withIndex()) {
                if (stopped()) return@withContext emptyList()
                if (i > 0) {
                    val gap = System.currentTimeMillis() + 450L
                    while (System.currentTimeMillis() < gap) {
                        if (stopped()) return@withContext emptyList()
                        Thread.sleep(50)
                    }
                }
                try { c.urlTest(gtag) } catch (_: Throwable) {}
            }
            val end = System.currentTimeMillis() + timeoutMs
            while (System.currentTimeMillis() < end) {
                if (stopped()) return@withContext emptyList()
                val (snap, _) = handler.snapshot()
                if (snap.size >= ordered.size && snap.values.all { it in 1..MAX_USABLE_DELAY_MS }) break
                Thread.sleep(150)
            }
            if (stopped()) return@withContext emptyList()
            val (snap, seen) = handler.snapshot()
            if (seen.isEmpty()) {
                return@withContext ordered.map { item ->
                    item to failure("batch_no_results", "گروه آزمون گروهی پاسخی گزارش نکرد")
                }
            }
            ordered.mapIndexed { idx, item ->
                val d = snap[idx] ?: 0
                val ok = d in 1..MAX_USABLE_DELAY_MS
                item to if (ok) {
                    LocalProbeResult(true, d, 0.0, null, null, "",
                        "عبور واقعی HTTPS (آزمون گروهی ${ordered.size} سرور)", 1, 1)
                } else if (d > MAX_USABLE_DELAY_MS) {
                    failure("batch_too_slow", "پاسخ گروهی کند بود", d)
                } else {
                    failure("batch_https_failed", "پاسخ HTTPS معتبر در ${timeoutMs}ms دریافت نشد")
                }
            }
        } catch (e: Exception) {
            ordered.map { item ->
                item to failure("batch_error:${e.javaClass.simpleName}", e.message?.take(140).orEmpty())
            }
        } catch (t: Throwable) {
            // Errors (StackOverflowError/OutOfMemoryError from deep JSON or the core) must not
            // escape this boundary and kill the worker process; finally still closes both ends.
            ordered.map { item ->
                item to failure("batch_error:${t.javaClass.simpleName}", t.message?.take(140).orEmpty())
            }
        } finally {
            try { cli?.disconnect() } catch (_: Throwable) {}
            try { if (reloaded) srv?.closeService() } catch (_: Throwable) {}
            try { srv?.close() } catch (_: Throwable) {}
            if (gateHeld) { LibboxGate.release(); gateHeld = false }
        }
    }
}
