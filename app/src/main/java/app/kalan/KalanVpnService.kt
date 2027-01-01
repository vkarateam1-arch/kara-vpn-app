package app.kalan

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import androidx.core.app.NotificationCompat
import io.nekohasekai.libbox.CommandClient
import io.nekohasekai.libbox.CommandClientHandler
import io.nekohasekai.libbox.CommandClientOptions
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.LogIterator
import io.nekohasekai.libbox.OutboundGroupIterator
import io.nekohasekai.libbox.StatusMessage
import io.nekohasekai.libbox.ConnectionEvents
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.ConnectionOwner
import io.nekohasekai.libbox.ExchangeContext
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LocalDNSTransport
import io.nekohasekai.libbox.NetworkInterface
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.SetupOptions
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.SystemProxyStatus
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.HttpURLConnection
import java.net.URL
import java.net.InetAddress
import java.net.NetworkInterface as JNetworkInterface

fun fmtRate(b: Long): String = when {
    b < 1024 -> "$b B/s"
    b < 1024 * 1024 -> "%.1f KB/s".format(b / 1024.0)
    else -> "%.2f MB/s".format(b / 1048576.0)
}

/** Shared state between the VPN service and the UI. */
object Engine {
    /** Servers in tag order s0..sN of the running urltest group (set by the ViewModel before start). */
    @Volatile var group: List<Server> = emptyList()
    /** How many leading entries of [group] are actually covered by auto/standby urltests. */
    @Volatile var testedCount: Int = Int.MAX_VALUE
    /** Latest sanitized per-server rejection reasons (TCP/TLS/too-slow/HTTPS/config) for diagnostics. */
    val failureReasons = MutableStateFlow<Map<String, String>>(emptyMap())
    val up = MutableStateFlow(0L)        // bytes/s
    val down = MutableStateFlow(0L)      // bytes/s
    val delays = MutableStateFlow<Map<String, Int>>(emptyMap())   // server.id -> real urltest delay (ms); -1 = tested dead
    val active = MutableStateFlow<String?>(null)                  // server.id currently selected by urltest
    @Volatile var autoTestRequestedAt: Long = 0L
    @Volatile var standbyTestRequestedAt: Long = 0L
    val invalidIds: MutableSet<String> = java.util.concurrent.ConcurrentHashMap.newKeySet()
    val status = MutableStateFlow(Status.Disconnected)
    val error = MutableStateFlow<String?>(null)
    val since = MutableStateFlow(0L)
    @Volatile var startedAt: Long = 0L   // when the current connect/reload began (for "tests have settled" logic)
    val upTotal = MutableStateFlow(0L)    // bytes sent / received in the current session (shown in stats)
    val downTotal = MutableStateFlow(0L)
    @Volatile var alwaysOn: Boolean? = null     // system "Always-on VPN" / "Block connections without VPN" (kill switch), when known
    @Volatile var lockdown: Boolean? = null
    @Volatile var mainSel: String? = null
    /** Selected country for the current connection; reloads/auto-failover stay inside it. */
    @Volatile var countryCode: String = ""
    val event = MutableStateFlow<String?>(null)    // short human-readable notice ("switched to a backup server")
    val alive = MutableStateFlow(-1)     // how many outbounds of the urltest group currently answer (-1 = unknown)
    @Volatile var wireGuardSession = false         // true while WireGuard is connecting or active
    // SAEEDVPN_OPERATOR_RELATIVE_REAL_SPEED_V2
    val speedByServer = MutableStateFlow<Map<String, Double>>(emptyMap())
    val operatorSpeedMbps = MutableStateFlow(0.0)
    val speedCompareBusy = MutableStateFlow(false)
    val speedCompareDone = MutableStateFlow(false)
    val speedCompareMessage = MutableStateFlow<String?>(null)
}

/** Stable WireGuard tunnel identity shared by the ViewModel and Quick Settings tile. */
class KTunnel : com.wireguard.android.backend.Tunnel {
    override fun getName() = "kalan" // keep the existing tunnel key for upgrade compatibility
    override fun onStateChange(newState: com.wireguard.android.backend.Tunnel.State) {
        if (newState == com.wireguard.android.backend.Tunnel.State.DOWN) {
            Engine.wireGuardSession = false
            Engine.status.value = Status.Disconnected
            Engine.since.value = 0L
        }
    }
}

class StringArray(items: List<String>) : StringIterator {
    private val iter = items.iterator()
    private val n = items.size
    override fun len(): Int = n
    override fun hasNext(): Boolean = iter.hasNext()
    override fun next(): String = iter.next()
}

class InterfaceArray(items: List<NetworkInterface>) : NetworkInterfaceIterator {
    private val iter = items.iterator()
    override fun next(): NetworkInterface = iter.next()
    override fun hasNext(): Boolean = iter.hasNext()
}

/** Resolves names through the underlying (non-VPN) network so DNS never loops into our own tunnel. */
class LocalResolver(private val networks: () -> List<Network>) : LocalDNSTransport {
    companion object {
        // A bounded pool: a single DNS lookup is a blocking syscall; running them all on one
        // thread serialises the whole core behind one slow resolver, while an unbounded pool
        // lets a hostile list exhaust threads. 8 is plenty for the hot urltest group.
        private val executor: java.util.concurrent.ExecutorService =
            java.util.concurrent.Executors.newFixedThreadPool(8) { r ->
                Thread(r, "KALAN-dns").apply { isDaemon = true }
            }
        /** Upper bound for one platform lookup; see [lookup]. */
        private const val DNS_TIMEOUT_MS = 8_000L
    }

    override fun raw(): Boolean = false

    /**
     * CONTRACT: libbox reads this [ExchangeContext] as soon as [lookup] RETURNS — the Go side
     * waits for the JNI call to come back, not for a later `Success()`. Answering from a pool
     * thread after returning made every result arrive too late: the core always read an empty
     * address list (`lookup <server-domain>: empty result`, 644x in one MCI session), its own
     * proxy endpoints became unresolvable and the urltest reported "عبور نمیده". The query is
     * therefore completed before returning, bounded by [DNS_TIMEOUT_MS] so one dead resolver
     * cannot pin a core goroutine forever.
     */
    override fun lookup(ctx: ExchangeContext, network: String, domain: String) {
        var tried = 0
        val answer = try {
            executor.submit(java.util.concurrent.Callable {
                for (candidate in networks()) {
                    tried++
                    try {
                        val addresses = candidate.getAllByName(domain).filter {
                            when (network) {
                                "ip4" -> it is Inet4Address
                                "ip6" -> it is Inet6Address
                                else -> true
                            }
                        }
                        if (addresses.isNotEmpty()) {
                            return@Callable addresses.mapNotNull { it.hostAddress }.joinToString("\n")
                        }
                    } catch (_: Exception) {
                        // Try the next non-VPN network; never recurse into the VPN's own DNS.
                    }
                }
                null
            }).get(DNS_TIMEOUT_MS, java.util.concurrent.TimeUnit.MILLISECONDS)
        } catch (_: java.util.concurrent.TimeoutException) {
            // ETIMEDOUT (110 on Android/bionic): a retryable failure, unlike NXDOMAIN which the
            // core would cache and keep failing on for the rest of the urltest interval.
            CrashReporter.log("DIAG dns-lookup net=$network domain=$domain -> timeout nets=$tried")
            ctx.errnoCode(110)
            return
        } catch (_: Throwable) {
            CrashReporter.log("DIAG dns-lookup net=$network domain=$domain -> error nets=$tried")
            ctx.errorCode(3)
            return
        }
        if (answer != null) {
            CrashReporter.log(
                "DIAG dns-lookup net=$network domain=$domain -> ok nets=$tried n=${answer.count { it == '\n' } + 1}"
            )
            ctx.success(answer)
        } else {
            CrashReporter.log("DIAG dns-lookup net=$network domain=$domain -> empty nets=$tried")
            ctx.errorCode(3)
        }
    }

    override fun exchange(ctx: ExchangeContext, message: ByteArray) { ctx.errorCode(2) }
}

class KalanVpnService : VpnService() {
    companion object {
        const val ACTION_START = "app.kalan.START"
        const val ACTION_STOP = "app.kalan.STOP"
        const val ACTION_COMPARE_SPEED = "app.kalan.COMPARE_OPERATOR_SPEED"
        // Promotes the service for sessions that run OUTSIDE this engine (WireGuard): without a
        // live notification the process is an ordinary background process and may be killed,
        // silently dropping the tunnel.
        const val ACTION_KEEPALIVE = "app.kalan.KEEPALIVE"
        // Drops ONLY the keep-alive foreground notification. Unlike ACTION_STOP this never
        // tears down a running engine or deletes the persisted session (a WireGuard attempt
        // that failed must not wipe the user's saved sing-box session).
        const val ACTION_UNKEEPALIVE = "app.kalan.UNKEEPALIVE"
        const val EXTRA_CONFIG = "config"
        private var setupDone = false
    }

    private val resourceLock = Any()
    @Volatile private var engineThread: Thread? = null
    @Volatile private var cleanupThread: Thread? = null
    @Volatile private var engineGen = 0
    @Volatile private var stopRequested = false
    private var server: CommandServer? = null
    private var client: CommandClient? = null
    /**
     * The [CommandServer] that currently owns [LibboxGate]. libbox has exactly one
     * process-wide `command.sock`, so the gate is released only by closing THIS instance:
     * a late cleanup from an older session can then never release a gate a newer session
     * has already taken (`gateServer === srv` fails), and a double release is impossible.
     */
    private var gateServer: CommandServer? = null
    private var tun: ParcelFileDescriptor? = null
    private var monitorCb: ConnectivityManager.NetworkCallback? = null
    @Volatile private var underlying: Network? = null
    @Volatile private var directTraceIp: String? = null
    @Volatile private var directTraceAt = 0L
    @Volatile private var lastRealProbeAt = 0L

    /** All usable physical networks, ordered with validated networks first; VPN networks are excluded. */
    private fun underlyingCandidates(): List<Network> {
        val cm = getSystemService(ConnectivityManager::class.java)
        return cm.allNetworks.mapNotNull { n ->
            val caps = cm.getNetworkCapabilities(n) ?: return@mapNotNull null
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) null
            else n to caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        }.sortedByDescending { it.second }.map { it.first }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent == null) {   // the system restarted us after killing the process: bring the tunnel back with the last session
            // Promote FIRST: loadSession() parses links and verifies a signed pool, which can take
            // longer than the 5 s startForegroundService budget on a cold start.
            if (!goForeground()) { stopSelf(); return START_NOT_STICKY }
            val saved = if (server == null && Engine.status.value == Status.Disconnected) loadSession() else null
            if (saved == null) { stopSelf(); return START_NOT_STICKY }
            startEngine(saved)
            return START_STICKY
        }
        val action = intent.action
        // ACTION_COMPARE_SPEED is also delivered via startForegroundService(); a service started
        // that way MUST call startForeground() within 5 s or the app crashes with
        // ForegroundServiceDidNotStartInTimeException when it is not already in the foreground.
        if (action == ACTION_COMPARE_SPEED) {
            if (!goForeground()) { stopSelf(); return START_NOT_STICKY }
            if (Engine.status.value != Status.Connected || server == null) {
                Engine.speedCompareMessage.value = "ابتدا VPN را با حالت خودکار متصل کنید"
                return START_STICKY
            }
            if (Engine.wireGuardSession) {
                Engine.speedCompareMessage.value = "مقایسه چندسروری در نشست WireGuard پشتیبانی نمی‌شود؛ از استخر sing-box استفاده کنید"
                return START_STICKY
            }
            if (!Engine.speedCompareBusy.value) {
                Engine.speedCompareBusy.value = true
                Engine.speedCompareDone.value = false
                Engine.speedByServer.value = emptyMap()
                Engine.operatorSpeedMbps.value = 0.0
                Engine.speedCompareMessage.value = "در حال اندازه‌گیری سرعت مستقیم اپراتور…"
                try { Thread({ runOperatorRelativeSpeedBenchmark() }, "KALAN-operator-speed").apply { isDaemon = true }.start() }
                catch (e: Exception) { Engine.speedCompareBusy.value = false; Engine.speedCompareMessage.value = "شروع آزمون ممکن نشد: ${e.message}" }
            }
            return START_STICKY
        }
        val cfg = intent.getStringExtra(EXTRA_CONFIG)
        if (action == ACTION_STOP) { stopEngine(); return START_NOT_STICKY }
        if (action == ACTION_KEEPALIVE) {
            // WireGuard keep-alive: promote + show a session notification, no engine involved.
            if (!goForeground()) { stopSelf(); return START_NOT_STICKY }
            try {
                getSystemService(NotificationManager::class.java)
                    .notify(2, buildNotif("WireGuard VPN فعال"))
            } catch (_: Throwable) {}
            return START_STICKY
        }
        if (action == ACTION_UNKEEPALIVE) {
            // May have arrived through startForegroundService(): promote first so the 5 s
            // budget is met either way, then drop the keep-alive only when no sing-box engine
            // owns the notification (never touch a running tunnel or its persisted session).
            if (!goForeground()) { stopSelf(); return START_NOT_STICKY }
            if (server == null && Engine.status.value == Status.Disconnected) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            return START_NOT_STICKY
        }
        if (action == ACTION_START && cfg != null) {
            // The VPN service must be promoted before doing any setup or network work.
            if (!goForeground()) { stopSelf(); return START_NOT_STICKY }
            if (server == null && Engine.status.value == Status.Disconnected) { saveSession(cfg); startEngine(cfg) }
            return START_STICKY
        }
        // Always-on / "Block connections without VPN": Android starts the service with the plain
        // VpnService.SERVICE_INTERFACE action and NO extras (AOSP Vpn.startAlwaysOnVpn()). The old
        // code fell through to stopSelf() here, so always-on VPN silently never established after
        // boot or after the user enabled it — and with lockdown on, the device simply had no
        // connectivity. Resume the last verified session instead.
        if (action == VpnService.SERVICE_INTERFACE || action == ACTION_START) {
            if (server != null && Engine.status.value != Status.Disconnected) return START_STICKY
            if (!goForeground()) { stopSelf(); return START_NOT_STICKY }
            val saved = loadSession()
            if (saved == null) {
                Engine.error.value = "اتصال خودکار ممکن نشد؛ یک بار برنامه را باز و وصل کنید"
                stopSelf(); return START_NOT_STICKY
            }
            startEngine(saved)
            return START_STICKY
        }
        stopSelf()
        return START_NOT_STICKY
    }

    private fun sessionFile() = java.io.File(filesDir, "last_session.json")

    private fun saveSession(cfg: String) {
        try {
            val links = org.json.JSONArray()
            Engine.group.forEach { links.put(it.raw) }
            // Persist only candidate share links. A serialized sing-box config is never
            // a trust anchor; loadSession() rebuilds it from the latest signed pool.
            sessionFile().writeText(org.json.JSONObject().put("version", 1).put("links", links).toString())
        } catch (_: Throwable) {}
    }

    private fun loadSession(): String? {
        return try {
            val o = org.json.JSONObject(sessionFile().readText())
            val ls = o.getJSONArray("links")
            val saved = (0 until ls.length()).mapNotNull { LinkParser.parse("POOL", ls.getString(it)) }
            if (saved.isEmpty()) null
            else {
                // A saved session is not a trust anchor. Resume only if its candidates still occur in
                // the latest signed pool OR were really HTTPS-proven by this phone's local tester.
                val trusted = BackendClient.loadVerifiedCachedPool(this)?.take(CORE_POOL_SIZE)?.map { it.first }.orEmpty()
                val allowedIds = trusted.map { it.id }.toSet() + LocalStore.provenIds(this)
                if (allowedIds.isEmpty()) null
                else {
                    val resumed = saved.filter { it.id in allowedIds }
                    if (resumed.isEmpty()) null
                    else {
                        val built = SingBoxConfig.build(resumed, null, SplitTunnel.load(this))
                        Engine.group = built.used
                        Engine.testedCount = built.testedCount
                        built.json
                    }
                }
            }
        } catch (_: Throwable) { null }
    }

    /**
     * Builds a config from the NEXT batch of signed-pool candidates (excluding servers already
     * in the running group and ones marked dead this session), without assigning any Engine
     * state — the caller commits it only after the core accepted the reload.
     *
     * Operators such as MCI (همراه اول) block whole slices of the public pool: without this the
     * app gave up after a single 24 s attempt and the user had to tap retry by hand.
     */
    private fun nextBatchConfig(): Built? {
        return try {
            val used = Engine.group.map { it.id }.toSet()
            val dead = Engine.invalidIds + Engine.delays.value.filterValues { it <= 0 }.keys
            val trusted = BackendClient.loadVerifiedCachedPool(this)
                ?.mapNotNull { p -> p.first.takeIf { it.id !in used && it.id !in dead } }
                .orEmpty()
            if (trusted.isEmpty()) null
            else {
                val built = SingBoxConfig.build(trusted, null, SplitTunnel.load(this))
                if (built.used.isEmpty()) null else built
            }
        } catch (_: Throwable) { null }
    }

    @Volatile private var lastSwitch = 0L

    private fun event(msg: String) {
        Engine.event.value = msg
        Thread {
            try { Thread.sleep(12_000) } catch (_: InterruptedException) {}
            if (Engine.event.value == msg) Engine.event.value = null
        }.start()
    }

    private fun switchMain(tag: String, msg: String) {
        Thread {
            try {
                val c = client ?: return@Thread
                c.selectOutbound("main", tag)
                Engine.mainSel = tag
                event(msg)
            } catch (_: Throwable) {}
        }.start()
    }

    /** Requests a real sing-box URL test and records when this group's result can be judged complete. */
    private fun requestUrlTest(tag: String) {
        val c = client ?: return
        val now = System.currentTimeMillis()
        when (tag) {
            "auto", "auto2" -> {
                if (now - Engine.autoTestRequestedAt < 3_000L) return
                Engine.autoTestRequestedAt = now
            }
            "standby" -> {
                if (now - Engine.standbyTestRequestedAt < 5_000L) return
                Engine.standbyTestRequestedAt = now
            }
            else -> return
        }
        try {
            c.urlTest(tag)
            CrashReporter.log("DIAG urlTest-$tag sent")
        } catch (t: Throwable) {
            CrashReporter.log("DIAG urlTest-$tag FAILED: $t")
        }
    }

    private fun directExitIp(): String? {
        val now = System.currentTimeMillis()
        if (directTraceAt > 0L && now - directTraceAt < 10 * 60_000L) return directTraceIp
        val net = underlying ?: underlyingCandidates().firstOrNull()
        // No physical network available: probing now would ride the default route — i.e. our
        // own tunnel — and report the TUN exit as the "carrier" IP, so verifyReal would compare
        // the exit with itself and fail a perfectly healthy connection (and the benchmark below
        // would measure the proxy as if it were the direct path). Return the cached carrier IP
        // or null; verifyReal skips the direct-IP comparison entirely when it is null.
        if (net == null) return directTraceIp
        val info = try { TunnelVerifier.exitTrace(net, 4500) } catch (_: Exception) { null }
        if (info != null && info.ip.isNotBlank()) {
            directTraceIp = info.ip
            directTraceAt = now
            return info.ip
        }
        return directTraceIp
    }

    /**
     * Verify actual HTTPS traffic through the newly-created TUN, using independent providers.
     * The lightweight check runs every watchdog tick; once a minute it is upgraded to a real
     * verification (readable exit IP that differs from the direct carrier IP + 128 KiB sample).
     */
    private fun probeTunnel(timeoutMs: Int = MAX_USABLE_DELAY_MS): Boolean {
        if (!TunnelVerifier.check(timeoutMs)) return false
        val now = System.currentTimeMillis()
        if (now - lastRealProbeAt >= 60_000L) {
            lastRealProbeAt = now
            val real = try {
                TunnelVerifier.verifyReal(directExitIp(), timeoutMs, expectedCountry = Engine.countryCode.ifBlank { null })
            } catch (_: Exception) {
                TunnelVerifier.Result(false, "real verification error")
            }
            if (!real.success) return false
        }
        return true
    }

    /**
     * Real operator-relative benchmark. Direct samples are bound to the physical underlay
     * Network; candidate samples use the app's normal route through exactly one selected
     * sing-box outbound. A candidate is discarded unless its observed public egress IP
     * differs from the direct carrier IP.
     */
    // SAEEDVPN_SPEED_DIAGNOSTICS_V2: preserve the exact DNS/TLS/HTTP failure reason.
    private fun fetchPublicIpDetailed(network: Network?): Pair<String?, String?> {
        var connection: HttpURLConnection? = null
        var directError: String? = null
        try {
            val url = URL("https://www.cloudflare.com/cdn-cgi/trace?kalan=${System.nanoTime()}")
            connection = (network?.openConnection(url) ?: url.openConnection()) as HttpURLConnection
            connection.connectTimeout = 8_000
            connection.readTimeout = 8_000
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.setRequestProperty("Cache-Control", "no-store, no-cache")
            connection.setRequestProperty("User-Agent", "KARA-VPN/3.0")
            val code = connection.responseCode
            if (code !in 200..299) {
                directError = "HTTP_$code"
            } else {
                val body = connection.inputStream.bufferedReader().use { it.readText().take(16_384) }
                val ip = Regex("(?m)^ip=([^\r\n]+)$").find(body)?.groupValues?.get(1)?.trim()
                if (!ip.isNullOrBlank()) return ip to null
                directError = "TRACE_RESPONSE_HAS_NO_IP"
            }
        } catch (e: Exception) {
            directError = "${e.javaClass.simpleName}: ${e.message ?: "no detail"}"
        } finally {
            try { connection?.disconnect() } catch (_: Throwable) {}
        }
        // Cloudflare trace blocked/unreachable: alternate HTTPS providers returning both IP and country.
        val fallback = try { TunnelVerifier.exitTrace(network, 4_500) } catch (_: Exception) { null }
        if (fallback != null && fallback.ip.isNotBlank()) return fallback.ip to null
        return null to (directError ?: "TRACE_RESPONSE_HAS_NO_IP")
    }

    private fun fetchPublicIp(network: Network?): String? = fetchPublicIpDetailed(network).first

    /** Download a known amount of real HTTPS data and calculate Mbps from bytes/time. */
    private fun downloadMbps(network: Network?, byteCount: Long = 2_000_000L): Double {
        var connection: HttpURLConnection? = null
        try {
            val url = URL("https://speed.cloudflare.com/__down?bytes=$byteCount&kalan=${System.nanoTime()}")
            connection = (network?.openConnection(url) ?: url.openConnection()) as HttpURLConnection
            connection.connectTimeout = 15_000
            connection.readTimeout = 22_000
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.setRequestProperty("Cache-Control", "no-store, no-cache")
            connection.setRequestProperty("Pragma", "no-cache")
            connection.setRequestProperty("User-Agent", "KARA-VPN/3.0")
            val started = System.nanoTime()
            val response = connection.responseCode
            if (response !in 200..299) throw java.io.IOException("HTTP $response")
            var received = 0L
            val deadline = android.os.SystemClock.elapsedRealtime() + 26_000L
            connection.inputStream.use { input ->
                val buffer = ByteArray(64 * 1024)
                while (received < byteCount && android.os.SystemClock.elapsedRealtime() < deadline) {
                    val count = input.read(buffer, 0, minOf(buffer.size.toLong(), byteCount - received).toInt())
                    if (count < 0) break
                    if (count > 0) received += count
                }
            }
            val elapsedSeconds = (System.nanoTime() - started) / 1_000_000_000.0
            if (received < (byteCount * 0.90).toLong() || elapsedSeconds <= 0.08) {
                throw java.io.IOException("نمونه ناقص بود: $received از $byteCount بایت")
            }
            return received * 8.0 / elapsedSeconds / 1_000_000.0
        } finally {
            try { connection?.disconnect() } catch (_: Throwable) {}
        }
    }

    private fun awaitSelectedOutbound(serverId: String, tag: String, timeoutMs: Long = 10_000L): Boolean {
        val deadline = android.os.SystemClock.elapsedRealtime() + timeoutMs
        while (android.os.SystemClock.elapsedRealtime() < deadline) {
            if (Engine.status.value != Status.Connected) return false
            if (Engine.mainSel == tag && Engine.active.value == serverId) {
                try { Thread.sleep(900) } catch (_: InterruptedException) { return false }
                return Engine.status.value == Status.Connected && Engine.mainSel == tag && Engine.active.value == serverId
            }
            try { Thread.sleep(250) } catch (_: InterruptedException) { return false }
        }
        return false
    }

    private fun persistOperatorSpeedReport(baseline: Double, results: Map<String, Double>) {
        try {
            val speedObject = org.json.JSONObject()
            results.forEach { (id, value) -> speedObject.put(id, value) }
            val report = org.json.JSONObject()
                .put("time", System.currentTimeMillis())
                .put("baseline_mbps", baseline)
                .put("speeds_mbps", speedObject)
                .put("candidate_ids", org.json.JSONArray(Engine.group.map { it.id }))
            val key = NetProbe.networkKey(applicationContext)
            getSharedPreferences("kalan", 0).edit().putString("operator_speed_${key}", report.toString()).apply()
        } catch (_: Throwable) {}
    }

    private fun runOperatorRelativeSpeedBenchmark() {
        val groupSnapshot = Engine.group.toList()
        // SAEEDVPN_BENCHMARK_NETWORK_PIN_V1: one benchmark must use one physical network key.
        val benchmarkNetworkKey = NetProbe.networkKey(applicationContext)
        val originalSelector = Engine.mainSel?.takeIf { it == "auto" || it == "standby" || it.matches(Regex("s\\d+")) }
            ?: if (groupSnapshot.size > 1) "auto" else "s0"
        val results = linkedMapOf<String, Double>()
        val diagnostics = linkedMapOf<String, String>()
        var completed = false
        try {
            if (groupSnapshot.size < 2) throw IllegalStateException("حداقل دو سرور در گروه اتصال نیست")
            val physical = underlying ?: underlyingCandidates().firstOrNull()
                ?: PoolRepo.underlying(applicationContext)
                ?: throw IllegalStateException("شبکه مستقیم اپراتور پیدا نشد")
            val directIpProbe = fetchPublicIpDetailed(physical)
            val directIp = directIpProbe.first
                ?: throw IllegalStateException("DIRECT_IP_FAILED: ${directIpProbe.second ?: "unknown"}")

            Engine.speedCompareMessage.value = "سنجش سرعت مستقیم اپراتور…"
            val direct1 = downloadMbps(physical, 2_000_000L)
            val direct2 = downloadMbps(physical, 2_000_000L)
            val initialBaseline = (direct1 + direct2) / 2.0
            if (initialBaseline <= 0.0) throw IllegalStateException("سرعت مستقیم اپراتور معتبر نیست")
            Engine.operatorSpeedMbps.value = initialBaseline

            groupSnapshot.forEachIndexed { index, candidate ->
                if (Engine.status.value != Status.Connected) throw IllegalStateException("اتصال VPN در حین آزمون قطع شد")
                if (NetProbe.networkKey(applicationContext) != benchmarkNetworkKey) {
                    throw IllegalStateException("شبکهٔ اپراتور هنگام آزمون تغییر کرد؛ نتایج ترکیبی معتبر نیستند. آزمون را دوباره اجرا کنید.")
                }
                val tag = "s$index"
                Engine.speedCompareMessage.value = "سنجش واقعی ${index + 1}/${groupSnapshot.size}: ${candidate.protocol}"
                try {
                    client?.selectOutbound("main", tag) ?: throw IllegalStateException("SELECTOR_CLIENT_UNAVAILABLE")
                    if (!awaitSelectedOutbound(candidate.id, tag)) {
                        diagnostics[candidate.id] = "SELECTOR_TIMEOUT expected=$tag actual=${Engine.mainSel ?: "?"} active=${Engine.active.value ?: "?"}"
                        Engine.speedCompareMessage.value = "انتخاب خروجی ${index + 1}/${groupSnapshot.size} تأیید نشد؛ ${diagnostics[candidate.id]}"
                        return@forEachIndexed
                    }
                    val tunnelIpProbe = fetchPublicIpDetailed(null)
                    val tunnelIp = tunnelIpProbe.first
                    if (tunnelIp.isNullOrBlank()) {
                        diagnostics[candidate.id] = "EGRESS_IP_FAILED ${tunnelIpProbe.second ?: "unknown"}"
                        return@forEachIndexed
                    }
                    // Same egress IP can be shared NAT; record it as inconclusive, not as a dead server.
                    if (tunnelIp == directIp) {
                        diagnostics[candidate.id] = "EGRESS_EQUALS_DIRECT_IP (route not proven)"
                        return@forEachIndexed
                    }
                    val sample1 = downloadMbps(null, 2_000_000L)
                    val measured = if (sample1 >= initialBaseline * 0.90) {
                        val sample2 = downloadMbps(null, 2_000_000L)
                        (sample1 + sample2) / 2.0
                    } else sample1
                    results[candidate.id] = measured
                    diagnostics[candidate.id] = "MEASURED ${"%.2f".format(java.util.Locale.US, measured)} Mbps"
                    Engine.speedByServer.value = results.toMap()
                } catch (e: Exception) {
                    diagnostics[candidate.id] = "${e.javaClass.simpleName}: ${e.message ?: "no detail"}".take(180)
                }
            }

            if (Engine.status.value != Status.Connected) throw IllegalStateException("تونل در پایان آزمون فعال نیست")
            if (results.isEmpty()) {
                val detail = groupSnapshot.joinToString(" | ") { candidate ->
                    "${candidate.protocol}/${candidate.id.take(6)}=${diagnostics[candidate.id] ?: "NOT_TESTED"}"
                }.take(1000)
                throw IllegalStateException("NO_VALID_TUNNEL_DOWNLOAD (${groupSnapshot.size} candidates). $detail")
            }
            val finalIp = fetchPublicIp(physical)
            if (finalIp.isNullOrBlank() || finalIp != directIp) {
                throw IllegalStateException("شبکه مستقیم اپراتور حین آزمون تغییر کرد؛ دوباره مقایسه کنید")
            }
            val finalBaseline = downloadMbps(physical, 2_000_000L)
            val operatorReference = (initialBaseline + finalBaseline) / 2.0
            Engine.operatorSpeedMbps.value = operatorReference
            Engine.speedByServer.value = results.toMap()
            persistOperatorSpeedReport(operatorReference, results)

            val fasterCount = results.values.count {
                it >= operatorReference * 1.05 && it - operatorReference >= 0.25
            }
            val measuredCount = results.size
            val detail = groupSnapshot.joinToString(" | ") { candidate ->
                "${candidate.protocol}/${candidate.id.take(6)}=${diagnostics[candidate.id] ?: "NOT_TESTED"}"
            }.take(1000)
            Engine.speedCompareMessage.value = (if (fasterCount > 0) {
                "$fasterCount سرور سریع‌تر از اپراتور تأیید شد؛ $measuredCount از ${groupSnapshot.size} سرور اندازه‌گیری شد"
            } else {
                "هیچ سروری با اختلاف قابل‌اعتماد سریع‌تر از اپراتور نبود؛ $measuredCount از ${groupSnapshot.size} سرور اندازه‌گیری شد؛ سرعت‌های کمتر هم در فهرست نمایش داده می‌شوند"
            }) + "\n" + detail
            Engine.speedCompareDone.value = true
            completed = true
        } catch (e: Exception) {
            val detail = groupSnapshot.joinToString(" | ") { candidate ->
                "${candidate.protocol}/${candidate.id.take(6)}=${diagnostics[candidate.id] ?: "NOT_TESTED"}"
            }.take(1000)
            Engine.speedCompareMessage.value = "مقایسه سرعت کامل نشد: ${e.message ?: e.javaClass.simpleName}\n$detail"
            Engine.speedCompareDone.value = false
        } finally {
            try { client?.selectOutbound("main", originalSelector) } catch (_: Throwable) {}
            if (!completed) {
                Engine.speedByServer.value = emptyMap()
                Engine.operatorSpeedMbps.value = 0.0
            }
            Engine.speedCompareBusy.value = false
        }
    }

    /** One-line-per-field engine snapshot for the loopback diagnostics sink. */
    private fun dumpEngineState(): String = try {
        buildString {
            append("status=").append(Engine.status.value)
            append(" mainSel=").append(Engine.mainSel)
            append(" testedCount=").append(Engine.testedCount)
            append(" alive=").append(Engine.alive.value)
            append(" active=").append(Engine.active.value)
            append(" autoReqAt=").append(Engine.autoTestRequestedAt)
            append(" standbyReqAt=").append(Engine.standbyTestRequestedAt)
            append("\ndelays=").append(Engine.delays.value)
            append("\nreasons=").append(Engine.failureReasons.value)
            append("\ngroup=").append(Engine.group.joinToString(",") { it.id })
        }
    } catch (t: Throwable) { "dump-error:$t" }

    /** Return null only after real HTTPS has crossed the tunnel; otherwise return per-provider diagnostics. */
    private fun awaitInitialTunnel(): String? {
        val started = android.os.SystemClock.elapsedRealtime()
        val deadline = started + 24_000L
        var lastFailure = "هیچ پاسخ HTTPS دریافت نشد"
        var lastSwitchAt = -10_000L
        while (android.os.SystemClock.elapsedRealtime() < deadline) {
            if (stopRequested || Thread.currentThread().isInterrupted) return "آزمون اتصال لغو شد"
            val base = TunnelVerifier.checkDetailed(MAX_USABLE_DELAY_MS)
            if (stopRequested || Thread.currentThread().isInterrupted) return "آزمون اتصال لغو شد"
            if (base.success) {
                // Stronger gate than a single 204: readable exit IP different from direct carrier IP
                // and a real 128 KiB download sample through the tunnel.
                val real = try {
                    TunnelVerifier.verifyReal(directExitIp(), MAX_USABLE_DELAY_MS, base, Engine.countryCode.ifBlank { null })
                } catch (_: Exception) {
                    TunnelVerifier.Result(false, "real verification error")
                }
                if (real.success) {
                    // A singleton has no sing-box urltest group; count its measured HTTPS probe.
                    if (Engine.group.size == 1) {
                        val only = Engine.group.first()
                        val elapsed = base.elapsedMs.coerceIn(1, MAX_USABLE_DELAY_MS)
                        Engine.delays.value = Engine.delays.value + (only.id to elapsed)
                        Engine.active.value = only.id
                        Engine.alive.value = 1
                    }
                    lastRealProbeAt = System.currentTimeMillis()
                    return null
                }
                lastFailure = real.detail
            } else {
                lastFailure = base.detail
            }
            val elapsed = android.os.SystemClock.elapsedRealtime() - started
            if (Engine.group.size > 1) {
                // Request both URL tests up front, then alternate the selector between the hot
                // and standby groups. This way a dead hot group does not delay finding a live
                // standby server by the whole startup timeout.
                if (elapsed < 4_000L) {
                    requestUrlTest("auto")
                    if (Engine.testedCount > HOT_GROUP_SIZE) requestUrlTest("standby")
                } else if (elapsed < 14_000L) {
                    if (Engine.testedCount > HOT_GROUP_SIZE && Engine.mainSel != "standby" && elapsed - lastSwitchAt > 2_500L) {
                        lastSwitchAt = elapsed
                        requestUrlTest("standby")
                        switchMain("standby", "گروه اصلی پاسخ نداد؛ آزمایش سرورهای پشتیبان")
                    }
                } else if (elapsed < 20_000L) {
                    if (Engine.mainSel != "auto" && elapsed - lastSwitchAt > 2_500L) {
                        lastSwitchAt = elapsed
                        requestUrlTest("auto")
                        switchMain("auto", "آزمایش دوبارهٔ گروه اصلی سرورها")
                    }
                } else {
                    if (Engine.testedCount > HOT_GROUP_SIZE && Engine.mainSel != "standby" && elapsed - lastSwitchAt > 2_500L) {
                        lastSwitchAt = elapsed
                        requestUrlTest("standby")
                        switchMain("standby", "گروه اصلی پاسخ نداد؛ آزمایش سرورهای پشتیبان")
                    }
                }
            }
            // If both urltest groups have finished and every tested candidate failed, do not
            // sit idle until the 24 s deadline: rotate to the next batch immediately.
            if (Engine.group.size > 1 && Engine.testedCount > 0) {
                val testedList = Engine.group.take(Engine.testedCount.coerceIn(1, Engine.group.size))
                val waited = android.os.SystemClock.elapsedRealtime() - started
                val settle = if (Engine.testedCount > HOT_GROUP_SIZE) TEST_SETTLE_MS * 2 else TEST_SETTLE_MS
                val delaysNow = Engine.delays.value
                if (waited >= settle && testedList.all { candidate ->
                        val d = delaysNow[candidate.id]
                        d != null && d <= 0
                    }) {
                    val reason = testedList.firstNotNullOfOrNull { candidate ->
                        Engine.failureReasons.value[candidate.id]
                    }
                    if (!reason.isNullOrBlank()) lastFailure = base.detail.ifBlank { lastFailure } + " · $reason"
                    break
                }
            }
            try { Thread.sleep(500) } catch (_: InterruptedException) { return "آزمون اتصال لغو شد؛ $lastFailure" }
        }
        return lastFailure
    }

    /**
     * Observer-only fast watchdog (HITLESS): every 8 s one tiny request THROUGH the tunnel.
     *
     * Degradation is handled INSIDE the already-running libbox core by asking its two independent
     * urltest oracles (auto / auto2) to re-test; the core switches outbound in ~1 RTT without
     * restarting the tunnel or notifying the user. This watchdog NEVER sets Engine.error and NEVER
     * kills a live tunnel for transient misses. Only a sustained ~60 s total outage with zero live
     * servers triggers a hot `startOrReloadService` with the active outbound pinned.
     */
    private fun startFast() {
        val my = gen
        Thread {
            var fails = 0
            var weakSamples = 0
            var lastSpeedSampleAt = 0L
            var outageSince = 0L
            var lastHitlessReload = 0L
            var lastChallengerAt = 0L
            while (my == gen && Engine.status.value != Status.Disconnected) {
                try { Thread.sleep(8_000) } catch (_: InterruptedException) { return@Thread }
                // Any Throwable escaping a probe/flow read would kill this thread via the default
                // uncaught handler and crash the process while the VPN is up. Keep the watchdog
                // alive: log nothing visible, just continue on the next tick.
                try {
                    if (my != gen || Engine.status.value != Status.Connected) continue
                    if (Engine.speedCompareBusy.value) continue // benchmark owns the selector until it restores the prior route
                    if (System.currentTimeMillis() - Engine.startedAt < 20_000) continue
                    if (PoolRepo.underlying(applicationContext) == null) { fails = 0; outageSince = 0L; continue }
                    if (probeTunnel(MAX_USABLE_DELAY_MS)) {
                        fails = 0
                        outageSince = 0L
                        // Challenger injection while connected: every ~10 min, hot-reload
                        // the core with fresh backlog candidates appended (active server
                        // stays pinned as s0), so standby outbounds get real in-core
                        // urltests without disconnecting the user to run the tester.
                        val chalNow = System.currentTimeMillis()
                        if (chalNow - lastChallengerAt >= 600_000L &&
                            Engine.alive.value != 0 && !Engine.speedCompareBusy.value) {
                            lastChallengerAt = chalNow
                            try { reloadWithFreshPool() } catch (_: Throwable) {}
                        }
                        val now = System.currentTimeMillis()
                        // An actively fast transfer already proves the tunnel is not weak; skip the extra sample.
                        if (Engine.down.value >= 45_000L) {
                            weakSamples = 0
                            lastSpeedSampleAt = now
                        } else if (now - lastSpeedSampleAt >= 30_000L) {
                            lastSpeedSampleAt = now
                            val mbps = try {
                                TunnelVerifier.sampleDownloadMbps(3_500, 65_536)
                            } catch (_: Exception) { 0.0 }
                            // QoE: real in-tunnel throughput sample for the ACTIVE outbound,
                            // fed into the same EWMA memory the ranker uses (speed + jitter).
                            if (mbps > 0.0) {
                                try {
                                    val activeId = Engine.active.value
                                    if (activeId != null) {
                                        val delayMs = Engine.delays.value[activeId] ?: 0
                                        ServerMemory.recordSuccess(
                                            applicationContext, activeId, delayMs,
                                            detail = "نمونه سرعت واقعی داخل تونل",
                                            speedMbps = mbps,
                                            p90Ms = delayMs.takeIf { it > 0 }
                                        )
                                    }
                                } catch (_: Exception) {}
                            }
                            if (mbps > 0.0 && mbps < 0.30) {
                                weakSamples++
                                requestUrlTest("auto")
                                requestUrlTest("auto2")
                                // QoE pre-death switch: sustained weak throughput brings
                                // challengers in now instead of waiting for total death.
                                if (weakSamples >= 2 && now - lastChallengerAt >= 120_000L) {
                                    lastChallengerAt = now
                                    try { reloadWithFreshPool() } catch (_: Throwable) {}
                                }
                            } else {
                                weakSamples = 0
                            }
                        }
                        continue
                    }
                    fails++
                    val now = System.currentTimeMillis()
                    if (outageSince == 0L) outageSince = now
                    // In-core failover only: no Engine.error, no stopActiveTunnel, no user-visible churn.
                    if (fails == 2 || fails % 4 == 0) {
                        requestUrlTest("auto")
                        requestUrlTest("auto2")
                        if (Engine.testedCount > HOT_GROUP_SIZE) requestUrlTest("standby")
                    }
                    // True total outage (~60 s, no live server in any group): hot-reload with fresh
                    // verified German candidates while keeping the running core and pinned server.
                    if (now - outageSince >= 60_000L && now - lastHitlessReload >= 2 * 60_000L &&
                        Engine.alive.value <= 0) {
                        lastHitlessReload = now
                        outageSince = 0L
                        try { reloadWithFreshPool() } catch (_: Throwable) {}
                    }
                } catch (_: Throwable) {}
            }
        }.start()
    }

    override fun onRevoke() { stopEngine() }
    override fun onDestroy() {
        stopRequested = true
        engineGen++
        gen++
        // A session that ends with the service (process death, revoke while starting) must still
        // be accounted for. stopEngine() zeroes `since` when it has already recorded, so this
        // can never double-count; the disk write runs on a daemon thread (we are on main).
        if (Engine.status.value == Status.Connected && Engine.since.value > 0) {
            val sinceMs = Engine.since.value
            Engine.since.value = 0L
            val rec = Session(sinceMs, System.currentTimeMillis() - sinceMs, Engine.upTotal.value, Engine.downTotal.value)
            Thread({
                try { Stats.record(applicationContext, rec) } catch (_: Throwable) {}
            }, "KALAN-stats").apply { isDaemon = true; start() }
        }
        var s: CommandServer? = null
        var c: CommandClient? = null
        var t: ParcelFileDescriptor? = null
        synchronized(resourceLock) {
            c = client; client = null
            s = server; server = null
            t = tun; tun = null
        }
        closeEngineResources(s, c)
        try { t?.close() } catch (_: Throwable) {}
        val olds = synchronized(oldTuns) { val copy = oldTuns.toList(); oldTuns.clear(); copy }
        for (p in olds) { try { p.close() } catch (_: Throwable) {} }
        if (!Engine.wireGuardSession) { Engine.status.value = Status.Disconnected; Engine.since.value = 0L }
        try { cleanupThread?.join(1500L) } catch (_: InterruptedException) {}
        super.onDestroy()
    }

    private fun closeEngineResources(srv: CommandServer?, cli: CommandClient?) {
        try { cli?.disconnect() } catch (_: Throwable) {}
        try { srv?.closeService() } catch (_: Throwable) {}
        try { srv?.close() } catch (_: Throwable) {}
        // Free the single process-wide command.sock ONLY for the instance that took it.
        if (srv != null) {
            val owned = synchronized(resourceLock) {
                if (gateServer === srv) { gateServer = null; true } else false
            }
            if (owned) LibboxGate.release()
        }
    }

    private var lastNotif = 0L

    private fun buildNotif(text: String) = NotificationCompat.Builder(this, "vpn").setSmallIcon(android.R.drawable.ic_lock_lock)
        .setContentTitle("KARA VPN").setContentText(text).setStyle(NotificationCompat.BigTextStyle().bigText(text))
        .setOnlyAlertOnce(true).setOngoing(true).build()

    private fun goForeground(): Boolean = try {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= 26) nm.createNotificationChannel(
            NotificationChannel("vpn", "KARA VPN", NotificationManager.IMPORTANCE_LOW)
        )
        val n = buildNotif("در حال اتصال…")
        if (Build.VERSION.SDK_INT >= 34) {
            // A live VPN app is eligible for the systemExempted FGS type on Android 14+.
            startForeground(2, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        } else {
            startForeground(2, n)
        }
        true
    } catch (e: Exception) {
        Engine.error.value = "شروع سرویس پس‌زمینه ناموفق بود: ${e.message ?: e.javaClass.simpleName}"
        false
    }

    private fun updateNotif() {
        val now = System.currentTimeMillis()
        if (now - lastNotif < 1500) return
        lastNotif = now
        val activeServer = Engine.group.firstOrNull { it.id == Engine.active.value }
        val name = activeServer?.let { "سرور ${it.id.take(6).uppercase()}" }
        val text = "↓ " + fmtRate(Engine.down.value) + "   ↑ " + fmtRate(Engine.up.value) + (if (name != null) "\n$name" else "")
        try { getSystemService(NotificationManager::class.java).notify(2, buildNotif(text)) } catch (_: Throwable) {}
    }

    private fun startEngine(cfg: String) {
        // Invalidate any previous startup immediately. A user pressing disconnect while the
        // tunnel is still being verified must never wait in a queue behind the 24 s startup loop.
        if (Engine.countryCode.isBlank()) {
            val saved = getSharedPreferences("kalan", 0).getString("country", "")?.trim()?.uppercase().orEmpty()
            Engine.countryCode = if (saved.matches(Regex("^[A-Z]{2}$"))) saved else DEFAULT_COUNTRY
        }
        // One bump invalidates any previous startup generation. (The old double increment made
        // reasoning about stopRequested() fragile: a stop landing between the two bumps had its
        // flag silently cleared; the generation check alone already cancels old starts.)
        stopRequested = true
        val myGen = ++engineGen
        stopRequested = false
        Engine.error.value = null
        Engine.startedAt = System.currentTimeMillis()
        Engine.upTotal.value = 0; Engine.downTotal.value = 0
        Engine.status.value = Status.Connecting

        val t = Thread({
            var srv: CommandServer? = null
            var cli: CommandClient? = null
            var srvPublished = false
            var cliPublished = false
            fun cancelled(): Boolean = myGen != engineGen || stopRequested || Thread.currentThread().isInterrupted
            try {
                try { cleanupThread?.join(3000L) } catch (_: InterruptedException) { Thread.currentThread().interrupt() }
                if (cancelled()) return@Thread
                if (!setupDone) {
                    LibboxRuntime.ensure(applicationContext)
                    setupDone = true
                }
                if (cancelled()) return@Thread
                if (underlying == null) underlying = underlyingCandidates().firstOrNull()
                Engine.delays.value = emptyMap()
                Engine.failureReasons.value = emptyMap()
                Engine.invalidIds.clear()
                Engine.autoTestRequestedAt = 0L
                lastRealProbeAt = 0L
                directTraceAt = 0L
                Engine.standbyTestRequestedAt = 0L
                Engine.active.value = null
                Engine.mainSel = null
                Engine.alive.value = -1
                val okCfg = checkAndPrune(cfg)
                if (cancelled()) return@Thread
                // libbox has exactly ONE process-wide `command.sock`. A background test core
                // (LocalSingBoxTester) still winding down would unlink the socket we are about
                // to bind — CommandClient.connect() then dies with "dial unix .../command.sock:
                // no such file" — or, worse, its startOrReloadService() would replace this
                // tunnel's running config with a TUN-less test config, making EVERY candidate
                // fail the in-tunnel HTTPS check while the same servers pass outside it.
                // Own the gate for the whole session; closeEngineResources() releases it.
                if (!LibboxGate.tryAcquire(LibboxGate.ENGINE_WAIT_MS)) {
                    throw IllegalStateException("هستهٔ آزمون سرورها هنوز مشغول است؛ چند لحظه بعد دوباره اتصال بزنید")
                }
                val s = try {
                    CommandServer(CmdHandler(), Platform())
                } catch (e: Throwable) {
                    LibboxGate.release()
                    throw e
                }
                synchronized(resourceLock) {
                    gateServer = s
                    if (myGen == engineGen && !stopRequested) {
                        server = s
                        srvPublished = true
                    }
                }
                if (!srvPublished) {
                    closeEngineResources(s, null)
                    return@Thread
                }
                srv = s
                s.start()
                if (cancelled()) return@Thread
                s.startOrReloadService(okCfg, overrideOpts())
                CrashReporter.log("DIAG cfg0=$okCfg")
                if (cancelled()) return@Thread
                val opt = CommandClientOptions()
                opt.addCommand(Libbox.CommandStatus)
                opt.addCommand(Libbox.CommandGroup)
                // Without CommandLog the core never calls writeLogs(): we were completely blind
                // to dial/DNS/urltest errors and could only guess at the root cause.
                opt.addCommand(Libbox.CommandLog)
                opt.setStatusInterval(1_000_000_000L)
                val c = CommandClient(StatsHandler(myGen), opt)
                c.connect()
                cli = c
                synchronized(resourceLock) {
                    if (myGen == engineGen && !stopRequested) {
                        client = c
                        cliPublished = true
                    }
                }
                if (!cliPublished) {
                    closeEngineResources(null, c)
                    return@Thread
                }
                if (cancelled()) return@Thread
                if (Engine.group.size > 1) requestUrlTest("auto")
                if (Engine.testedCount > HOT_GROUP_SIZE) requestUrlTest("standby")
                var verificationFailure = awaitInitialTunnel()
                if (verificationFailure != null) {
                    CrashReporter.log("DIAG round0-fail: $verificationFailure\n" + dumpEngineState())
                }
                // Operators such as MCI (همراه اول) block whole slices of the public pool. Instead
                // of giving up after a single 24 s attempt, reload the core with the next fresh
                // batch of signed-pool candidates and re-run the real HTTPS gate — up to 2 rounds.
                var retryRound = 0
                while (verificationFailure != null && retryRound < 2 && !cancelled()) {
                    val next = nextBatchConfig() ?: break
                    if (cancelled()) return@Thread
                    try {
                        s.startOrReloadService(next.json, overrideOpts())
                    } catch (_: Throwable) { break }
                    if (cancelled()) return@Thread
                    Engine.group = next.used
                    Engine.testedCount = next.testedCount
                    Engine.delays.value = emptyMap()
                    Engine.active.value = null
                    Engine.mainSel = null
                    // Persist the batch that is actually running, so a sticky restart resumes
                    // with it instead of the original (blocked) batch.
                    saveSession(next.json)
                    retryRound++
                    requestUrlTest("auto")
                    if (Engine.testedCount > HOT_GROUP_SIZE) requestUrlTest("standby")
                    verificationFailure = awaitInitialTunnel()
                    if (verificationFailure != null) {
                        CrashReporter.log("DIAG round$retryRound-fail: $verificationFailure\n" + dumpEngineState())
                    }
                }
                if (cancelled()) return@Thread
                if (verificationFailure != null) {
                    throw IllegalStateException("تونل ساخته شد، اما عبور واقعی HTTPS تأیید نشد. جزئیات: $verificationFailure")
                }
                if (cancelled()) return@Thread
                Engine.since.value = System.currentTimeMillis()
                if (Build.VERSION.SDK_INT >= 29) { Engine.alwaysOn = isAlwaysOn; Engine.lockdown = isLockdownEnabled }
                Engine.status.value = Status.Connected
                startHealth()
                startFast()
            } catch (e: Throwable) {
                if (cancelled()) return@Thread
                Engine.error.value = "اتصال ناموفق: ${e.message}"
                stopEngine()
            } finally {
                if (cancelled()) {
                    // Close anything this thread created that stopEngine did not already own.
                    if (cli != null && !cliPublished) { try { cli.disconnect() } catch (_: Throwable) {} }
                    var ownSrv: CommandServer? = null
                    var ownCli: CommandClient? = null
                    synchronized(resourceLock) {
                        ownSrv = if (srvPublished && server === srv) srv else null
                        if (ownSrv != null) server = null
                        ownCli = if (cliPublished && client === cli) cli else null
                        if (ownCli != null) client = null
                    }
                    closeEngineResources(ownSrv, ownCli)
                }
            }
        }, "KALAN-engine")
        t.isDaemon = true
        engineThread = t
        try {
            t.start()
        } catch (e: Throwable) {
            stopRequested = true
            Engine.error.value = "شروع هستهٔ تونل ناموفق بود: ${e.message ?: e.javaClass.simpleName}"
            Engine.status.value = Status.Disconnected
        }
    }

    /** The core rejects the whole config if ONE outbound is invalid (common with junk public links): drop it and retry. */
    private fun checkAndPrune(cfg: String): String {
        var cur = cfg
        val originalGroup = Engine.group
        repeat(16) {
            try {
                Libbox.checkConfig(cur)
                // Keep the original tag index map: pruning removes an outbound but does NOT renumber
                // surviving sN tags. StatsHandler resolves sN against this original list.
                Engine.group = originalGroup
                return cur
            } catch (e: Exception) {
                val msg = e.message ?: "unknown"
                val m = Regex("outbounds?\\[([^\\]]+)\\]").find(msg)
                    ?: throw Exception("کانفیگ نامعتبر: $msg")
                val token = m.groupValues[1]
                val tag = if (token.startsWith("s")) token else {
                    val index = token.toIntOrNull() ?: throw Exception("کانفیگ نامعتبر: $msg")
                    org.json.JSONObject(cur).getJSONArray("outbounds").optJSONObject(index)?.optString("tag")
                        .orEmpty().takeIf { it.isNotBlank() } ?: throw Exception("کانفیگ نامعتبر: $msg")
                }
                if (!tag.matches(Regex("s\\d+"))) throw Exception("هسته بخش غیرسروری کانفیگ را رد کرد: $tag؛ $msg")
                tag.removePrefix("s").toIntOrNull()?.let { index -> Engine.group.getOrNull(index)?.id?.let { Engine.invalidIds.add(it) } }
                cur = dropOutbound(cur, tag) ?: throw Exception("کانفیگ نامعتبر: $msg")
            }
        }
        throw Exception("بیش از حد سرور نامعتبر در فهرست بود")
    }

    private fun dropOutbound(cfg: String, tag: String): String? {
        val root = org.json.JSONObject(cfg)
        val obs = root.getJSONArray("outbounds")
        val keep = org.json.JSONArray()
        var removed = false
        for (i in 0 until obs.length()) {
            val o = obs.getJSONObject(i)
            if (o.optString("tag") == tag) { removed = true; continue }
            val type = o.optString("type")
            if (type == "urltest" || type == "selector") {
                val arr = o.getJSONArray("outbounds")
                val na = org.json.JSONArray()
                for (k in 0 until arr.length()) if (arr.getString(k) != tag) na.put(arr.getString(k))
                o.put("outbounds", na)
                if (type == "selector" && o.optString("default") == tag) o.put("default", na.optString(0))
            }
            keep.put(o)
        }
        if (!removed) return null
        // a urltest group left without members is invalid: drop it and every reference to it
        val empty = mutableSetOf<String>()
        val finalList = org.json.JSONArray()
        for (i in 0 until keep.length()) {
            val o = keep.getJSONObject(i)
            if (o.optString("type") == "urltest" && o.getJSONArray("outbounds").length() == 0) empty.add(o.optString("tag")) else finalList.put(o)
        }
        if (empty.isNotEmpty()) for (i in 0 until finalList.length()) {
            val o = finalList.getJSONObject(i)
            if (o.optString("type") == "selector") {
                val arr = o.getJSONArray("outbounds"); val na = org.json.JSONArray()
                for (k in 0 until arr.length()) if (arr.getString(k) !in empty) na.put(arr.getString(k))
                o.put("outbounds", na)
                if (o.optString("default") in empty) o.put("default", na.optString(0))
            }
        }
        root.put("outbounds", finalList)
        return root.toString()
    }

    private fun stopEngine() {
        stopRequested = true
        engineGen++
        engineThread = null
        gen++
        // Capture the session for accounting BEFORE the status/since resets below and zero
        // `since` immediately: that makes recording idempotent (stopEngine, onDestroy and the
        // WireGuard path in the ViewModel can never double-count one session), and lets the
        // actual disk work — Stats JSON append + session file delete — run on the cleanup
        // thread instead of the caller's thread (ACTION_STOP arrives on the main thread).
        val sessionToRecord = if (Engine.status.value == Status.Connected && Engine.since.value > 0) {
            val sinceMs = Engine.since.value
            Engine.since.value = 0L
            Session(sinceMs, System.currentTimeMillis() - sinceMs, Engine.upTotal.value, Engine.downTotal.value)
        } else null
        var s: CommandServer? = null
        var c: CommandClient? = null
        var t: ParcelFileDescriptor? = null
        synchronized(resourceLock) {
            c = client; client = null
            s = server; server = null
            t = tun; tun = null
        }
        val olds = synchronized(oldTuns) { val copy = oldTuns.toList(); oldTuns.clear(); copy }
        Engine.up.value = 0; Engine.down.value = 0; Engine.active.value = null
        if (!Engine.wireGuardSession) {
            Engine.status.value = Status.Disconnected
            Engine.since.value = 0L
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        // Release libbox resources off the service main thread so disconnect feels immediate.
        val th = Thread({
            if (sessionToRecord != null) {
                try { Stats.record(applicationContext, sessionToRecord) } catch (_: Throwable) {}
            }
            try { sessionFile().delete() } catch (_: Throwable) {}
            closeEngineResources(s, c)
            try { t?.close() } catch (_: Throwable) {}
            for (p in olds) { try { p.close() } catch (_: Throwable) {} }
        }, "KALAN-cleanup")
        th.isDaemon = true
        cleanupThread = th
        th.start()
    }

    // Written on the main/engine threads and read by the watchdog threads; without this the
    // watchdogs may never observe the generation bump and keep running after stopEngine().
    @Volatile private var gen = 0
    private val oldTuns = mutableListOf<ParcelFileDescriptor>()

    private fun overrideOpts(): OverrideOptions {
        // Pass the real per-app lists instead of empty arrays: libbox may treat a non-null
        // OverrideOptions as "replace the config's include_package/exclude_package", in which
        // case empty lists silently discarded the user's split-tunnel selection on every
        // start/reload. With the actual lists here the two can never diverge (both come from
        // SplitTunnel.load), and if empty-means-no-override the behaviour is unchanged.
        val split = try { SplitTunnel.load(applicationContext) } catch (_: Exception) { Split("off", emptySet()) }
        val ov = OverrideOptions()
        ov.includePackage = StringArray(if (split.mode == "include") split.packages.sorted() else emptyList())
        ov.excludePackage = StringArray(if (split.mode == "exclude") split.packages.sorted() else emptyList())
        return ov
    }

    /**
     * Background watchdog while connected: every minute checks how many servers really answer.
     * If fewer than 2 do, it fetches a fresh pool and hot-reloads the config. Every 30 min it also refreshes the cache.
     */
    private fun startHealth() {
        val my = ++gen
        Thread {
            var lastReload = 0L
            var lastRefresh = System.currentTimeMillis()
            var lastDiscovery = System.currentTimeMillis()
            while (my == gen && Engine.status.value != Status.Disconnected) {
                try { Thread.sleep(60_000) } catch (_: InterruptedException) { return@Thread }
                try {
                    if (my != gen || Engine.status.value != Status.Connected) continue
                    if (Engine.speedCompareBusy.value) continue // do not refresh/reload the candidate group during the benchmark
                    val now = System.currentTimeMillis()
                    val settled = now - Engine.startedAt > 90_000
                    val alive = Engine.alive.value
                    if (settled && alive in 0..1 && now - lastReload > 5 * 60_000) {
                        lastReload = now
                        reloadWithFreshPool()
                    } else if (now - lastRefresh > 30 * 60_000L || PoolRepo.signedPoolExpiringSoon(now)) {
                        lastRefresh = now
                        try { val fresh = runBlocking { PoolRepo.refresh(applicationContext, underlying ?: PoolRepo.underlying(applicationContext)) }; if (fresh.isNotEmpty()) PoolRepo.saveCache(applicationContext, fresh) } catch (_: Throwable) {}
                    } else if (now - lastDiscovery > 3 * 60_000L) {
                        // Continuous light discovery while connected: fetch the 3 synced sources and
                        // queue fresh candidates with <=12 TCP workers, never starting a second core
                        // and never interrupting the active outbound.
                        lastDiscovery = now
                        Thread({
                            try { runBlocking { PassiveDiscovery.runOnce(applicationContext) } } catch (_: Throwable) {}
                        }, "KALAN-discovery").apply { isDaemon = true; start() }
                    }
                } catch (_: Throwable) {}
            }
        }.start()
    }

    private fun reloadWithFreshPool() {
        try {
            val allFresh = runBlocking { PoolRepo.refresh(applicationContext, underlying ?: PoolRepo.underlying(applicationContext)) }.take(CORE_POOL_SIZE)
            if (allFresh.isEmpty()) return
            // Never silently change the exit country during an in-tunnel reload:
            // keep only servers whose verified exit country matches the target.
            // (Previously this kept ONLY the current slot ids, so a reload could
            // never bring replacements when both slot servers had died.)
            val targetCc = Engine.countryCode.trim().uppercase()
            val slotIds = OperatorSlotEngine.cards.value
                .firstOrNull { it.country.code == targetCc }?.slots?.map { it.server.id }?.toSet().orEmpty()
            val byCountry = allFresh.filter { (srv, _) ->
                targetCc.isEmpty() ||
                    PoolRepo.countries[srv.id].equals(targetCc, ignoreCase = true) ||
                    srv.country.equals(targetCc, ignoreCase = true) ||
                    srv.id in slotIds
            }
            // Never reload with nothing when fresh candidates exist: the countries
            // map only covers signed-pool servers, so local/phone-verified servers
            // must not be filtered out (that silently disabled outage replacement).
            val fresh = byCountry.ifEmpty { allFresh }
            if (fresh.isEmpty()) return
            // HITLESS RELOAD: keep the currently connected server pinned as s0/default so the
            // running tunnel never switches away during a refresh. In-core urltest remains free
            // to fail over afterwards if the pinned server actually degrades.
            val activeId = Engine.active.value ?: Engine.group.firstOrNull()?.id
            val pinnedServer = activeId?.let { id -> Engine.group.firstOrNull { it.id == id } }
            val backlog = try { OperatorSlotEngine.backlogServers(applicationContext, CORE_POOL_SIZE) } catch (_: Exception) { emptyList() }
            val coreServers = (listOfNotNull(pinnedServer) + fresh.map { it.first } + backlog)
                .distinctBy { serverEndpointKey(it) }.take(CORE_POOL_SIZE)
            val merged = coreServers.map { srv ->
                fresh.firstOrNull { it.first.id == srv.id } ?: (srv to MAX_USABLE_DELAY_MS)
            }
            PoolRepo.saveCache(applicationContext, merged.take(READY_POOL_SIZE))
            val prefer = activeId?.takeIf { id -> merged.any { it.first.id == id } }
            val ordered = if (prefer == null) merged else merged.sortedByDescending { it.first.id == prefer }
            val built = SingBoxConfig.build(ordered.map { it.first }, prefer, SplitTunnel.load(applicationContext))
            val pinnedStillIn = prefer != null && built.used.any { it.id == prefer }
            val checked = checkAndPrune(built.json)
            // Commit Engine state ONLY after the core accepted the new config: publishing the
            // group first made StatsHandler resolve sN tags against outbounds the running core
            // did not have yet (mis-attributed delays/active server) and persisted a session
            // config that was never applied.
            val srvNow = server ?: return
            srvNow.startOrReloadService(checked, overrideOpts())
            Engine.group = built.used
            Engine.testedCount = built.testedCount
            Engine.delays.value = emptyMap()
            Engine.failureReasons.value = emptyMap()
            Engine.invalidIds.clear()
            Engine.autoTestRequestedAt = 0L
            Engine.standbyTestRequestedAt = 0L
            Engine.active.value = if (pinnedStillIn) prefer else null
            Engine.mainSel = if (pinnedStillIn) "s0" else if (built.used.size > 1) "auto" else "s0"
            Engine.alive.value = -1
            Engine.startedAt = System.currentTimeMillis()
            saveSession(checked)
            Thread {
                try {
                    Thread.sleep(1_500)
                    requestUrlTest("auto")
                    requestUrlTest("auto2")
                    if (Engine.testedCount > HOT_GROUP_SIZE) requestUrlTest("standby")
                } catch (_: Throwable) {}
            }.start()
        } catch (_: Throwable) {}
    }

    /** Live speed (bytes/s) and real in-tunnel latency of every outbound in the urltest group. */
    private inner class StatsHandler(private val myGen: Int) : CommandClientHandler {
        override fun clearLogs() {}
        override fun connected() {}
        override fun disconnected(message: String) {
            // The libbox command channel died while this generation still owns the engine: the
            // Go core is gone but our TUN fd keeps black-holing every packet, so the UI would stay
            // "Connected" forever with a dead tunnel. A disconnect raised by our own teardown is
            // ignored (stopRequested / generation bump) so normal disconnect stays silent.
            if (myGen != engineGen || stopRequested) return
            if (Engine.status.value != Status.Connected) return
            Engine.error.value = "هستهٔ تونل قطع شد" + if (message.isBlank()) "" else " · $message"
            try { stopEngine() } catch (_: Throwable) {}
        }
        override fun initializeClashMode(modeList: StringIterator, currentMode: String) {}
        override fun setDefaultLogLevel(level: Int) {}
        override fun updateClashMode(newMode: String) {}
        override fun writeConnectionEvents(events: ConnectionEvents) {}
        override fun writeLogs(messageList: LogIterator) {
            // Dev diagnostics: ship core log lines to the loopback sink so urltest/DNS/dial
            // failures are readable without adb. Never throws, never blocks the core.
            try {
                val sb = StringBuilder()
                while (messageList.hasNext()) sb.append(messageList.next()).append('\n')
                if (sb.isNotEmpty()) CrashReporter.log("CORE " + sb)
            } catch (_: Throwable) {}
        }
        override fun writeStatus(message: StatusMessage) {
            Engine.up.value = message.getUplink()
            Engine.down.value = message.getDownlink()
            Engine.upTotal.value = message.getUplinkTotal()
            Engine.downTotal.value = message.getDownlinkTotal()
            updateNotif()
        }
        override fun writeGroups(message: OutboundGroupIterator) {
            val grp = Engine.group
            val map = HashMap<String, Int>()
            val reasons = HashMap<String, String>()
            var autoSel: String? = null
            var coldSel: String? = null
            var mainSel: String? = null
            var hotAlive = 0
            var coldAlive = 0
            while (message.hasNext()) {
                val g = message.next()
                val tag = g.getTag()
                if (tag == "main") mainSel = g.getSelected()
                if (tag == "auto" || tag == "auto2" || tag == "standby") {
                    if (tag == "standby") coldSel = g.getSelected()
                    else if (autoSel == null || tag == "auto") autoSel = g.getSelected()
                    val items = g.getItems()
                    while (items.hasNext()) {
                        val item = items.next()
                        val idx = item.getTag().removePrefix("s").toIntOrNull() ?: continue
                        val srv = grp.getOrNull(idx) ?: continue
                        val d = item.getURLTestDelay()
                        val isHot = tag != "standby"
                        val requestedAt = if (isHot) Engine.autoTestRequestedAt else Engine.standbyTestRequestedAt
                        val settle = if (isHot) TEST_SETTLE_MS else TEST_SETTLE_MS * 2
                        val testSettled = requestedAt > 0L && System.currentTimeMillis() - requestedAt >= settle
                        // Keep the best (lowest) measurement from the two independent oracles.
                        val prev = map[srv.id]
                        if (d in 1..MAX_USABLE_DELAY_MS) {
                            if (prev == null || d < prev) map[srv.id] = d
                            if (isHot) hotAlive++ else coldAlive++
                        } else if (d > 0) {
                            // Extremely slow node (often a 10 s timeout value): show it as failed,
                            // never as an alive/working server.
                            map[srv.id] = -1
                            reasons[srv.id] = "too-slow (${d}ms)"
                        } else if (testSettled) {
                            // sing-box reports no positive delay for a failed outbound; record it explicitly.
                            map[srv.id] = -1
                            reasons[srv.id] = if (d < 0) "HTTPS/URL-test failed" else "timeout/no answer"
                        }
                    }
                }
            }
            val activeTag = when (mainSel) { null, "auto", "auto2" -> autoSel; "standby" -> coldSel; else -> mainSel }
            val si = activeTag?.removePrefix("s")?.toIntOrNull()
            Engine.active.value = if (si != null) grp.getOrNull(si)?.id else null
            Engine.mainSel = mainSel
            Engine.invalidIds.forEach { map[it] = -1; reasons[it] = "کانفیگ نامعتبر" }
            if (map.isNotEmpty()) {
                // Publish reasons before the delay map so ViewModel/Diagnostics see them together.
                val updated = Engine.failureReasons.value.toMutableMap()
                for ((id, d) in map) {
                    if (d > 0) updated.remove(id) else reasons[id]?.let { updated[id] = it }
                }
                Engine.failureReasons.value = updated
                Engine.delays.value = Engine.delays.value + map
            }
            val combinedDelays = Engine.delays.value
            val testedList = if (grp.isNotEmpty()) grp.take(Engine.testedCount.coerceIn(1, grp.size)) else emptyList()
            val fullRoundComplete = testedList.isNotEmpty() && testedList.all { combinedDelays.containsKey(it.id) }
            if (fullRoundComplete) Engine.alive.value = testedList.count { (combinedDelays[it.id] ?: -1) in 1..MAX_USABLE_DELAY_MS }
            // Failover decisions stay entirely inside sing-box (`auto` / `auto2` include the
            // standby group), so no app-level selector flip or user-facing event is needed.
        }
    }

    private inner class CmdHandler : CommandServerHandler {
        override fun serviceStop() { stopEngine() }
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

    private inner class Platform : PlatformInterface {
        // SAEEDVPN_CELLULAR_HANDOVER_V1: prefer the interface currently selected by the monitor.
        override fun localDNSTransport(): LocalDNSTransport = LocalResolver {
            val selected = underlying
            listOfNotNull(selected) + underlyingCandidates().filter { it != selected }
        }
        override fun usePlatformAutoDetectInterfaceControl(): Boolean = true
        // Counts protect() calls so the log proves whether the core actually hands us its
        // outbound sockets. Zero calls = the engine's dials are unprotected and loop straight
        // back into our own TUN (classic black-hole: every probe times out).
        private val protectCalls = java.util.concurrent.atomic.AtomicLong()
        override fun autoDetectInterfaceControl(fd: Int) {
            val ok = try { protect(fd) } catch (t: Throwable) {
                CrashReporter.log("DIAG protect threw fd=$fd: $t"); false
            }
            val n = protectCalls.incrementAndGet()
            // Bind the socket to the underlay the monitor picked. protect() alone only keeps the
            // socket out of our TUN — it does not choose *which* SIM's interface carries it, and
            // on a dual-SIM device a socket that lands on the standby SIM black-holes every dial
            // (all urltest delays stay 0 while the no-TUN tester still passes).
            // ParcelFileDescriptor.fromFd() dups the descriptor: both fds share the same socket,
            // so binding the copy binds ours, and closing the copy leaves the original open.
            val net = underlying
            var bound = "skipped(no-underlay)"
            if (net != null) {
                bound = try {
                    android.os.ParcelFileDescriptor.fromFd(fd).use { pfd ->
                        net.bindSocket(pfd.fileDescriptor)
                    }
                    "ok->$net"
                } catch (t: Throwable) {
                    CrashReporter.log("DIAG bind-failed fd=$fd: $t"); "failed:${t.javaClass.simpleName}"
                }
            }
            if (n <= 8 || !ok) {
                CrashReporter.log("DIAG protect#$n fd=$fd ok=$ok bind=$bound")
            }
            if (!ok) {
                CrashReporter.log("DIAG protect FAILED fd=$fd")
                error("VpnService.protect(fd) failed; refusing an unprotected tunnel socket")
            }
        }

        override fun openTun(options: TunOptions): Int {
            if (VpnService.prepare(this@KalanVpnService) != null) error("android: missing vpn permission")
            val b = Builder().setSession("KARA VPN").setMtu(options.getMTU())
            val v4 = options.getInet4Address()
            while (v4.hasNext()) { val a = v4.next(); b.addAddress(a.address(), a.prefix()) }
            val v6 = options.getInet6Address()
            while (v6.hasNext()) { val a = v6.next(); b.addAddress(a.address(), a.prefix()) }
            if (options.getAutoRoute()) {
                b.addDnsServer(options.getDNSServerAddress().value)
                // The core pre-calculates the effective auto-route ranges in
                // BuildAutoRouteRanges (route_address minus route_exclude_address) and exposes
                // them via getInet4RouteRange/getInet6RouteRange. Prefer them so exclusions are
                // honoured even below API 33, where VpnService.excludeRoute does not exist;
                // fall back to the raw config iterators and finally to the default route.
                val rc4 = options.getInet4RouteRange()
                val r4 = if (rc4.hasNext()) rc4 else options.getInet4RouteAddress()
                if (r4.hasNext()) { while (r4.hasNext()) { val a = r4.next(); b.addRoute(a.address(), a.prefix()) } }
                else if (options.getInet4Address().hasNext()) b.addRoute("0.0.0.0", 0)
                val rc6 = options.getInet6RouteRange()
                val r6 = if (rc6.hasNext()) rc6 else options.getInet6RouteAddress()
                if (r6.hasNext()) { while (r6.hasNext()) { val a = r6.next(); b.addRoute(a.address(), a.prefix()) } }
                else if (options.getInet6Address().hasNext()) b.addRoute("::", 0)
                if (Build.VERSION.SDK_INT >= 33) {
                    val e4 = options.getInet4RouteExcludeAddress()
                    while (e4.hasNext()) { val a = e4.next(); b.excludeRoute(IpPrefix(InetAddress.getByName(a.address()), a.prefix())) }
                    val e6 = options.getInet6RouteExcludeAddress()
                    while (e6.hasNext()) { val a = e6.next(); b.excludeRoute(IpPrefix(InetAddress.getByName(a.address()), a.prefix())) }
                }
                val inc = options.getIncludePackage()
                while (inc.hasNext()) { try { b.addAllowedApplication(inc.next()) } catch (_: PackageManager.NameNotFoundException) {} }
                val exc = options.getExcludePackage()
                while (exc.hasNext()) { try { b.addDisallowedApplication(exc.next()) } catch (_: PackageManager.NameNotFoundException) {} }
            }
            // Preserve Android's default metering semantics. Marking the VPN unmetered here
            // would bypass Data Saver / unmetered-network policies on cellular connections.
            val pfd = b.establish() ?: error("android: the application is not prepared or is revoked")
            var superseded: ParcelFileDescriptor? = null
            synchronized(resourceLock) {
                superseded = tun
                tun = pfd
            }
            // A hitless reload replaces the TUN fd; the previous one must not be kept for the
            // whole session or long connections leak one fd per reload (fd exhaustion).
            superseded?.let { p ->
                synchronized(oldTuns) { oldTuns.add(p) }
                // The new establish() has succeeded, so the core is done with the old fd.
                try { p.close() } catch (_: Throwable) {}
                synchronized(oldTuns) { oldTuns.remove(p) }
            }
            return pfd.fd
        }

        override fun useProcFS(): Boolean = Build.VERSION.SDK_INT < Build.VERSION_CODES.Q
        override fun findConnectionOwner(ipProtocol: Int, sourceAddress: String, sourcePort: Int, destinationAddress: String, destinationPort: Int): ConnectionOwner {
            throw Exception("unsupported")
        }

        override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
            val cm = getSystemService(ConnectivityManager::class.java)
            val handler = android.os.Handler(android.os.Looper.getMainLooper())
            val req = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()

            val cb = object : ConnectivityManager.NetworkCallback() {
                private val retries = java.util.concurrent.ConcurrentHashMap<Network, Int>()
                private val capabilitySnapshot = java.util.concurrent.ConcurrentHashMap<Network, NetworkCapabilities>()

                private fun scheduleRetry(network: Network) {
                    if (monitorCb !== this) return
                    val attempt = retries.compute(network) { _, old -> (old ?: 0) + 1 } ?: 1
                    if (attempt > 8) {
                        android.util.Log.w("KALAN-NET", "interface metadata unavailable after retries")
                        return
                    }
                    handler.postDelayed({ report(network) }, 200L * attempt)
                }

                private fun isPreferredPhysicalNetwork(network: Network): Boolean {
                    val cm = getSystemService(ConnectivityManager::class.java)
                    // Dual-SIM: both SIMs can register a network carrying NET_CAPABILITY_INTERNET,
                    // but only one of them actually carries the user's data. Binding every outbound
                    // socket to the standby SIM's interface black-holes the whole tunnel, so the
                    // system default network is authoritative whenever it disagrees with us.
                    val active = try { cm.activeNetwork } catch (_: Throwable) { null }
                    if (active != null && active != network) {
                        val ac = try { cm.getNetworkCapabilities(active) } catch (_: Throwable) { null }
                        if (ac != null &&
                            ac.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                            !ac.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return false
                    }
                    // …and a validated network always beats an unvalidated one (standby SIM).
                    if (underlying != null && underlying != network) {
                        val cur = try { cm.getNetworkCapabilities(underlying!!) } catch (_: Throwable) { null }
                        val mine = try { cm.getNetworkCapabilities(network) } catch (_: Throwable) { null }
                        val curOk = cur?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
                        val myOk = mine?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
                        if (curOk && !myOk) return false
                    }
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) return true
                    return underlyingCandidates().firstOrNull() == network
                }

                private fun report(
                    network: Network,
                    linkPropertiesHint: LinkProperties? = null,
                    capabilitiesHint: NetworkCapabilities? = null
                ) {
                    if (monitorCb !== this) return
                    val caps = capabilitiesHint ?: capabilitySnapshot[network] ?: cm.getNetworkCapabilities(network)
                    if (caps == null ||
                        !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                        retries.remove(network)
                        capabilitySnapshot.remove(network)
                        return
                    }
                    if (!isPreferredPhysicalNetwork(network)) return

                    // Prefer the callback's LinkProperties snapshot. It is ordered by Android
                    // with the network callbacks and avoids the onAvailable/getLinkProperties race.
                    val lp = linkPropertiesHint ?: cm.getLinkProperties(network)
                    val name = lp?.interfaceName?.takeIf { it.isNotBlank() }
                    if (name == null) {
                        scheduleRetry(network)
                        return
                    }
                    val iface = try { JNetworkInterface.getByName(name) } catch (_: Exception) { null }
                    val index = iface?.index ?: -1
                    if (index <= 0) {
                        scheduleRetry(network)
                        return
                    }

                    retries.remove(network)
                    val changed = underlying != network
                    underlying = network
                    val metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
                    val underlyingSet = try {
                        this@KalanVpnService.setUnderlyingNetworks(arrayOf(network))
                    } catch (_: Throwable) { false }
                    if (!underlyingSet) {
                        android.util.Log.w("KALAN-NET", "Android rejected underlying-network metadata")
                    }
                    val transport = when {
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
                        else -> "other"
                    }
                    listener.updateDefaultInterface(name, index, metered, false)
                    // nets= lists every network Android currently knows (iface:transport, V =
                    // validated, * = system default) so a dual-SIM mis-selection is visible.
                    val allNets = try {
                        cm.allNetworks.joinToString(" ") { n ->
                            val c = cm.getNetworkCapabilities(n)
                            val i = cm.getLinkProperties(n)?.interfaceName ?: "?"
                            val t = when {
                                c?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true -> "vpn"
                                c?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> "cell"
                                c?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> "wifi"
                                else -> "oth"
                            }
                            val v = if (c?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true) "V" else "-"
                            val a = if (n == cm.activeNetwork) "*" else ""
                            "$i:$t$v$a"
                        }
                    } catch (_: Throwable) { "?" }
                    CrashReporter.log("DIAG iface set name=$name index=$index metered=$metered transport=$transport nets=$allNets")
                    if (changed) {
                        android.util.Log.i("KALAN-NET", "underlay changed: $transport iface=$name metered=$metered")
                        // Force a fresh in-tunnel URL test after the new physical interface is installed.
                        Engine.autoTestRequestedAt = 0L
                        Engine.standbyTestRequestedAt = 0L
                        handler.postDelayed({
                            if (Engine.status.value != Status.Disconnected) {
                                requestUrlTest("auto")
                                if (Engine.testedCount > HOT_GROUP_SIZE) requestUrlTest("standby")
                            }
                        }, 1_200L)
                    }
                }

                override fun onAvailable(network: Network) {
                    handler.post { report(network) }
                }

                override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                    capabilitySnapshot[network] = networkCapabilities
                    handler.post { report(network, capabilitiesHint = networkCapabilities) }
                }

                override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                    handler.post { report(network, linkPropertiesHint = linkProperties) }
                }

                override fun onLost(network: Network) {
                    handler.post {
                        retries.remove(network)
                        capabilitySnapshot.remove(network)
                        if (underlying == network) {
                            underlying = null
                            val replacement = underlyingCandidates().firstOrNull()
                            if (replacement != null) {
                                report(replacement)
                            } else {
                                try { this@KalanVpnService.setUnderlyingNetworks(emptyArray()) } catch (_: Throwable) {}
                                listener.updateDefaultInterface("", -1, false, false)
                                CrashReporter.log("DIAG iface cleared (network lost)")
                                android.util.Log.w("KALAN-NET", "no physical underlay is available")
                            }
                        }
                    }
                }
            }

            monitorCb = cb
            underlyingCandidates().firstOrNull()?.let { cb.onAvailable(it) }
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    cm.registerBestMatchingNetworkCallback(req, cb, handler)
                } else {
                    cm.registerNetworkCallback(req, cb)
                }
            } catch (e: Exception) {
                monitorCb = null
                android.util.Log.e("KALAN-NET", "failed to register physical network callback", e)
                throw e
            }
        }

        override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
            val cb = monitorCb ?: return
            monitorCb = null
            try { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(cb) } catch (_: Throwable) {}
        }

        override fun getInterfaces(): NetworkInterfaceIterator {
            val cm = getSystemService(ConnectivityManager::class.java)
            val javaIfs = JNetworkInterface.getNetworkInterfaces()?.toList() ?: emptyList()
            val out = mutableListOf<NetworkInterface>()
            for (net in cm.allNetworks) {
                val lp = cm.getLinkProperties(net) ?: continue
                val caps = cm.getNetworkCapabilities(net) ?: continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                val name = lp.interfaceName ?: continue
                val j = javaIfs.find { it.name == name } ?: continue
                val bi = NetworkInterface()
                bi.setName(name)
                bi.setIndex(j.index)
                try { bi.setMTU(j.mtu) } catch (_: Throwable) {}
                bi.setDNSServer(StringArray(lp.dnsServers.mapNotNull { it.hostAddress }))
                bi.setType(when {
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
                    else -> Libbox.InterfaceTypeOther
                })
                bi.setAddresses(StringArray(j.interfaceAddresses.map { "${it.address.hostAddress?.substringBefore('%')}/${it.networkPrefixLength}" }))
                var f = 0
                if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) f = OsConstants.IFF_UP or OsConstants.IFF_RUNNING
                if (j.isLoopback) f = f or OsConstants.IFF_LOOPBACK
                if (j.isPointToPoint) f = f or OsConstants.IFF_POINTOPOINT
                if (j.supportsMulticast()) f = f or OsConstants.IFF_MULTICAST
                bi.setFlags(f)
                bi.setMetered(!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED))
                out.add(bi)
            }
            return InterfaceArray(out)
        }

        override fun underNetworkExtension(): Boolean = false
        override fun includeAllNetworks(): Boolean = false
        override fun readWIFIState(): WIFIState? = null
        override fun systemCertificates(): StringIterator = StringArray(emptyList())
        override fun clearDNSCache() {}
        override fun sendNotification(notification: io.nekohasekai.libbox.Notification) {}
    }
}
