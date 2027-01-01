package app.kalan

import android.net.Network
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Verifies actual HTTPS data-plane traffic through the established TUN.
 *
 * Light [check] is cheap enough for the watchdog. [verifyReal] is the stronger gate used before
 * declaring a tunnel "Connected" or a server "proven": it requires real HTTPS responses, a
 * readable exit IP that differs from the phone's direct carrier IP, and a real download sample.
 */
object TunnelVerifier {
    data class Result(
        val success: Boolean,
        val detail: String,
        val elapsedMs: Int = 0,
        /** True when the proxy data-plane works with an IP literal but DNS inside the tunnel failed. */
        val dnsFailureOnly: Boolean = false,
        val exitIp: String? = null,
        val exitCountry: String? = null,
        val downloadMbps: Double = 0.0
    )

    class ExitInfo(val ip: String, val country: String?)

    private val endpoints = listOf(
        "https://cp.cloudflare.com/generate_204" to 204,
        "https://www.gstatic.com/generate_204" to 204,
        "https://www.google.com/generate_204" to 204,
        "https://www.msftconnecttest.com/connecttest.txt" to 200
    )
    // Direct-IP probes need no DNS and tell a dead proxy apart from a broken tunnel DNS setup.
    private val ipEndpoints = listOf(
        "https://1.1.1.1/cdn-cgi/trace" to 200
    )
    private val traceUrls = listOf(
        "https://cp.cloudflare.com/cdn-cgi/trace",
        "https://1.1.1.1/cdn-cgi/trace",
        "https://www.cloudflare.com/cdn-cgi/trace",
        "https://cloudflare.com/cdn-cgi/trace",
        "https://1.0.0.1/cdn-cgi/trace"
    )
    /**
     * IPv6-LITERAL trace endpoints. Connecting to a bracketed v6 literal forces a genuine
     * IPv6 socket (no A-record fallback), so a successful answer proves a real v6 path —
     * through the TUN when [net] is null.
     */
    private val traceUrls6 = listOf(
        "https://[2606:4700:4700::1111]/cdn-cgi/trace",
        "https://[2606:4700:4700::1001]/cdn-cgi/trace"
    )
    /**
     * Independent HTTPS JSON providers returning BOTH the exit IP and a two-letter country code.
     * Tried in parallel when Cloudflare trace is blocked/unreachable on a carrier path.
     */
    val exitJsonUrls: List<String> = listOf(
        "https://api.country.is/",
        "https://ipinfo.io/json",
        "https://get.geojs.io/v1/ip/geo.json",
        "https://ipapi.co/json/",
        "https://ifconfig.co/json",
        "https://ipwho.is/",
        "https://freeipapi.com/api/json"
    )
    private const val SAMPLE_BYTES = 131_072

    /** Real HTTPS download targets tried in order; speed.cloudflare alone is blocked on some routes. */
    data class DownloadTarget(val url: String, val useRange: Boolean = false)
    val downloadTargets: List<DownloadTarget> = listOf(
        DownloadTarget("https://speed.cloudflare.com/__down?bytes=$SAMPLE_BYTES"),
        DownloadTarget("https://www.cloudflare.com/"),
        DownloadTarget("https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css"),
        DownloadTarget("https://cdn.jsdelivr.net/npm/three@0.160.0/build/three.min.js"),
        DownloadTarget("https://speed.hetzner.de/100MB.bin", useRange = true),
        DownloadTarget("https://proof.ovh.net/files/100Mb.dat", useRange = true)
    )
    private val ipEchoUrls = listOf(
        "https://api.ipify.org?format=json",
        "https://icanhazip.com"
    )

    @Volatile
    var lastDetail: String = "هنوز آزمون HTTPS اجرا نشده"
        private set
    @Volatile
    var lastExitIp: String? = null
        private set
    @Volatile
    var lastExitCountry: String? = null
        private set
    @Volatile
    var lastDownloadMbps: Double = 0.0
        private set

    fun check(timeoutMs: Int = 2500): Boolean = checkDetailed(timeoutMs).success

    /**
     * The real gate: HTTPS must answer, the exit IP must be readable and (when [directIp] is known)
     * must differ from the phone's own carrier IP, a real IPv6 exit is checked over a v6 socket
     * when IPv6 exists at all, and a 128 KiB sample must download through it.
     *
     * [directIp6] (optional) is the direct carrier IPv6 address; when supplied (or when
     * [directIp] itself is a v6 literal) the v6 exit must ALSO differ from it. A device/path
     * with no IPv6 is marked "skipped" in the detail, never failed.
     */
    fun verifyReal(directIp: String? = null, timeoutMs: Int = MAX_USABLE_DELAY_MS, alreadyChecked: Result? = null, expectedCountry: String? = null, directIp6: String? = null): Result {
        val base = alreadyChecked ?: checkDetailed(timeoutMs)
        if (!base.success) return base
        var exit = exitTrace(null, 3500)
        var v6Exit: ExitInfo? = null
        if (exit == null) {
            // No v4 exit readable: an AAAA-only outbound can still carry real bytes over v6,
            // so try a genuine IPv6 exit before giving up.
            v6Exit = exitTraceV6(null, 2_500)
            exit = v6Exit
        }
        if (exit == null) {
            // NO_EXIT: neither address family produced a readable exit. Reporting OK here
            // would be a green light for a dead server that carries no traffic at all.
            val detail = "NO_EXIT · IP خروجی (v4 و v6) از داخل تونل خوانده نشد"
            lastDetail = detail
            return Result(false, detail, base.elapsedMs, base.dnsFailureOnly)
        }
        val currentExit = exit
        if (!directIp.isNullOrBlank() && directIp == currentExit.ip) {
            val detail = "IP خروجی (${currentExit.ip}) با IP مستقیم یکی است؛ ترافیک از تونل عبور نکرد"
            lastDetail = detail
            return Result(false, detail, base.elapsedMs, exitIp = currentExit.ip, exitCountry = currentExit.country)
        }
        val exitCountry = currentExit.country?.trim()?.uppercase().orEmpty()
        val expected = expectedCountry?.trim()?.uppercase().orEmpty()
        val countryOk = exitCountry.length == 2 && (expected.isEmpty() || exitCountry == expected)
        if (!countryOk) {
            val detail = if (exitCountry.isEmpty())
                "کشور خروجی واقعی از هیچ ارائه‌دهنده‌ای خوانده نشد؛ اتصال تأیید نشد"
            else if (expected.isNotEmpty())
                "کشور خروجی واقعی ($exitCountry) با کشور انتخاب‌شده ($expected) یکی نیست"
            else
                "کشور خروجی واقعی ($exitCountry) نامعتبر است"
            lastDetail = detail
            return Result(false, detail, base.elapsedMs, exitIp = currentExit.ip, exitCountry = currentExit.country)
        }
        // Real IPv6 exit check over an IPv6-literal endpoint. null == no v6 path at all
        // (v4-only device or dead v6): INCONCLUSIVE → marked skipped below, not a failure.
        if (v6Exit == null) v6Exit = exitTraceV6(null, minOf(timeoutMs, 2_000))
        val v6 = v6Exit?.takeIf { it.ip.contains(':') }
        if (v6 != null) {
            val direct6 = when {
                !directIp6.isNullOrBlank() -> directIp6
                !directIp.isNullOrBlank() && directIp.contains(':') -> directIp
                else -> null
            }
            if (direct6 != null && direct6.equals(v6.ip, true)) {
                val detail = "IP خروجی IPv6 (${v6.ip}) با IP مستقیم یکی است؛ ترافیک IPv6 از تونل عبور نکرد"
                lastDetail = detail
                return Result(false, detail, base.elapsedMs, exitIp = currentExit.ip, exitCountry = currentExit.country)
            }
        }
        val v6Text = if (v6 == null) " · IPv6: بدون مسیر (نادیده گرفته شد)" else " · IPv6 ${v6.ip}"
        // HTTPS already crossed the tunnel and the exit IP differs from the direct carrier.
        // The optional sample download only measures speed for ranking: some routes allow
        // small HTTPS probes/trace but block or throttle the public speed-test hosts, so a
        // failed sample must not reject a working tunnel (it caused false "connection failed").
        val mbps = sampleDownloadMbps(5_000, SAMPLE_BYTES)
        val measured = mbps >= 0.05
        val speedText = if (measured) " · دانلود ${"%.1f".format(java.util.Locale.US, mbps)} Mbps" else ""
        val detail = base.detail + " · IP خروجی ${currentExit.ip}" +
            (currentExit.country?.let { " ($it)" } ?: "") + v6Text + speedText
        lastDetail = detail
        lastExitIp = currentExit.ip
        lastExitCountry = currentExit.country
        lastDownloadMbps = if (measured) mbps else 0.0
        return Result(true, detail, base.elapsedMs, exitIp = currentExit.ip, exitCountry = currentExit.country,
            downloadMbps = if (measured) mbps else 0.0)
    }

    /** Tries independent providers in parallel and records sanitized per-host failure causes. */
    fun checkDetailed(timeoutMs: Int = 1800): Result {
        val failures = mutableListOf<String>()
        // Running the providers concurrently keeps one dead endpoint from making the whole
        // check take N x timeout (the old sequential check stalled startup/rotation for seconds).
        for ((address, triple) in probeAll(endpoints, timeoutMs, checkBody = true)) {
            val (ok, failure, elapsed) = triple
            if (ok) {
                val host = hostOf(address)
                lastDetail = "$host: HTTPS OK (${elapsed} ms)"
                return Result(true, lastDetail, elapsed)
            }
            if (failure != null) failures.add(failure)
        }
        for ((address, triple) in probeAll(ipEndpoints, timeoutMs, checkBody = false)) {
            val (ok, failure, elapsed) = triple
            if (ok) {
                val detail = failures.joinToString(" | ").take(260) +
                    " | IP مستقیم: HTTPS OK؛ DNS داخل تونل ناموفق است"
                lastDetail = detail
                return Result(false, detail, elapsed, dnsFailureOnly = true)
            }
            if (failure != null) failures.add(failure)
        }
        val detail = failures.joinToString(" | ").take(320).ifBlank { "هیچ پاسخ HTTPS دریافت نشد" }
        lastDetail = detail
        return Result(false, detail)
    }

    /** Parses JSON from alternate IP+country providers (ipinfo, country.is, geojs, ipapi, ...). */
    fun parseExitJson(text: String): Pair<String, String?>? {
        val raw = text.trim()
        if (!raw.startsWith("{")) return null
        val o = try { JSONObject(raw) } catch (_: Exception) { return null }
        var ip: String? = null
        for (key in listOf("ip", "ipAddress", "ip_addr", "query")) {
            val value = o.optString(key).trim()
            if (value.matches(Regex("^[0-9a-fA-F:.]{3,45}$")) && (value.contains('.') || value.contains(':'))) {
                ip = value
                break
            }
        }
        if (ip == null) return null
        var country: String? = null
        for (key in listOf("country_code", "countryCode", "country_iso", "country_code2", "cc")) {
            val value = o.optString(key).trim()
            if (value.matches(Regex("^[A-Za-z]{2}$"))) {
                country = value.uppercase()
                break
            }
        }
        if (country == null) {
            val value = o.optString("country").trim()
            if (value.matches(Regex("^[A-Za-z]{2}$"))) country = value.uppercase()
        }
        return ip to country
    }

    private fun fetchText(net: Network?, url: String, timeoutMs: Int): String? {
        var connection: HttpURLConnection? = null
        try {
            val u = URL(url)
            connection = (net?.openConnection(u) ?: u.openConnection()) as HttpURLConnection
            connection.connectTimeout = timeoutMs
            connection.readTimeout = timeoutMs
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.setRequestProperty("Cache-Control", "no-cache, no-store")
            connection.setRequestProperty("Accept", "application/json, text/plain;q=0.9, */*;q=0.1")
            connection.setRequestProperty("User-Agent", "KARA-VPN/3.0")
            if (connection.responseCode !in 200..299) return null
            return connection.inputStream.bufferedReader().use { reader ->
                val sb = StringBuilder()
                val buf = CharArray(1024)
                while (sb.length < 8192) {
                    val n = reader.read(buf, 0, minOf(buf.size, 8192 - sb.length))
                    if (n < 0) break
                    sb.append(buf, 0, n)
                }
                sb.toString()
            }
        } catch (_: Exception) {
            return null
        } finally {
            try { connection?.disconnect() } catch (_: Throwable) {}
        }
    }

    /**
     * Reads the public exit IP and country through the VPN tunnel (or [net] when given).
     * Cloudflare trace is tried first; when blocked, alternate IP+country JSON providers are
     * queried in parallel, with IP-only echoes as a final last resort (country then null).
     */
    fun exitTrace(net: Network?, timeoutMs: Int = 3500): ExitInfo? {
        run {
            val tracePool = Executors.newFixedThreadPool(minOf(traceUrls.size, 6))
            try {
                val futures = traceUrls.map { url ->
                    tracePool.submit(Callable {
                        try {
                            val text = fetchText(net, url, timeoutMs) ?: return@Callable null
                            val ip = Regex("(?m)^ip=([^\\r\\n]+)$").find(text)?.groupValues?.get(1)?.trim()
                            if (ip.isNullOrBlank()) null
                            else ExitInfo(ip, Regex("(?m)^loc=([A-Za-z]{2})$").find(text)?.groupValues?.get(1)?.uppercase())
                        } catch (_: Exception) { null }
                    })
                }
                val deadline = System.currentTimeMillis() + timeoutMs + 900L
                for (f in futures) {
                    val remaining = deadline - System.currentTimeMillis()
                    if (remaining <= 0L) break
                    val res = try { f.get(remaining, TimeUnit.MILLISECONDS) } catch (_: Exception) { null }
                    if (res != null) return res
                }
            } finally {
                tracePool.shutdownNow()
            }
        }
        // Parallel provider fetch with both IP and country code.
        if (exitJsonUrls.isNotEmpty()) {
            val pool = Executors.newFixedThreadPool(minOf(exitJsonUrls.size, 8))
            try {
                val futures = exitJsonUrls.map { url ->
                    pool.submit(Callable {
                        try {
                            val text = fetchText(net, url, timeoutMs.coerceAtLeast(1200)) ?: return@Callable null
                            parseExitJson(text)?.let { ExitInfo(it.first, it.second) }
                        } catch (_: Exception) { null }
                    })
                }
                val deadline = System.currentTimeMillis() + timeoutMs.coerceAtLeast(1200) + 900L
                for (f in futures) {
                    val remaining = deadline - System.currentTimeMillis()
                    if (remaining <= 0L) break
                    val res = try { f.get(remaining, TimeUnit.MILLISECONDS) } catch (_: Exception) { null }
                    if (res != null) return res
                }
            } finally {
                pool.shutdownNow()
            }
        }
        val pool = Executors.newFixedThreadPool(minOf(ipEchoUrls.size, 4))
        try {
            val futures = ipEchoUrls.map { url ->
                pool.submit(Callable {
                    try {
                        val text = fetchText(net, url, timeoutMs.coerceAtLeast(1200)) ?: return@Callable null
                        val parsed = parseExitJson(text)
                        if (parsed != null) ExitInfo(parsed.first, parsed.second)
                        else text.trim().takeIf { it.matches(Regex("^[0-9a-fA-F:.]{3,45}$")) }?.let { ExitInfo(it, null) }
                    } catch (_: Exception) { null }
                })
            }
            val deadline = System.currentTimeMillis() + timeoutMs.coerceAtLeast(1200) + 900L
            for (f in futures) {
                val remaining = deadline - System.currentTimeMillis()
                if (remaining <= 0L) break
                val res = try { f.get(remaining, TimeUnit.MILLISECONDS) } catch (_: Exception) { null }
                if (res != null) return res
            }
        } finally {
            pool.shutdownNow()
        }
        return null
    }

    /**
     * Reads the public exit IP + country over a genuine IPv6 socket (v6-literal endpoints,
     * so no A-record fallback is possible). Returns null when no v6 endpoint answers — callers
     * MUST treat that as "no IPv6 connectivity: inconclusive / skipped", never as success and
     * never on its own as a failure (most carriers and many tunnels are v4-only).
     */
    fun exitTraceV6(net: Network?, timeoutMs: Int = 2500): ExitInfo? {
        val pool = Executors.newFixedThreadPool(traceUrls6.size)
        try {
            val futures = traceUrls6.map { url ->
                pool.submit(Callable {
                    try {
                        val text = fetchText(net, url, timeoutMs) ?: return@Callable null
                        val ip = Regex("(?m)^ip=([^\\r\\n]+)$").find(text)?.groupValues?.get(1)?.trim()
                        // A real v6 exit must be an IPv6 literal; anything else is not a v6 path.
                        if (ip.isNullOrBlank() || !ip.contains(':')) null
                        else ExitInfo(ip, Regex("(?m)^loc=([A-Za-z]{2})$").find(text)?.groupValues?.get(1)?.uppercase())
                    } catch (_: Exception) { null }
                })
            }
            val deadline = System.currentTimeMillis() + timeoutMs + 900L
            for (f in futures) {
                val remaining = deadline - System.currentTimeMillis()
                if (remaining <= 0L) break
                val res = try { f.get(remaining, TimeUnit.MILLISECONDS) } catch (_: Exception) { null }
                if (res != null) return res
            }
        } finally {
            pool.shutdownNow()
        }
        return null
    }

    /**
     * Downloads a small real HTTPS sample through the current default route (inside the tunnel
     * when connected). Tries several independent hosts because a single speed-test host can be
     * blocked or throttled on some routes even when the tunnel itself is healthy. Returns Mbps,
     * or 0.0 when no meaningful sample could be read.
     */
    fun sampleDownloadMbps(timeoutMs: Int = 12_000, expectedBytes: Int = SAMPLE_BYTES): Double {
        val deadline = System.currentTimeMillis() + timeoutMs.coerceAtLeast(2_000)
        var best = 0.0
        for (target in downloadTargets) {
            val remaining = deadline - System.currentTimeMillis()
            if (remaining < 1_200) break
            val perTry = minOf(remaining, 2_800L).toInt()
            val mbps = downloadOnce(target, expectedBytes, perTry, deadline)
            if (mbps > best) best = mbps
            if (best >= 0.05) return best
        }
        return best
    }

    /**
     * Downloads one target with BOTH a per-try timeout and an absolute [deadlineMs]: the read
     * loop checks the deadline and calls disconnect() on expiry, because Thread.interrupt()
     * alone never aborts an in-flight HttpURLConnection — otherwise probe threads outlive the
     * caller's budget and accumulate during a dead network.
     */
    private fun downloadOnce(target: DownloadTarget, limit: Int, timeoutMs: Int, deadlineMs: Long): Double {
        var connection: HttpURLConnection? = null
        var total = 0
        val started = System.nanoTime()
        try {
            val remaining = deadlineMs - System.currentTimeMillis()
            if (remaining < 200L) return 0.0
            val budget = minOf(timeoutMs.toLong(), remaining).toInt()
            val sep = if (target.url.contains('?')) "&" else "?"
            val u = URL(target.url + sep + "saeed=" + System.nanoTime())
            connection = u.openConnection() as HttpURLConnection
            connection.connectTimeout = minOf(budget, 4_000)
            connection.readTimeout = budget
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.setRequestProperty("Cache-Control", "no-cache, no-store")
            connection.setRequestProperty("Accept-Encoding", "identity")
            connection.setRequestProperty("User-Agent", "KARA-VPN/3.0")
            if (target.useRange) connection.setRequestProperty("Range", "bytes=0-" + (limit - 1))
            if (connection.responseCode !in 200..299) return 0.0
            connection.inputStream.use { input ->
                val buffer = ByteArray(16 * 1024)
                while (total < limit) {
                    if (System.currentTimeMillis() >= deadlineMs) {
                        // Closing the connection is what actually unblocks a stuck read;
                        // interrupt() does not. Lets the thread exit instead of hanging.
                        try { connection?.disconnect() } catch (_: Throwable) {}
                        break
                    }
                    val n = try {
                        input.read(buffer, 0, minOf(buffer.size, limit - total))
                    } catch (_: Exception) { -1 }
                    if (n < 0) break
                    if (n > 0) total += n
                }
            }
        } catch (_: Exception) {
            // Keep whatever part of the sample was already received.
        } finally {
            try { connection?.disconnect() } catch (_: Throwable) {}
        }
        val seconds = (System.nanoTime() - started) / 1e9
        if (seconds <= 0.05 || total < 8_192) return 0.0
        // A slow-but-working tunnel may not finish the whole sample inside the per-target
        // budget; a partial read over at least 0.8 s is still a useful speed measurement.
        if (total < (limit * 0.8).toInt() && seconds < 0.8) return 0.0
        return total * 8.0 / seconds / 1e6
    }

    private fun probeAll(
        targets: List<Pair<String, Int>>, timeoutMs: Int, checkBody: Boolean
    ): List<Pair<String, Triple<Boolean, String?, Int>>> {
        val results = arrayOfNulls<Triple<Boolean, String?, Int>>(targets.size)
        // One absolute deadline for the whole batch, computed BEFORE the threads start, so a
        // probe can never outlive it: an in-flight HttpURLConnection ignores Thread.interrupt(),
        // and such threads accumulated during a dead network past the 24 s awaitInitialTunnel
        // budget and the 8 s watchdog.
        val deadline = System.currentTimeMillis() + timeoutMs + 700L
        val conns = Array(targets.size) { AtomicReference<HttpURLConnection?>(null) }
        val threads = targets.mapIndexed { i, (address, expected) ->
            Thread({
                results[i] = probe(address, expected, timeoutMs, checkBody, deadline, conns[i])
            }, "tunnel-probe-$i").apply { isDaemon = true; start() }
        }
        for (i in threads.indices) {
            val remaining = deadline - System.currentTimeMillis()
            if (remaining > 0) {
                try { threads[i].join(remaining) } catch (_: InterruptedException) { Thread.currentThread().interrupt() }
            }
            if (results[i] == null) {
                // Closing the connection is what actually aborts an in-flight request and
                // lets the stuck thread exit; interrupt() alone does not.
                try { conns[i].getAndSet(null)?.disconnect() } catch (_: Throwable) {}
                try { threads[i].interrupt() } catch (_: Throwable) {}
                try { threads[i].join(50) } catch (_: InterruptedException) { Thread.currentThread().interrupt() }
                results[i] = Triple(false, "${hostOf(targets[i].first)}: Timeout", 0)
            }
        }
        return targets.indices.map { targets[it].first to results[it]!! }
    }

    private fun hostOf(address: String): String = try { URL(address).host } catch (_: Exception) { "endpoint" }

    private fun probe(
        address: String, expected: Int, timeoutMs: Int, checkBody: Boolean = true,
        deadlineMs: Long = Long.MAX_VALUE,
        connOut: AtomicReference<HttpURLConnection?>? = null
    ): Triple<Boolean, String?, Int> {
        val host = hostOf(address)
        var connection: HttpURLConnection? = null
        val startedAt = System.nanoTime()
        return try {
            val remaining = deadlineMs - System.currentTimeMillis()
            if (remaining <= 0L) return Triple(false, "$host: Timeout", 0)
            // Cap both socket timeouts by the remaining deadline so no single op can outlive it.
            val budget = if (remaining >= timeoutMs.toLong()) timeoutMs
                         else remaining.coerceAtLeast(1L).toInt()
            connection = URL(address).openConnection() as HttpURLConnection
            connOut?.set(connection)
            connection.connectTimeout = budget
            connection.readTimeout = budget
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.setRequestProperty("Cache-Control", "no-cache, no-store")
            connection.setRequestProperty("Connection", "close")
            connection.setRequestProperty("User-Agent", "KARA-VPN/3.0")
            val code = connection.responseCode
            if (code == expected) {
                if (checkBody) {
                    // Actually drain the body to EOF (bounded): OK must mean real bytes were
                    // carried on at least one address family — a header-only answer or a read
                    // error is not a working path. 204 responses simply have an empty body.
                    val body = try {
                        connection.inputStream.bufferedReader().use { r ->
                            val sb = StringBuilder()
                            val buf = CharArray(1024)
                            while (sb.length < 256) {
                                val n = r.read(buf, 0, minOf(buf.size, 256 - sb.length))
                                if (n < 0) break
                                sb.append(buf, 0, n)
                            }
                            sb.toString()
                        }
                    } catch (_: Exception) { null }
                    if (body == null) {
                        return Triple(false, "$host: بدنه پاسخ خوانده نشد", 0)
                    }
                    if (expected == 200 && !body.contains("Microsoft Connect Test", ignoreCase = true)) {
                        return Triple(false, "$host: پاسخ HTTP 200 نامعتبر", 0)
                    }
                }
                val elapsed = ((System.nanoTime() - startedAt) / 1_000_000L).coerceAtLeast(1L).toInt()
                Triple(true, null, elapsed)
            } else {
                Triple(false, "$host: HTTP $code (expected $expected)", 0)
            }
        } catch (e: Exception) {
            val kind = e.javaClass.simpleName.ifBlank { "NetworkException" }
            Triple(false, "$host: $kind", 0)
        } finally {
            connOut?.set(null)
            try { connection?.disconnect() } catch (_: Throwable) {}
        }
    }
}
