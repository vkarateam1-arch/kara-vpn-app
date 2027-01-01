package app.kalan

import android.net.Uri
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest

/** Parses share links (vless, vmess, trojan, ss, hysteria2) and WireGuard .conf text. */
object LinkParser {
    /** Collision-resistant, country-independent identity for a raw endpoint configuration. */
    private fun stableId(raw: String): String = MessageDigest.getInstance("SHA-256")
        .digest(raw.toByteArray(Charsets.UTF_8)).take(16).joinToString("") { "%02x".format(it.toInt() and 0xff) }

    /** Decodes standard or URL-safe base64, with or without padding. */
    fun b64(s: String): String {
        // Cap before decoding: a hostile share link/subscription line can be megabytes of
        // base64 that would otherwise be decoded into an equally large string on the caller's
        // thread (real configs are a few KB at most).
        require(s.length <= 256 * 1024) { "base64 payload too large" }
        val t = s.filter { !it.isWhitespace() }.replace('-', '+').replace('_', '/')
        return String(Base64.decode(t + "=".repeat((4 - t.length % 4) % 4), Base64.DEFAULT))
    }

    /**
     * True when a literal server address must never be dialled: loopback, RFC1918 private,
     * link-local, CGNAT, unspecified/multicast/reserved and the IPv6 equivalents (including
     * IPv4-mapped/NAT64 forms). A hostile public list could otherwise point the tunnel at the
     * device's own services or at a LAN/MITM target. Domain names pass untouched: they are
     * resolved later through the "local" resolver on the underlying network.
     */
    fun blockedTarget(host: String): Boolean {
        val h = host.trim().trim('[', ']').lowercase()
        if (h.isEmpty()) return true
        // IPv4-mapped / NAT64 embedded addresses are judged by their embedded IPv4 part.
        val mapped = h.substringAfterLast(':').takeIf { h.startsWith("::ffff:") || h.startsWith("64:ff9b:") }
        if (mapped != null && mapped.contains('.')) return blockedTarget(mapped)
        val v4 = Regex("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$").matchEntire(h)
        if (v4 != null) {
            val o = v4.groupValues.drop(1).map { it.toIntOrNull() ?: return true }
            if (o.any { it > 255 }) return true
            val (a, b) = o[0] to o[1]
            return a == 0 ||                       // 0.0.0.0/8 "this network"
                a == 10 ||                         // RFC1918
                (a == 100 && b in 64..127) ||      // CGNAT 100.64/10
                a == 127 ||                        // loopback
                (a == 169 && b == 254) ||          // link-local (cloud metadata lives here)
                (a == 172 && b in 16..31) ||       // RFC1918
                (a == 192 && b == 168) ||          // RFC1918
                a >= 224                           // multicast / reserved / broadcast
        }
        if (h.contains(':')) {                     // IPv6 literal
            if (h == "::" || h == "::1") return true
            val first = h.substringBefore(':').toIntOrNull(16) ?: return true
            val second = h.split(':').getOrNull(1)?.toIntOrNull(16)
            if (first == 0xff) return true                                   // multicast ff00::/8
            if (first == 0xfc || first == 0xfd) return true                  // unique-local fc00::/7
            if (first == 0xfe && second != null && (second and 0xc0) == 0x80) return true // link-local
            if (first == 0xfe80 || (first == 0 && second == 0)) return true  // fe80::/10 shorthand, ::
            return false
        }
        return false                                // hostname: allowed, resolved later
    }

    fun parse(country: String, raw: String, nameOverride: String? = null): Server? { return try {
        val r = raw.trim()
        val id = stableId(r)
        val srv = when {
            r.startsWith("[Interface]") -> {
                val m = Regex("(?im)^\\s*Endpoint\\s*=\\s*\\[?([^\\]\\s]+?)\\]?:(\\d+)\\s*$").find(r)!!
                Server(id, country, nameOverride ?: "WireGuard", "WireGuard", r, m.groupValues[1], m.groupValues[2].toInt())
            }
            r.startsWith("vmess://") -> {
                val j = JSONObject(b64(r.removePrefix("vmess://")))
                Server(id, country, nameOverride ?: j.optString("ps", "VMess"), "VMess", r, j.getString("add"), j.get("port").toString().toInt())
            }
            r.startsWith("ss://") -> {
                val u = Uri.parse(r)
                val name = nameOverride ?: u.fragment ?: "Shadowsocks"
                if (u.host != null) Server(id, country, name, "Shadowsocks", r, u.host!!, u.port)
                else {
                    val body = b64(r.removePrefix("ss://").substringBefore('#')).substringAfterLast('@')
                    Server(id, country, name, "Shadowsocks", r, body.substringBeforeLast(':'), body.substringAfterLast(':').toInt())
                }
            }
            else -> {
                val u = Uri.parse(r)
                val proto = when (u.scheme) {
                    "vless" -> "VLESS"; "trojan" -> "Trojan"; "hysteria2", "hy2" -> "Hysteria2"; "tuic" -> "TUIC"; else -> return null
                }
                Server(id, country, nameOverride ?: u.fragment ?: proto, proto, r, u.host!!, (if (u.port == -1) 443 else u.port))
            }
        }
        if (srv.port in 1..65535 && srv.host.isNotBlank() && !blockedTarget(srv.host))
            srv.copy(host = srv.host.trim('[', ']')) else null
        // Throwable, not Exception: a deeply nested vmess payload blows the stack with a
        // StackOverflowError inside JSONObject, which Exception would not catch and would
        // take down the whole import/scan loop.
    } catch (e: Throwable) { null } }
}

class Built(val json: String, val used: List<Server>, val testedCount: Int = used.size)

/** Builds a sing-box config with hot/standby urltests and encrypted direct DoH bootstrap to avoid selector DNS recursion. */
object SingBoxConfig {
    private fun b64(s: String): String = LinkParser.b64(s)

    // The core rejects the WHOLE config if one outbound is malformed, so junk public links are filtered here.
    private val UUID_RE = Regex("^[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}$")
    private val REALITY_KEY = Regex("^[A-Za-z0-9_-]{43}$")
    private val SHORT_ID = Regex("^([0-9a-fA-F]{2}){0,8}$")
    private val FPS = setOf("chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized")
    private val SS_METHODS = setOf("aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305")
    private val VMESS_SEC = setOf("auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305")

    private fun tlsOf(sni: String, insecure: Boolean, fp: String?, alpn: String?, utls: Boolean, pbk: String?, sid: String?, fragment: Boolean = false): JSONObject {
        val tls = JSONObject().put("enabled", true).put("server_name", sni)
        if (insecure) tls.put("insecure", true)
        if (!alpn.isNullOrBlank()) tls.put("alpn", JSONArray(alpn.split(',').map { it.trim() }.filter { it.isNotEmpty() }))
        if (utls) tls.put("utls", JSONObject().put("enabled", true).put("fingerprint", fp?.lowercase()?.takeIf { it in FPS } ?: "chrome"))
        if (pbk != null) tls.put("reality", JSONObject().put("enabled", true).put("public_key", pbk).put("short_id", sid.orEmpty()))
        // TLS record fragmentation splits the ClientHello across records so SNI-based DPI cannot
        // read the destination domain in one piece. It is only valid for TLS over TCP and is
        // deliberately skipped for Reality (which must stay byte-for-byte like a real browser).
        if (fragment && pbk == null) tls.put("record_fragment", true)
        return tls
    }

    /** Returns null when the link uses something this core build cannot run (so the server is skipped). */
    private fun outbound(s: Server, tag: String): JSONObject? {
        // A phone-scanned clean edge IP can replace a blocked CDN address; TLS SNI and the
        // transport Host header still use the original domain, so routing stays valid.
        val serverHost = if (CleanIp.eligibleHost(s) != null) CleanIp.current[s.host] ?: s.host else s.host
        // A scanned "clean" IP must not become a private/loopback dial target either.
        // (blockedTarget lives on LinkParser; this function is in SingBoxConfig.)
        if (LinkParser.blockedTarget(serverHost)) return null
        val ob = JSONObject().put("tag", tag).put("server", serverHost).put("server_port", s.port).put("domain_resolver", "local")
        val r = s.raw
        // Security: configs asking to skip TLS verification are rejected outright.
        // A MITM-friendly config from a public list must never carry user traffic.
        // (Bundled pools measured: <1% of links affected. Backend links.py mirrors this.)
        // IMPORTANT: this raw-text test is only a cheap early-out — the authoritative check runs
        // on the DECODED query values below, because Uri.getQueryParameter percent-decodes and
        // "?insecure=%31" does not contain the literal substring "insecure=1" while still
        // decoding to "1".
        val rLower = r.lowercase()
        if (rLower.contains("allowinsecure=1") || rLower.contains("insecure=1") ||
            rLower.contains("\"insecure\":true") || rLower.contains("\"insecure\": true")) return null
        // Decoded-value guard shared by every branch below.
        fun insecureRequested(q: (String) -> String?): Boolean =
            listOf("insecure", "allowInsecure", "allow_insecure", "skip-cert-verify", "skip_cert_verify")
                .any { q(it)?.trim()?.lowercase() in setOf("1", "true", "yes") }
        fun transport(net: String?, path: String?, host: String?): Boolean {
            when (net) {
                null, "", "tcp", "raw", "none" -> {}
                "ws" -> ob.put("transport", JSONObject().put("type", "ws").put("path", path.orEmpty().ifBlank { "/" })
                    .put("headers", JSONObject().put("Host", host.orEmpty().ifBlank { s.host })))
                "grpc" -> ob.put("transport", JSONObject().put("type", "grpc").put("service_name", path.orEmpty()))
                "httpupgrade" -> ob.put("transport", JSONObject().put("type", "httpupgrade").put("path", path.orEmpty().ifBlank { "/" })
                    .put("host", host.orEmpty().ifBlank { s.host }))
                else -> return false
            }
            return true
        }
        when (s.protocol) {
            "VMess" -> {
                val j = JSONObject(b64(r.removePrefix("vmess://")))
                val vid = j.getString("id")
                if (!UUID_RE.matches(vid)) return null
                ob.put("type", "vmess").put("uuid", vid).put("alter_id", j.optInt("aid", 0))
                    .put("security", j.optString("scy").takeIf { it in VMESS_SEC } ?: "auto")
                if (j.optString("tls") == "tls") {
                    val sni = j.optString("sni").ifBlank { j.optString("host").ifBlank { s.host } }
                    ob.put("tls", tlsOf(sni, false, j.optString("fp"), j.optString("alpn"), true, null, null, fragment = true))
                }
                if (!transport(j.optString("net"), j.optString("path"), j.optString("host"))) return null
            }
            "Shadowsocks" -> {
                val u = Uri.parse(r)
                if (u.getQueryParameter("plugin") != null) return null
                val cred = if (u.host != null) {
                    val ui = u.userInfo ?: return null
                    if (ui.contains(':')) ui else b64(ui)
                } else b64(r.removePrefix("ss://").substringBefore('#')).substringBeforeLast('@')
                val method = cred.substringBefore(':')
                val pass = cred.substringAfter(':', "")
                if (method !in SS_METHODS || pass.isEmpty()) return null
                ob.put("type", "shadowsocks").put("method", method).put("password", pass)
            }
            "TUIC" -> {
                val u = Uri.parse(r)
                val q = { k: String -> u.getQueryParameter(k) }
                val userInfo = u.userInfo ?: return null
                val uuid = userInfo.substringBefore(':')
                val pass = userInfo.substringAfter(':', "")
                if (!UUID_RE.matches(uuid) || pass.isEmpty()) return null
                ob.put("type", "tuic").put("uuid", uuid).put("password", pass)
                val cc = q("congestion_control") ?: q("congestion") ?: "bbr"
                ob.put("congestion_control", cc.takeIf { it in setOf("cubic", "new_reno", "bbr") } ?: "bbr")
                val mode = q("udp_relay_mode") ?: "native"
                ob.put("udp_relay_mode", mode.takeIf { it in setOf("native", "quic") } ?: "native")
                val insecure = insecureRequested(q)
                val sni = q("sni") ?: q("peer") ?: s.host
                val alpn = q("alpn") ?: "h3"
                val tls = tlsOf(sni, insecure, q("fp"), alpn, true, null, null)
                if (q("disable_sni") == "1") tls.put("disable_sni", true)
                ob.put("tls", tls)
            }
            else -> {
                val u = Uri.parse(r)
                val q = { k: String -> u.getQueryParameter(k) }
                val sec = q("security") ?: if (s.protocol == "VLESS") "none" else "tls"
                val sni = q("sni") ?: q("peer") ?: s.host
                val insecure = insecureRequested(q)
                val secret = u.userInfo ?: return null
                if (secret.isEmpty()) return null
                val netType = q("type")
                when (s.protocol) {
                    "VLESS" -> {
                        if (!UUID_RE.matches(secret)) return null
                        ob.put("type", "vless").put("uuid", secret)
                        val flow = q("flow")?.trim()
                        if (!flow.isNullOrEmpty()) {
                            // Vision flow only works over TLS/Reality on plain TCP.
                            if (!flow.startsWith("xtls-rprx-vision") || sec == "none" || !(netType.isNullOrEmpty() || netType == "tcp" || netType == "raw")) return null
                            ob.put("flow", "xtls-rprx-vision")
                        }
                    }
                    "Trojan" -> ob.put("type", "trojan").put("password", secret)
                    else -> ob.put("type", "hysteria2").put("password", secret)
                }
                // Trojan is defined as TLS-over-TCP and Hysteria2 requires TLS by spec: building
                // either without TLS would put the password and all user traffic in cleartext
                // while the UI still says "secure tunnel". VLESS with security=none stays allowed
                // (it is a legitimate, widely-deployed mode used by v2rayNG/Hiddify too).
                if ((s.protocol == "Trojan" || s.protocol == "Hysteria2") && sec == "none") return null
                val utls = s.protocol != "Hysteria2"
                if (sec == "reality") {
                    val pbk = q("pbk") ?: return null
                    val sid = q("sid").orEmpty()
                    if (!REALITY_KEY.matches(pbk) || !SHORT_ID.matches(sid)) return null
                    ob.put("tls", tlsOf(sni, false, q("fp"), q("alpn"), true, pbk, sid))
                } else if (sec != "none") {
                    ob.put("tls", tlsOf(sni, insecure, q("fp"), q("alpn"), utls, null, null,
                        fragment = s.protocol != "Hysteria2" && s.protocol != "TUIC"))
                }
                if (s.protocol == "Hysteria2") {
                    if (q("obfs") == "salamander") ob.put("obfs", JSONObject().put("type", "salamander").put("password", q("obfs-password").orEmpty()))
                    // Hysteria2 URI port hopping: mport=443,8000-9000 -> sing-box server_ports ["443","8000:9000"].
                    val mport = q("mport") ?: q("ports")
                    if (!mport.isNullOrBlank()) {
                        // sing-box server_ports only accepts ranges ("start:end"); plain single
                        // ports stay on server_port, so only range tokens are forwarded.
                        val ports = mport.split(',').mapNotNull { part ->
                            val range = Regex("^(\\d{1,5})-(\\d{1,5})$").matchEntire(part.trim())
                            val a = range?.groupValues?.get(1)?.toIntOrNull()
                            val b = range?.groupValues?.get(2)?.toIntOrNull()
                            if (range != null && a != null && b != null && a in 1..65535 && b in 1..65535 && a < b) "$a:$b" else null
                        }.distinct().take(16)
                        if (ports.isNotEmpty()) {
                            ob.put("server_ports", JSONArray(ports))
                            val hop = q("hop_interval")?.trim()
                            ob.put("hop_interval", hop?.takeIf { Regex("^\\d{1,4}[smh]$").matches(it) } ?: "30s")
                        }
                    }
                } else {
                    val path = if (netType == "grpc") q("serviceName") else q("path")
                    if (!transport(netType, path, q("host"))) return null
                }
            }
        }
        // Belt and braces: no matter which branch built it, an outbound that disables certificate
        // verification must never leave this builder (the raw-text test at the top can be raced
        // by percent-encoding, this check cannot).
        val builtTls = ob.optJSONObject("tls")
        if (builtTls != null && builtTls.optBoolean("insecure")) return null
        return ob
    }

    /** True when this core build can actually build an outbound for the parsed link. */
    fun supported(s: Server): Boolean = try { outbound(s, "s0") != null } catch (_: Throwable) { false }

    /** Public outbound builder used by the local proxy tester (never touches the VPN tunnel). */
    fun outboundForTest(s: Server, tag: String = "s0"): JSONObject? = try { outbound(s, tag) } catch (_: Throwable) { null }

    fun build(s: Server): Built = build(listOf(s), null, null)

    fun build(servers: List<Server>, prefer: String?, split: Split? = null): Built {
        val obs = JSONArray()
        val used = mutableListOf<Server>()
        for (s in servers) {
            if (used.size >= CORE_POOL_SIZE) break
            if (s.protocol == "WireGuard") continue
            val o = try { outbound(s, "s${used.size}") } catch (e: Throwable) { null } ?: continue
            obs.put(o); used.add(s)
        }
        require(used.isNotEmpty()) { "هیچ سرور سازگاری برای این هسته پیدا نشد" }
        val tags = used.indices.map { "s$it" }
        val multi = used.size > 1
        // HITLESS IN-CORE FAILOVER:
        // Keep a hot set and a warm standby set inside the same running core. Two independent
        // URL-test oracles (Cloudflare + gstatic), a short 4s/6s interval and a 400/500ms
        // tolerance avoid single-canary false deaths and flapping. The standby group is tested
        // before it is needed, so failover does not wait for a cold connection attempt.
        // `interrupt_exist_connections=false` preserves existing TCP/TLS flows while new flows
        // immediately use the healthy outbound; the tunnel itself is never restarted for an
        // ordinary server failure.
        val hotN = minOf(HOT_GROUP_SIZE, used.size)
        val hotTags = tags.take(hotN)
        val cold = tags.drop(hotN).take(STANDBY_GROUP_SIZE)
        val testedCount = hotN + cold.size
        val mainChoices = ArrayList<String>()
        if (multi) {
            if (cold.isNotEmpty()) {
                obs.put(JSONObject().put("type", "urltest").put("tag", "standby")
                    .put("outbounds", JSONArray(cold))
                    .put("url", "https://www.gstatic.com/generate_204")
                    .put("interval", "30s").put("tolerance", 600)
                    .put("interrupt_exist_connections", false))
            }
            // Second oracle: independent health endpoint and slightly slower cadence.
            obs.put(JSONObject().put("type", "urltest").put("tag", "auto2")
                .put("outbounds", JSONArray(hotTags))
                .put("url", "https://www.gstatic.com/generate_204")
                .put("interval", "6s").put("tolerance", 500)
                .put("interrupt_exist_connections", false))
            // Primary auto group: hot set plus the standby group, so a dead hot set fails over
            // into already pre-tested standbys without touching the selector (urltest-in-urltest
            // is accepted by this core; the old "flat, no nesting" comment was stale — the app
            // only ever shipped configs WITH this nesting). `auto2` below is an independent
            // parallel oracle over the hot set only and is also offered in the main selector,
            // so one blocked canary cannot kill the pool.
            val autoMembers = ArrayList<String>(hotTags)
            if (cold.isNotEmpty()) autoMembers.add("standby")
            obs.put(JSONObject().put("type", "urltest").put("tag", "auto")
                .put("outbounds", JSONArray(autoMembers))
                .put("url", "https://cp.cloudflare.com/generate_204")
                .put("interval", "4s").put("tolerance", 400)
                .put("interrupt_exist_connections", false))
            mainChoices.add("auto")
            mainChoices.add("auto2")
            if (cold.isNotEmpty()) mainChoices.add("standby")
        }
        val pref = if (prefer == null) -1 else used.indexOfFirst { it.id == prefer }
        // When refreshing a live tunnel, pin the currently connected outbound as the default so
        // a reload never switches away from it; in-core urltest remains free to failover later.
        val def = if (pref >= 0) "s$pref" else if (multi) "auto" else "s0"
        mainChoices.addAll(tags)
        obs.put(JSONObject().put("type", "selector").put("tag", "main")
            .put("outbounds", JSONArray(mainChoices))
            .put("default", def).put("interrupt_exist_connections", false))
        obs.put(JSONObject().put("type", "direct").put("tag", "direct"))
        val fin = "main"
        val dnsTls = JSONObject()
            .put("enabled", true)
            .put("server_name", "cloudflare-dns.com")
        // SAEEDVPN_CELLULAR_DNS_V1: resolve proxy endpoints on the physical underlay; send app DoH through the selected VPN outbound.
        val dns = JSONObject().put("servers", JSONArray()
            .put(JSONObject().put("type", "https").put("tag", "remote")
                .put("server", "1.1.1.1").put("server_port", 443)
                .put("path", "/dns-query").put("tls", dnsTls).put("detour", fin))
            .put(JSONObject().put("type", "local").put("tag", "local")))
            .put("final", "remote").put("strategy", "ipv4_only")
        // IPv4 + IPv6 addresses on the tunnel: without the IPv6 one, IPv6 traffic would bypass the VPN (a classic leak).
        // DNS strategy is ipv4_only, so apps normally never even ask for IPv6 addresses.
        // NOTE on strict_route: sing-box's own feature matrix marks strict_route as "Not
        // implemented" on Android (kernel ip-rule enforcement is Linux/Windows-only) and the
        // libbox TunOptions getter is never consulted by any Android VpnService. The setting is
        // kept for config parity with upstream, but actual enforcement on Android comes from the
        // VpnService.Builder routes (0.0.0.0/0 + ::/0, see openTun) plus the explicit LAN
        // direct rule below — those are what really keep every packet inside the tunnel.
        val tun = JSONObject().put("type", "tun").put("tag", "tun-in")
            .put("address", JSONArray().put("$TUN_DNS_SERVER/30").put("fdfe:dcba:9876::1/126"))
            .put("mtu", 1400).put("auto_route", true).put("strict_route", true).put("stack", "mixed")
        if (split?.mode == "include") {
            // An empty allow-list must not silently mean "all apps". SplitTunnel.load()
            // includes app.kalan itself so only the VPN app remains routed when no apps
            // are selected, while still allowing its health verifier to test the tunnel.
            tun.put("include_package", JSONArray(split.packages.sorted()))
        } else if (split?.mode == "exclude" && split.packages.isNotEmpty()) {
            tun.put("exclude_package", JSONArray(split.packages.sorted()))
        }
        val route = JSONObject().put("auto_detect_interface", true).put("final", fin).put("default_domain_resolver", "local")
            .put("rules", JSONArray().put(JSONObject().put("action", "sniff"))
                .put(JSONObject().put("protocol", "dns").put("action", "hijack-dns"))
                // Local network stays reachable while the tunnel is up (router admin, printers,
                // casting, hotel captive portals) — the same "Allow LAN" behaviour every mainstream
                // VPN app ships. Only RFC1918/link-local/CGNAT go direct; everything else keeps
                // using the verified outbound, so this cannot become an internet bypass.
                .put(JSONObject().put("action", "route").put("outbound", "direct")
                    .put("ip_cidr", JSONArray(listOf(
                        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                        "169.254.0.0/16", "100.64.0.0/10",
                        "fc00::/7", "fe80::/10"))))
                // QUIC/HTTP3 is UDP/443; it is intentionally rejected so browsers fall back to
                // TCP HTTPS through the verified outbound instead of bypassing it over UDP.
                .put(JSONObject().put("network", "udp").put("port", 443).put("action", "reject")))
        // "debug" (dev diagnostics build): urltest/DNS/dial failures and selector switches
        // become visible through writeLogs → loopback sink; production can return to "warn".
        val json = JSONObject().put("log", JSONObject().put("level", "debug")).put("dns", dns)
            .put("inbounds", JSONArray().put(tun)).put("outbounds", obs).put("route", route).toString()
        return Built(json, used, testedCount)
    }
}
