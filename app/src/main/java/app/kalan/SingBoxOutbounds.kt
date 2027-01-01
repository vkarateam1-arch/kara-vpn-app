package app.kalan

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.net.URLEncoder

/**
 * Converts a sing-box JSON subscription (Au1rxx `singbox-DE.json` style: an `outbounds`
 * array with urltest/selector/direct helpers) into the share-link format consumed by
 * [LinkParser] and [SingBoxConfig], so every source goes through one verification pipeline.
 *
 * Nothing here marks a server as working: conversion only makes the candidate testable by
 * the real local sing-box HTTPS + DE exit-IP gate.
 */
object SingBoxOutbounds {
    private val SKIP_TYPES = setOf("urltest", "selector", "direct", "block", "dns", "unknown")

    fun isJson(text: String): Boolean {
        val t = text.trimStart()
        return t.startsWith("{") || t.startsWith("[")
    }

    fun extract(text: String, maxLinks: Int = 10_000): List<String> {
        val root = try {
            val t = text.trim()
            if (t.startsWith("[")) null else JSONObject(t)
        } catch (_: Exception) { return emptyList() }
        val outbounds: JSONArray = root?.optJSONArray("outbounds")
            ?: try { JSONArray(text.trim()) } catch (_: Exception) { return emptyList() }
        val out = ArrayList<String>()
        for (i in 0 until outbounds.length()) {
            if (out.size >= maxLinks) break
            val ob = outbounds.optJSONObject(i) ?: continue
            val uri = toShareLink(ob) ?: continue
            if (uri.isNotEmpty()) out.add(uri)
        }
        return out
    }

    private fun enc(v: String): String = URLEncoder.encode(v, "UTF-8")

    private fun q(sb: StringBuilder, key: String, value: String?) {
        if (value.isNullOrBlank()) return
        if (sb.isNotEmpty()) sb.append('&')
        sb.append(key).append('=').append(enc(value))
    }

    private fun cleanTag(ob: JSONObject, fallback: String): String {
        val raw = ob.optString("tag").ifBlank { ob.optString("name") }.ifBlank { fallback }
        return raw.replace(Regex("[\\s#?\\[\\]]+"), " ").trim().take(64).ifBlank { fallback }
    }

    private fun alpn(tls: JSONObject?): String? {
        val a = tls?.optJSONArray("alpn") ?: return null
        return (0 until a.length()).mapNotNull { a.optString(it) }.joinToString(",").ifBlank { null }
    }

    private fun securityOf(tls: JSONObject?): String = when {
        tls?.optJSONObject("reality")?.optBoolean("enabled") == true -> "reality"
        tls?.optBoolean("enabled") == true -> "tls"
        else -> "none"
    }

    private val JSONObject.supportedNet: String?
        get() {
            val type = optJSONObject("transport")?.optString("type").orEmpty().lowercase()
            return when (type) {
                "", "tcp", "raw", "none" -> "tcp"
                "ws", "grpc", "httpupgrade" -> type
                else -> null
            }
        }

    private fun appendTransport(sb: StringBuilder, ob: JSONObject): Boolean {
        val net = ob.supportedNet ?: return false
        val tr = ob.optJSONObject("transport")
        if (net != "tcp") q(sb, "type", net)
        when (net) {
            "ws", "httpupgrade" -> {
                q(sb, "path", tr?.optString("path")?.ifBlank { "/" })
                q(sb, "host", tr?.optString("host")
                    ?: tr?.optJSONObject("headers")?.optString("Host")
                    ?: ob.optString("server"))
            }
            "grpc" -> q(sb, "serviceName", tr?.optString("service_name"))
        }
        return true
    }

    private fun appendTls(sb: StringBuilder, ob: JSONObject, forHysteria: Boolean = false) {
        val tls = ob.optJSONObject("tls") ?: return
        val sec = securityOf(tls)
        q(sb, "security", sec)
        if (sec == "none") return
        tls.optString("server_name").takeIf { it.isNotBlank() }?.let { q(sb, "sni", it) }
        if (tls.optBoolean("insecure")) q(sb, "allowInsecure", "1")
        if (!forHysteria) {
            tls.optJSONObject("utls")?.optString("fingerprint")?.let { q(sb, "fp", it) }
        }
        alpn(tls)?.let { q(sb, "alpn", it) }
        tls.optJSONObject("reality")?.let { r ->
            r.optString("public_key").takeIf { it.isNotBlank() }?.let { q(sb, "pbk", it) }
            r.optString("short_id").takeIf { it.isNotBlank() }?.let { q(sb, "sid", it) }
        }
        if (forHysteria) {
            ob.optJSONObject("obfs")?.let { o ->
                if (o.optString("type") == "salamander") {
                    q(sb, "obfs", "salamander")
                    q(sb, "obfs-password", o.optString("password"))
                }
            }
        }
    }

    private fun toShareLink(ob: JSONObject): String? {
        val type = ob.optString("type").lowercase()
        if (type in SKIP_TYPES) return null
        val host = ob.optString("server").ifBlank { return null }
        val port = ob.optInt("server_port", 0)
        if (port !in 1..65535) return null

        return when (type) {
            "shadowsocks" -> {
                val method = ob.optString("method").ifBlank { return null }
                val pass = ob.optString("password").ifBlank { return null }
                val cred = Base64.encodeToString("$method:$pass".toByteArray(Charsets.UTF_8),
                    Base64.NO_WRAP or Base64.URL_SAFE)
                val tag = enc(cleanTag(ob, "DE-SS"))
                "ss://$cred@$host:$port#$tag"
            }
            "vmess" -> {
                val uuid = ob.optString("uuid").ifBlank { return null }
                val tls = ob.optJSONObject("tls")
                val net = ob.supportedNet ?: return null
                val j = JSONObject()
                    .put("v", "2")
                    .put("ps", cleanTag(ob, "DE-VMESS"))
                    .put("add", host)
                    .put("port", port)
                    .put("id", uuid)
                    .put("aid", ob.optInt("alter_id", 0))
                    .put("scy", ob.optString("security").ifBlank { "auto" })
                    .put("net", net)
                    .put("tls", if (securityOf(tls) == "none") "" else "tls")
                    .put("sni", tls?.optString("server_name").orEmpty())
                if (net != "tcp") {
                    val tr = ob.optJSONObject("transport")
                    if (net == "grpc") j.put("path", tr?.optString("service_name").orEmpty())
                    else {
                        j.put("path", tr?.optString("path").orEmpty().ifBlank { "/" })
                        j.put("host", tr?.optString("host").orEmpty())
                    }
                }
                "vmess://" + Base64.encodeToString(j.toString().toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
            }
            "vless", "trojan", "hysteria2", "tuic" -> {
                val secret = if (type == "vless") ob.optString("uuid")
                else ob.optString("password").ifBlank { ob.optString("uuid") }
                if (secret.isBlank()) return null
                val scheme = if (type == "hysteria2") "hysteria2" else type
                val userInfo = if (type == "tuic") {
                    val uuid = ob.optString("uuid").ifBlank { return null }
                    "$uuid:$secret"
                } else secret
                val query = StringBuilder()
                if (type == "vless") q(query, "encryption", "none")
                if (type == "tuic") {
                    q(query, "congestion_control", ob.optString("congestion_control"))
                    q(query, "udp_relay_mode", ob.optString("udp_relay_mode"))
                }
                val sec = securityOf(ob.optJSONObject("tls"))
                if (type == "vless" || type == "trojan") {
                    val flow = ob.optString("flow")
                    if (flow.isNotBlank() && sec != "none" && ob.supportedNet == "tcp") {
                        q(query, "flow", flow)
                    }
                    if (!appendTransport(query, ob)) return null
                }
                appendTls(query, ob, forHysteria = type == "hysteria2")
                val qs = if (query.isEmpty()) "" else "?$query"
                "$scheme://$userInfo@$host:$port$qs#" + enc(cleanTag(ob, "DE-$type"))
            }
            else -> null
        }
    }
}
