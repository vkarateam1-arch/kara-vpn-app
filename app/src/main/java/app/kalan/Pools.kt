package app.kalan

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.net.Network
import android.os.Build
import android.util.Base64
import androidx.core.app.NotificationCompat
import java.net.HttpURLConnection
import java.net.URL

object Pools {
    private val SCHEMES = listOf("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://")
    private val HTML_LINK =
        Regex("""(?:vless|vmess|trojan|ss|hysteria2|hy2|tuic)://[^\s"'<>\\]+""")
    private val HTML_ENTITY =
        Regex("""&(#x?[0-9a-fA-F]+|amp|lt|gt|quot|apos);""")

    private fun looksLikeHtml(line: String): Boolean {
        val s = line.trimStart().take(512).lowercase()
        return s.startsWith("<!doctype html") || s.startsWith("<html") ||
            s.contains("<head") || s.contains("<body") || s.contains("tgme_widget_message")
    }

    /** Public feeds (Telegram web previews, HTML proxy pages) embed configs with HTML entities. */
    private fun htmlUnescape(raw: String): String {
        if (!raw.contains('&')) return raw
        return HTML_ENTITY.replace(raw) { m ->
            val e = m.groupValues[1]
            when (e) {
                "amp" -> "&"
                "lt" -> "<"
                "gt" -> ">"
                "quot" -> "\""
                "apos" -> "'"
                else -> try {
                    val code = if (e.startsWith("#x", ignoreCase = true)) e.substring(2).toInt(16)
                    else e.substring(1).toInt()
                    if (code in 1..0x10FFFF) String(Character.toChars(code)) else m.value
                } catch (_: Exception) { m.value }
            }
        }
    }

    /**
     * Single pass over the buffered text: true as soon as JSON nesting exceeds [maxDepth].
     * String literals are skipped so braces inside quotes cannot mask (or fake) depth.
     * Cheap early-abort guard for org.json, which recurses per nesting level.
     */
    private fun exceedsMaxDepth(text: String, maxDepth: Int = 64): Boolean {
        var depth = 0
        var inString = false
        var escaped = false
        for (i in text.indices) {
            val ch = text[i]
            if (inString) {
                when {
                    escaped -> escaped = false
                    ch == '\\' -> escaped = true
                    ch == '"' -> inString = false
                }
                continue
            }
            when (ch) {
                '"' -> inString = true
                '{', '[' -> { depth++; if (depth > maxDepth) return true }
                '}', ']' -> depth--
            }
        }
        return false
    }

    /**
     * Downloads a subscription (plain, base64, or an HTML/Telegram page) and returns the share
     * links inside it. Plain lists stop reading as soon as [maxLinks] lines were collected, so
     * huge multi-MB repositories do not delay a refresh on a slow mobile connection.
     */
    fun fetch(
        url: String, net: Network? = null, connectTimeoutMs: Int = 8_000,
        readTimeoutMs: Int = 15_000, maxLinks: Int = 2_000,
        headers: Map<String, String> = emptyMap(),
        onStatus: ((code: Int, responseHeaders: Map<String, List<String>>) -> Unit)? = null
    ): List<String> {
        var current = url
        val limit = maxLinks.coerceIn(1, 10_000)
        repeat(3) {
            var connection: HttpURLConnection? = null
            try {
                val u = URL(current)
                // Raw subscriptions are an opt-in fallback only; never fetch them over cleartext HTTP.
                if (u.protocol != "https") return emptyList()
                connection = (net?.openConnection(u) ?: u.openConnection()) as HttpURLConnection
                connection.connectTimeout = connectTimeoutMs
                connection.readTimeout = readTimeoutMs
                connection.instanceFollowRedirects = false
                connection.setRequestProperty("User-Agent", "KARA-VPN/3.0")
                connection.setRequestProperty("Accept", "text/plain, application/json;q=0.9, application/octet-stream;q=0.8, */*;q=0.1")
                for ((k, v) in headers) connection.setRequestProperty(k, v)
                val code = connection.responseCode
                if (onStatus != null) onStatus(code, connection.headerFields)
                // 304 must be decided BEFORE the redirect range: `301..308` also contains
                // 304, and a NOT_MODIFIED reply has no Location, which used to return
                // emptyList() here as if it were a broken redirect.
                if (code == HttpURLConnection.HTTP_NOT_MODIFIED) return emptyList()
                if (code in 301..308) {
                    val location = connection.getHeaderField("Location") ?: return emptyList()
                    val next = URL(u, location).toString()
                    if (!next.startsWith("https://")) return emptyList()
                    current = next
                    return@repeat
                }
                if (code != HttpURLConnection.HTTP_OK) return emptyList()
                val declared = connection.contentLengthLong
                if (declared > 8_000_000L) return emptyList()
                val matched = ArrayList<String>(minOf(limit, 256))
                val seen = HashSet<String>()
                val base64Buffer = StringBuilder()
                val htmlBuffer = StringBuilder()
                val jsonBuffer = StringBuilder()
                var htmlMode = false
                var jsonMode = false
                var sawScheme = false
                var total = 0
                connection.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
                    while (true) {
                        val line = reader.readLine() ?: break
                        // Per-line cap: readLine() has already materialised the line (cannot be
                        // avoided), so stop immediately instead of reading more of a pathological
                        // response. Residual risk: one already-allocated oversized line can still
                        // spike memory before this check runs.
                        if (line.length > 1_000_000) break
                        total += line.length + 1
                        if (total > 8_000_000) break
                        val t = line.trim()
                        if (t.isEmpty()) continue
                        // sing-box JSON subscriptions (e.g. Au1rxx `singbox-DE.json`) carry an
                        // `outbounds` array instead of share links. Convert them once into URIs.
                        if (!jsonMode && !htmlMode && !sawScheme && matched.isEmpty() && SingBoxOutbounds.isJson(t)) {
                            jsonMode = true
                        }
                        if (jsonMode) {
                            if (jsonBuffer.length < 8_000_000) jsonBuffer.append(t).append('\n')
                            continue
                        }
                        // Telegram / proxy HTML pages embed configs inside markup. Read the whole
                        // page (bounded) and extract links after HTML-unescaping them.
                        if (!htmlMode && !sawScheme && matched.isEmpty() && looksLikeHtml(t)) {
                            htmlMode = true
                        }
                        if (htmlMode) {
                            if (htmlBuffer.length < 8_000_000) {
                                htmlBuffer.append(t).append('\n')
                            }
                            continue
                        }
                        if (t.length > 16_384) {
                            // Some sources are one huge base64 line (e.g. multi-MB vmess lists).
                            if (!sawScheme && t.length <= 8_000_000) base64Buffer.append(t)
                            continue
                        }
                        if (!sawScheme && t.contains("://")) sawScheme = true
                        if (sawScheme) {
                            if (SCHEMES.any { t.startsWith(it) } && seen.add(t)) {
                                matched.add(t)
                                if (matched.size >= limit) break
                            }
                        } else {
                            base64Buffer.append(t)
                            if (base64Buffer.length > 8_000_000) break
                        }
                    }
                }
                if (jsonBuffer.isNotEmpty()) {
                    val text = jsonBuffer.toString()
                    // org.json recurses once per nesting level: a deeply nested document
                    // throws StackOverflowError (an Error, not an Exception) and would kill
                    // the process, so reject over-deep JSON before handing it to the parser.
                    if (!exceedsMaxDepth(text)) {
                        val converted = try {
                            SingBoxOutbounds.extract(text, limit)
                        } catch (_: Throwable) { emptyList() }
                        if (converted.isNotEmpty()) return converted
                    }
                }
                if (htmlBuffer.isNotEmpty()) {
                    try {
                        val text = htmlUnescape(htmlBuffer.toString())
                        for (m in HTML_LINK.findAll(text)) {
                            val link = m.value.trimEnd(',', '.', ';', ')', ']', '}', '"')
                            if (link.length in 8..16_384 && seen.add(link)) {
                                matched.add(link)
                                if (matched.size >= limit) break
                            }
                        }
                    } catch (_: Throwable) { return emptyList() }
                }
                if (matched.isNotEmpty()) return matched
                if (!sawScheme && !htmlMode && base64Buffer.isNotEmpty()) {
                    return try {
                        val text = LinkParser.b64(base64Buffer.toString())
                        text.lineSequence().map { it.trim() }
                            .filter { line -> line.length <= 16_384 && SCHEMES.any { line.startsWith(it) } }
                            .distinct().take(limit).toList()
                    } catch (_: Throwable) { emptyList() }
                }
                return emptyList()
            } catch (_: Throwable) {
                // Includes Error subclasses (StackOverflowError from org.json recursion).
                return emptyList()
            } finally {
                try { connection?.disconnect() } catch (_: Exception) {}
            }
        }
        return emptyList()
    }
}

object Notifier {
    fun show(ctx: Context, items: List<Pair<Server, Int>>) {
        if (Build.VERSION.SDK_INT >= 33 &&
            ctx.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
        if (items.isEmpty()) return
        val nm = ctx.getSystemService(NotificationManager::class.java)
        // Channel creation always runs (guarded for API < 26) immediately BEFORE notify():
        // notify() on an uncreated channel id is a silent no-op. Persian name/description
        // so the channel reads correctly in the system notification settings.
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(
                NotificationChannel("pool", "اعلان‌های KARA VPN", NotificationManager.IMPORTANCE_LOW)
                    .apply { description = "جایگاه‌های تأییدشده و وضعیت استخر سرور" }
            )
        }
        val text = items.joinToString("\n") { "${it.first.protocol} · ${it.first.host.take(22)} · ${it.second} ms" }
        val n = NotificationCompat.Builder(ctx, "pool")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("KARA VPN · جایگاه‌های تأییدشده")
            .setContentText("${items.size} سرور تأییدشده برای اپراتور فعلی")
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setOnlyAlertOnce(true).build()
        nm.notify(1, n)
    }
}
