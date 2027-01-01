package app.kalan

import android.content.Context
import android.net.Network
import android.system.Os
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

class Announce(val messages: List<String>, val flags: Map<String, Boolean>, val latest: Int, val min: Int, val url: String, val notes: String)
class Metric(val ping: Int, val jitter: Int, val loss: Double, val speed: Double, val upload: Double, val uptime: Double)

/**
 * Talks to the SAEED VPN backend(s). Every manifest and every country pool is signed (ECDSA P-256);
 * the app trusts it ONLY if the signature verifies with a bundled key or a key learned from an earlier
 * verified document (key rotation). Per-country pools (Germany DE only in this release) and the signed manifest each keep
 * independent anti-rollback state and an atomic authenticated cache; expiry uses network time, not the
 * phone clock. The legacy combined pool.json/pool.sig stays supported for older deployments.
 */
object BackendClient {
    /** Preference order for round-robin combining; any measured 2-letter exit is accepted. */
    private val COUNTRY_CODES = COUNTRIES.map { it.code }

    private class Cfg(val backends: List<String>, val keys: List<String>, val apiKey: String)

    private class ManifestEntry(
        val country: String, val pool: String, val sig: String,
        val seq: Long, val generated: Long, val validUntil: Long, val servers: Int
    )

    private class ParsedManifest(
        val seq: Long, val generated: Long, val validUntil: Long, val version: Int,
        val vantages: List<String>, val entries: List<ManifestEntry>,
        val announce: Announce?, val keys: JSONArray?
    )

    private class ParsedPool(
        val rows: List<Pair<Server, Int>>,
        val scores: Map<String, Int>,
        val countries: Map<String, String>,
        val metrics: Map<String, Metric>,
        val generated: Long, val validUntil: Long, val seq: Long, val version: Int,
        val vantages: List<String>, val announce: Announce?, val keys: JSONArray?
    )

    @Volatile var announce: Announce? = null

    /** Freshness/version metadata of the last accepted signed manifest/pool (also survives cache load). */
    @Volatile var poolMeta: PoolMeta = PoolMeta()
        private set

    /** Verified servers grouped by signed country pool (Germany DE only). */
    @Volatile var poolCountries: Map<String, List<Pair<Server, Int>>> = emptyMap()
        private set

    fun flag(name: String, default: Boolean): Boolean = announce?.flags?.get(name) ?: default

    private fun prefs(ctx: Context) = ctx.getSharedPreferences("kalan", 0)

    /** A wrong/hostile Date header must not stretch or shrink accepted pool lifetime: ±15 min. */
    private const val MAX_CLOCK_SKEW_MS = 15 * 60_000L

    /** Skew of the in-flight response; persisted only after the body+signature verified. */
    @Volatile private var pendingClockSkew: Long = 0L

    private fun clampClockSkew(ms: Long): Long = ms.coerceIn(-MAX_CLOCK_SKEW_MS, MAX_CLOCK_SKEW_MS)

    /** Network-time offset for the freshness checks; clamped on read too (older installs may hold an unclamped value). */
    private fun clockSkew(ctx: Context): Long = clampClockSkew(prefs(ctx).getLong("clock_skew", 0L))

    /** Persists the skew only after the caller verified the body+signature; keeps the
     *  previous value when the response carried no Date header. */
    private fun persistClockSkew(ctx: Context) {
        val skew = pendingClockSkew
        if (skew != 0L) prefs(ctx).edit().putLong("clock_skew", skew).apply()
    }

    private fun bundledKeys(ctx: Context): List<String> = try {
        val o = JSONObject(ctx.assets.open("backend.json").bufferedReader().readText())
        val keys = mutableListOf<String>()
        o.optString("publicKey").takeIf { it.isNotBlank() }?.let { keys.add(it) }
        o.optJSONArray("publicKeys")?.let { a -> for (i in 0 until a.length()) a.getString(i).takeIf { it.isNotBlank() }?.let { keys.add(it) } }
        keys.distinct()
    } catch (_: Exception) { emptyList() }

    private fun learnedKeys(ctx: Context): List<String> = try {
        val a = JSONArray(prefs(ctx).getString("bk_keys", "[]"))
        (0 until a.length()).map { a.getString(it) }
    } catch (_: Exception) { emptyList() }

    private fun cfg(ctx: Context): Cfg? = try {
        val o = JSONObject(ctx.assets.open("backend.json").bufferedReader().readText())
        val a = o.optJSONArray("backends") ?: JSONArray()
        val list = (0 until a.length()).map { a.getString(it).trim().trimEnd('/') }
            .filter { it.startsWith("https://") && !it.contains("REPLACE-") }   // https only; ignore the unedited placeholder
        val keys = (bundledKeys(ctx) + learnedKeys(ctx)).distinct()
        if (list.isEmpty() || keys.isEmpty()) null else Cfg(list, keys, o.optString("apiKey"))
    } catch (_: Exception) { null }

    /** True when backend.json has at least one real https backend and a public key. */
    fun isConfigured(ctx: Context): Boolean = cfg(ctx) != null

    /** Shared backend URLs, trusted public keys and API key for Active Pool consumption. */
    fun signingContext(ctx: Context): Triple<List<String>, List<String>, String>? =
        cfg(ctx)?.let { Triple(it.backends, it.keys, it.apiKey) }

    fun verify(pubB64: String, body: ByteArray, sigB64: String): Boolean = try {
        val pub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(Base64.decode(pubB64, Base64.DEFAULT)))
        val sg = Signature.getInstance("SHA256withECDSA")
        sg.initVerify(pub)
        sg.update(body)
        sg.verify(Base64.decode(sigB64.trim(), Base64.DEFAULT))
    } catch (_: Exception) { false }

    private fun verifyAny(keys: List<String>, body: ByteArray, sig: String): String? = keys.firstOrNull { verify(it, body, sig) }

    private fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString("") { "%02x".format(it.toInt() and 0xff) }

    /** State slot used for pools received through the share/import feature (no backend origin). */
    private const val SHARED_SLOT = "_shared"

    /**
     * Per-backend state namespace. Every configured backend runs its own monotonic seq counter
     * (wall-clock based), so giving all of them ONE shared anti-rollback slot would let whichever
     * backend published most recently lock the other two out forever — only one pipeline would
     * ever serve. Each backend therefore owns its own seq/hash slot AND its own cache envelope,
     * which also makes the concurrent fetch below race-safe (no two threads touch one file).
     */
    private fun slotFor(base: String): String =
        "_" + sha256(base.trimEnd('/').toByteArray(Charsets.UTF_8)).take(8)

    /**
     * Anti-rollback state for one slot. A slot that has never been written is seeded once from the
     * pre-slot shared keys, so upgrading an existing install keeps its rollback protection instead
     * of restarting from zero; every seq is wall-clock based, so a document published after the
     * upgrade always carries a higher seq than the old maximum.
     */
    private fun rollbackState(ctx: Context, slotKey: String, legacyKey: String): Pair<Long, String> {
        val p = prefs(ctx)
        val seq = p.getLong(slotKey, -1L)
        if (seq >= 0L) return seq to p.getString(slotKey.replace("seq", "hash"), "").orEmpty()
        return p.getLong(legacyKey, 0L) to p.getString(legacyKey.replace("seq", "hash"), "").orEmpty()
    }

    /** All state slots this install may hold: one per configured backend plus the import slot. */
    private fun slotsFor(ctx: Context): List<String> =
        (listOf(SHARED_SLOT) + (cfg(ctx)?.backends ?: emptyList()).map { slotFor(it) }).distinct()

    private fun get(ctx: Context, url: String, apiKey: String, net: Network?, wantSigHeader: Boolean): Pair<ByteArray, String?>? {
        val u = URL(url)
        if (u.protocol != "https") return null
        val c = (net?.openConnection(u) ?: u.openConnection()) as HttpURLConnection
        try {
            c.connectTimeout = 8000
            c.readTimeout = 15000
            c.instanceFollowRedirects = false
            c.setRequestProperty("User-Agent", "KARA-VPN/3.0")
            c.setRequestProperty("Accept", "application/json, text/plain;q=0.9, */*;q=0.1")
            if (apiKey.isNotBlank()) c.setRequestProperty("X-Kalan-Key", apiKey)
            if (c.responseCode != HttpURLConnection.HTTP_OK) return null
            val declared = c.contentLengthLong
            if (declared > 2_000_000L) return null
            // Read the Date header but never persist it here: only a body+signature that
            // verifies may influence accepted pool lifetime (see persistClockSkew).
            val date = c.date
            pendingClockSkew = if (date > 0L) clampClockSkew(date - System.currentTimeMillis()) else 0L
            val body = c.inputStream.use { input ->
                val out = ByteArrayOutputStream(minOf(if (declared > 0) declared.toInt() else 8192, 64 * 1024))
                val buffer = ByteArray(16 * 1024)
                var total = 0
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    total += n
                    if (total > 2_000_000) return null
                    out.write(buffer, 0, n)
                }
                out.toByteArray()
            }
            if (body.isEmpty()) return null
            return body to if (wantSigHeader) c.getHeaderField("X-Kalan-Signature") else null
        } finally {
            c.disconnect()
        }
    }

    private fun adoptKeys(ctx: Context, ks: JSONArray?) {
        val arr = ks ?: return            // absent = leave as is; present = authoritative list (revokes the rest)
        val bundled = bundledKeys(ctx)
        val out = JSONArray()
        for (i in 0 until minOf(arr.length(), 5)) {
            val k = arr.optString(i)
            if (k.isBlank() || k in bundled) continue
            try { KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(Base64.decode(k, Base64.DEFAULT))); out.put(k) } catch (_: Exception) {}
        }
        prefs(ctx).edit().putString("bk_keys", out.toString()).apply()
    }

    private fun parseVantages(o: JSONObject): List<String> =
        o.optJSONArray("vantages")?.let { arr ->
            (0 until minOf(arr.length(), 16)).mapNotNull { arr.optString(it).takeIf { v -> v.isNotBlank() } }
        }.orEmpty()

    private fun parseAnnounce(o: JSONObject): Announce {
        val msgs = o.optJSONArray("messages")
        val flags = HashMap<String, Boolean>()
        o.optJSONObject("flags")?.let { f -> f.keys().forEach { k -> flags[k] = f.optBoolean(k) } }
        val app = o.optJSONObject("app")
        return Announce(
            messages = if (msgs == null) emptyList() else (0 until msgs.length()).map { msgs.optString(it) }.filter { it.isNotBlank() },
            flags = flags, latest = app?.optInt("latest", 0) ?: 0, min = app?.optInt("min", 0) ?: 0,
            url = app?.optString("url").orEmpty(), notes = app?.optString("notes").orEmpty())
    }

    /**
     * Parses a signed manifest after signature verification. Enforces monotonic seq, same-seq hash
     * pinning, network-time freshness and a bounded validity window.
     */
    private fun parseManifest(ctx: Context, body: ByteArray, graceSeconds: Long, slot: String): ParsedManifest? {
        val o = try { JSONObject(String(body, Charsets.UTF_8)) } catch (_: Exception) { return null }
        val seq = o.optLong("seq")
        val (previousSeq, previousHash) = rollbackState(ctx, "bk_m_seq$slot", "bk_m_seq")
        if (seq < 1L || seq < previousSeq) return null
        if (seq == previousSeq && previousHash.isNotBlank() && previousHash != sha256(body)) return null
        val generated = o.optLong("generated")
        val validUntil = o.optLong("valid_until")
        val now = (System.currentTimeMillis() + clockSkew(ctx)) / 1000L
        if (generated <= 0L || validUntil <= generated || validUntil - generated > 48 * 3600L) return null
        if (generated > now + 10 * 60L || now > validUntil + graceSeconds) return null
        val version = o.optInt("version", 0)
        if (version < 3) return null
        val arr = o.optJSONArray("countries") ?: return null
        val entries = ArrayList<ManifestEntry>()
        val seen = HashSet<String>()
        for (i in 0 until minOf(arr.length(), 8)) {
            val e = arr.optJSONObject(i) ?: continue
            val cc = e.optString("country").trim().uppercase()
            if (!cc.matches(Regex("^[A-Z]{2}$")) || !seen.add(cc)) continue
            val pool = e.optString("pool").trim().ifBlank { "pool-${cc.lowercase()}.json" }
            val sig = e.optString("sig").trim().ifBlank { "pool-${cc.lowercase()}.sig" }
            if (!pool.matches(Regex("^[A-Za-z0-9._-]+$")) || !sig.matches(Regex("^[A-Za-z0-9._-]+$"))) continue
            val pSeq = e.optLong("seq")
            val pGen = e.optLong("generated")
            val pValid = e.optLong("valid_until")
            if (pSeq < 1L || pGen <= 0L || pValid <= pGen || pValid - pGen > 48 * 3600L) return null
            entries.add(ManifestEntry(cc, pool, sig, pSeq, pGen, pValid, e.optInt("servers", 0)))
        }
        if (entries.isEmpty()) return null
        return ParsedManifest(seq, generated, validUntil, version, parseVantages(o), entries,
            parseAnnounce(o), o.optJSONArray("keys"))
    }

    /**
     * Parses a signed pool after signature verification. When [expectedCountry] is set, the document
     * must declare that country AND every single server in it must have that measured exit country;
     * otherwise the whole document is rejected.
     */
    private fun parsePool(
        ctx: Context, body: ByteArray, graceSeconds: Long, expectedCountry: String?,
        prevSeq: Long, prevHash: String
    ): ParsedPool? {
        val o = try { JSONObject(String(body, Charsets.UTF_8)) } catch (_: Exception) { return null }
        val seq = o.optLong("seq")
        if (seq < 1L || seq < prevSeq) return null
        if (seq == prevSeq && prevHash.isNotBlank() && prevHash != sha256(body)) return null
        val generated = o.optLong("generated")
        val validUntil = o.optLong("valid_until")
        val now = (System.currentTimeMillis() + clockSkew(ctx)) / 1000L
        if (generated <= 0L || validUntil <= generated || validUntil - generated > 48 * 3600L) return null
        if (generated > now + 10 * 60L || now > validUntil + graceSeconds) return null
        val docCountry = o.optString("country").trim().uppercase()
        if (expectedCountry != null && docCountry != expectedCountry) return null
        val arr = o.optJSONArray("servers") ?: return null
        val out = ArrayList<Pair<Server, Int>>()
        val scores = HashMap<String, Int>()
        val countries = HashMap<String, String>()
        val metrics = HashMap<String, Metric>()
        for (i in 0 until arr.length()) {
            val e = arr.optJSONObject(i) ?: continue
            val exitCountry = e.optString("country").ifBlank { e.optString("exit_country") }.trim().uppercase()
            if (expectedCountry != null && exitCountry != expectedCountry) return null
            val checked = e.optLong("checked")
            val ping = e.optInt("ping", 0)
            // A valid signature alone does not make an old individual test result current.
            if (checked <= 0L || checked > generated + 60L || generated - checked > 3 * 3600L || ping <= 0) continue
            // Stamp the *measured* exit country onto the row itself (not just the
            // side map): slot selection, the local store and ready-pool fill all
            // key off Server.country, so a "POOL" placeholder hid every signed
            // server from the slots until the phone scanner re-measured it.
            val serverCountry = expectedCountry
                ?: exitCountry.takeIf { it.length == 2 } ?: "POOL"
            val s = LinkParser.parse(serverCountry, e.optString("link")) ?: continue
            out.add(s to ping)
            scores[s.id] = Math.round(e.optDouble("score", 0.0)).toInt()
            if (exitCountry.length == 2) countries[s.id] = exitCountry
            metrics[s.id] = Metric(e.optInt("ping", 0), e.optInt("jitter", 0), e.optDouble("loss", 0.0),
                e.optDouble("speed", 0.0), e.optDouble("upload", 0.0), e.optDouble("uptime", 1.0))
        }
        // Accept a partially healthy, signed pool. A fresh set of verified servers is better
        // than rejecting it and silently retaining older candidates.
        if (out.isEmpty()) return null
        out.sortByDescending { scores[it.first.id] ?: 0 }
        return ParsedPool(out, scores, countries, metrics, generated, validUntil, seq,
            o.optInt("version", 0), parseVantages(o), parseAnnounce(o), o.optJSONArray("keys"))
    }

    /** One signed envelope per document is committed with a same-directory POSIX rename. */
    private fun writeAtomically(file: File, bytes: ByteArray) {
        val temp = File(file.parentFile, file.name + ".${System.nanoTime()}.tmp")
        try {
            FileOutputStream(temp).use { stream ->
                stream.write(bytes)
                stream.fd.sync()
            }
            Os.rename(temp.absolutePath, file.absolutePath)
        } finally {
            if (temp.exists()) temp.delete()
        }
    }

    private fun saveEnvelope(ctx: Context, name: String, body: ByteArray, sig: String): Boolean = try {
        val envelope = JSONObject()
            .put("v", 1)
            .put("body", Base64.encodeToString(body, Base64.NO_WRAP))
            .put("sig", sig.trim())
            .toString().toByteArray(Charsets.UTF_8)
        writeAtomically(File(ctx.filesDir, name), envelope)
        true
    } catch (_: Exception) { false }

    private fun readEnvelope(ctx: Context, name: String): Pair<ByteArray, String>? = try {
        val f = File(ctx.filesDir, name)
        if (!f.isFile) null
        else if (f.length() > 2_800_000L) null
        else {
            val cached = JSONObject(f.readText())
            if (cached.optInt("v") != 1) null
            else {
                val body = Base64.decode(cached.getString("body"), Base64.DEFAULT)
                val sig = cached.getString("sig")
                if (body.size > 2_000_000) null else body to sig
            }
        }
    } catch (_: Exception) { null }

    private fun readLegacyPoolCache(ctx: Context, slot: String): Pair<ByteArray, String>? {
        readEnvelope(ctx, "bk_pool$slot.cache")?.let { return it }
        if (slot != SHARED_SLOT) return null   // pre-slot caches belong to the unknown-origin bucket
        // Read the previous two-file cache for one-time migration; the next successful fetch writes an envelope.
        readEnvelope(ctx, "bk_pool.cache")?.let { return it }
        return try {
            val body = File(ctx.filesDir, "bk_pool.json").readBytes()
            val sig = File(ctx.filesDir, "bk_pool.sig").readText()
            if (body.size > 2_000_000) null else body to sig
        } catch (_: Exception) { null }
    }

    private fun commitManifest(ctx: Context, body: ByteArray, m: ParsedManifest, slot: String) {
        val ok = prefs(ctx).edit()
            .putLong("bk_m_seq$slot", m.seq)
            .putString("bk_m_hash$slot", sha256(body))
            .commit()
        if (!ok) throw IllegalStateException("cannot persist signed manifest anti-rollback state")
    }

    private fun commitCountry(ctx: Context, cc: String, body: ByteArray, p: ParsedPool, slot: String) {
        val ok = prefs(ctx).edit()
            .putLong("bk_seq_$cc$slot", p.seq)
            .putString("bk_hash_$cc$slot", sha256(body))
            .commit()
        if (!ok) throw IllegalStateException("cannot persist signed country pool anti-rollback state")
        adoptKeys(ctx, p.keys)
    }

    private fun commitLegacy(ctx: Context, body: ByteArray, p: ParsedPool, slot: String) {
        val ok = prefs(ctx).edit()
            .putLong("bk_seq$slot", p.seq)
            .putString("bk_hash$slot", sha256(body))
            .commit()
        if (!ok) throw IllegalStateException("cannot persist signed-pool anti-rollback state")
        adoptKeys(ctx, p.keys)
    }

    private fun applyCombined(
        manifest: ParsedManifest?, parsed: List<ParsedPool>,
        merged: Map<String, List<Pair<Server, Int>>>
    ) {
        val scores = HashMap<String, Int>()
        val countries = HashMap<String, String>()
        val metrics = HashMap<String, Metric>()
        for (p in parsed) {
            scores.putAll(p.scores)
            countries.putAll(p.countries)
            metrics.putAll(p.metrics)
        }
        PoolRepo.scores = scores
        PoolRepo.countries = countries
        PoolRepo.metrics = metrics
        poolCountries = merged
        announce = manifest?.announce ?: parsed.mapNotNull { it.announce }.firstOrNull() ?: announce
        // Several backends may contribute to one merged view: take the NEWEST generated time but
        // the EARLIEST expiry, so metadata can never claim the combined pool lives longer than
        // the shortest-lived document that actually makes it up.
        var generated = manifest?.generated ?: 0L
        var validUntil = manifest?.validUntil ?: 0L
        var seq = manifest?.seq ?: 0L
        var version = manifest?.version ?: 0
        if (manifest == null) validUntil = Long.MAX_VALUE
        for (p in parsed) {
            if (p.generated > generated) generated = p.generated
            if (p.validUntil < validUntil) validUntil = p.validUntil
            if (p.seq > seq) seq = p.seq
            if (p.version > version) version = p.version
        }
        if (validUntil == Long.MAX_VALUE) validUntil = 0L
        val vantages = ((manifest?.vantages ?: emptyList()) + parsed.flatMap { it.vantages }).distinct()
        poolMeta = PoolMeta(
            generated = generated, validUntil = validUntil, seq = seq, version = version,
            vantages = vantages, servers = merged.values.sumOf { it.size },
            verifiedAtMs = System.currentTimeMillis()
        )
    }

    private fun applyLegacy(parsed: ParsedPool) {
        PoolRepo.scores = parsed.scores
        PoolRepo.countries = parsed.countries
        PoolRepo.metrics = parsed.metrics
        poolCountries = parsed.rows.groupBy { parsed.countries[it.first.id] ?: "" }
        announce = parsed.announce
        poolMeta = PoolMeta(
            generated = parsed.generated, validUntil = parsed.validUntil, seq = parsed.seq,
            version = parsed.version, vantages = parsed.vantages, servers = parsed.rows.size,
            verifiedAtMs = System.currentTimeMillis()
        )
    }

    /** Round-robin across country pools so the phone sees a balanced four-country seed. */
    private fun combineRows(merged: Map<String, List<Pair<Server, Int>>>): List<Pair<Server, Int>> {
        val lists = COUNTRY_CODES.mapNotNull { merged[it]?.takeIf { l -> l.isNotEmpty() } }
        val out = ArrayList<Pair<Server, Int>>()
        var idx = 0
        while (out.size < SIGNED_CACHE_SIZE) {
            var added = false
            for (l in lists) {
                if (idx < l.size) {
                    out.add(l[idx])
                    added = true
                    if (out.size >= SIGNED_CACHE_SIZE) break
                }
            }
            if (!added) break
            idx++
        }
        return out
    }

    private fun fetchManifest(ctx: Context, c: Cfg, base: String, net: Network?): ParsedManifest? {
        val slot = slotFor(base)
        for (mode in 0..1) {
            try {
                val body: ByteArray
                val sig: String
                if (mode == 0) {
                    val pair = get(ctx, "$base/v1/manifest", c.apiKey, net, true) ?: continue
                    body = pair.first
                    sig = pair.second ?: continue
                } else {
                    val mb = get(ctx, "$base/manifest.json", c.apiKey, net, false) ?: continue
                    val sb = get(ctx, "$base/manifest.sig", c.apiKey, net, false) ?: continue
                    body = mb.first
                    sig = String(sb.first, Charsets.UTF_8).trim()
                }
                if (sig.isBlank() || verifyAny(c.keys, body, sig) == null) {
                    // Static hosts serve manifest.json and manifest.sig separately; a deploy can briefly split them.
                    if (mode == 1) Thread.sleep(1500)
                    continue
                }
                persistClockSkew(ctx)   // body+signature verified: the Date header may now be trusted
                val parsed = parseManifest(ctx, body, 0L, slot) ?: continue
                if (!saveEnvelope(ctx, "bk_manifest$slot.cache", body, sig)) continue
                commitManifest(ctx, body, parsed, slot)
                adoptKeys(ctx, parsed.keys)
                announce = parsed.announce ?: announce
                return parsed
            } catch (_: Exception) {}
        }
        return null
    }

    private fun fetchCountry(
        ctx: Context, c: Cfg, base: String, entry: ManifestEntry, net: Network?
    ): ParsedPool? {
        val cc = entry.country
        val slot = slotFor(base)
        for (mode in 0..1) {
            try {
                val body: ByteArray
                val sig: String
                if (mode == 0) {
                    val pair = get(ctx, "$base/v1/pools/$cc", c.apiKey, net, true) ?: continue
                    body = pair.first
                    sig = pair.second ?: continue
                } else {
                    val pb = get(ctx, "$base/${entry.pool}", c.apiKey, net, false) ?: continue
                    val sb = get(ctx, "$base/${entry.sig}", c.apiKey, net, false) ?: continue
                    body = pb.first
                    sig = String(sb.first, Charsets.UTF_8).trim()
                }
                if (sig.isBlank() || verifyAny(c.keys, body, sig) == null) {
                    if (mode == 1) Thread.sleep(1200)
                    continue
                }
                persistClockSkew(ctx)   // body+signature verified: the Date header may now be trusted
                val (prevSeq, prevHash) = rollbackState(ctx, "bk_seq_$cc$slot", "bk_seq_$cc")
                val parsed = parsePool(ctx, body, 0L, cc, prevSeq, prevHash) ?: continue
                if (parsed.seq < entry.seq) continue
                if (!saveEnvelope(ctx, "bk_pool_$cc$slot.cache", body, sig)) continue
                commitCountry(ctx, cc, body, parsed, slot)
                return parsed
            } catch (_: Exception) {}
        }
        return null
    }

    private fun loadManifestCached(ctx: Context, c: Cfg, base: String): ParsedManifest? {
        val slot = slotFor(base)
        val env = readEnvelope(ctx, "bk_manifest$slot.cache") ?: return null
        if (verifyAny(c.keys, env.first, env.second) == null) return null
        val parsed = parseManifest(ctx, env.first, CACHE_GRACE_SECONDS, slot) ?: return null
        try {
            commitManifest(ctx, env.first, parsed, slot)
            adoptKeys(ctx, parsed.keys)
        } catch (_: Exception) { return null }
        if (parsed.announce != null) announce = parsed.announce
        return parsed
    }

    private fun loadCountryCached(ctx: Context, c: Cfg, base: String, entry: ManifestEntry): ParsedPool? {
        val cc = entry.country
        val slot = slotFor(base)
        val env = readEnvelope(ctx, "bk_pool_$cc$slot.cache") ?: return null
        if (verifyAny(c.keys, env.first, env.second) == null) return null
        val (prevSeq, prevHash) = rollbackState(ctx, "bk_seq_$cc$slot", "bk_seq_$cc")
        val parsed = parsePool(ctx, env.first, CACHE_GRACE_SECONDS, cc, prevSeq, prevHash) ?: return null
        if (parsed.seq < entry.seq) return null
        try { commitCountry(ctx, cc, env.first, parsed, slot) } catch (_: Exception) { return null }
        return parsed
    }

    private fun loadLegacyCached(ctx: Context, c: Cfg, slot: String): ParsedPool? {
        val env = readLegacyPoolCache(ctx, slot) ?: return null
        if (verifyAny(c.keys, env.first, env.second) == null) return null
        val (prevSeq, prevHash) = rollbackState(ctx, "bk_seq$slot", "bk_seq")
        val parsed = parsePool(ctx, env.first, CACHE_GRACE_SECONDS, null, prevSeq, prevHash) ?: return null
        try { commitLegacy(ctx, env.first, parsed, slot) } catch (_: Exception) { return null }
        return parsed
    }

    /** One backend's verified contribution; collected on its own thread and merged by the coordinator. */
    private class BackendPart(
        val manifest: ParsedManifest?,
        val pools: List<ParsedPool>,
        /** Rows grouped by measured exit country (round-robin combine + poolCountries display). */
        val rows: Map<String, List<Pair<Server, Int>>>,
        /** Legacy single-pool rows kept country-agnostic so no measured exit is lost to the combine cap. */
        val flat: List<Pair<Server, Int>>
    )

    private fun fetchLegacyPool(ctx: Context, c: Cfg, base: String, net: Network?): ParsedPool? {
        for (mode in 0..1) {
            try {
                val body: ByteArray
                val sig: String
                if (mode == 0) {
                    val pair = get(ctx, "$base/v1/pool", c.apiKey, net, true) ?: continue
                    body = pair.first
                    sig = pair.second ?: continue
                } else {
                    val pb = get(ctx, "$base/pool.json", c.apiKey, net, false) ?: continue
                    val sb = get(ctx, "$base/pool.sig", c.apiKey, net, false) ?: continue
                    body = pb.first
                    sig = String(sb.first, Charsets.UTF_8).trim()
                }
                if (sig.isBlank() || verifyAny(c.keys, body, sig) == null) {
                    if (mode == 1) Thread.sleep(2500)
                    continue
                }
                persistClockSkew(ctx)   // body+signature verified: the Date header may now be trusted
                val slot = slotFor(base)
                val (prevSeq, prevHash) = rollbackState(ctx, "bk_seq$slot", "bk_seq")
                val parsed = parsePool(ctx, body, 0L, null, prevSeq, prevHash) ?: continue
                if (!saveEnvelope(ctx, "bk_pool$slot.cache", body, sig)) continue
                commitLegacy(ctx, body, parsed, slot)
                return parsed
            } catch (_: Exception) {}
        }
        return null
    }

    /** Everything one backend can contribute right now: signed manifest + country pools, or its legacy pool. */
    private fun collectBackend(ctx: Context, c: Cfg, base: String, net: Network?): BackendPart? {
        val rows = LinkedHashMap<String, List<Pair<Server, Int>>>()
        val pools = ArrayList<ParsedPool>()
        val flat = ArrayList<Pair<Server, Int>>()
        var manifest: ParsedManifest? = null
        val m = fetchManifest(ctx, c, base, net)
        if (m != null) {
            manifest = m
            for (entry in m.entries) {
                val active = cfg(ctx) ?: c
                val p = fetchCountry(ctx, active, base, entry, net)
                    ?: loadCountryCached(ctx, cfg(ctx) ?: active, base, entry)
                    ?: continue
                rows[entry.country] = (rows[entry.country].orEmpty() + p.rows).distinctBy { it.first.id }
                pools.add(p)
            }
        }
        if (rows.isEmpty()) {
            // Legacy single-pool fallback for backends that have not published a manifest yet.
            val legacy = fetchLegacyPool(ctx, c, base, net)
            if (legacy != null) {
                pools.add(legacy)
                for (row in legacy.rows) {
                    val cc = legacy.countries[row.first.id].orEmpty().trim().uppercase()
                    rows[cc] = (rows[cc].orEmpty() + listOf(row)).distinctBy { it.first.id }
                    flat.add(row)
                }
            }
        }
        if (manifest == null && pools.isEmpty() && flat.isEmpty()) return null
        return BackendPart(manifest, pools, rows, flat)
    }

    /**
     * Signed country pools first (manifest), then legacy single pools, then authenticated cache.
     * Every configured backend is fetched CONCURRENTLY and all of their signed pools are merged
     * into one balanced list: each pipeline collects a disjoint set of sources, so the phone gets
     * the whole fleet in a single refresh instead of only whichever backend answered first.
     * Each backend owns its own state slot and cache envelope, so the threads never race on a
     * preference key or a file. Returns null only when nothing valid exists anywhere (cache included).
     */
    fun fetchPool(ctx: Context, net: Network?): List<Pair<Server, Int>>? {
        val c = cfg(ctx) ?: return null
        val parts = java.util.Collections.synchronizedList(ArrayList<BackendPart>())
        val threads = c.backends.shuffled().map { base ->
            Thread {
                try { collectBackend(ctx, c, base, net)?.let { parts.add(it) } } catch (_: Exception) {}
            }.apply { isDaemon = true }
        }
        threads.forEach { it.start() }
        // Each get() already carries 8s/15s timeouts; the budget only bounds a blackholed host,
        // and whatever arrived by then is still a valid, signature-checked contribution.
        threads.forEach { it.join(BACKEND_FETCH_BUDGET_MS) }
        val snapshot: List<BackendPart> = synchronized(parts) { ArrayList(parts) }

        val merged = LinkedHashMap<String, List<Pair<Server, Int>>>()
        val parsedList = ArrayList<ParsedPool>()
        val flat = ArrayList<Pair<Server, Int>>()
        var manifest: ParsedManifest? = null
        for (part in snapshot) {
            if (manifest == null) manifest = part.manifest
            parsedList.addAll(part.pools)
            for ((cc, rows) in part.rows) {
                merged[cc] = (merged[cc].orEmpty() + rows).distinctBy { it.first.id }
            }
            for (row in part.flat) if (flat.none { it.first.id == row.first.id }) flat.add(row)
        }
        if (merged.isEmpty() && flat.isEmpty()) return loadVerifiedCachedPool(ctx)
        applyCombined(manifest, parsedList, merged)
        PoolRepo.signedStale = false   // fresh network fetch (grace 0) cannot be expired
        return combineWithFlat(merged, flat)
    }

    /** Round-robin combine, then append country-agnostic legacy rows the combine pass cannot see. */
    private fun combineWithFlat(
        merged: Map<String, List<Pair<Server, Int>>>, flat: List<Pair<Server, Int>>
    ): List<Pair<Server, Int>> {
        val out = combineRows(merged).toMutableList()
        val seen = out.mapTo(HashSet()) { it.first.id }
        for (row in flat) {
            if (out.size >= SIGNED_CACHE_SIZE) break
            if (seen.add(row.first.id)) out.add(row)
        }
        return out
    }

    /** How long an expired-but-signed cached pool may still supply candidates
     *  when the backend is unreachable. Signature still verified; on-device
     *  tests still gate every server before use. Fresh-network pools stay strict. */
    private const val CACHE_GRACE_SECONDS = 24 * 3600L

    /** Upper bound on waiting for all configured backends at once (per-request timeouts still apply);
     *  a contribution that arrives inside the budget is signature-checked and used as-is. */
    private const val BACKEND_FETCH_BUDGET_MS = 30_000L

    /** Cache accessor used by background/Quick Settings auto-connect. Signature-verified;
     *  accepts signed cache up to CACHE_GRACE_SECONDS past expiry as fallback supply. */
    fun loadVerifiedCachedPool(ctx: Context): List<Pair<Server, Int>>? {
        val c = cfg(ctx)
        if (c == null) {
            PoolRepo.signedStale = false
            return null
        }
        // Every backend keeps its own envelope, so the offline path reads all of them and merges
        // exactly like the network path — one dead or expired pipeline never hides the others.
        val merged = LinkedHashMap<String, List<Pair<Server, Int>>>()
        val parsedList = ArrayList<ParsedPool>()
        val flat = ArrayList<Pair<Server, Int>>()
        var manifest: ParsedManifest? = null
        for (base in c.backends) {
            val m = loadManifestCached(ctx, c, base)
            if (m != null) {
                if (manifest == null) manifest = m
                for (entry in m.entries) {
                    val active = cfg(ctx) ?: c
                    val p = loadCountryCached(ctx, active, base, entry) ?: continue
                    merged[entry.country] = (merged[entry.country].orEmpty() + p.rows).distinctBy { it.first.id }
                    parsedList.add(p)
                }
                continue
            }
            val legacy = loadLegacyCached(ctx, c, slotFor(base)) ?: continue
            parsedList.add(legacy)
            for (row in legacy.rows) {
                val cc = legacy.countries[row.first.id].orEmpty().trim().uppercase()
                merged[cc] = (merged[cc].orEmpty() + listOf(row)).distinctBy { it.first.id }
                flat.add(row)
            }
        }
        // Pools received through the share/import feature carry no backend origin.
        loadLegacyCached(ctx, c, SHARED_SLOT)?.let { shared ->
            parsedList.add(shared)
            for (row in shared.rows) {
                val cc = shared.countries[row.first.id].orEmpty().trim().uppercase()
                merged[cc] = (merged[cc].orEmpty() + listOf(row)).distinctBy { it.first.id }
                flat.add(row)
            }
        }
        // An imported document may also be a per-country pool; it has no manifest to gate it,
        // so the signature, freshness and its own slot's anti-rollback state are the checks.
        for (cc in COUNTRY_CODES) {
            val env = readEnvelope(ctx, "bk_pool_$cc$SHARED_SLOT.cache") ?: continue
            if (verifyAny(c.keys, env.first, env.second) == null) continue
            val (prevSeq, prevHash) = rollbackState(ctx, "bk_seq_$cc$SHARED_SLOT", "bk_seq_$cc")
            val sharedCountry = parsePool(ctx, env.first, CACHE_GRACE_SECONDS, cc, prevSeq, prevHash) ?: continue
            parsedList.add(sharedCountry)
            merged[cc] = (merged[cc].orEmpty() + sharedCountry.rows).distinctBy { it.first.id }
        }
        if (merged.isEmpty() && flat.isEmpty()) {
            PoolRepo.signedStale = false
            return null
        }
        applyCombined(manifest, parsedList, merged)
        PoolRepo.verified = true
        PoolRepo.source = "verified"
        // Distinguish the grace-window serve: signature-valid but past valid_until.
        PoolRepo.signedStale = poolMeta.validUntil in 1L..(System.currentTimeMillis() / 1000L)
        return combineWithFlat(merged, flat).takeIf { it.isNotEmpty() }
    }

    /** Exports only the currently valid signed pool, including after migration to the atomic cache envelope. */
    fun exportPool(ctx: Context): File? {
        return try {
            val c = cfg(ctx) ?: return null
            val candidates = listOf(null) + COUNTRY_CODES
            for (slot in slotsFor(ctx)) {
                for (cc in candidates) {
                    val env = if (cc == null) readLegacyPoolCache(ctx, slot)
                    else readEnvelope(ctx, "bk_pool_$cc$slot.cache")
                    if (env == null) continue
                    val body = env.first
                    val sig = env.second
                    if (body.size > 2_000_000 || verifyAny(c.keys, body, sig) == null) continue
                    val (prevSeq, prevHash) = if (cc == null) rollbackState(ctx, "bk_seq$slot", "bk_seq")
                    else rollbackState(ctx, "bk_seq_$cc$slot", "bk_seq_$cc")
                    val parsed = parsePool(ctx, body, CACHE_GRACE_SECONDS, cc, prevSeq, prevHash)
                    if (parsed == null) continue
                    val directory = File(ctx.cacheDir, "shared").apply { mkdirs() }
                    val f = File(directory, "saeedvpn-pool.svp")
                    val output = JSONObject().put("v", 1)
                        .put("body", Base64.encodeToString(body, Base64.NO_WRAP)).put("sig", sig).toString()
                        .toByteArray(Charsets.UTF_8)
                    writeAtomically(f, output)
                    return f
                }
            }
            null
        } catch (_: Exception) { null }
    }

    /** Accepts a pool file from someone else ONLY if it verifies, is not expired and is not older than what we already have. */
    fun importPool(ctx: Context, text: String): String? {
        val c = cfg(ctx) ?: return "بک‌اند تنظیم نشده است (assets/backend.json)"
        return try {
            val o = JSONObject(text)
            val body = Base64.decode(o.getString("body"), Base64.DEFAULT)
            val sig = o.getString("sig")
            if (body.size > 2_000_000) return "فایل بزرگ‌تر از حد مجاز است"
            if (verifyAny(c.keys, body, sig) == null) return "امضای فایل معتبر نیست"
            val doc = try { JSONObject(String(body, Charsets.UTF_8)) } catch (_: Exception) { return "فایل نامعتبر است" }
            val cc = doc.optString("country").trim().uppercase()
                .takeIf { it.matches(Regex("^[A-Z]{2}$")) }
            // An imported document has no backend origin, so it lives in the shared slot.
            val slot = SHARED_SLOT
            if (cc != null) {
                val (prevSeq, prevHash) = rollbackState(ctx, "bk_seq_$cc$slot", "bk_seq_$cc")
                val parsed = parsePool(ctx, body, 0L, cc, prevSeq, prevHash)
                    ?: return "این استخر منقضی یا قدیمی‌تر از استخر فعلی است"
                if (!saveEnvelope(ctx, "bk_pool_$cc$slot.cache", body, sig)) return "ذخیره امن استخر ناموفق بود"
                commitCountry(ctx, cc, body, parsed, slot)
                return null
            }
            val (prevSeq, prevHash) = rollbackState(ctx, "bk_seq$slot", "bk_seq")
            val parsed = parsePool(ctx, body, 0L, null, prevSeq, prevHash)
                ?: return "این استخر منقضی یا قدیمی‌تر از استخر فعلی است"
            if (!saveEnvelope(ctx, "bk_pool$slot.cache", body, sig)) return "ذخیره امن استخر ناموفق بود"
            commitLegacy(ctx, body, parsed, slot)
            applyLegacy(parsed)
            null
        } catch (_: Exception) { "فایل نامعتبر است" }
    }

    /**
     * Opt-in, anonymous failure statistics (protocol + reason category + count only).
     * No server id, host, IP, network key or timestamp is sent. Static GitHub mirrors simply
     * ignore the POST; a real backend aggregates the counters in /v1/feedback.
     */
    fun sendFeedback(ctx: Context, items: List<Triple<String, String, Int>>, net: Network?) {
        val c = cfg(ctx) ?: return
        if (items.isEmpty()) return
        val arr = JSONArray()
        for ((proto, reason, count) in items.take(50)) {
            arr.put(JSONObject()
                .put("protocol", proto.take(24))
                .put("reason", reason.take(48))
                .put("count", count.coerceIn(1, 1000)))
        }
        val body = JSONObject().put("items", arr).toString().toByteArray(Charsets.UTF_8)
        for (b in c.backends) {
            var conn: HttpURLConnection? = null
            try {
                val u = URL("$b/v1/feedback")
                if (u.protocol != "https") continue
                conn = (net?.openConnection(u) ?: u.openConnection()) as HttpURLConnection
                conn.connectTimeout = 5000
                conn.readTimeout = 5000
                conn.requestMethod = "POST"
                conn.doOutput = true
                conn.instanceFollowRedirects = false
                conn.useCaches = false
                conn.setRequestProperty("Content-Type", "application/json")
                conn.setRequestProperty("User-Agent", "KARA-VPN/3.0")
                if (c.apiKey.isNotBlank()) conn.setRequestProperty("X-Kalan-Key", c.apiKey)
                conn.outputStream.use { it.write(body) }
                if (conn.responseCode in 200..299) return
            } catch (_: Exception) {
                // best-effort telemetry: never disturb the connection flow
            } finally {
                try { conn?.disconnect() } catch (_: Throwable) {}
            }
        }
    }
}
