package app.kalan

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper

data class LocalCandidate(
    val server: Server,
    val source: String,
    val priority: Int,
    val tcpMs: Int,
    val lastTestAt: Long,
    val lastOkAt: Long,
    val lastReason: String,
    val failCount: Int,
    val successCount: Int,
    val cooldownUntil: Long,
    val downloadMbps: Double,
    val exitIp: String,
    val country: String,
    val lastResult: String = "",
    val origin: String = "",
    val lastSeenAt: Long = 0L,
    val lastLatencyMs: Int = 0
)

data class LocalStoreStats(
    val total: Int,
    val verified: Int,
    val untested: Int,
    val failed: Int,
    val ready: Int,
    val lastTestAt: Long,
    val lastOkAt: Long
)

/**
 * Device-local SQLite candidate queue and result store, and the single source of truth for the
 * server pool. Discovery writes candidates here; the real sing-box tester records results here;
 * selection reads this table so proven servers are never lost when public lists rotate or when
 * the signed backend is stale. No data ever leaves the phone.
 */
object LocalStore {
    private const val DB_NAME = "kalan_local.db"
    private const val DB_VERSION = 3
    private const val PROVEN_MAX_AGE_MS = 12 * 3600 * 1000L
    private const val FRESH_MAX_AGE_MS = 48 * 3600 * 1000L
    private const val SIGNED_FRESH_MS = 6 * 3600 * 1000L

    private class Helper(ctx: Context) :
        SQLiteOpenHelper(ctx.applicationContext, DB_NAME, null, DB_VERSION) {
        override fun onCreate(db: SQLiteDatabase) {
            db.execSQL("""CREATE TABLE IF NOT EXISTS candidates(
                id TEXT PRIMARY KEY,
                link TEXT NOT NULL,
                proto TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                source TEXT NOT NULL DEFAULT 'public',
                priority INTEGER NOT NULL DEFAULT 0,
                tcp_ms INTEGER NOT NULL DEFAULT 0,
                network_key TEXT NOT NULL DEFAULT '',
                last_test_at INTEGER NOT NULL DEFAULT 0,
                last_ok_at INTEGER NOT NULL DEFAULT 0,
                last_result TEXT NOT NULL DEFAULT '',
                last_reason TEXT NOT NULL DEFAULT '',
                fail_count INTEGER NOT NULL DEFAULT 0,
                success_count INTEGER NOT NULL DEFAULT 0,
                cooldown_until INTEGER NOT NULL DEFAULT 0,
                download_mbps REAL NOT NULL DEFAULT 0,
                exit_ip TEXT NOT NULL DEFAULT '',
                country TEXT NOT NULL DEFAULT '',
                origin TEXT NOT NULL DEFAULT '',
                last_seen_at INTEGER NOT NULL DEFAULT 0,
                last_latency_ms INTEGER NOT NULL DEFAULT 0
            )""")
            db.execSQL("""CREATE TABLE IF NOT EXISTS results(
                id TEXT NOT NULL,
                network_key TEXT NOT NULL,
                at INTEGER NOT NULL,
                ok INTEGER NOT NULL,
                latency_ms INTEGER NOT NULL DEFAULT 0,
                download_mbps REAL NOT NULL DEFAULT 0,
                exit_ip TEXT NOT NULL DEFAULT '',
                country TEXT NOT NULL DEFAULT '',
                reason TEXT NOT NULL DEFAULT '',
                PRIMARY KEY(id, network_key)
            )""")
            db.execSQL("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL)")
            db.execSQL("CREATE INDEX IF NOT EXISTS idx_cand_queue ON candidates(cooldown_until, last_test_at)")
            db.execSQL("CREATE INDEX IF NOT EXISTS idx_cand_seen ON candidates(last_seen_at)")
            ensureOperatorTable(db)
        }

        override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
            if (oldVersion < 2) {
                val columns = listOf(
                    "origin" to "TEXT NOT NULL DEFAULT ''",
                    "last_seen_at" to "INTEGER NOT NULL DEFAULT 0",
                    "last_latency_ms" to "INTEGER NOT NULL DEFAULT 0"
                )
                for ((name, ddl) in columns) {
                    try { db.execSQL("ALTER TABLE candidates ADD COLUMN $name $ddl") } catch (_: Exception) {}
                }
                try { db.execSQL("CREATE INDEX IF NOT EXISTS idx_cand_seen ON candidates(last_seen_at)") } catch (_: Exception) {}
            }
            if (oldVersion < 3) ensureOperatorTable(db)
        }
    }

    private fun ensureOperatorTable(db: SQLiteDatabase) {
        db.execSQL("""CREATE TABLE IF NOT EXISTS operator_scores(
            id TEXT NOT NULL,
            network_key TEXT NOT NULL,
            country TEXT NOT NULL DEFAULT '',
            total INTEGER NOT NULL DEFAULT 0,
            quality INTEGER NOT NULL DEFAULT 0,
            speed INTEGER NOT NULL DEFAULT 0,
            stability INTEGER NOT NULL DEFAULT 0,
            latency_ms INTEGER NOT NULL DEFAULT 0,
            download_mbps REAL NOT NULL DEFAULT 0,
            exit_ip TEXT NOT NULL DEFAULT '',
            tests INTEGER NOT NULL DEFAULT 0,
            ok_tests INTEGER NOT NULL DEFAULT 0,
            updated_at INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(id, network_key)
        )""")
        db.execSQL("CREATE INDEX IF NOT EXISTS idx_opscore_net ON operator_scores(network_key, country, total)")
    }

    @Volatile private var helper: Helper? = null

    @Synchronized
    private fun db(ctx: Context): SQLiteDatabase =
        (helper ?: Helper(ctx.applicationContext).also { helper = it }).writableDatabase

    private fun candidateFrom(c: android.database.Cursor): LocalCandidate? {
        val link = c.getString(c.getColumnIndexOrThrow("link"))
        val server = LinkParser.parse("POOL", link) ?: return null
        return LocalCandidate(
            server = server,
            source = c.getString(c.getColumnIndexOrThrow("source")),
            priority = c.getInt(c.getColumnIndexOrThrow("priority")),
            tcpMs = c.getInt(c.getColumnIndexOrThrow("tcp_ms")),
            lastTestAt = c.getLong(c.getColumnIndexOrThrow("last_test_at")),
            lastOkAt = c.getLong(c.getColumnIndexOrThrow("last_ok_at")),
            lastReason = c.getString(c.getColumnIndexOrThrow("last_reason")) ?: "",
            failCount = c.getInt(c.getColumnIndexOrThrow("fail_count")),
            successCount = c.getInt(c.getColumnIndexOrThrow("success_count")),
            cooldownUntil = c.getLong(c.getColumnIndexOrThrow("cooldown_until")),
            downloadMbps = c.getDouble(c.getColumnIndexOrThrow("download_mbps")),
            exitIp = c.getString(c.getColumnIndexOrThrow("exit_ip")) ?: "",
            country = c.getString(c.getColumnIndexOrThrow("country")) ?: "",
            lastResult = c.getString(c.getColumnIndexOrThrow("last_result")) ?: "",
            origin = c.getString(c.getColumnIndexOrThrow("origin")) ?: "",
            lastSeenAt = c.getLong(c.getColumnIndexOrThrow("last_seen_at")),
            lastLatencyMs = c.getInt(c.getColumnIndexOrThrow("last_latency_ms"))
        )
    }

    /** Adds or refreshes candidate rows without discarding existing real-test history. */
    fun upsert(
        ctx: Context, entries: List<Pair<Server, Int>>, source: String = "public",
        priority: Int = 0, networkKey: String = "", origin: String = ""
    ) {
        if (entries.isEmpty()) return
        val d = db(ctx)
        val now = System.currentTimeMillis()
        synchronized(this) {
            for ((s, ping) in entries) {
                val existing = d.query(
                    "candidates", arrayOf("source", "priority", "tcp_ms"), "id=?",
                    arrayOf(s.id), null, null, null
                ).use { cur ->
                    if (cur.moveToFirst()) Triple(
                        cur.getString(0), cur.getInt(1), cur.getInt(2)
                    ) else null
                }
                if (existing == null) {
                    val cv = ContentValues().apply {
                        put("id", s.id); put("link", s.raw); put("proto", s.protocol)
                        put("host", s.host); put("port", s.port)
                        put("source", source); put("priority", priority)
                        put("tcp_ms", ping)
                        put("network_key", networkKey)
                        put("origin", origin)
                        put("last_seen_at", now)
                        put("last_test_at", 0L); put("last_ok_at", 0L)
                        put("last_result", ""); put("last_reason", "")
                        put("fail_count", 0); put("success_count", 0)
                        put("cooldown_until", 0L)
                        put("last_latency_ms", 0)
                    }
                    try { d.insertWithOnConflict("candidates", null, cv, SQLiteDatabase.CONFLICT_REPLACE) } catch (_: Exception) {}
                } else {
                    val (oldSource, oldPriority, oldPing) = existing
                    val keepVerified = oldSource == "verified"
                    val cv = ContentValues().apply {
                        put("link", s.raw); put("proto", s.protocol)
                        put("host", s.host); put("port", s.port)
                        put("source", if (keepVerified) "verified" else source)
                        put("priority", maxOf(oldPriority, priority))
                        put("tcp_ms", if (ping > 0) ping else oldPing)
                        put("last_seen_at", now)
                        if (origin.isNotBlank()) put("origin", origin)
                        if (networkKey.isNotBlank()) put("network_key", networkKey)
                    }
                    try { d.update("candidates", cv, "id=?", arrayOf(s.id)) } catch (_: Exception) {}
                }
            }
        }
    }

    fun recordResult(
        ctx: Context, s: Server, networkKey: String, ok: Boolean,
        latencyMs: Int, downloadMbps: Double, exitIp: String?, country: String?,
        reason: String, now: Long = System.currentTimeMillis()
    ) {
        val d = db(ctx)
        synchronized(this) {
            val old = d.query(
                "candidates", arrayOf("fail_count", "success_count", "source", "priority"),
                "id=?", arrayOf(s.id), null, null, null
            ).use { cur ->
                if (cur.moveToFirst()) Triple(cur.getInt(0), cur.getInt(1), cur.getString(2) to cur.getInt(3)) else null
            }
            if (old == null) {
                upsert(ctx, listOf(s to 0), source = "public", priority = 0, networkKey = networkKey)
            }
            val oldFail = old?.first ?: 0
            val oldSuccess = old?.second ?: 0
            val oldSource = old?.third?.first ?: "public"
            val oldPriority = old?.third?.second ?: 0
            val fails = if (ok) 0 else (oldFail + 1).coerceAtMost(20)
            // A real failed HTTPS/URL test is strong evidence: quarantine immediately so the
            // same dead batch is never picked again, then escalate for repeat offenders.
            val cooldown = if (ok) 0L else {
                val factor = 1L shl (fails - 1).coerceAtMost(6)
                now + (10 * 60_000L * factor).coerceAtMost(6 * 60 * 60_000L)
            }
            val cv = ContentValues().apply {
                put("network_key", networkKey)
                put("last_test_at", now)
                put("last_seen_at", now)
                if (ok) {
                    put("last_ok_at", now)
                    put("last_result", "ok")
                    put("last_reason", "")
                    put("success_count", (oldSuccess + 1).coerceAtMost(10_000))
                    put("fail_count", 0)
                    put("cooldown_until", 0L)
                    if (downloadMbps.isFinite() && downloadMbps > 0.0) put("download_mbps", downloadMbps)
                    put("last_latency_ms", latencyMs.coerceAtLeast(0))
                    if (!exitIp.isNullOrBlank()) put("exit_ip", exitIp)
                    if (!country.isNullOrBlank()) put("country", country.uppercase())
                } else {
                    put("last_result", "fail")
                    put("last_reason", reason.take(180))
                    put("fail_count", fails)
                    put("cooldown_until", cooldown)
                    put("source", oldSource)
                    put("priority", oldPriority)
                }
            }
            try { d.update("candidates", cv, "id=?", arrayOf(s.id)) } catch (_: Exception) {}
            val rv = ContentValues().apply {
                put("id", s.id); put("network_key", networkKey); put("at", now)
                put("ok", if (ok) 1 else 0); put("latency_ms", latencyMs.coerceAtLeast(0))
                put("download_mbps", downloadMbps); put("exit_ip", exitIp.orEmpty())
                put("country", country.orEmpty()); put("reason", reason.take(180))
            }
            try { d.insertWithOnConflict("results", null, rv, SQLiteDatabase.CONFLICT_REPLACE) } catch (_: Exception) {}
            try {
                d.execSQL("DELETE FROM results WHERE at < ?", arrayOf(now - 7L * 24 * 3600_000L))
            } catch (_: Exception) {}
        }
    }

    /** Real test successes from this phone (recent), used to admit only proven public servers. */
    fun provenIds(ctx: Context, now: Long = System.currentTimeMillis()): Set<String> {
        val out = HashSet<String>()
        try {
            db(ctx).query(
                "candidates", arrayOf("id"),
                "last_result='ok' AND last_ok_at>0 AND last_ok_at>=?",
                arrayOf((now - PROVEN_MAX_AGE_MS).toString()), null, null, null
            ).use { c -> while (c.moveToNext()) out.add(c.getString(0)) }
        } catch (_: Exception) {}
        return out
    }

    /**
     * Fresh signed/verified candidates first; among untested rows the discovery priority
     * (DE hint, port 443, VLESS/Reality/TLS) decides first, then least-recently tested rows.
     */
    fun pickQueue(ctx: Context, limit: Int, now: Long = System.currentTimeMillis()): List<LocalCandidate> {
        if (limit <= 0) return emptyList()
        val out = mutableListOf<LocalCandidate>()
        db(ctx).query(
            "candidates", null, "cooldown_until<=?",
            arrayOf(now.toString()), null, null,
            "CASE WHEN last_test_at=0 THEN 0 ELSE 1 END, " +
                "CASE WHEN last_test_at=0 THEN priority ELSE 0 END DESC, " +
                "last_test_at ASC, last_seen_at DESC, priority DESC, id ASC",
            limit.toString()
        ).use { c ->
            while (c.moveToNext()) candidateFrom(c)?.let(out::add)
        }
        return out
    }

    /** Removes old signed seeds whose measured exit country is not a valid 2-letter code. */
    fun purgeForeignVerified(ctx: Context) {
        try {
            db(ctx).delete("candidates",
                "source='verified' AND country!='' AND NOT (LENGTH(country)=2 AND country GLOB '[A-Za-z][A-Za-z]')",
                null)
        } catch (_: Exception) {}
    }

    fun queueCount(ctx: Context, now: Long = System.currentTimeMillis()): Int {
        return try {
            db(ctx).rawQuery("SELECT COUNT(*) FROM candidates WHERE cooldown_until<=?", arrayOf(now.toString())).use {
                if (it.moveToFirst()) it.getInt(0) else 0
            }
        } catch (_: Exception) { 0 }
    }

    /**
     * Builds the visible/connectable pool from the single local database:
     *   1) real in-tunnel/local-tester successes on this phone   2) reachable signed backend rows
     *   3) fresh untested candidates (newest discovery first, rotated across sources)
     *   4) cooled-down failures eligible for retry.
     * Host/protocol diversity is enforced, then relaxed only if needed to fill the pool.
     */
    fun selectForPool(
        ctx: Context, limit: Int, allowPublic: Boolean = true,
        now: Long = System.currentTimeMillis()
    ): List<Pair<Server, Int>> {
        if (limit <= 0) return emptyList()
        val freshCut = now - FRESH_MAX_AGE_MS
        val provenCut = now - PROVEN_MAX_AGE_MS
        val selection = "cooldown_until<=? AND (last_seen_at>=? OR last_ok_at>=?)" +
            (if (allowPublic) "" else " AND source='verified'")
        val args = arrayOf(now.toString(), freshCut.toString(), provenCut.toString())
        val rows = ArrayList<LocalCandidate>()
        try {
            db(ctx).query(
                "candidates", null, selection, args, null, null,
                "last_test_at ASC", "1200"
            ).use { c -> while (c.moveToNext()) candidateFrom(c)?.let(rows::add) }
        } catch (_: Exception) { return emptyList() }
        if (rows.isEmpty()) return emptyList()

        fun bucket(c: LocalCandidate): Int = when {
            c.lastResult == "ok" && c.lastOkAt >= provenCut -> 0
            c.source == "verified" && c.failCount < 2 && c.lastSeenAt >= now - SIGNED_FRESH_MS -> 1
            c.lastTestAt == 0L || c.lastResult.isEmpty() -> 2
            else -> 3
        }
        val groups = rows.groupBy { bucket(it) }
        val b0 = (groups[0] ?: emptyList()).sortedWith(
            compareBy<LocalCandidate> { if (it.lastLatencyMs > 0) it.lastLatencyMs else if (it.tcpMs > 0) it.tcpMs else 1_000 }
                .thenByDescending { it.successCount }
                .thenByDescending { it.downloadMbps }
        )
        val b1 = (groups[1] ?: emptyList()).sortedWith(
            compareBy<LocalCandidate> { if (it.tcpMs > 0) it.tcpMs else 1_200 }
                .thenByDescending { it.priority }
                .thenByDescending { it.lastSeenAt }
        )
        val b2 = (groups[2] ?: emptyList()).sortedWith(
            compareByDescending<LocalCandidate> { it.lastSeenAt }
                .thenBy { if (it.tcpMs > 0) it.tcpMs else 1_300 }
        )
        val b3 = (groups[3] ?: emptyList()).sortedWith(
            compareBy<LocalCandidate> { it.lastTestAt }
                .thenBy { if (it.tcpMs > 0) it.tcpMs else 1_400 }
        )
        val ordered = listOf(b0, b1, b2, b3)
        val out = ArrayList<LocalCandidate>()
        val pickedIds = HashSet<String>()
        val hostCount = HashMap<String, Int>()
        val protoCount = HashMap<String, Int>()
        fun tryAdd(c: LocalCandidate, enforce: Boolean): Boolean {
            if (c.server.id in pickedIds) return false
            val host = c.server.host.lowercase()
            if (enforce) {
                if ((hostCount[host] ?: 0) >= 2) return false
                if ((protoCount[c.server.protocol] ?: 0) >= 10) return false
            }
            pickedIds.add(c.server.id)
            hostCount[host] = (hostCount[host] ?: 0) + 1
            protoCount[c.server.protocol] = (protoCount[c.server.protocol] ?: 0) + 1
            out.add(c)
            return true
        }
        for (group in ordered) {
            for (c in group) {
                if (out.size >= limit) break
                tryAdd(c, enforce = true)
            }
        }
        if (out.size < limit) {
            for (group in ordered) {
                for (c in group) {
                    if (out.size >= limit) break
                    tryAdd(c, enforce = false)
                }
            }
        }
        return out.map { c ->
            val ping = when {
                c.lastLatencyMs > 0 -> c.lastLatencyMs
                c.tcpMs > 0 -> c.tcpMs
                else -> 0
            }
            c.server to ping
        }
    }

    /** Compatibility wrapper: the pool selection is the local-first backlog. */
    fun loadBacklog(
        ctx: Context, limit: Int, maxAgeMs: Long,
        now: Long = System.currentTimeMillis()
    ): List<Pair<Server, Int>> = selectForPool(ctx, limit, allowPublic = true, now = now)

    /** Drops very old unproven rows so rotation stays quick and the database stays small. */
    fun prune(ctx: Context, now: Long = System.currentTimeMillis()) {
        try {
            val d = db(ctx)
            d.delete("candidates",
                "source!='verified' AND last_ok_at=0 AND last_seen_at>0 AND last_seen_at<?",
                arrayOf((now - FRESH_MAX_AGE_MS).toString()))
            d.delete("candidates",
                "source!='verified' AND last_ok_at>0 AND last_ok_at<?",
                arrayOf((now - 7L * 24 * 3600_000L).toString()))
            d.delete("candidates",
                "source='verified' AND last_ok_at=0 AND last_seen_at<?",
                arrayOf((now - 7L * 24 * 3600_000L).toString()))
        } catch (_: Exception) {}
    }

    fun recentRejections(ctx: Context, limit: Int = 6): List<LocalCandidate> {
        if (limit <= 0) return emptyList()
        val out = mutableListOf<LocalCandidate>()
        db(ctx).query(
            "candidates", null, "last_result='fail' AND last_reason!=''",
            null, null, null, "last_test_at DESC", limit.toString()
        ).use { c ->
            while (c.moveToNext()) candidateFrom(c)?.let(out::add)
        }
        return out
    }

    fun stats(ctx: Context): LocalStoreStats {
        return try {
            db(ctx).rawQuery(
                "SELECT COUNT(*), SUM(source='verified'), SUM(last_test_at=0), SUM(last_result='fail'), " +
                    "SUM(cooldown_until<=?), MAX(last_test_at), MAX(last_ok_at) FROM candidates",
                arrayOf(System.currentTimeMillis().toString())
            ).use { c ->
                if (!c.moveToFirst()) LocalStoreStats(0, 0, 0, 0, 0, 0L, 0L)
                else LocalStoreStats(
                    total = c.getInt(0),
                    verified = if (c.isNull(1)) 0 else c.getInt(1),
                    untested = if (c.isNull(2)) 0 else c.getInt(2),
                    failed = if (c.isNull(3)) 0 else c.getInt(3),
                    ready = if (c.isNull(4)) 0 else c.getInt(4),
                    lastTestAt = if (c.isNull(5)) 0L else c.getLong(5),
                    lastOkAt = if (c.isNull(6)) 0L else c.getLong(6)
                )
            }
        } catch (_: Exception) { LocalStoreStats(0, 0, 0, 0, 0, 0L, 0L) }
    }

    // ---- Operator-specific quality scores (KALAN VPN) ----
    // Scores are stored per hashed network/operator bucket, so MCI, Irancell, Rightel and
    // Wi-Fi each keep an independent 1..100 quality record for every verified server.

    fun saveOperatorScore(
        ctx: Context, networkKey: String, s: Server, country: String,
        total: Int, quality: Int, speed: Int, stability: Int,
        latencyMs: Int, downloadMbps: Double, exitIp: String,
        ok: Boolean, now: Long = System.currentTimeMillis()
    ) {
        if (networkKey.isBlank() || networkKey == "none" || networkKey == "unknown") return
        val d = db(ctx)
        synchronized(this) {
            val old = d.query(
                "operator_scores", arrayOf("tests", "ok_tests"), "id=? AND network_key=?",
                arrayOf(s.id, networkKey), null, null, null
            ).use { c ->
                if (c.moveToFirst()) c.getInt(0) to c.getInt(1) else 0 to 0
            }
            val cv = ContentValues().apply {
                put("id", s.id); put("network_key", networkKey)
                put("country", country.uppercase())
                put("total", total.coerceIn(0, 100))
                put("quality", quality.coerceIn(0, 100))
                put("speed", speed.coerceIn(0, 100))
                put("stability", stability.coerceIn(0, 100))
                put("latency_ms", latencyMs.coerceAtLeast(0))
                put("download_mbps", if (downloadMbps.isFinite()) downloadMbps.coerceAtLeast(0.0) else 0.0)
                put("exit_ip", exitIp.take(80))
                put("tests", (old.first + 1).coerceAtMost(100000))
                put("ok_tests", (old.second + if (ok) 1 else 0).coerceAtMost(100000))
                put("updated_at", now)
            }
            try { d.insertWithOnConflict("operator_scores", null, cv, SQLiteDatabase.CONFLICT_REPLACE) } catch (_: Exception) {}
        }
    }

    fun removeOperatorScore(ctx: Context, networkKey: String, id: String) {
        try {
            db(ctx).delete("operator_scores", "network_key=? AND id=?", arrayOf(networkKey, id))
        } catch (_: Exception) {}
    }

    fun hasOperatorScore(ctx: Context, networkKey: String, id: String): Boolean {
        return try {
            db(ctx).rawQuery("SELECT 1 FROM operator_scores WHERE network_key=? AND id=? LIMIT 1",
                arrayOf(networkKey, id)).use { it.moveToFirst() }
        } catch (_: Exception) { false }
    }

    /** Time-decay: fresh scores count fully; after 45 min they fade 6% per hour (floor 55%). */
    private fun decayed(value: Int, ageMs: Long): Int {
        if (value <= 0) return 0
        val freshWindow = 45 * 60_000L
        if (ageMs <= freshWindow) return value.coerceIn(1, 100)
        val hours = (ageMs - freshWindow) / 3600_000.0
        val factor = (1.0 - hours * 0.06).coerceIn(0.55, 1.0)
        return Math.round(value * factor).toInt().coerceIn(1, 100)
    }

    /**
     * Best verified servers for this exact operator/network. Scores decay with age so stale
     * measurements cannot outrank fresh tests; at most [perCountry] per allowed country.
     */
    fun operatorTop(
        ctx: Context, networkKey: String, perCountry: Int = 8,
        now: Long = System.currentTimeMillis(), maxAgeMs: Long = 12 * 3600_000L
    ): List<OperatorSlotScore> {
        if (perCountry <= 0) return emptyList()
        val grouped = HashMap<String, ArrayList<OperatorSlotScore>>()
        try {
            db(ctx).rawQuery(
                "SELECT c.link, c.proto, c.host, c.port, s.country, s.total, s.quality, s.speed, " +
                    "s.stability, s.latency_ms, s.download_mbps, s.exit_ip, s.updated_at, s.tests, s.ok_tests " +
                    "FROM operator_scores s INNER JOIN candidates c ON c.id=s.id " +
                    "WHERE s.network_key=? AND s.updated_at>=? AND s.total>0 " +
                    "ORDER BY s.country ASC, s.total DESC, s.quality DESC, s.speed DESC, " +
                    "s.stability DESC, s.updated_at DESC, c.id ASC",
                arrayOf(networkKey, (now - maxAgeMs).toString())
            ).use { c ->
                while (c.moveToNext()) {
                    val cc = (c.getString(4) ?: "").uppercase()
                    if (cc.length != 2) continue
                    val srv = LinkParser.parse(cc, c.getString(0) ?: continue) ?: continue
                    val updated = c.getLong(12)
                    val age = (now - updated).coerceAtLeast(0L)
                    grouped.getOrPut(cc) { ArrayList() }.add(OperatorSlotScore(
                        server = srv.copy(host = c.getString(2) ?: srv.host, port = c.getInt(3)),
                        country = cc,
                        total = decayed(c.getInt(5).coerceIn(1, 100), age),
                        quality = decayed(c.getInt(6).coerceIn(1, 100), age),
                        speed = decayed(c.getInt(7).coerceIn(1, 100), age),
                        stability = decayed(c.getInt(8).coerceIn(1, 100), age),
                        latencyMs = c.getInt(9).coerceAtLeast(0),
                        downloadMbps = c.getDouble(10),
                        exitIp = c.getString(11) ?: "",
                        updatedAt = updated,
                        tests = c.getInt(13),
                        okTests = c.getInt(14)
                    ))
                }
            }
        } catch (_: Exception) {}
        val out = ArrayList<OperatorSlotScore>()
        for (cc in (COUNTRIES.map { it.code } + grouped.keys).distinct()) {
            grouped[cc].orEmpty().sortedWith(
                compareByDescending<OperatorSlotScore> { it.total }
                    .thenByDescending { it.quality }
                    .thenByDescending { it.speed }
                    .thenByDescending { it.stability }
                    .thenByDescending { it.updatedAt }
            ).take(perCountry).forEach(out::add)
        }
        return out
    }

    /** Candidates with a real local success, used to migrate older installs into operator scores. */
    fun recentSuccesses(ctx: Context, limit: Int = 300): List<LocalCandidate> {
        val out = ArrayList<LocalCandidate>()
        try {
            db(ctx).query(
                "candidates", null,
                "last_result='ok' AND last_ok_at>0 AND exit_ip!='' AND country!='' AND last_latency_ms>0",
                null, null, null, "last_ok_at DESC", limit.toString()
            ).use { c -> while (c.moveToNext()) candidateFrom(c)?.let(out::add) }
        } catch (_: Exception) {}
        return out
    }

    /** Never-tested / least-recently-tested candidates, excluding current visible slots. */
    fun scanQueue(
        ctx: Context, limit: Int, excludeIds: Set<String>,
        now: Long = System.currentTimeMillis()
    ): List<LocalCandidate> {
        if (limit <= 0) return emptyList()
        val raw = pickQueue(ctx, limit + excludeIds.size.coerceAtMost(64), now)
        return raw.asSequence().filter { it.server.id !in excludeIds }.take(limit).toList()
    }

    /** Remove only public/raw-list entries; signed verified candidates stay queued. */
    fun clearPublic(ctx: Context) {
        try {
            val d = db(ctx)
            d.delete("results", "id IN (SELECT id FROM candidates WHERE source!='verified')", null)
            d.delete("candidates", "source!='verified'", null)
            d.delete("operator_scores", "id NOT IN (SELECT id FROM candidates)", null)
        } catch (_: Exception) {}
    }

    fun clearAll(ctx: Context) {
        try {
            val d = db(ctx)
            d.delete("operator_scores", null, null)
            d.delete("results", null, null)
            d.delete("candidates", null, null)
            d.delete("meta", null, null)
        } catch (_: Exception) {}
    }

    fun setMeta(ctx: Context, key: String, value: String) {
        try {
            db(ctx).execSQL(
                "INSERT OR REPLACE INTO meta(k,v) VALUES(?,?)",
                arrayOf(key, value)
            )
        } catch (_: Exception) {}
    }

    fun getMeta(ctx: Context, key: String, default: String = ""): String {
        return try {
            db(ctx).rawQuery("SELECT v FROM meta WHERE k=?", arrayOf(key)).use {
                if (it.moveToFirst()) it.getString(0) ?: default else default
            }
        } catch (_: Exception) { default }
    }
}
