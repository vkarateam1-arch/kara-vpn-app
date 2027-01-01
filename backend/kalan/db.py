import json
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS servers(
  id TEXT PRIMARY KEY, link TEXT, proto TEXT, host TEXT, port INTEGER, name TEXT,
  first_seen REAL, last_seen REAL, last_check REAL DEFAULT 0, last_ok REAL DEFAULT 0,
  fail_streak INTEGER DEFAULT 0, checks INTEGER DEFAULT 0, oks INTEGER DEFAULT 0,
  score REAL DEFAULT 0, ping INTEGER, jitter INTEGER, loss REAL, speed REAL, upload REAL, dest_ok INTEGER DEFAULT 0,
  country TEXT, tamper INTEGER DEFAULT 0, banned_until REAL DEFAULT 0, hist TEXT DEFAULT '',
  p90_ms INTEGER DEFAULT 0, exit_ip TEXT DEFAULT '', consecutive INTEGER DEFAULT 0,
  download_ok INTEGER DEFAULT 0, last_reason TEXT DEFAULT '', survival_s REAL DEFAULT 0);
CREATE TABLE IF NOT EXISTS history(server_id TEXT, ts REAL, ok INTEGER, ping INTEGER, speed REAL, score REAL);
CREATE INDEX IF NOT EXISTS h_ts ON history(ts);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS feedback(ts REAL, platform TEXT DEFAULT '', protocol TEXT, reason TEXT, count INTEGER);
"""


class DB:
    def __init__(self, path):
        self.lock = threading.RLock()
        self.c = sqlite3.connect(path, check_same_thread=False)
        self.c.row_factory = sqlite3.Row
        self.c.executescript(SCHEMA)
        self._migrate()

    def close(self):
        """Close the SQLite handle deterministically (especially useful in tests and workers)."""
        with self.lock:
            if self.c is not None:
                self.c.close()
                self.c = None

    def _migrate(self):
        cols = {r["name"] for r in self.c.execute("PRAGMA table_info(servers)")}
        for name, ddl in (("country", "TEXT"), ("tamper", "INTEGER DEFAULT 0"),
                          ("banned_until", "REAL DEFAULT 0"), ("hist", "TEXT DEFAULT ''"),
                          ("p90_ms", "INTEGER DEFAULT 0"), ("exit_ip", "TEXT DEFAULT ''"),
                          ("consecutive", "INTEGER DEFAULT 0"), ("download_ok", "INTEGER DEFAULT 0"),
                          ("last_reason", "TEXT DEFAULT ''"), ("survival_s", "REAL DEFAULT 0")):
            if name not in cols:
                self.c.execute("ALTER TABLE servers ADD COLUMN %s %s" % (name, ddl))
        self.c.commit()

    def q(self, sql, args=()):
        with self.lock:
            cur = self.c.execute(sql, args)
            self.c.commit()
            return cur.fetchall()

    def upsert_seen(self, parsed):
        now = time.time()
        with self.lock:
            for p in parsed:
                self.c.execute(
                    "INSERT INTO servers(id,link,proto,host,port,name,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen",
                    (p["id"], p["link"], p["proto"], p["host"], p["port"], p["name"], now, now))
            self.c.commit()

    def pick_candidates(self, limit):
        """Never-checked first, then servers currently in the pool (keep them fresh), then oldest-checked."""
        rows = self.q("SELECT * FROM servers WHERE banned_until<? ORDER BY "
                      "CASE WHEN checks=0 THEN 0 WHEN score>0 THEN 1 ELSE 2 END, last_check ASC LIMIT ?", (time.time(), limit))
        return [dict(r) for r in rows]

    def record(self, sid, m, score, cfg=None):
        now = time.time()
        tampered = bool(m and m.get("tampered"))
        ok = 1 if (m and score > 0 and not tampered) else 0
        speed = (m or {}).get("speed_mbps")
        download_ok = 1 if (ok and speed is not None and float(speed) > 0) else 0
        reason = str((m or {}).get("reason") or ("tampered_body" if tampered else ("" if ok else "failed")))[:160]
        with self.lock:
            row = self.c.execute("SELECT hist FROM servers WHERE id=?", (sid,)).fetchone()
            hist = ((row["hist"] if row else "") + ("1" if ok else "0"))[-24:]
            if tampered:
                days = (cfg or {}).get("tamper_ban_days", 7)
                self.c.execute("UPDATE servers SET last_check=?, fail_streak=fail_streak+1, checks=checks+1, score=0, dest_ok=0, "
                               "tamper=1, banned_until=?, hist=?, download_ok=0, last_reason=? WHERE id=?",
                               (now, now + days * 86400, hist, "tampered_body", sid))
            elif ok:
                self.c.execute(
                    "UPDATE servers SET last_check=?, last_ok=?, fail_streak=0, checks=checks+1, oks=oks+1, score=?, ping=?, "
                    "jitter=?, loss=?, speed=?, upload=?, dest_ok=?, country=COALESCE(?, country), hist=?, p90_ms=?, "
                    "exit_ip=COALESCE(?, exit_ip), consecutive=?, download_ok=?, survival_s=?, last_reason='' WHERE id=?",
                    (now, now, score, int(m.get("median_ms") or 0), int(m.get("jitter_ms") or 0), m.get("loss"),
                     m.get("speed_mbps"), m.get("upload_mbps"), 1 if m.get("dest_ok") else 0, m.get("country"), hist,
                     int(m.get("p90_ms") or m.get("median_ms") or 0), m.get("exit_ip"),
                     int(m.get("consecutive_ok") or 0), download_ok, float(m.get("survival_s") or 0), sid))
            else:
                self.c.execute("UPDATE servers SET last_check=?, fail_streak=fail_streak+1, checks=checks+1, score=0, dest_ok=0, "
                               "hist=?, download_ok=0, last_reason=?, consecutive=? WHERE id=?",
                               (now, hist, reason, int((m or {}).get("consecutive_ok") or 0), sid))
            self.c.execute("INSERT INTO history VALUES(?,?,?,?,?,?)",
                           (sid, now, ok, int((m or {}).get("median_ms") or 0), (m or {}).get("speed_mbps"), score))
            self.c.commit()

    def expire(self, cfg):
        """Removes dead and vanished servers. Returns how many were deleted."""
        now = time.time()
        with self.lock:
            cur = self.c.execute(
                "DELETE FROM servers WHERE fail_streak>=? OR last_seen<?",
                (cfg["expire_fail_streak"], now - cfg["expire_unseen_days"] * 86400))
            n = cur.rowcount
            self.c.execute("DELETE FROM history WHERE ts<?", (now - 7 * 86400,))
            self.c.commit()
        return n

    @staticmethod
    def uptime(hist):
        return hist.count("1") / len(hist) if hist else 0.0

    @staticmethod
    def flaps(hist):
        return sum(1 for a, b in zip(hist, hist[1:]) if a != b)

    def top_pool(self, cfg, size=None, country=None, last_ids_key="last_pool_ids"):
        """Best servers: not banned, not tampered, not flapping; score is damped by recent uptime.

        When [country] is given, ONLY servers whose measured exit country equals it are eligible.
        This is what guarantees each signed country pool contains solely verified exits of that country.
        """
        now = time.time()
        target = str(country).upper() if country else None
        max_age = max(0.25, float(cfg.get("max_pool_age_hours", 3))) * 3600
        rows = self.q(
            "SELECT * FROM servers WHERE score>=? AND dest_ok=1 AND download_ok=1 AND tamper=0 AND banned_until<? AND last_check>=?",
            (cfg["min_score"], now, now - max_age))
        cands = []
        for r in rows:
            d = dict(r)
            cc = str(d.get("country") or "").upper()
            if target and cc != target:
                continue
            h = d.get("hist") or ""
            if len(h) >= 8 and self.flaps(h) >= cfg.get("max_flaps", 6):
                continue
            up = self.uptime(h) if h else 1.0
            d["uptime"] = round(up, 2)
            d["flaps"] = self.flaps(h)
            d["score"] = round(d["score"] * (0.6 + 0.4 * up), 1)
            cands.append(d)
        # Mild novelty bonus: servers that were not in the previous published pool win ties,
        # so each refresh can surface freshly verified candidates instead of the same names.
        last_ids = set(self.get_meta(last_ids_key, []) or [])
        cands.sort(key=lambda d: (d["score"] * (1.0 if d["id"] in last_ids else 1.05), d["last_check"]),
                   reverse=True)
        if target:
            limit = size or int(cfg.get("country_pool_size") or 0) or max(1, cfg["pool_size"] // 4)
        else:
            limit = size or cfg["pool_size"]
        out, per_host = [], {}
        # Country-balanced selection: publish the requested countries evenly (e.g. 24 = 6 x 4).
        allowed = [target] if target else [str(c).upper() for c in (cfg.get("allowed_countries") or []) if c]
        quota_active = bool(target)
        if allowed and not target:
            present = {str(d.get("country") or "").upper() for d in cands}
            if any(c in present for c in allowed):
                quota_active = True
        if allowed and quota_active:
            per_country = limit if target else max(1, limit // len(allowed))
            counts = {}
            for d in cands:
                if len(out) >= limit:
                    break
                cc = str(d.get("country") or "").upper()
                if cc not in allowed or counts.get(cc, 0) >= per_country:
                    continue
                n = per_host.get(d["host"], 0)
                if n >= cfg["per_host_limit"]:
                    continue
                per_host[d["host"]] = n + 1
                counts[cc] = counts.get(cc, 0) + 1
                out.append(d)
        chosen = {d["id"] for d in out}
        for d in cands:
            if len(out) >= limit:
                break
            if d["id"] in chosen:
                continue
            if quota_active and str(d.get("country") or "").upper() not in allowed:
                continue
            n = per_host.get(d["host"], 0)
            if n >= cfg["per_host_limit"]:
                continue
            per_host[d["host"]] = n + 1
            out.append(d)
        return out

    def next_seq(self):
        with self.lock:
            r = self.c.execute("SELECT v FROM meta WHERE k='seq'").fetchone()
            # Time-based so it stays monotonic even if the database is lost between CI runs
            # (the app rejects any pool whose seq is lower than the last one it accepted).
            n = max((int(r["v"]) if r else 0) + 1, int(time.time()))
            self.c.execute("INSERT INTO meta(k,v) VALUES('seq',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(n),))
            self.c.commit()
            return n

    def set_meta(self, k, v):
        self.q("INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, json.dumps(v)))

    def get_meta(self, k, default=None):
        r = self.q("SELECT v FROM meta WHERE k=?", (k,))
        return json.loads(r[0]["v"]) if r else default

    def add_feedback(self, items, platform=""):
        """Aggregated anonymous failure counters from phone clients (protocol + reason category)."""
        now = time.time()
        with self.lock:
            for proto, reason, count in items:
                self.c.execute("INSERT INTO feedback(ts,platform,protocol,reason,count) VALUES(?,?,?,?,?)",
                               (now, str(platform or "")[:24], proto[:24], reason[:64], int(count)))
            self.c.commit()

    def feedback_summary(self):
        rows = self.q("SELECT protocol, reason, SUM(count) n FROM feedback GROUP BY protocol, reason ORDER BY n DESC LIMIT 100")
        return [dict(r) for r in rows]

    def stats(self):
        r = self.q("SELECT COUNT(*) n, SUM(score>0) alive, SUM(checks=0) pending FROM servers")[0]
        f = self.q("SELECT COALESCE(SUM(count),0) n FROM feedback")[0]
        return {"total": r["n"] or 0, "alive": r["alive"] or 0, "pending": r["pending"] or 0,
                "feedback_total": f["n"] or 0}
