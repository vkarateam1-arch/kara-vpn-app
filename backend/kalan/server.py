"""Small dependency-free HTTP API. Put it behind a TLS reverse proxy (Caddy/nginx/Cloudflare) in production."""
import hmac
import html
import json
import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


class RateLimiter:
    def __init__(self, per_min):
        self.per_min, self.hits, self.lock = per_min, {}, threading.Lock()

    def allow(self, ip):
        now = time.time()
        with self.lock:
            start, n = self.hits.get(ip, (now, 0))
            if now - start > 60:
                start, n = now, 0
            self.hits[ip] = (start, n + 1)
            if len(self.hits) > 10000:
                self.hits.clear()
            return n + 1 <= self.per_min


def make_handler(cfg, db, status):
    limiter = RateLimiter(cfg["rate_limit_per_min"])

    def read(name):
        try:
            with open(os.path.join(cfg["public_dir"], name), "rb") as f:
                return f.read()
        except OSError:
            return None

    class H(BaseHTTPRequestHandler):
        server_version = "SaeedVPN"

        def log_message(self, *a):
            pass

        def _send(self, code, body=b"", ctype="application/json", headers=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _ip(self):
            remote = self.client_address[0]
            trusted = set(cfg.get("trusted_proxies", ["127.0.0.1", "::1"]))
            if remote in trusted:
                forwarded = self.headers.get("X-Forwarded-For", "").split(",", 1)[0].strip()
                if forwarded:
                    return forwarded[:64]
            return remote[:64]

        def _admin_ok(self):
            tok = cfg["admin_token"]
            if not tok:
                return False
            authorization = self.headers.get("Authorization", "")
            scheme, _, credential = authorization.partition(" ")
            if scheme.lower() != "bearer" or not credential.strip():
                return False
            return hmac.compare_digest(credential.strip().encode(), tok.encode())

        def _signed_route(self, path):
            """Maps legacy combined pool, signed manifest and every per-country pool to its file base."""
            if path in ("/v1/pool", "/pool.json"):
                return "pool", False
            if path in ("/v1/pool.sig", "/pool.sig"):
                return "pool", True
            if path in ("/v1/manifest", "/manifest.json"):
                return "manifest", False
            if path in ("/v1/manifest.sig", "/manifest.sig"):
                return "manifest", True
            allowed = {str(c).lower() for c in (cfg.get("allowed_countries") or ["DE"])}
            m = re.match(r"^/v1/pools/([A-Za-z]{2})(\.sig)?$", path)
            if m and m.group(1).lower() in allowed:
                return "pool-" + m.group(1).lower(), bool(m.group(2))
            m = re.match(r"^/pool-([a-z]{2})\.(json|sig)$", path)
            if m and m.group(1) in allowed:
                return "pool-" + m.group(1), m.group(2) == "sig"
            return None

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            path = urlsplit(self.path).path
            if path in ("/v1/health", "/v1/heartbeat"):
                s = db.stats()
                s.update(status)
                now = int(time.time())
                heartbeat = status.get("heartbeat")
                if isinstance(heartbeat, (int, float)) and heartbeat > 0:
                    s["heartbeat_age"] = max(0, now - int(heartbeat))
                s["now"] = now
                return self._send(200, json.dumps(s).encode())
            signed_route = self._signed_route(path)
            if signed_route is not None:
                base, want_sig = signed_route
                if not limiter.allow(self._ip()):
                    return self._send(429, b'{"error":"rate limit"}')
                keys = cfg["api_keys"]
                if keys and not any(hmac.compare_digest(self.headers.get("X-Kalan-Key", "").encode(), k.encode()) for k in keys):
                    return self._send(401, b'{"error":"unauthorized"}')
                body, sig = read(base + ".json"), read(base + ".sig")
                if body is None or sig is None:
                    return self._send(503, b'{"error":"%s not ready"}' % base.encode())
                if want_sig:
                    return self._send(200, sig, "text/plain")
                etag = '"%s"' % sig.decode()[:24]
                if self.headers.get("If-None-Match") == etag:
                    return self._send(304, b"", headers={"ETag": etag})
                return self._send(200, body, headers={"X-Kalan-Signature": sig.decode(), "ETag": etag})
            if path in ("/report.json", "/report.sig"):      # signed vantage report for peer aggregators
                if not limiter.allow(self._ip()):
                    return self._send(429, b'{"error":"rate limit"}')
                data = read(path[1:])
                if data is None:
                    return self._send(503, b'{"error":"not ready"}')
                return self._send(200, data, "application/json" if path.endswith("json") else "text/plain")
            if path.startswith("/admin"):
                if not self._admin_ok():
                    return self._send(401, b"unauthorized", "text/plain")
                if path == "/admin/api/servers":
                    rows = [dict(r) for r in db.q("SELECT id,name,proto,host,port,score,ping,p90_ms,jitter,loss,speed,upload,consecutive,download_ok,last_reason,fail_streak,checks,oks,last_check FROM servers ORDER BY score DESC LIMIT 500")]
                    return self._send(200, json.dumps(rows).encode())
                return self._send(200, self._dashboard().encode(), "text/html; charset=utf-8")
            return self._send(404, b'{"error":"not found"}')

        def do_POST(self):
            path = urlsplit(self.path).path
            if path != "/v1/feedback":
                return self._send(404, b'{"error":"not found"}')
            if not limiter.allow(self._ip()):
                return self._send(429, b'{"error":"rate limit"}')
            keys = cfg["api_keys"]
            if keys and not any(hmac.compare_digest(self.headers.get("X-Kalan-Key", "").encode(), k.encode()) for k in keys):
                return self._send(401, b'{"error":"unauthorized"}')
            try:
                length = int(self.headers.get("Content-Length", "0") or "0")
            except ValueError:
                length = 0
            if length <= 0:
                return self._send(400, b'{"error":"empty body"}')
            if length > 16384:
                return self._send(413, b'{"error":"too large"}')
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                raw_items = payload.get("items") if isinstance(payload, dict) else None
                if not isinstance(raw_items, list):
                    raise ValueError("items")
                items = []
                for it in raw_items[:50]:
                    if not isinstance(it, dict):
                        continue
                    proto = str(it.get("protocol") or "unknown")[:24]
                    reason = str(it.get("reason") or "unknown")[:64]
                    try:
                        count = int(it.get("count") or 1)
                    except (TypeError, ValueError):
                        count = 1
                    items.append((proto, reason, max(1, min(1000, count))))
                if not items:
                    raise ValueError("empty")
            except Exception:
                return self._send(400, b'{"error":"invalid json"}')
            db.add_feedback(items)
            return self._send(200, json.dumps({"ok": True, "accepted": len(items)}).encode())

        def _dashboard(self):
            s = db.stats()
            rows = db.q("SELECT name,proto,host,port,score,ping,p90_ms,speed,upload,loss,download_ok,last_reason,fail_streak,checks,oks,last_check FROM servers ORDER BY score DESC LIMIT 100")
            tr = "".join(
                "<tr>" + "".join("<td>%s</td>" % html.escape(str(cell)) for cell in (
                    r["name"], r["proto"], "%s:%s" % (r["host"], r["port"]), "%.1f" % (r["score"] or 0),
                    r["ping"] or "-", r["p90_ms"] or "-",
                    "%.1f" % r["speed"] if r["speed"] else "-",
                    "%.1f" % r["upload"] if r["upload"] else "-",
                    "%.0f%%" % ((r["loss"] or 0) * 100),
                    "yes" if r["download_ok"] else "no",
                    (r["last_reason"] or "-")[:60], r["fail_streak"],
                    "%s/%s" % (r["oks"], r["checks"]),
                )) + "</tr>"
                for r in rows)
            return ("<!doctype html><meta charset=utf-8><title>SAEED VPN backend</title>"
                    "<style>body{font:14px system-ui;background:#0b1030;color:#eef;margin:20px}td,th{padding:4px 10px;border-bottom:1px solid #334}</style>"
                    "<h2>SAEED VPN backend</h2><p>servers: %d &middot; alive: %d &middot; pending: %d &middot; last cycle: %s &middot; seq: %s &middot; vantages: %s &middot; heartbeat: %s &middot; next cycle: %s</p>"
                    "<table><tr><th>name<th>proto<th>endpoint<th>score<th>ping ms<th>p90 ms<th>down Mbps<th>up Mbps<th>loss<th>download<th>last reason<th>fail streak<th>ok/checks</tr>%s</table>" % (
                        s["total"], s["alive"], s["pending"], status.get("last_cycle", "-"), status.get("seq", "-"),
                        ", ".join(status.get("vantages", []) or []) or "-",
                        status.get("heartbeat_iso", "-"),
                        time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(status["next_cycle_at"]))
                        if isinstance(status.get("next_cycle_at"), (int, float)) else "-", tr))

    return H


def serve(cfg, db, status):
    srv = ThreadingHTTPServer((cfg["listen"], cfg["port"]), make_handler(cfg, db, status))
    srv.daemon_threads = True
    return srv
