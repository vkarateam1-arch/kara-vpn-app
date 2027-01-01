"""Fetches free-server subscriptions from sources with CDN mirrors, ETag sync and last-good cache.

Every source is fetched with a per-source pool of up to 6 worker threads (one per mirror),
so a slow or blocked raw GitHub endpoint cannot serialize the whole source list.
Upstream publish cadences (`source_poll`) plus conditional GET keep our pool in lockstep with
the upstream repos while spending almost no data on unchanged lists (HTTP 304).
"""
import base64
import concurrent.futures
import hashlib
import html
import json
import os
import re
import time
import urllib.error
import urllib.request
from urllib.parse import quote, urlsplit

from . import links

UA = "Mozilla/5.0 (SaeedVPNBackend)"
SOURCE_WORKERS = 6
_HTML_LINK = re.compile(r"""(?:vless|vmess|trojan|ss|hysteria2|hy2|tuic)://[^\s"'<>\\]+""")
_SKIP_OUTBOUND_TYPES = {"urltest", "selector", "direct", "block", "dns", "unknown"}


def mirrors(url):
    out = [url]
    m = re.match(r"^https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/(?:refs/heads/)?([^/]+)/(.+)$", url) or \
        re.match(r"^https://github\.com/([^/]+)/([^/]+)/raw/(?:refs/heads/)?([^/]+)/(.+)$", url)
    if m:
        user, repo, branch, path = m.groups()
        for host in ("cdn.jsdelivr.net", "fastly.jsdelivr.net", "testingcf.jsdelivr.net"):
            out.append("https://%s/gh/%s/%s@%s/%s" % (host, user, repo, branch, path))
    return list(dict.fromkeys(out))


def _download(url, timeout=25, limit=6_000_000, headers=None, return_meta=False):
    if urlsplit(url).scheme.lower() != "https":
        raise ValueError("subscription source must use HTTPS")
    req_headers = {"User-Agent": UA, "Accept": "text/plain, application/json;q=0.9, */*;q=0.8"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        if urlsplit(r.geturl()).scheme.lower() != "https":
            raise ValueError("subscription redirect downgraded from HTTPS")
        body = r.read(limit + 1)
        if len(body) > limit:
            raise ValueError("subscription response exceeds size limit")
        if return_meta:
            return body, dict(r.headers)
        return body


def _q(query, key, value):
    if value is None or value == "":
        return
    if query:
        query.append("&")
    query.append("%s=%s" % (key, quote(str(value), safe="")))


def _b64u(s):
    return base64.urlsafe_b64encode(s.encode("utf-8")).decode("ascii").rstrip("=")


def _b64(s):
    return base64.b64encode(s.encode("utf-8")).decode("ascii")


def outbounds_to_links(text):
    """Converts a sing-box JSON subscription (`outbounds` array) into share links."""
    try:
        raw = json.loads(text)
    except Exception:
        return []
    objs = raw.get("outbounds") if isinstance(raw, dict) else raw
    if not isinstance(objs, list):
        return []
    out = []
    for ob in objs:
        if not isinstance(ob, dict):
            continue
        typ = str(ob.get("type", "")).lower()
        if typ in _SKIP_OUTBOUND_TYPES:
            continue
        host = ob.get("server")
        port = ob.get("server_port")
        if not host or not isinstance(port, int) or not (1 <= port <= 65535):
            continue
        tag = re.sub(r"[\s#?\[\]]+", " ", str(ob.get("tag") or "DE")).strip()[:64] or "DE"
        tls = ob.get("tls") if isinstance(ob.get("tls"), dict) else {}
        reality = tls.get("reality") if isinstance(tls.get("reality"), dict) else {}
        sec = "reality" if reality.get("enabled") else ("tls" if tls.get("enabled") else "none")
        tr = ob.get("transport") if isinstance(ob.get("transport"), dict) else {}
        net = str(tr.get("type") or "tcp").lower()
        if net not in ("tcp", "raw", "none", "ws", "grpc", "httpupgrade"):
            continue
        alpn = ",".join(tls.get("alpn") or []) if isinstance(tls.get("alpn"), list) else ""

        if typ == "shadowsocks":
            method, password = ob.get("method"), ob.get("password")
            if not method or not password:
                continue
            out.append("ss://%s@%s:%s#%s" % (_b64u("%s:%s" % (method, password)), host, port, quote(tag)))
            continue
        if typ == "vmess":
            j = {
                "v": "2", "ps": tag, "add": host, "port": port,
                "id": ob.get("uuid", ""), "aid": ob.get("alter_id", 0),
                "scy": ob.get("security") or "auto", "net": net,
                "tls": "tls" if sec != "none" else "",
                "sni": tls.get("server_name") or "",
            }
            if net in ("ws", "httpupgrade"):
                j["path"] = tr.get("path") or "/"
                j["host"] = tr.get("host") or ""
            elif net == "grpc":
                j["path"] = tr.get("service_name") or ""
            if j["id"]:
                out.append("vmess://" + _b64(json.dumps(j, separators=(",", ":"))))
            continue
        if typ not in ("vless", "trojan", "hysteria2", "tuic"):
            continue
        secret = ob.get("uuid") if typ == "vless" else (ob.get("password") or ob.get("uuid"))
        if not secret:
            continue
        userinfo = ("%s:%s" % (ob.get("uuid"), secret)) if typ == "tuic" else secret
        query = []
        if typ == "vless":
            _q(query, "encryption", "none")
        if typ == "tuic":
            _q(query, "congestion_control", ob.get("congestion_control"))
            _q(query, "udp_relay_mode", ob.get("udp_relay_mode"))
        if typ in ("vless", "trojan"):
            flow = ob.get("flow")
            if flow and sec != "none" and net in ("tcp", "raw", "none"):
                _q(query, "flow", flow)
            if net in ("ws", "httpupgrade"):
                _q(query, "type", net)
                _q(query, "path", tr.get("path") or "/")
                _q(query, "host", tr.get("host") or (tr.get("headers") or {}).get("Host") or host)
            elif net == "grpc":
                _q(query, "type", "grpc")
                _q(query, "serviceName", tr.get("service_name"))
        if sec != "none":
            _q(query, "security", sec)
            _q(query, "sni", tls.get("server_name"))
            if tls.get("insecure"):
                _q(query, "allowInsecure", "1")
            if typ != "hysteria2":
                utls = tls.get("utls") if isinstance(tls.get("utls"), dict) else {}
                _q(query, "fp", utls.get("fingerprint"))
            _q(query, "alpn", alpn)
            if reality.get("enabled"):
                _q(query, "pbk", reality.get("public_key"))
                _q(query, "sid", reality.get("short_id"))
            obfs = ob.get("obfs") if isinstance(ob.get("obfs"), dict) else {}
            if typ == "hysteria2" and obfs.get("type") == "salamander":
                _q(query, "obfs", "salamander")
                _q(query, "obfs-password", obfs.get("password"))
        qs = ("?" + "&".join(query)) if query else ""
        out.append("%s://%s@%s:%s%s#%s" % (typ, userinfo, host, port, qs, quote(tag)))
    return out


def extract(text):
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        return [l for l in outbounds_to_links(stripped) if l.startswith(links.SCHEMES)]
    if "://" not in text:
        try:
            text = links.b64(text)
        except Exception:
            return []
    if re.search(r"<!doctype\s+html|<html\b", text, re.I):
        text = html.unescape(text)
        out, seen = [], set()
        for m in _HTML_LINK.finditer(text):
            line = m.group(0).strip().rstrip(',.;)]}"\'')
            if line and line not in seen:
                seen.add(line)
                out.append(line)
        return out
    return [l.strip() for l in text.splitlines() if l.strip().startswith(links.SCHEMES)]


def _sync_info(url, cache_dir):
    key = "src_" + hashlib.sha1(url.encode()).hexdigest()[:12]
    return (os.path.join(cache_dir, key + ".txt"), os.path.join(cache_dir, key + ".sync.json"))


def _load_sync(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _save_sync(path, data):
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f)
    except Exception:
        pass


def _fetch_endpoint(url, headers=None):
    """Returns (links, response_headers). Uses `_download` for plain GET so unit tests can patch it."""
    if not headers:
        return extract(_download(url).decode("utf-8", "replace")), {}
    req = urllib.request.Request(url, headers=dict({"User-Agent": UA}, **headers))
    with urllib.request.urlopen(req, timeout=25) as r:
        if urlsplit(r.geturl()).scheme.lower() != "https":
            raise ValueError("subscription redirect downgraded from HTTPS")
        body = r.read(6_000_001)
        if len(body) > 6_000_000:
            raise ValueError("subscription response exceeds size limit")
        return extract(body.decode("utf-8", "replace")), dict(r.headers)


def _header_ci(headers, name):
    for k, v in (headers or {}).items():
        if k.lower() == name.lower():
            return v
    return ""


def fetch_source(url, cache_dir, log=print, workers=None, poll_minutes=0, force=False):
    """Fetch one source with up to `workers` threads (default 6), one per mirror.

    Respects upstream `poll_minutes` cadence and sends ETag / If-Modified-Since on the
    last working mirror so unchanged upstream repos return 304 with ~0 bytes. The
    last-good cached copy is always returned when all mirrors fail.
    """
    cache, sync_path = _sync_info(url, cache_dir)
    st = _load_sync(sync_path)
    due = force or not poll_minutes or (time.time() - float(st.get("last_checked") or 0)) >= poll_minutes * 60
    if not due:
        if os.path.exists(cache):
            with open(cache, "r", encoding="utf-8") as f:
                return [l for l in f.read().splitlines() if l.strip()]
        return []

    endpoints = mirrors(url)
    limit = max(1, min(int(workers or SOURCE_WORKERS), len(endpoints)))
    preferred = int(st.get("last_mirror") or 0) % len(endpoints)
    ordered = [endpoints[(preferred + i) % len(endpoints)] for i in range(limit)]

    def attempt(u):
        idx = endpoints.index(u)
        hdrs = {}
        if idx == preferred:
            if st.get("etag"):
                hdrs["If-None-Match"] = st["etag"]
            if st.get("last_modified"):
                hdrs["If-Modified-Since"] = st["last_modified"]
        try:
            found, meta = _fetch_endpoint(u, hdrs if hdrs else None)
            return u, idx, found, meta, 200
        except urllib.error.HTTPError as e:
            if e.code == 304:
                return u, idx, None, dict(e.headers), 304
            raise

    found, last_meta = None, {}
    if limit <= 1:
        try:
            u, idx, found, last_meta, _ = attempt(ordered[0])
        except Exception as e:
            log("fetch failed %s: %s" % (ordered[0], e))
    else:
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=limit, thread_name_prefix="kalan-src")
        try:
            futures = {pool.submit(attempt, u): u for u in ordered}
            pending = set(futures)
            while pending:
                done, pending = concurrent.futures.wait(pending, return_when=concurrent.futures.FIRST_COMPLETED)
                for fut in done:
                    u = futures[fut]
                    try:
                        _, _, got, meta, _ = fut.result()
                    except Exception as e:
                        log("fetch failed %s: %s" % (u, e))
                        continue
                    if got is not None:
                        if got:
                            found, last_meta = got, meta
                            for other in pending:
                                other.cancel()
                            break
                    else:
                        last_meta = meta  # 304: upstream unchanged
                if found is not None or last_meta:
                    break
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

    now = time.time()
    if found:
        with open(cache, "w", encoding="utf-8") as f:
            f.write("\n".join(found[:10000]))
        digest = hashlib.sha256("\n".join(found).encode("utf-8")).hexdigest()[:24]
        changed = digest != st.get("hash")
        _save_sync(sync_path, {
            "etag": _header_ci(last_meta, "ETag"),
            "last_modified": _header_ci(last_meta, "Last-Modified"),
            "last_checked": now,
            "last_changed": now if changed else st.get("last_changed", 0),
            "last_mirror": endpoints.index(ordered[0]) if ordered[0] in endpoints else 0,
            "hash": digest,
            "count": len(found),
        })
        return found
    if last_meta and os.path.exists(cache):  # upstream answered 304, reuse last-good copy
        _save_sync(sync_path, dict(st, last_checked=now))
        log("upstream unchanged (304): %s" % url)
        with open(cache, "r", encoding="utf-8") as f:
            return [l for l in f.read().splitlines() if l.strip()]
    if os.path.exists(cache):
        log("using cached copy of %s" % url)
        with open(cache, "r", encoding="utf-8") as f:
            return [l for l in f.read().splitlines() if l.strip()]
    return []


def configured_sources(cfg):
    """All candidate feeds: shared repos + per-country curated groups, de-duplicated in order."""
    urls = list(cfg.get("repos") or []) + list(cfg.get("extra_sources") or [])
    groups = cfg.get("country_sources") or {}
    if isinstance(groups, dict):
        for country in cfg.get("allowed_countries") or []:
            urls.extend(list(groups.get(str(country).upper()) or []))
        if not cfg.get("allowed_countries"):
            for group in groups.values():
                urls.extend(list(group or []))
    out, seen = [], set()
    for url in urls:
        url = str(url).strip()
        if not url.startswith("https://") or url in seen:
            continue
        seen.add(url)
        out.append(url)
    return out


def load_reputation(cache_dir):
    path = os.path.join(cache_dir, "source_reputation.json")
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_reputation(cache_dir, rep):
    path = os.path.join(cache_dir, "source_reputation.json")
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(rep, f)
    except Exception:
        pass


def sources_for(cfg, parsed):
    """Maps parsed link IDs back to their last-good cached source (no network)."""
    cache_dir = os.path.join(cfg["data_dir"], "cache")
    owner = {}
    for url in configured_sources(cfg):
        cache, _ = _sync_info(url, cache_dir)
        if not os.path.exists(cache):
            continue
        try:
            with open(cache, "r", encoding="utf-8") as f:
                for line in f:
                    p = links.parse(line)
                    if p:
                        owner.setdefault(p["id"], url)
        except Exception:
            continue
    return {p["id"]: owner.get(p["id"]) for p in parsed}


def fetch_all_with_sources(cfg, log=print, force=False):
    """Returns {source_url: [parsed_proxy, ...]} with reputation-ordered submission."""
    cache_dir = os.path.join(cfg["data_dir"], "cache")
    os.makedirs(cache_dir, exist_ok=True)
    workers = max(1, int(cfg.get("source_workers") or SOURCE_WORKERS))
    poll = cfg.get("source_poll") or {}
    urls = configured_sources(cfg)
    if not urls:
        return {}
    rep = dict(cfg.get("source_reputation") or {})
    rep.update(load_reputation(cache_dir))
    ordered = sorted(urls, key=lambda u: (-float(rep.get(u, 0.7)), u))
    feed_workers = max(1, min(int(cfg.get("fetch_workers") or 8), len(ordered)))
    out = {}

    def collect(url, found):
        parsed = [p for l in (found or []) if (p := links.parse(l))]
        if parsed:
            out[url] = parsed

    def one(url):
        kwargs = {"workers": workers}
        if url in poll or force:
            kwargs["poll_minutes"] = int(poll.get(url) or 0)
            kwargs["force"] = force
        return fetch_source(url, cache_dir, log, **kwargs)

    if feed_workers <= 1:
        for url in ordered:
            try:
                collect(url, one(url))
            except Exception as e:
                log("source failed %s: %s" % (url, e))
        return out
    with concurrent.futures.ThreadPoolExecutor(max_workers=feed_workers, thread_name_prefix="kalan-feed") as pool:
        futures = {pool.submit(one, url): url for url in ordered}
        for fut in concurrent.futures.as_completed(futures):
            url = futures[fut]
            try:
                collect(url, fut.result())
            except Exception as e:
                log("source failed %s: %s" % (url, e))
    return out


def fetch_all(cfg, log=print, force=False):
    seen = {}
    for parsed in fetch_all_with_sources(cfg, log, force).values():
        for p in parsed:
            seen[p["id"]] = p
    return list(seen.values())
