import json
import os
import time

from . import signing


def _server_doc(s):
    row = {
        "id": s["id"], "link": s["link"], "name": s["name"], "proto": s["proto"],
        "country": s.get("country"), "exit_country": s.get("country"),
        "ping": s["ping"], "p90": s.get("p90_ms", s["ping"]), "jitter": s["jitter"], "loss": s["loss"],
        "speed": s["speed"], "upload": s["upload"], "consecutive": s.get("consecutive", 0),
        "score": s["score"], "uptime": s.get("uptime"), "flaps": s.get("flaps"), "checked": int(s["last_check"]),
    }
    if s.get("exit_ip"):
        row["exit_ip"] = s["exit_ip"]
    return row


def _add_announce(cfg, doc):
    ann = cfg.get("announce") or {}
    if cfg.get("extra_public_keys"):
        doc["keys"] = list(cfg["extra_public_keys"])     # key rotation list, authenticated by this document's signature
    if ann.get("messages"):
        doc["messages"] = list(ann["messages"])
    if ann.get("flags"):
        doc["flags"] = dict(ann["flags"])
    if ann.get("app"):
        doc["app"] = dict(ann["app"])
    return doc


def build_doc(cfg, db, pool, vantages=None, country=None):
    now = int(time.time())
    doc = {
        "version": 3 if country else 2, "seq": db.next_seq(), "generated": now,
        "valid_until": now + int(cfg["pool_valid_hours"] * 3600),
        "vantages": vantages or [cfg.get("vantage", "main")],
        "servers": [_server_doc(s) for s in pool],
    }
    if country:
        doc["country"] = str(country).upper()
    return _add_announce(cfg, doc)


def pool_filename(country):
    cc = str(country).upper()
    return "pool-%s.json" % cc.lower(), "pool-%s.sig" % cc.lower()


def build_manifest(cfg, db, country_docs, vantages=None, now=None):
    """Signed table of contents for the per-country pools (this release: Germany DE only).

    Each entry points at an immutable-ish signed country pool; the app verifies this manifest,
    then each country document, and enforces independent anti-rollback per country.
    """
    now = int(time.time()) if now is None else int(now)
    entries = []
    for cc, doc in sorted(country_docs.items()):
        name, sig_name = pool_filename(cc)
        entries.append({
            "country": str(cc).upper(), "pool": name, "sig": sig_name,
            "servers": len(doc.get("servers") or []),
            "seq": int(doc["seq"]), "generated": int(doc["generated"]),
            "valid_until": int(doc["valid_until"]),
        })
    manifest = {
        "version": 3, "seq": db.next_seq(), "generated": now,
        "valid_until": now + int(cfg["pool_valid_hours"] * 3600),
        "vantages": vantages or [cfg.get("vantage", "main")],
        "countries": entries,
    }
    return _add_announce(cfg, manifest)


def build_report(cfg, db):
    """This vantage's raw view of every recently tested server, for other aggregators to vote on.

    Reports carry an explicit version, generation time, expiry and schedule interval so peers
    can reject stale/replayed reports instead of voting with an old view of the network.
    """
    now = int(time.time())
    interval = max(1, int(cfg.get("interval_minutes", 20)))
    ttl = min(6 * 3600, max(1800, interval * 60 * 3))
    rows = db.q(
        "SELECT id,score,ping,p90_ms,consecutive,download_ok,country,last_check "
        "FROM servers WHERE last_check>?", (now - 24 * 3600,))
    return {
        "version": 2,
        "vantage": cfg.get("vantage", "main"),
        "generated": now,
        "valid_until": now + ttl,
        "interval_minutes": interval,
        "results": {
            r["id"]: {
                "score": r["score"], "ping": r["ping"], "p90": r["p90_ms"] or 0,
                "consecutive": r["consecutive"] or 0, "download_ok": bool(r["download_ok"]),
                "country": r["country"], "checked": int(r["last_check"] or 0),
            } for r in rows
        },
    }


def _atomic(d, name, data):
    tmp = os.path.join(d, name + ".tmp")
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, os.path.join(d, name))


def write_report(cfg, report, priv):
    body = json.dumps(report, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
    d = cfg["public_dir"]
    os.makedirs(d, exist_ok=True)
    _atomic(d, "report.json", body)
    _atomic(d, "report.sig", signing.sign(priv, body).encode())


def write_named(cfg, base, doc, priv):
    """Canonical bytes + detached signature under <base>.json / <base>.sig, written atomically."""
    body = json.dumps(doc, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
    sig = signing.sign(priv, body)
    d = cfg["public_dir"]
    os.makedirs(d, exist_ok=True)
    for name, data in ((base + ".json", body), (base + ".sig", sig.encode())):
        _atomic(d, name, data)
    return body, sig


def write(cfg, doc, priv):
    """Legacy combined pool (pool.json/pool.sig), kept for older installed clients."""
    return write_named(cfg, "pool", doc, priv)


def write_country(cfg, country, doc, priv):
    name, _sig = pool_filename(country)
    return write_named(cfg, name[:-5], doc, priv)


def write_manifest(cfg, manifest, priv):
    return write_named(cfg, "manifest", manifest, priv)
