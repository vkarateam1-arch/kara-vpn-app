"""Active Pool Fabric.

Turns perishable free proxy feeds into a continuously replenished, diverse, verifiable
active pool. Responsibilities:
  * credential-normalised de-duplication (one overloaded host cannot occupy the pool)
  * subnet / host / port / protocol diversity quotas
  * water-marker replenishment (burst under Low, conservation trickle above High)
  * isolation of verifier-infrastructure failures from real candidate failures
  * signed immutable active-pool snapshots and compact deltas
  * SLO metrics exposed through the worker status
"""
import hashlib
import ipaddress
import json
import os
import time
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from . import signing

INFRA_REASONS = (
    "batch_no_results", "batch_too_slow", "batch_https_failed", "local_proxy_not_ready",
    "config_invalid", "vpn_active", "cancelled", "local_test_error", "singbox_error",
    "verifier_infra", "canary_unreachable",
)


def credential_key(link):
    """Identity of the underlying endpoint, ignoring cosmetic query order / fragment / base64 padding."""
    s = (link or "").strip()
    try:
        u = urlsplit(s)
        query = urlencode(sorted(parse_qsl(u.query, keep_blank_values=True)))
        canonical = urlunsplit((u.scheme.lower(), u.netloc.lower(), u.path, query, ""))
    except Exception:
        canonical = s
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:20]


def subnet_key(host):
    """/24 for IPv4, /48 for IPv6, normalised hostname otherwise."""
    h = (host or "").strip("[]").lower()
    try:
        ip = ipaddress.ip_address(h)
        if ip.version == 4:
            return str(ipaddress.ip_network(h + "/24", strict=False))
        return str(ipaddress.ip_network(h + "/48", strict=False))
    except Exception:
        return h


def port_class(port):
    try:
        p = int(port)
    except Exception:
        return "other"
    if p == 443:
        return "443"
    if p in (80, 8443, 2053, 2083, 2087, 2096):
        return "alt-web"
    if p in (19999, 11371, 1270):
        return "shared-bulk"
    return "high"


def diversity_filter(rows, per_subnet=3, per_host=2, per_port_class=None):
    """Keeps [rows] diverse so one /24, host or port bucket cannot dominate the pool.

    Rows must already be in priority order. Returns selected rows.
    """
    per_subnet = max(1, int(per_subnet or 3))
    per_host = max(1, int(per_host or 2))
    subnets, hosts, classes = {}, {}, {}
    out = []
    for r in rows:
        sk = subnet_key(r.get("host"))
        hk = str(r.get("host") or "").strip("[]").lower()
        pc = port_class(r.get("port"))
        if subnets.get(sk, 0) >= per_subnet:
            continue
        if hosts.get(hk, 0) >= per_host:
            continue
        if per_port_class and classes.get(pc, 0) >= int(per_port_class):
            continue
        subnets[sk] = subnets.get(sk, 0) + 1
        hosts[hk] = hosts.get(hk, 0) + 1
        classes[pc] = classes.get(pc, 0) + 1
        out.append(r)
    return out


def is_infra_failure(reason):
    r = str(reason or "").lower()
    return any(token in r for token in INFRA_REASONS)


def partition_results(batch, res, reason_by_id=None):
    """Separates genuine candidate failures from verifier-infrastructure failures.

    Returns (real_results, infra_ids). Candidates in infra_ids must NOT be cooldowned,
    scored zero, or removed from the pool: the verifier was at fault, not the server.
    """
    real, infra = {}, []
    reasons = reason_by_id or {}
    for it in batch:
        sid = it["id"]
        if sid not in res and is_infra_failure(reasons.get(sid, "")):
            infra.append(sid)
        else:
            m, sc = res.get(sid, (None, 0.0))
            if is_infra_failure(reasons.get(sid, "") or (m or {}).get("reason", "")):
                infra.append(sid)
            else:
                real[sid] = (m, sc)
    return real, infra


def water_markers(cfg, prime_depth):
    """Adaptive replenishment policy from measured active-pool depth.

    Returns dict with mode, worker_budget (0.1..1.0), and target_admit_per_hour.
    """
    low = max(1, int(cfg.get("pool_low_watermark", 80)))
    high = max(low + 1, int(cfg.get("pool_high_watermark", 160)))
    reserve = float(cfg.get("conservation_trickle", 0.10))
    if prime_depth < low:
        mode, budget = "burst", 1.0
    elif prime_depth >= high:
        mode, budget = "conservation", reserve
    else:
        span = float(high - low)
        frac = (float(prime_depth) - low) / span
        mode = "steady"
        budget = max(reserve, 1.0 - frac * (1.0 - reserve))
    churn = max(0.01, float(cfg.get("estimated_churn_per_hour", 0.25)))
    target = int(3.0 * churn * max(low, prime_depth))
    return {"mode": mode, "worker_budget": round(budget, 3),
            "target_admit_per_hour": target, "prime_depth": prime_depth}


def _atomic(d, name, data):
    tmp = os.path.join(d, name + ".tmp")
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, os.path.join(d, name))


def _transport_class(row):
    link = str(row.get("link") or "").lower()
    proto = str(row.get("proto") or "").lower()
    if proto in ("hysteria2", "tuic"):
        return "udp"
    if proto == "trojan" or "type=ws" in link or "type=httpupgrade" in link or "type=grpc" in link:
        return "cdn"
    return "direct"


def quota_select(rows, limit, cfg=None):
    """Top-by-score selection guaranteeing transport diversity when available.

    Reserves minimum shares for CDN-fronted and UDP transports so a pool
    cannot become single-protocol (one carrier block kills everything).
    Rows must be in priority (score) order; result preserves that order.
    """
    cfg = cfg or {}
    limit = max(1, int(limit))
    if len(rows) <= limit:
        return list(rows)
    cdn_min = int(limit * float(cfg.get("proto_quota_cdn_pct", 25)) / 100)
    udp_min = int(limit * float(cfg.get("proto_quota_udp_pct", 15)) / 100)
    picked, picked_ids = [], set()

    def take(cls, quota):
        n = 0
        for r in rows:
            if n >= quota:
                break
            if _transport_class(r) == cls and r["id"] not in picked_ids:
                picked.append(r)
                picked_ids.add(r["id"])
                n += 1

    take("cdn", cdn_min)
    take("udp", udp_min)
    for r in rows:
        if len(picked) >= limit:
            break
        if r["id"] not in picked_ids:
            picked.append(r)
            picked_ids.add(r["id"])
    order = {r["id"]: i for i, r in enumerate(rows)}
    picked.sort(key=lambda r: order.get(r["id"], 10 ** 9))
    return picked


def build_active_doc(cfg, db, rows, vantages, generated=None):
    """Signed active-pool document (full snapshot) with diversity quotas already applied."""
    now = int(time.time()) if generated is None else int(generated)
    rows = diversity_filter(
        rows,
        per_subnet=cfg.get("per_subnet_limit", 3),
        per_host=cfg.get("per_host_limit", 2),
        per_port_class=cfg.get("per_port_class_limit"),
    )
    limit = max(1, int(cfg.get("active_pool_size", 120)))
    rows = quota_select(rows, limit, cfg)
    servers = [{
        "id": r["id"], "link": r["link"], "proto": r["proto"],
        "country": str(r.get("country") or "").upper(),
        "exit_ip": r.get("exit_ip") or "",
        "port": r.get("port"), "subnet": subnet_key(r.get("host")),
        "port_class": port_class(r.get("port")),
        "score": r.get("score"), "ping": r.get("ping"),
        "p90": r.get("p90_ms", r.get("ping")), "jitter": r.get("jitter"),
        "speed": r.get("speed"), "uptime": r.get("uptime"),
        "checked": int(r.get("last_check") or 0),
        "survival_s": int(r.get("survival_s") or 0),
    } for r in rows]
    return {
        "version": 1,
        "kind": "active_pool",
        "seq": db.next_seq(),
        "generated": now,
        "valid_until": now + int(cfg.get("pool_valid_hours", 6) * 3600),
        "vantages": list(vantages or [cfg.get("vantage", "main")]),
        "country": str((cfg.get("allowed_countries") or ["DE"])[0]).upper(),
        "quota": {"per_subnet": cfg.get("per_subnet_limit", 3),
                  "per_host": cfg.get("per_host_limit", 2)},
        "servers": servers,
    }


def build_delta(prev_doc, doc):
    """Compact signed delta since the previous active-pool snapshot."""
    prev = {s["id"]: s for s in (prev_doc or {}).get("servers", [])}
    cur = {s["id"]: s for s in doc.get("servers", [])}
    added = [s for sid, s in cur.items() if sid not in prev]
    removed = sorted(sid for sid in prev if sid not in cur)
    updated = [s for sid, s in cur.items()
               if sid in prev and prev[sid].get("score") != s.get("score")]
    return {
        "version": 1, "kind": "active_delta", "seq": doc["seq"],
        "prev_seq": (prev_doc or {}).get("seq", 0),
        "generated": doc["generated"], "valid_until": doc["valid_until"],
        "added": added, "removed": removed, "updated": updated,
    }


def write_active(cfg, doc, delta, priv):
    """Atomically publish active_pool.json/.sig and active_delta.json/.sig."""
    out = {}
    for base, payload in (("active_pool", doc), ("active_delta", delta)):
        body = json.dumps(payload, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
        sig = signing.sign(priv, body)
        d = cfg["public_dir"]
        os.makedirs(d, exist_ok=True)
        _atomic(d, base + ".json", body)
        _atomic(d, base + ".sig", sig.encode())
        out[base] = (body, sig)
    return out


def metrics(cfg, db, status):
    """SLO observables: depth, admit/churn estimates, infra isolation, freshness."""
    now = time.time()
    rows = db.q("SELECT id,country,last_ok,last_check,score,download_ok FROM servers WHERE last_ok>?",
                (now - 3600,))
    de = [r for r in rows if str(r["country"] or "").upper() == "DE" and r["score"] > 0 and r["download_ok"]]
    total_checked = int(status.get("real_checks") or 0)
    infra = int(status.get("infra_failures") or 0)
    wm = water_markers(cfg, len(de))
    return {
        "active_depth_1h": len(de),
        "water_markers": wm,
        "infra_fail_ratio": round(infra / float(max(1, total_checked + infra)), 3),
        "time_to_first_verified_s": status.get("time_to_first_verified_s"),
    }
