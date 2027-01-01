import json
import os
import random
import threading
import time
import urllib.request

from . import __version__, collector, fabric, peers, publish, signing
from .checker import Checker
from .db import DB


def beat(cfg, status, **extra):
    """Record a real worker heartbeat and schedule metadata (exposed by /v1/health)."""
    now = int(time.time())
    status.update({
        "vantage": cfg.get("vantage", "main"),
        "backend_version": __version__,
        "interval_minutes": cfg.get("interval_minutes", 20),
        "heartbeat": now,
        "heartbeat_iso": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
    })
    status.update(extra)
    return status


def ping_healthchecks(cfg, failed=False):
    """Best-effort dead-man's-switch ping (healthchecks.io protocol).

    GETs cfg["healthchecks_ping_url"] (or that URL + "/fail" after a cycle
    error) when configured. Never raises: monitoring must not disturb screening.
    """
    base = (cfg.get("healthchecks_ping_url") or "").strip().rstrip("/")
    if not base:
        return
    url = base + ("/fail" if failed else "")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "kalan-backend/%s" % __version__})
        with urllib.request.urlopen(req, timeout=10) as resp:
            resp.read(1024)
    except Exception:
        pass


def next_cycle_delay(cfg, status, now=None):
    """Seconds to wait before the next cycle.

    Normally this is interval_minutes, capped so a persistent worker always starts the next
    refresh before the last published manifest/pool expires (minus a safety margin).
    """
    now = time.time() if now is None else float(now)
    interval = max(1.0, float(cfg.get("interval_minutes", 20))) * 60.0
    margin = max(1, int(cfg.get("refresh_before_expiry_minutes", 90))) * 60.0
    valid_until = float(status.get("published_valid_until") or 0)
    floor = min(interval, 60.0)
    if valid_until <= 0:
        return interval
    refresh_at = valid_until - margin
    return max(floor, min(interval, refresh_at - now))


def status_publication(cfg, status, manifest, country_docs):
    """Expose freshness metadata so operators and /v1/health can see the refresh deadline."""
    margin = max(1, int(cfg.get("refresh_before_expiry_minutes", 90))) * 60
    status["published_valid_until"] = manifest["valid_until"]
    status["next_refresh_due"] = manifest["valid_until"] - margin
    status["countries"] = {cc: len(cd["servers"]) for cc, cd in sorted(country_docs.items())}
    return status


def run_cycle(cfg, db, checker, priv, status, log=print):
    beat(cfg, status, cycle_running=True)
    parsed = collector.fetch_all(cfg, log)
    owner = collector.sources_for(cfg, parsed)   # cache-only attribution, zero extra network
    beat(cfg, status)
    log("collected %d unique links" % len(parsed))
    if not parsed and db.stats()["total"] == 0:
        beat(cfg, status, cycle_running=False)
        log("nothing collected and nothing known; keeping the last published pool")
        return
    db.upsert_seen(parsed)
    cands = db.pick_candidates(cfg["max_candidates"])
    # Fabric de-duplication + diversity: a single /24 or host cannot consume the whole
    # verification budget with hundreds of cosmetic variants of the same overloaded server.
    seen_cred = set()
    unique = []
    for c in cands:
        ck = fabric.credential_key(c.get("link") or "")
        if ck in seen_cred:
            continue
        seen_cred.add(ck)
        unique.append(c)
    wm = fabric.water_markers(cfg, status.get("active_depth_1h", 0))
    budget = max(1, int(len(unique) * wm["worker_budget"]))
    cands = fabric.diversity_filter(
        unique[:budget],
        per_subnet=cfg.get("per_subnet_limit", 3),
        per_host=cfg.get("per_host_limit", 2),
    )
    random.shuffle(cands)
    cands.sort(key=lambda c: (c["checks"] != 0, c["score"] <= 0))   # unchecked first, then currently-good ones
    size = cfg["batch_size"]
    checked_count = 0
    infra_failures = 0
    for i in range(0, len(cands), size):
        batch = cands[i:i + size]
        try:
            res = checker.run_batch(batch)
        except Exception as e:
            # Verifier infrastructure failure: NEVER penalise the candidates in this batch.
            infra_failures += len(batch)
            log("batch infra failure (candidates not penalised): %s" % e)
            continue
        real, infra_ids = fabric.partition_results(batch, res)
        infra_failures += len(infra_ids)
        checked_count += len(real)
        for it in batch:
            if it["id"] in infra_ids:
                continue
            m, sc = real.get(it["id"], (None, 0.0))
            db.record(it["id"], m, sc, cfg)
        log("checked %d/%d (real results: %d, infra-isolated: %d)" %
            (min(i + size, len(cands)), len(cands), checked_count, infra_failures))
        beat(cfg, status, real_checks=checked_count, infra_failures=infra_failures, fabric=wm)

    # Source reputation EWMA: productive upstreams rise, noisy/dead feeds fall.
    try:
        cache_dir = os.path.join(cfg["data_dir"], "cache")
        rep = dict(cfg.get("source_reputation") or {})
        rep.update(collector.load_reputation(cache_dir))
        stats = {}
        # Use the exact checked rows from the DB for reputation (one cheap query).
        for row in db.q("SELECT id,score,checks FROM servers WHERE last_check>?",
                        (time.time() - 3600,)):
            u = owner.get(row["id"])
            if not u or not row["checks"]:
                continue
            st = stats.setdefault(u, [0, 0])
            st[0] += 1
            st[1] += 1 if row["score"] > 0 else 0
        for u, (n, ok) in stats.items():
            old = float(rep.get(u, 0.7))
            rate = ok / float(max(1, n))
            # Bayesian shrinkage toward 0.7 so one lucky batch cannot over-promote a bad feed.
            rep[u] = round(max(0.15, min(1.0, 0.7 * old + 0.3 * ((n * rate + 3 * 0.7) / (n + 3)))), 3)
        collector.save_reputation(cache_dir, rep)
    except Exception as e:
        log("reputation update skipped: %s" % e)

    min_checks = max(1, int(cfg.get("min_publish_checks", 6)))
    if checked_count < min_checks:
        status["last_cycle"] = time.strftime("%Y-%m-%d %H:%M:%S")
        status["last_cycle_result"] = "skipped_insufficient_real_checks"
        status["real_checks"] = checked_count
        beat(cfg, status, cycle_running=False)
        log("publish skipped: only %d real server results; minimum is %d; previous signed pool is preserved" %
            (checked_count, min_checks))
        db.expire(cfg)
        return

    removed = db.expire(cfg)
    reports = peers.fetch_all(cfg, log)
    names = [cfg.get("vantage", "main")] + [r["vantage"] for r in reports]
    allowed = [str(c).upper() for c in (cfg.get("allowed_countries") or []) if c]
    per_country = int(cfg.get("country_pool_size") or 0)
    if per_country <= 0:
        per_country = max(1, int(cfg["pool_size"]) // max(1, len(allowed) or 1))
    min_country = max(1, int(cfg.get("min_country_servers", 3)))
    country_pools = {}
    for cc in allowed:
        rows = db.top_pool(cfg, per_country * 3 if reports else per_country, country=cc,
                           last_ids_key="last_pool_ids_" + cc)
        if reports:
            rows = peers.merge(rows, reports, cfg.get("quorum", 1))
            rows = [d for d in rows if str(d.get("country") or "").upper() == cc]
        rows = fabric.quota_select(sorted(rows, key=lambda d: d["score"], reverse=True), per_country, cfg)
        if len(rows) >= min_country:
            country_pools[cc] = rows
    legacy_ids = {}
    for cc, rows in country_pools.items():
        for d in rows:
            legacy_ids[d["id"]] = d
    pool, seen_ids = [], set()
    for cc in allowed:
        for d in (country_pools.get(cc) or []):
            if len(pool) < int(cfg["pool_size"]) and d["id"] not in seen_ids:
                pool.append(d)
                seen_ids.add(d["id"])
    for d in sorted(legacy_ids.values(), key=lambda d: d["score"], reverse=True):
        if len(pool) >= int(cfg["pool_size"]):
            break
        if d["id"] in seen_ids:
            continue
        pool.append(d)
        seen_ids.add(d["id"])
    status["vantages"] = names
    min_pool = max(1, int(cfg.get("min_pool_servers", 6)))
    if len(pool) < min_pool or not country_pools:
        status["last_cycle"] = time.strftime("%Y-%m-%d %H:%M:%S")
        status["last_cycle_result"] = "skipped_insufficient_fresh_servers"
        status["real_checks"] = checked_count
        status["pool_size"] = len(pool)
        status["countries"] = {cc: len(rows) for cc, rows in sorted(country_pools.items())}
        beat(cfg, status, cycle_running=False)
        log("publish skipped: only %d fresh qualified servers across %d country pool(s); minimum is %d; "
            "previous signed pools are preserved" % (len(pool), len(country_pools), min_pool))
        return
    publish.write_report(cfg, publish.build_report(cfg, db), priv)
    country_docs = {}
    for cc, rows in country_pools.items():
        doc = publish.build_doc(cfg, db, rows, names, country=cc)
        publish.write_country(cfg, cc, doc, priv)
        country_docs[cc] = doc
        db.set_meta("last_pool_ids_" + cc, [s["id"] for s in rows])
    manifest = publish.build_manifest(cfg, db, country_docs, names)
    # Manifest is written LAST: a client must never see a manifest entry whose pool file is missing.
    publish.write_manifest(cfg, manifest, priv)
    legacy_doc = publish.build_doc(cfg, db, pool, names)
    publish.write(cfg, legacy_doc, priv)
    db.set_meta("last_pool_ids", [s["id"] for s in pool])
    # Active Pool Fabric: signed immutable full snapshot + compact delta for instant
    # cold-start consumption without any on-device search.
    try:
        prev_path = os.path.join(cfg["public_dir"], "active_pool.json")
        prev = None
        if os.path.exists(prev_path):
            with open(prev_path, "r", encoding="utf-8") as f:
                prev = json.load(f)
        active_rows = db.top_pool(cfg, int(cfg.get("active_pool_size", 120)),
                                  country=(allowed[0] if allowed else None),
                                  last_ids_key="last_active_pool_ids")
        active_doc = fabric.build_active_doc(cfg, db, active_rows, names)
        delta = fabric.build_delta(prev, active_doc)
        fabric.write_active(cfg, active_doc, delta, priv)
        db.set_meta("last_active_pool_ids", [s["id"] for s in active_doc["servers"]])
        status["active_pool_size"] = len(active_doc["servers"])
        status["active_delta_size"] = len(delta["added"]) + len(delta["removed"]) + len(delta["updated"])
    except Exception as e:
        log("active pool publication failed (legacy pools preserved): %s" % e)
    status["seq"] = manifest["seq"]
    status["last_cycle"] = time.strftime("%Y-%m-%d %H:%M:%S")
    status["last_cycle_result"] = "published"
    status["real_checks"] = checked_count
    status["pool_size"] = len(pool)
    status["countries"] = {cc: len(cd["servers"]) for cc, cd in sorted(country_docs.items())}
    status["published_generated"] = manifest["generated"]
    status_publication(cfg, status, manifest, country_docs)
    status.update(fabric.metrics(cfg, db, status))
    beat(cfg, status, cycle_running=False)
    log("cycle done: pool=%d countries=%s removed=%d stats=%s" %
        (len(pool), ",".join("%s:%d" % (cc, len(cd["servers"])) for cc, cd in sorted(country_docs.items())),
         removed, db.stats()))
    # Pool Keeper self-check: verify exactly what was just published (signature,
    # freshness, counts) before signalling success upstream. On failure the
    # exception propagates: loop() logs it and pings the dead-man /fail path,
    # and in CI the job fails so bad files never deploy. Last-good files on
    # disk stay untouched by the check itself (read-only verification).
    from . import verifycmd as _vc
    _ok, _msgs = _vc.check(
        cfg["public_dir"], signing.public_b64(priv),
        int(cfg.get("min_pool_servers", 6)),
        float(cfg.get("pool_valid_hours", 6)),
        min_score=int(cfg.get("min_score", 50)),
        min_country_servers=int(cfg.get("min_country_servers", 3)))
    if not _ok:
        raise RuntimeError("publish_selfcheck_failed: " + "; ".join(_msgs)[:200])
    status["publish_selfcheck"] = "ok"


def loop(cfg, db, priv, status, stop, log=print):
    checker = Checker(cfg, log)
    beat(cfg, status, started_at=int(time.time()), cycle_running=False)
    ping_healthchecks(cfg)
    while not stop.is_set():
        beat(cfg, status, cycle_running=True)
        try:
            run_cycle(cfg, db, checker, priv, status, log)
            ping_healthchecks(cfg)
        except Exception as e:
            log("cycle error: %s" % e)
            status["last_cycle_result"] = "cycle_error: %s" % str(e)[:160]
            ping_healthchecks(cfg, failed=True)
        delay = next_cycle_delay(cfg, status)
        # Monotonic deadline for waiting (immune to wall-clock jumps);
        # wall-clock next_run_at persisted in status/db for health observers.
        deadline = time.monotonic() + delay
        next_run = time.time() + delay
        try:
            db.set_meta("next_run_at", [int(next_run)])
        except Exception:
            pass
        beat(cfg, status, cycle_running=False, next_cycle_at=int(next_run))
        # Heartbeat continues while waiting; stop remains responsive.
        while not stop.is_set():
            beat(cfg, status)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            stop.wait(min(15.0, remaining))
