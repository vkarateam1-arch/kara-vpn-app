#!/usr/bin/env python3
"""Backend healthcheck for cron/systemd timers and uptime monitors.

Probes /v1/health and the public manifest. Exit codes:
  0 - backend reachable and pool present/fresh
  1 - backend unreachable
  2 - backend reachable but pool missing or stale

Usage: python3 tools/healthcheck.py [base_url ...]
Defaults: backends from app/src/main/assets/backend.json (relative to repo root,
or $KALAN_BACKEND_URL if set).
"""
import json
import os
import sys
import time
import urllib.request

TIMEOUT = 10
STALE_AFTER_SEC = 3 * 3600  # backend publish gate rejects pools older than 3h


def get_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "kalan-healthcheck/1.0"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        return json.loads(r.read(2_000_000).decode("utf-8"))


def default_bases():
    env = os.environ.get("KALAN_BACKEND_URL", "").strip()
    if env:
        return [env.rstrip("/")]
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in (os.path.join(here, "..", "app", "src", "main", "assets", "backend.json"),
                 os.path.join(here, "..", "backend.json")):
        try:
            with open(cand, "r", encoding="utf-8") as f:
                urls = json.load(f).get("backends", [])
            out = [u.rstrip("/") for u in urls if u.startswith("https://")]
            if out:
                return out
        except Exception:
            continue
    return []


def check(base):
    health = get_json(base + "/v1/health")
    manifest = get_json(base + "/v1/manifest")
    generated = int(manifest.get("generated", 0) or 0)
    countries = manifest.get("countries", [])
    servers = sum(int(c.get("servers", 0) or 0) for c in countries) if countries else 0
    age = int(time.time()) - generated if generated > 0 else 10 ** 9
    return health, generated, servers, age


def main(argv):
    bases = [a.rstrip("/") for a in argv[1:]] or default_bases()
    if not bases:
        print("no backend URL configured (pass one or set KALAN_BACKEND_URL)")
        return 1
    last_err = None
    for base in bases:
        try:
            health, generated, servers, age = check(base)
            if generated <= 0 or servers <= 0 or age > STALE_AFTER_SEC:
                print(f"STALE {base}: servers={servers} pool_age_sec={age}")
                return 2
            print(f"OK {base}: servers={servers} pool_age_sec={age} health={health}")
            return 0
        except Exception as e:  # network, HTTP, JSON — all mean "not reachable" here
            last_err = e
            print(f"DOWN {base}: {e}")
    print(f"all backends unreachable (last error: {last_err})")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
