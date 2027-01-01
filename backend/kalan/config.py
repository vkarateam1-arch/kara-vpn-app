import json
import os

DEFAULTS = {
    "listen": "127.0.0.1",
    "port": 8787,
    "data_dir": "data",
    "public_dir": "public",
    "singbox": "sing-box",
    "curl": "curl",
    "admin_token": "",
    "healthchecks_ping_url": "",  # dead-man's-switch ping URL (see worker.ping_healthchecks)
    "api_keys": [],
    "interval_minutes": 15,   # aligned with the fastest upstream (0xRadikal: every 15 minutes)
    # 6 mirror workers per source (raw GitHub + CDN twins), and 8 source polls in parallel.
    "source_workers": 6,
    "fetch_workers": 8,
    # A persistent worker never waits past (valid_until - this margin) before refreshing.
    "refresh_before_expiry_minutes": 90,
    "batch_size": 40,
    "parallel": 12,
    "base_port": 21000,
    # Single-country focus: publish the best fresh German candidates for the app's display slots and warm core pool.
    "pool_size": 72,
    # Per-country signed pools (Germany DE only). 0 = pool_size split evenly across allowed countries.
    "country_pool_size": 0,
    # A country pool is only published when this many fresh, really-verified exit servers exist.
    "min_country_servers": 6,
    "allowed_countries": ["DE"],
    "max_candidates": 1400,
    "per_host_limit": 2,
    "min_score": 50,
    "targets": [
        "https://cp.cloudflare.com/generate_204",
        "https://www.google.com/generate_204",
        "https://www.msftconnecttest.com/connecttest.txt",
    ],
    "country_url": "https://www.cloudflare.com/cdn-cgi/trace",
    "max_pool_age_hours": 3,
    "min_publish_checks": 6,
    "min_pool_servers": 8,
    "trusted_proxies": ["127.0.0.1", "::1"],
    "speed_url": "https://speed.cloudflare.com/__down?bytes=1000000",
    "speed_samples": 2,       # averaged download samples per candidate (variance reduction)
    "speed_timeout_sec": 12,  # per-sample timeout
    "upload_url": "https://speed.cloudflare.com/__up",
    "probe_count": 5,
    "min_consecutive_ok": 2,      # two confirmed HTTPS successes in a row are required to publish
    "max_median_ms": 5000,        # app admission ceiling (MAX_USABLE_DELAY_MS); public DE nodes can be slower than 2.5 s
    "max_p90_ms": 7000,
    "probe_timeout": 8,
    "expire_fail_streak": 6,
    "expire_unseen_days": 3,
    "pool_valid_hours": 6,
    "rate_limit_per_min": 30,
    # Source fleet: 3 core curated DE sources + independently verified high-signal feeds.
    # Reputation EWMA automatically promotes productive feeds and demotes noisy/dead ones.
    "repos": [
        "https://radarhub.top/by-country/germany.txt",
        "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Germany.txt",
        "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/by-country/singbox-DE.json",
        "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/DE.txt",
        "https://raw.githubusercontent.com/CAA-Family/CAA_V2ray/main/splitted/by-country/DE.txt",
        "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/DE.txt",
        "https://raw.githubusercontent.com/Diversan313/apex-parser/main/subs/other/countries/DE/alive_DE.txt",
        "https://raw.githubusercontent.com/noahclanman/free-xray-gcp/main/output/Countries/Germany.txt",
        "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs_base64.txt",
        "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/fast/configs.txt",
        "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/secure/configs.txt",
        "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/verified.txt",
        "https://raw.githubusercontent.com/Argh94/V2RayAutoConfig/refs/heads/main/configs/Germany.txt",
    ],
    # Upstream publish cadence (minutes) for ETag / If-Modified-Since polling.
    "source_poll": {
        "https://radarhub.top/by-country/germany.txt": 360,
        "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Germany.txt": 15,
        "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/by-country/singbox-DE.json": 60,
        "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/DE.txt": 720,
        "https://raw.githubusercontent.com/CAA-Family/CAA_V2ray/main/splitted/by-country/DE.txt": 720,
        "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/DE.txt": 360,
        "https://raw.githubusercontent.com/Diversan313/apex-parser/main/subs/other/countries/DE/alive_DE.txt": 360,
        "https://raw.githubusercontent.com/noahclanman/free-xray-gcp/main/output/Countries/Germany.txt": 720,
        "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs_base64.txt": 15,
        "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/fast/configs.txt": 15,
        "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/secure/configs.txt": 15,
        "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/verified.txt": 720,
        "https://raw.githubusercontent.com/Argh94/V2RayAutoConfig/refs/heads/main/configs/Germany.txt": 720,
    },
    "source_reputation": {
        "https://radarhub.top/by-country/germany.txt": 1.0,
        "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Germany.txt": 1.0,
        "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/by-country/singbox-DE.json": 1.0,
        "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs_base64.txt": 0.9,
        "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/fast/configs.txt": 0.9,
        "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/secure/configs.txt": 0.9,
        "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/verified.txt": 0.8,
        "https://raw.githubusercontent.com/Diversan313/apex-parser/main/subs/other/countries/DE/alive_DE.txt": 0.8,
        "https://raw.githubusercontent.com/CAA-Family/CAA_V2ray/main/splitted/by-country/DE.txt": 0.75,
        "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Country/DE.txt": 0.75,
        "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/DE.txt": 0.7,
        "https://raw.githubusercontent.com/noahclanman/free-xray-gcp/main/output/Countries/Germany.txt": 0.7,
        "https://raw.githubusercontent.com/Argh94/V2RayAutoConfig/refs/heads/main/configs/Germany.txt": 0.55,
    },
    # Active Pool Fabric controls.
    "active_pool_size": 360,
    "pool_low_watermark": 240,
    "pool_high_watermark": 480,
    "conservation_trickle": 0.10,
    "estimated_churn_per_hour": 0.25,
    "per_subnet_limit": 3,
    "per_port_class_limit": 0,     # 0 = unlimited; set to cap one port bucket
    "proto_quota_cdn_pct": 25,     # min share of CDN-fronted (WS/Trojan) in published pools
    "proto_quota_udp_pct": 15,     # min share of UDP (Hysteria2/TUIC) in published pools
    "country_sources": {},
    "extra_sources": [],
    # tamper (MITM) check: bytes fetched through a proxy must equal bytes fetched directly by the runner
    "canary_urls": [
        "https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js",
        "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js",
    ],
    "tamper_ban_days": 7,
    "max_flaps": 6,                 # ok<->fail transitions among the last 24 checks before a server is considered unstable
    "vantage": "main",              # name of this test location
    "peers": [],                    # [{"name":..., "url": "https://host/path", "public_key": "<b64>"}]
    "quorum": 1,                    # how many vantages must see a server working (capped by how many tested it)
    "announce": {},                 # {"messages":[...], "flags":{...}, "app":{"latest":N,"min":N,"url":"","notes":""}}
    "extra_public_keys": [],        # key rotation: other keys the app should trust (signed by the current key)
}


def load(path=None):
    cfg = json.loads(json.dumps(DEFAULTS))
    if path and os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            cfg.update(json.load(f))
    env = os.environ.get("KALAN_ADMIN_TOKEN")
    if env:
        cfg["admin_token"] = env
    env_hc = os.environ.get("KALAN_HEALTHCHECKS_URL")
    if env_hc:
        cfg["healthchecks_ping_url"] = env_hc
    for k in ("data_dir", "public_dir"):
        os.makedirs(cfg[k], exist_ok=True)
    return cfg
