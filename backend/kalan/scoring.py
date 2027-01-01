"""Quality score 0..100 from real measurements made through each proxy.

Weights are explicit and sum to 100:
availability 25, latency 15, jitter 10, download 25, upload 15,
protocol transport preference 10. A candidate must pass the hard reliability
gate before any weighted score is considered: a real HTTPS majority, two
consecutive successful probes, a usable latency/p90 window, and a real
download sample. Missing throughput never earns points or a passing score.
"""
from . import links

MIN_SPEED_MBPS = 0.05      # a real download sample is mandatory
MAX_MEDIAN_MS = 5000       # mirrors the Android client's usable in-tunnel delay (MAX_USABLE_DELAY_MS)
MAX_P90_MS = 7000


def score(m, proto="", link=""):
    if not m or m.get("ok_ratio", 0) < 0.6 or not m.get("dest_ok"):
        return 0.0
    if "consecutive_ok" in m and int(m.get("consecutive_ok") or 0) < 2:
        return 0.0
    speed = m.get("speed_mbps")
    if speed is None or not float(speed) > MIN_SPEED_MBPS:
        return 0.0
    median_ms = float(m.get("median_ms") or 0.0)
    if median_ms <= 0 or median_ms > MAX_MEDIAN_MS:
        return 0.0
    p90_ms = float(m.get("p90_ms") or 0.0)
    if p90_ms > MAX_P90_MS:
        return 0.0
    effective_ms = max(median_ms, 0.85 * p90_ms) if p90_ms > 0 else median_ms

    ok_ratio = max(0.0, min(1.0, float(m.get("ok_ratio", 0.0))))
    jitter_ms = float(m.get("jitter_ms") or 0.0)
    upload = m.get("upload_mbps")

    availability = ok_ratio * 25.0
    latency = max(0.0, min(1.0, 1.0 - (effective_ms - 100.0) / 1400.0)) * 15.0
    jitter = max(0.0, min(1.0, 1.0 - jitter_ms / 300.0)) * 10.0
    download = max(0.0, min(float(speed or 0.0) / 25.0, 1.0)) * 25.0
    upload_score = max(0.0, min(float(upload or 0.0) / 10.0, 1.0)) * 15.0
    protocol = max(0.0, min(float(links.quality(proto, link)) / 5.0, 1.0)) * 10.0

    return round(min(100.0, availability + latency + jitter + download + upload_score + protocol), 1)
