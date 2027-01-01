"""Pre-publish gate used by the CI workflow: refuses to deploy anything the app would reject."""
import json
import os
import re
import time

from . import links, signing

ALLOWED_COUNTRIES = ("US", "DE", "NL", "GB")
SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]+$")


def _read_pair(directory, base):
    with open(os.path.join(directory, base + ".json"), "rb") as f:
        body = f.read()
    with open(os.path.join(directory, base + ".sig"), "r", encoding="utf-8") as f:
        sig = f.read().strip()
    return body, sig


def _check_window(doc, now, max_age_hours, label, msgs):
    gen, valid_until = doc.get("generated", 0), doc.get("valid_until", 0)
    if not isinstance(gen, (int, float)) or gen <= 0:
        msgs.append("%s generated timestamp is missing or invalid" % label)
    elif gen > now + 600:
        msgs.append("%s generation time is more than 10 minutes in the future" % label)
    elif now - gen > max_age_hours * 3600:
        msgs.append("%s is %.1f h old (limit %.1f h): this run produced nothing new" %
                    (label, (now - gen) / 3600, max_age_hours))
    if not isinstance(valid_until, (int, float)) or valid_until <= now:
        msgs.append("%s already expired or valid_until is invalid" % label)
    elif isinstance(gen, (int, float)) and valid_until - gen > 48 * 3600:
        msgs.append("%s validity window exceeds the app's 48-hour safety limit" % label)
    return gen, valid_until


def _check_seq(doc, label, msgs):
    seq = doc.get("seq", 0)
    if not isinstance(seq, int) or seq < 1_600_000_000:
        msgs.append("%s seq is not a monotonic timestamp: %r" % (label, seq))


def _usable_servers(doc, gen, max_age_hours, min_score, expected_country=None):
    good = []
    servers = doc.get("servers", [])
    for server in servers if isinstance(servers, list) else []:
        if not isinstance(server, dict):
            continue
        checked = server.get("checked", 0)
        link = server.get("link", "")
        score = server.get("score", 0)
        country = str(server.get("country") or server.get("exit_country") or "").upper()
        if expected_country is not None and country != expected_country:
            return None, "contains server outside declared country %s" % expected_country
        if (links.parse(link) and isinstance(checked, (int, float)) and checked > 0
                and isinstance(gen, (int, float)) and checked <= gen + 60
                and gen - checked <= max_age_hours * 3600
                and isinstance(score, (int, float)) and score >= min_score):
            good.append(server)
    return good, ""


def _check_manifest(directory, pub_b64, manifest_body, manifest_sig, min_servers,
                    max_age_hours, min_score, now, min_country_servers):
    msgs = []
    if not signing.verify(pub_b64, manifest_body, manifest_sig):
        return False, ["manifest signature does NOT verify with the public key in the app's backend.json"]
    try:
        manifest = json.loads(manifest_body)
    except ValueError:
        return False, ["manifest.json is not valid JSON"]
    gen, _valid = _check_window(manifest, now, max_age_hours, "manifest", msgs)
    _check_seq(manifest, "manifest", msgs)
    entries = manifest.get("countries")
    if not isinstance(entries, list) or not entries:
        return False, msgs + ["manifest has no country entries"]
    seen = set()
    total = 0
    country_counts = {}
    for entry in entries:
        if not isinstance(entry, dict):
            msgs.append("manifest country entry is malformed")
            continue
        country = str(entry.get("country", "")).upper()
        if country not in ALLOWED_COUNTRIES or country in seen:
            msgs.append("manifest country is invalid or repeated: %r" % (country,))
            continue
        seen.add(country)
        pool_name = str(entry.get("pool") or "")
        sig_name = str(entry.get("sig") or "")
        if not SAFE_NAME.match(pool_name) or not SAFE_NAME.match(sig_name):
            msgs.append("%s pool/signature filename is unsafe" % country)
            continue
        base = pool_name[:-5] if pool_name.endswith(".json") else pool_name
        try:
            body, sig = _read_pair(directory, base)
        except OSError as e:
            msgs.append("%s pool files missing: %s" % (country, e))
            continue
        if not signing.verify(pub_b64, body, sig):
            msgs.append("%s pool signature does NOT verify" % country)
            continue
        try:
            doc = json.loads(body)
        except ValueError:
            msgs.append("%s pool is not valid JSON" % country)
            continue
        pgen, _pvalid = _check_window(doc, now, max_age_hours, "%s pool" % country, msgs)
        _check_seq(doc, "%s pool" % country, msgs)
        declared = str(doc.get("country", "")).upper()
        if declared != country:
            msgs.append("%s pool declares wrong country %r" % (country, declared))
            continue
        entry_seq = entry.get("seq", 0)
        if isinstance(entry_seq, (int, float)) and isinstance(doc.get("seq"), (int, float)) and doc["seq"] < entry_seq:
            msgs.append("%s pool seq %r is older than manifest entry %r" % (country, doc.get("seq"), entry_seq))
            continue
        good, problem = _usable_servers(doc, pgen, max_age_hours, min_score, expected_country=country)
        if good is None:
            msgs.append("%s pool %s" % (country, problem))
            continue
        if len(good) < min_country_servers:
            msgs.append("%s pool has only %d usable servers (need %d)" % (country, len(good), min_country_servers))
            continue
        total += len(good)
        country_counts[country] = len(good)
    if total < min_servers:
        msgs.append("only %d usable servers across country pools (need %d)" % (total, min_servers))
    # Legacy combined pool is kept for older clients and must still be signed correctly when present.
    legacy_path = os.path.join(directory, "pool.json")
    if os.path.exists(legacy_path):
        try:
            lb, ls = _read_pair(directory, "pool")
            if not signing.verify(pub_b64, lb, ls):
                msgs.append("legacy pool.json signature does NOT verify")
            else:
                json.loads(lb)
        except (OSError, ValueError):
            msgs.append("legacy pool.json is unreadable or invalid JSON")
    if msgs:
        return False, msgs
    return True, ["OK: %d servers in %d country pool(s) %s, manifest seq %s, %.0f min old" % (
        total, len(country_counts), ",".join("%s:%d" % (c, n) for c, n in sorted(country_counts.items())),
        manifest.get("seq"), (now - gen) / 60)]


def check(directory, pub_b64, min_servers=5, max_age_hours=3.0, min_score=50, now=None,
          min_country_servers=1):
    now = time.time() if now is None else now
    if not pub_b64:
        return False, ["no public key: app/.../backend.json has an empty publicKey"]
    manifest_path = os.path.join(directory, "manifest.json")
    if os.path.exists(manifest_path):
        try:
            mbody, msig = _read_pair(directory, "manifest")
        except OSError as e:
            return False, ["cannot read manifest files: %s" % e]
        return _check_manifest(directory, pub_b64, mbody, msig, min_servers,
                               max_age_hours, min_score, now, min_country_servers)
    msgs = []
    try:
        body, sig = _read_pair(directory, "pool")
    except OSError as e:
        return False, ["cannot read pool files: %s" % e]
    if not signing.verify(pub_b64, body, sig):
        return False, ["signature does NOT verify with the public key in the app's backend.json "
                       "(wrong secret, or the app was not updated after generating a new key)"]
    try:
        doc = json.loads(body)
    except ValueError:
        return False, ["pool.json is not valid JSON"]
    gen, _valid = _check_window(doc, now, max_age_hours, "pool", msgs)
    _check_seq(doc, "pool", msgs)
    good, _problem = _usable_servers(doc, gen, max_age_hours, min_score)
    if len(good) < min_servers:
        msgs.append("only %d usable servers (need %d)" % (len(good), min_servers))
    if msgs:
        return False, msgs
    return True, ["OK: %d servers, seq %d, %.0f min old" % (len(good), doc.get("seq"), (now - gen) / 60)]
