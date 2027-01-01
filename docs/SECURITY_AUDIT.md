# Security audit (code review, December 2026)

Scope: Android app (`app/src/main/java/app/kalan`), backend (`backend/kalan`),
build/release configuration. Method: manual code review of the trust-critical
paths. This is not a penetration test; a pre-launch review by an independent
auditor is still recommended before a global release.

## Verified good

- **Signed pool verification fails closed.** `BackendClient.verify` uses
  SHA256withECDSA (P-256) and returns `false` on any exception. Manifest and
  per-country pools are signature-checked before use, with sequence
  anti-rollback and expiry checks in the pool stores.
- **Transport hardening in the pool client:** HTTPS only, redirects disabled,
  declared-length cap (2 MB) plus streamed byte cap, 8s/15s timeouts.
- **Encrypted pool cache:** AndroidKeyStore AES/GCM with enforced 12-byte IV
  and a size cap (`SecurePoolStore`); `allowBackup=false`.
- **Backend admin auth:** bearer token compared with `hmac.compare_digest`;
  an empty configured token denies admin access (fail-closed), API keys also
  compared in constant time.
- **No third-party data SDKs.** Dependencies are AndroidX/Compose, WorkManager,
  WireGuard tunnel, and the bundled sing-box libbox. No analytics/ads SDKs.
- **Opt-in telemetry is minimized:** failure feedback sends only
  protocol + reason category + count (no server id, host, IP, network key, or
  timestamp), off by default, best-effort, never blocks connection flow
  (`BackendClient.sendFeedback`).
- **Config parsing rejects malformed links:** UUID/public-key/short-id regexes,
  protocol/flow sanity checks in both the app (`LinkParser`) and backend
  (`links.py`) builders, so one bad outbound cannot poison a whole config.
- **Manifest posture:** cleartext traffic disabled, VPN service not exported
  without the system VPN permission binding, QS tile exported only with
  `BIND_QUICK_SETTINGS_TILE`, FileProvider not exported.

## Findings fixed in this audit

1. **TLS-verification-skipping configs accepted (fixed).**
   Public links with `allowInsecure=1`/`insecure=1` used to produce
   `tls.insecure=true` outbounds — a MITM-friendly config must never carry
   user traffic. Both builders now reject them (`LinkParser.outbound`,
   backend `links.py`). Measured impact on bundled data: 1 of 120 pool links,
   0 of 48 seeds.
2. **Unbounded deep-link input (fixed).** `vless://…` intents from any app or
   browser were stored verbatim. Length is now capped at 16,384 chars before
   parsing/storage (`MainActivity.handleLink`).

## Residual risks and recommendations

- **Public servers see traffic metadata.** Anyone operating a free config can
  observe destinations/timing. Never claim "no-logs" for public servers;
  run your own nodes for privacy-sensitive users (see `PRIVACY_AND_LEGAL.md`).
- **Pool signing key custody.** The backend private key is the root of trust
  for server lists. Keep it only in the backend repo's Actions secret (or the
  VPS `/app/data/keys` volume), back it up offline, and rehearse rotation:
  generate a new key, add its public key via `extra_public_keys`, republish,
  then remove the old key after apps have updated.
- **GitHub Actions supply chain.** Actions run on schedule with the signing
  secret; pin third-party actions by version (already the case) and review
  workflow changes like code changes.
- **No certificate pinning** for the backend transport: pool integrity comes
  from ECDSA signatures, so a network MITM can at most deny service, not
  forge pools. Pinning is optional defense-in-depth if the backend hostname
  is finalized.
- **Runtime testing gap:** there are no on-device exploit/failover tests.
  Before global launch: verify malformed-config fuzzing of the parsers,
  kill-switch/DNS-leak behavior on real carriers, and always-on VPN restore.

## Verdict
No critical vulnerability was found in the reviewed paths. The two fixed
findings were medium (insecure configs) and low (deep-link length). The main
remaining risks are operational (key custody, public-server trust), not code.
