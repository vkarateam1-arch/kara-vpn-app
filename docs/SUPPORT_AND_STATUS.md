# Support, status page, and monitoring setup

## Support email (owner action — needs your domain/mailbox provider)
1. Pick the public domain the app will use (e.g. `saeedvpn.example`).
2. Create mailboxes with any provider that supports SPF/DKIM/DMARC:
   `support@`, `security@`, `abuse@` on that domain.
3. Set `SUPPORT_EMAIL` in `app/src/main/java/app/kalan/Models.kt` to the
   support address; the About dialog shows it automatically when non-empty.
4. Publish SPF/DKIM/DMARC DNS records; test sending/receiving before release.
5. Suggested auto-reply: acknowledge within 2 business days, ask for
   (a) app version from the About screen, (b) operator/carrier + Wi-Fi vs data,
   (c) whether the issue happens right after install or after minutes,
   (d) a diagnostics export if the user offers one. Never ask for credentials,
   config UUIDs in public, or device identifiers.

Templates (EN):
- "Thanks for reporting. Please send your app version (About screen), your
  carrier and whether you're on mobile data or Wi-Fi, and whether the problem
  starts immediately or after some minutes of use."
- Security reports: "Please do not post exploit details publicly; write to
  security@… and we will coordinate disclosure."

## Status page
- The backend publish pipeline already generates a static status page
  (`tools/status_page.py` runs in the backend workflow and root-level
  `tools/status_page.py` exists for the app repo). Host it with the signed
  pools (GitHub Pages or the Caddy static mirror in `backend/deploy/`).
- A status entry must never claim servers are online without fresh evidence:
  show pool generation time, time until `valid_until`, and last successful
  backend cycle. If the pool is stale, the page must say so.

## Monitoring (what exists, what to run)
Already in the backend:
- `GET /v1/health` (and `/v1/heartbeat`): worker heartbeat + refresh deadline.
- Persistent worker logs cycle results; Docker healthcheck probes `/v1/health`.
- Opt-in in-app failure counters (privacy-minimized) aggregate at `/v1/feedback`
  when a real backend API is running; static mirrors ignore them.

Run `tools/healthcheck.py` from cron/systemd timer every 5 minutes:
- Exit 0: backend healthy and pool fresh.
- Exit 1: backend unreachable.
- Exit 2: backend up but pool stale/undersized.
Alert on non-zero (any free uptime monitor against the public health URL works,
but keep admin endpoints behind the token/localhost only).

## Self-hosted monitoring stack (VPS via docker-compose)
`backend/docker-compose.yml` now also brings up **Uptime Kuma**
(`louislam/uptime-kuma:1`, localhost:3001). First start: open it once and
create the admin account, then add:
- an HTTP monitor for the backend `/v1/health`, and
- a **Push** monitor; copy its ping URL into the backend environment as
  `KALAN_HEALTHCHECKS_URL` (or `healthchecks_ping_url` in config.json).
  `worker.loop` pings it after every successful screening cycle and pings
  `<url>/fail` after a cycle error — a dead-man's switch with no external account.

Crash reporting: the app currently stores crash logs **on-device only**
(`CrashReporter`). If you later self-host GlitchTip (Sentry-compatible),
deploy it from the upstream GlitchTip docker-compose at deploy time (its
compose file changes between releases — do not copy it from memory), then
point a future app build at its DSN. Until then, ask users to share the
diagnostics export manually; never upload crash logs silently.

## Publish-chain reliability (why pools stay fresh)
- Backend publishes every 15 min with 6h validity; the next cycle is always
  scheduled 90+ min before expiry, so a healthy backend never lets a pool lapse.
- If publishing stops (missing secret, disabled schedule), the deploy job
  stops pinging `HEALTHCHECKS_PING_URL` — set that secret in the BACKEND repo
  (healthchecks.io or self-hosted) to get alerted within the hour.
- The app accepts signed cache up to 24h past expiry as fallback supply only
  (signature still verified; on-device tests still gate every server).
- If the backend repo shows no activity for 60 days GitHub disables its
  schedules: successful mirror-branch pushes normally count as activity;
  the dead-man ping is the safety net that tells you before pools lapse.
- Every publish is self-checked (signature + freshness + count) locally in
  the worker and again from the public URL in CI; the dead-man ping only
  fires after the published manifest passes (<1h old), so a green ping means
  a usable pool is actually live, not just that a job ran. Waiting between
  cycles uses a monotonic deadline (immune to wall-clock jumps) and the
  next-run time is persisted for health observers after restarts.
