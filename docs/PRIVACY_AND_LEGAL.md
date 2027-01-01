# Privacy and legal audit (based on the actual manifest and dependencies)

This document describes what the current build really does, so the Play
declarations can be filled in honestly. Re-audit after adding any dependency.

## Permissions actually declared (AndroidManifest.xml)
- `INTERNET`, `ACCESS_NETWORK_STATE` — connectivity for tunnel and fetching.
- `POST_NOTIFICATIONS` — VPN status notification (Android 13+ runtime request).
- `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_SYSTEM_EXEMPTED` — the VPN service.
- No `QUERY_ALL_PACKAGES`: installed apps for split-tunnel are listed via a
  `<queries>` intent instead. No location, contacts, storage, or identifiers.
- `android:allowBackup="false"`, `android:usesCleartextTraffic="false"`.

## Code and data handling
- Dependencies (`app/build.gradle.kts`): AndroidX/Compose, WorkManager,
  WireGuard tunnel library, bundled `libbox.aar`. **No analytics, ads, or
  crash-reporting SDKs.** CrashReporter (new) writes stack traces only to
  `files/crash_logs/` on the device; nothing is uploaded automatically.
- No account system. Operator detection stores only coarse network labels
  (carrier name / Wi-Fi vs cellular), never raw SIM/IMSI identifiers.
- Measurements (latency, speed, success EWMA) stay in local SQLite/SharedPreferences.

## Network destinations the app contacts
- The signed-pool backend configured in `assets/backend.json` (GitHub Pages).
- Public configuration sources (GitHub raw / CDN mirrors listed in the
  source registry) when refreshing pools.
- Connectivity canary endpoints used for probing (Cloudflare / gstatic /
  Google / Microsoft generate_204 and IP-trace services).
These hosts see the device's IP address when the app fetches from them.
That is inherent to fetching public lists and must be declared as such.

## The honest limitation for privacy claims
Traffic routed through **public, volunteer-operated servers can be seen
(metadata and destinations) by those server operators**. The app therefore
must not claim its own "no-logs" guarantee for public servers. A verifiable
privacy story requires running your own servers (see backend deploy docs)
and publishing a no-logs policy for those.

## Licensing checklist
- sing-box/libbox is GPLv3: keep `COPYING`, `LICENSES/`, `THIRD_PARTY_NOTICES.md`
  in the distribution and publish the corresponding source of the exact
  binary version (the signed pool's `sourceUrl` points at the backend repo;
  for the app binary, link the app repository that built it).
- WireGuard® is a trademark of Jason A. Donenfeld; describe compatibility
  factually without implying endorsement.
- Public config aggregators may have their own terms; the app fetches and
  tests their lists but does not redistribute them as a curated service.

## Play Data Safety — draft answers for the account holder to verify
- Data collected by the developer: **none** (no developer servers receive
  user data; crash logs remain on-device unless the user shares them).
- Data shared with third parties: **IP address** is visible to the pool
  backend, source hosts, and canary endpoints when the app fetches/probes.
- Data encrypted in transit: yes (HTTPS/TLS everywhere; cleartext disabled).
- Users can request deletion: there is no account data held by the developer;
  uninstalling removes all local data (`allowBackup=false`).
