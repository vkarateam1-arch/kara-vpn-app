# Google Play release checklist (owner actions + CI automation)

## What CI already does (`.github/workflows/release.yml`, tag `v*`)
- Backend regression tests, then `tools/preflight_release.py`.
- Decodes the upload keystore from secrets (`KALAN_KEYSTORE_B64`, passwords/alias)
  and builds a signed release APK **and** a signed AAB (`bundleRelease`).
- Verifies the APK signature with `apksigner`, writes SHA-256 sums, and attaches
  APK + AAB + checksums + dependency list to the GitHub Release.

## Secrets the owner must set (Settings → Secrets → Actions)
- `KALAN_KEYSTORE_B64` — base64 of the upload keystore (.jks). **Back this file up
  offline; every future Play upload must be signed with the same upload key**
  (Google Play App Signing re-signs for users, but uploads need your key).
- `KALAN_KEYSTORE_PASSWORD`, `KALAN_KEY_ALIAS`, `KALAN_KEY_PASSWORD`
- Backend repo additionally needs `KALAN_SIGNING_KEY` (pool signing private key).

## Manual steps in Play Console (cannot be automated from here)
This app is a VPN client, so Google requires extra declarations:

1. Create the app; enroll in **Play App Signing**.
2. **VPN declaration form**: describe that connections are user-initiated only,
   you do not sell/monitor user traffic, and answer the data-handling questions
   honestly (see `PRIVACY_AND_LEGAL.md` — traffic through *public* servers is
   visible to those server operators; say so, do not claim "no-logs" for them).
3. **Data Safety section**: draft answers are in `PRIVACY_AND_LEGAL.md`;
   the account holder must verify them against current Play policy before submitting.
4. Privacy policy URL (host `PRIVACY_AND_LEGAL.md` content on a public page).
5. Target API level must meet Play's current minimum (project targets SDK 36).

## Staged rollout (recommended)
1. Internal testing track → install on your own devices, check connect/failover.
2. Closed testing → production at 5% → watch Android Vitals (crashes/ANRs) 48h.
3. 25% → 50% → 100%, halting at any step if crash/ANR or connect-failure spikes.
4. Every upload needs a higher `versionCode` (CI uses the GitHub run number;
   local manual builds default to 7 — set `KALAN_VERSION_CODE` explicitly).

## Local equivalents
- `./gradlew :app:lintDebug` — static analysis report under `app/build/reports/`.
- `./gradlew :app:assembleDebug` — installable debug APK.
- `./gradlew :app:bundleRelease` — signed AAB (requires the keystore env vars
  documented at the top of `app/build.gradle.kts`).
