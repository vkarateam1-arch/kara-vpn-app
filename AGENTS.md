# KARA VPN — Android client (`app.kalan`)

Read this first. It is the contract between the maintainer and any agent working on this repo.

## What this is

A production Android VPN client.

| | |
|---|---|
| Application id | `app.kalan` |
| Current version | `3.0.12` / versionCode `16` |
| Language | Kotlin + Jetpack Compose (BOM `2024.06.00`, material `1.6.8`) |
| SDK | minSdk 24, target/compileSdk 36, buildTools 36.0.0 |
| ABI | `arm64-v8a` only (the core ships as `app/libs/libbox.aar`) |
| Core | sing-box / libbox (`go.**`, `io.nekohasekai.**`), plus WireGuard (`com.wireguard.android:tunnel`) |
| UI language | Persian |

## Build

```sh
# release (needs signing env vars, see keystore.properties.example)
sh build-release.sh
# -> app/build/outputs/apk/release/app-release.apk

# or directly
sh ./gradlew --no-daemon assembleDebug assembleRelease \
    -Pandroid.aapt2FromMavenOverride=$ANDROID_HOME/build-tools/36.0.0/aapt2
```

Signing is read from `keystore.properties` (git-ignored) or from `KALAN_KEYSTORE_*`
environment variables. Version is controlled by `KALAN_VERSION_NAME` / `KALAN_VERSION_CODE`.

**Never commit a keystore, `keystore.properties`, `.pem`, or a token.** They are git-ignored
on purpose and a pre-commit secret scan must stay clean.

## Server delivery

The app fetches a signed server pool from three independent backends, in parallel, and merges them:

```
https://vkarateam1-arch.github.io/kara-backend-1
https://vkarateam1-arch.github.io/kara-backend-2
https://vkarateam1-arch.github.io/kara-backend-3
```

- Fetched from `app/src/main/assets/backend.json` (3 URLs + 2 ECDSA P-256 public keys).
- Artifacts: `manifest.json` + `manifest.sig`, `pool-de.json` + `pool-de.sig`.
- Each backend keeps its **own anti-rollback slot** (`_` + first 8 hex of sha256 of the trimmed
  base URL) so that the newest-publishing backend is never locked out by an older `pool.seq`.
- Publish guard (backend side): `allowed_countries: ["DE"]`, `min_country_servers: 6`,
  `min_pool_servers: 6`, `min_score: 50`, `max_pool_age_hours: 3`.
- A GitHub Action on a `*/15 * * * *` schedule refreshes each pool.

## Acceptance criteria (all must be verified by RUNNING the app on a device)

1. The app reaches, in order, without any crash:
   `1-attachBaseContext → 2-app-onCreate → 3-activity-onCreate → 4a-vm-ctor-start →
   4b-before-GoBackend → 4c-after-GoBackend → 5-home-frame`
2. Connects on Iranian mobile data (MCI and Irancell). Every probe must show
   «محافظت فعال» and the real exit IP. Never «عبور نمیده».
3. `core.log` must contain `DIAG dns-lookup ... -> ok` and ≈0 occurrences of
   `lookup ...: empty result`.
4. The pool loads from all three backends with valid signatures and no id overlap.

**Static inspection (`dexdump`, `mapping.txt`, reading code) is NOT a substitute for running
the build on the device.** Every deliverable must be executed and tested before it is handed
over, and all findings should be delivered together, not one at a time.

## Known issues (do not re-discover these)

- **OPEN — blocks first render.** `IllegalStateException: CompositionLocal
  LocalLifecycleOwner not present`, thrown after `4c-after-GoBackend`, before `5-home-frame`.
  Reported stack frame: `nk.invoke(...:88)` in the release build.
- **FIXED in 3.0.12 (commit `d715da3`).** R8 had deleted
  `androidx.work.impl.WorkDatabase_Impl.<init>()`, so `androidx.startup` crashed the process
  inside `handleBindApplication` and the app never opened. Fixed by explicit keeps for
  `androidx.room.**`, `* extends androidx.room.RoomDatabase`, `androidx.sqlite.**`,
  `androidx.work.**`, `androidx.startup.**` in `app/proguard-rules.pro`.
  Regression test: `dexdump -d` on the release dex must show `<init>`, `createAllTables`,
  `onCreate`, `onOpen`, `onValidateSchema` on `WorkDatabase_Impl`.

## Confirmed risks, verified against the code

| Risk | Evidence |
|---|---|
| Single point of failure: all three backends on `github.io` | 3 identical hostnames in `backend.json` |
| 16 KB page size: **3 of 4 `.so` files are 4 KB aligned** | `libbox.so` = `0x4000` ✅ but `libwg-go.so`, `libwg-quick.so`, `libwg.so` = `0x1000` ❌ |
| Heavy work in a ViewModel constructor | `private val backend = GoBackend(app)` sits between two `init {}` blocks in `VpnViewModel` |
| Connect button can wedge on network change | `LiboxGate.ENGINE_WAIT_MS = 25_000`, `TESTER_WAIT_MS = 5_000`, `KalanVpnService.DNS_TIMEOUT_MS = 8_000` — no preemption, no DNS cache reset on network change |
| Pool expiry vs. delayed cron and bad device clock | `max_pool_age_hours: 3`, `valid_until = now + pool_valid_hours*3600` |
| Single-country exit dependency | `allowed_countries: ["DE"]` — all 114 servers |
| `CrashReporter` is not gated to debug builds | `SINK_HOST = 127.0.0.1`, `SINK_PORT = 8765`, no `BuildConfig.DEBUG` check (loopback only, never leaves the device) |

## Where things live

| Concern | File |
|---|---|
| Backend fetch + ECDSA verification + 3-way merge | `app/src/main/java/app/kalan/BackendClient.kt` |
| sing-box outbound/config generation | `app/src/main/java/app/kalan/SingBoxOutbounds.kt` |
| DNS resolver (`LocalResolver`) and `DNS_TIMEOUT_MS` | `app/src/main/java/app/kalan/KalanVpnService.kt` |
| Single-process serialization of `command.sock` | `app/src/main/java/app/kalan/LiboxGate.kt` |
| ViewModel + connect flow | `app/src/main/java/app/kalan/VpnViewModel.kt` |
| Boot-stage markers + crash upload | `app/src/main/java/app/kalan/CrashReporter.kt` |
| Periodic pool refresh (WorkManager, every 15 min) | `app/src/main/java/app/kalan/PoolRepo.kt` |
| Backend publish/qualification (Python) | `backend/kalan/{worker,checker,db,config,publish,peers}.py` |
