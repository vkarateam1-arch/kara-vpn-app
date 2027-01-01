# Multiplatform status and plan

## Current state (honest)
- **Android, arm64-v8a only.** `app/libs/libbox.aar` ships `jni/arm64-v8a/libbox.so`
  and `app/build.gradle.kts` defaults `abiFilters` to `arm64-v8a`
  (overridable with the `KALAN_ABIS` env var *after* a matching libbox build
  exists — an ABI filter without its native library crashes on such devices).
- No iOS/macOS/Windows/Linux builds exist in this repo yet. The sing-box core
  itself is cross-platform; the missing work is per-platform shells, signing,
  and store compliance — most of which cannot be produced on a Linux host
  (Apple platforms require macOS + Xcode + an Apple Developer account).

## Android x86_64 (emulators, ChromeOS, some tablets)
1. Build libbox for x86_64 (gomobile `bind` of sing-box's `libbox`, or split
   the AAR per ABI into flavor source sets) and place `jni/x86_64/libbox.so`
   into the AAR/flavor.
2. Build with `KALAN_ABIS=arm64-v8a,x86_64 ./gradlew :app:assembleDebug`
   (or a universal AAB — Play generates per-device splits from one AAB).
3. Test on an x86_64 emulator image (system-images;google_apis;x86_64) —
   connect, failover, and split-tunnel smoke tests before release.

## Apple platforms (iOS / macOS)
- Upstream provides Swift/Kotlin multiplatform libbox bindings (SFA/SFM).
- iOS VPN requires a `NetworkExtension` entitlement **approved by Apple**
  plus App Groups for the tunnel provider; builds need macOS + Xcode.
- Treat this as a separate app project reusing the backend/pool protocol,
  not a recompile of this Android UI.

## Windows / Linux / others
- Upstream has GUI clients (SFW) and the sing-box CLI core.
- A custom-branded build means forking the shell, code-signing certificates
  (Windows), and notarization (macOS). Plan store/review lead time.

## Suggested order
1. Android x86_64 AAB splits (unblocks emulators + ChromeOS, Play-friendly).
2. Signed Play release pipeline (done in CI) + staged rollout.
3. Desktop (Windows/Linux) from upstream shells with this backend.
4. Apple platforms last (entitlement approval is the long pole).
