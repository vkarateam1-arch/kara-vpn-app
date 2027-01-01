# Integration test checklist

Static/unit checks that can run without a device (done in CI/dev):
- Kotlin structural check (36 files) and backend unit tests (47) pass.
- Backend `links.outbound` rejects `allowInsecure=1` configs and accepts normal ones.
- `worker.ping_healthchecks` is a no-op when unconfigured and never raises.
- Full compile (`assembleDebug`) is the real Kotlin type-check for the app wiring.

On-device scenarios the owner should run on a real phone (each ~2 minutes):

1. **Cold start, cache empty:** install APK, open app. Expect: two German
   slots appear quickly (ready pool), marked "استخر پشتیبان آماده" at first,
   then become verified without the screen emptying.
2. **Connect:** tap connect on mobile data. Expect: connected status, exit
   country DE, live ping appears on the active card and keeps updating.
3. **Failover:** while connected, wait 1–2 minutes. Challenger injection may
   reload the core in the background; the user-visible connection must not
   drop (notification stays, existing downloads may stutter briefly at most).
4. **Server death:** if the active server dies, traffic should move to the
   standby server automatically (new connections immediately; already-open
   TCP sessions may need the app to retry — that is a TCP limitation, not a bug).
5. **Refresh:** disconnect, press manual refresh. Slots stay visible during
   the rescan and are replaced as new verified servers arrive.
6. **Network switch:** toggle Wi-Fi ↔ mobile data while connected. App should
   re-probe and reconnect on the new network without manual login steps.
7. **Deep link:** open a `vless://…` link from a browser/messenger. Expect the
   add-server dialog (never silent import), and a huge/padded link must not
   freeze the app (length cap).
8. **Tile connect:** start VPN from the Quick Settings tile without opening
   the app. Works via slot cache; crash logs are only captured after the
   main activity has run once in this process (known limitation).
9. **Airplane mode on/off 30s:** expect clean reconnect, no stuck "connecting".
10. **Battery saver on:** leave connected 10 minutes with screen off; expect
    no silent disconnect (note: aggressive OEM killers may still reap the
    process — whitelisting battery is a device setting, not an app bug).

If any scenario fails, capture: app version (About screen), carrier,
Wi-Fi vs data, timestamps, and a diagnostics export, before changing code.
