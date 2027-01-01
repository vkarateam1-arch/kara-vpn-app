package app.kalan

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel

/** Quick Settings tile: one tap connects (last verified pool) or disconnects. */
class KalanTileService : TileService() {
    private var scope: CoroutineScope? = null

    override fun onStartListening() {
        // Cancel any previous scope first: a second onStartListening without a matching
        // onStopListening would otherwise overwrite it and leak its collector forever.
        scope?.cancel()
        val s = CoroutineScope(Dispatchers.Main + SupervisorJob())
        scope = s
        s.launch { Engine.status.collect { render(it) } }
    }

    override fun onStopListening() {
        scope?.cancel()
        scope = null
    }

    override fun onCreate() {
        super.onCreate()
        // Push the current state once so a collapsed tile never shows a stale label even
        // before the panel is opened (the collector only runs while listening).
        render(Engine.status.value)
    }

    override fun onTileAdded() {
        super.onTileAdded()
        render(Engine.status.value)
    }

    private fun render(st: Status) {
        val t = qsTile ?: return
        t.label = when (st) {
            Status.Connected -> "KARA · متصل"
            Status.Connecting -> "KARA · اتصال…"
            Status.Disconnected -> "KARA VPN"
        }
        if (Build.VERSION.SDK_INT >= 29) {
            t.subtitle = when (st) {
                Status.Connected -> "برای قطع، دوباره بزنید"
                Status.Connecting -> "در حال ساخت تونل"
                Status.Disconnected -> "برای اتصال بزنید"
            }
        }
        t.state = if (st == Status.Connected) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        t.updateTile()
    }

    override fun onClick() {
        if (Engine.status.value != Status.Disconnected) {
            if (Engine.wireGuardSession) {
                Thread {
                    // wireguard-go keeps its tunnel registry in native state, so a fresh
                    // GoBackend still tears the interface down even though the ViewModel owns
                    // the backend that brought it up. Account the session exactly once here
                    // (zeroing `since` first: an in-app disconnect racing us cannot double-
                    // record) and always release the UI state, or the tile would stay active.
                    try { GoBackend(applicationContext).setState(KTunnel(), Tunnel.State.DOWN, null) }
                    catch (_: Exception) {}
                    val wgStart = Engine.since.value
                    if (wgStart > 0) {
                        Engine.since.value = 0L
                        try {
                            Stats.record(applicationContext, Session(
                                wgStart, System.currentTimeMillis() - wgStart,
                                Engine.upTotal.value, Engine.downTotal.value))
                        } catch (_: Throwable) {}
                    }
                    Engine.wireGuardSession = false
                    Engine.status.value = Status.Disconnected
                    Engine.up.value = 0; Engine.down.value = 0
                    Engine.active.value = null
                    // Drop the keep-alive foreground notification the ViewModel started.
                    // UNKEEPALIVE, not STOP: STOP would also delete the persisted sing-box
                    // session and could tear down an unrelated engine.
                    try {
                        ContextCompat.startForegroundService(
                            this@KalanTileService,
                            Intent(this@KalanTileService, KalanVpnService::class.java)
                                .setAction(KalanVpnService.ACTION_UNKEEPALIVE)
                        )
                    } catch (_: Throwable) {}
                }.start()
            } else AutoConnect.stop(this)
            return
        }
        if (VpnService.prepare(this) != null) { openApp(); return }        // needs the one-time system consent dialog
        if (!AutoConnect.start(this)) openApp()                              // no verified pool cached yet
    }

    private fun openApp() {
        val i = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= 34) startActivityAndCollapse(PendingIntent.getActivity(this, 0, i, PendingIntent.FLAG_IMMUTABLE))
        else @SuppressLint("StartActivityAndCollapseDeprecated") startActivityAndCollapse(i)
    }
}
