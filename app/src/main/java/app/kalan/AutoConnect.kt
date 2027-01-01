package app.kalan

import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat

/** Connects with the operator's verified top slots without the main screen (Quick Settings tile). */
object AutoConnect {
    fun start(ctx: Context): Boolean {
        // Only real local HTTPS + exit-country verified servers in the operator's current slots.
        val servers = OperatorSlotEngine.topServers(ctx, MAX_POOL_SIZE)
        if (servers.isEmpty()) return false
        val built = try { SingBoxConfig.build(servers, null, SplitTunnel.load(ctx)) } catch (_: Exception) { return false }
        Engine.group = built.used
        Engine.testedCount = built.testedCount
        Engine.delays.value = emptyMap()
        Engine.failureReasons.value = emptyMap()
        Engine.active.value = null
        val i = Intent(ctx, KalanVpnService::class.java).setAction(KalanVpnService.ACTION_START).putExtra(KalanVpnService.EXTRA_CONFIG, built.json)
        // The QS tile runs with the app in the background: targetSdk 34+ can throw
        // ForegroundServiceStartNotAllowedException here. Return false so the tile falls back
        // to opening the app instead of crashing the process.
        return try {
            ContextCompat.startForegroundService(ctx, i)
            true
        } catch (_: Throwable) {
            false
        }
    }

    fun stop(ctx: Context) {
        val i = Intent(ctx, KalanVpnService::class.java).setAction(KalanVpnService.ACTION_STOP)
        // Normal path: the app (or a foreground tile) is visible, startService is allowed.
        try { ctx.startService(i); return } catch (_: Throwable) {}
        // Background start is blocked on API 26+. A tunnel can only be stopped from the
        // background while it is actually up — in that case the service is already in the
        // foreground, so startForegroundService is legal and the 5 s budget is already met.
        // Never use it speculatively: a cold ACTION_STOP never calls startForeground() and
        // would crash with ForegroundServiceDidNotStartInTimeException.
        if (Engine.status.value != Status.Disconnected || Engine.wireGuardSession) {
            try { ContextCompat.startForegroundService(ctx, i) } catch (_: Throwable) {}
        }
    }
}
