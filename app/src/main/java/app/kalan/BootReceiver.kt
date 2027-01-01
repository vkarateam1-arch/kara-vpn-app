package app.kalan

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat

/**
 * Restores the last verified session after a reboot or an app update so Always-on VPN and the
 * user's chosen server survive a restart without opening the app.
 *
 * Android 13+ explicitly allows a BOOT_COMPLETED receiver to start a foreground service of a
 * declared type, and VpnService (systemExempted) is eligible; everything is wrapped so an OEM
 * that blocks it degrades to "open the app once" instead of crashing.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        val a = intent.action ?: return
        if (a != Intent.ACTION_BOOT_COMPLETED && a != Intent.ACTION_LOCKED_BOOT_COMPLETED &&
            a != Intent.ACTION_MY_PACKAGE_REPLACED) return
        try {
            // Refresh the signed pool in the background too: after a reboot the cached
            // ActivePool may already be stale (300 s TTL), and the restored session would
            // otherwise run on expired candidates until the user opens the app.
            PoolRepo.schedule(ctx)
        } catch (_: Throwable) {}
        try {
            val i = Intent(ctx, KalanVpnService::class.java).setAction(KalanVpnService.ACTION_START)
            ContextCompat.startForegroundService(ctx, i)
        } catch (_: Throwable) {
            // Background FGS start may be blocked on this OEM/build: the user can still open
            // the app once and connect; never crash the boot path.
        }
    }
}
