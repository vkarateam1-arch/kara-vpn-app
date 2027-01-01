package app.kalan

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Background entry point used by WorkManager while the app is closed or idle.
 * It delegates to the single operator-first scanning engine so foreground, pull-to-refresh
 * and background cycles share the same queue, scoring and progressive single-country (DE) 8-slot selection.
 */
object BackgroundTester {
    private val running = AtomicBoolean(false)

    suspend fun runOnce(ctx: Context, shouldStop: () -> Boolean = { false }): Int = withContext(Dispatchers.IO) {
        if (!running.compareAndSet(false, true)) return@withContext 0
        try {
            if (Engine.status.value != Status.Disconnected || Engine.wireGuardSession) {
                // While connected the tunnel core is in use: collect fresh candidates without
                // starting a second core; they will be real-tested right after disconnect.
                PassiveDiscovery.runOnce(ctx.applicationContext)
                return@withContext 0
            }
            OperatorSlotEngine.scanOnce(ctx.applicationContext, maxBatches = 2, stopWhenFull = false, shouldStop = shouldStop)
        } catch (_: Throwable) {
            0
        } finally {
            running.set(false)
        }
    }
}
