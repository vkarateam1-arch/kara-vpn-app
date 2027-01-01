package app.kalan

import android.app.Application
import android.content.Context

/**
 * Installs the crash reporter as early as possible so crashes from the Quick Settings tile,
 * KalanVpnService watchdog threads and PoolWorker are captured even when the UI was never
 * opened in that process.
 *
 * attachBaseContext runs before any ContentProvider and before Application.onCreate, so
 * diagnostics markers ("1-attachBaseContext", "2-app-onCreate", ...) show on the loopback
 * sink exactly how far startup got before a failure.
 */
class KaraApp : Application() {
    override fun attachBaseContext(base: Context?) {
        super.attachBaseContext(base)
        try { CrashReporter.install(this) } catch (_: Throwable) {}
        CrashReporter.note(this, "1-attachBaseContext")
    }

    override fun onCreate() {
        super.onCreate()
        // Diagnostics must never be the thing that kills the process.
        try { CrashReporter.install(this) } catch (_: Throwable) {}
        CrashReporter.note(this, "2-app-onCreate")
    }
}
