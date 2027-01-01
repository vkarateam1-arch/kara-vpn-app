package app.kalan

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.os.Build
import android.os.StrictMode
import android.util.Log
import androidx.core.app.NotificationCompat
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Local-only crash capture. Uncaught exceptions keep their stack trace on-device
 * under files/crash_logs and are surfaced so they can be read back without adb:
 *
 *  1. a high-priority notification containing the trace (readable via the
 *     notification listener), and
 *  2. a loopback POST to 127.0.0.1:8765/crash, the development diagnostics
 *     endpoint that runs on this phone while the app is being tested.
 *
 * Nothing is ever sent off the device: the sink is loopback only. The previous
 * default handler still runs after saving, so the platform crash behaviour
 * (dialog / process death) is unchanged.
 */
object CrashReporter {
    private const val TAG = "KaraCrash"
    private const val CHANNEL_ID = "kalan_crash"
    private const val NOTE_ID = 90210
    /** Loopback diagnostics sink — never a remote host. */
    private const val SINK_HOST = "127.0.0.1"
    private const val SINK_PORT = 8765
    @Volatile private var installed = false

    fun install(ctx: Context) {
        if (installed) return
        installed = true
        val appCtx = try { ctx.applicationContext ?: ctx } catch (_: Throwable) { ctx }
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            report(appCtx, "uncaught:" + thread.name, throwable)
            if (previous != null) {
                previous.uncaughtException(thread, throwable)
            } else {
                kotlin.system.exitProcess(1)
            }
        }
    }

    /** Persists + surfaces a throwable from anywhere. Never throws itself. */
    fun report(ctx: Context?, where: String, t: Throwable) {
        val text = buildString {
            append('[').append(where).append("]\n")
            append(t.javaClass.name).append(": ").append(t.message ?: "").append('\n')
            append(t.stackTraceToString())
        }
        try { Log.e(TAG, text) } catch (_: Throwable) {}

        val app = try { ctx?.applicationContext } catch (_: Throwable) { null }

        // 1) on-device file
        try {
            if (app != null) {
                val dir = File(app.filesDir, "crash_logs").apply { mkdirs() }
                val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
                File(dir, "crash-$stamp.txt").writeText(text)
            }
        } catch (_: Throwable) {}

        // 2) notification, so the trace can be read back without adb
        try { notify(app, text) } catch (_: Throwable) {}

        // 3) synchronous loopback POST on the crashing thread — a background
        //    thread would be killed together with the process before it could
        //    finish. Raw socket + LAX StrictMode: this runs while the app is
        //    already dying, so it must not be blocked by policy.
        try { postLoopback(text) } catch (_: Throwable) {}
    }

    private fun postLoopback(text: String) = postPath("crash", text)

    private fun postPath(path: String, text: String) {
        val old = StrictMode.getThreadPolicy()
        StrictMode.setThreadPolicy(StrictMode.ThreadPolicy.LAX)
        try {
            Socket().use { s ->
                s.connect(InetSocketAddress(SINK_HOST, SINK_PORT), 800)
                s.soTimeout = 800
                val body = text.toByteArray(Charsets.UTF_8)
                val head = (
                    "POST /$path HTTP/1.1\r\n" +
                    "Host: $SINK_HOST:$SINK_PORT\r\n" +
                    "Content-Type: text/plain; charset=utf-8\r\n" +
                    "Content-Length: ${body.size}\r\n" +
                    "Connection: close\r\n\r\n"
                    ).toByteArray(Charsets.US_ASCII)
                s.getOutputStream().use { out -> out.write(head); out.write(body); out.flush() }
                try { s.getInputStream().use { it.read() } } catch (_: Throwable) {}
            }
        } finally {
            StrictMode.setThreadPolicy(old)
        }
    }

    // ---------------------------------------------------------------------
    // Async diagnostics log shipping (dev builds): core log lines and engine
    // state dumps are POSTed to 127.0.0.1:8765/log from a single daemon
    // worker so the libbox threads never block on the network. Bounded queue:
    // if the sink is down we drop lines instead of growing memory.
    // ---------------------------------------------------------------------
    private val logQueue = java.util.concurrent.LinkedBlockingQueue<String>(400)
    @Volatile private var logWorkerStarted = false

    /** Fire-and-forget loopback log line. Never throws, never blocks the caller. */
    fun log(text: String) {
        if (text.isEmpty()) return
        try {
            if (!logWorkerStarted) {
                synchronized(this) {
                    if (!logWorkerStarted) {
                        logWorkerStarted = true
                        val t = Thread({
                            while (true) {
                                try {
                                    val first = logQueue.take()
                                    val sb = StringBuilder(first)
                                    while (true) {
                                        val more = logQueue.poll() ?: break
                                        sb.append(more)
                                    }
                                    postPath("log", sb.toString())
                                } catch (_: Throwable) {
                                    try { Thread.sleep(500) } catch (_: InterruptedException) { break }
                                }
                            }
                        }, "kara-diag-log")
                        t.isDaemon = true
                        t.start()
                    }
                }
            }
            if (!logQueue.offer(text)) {
                // queue full: keep the newest by dropping one old entry
                logQueue.poll()
                logQueue.offer(text)
            }
        } catch (_: Throwable) {}
    }

    /** Diagnostics marker: log + loopback POST + notification; never throws. */
    fun note(ctx: Context?, msg: String) {
        try { Log.e(TAG, "NOTE $msg") } catch (_: Throwable) {}
        try { postLoopback("NOTE $msg") } catch (_: Throwable) {}
        try { notify(ctx, "NOTE $msg", "KARA VPN — diagnostics") } catch (_: Throwable) {}
    }

    private fun notify(ctx: Context?, text: String, title: String = "KARA VPN — خطا ثبت شد") {
        if (ctx == null) return
        val nm = ctx.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "گزارش خطای برنامه", NotificationManager.IMPORTANCE_HIGH)
            )
        }
        val n = NotificationCompat.Builder(ctx, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(title)
            .setContentText(text.lineSequence().take(3).joinToString(" · "))
            .setStyle(NotificationCompat.BigTextStyle().bigText(text.take(4_000)))
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setAutoCancel(true)
            .build()
        nm.notify(NOTE_ID, n)
    }

    /** Number of locally stored crash reports (diagnostics only; nothing leaves the device). */
    fun count(ctx: Context): Int = try {
        File(ctx.applicationContext.filesDir, "crash_logs").listFiles()?.size ?: 0
    } catch (_: Exception) { 0 }
}
