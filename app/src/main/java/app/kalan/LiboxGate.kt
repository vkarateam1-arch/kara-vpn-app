package app.kalan

import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit

/**
 * Process-wide gate for libbox `CommandServer` lifetimes.
 *
 * libbox binds exactly ONE fixed unix socket (`files/command.sock`) per process and every
 * `CommandServer.close()` unlinks that path. Three places construct a CommandServer:
 *
 *  - [KalanVpnService.startEngine]      (the real tunnel)
 *  - [LocalSingBoxTester.testInternal]  (single pre-tunnel candidate test)
 *  - [LocalSingBoxTester.testBatchInternal] (batch pre-tunnel candidate test)
 *
 * If two of them overlap the consequences are severe:
 *
 *  - the first one's `close()` unlinks the socket the second one just bound, so its
 *    `CommandClient.connect()` fails with
 *    `dial unix .../command.sock: connect: no such file or directory`;
 *  - `startOrReloadService()` from a test core REPLACES the tunnel's own running config
 *    (a test config has no TUN inbound), which surfaces as every candidate failing the
 *    in-tunnel HTTPS check even though the very same servers pass outside the tunnel.
 *
 * Rule: hold the gate from just before `CommandServer(...)` until after `close()`.
 *
 * The tunnel core waits (up to [ENGINE_WAIT_MS]) for a test core that is still winding down
 * — those are bounded by their own probe budgets and also observe `Engine.status`, so the
 * wait is normally well under a second. Test cores wait only [TESTER_WAIT_MS] and then give
 * up with `vpn_active`, because by then the tunnel has already claimed the socket and a
 * local test must not run while a VPN is up anyway.
 */
object LibboxGate {
    /** Longest the tunnel core waits for a winding-down test core. */
    const val ENGINE_WAIT_MS = 25_000L
    /** Longest a test core waits for the tunnel core before reporting `vpn_active`. */
    const val TESTER_WAIT_MS = 5_000L

    private val sem = Semaphore(1)

    /** Acquires within [timeoutMs]; `false` means the other side still owns the gate. */
    fun tryAcquire(timeoutMs: Long): Boolean = try {
        sem.tryAcquire(timeoutMs, TimeUnit.MILLISECONDS)
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
        false
    }

    /** Must be called by the thread that acquired, after the server has been closed. */
    fun release() {
        try { sem.release() } catch (_: Throwable) {}
    }
}
