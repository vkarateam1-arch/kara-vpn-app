package app.kalan

import android.content.Context
import android.net.Network
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * User-defined subscription URLs (plain or base64 share-link lists).
 *
 * Links are downloaded from the phone's physical network, cached locally (so the last good
 * list survives blocked/broken fetches) and merged into the app's server list. No credentials
 * are sent anywhere; only the subscription URL the user chose is contacted.
 *
 * The `subs_json` preference holds token-bearing URLs, so it is encrypted at rest with an
 * AndroidKeyStore AES-256-GCM key. Reads stay backwards compatible: a legacy plaintext value
 * is used as-is and transparently re-saved encrypted, so no user is ever locked out.
 */
object Subscriptions {
    data class Sub(val url: String, val links: List<String> = emptyList(), val updatedAt: Long = 0L)

    private const val SUBS_KEY_ALIAS = "kalan_subs_aes256_v1"
    private const val ENC_PREFIX = "enc1:"

    private fun prefs(ctx: Context) = ctx.getSharedPreferences("kalan", 0)

    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(SUBS_KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            SUBS_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    /** AES-GCM at rest for token-bearing subscription URLs; null when the keystore is unavailable. */
    private fun encrypt(plain: String): String? = try {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key())
        val iv = cipher.iv
        val body = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        ENC_PREFIX + Base64.encodeToString(iv + body, Base64.NO_WRAP)
    } catch (_: Exception) { null }

    /** Plaintext JSON, or null when the value carries the prefix but cannot be decrypted. */
    private fun decrypt(stored: String): String? {
        if (!stored.startsWith(ENC_PREFIX)) return null
        return try {
            val bytes = Base64.decode(stored.substring(ENC_PREFIX.length), Base64.DEFAULT)
            if (bytes.size <= 12) return null
            val iv = bytes.copyOfRange(0, 12)
            val payload = bytes.copyOfRange(12, bytes.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, iv))
            String(cipher.doFinal(payload), Charsets.UTF_8)
        } catch (_: Exception) { null }
    }

    fun load(ctx: Context): List<Sub> {
        val raw = (try { prefs(ctx).getString("subs_json", "[]") } catch (_: Exception) { null }) ?: "[]"
        val encrypted = raw.startsWith(ENC_PREFIX)
        // Legacy plaintext (or an unreadable encrypted blob) is handled without locking out:
        // plaintext parses as-is; a decrypt failure falls back to the empty list like before.
        val json = if (encrypted) (decrypt(raw) ?: return emptyList()) else raw
        return try {
            val a = JSONArray(json)
            val list = (0 until a.length()).mapNotNull { i ->
                val o = a.optJSONObject(i) ?: return@mapNotNull null
                val url = o.optString("url").trim()
                if (!url.startsWith("https://")) return@mapNotNull null
                val la = o.optJSONArray("links") ?: JSONArray()
                val links = (0 until la.length()).mapNotNull { la.optString(it).takeIf { l -> l.isNotBlank() } }
                Sub(url, links, o.optLong("t", 0L))
            }
            // One-time migration: a legacy plaintext value is used as-is, then re-saved encrypted.
            if (!encrypted) save(ctx, list)
            list
        } catch (_: Exception) { emptyList() }
    }

    private fun save(ctx: Context, list: List<Sub>) {
        val a = JSONArray()
        for (s in list) {
            val la = JSONArray()
            s.links.forEach { la.put(it) }
            a.put(JSONObject().put("url", s.url).put("links", la).put("t", s.updatedAt))
        }
        // When encryption is unavailable the value stays plaintext (previous behaviour);
        // load() accepts both forms, so this can never lock the user out.
        val stored = encrypt(a.toString()) ?: a.toString()
        prefs(ctx).edit().putString("subs_json", stored).apply()
    }

    /** Adds an https subscription URL. Returns an error message, or null on success. */
    fun add(ctx: Context, url: String): String? {
        val u = url.trim()
        if (!u.startsWith("https://")) return "آدرس اشتراک باید با https:// شروع شود"
        val list = load(ctx)
        if (list.any { it.url == u }) return "این اشتراک از قبل اضافه شده است"
        if (list.size >= 10) return "حداکثر ۱۰ اشتراک می‌توانید اضافه کنید"
        save(ctx, list + Sub(u))
        return null
    }

    fun remove(ctx: Context, url: String) {
        save(ctx, load(ctx).filterNot { it.url == url })
    }

    /** Downloads every subscription from the physical network; keeps the last good links on failure. */
    suspend fun refresh(ctx: Context, net: Network?): List<Server> = withContext(Dispatchers.IO) {
        val list = load(ctx)
        if (list.isEmpty()) return@withContext emptyList()
        val updated = list.map { sub ->
            val links = try {
                Pools.fetch(sub.url, net, connectTimeoutMs = 6000, readTimeoutMs = 10_000, maxLinks = 300)
            } catch (_: Exception) { emptyList() }
            if (links.isNotEmpty()) sub.copy(links = links, updatedAt = System.currentTimeMillis()) else sub
        }
        if (updated != list) save(ctx, updated)
        parse(updated)
    }

    fun servers(ctx: Context): List<Server> = parse(load(ctx))

    private fun parse(list: List<Sub>): List<Server> =
        list.flatMap { it.links }.mapNotNull { LinkParser.parse("SUB", it) }.distinctBy { serverEndpointKey(it) }
}
