package com.thclab.keri.keystore

import android.content.Context
import android.os.Handler
import android.os.Looper
import androidx.fragment.app.FragmentActivity
import java.util.concurrent.ConcurrentHashMap

/**
 * Software Ed25519 keys whose seeds are encrypted under an AndroidKeyStore
 * AES-GCM master key ([KeyVault]), unlocked for [AUTH_WINDOW_SECONDS] by one
 * biometric authentication. A short-lived in-memory cache holds decrypted
 * seeds so a burst of sign calls does not decrypt each time.
 */
class BouncyCastleEd25519Backend(
    context: Context,
    // Bumped from 10s to 5 min so interactive flows (message compose
    // → send) reuse the unlocked seed instead of re-prompting while
    // the user is still in the same task. The cache is per-process,
    // so backgrounding the app still drops it.
    private val ttlMillis: Long = 300_000,
) : KeystoreBackend {

    override val algorithm: String = "Ed25519"

    private val ed25519: Ed25519Backend = Ed25519Backend()
    private val vault: KeyVault = KeyVault(context.applicationContext)
    private val cache = SeedCache(ttlMillis)

    override fun createKey(
        activity: FragmentActivity,
        label: String,
        onSuccess: (ByteArray) -> Unit,
        onError: (String) -> Unit,
    ) {
        if (vault.hasKey(label)) { onError("Key '$label' already exists"); return }
        val material = ed25519.generateKeyPair()
        AuthWindow.withKeys(
            activity,
            title = "Create KERI key (Ed25519)",
            subtitle = "Authenticate to store '$label' securely",
            op = {
                vault.store(label, material.publicKey, material.seed, vault.newEncryptCipher())
                cache.put(label, material.seed.copyOf())
                material.publicKey
            },
            onSuccess = { pub -> zeroize(material.seed); onSuccess(pub) },
            onError = { msg -> zeroize(material.seed); onError(msg) },
        )
    }

    override fun getPublicKey(label: String): ByteArray = vault.getPublicKey(label)

    override fun sign(
        activity: FragmentActivity,
        label: String,
        message: ByteArray,
        onSuccess: (ByteArray) -> Unit,
        onError: (String) -> Unit,
    ) {
        cache.get(label)?.let { cached ->
            try { onSuccess(ed25519.sign(cached, message)) }
            catch (e: Exception) { onError(e.message ?: "Signing failed (cached)") }
            return
        }
        if (!vault.hasKey(label)) { onError("No key for label '$label'"); return }
        AuthWindow.withKeys(
            activity,
            title = "Sign with KERI key (Ed25519)",
            subtitle = "Authenticate to sign with '$label'",
            op = {
                val seed = vault.decryptSeed(label, vault.newDecryptCipher(vault.readIv(label)))
                try {
                    cache.put(label, seed.copyOf())
                    ed25519.sign(seed, message)
                } finally {
                    zeroize(seed)
                }
            },
            onSuccess = onSuccess,
            onError = onError,
        )
    }

    override fun deleteKey(label: String) {
        cache.invalidate(label)
        vault.delete(label)
    }

    override fun listLabels(): List<String> = vault.listLabels()

    private fun zeroize(bytes: ByteArray) { for (i in bytes.indices) bytes[i] = 0 }
}

/** Per-label seed cache that zeroes its entries after [ttlMillis]. */
private class SeedCache(private val ttlMillis: Long) {
    private val entries = ConcurrentHashMap<String, ByteArray>()
    private val handler = Handler(Looper.getMainLooper())

    fun get(label: String): ByteArray? = entries[label]

    fun put(label: String, seed: ByteArray) {
        entries.put(label, seed)?.let { prev ->
            for (i in prev.indices) prev[i] = 0
        }
        handler.postDelayed({ invalidate(label) }, ttlMillis)
    }

    fun invalidate(label: String) {
        entries.remove(label)?.let { seed ->
            for (i in seed.indices) seed[i] = 0
        }
    }
}
