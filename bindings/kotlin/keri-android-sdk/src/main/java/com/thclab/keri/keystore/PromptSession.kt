package com.thclab.keri.keystore

import android.os.Handler
import android.os.Looper
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import java.util.concurrent.atomic.AtomicBoolean

/**
 * One biometric prompt's outcome, delivered exactly once.
 *
 * A signer waiting on a prompt waits on a suspended continuation that Rust
 * awaits under `block_on`, while the caller holds its process-wide KERI lock.
 * [BiometricGate] stops androidx from dropping a prompt it was never able to
 * show, but a prompt that *was* shown can still end without a callback: the
 * host activity is recreated or destroyed underneath it and androidx delivers
 * the result to nobody. That wedged the phone for good — every KERI call
 * parked behind the lock, LAN handshakes were accepted and never answered,
 * and the home screen spun forever.
 *
 * So every prompt settles through one of these, and something always settles
 * it: the prompt's own callbacks, the host activity being destroyed, or a
 * timeout. Whichever comes first wins; the rest are ignored.
 */
internal class PromptSession<T>(
    private val onSuccess: (T) -> Unit,
    private val onError: (String) -> Unit,
) {
    private val settled = AtomicBoolean(false)
    private val cleanups = mutableListOf<() -> Unit>()

    val isSettled: Boolean get() = settled.get()

    /** Run [cleanup] once, when the session settles (immediately if it has). */
    fun onSettle(cleanup: () -> Unit) {
        if (isSettled) {
            runCatching(cleanup)
            return
        }
        synchronized(cleanups) { cleanups += cleanup }
    }

    fun succeed(value: T) = settle { onSuccess(value) }

    fun fail(reason: String) = settle { onError(reason) }

    private inline fun settle(deliver: () -> Unit) {
        if (!settled.compareAndSet(false, true)) return
        val pending = synchronized(cleanups) { cleanups.toList().also { cleanups.clear() } }
        pending.forEach { runCatching(it) }
        deliver()
    }
}

/**
 * Show [info] on [activity] and settle [session] whatever happens to it.
 *
 * [onAuthenticated] turns a successful authentication into the session's
 * result (it must call [PromptSession.succeed] or [PromptSession.fail]).
 * Must be called on the main thread, as `BiometricPrompt` requires.
 */
internal fun <T> showPrompt(
    activity: FragmentActivity,
    info: BiometricPrompt.PromptInfo,
    cryptoObject: BiometricPrompt.CryptoObject?,
    session: PromptSession<T>,
    timeoutMs: Long = PROMPT_TIMEOUT_MS,
    onAuthenticated: (BiometricPrompt.AuthenticationResult) -> Unit,
) {
    // androidx.biometric drops authenticate() without any callback when the
    // activity can no longer host the prompt; fail fast instead.
    BiometricGate.blockReason(activity)?.let { return session.fail(it) }

    val callback = object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
            try {
                onAuthenticated(result)
            } catch (e: Exception) {
                session.fail(e.message ?: "Signing failed after authentication")
            }
        }

        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
            session.fail("Biometric error $errorCode: $errString")
        }

        override fun onAuthenticationFailed() {
            // One rejected attempt; the prompt stays open for another.
        }
    }
    val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback)
    val main = Handler(Looper.getMainLooper())

    val timeout = Runnable {
        prompt.cancelAuthentication()
        session.fail("biometric prompt got no answer in ${timeoutMs / 1000} s")
    }
    // A prompt whose activity goes away reports to nobody; its result would
    // land on a callback no one holds any more.
    val lifecycle = LifecycleEventObserver { _, event ->
        if (event == Lifecycle.Event.ON_DESTROY) {
            prompt.cancelAuthentication()
            session.fail("activity destroyed while the biometric prompt was open")
        }
    }
    session.onSettle {
        main.removeCallbacks(timeout)
        main.post { activity.lifecycle.removeObserver(lifecycle) }
    }
    activity.lifecycle.addObserver(lifecycle)
    main.postDelayed(timeout, timeoutMs)

    if (cryptoObject != null) {
        prompt.authenticate(info, cryptoObject)
    } else {
        prompt.authenticate(info)
    }
}

/**
 * How long a prompt may stay unanswered. Long enough to find the sensor, short
 * enough that a lost prompt does not keep every other KERI call waiting.
 */
internal const val PROMPT_TIMEOUT_MS = 60_000L
