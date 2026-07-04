package com.thclab.keri.keystore

import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle

/**
 * Pre-flight check every `BiometricPrompt.authenticate()` call site must
 * consult.
 *
 * androidx.biometric silently drops an `authenticate()` issued after the
 * host activity has saved its instance state — it logs "Unable to start
 * authentication. Called after onSaveInstanceState()." and returns without
 * ever invoking `onAuthenticationSucceeded` or `onAuthenticationError`.
 * Callers here bridge the prompt callbacks into a suspended continuation
 * ([AndroidKeystoreKeyProvider.sign]) which Rust awaits under `block_on`,
 * so a dropped prompt does not fail a single sign — it wedges the signer
 * thread forever and, through the caller's serialization lock, every KERI
 * operation in the process after it.
 *
 * Requiring RESUMED (not merely STARTED, the technical minimum for a
 * fragment commit) also makes background signing paths fail fast with a
 * normal error instead of popping a prompt over an app the user is not
 * looking at; the caller retries the next time it needs a signature in
 * the foreground.
 */
internal object BiometricGate {

    /** Null when a prompt can be shown; otherwise the reason it cannot. */
    fun blockReason(activity: FragmentActivity): String? = blockReason(
        isDestroyed = activity.isDestroyed,
        isFinishing = activity.isFinishing,
        isStateSaved = activity.supportFragmentManager.isStateSaved,
        lifecycleState = activity.lifecycle.currentState,
    )

    fun blockReason(
        isDestroyed: Boolean,
        isFinishing: Boolean,
        isStateSaved: Boolean,
        lifecycleState: Lifecycle.State,
    ): String? = when {
        isDestroyed -> "activity destroyed; cannot show biometric prompt"
        isFinishing -> "activity finishing; cannot show biometric prompt"
        isStateSaved ->
            "activity state saved (app backgrounded); cannot show biometric prompt"
        !lifecycleState.isAtLeast(Lifecycle.State.RESUMED) ->
            "activity not resumed ($lifecycleState); cannot show biometric prompt"
        else -> null
    }
}
