package com.thclab.keri.keystore

import android.security.keystore.UserNotAuthenticatedException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity

/**
 * How long one biometric authentication unlocks every KERI key. KeyMint
 * enforces it: both backends create their keys (the P-256 keys, and the
 * vault key the Ed25519 seeds are wrapped under) time-bound to this window.
 */
internal const val AUTH_WINDOW_SECONDS = 300

/**
 * One prompt for a whole flow. A plain `BiometricPrompt` (no `CryptoObject`)
 * authorises every time-bound key for [AUTH_WINDOW_SECONDS], so a flow that
 * signs several events with several keys asks once, up front, and then signs
 * without interruption.
 */
internal object AuthWindow {

    fun authorize(
        activity: FragmentActivity,
        title: String,
        subtitle: String,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ) {
        val session = PromptSession<Unit>({ onSuccess() }, onError)
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        showPrompt(activity, info, cryptoObject = null, session = session) {
            session.succeed(Unit)
        }
    }

    /**
     * Run [op]; when a key says the window has closed, authorise once and
     * run it again. Any other failure is reported as is.
     */
    fun <T> withKeys(
        activity: FragmentActivity,
        title: String,
        subtitle: String,
        op: () -> T,
        onSuccess: (T) -> Unit,
        onError: (String) -> Unit,
    ) {
        try {
            onSuccess(op())
            return
        } catch (_: UserNotAuthenticatedException) {
            // Fall through to the prompt.
        } catch (e: Exception) {
            return onError(e.message ?: e.javaClass.simpleName)
        }
        authorize(activity, title, subtitle, onSuccess = {
            try {
                onSuccess(op())
            } catch (e: Exception) {
                onError(e.message ?: e.javaClass.simpleName)
            }
        }, onError = onError)
    }
}
