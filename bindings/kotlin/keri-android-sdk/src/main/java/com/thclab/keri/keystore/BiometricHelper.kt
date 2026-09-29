package com.thclab.keri.keystore

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import javax.crypto.Cipher

class BiometricHelper(private val activity: FragmentActivity) {

    fun authenticate(
        cipher: Cipher,
        title: String,
        subtitle: String,
        onSuccess: (Cipher) -> Unit,
        onError: (String) -> Unit
    ) {
        val session = PromptSession(onSuccess, onError)
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        showPrompt(activity, info, BiometricPrompt.CryptoObject(cipher), session) { result ->
            val unlocked = result.cryptoObject?.cipher
            if (unlocked == null) {
                session.fail("Biometric prompt returned no cipher")
            } else {
                session.succeed(unlocked)
            }
        }
    }
}
