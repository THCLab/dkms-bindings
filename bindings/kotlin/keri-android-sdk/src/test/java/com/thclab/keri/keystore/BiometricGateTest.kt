package com.thclab.keri.keystore

import androidx.lifecycle.Lifecycle
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class BiometricGateTest {

    private fun reason(
        isDestroyed: Boolean = false,
        isFinishing: Boolean = false,
        isStateSaved: Boolean = false,
        lifecycleState: Lifecycle.State = Lifecycle.State.RESUMED,
    ): String? = BiometricGate.blockReason(isDestroyed, isFinishing, isStateSaved, lifecycleState)

    @Test
    fun `resumed foreground activity may prompt`() {
        assertNull(reason())
    }

    @Test
    fun `destroyed activity is refused`() {
        assertNotNull(reason(isDestroyed = true))
    }

    @Test
    fun `finishing activity is refused`() {
        assertNotNull(reason(isFinishing = true))
    }

    @Test
    fun `state-saved activity is refused`() {
        // The exact condition androidx.biometric silently drops
        // authenticate() on ("Called after onSaveInstanceState()").
        assertNotNull(reason(isStateSaved = true))
    }

    @Test
    fun `backgrounded activity is refused even before state save`() {
        for (state in listOf(
            Lifecycle.State.INITIALIZED,
            Lifecycle.State.CREATED,
            Lifecycle.State.STARTED,
        )) {
            assertNotNull("expected refusal in $state", reason(lifecycleState = state))
        }
    }

    @Test
    fun `every refusal names the biometric prompt for log greppability`() {
        val reasons = listOf(
            reason(isDestroyed = true),
            reason(isFinishing = true),
            reason(isStateSaved = true),
            reason(lifecycleState = Lifecycle.State.STARTED),
        )
        for (r in reasons) {
            assertEquals(true, r!!.contains("biometric prompt"))
        }
    }
}
