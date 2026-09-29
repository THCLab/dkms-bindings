package com.thclab.keri.keystore

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PromptSessionTest {

    private class Recorder {
        val successes = mutableListOf<String>()
        val errors = mutableListOf<String>()
        fun session() = PromptSession<String>({ successes += it }, { errors += it })
    }

    /**
     * The wedge this exists for: a prompt that never answers. The timeout
     * (or the activity going away) is what settles it, so the signer's
     * continuation resumes and the caller's KERI lock is released.
     */
    @Test
    fun `a prompt that never answers is settled by whoever gives up on it`() {
        val r = Recorder()
        val session = r.session()
        assertFalse(session.isSettled)

        session.fail("biometric prompt got no answer in 60 s")

        assertTrue(session.isSettled)
        assertEquals(listOf("biometric prompt got no answer in 60 s"), r.errors)
        assertTrue(r.successes.isEmpty())
    }

    /**
     * Several parties may try to settle one prompt — a late callback after the
     * timeout, the activity dying after success. The continuation behind it
     * must resume once: a second resume throws inside the main-thread handler.
     */
    @Test
    fun `only the first outcome is delivered`() {
        val r = Recorder()
        val session = r.session()

        session.succeed("signature")
        session.fail("activity destroyed while the biometric prompt was open")
        session.succeed("another signature")

        assertEquals(listOf("signature"), r.successes)
        assertTrue(r.errors.isEmpty())
    }

    @Test
    fun `a late callback after the timeout is ignored`() {
        val r = Recorder()
        val session = r.session()

        session.fail("biometric prompt got no answer in 60 s")
        session.succeed("too late")

        assertTrue(r.successes.isEmpty())
        assertEquals(1, r.errors.size)
    }

    /** The timeout and the lifecycle observer are torn down exactly once. */
    @Test
    fun `cleanups run once, on settling`() {
        val r = Recorder()
        val session = r.session()
        var cleaned = 0
        session.onSettle { cleaned++ }
        assertEquals(0, cleaned)

        session.succeed("signature")
        session.fail("late")

        assertEquals(1, cleaned)
    }

    @Test
    fun `a cleanup registered after settling runs at once`() {
        val session = Recorder().session()
        session.fail("gate refused")
        var cleaned = false

        session.onSettle { cleaned = true }

        assertTrue(cleaned)
    }

    /** Cleanups run before delivery, so the caller never sees a live timer. */
    @Test
    fun `cleanups run before the outcome is delivered`() {
        val order = mutableListOf<String>()
        val session = PromptSession<String>({ order += "success" }, { order += "error" })
        session.onSettle { order += "cleanup" }

        session.succeed("signature")

        assertEquals(listOf("cleanup", "success"), order)
    }
}
