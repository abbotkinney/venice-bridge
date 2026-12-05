package com.ftw.connectivity.android

import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], manifest = Config.NONE)
@org.robolectric.annotation.GraphicsMode(org.robolectric.annotation.GraphicsMode.Mode.LEGACY)
class AwareAvailabilityTest {
    private fun controller(states: MutableList<AwareController.State>) = AwareController(
        RuntimeEnvironment.getApplication(),
        object : AwareController.CredentialSource { override suspend fun loadAllowlistedCredentials() = emptyList<AwareController.Credential>() },
        object : AwareController.SecurityPolicy {
            override suspend fun authorizePeer(peerId: String, role: AwareController.Role) = false
            override suspend fun validateEncryptedSignature(peerId: String, encryptedEnvelope: ByteArray) = false
            override suspend fun authorizeReceive(peerId: String, encryptedEnvelope: ByteArray) = false
            override suspend fun authorizeSend(peerId: String, encryptedEnvelope: ByteArray) = false
        },
        object : AwareController.EncryptedEventReceiver { override suspend fun receiveEncryptedEvent(peerId: String, encryptedEnvelope: ByteArray) { fail("A blocked module must never receive an event") } },
        object : AwareController.Observer { override fun onState(state: AwareController.State, peerId: String?) { states.add(state) } }
    )
    @Test fun disabledByDefaultAndStopHasNoPeerTraffic() = runBlocking {
        val states = mutableListOf<AwareController.State>(); val c = controller(states)
        try { c.update(); assertEquals(AwareController.State.DISABLED, states.last()); assertFalse(c.sendEncrypted("untrusted", byteArrayOf(1))) } finally { c.shutdown() }
    }
    @Test fun discoveryOptOutOverridesPeerSharingOptIn() = runBlocking {
        val states = mutableListOf<AwareController.State>(); val c = controller(states)
        try { c.update(AwareController.Settings(optedIn = true, discoveryAllowed = false)); assertEquals(AwareController.State.DISABLED, states.last()) } finally { c.shutdown() }
    }
    @Test fun unavailableHardwareFailsClosed() = runBlocking {
        val states = mutableListOf<AwareController.State>(); val c = controller(states)
        try {
            val readiness = c.readiness()
            c.update(AwareController.Settings(optedIn = true))
            // Robolectric may advertise the feature while its service is unavailable. In either
            // case, no allowlisted credential or authenticated peer exists, so data must fail closed.
            assertTrue(!readiness.ready || states.last() == AwareController.State.BLOCKED)
            assertFalse(c.sendEncrypted("unknown", byteArrayOf(1)))
        } finally { c.shutdown() }
    }
}
