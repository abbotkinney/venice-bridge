package com.ftw.connectivity.android

import android.content.Context
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.File
import java.util.zip.GZIPInputStream
import javax.crypto.spec.SecretKeySpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], manifest = Config.NONE)
@org.robolectric.annotation.GraphicsMode(org.robolectric.annotation.GraphicsMode.Mode.LEGACY)
class PolicyAndBatchingTest {
    private lateinit var context: Context
    private val key = SecretKeySpec(ByteArray(32) { (it + 1).toByte() }, "AES")
    @Before fun reset() { context = RuntimeEnvironment.getApplication(); context.noBackupFilesDir.listFiles()?.forEach { it.delete() } }
    private fun store() = NetworkAuthorizationStore(context, key)
    @Test fun unknownNetworksNeverGainApproval() { val s = store(); assertFalse(s.isAuthorized("Cafe", "aa:bb:cc:dd:ee:ff", setOf(WifiSecurity.OPEN))); assertFalse(s.discoveryEnabled) }
    @Test fun securityAndOptionalBssidMustMatch() {
        val s = store(); s.authorize(AuthorizedWifi("Home", WifiSecurity.WPA2, "aa:bb:cc:dd:ee:ff", "not-a-real-password"))
        assertTrue(s.isAuthorized("Home", "AA:BB:CC:DD:EE:FF", setOf(WifiSecurity.WPA2)))
        assertFalse(s.isAuthorized("Home", "aa:bb:cc:dd:ee:00", setOf(WifiSecurity.WPA2)))
        assertFalse(s.isAuthorized("Home", "aa:bb:cc:dd:ee:ff", setOf(WifiSecurity.OPEN)))
        assertFalse(s.isAuthorized(null, null, emptySet()))
    }
    @Test fun encryptedAuthorizationSurvivesRestartWithoutPlaintextCredentials() {
        val s = store(); s.authorize(AuthorizedWifi("PrivateSSID", WifiSecurity.WPA2, passphrase = "privatePassword123")); s.setDiscovery(true)
        val raw = File(context.noBackupFilesDir, "ftw-authorized-wifi.v1").readBytes().toString(Charsets.ISO_8859_1)
        assertFalse(raw.contains("PrivateSSID")); assertFalse(raw.contains("privatePassword123"))
        val recovered = store(); assertTrue(recovered.discoveryEnabled); assertTrue(recovered.isAuthorized("PrivateSSID", null, setOf(WifiSecurity.WPA2)))
    }
    @Test fun revokePersistsAndDiscoveryOptOutKeepsPriorAuthorization() {
        val s = store(); val p = AuthorizedWifi("Approved", WifiSecurity.OPEN); s.authorize(p); s.setDiscovery(true); s.setDiscovery(false)
        assertTrue(s.isAuthorized("Approved", null, setOf(WifiSecurity.OPEN))); assertFalse(store().discoveryEnabled)
        s.revoke(p); assertFalse(store().isAuthorized("Approved", null, setOf(WifiSecurity.OPEN)))
    }
    @Test fun credentialsAreRedactedFromStringRepresentation() { assertFalse(AuthorizedWifi("SecretSSID", WifiSecurity.WPA2, passphrase = "password123").toString().contains("password123")) }
    @Test(expected = IllegalArgumentException::class) fun invalidWpaPasswordRejected() { AuthorizedWifi("Home", WifiSecurity.WPA2, passphrase = "bad") }
    @Test fun transitionNetworksReportBothSecurityModes() { assertEquals(setOf(WifiSecurity.WPA2, WifiSecurity.WPA3), WifiPermissions.security("[RSN-PSK+SAE-CCMP][ESS]")) }
    @Test fun legacyOrUnknownSecurityIsNotMisclassifiedOpen() { assertEquals(setOf(WifiSecurity.UNKNOWN), WifiPermissions.security("[WEP][ESS]")); assertEquals(setOf(WifiSecurity.UNKNOWN), WifiPermissions.security("[RSN-UNKNOWN][ESS]")); assertEquals(setOf(WifiSecurity.OPEN), WifiPermissions.security("[ESS]")) }
    @Test fun telemetryBatchesAndCompressesBeforeEncryptionCallback() {
        val emitted = mutableListOf<ByteArray>(); val batcher = MetadataBatcher(enqueueEncryptedBatch = { emitted.add(it); true })
        batcher.add(JSONObject().put("health", "ok")); batcher.add(JSONObject().put("battery", 80)); assertTrue(batcher.flush())
        assertEquals(1, emitted.size)
        val json = GZIPInputStream(ByteArrayInputStream(emitted.single())).readBytes().toString(Charsets.UTF_8)
        assertEquals(2, org.json.JSONArray(json).length())
    }
    @Test fun failedQueueAppliesBackpressureAndRetainsBatch() {
        var accept = false; var calls = 0
        val batcher = MetadataBatcher(maxSamples = 1, enqueueEncryptedBatch = { calls++; accept })
        assertTrue(batcher.add(JSONObject().put("sample", 1))); assertFalse(batcher.add(JSONObject().put("sample", 2)))
        accept = true; assertTrue(batcher.flush()); assertEquals(2, calls)
    }
    @Test fun ageBasedFlushIsBounded() {
        var now = 0L; var emitted = 0
        val b = MetadataBatcher(maxAgeMillis = 100, clock = { now }, enqueueEncryptedBatch = { emitted++; true })
        b.add(JSONObject().put("sample", 1)); now = 99; assertTrue(b.flushIfDue()); assertEquals(0, emitted)
        now = 100; assertTrue(b.flushIfDue()); assertEquals(1, emitted)
    }
    @Test(expected = Exception::class) fun corruptedRegistryNeverSilentlyAuthorizes() {
        store().authorize(AuthorizedWifi("Approved", WifiSecurity.OPEN))
        val file = File(context.noBackupFilesDir, "ftw-authorized-wifi.v1"); val bytes = file.readBytes(); bytes[bytes.lastIndex] = (bytes.last().toInt() xor 1).toByte(); file.writeBytes(bytes); store()
    }
}
