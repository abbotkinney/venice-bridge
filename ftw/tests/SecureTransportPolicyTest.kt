package com.ftw.connectivity.android

import com.ftw.connectivity.core.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import okhttp3.*
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Protocol/route-gate tests only: these do not claim real Android TLS or socket binding. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], manifest = Config.NONE)
@org.robolectric.annotation.GraphicsMode(org.robolectric.annotation.GraphicsMode.Mode.LEGACY)
class SecureTransportPolicyTest {
    private val endpoint = "https://unit.example.invalid/ciphertext".toHttpUrl()
    private fun endpoints() = SecureTransportEndpoints(mapOf("primary" to endpoint), "https://unit.example.invalid/events".toHttpUrl(), "https://unit.example.invalid/health".toHttpUrl())
    private fun transport(onToken: () -> Unit = {}) = SecureTransport(endpoints(), NetworkProvider { null }, TransportTokenProvider { _, _, _ -> onToken(); null })
    private fun response(bytes: ByteArray, media: String = "application/json") = Response.Builder().request(Request.Builder().url(endpoint).build()).protocol(Protocol.HTTP_1_1).code(200).message("OK").body(bytes.toResponseBody(media.toMediaType())).build()
    private fun parse(t: SecureTransport, json: String) = response(json.toByteArray()).use { t.readAck(it) }
    @Test fun validDurableAckBindsIdOffsetAndCompletion() = transport().use { t ->
        val ack = parse(t, "{\"id\":\"packet\",\"offset\":4,\"complete\":true,\"durable\":true}")!!
        assertTrue(t.validAck(ack, "packet", 4)); assertFalse(t.validAck(ack, "other", 4)); assertFalse(t.validAck(ack, "packet", 5))
        assertFalse(t.validAck(ack.copy(durable = false), "packet", 4)); assertFalse(t.validAck(ack.copy(offset = 5), "packet", 4))
    }
    @Test fun noMissingDuplicateExtraOrTrailingFields() = transport().use { t ->
        val invalid = listOf(
            "{\"id\":\"p\",\"offset\":1,\"complete\":false}",
            "{\"id\":\"p\",\"id\":\"p\",\"offset\":1,\"complete\":false,\"durable\":true}",
            "{\"id\":\"p\",\"offset\":1,\"complete\":false,\"durable\":true,\"extra\":1}",
            "{\"id\":\"p\",\"offset\":1,\"complete\":false,\"durable\":true} {}"
        ); invalid.forEach { assertNull(parse(t, it)) }
    }
    @Test fun offsetMustBeStrictNonnegativeInteger() = transport().use { t ->
        listOf("\"1\"", "1.5", "1e3", "-1", "9223372036854775808", "null").forEach { value -> assertNull(parse(t, "{\"id\":\"p\",\"offset\":$value,\"complete\":false,\"durable\":true}")) }
    }
    @Test fun fieldTypesMustBeExact() = transport().use { t ->
        assertNull(parse(t, "{\"id\":1,\"offset\":1,\"complete\":false,\"durable\":true}"))
        assertNull(parse(t, "{\"id\":\"p\",\"offset\":1,\"complete\":\"false\",\"durable\":true}"))
        assertNull(parse(t, "{\"id\":\"p\",\"offset\":1,\"complete\":false,\"durable\":1}"))
    }
    @Test fun invalidUtf8AndOversizeBodiesRejected() = transport().use { t ->
        response(byteArrayOf(0xC3.toByte(), 0x28)).use { assertNull(t.readAck(it)) }
        response(ByteArray(4097) { 32 }).use { assertNull(t.readAck(it)) }
    }
    @Test fun contentTypeAndCharsetMustMatch() = transport().use { t ->
        val bytes = "{\"id\":\"p\",\"offset\":1,\"complete\":false,\"durable\":true}".toByteArray()
        response(bytes, "text/html").use { assertNull(t.readAck(it)) }
        response(bytes, "application/json; charset=iso-8859-1").use { assertNull(t.readAck(it)) }
    }
    @Test fun unknownRouteNeverFetchesCredentialsOrOpensEvents() = runBlocking {
        var tokenCalls = 0
        transport { tokenCalls++ }.use { t ->
            withContext(Dispatchers.IO) {
                val packet = QueuedPacket("id", PacketKind.EMERGENCY, "event", "primary", 1, Long.MAX_VALUE, byteArrayOf(1))
                assertTrue(t.send(packet, 65536) is SendResult.Retry); assertNull(t.openEvents())
            }
            assertEquals(0, tokenCalls)
        }
    }
    @Test(expected = IllegalArgumentException::class) fun cleartextEndpointRejected() { SecureTransportEndpoints(mapOf("primary" to "http://unit.example.invalid/upload".toHttpUrl()), endpoint, endpoint) }
    @Test(expected = IllegalArgumentException::class) fun queryCredentialsRejected() { SecureTransportEndpoints(mapOf("primary" to endpoint), "https://unit.example.invalid/events?token=secret".toHttpUrl(), endpoint) }
}
