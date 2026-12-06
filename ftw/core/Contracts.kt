package com.ftw.connectivity.core

/** Lower ordinal is higher priority; never reorder the wire names. */
enum class PacketKind { EMERGENCY, DOORBELL, HEALTH, WEBRTC_SIGNALING, THUMBNAIL, VIDEO }

data class ConnectivitySnapshot(
    val authorized: Boolean = false,
    val internetValidated: Boolean = false,
    val endpointReachable: Boolean = false,
    val captivePortal: Boolean = false,
    val metered: Boolean = true,
    val reliable: Boolean = false,
    val networkId: String? = null
)

/** Payload must be recipient-encrypted and authenticated BEFORE enqueueing. */
data class QueuedPacket(
    val id: String,
    val kind: PacketKind,
    val eventId: String,
    val destination: String,
    val createdAtMillis: Long,
    val expiresAtMillis: Long,
    val encryptedPayload: ByteArray,
    val thumbnailDependencyId: String? = null,
    val offset: Long = 0,
    val attempts: Int = 0,
    val nextAttemptAtMillis: Long = 0
)

/** Offsets refer to ciphertext bytes, not plaintext. Server ACK must be durable and idempotent. */
sealed class SendResult {
    data class Accepted(val nextOffset: Long, val complete: Boolean) : SendResult()
    data class Retry(val retryAfterMillis: Long? = null) : SendResult()
    data class Rejected(val reason: String) : SendResult()
}

interface PacketTransport {
    /** Sends at most maxChunkBytes. Must not follow redirects or change destination. */
    fun send(packet: QueuedPacket, maxChunkBytes: Int): SendResult
}

fun interface MillisClock { fun now(): Long }

interface PacketStore {
    fun all(): List<QueuedPacket>
    fun put(packet: QueuedPacket)
    fun remove(id: String)
    /** Tombstones preserve deduplication/dependencies after deleting payloads. */
    fun wasDelivered(id: String): Boolean
    fun markDelivered(id: String, expiresAtMillis: Long)
}
