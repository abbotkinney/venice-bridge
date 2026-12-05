package com.ftw.connectivity.core

import java.security.SecureRandom

fun interface RetryJitter { fun nextLong(upperExclusive: Long): Long }

data class SchedulerPolicy(
    val maxQueuedPackets: Int = 256,
    val maxQueuedBytes: Long = 16L * 1024 * 1024,
    val chunkBytes: Int = 64 * 1024,
    val maxConsecutiveFailures: Int = 8,
    val baseRetryMillis: Long = 1_000,
    val maxRetryMillis: Long = 5 * 60_000
) {
    init {
        require(maxQueuedPackets > 0 && maxQueuedBytes > 0 && chunkBytes in 1..1024 * 1024)
        require(maxConsecutiveFailures in 1..30 && baseRetryMillis > 0 && maxRetryMillis >= baseRetryMillis)
        require(maxRetryMillis <= 24 * 60 * 60_000L)
    }
}

/**
 * tick makes at most ONE synchronous transport call, giving the host a preemption point after every
 * chunk. Call tick again with a fresh snapshot; adapters must bound their own network-call timeout.
 * true means one transport call was attempted, not necessarily delivery. No background networking.
 */
class PriorityScheduler(
    private val store: PacketStore,
    private val transport: PacketTransport,
    private val clock: MillisClock = MillisClock { System.currentTimeMillis() },
    private val policy: SchedulerPolicy = SchedulerPolicy(),
    private val jitter: RetryJitter = secureJitter()
) {
    /** Reject new work on capacity/dedup/validation; never evict another packet, including emergency. */
    @Synchronized fun enqueue(packet: QueuedPacket): Boolean {
        try { checkedPacket(packet) } catch (_: IllegalArgumentException) { return false }
        if (packet.offset != 0L || packet.attempts != 0 || packet.nextAttemptAtMillis != 0L) return false
        cleanup()
        val queued = store.all()
        if (packet.expiresAtMillis <= clock.now() || store.wasDelivered(packet.id) || queued.any { it.id == packet.id }) return false
        if (queued.size >= policy.maxQueuedPackets || queued.sumOf { it.encryptedPayload.size.toLong() } + packet.encryptedPayload.size > policy.maxQueuedBytes) return false
        if (queued.any { it.thumbnailDependencyId == packet.id &&
                (packet.kind != PacketKind.THUMBNAIL || it.eventId != packet.eventId || it.destination != packet.destination) }) return false
        if (packet.kind == PacketKind.VIDEO) {
            queued.firstOrNull { it.id == packet.thumbnailDependencyId }?.let {
                if (it.kind != PacketKind.THUMBNAIL || it.eventId != packet.eventId || it.destination != packet.destination) return false
            }
        }
        return try { store.put(packet.detached()); true } catch (_: StoreCapacityException) { false }
    }

    @Synchronized fun tick(snapshot: ConnectivitySnapshot): Boolean {
        cleanup()
        if (!snapshot.authorized || !snapshot.internetValidated || !snapshot.endpointReachable || snapshot.captivePortal) return false
        val now = clock.now()
        val packet = store.all().asSequence()
            .filter { it.expiresAtMillis > now && it.nextAttemptAtMillis <= now }
            .filter { it.kind != PacketKind.VIDEO || (!snapshot.metered && snapshot.reliable && it.thumbnailDependencyId?.let(store::wasDelivered) == true) }
            .sortedWith(compareBy<QueuedPacket> { it.kind.ordinal }.thenBy { it.createdAtMillis }.thenBy { it.id })
            .firstOrNull() ?: return false
        val expectedEnd = minOf(packet.encryptedPayload.size.toLong(), packet.offset + policy.chunkBytes)
        val result = try { transport.send(packet.detached(), policy.chunkBytes) }
            catch (_: Exception) { SendResult.Retry() }
        // Expiry may have elapsed during a blocked network call. An expired ACK cannot deliver work.
        if (clock.now() >= packet.expiresAtMillis) { store.remove(packet.id); return true }
        when (result) {
            is SendResult.Accepted -> {
                // Authenticated transport may reconcile a server restart by durably rewinding.
                // A stationary non-final ACK is no progress and therefore uses bounded retry delay.
                val valid = result.nextOffset >= 0 && result.nextOffset != packet.offset && result.nextOffset <= expectedEnd &&
                    (result.complete == (result.nextOffset == packet.encryptedPayload.size.toLong()))
                if (!valid) retry(packet, null)
                else if (result.complete) {
                    // Keep thumbnail tombstone for every already-queued dependent video's lifetime.
                    val retention = store.all().filter { it.thumbnailDependencyId == packet.id }
                        .fold(packet.expiresAtMillis) { expiry, p -> maxOf(expiry, p.expiresAtMillis) }
                    store.markDelivered(packet.id, retention)
                } else store.put(packet.copy(offset = result.nextOffset, attempts = 0, nextAttemptAtMillis = 0))
            }
            is SendResult.Retry -> retry(packet, result.retryAfterMillis)
            // Permanent rejection removes queued bytes but deliberately does NOT produce delivery tombstone.
            is SendResult.Rejected -> store.remove(packet.id)
        }
        return true
    }

    private fun retry(packet: QueuedPacket, retryAfterMillis: Long?) {
        // The failure counter and cooldown are bounded, NOT the lifetime of undelivered work.
        // In particular an emergency survives an arbitrarily long outage up to its explicit expiry.
        val failures = minOf(packet.attempts.toLong() + 1, policy.maxConsecutiveFailures.toLong()).toInt()
        var ceiling = policy.baseRetryMillis
        repeat(failures - 1) { ceiling = minOf(policy.maxRetryMillis, saturatingAdd(ceiling, ceiling)) }
        // Equal jitter [ceiling/2, ceiling] avoids tight immediate-retry loops.
        val floor = maxOf(1, ceiling / 2)
        val random = jitter.nextLong(ceiling - floor + 1)
        require(random in 0 until (ceiling - floor + 1)) { "Jitter outside requested bounds" }
        val delay = maxOf(floor + random, (retryAfterMillis ?: 0).coerceIn(0, policy.maxRetryMillis))
        val next = minOf(packet.expiresAtMillis, saturatingAdd(clock.now(), delay))
        store.put(packet.copy(attempts = failures, nextAttemptAtMillis = next))
    }
    private fun cleanup() {
        if (store is FilePacketStore) store.cleanupExpired()
        else {
            val now = clock.now()
            store.all().filter { it.expiresAtMillis <= now }.forEach { store.remove(it.id) }
        }
    }
    private companion object {
        fun secureJitter(): RetryJitter {
            val random = SecureRandom()
            // Policy bounds jitter below 24h, well within Int; nextInt is available on Android API29.
            return RetryJitter { upper -> require(upper in 1..Int.MAX_VALUE.toLong()); random.nextInt(upper.toInt()).toLong() }
        }
        fun saturatingAdd(a: Long, b: Long): Long = if (a > Long.MAX_VALUE - b) Long.MAX_VALUE else a + b
    }
}
