package com.ftw.connectivity.core

import java.io.*
import java.nio.ByteBuffer
import java.security.*
import java.security.interfaces.ECKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec

/** Authentication is performed by host's pinned/mutually authenticated session, never a claimed name. */
fun interface RelayPeerAuthenticator { fun authenticatedPeer(sessionCredential: ByteArray): String? }
interface RelayKeyProvider {
    fun signingKey(peerId: String): PrivateKey?
    fun verificationKey(peerId: String): PublicKey?
}
data class RelayPolicy(
    val optedIn: Boolean = false,
    val allowedPeers: Set<String> = emptySet(),
    val allowedDestinations: Set<String> = emptySet(),
    val maxHops: Int = 3,
    val maxTtlMillis: Long = 60 * 60_000,
    val minBatteryPercent: Int = 30
) {
    init { require(maxHops in 1..8 && maxTtlMillis in 1..24 * 60 * 60_000L && minBatteryPercent in 0..100) }
}
data class RelayEnvironment(val userOptedIn: Boolean, val batteryPercent: Int, val connectivity: ConnectivitySnapshot)
data class RelayHop(val sender: String, val receiver: String, val deadlineMillis: Long, val signature: ByteArray)
data class RelayFrame(val packet: QueuedPacket, val hops: List<RelayHop>)
sealed class RelayReceiveResult {
    /** Receipt acknowledges persisted custody ONLY. It must never become SendResult.Accepted. */
    data class CustodyAccepted(val replayId: String, val duplicate: Boolean) : RelayReceiveResult()
    data class Refused(val reason: String) : RelayReceiveResult()
}
sealed class RelaySendResult {
    /** Host transport authenticates peer and matches receipt to THIS frame's replay ID. */
    data class CustodyAccepted(val replayId: String) : RelaySendResult()
    data object Retry : RelaySendResult()
}
fun interface RelayTransport {
    /** Bounded timeout, authenticated pinned peer, no redirects. Loss returns Retry, not final delivery. */
    fun send(peerId: String, frame: RelayFrame): RelaySendResult
}

/** Atomic bandwidth reservation. Sent/lost attempts remain charged; never refund bytes after send. */
class RelayQuota(
    private val maxBytesPerWindow: Long,
    private val windowMillis: Long = 60 * 60_000,
    private val stateStore: RelayQuotaStateStore? = null
) {
    private var windowStart = Long.MIN_VALUE
    private var usedBytes = 0L
    init {
        require(maxBytesPerWindow > 0 && windowMillis > 0)
        stateStore?.load()?.let { require(it.windowStartMillis >= 0 && it.usedBytes >= 0); windowStart = it.windowStartMillis; usedBytes = it.usedBytes }
    }
    @Synchronized fun reserve(bytes: Long, now: Long, batteryPercent: Int, minimumBattery: Int): Boolean {
        if (bytes <= 0 || batteryPercent !in minimumBattery..100 || now < 0) return false
        val reset = windowStart == Long.MIN_VALUE || now >= windowStart && now - windowStart >= windowMillis
        val start = if (reset) now else windowStart
        val used = if (reset) 0L else usedBytes
        if (now < start || used > maxBytesPerWindow || bytes > maxBytesPerWindow - used) return false
        val next = RelayQuotaState(start, used + bytes)
        try { stateStore?.save(next) } catch (e: Exception) {
            // Rename may already have happened before fsync failure: pessimistically retain charge.
            windowStart = next.windowStartMillis; usedBytes = next.usedBytes; throw e
        }
        windowStart = next.windowStartMillis; usedBytes = next.usedBytes; return true
    }
    @Synchronized fun used(): Long = usedBytes
}

/**
 * Store must be durable and bounded (FilePacketStore recommended), dedicated to relay custody.
 * Its delivered tombstones mean FORWARDED CUSTODY, never recipient delivery. The same persisted key
 * covers pending and tombstone states, so a lost retry cannot poison replay state. No decrypt calls.
 */
class OpaqueRelay(
    private val localPeerId: String,
    private val policy: RelayPolicy,
    private val authenticator: RelayPeerAuthenticator,
    private val keys: RelayKeyProvider,
    private val packetCrypto: PacketCrypto,
    private val custodyStore: PacketStore,
    private val transport: RelayTransport,
    private val quota: RelayQuota,
    private val clock: MillisClock = MillisClock { System.currentTimeMillis() }
) {
    // Snapshot mutable caller-owned sets: later mutation cannot silently authorize a new destination.
    private val peers = policy.allowedPeers.toSet()
    private val destinations = policy.allowedDestinations.toSet()
    init { require(localPeerId.isNotBlank()) }

    /** Origin retains its normal scheduler packet until an independent final endpoint ACK arrives. */
    @Synchronized fun originate(packet: QueuedPacket, peerId: String, environment: RelayEnvironment): RelayFrame {
        require(enabled(environment) && peerId in peers && packet.destination in destinations)
        val verified = packetCrypto.verify(packet)
        require(verified.identity.senderId == localPeerId)
        val deadline = minOf(packet.expiresAtMillis, safeAdd(packet.createdAtMillis, policy.maxTtlMillis))
        require(deadline > clock.now())
        return appendHop(RelayFrame(packet.detached().copy(offset = 0, attempts = 0, nextAttemptAtMillis = 0), emptyList()), peerId, deadline)
    }

    @Synchronized fun receive(sessionCredential: ByteArray, frame: RelayFrame, environment: RelayEnvironment): RelayReceiveResult {
        if (!enabled(environment)) return RelayReceiveResult.Refused("Relay opt-in/battery/network policy")
        if (sessionCredential.size > 4096) return RelayReceiveResult.Refused("Session credential too large")
        val peer = try { authenticator.authenticatedPeer(sessionCredential.copyOf()) } catch (_: Exception) { null }
        if (peer == null || peer !in peers) return RelayReceiveResult.Refused("Unauthenticated or unknown peer")
        return try {
            checkedPacket(frame.packet); require(frame.hops.size in 1..8)
            val received = detachedFrame(frame)
            validate(received, peer)
            val id = replayId(received.packet, packetCrypto.verify(received.packet).identity.senderId)
            if (custodyStore.wasDelivered(id) || custodyStore.all().any { it.id == id })
                return RelayReceiveResult.CustodyAccepted(id, true)
            val encoded = RelayWire.encode(received)
            if (!quota.reserve(encoded.size.toLong(), clock.now(), environment.batteryPercent, policy.minBatteryPercent))
                return RelayReceiveResult.Refused("Bandwidth/battery quota")
            // Atomic store.put is the custody receipt boundary. Capacity or disk failure sends NO receipt.
            custodyStore.put(QueuedPacket(id, received.packet.kind, received.packet.eventId, received.packet.destination,
                received.packet.createdAtMillis, minOf(received.packet.expiresAtMillis, received.hops.last().deadlineMillis),
                encoded, if (received.packet.kind == PacketKind.VIDEO) received.packet.thumbnailDependencyId else null))
            RelayReceiveResult.CustodyAccepted(id, false)
        } catch (_: Exception) { RelayReceiveResult.Refused("Invalid packet, exhausted storage, or durability failure") }
    }

    /** One bounded opaque packet per step; relay is optional, and excludes VIDEO to protect quotas. */
    @Synchronized fun forwardOne(peerId: String, environment: RelayEnvironment): Boolean {
        cleanup()
        if (!enabled(environment) || peerId !in peers || peerId == localPeerId) return false
        val queued = custodyStore.all().sortedWith(compareBy<QueuedPacket> { it.kind.ordinal }.thenBy { it.createdAtMillis })
        for (entry in queued) {
            if (entry.destination !in destinations || entry.kind == PacketKind.VIDEO) continue
            if (entry.nextAttemptAtMillis > clock.now()) continue
            val frame = RelayWire.decode(entry.encryptedPayload)
            if (frame.hops.size >= policy.maxHops || peerId == frame.hops.first().sender || frame.hops.any { it.receiver == peerId }) continue
            validate(frame, frame.hops.last().sender)
            val forwarded = appendHop(frame, peerId, frame.hops.last().deadlineMillis)
            val size = RelayWire.encode(forwarded).size.toLong()
            if (!quota.reserve(size, clock.now(), environment.batteryPercent, policy.minBatteryPercent)) return false
            val result = try { transport.send(peerId, detachedFrame(forwarded)) } catch (_: Exception) { RelaySendResult.Retry }
            if (result is RelaySendResult.CustodyAccepted && result.replayId == entry.id && entry.expiresAtMillis > clock.now()) {
                custodyStore.markDelivered(entry.id, frame.packet.expiresAtMillis)
            } else if (entry.expiresAtMillis > clock.now()) {
                val failures = minOf(entry.attempts + 1, 30)
                val delay = minOf(300_000L, 1_000L shl minOf(failures - 1, 18))
                val next = minOf(entry.expiresAtMillis, safeAdd(clock.now(), delay))
                custodyStore.put(entry.copy(attempts = failures, nextAttemptAtMillis = next))
            } else custodyStore.remove(entry.id)
            // Loss/receipt mismatch leaves pending custody intact for subsequent attempt, with NO tombstone.
            return true
        }
        return false
    }

    private fun enabled(environment: RelayEnvironment): Boolean {
        // Local authenticated Wi-Fi Aware custody does NOT imply Internet access or authorization.
        // A host Internet relay transport must separately apply the scheduler's approved-network gates.
        return policy.optedIn && environment.userOptedIn && environment.batteryPercent in policy.minBatteryPercent..100
    }
    private fun validate(frame: RelayFrame, authenticatedSender: String) {
        val verified = packetCrypto.verify(frame.packet)
        require(frame.packet.kind != PacketKind.VIDEO) { "Bulk video relay disabled" }
        require(frame.packet.destination in destinations && frame.hops.size in 1..policy.maxHops)
        require(frame.packet.offset == 0L && frame.packet.attempts == 0 && frame.packet.nextAttemptAtMillis == 0L)
        var sender = verified.identity.senderId
        var deadline = minOf(frame.packet.expiresAtMillis, safeAdd(frame.packet.createdAtMillis, policy.maxTtlMillis))
        val visited = mutableSetOf(sender)
        for ((index, hop) in frame.hops.withIndex()) {
            require(hop.sender == sender && hop.receiver.isNotBlank() && visited.add(hop.receiver))
            require(hop.deadlineMillis in (clock.now() + 1)..deadline)
            require(hop.sender in peers || hop.sender == localPeerId)
            val publicKey = keys.verificationKey(hop.sender) ?: throw SecurityException("Unknown hop signer")
            requireP256(publicKey)
            require(Signature.getInstance("SHA256withECDSA").run {
                initVerify(publicKey); update(hopInput(frame.packet, frame.hops.take(index), hop.sender, hop.receiver, hop.deadlineMillis)); verify(hop.signature)
            })
            sender = hop.receiver; deadline = hop.deadlineMillis
        }
        require(frame.hops.last().sender == authenticatedSender && frame.hops.last().receiver == localPeerId)
    }
    private fun appendHop(frame: RelayFrame, receiver: String, deadline: Long): RelayFrame {
        require(frame.hops.size < policy.maxHops && receiver in peers)
        val privateKey = keys.signingKey(localPeerId) ?: throw SecurityException("Unprovisioned relay signer")
        requireP256(privateKey)
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(privateKey); update(hopInput(frame.packet, frame.hops, localPeerId, receiver, deadline)); sign()
        }
        return detachedFrame(RelayFrame(frame.packet, frame.hops + RelayHop(localPeerId, receiver, deadline, signature)))
    }
    private fun cleanup() {
        if (custodyStore is FilePacketStore) custodyStore.cleanupExpired()
        else custodyStore.all().filter { it.expiresAtMillis <= clock.now() }.forEach { custodyStore.remove(it.id) }
    }
    companion object {
        fun replayId(packet: QueuedPacket, senderId: String): String {
            val bytes = ByteArrayOutputStream()
            DataOutputStream(bytes).use { out -> RelayWire.text(out, senderId); RelayWire.text(out, packet.id) }
            return MessageDigest.getInstance("SHA-256").digest(bytes.toByteArray()).joinToString("") { "%02x".format(it) }
        }
        private fun safeAdd(a: Long, b: Long): Long = if (a > Long.MAX_VALUE - b) Long.MAX_VALUE else a + b
        private fun detachedFrame(frame: RelayFrame) = RelayFrame(frame.packet.detached(), frame.hops.map { it.copy(signature = it.signature.copyOf()) })
        private fun hopInput(packet: QueuedPacket, previous: List<RelayHop>, sender: String, receiver: String, deadline: Long): ByteArray {
            val bytes = ByteArrayOutputStream()
            DataOutputStream(bytes).use { out ->
                out.write("FTW-RELAY-HOP-v1".toByteArray(Charsets.US_ASCII))
                out.write(MessageDigest.getInstance("SHA-256").digest(packet.encryptedPayload))
                out.writeInt(previous.size)
                previous.forEach { hop -> RelayWire.text(out, hop.sender); RelayWire.text(out, hop.receiver); out.writeLong(hop.deadlineMillis); out.writeInt(hop.signature.size); out.write(hop.signature) }
                RelayWire.text(out, sender); RelayWire.text(out, receiver); out.writeLong(deadline)
            }
            return bytes.toByteArray()
        }
        private fun requireP256(key: Key) {
            val actual = (key as? ECKey)?.params ?: throw SecurityException("P-256 key required")
            val expected = AlgorithmParameters.getInstance("EC").run { init(ECGenParameterSpec("secp256r1")); getParameterSpec(ECParameterSpec::class.java) }
            require(actual.curve == expected.curve && actual.generator == expected.generator && actual.order == expected.order && actual.cofactor == expected.cofactor)
        }
    }
}

/** Binary ingress parser checks lengths BEFORE allocation; transport should enforce MAX_FRAME_BYTES too. */
object RelayWire {
    const val MAX_FRAME_BYTES = 4 * 1024 * 1024
    fun encode(frame: RelayFrame): ByteArray {
        checkedPacket(frame.packet); require(frame.hops.size in 1..8)
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use { out ->
            out.writeInt(0x46545752); out.writeInt(1)
            val p = frame.packet
            text(out, p.id); text(out, p.kind.name); text(out, p.eventId); text(out, p.destination)
            out.writeLong(p.createdAtMillis); out.writeLong(p.expiresAtMillis)
            out.writeBoolean(p.thumbnailDependencyId != null); p.thumbnailDependencyId?.let { text(out, it) }
            require(p.offset == 0L && p.attempts == 0 && p.nextAttemptAtMillis == 0L)
            out.writeInt(p.encryptedPayload.size); out.write(p.encryptedPayload)
            out.writeInt(frame.hops.size)
            for (h in frame.hops) { text(out, h.sender); text(out, h.receiver); out.writeLong(h.deadlineMillis); require(h.signature.size in 8..80); out.writeInt(h.signature.size); out.write(h.signature) }
        }
        return bytes.toByteArray().also { require(it.size <= MAX_FRAME_BYTES) }
    }
    fun decode(bytes: ByteArray): RelayFrame {
        require(bytes.size in 1..MAX_FRAME_BYTES)
        val input = DataInputStream(ByteArrayInputStream(bytes))
        require(input.readInt() == 0x46545752 && input.readInt() == 1)
        val id = text(input); val kind = PacketKind.valueOf(text(input)); val event = text(input); val destination = text(input)
        val created = input.readLong(); val expires = input.readLong()
        val flag = input.readUnsignedByte(); require(flag in 0..1)
        val dep = if (flag == 1) text(input) else null
        val n = input.readInt(); require(n in 1..MAX_FRAME_BYTES && n <= input.available())
        val payload = ByteArray(n).also(input::readFully)
        val count = input.readInt(); require(count in 1..8)
        val hops = List(count) {
            val sender = text(input); val receiver = text(input); val deadline = input.readLong()
            val length = input.readInt(); require(length in 8..80 && length <= input.available())
            RelayHop(sender, receiver, deadline, ByteArray(length).also(input::readFully))
        }
        require(input.available() == 0)
        val frame = RelayFrame(QueuedPacket(id, kind, event, destination, created, expires, payload, dep), hops)
        require(bytes.contentEquals(encode(frame))); return frame
    }
    internal fun text(out: DataOutputStream, text: String) {
        val bytes = text.toByteArray(Charsets.UTF_8); require(text.isNotBlank() && bytes.size <= 1024 && text.none { it.isISOControl() })
        out.writeInt(bytes.size); out.write(bytes)
    }
    private fun text(input: DataInputStream): String {
        val n = input.readInt(); require(n in 1..1024 && n <= input.available())
        return Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(ByteArray(n).also(input::readFully))).toString()
            .also { require(it.isNotBlank() && it.none { c -> c.isISOControl() }) }
    }
}
