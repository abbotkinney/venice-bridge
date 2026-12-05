package com.ftw.connectivity.core

import java.io.*
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.channels.FileLock
import java.nio.file.*
import java.security.MessageDigest
import java.util.LinkedHashMap

/** No payload is evicted to make space. Caller must surface rejection, particularly for emergencies. */
class StoreCapacityException(message: String) : IllegalStateException(message)
class CorruptStoreException(message: String, cause: Throwable? = null) : IOException(message, cause)

/** Bounds apply both on write and before allocating during recovery. */
data class StoreLimits(
    val maxPackets: Int = 256,
    val maxQueuedBytes: Long = 16L * 1024 * 1024,
    val maxPayloadBytes: Int = 4 * 1024 * 1024,
    val maxTombstones: Int = 4096,
    val maxTextBytes: Int = 1024
) {
    init {
        require(maxPackets in 1..100_000 && maxTombstones in 1..1_000_000)
        require(maxPayloadBytes in 1..64 * 1024 * 1024)
        require(maxQueuedBytes in 1..256L * 1024 * 1024 && maxTextBytes in 1..4096)
    }
    internal val maxSnapshotBytes: Long get() = maxQueuedBytes + maxPackets.toLong() * (5L * maxTextBytes + 100) +
        maxTombstones.toLong() * (maxTextBytes + 16L) + 1024
}

internal fun QueuedPacket.detached(): QueuedPacket = copy(encryptedPayload = encryptedPayload.copyOf())
internal fun checkedPacket(packet: QueuedPacket, maxPayload: Int = 4 * 1024 * 1024, maxText: Int = 1024) {
    for (s in listOf(packet.id, packet.eventId, packet.destination)) {
        require(s.isNotBlank() && s.toByteArray(Charsets.UTF_8).size <= maxText && s.none { it.isISOControl() })
    }
    packet.thumbnailDependencyId?.let {
        require(it.isNotBlank() && it != packet.id && it.toByteArray(Charsets.UTF_8).size <= maxText && it.none { c -> c.isISOControl() })
    }
    require(packet.createdAtMillis >= 0 && packet.expiresAtMillis > packet.createdAtMillis)
    require(packet.encryptedPayload.isNotEmpty() && packet.encryptedPayload.size <= maxPayload)
    require(packet.offset >= 0 && packet.offset < packet.encryptedPayload.size.toLong())
    require(packet.attempts >= 0 && packet.nextAttemptAtMillis >= 0)
    require(packet.kind == PacketKind.VIDEO || packet.thumbnailDependencyId == null)
    require(packet.kind != PacketKind.VIDEO || packet.thumbnailDependencyId != null)
}

/**
 * Single-writer, synchronized, crash-consistent snapshot store. The exclusive OS lock prevents two
 * instances/processes from overwriting each other's state. Close before opening it again.
 * Only recipient-encrypted wire envelopes belong in encryptedPayload; encryption keys never enter this store.
 * Filesystem must support atomic rename. Failure is fail-closed, never an empty recovered queue.
 */
class FilePacketStore(
    directory: Path,
    val limits: StoreLimits = StoreLimits(),
    private val clock: MillisClock = MillisClock { System.currentTimeMillis() }
) : PacketStore, AutoCloseable {
    private val directory = directory.toAbsolutePath().normalize()
    private val file = this.directory.resolve("packets.bin")
    private val lockChannel: FileChannel
    private val fileLock: FileLock
    private var packets = LinkedHashMap<String, QueuedPacket>()
    private var delivered = LinkedHashMap<String, Long>()
    private var closed = false

    init {
        Files.createDirectories(this.directory)
        require(!Files.isSymbolicLink(this.directory)) { "Store directory cannot be a symlink" }
        val lockPath = this.directory.resolve("packets.lock")
        require(!Files.isSymbolicLink(lockPath) && !Files.isSymbolicLink(file)) { "Store files cannot be symlinks" }
        lockChannel = FileChannel.open(lockPath, StandardOpenOption.CREATE, StandardOpenOption.WRITE)
        try {
            fileLock = lockChannel.tryLock() ?: throw IllegalStateException("Store already open")
        } catch (e: Exception) { lockChannel.close(); throw e }
        try { if (Files.exists(file)) load() } catch (e: Exception) {
            fileLock.release(); lockChannel.close(); throw e
        }
    }

    @Synchronized override fun all(): List<QueuedPacket> { checkOpen(); return packets.values.map { it.detached() } }
    @Synchronized override fun wasDelivered(id: String): Boolean {
        checkOpen(); return (delivered[id] ?: Long.MIN_VALUE) > clock.now()
    }
    @Synchronized override fun put(packet: QueuedPacket) {
        checkOpen(); checkedPacket(packet, limits.maxPayloadBytes, limits.maxTextBytes)
        require(packet.expiresAtMillis > clock.now()) { "Expired packet" }
        require(!wasDelivered(packet.id)) { "Already delivered" }
        val next = LinkedHashMap(packets)
        val previous = next[packet.id]
        if (previous != null) require(sameEnvelope(previous, packet)) { "Cannot replace an ID with different content" }
        next[packet.id] = packet.detached()
        commit(next, liveTombstones())
    }
    @Synchronized override fun remove(id: String) {
        checkOpen(); val next = LinkedHashMap(packets); next.remove(id); commit(next, liveTombstones())
    }
    @Synchronized override fun markDelivered(id: String, expiresAtMillis: Long) {
        checkOpen()
        require(id.isNotBlank() && id.toByteArray(Charsets.UTF_8).size <= limits.maxTextBytes)
        require(expiresAtMillis > clock.now())
        val next = LinkedHashMap(packets); next.remove(id)
        val tombstones = liveTombstones()
        tombstones[id] = maxOf(tombstones[id] ?: 0, expiresAtMillis)
        commit(next, tombstones)
    }
    /** Expiration is not delivery: an expired/lost packet never satisfies a thumbnail dependency. */
    @Synchronized fun cleanupExpired() {
        checkOpen(); val now = clock.now()
        val next = LinkedHashMap(packets.filterValues { it.expiresAtMillis > now })
        val tombstones = liveTombstones()
        if (next.size != packets.size || tombstones.size != delivered.size) commit(next, tombstones)
    }
    @Synchronized override fun close() {
        if (!closed) { closed = true; fileLock.release(); lockChannel.close() }
    }
    private fun checkOpen() = check(!closed) { "Store closed" }
    private fun liveTombstones() = LinkedHashMap(delivered.filterValues { it > clock.now() })

    private fun commit(next: LinkedHashMap<String, QueuedPacket>, tombstones: LinkedHashMap<String, Long>) {
        if (next.size > limits.maxPackets) throw StoreCapacityException("Packet count limit; new packet rejected")
        if (next.values.sumOf { it.encryptedPayload.size.toLong() } > limits.maxQueuedBytes)
            throw StoreCapacityException("Ciphertext byte limit; new packet rejected")
        if (tombstones.size > limits.maxTombstones) throw StoreCapacityException("Delivery tombstone limit")
        val output = ByteArrayOutputStream()
        DataOutputStream(output).use { out ->
            out.writeInt(MAGIC); out.writeInt(VERSION); out.writeInt(next.size)
            for (p in next.values) {
                text(out, p.id); out.writeInt(p.kind.ordinal); text(out, p.eventId); text(out, p.destination)
                out.writeLong(p.createdAtMillis); out.writeLong(p.expiresAtMillis)
                out.writeBoolean(p.thumbnailDependencyId != null); p.thumbnailDependencyId?.let { text(out, it) }
                out.writeLong(p.offset); out.writeInt(p.attempts); out.writeLong(p.nextAttemptAtMillis)
                out.writeInt(p.encryptedPayload.size); out.write(p.encryptedPayload)
            }
            out.writeInt(tombstones.size)
            for ((id, expiry) in tombstones) { text(out, id); out.writeLong(expiry) }
        }
        val body = output.toByteArray()
        require(body.size.toLong() + 32 <= limits.maxSnapshotBytes)
        val tmp = Files.createTempFile(directory, "packets-", ".tmp")
        try {
            FileChannel.open(tmp, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING).use { channel ->
                writeFully(channel, body); writeFully(channel, MessageDigest.getInstance("SHA-256").digest(body)); channel.force(true)
            }
            Files.move(tmp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            // Rename is the linearization point. Keep memory consistent even if directory fsync fails.
            packets = next; delivered = tombstones
            FileChannel.open(directory, StandardOpenOption.READ).use { it.force(true) }
        } finally { Files.deleteIfExists(tmp) }
    }
    private fun load() {
        try {
            val size = Files.size(file)
            if (size < 48 || size > limits.maxSnapshotBytes || size > Int.MAX_VALUE) throw IOException("Snapshot length outside bounds")
            val bytes = FileChannel.open(file, StandardOpenOption.READ).use { channel ->
                val b = ByteArray(size.toInt()); val buffer = ByteBuffer.wrap(b)
                while (buffer.hasRemaining()) if (channel.read(buffer) < 0) throw EOFException()
                if (channel.read(ByteBuffer.allocate(1)) > 0) throw IOException("Snapshot changed while reading")
                b
            }
            val bodyLength = bytes.size - 32
            val hash = MessageDigest.getInstance("SHA-256").digest(bytes.copyOfRange(0, bodyLength))
            if (!MessageDigest.isEqual(hash, bytes.copyOfRange(bodyLength, bytes.size))) throw IOException("Snapshot checksum mismatch")
            DataInputStream(ByteArrayInputStream(bytes, 0, bodyLength)).use { input ->
                require(input.readInt() == MAGIC && input.readInt() == VERSION) { "Unknown snapshot format" }
                val count = input.readInt(); require(count in 0..limits.maxPackets)
                var total = 0L
                repeat(count) {
                    val id = readText(input); val kind = input.readInt(); require(kind in PacketKind.entries.indices)
                    val event = readText(input); val destination = readText(input)
                    val created = input.readLong(); val expires = input.readLong()
                    val dependency = if (input.readBoolean()) readText(input) else null
                    val offset = input.readLong(); val attempts = input.readInt(); val next = input.readLong()
                    val len = input.readInt(); require(len in 1..limits.maxPayloadBytes && len <= input.available())
                    total += len; require(total <= limits.maxQueuedBytes)
                    val payload = ByteArray(len); input.readFully(payload)
                    val p = QueuedPacket(id, PacketKind.entries[kind], event, destination, created, expires, payload, dependency, offset, attempts, next)
                    checkedPacket(p, limits.maxPayloadBytes, limits.maxTextBytes)
                    require(packets.put(id, p) == null) { "Duplicate ID in store" }
                }
                val countTombstones = input.readInt(); require(countTombstones in 0..limits.maxTombstones)
                repeat(countTombstones) {
                    val id = readText(input); val expires = input.readLong(); require(expires >= 0)
                    require(!packets.containsKey(id) && delivered.put(id, expires) == null)
                }
                require(input.available() == 0) { "Trailing snapshot bytes" }
            }
        } catch (e: Exception) { throw CorruptStoreException("Cannot safely recover packet store", e) }
    }
    private fun text(out: DataOutputStream, text: String) {
        val bytes = text.toByteArray(Charsets.UTF_8); require(bytes.size in 1..limits.maxTextBytes)
        out.writeInt(bytes.size); out.write(bytes)
    }
    private fun readText(input: DataInputStream): String {
        val len = input.readInt(); require(len in 1..limits.maxTextBytes && len <= input.available())
        val bytes = ByteArray(len); input.readFully(bytes)
        val text = Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString()
        require(text.isNotBlank() && text.none { it.isISOControl() }); return text
    }
    private fun writeFully(channel: FileChannel, bytes: ByteArray) {
        val buffer = ByteBuffer.wrap(bytes); while (buffer.hasRemaining()) channel.write(buffer)
    }
    private fun sameEnvelope(a: QueuedPacket, b: QueuedPacket): Boolean =
        a.id == b.id && a.kind == b.kind && a.eventId == b.eventId && a.destination == b.destination &&
            a.createdAtMillis == b.createdAtMillis && a.expiresAtMillis == b.expiresAtMillis &&
            a.thumbnailDependencyId == b.thumbnailDependencyId && a.encryptedPayload.contentEquals(b.encryptedPayload)
    private companion object { const val MAGIC = 0x46545753; const val VERSION = 1 }
}
