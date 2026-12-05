package com.ftw.connectivity.core

import java.io.*
import java.nio.ByteBuffer
import java.security.*
import java.security.interfaces.ECKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Host provisions identities/key IDs out of band. No trust-on-first-use or generated default key. */
interface PacketKeyProvider {
    fun recipientEncryptionKey(recipientId: String, keyId: String): RecipientKey?
    fun deviceSigningKey(senderId: String, keyId: String): PrivateKey?
    fun deviceVerificationKey(senderId: String, keyId: String): PublicKey?
}
data class RecipientKey(val key: SecretKey, val sizeBits: Int)
data class PacketIdentity(val senderId: String, val recipientId: String, val encryptionKeyId: String, val signingKeyId: String)
data class PacketMetadata(
    val id: String, val kind: PacketKind, val eventId: String, val destination: String,
    val createdAtMillis: Long, val expiresAtMillis: Long, val thumbnailDependencyId: String? = null
)
data class VerifiedPacket(val metadata: PacketMetadata, val identity: PacketIdentity, val nonce: ByteArray, val ciphertext: ByteArray)
class PacketAuthenticationException(message: String, cause: Throwable? = null) : SecurityException(message, cause)

/** Bounded versioned wire format. Routing metadata is authenticated, not confidential. */
class PacketCrypto(
    private val keys: PacketKeyProvider,
    private val clock: MillisClock = MillisClock { System.currentTimeMillis() },
    private val maxPlaintextBytes: Int = 4 * 1024 * 1024 - 16 * 1024,
    private val maxLifetimeMillis: Long = 7L * 24 * 60 * 60_000,
    private val random: SecureRandom = SecureRandom()
) {
    init { require(maxPlaintextBytes in 1..4 * 1024 * 1024 - 16 * 1024 && maxLifetimeMillis > 0) }

    fun seal(metadata: PacketMetadata, identity: PacketIdentity, plaintext: ByteArray): QueuedPacket {
        require(plaintext.size <= maxPlaintextBytes)
        validateMetadata(metadata)
        val nonce = ByteArray(12).also(random::nextBytes)
        val header = encodeHeader(metadata, identity, nonce)
        val encryptionKey = aesKey(identity)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, encryptionKey, GCMParameterSpec(128, nonce))
        cipher.updateAAD(header)
        val ciphertext = cipher.doFinal(plaintext)
        val privateKey = keys.deviceSigningKey(identity.senderId, identity.signingKeyId)
            ?: throw PacketAuthenticationException("Unprovisioned signing identity")
        requireP256(privateKey)
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(privateKey, random); update(signatureInput(header, ciphertext)); sign()
        }
        val output = ByteArrayOutputStream()
        DataOutputStream(output).use { out ->
            out.writeInt(WIRE_MAGIC); out.writeInt(header.size); out.write(header)
            out.writeInt(ciphertext.size); out.write(ciphertext); out.writeInt(signature.size); out.write(signature)
        }
        return QueuedPacket(metadata.id, metadata.kind, metadata.eventId, metadata.destination,
            metadata.createdAtMillis, metadata.expiresAtMillis, output.toByteArray(), metadata.thumbnailDependencyId)
    }

    /** Verification needs only the sender's provisioned PUBLIC key; safe to use on opaque relays. */
    fun verify(packet: QueuedPacket): VerifiedPacket = authenticated {
        checkedPacket(packet)
        val input = DataInputStream(ByteArrayInputStream(packet.encryptedPayload.copyOf()))
        require(input.readInt() == WIRE_MAGIC)
        val header = readBytes(input, MAX_HEADER)
        val decoded = decodeHeader(header)
        validateMetadata(decoded.first)
        val ciphertext = readBytes(input, maxPlaintextBytes + 16)
        require(ciphertext.size >= 16)
        val signature = readBytes(input, 80)
        require(signature.size in 8..80 && input.available() == 0)
        val metadata = decoded.first
        require(metadata == PacketMetadata(packet.id, packet.kind, packet.eventId, packet.destination,
            packet.createdAtMillis, packet.expiresAtMillis, packet.thumbnailDependencyId)) { "Outer metadata mismatch" }
        val identity = decoded.second
        val publicKey = keys.deviceVerificationKey(identity.senderId, identity.signingKeyId)
            ?: throw PacketAuthenticationException("Unprovisioned verification identity")
        requireP256(publicKey)
        val valid = Signature.getInstance("SHA256withECDSA").run {
            initVerify(publicKey); update(signatureInput(header, ciphertext)); verify(signature)
        }
        require(valid) { "Device signature invalid" }
        VerifiedPacket(metadata, identity, decoded.third, ciphertext)
    }

    /** Expected recipient and destination come from local authorization, never from untrusted input. */
    fun decrypt(packet: QueuedPacket, expectedRecipientId: String, expectedDestination: String): ByteArray = authenticated {
        val verified = verify(packet)
        require(verified.identity.recipientId == expectedRecipientId && verified.metadata.destination == expectedDestination) { "Wrong recipient/destination" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, aesKey(verified.identity), GCMParameterSpec(128, verified.nonce))
        cipher.updateAAD(encodeHeader(verified.metadata, verified.identity, verified.nonce))
        cipher.doFinal(verified.ciphertext)
    }

    private fun aesKey(identity: PacketIdentity): SecretKey {
        val provisioned = keys.recipientEncryptionKey(identity.recipientId, identity.encryptionKeyId)
            ?: throw PacketAuthenticationException("Unprovisioned recipient encryption key")
        require(provisioned.sizeBits == 256 && provisioned.key.algorithm.equals("AES", true)) { "AES-256 required" }
        provisioned.key.encoded?.let { require(it.size == 32) { "AES key length mismatch" } }
        return provisioned.key
    }
    private fun validateMetadata(m: PacketMetadata) {
        require(m.createdAtMillis >= 0 && m.expiresAtMillis > m.createdAtMillis)
        require(m.expiresAtMillis - m.createdAtMillis <= maxLifetimeMillis)
        val now = clock.now(); require(m.expiresAtMillis > now)
        require(m.createdAtMillis <= now || m.createdAtMillis - now <= 5 * 60_000) { "Creation time too far in future" }
        for (text in listOf(m.id, m.eventId, m.destination)) validateText(text)
        m.thumbnailDependencyId?.let { validateText(it); require(it != m.id) }
        require((m.kind == PacketKind.VIDEO) == (m.thumbnailDependencyId != null))
    }
    private fun encodeHeader(m: PacketMetadata, i: PacketIdentity, nonce: ByteArray): ByteArray {
        require(nonce.size == 12)
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use { out ->
            out.writeInt(1)
            for (text in listOf(m.id, m.kind.name, m.eventId, m.destination, i.senderId, i.recipientId, i.encryptionKeyId, i.signingKeyId)) writeText(out, text)
            out.writeLong(m.createdAtMillis); out.writeLong(m.expiresAtMillis)
            out.writeBoolean(m.thumbnailDependencyId != null); m.thumbnailDependencyId?.let { writeText(out, it) }
            out.write(nonce)
        }
        return bytes.toByteArray().also { require(it.size <= MAX_HEADER) }
    }
    private fun decodeHeader(header: ByteArray): Triple<PacketMetadata, PacketIdentity, ByteArray> {
        val input = DataInputStream(ByteArrayInputStream(header))
        require(input.readInt() == 1)
        val id = readText(input); val kind = PacketKind.valueOf(readText(input)); val event = readText(input); val destination = readText(input)
        val sender = readText(input); val recipient = readText(input); val encryptionKey = readText(input); val signingKey = readText(input)
        val created = input.readLong(); val expiry = input.readLong()
        val hasDependency = input.readUnsignedByte(); require(hasDependency in 0..1)
        val dependency = if (hasDependency == 1) readText(input) else null
        val nonce = ByteArray(12); input.readFully(nonce); require(input.available() == 0)
        val m = PacketMetadata(id, kind, event, destination, created, expiry, dependency)
        val i = PacketIdentity(sender, recipient, encryptionKey, signingKey)
        // Reject alternative encodings, including non-canonical booleans and UTF-8.
        require(header.contentEquals(encodeHeader(m, i, nonce)))
        return Triple(m, i, nonce)
    }
    private fun signatureInput(header: ByteArray, ciphertext: ByteArray): ByteArray {
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use { out ->
            out.write("FTW-PACKET-SIGNATURE-v1".toByteArray(Charsets.US_ASCII))
            out.writeInt(header.size); out.write(header); out.writeInt(ciphertext.size); out.write(ciphertext)
        }
        return bytes.toByteArray()
    }
    private fun readBytes(input: DataInputStream, max: Int): ByteArray {
        val n = input.readInt(); require(n in 1..max && n <= input.available())
        return ByteArray(n).also(input::readFully)
    }
    private fun readText(input: DataInputStream): String = Charsets.UTF_8.newDecoder()
        .decode(ByteBuffer.wrap(readBytes(input, MAX_TEXT))).toString().also(::validateText)
    private fun writeText(out: DataOutputStream, text: String) {
        validateText(text); val bytes = text.toByteArray(Charsets.UTF_8); out.writeInt(bytes.size); out.write(bytes)
    }
    private fun validateText(text: String) { require(text.isNotBlank() && text.none { it.isISOControl() } && text.toByteArray(Charsets.UTF_8).size <= MAX_TEXT) }
    private fun requireP256(key: Key) {
        val actual = (key as? ECKey)?.params ?: throw PacketAuthenticationException("P-256 EC key required")
        val expected = AlgorithmParameters.getInstance("EC").run {
            init(ECGenParameterSpec("secp256r1")); getParameterSpec(ECParameterSpec::class.java)
        }
        require(actual.curve == expected.curve && actual.generator == expected.generator &&
            actual.order == expected.order && actual.cofactor == expected.cofactor) { "P-256 EC key required" }
    }
    private fun <T> authenticated(block: () -> T): T = try { block() }
        catch (e: PacketAuthenticationException) { throw e }
        catch (e: Exception) { throw PacketAuthenticationException("Packet authentication failed", e) }
    private companion object { const val WIRE_MAGIC = 0x46545745; const val MAX_TEXT = 1024; const val MAX_HEADER = 12 * 1024 }
}
