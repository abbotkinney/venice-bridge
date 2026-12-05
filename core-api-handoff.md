# Core integration API (ready for parent)

Package: `com.ftw.connectivity.core`. `Contracts.kt` is unchanged; no additions required.

```kotlin
val store = FilePacketStore(directoryPath, StoreLimits(), clock)
val scheduler = PriorityScheduler(store, transport, clock)
val queued = crypto.seal(metadata, identity, plaintext)
val accepted: Boolean = scheduler.enqueue(queued)
val attemptedOneChunk: Boolean = scheduler.tick(snapshot)
```

`PacketCrypto(keys: PacketKeyProvider, clock: MillisClock = ..., maxPlaintextBytes: Int = ..., maxLifetimeMillis: Long = ..., random: SecureRandom = ...)`:

- `seal(metadata: PacketMetadata, identity: PacketIdentity, plaintext: ByteArray): QueuedPacket`
- `verify(packet: QueuedPacket): VerifiedPacket` (public-key-only, suitable for relays)
- `decrypt(packet: QueuedPacket, expectedRecipientId: String, expectedDestination: String): ByteArray`

`PacketMetadata(id: String, kind: PacketKind, eventId: String, destination: String, createdAtMillis: Long, expiresAtMillis: Long, thumbnailDependencyId: String? = null)`.

`PacketIdentity(senderId: String, recipientId: String, encryptionKeyId: String, signingKeyId: String)`.

Host implements `PacketKeyProvider`:

```kotlin
fun recipientEncryptionKey(recipientId: String, keyId: String): RecipientKey?
fun deviceSigningKey(senderId: String, keyId: String): PrivateKey?
fun deviceVerificationKey(senderId: String, keyId: String): PublicKey?
```

`RecipientKey(key: SecretKey, sizeBits: Int)` requires **256** and AES; EC signing/verification keys must be provisioned P-256. Unknown key IDs return null and fail closed. There are no fallback or generated default keys. Destination and recipient expectations come from host authorization, not inbound packet fields. Compress plaintext before `seal`; relay and packet stores must never receive raw media or encryption keys.

Store accepts `Path`, not `File`; close it before reopening the directory. Single-writer OS locking. Scheduler chunk default 64 KiB and exact enum priority. Boolean enqueue false means explicit capacity/dedup/validation rejection, not success. Storage I/O failure propagates; host must surface it. `tick` true means a transport attempt only. No delivered tombstone for expired/rejected/exhausted work. Relay uses a separate dedicated custody store and a result type that cannot be mistaken for final `SendResult.Accepted`.

Unit tests are under `core/src/test/kotlin/com/ftw/connectivity/core` and use JUnit 4 with no network. Detailed lifecycle/protocol usage is in `docs/core.md`.
