# FTW opportunistic connectivity: JVM core

The core targets Kotlin 2.0.21 / Java 17, uses JCA standard cryptography and JUnit 4, and has no Android or Internet dependencies. `Contracts.kt` remains unchanged. A host chooses authorized networks, provisions keys, compresses media/metadata, implements authenticated transports, and calls this synchronous core from a bounded worker. This is a working reference implementation, not a claim of audited cryptographic protocol or guaranteed delivery.

## Normal endpoint delivery

```kotlin
val clock = MillisClock { System.currentTimeMillis() }
val crypto = PacketCrypto(hostProvisionedKeys, clock)
val metadata = PacketMetadata(
    id = eventPacketId,
    kind = PacketKind.EMERGENCY,
    eventId = eventId,
    destination = approvedEndpoint,
    createdAtMillis = clock.now(),
    expiresAtMillis = clock.now() + 60_000
)
val identity = PacketIdentity(deviceId, recipientId, recipientKeyId, deviceSigningKeyId)
val encryptedPacket = crypto.seal(metadata, identity, compressedMetadataBytes)
FilePacketStore(queueDirectory, clock = clock).use { store ->
    val scheduler = PriorityScheduler(store, hostPacketTransport, clock)
    if (!scheduler.enqueue(encryptedPacket)) {
        // Report queue rejection to the caller; do not pretend emergency work was accepted.
        reportQueueRejected(eventPacketId)
    }
    scheduler.tick(latestConnectivitySnapshot) // at most one bounded transport call
}
```

Keep one store open for the worker lifetime; the `use` block illustrates ownership, not an instruction to open/close the store on each tick. The integration identifiers above are supplied by the host. The parent event builder must compress **before** sealing, and authenticate incoming packets with `verify`/`decrypt` before using their contents.

### Scheduling rules

Priority is exactly `EMERGENCY > DOORBELL > HEALTH > WEBRTC_SIGNALING > THUMBNAIL > VIDEO`. Within a kind, creation time and then ID are deterministic tie breakers. Every packet requires `authorized && internetValidated && endpointReachable && !captivePortal`. No fallback to an unapproved network, no portal bypass, and no inference that nearby radio availability means Internet access.

Video additionally requires a reliable **unmetered** link and a non-null thumbnail dependency with a live delivered tombstone. Pending, expired, rejected, or lost thumbnails do not satisfy this dependency. If the thumbnail is already queued at video enqueue, its kind/event/destination must match. A missing dependency may be queued later, but video cannot run until the thumbnail is delivered. The event builder must use globally unique packet IDs and bind the correct thumbnail ID to each video. Delivered tombstones do not retain the entire thumbnail envelope; arbitrary application callers are not a separate trust boundary. A previously delivered thumbnail can only be referenced while its tombstone is retained. For already queued dependent videos, thumbnail tombstones are extended through the longest dependent expiry.

A `tick(snapshot)` does at most one `PacketTransport.send(packet, maxChunkBytes)` call (64 KiB by default), returns `true` if it attempted that call, and returns `false` when no eligible work exists. It does not mean delivery succeeded. A new emergency can preempt a partially transferred video on the very next tick. The host supplies a fresh snapshot per tick and enforces network binding/timeouts during each transport call; a snapshot cannot prevent a network from changing while a call is blocked. All operations on one scheduler are synchronized; use one scheduler per store, not independently competing schedulers.

Enqueue rejects malformed/expired work, resume-state injection, live/delivered duplicate IDs, and capacity overflow. It never evicts old packets to admit new work, and never silently drops an emergency. Default scheduler/store bounds are 256 packets / 16 MiB encrypted wire bytes; store envelope maximum is 4 MiB. Callers must explicitly surface `false` and handle I/O failures separately. Rejection does not imply another packet was delivered. `SendResult.Rejected` is a permanent authenticated endpoint refusal; it removes that queued packet **without** a delivered tombstone. The host should report permanent refusal using its transport telemetry.

Transport ACKs must be authenticated, durable, idempotent and bound to the packet ID and approved destination. The scheduler validates nonnegative offset, offset no larger than the current chunk end, and `complete` iff the offset equals the total encrypted envelope size. A stationary non-final ACK is a retry. An authoritative durable lower offset is accepted as server reconciliation/rewind; it never marks delivery. Partial offsets are persisted before the next call. A complete valid ACK atomically removes bytes and inserts the delivered tombstone. Crash after server acceptance but before local persistence causes a safe retransmission, not fabricated delivery.

Retry count (`QueuedPacket.attempts`) means **consecutive failures**, resets after a valid advancing/rewinding ACK, and caps at `SchedulerPolicy.maxConsecutiveFailures` (default 8). The cap bounds exponent and stored telemetry; it does **not** discard work. Equal-jitter exponential cooldown starts at 500–1000 ms, caps at five minutes, and clamps untrusted `retryAfterMillis` to that cap. Jitter uses `SecureRandom.nextInt`, compatible with the Android host. Exceptions/no-progress/malformed ACKs retry from the durable offset. Work survives arbitrarily many failures until its explicit expiry; cleanup runs even when offline. The next attempt time may equal expiry, in which case expiry cleanup wins. `all()` exposes defensive-copy offset/attempt/cooldown telemetry without exposing keys.

## Durable storage

`FilePacketStore(Path, StoreLimits(), clock)` implements `PacketStore` and `AutoCloseable`. Its OS file lock enforces one open writer per directory across processes and threads; close before reopening. Methods are synchronized and return/capture defensive byte-array copies. Never share a directory with an untrusted process or put it on a remote filesystem with weak locking/rename guarantees.

Each update writes a complete bounded versioned snapshot to a unique same-directory temporary file, fsyncs it, atomically replaces `packets.bin`, and fsyncs the directory. A process restart loads the previous or new complete snapshot, retaining ciphertext offsets, retry counters/cooldowns, and delivery tombstones. Interrupted orphan `.tmp` files are ignored. Atomic rename support is required; there is deliberately no unsafe non-atomic fallback. Metadata and payload lengths, packet counts, accumulated payload bytes, enum values, UTF-8, counters and trailing bytes are checked on recovery **before allocating untrusted lengths**. A SHA-256 checksum detects truncation/corruption. Corrupt/unknown state fails closed rather than silently losing the queue.

Only recipient-encrypted signed **wire envelopes** belong in `encryptedPayload`. The store never receives plaintext through this API and never writes keys. Routing identities/event IDs/destination/expiry and wire header are clear authenticated metadata, not confidential. The raw `PacketStore` contract cannot prove that arbitrary bytes were encrypted; trusted host code must use `PacketCrypto.seal` and verification at ingress. Filesystem checksum is not authentication against a malicious local writer. Provision OS access controls, disk encryption where appropriate, and an external rollback defense if the threat model includes filesystem restore attacks.

Delivered tombstones are bounded and retained until their explicit expiry, pruning safely after that time. Expiration/removal are not delivery. Tombstone-capacity exhaustion fails the update without deleting pending bytes; this can cause idempotent retransmission of an already accepted endpoint packet until tombstones expire. Choose production bounds and TTLs accordingly. Deduplication guarantees are limited to live queue entries/tombstones; IDs must never be intentionally reused for a different event. Expired payload cleanup also clears capacity. This implementation rewrites the bounded snapshot per chunk for simplicity/crash consistency; tune chunk size and queue size for flash wear, or provision another transactional durable store implementing the same contract.

## Packet encryption and signatures

`PacketCrypto.seal(PacketMetadata, PacketIdentity, ByteArray)` emits a versioned envelope:

1. Wire magic and bounded canonical header length/header.
2. Bounded ciphertext length/ciphertext (including the 128-bit GCM tag).
3. Bounded DER ECDSA signature length/signature; no trailing bytes.

The canonical header contains version, packet ID, exact kind name, event ID, destination, sender identity, recipient identity, recipient encryption key ID, device signing key ID, creation/expiry, optional thumbnail dependency and a fresh 96-bit nonce. Text uses bounded length-prefixed canonical UTF-8; integers use fixed-width big-endian encoding. No JSON canonicalization ambiguity or custom encryption primitive.

Payload encryption is **AES-256-GCM**, 128-bit tag, with the entire header as additional authenticated data. Device authenticity is **SHA256withECDSA on provisioned P-256**, covering a domain-separated, length-delimited header and ciphertext. Header, nonce, destination, expiry, identities, dependencies and ciphertext changes fail signature/GCM authentication. Outer queue metadata must exactly match the signed inner metadata. Both encryption and signature use JCA; this implementation does not implement cryptographic primitives. Bound default plaintext to 4 MiB minus 16 KiB for envelope overhead, and default packet lifetime to seven days; creation time more than five minutes in the future fails. Wall-clock correctness is a host responsibility.

`verify(packet): VerifiedPacket` needs only a provisioned sender public key and returns authenticated metadata/identity/nonce/ciphertext. It checks expiry and bounded parsing before the host treats data as trusted. `decrypt(packet, expectedRecipientId, expectedDestination)` first verifies, checks locally authorized recipient/destination, and then decrypts. The expected identity/destination must come from local authorization, never from the received envelope itself.

### Required provisioning and key lifecycle

Implement `PacketKeyProvider.recipientEncryptionKey(recipientId,keyId)`, `deviceSigningKey(senderId,keyId)` and `deviceVerificationKey(senderId,keyId)`. Unknown or revoked identities/key IDs return `null` and fail closed. `RecipientKey(secretKey,sizeBits)` explicitly requires 256-bit AES; extractable keys are additionally checked to be 32 bytes. Nonextractable host keys rely on the host's truthful bit-size attestation and provider support. P-256 parameters are checked for public/private signing keys. There are no generated fallback keys, shared hard-coded keys, insecure default identities, trust-on-first-use, or local persistence of keys.

Provision keys through an authenticated out-of-band enrollment/control plane, isolate each device signing key, and map public keys to stable approved device identities. Recipients and authorized senders must possess the intended recipient AES key; never provision AES keys to relays. Prefer hardware-backed host storage where supported, with explicit backup/revocation procedures. Key IDs allow rotation; keep old decryption/verification keys only for the maximum legitimate queued TTL, then revoke/remove. Bound GCM usage per key (rotate well before 2^32 encryptions), since random nonce collision risk grows with use. Do not restore a key into two uncoordinated senders without a key-usage policy.

Limitations: this recipient symmetric-key provisioning design does not implement pairwise key agreement, automatic enrollment, forward secrecy, group membership/rekeying, or a revocation distribution service. Host key compromise permits recipient-payload disclosure; sender signing-key compromise permits impersonation until revocation. Random nonces are not a persistent deterministic uniqueness ledger. Device signatures do not hide metadata. A production design requires its own reviewed provisioning protocol, replay rules at the final recipient, trust/clock policy, and security audit.

## Optional opaque store-and-forward relay

Relay is **off by default** and deliberately refuses bulk video. `OpaqueRelay` receives/forwards only end-to-end opaque signed packets; its verification path does not obtain an AES key or call decrypt. The original sender retains its ordinary queued packet until an independent **final endpoint** durable `SendResult.Accepted(...,complete=true)` is received. A relay custody receipt cannot be converted to a final ACK.

```kotlin
val relayPolicy = RelayPolicy(
    optedIn = userApprovedRelay,
    allowedPeers = enrolledPeerIds,
    allowedDestinations = approvedRelayDestinations
)
val custody = FilePacketStore(custodyDirectory, clock = clock) // NOT normal scheduler store
val quotaState = FileRelayQuotaStateStore(quotaDirectory)
val quota = RelayQuota(maxBytesPerWindow = 8L * 1024 * 1024, stateStore = quotaState)
val relay = OpaqueRelay(
    localPeerId, relayPolicy, hostPeerAuthenticator, hostRelayKeyProvider,
    cryptoWithPublicVerificationKeysOnly, custody, hostAuthenticatedPeerTransport, quota, clock
)
val receipt = relay.receive(authenticatedSessionCredential, RelayWire.decode(boundedFrameBytes), relayEnvironment)
// Forwarding attempts one bounded opaque packet and preserves custody across downstream loss.
relay.forwardOne(approvedNextPeerId, relayEnvironment)
// Close custody and quotaState when the worker shuts down.
```

Both immutable policy opt-in and current `RelayEnvironment.userOptedIn` must remain true; minimum battery is enforced on each receive/forward. Allowed peer/destination sets are snapshotted at construction. Recreate the relay with newly approved configuration to change allowlists; revoke current environment opt-in immediately to stop work. `RelayPeerAuthenticator` resolves a host-authenticated session credential to an enrolled peer ID, not a packet's claimed identity. `RelayKeyProvider` explicitly provisions P-256 relay signing/verification keys. Use mutually authenticated pinned TLS or an equivalent reviewed authenticated peer protocol. Nearby discovery alone is not authentication.

Local Wi-Fi Aware / peer custody does **not** require Internet validation or endpoint reachability. It does not authorize default-network uploads. The `connectivity` field in relay environment is contextual: a host Internet relay adapter must separately apply the scheduler's authorized/validated/reachable/no-portal network policy; a local adapter authenticates its peer channel. Aware transport availability is never promoted to Internet authorization by this core.

### Signed-hop protocol and replay

Origin creates a first hop with `originate(packet, peerId, environment)`; origin sender identity must equal local peer ID. Every hop adds sender, next receiver, deadline and a domain-separated P-256 signature over the original encrypted envelope hash, hop index, entire preceding signed chain and current routing/deadline. A receiver verifies the original device signature, all hop signatures, sender/receiver continuity, no loops, authenticated current sending peer, allowlisted signing peers/destination, final receiver identity, nonincreasing deadline and maximum hops (default 3, hard cap 8). Deadline cannot exceed original expiry or creation plus the configured relay TTL (default one hour, hard cap 24 hours). A signed hop cannot be removed/reset by an intermediary and still impersonate the origin. The origin may retry its own first hop; persisted dedup handles this.

`RelayWire` is a bounded canonical binary codec, max 4 MiB frame / 8 hops / 80-byte signatures / 1024-byte strings. Transport must cap ingress stream length before materializing bytes; the decoder also bounds every allocation. Relay forwarding uses whole small opaque packets rather than the normal endpoint chunk protocol and excludes video; normal scheduler chunk preemption and thumbnail rules remain independent.

Replay IDs hash length-prefixed origin identity + packet ID, independent of ECDSA representation/hop chain. A dedicated durable `PacketStore` atomically persists the received frame **before** `RelayReceiveResult.CustodyAccepted`. Pending entries themselves prevent duplicate storage; downstream authenticated custody acceptance moves a replay ID into that store's delivered tombstones until original packet expiry. These tombstones mean **forwarded custody only**, never final delivery. The transport must authenticate receipt source and match it to this replay ID/current frame. Receipt loss, downstream failure, or a mismatched receipt leaves pending custody intact, preserving retry across process restart. Duplicate receipt retries acknowledge existing durable custody without reserving quota again. Exponential forwarding cooldown and capped failure telemetry are persisted; packet loss never inserts a delivered tombstone. TTL/hop exhaustion leaves bytes until expiry cleanup rather than faking recipient delivery.

This implementation requires one relay worker per dedicated custody store. Pending custody and replay tombstones remain bounded: exhaustion refuses new custody, it does not evict already accepted work. No relay design can promise delivery after disk destruction, explicit expiry, revoked keys/peers, or indefinite path failure. Custody acknowledgments are a local retention promise bounded by TTL, not an end-to-end delivery guarantee.

### Atomic battery/bandwidth quota

`RelayQuota.reserve(bytes, now, batteryPercent, minimumBattery)` synchronously checks battery and reserves exact encoded frame bytes from a fixed time-window budget. Receiving new custody and **every** outgoing attempt are charged; lost sends remain charged. Charges are conservative: storage/transport failure can consume quota even if no successful forwarding occurred. Duplicate already-held custody costs no additional reservation. A frame cannot pass quota check concurrently and overspend the budget.

Use `FileRelayQuotaStateStore` in production, as illustrated. Its fixed 56-byte checksum-checked record is atomically replaced/fsynced under an exclusive writer lock; a reservation is persisted before issuing a receipt or sending. The next process loads used bytes/window start, so reboot does not reset the budget. Clock rollback fails closed until the previous window is reached. Corruption fails closed. One quota object owns one state store. Passing no state store is an explicitly memory-only option for tests/prototypes and resets on process restart; it is not a production persistent quota. Counters are nonsecret and contain no application payload/key material.

A host peer adapter must additionally impose connection/request rate limits, cap frame size before download, charge actual ingress bytes (including invalid/refused packets), and prevent repeated radio wakeups. The core reservation controls accepted/forwarded bytes but cannot undo radio bytes already received or account for protocol overhead before its callback. Host battery reports/clock are trusted inputs. The checksum does not prevent malicious disk rollback; anti-rollback budget enforcement belongs to the trusted host.

## Tests and delivery checks

Run `./gradlew :core:test`. All tests are offline JUnit 4, using temporary directories, fake clocks/transports and explicitly generated test-only AES/P-256 keys. Coverage includes strict network gating, exact authorized priority, weak/metered video deferral, thumbnail-first/dependency rejection, one-chunk emergency preemption, handoff retry/restart offsets, durable server rewind, malformed/no-progress/final ACKs, bounded jitter/cooldown/failure telemetry with long-outage emergency retention, dedup/expiry/tombstone capacity, atomic recovery/corrupt bounded parse/single-writer/concurrent store safety, envelope tamper/unknown keys/wrong recipient/key strengths, offline opt-in authenticated relay, signed hops/TTL/loops/max hops, public-key-only opaque forwarding, pending/forwarded replay persistence, loss and custody/final separation, concurrent quotas, persisted reboot quota and clock rollback.

Current verified suite: **48 tests, zero failures** (`:core:test`, Java 17 toolchain). Android adapter/device validation remains a separate parent-owned responsibility.
