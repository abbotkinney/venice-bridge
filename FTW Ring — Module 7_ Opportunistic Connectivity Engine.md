# FTW Ring — Module 7: Opportunistic Connectivity Engine

This is a standalone Kotlin Android **library subsystem**, not a complete FTW camera app. No existing FTW repository or backend was supplied. It provides Android Wi-Fi discovery and owner authorization controls, approved OS network suggestions, network-bound secure transport, encrypted durable priority queues, optional Wi-Fi Aware peer messaging, and an opt-in opaque relay core. The host app must supply its real endpoints, authenticated credential provisioning, recipient/device keys, camera event producers, and lifecycle integration.

The engine does not require purchased home broadband, but it cannot create internet access. It can use Wi-Fi that the owner has permission to use, including networks requiring manual portal sign-in. In the absence of an approved usable route, events remain queued until expiry or an explicit permanent rejection. Wi-Fi Aware is local connectivity only.

## Build

Install JDK 17 and Android SDK platform 35. Set `ANDROID_HOME` or create an untracked `local.properties` with your SDK path. The repository includes a Gradle 8.9 wrapper; Kotlin 2.0.21 and Android Gradle Plugin 8.7.3 are pinned.

```bash
./gradlew :core:test :android:testDebugUnitTest :android:assembleDebug
./gradlew :android:lintDebug
```

The library supports Android 10/API 29 and later. An application consuming it should target SDK 35 or later and request permissions at runtime through its owner-facing Activity. Fine location and enabled Location are needed for scan APIs and reliable Wi-Fi identity gating; Android 13+ Wi-Fi Aware also needs Nearby Wi-Fi Devices. No background-location permission, password guessing, root, hidden Wi-Fi connection APIs, captive-portal bypass, or forced OS network selection is used.

Networking unit tests explicitly use legacy Robolectric graphics and exclude its unused native Skia/font bundle. This does not change production dependencies or provide graphics/UI-rendering test coverage.

Include `:core` and `:android` as Gradle modules in the FTW project, then use `implementation(project(":android"))`. If using a prebuilt AAR instead, add the core JAR and the declared OkHttp, coroutine, and WorkManager dependencies; the AAR is not a fat artifact.

## Host wiring

Create one `FtwConnectivityEngine` in `Application.onCreate` and call `start()` after constructing it, including when the process starts for WorkManager. Do not open a second packet store in another service/process. The file store holds an exclusive process lock and fails closed on corruption or durability failure.

```kotlin
val identity = PacketIdentity(
    senderId = provisionedDeviceId,
    recipientId = provisionedOwnerRecipientId,
    encryptionKeyId = currentRecipientKeyId,
    signingKeyId = currentDeviceSigningKeyId
)
val engine = FtwConnectivityEngine(
    context = applicationContext,
    endpoints = configuredSecureEndpoints,
    tokens = authenticatedShortLivedTokenProvider,
    crypto = PacketCrypto(provisionedPacketKeyProvider),
    identity = identity,
    destination = configuredDestinationId,
    onQueueRejected = { id -> reportQueueBackpressureWithoutPayloads(id) }
)
engine.start()
```

Names beginning `provisioned`, `configured`, and `authenticated` in this example are host-provided dependencies, **not included services or default credentials**. `PacketKeyProvider` must return only provisioned AES-256 recipient keys and authenticated P-256 device keys. The verifier needs sender public keys; a relay must not receive recipient decryption keys. Protect signing/private and recipient keys with Android Keystore or an equivalently protected host key repository, and pin verification identities through an authenticated enrollment path. The core rejects unknown keys rather than using trust-on-first-use. Key rotation, revocation, owner enrollment, backend JWT verification, and secure clock handling must be supplied by the FTW host.

Embed `NetworkSettingsView(context, engine.authorization, engine.discovery, engine.suggestions, engine.monitor, requestPermissions)` in the owner's Activity. It shows SSID, supported security types, RSSI, cached/fresh status, and **AUTHORIZED** versus **UNKNOWN**. Adding a profile requires the owner to attest permission. Open networks are not implicitly trusted. Enterprise credentials must first be configured securely in Android Settings. BSSID pinning is optional and cannot defeat spoofing by itself. Network credentials are stored in an AES-GCM Android Keystore-encrypted file under `noBackupFilesDir`; no scan history is persisted.

Call `setForeground(true)` while the app is legitimately active and `setForeground(false)` on leaving the foreground. WorkManager provides constrained retry opportunities during background operation; Android Doze/OEM restrictions can delay delivery. Do not run an unrestricted background daemon or bypass battery policies. There is no guarantee of emergency delivery without connectivity. Surface queue rejection through a local alert/storage policy rather than pretending an event was sent.

## Priority and event delivery

Priority is emergency, doorbell, health, WebRTC signaling, thumbnail, then video. Each scheduler tick sends at most one 64 KiB ciphertext chunk, allowing a newly queued emergency to run before the next video chunk. An already-blocked network call cannot be recalled; the default transport call timeout is 30 seconds.

Use stable globally unique event/packet IDs and keep the encrypted packet immutable across retries. `enqueueMetadata` gzip-compresses JSON before recipient encryption. `MetadataBatcher` batches up to 32 health samples or 30 seconds of samples and applies backpressure if the encrypted queue rejects a batch. Call `flushIfDue` from the host health producer's timer and flush on producer shutdown; unflushed in-memory samples are not crash-durable. Do not put footage, credentials, locations, or personal identifiers in plaintext routing fields.

```kotlin
val eventId = java.util.UUID.randomUUID().toString()
val expiry = System.currentTimeMillis() + 24 * 60 * 60_000L
engine.enqueueMetadata(PacketKind.DOORBELL, eventId, eventJsonUtf8, expiry)
val thumbnailId = "$eventId:thumbnail"
engine.enqueue(PacketKind.THUMBNAIL, eventId, thumbnailBytes, expiry, packetId = thumbnailId)
engine.enqueue(PacketKind.VIDEO, eventId, videoBytes, expiry, thumbnailDependencyId = thumbnailId)
```

The video cannot transmit until the dependent thumbnail has a durable final endpoint ACK. Metered/unknown-cost, weak, unstable, or endpoint-unreachable connections defer video. Reliability requires a known RSSI of at least −70 dBm, 30 seconds of default-route stability, and a reported upstream bandwidth of at least 1 Mbps. Those are conservative heuristics, not throughput guarantees. Wi-Fi is never assumed unmetered.

Defaults bound the queue to 256 packets/16 MiB, each encrypted envelope to 4 MiB, and packet lifetime to seven days. The default encoder therefore accepts short video objects below approximately 4 MiB including encryption overhead; larger recordings need a host file-segmentation/upload integration before deployment. The module does not transcode, segment, or delete source camera recordings. Capacity rejection is explicit and never evicts existing emergencies to accept new work. Tombstones deduplicate delivered IDs until their retention expiry; backend idempotency is required across longer retention periods and recipient duplicates.

Uploads use recipient-encrypted signed binary envelopes over authenticated HTTPS. Durable ACKs persist contiguous ciphertext offsets and permit resumption after process death or handoff. The protocol requires an actual compatible backend; see [transport protocol](docs/transport.md). Authenticated binary WebSockets are available for encrypted live event exchange. Their volatile queue acceptance is **not delivery** and must not delete the durable event. Keep outbound event/signaling priority in the scheduler; do not bypass it with bulk direct WebSocket writes. Host-controlled WebSocket reconnects require fresh tokens and current route authorization.

## Optional Wi-Fi Aware and relays

`AwareController` checks feature support, permissions, and current availability. It uses opposite publisher/subscriber roles, an explicit authenticated per-peer allowlist, random pairwise secrets, a fresh HMAC challenge/response, secure per-session Wi-Fi Aware data paths, and bounded encrypted event framing. Discovery does not expose event plaintext or stable public device IDs. See [Aware integration](docs/aware.md).

Set `AwareController.Settings(optedIn = ownerPeerSharingEnabled, discoveryAllowed = engine.authorization.discoveryEnabled, role = chosenRole, initiatorPeerId = pairedPeerId)` and update it on owner consent changes. Both controls are required to start. Supply `CredentialSource`, `SecurityPolicy`, and `EncryptedEventReceiver` with actual authenticated peer enrollment and signature/destination checks; there is no permissive default implementation. If a peer disappears, retry encrypted messages from durable host custody, not the volatile socket queue.

`OpaqueRelay` and `RelayWire` provide a future-compatible opt-in store-and-forward protocol. Every peer and destination must be allowlisted and authenticated. Signed hop chains bind destinations, expiration, routing history, and hop limits; relay custody is bounded and replay-deduplicated. Bandwidth reservations and battery floors apply before transfer. Full video relay is deliberately disabled; thumbnails and encrypted event messages are eligible. A custody receipt means only that a relay persisted ciphertext. Keep the origin event until a separate authenticated final destination ACK arrives. Never supply recipient decryption keys to a forwarding relay. See [core and relay guide](docs/core.md).

Production relay quotas must use `FileRelayQuotaStateStore`, not the memory-only prototype option, so process restart cannot reset a bandwidth budget. Wi-Fi Aware frames and WebSocket events are limited to 64 KiB; host relay policy must refuse larger frames or implement reviewed fragmentation before using those transports.

Wi-Fi Aware, enrollment, and final relay receipt routing need integration with real FTW devices. This library is not a deployed cooperative network and does not assume any peer supplies internet access.

## Verification and deployment boundaries

See [test coverage and device acceptance plan](docs/testing.md) for executed tests and the eight requested connectivity scenarios. Automated unit tests simulate networking policy and verify crypto, queue durability, privacy controls, and relay rules; they do not establish real radio, captive-portal, backend, or multi-device behavior.

Before production deployment, run the real-device acceptance plan, deploy the protocol-compatible service, implement key/identity revocation and durable recipient ACKs, and review the custom envelope/relay integration. Keep credentials and payloads out of logs. Disable cleartext traffic in the host manifest and keep queue/config files excluded from backup. Android platform behavior and official API references are documented in [Android constraints](docs/android-platform.md).
