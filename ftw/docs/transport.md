# FTW Android secure transport

`SecureTransport` implements the immutable core `PacketTransport` contract. It sends recipient-encrypted, authenticated ciphertext over HTTPS, supports resumable durable uploads, probes an app-owned TLS endpoint, and offers a binary-only encrypted WebSocket channel. **The backend, credential provisioning service and recipient key provisioning are not implemented here.** This implementation does not claim live-server or real-device tests.

## Host integration and authorization boundary

Public types live in `com.ftw.connectivity.android`:

- `NetworkProvider { currentAuthorizedNetwork(): Network? }`: a fast, thread-safe, nonblocking provider returning only the **currently owner-approved OS default network**, or `null`. It must independently recheck consent, default identity, OS internet validation, captive-portal/blocking state and the host's transport policy. Never search for another network or return an arbitrary remembered Wi-Fi network.
- `TransportTokenProvider.freshToken(network, audience, purpose)`: provision a fresh audience-scoped bearer token. `TransportTokenPurpose` distinguishes `UPLOAD` and `EVENTS`.
- `ShortLivedAccessToken(value, issuedAtMillis, expiresAtMillis)`: a redacted `toString`; no transport logging.
- `SecureTransportEndpoints(uploadByDestination, events, reachability)`: exact allowlisted `HttpUrl`s; all require HTTPS and forbid userinfo, query strings and fragments. `packet.destination` is an opaque, exact map key, **never a packet-supplied URL**. WebSocket configuration uses an HTTPS URL that OkHttp upgrades to WSS.
- `SecureTransport(...)`: implements `send(packet, maxChunkBytes)` and `Closeable`. Also exposes `probeEndpoint(network): Boolean`, `openEvents(listener): EventConnection?`, `onNetworkChanged()` and `close()`.
- `EventConnection.sendCiphertext(bytes): Boolean`, `close()`; `EncryptedEventsListener` has `onOpen`, `onCiphertext`, `onClosed` and sanitized `onFailure` callbacks.

The constructor has distinct `networkProvider` (delivery/WSS) and `probeNetworkProvider` (pre-endpoint-reachability gate). The latter defaults to the former for hosts without separate gates. With `ConnectionMonitor`, wire `deliveryNetwork()` for delivery and `approvedNetwork()` for probes. The probe additionally checks that its supplied `Network` equals the provider's current approved network. This avoids a circular dependency: probing does not require a prior successful endpoint probe, but it still requires approval and OS validation.

Example host-owned wiring (do not start the monitor until both objects exist):

```kotlin
import com.ftw.connectivity.android.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.HttpUrl.Companion.toHttpUrl

lateinit var transport: SecureTransport
val monitor = ConnectionMonitor(
    context = applicationContext,
    authorization = authorizationStore,
    probe = EndpointProbe { network -> transport.probeEndpoint(network) },
    onRouteInvalidated = { transport.onNetworkChanged() }
)
transport = SecureTransport(
    endpoints = SecureTransportEndpoints(
        uploadByDestination = mapOf(
            "primary" to "https://api.example.invalid/v1/ciphertext".toHttpUrl()
        ),
        events = "https://api.example.invalid/v1/events".toHttpUrl(),
        reachability = "https://api.example.invalid/v1/reachability".toHttpUrl()
    ),
    networkProvider = NetworkProvider { monitor.deliveryNetwork() },
    probeNetworkProvider = NetworkProvider { monitor.approvedNetwork() },
    tokenProvider = hostTokenProvider
)
monitor.start()

// Inside a suspend host worker/scheduler; send is intentionally synchronous.
val result = withContext(Dispatchers.IO) { transport.send(packet, 64 * 1024) }
val events = withContext(Dispatchers.IO) { transport.openEvents(hostEventListener) }
// Only ciphertext envelopes; true is queue acceptance, not delivery acknowledgement.
val queued = events?.sendCiphertext(encryptedEvent) == true

// On teardown, stop reconnect/worker tasks too. Keep callback wiring alive during monitor.close().
monitor.close()
transport.close()
```

`example.invalid` is illustrative and has no implemented service. Provision real endpoints and keys out of band. There are no application globals, discovery-selected server URLs, injected HTTP clients or transport-owned Android network callbacks.

`send`, `probeEndpoint` and `openEvents` reject main-thread execution with `IllegalStateException`; use `Dispatchers.IO` or a dedicated blocking worker. Synchronous token provisioning runs on that same worker. Providers must not synchronously call back into this transport. Listener callbacks may run on OkHttp threads **or the thread closing/invalidation the transport**; dispatch UI work yourself and keep callbacks short. Exceptions thrown by listeners are suppressed without logging.

### Route changes and TOCTOU handling

Both DNS resolution (`Network.getAllByName`) and TCP sockets (`Network.socketFactory`) are bound to the same authorized `Network` lease. There is **no `Dns.SYSTEM`, process-default socket factory, process-wide binding, direct cleartext connection, system proxy, alternate-network fallback or automatic retry**. Per-role pools are not shared across network leases. The socket factory checks authorization before and after creation and tracks sockets so retirement can forcibly close active connections as well as pooled ones. Application and network interceptors recheck the lease before request processing/writing; DNS checks before and after resolution.

Call `onNetworkChanged()` immediately on default-network change, owner revocation, blocking, validation loss, captive-portal transitions, identity change, or any other loss of a delivery gate. It invalidates both delivery and probe generations, cancels active/pending HTTP calls, evicts pooled connections, closes tracked sockets and aborts WebSockets with cleared backlogs. This hook deliberately invalidates even when Android returns the same `Network` object. New operations can rebind only after the providers return a newly approved default. Repeated calls and `close()` are safe; `close()` permanently forbids reopening.

No bytes can be recalled after a previously authorized socket has transmitted them. A default-network race cannot cause fallback onto the new network because the old socket/DNS remain bound to the captured network; nevertheless the explicit invalidation callback is necessary to promptly stop an in-flight connection when consent or a gate changes. Do not treat an old `ConnectivitySnapshot` as authorization for a new socket. The host must coordinate gate state with invalidation, and must avoid briefly returning a revoked network during a consent update.

## HTTPS resumable ciphertext protocol (backend requirement)

### Request

Use the exact configured upload URL with `PUT`, `Content-Type: application/octet-stream` and `Accept: application/json`. Authentication is **only** `Authorization: Bearer <token>`. No cookies, query tokens or HTTP/proxy authenticators are used. Redirects, including same-origin HTTPS redirects, are not followed.

Headers:

| Header | Meaning |
|---|---|
| `Idempotency-Key` | Stable `QueuedPacket.id`, reused across every chunk, retry and reconciliation |
| `X-FTW-Packet-Id` | Same stable packet ID |
| `X-FTW-Event-Id` | Stable associated event ID |
| `X-FTW-Packet-Kind` | Exact core enum wire name, e.g. `EMERGENCY` or `VIDEO` |
| `X-FTW-Ciphertext-Offset` | Starting ciphertext byte offset as a nonnegative decimal integer |
| `X-FTW-Ciphertext-Length` | Immutable total ciphertext byte length |

Packet/event IDs are 1–128 characters from `[A-Za-z0-9._:-]`; pre-provision compatible IDs. The destination key must exactly match the allowlist. Empty ciphertext, an out-of-range offset, an expired packet or nonpositive chunk limit is rejected locally. The sender snapshots the current chunk, not the whole packet. Queued payloads and metadata must remain immutable while sending.

The body contains **only** ciphertext bytes `[offset, offset + chunkSize)`. Each invocation transmits at most `min(maxChunkBytes, 65,536, remainingCiphertextBytes)`. Neither plaintext footage nor thumbnails, event JSON, recipient keys or credentials are included in this body. Encryption/authentication must precede enqueueing; the transport cannot determine whether arbitrary bytes are actually ciphertext. An invocation at `offset == totalLength` sends a zero-length finalization request, requiring a durable complete ACK.

The backend must scope idempotency to the authenticated tenant/device/recipient and bind the stable ID to immutable event ID, kind, ciphertext total length and ciphertext content. Reusing an ID for different content/metadata must never overwrite or silently accept another packet. Backend persistence must be crash-durable before ACK; final ACK requires complete validated ciphertext persistence, not merely a memory/network buffer. Partial chunks and idempotent retries must commit atomically. The host should serialize sends per stable packet ID and preserve the same encrypted payload across retries; re-encrypting creates different ciphertext and requires a new ID.

### Durable response

A successful response is **exactly HTTP 200 or 201**, `Content-Type: application/json` with UTF-8 and this complete, flat JSON object (field order irrelevant):

```json
{"id":"packet-123","offset":65536,"complete":false,"durable":true}
```

The ACK body is capped at 4,096 bytes. There must be exactly these four fields, no duplicate/unknown fields or trailing JSON; field types must be string, integer JSON number, boolean, boolean. `offset` rejects quoted values, fractions, exponent notation, negative values and overflow. `id` must match the request, `durable` must be `true`, offset must be within the total ciphertext length, and `complete` must be **exactly equivalent to `offset == totalLength`**. For a normal 200/201, offset must equal the requested chunk end; partial acceptance is not a valid success in this protocol. A malformed, inconsistent or nondurable ACK never advances the local offset.

`SendResult.Accepted(nextOffset, complete)` means those bytes have a validated, durable backend ACK. The host persists `nextOffset` before sending again and deletes/tombstones the encrypted packet **only** after `complete == true`. WebSocket acceptance never substitutes for this ACK. Local store transactionality and recovery belong to the durable queue/scheduler.

### HTTP 409 reconciliation

HTTP 409 means a resumable-offset conflict, **not** an id/content collision. Return the same strict JSON schema giving the authenticated backend's durable contiguous ciphertext offset for that stable packet ID. An incompatible immutable ID/content collision instead returns a permanent 400/422 response without a success ACK.

The sender accepts a reconciled offset only if all durable ACK checks pass and it is **no greater than the end of the just-submitted chunk**. This permits a duplicate chunk ACK, or a bounded rewind when the server reports less committed data, but never skips ciphertext that this invocation could not have submitted. A reconciled incomplete offset equal to the attempted start yields `Retry()` rather than a no-progress `Accepted`. A lower offset is returned as `Accepted(lowerOffset, false)` to explicitly replace the local resume position; the host store must support authoritative rewind. A complete ACK is accepted only at the exact ciphertext total. If backend offset is farther ahead (e.g. concurrent writers), fail closed and require host/backend diagnosis, not an arbitrary fast-forward. Serialize writers to prevent this situation.

### Error policy

- `408`, `425`, `429`, `500`, `502`, `503`, `504` and other `5xx` except `501`/`505`: transient `Retry`. Socket/timeouts/cancellation/no authorized network/unavailable token likewise return `Retry` without an invented offset.
- `429` and transient HTTP errors honor valid `Retry-After` delta-seconds or RFC-1123 HTTP dates. Past dates yield zero; absent/malformed values yield `null`; delays are clamped to 24 hours. The host must apply bounded exponential backoff with jitter and packet expiry/attempt limits even when no server delay exists.
- `401` yields `Retry`, so the next attempt invokes fresh credential provisioning. TLS trust/pinning/handshake/protocol failures also yield `Retry`, preserving durable ciphertext while the host repairs provisioning/network trust; verification is never weakened and no bytes are ACKed. Apply host backoff/expiry limits rather than a tight loop.
- `403`, all redirects, `501`/`505`, other unexpected statuses, invalid packet/token metadata, and malformed/mismatched ACKs yield permanent `Rejected` with a sanitized reason. Unexpected `2xx` (including `204`) are not durable upload successes.

`Rejected` is a policy/protocol failure, not proof of delivery. Surface provisioning/server/configuration errors without logging sensitive material. A host may quarantine/re-provision rather than silently discard critical ciphertext, subject to its expiry/storage policy. Never mark rejected footage delivered. HTTP error bodies, server exception text and server WebSocket close reasons are neither logged nor surfaced.

## Reachability protocol

Configure one exact app-owned `reachability` HTTPS endpoint. It must implement the selected `HEAD` (default) or `GET` method and return **exactly HTTP 204** when the actual FTW service is healthy/reachable. It requires no bearer credentials. Other statuses, including 200 login pages, 3xx redirects and captive-portal pages, are unreachable. The transport does not fall back from HEAD to GET; configure GET explicitly if the backend does not implement HEAD.

Probing requires the supplied `Network` to still be the approved, validated, nonportal default. DNS and TLS sockets are bound to that network, with normal trust/hostname checks and the same optional pins. The default entire-call timeout is 5 seconds, configurable from 1 ms to 30 seconds. No client cache is configured; requests send `Cache-Control: no-cache, no-store` and `Pragma: no-cache`. The service and any CDN must disable caching and return 204 based on current health. Do not probe public connectivity services, portal URLs or user-supplied destinations, and never send app credentials to unapproved networks. Probe success is not a replacement for owner approval or TLS authentication.

## Authenticated encrypted WebSocket protocol

The exact configured events URL accepts a WSS upgrade authenticated using the `Authorization` header. Query credentials, plaintext WS and redirects are forbidden. The backend must verify token signature, issuer, audience, tenant/device binding, purpose/scope and expiration **before** replying HTTP 101. OkHttp verifies the upgrade, TLS certificate, hostname and configured pins before `onOpen`; queued binary events are flushed only after a 101 callback and a current delivery-network check. A failed/rejected upgrade sends no application events.

`freshToken` is invoked for every handshake and upload attempt, only after a delivery lease exists, and the lease is checked again afterward. Tokens must be issued no more than 30 seconds ago, have a total issued-at-to-expiry lifetime of at most 5 minutes, and have at least 5 seconds remaining. Future-issued, malformed, oversized (>4,096 characters) or stale tokens fail closed. Provision RFC-6750-compatible header-safe bearer values. Local timestamp checks are sanity checks, not token verification: the backend enforces signed claims. Keep clocks synchronized and return newly minted tokens rather than recycling an old event token. Any provider provisioning I/O must itself use the passed approved `Network` for both DNS and sockets; the transport cannot control I/O hidden inside a callback. Provisioning must never bypass network consent, trust or pinning. Provision and protect device/recipient keys in the host; do not store plaintext secrets in logs or URLs.

The application data channel is **binary-only recipient-encrypted authenticated envelopes**. The server routes opaque bytes, and recipients validate/decrypt outside this class. Unencrypted JSON and footage must never be passed to `sendCiphertext`. Transport TLS does not replace recipient encryption. Incoming binary messages must be nonempty and at most the configured event size; incoming text messages fail the channel without forwarding/logging text. OkHttp assembles incoming frames before callback, so the backend must also enforce strict frame/message limits to avoid abusive inbound allocation.

Defaults: maximum event = 64 KiB; pre-open backlog = at most 32 events and 256 KiB; post-open OkHttp queued bytes = at most 256 KiB; maximum concurrent channels = one (`maxEventConnections`, configurable 1–8). Size and backlog limits are configurable within bounded ranges. `sendCiphertext` returns false if full, closed or unauthorized; keep/retry the encrypted envelope in host-owned durable storage. `true` means queued in volatile memory **only**, not delivered, authenticated by the recipient or persisted. Require encrypted application ACKs/idempotent event IDs for at-least-once resend semantics. A connection loss/close clears pending events and cancels the socket rather than draining application bytes after closure. Ping interval is 20 seconds; the host decides if/when to reconnect and always calls `openEvents` again for a fresh token. There is no internal reconnect timer or infinite backlog. Close superseded connections before opening replacements.

Each connection has a finite coroutine expiry timer, started at handshake setup, that cancels the socket, clears backlog and emits sanitized `credential_expired` when its credential expires. Expiry is also checked before opening, sending and delivering incoming ciphertext; a backwards wall-clock adjustment cannot extend a connection indefinitely because the timer is bounded by the original short lifetime. Closing/invalidation cancels the per-connection timer, and transport teardown cancels its private coroutine scope. The backend must independently reject expired/revoked credentials and close expired/revoked sessions. The host reopens with a fresh token if needed, only while `deliveryNetwork()` remains valid; the transport does not reconnect itself. Stop reconnect loops during teardown or consent revocation.

## TLS and provisioning duties

Only TLS 1.2/1.3 connection specs are enabled. Android platform trust and OkHttp hostname validation remain intact; there is no custom trust-all manager, hostname bypass, cleartext fallback or shared caller-configurable interceptor/client. `CertificatePinner` is optional and applied on top of platform trust, including reachability and WSS. Provision correct SHA-256 SPKI pins for every endpoint host with backup/rotation pins and a recovery plan. A pin is not a substitute for a valid trusted certificate. Apps must also disable cleartext in their manifest/network security policy; transport URLs independently prohibit it.

Host duties include endpoint allowlisting, recipient encryption/key management, signed credential provisioning, per-network consent/default gating, immediate invalidation callbacks, durable ciphertext storage and ACK offset transactions, bounded queue/backoff/expiry policy, UI lifecycle handling, encrypted event ACKs, clock synchronization, and backend deployment/monitoring. HTTP metadata (IDs/kinds/lengths) is TLS-protected but is not recipient-encrypted; treat it as sensitive and avoid adding plaintext camera/location/user metadata. Do not install HTTP/body logging interceptors or log packet bodies, tokens, server text or exception messages.

## Verification status and recommended tests

The implementation compiled successfully with `JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64 ./gradlew :android:compileDebugKotlin --no-daemon` using the project's Kotlin 2.0.21, AGP 8.7.3, compile SDK 35, min SDK 29, Java 17 and OkHttp 4.12.0 configuration. Local TLS/MockWebServer tests were not run in this subtask. **Real-network TLS/WSS handshakes, actual Android network binding, certificate pin rotation and production backend persistence tests remain pending.** Compilation is not evidence of those behaviors.

A plain JVM `MockWebServer` cannot exercise real `android.net.Network` DNS/socket binding or Android's platform trust. With Robolectric/custom Network shadows plus a locally trusted test CA, independent local TLS tests can cover valid/malformed/duplicate ACKs; bounds and finalization; 409 rewind/duplicate/future offsets; 429 delta/date/malformed Retry-After; redirect refusal; stale/missing/wrong-purpose credential provisioning; binary-only WSS upgrade ordering/backpressure/close; unknown-network gating and cancellation races. Keep trust overrides/shadows in test code, never add a production trust bypass or injectable arbitrary client. Real-device/instrumented tests remain required for approved-default changes during DNS/connect/write, consent revocation, captive portals, API 29–35 behavior and transport trust/pinning under actual Android networking. No extra test source or build files are changed by this transport task.
