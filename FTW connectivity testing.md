# FTW connectivity testing

Run `./gradlew :core:test :android:testDebugUnitTest :android:assembleDebug` for the automated suite. The delivered build verification records the exact completed test count and build outputs. JUnit core tests exercise policy with deterministic clocks and fake transports; Robolectric tests exercise Android-side authorization storage, permission-independent readiness, and metadata batching. These are not a substitute for actual radios, real Android TLS/socket binding, backend durability, or owner sign-in.

## 1. No internet

Automated policy tests set internet validation or FTW endpoint reachability false and assert zero transmission while queued ciphertext is retained. Expiry cleanup must not mark events delivered. On a device, disable Wi-Fi/mobile connectivity, enqueue all event kinds, kill/restart the process, and verify queue recovery without plaintext payloads or credential logs. Restore no network and confirm no requests leave the device. Emergency delivery is not guaranteed while offline.

## 2. Authorized Wi-Fi

Automated tests check unknown versus explicitly authorized profiles, security/BSSID mismatches, redacted identities, persisted owner consent, and exact priority order. On a device, add an operator-approved WPA2/WPA3 profile, accept Android's app suggestion approval, and confirm Android alone selects it. Before approval, FTW must not transmit. With OS validation and a fresh service health probe, verify actual authenticated HTTPS delivery, durable ACKs, and queue deletion only after complete persistence.

## 3. Captive portal

Automated core gating sets `captivePortal=true` and asserts no event delivery. On a device, use an authorized test portal, including the case where cellular remains default. Confirm FTW identifies the authorized candidate portal where Android reveals its identity, opens only Android Wi-Fi settings on an owner tap, and does not bypass login or accept a login page as a successful health probe. The owner completes the system sign-in flow. FTW resumes only after validated internet and its own exact-204 TLS probe.

## 4. Weak Wi-Fi

Automated tests assert thumbnails/critical events may proceed on an approved reachable metered or unreliable link, but video waits for an unmetered reliable route and a delivered thumbnail. On a device, attenuate RSSI or limit bandwidth, then confirm reliability falls and video stops at a chunk boundary. A packet in a bounded in-flight call can finish; preemption is not instantaneous. Restore a stable good connection and verify video resumes from the last durable ciphertext offset.

## 5. Network handoff

Automated tests preserve retry state and resume offset through simulated handoff and store reopening. On devices, switch between two authorized networks, then between an authorized and an unknown/default cellular/VPN network. Disconnect during DNS, connect, upload body, and ACK parsing. Assert DNS and sockets remain tied to the captured approved network and never silently fall back. Revocation must prevent new connections and cancel in-flight channels. No bytes already sent on an authorized socket can be recalled.

## 6. Wi-Fi Aware availability

Hardware-independent tests check unsupported hardware and the opt-in/discovery opt-out gates. Real acceptance requires two compatible FTW Android devices in opposite publisher/subscriber roles. Test missing Nearby Wi-Fi/Location permissions, disabled Wi-Fi, availability disruption, valid pairwise credentials, an unknown peer, stale challenge replay, a mismatched secret, and peer loss mid-frame. Confirm secure NDP creation only after mutual authentication, encrypted bounded frames, no event plaintext in discovery, closed stale sessions, and no assumed internet access.

## 7. Relay loss

Core relay tests verify unknown peers/destinations, expired or modified signed routing, replay deduplication, custody persistence, quota/battery denial, and loss/retry behavior. Real acceptance needs authenticated participating devices with explicit owner opt-in, separate relay custody storage, and a compatible final-destination ACK path. Drop a relay after receiving a frame and before/after its custody receipt; restart it and confirm bounded duplicate handling and preserved origin ciphertext. A relay custody receipt must never be interpreted as final delivery. Restart during quota consumption and confirm the configured durable quota policy remains in force.

## 8. Reconnection and queued event delivery

Automated tests reopen the file queue with partial offsets, retry counters and tombstones, then deliver urgent events before thumbnails/video. On devices, enqueue several events offline, restart FTW, reconnect to authorized Wi-Fi, and verify eventual delivery under Android WorkManager constraints. Test Doze, process death, concurrent event production, full queue, disk-full/corrupt state, expired events, HTTP429, stale tokens, malformed/nondurable ACKs, server offset reconciliation, TLS/pin failure, and unexpected redirects. No error may mark rejected ciphertext as delivered. Queue backpressure must be visible to the host and trigger an appropriate local fallback.

## Security and production gates

Review authenticated enrollment, key isolation/rotation/revocation, pinned endpoint allowlists, backend tenant-scoped idempotency, recipient deduplication, durable signed final relay receipts, encrypted event size limits, and monitoring without sensitive logs. Test certificate rotation with backup pins and expired WebSocket credentials. Neither test code nor production transport may use trust-all TLS, password guessing, portal automation, public unknown relays, or internet assumptions for Wi-Fi Aware.

The source archive includes automated test sources and generated result summaries. Real-device radio, real portal, live TLS/WebSocket/backend persistence, and multi-device interoperability tests remain pending until the host application and enrolled devices are available.
