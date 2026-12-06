# PoP API Transport Profiles and Security Integration

Status: implementation baseline; not a production security certification.

## Design rule — transport independence and minimum necessary disclosure

Venice Bridge application semantics MUST NOT depend on a particular transport. Devices MUST exchange only the minimum information required for an operation, using authenticated messages, bounded resource consumption, replay-aware processing, and transport-appropriate framing. Encryption, identity, and authorization MUST remain independent of the underlying network. Full-featured and constrained transports MUST interoperate without weakening security. Reachability, discovery, a mesh route, or presence in a locator list MUST NOT confer identity, membership, trust, or authorization.

## Naming and boundary

pop_api_binary is a PoP API transport codec, not a secure wire protocol. Its 12-byte header provides framing and parsing bounds only. It does not provide confidentiality, sender authentication, authorization, forward secrecy, or replay protection. Security envelope and compact framing are separate layers. Canonical ledger bytes remain unchanged.

## Profiles

| Profile | Links | Framing | Policy |
|---|---|---|---|
| Full | Wi-Fi, Ethernet, local bridge | Existing 12-byte header | Larger bounded payloads; use secure envelope for private/authenticated operations |
| Constrained | BLE, small MCU links | 8-byte compact header | Explicit transport byte ceiling; reject over-limit messages |
| Mesh | LoRa / Meshtastic | Constrained profile plus radio adapter | Minimize metadata; relay ciphertext; fragmentation requires a separate authenticated design |

Compact header: PC magic (2), version (1), message type (1), payload length (u16 LE), flags (u16 LE, zero in v1). Default maximum frame is 224 bytes; adapters MUST pass the actual lower transport limit. Batch types remain unsupported. No implicit truncation or fragmentation.

## End-to-end identity and encryption

The secure envelope design binds the existing Ed25519 Enrollment / NodeId identity to a certified X25519 recipient key. It uses a fresh ephemeral X25519 key per message, HKDF-SHA-256 domain separation, ChaCha20-Poly1305 AEAD, an Ed25519 sender signature over metadata and ciphertext, and a random 128-bit message ID. Sender encrypts directly to recipient; relays need not decrypt. Recipient verifies sender enrollment and signature before decrypting. Recipient key certificates must be distributed through an authenticated membership view; a trusted NodeId locator list is insufficient.

A one-message derived AEAD key may use a fixed nonce only because the key is used exactly once. Never reuse an ephemeral secret or derived key. Device signing seeds and X25519 private keys belong in Android Keystore, secure element, TPM, or OS-protected storage; never source or plaintext config. Authentication identifies the signer; authorization remains a separate policy decision.

The replay helper is bounded and in-memory. Production handling of non-idempotent requests MUST persist accepted message IDs (or a durable per-sender replay window) atomically with application effects. Key epochs and revocation must be enforced against authenticated membership state.

## Constrained-device caveat

The compact header saves four bytes versus the full header. Cryptographic metadata, AEAD tag, and identity signature are much larger than that saving. It is therefore false to claim every encrypted API request fits in one LoRa packet. Radio adapters must reject oversize operations or use a separately specified authenticated fragmentation/reassembly protocol. Do not fragment ciphertext with unbounded reassembly.

## Production gates

1. Persist device keys in platform secure storage.
2. Publish and verify encryption-key certificates through authenticated membership snapshots; enforce epochs and revocation.
3. Persist replay protection atomically with application effects.
4. Specify bounded authenticated LoRa fragmentation if needed.
5. Define per-message authorization and policy-version checks.
6. Run fuzzing, property tests, cross-implementation vectors, dependency audit, and full workspace CI.
7. Review nonce/key uniqueness, downgrade, rotation, replay, metadata leakage, and denial-of-service bounds.

Until these gates pass, call this an implemented codec plus cryptographic envelope primitive, not a production-ready secure wire protocol.

## Durable replay implementation

The Rust envelope module provides `FileReplayStore`, which uses an atomic create-new claim keyed by (sender NodeId, message ID), writes a version marker, and syncs the claim before returning acceptance. It survives process restarts and treats an existing claim as a replay. The storage directory must be private to the device identity. This filesystem primitive is not a substitute for a database transaction coupling a replay claim to a non-idempotent application effect; use a transactional store for that stronger guarantee. The in-memory `ReplayGuard` remains test/development-only.

## Platform key lifecycle boundary

The current `DeviceKey` implementation is a software-held X25519 secret. The Rust core does not itself integrate Android Keystore, Secure Enclave, TPM, or a secure element. Platform adapters must generate and retain the X25519 private key in platform-protected storage and expose a non-exporting key-agreement interface before a deployment can claim hardware-backed key protection. The Ed25519 identity signing seed has the same platform-storage requirement. Certificate epochs are metadata until an authenticated membership snapshot supplies a current-epoch and revocation policy; do not accept an arbitrary epoch as proof of freshness.

## Authenticated key directory and transactional processing API

The secure-envelope module exposes `AuthenticatedKeyDirectory`, `seal_authorized`, and `open_authorized`. The directory abstraction must be backed by a verified membership/key snapshot and enforce recipient-key equality, current key epoch, and revocation. The low-level `seal` and `open` functions remain cryptographic primitives and do not independently enforce revocation or key freshness; application code should use the authorized entry points.

For non-idempotent operations, `open_and_commit` uses the `MessageTransaction` contract. A production implementation must atomically persist the (sender NodeId, message ID) replay claim and the application effect in one durable transaction. The filesystem replay store remains a durable standalone replay primitive, but cannot by itself guarantee exactly-once application effects across a crash between claim and effect.

## Platform adapter interface boundary

The repository currently has no Android application module at the expected `android/app` path. Hardware-backed key custody is therefore not implemented here. The Android integration must supply non-exporting signing and X25519 key-agreement operations backed by Android Keystore where supported, persist enrollment/certificate metadata separately from private key material, and expose only public keys and signatures/shared-secret operations to the Rust core. Never serialize private key bytes into configuration, logs, or bridge telemetry.
