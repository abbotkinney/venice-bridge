# Venice Bridge identity, privacy, and communications architecture

Status: architecture contract for implementation. This document does not claim encryption or anonymity is implemented.

## Design rules

1. One cryptographic foundation; independent application modules.
2. The mesh transports opaque frames. It does not decide who a person is.
3. The Proof of Prudence ledger records only selected, meaningful, verifiable claims.
4. Ordinary content, contact graphs, presence, and location are not ledger data.
5. Each application chooses its own pseudonym and disclosure policy.
6. Transport adapters must be replaceable without changing application identity or payload semantics.

## Identity model

Keep these identifiers distinct:

- Device key: long-lived Ed25519 keypair held in OS secure storage where available. The public key proves control of a key, not a civil identity.
- Node ID: compact routing/enrollment identifier derived or assigned under a documented collision-resistant rule. It is not a username and should not be displayed as one.
- Membership credential: proof that a key is admitted to a particular community or service, with scope, expiry, issuer and revocation information.
- App pseudonym: per-module handle or pairwise identifier. BeachBoard, direct messaging, bands, and events must not automatically share a public stable identifier.
- Display handle: user-selected name, which is not an authentication credential.

Never use a mesh frame source field or a user-supplied actor byte array as proof of identity. An event that affects permissions, moderation, votes with anti-abuse guarantees, or membership must be authenticated against a credential and the applicable policy.

## Privacy profiles

Profiles are policy presets, not different cryptographic algorithms:

- Community: stable community pseudonym; authenticated public contributions; private messages encrypted end-to-end.
- Private: pairwise or module-specific pseudonyms; minimum profile disclosure; encrypted direct and group communication.
- Anonymous participation: no stable public author identifier on ordinary activity. Use privacy-preserving rate limits or scoped anonymous credentials if authorization is required. Do not claim protection against traffic analysis.
- Emergency: explicit user-selected disclosure for SOS (for example callback route and optional location). The default must not silently publish a person's location or identity.

A profile may be selected per module or conversation. Users must be able to see what a recipient, relay, and community operator can learn.

## Cryptographic building blocks

Use established, maintained Rust implementations; do not invent primitives or hand-roll curve arithmetic.

- Ed25519: signatures and device-key authentication.
- X25519: authenticated key agreement, bound to verified identities/credentials to prevent man-in-the-middle attacks.
- HKDF-SHA-256: derive independent keys with explicit protocol/domain labels.
- ChaCha20-Poly1305 (or a reviewed AEAD construction): encrypt and authenticate message payloads.
- Random nonces or a rigorously specified per-key nonce counter; never reuse a nonce with the same key.
- Key rotation, device loss/recovery, replay protection, and group rekeying are protocol requirements, not optional polish.

Encryption is not anonymity. Relays may still observe sender/recipient routing IDs, timing, sizes, hop patterns, and radio/network identifiers. Minimize metadata, avoid unnecessary stable IDs, and document each transport's visibility.

## Compact wire contract

- Keep the existing mesh envelope small and versioned.
- Put a compact application message type and flags in each payload; do not repeat public keys or full certificates in every frame.
- Establish credentials and keys once per session or epoch; use compact credential/key references thereafter.
- Use bounded integer encodings and strict maximum lengths. Reject oversized, malformed, expired, or replayed messages before expensive processing.
- Separate immutable event ID from authenticated author identity. Event IDs must follow the mesh sender/counter contract and persist the counter safely across restarts.
- Use protocol version/domain separation for signatures, key derivation, and ciphertext.
- Unknown optional fields may be skipped only where the codec explicitly defines safe forward compatibility.

The current BeachBoard payload is capped at 1024 bytes, but its body constants and the frame registry need alignment. The registry's max_payload is advisory today; application decoders must enforce hard bounds. Do not claim end-to-end encryption until authenticated encryption is integrated and tested.

## Communications modules

### BeachBoard
Public/community bulletin feed. Posts, replies, votes, and resolutions are independent immutable gossip events. It is not a private inbox and must not carry private message bodies, call signaling, or SOS conversations.

### Direct messaging
Use directed mesh message frames for routing, but wrap application content in an end-to-end encrypted envelope. A message envelope identifies a recipient key/credential reference, conversation epoch, message counter, and ciphertext. The relay should not need the plaintext or decryption key. Delivery receipts are optional and should disclose no more than necessary.

### Groups: bands, clubs, teams
A group module owns membership invitations, acceptance, roles, and group key epochs. An invite is a signed, scoped invitation; joining requires explicit acceptance. Membership changes rotate the group encryption key so removed members cannot decrypt future messages. Public group listings are opt-in.

### Events and meetups
An event module owns event details, RSVP/confirmation, capacity, cancellation, and optional check-in. A free-bike meetup confirmation is an event response, not a BeachBoard vote and not a ledger entry by default. Exact location/time visibility is controlled by the event owner and participant.

### SOS
A dedicated priority message class, not a BeachBoard post. It needs explicit recipient/relay policy, expiry, deduplication, acknowledgement/escalation, and user-controlled disclosure. Do not assume mesh delivery is guaranteed. Distinguish an SOS broadcast from a private emergency message.

### Voice
A separate signaling and media module. Call setup uses authenticated, encrypted signaling; media uses its own end-to-end protected transport. Do not put audio or call contents on the ledger. Calls may use local peer-to-peer paths with relay fallback according to policy.

## Ledger policy

Ledger entries are opt-in by policy and should be rare. Appropriate candidates:

- membership admission, scoped credential issuance, and revocation;
- key/authority changes where a durable audit trail is required;
- moderation decisions and appeals, with minimized subject references;
- selected custody or final-delivery claims when an independently signed receipt matters;
- selected event/group administrative decisions if participants need verifiable proof.

Do not ledger:

- ordinary posts, replies, votes, private messages, contact lists, presence, call metadata/audio, or precise location;
- raw device identifiers, public keys, or stable cross-module pseudonyms unless the specific audit purpose requires them;
- encryption keys, recovery secrets, or plaintext personal data.

A ledger record should contain a compact action code, policy version, pseudonymous subject commitment/hash, outcome, and references to separately held evidence. Hashing low-entropy personal data does not anonymize it; use random salts or keyed commitments where appropriate. Keep evidence off-ledger and access-controlled. A signature proves who signed a claim, not that the claim is true. Corroboration is required for claims that need independent proof.

Before writing an entry, answer: What dispute or security decision will this record help resolve? Who can read it? How long must it persist? Could a short-lived receipt or local audit record do the job instead? If no clear answer, do not ledger it.

## Future Tor / .onion transport

Treat Tor as a transport adapter, not an identity system or encryption replacement.

- Define a transport interface so local Wi-Fi, Ethernet, LoRa gateways, VPN, and future Tor onion-service paths can carry the same authenticated encrypted application envelopes.
- A future onion service may expose a rendezvous/bootstrap endpoint without publishing a residential IP. It does not hide all metadata from every observer and does not make an application anonymous by itself.
- Keep onion-service address discovery, service authentication, and user identity separate.
- Do not hard-code .onion addresses into identity keys or ledger records.
- Plan for intermittent connectivity, higher latency, message size limits, and bridge/bootstrap configuration.
- Do not route local community traffic through Tor by default; make it an explicit remote-connectivity option.
- Never claim the current code supports Tor until a transport adapter, configuration, tests, and operational documentation exist.

## Implementation phases

1. **Contract and boundaries:** document identity domains, app boundaries, ledger rules, transport interface, threat model.
2. **Identity and credential module:** key enrollment, scoped membership, revocation, pairwise/app pseudonyms, persistent event counters.
3. **Crypto envelope:** authenticated X25519 setup, HKDF key separation, AEAD payloads, replay/nonce safety, key rotation.
4. **Messaging:** encrypted direct messages and receipts; no plaintext fallback without an explicit insecure-mode warning.
5. **Group and event modules:** invitations, acceptance, group key epochs, RSVP/confirmation and access controls.
6. **SOS and voice integration:** priority delivery policy and authenticated call signaling/media.
7. **Ledger adapter:** allowlisted event types only; signed/corroborated evidence; no automatic content logging.
8. **Transport adapters:** local transports first; future Tor onion service behind the same transport interface.
9. **Verification:** unit/property tests, malformed-frame fuzzing, replay tests, key-loss/revocation tests, multi-peer offline sync tests, and independent cryptographic review before production.

## Current implementation caveats

- Proof of Prudence currently provides Ed25519 signatures, enrollment, evidence receipts, and a local trust registry. It does not provide payload encryption, anonymous credentials, or production-grade revocation distribution.
- BeachBoard currently has an unauthenticated actor field for votes and 32-bit display handles. Treat its feed as an experimental local projection, not an abuse-resistant authenticated service.
- Mesh T_MSG is directed transport, not end-to-end encrypted messaging.
- T_SOS is a distinct mesh frame type, but its complete privacy, acknowledgement, expiry, and escalation policy is not yet implemented.
- The current mesh source ID/counter is 56 bits. Event ID allocation must be tied to a persistent node source/counter allocator before deployment.
- The current registry's payload limits are advisory. Hard enforcement and per-type tests are required.
- No Tor/.onion adapter is implemented.


## Initial Rust implementation status

The first shared primitives are now present in `identity.rs`:

- `DeviceIdentity` wraps an existing Ed25519 signing key and derives the same compact NodeId rule used by the current Proof of Prudence implementation.
- Application event signatures include a domain label, bounded scope label, NodeId, event ID, and payload. Verification checks the public-key-to-NodeId binding.
- `scoped_pseudonym` derives a 128-bit module-scoped pseudonym from a caller-provided 32-byte secret using HMAC-SHA-256. The secret must be generated and protected by the platform; this function does not create or persist it.
- `EventIdAllocator` follows the mesh 32-bit source plus 24-bit counter layout. Its source is explicitly provisioned, not silently truncated from a 128-bit NodeId. The caller must persist the counter atomically and provision unique source values.

`ledger_policy.rs` adds a typed allowlist. It denies Board posts/replies/votes, direct and group messages, RSVPs, presence, call metadata/media, SOS content, and location by default. It allows only selected membership, authority, moderation, custody, delivery, and administrative audit classes. This is a policy decision function, not yet wired to every ledger append path; callers must enforce it before constructing ledger records.

These are foundational primitives, not a complete security release. There is still no X25519 session establishment, AEAD encryption, replay window, distributed credential issuance/revocation, secure-storage adapter, anonymous credential system, or Tor transport. The event-ID allocator is not crash-safe until the host application persists its snapshot correctly. The Rust workspace build and tests must pass in CI before these additions are treated as verified.
