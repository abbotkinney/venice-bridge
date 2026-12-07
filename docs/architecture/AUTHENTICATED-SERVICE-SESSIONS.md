# Authenticated service sessions v1

**Status:** Mutual-authentication protocol core implemented. Runtime socket integration, service authorization policy, revocation refresh, and physical multi-device validation remain outstanding.

## Handshake
1. Initiator sends a signed hello with its enrolled NodeId, expected responder NodeId, ephemeral X25519 public key, and random nonce.
2. Responder verifies the initiator against local MembershipRegistry and returns a signed challenge with both identities, both nonces, and its ephemeral X25519 key.
3. Initiator verifies the responder, derives transcript-bound directional session keys, and returns a signed finish confirmation containing the session ID.
4. Responder verifies the finish signature and session ID before considering the handshake complete.

Authentication is not authorization. The application must separately check whether the authenticated NodeId may access the requested service and operation. Enrollment alone grants no service permission.

## Cryptographic properties
- Ed25519 authenticates both identities and binds the handshake transcript.
- Ephemeral X25519 creates a fresh shared secret per handshake.
- HKDF-SHA256 derives a session ID and distinct directional keys.
- Key derivation binds both identities, ephemeral keys, nonces, and signatures.
- Non-contributory X25519 shared secrets are rejected.

## Runtime integration contract
- Run over an established transport; never connect solely because an advertisement exists.
- Enforce timeouts, packet-size limits, per-peer rate limits, and bounded pending handshakes.
- Refresh membership/revocation state; terminate sessions when a peer is revoked.
- Authorize each service and operation after authentication using least-privilege scopes.
- Protect frames with an AEAD record layer using directional keys and unique per-direction nonces/counters. Bind session ID, direction, sequence, and message type as associated data. Never reuse a nonce with a key.
- Persist replay state where restart could permit replay; re-key before counter exhaustion.
- Never log or persist plaintext session keys.

## Non-goals
This module does not open sockets, implement the production AEAD record layer, or bypass the transport abstraction. Runtime integration and physical two-device validation remain separate milestones.
