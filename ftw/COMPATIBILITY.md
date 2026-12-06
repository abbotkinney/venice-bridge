# FTW compatibility contract

## Status

This branch imports the original FTW Ring / FTW Neighborhood implementation into `ftw/` as a separately reviewable compatibility boundary. It does not claim that the Rust mesh, Rust transport, Rust identity layer, or checkpoint layer is wire-compatible with FTW.

## Canonical security invariants

The imported Kotlin code remains authoritative until a replacement passes equivalent tests. A migration must preserve recipient-side AES-256-GCM encryption, canonical authenticated headers, device signatures, explicit key provisioning, unknown/revoked-key rejection, immutable packet IDs, durable queue recovery, bounded parsing, replay tombstones, authenticated relay hops, relay opt-in, destination allowlists, quota persistence, and the distinction between relay custody and final endpoint delivery.

The Android transport must continue to require an explicitly approved network, a fresh endpoint reachability check, HTTPS-only endpoints, scoped short-lived tokens, no redirects, no URL credentials, bounded event queues, and durable host custody outside the volatile Wi-Fi Aware queue.

## Current Rust boundary

The Rust `transport.rs` module is intentionally lower-level. It moves complete mesh frames and reports local transport acceptance; it does not provide FTW envelope encryption, membership authentication, final-delivery ACKs, approved-network gating, or durable custody. Rust Ed25519 enrollment and public BeachBoard signatures are separate from the FTW packet identity and relay-signature domains.

The checkpoint, Prudence, clock, and FROST modules are not substitutes for FTW packet security. They require independent review and must not be used to authorize FTW traffic merely because a node is enrolled or a checkpoint verifies.

## Migration gates

Before moving or replacing any FTW implementation, the migration must add compatibility tests for the following groups:

1. Envelope compatibility: canonical header encoding, AES-GCM AAD, signature coverage, key IDs, recipient checks, expiry, and tamper rejection.
2. Queue compatibility: immutable packet identity, atomic recovery, single-writer behavior, capacity refusal, offset persistence, tombstones, and crash-safe retry.
3. Transport compatibility: HTTPS endpoint constraints, network binding, token expiry, redirects, response parsing, durable ACK validation, and retry classification.
4. Relay compatibility: authenticated peer binding, hop-chain continuity, loop and TTL checks, opaque forwarding, quota charging, custody persistence, and final-delivery separation.
5. Wi-Fi Aware compatibility: opt-in gates, credential allowlists, authenticated handshake, session framing, sequence protection, bounded queues, and lifecycle shutdown.
6. Clock compatibility: expiry and replay behavior across wall-clock rollback, monotonic deadlines, process restart, boot changes, and unavailable authenticated time.

A failed gate must keep the original FTW path active. No migration is complete merely because the Rust workspace compiles.

## Safe integration rule

Keep the imported implementation in this folder until a later approved change selects one canonical build layout. Do not copy keys, tokens, generated AAR/JAR files, or production endpoint credentials into this tree.
