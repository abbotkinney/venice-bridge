# Security Boundary Register

**Version:** 1.2
**Date:** 2026-12-06
**Status:** Reviewable security architecture record; not a certification
**Target branch:** `migration/ftw-compatibility-1.0`
**Target commit:** `48169fb5ece97c9c6bf91b07254d581f4c9b8d47b467faf049c60babb0f35eb4`
**Prior verified documentation checkpoint:** `5257c6752a148648bc70db63b335125f23c24d1c4a2614d7cb019bcbfb728abd`
**Purpose:** State which security guarantees are implemented, which are reference-only, and which boundaries must not be bypassed during migration.

**Evidence references:** [Canonical Source Register](CANONICAL-SOURCE-REGISTER.md), [Protocol Compatibility Matrix](PROTOCOL-COMPATIBILITY-MATRIX.md), [Migration and Consolidation Plan](MIGRATION-CONSOLIDATION-PLAN.md), [Repository Map](REPOSITORY-MAP.md), [AREDN Integration](AREDN-INTEGRATION.md), [SignalMatrix/Crow Audit](SIGNALMATRIX-CROW-SOURCE-AUDIT.md).

## Boundary principles

- No transport is considered secure merely because it carries a signed or encrypted payload.
- Identity, authorization, confidentiality, custody, replay protection, delivery acknowledgement, and auditability are separate properties.
- A display name, callsign, network visibility, map entry, Gatekeeper allowlist, AFC/GVP field, or Oracle reachability is not cryptographic identity or operating authority.
- Local operation must remain possible when Oracle, WireGuard, Internet, AREDN, or a remote coordinator is unavailable.
- Documentation cannot activate a protocol or authorize a radio, service, agent, or deployment.

## Register

| Boundary | Implemented guarantee | Not established | Non-bypassable rule |
|---|---|---|---|
| Venice Bridge | Coordinates authorized devices, services, adapters, and local networks | It is not the FTW encryption owner, Venice Tag product authority, Oracle root of trust, or automatic radio authority | Require explicit identity, authorization, protocol, and audit contracts at every adapter boundary |
| Rust device identity | Ed25519 signatures, enrollment/membership checks, scoped event identity | FTW key model equivalence; cross-language identity mapping | Do not treat unsigned or unenrolled actors as trusted |
| Rust envelope | Authenticated framing, bounded sizes, tamper/wrong-key rejection in tested paths | FTW packet format equivalence; full transport confidentiality semantics | Preserve versioning, AAD, length, and size limits |
| Rust beacon ingress | Runtime HMAC key requirement, fixed-width parsing, expiry/magic/version checks, constant-time tag comparison | Secret-store integration; equivalence with Python receiver | Never restore an embedded default secret |
| FTW packet crypto | AES-256-GCM recipient encryption and signed headers in isolated Kotlin baseline | Rust implementation, interoperability vectors, key rotation contract | Do not replace FTW secure transport with generic Rust transport without gates |
| FTW custody/queues | Durable packet storage, relay custody, tombstones/quotas, durable ACK-oriented flow in reference baseline | Rust custody semantics and end-to-end crash recovery | A relay must not claim final delivery without durable evidence |
| Wi-Fi Aware/approved networks | Authenticated peer path and network policy in reference Android implementation | Rust equivalent and deployment policy | Do not admit arbitrary networks as approved based on reachability |
| Prudence policy | Evidence, membership, receipt, points, snapshot, and checkpoint checks in active Rust tests | Complete human governance, threshold authority, appeals | Failed or untrusted evidence must not award trust/points |
| FROST | Draft validates proposal/checkpoint flow conceptually on paper | Compiled dependency, authenticated rounds, encrypted DKG packages, key lifecycle | Never activate with unauthenticated DKG/signing messages or restored nonces |
| BeachBoard | Public bulletin-board scope and authenticated event handling | Product-level privacy and moderation operations | Do not store private messages, voice, or SOS content in BeachBoard |
| Venice Tag | Community-facing product experience and local interaction boundary | It is not the Bridge infrastructure layer, identity root, or FTW secure transport | Keep product identity/discovery flows behind explicit Bridge and FTW contracts |
| AREDN | Specification requires read-only, provenance-aware, restricted ingestion | Adapter authentication, operator authorization, live route verification | No routing, peering, radio configuration, or private-interface scraping by default |
| SignalMatrix/Crow | Static source findings and boundary assessment | Direct connector, identity binding, license clearance | Do not infer Crow compatibility from MeshChat or AMI adapters |
| 915 MHz IPC | Prototype validates fixed frames and forwards over Unix datagram | Safe secret management, authenticated IPC peer, replay/counter policy | Do not use the hardcoded prototype secret in production |
| Spectrum/AFC/GVP | Schemas and safety gates represent reported status | Certified provider integration or legal authorization | Informational fields cannot grant transmit authorization |
| Oracle/WireGuard | Deployment boundary and optional-control-plane documentation | API auth, key lifecycle, failover, audit, data ownership | Local mesh must not depend on Oracle availability |
| Governance/MPC | Architectural responsibilities are documented | Policy authority, threshold protocol, recovery and audit implementation | AI roles cannot self-authorize; threshold work requires reviewed authority |

## Required migration gates

1. **Identity gate:** map keys, enrollment, scopes, revocation, and signatures across FTW and Rust.
2. **Confidentiality gate:** prove recipient encryption, AAD, nonce, key rotation, and downgrade behavior.
3. **Custody gate:** prove crash-safe queueing, relay ownership, duplicate suppression, and final-delivery evidence.
4. **Transport gate:** specify approved-network admission, peer authentication, replay limits, and durable ACKs.
5. **Governance gate:** define who may approve membership, checkpoints, RF status, external forwarding, and key rotation.
6. **Interoperability gate:** pass versioned Rust/Kotlin fixtures and negative tests before enabling a bridge.
7. **Operations gate:** demonstrate local-only operation and fail-closed behavior when remote services disappear.

Until these gates pass, the FTW baseline remains authoritative for its security domain and the Rust transport remains a separate lower-level implementation.

## Cross-reference status

The [Canonical Source Register](CANONICAL-SOURCE-REGISTER.md) identifies which implementation owns each boundary. The [Protocol Compatibility Matrix](PROTOCOL-COMPATIBILITY-MATRIX.md) records whether a boundary is proven, partial, reference-only, or unverified. The [Migration and Consolidation Plan](MIGRATION-CONSOLIDATION-PLAN.md) makes these gates prerequisites for activation or promotion. The [Repository Map](REPOSITORY-MAP.md), [AREDN Integration](AREDN-INTEGRATION.md), and [SignalMatrix/Crow Audit](SIGNALMATRIX-CROW-SOURCE-AUDIT.md) provide supporting architecture and external-source evidence.
