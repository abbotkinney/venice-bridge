# Protocol Compatibility Matrix

**Version:** 1.2
**Date:** 2026-12-06
**Status:** Baseline comparison; compatibility is not claimed unless marked proven
**Target branch:** `migration/ftw-compatibility-1.0`
**Target commit:** `48169fb5ece97c9c6bf91b07254d581f4c9b8d47b467faf049c60babb0f35eb4`
**Prior verified documentation checkpoint:** `5257c6752a148648bc70db63b335125f23c24d1c4a2614d7cb019bcbfb728abd`
**Purpose:** Prevent accidental protocol substitution while defining the evidence required for future interoperability.

**Evidence references:** [Canonical Source Register](CANONICAL-SOURCE-REGISTER.md), [Security Boundary Register](SECURITY-BOUNDARY-REGISTER.md), [Migration and Consolidation Plan](MIGRATION-CONSOLIDATION-PLAN.md), [Repository Map](REPOSITORY-MAP.md), [AREDN Integration](AREDN-INTEGRATION.md), [SignalMatrix/Crow Audit](SIGNALMATRIX-CROW-SOURCE-AUDIT.md).

## Status vocabulary

- **Proven:** covered by current implementation/tests for the stated scope.
- **Reference:** behavior exists in the preserved FTW baseline but is not proven against Rust.
- **Partial:** some related behavior exists, but important fields or guarantees are missing.
- **Unverified:** no compatible contract or implementation has been established.
- **N/A:** intentionally outside the protocol’s scope.

## Matrix

| Capability | FTW baseline | Active Rust workspace | BeachBoard/Prudence | Radio/external adapters | Compatibility status | Required evidence |
|---|---|---|---|---|---|---|---|
| Venice Bridge integration | N/A | Mesh, transport, API, and adapter coordination | Consumes explicit identity/policy contracts | External adapters remain separate trust domains | Partial | Define versioned adapter envelopes, ownership, audit, failure, and offline behavior |
| Device identity | Android identity/signature flow | Ed25519 enrollment and membership | Actor/event authorization | Crow Gatekeeper/display names are not identity | Partial | Key mapping, enrollment, revocation, cross-language signatures |
| Payload confidentiality | AES-256-GCM recipient encryption | Framing/authentication primitives; not FTW replacement | Does not own private payload transport | AREDN/Crow path must be treated as separate trust domain | Reference only | Rust/Kotlin ciphertext vectors, AAD, nonce, rotation, downgrade tests |
| Header authenticity | Signed packet headers | Rust event/envelope signatures | Authenticated event feed | 915 prototype uses HMAC | Partial | Canonical header format and key-domain separation |
| Relay custody | Opaque relay, hop chain, quotas | Generic mesh relay/store behavior | Ledger is not custody | Crow forwards selected messages; no Venice custody contract | Partial | Crash/restart custody tests and final-delivery evidence |
| Durable queue | File-backed packet store and tombstones | Rust durable stores exist for selected domains | Snapshot/ledger persistence | Adapter queues are not normalized | Partial | Shared queue semantics, ordering, expiry, deletion, replay tests |
| Delivery ACK | Secure transport durable ACK flow | Mesh ACK/storage tests, not FTW semantic equivalent | Event gossip acknowledgements differ | Crow/AREDN delivery is not Venice final delivery | Partial | ACK ownership, retries, idempotency, finality definition |
| Approved-network admission | Wi-Fi Aware/network authorization | Not equivalent in active Rust transport | Policy layer does not grant network admission | AREDN authorization remains operator-controlled | Unverified | Admission policy, peer auth, fail-closed tests |
| Clock/replay | FTW packet expiry/scheduling | HLC, expiry and bounded remote observations | Event sequence/evidence rules | Radio frames include revision/expiry in some paths | Partial | Unified time/replay profile and skew limits |
| BeachBoard events | N/A | Board codec/gossip/materialization | Public event ledger | External bridges must not inject private domains | Proven within Rust scope | Cross-domain allow/deny tests and provenance mapping |
| Prudence evidence | N/A | Receipt, membership, policy, point and snapshot checks | Governance foundation | External observations are untrusted evidence | Proven within Rust scope | Adapter provenance and admission tests |
| Venice Tag experience | Product-facing local interaction and discovery | No standalone application protocol is established in this branch | Must consume explicit Bridge/FTW interfaces | Partial/unverified | Define product-to-Bridge identity, discovery, privacy, and offline contracts |
| FROST checkpoints | N/A | Uncompiled draft | Checkpoint proposal/verification exists | No external adapter contract | Unverified | Compile, dependency review, authenticated DKG, key ceremony, recovery tests |
| AREDN topology | N/A | No active adapter | N/A | AREDN map/telemetry is source data | Specification only | Authorized fixtures, schema validation, provenance, read-only tests |
| SignalMatrix normalized messages | N/A | No connector | N/A | SignalMatrix adapter contract is external | Unverified | Explicit adapter protocol and Venice identity/audit mapping |
| Crow MeshIP | N/A | No connector | N/A | Ucode/UDP JSON on AREDN port 4404 | Unverified | Pinned schema/source revision, licensing, authenticated narrow bridge |
| MeshCore/Meshtastic | FTW transport is distinct | `lora_link` supports selected radio protocols | N/A | Crow explicitly avoids direct Meshtastic↔MeshCore bridging | Partial | Per-radio ownership, framing, identity, deduplication, loop tests |
| 915 MHz metadata | N/A | Rust bus receives related frames in selected paths | N/A | Python/CC1101 prototype uses fixed frame and Unix socket | Partial | Remove hardcoded secret, authenticate IPC, version/counter fixtures |
| Spectrum/AFC/GVP | N/A | No active Spectrum Manager service | N/A | Schemas and safety gate are informational/control references | Partial | Service/API implementation, auth, provider evidence, no-authorization tests |
| Oracle/WireGuard | Optional remote coordination only | Local Rust operation should be independent | N/A | AREDN supernode/VPN observations are distinct from RF | Partial | Offline mode, API auth, key lifecycle, audit, failover tests |

## Compatibility rule

A row marked `Reference`, `Partial`, `Unverified`, or `Specification only` must not be presented as an interoperable production path. A future adapter must define message identity, origin, authorization, confidentiality, TTL/hop budget, deduplication, rate limits, acknowledgements, audit events, and failure behavior before implementation.

## Cross-reference status

The [Canonical Source Register](CANONICAL-SOURCE-REGISTER.md) identifies the implementation and owner behind each matrix row. The [Security Boundary Register](SECURITY-BOUNDARY-REGISTER.md) defines the guarantees that compatibility testing must prove. The [Migration and Consolidation Plan](MIGRATION-CONSOLIDATION-PLAN.md) defines the order and approval gates for moving a row from unverified or partial to proven. The [Repository Map](REPOSITORY-MAP.md), [AREDN Integration](AREDN-INTEGRATION.md), and [SignalMatrix/Crow Audit](SIGNALMATRIX-CROW-SOURCE-AUDIT.md) provide supporting scope and external-system evidence.
