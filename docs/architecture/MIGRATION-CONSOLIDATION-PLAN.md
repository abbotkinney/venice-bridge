# Migration and Consolidation Plan

**Version:** 1.2
**Date:** 2026-12-06
**Status:** Proposal for review; documentation-only in this change
**Target branch:** `migration/ftw-compatibility-1.0`
**Target commit:** `48169fb5ece97c9c6bf91b07254d581f4c9b8d47b467faf049c60babb0f35eb4`
**Prior verified documentation checkpoint:** `5257c6752a148648bc70db63b335125f23c24d1c4a2614d7cb019bcbfb728abd`
**Purpose:** Establish an ordered, reversible path from inventory to reconciliation to implementation without silently deleting history or activating unverified protocols.

**Evidence references:** [Canonical Source Register](CANONICAL-SOURCE-REGISTER.md), [Security Boundary Register](SECURITY-BOUNDARY-REGISTER.md), [Protocol Compatibility Matrix](PROTOCOL-COMPATIBILITY-MATRIX.md), [Repository Map](REPOSITORY-MAP.md), [AREDN Integration](AREDN-INTEGRATION.md), [SignalMatrix/Crow Audit](SIGNALMATRIX-CROW-SOURCE-AUDIT.md).

## Current state

The migration branch contains the active Rust workspace plus an isolated copy of the FTW Ring / FTW Neighborhood Kotlin baseline under `ftw/`. BeachBoard is incorporated into the active Rust root library through `lib.rs` → `board.rs`; this is not evidence that Venice Tag or FTW has been merged into the same application boundary. The branch also preserves duplicate historical artifacts under `review/legacy/`. Rust formatting, locked compilation, 187 tests, and strict Clippy pass locally.

Checkpoint history is explicit: commit `5257c6752a148648bc70db63b335125f23c24d1c4a2614d7cb019bcbfb728abd` contains documentation-only changes. Earlier migration commit `48169fb5ece97c9c6bf91b07254d581f4c9b8d47b467faf049c60babb0f35eb4` moved two duplicate artifacts into `review/legacy/`, preserving their contents. No source implementation was deleted or activated.

The following are not yet production integrations: FTW-to-Rust transport compatibility, Venice Tag product-to-Bridge contracts, AREDN adapters, Spectrum Manager service, Arden adapters, Crow/SignalMatrix connector, FROST, HoneyBadger, Oracle control plane, governance service, and MPC.

## Phases

### Phase 0 — Inventory and records

- Keep source moves, deletions, protocol changes, and deployments out of scope.
- Maintain the Canonical Source Register, Security Boundary Register, and Protocol Compatibility Matrix.
- Pin external source revisions and record licenses before copying or depending on them.
- Capture exact build/test commands and distinguish static review from runtime verification.

**Exit gate:** owner agrees that every major subsystem has an authority, security boundary, and status.

### Phase 1 — Resolve competing Rust sources

- Compare active `lib.rs` with `review/legacy/lib-experimental.rs` at API, ledger, membership, crypto, persistence, and test level.
- Compare the active FROST draft with its quarantined duplicate and establish provenance.
- Inspect root modules versus `lora_link/src/` by Cargo target and dependency responsibility, not filename similarity.
- Do not delete historical files until a signed-off comparison and rollback reference exist.

**Exit gate:** one canonical implementation per active responsibility, with compatibility shims or archived provenance documented.

### Phase 2 — Define compatibility contracts

- Define versioned Rust/Kotlin packet fixtures.
- Specify key domains, identity mapping, encryption/AAD/nonce behavior, replay windows, custody, durable ACKs, and approved-network admission.
- Define external adapter envelopes for AREDN, SignalMatrix, Crow, MeshCore, Meshtastic, and 915 MHz metadata.
- Define separate Venice Tag ↔ Venice Bridge ↔ FTW ownership and interface contracts; do not collapse product, infrastructure, and secure transport into one subsystem.
- Venice Tag owns the community-facing identity, discovery, onboarding, and local interaction experience; Venice Bridge owns infrastructure and coordination; FTW Ring remains the existing secure/encrypted transport baseline until compatibility gates pass.
- Add negative tests for downgrade, spoofing, replay, loops, duplicate delivery, malformed input, and remote-service loss.

**Exit gate:** compatibility matrix rows required for the first implementation are marked Proven by tests, not by documentation.

### Phase 3 — Implement read-only/low-risk integrations

Recommended order:

1. Spectrum Manager service foundation and authenticated local API.
2. AREDN fixture importer with provenance and read-only semantics.
3. 915 MHz IPC adapter with secret management and authenticated local transport.
4. External telemetry observation only; no bidirectional forwarding.
5. Viewer integration through an authenticated server-side boundary.

**Exit gate:** fixture tests, auth tests, rate/size limits, audit events, and local-only operation pass.

### Phase 4 — Security-critical protocol work

- Decide whether FTW remains the Android secure transport or whether a Rust implementation will be developed.
- Compile and review FROST only after dependency, key ceremony, authenticated DKG, encrypted round-two packages, nonce lifecycle, and recovery designs are approved.
- Design HoneyBadger and governance/MPC as explicit protocols rather than placeholders.
- Keep Oracle optional and prove offline behavior before any remote coordination is enabled.

**Exit gate:** security review, interoperability tests, failure recovery, and explicit owner approval.

### Phase 5 — Optional external forwarding

- Pin and license-review SignalMatrix/Crow revisions.
- Assign one owner per physical radio and one direction per bridge rule.
- Start with shielded/simulated test networks and read-only observation.
- Require message IDs, origin, TTL/hop limits, deduplication, loop prevention, rate limits, audit, and fail-closed behavior.

**Exit gate:** authorized test-network results and explicit approval for any live forwarding.

## Consolidation rules

- Prefer `git mv` only after source authority is decided and tests pass.
- Preserve historical artifacts in a review/archive location until provenance and rollback are accepted.
- Do not merge generated outputs, logs, packet captures, keys, tokens, or credentials into source modules.
- Do not activate a reserved directory by adding a placeholder import.
- Do not change wire bytes or security semantics as part of a filename cleanup.
- Every consolidation commit must list moved files, preserved history, tests, and rollback commit.

## Rollback plan

1. Revert the specific consolidation commit, not the whole migration branch.
2. Restore the previous source path and Cargo target declaration.
3. Keep the compatibility fixtures and audit records so the failure is reproducible.
4. Disable the adapter or feature flag before restoring any external route.
5. Confirm local-only operation and rerun the previous verification gate.

## Approval gates

| Gate | Required approval/evidence |
|---|---|
| Source authority | Maintainer accepts canonical implementation and historical disposition |
| Security boundary | Security review accepts identity, confidentiality, custody, replay, and authorization behavior |
| Protocol activation | Compatibility fixtures and negative tests pass |
| External adapter | Upstream revision, license, operator authorization, and read-only behavior confirmed |
| RF/control operation | Qualified operator/regulatory review; no implied authorization from schemas |
| Remote deployment | Explicit owner approval; separate from repository migration |

**Production deployment:** not part of this plan and not performed by this branch.

## Cross-reference status

The [Canonical Source Register](CANONICAL-SOURCE-REGISTER.md) is the inventory input for Phase 0 and Phase 1. The [Security Boundary Register](SECURITY-BOUNDARY-REGISTER.md) supplies the non-bypassable gates for Phase 2 and Phase 4. The [Protocol Compatibility Matrix](PROTOCOL-COMPATIBILITY-MATRIX.md) is the acceptance ledger for interoperability claims. The [Repository Map](REPOSITORY-MAP.md), [AREDN Integration](AREDN-INTEGRATION.md), and [SignalMatrix/Crow Audit](SIGNALMATRIX-CROW-SOURCE-AUDIT.md) constrain ownership and external-system assumptions.
