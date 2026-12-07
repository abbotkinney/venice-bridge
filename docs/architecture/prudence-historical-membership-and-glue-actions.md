# Prudence historical membership and runtime glue

**Status:** implementation contract and blocking-gap record; not a claim that the integration is complete.
**Branch:** `integration/prudence-historical-membership-glue`
**Parent:** FTW phone runtime integration candidate at `0b471d1704e4175ee1375c9fe269193d2034a57fb5a92743d5e8b581dff15483`

## Why a current-trust lookup is insufficient

The current `EvidenceReceipt` signs issuer, beneficiary, subject, action, result, and payload hash under `VENICE/POP/EVIDENCE/v2`. It does not sign a membership checkpoint identifier or epoch. `verify_action_for_points` therefore asks `MembershipRegistry::is_trusted(issuer)` at verification time. A later promotion or revocation can change the result for the same historical receipt.

This is a protocol-level defect, not something that can be fixed by adding a test around the current boolean lookup. A receipt must bind to the exact authenticated membership state under which it was issued.

## Required protocol shape

The next receipt version must include, in its signed canonical bytes:

- `membership_epoch: u32`;
- `membership_checkpoint_hash: Hash32` (or an equivalently strong immutable checkpoint identifier).

The verifier must resolve that identifier to an authenticated checkpoint in a retained, append-only membership history. It must verify that:

1. the checkpoint signature and epoch chain are valid;
2. the issuer was enrolled in that checkpoint;
3. the issuer was in the trusted tier in that checkpoint;
4. the receipt signature verifies against the issuer key enrolled in that checkpoint;
5. the checkpoint is not an unknown, pruned, or untrusted history entry.

Do not fall back to the current registry if the referenced checkpoint is missing. Return an explicit historical-membership-unavailable error and do not award points.

The current snapshot format stores only the latest checkpoint. It must be versioned to retain the checkpoint history required by any still-valid receipt, or a verifiable compact history/proof. Snapshot restore must validate that history before replaying posts and recomputing points.

## Deterministic PoP acceptance matrix

Tests must construct signed receipts and authenticated membership checkpoints, then verify these invariants:

| Case | Required result |
|---|---|
| Same receipts presented in different order | Identical classification and award |
| Two distinct receipts from one issuer | Rejected; existing duplicate-issuer rule remains |
| Issuer trusted at receipt epoch, revoked later | Historical receipt remains eligible under its signed checkpoint |
| Issuer untrusted at receipt epoch, promoted later | Historical receipt remains ineligible |
| Required trusted witness absent | Pending / no award; never infer trust |
| Referenced membership checkpoint absent | Explicit unavailable-history error; no award |
| Issuer not enrolled in referenced checkpoint | Rejected |
| Membership changes between two receipt epochs | Each receipt evaluated against its own authenticated epoch; policy threshold applied deterministically |
| Same signed post replayed | No second award |
| Receipt or checkpoint bytes mutated | Signature/hash verification fails |

The classifier should expose explicit `Pending`, `Verified`, and `Rejected` outcomes. Missing evidence is not the same as invalid evidence. Thresholds for trusted and total independent witnesses must be explicit policy inputs, not hidden assumptions.

## GlueAction contract

The engine/runtime boundary must be typed and deterministic. The domain engine computes a transition without performing I/O; the runtime executes the returned effects.

A minimal first contract:

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GlueAction {
    TransmitFrame { peer: u64, frame: Vec<u8> },
    PersistPrudenceSnapshot { snapshot_version: u16 },
    NotifyLocalStateChanged,
}
```

The production API should separate planning from committing state. Prefer a transition object containing the new domain state (or a validated state delta) plus an ordered `Vec<GlueAction>`. The runtime must not be able to manufacture a verified award or bypass the engine's sealed verification result.

Actions must have stable ordering. Snapshot persistence must occur only after the corresponding domain transition is accepted. A failed persistence operation must be surfaced to the coordinator and must not be represented as a successful durable custody receipt.

The engine must not import or call LoRa, Mesh, filesystem, JNI, Android, or legacy phone-runtime types.

## Settlement-loop integration

The current `phone_runtime::node::Node::settle()` owns the legacy App/Mesh/LoRa pipeline and has no PrudenceEngine field or dependency. The active engine is in the root crate and uses the current Venice types. The two runtimes also have distinct wire registries and protocol majors.

Do not directly add a root-crate dependency to the legacy phone runtime and pretend the protocols are unified. The integration must use an explicit adapter with:

- a typed mapping from eligible runtime events to canonical Prudence domain inputs;
- no mapping for SOS content/location, voice-note media, ordinary Board activity, RSVP, presence, or social messages;
- a stable event/subject idempotency key;
- a transition result from PrudenceEngine;
- a runtime executor that handles `TransmitFrame`, snapshot persistence, and local notification;
- error propagation and retry semantics for failed side effects.

The settlement loop should be structured into deterministic phases: collect inputs; ask the domain engine for a transition; commit the accepted domain state; execute ordered effects; report effect outcomes. The runtime must not infer a successful custody action merely because it queued a radio frame.

## Implementation order / gates

1. Introduce authenticated, addressable historical membership checkpoints and a receipt wire-version bump. Add compatibility tests proving v2 receipts cannot be misread as v3.
2. Add the deterministic receipt classifier and the complete matrix above. Preserve the duplicate-issuer rejection already added on PR #9.
3. Introduce a pure transition API and typed GlueAction result. Keep the existing mutating API temporarily as a compatibility wrapper only if it delegates to the new transition path without duplicating policy.
4. Add the explicit adapter between the active engine and runtime event types.
5. Refactor `Node::settle()` to execute the actions and test it with host-side simulated nodes, including action ordering, persistence failures, duplicate events, and replay.
6. Run workspace formatting, compile, and all host tests. Android device testing is not a prerequisite for this stage.

## Explicit non-claims

Until those gates pass, do not claim historical trust binding, complete witness-threshold semantics, pure Prudence transitions, GlueAction settlement integration, durable custody proof, or production interoperability between the active and recovered legacy runtimes. Keep the work draft and unmerged until review and CI are green.
