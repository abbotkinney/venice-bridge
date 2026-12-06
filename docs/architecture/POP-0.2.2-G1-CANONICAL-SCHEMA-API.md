# Proof of Prudence 0.2.2 — G1 Canonical Schema and API Specification

**Status:** MANUALLY APPROVED BY USER — FROZEN FOR API V1 TRANSPORT IMPLEMENTATION (with explicit constraints below)  
**Target repository:** `abbotkinney/venice-bridge`  
**Target branch:** `rebuild/venice-workspace-1.0`  
**Specification baseline:** PoP 0.2.2  
**Wire API proposal:** PO binary API format version 1 (user-supplied proposal; corrected draft below)

> This document defines the G1 data-model, canonical-encoding and API boundary required before implementation. It deliberately distinguishes canonical signed ledger objects from transport messages. The supplied API layouts are adopted as the design baseline only after the corrections and unresolved decisions below are reviewed.

## 1. G1 scope and non-goals

G1 freezes:
- Rust domain types and their invariants;
- canonical signed-object encoding and domain separation;
- historical validation-context identity;
- receipt identity and duplicate semantics;
- deterministic classification result types;
- transport message framing and fixed-field layouts;
- error categories, limits and golden test-vector requirements.

G1 does **not** implement:
- the evidence classifier or historical membership store;
- GlueActions or Node settlement integration;
- FROST, distributed consensus or quorum protocol changes;
- a new transport runtime or network listener;
- source-code changes to the existing ledger, recovery or radio code.

The user has manually approved G1 for implementation on 2026-12-06. Approval freezes the transport decisions recorded in the approval addendum below; it does not certify that the existing ledger has already implemented the proposed V2 domain schema.

## 2. Existing repository compatibility constraints

The current Rust baseline uses:
- `NodeId = [u8; 16]` and `Hash32 = [u8; 32]`;
- Ed25519 public keys of 32 bytes and signatures of 64 bytes;
- SHA-256 digests;
- a domain-separated post identifier and signature message;
- a compact checkpoint wire format whose integer fields are big-endian;
- canonical post/receipt wire encoders that must remain authoritative for signed ledger objects.

The new PO API is a **transport envelope**, not a replacement for the ledger's canonical encoding. The transport may use little-endian integers while canonical ledger objects retain their independently specified byte order. Conversions must decode into typed domain values and then call the canonical ledger encoder; never hash or sign a transport buffer as though it were the canonical post or receipt.

The current implementation has no `validation_context_hash` field in `PrudencePost`. G1 proposes adding it to the next explicitly versioned post schema. This changes canonical post bytes and therefore requires a new post schema/domain version and golden vectors. Existing v1 records must remain decodable under their old schema; they must not be silently reinterpreted as the new schema.

## 3. Normative primitive types

The following names are proposed Rust-level types. Fixed-size arrays are preferred over packed structs for domain objects.

```rust
pub type NodeId = [u8; 16];
pub type Hash32 = [u8; 32];
pub type PublicKey32 = [u8; 32];
pub type Signature64 = [u8; 64];

pub struct PostId(pub Hash32);
pub struct ReceiptId(pub Hash32);
pub struct MembershipViewHash(pub Hash32);
pub struct PolicyRoot(pub Hash32);
pub struct ValidationContextHash(pub Hash32);
```

All hashes are raw 32-byte SHA-256 outputs. Hex and Base64 are presentation encodings only and are never accepted as wire values.

### 3.1 Action and outcome enums

The existing action/outcome domain enums remain the source of truth. G1 must publish a stable numeric registry before the wire API is frozen. Unknown enum values are rejected; they are not mapped to a default.

The transport's `action_enum` and `outcome_enum` bytes must map one-to-one to the canonical ledger enums. Do not assign numeric values by relying on Rust declaration order.

## 4. Canonical domain schema

### 4.1 PrudencePostV2 (proposed)

```rust
pub struct PrudencePostV2 {
    pub version: u16,
    pub author: NodeId,
    pub previous_hash: Hash32,
    pub sequence: u64,
    pub hlc_physical_ms: u64,
    pub hlc_logical: u32,
    pub wall_time_hint_ms: u64,
    pub action: ActionKind,
    pub subject_hash: Hash32,
    pub policy_version: u32,
    pub validation_context_hash: ValidationContextHash,
    pub evidence_receipt_ids: Vec<ReceiptId>,
    pub result: ActionResult,
}
```

Rules:
- The author is a 16-byte Venice Node ID bound by enrollment to the full Ed25519 public key.
- `previous_hash` is the prior canonical post ID for this author, or the defined genesis value.
- Sequence is strictly increasing per author, beginning at the existing protocol-defined initial value.
- HLC physical time is milliseconds since Unix epoch; logical is a separate unsigned counter.
- `validation_context_hash` is mandatory for V2 and is covered by the post ID and signature.
- Evidence references are sorted lexicographically by raw ReceiptId bytes before canonical encoding; duplicates are rejected.
- Evidence count is bounded by the authenticated policy's `max_receipts_per_post` and by an absolute parser safety limit.
- A V1 post remains a V1 post. A V1 post with no context hash cannot be upgraded by inserting a zero hash.

### 4.2 EvidenceReceiptV1 (proposed logical schema)

```rust
pub struct EvidenceReceiptV1 {
    pub version: u16,
    pub issuer: NodeId,
    pub beneficiary: NodeId,
    pub subject_hash: Hash32,
    pub action: ActionKind,
    pub outcome: ActionResult,
    pub payload_hash: Hash32,
    pub issued_at_ms: u64,
    pub policy_version: u32,
    pub signature: Signature64,
}
```

This is a logical schema, not yet a statement that these exact fields already exist in the repository. G1 must reconcile every field against the existing `EvidenceReceipt` and its current canonical encoder before implementation. Do not discard legacy receipt fields or reinterpret existing signatures.

Receipt identity:
- `ReceiptId = SHA-256(RECEIPT_ID_DOMAIN || canonical_unsigned_receipt_bytes)`.
- The signature is over a domain-separated receipt identity/message and is excluded from the identity preimage, preventing signature encoding differences from changing the receipt's logical identity.
- The issuer's complete Ed25519 key is resolved through the relevant historical Membership View.
- An identical ReceiptId retransmission is idempotent.
- Two different receipts from the same issuer are distinct receipt identities and are subject to the authenticated duplicate-issuer policy.
- A conflicting receipt must remain available to the audit/evidence record even if the issuer or claim is excluded from eligibility.

**Open reconciliation item:** confirm whether the current receipt already has an explicit timestamp, policy version and/or nonce. If so, the exact existing semantics must be carried forward rather than replaced by the proposed field names.

### 4.3 MembershipViewV1

```rust
pub struct MembershipViewV1 {
    pub epoch: u32,
    pub view_hash: MembershipViewHash,
    pub policy_version: u32,
    pub policy_root: PolicyRoot,
    pub min_trusted_witnesses: u16,
    pub min_total_witnesses: u16,
    pub allow_untrusted_witnesses: bool,
    pub duplicate_issuer_policy: DuplicateIssuerPolicy,
    pub witness_min_age_seconds: u32,
    pub trusted_members: Vec<TrustedMember>,
}

pub struct TrustedMember {
    pub node_id: NodeId,
    pub public_key: PublicKey32,
}
```

Rules:
- Members are sorted by NodeId; duplicate NodeIds are invalid.
- The canonical membership commitment binds both NodeId and full public key.
- The trusted set in this view is historical and immutable once referenced by an accepted context.
- Trust status is evaluated from this view, not from the current mutable registry.
- Policy parameters are authenticated by `policy_root`; a response's inline values are not trusted merely because they were transported alongside a hash.
- The view hash is calculated over the canonical view preimage with a domain separator. The precise preimage and whether the policy root is included must be frozen in G1 vectors.
- The API's trusted-member list is only the trusted set. If the validator needs the full enrolled set to resolve untrusted issuers, G1 must specify a separate all-members list or a membership-proof format. Do not infer untrusted membership from absence in the trusted list.

### 4.4 ValidationContextV1

```rust
pub struct ValidationContextV1 {
    pub version: u16,
    pub epoch: u32,
    pub membership_view_hash: MembershipViewHash,
    pub policy_version: u32,
    pub policy_root: PolicyRoot,
    pub min_trusted_witnesses: u16,
    pub min_total_witnesses: u16,
    pub allow_untrusted_witnesses: bool,
    pub duplicate_issuer_policy: DuplicateIssuerPolicy,
    pub witness_min_age_seconds: u32,
}
```

Rules:
- A context is canonical, content-addressed and immutable.
- `ValidationContextHash = SHA-256(CONTEXT_DOMAIN || canonical_context_bytes)`.
- The context must resolve to an authenticated Membership View and authenticated policy.
- A post's context hash is signed by the author as part of the post's canonical bytes.
- Missing, unknown, malformed, unauthenticated or internally inconsistent context is not treated as a default context.
- The author's post cannot select more permissive thresholds than those authenticated by the referenced context.

### 4.5 DuplicateIssuerPolicy

```rust
pub enum DuplicateIssuerPolicy {
    RejectClaim = 0,
    ExcludeIssuer = 1,
}
```

- `RejectClaim`: the claim classification is Rejected if the complete evidence set contains multiple distinct receipts from one issuer, as defined by the policy.
- `ExcludeIssuer`: every receipt from each conflicting issuer is excluded from eligible witness counts; all receipts remain auditable.
- Identical retransmission of the same ReceiptId is not a duplicate-issuer conflict.
- Classification is computed from the complete set of available receipts for the claim, not from whichever subset arrived first.

## 5. Canonical encoding and cryptographic domains

### 5.1 Separation of encoding layers

There are two different encodings:

1. **Canonical ledger encoding:** the exact byte sequence used to derive post IDs, receipt IDs and signatures. It is versioned and frozen per domain object.
2. **PO API transport encoding:** the message framing and field layout described in Section 8. It is not hashed or signed as a ledger object.

All canonical encoders must:
- use explicit field order;
- use explicit integer byte order per the existing ledger schema or the newly versioned schema;
- encode lengths explicitly and with checked conversions;
- reject non-canonical ordering and duplicate set entries;
- avoid platform-native struct layout, padding and pointer casts;
- use explicit domain-separation strings.

Proposed domain labels (final strings require golden vectors):
- `VENICE/POP/POST/V2\0`
- `VENICE/POP/POST-SIG/V2\0`
- `VENICE/POP/RECEIPT/V1\0`
- `VENICE/POP/RECEIPT-SIG/V1\0`
- `VENICE/POP/MEMBERSHIP-VIEW/V1\0`
- `VENICE/POP/VALIDATION-CONTEXT/V1\0`

Do not reuse the current V1 post domain for V2 bytes. Do not change existing V1 hash interpretation.

### 5.2 Signature rules

- Ed25519 signatures are exactly 64 bytes.
- The signature input is a domain-separated canonical object identifier/message, not an API transport packet.
- Public keys are exactly 32 bytes.
- Verification resolves the signing key from the referenced historical membership view.
- A public key included in an incoming request is not, by itself, proof of enrollment or trust.

### 5.3 Integer and collection limits

Every length conversion must be checked before allocation or slicing. Every variable-length message must have:
- an absolute maximum frame size;
- an absolute maximum member count;
- an absolute maximum receipt count;
- exact payload-length validation;
- checked multiplication and addition;
- rejection of truncated and trailing bytes unless the message explicitly defines an extension area.

The final numeric limits are a G1 freeze item. They must be compatible with the expected network transport and memory budget, not left to unbounded `Vec` allocation.

## 6. Deterministic classifier API contract

The classifier is pure with respect to arrival order: identical authenticated context, post, and complete receipt set must produce identical classification and counts.

Proposed types:

```rust
pub enum ClaimClassification {
    Rejected,
    Pending,
    Verified,
}

pub enum RejectionReason {
    InvalidPostSignature,
    InvalidReceipt,
    ContextUnavailable,
    ContextMismatch,
    PolicyMismatch,
    DuplicateIssuer,
    ReceiptLimitExceeded,
    InvalidClaimBinding,
    InvalidTimeWindow,
}

pub enum PendingReason {
    InsufficientTrustedWitnesses,
    InsufficientTotalWitnesses,
    AwaitingHistoricalContext,
    AwaitingEvidence,
}

pub struct ClassificationResult {
    pub classification: ClaimClassification,
    pub rejection_reasons: Vec<RejectionReason>,
    pub pending_reasons: Vec<PendingReason>,
    pub receipt_count: u16,
    pub eligible_trusted: u16,
    pub eligible_untrusted: u16,
    pub evaluated_epoch: u32,
    pub validation_context_hash: ValidationContextHash,
    pub points_awarded: u32,
}
```

The result must not expose a positive award unless classification is Verified and the deterministic award policy authorizes it. Pending and Rejected always report zero newly awarded points.

Classifier requirements:
- Verify the post signature and author enrollment against the historical view.
- Resolve and authenticate the context and policy.
- Verify each receipt signature and all claim-binding fields.
- Count distinct valid issuers, not raw packet count.
- Apply minimum-age and time-window rules using the protocol clock policy.
- Apply duplicate-issuer policy to the complete receipt set.
- Apply trusted and total witness thresholds independently.
- Produce the same result regardless of receipt arrival order.
- Preserve invalid/conflicting evidence for audit without allowing it to contribute to eligible counts.
- Be idempotent across duplicate delivery and replay.

**Important:** the reason-bit assignments for the binary API are not yet frozen. A bitfield must not be used as the only internal representation because multiple reasons may coexist and future reasons need stable semantics.

## 7. Reputation/award boundary

- A claim can award points only after final classification is Verified.
- Pending and Rejected claims award zero.
- Award identity is deterministic and derived from protocol-defined fields; a client-supplied event ID is never authoritative.
- The award ledger is non-transferable and replayable from authenticated history.
- The award scope, per-epoch limits, correction/reversal semantics and policy-version transition rules must be specified before G4.
- Transport response fields are reporting values, not authorization to mint points.

## 8. PO binary API transport — corrected draft

### 8.1 Common header (12 bytes)

All multi-byte integers in this **transport envelope** are little-endian.

| Offset | Size | Field | Rule |
|---:|---:|---|---|
| 0 | 2 | magic | bytes `4F 50` for numeric LE value 0x504F |
| 2 | 1 | format_version | 1 for this draft |
| 3 | 1 | message_type | 1–12 registry below |
| 4 | 4 | payload_length | exact number of bytes after byte 11 |
| 8 | 4 | reserved | must be zero in version 1 |

A receiver must reject:
- invalid magic;
- unsupported format version;
- unknown message type;
- nonzero reserved field;
- payload length above the configured absolute maximum;
- truncation or trailing bytes;
- message-type-specific payload length mismatch.

For TCP, read exactly the 12-byte header, validate its bounded payload length, then read exactly that many bytes. For UDP, the datagram length must equal 12 + payload_length. Do not assume a TCP segment boundary corresponds to one message.

### 8.2 Message type registry

| Value | Message |
|---:|---|
| 1 | ValidateRequest |
| 2 | ValidateResponse |
| 3 | ClaimStatusRequest |
| 4 | ClaimStatusResponse |
| 5 | PointsRequest |
| 6 | PointsResponse |
| 7 | MembershipViewRequest |
| 8 | MembershipViewResponse |
| 9 | AttestRequest |
| 10 | AttestResponse |
| 11 | BatchValidateRequest |
| 12 | BatchValidateResponse |

### 8.3 ValidateRequest (message type 1)

Fixed prefix:

| Offset | Size | Field |
|---:|---:|---|
| 12 | 32 | post_hash |
| 44 | 2 | receipt_count |
| 46 | 2 | flags |
| 48 | 32 | validation_context_hash |
| 80 | 32 × N | receipt_hashes, when hash-list mode is selected |

Rules:
- The payload length is at least 68 bytes in no-receipt mode, and 68 + 32N in hash-list mode.
- Define flags bit 0 as `HAS_MEMBERSHIP_VIEW`; all other bits are zero and rejected in V1.
- **G1 must define an explicit request data mode.** The current proposal ambiguously allows hashes, full receipts, and optional membership-view bytes without a discriminator or framing. Recommended: reserve flags bit 1 for `HASH_LIST_MODE`; otherwise the remainder is a length-prefixed sequence of canonical receipt records. Membership-view material, if permitted, must be a separately length-prefixed canonical object. Do not infer mode from remaining byte count.
- A hash-only request is valid only when the receiver already possesses the referenced post, receipts and context; missing cache entries produce a typed not-found/need-data response, never an implicit Verified result.
- `receipt_count` must match the selected mode's exact contents and configured limits.

### 8.4 ValidateResponse (message type 2) — 64 bytes total

| Offset | Size | Field |
|---:|---:|---|
| 0–11 | 12 | Common Header; payload_length = 52 |
| 12 | 1 | classification: 0 Rejected, 1 Pending, 2 Verified |
| 13 | 1 | flags |
| 14 | 2 | reason_bitfield |
| 16 | 2 | receipt_count |
| 18 | 2 | eligible_trusted |
| 20 | 2 | eligible_untrusted |
| 22 | 4 | points_awarded |
| 26 | 4 | evaluated_epoch |
| 30 | 32 | validation_context_hash |
| 62 | 2 | zero padding |

This layout totals 64 bytes. Unknown classification values, unknown flag bits, and nonzero padding are rejected.

Proposed flags:
- bit 0: points awarded in this evaluation;
- bit 1: ExcludeIssuer policy affected eligible counts;
- bit 2: RejectClaim duplicate policy triggered.

The `reason_bitfield` registry remains to be assigned in G1. Internal classifier output retains typed reason sets.

### 8.5 ClaimStatusRequest / ClaimStatusResponse

ClaimStatusRequest must contain exactly one 32-byte PostId in its payload (payload length 32).

**Corrected ClaimStatusResponse is 96 bytes total**:

| Offset | Size | Field |
|---:|---:|---|
| 0–11 | 12 | Common Header; payload_length = 84 |
| 12 | 32 | claim_id / PostId |
| 44 | 1 | classification |
| 45 | 1 | flags |
| 46 | 2 | reserved, zero |
| 48 | 4 | points_awarded |
| 52 | 4 | verified_epoch |
| 56 | 32 | author identity field |
| 88 | 8 | compact action/outcome field |

**Unresolved width conflict:** the current repository defines Venice NodeId as 16 bytes, while the supplied API table allocates 32 bytes for `author_node_id`. The 96-byte layout is retained as a provisional 32-byte author identity slot for arithmetic consistency, but G1 must decide whether this is (a) 16-byte NodeId plus 16 reserved bytes, (b) full 32-byte Ed25519 public key, or (c) a different 32-byte author commitment. Do not silently label a 32-byte field as the existing 16-byte NodeId.

The compact 8-byte action/outcome field also needs a precise subfield definition and enum registry before freeze.

### 8.6 PointsRequest / PointsResponse

PointsRequest payload: exactly 16-byte NodeId.

PointsResponse:

| Offset | Size | Field |
|---:|---:|---|
| 0–11 | 12 | Common Header; payload_length = 32 |
| 12 | 16 | node_id |
| 28 | 4 | total_points |
| 32 | 4 | verified_claim_count |
| 36 | 4 | last_updated_epoch |
| 40 | 4 | zero padding |

**Correct total size: 44 bytes**, consisting of a 12-byte header plus a 32-byte payload. The original “32 bytes” label refers to payload size, not total frame size.

The API field is `u32`, while the existing PointLedger currently exposes wider `u64` accounting. G1 must define whether this response is a saturating projection to u32 (recommended) and ensure the canonical ledger retains its full-width value.

### 8.7 MembershipViewRequest / MembershipViewResponse

MembershipViewRequest payload: 32-byte MembershipViewHash.

MembershipViewResponse fixed portion:

| Offset | Size | Field |
|---:|---:|---|
| 0–11 | 12 | Common Header |
| 12 | 32 | view_hash |
| 44 | 4 | epoch |
| 48 | 4 | policy_version |
| 52 | 32 | policy_root |
| 84 | 2 | min_trusted_witnesses |
| 86 | 2 | min_total_witnesses |
| 88 | 1 | allow_untrusted_witnesses (0 or 1) |
| 89 | 1 | duplicate_issuer_policy (0 or 1) |
| 90 | 4 | witness_min_age_seconds |
| 94 | 2 | trusted_member_count M |
| 96 | 16 × M | trusted_node_ids |

Fixed payload is 84 bytes; total frame length is 96 + 16M. Members must be sorted and unique. Validate exact count/length equality and enforce a maximum M before allocation.

**Membership proof gap:** a list of trusted NodeIds does not authenticate the public-key binding for each NodeId and does not establish untrusted enrollment. The response must either include full (NodeId, public-key) bindings and an authenticated view commitment, or provide verifiable membership proofs against a signed root. This draft preserves the supplied 16-byte list as a compact locator only; it is not sufficient evidence for offline signature verification.

### 8.8 AttestRequest / AttestResponse

AttestRequest fixed prefix (96 bytes payload):

| Offset | Size | Field |
|---:|---:|---|
| 12 | 16 | beneficiary_node_id |
| 28 | 32 | subject_hash |
| 60 | 1 | action_enum |
| 61 | 1 | outcome_enum |
| 62 | 2 | policy_version |
| 64 | 32 | payload_hash |
| 96 | variable | optional context data |

The optional context data is currently unframed. Before freeze it must be either removed from V1 or encoded as an explicit length-prefixed canonical object with a strict maximum. Policy version is currently u16 here but u32 in MembershipViewResponse and the proposed domain model; make it u32 consistently (or explicitly constrain the protocol version range). Recommended: change the AttestRequest policy_version to u32 and update subsequent offsets.

AttestResponse contains a length-prefixed canonical signed EvidenceReceipt byte sequence. The response must not wrap or re-encode receipt fields independently. Its transport payload is the exact canonical receipt object plus a length field; the precise length width is a G1 freeze item.

### 8.9 BatchValidateRequest / BatchValidateResponse

Batch formats are registered but not yet specified. They must not be implemented by concatenating ambiguous variable-length messages. G1 must define:
- batch count and maximum;
- per-item length framing;
- whether one malformed item rejects the batch or only that item;
- deterministic response ordering;
- per-item context and error status;
- aggregate payload maximum.

Until then, message types 11 and 12 are reserved and must return UnsupportedMessageType/UnsupportedOperation rather than being parsed speculatively.

## 9. Rust representation and parser safety

Do not treat `#[repr(C, packed)]` as the canonical representation of a wire message.

Recommended implementation:
- Domain types use ordinary Rust structs, fixed arrays and Vecs with validated limits.
- Wire parsing uses checked byte-slice readers (`from_le_bytes`) and explicit offsets.
- Wire serialization writes each field explicitly.
- A zero-copy fast path may be added later using a vetted crate such as zerocopy, but only for layouts whose alignment, padding, endianness, validity and lifetime requirements are proven.
- Do not use bytemuck Pod for structs with invalid bit patterns, implicit padding or unvalidated enum fields.
- Avoid references to packed multi-byte fields; they can be unaligned.
- Do not derive or invoke APIs that create references to packed fields.
- Validate header and payload lengths before any allocation or cast.
- Reject nonzero reserved/padding bytes in V1.
- Validate booleans as exactly 0 or 1 and enums against explicit registries.
- Require exact frame consumption; trailing bytes are rejected unless a future version explicitly defines extensions.

## 10. Error taxonomy

Proposed public error categories:

```rust
pub enum ApiError {
    Truncated,
    InvalidMagic,
    UnsupportedFormatVersion(u8),
    UnknownMessageType(u8),
    UnsupportedOperation(u8),
    NonZeroReserved,
    PayloadTooLarge,
    LengthMismatch,
    TrailingBytes,
    InvalidEnum,
    InvalidBoolean,
    InvalidPadding,
    CountLimitExceeded,
    IntegerOverflow,
    InvalidCanonicalEncoding,
    MissingCachedObject,
    ContextUnavailable,
    AuthenticationFailed,
    AuthorizationFailed,
}
```

Keep parser errors distinct from domain validation/classification results. A malformed frame is not a Rejected claim; it is a protocol error and must not enter the classifier.

## 11. Golden vectors required before G1 approval

Publish machine-readable vectors for:
1. Common header encoding and invalid-header cases.
2. Each fixed-size request/response.
3. ValidateResponse 64-byte exact byte sequence.
4. PointsResponse 44-byte exact byte sequence.
5. ClaimStatusResponse 96-byte exact byte sequence after author-field decision.
6. MembershipViewResponse with zero, one and maximum members.
7. AttestRequest after policy-version and context-framing decisions.
8. Canonical V1 post and receipt regression vectors.
9. Canonical V2 post including validation_context_hash.
10. MembershipView and ValidationContext hashes.
11. ReceiptId and Ed25519 signature message.
12. Rejection of truncation, overflow, unknown enum, nonzero padding and trailing bytes.

Every vector should include field values, canonical hex bytes, expected length, expected digest and expected signature where applicable. At least two independent implementations or independently generated test fixtures should cross-check the vectors.

## 12. G1 decision log — unresolved before freeze

| ID | Decision | Current recommendation |
|---|---|---|
| G1-D01 | Existing ledger integer endianness vs API LE | Keep canonical ledger encoding unchanged; API LE is a distinct transport layer |
| G1-D02 | Post schema carrying context hash | Add a new post schema/domain version; preserve V1 decoding |
| G1-D03 | ClaimStatus author field width | Decide 16-byte NodeId + reserved or 32-byte public key/commitment |
| G1-D04 | PointsResponse width | 44-byte total frame; u32 is a saturating view over wider ledger totals |
| G1-D05 | ValidateRequest mode | Explicit flags/discriminator and length-prefixed full-data mode |
| G1-D06 | Membership response authentication | Include key bindings/proofs; trusted NodeId list alone is insufficient |
| G1-D07 | Attest policy_version | Make width consistent with u32 policy version |
| G1-D08 | Attest optional context | Remove from V1 or define explicit length framing and maximum |
| G1-D09 | Batch messages | Keep reserved until count/length/error semantics are frozen |
| G1-D10 | Absolute size/count limits | Set exact numeric caps and test them |
| G1-D11 | Receipt logical schema | Reconcile proposed fields with existing EvidenceReceipt before freezing |
| G1-D12 | Reason bitfield | Assign stable reason bits and reserve unknown bits as reject |
| G1-D13 | Zero-copy | Safe checked parser first; optional zerocopy optimization after correctness tests |
| G1-D14 | Action/outcome registry | Publish explicit stable numeric assignments |
| G1-D15 | View/context hash preimages | Freeze exact canonical fields and domain-separated byte vectors |

## 13. G1 exit criteria

G1 is complete only when:
- all G1-D01 through G1-D15 decisions are resolved;
- exact Rust domain types are reconciled with the current code;
- V1 ledger compatibility is explicitly preserved;
- V2 post/context canonical encoding is specified;
- receipt identity and signature preimages are fixed;
- every transport message has an unambiguous payload grammar or is explicitly reserved;
- all lengths and collection limits are numerical and bounded;
- golden vectors are checked into the repository;
- parser behavior is specified for malformed and adversarial input;
- the user approves the frozen specification.

**Current G1 status: MANUALLY APPROVED — API V1 TRANSPORT IMPLEMENTATION AUTHORIZED ON THE REBUILD BRANCH ONLY.**

The supplied API is a useful compact transport design, but it is not yet safe to call fully bidirectional, canonical-ledger-consistent, or zero-copy-safe. Resolve the decision log and publish vectors before writing `pop_api_binary.rs`.

---

## 14. Manual approval addendum — 2026-12-06

The user explicitly instructed: “Do it, and can you manually approve g1”. This is recorded as manual approval of G1 for the API v1 transport implementation on `rebuild/venice-workspace-1.0`.

The following choices resolve the wire-layout ambiguities for this implementation:

1. **ClaimStatusResponse author slot:** encode the repository's 16-byte `NodeId` followed by 16 zero-reserved bytes. It is not a 32-byte NodeId or public key. Action is u16 LE at payload offset 64? No: the payload begins after the 12-byte header; within payload, action is at offset 64 (absolute frame offset 76), outcome at payload offset 66 (absolute 78), and the final five bytes are zero.
2. **ValidateRequest:** v1 supports explicit hash-list mode only, flags exactly `0x0002`; membership inline data and full receipt records are not accepted. Payload is exactly 68 + 32N bytes.
3. **MembershipViewResponse:** trusted NodeIds are a bounded, sorted locator/display list only. This message is not proof of enrollment or a source of public keys. Signature verification and trust decisions MUST use a separately authenticated historical membership view/context. Absence from this trusted list does not prove unenrollment.
4. **AttestRequest:** policy version is u32 LE. Optional context bytes are u32-length-prefixed and bounded. Action/outcome values map to the explicit existing Rust enum values.
5. **AttestResponse:** u32 LE length followed by the exact canonical signed receipt bytes. The receipt bytes are not rewritten into transport endianness.
6. **PointsResponse:** total frame is 44 bytes (12-byte header + 32-byte payload). u32 values are API projections only; internal u64 ledger totals are not narrowed or overwritten.
7. **Batch message IDs 11 and 12:** reserved and rejected as unsupported until a separate batch grammar is approved.
8. **Canonical ledger encodings:** existing V1 post/receipt bytes and their big-endian integer fields remain unchanged. This transport codec does not implement or silently activate PrudencePostV2 or validation-context hashing.

G1 approval is limited to this API transport contract and its implementation. It does not approve a migration of existing ledger records, alter the canonical ledger schema, assert that classifier/context functionality already exists, or authorize changes to the security branch or Rust recovery work.

**Approval record:** User-directed manual approval, 2026-12-06.  
**Implementation branch:** `rebuild/venice-workspace-1.0`.  
**Security branch:** isolated and untouched.

---

**End of G1 approved specification.**
