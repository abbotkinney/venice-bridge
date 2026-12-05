# Prudence Ledger Core — Layers 1, 2, 5, and 8

This standalone draft implements the requested Proof of Prudence layers:

1. Hash-linked append-only posts per author node.
2. Hybrid logical clock timestamps and deterministic cross-node merge ordering.
5. Ed25519 enrollment and membership admission.
8. Third-party evidence verification and non-transferable prudence points.

The implementation is standalone because the actual Rust repository checkout is not available. It has not been merged into the real crate.

## Dependency

The module uses SHA-256 for record IDs:

```toml
sha2 = "0.10"
```

The final project must reconcile this with its existing crypto dependency and canonical FTW hash/identity types.

## What it does

- Creates canonical unsigned bytes for each prudence post.
- Derives `post_id = SHA-256(canonical_post_bytes)`.
- Links each post to the author’s previous post hash.
- Rejects wrong-author posts, broken links, sequence gaps, equal/backward HLCs, unsupported versions, oversized evidence lists, and optionally far-future HLCs.
- Treats a repeated append as an idempotent no-op using a cached post-ID set.
- Maintains HLC state without trusting wall-clock time as a global truth.
- Merges valid per-author logs by unique post ID.
- Sorts a common valid set deterministically by HLC, author ID, and post ID.
- Detects equivocation by grouping posts by `(author, previous_hash)`; both branches remain ordinary records for later policy handling.
- Also groups by `(author, seq)` so a fork remains detectable when its parent was pruned or has not arrived.
- Provides hash inventory for later request/response synchronization.
- Provides 32-byte compact post/checkpoint references for constrained radio announcements; full posts stay on BLE, LAN, HTTPS, or authorized FTW custody paths.
- Signs posts over `VENICE/POP/SIG/v1` plus the stable post ID.
- Uses `NodeId = SHA-256(ed25519_public_key)[0..16]`, with enrollment binding the full public key and rejecting a different key for an existing ID.
- Encodes and decodes posts strictly, rejecting truncated fields, unknown values, length mismatches, and trailing bytes.
- Verifies third-party signed evidence receipts before an action can earn points.
- Counts each signed post at most once and keeps points local, non-transferable, and unrelated to payment balances.

Equivocation findings are not evidence of misconduct until signatures exist. A forged unsigned post can impersonate a victim, so unsigned findings must never trigger ejection, point loss, forwarding denial, or custody denial. Likewise, a post cannot earn points unless its author is enrolled, its signature verifies, and each referenced receipt is signed by a different enrolled member for the same subject.

## Identity continuity and clock policy

A reinstall must not reuse an author key with an empty local log. The default rule is that a new installation creates a new Ed25519 key; a recovery workflow may reuse a key only after restoring or verifying its tail from authorized peers. One key shared by multiple devices is not permitted unless a future enrollment policy explicitly models it.

Future-HLC rejections are quarantine/retry conditions, not misconduct. The receiver retains the post or its compact reference for later admission after clock convergence and never counts a clock-skew rejection as a prudence failure.

## Signature boundary decision

The planned identity is `NodeId = SHA-256(ed25519_public_key)[0..16]`, with enrollment binding the complete public key to that derived ID. The unsigned canonical post body determines `post_id`; an Ed25519 signature will cover the post ID with a separate signature domain prefix. The signature is therefore not included in `post_id`, avoiding circularity and keeping the identifier stable.

## Intentionally not included yet

- Quorum and checkpoints.
- External timestamp anchoring; local HLC, wall-clock policy, and signed checkpoints are sufficient for the core design.
- Points, balances, payments, or transferability.
- Durable store integration.
- FTW envelope sealing and custody receipts.

Those belong in later layers and must use the canonical FTW identity and authorization model.
