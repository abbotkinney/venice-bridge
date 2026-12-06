# Quarantined legacy artifacts

These files were present as duplicate, non-canonical root-level Rust sources in the rebuild snapshot. They are retained for review, but are no longer adjacent to active Cargo targets and are not compiled by the workspace:

- `lib-experimental.rs` — duplicate of the prior root ledger source.
- `frost_quorum-experimental.rs` — duplicate of the uncompiled FROST draft.

No implementation was silently deleted. Before either artifact is activated, it must be reconciled with the canonical root modules, given explicit tests and dependencies, and wired into `Cargo.toml`/`lib.rs` through a reviewed design change.
