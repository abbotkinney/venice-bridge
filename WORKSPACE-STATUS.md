# Venice Bridge workspace status

## Current change

This branch establishes a Cargo workspace without moving or deleting existing source files.

- Root package remains `venice-rust-bus`; its existing root-level `lib.rs` and `main.rs` are now declared explicitly as Cargo targets.
- Existing `lora_link/src` code is registered as a workspace crate with its own manifest.
- Workspace resolver 2 is enabled.
- No application modules have been relocated, renamed, or rewritten.
- No production services, deployment settings, or the `main` branch have been changed.

## Known follow-up work

1. Regenerate and commit `Cargo.lock` from the workspace root with the installed Rust toolchain.
2. Run `cargo fmt --all -- --check`, `cargo check --workspace`, and `cargo test --workspace`; record actual results before calling the workspace build-verified.
3. Audit the root radio-bus binary before any deployment. The existing `main.rs` contains a hard-coded shared secret; replace it with provisioned secret material from a secure runtime source before production use.
4. Reconcile the two different root ledger implementations (`lib.rs` and `lib (1).rs`) before selecting a canonical ledger crate. Neither file is moved or silently preferred by this change.
5. Map root-level modules and their imports before creating `ftw-core`, `prudence-ledger`, or other crate boundaries.
6. Bring Spectrum Manager into the workspace only after its actual implementation paths and dependencies are confirmed. The current branch inventory includes schemas and UI artifacts, but not a verified service implementation at the proposed path.
7. Keep Android, radio/firmware, website, and service deployment artifacts as platform/application boundaries; do not force them into Rust crates.

## Workspace commands

From the repository root:

```sh
cargo metadata --no-deps --format-version 1
cargo fmt --all -- --check
cargo check --workspace
cargo test --workspace
```

The commands above are the verification plan. They have not been run by this commit.
