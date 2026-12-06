# Venice Bridge workspace status

## Current workspace

- Active branch: `migration/ftw-compatibility-1.0`, based on `rebuild/venice-workspace-1.0`.
- Root Cargo package is `venice-rust-bus`; its existing root-level `lib.rs` and `main.rs` are explicit Cargo targets.
- `lora_link/src` is registered as a workspace crate.
- Workspace resolver 2 is enabled.
- The FTW Ring / FTW Neighborhood baseline is isolated under `ftw/` and is not wired into the Rust build.
- Duplicate non-canonical artifacts were moved to `review/legacy/`; they remain available for review but are not compiled.
- `main` and production deployments are untouched.

## Security hardening applied

- Removed the embedded `SHARED_SECRET` constant from `main.rs`.
- The radio-bus now requires `VENICE_BEACON_HMAC_KEY_HEX` at startup.
- The key must decode to at least 32 bytes; there is no insecure default.
- Beacon parsing now copies validated fixed-width fields instead of casting untrusted packet bytes to a packed Rust struct.
- HMAC verification remains constant-time for the 16-byte authentication tag.

The environment variable is an interim runtime injection mechanism, not a complete secrets-management system. Production deployment must provide it from a protected secret store or root-owned environment file, restrict process access, and rotate the key. Never place the value in Git, logs, shell history, or a checked-in `.env` file.

## CI behavior

The Rust workflow runs for both `rebuild/venice-workspace-1.0` and `migration/ftw-compatibility-1.0`. It:

1. Checks out the triggering commit.
2. Verifies formatting with `cargo fmt --all -- --check`.
3. Runs `cargo check --locked --workspace --all-targets`.
4. Runs `cargo test --locked --workspace --all-targets`.
5. Runs strict Clippy with `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings`.

`Cargo.lock` is committed on this migration branch, so CI uses the reviewed lockfile rather than regenerating it.

## Verification status

The migration branch has passed locally:

- `cargo fmt --all -- --check`
- `cargo check --locked --workspace --all-targets`
- `cargo test --locked --workspace --all-targets` — 187 tests passed.
- `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings`

## FTW compatibility boundary

The `ftw/` directory preserves the original Kotlin/Android implementation as a migration reference, including packet encryption and signatures, durable packet storage, relay custody, HTTPS/WSS transport, durable acknowledgements, network authorization, Wi-Fi Aware, scheduling, monitoring, batching, and related tests/documentation. It is intentionally isolated from the active Rust crate until each integration gate in `ftw/COMPATIBILITY.md` is reviewed.

The active Rust transport is not yet an FTW-compatible replacement for encryption, custody, durable ACKs, or approved-network gating. HoneyBadger, Oracle governance, and the FROST draft also remain unimplemented or architectural/reserved in the active Rust workspace.

## Remaining engineering work

1. Decide whether to port FTW invariants into Rust modules or keep the Kotlin baseline as the Android implementation.
2. Add a reviewed dependency and module boundary before activating the FROST draft.
3. Design and implement HoneyBadger and Oracle governance rather than treating their names as placeholders.
4. Define the Rust-to-Android interoperability protocol, including encrypted payloads, custody, durable ACKs, and approved-network admission.
5. Add cross-language compatibility vectors before any production integration.
6. Run CI on GitHub after the branch is pushed and inspect the full Actions result.

## Workspace commands

```sh
cargo fmt --all -- --check
cargo check --locked --workspace --all-targets
cargo test --locked --workspace --all-targets
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
```
