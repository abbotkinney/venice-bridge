# Venice Bridge workspace status

## Current workspace

- Root Cargo package is `venice-rust-bus`; its existing root-level `lib.rs` and `main.rs` are explicit Cargo targets.
- `lora_link/src` is registered as a workspace crate.
- Workspace resolver 2 is enabled.
- Source files have not been reorganized into new crate boundaries.
- The rebuild work is isolated to `rebuild/venice-workspace-1.0`; `main` and production deployments are untouched.

## Security hardening applied

- Removed the embedded `SHARED_SECRET` constant from `main.rs`.
- The radio-bus now requires `VENICE_BEACON_HMAC_KEY_HEX` at startup.
- The key must decode to at least 32 bytes; there is no insecure default.
- Beacon parsing now copies validated fixed-width fields instead of casting untrusted packet bytes to a packed Rust struct.
- HMAC verification remains constant-time for the 16-byte authentication tag.

The environment variable is an interim runtime injection mechanism, not a complete secrets-management system. Production deployment must provide it from a protected secret store or root-owned environment file, restrict process access, and rotate the key. Never place the value in Git, logs, shell history, or a checked-in `.env` file.

## CI behavior

The Rust workflow now:

1. Downloads the branch source archive (avoids the repository's Git checkout object-format issue).
2. Validates Cargo workspace metadata.
3. Runs `cargo fmt --all` and then checks formatting.
4. Regenerates the workspace lockfile from manifests.
5. Runs `cargo check --locked --workspace --all-targets`.
6. Runs `cargo test --locked --workspace --all-targets`.
7. Uploads the resolved `Cargo.lock` as a short-lived workflow artifact.

Formatting and lockfile generation currently occur in the CI source copy. They are not automatically committed to this branch. The generated lockfile must be reviewed and committed after a successful run.

## Verification status

The earlier baseline run reported a successful workspace compile and 96 passing tests. That result predates the security changes above and does not verify the current commit.

The security changes and revised workflow require a fresh Actions run. No new post-change compile/test result has been confirmed yet.

## Remaining engineering work

1. Retrieve the fresh workflow run and inspect every job step.
2. Review and commit the regenerated lockfile.
3. Review the formatted Rust source output and commit formatting changes.
4. Add tests for missing/invalid environment key parsing and malformed datagram lengths; beacon authentication, wrong magic/version, expiry, and short-key checks are now covered in `main.rs`.
5. Reconcile the different root ledger implementations (`lib.rs` and `lib (1).rs`) before selecting a canonical ledger crate.
6. Map root-level modules and imports before defining additional crate boundaries.
7. Integrate Spectrum Manager only after its implementation path and dependencies are verified.

## Workspace commands

```sh
cargo metadata --no-deps --format-version 1
cargo fmt --all -- --check
cargo check --locked --workspace --all-targets
cargo test --locked --workspace --all-targets
```
