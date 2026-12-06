# FTW compatibility boundary

This directory is the isolated migration boundary for the original FTW Ring / FTW Neighborhood implementation.

## Baseline

The source files in this directory were copied read-only from the repository `main` branch at migration-branch creation time. The original root-level files remain untouched until a reviewed move or build integration is approved.

The Kotlin implementation remains the security baseline for:

- recipient-encrypted and signed packet envelopes;
- durable packet queues and replay tombstones;
- relay custody versus final delivery separation;
- HTTPS transport, endpoint binding, token scoping, and durable ACK validation;
- Wi-Fi Aware authenticated peer discovery and encrypted session framing;
- explicit opt-in, authorization, and fail-closed behavior.

## Layout

- `core/` — FTW core contracts, packet crypto, durable queue, scheduler, and opaque relay.
- `android/` — Android network monitoring, secure transport, Wi-Fi Aware, and lifecycle integration.
- `tests/` — original FTW unit and policy tests.
- `docs/` — original FTW protocol and security documentation.
- `gradle/` — build metadata needed to integrate the Kotlin baseline as a separately reviewed module.
- `COMPATIBILITY.md` — source-to-rebuild compatibility contract and migration blockers.
- `MIGRATION-MANIFEST.md` — exact baseline file mapping.

## Important boundary

This folder is not yet wired into the Rust workspace and does not claim Rust/Kotlin wire compatibility. Do not replace `PacketCrypto`, `FilePacketStore`, `RelayProtocol`, `SecureTransport`, or `AwareController` with the Rust transport until compatibility tests cover encryption, identity, custody, ACK, replay, and network-gating semantics.

No production deployment, Android publication, Oracle/VPS change, DNS change, or firewall change is part of this branch.
