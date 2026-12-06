# Venice Bridge Repository Map

**Status:** Architecture index and reserved module map  
**Branch baseline:** `rebuild/venice-workspace-1.0`  
**Purpose:** Give every existing subsystem and planned capability an explicit home before source files are moved.

This document is an organizing contract, not evidence that every listed module is implemented. A directory or module marked **RESERVED** is a placeholder for future work. Do not wire, deploy, or claim functionality solely because a placeholder exists.

## Related architecture assessments

## FTW Ring / Opportunistic Connectivity

- [FTW Opportunistic Connectivity Inventory](FTW-OPPORTUNISTIC-CONNECTIVITY-INVENTORY.md) — read-only inventory of the FTW Ring opportunistic-connectivity source files, design documents, archive, historical build evidence, structural discrepancies, and migration gates. Archive internals and the remembered ~42-file count remain unverified until the ZIP manifest is extracted.

- [AREDN Network Integration](AREDN-INTEGRATION.md) — read-only adapter architecture for authorized AREDN inventory, RF/DTD/supernode topology, provenance, and telemetry. Specification only; no live connector is implied.

- [External Mesh Compatibility Assessment](EXTERNAL-MESH-COMPATIBILITY.md) — design-only assessment of SignalMatrix and Crow, proposed Venice Bridge boundaries, integration risks, and verification plan. No integration or deployment is implied.
- [Southern California Mesh Ecosystem](SOUTHERN-CALIFORNIA-MESH-ECOSYSTEM.md) — field-reported Meshtastic and MeshCore activity, regional observations, independent adapter boundaries, congestion/privacy controls, and staged verification plan. Research only; reported counts, locations, and configurations are not live-verified inventory or permission to connect.

## Status legend

- **EXISTS** — corresponding source or documentation is present in the inspected branch.
- **PARTIAL** — some artifacts exist, but integration, ownership, or acceptance tests remain incomplete.
- **RESERVED** — create the directory and its README marker when the structural migration is approved; no implementation is implied.
- **VERIFY** — the named subsystem was mentioned in project planning but was not found under an unambiguous name in the inspected branch inventory.

## Target repository layout

```text
/
├── apps/
│   ├── venice-tag/                 # PARTIAL: Tag/community client and experience
│   ├── ftw-ring/                   # EXISTS/PARTIAL: Android connectivity and secure packet engine
│   ├── beach-board/                # EXISTS/PARTIAL: public bulletin-board application
│   └── ftw-viewer/                 # PARTIAL: Spectrum/FTW viewer
│
├── crates/
│   ├── venice-core/                # RESERVED: shared types, identity, clock, crypto contracts
│   ├── venice-envelope/            # EXISTS/PARTIAL: preserve current envelope/framing semantics
│   ├── prudence/                   # EXISTS/PARTIAL: evidence, policy, membership, points, checkpoints
│   ├── bridge-runtime/              # PARTIAL: node lifecycle, orchestration, adapters
│   ├── mesh/                       # EXISTS/PARTIAL: mesh frames and routing
│   ├── radio/                      # EXISTS/PARTIAL: LoRa, 915 MHz and radio interfaces
│   └── storage/                    # PARTIAL: snapshots, durable stores and recovery
│
├── services/
│   ├── bridge/                     # PARTIAL: Bridge API and runtime services
│   ├── spectrum-manager/           # PARTIAL: SM-1/SM-2 brief and viewer artifacts exist
│   ├── venice-voice/               # PARTIAL/VERIFY: calling service and signaling integration
│   └── oracle/                     # RESERVED: Oracle service/control-plane integration point
│
├── platform/
│   ├── oracle-vps/                 # EXISTS/PARTIAL: deployment boundary; no deployment implied
│   ├── governance/                 # RESERVED: governance process, authority and change control
│   ├── agents/                     # RESERVED: AI role registry, permissions and audit contracts
│   ├── mpc/                        # RESERVED: multiparty computation interfaces and key-share lifecycle
│   └── data-mesh/                  # RESERVED: data domains, discovery, policy and exchange contracts
│
├── hardware/
│   ├── radios/                     # EXISTS/PARTIAL: CC1101/915 MHz and radio capability artifacts
│   ├── spectrum/                   # EXISTS/PARTIAL: spectrum inventory, schemas and safety gates
│   ├── ftw-ring/                   # PARTIAL: FTW Ring device-side integration
│   ├── beach-board/                # PARTIAL: Beach Board device/hardware integration, if applicable
│   └── arden/                      # VERIFY: reserved adapter home; exact current artifacts not identified
│
├── adapters/
│   ├── transport/                  # PARTIAL: Wi-Fi, mesh, LoRa, VPN and future transport bridges
│   │   ├── meshtastic/             # RESERVED: protocol-specific adapter; not implemented
│   │   └── meshcore/               # RESERVED: protocol-specific adapter; not implemented
│   ├── radio/                      # PARTIAL: vendor/radio adapters
│   ├── arden/                      # VERIFY: Arden adapter home
│   ├── oracle/                     # RESERVED: Oracle control-plane/API adapter
│   ├── aredn/                      # PARTIAL: AREDN read-only integration specification; adapter code not established
│   └── data/                       # RESERVED: data-mesh connectors and projections
│
├── protocols/
│   ├── envelope/                   # EXISTS/PARTIAL: current framing and versioned wire contracts
│   ├── mesh/                       # EXISTS/PARTIAL: frame registry and transport contracts
│   ├── radio/                      # EXISTS/PARTIAL: radio capability/status schemas
│   ├── governance/                 # RESERVED: signed proposals, decisions and policy versioning
│   ├── agent/                      # RESERVED: agent identity, role and delegation contracts
│   └── data-mesh/                  # RESERVED: data product, provenance and access contracts
│
├── firmware/                       # EXISTS/PARTIAL: embedded radio sketches and device firmware
├── deploy/                         # EXISTS: deployment assets; preserve existing production boundaries
├── docs/
│   ├── architecture/
│   ├── governance/
│   ├── security/
│   ├── protocols/
│   └── operations/
└── tests/
    ├── contract/
    ├── integration/
    ├── interoperability/
    └── security/
```

## Subsystem ownership and boundaries

### Core, clock, identity and envelope

The shared core owns stable primitives and contracts. The envelope module owns the **existing** envelope/framing implementation and compatibility tests. This is a relocation/ownership boundary, not permission to invent a new envelope or alter wire bytes. Preserve Ed25519 identity semantics, canonical encodings, existing Mesh frame types, payload limits, and LoRa gating.

### Proof of Prudence

Prudence owns evidence receipts, validation context, membership views, policy evaluation, author chains, point awards, snapshots, and checkpoint interfaces. Keep the existing single sources of truth: `AuthorLog`, `MembershipRegistry`, `GatewayKeyring`, `EvidenceStore`, and `PointLedger`. Runtime glue coordinates these; it must not create parallel ledgers or duplicate membership authorities.

### Radio and Spectrum Manager

Radio owns radio abstractions and transport-facing capabilities. Spectrum Manager owns inventory, telemetry, authorization-status reporting, topology observations, and its viewer/API boundary. AFC/GVP fields remain informational unless an independently approved and authenticated provider workflow is implemented. No placeholder grants radio authorization or permits transmit configuration changes.

AREDN is represented by a source-specific, read-only adapter under `adapters/aredn/`, with Spectrum Manager owning normalized inventory/topology observations and telemetry. Keep RF, wired DTD, and supernode/WireGuard relationships as distinct link types. The architecture and owner-supplied historical observations are documented in [AREDN-INTEGRATION.md](AREDN-INTEGRATION.md); this is a specification, not a completed connector or verified route.

### Meshtastic and MeshCore

Treat Meshtastic and MeshCore as separate external mesh transports with independent adapter boundaries under `adapters/transport/meshtastic/` and `adapters/transport/meshcore/`. These are **RESERVED** target locations, not evidence of adapter code. Preserve each protocol's native message identity, addressing, payload limits, acknowledgements, hop/forwarding semantics, and connection model; a shared Bridge interface must not erase those differences.

Spectrum Manager owns radio/network inventory observations, source provenance, topology projections, and telemetry freshness. It is not the message broker, protocol implementation, or radio-control authority. The Venice Bridge runtime owns policy-gated routing coordination and audit. Cross-network forwarding is disabled by default and requires separate operator authorization, explicit allowlists, deduplication, loop prevention, and privacy/regulatory review.

Keep Venice.local Wi-Fi/LAN and local music services operational without either LoRa mesh or the Oracle VPS. Venice Voice media remains on its dedicated calling/media architecture; LoRa mesh is not a voice-media path. Regional observations, reported community activity, caveats, and the staged verification plan are maintained in [SOUTHERN-CALIFORNIA-MESH-ECOSYSTEM.md](SOUTHERN-CALIFORNIA-MESH-ECOSYSTEM.md). Reported counts, node locations, and radio settings are attributed observations, not live-verified inventory or permission to connect.

### FTW Ring, Venice Tag, Beach Board and Voice

These are application/product domains, not submodules of Prudence. They consume shared identity, crypto, transport, and storage contracts through adapters. Beach Board remains a public bulletin board and must not become a private-message, voice, or SOS store. FTW Ring's camera/security functions remain separate from general connectivity. Venice Tag's local-first music/community behavior must continue to work without the Oracle VPS.

### Oracle and Oracle VPS

Keep two concepts distinct:
- `services/oracle/` is the reserved software/service boundary for Oracle-related control-plane functionality.
- `platform/oracle-vps/` and `deploy/` describe hosting and operational deployment.

The Oracle VPS is not a required dependency for local mesh operation. Do not deploy, change DNS, open firewall ports, or alter production services as part of repository organization.

### Governance

Governance owns the human and protocol process for proposing, reviewing, approving, versioning, and revoking policy. Define who may propose, who may approve, quorum/threshold requirements where applicable, emergency powers, appeals, audit retention, and how decisions become signed, versioned policy artifacts. Governance policy must not be silently inferred from AI-agent roles.

### AI roles and delegation

The agent registry is a policy-controlled directory of roles, not a list of unconstrained autonomous agents. Each role must specify:
- purpose and allowed task classes;
- data scopes and least-privilege permissions;
- tools/actions permitted and prohibited;
- human approval gates;
- delegation limits and expiry;
- identity/authentication method;
- audit events, provenance, and revocation behavior.

An AI role cannot grant itself authority, approve its own privilege escalation, or bypass governance. High-impact actions require an explicit policy-defined human or threshold approval.

### MPC

MPC owns multiparty computation protocols, participant enrollment, key-share generation/storage/rotation/recovery, threshold signing or computation, participant availability, transcript/audit requirements, and abort/recovery rules. Keep MPC distinct from ordinary Ed25519 device identity and from the future FROST checkpoint-signing integration. No threshold protocol is considered implemented merely because an MPC directory exists.

### Data mesh

The data mesh owns data-domain boundaries and the contracts for publishing, discovering, accessing, transforming, and auditing data products. Every data product should declare an owner, schema/version, provenance, classification, retention, permitted purposes, access policy, and deletion/correction process. Keep raw personal data and application content out of the Prudence ledger by default. Local operation must not depend on a central cloud control plane.

### External mesh services: SignalMatrix and Crow

The external mesh compatibility assessment is maintained separately in [EXTERNAL-MESH-COMPATIBILITY.md](EXTERNAL-MESH-COMPATIBILITY.md). In brief:
- SignalMatrix is a candidate Linux operations/situational-awareness service.
- Crow is a candidate AREDN-node messaging service.
- They are independent upstream projects; a direct SignalMatrix-to-Crow connector is not established.
- Any future integration must use explicit adapters, one owner per physical radio, deduplication and loop prevention, documented encryption boundaries, licensing review, and authorized test networks.
- Neither project is currently represented as installed or integrated in this repository.

## Repository inventory notes from the inspected branch

The branch contains, among other artifacts:
- Rust roots such as `lib.rs`, `main.rs`, `bridge_api.rs`, `clock.rs`, `envelope_framing.rs`, `prudence_glue.rs`, `prudence_snapshot.rs`, `mesh.rs`, `lora.rs`, `node.rs`, `transport.rs`, and the `lora_link/` crate.
- FTW Ring Kotlin sources and implementation documents, including `FtwConnectivityEngine.kt`, `AwareController.kt`, `PriorityScheduler.kt`, `PacketCrypto.kt`, `FilePacketStore.kt`, and `core-api-handoff.md`.
- Spectrum artifacts including `SpectrumDashboard.tsx`, `radio-capabilities.schema.json`, `afc-status.schema.json`, `gvp-status.schema.json`, `fm_profile.json`, `fm_safety_gate.py`, and a Spectrum Manager implementation brief/roadmap.
- Radio artifacts including `915_rx_decoder.py`, `cc1101_beacon_tx.ino`, and `cc1101_sweep_rx.ino`.
- Beach Board source and frozen-scope/protocol documents.
- Venice Tag Radio artifacts including Icecast/Liquidsoap configuration and binary radio/metadata components.

Names explicitly mentioned in planning but not found as unambiguous path names in this branch inventory include **Arden** and a standalone **Venice Tag application directory**. Keep their target homes reserved pending a cross-branch/repository inventory; do not fabricate implementations.

## Migration rules

1. First produce a source-to-destination manifest for every existing file, including language, build system, owners, imports/dependencies, tests, and status.
2. Identify duplicate implementations and competing sources of truth before moving anything (including `lib.rs` versus `lib (1).rs`, and duplicate FROST files).
3. Preserve build entry points and compatibility shims while moving code in small, reviewable batches.
4. Do not move generated artifacts, logs, archives, binaries, or secrets into source modules. Classify them separately.
5. Keep each subsystem independently buildable/testable where practical; document cross-language boundaries.
6. Add module README markers for reserved domains before implementation begins.
7. Run formatting, metadata, compile, unit, integration, and protocol compatibility checks after each migration batch.
8. Do not proceed to FROST, consensus, production deployment, or the next phase while the user is reviewing a completed test gate.

## Current status

This file is the architecture map only. **No source files have been moved, renamed, deleted, or rewritten by adding this map.** All reserved modules remain design placeholders until their contracts and migration plan are reviewed and approved.
