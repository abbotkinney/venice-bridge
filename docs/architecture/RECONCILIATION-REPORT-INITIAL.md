# Repository Reconciliation Report — Initial Branch Audit

**Repository:** `abbotkinney/venice-bridge`  
**Inspected branch:** `rebuild/venice-workspace-1.0`  
**Audit type:** Read-only source inspection; documentation report only  
**Status:** INITIAL / PARTIAL INVENTORY — NOT A MIGRATION AUTHORIZATION  
**Source changes:** None  
**Tests/builds:** Not run

## 1. Executive findings

The branch exists and contains a working Rust package/workspace rooted at the repository root. The root `Cargo.toml` identifies the package as `venice-rust-bus`, with the root package and `lora_link` as workspace members. The broader `apps/`, `crates/`, `services/`, `platform/`, `hardware/`, and `adapters/` layout in `docs/architecture/REPOSITORY-MAP.md` is a proposed target organization, not the current Cargo workspace layout.

The repository has meaningful existing Rust, radio, Spectrum-related, Android/Kotlin, and architecture artifacts. Several are at the repository root rather than under the target subsystem directories. A migration must therefore begin with a complete path/dependency manifest, not directory creation or blind moves.

## 2. Verified file inventory

The following exact paths were fetched successfully from the inspected branch. “Verified present” means the path and content were read; it does not mean the code was compiled, tested, deployed, or accepted.

| Path | Observed role | Reconciliation status |
|---|---|---|
| `README.md` | Venice Tag Radio quick-start and included-file list | **UPDATE REQUIRED** — describes a narrow radio stack and does not orient readers to the broader platform architecture |
| `Cargo.toml` | Root Rust package and workspace manifest | **KEEP AS BUILD AUTHORITY** — package is `venice-rust-bus`; workspace members are `.` and `lora_link` |
| `lib.rs` | Active Rust library root selected by Cargo | **KEEP / REVIEW** — declares modules including clock, Prudence glue/snapshot, envelope, mesh and checkpoint |
| `lib (1).rs` | Separate Prudence library copy | **DUPLICATE / DIVERGENT** — different header and FROST/checkpoint declarations; not selected by root Cargo manifest |
| `main.rs` | Rust binary entry point | **CLASSIFY** — current package binary; inspect dependencies and deployment role before relocation |
| `bridge_api.rs` | Minimal Railway-facing HTTP health/deployment smoke-test process | **BOUNDARY REVIEW** — source comments explicitly say it is not the mesh daemon, WireGuard endpoint, or production API |
| `clock.rs` | Four-way clock contract | **EXISTS** — wall estimate, monotonic time, HLC and bounded peer-time observations |
| `envelope_framing.rs` | Store-and-forward encryption/framing for LoRa | **EXISTS** — preserve wire compatibility and test vectors before any refactor |
| `prudence_glue.rs` | Prudence orchestration over existing ledger and clock APIs | **EXISTS** — comments explicitly avoid duplicate membership/evidence/points/HLC state |
| `prudence_snapshot.rs` | Crash-safe Prudence persistence | **EXISTS** — restore recomputes awards from signed history; snapshot hash is not authenticity |
| `checkpoint.rs` | Compact quorum checkpoint primitives | **EXISTS** — reconcile its presence with stale/inconsistent comments elsewhere |
| `mesh.rs` | Mesh relay, deduplication, TTL forwarding and store-and-forward | **EXISTS** |
| `lora.rs` | LoRa link integration with mesh | **EXISTS** — documents airtime gating and frame restrictions |
| `node.rs` | Phone-side node/mesh/app/LoRa orchestration | **EXISTS** |
| `transport.rs` | Opaque peer transport boundary | **EXISTS** — transport does not itself establish membership or application-layer encryption |
| `lora_link/Cargo.toml` | Separate Rust crate manifest | **EXISTS** — crate description references Meshtastic and LoRa link codecs/state machines |
| `lora_link/src/lib.rs` | Link crate module registry and architecture comments | **EXISTS** — documents Meshtastic Bluetooth and MeshCore companion-protocol components |
| `docs/architecture/REPOSITORY-MAP.md` | Proposed subsystem map and ownership boundaries | **UPDATE REQUIRED** — some status labels need to distinguish existing protocol components from absent end-to-end adapters |
| `docs/architecture/AREDN-INTEGRATION.md` | Read-only AREDN integration specification | **DESIGN ONLY** — no live connector established by this document |
| `docs/architecture/EXTERNAL-MESH-COMPATIBILITY.md` | SignalMatrix/Crow compatibility assessment | **DESIGN ONLY** |
| `docs/architecture/SOUTHERN-CALIFORNIA-MESH-ECOSYSTEM.md` | Meshtastic/MeshCore field assessment | **RESEARCH ONLY** |
| `FtwConnectivityEngine.kt` | Android connectivity engine | **EXISTS AT ROOT** — target app/module path is not established by this audit |
| `SpectrumDashboard.tsx` | Spectrum dashboard UI | **EXISTS AT ROOT** — target service/app boundary needs confirmation |
| `radio-capabilities.schema.json` | Radio registration/capability schema | **EXISTS AT ROOT** |
| `afc-status.schema.json` | Reported AFC status schema | **EXISTS AT ROOT** — filename/schema describes reported status, not an authorization decision |
| `gvp-status.schema.json` | Reported GVP device status schema | **EXISTS AT ROOT** — not an FCC designation |
| `fm_profile.json` | FM profile configuration | **EXISTS AT ROOT** — operational authorization and safety review remain separate |
| `fm_safety_gate.py` | FM output safety gate | **EXISTS AT ROOT** |
| `915_rx_decoder.py` | 915 MHz receiver decoder | **EXISTS AT ROOT** |
| `cc1101_beacon_tx.ino` | CC1101 beacon transmitter firmware | **EXISTS AT ROOT** |
| `cc1101_sweep_rx.ino` | CC1101 sweep receiver firmware | **EXISTS AT ROOT** |

## 3. Material discrepancies and corrections required

### 3.1 README is not a platform-level entry point

The current README describes Venice Tag Radio, Icecast/Liquidsoap, FM output, and 915 MHz metadata. It is useful subsystem documentation, but it is not an adequate landing page for the repository's broader Bridge, Prudence, Spectrum Manager, FTW Ring, Beach Board, governance, and infrastructure work.

**Required change:** replace the root README with a platform overview and navigation index, while preserving the radio-specific quick-start in a dedicated Venice Tag Radio document. Do not discard the existing technical instructions.

### 3.2 The target architecture is not the current source layout

The architecture map is explicit that it is a target map. Current verified source paths include root-level Rust modules, root-level Spectrum/radio artifacts, and a root-level Kotlin file. The proposed target directories are not yet a demonstrated physical layout.

**Required change:** create a path-by-path source-to-destination manifest before any move. Record language, build owner, imports, consumers, tests, generated/operational status, and compatibility constraints.

### 3.3 Prudence duplicate must be resolved before migration

`lib.rs` and `lib (1).rs` have different blob SHAs and materially different opening declarations. The root manifest selects `lib.rs` as the library path. The alternate file includes FROST-related declarations and a different description of checkpoint functionality.

**Required change:** determine provenance and intended status of the alternate file; compare the complete files and related checkpoint/FROST modules; establish one canonical implementation. Do not delete, overwrite, rename, or merge either file as part of this report.

### 3.4 Checkpoint documentation is inconsistent

The active `lib.rs` opening comments say quorum/checkpoints are not implemented, while the module list declares `checkpoint` and a separate `checkpoint.rs` file exists.

**Required change:** review actual checkpoint implementation and tests, then correct comments/status claims. Presence of checkpoint primitives alone does not establish a complete quorum protocol, FROST coordinator, key rotation, or production acceptance.

### 3.5 Meshtastic/MeshCore status needs finer labels

The repository map currently describes the Meshtastic and MeshCore adapter locations as reserved. However, the verified `lora_link` crate documentation already identifies Meshtastic Bluetooth session handling and MeshCore companion-protocol codec/session components, and `lora.rs` connects the link crate to the mesh.

**Required change:** distinguish:
- protocol codec/session-state-machine code already present;
- the existing LoRa-to-mesh integration;
- any missing Bridge-level adapter, gateway lifecycle, telemetry/provenance projection, policy enforcement, and interoperability tests.

Do not label the complete integration as implemented without verifying those higher-level pieces. Do not describe the protocol work as an empty placeholder either.

### 3.6 Spectrum artifacts are physically present but not yet reconciled to ownership

The dashboard and radio/AFC/GVP schemas and FM/915 MHz artifacts were verified at the repository root. The map describes their intended Spectrum Manager and hardware homes, but the audit did not establish a complete service build, API contract, tests, or deployment ownership.

**Required change:** map each UI, schema, radio profile, safety gate, decoder, and firmware file to its authoritative owner and identify the data/API contract between them. Keep AFC/GVP informational unless a separately approved authenticated provider workflow exists.

### 3.7 FTW Ring, Beach Board, Venice Tag and Venice Voice need exact path-level inventories

The map records these domains and several expected artifacts, but this pass did not establish complete file trees, build manifests, or integration tests for each. A single Kotlin file at the repository root does not establish a complete Android application layout. A Rust `board` module does not by itself establish the full Beach Board application boundary.

**Required change:** enumerate each product's actual files, build entry points, assets, tests, dependencies and release status before assigning final destinations.

### 3.8 Governance, agents, MPC, data mesh and Oracle remain architecture domains until verified

The map reserves homes for governance, AI roles, MPC, data mesh, and Oracle service boundaries. This audit did not verify complete implementation directories or working integrations for those domains.

**Required change:** keep these explicitly marked **RESERVED / DESIGN** until concrete files, tests, owners, and acceptance criteria are identified. Oracle hosting/deployment must remain separate from local-first runtime dependencies.

## 4. Recommended ownership mapping

| Existing artifact/domain | Proposed owner | Next action |
|---|---|---|
| Root Rust ledger, clock, checkpoint, glue and snapshot modules | Prudence / Rust core | Resolve canonical library source and module boundaries first |
| `mesh.rs`, `transport.rs`, `node.rs`, `lora.rs` | Mesh and Bridge runtime | Document module/API dependency graph before moving |
| `lora_link/` | Transport protocol/link layer | Audit Meshtastic and MeshCore code separately; add fixture/test inventory |
| Spectrum dashboard and JSON schemas | Spectrum Manager | Identify API/schema owners and tests |
| FM profile, safety gate, decoder, CC1101 firmware | Radio / hardware | Separate firmware, operator configuration, and safety documentation |
| `FtwConnectivityEngine.kt` and related Android sources | FTW Ring | Locate full Android project root and build configuration |
| Beach Board artifacts | Beach Board | Establish exact source tree and frozen-scope contract |
| Icecast/Liquidsoap and radio playout | Venice Tag Radio subsystem | Preserve as a subsystem; move only with explicit dependency manifest |
| AREDN and external mesh assessments | Architecture / integration docs | Keep design-only until authorized fixtures and acceptance tests exist |
| Governance, agents, MPC, data mesh, Oracle | Platform architecture | Reserved until implementation evidence exists |

## 5. Audit limitations

This is an initial path-level audit, not an exhaustive recursive repository inventory. The available private-repository file reader allowed exact-path reads, but the directory-tree listing attempt did not return a usable tree. Therefore:

- A path marked “not checked” must not be treated as absent.
- No claim is made that the verified list contains every file.
- The root README and architecture map were read; not every referenced subsystem file was fetched.
- No source files were modified, moved, deleted, or renamed.
- No tests, builds, CI workflows, deployment, radio operations, or live integrations were run.
- Current CI state and branch-head commit SHA were not established by this audit.

A complete inventory requires a recursive Git tree for the exact branch (or an equivalent repository checkout/tree export), followed by dependency/build/test inspection.

## 6. Next gated work

1. Obtain the complete recursive tree for `rebuild/venice-workspace-1.0`.
2. Produce a machine-checkable inventory with path, blob SHA, file type, subsystem, build owner, test coverage and proposed destination.
3. Compare `lib.rs` and `lib (1).rs` fully and reconcile checkpoint/FROST history.
4. Inspect the `lora_link` modules and tests; update the mesh status labels accurately.
5. Reconcile Spectrum Manager, FTW Ring, Beach Board, Venice Tag Radio, Venice Voice, Arden and Oracle artifacts.
6. Draft the source-to-destination migration manifest and review it before any source move.
7. Keep the Prudence recovery-CI gate intact. No source changes to the gated Rust work until the required CI result is confirmed; after the full suite is green, stop for the requested full review.

**Decision:** documentation and inventory work may proceed. Source migration, adapter implementation, protocol changes, deployment, and changes to the gated Prudence/Rust code remain blocked pending the above review.
