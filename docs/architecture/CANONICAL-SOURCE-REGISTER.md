# Canonical Source Register

**Version:** 1.2
**Date:** 2026-12-06
**Status:** Reviewable architecture record; no source activation implied
**Target branch:** `migration/ftw-compatibility-1.0`
**Target commit:** `48169fb5ece97c9c6bf91b07254d581f4c9b8d47b467faf049c60babb0f35eb4`
**Prior verified documentation checkpoint:** `5257c6752a148648bc70db63b335125f23c24d1c4a2614d7cb019bcbfb728abd`
**Purpose:** Identify the current source of truth, owner boundary, build status, and unresolved authority for each major subsystem before future consolidation.

**Evidence references:** [Repository Map](REPOSITORY-MAP.md), [Security Boundary Register](SECURITY-BOUNDARY-REGISTER.md), [Protocol Compatibility Matrix](PROTOCOL-COMPATIBILITY-MATRIX.md), [Migration and Consolidation Plan](MIGRATION-CONSOLIDATION-PLAN.md), [AREDN Integration](AREDN-INTEGRATION.md), [SignalMatrix/Crow Audit](SIGNALMATRIX-CROW-SOURCE-AUDIT.md).

## Status vocabulary

- **Canonical/active:** compiled or directly exercised by the current workspace.
- **Reference/isolated:** preserved for compatibility or migration; not wired into the active build.
- **Partial:** artifacts exist, but the service, adapter, or acceptance boundary is incomplete.
- **Reserved:** architectural home only; no implementation is implied.
- **External:** upstream project or operator-controlled system; do not copy or control without separate approval.

## Register

| Domain | Current source of truth | Owner boundary | Status | Build/test state | Authority decision needed |
|---|---|---|---|---|---|
| Rust package manifest | `Cargo.toml`, `Cargo.lock` | Venice Rust workspace | Canonical/active | Locked check, tests, and strict Clippy pass | None for current workspace; preserve lockfile review |
| Venice Bridge | `lib.rs`, `main.rs`, `bridge_api.rs`, transport/mesh modules, and architecture records | Infrastructure and coordination layer for authorized devices, services, and local networks | Canonical/active/partial | Rust workspace is compiled and tested; external integrations remain bounded | Define stable adapter contracts without becoming the FTW security owner or Venice Tag product |
| Rust core library | `lib.rs` and modules imported from it | Venice Rust core | Canonical/active | Root library tests pass | Reconcile historical duplicate provenance before any future move |
| Radio-bus binary | `main.rs` | Venice Rust radio bus | Canonical/active | Binary tests pass; beacon key is runtime-injected | Define long-term secret provisioning and Python interoperability |
| LoRa/radio link crate | `lora_link/src/` | Radio transport boundary | Canonical/active | Crate tests pass | Preserve as crate boundary until adapter ownership is approved |
| Rust envelope/framing | `envelope_framing.rs` | Venice Rust envelope layer | Canonical/active | Covered by root tests | Define cross-language vectors with FTW before integration |
| Identity/membership/Prudence | `identity.rs`, `ledger_policy.rs`, `prudence_glue.rs`, `prudence_snapshot.rs`, related root modules | Venice Rust governance foundations | Canonical/active | Root tests pass | Define relationship to future governance/MPC/FROST layers |
| BeachBoard | `lib.rs` declares `pub mod board`; `board.rs`, `docs/protocols/beachboard-gossip-ledger.md`, scope freeze | Public bulletin-board domain | Canonical/active/partial | Compiled in the root library; codec, gossip/feed, authentication, and scope tests pass | Keep private messages, voice, and SOS outside this ledger; product integration remains bounded |
| FROST quorum draft | `frost_quorum.rs` | Future checkpoint threshold-signing layer | Reference/isolated | Not compiled; dependencies not active | Review protocol, transport authentication, key lifecycle, and dependency versions |
| Duplicate FROST artifact | `review/legacy/frost_quorum-experimental.rs` | Historical provenance/review | Reference/isolated | Not compiled | Preserve or retire only after provenance decision |
| FTW Ring / Neighborhood | `ftw/core/`, `ftw/android/`, `ftw/tests/`, `ftw/docs/` | Android secure connectivity baseline | Reference/isolated | Kotlin baseline preserved; not wired into Rust build | Decide port, bridge, or continued Android ownership |
| Venice Tag | `README.md`, `website_content.txt`, and Venice Tag Radio/Icecast/Liquidsoap artifacts identified by the Repository Map | Community-facing identity, discovery, onboarding, and local interaction experience | Partial/verify | No standalone Venice Tag application directory established in this branch | Keep Venice Tag distinct from Bridge infrastructure and FTW security ownership |
| Historical duplicate ledger | `review/legacy/lib-experimental.rs` | Historical provenance/review | Reference/isolated | Not compiled | Compare APIs, security behavior, and history before retirement |
| Spectrum Manager | `IMPLEMENTATION-BRIEF.md`, `ROADMAP.md`, `SpectrumDashboard.tsx`, schemas | Future inventory/observability service | Partial | Service directory and runtime implementation not established | Approve service package and API integration plan |
| AREDN integration | `docs/architecture/AREDN-INTEGRATION.md` | Read-only Bridge adapter boundary | Partial/specification | No adapter implementation | Approve authorized data source and fixture contract |
| SignalMatrix/Crow | `docs/architecture/SIGNALMATRIX-CROW-SOURCE-AUDIT.md`, `EXTERNAL-MESH-COMPATIBILITY.md` | External services | External/reference | No dependency or connector | Pin upstream revisions and resolve licenses before reuse |
| 915 MHz receiver | `915_rx_decoder.py`, `cc1101_sweep_rx.ino`, related artifacts | Hardware/radio integration | Partial/reference | Standalone artifacts; not a verified Bridge adapter | Replace hardcoded secret and define authenticated IPC contract |
| FM safety gate | `fm_safety_gate.py`, `fm_profile.json` | Local operator-controlled RF safety | Partial/reference | Standalone script; not an authorization provider | Security review and operator/regulatory validation |
| Oracle control plane | `docs/architecture/REPOSITORY-MAP.md`, `deploy/wireguard/`, deployment notes | Optional remote coordination | Reserved/partial | No required local runtime dependency | Define API, data ownership, offline behavior, and approval gates |
| Governance | Architecture map and policy modules | Human/protocol policy process | Reserved/partial | No complete governance service | Define authority, quorum, appeals, revocation, and signed policy artifacts |
| MPC | Architecture map only | Threshold computation/key-share boundary | Reserved | No implementation | Define participant, transcript, recovery, and audit contracts |
| Arden | Reserved paths in architecture map | Future adapter/hardware boundary | Verify/unimplemented | No unambiguous source found | Identify upstream/project meaning before creating code |

## Rules for future changes

1. A file being present does not make its subsystem active or authoritative.
2. A reserved directory must not be treated as an implementation.
3. External projects remain separate until exact revisions, licenses, security boundaries, and tests are recorded.
4. Any source-of-truth change must update this register and the compatibility matrix in the same review.
5. No FROST, governance, MPC, Oracle, AREDN, Crow, SignalMatrix, or RF control path becomes active through documentation alone.

## Cross-reference status

This register is the source-of-truth index for the four-record documentation layer. The security guarantees and non-bypassable controls are defined in the [Security Boundary Register](SECURITY-BOUNDARY-REGISTER.md); interoperability claims are constrained by the [Protocol Compatibility Matrix](PROTOCOL-COMPATIBILITY-MATRIX.md); any future move or consolidation must follow the [Migration and Consolidation Plan](MIGRATION-CONSOLIDATION-PLAN.md). The [Repository Map](REPOSITORY-MAP.md), [AREDN Integration](AREDN-INTEGRATION.md), and [SignalMatrix/Crow Audit](SIGNALMATRIX-CROW-SOURCE-AUDIT.md) remain supporting evidence, not replacements for this register.
