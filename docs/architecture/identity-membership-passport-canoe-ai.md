# Venice Bridge identity, membership, Passport, Canoe and AI accounting architecture

**Status:** architecture design for review; no credential format, wire format, or ledger rule is changed by this document.
**Branch:** `architecture/adapter-first-core-v1`
**Baseline:** canonical workspace `39269f937a061f5448ff692651d361cb146a75628255d6dfc744c7bd0d2cedf6`
**Related source:** Passport prototype snapshot `feature/passport-001-foundation` at `a47d97e11b8706a9992ed28f2e7ce345eed267b0382c5ef09c58f718acff9141`; PoP 0.2 Offline AI Strain Addendum supplied in project files.

## 1. Decision

Use **one Bridge membership authority** for humans, devices, AI agents, and services. They are different principal kinds under one membership lifecycle, not separate identity systems.

- **Bridge Core** owns cryptographic identity binding, enrollment, membership state, authorization context, trust history, revocation and capability grants.
- **Passport** is a user-facing module. It presents a person's Canoe and the evidence-backed view of their participation. It is not itself a credential issuer or trust authority.
- **Canoe** is the portable participant profile/agent that represents a participant across Harbours. It carries personal preferences and a reference to identity credentials, while current link/network facts are discovered from the attached Harbour and Bridge. A Canoe is not a transport, node, or membership authority.
- **Harbour** is a place of interaction/infrastructure, not a trust authority merely by being reachable.
- **Adapters** carry authenticated Bridge traffic. They cannot mint identities, enroll members, grant scopes, or elevate trust.
- **Prudence** evaluates eligible evidence and records non-transferable recognition under policy.
- **AI Resource Accounting** measures local inference/resource strain and reconciles bounded summaries. It is not a second membership registry and is not the same thing as Prudence points.

## 2. Principal kinds and membership lifecycle

A single principal namespace should support at least:

| Principal kind | Identity binding | Additional accountability |
|---|---|---|
| Human | One or more enrolled public-key/device credentials | Human-controlled recovery, consent and delegation |
| Device / node | Provisioned device or node key | Owner/operator relationship, hardware/service scope |
| AI agent | Dedicated agent key or workload identity | Sponsoring operator, model/build digest, permitted task scopes, resource policy |
| Service | Service/workload key | Owning organization/operator, service version and declared functions |

An AI agent must have its **own principal identity**. It must not impersonate its human operator, and the operator must not be hidden. Record the sponsor/operator relationship as a separately authenticated relationship.

Membership states:

- Pending — enrollment proposed, not yet authorized.
- Active — credential and scopes accepted under the applicable governance policy.
- Suspended — temporarily denied use while evidence or governance is reviewed.
- Revoked — credential or membership permanently invalid from a defined epoch/time boundary.

Membership records should include principal ID, principal kind, issuer, optional operator/sponsor, credential references, scopes, policy version, validity interval, and status history. Avoid storing unnecessary personal details in replicated records.

The exact credential wire format, issuer authority, recovery mechanism, governance threshold, and epoch semantics remain to be specified. Do not implement a new credential format as part of the adapter PR.

## 3. Historical membership and trust

Membership is not merely a current boolean.

Evidence verification must resolve the issuer and witness authorization against the authenticated membership snapshot that applied when the evidence was issued. A later trust change must not silently rewrite the validity of old evidence; revocation and compromise handling require explicit policy and epoch semantics.

The active repository already has a MembershipRegistry and checkpoint/trusted-set machinery, but the historical evidence binding is not complete. This design does not claim otherwise.

The following must be tested before ledger settlement relies on membership:
- membership snapshot selected by evidence epoch;
- missing snapshot fails closed / remains pending rather than falling back to current trust;
- issuer and witnesses were authorized at the relevant epoch;
- revocation and suspension boundaries are deterministic;
- duplicate issuer/witness identities are rejected;
- conflicting or reordered membership changes produce deterministic results;
- local uncheckpointed trust changes cannot manufacture globally trusted status.

## 4. Passport and Canoe responsibilities

The Passport source handoff defines the product relationship clearly:

- Passport is the human-facing experience for a person's Canoe.
- The Canoe is the portable personal participant.
- Venice Bridge handles discovery, authentication, authorization, sessions and routing.
- A Harbour is a place of interaction, not a trust authority.
- Services provide functions; transports carry data.

Preserve that distinction in implementation.

### Passport module may
- display local participant identity and membership status;
- show credential/permission summaries and expiry/revocation notices;
- show available services and routes with evidence-scoped statuses;
- let the participant request enrollment, renewal, revocation or permission changes through Bridge APIs;
- display AI agents explicitly delegated to or operated by the participant, without conflating their identity with the human.

### Passport must not
- create trusted membership by editing local UI state;
- treat a local stamp, QR code, profile, or Canoe file as proof of authenticated membership;
- invent live reachability, bandwidth, latency, energy or hardware measurements;
- imply that a Harbour's capacity or transport capabilities are universal network properties.

The Passport's existing five evidence statuses remain exact: `Verified`, `Designed`, `Experimental`, `Planned`, `Unavailable`. A status must be scoped to its supporting evidence.

### Canoe profile split

Separate portable participant state from live network facts.

Portable participant state may include identity references, preferences, locally held credential references, consent, service preferences, and locally queued work. It must be encrypted/protected according to the credential and privacy design.

Live attachment state comes from the current Bridge/Harbour: reachable peers, adapter availability, MTU, measured latency, throughput, policy, route quality and local capacity. Do not copy one Harbour's measurements into the Canoe as universal capabilities.

A Canoe can move between Harbours. Its identity and preferences travel with it; its available routes and services are renegotiated at each attachment.

## 5. AI agents as first-class members

An AI agent is a member principal with constrained authority, not an honorary alias for its operator.

Every enrolled AI agent should have:
- unique agent principal ID and cryptographic workload identity;
- authenticated operator/sponsor relationship;
- model/build digest and declared runtime class;
- explicit scopes and allowed task categories;
- resource budget and rate limits;
- membership status, validity and revocation;
- attributable task claims and evidence references.

The operator relationship grants accountability, not automatic permission to act as the operator. AI agent keys should be independently revocable without necessarily revoking the human's membership.

AI agents may provide community services, such as local inference, telemetry summaries, anomaly flags and routing hints, only within granted scopes. An agent cannot attest to its own useful work or create its own trusted witness set.

## 6. Keep the two PoP 0.2 accounting tracks separate

The supplied PoP 0.2 Offline AI Strain Addendum defines a three-layer design:

1. **Node-local AI resource ledger:** raw input/output token counts, byte sizes, latency and remaining local compute/battery budget. Kept local and pruned after checkpoint finalization.
2. **Venice Ledger:** deduplicated `InferenceReported` claims and canonical `AiStrainTelemetry` hashes, without raw prompts or outputs; reconciled by `(HLC, author_id, record_hash)` and gated by trusted witnesses.
3. **HoneyBadgerBFT + FROST:** epoch Merkle roots and cumulative strain totals, agreed by the validator layer.

Keep this design distinct from Prudence recognition:

### A. Resource accounting
Measures what an agent/node consumed or contributed in resource terms: token counts, ingress/egress bytes, latency and budget. Enforces local/epoch limits and prevents uncontrolled network strain.

### B. Prudence recognition
Records eligible, independently verified contributions under PoP policy. A token count is not proof of useful work; generated text is not proof of useful work; an AI's self-report is not a witness.

The two tracks may reference the same task or evidence hash, but they must not be interchangeable:
- spending tokens does not automatically earn Prudence points;
- earning points does not automatically mint a spendable compute balance;
- resource budgets are not transferable currency unless a separately reviewed economic system is explicitly designed;
- points remain non-transferable recognition under the current PoP design.

## 7. AI task evidence and privacy

The supplied addendum proposes:
- an `InferenceReported` action category for completed offline AI tasks;
- input-anchored deduplication using `(author_id, action, subject_hash)`;
- subject hash derived from the underlying input telemetry/event, never generated text;
- zero self-attestation: the AI daemon on Node A cannot sign its own EvidenceReceipt;
- distinct trusted witnesses meeting `min_trusted_witnesses`;
- epoch-batched strain accounting;
- raw prompts/outputs remain off the replicated ledger.

Preserve those as design requirements, subject to detailed protocol review.

Additional boundaries:
- Do not put raw prompts, responses, private source material, personal data or secret model inputs on the replicated ledger.
- Store only the minimum deterministic task/input commitment and canonical telemetry summary needed for deduplication and verification.
- A witness should attest only to facts it can independently observe; it cannot certify semantic correctness merely because it received a hash.
- Define what counts as a verifiable outcome for each task class (e.g. routing hint accepted by a deterministic validator, telemetry summary matching signed readings, anomaly flag confirmed by independent data).
- Separate model identity/digest from human identity and from task subject.
- Apply retention limits to local raw accounting records and document what survives checkpoint finalization.

## 8. Canonical AI telemetry and review flags

The supplied addendum specifies a 56-byte big-endian `AiStrainTelemetry` record:

- `tokens_in: u32`
- `tokens_out: u32`
- `bytes_ingress: u64`
- `bytes_egress: u64`
- `model_digest: [u8; 32]`

Its canonical byte layout is 4 + 4 + 8 + 8 + 32 = 56 bytes. This is an application/ledger payload schema, not an adapter header or membership credential.

The supplied sample `EpochAiWallet::check_budget` is a proposal, not verified repository code. Before implementation, fix and test arithmetic semantics:
- widen token operands before addition to avoid u32 overflow before conversion;
- use checked or saturating arithmetic consistently and define overflow as rejection, not silent budget acceptance;
- bind budget policy version and epoch to the claim;
- define whether counters are per-agent, per-node, per-model, or per-sponsor;
- define how offline agents reconcile competing local counters without double charging;
- define how retries and duplicate claims are idempotent;
- define witness authority and checkpoint-finalization semantics.

Do not describe the addendum's sample Rust as implemented until it is in the repository and tests pass.

## 9. Module/API boundaries

| Component | Owns | Must not own |
|---|---|---|
| Identity service | Key identity, credential verification, identity binding | UI presentation, transport selection |
| Membership service | Enrollment, status history, scopes, trust snapshot lookup, revocation | Radio framing, UI-only trust state |
| Passport | Human-facing identity/Canoe presentation and consent workflows | Credential authority, live trust mutation |
| Canoe profile service | Portable participant preferences and local state | Universal network measurements or transport drivers |
| Adapter manager | Adapter discovery, descriptors, capabilities, health and routing candidates | Membership grants, application payload semantics |
| Prudence | Evidence policy, deterministic classification and recognition | Raw network I/O, self-attestation, resource budget as points |
| AI Resource Accounting | Local strain measurements, budget gating, deduplication summaries | Membership authority, Prudence point issuance |
| AI agent module/runtime | Scoped task execution and task-result proposals | Self-witnessing, self-enrollment, policy bypass |

## 10. Implementation sequence

1. Keep this architecture document and the adapter inventory as design references; do not implement credential formats in the adapter PR.
2. Inspect and preserve the existing Passport branch as a UI prototype; do not merge it as core identity.
3. Define core `PrincipalId`, `PrincipalKind`, membership state and authenticated operator relationship in a separate membership contract proposal. Reconcile names and types with existing `identity.rs`, `MembershipRegistry` and checkpoint code before coding.
4. Add deterministic membership-history tests before connecting Passport, AI claims or Prudence settlement.
5. Define AI resource accounting as a separate module using the addendum's 56-byte telemetry contract only after arithmetic, policy epoch, deduplication and privacy tests are specified.
6. Connect Passport to read-only membership/Canoe APIs first; later add signed enrollment and consent actions.
7. Connect adapters only to authenticated Bridge peers; adapter descriptors may report link facts but never membership authority.
8. Add AI agent enrollment only after membership lifecycle, operator binding, revocation and historical verification are tested.

## 11. Non-goals

- No new identity or membership wire format in this design change.
- No automatic trust for AI agents, vehicle nodes, Harbours or adapters.
- No raw prompts or generated responses in the Venice Ledger.
- No fungible token economics or financial balance implied by the word “tokens.”
- No claim that Passport is already connected to live membership.
- No claim that AI telemetry, EpochAiWallet or InferenceReported are implemented in the active Rust workspace.
- No merge or deletion of the Passport branch.
