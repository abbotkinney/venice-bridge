# Venice Bridge adapter-first architecture proposal

**Status:** architecture proposal for review; no wire-format migration or runtime rewrite is authorized by this document.
**Branch:** `architecture/adapter-first-core-v1`
**Base:** `rebuild/venice-workspace-1.0` at `39269f937a061f5448ff692651d361cb146a75628255d6dfc744c7bd0d2cedf6`

## 1. Objective

Venice Bridge must accept new transports and capabilities without requiring changes to existing modules or to the stable core. A module should be installable behind a published contract; a transport adapter should move canonical packets without understanding application semantics.

The design goal is **one authority for each contract**, not one giant protocol that tries to do everything.

This is an additive target architecture. Existing wire formats, phone runtime, Board events, voice-note experiments, and radio integrations remain compatibility surfaces until separately tested and migrated.

## 2. The five boundaries

### A. Core (small, stable)

The core owns only cross-cutting invariants:

- canonical envelope and message identity;
- protocol and schema version negotiation;
- authenticated peer identity and authorization context;
- capability discovery and policy decisions;
- routing metadata, expiry, replay/idempotency identifiers;
- QoS classification and size/fragmentation policy;
- module and adapter lifecycle / health reporting.

The core does **not** own application features, radio drivers, UI, audio codecs, filesystem persistence, Android/JNI, or transport-specific framing.

### B. Modules (capabilities)

Examples: Passport, Prudence, BeachBoard, Venice Voice, offline DJ, discovery, and future services.

A module:
- declares a stable module ID, version, input/output schema versions, and required capabilities;
- receives validated domain events and a constrained context;
- returns typed intents/actions or a result;
- does not import transport implementations;
- does not directly open sockets, radio devices, files, JNI, or Android APIs;
- cannot assign itself trust, bypass policy, or claim durable delivery.

A module may be absent. Its absence must not prevent unrelated modules or the core from operating.

### C. Transport adapters (connectivity)

Examples: Wi-Fi LAN, Ethernet, Bluetooth, Wi-Fi Aware, LoRa, Meshtastic, MeshCore, Reticulum, VPN/IP, Internet relay, delay-tolerant store-and-forward, and later satellite/cellular.

An adapter:
- implements a common send/receive contract for opaque canonical envelopes;
- advertises capabilities and limits (MTU, broadcast/unicast, estimated latency, availability, cost/airtime, persistence, security properties);
- reports delivery evidence accurately (queued, link-acknowledged, peer-received, application-accepted, durable-custody-verified are different states);
- maps its own native wire framing to/from the canonical envelope;
- must not reinterpret application message IDs or rewrite signed payloads;
- can be enabled, disabled, replaced, or unavailable without changing modules.

An adapter may expose a native side-channel for diagnostics, but application modules must not depend on it.

### D. Runtime / effect executor

The runtime schedules work and executes effects requested by modules or the core. It owns sockets, radio drivers, timers, queues, durable stores, Android/JNI, and OS integration.

Domain logic computes *what should happen*. The runtime decides *how to perform the requested effect* and reports the outcome. This is the required boundary for Prudence's future `GlueAction` integration.

### E. User interfaces

Android, web, CLI, and future clients consume the same module-facing APIs. UI code is not a transport, policy authority, or source of ledger truth.

## 3. Canonical packet model

All new adapters target one canonical envelope. Existing protocols are wrapped by adapters; they are not silently relabeled.

The envelope should carry:

- `protocol_major` and `envelope_schema`;
- `message_id` (globally unique / collision-resistant);
- `origin`, optional `destination`, and routing scope;
- `module_id`, `message_kind`, and module payload schema version;
- creation time / expiry or TTL policy;
- QoS class and bounded priority hint;
- payload length and payload bytes;
- authentication / integrity material or a reference to the authenticated session.

The exact canonical byte encoding, cryptographic domain separation, size limits, and signing rules require a separate reviewed protocol specification and test vectors. Do not improvise these in an adapter. Signed module payloads remain byte-for-byte intact through transport conversion.

Routing metadata must be distinguishable from signed application content. A transport may add its own outer framing, shard headers, hop metadata, and link acknowledgements; those are not new application message types.

## 4. One registry, multiple namespaces

Maintain separate registries for separate concerns, with a single owner for each:

1. **Envelope registry** — core-owned envelope fields and protocol major.
2. **Module registry** — module IDs, versions, message kinds, payload schemas and capability requirements.
3. **Adapter registry** — adapter IDs, versions, native protocol mappings and advertised link capabilities.
4. **QoS policy registry** — the small set of traffic classes and scheduling rules.

Do not reuse numeric IDs across namespaces or treat a module event as a transport protocol. Registries must be machine-readable in code and have compatibility tests. Documentation mirrors implementation; it does not become a second source of truth.

A new module should register a new module namespace, not allocate a new transport frame type by default. A new transport should register an adapter, not allocate a new module message kind.

## 5. QoS classes are not protocols

Keep four initial traffic classes as scheduling policy:

- **SOS** — urgent safety traffic; strict policy and bounded payload.
- **ACK** — delivery/control acknowledgements.
- **STATUS** — health, discovery, and operational state.
- **CHAT** — ordinary user and module traffic.

These are traffic classes, not wire protocols and not module identities. A future policy may add or split a class only with measured need and conformance tests. A class is mapped to adapter-specific priority/airtime by the adapter scheduler; the module does not select arbitrary radio parameters.

Voice notes, Board events, Passport operations, and Prudence evidence are message kinds / module payloads. They do not automatically become new traffic classes. A live voice-call stream may later require a distinct latency profile, but that is a policy decision backed by tests, not a new protocol by default.

## 6. Capability negotiation

Peers exchange a bounded, authenticated capability manifest. Each capability has:

- stable namespaced ID;
- semantic version range;
- required / optional status;
- limits (payload size, fragmentation support, persistence, encryption, multicast, etc.);
- dependency declarations.

Negotiation selects the highest mutually supported compatible version. Unknown optional capabilities are ignored. Unknown required capabilities fail closed for that feature only, not for the whole network. No peer may infer support merely because a numeric frame ID is unused.

Adapters separately advertise link capabilities. For example, a peer may support Venice Voice notes while the selected LoRa adapter does not support the note's encoded size or fragmentation mode. The scheduler must select another path, defer, or report unsupported; it must not silently truncate or transmit an invalid frame.

## 7. Delivery and store-and-forward semantics

Use explicit delivery stages and never collapse them into a single “delivered” boolean:

1. created;
2. accepted by local runtime;
3. queued on adapter;
4. link acknowledged (if the link has this concept);
5. received by remote bridge;
6. accepted by destination application;
7. durably stored / custody verified (only where a protocol proves it).

Retries use stable message IDs and idempotency keys. Reassembly is bounded by size, count, sender, and timeout. Duplicate fragments and duplicate complete messages must not create duplicate application events. Expiry and hop limits are enforced by the core/runtime policy.

An adapter's link ACK is not an application ACK. An application ACK is not a Prudence witness receipt. A queue operation is not durable custody.

## 8. Security and trust boundaries

- Identity and authorization are core services; transports cannot mint identities or elevate trust.
- Every adapter is treated as an untrusted carrier, even when its link is encrypted.
- End-to-end confidentiality and signatures are properties of the canonical session/envelope or signed module payload, not assumed from Wi-Fi/VPN/LoRa.
- Modules receive only the identity and policy context they need.
- Trust changes are epoch-bound and historical evidence must resolve against the authenticated membership state referenced at issuance, never today's mutable trust set.
- The core rejects downgrade, replay, malformed lengths, unsupported required schemas, and unbounded resource claims.
- SOS content/location, private messages, voice media, RSVP/presence, and ordinary social activity remain outside the Prudence ledger unless an explicit, reviewed policy says otherwise.

## 9. Reference contracts (illustrative, not yet production API)

```rust
pub trait TransportAdapter {
    fn descriptor(&self) -> AdapterDescriptor;
    fn poll(&mut self, budget: WorkBudget) -> Result<Vec<InboundPacket>, AdapterError>;
    fn send(&mut self, packet: CanonicalPacket) -> Result<SendReceipt, AdapterError>;
    fn health(&self) -> AdapterHealth;
}

pub trait BridgeModule {
    fn manifest(&self) -> ModuleManifest;
    fn on_event(&mut self, event: ValidatedEvent, ctx: &ModuleContext)
        -> Result<Vec<ModuleAction>, ModuleError>;
}

// The runtime executes actions; modules do not execute I/O themselves.
pub enum ModuleAction {
    Publish { packet: CanonicalPacket, route: RoutePolicy },
    RequestLocalNotification { notification: Notification },
    RequestDomainCommit { transition: SealedTransition },
}
```

The final Rust API must account for async polling, backpressure, cancellation, bounded buffers, object safety, and no_std/Android constraints. These sketches communicate ownership only; they are not permission to copy/paste an unreviewed API into production.

## 10. Adapter onboarding: the plug-in checklist

A new adapter is accepted only when it supplies:

1. descriptor: stable ID, version, supported media, MTU, limits, security assumptions;
2. canonical envelope encode/decode mapping with round-trip test vectors;
3. authenticated peer/session binding or an explicit statement that it provides none;
4. bounded queues, backpressure, cancellation, and reconnect behavior;
5. accurate send/delivery stage reporting;
6. fragmentation/reassembly behavior or an explicit “no fragmentation” capability;
7. duplicate/replay behavior and expiry handling;
8. QoS mapping for SOS, ACK, STATUS, CHAT;
9. resource and failure tests (loss, reorder, duplication, malformed frames, disconnect);
10. no dependency from application modules onto adapter internals.

A new adapter must pass the shared adapter conformance suite before it can be enabled by default.

## 11. Existing compatibility surfaces

The current repository has multiple legitimate layers. They must be documented accurately rather than flattened into one count:

- Venice Bridge mesh frame registry (current Bridge assigns IDs 0–6 and 8–9; 7 and 10–15 are not available for casual reuse without registry review).
- Legacy phone-runtime protocol registry, which has a conflicting historical meaning for frame type 9. The recovered runtime currently exists on the separate draft integration candidate in PR #11, not on this proposal's canonical base branch. Its distinct protocol major and explicit version boundary must be preserved until that candidate is reviewed and an authenticated adapter is tested.
- LoRa shard framing / Reed–Solomon layer.
- Meshtastic protobuf serial framing in `lora_link`; its field-number source needs validation against target firmware before production claims.
- BeachBoard event schema and Venice Voice VNOTE payload are module/application schemas, not transport adapters.
- The four radio traffic classes are QoS policy, not four additional protocols.

The design does not require all these to disappear. It requires each one to have a clear owner and a compatibility adapter where it crosses a boundary.

## 12. Migration plan (safe, incremental)

### Phase 0 — Freeze and inventory
- No new frame IDs, protocol aliases, or broad refactors.
- Inventory all registries, serializers, signatures, protocol majors, and transport-specific imports.
- Record known compatibility constraints and current test coverage.
- Keep current PRs isolated; do not merge or retarget them as part of this proposal.

### Phase 1 — Publish contracts
- Specify canonical envelope bytes and version negotiation.
- Specify module manifest and adapter descriptor.
- Specify delivery stages and QoS policy.
- Add golden test vectors and compatibility fixtures before production code.

### Phase 2 — Build the conformance harness
- Round-trip tests for canonical packet and every adapter mapping.
- Cross-version negotiation tests.
- Loss/reorder/duplicate/replay/expiry tests.
- Resource bounds and fuzz/property tests.
- Adapter failure must not crash unrelated modules.

### Phase 3 — Add one reference adapter
- Start with the simplest already-supported local transport.
- Wrap existing behavior; do not rewrite the core runtime.
- Run the same conformance suite against it.
- Prove module behavior is unchanged when the adapter is absent or replaced.

### Phase 4 — Migrate modules behind the boundary
- Move one module at a time to validated events and typed actions.
- First candidates: BeachBoard and Venice Voice note metadata; Prudence only after historical membership and evidence gates are complete.
- Keep legacy APIs behind adapters until usage is measured and compatibility tests pass.

### Phase 5 — Expand adapter ecosystem
- Add Wi-Fi Aware, Ethernet/IP, Bluetooth, LoRa, Meshtastic, MeshCore, Reticulum, VPN/Internet relay, and DTN adapters independently.
- Publish a short adapter development guide and reusable test harness.
- Enable optional adapters through configuration/capability negotiation, not compile-time rewrites of modules.

## 13. Non-goals and hard rules

- No immediate wire-format rewrite.
- No forced cloud media path; local/P2P and store-and-forward remain valid.
- No new protocol major merely to avoid an ID collision without a compatibility plan.
- No transport-specific imports in domain modules.
- No module-specific semantics inside transport adapters.
- No adapter may bypass identity, policy, expiry, replay protection, or delivery-state accounting.
- No branch merge, deployment, or deletion is implied by this architecture proposal.

## 14. Definition of done

The architecture is ready for implementation when:

- each existing protocol/serializer has one named owner and an adapter/compatibility status;
- only the core owns canonical envelope/version negotiation;
- modules can be disabled or added without changing transport code;
- adapters can be added without changing module code;
- the shared conformance suite passes for the reference adapter;
- protocol compatibility tests cover Bridge and legacy phone-runtime version boundaries;
- delivery stages, fragmentation limits, and QoS behavior are testable and observable;
- security review confirms no trust, identity, or privacy boundary was weakened.
