# Venice Bridge protocol, module, and adapter inventory

**Audit date:** 2026-12-07
**Audit baseline:** canonical workspace `rebuild/venice-workspace-1.0` at `39269f937a061f5448ff692651d361cb146a75628255d6dfc744c7bd0d2cedf6`
**Additional compatibility candidate:** PR #11 head `0b471d1704e4175ee1375c9fe269193d2034a57fb5a92743d5e8b581dff15483`
**Purpose:** source-backed inventory for the adapter-first architecture. This is not a wire migration.

## 1. Executive finding

Venice Bridge is not starting from zero: the canonical workspace already has a useful transport abstraction:

- `transport.rs` defines `Transport`, opaque `PeerId`, `ReceivedFrame`, `TransportError`, and size validation.
- `mesh.rs` consumes that abstraction through `Mesh::pump_transport<T: Transport>()`.
- `memory_transport.rs` implements it as a deterministic in-memory network used by multi-node tests.

That is a good foundation. The problem is that it is currently a **complete-Venice-frame transport interface**, not yet the general adapter ecosystem described by the target architecture. The legacy phone runtime's LoRa path does not implement this trait; it is driven through a separate `Node::settle()` / `LoraPort` action loop. The repository therefore has two transport integration styles.

The immediate direction should be to **extend and formalize the existing boundary**, not invent a competing `TransportAdapter` trait and not replace the active mesh pump.

## 2. Registry and protocol inventory

| Layer | Current source / branch | What it owns | Status / constraint |
|---|---|---|---|
| Active Venice mesh frame protocol | `types.rs`, `mesh.rs`, canonical base | Frame major 2; 4-bit frame type; TTL, source/counter message ID, optional destination, flags, payload | Active registry. Assigned IDs: 0–6 and 8–9. Type 7 and 10–15 currently map to unknown policy. Do not allocate casually. |
| Recovered legacy phone mesh protocol | `phone_runtime/src/mesh.rs`, PR #11 | Separate frame registry, same compact frame family, legacy type 9 = structured SOS (`T_SOSB`) | PR #11 only; major 3 is used to reject active v2 frames. Keep isolated until explicit authenticated compatibility adapter exists. |
| BeachBoard event schema | `board.rs`, canonical base | Version 1 event payloads: Post, Vote, Reply, Resolve | Application schema carried by active frame type 9; not a transport protocol. Public gossip semantics. |
| Venice Voice note payload | `phone_runtime/src/voice.rs`, PR #11 | PCM to codec blob; default mu-law and optional Codec2; 8 KiB single-blob cap | Legacy runtime path only. No VNOTE fragmentation. Not an adapter or a new frame type. |
| Prudence post/evidence wire encoding | `lib.rs`, `prudence_glue.rs`, canonical base | Domain-separated version-1 post wire encoding, signed records, evidence receipts | Application/ledger protocol. Historical membership binding remains incomplete; do not move it into transport. |
| Quorum checkpoint encoding | `checkpoint.rs`, canonical base | Version 1 checkpoint, 117-byte wire layout, compact ledger/trusted-set roots and signature | Separate consensus/membership artifact. Must remain distinct from envelope version. |
| POP API encodings | `pop_api_binary.rs`, `pop_api_compact.rs`, `pop_api_secure_envelope.rs`, canonical base | API-specific binary/compact/secure-envelope representations | Separate API representations; require consolidation/ownership review before declaring any canonical. |
| Gateway sealed envelope + LoRa shards | `envelope_framing.rs`, canonical base | X25519/HKDF/ChaCha20-Poly1305 gateway sealing; SHA-256 integrity framing; Reed–Solomon shards | Composite transport/security framing layer. Not the same as the Venice mesh frame header. Must be audited for gateway trust and interoperability. |
| Meshtastic serial/protobuf | `lora_link/src/wire.rs`, canonical base | ToRadio/FromRadio protobuf subset and serial stream framing | Source comment explicitly says field numbers came from a third-party write-up, not verified against real node firmware. Do not claim production-compatible until checked against target firmware/schema. |
| Meshtastic Bluetooth session | `lora_link/src/node_link.rs`, canonical base | BLE session state machine and actions; platform executes GATT I/O | A device-link adapter state machine, not a Venice transport implementation of `Transport`. |
| MeshCore companion protocol | `lora_link/src/meshcore.rs`, canonical base | MeshCore BLE companion framing/session state machine | Source comment says layouts have not been checked against a real node. |
| KISS / AX.25 / APRS | `lora_link/src/kiss.rs`, canonical base | Ham radio framing and message codec | Separate external radio protocol family. Ham mode has a no-bridge guard. |
| LoRa airtime gate | `lora_link/src/gate.rs`, canonical base | Airtime calculations, token budget and class scheduling | QoS/scheduling policy, not a wire protocol. Some regulatory comments are explicitly unverified and need independent compliance review. |

### Counts that can be stated safely

- **Active Venice mesh registry:** 9 named assigned frame IDs (0–6, 8–9); this is not a count of all application protocols.
- **Legacy phone registry:** separate v3 frame registry with a conflicting meaning at type 9; it is on PR #11, not the canonical base.
- **LoRa QoS classes:** 4 — SOS, ACK, STATUS, CHAT.
- **Transport/framing families:** at least Venice mesh frames, LoRa shard framing, Meshtastic protobuf/serial framing, MeshCore companion framing, and KISS/AX.25/APRS. These operate at different layers and must not be added together as if they were peer application protocols.
- **Application schemas:** BeachBoard, VNOTE, Prudence posts/evidence, quorum checkpoints, and POP API representations are separate payload/API schemas, not new transport adapters.

There is no meaningful single grand total called “number of protocols” until the layer being counted is stated.

## 3. Existing transport boundary: preserve and evolve

### Current contract

`transport.rs` currently defines:

- `PeerId = u64`, explicitly transport-local and not a Venice identity;
- `ReceivedFrame { peer, bytes }`;
- `TransportKind` labels;
- bounded send errors;
- `Transport::send_frame`, `recv_frame`, `peers`, `max_frame_len`.

`mesh.rs` has `Mesh::pump_transport<T: Transport>()`, which discovers peer changes, drains queued mesh events to the transport, receives complete frames, and feeds them to `Mesh::on_frame`.

`memory_transport.rs` is the concrete implementation currently visible in the canonical workspace. It provides deterministic FIFO in-memory links, size limits, and multi-node tests.

### What is missing for a flourishing adapter ecosystem

The present trait does not yet express:

- asynchronous readiness / cancellation / backpressure;
- adapter identity and semantic version;
- capability descriptors and MTU/fragmentation support;
- delivery stages beyond local send acceptance;
- link security properties and authenticated-session binding;
- queue/persistence capability and estimated cost/latency;
- explicit adapter health and reconnect state;
- a common conformance suite for arbitrary real adapters.

Do not add all of these as required methods to the existing trait in one breaking change. Define an additive descriptor/capability layer and versioned extension path; retain the current trait as the synchronous v1 compatibility surface until a replacement is proven.

## 4. Integration styles that currently coexist

### Active Bridge path

`Mesh` owns deduplication, TTL relay, store-and-forward, INV/REQ synchronization and an application delivery queue. It accepts a generic `Transport` through `pump_transport`.

### Legacy phone path (PR #11)

`phone_runtime/src/node.rs` owns `Node { mesh, app, lora }`. Its private `settle()` loop moves radio input to mesh, mesh deliveries to App, app-generated receipts back into mesh, and mesh output to the LoRa port. The platform layer executes action events. This path does not currently implement the active `Transport` trait.

### Consequence

We should not immediately force the recovered phone runtime to use the active mesh internals. First build a versioned adapter boundary between the legacy v3 runtime and active v2 core. The adapter must translate only explicitly supported message kinds and preserve authentication/integrity semantics. No blind version-bit rewriting and no type-9 aliasing.

## 5. Module inventory and boundary findings

| Module / capability | Current ownership | Correct target boundary |
|---|---|---|
| Identity / Passport foundations | `identity.rs`, `MembershipRegistry` in `lib.rs`; further Passport work may exist on separate branches | Core identity service; module-facing API for enrollment/profile/passport features |
| Prudence | `prudence_glue.rs`, ledger types in `lib.rs`, `checkpoint.rs`, snapshots | Domain module; pure transitions and typed actions; runtime owns persistence/transmission |
| BeachBoard | `board.rs` and policy files | Module; emits/consumes validated Board events; no direct transport dependency in final boundary |
| Venice Voice | legacy App/voice runtime in PR #11; active VNOTE type reserved in v2 registry | Module; codec and note lifecycle belong to Voice; adapters advertise payload/fragmentation support |
| Offline DJ | offline DJ docs and prior pipeline work | Module/service; audio generation/playback pipeline is not a transport |
| LoRa / Meshtastic / MeshCore / KISS | `lora_link` and PR #11 `phone_runtime/src/lora.rs` | Transport adapters and radio-device drivers; native protocol codecs stay inside adapter crates |

This table is an architectural classification, not a claim that all modules are already cleanly isolated or production-ready.

## 6. Concrete architecture gaps

1. **Two transport integration styles.** Active Bridge uses `Transport`; legacy runtime uses `Node::settle()` and platform action events.
2. **Transport contract is too narrow for diverse links.** It moves complete frames synchronously but has no formal capability manifest, async/backpressure contract, or delivery-stage model.
3. **Protocol ownership is distributed.** Active frame IDs are centralized in `types.rs`, but legacy frame IDs live in `phone_runtime/src/mesh.rs`; module payload schemas and API representations each have their own version fields.
4. **Radio codecs are not all equally verified.** Meshtastic protobuf and MeshCore companion layouts contain source comments warning they have not been verified against real target firmware/devices.
5. **The runtime still combines domain and effects in legacy code.** `Node::settle()` coordinates Mesh, App, and LoraPort directly; Prudence's current engine mutates canonical stores rather than emitting a pure action list.
6. **Delivery semantics need one shared vocabulary.** Mesh local send, transport send, radio ACK, App acceptance, and Prudence custody evidence are distinct facts and must not be collapsed.
7. **Canonical envelope is not yet a general module envelope.** Existing mesh frames are a stable compatibility format, but their current header has no module namespace, payload schema version, capability negotiation, or authenticated peer session binding.

## 7. Recommended implementation sequence

### Step 0 — Lock the inventory
- Keep this file as a snapshot, with branch/commit provenance.
- Add missing branches only when their exact head is inspected.
- Do not allocate frame IDs or change wire formats during inventory.

### Step 1 — Formalize the existing transport v1 boundary
- Document the current `Transport` contract as synchronous complete-frame v1.
- Add a non-breaking `AdapterDescriptor` / `LinkCapabilities` data model outside the trait.
- Define delivery-stage enums separately from `Result<(), TransportError>`.
- Make `MemoryEndpoint` the reference conformance implementation.

### Step 2 — Build conformance tests
- byte-preserving send/receive;
- max-frame and oversize behavior;
- peer join/leave;
- loss, duplication, reordering, disconnect, retry;
- backpressure / bounded queues;
- no cross-transport identity confusion;
- adapter unavailable without breaking modules.

### Step 3 — Wrap one existing transport
- Prefer the simplest local IP/Wi-Fi implementation already present in the repository, if any; otherwise add a small local datagram adapter behind the existing trait.
- Do not start with LoRa because it has radio airtime, payload and firmware-verification constraints.
- Do not rewrite Mesh to do this.

### Step 4 — Add a legacy phone compatibility adapter
- Treat v3 as a separate native protocol.
- Specify explicit v2-to-v3 supported message mapping.
- Reject unsupported kinds and ambiguous type-9 mappings.
- Preserve signed payload bytes and verify the intended identity/security context.
- Test mixed-version peers with deterministic fixtures.

### Step 5 — Move modules behind stable events/actions
- Start with BeachBoard or Voice note metadata.
- Keep audio codecs, Board payload codecs, and Prudence ledger encoding inside their owning modules.
- Move Prudence to pure transitions and runtime-executed actions only after historical-membership evidence requirements are satisfied.

### Step 6 — Expand adapters
- Add LoRa/Meshtastic, MeshCore, KISS/AX.25, Wi-Fi Aware, Bluetooth, VPN/IP, Reticulum and DTN as independently tested adapters.
- Require each adapter to pass the same conformance suite.
- Adapter installation/configuration must not require module changes.

## 8. Immediate implementation rule

**Do not create a second transport trait.** The existing `Transport` is the starting point. The next code change should be a small, non-breaking descriptor/capability model plus tests, after the conformance requirements are agreed. The legacy phone runtime remains a separate compatibility surface until a bridge adapter passes explicit cross-version tests.

## 9. Out of scope for this inventory

- No new canonical envelope bytes or crypto scheme.
- No new protocol major.
- No migration of active v2 or legacy v3 frames.
- No edits to PR #11 or PR #12.
- No branch merges, deployments, or deletion of legacy code.
- No claim that radio firmware compatibility has been verified.
