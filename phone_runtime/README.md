# FTW phone runtime recovery and glue boundary

**Status:** Experimental integration crate recovered from the supplied FTW/Clown Call bridge archive and legacy Rust source files.  
**Base:** `rebuild/venice-workspace-1.0` at `39269f937a061f5448ff692651d361cb146a75628255d6dfc744c7bd0d2cedf6`  
**Purpose:** Assemble the existing spare-phone runtime modules so their actual APIs and compile boundaries can be traced and tested without requiring an Android device.

## What is now assembled

The new `phone_runtime` workspace crate contains the recovered modules:

- `mesh.rs`: legacy mesh relay, deduplication, TTL, durable store-and-forward and INV/REQ synchronization.
- `store.rs`: legacy frame store.
- `app.rs`: local contacts, text messages, voice-note metadata/blob persistence, SOS and delivery receipts.
- `voice.rs`: 8 kHz mono PCM codec abstraction, mu-law fallback and optional Codec2 wrapper.
- `lora.rs`: Meshtastic / MeshCore / ham radio adapters over `lora_link`.
- `node.rs`: the legacy phone owner loop; `settle()` moves radio input to mesh, mesh deliveries to App, app-generated receipts back to mesh, and mesh output to LoRa.
- `jni_api.rs`: Android-only JNI `nativeCall` / `nativePoll` bridge recovered from the supplied archive.

The JNI bridge is gated to Android targets. The core crate is otherwise host-testable; Android device testing is not a prerequisite for this integration stage.

## Important compatibility boundary

This crate deliberately retains the legacy frame registry independently from the current Venice Bridge registry. In the legacy runtime, frame type 9 is structured SOS (`T_SOSB`). In the active Venice Bridge workspace, frame type 9 is BeachBoard (`T_BOARD`). They are incompatible wire meanings and MUST NOT be merged or exchanged as if they were the same protocol.

The recovered phone runtime also has its own legacy Mesh and Store implementations. The active Venice Bridge Mesh has a different API, including a Transport abstraction and different registry ownership. This PR does not silently substitute one for the other. The immediate objective is to compile and exercise the recovered end-to-end legacy runtime, then build an explicit versioned adapter between its application messages and the current Venice Bridge envelope/board/passport layers.

## Current voice-note path

The recovered `node.rs` already wires:
1. PCM bytes into `voice::encode_note`;
2. encoded bytes into `App::send_voice` and a directed `T_VNOTE` frame;
3. mesh persistence/forwarding through `Mesh::send_local`;
4. recipient `App::ingest`, voice blob persistence and a delivery ACK;
5. ACK back through the mesh, updating the sender's delivered flag;
6. `OP_LOAD_VOICE` to decode the stored note to PCM.

There is an existing deterministic two-node runtime test named `voice_note_end_to_end` in the recovered node module. It is a host simulation, not an Android hardware test.

Known limitations to keep visible:
- The voice artifact's default mu-law fallback cannot fit a 15-second note into the 8 KiB single-frame cap; it supports shorter clips only. The optional Codec2 feature must be compiled and verified separately before claiming 15-second notes.
- The legacy VNOTE payload uses a single mesh frame, not a chunked multi-frame transfer.
- The recovered legacy runtime is not yet wired to the active Venice Bridge Passport identity, secure envelope, or current mesh. Do not claim end-to-end encryption from the frame type or ACK.
- The current legacy mesh exposes all accepted frames to its local App queue; directed destination filtering is in App::ingest. This is acceptable for a single-process host simulation but must be reviewed before using intermediate relay nodes as privacy boundaries.
- Delivery ACK in this legacy app means the recipient App accepted the message; it is not a durable independent custody witness or a Proof of Prudence record.

## BeachBoard / ledger / event prompts

BeachBoard remains in the active Venice Bridge crate and is not copied into this legacy phone runtime. Its frame type 9 collision is the reason. The current policy boundary remains:
- public Board posts, replies, votes, prompts, RSVPs and presence are off-ledger;
- explicitly authorized administrative decisions and evidence-bearing custody/final-delivery actions may be ledger candidates under policy;
- no automatic ledger writes from event prompt display or community activity.

No event-prompt code is changed in this PR. The recovered phone runtime is for the FTW spare-phone messaging / voice-note loop, not a replacement for BeachBoard.

## Verification plan

The PR's Rust workspace CI should run:
- rustfmt on changed Rust files;
- `cargo check --workspace --all-targets`;
- `cargo test --workspace --all-targets`.

Additional follow-up commands:
- `cargo test -p venice-phone-runtime` (default mu-law fallback);
- `cargo test -p venice-phone-runtime --features codec2` (real codec wrapper; dependency/API must be verified);
- `cargo check -p venice-phone-runtime --target aarch64-linux-android` (JNI type-check; no Android device needed).

## Explicit non-actions

No BeachBoard wire changes, no active Mesh replacement, no Passport key migration, no event-prompt implementation, no FROST or asynchronous consensus, no deployment, no merge, no soak and no branch deletion.
