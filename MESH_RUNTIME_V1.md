# Venice Mesh Runtime v1 — host integration contract

This document describes the current `MeshRuntime` library boundary. It is not a daemon deployment guide.

## What the runtime is

`MeshRuntime` is a caller-driven, single-threaded wrapper around the existing `Mesh`, `Store`, and `LocalDatagramTransport`. The embedding process owns its event loop, application queue, user interface, and process lifecycle.

It does not start a background thread, open an HTTP listener, expose a Unix socket, perform peer discovery, or provide link authentication.

## Startup

Create a runtime with:

- a local UDP bind address;
- a maximum complete-frame length no greater than the UDP payload limit;
- a data directory (the runtime creates/opens its `frames/` child);
- an explicit list of local peer-handle to socket-address mappings.

Bind to loopback or a private, owner-controlled interface for development. Do not expose this unauthenticated UDP adapter directly to the public internet. If traffic crosses an untrusted network, place it behind an independently configured authenticated overlay and retain application-layer security.

Peer handles are transport-local integers. They are not Venice node IDs, credentials, or proof of identity.

## Event-loop contract

The host drives the runtime:

1. Call `pump()` regularly to synchronize configured peers, send queued events, and ingest ready datagrams.
2. After every pump attempt, drain `pop_delivered()` until it returns `None`, including when `pump()` returns an error. A failed pump can still have made partial progress and ingested inbound frames before reporting a send error.
3. Hand received frames to a bounded application-owned queue and apply the application's own validation, authentication, authorization, and persistence rules.
4. Call `publish_frame()` to submit a complete, structurally parseable Venice mesh frame.
5. Use `register_peer()` and `remove_peer()` when the configured local peer set changes. The mesh reflects those changes on the next `pump()`.

The runtime does not impose a polling interval. The host must choose a bounded cadence appropriate to its CPU and latency requirements, and must avoid a tight retry loop when `pump()` returns an error.

## Delivery and retry semantics

- `publish_frame()` means the frame was accepted by the local runtime API; it does not mean a peer received it.
- A successful UDP send means local socket acceptance only.
- `pump()` counts frames moved by the local mesh/transport path; it is not a remote delivery receipt.
- `pop_delivered()` means the mesh accepted a newly received frame through its parse/deduplication path. It does not mean the application processed or durably stored it.
- Stored-frame access reflects the existing best-effort file store. The current store API does not return write errors from `put()`; do not label this as verified durable custody.
- If a transport send fails, the mesh pump puts that event back into its outgoing queue, continues attempting other queued peers, drains ready inbound frames, and then returns the first error. Failed events are retried on the next host-driven pump. Because inbound frames may have been accepted before the error is returned, the host must drain `pop_delivered()` after failed pump calls too. The host should avoid a tight retry loop and retry after the underlying link is restored.
- Runtime stats count frame transfers only for pump calls that complete successfully; `pump_errors` records failed pump calls. A failed call may still have made partial progress, which is deliberately not reported as an exact count.

## Frame and security boundary

The runtime checks the existing mesh parser and blocks application injection of HELLO, INV, and REQ control frames. It does not verify a message signature or establish a sender's identity. Those responsibilities remain with the appropriate application/security layer.

The UDP adapter:
- accepts datagrams only from explicitly registered socket addresses;
- rejects unknown source addresses;
- does not encrypt or authenticate packets;
- does not fragment frames or guarantee delivery;
- has no persistent adapter queue.

Do not interpret an address allowlist as cryptographic authentication.

## Current limitations / next integration milestone

The following are intentionally not implemented by this library layer:

- a public application API or TCP listener;
- a standardized config-file format (the host currently uses environment variables);
- authenticated remote-peer enrollment, encryption, or delivery receipts.

A separate Linux-only `venice-mesh-host` binary now implements the local Unix-domain IPC listener, `SO_PEERCRED` UID/GID checks, bounded ingress and per-client egress, backpressure, runtime pumping, delivery fan-out, status counters, and SIGINT/SIGTERM shutdown. Its implementation and acceptance gates are documented in [`MESH_HOST_V1.md`](MESH_HOST_V1.md). The binary is compiled as a workspace target but has not yet passed an executed build/test run, and it has not been installed or started. The existing `bridge_api` health process remains separate and is not automatically connected to this runtime.


## Generic transport injection

`MeshRuntime<T: Transport>` now has a generic `from_transport(transport, data_dir)` constructor. The existing `MeshRuntime::open(bind, max_frame_len, data_dir, peers)` remains the convenience constructor for `LocalDatagramTransport`, preserving the UDP host API.

This separates the mesh lifecycle from the choice of carrier: a future R-LINK-backed implementation can implement Venice's existing complete-frame `Transport` trait and be supplied to the same runtime. The transport must preserve complete Venice frame boundaries and own its native link/MAC, retries, and link-level acknowledgements. The runtime does not translate packet-boundary APIs by assumption, and this change does not itself connect Meshtastic, MeshCore, Reticulum/RNode, KISS/AX.25, or a physical radio.

A deterministic in-memory integration test exercises `MeshRuntime::from_transport` through the same publish, mesh-pump, and receive path. This is software contract coverage only, not hardware or native R-LINK adapter verification.

### Why the current R-LINK boundary is not a drop-in `Transport`

Venice Bridge PR #16 exposes `PacketBoundary` and `GatewayBoundary` adapters, but those interfaces are not interchangeable with `Transport` without an explicit policy-aware bridge:

- `Transport::send_frame(peer, bytes)` carries only a transport-local peer handle and bytes. R-LINK `GatewayBoundary::send_authorized` requires an `OutboundRequest` with destination, channel, authorization identifier, and expiry. A bridge must obtain that authorization context from a trusted caller or policy layer; it must never invent a placeholder authorization ID or treat a nonempty string as proof of identity.
- `Transport::recv_frame()` returns a source peer handle and bytes. R-LINK `receive_events()` returns source/destination/channel metadata and observations. A bridge needs a documented, stable mapping from those fields to local peer handles and must preserve channel/source metadata for the application; it must not turn observed radio identifiers into authenticated Venice identities.
- The bridge must enforce the intersection of the Venice frame limit and adapter payload limit, preserve complete-frame boundaries, and leave native MAC/channel access, fragmentation, retries, and link acknowledgements with the underlying firmware/protocol stack.

Until those mappings and authorization handoffs are implemented and tested, `MeshRuntime::from_transport` is only a generic injection seam. The in-memory test does not establish R-LINK interoperability or authorization.

## Cross-repository adapter ownership and integration map

The local Venice Mesh Runtime is one transport endpoint, not the universal hardware-adapter layer. Keep the following responsibilities separate:

| Layer / workstream | Current implementation evidence | Responsibility |
|---|---|---|
| Venice Bridge PR #15 | Additive `Transport::descriptor()` contract and delivery-stage semantics | Generic transport contract used by the Venice mesh pump |
| Venice Bridge PR #17 | `LocalDatagramTransport` | Explicitly configured, nonblocking UDP peers on a trusted local network |
| Venice Bridge PR #18 | `MeshRuntime` plus Linux AF_UNIX IPC host | Local process integration, runtime pump, bounded publish/subscriber queues, status and shutdown |
| Venice Bridge PR #16 | `MeshtasticRLinkAdapter` and `MeshCoreRLinkAdapter` over existing `lora_link` state machines | Bridge-specific wrappers that expose existing radio state machines to R-LINK boundaries; the platform BLE/GATT host still owns device I/O |
| RP13E PR #13 | R-LINK transport-independent core and Reticulum/RNode native integration | Route selection, packet/gateway boundaries, delivery observations, Reticulum/RNode integration |
| RP13E PR #16 | Universal Adapter Interface and native Meshtastic, MeshCore and KISS/AX.25 gateway services | Gateway inventory, normalized events, operator-authorized native send and gateway-side routing |
| RP13E PR #23 | FAP1 application framing, LTS1 link segmentation and adapter conformance contract | Transport-independent payload framing and conformance; not a physical adapter or radio driver |

### Avoid duplicate implementations

- There are currently two software integration paths for Meshtastic and MeshCore: Venice Bridge PR #16 wraps its existing Rust `lora_link` state machines as R-LINK boundaries, while RP13E PR #16 provides Python gateway hosts using the native Meshtastic and official MeshCore clients. These are alternative host paths, not a reason to add another client to PR #18. Select one owner for a given physical interface; do not let both processes open the same serial/BLE device concurrently. Keep their event and delivery semantics aligned through the shared R-LINK boundary.
- Do not move Reticulum routing, KISS/AX.25 TNC handling, or gateway inventory into `MeshRuntime`. Those belong to the R-LINK gateway layer.
- Keep `LocalDatagramTransport` as a useful local UDP adapter, not as a substitute for Wi-Fi mesh (802.11s), AREDN, BLE, USB serial, or LoRa.
- Keep MAC/channel-access ownership, framing, retries and link ACK behavior in the native firmware, TNC, or protocol stack. A wrapper must report capabilities truthfully and must not introduce a second scheduler or retry loop.
- Preserve delivery-stage distinctions: local API acceptance, local socket/driver acceptance, native link acknowledgement, remote application receipt, and durable custody are different events.
- FAP1/LTS1 can be used above/below a concrete transport only after that adapter implements the declared boundary and passes its conformance tests. Their synthetic conformance tests do not prove a hardware integration.

### Proposed adapters from the external design thread that are not evidenced as implemented here

The following remain separate implementation work, not completed adapters in the PRs listed above: Android `UsbLoraBridge.kt`; browser WebUSB/WebHID bridge; ESP32-S3 BLE-HID firmware bridge; NFC/HCE discovery or shard exchange; USB Wi-Fi NIC management; 802.11s/BATMAN-adv and AREDN integration; and a general cross-transport multiplexer that selects among all these links.

Before implementing one, identify its actual hardware/OS interface, host permissions and driver, native protocol stack, truthful MTU and delivery semantics, and ownership of link scheduling. Do not treat a sample filename or pseudocode from the design thread as an existing implementation.

### Recommended integration direction

Keep PR #18 narrowly focused on the local runtime/IPC host. The next cross-layer integration should be a separately scoped adapter host or gateway process that consumes the existing R-LINK boundary and exposes a controlled local interface to Venice applications. It should not fork the existing adapter contracts or make the mesh host responsible for radio drivers, discovery, identity, or federation.
