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

- a production daemon or service manager unit;
- Unix-domain IPC or a public application API;
- a standardized config-file format;
- a bounded application ingress/egress queue;
- process health endpoints, metrics export, or graceful signal handling;
- authenticated peer enrollment, encryption, or delivery receipts.

The proposed next-process contract, including IPC framing, socket authorization, bounded queues, backpressure, lifecycle, and acceptance gates, is documented in [`MESH_HOST_V1.md`](MESH_HOST_V1.md). That document is a design contract only; no host daemon or socket listener is implemented yet. The existing `bridge_api` health process is not automatically connected to this runtime.
