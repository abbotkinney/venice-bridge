# Venice Mesh Host v1 — IPC and process contract

Status: `mesh_ipc.rs` provides the framing codec, incremental decoder, and bounded FIFO. `mesh_host.rs` now implements the Linux Unix-socket host, `SO_PEERCRED` UID/GID authorization, bounded ingress/egress, runtime pumping, delivery fan-out, status responses, and signal-driven shutdown. A manual-install systemd example is in `deploy/systemd/`. Compilation and execution remain unverified; this is not deployed.

## Scope

The host process is a thin, single-owner wrapper around `MeshRuntime`. It owns:
- the runtime instance and its pump cadence;
- bounded IPC ingress and per-client egress queues;
- Unix-domain socket lifecycle and peer credential checks;
- process health, metrics, and graceful shutdown.

It does not own identity enrollment, cryptographic peer authentication, federation, radio scheduling, or public internet exposure. Those remain separate contracts.

## IPC transport and framing

Initial host v1 is Linux-only and uses an `AF_UNIX` stream socket. It must not open a TCP listener.

- Default socket path: `/run/venice-bridge/mesh.sock`; allow an explicit override for development/tests.
- Create the parent directory with restrictive ownership and permissions. After binding, the host records the socket's device/inode identity and removes the path at shutdown only if it still names that same socket; it leaves a replaced ordinary file or different socket untouched.
- Socket mode: `0660`; service account owns it and a dedicated local group may connect.
- The host verifies client credentials with Linux `SO_PEERCRED`; it authorizes by configured UID or the peer's primary GID. Supplementary group membership is not reported by `SO_PEERCRED`, so a client relying on a supplementary group must also be granted through an allowed UID or connect with the configured primary GID. Filesystem permissions alone are not the only check. The default allowed UID is root only; configure `VENICE_MESH_ALLOWED_UIDS` and/or `VENICE_MESH_ALLOWED_GIDS` for the intended local client.
- Do not treat local UID/GID authorization as a Venice identity or as authorization to enroll remote peers.
- Each message is one length-delimited binary frame. The 20-byte header is:
  - bytes 0..4: ASCII magic `VBR1`;
  - byte 4: protocol version (`1`);
  - byte 5: message kind;
  - bytes 6..8: flags, unsigned big-endian (must be zero in v1);
  - bytes 8..16: request ID, unsigned big-endian;
  - bytes 16..20: payload length, unsigned big-endian.
- Payload length is capped at 65,536 bytes. Reject unknown versions, nonzero reserved flags, invalid kinds, truncated headers/payloads, and oversized lengths. Never allocate based on an unchecked length.
- Requests and responses are correlated by request ID within a connection. Request IDs are not global identities and do not provide replay protection.

## Message kinds

| Kind | Name | Direction | Payload |
|---|---|---|---|
| `0x01` | `STATUS_GET` | client → host | empty |
| `0x02` | `FRAME_PUBLISH` | client → host | one complete existing Venice mesh frame |
| `0x03` | `SUBSCRIBE` | client → host | empty; enables delivery events on this connection |
| `0x81` | `STATUS` | host → client | UTF-8 key/value status document |
| `0x82` | `PUBLISH_ACK` | host → client | empty; accepted by local mesh runtime |
| `0x83` | `FRAME_DELIVERED` | host → subscribed client | one complete mesh frame |
| `0xFF` | `ERROR` | host → client | UTF-8 stable error code, optionally followed by a short diagnostic |

V1 stable error codes: `BAD_FRAME`, `UNSUPPORTED_VERSION`, `UNSUPPORTED_KIND`, `TOO_LARGE`, `BUSY`, `UNAUTHORIZED`, `NOT_SUBSCRIBED`, `INTERNAL`.

`FRAME_PUBLISH` is accepted only after the existing runtime's structural validation and application-control-frame restrictions. `PUBLISH_ACK` is emitted only after `MeshRuntime::publish_frame` accepts the frame from the bounded host ingress queue. It is local runtime acceptance only, not a transport send, peer receipt, durable custody, or remote-delivery acknowledgement. If the client disconnects before receiving the response, the outcome is ambiguous; request IDs are correlation values, not idempotency keys.

No peer-add/remove IPC command exists in v1. Peer mappings are operator configuration, not ordinary application input. No client-triggered process shutdown command exists.

## Bounded queues and backpressure

Implemented conservative defaults (raising them requires load testing):
- maximum concurrent IPC clients: 16;
- host publish ingress queue: 128 frames;
- per-subscriber delivery queue: 64 frames;
- maximum IPC payload: 65,536 bytes;
- maximum mesh frame: the configured runtime limit, and never above the IPC payload cap.

Rules:
1. If the publish ingress queue is full, return `BUSY`; do not acknowledge and do not silently drop. The host enforces both item and aggregate-byte caps.
2. A publish is acknowledged only after `MeshRuntime::publish_frame` accepts it; queue insertion alone is not acknowledgement.
3. The host drains ingress into `MeshRuntime::publish_frame` on its event loop. Validation failures produce an error response associated with the original request ID.
4. A slow subscriber whose egress queue fills is disconnected rather than silently losing an arbitrary middle event. Reconnection does not replay missed IPC events; the current mesh store is not an application event log.
5. Queue capacities are item-count limits plus the per-frame byte cap. Implementations must also enforce aggregate byte budgets so 16 clients cannot each reserve an unbounded amount of memory.
6. Apply read backpressure when a client's pending publish count reaches the high-water mark. Resume below the low-water mark.
7. Never block the mesh pump on a slow IPC client. Socket writes are nonblocking and serviced separately from the runtime pump.

## Event loop and shutdown

The host event loop is the only owner of `MeshRuntime`; do not share it across worker threads. A practical cycle is:
1. accept/maintain IPC clients and service bounded socket reads/writes;
2. move validated publish requests into the bounded ingress queue;
3. submit a bounded batch of queued publishes to the runtime;
4. call `pump()` at a bounded cadence;
5. after every pump attempt, including errors, drain `pop_delivered()` and fan out through bounded subscriber queues;
6. refresh health/metrics counters.

A failed `pump()` is not a reason to skip inbound draining. Retry with bounded backoff; do not spin.

On SIGTERM/SIGINT: stop accepting clients, stop reading new publish requests, process already acknowledged ingress up to a bounded shutdown deadline (initial target: 2 seconds), perform one final pump/drain cycle where possible, close clients and socket, then exit. Do not claim queued frames were remotely delivered. The deadline must be configurable and shutdown must complete even if a peer is unavailable.

## Health and telemetry

Expose health and metrics through the existing local process supervision/logging boundary first; do not automatically reuse the unrelated `bridge_api` HTTP listener or bind a new public port.

Required counters/gauges:
- process uptime and shutdown reason;
- active IPC clients;
- ingress queue depth and rejected-busy count;
- per-subscriber queue depth and slow-client disconnect count;
- publish accepted/rejected counts;
- runtime pump success/error counts;
- runtime frames moved on successful pump calls;
- delivered frames dequeued from the runtime;
- last successful pump timestamp and last pump error code.

Health is `ready` only after the socket is bound, runtime opened, and event loop initialized. A peer being unavailable does not by itself make the process unready; report peer/transport degradation separately. Do not expose secrets, filesystem paths containing private data, or peer credentials in public telemetry.

## Security and deployment boundary

- Bind only the Unix socket; no TCP listener in v1.
- Enforce socket directory and file ownership/mode and verify `SO_PEERCRED`.
- Keep UDP bound to loopback or an explicitly configured owner-controlled private interface. The UDP adapter remains unauthenticated and must not be exposed directly to the public internet.
- Do not add public enrollment, arbitrary peer registration, or identity claims in this host slice.
- Deployment remains manual/disabled until IPC tests, queue-bound tests, runtime tests, and an operator-reviewed service configuration pass.

## Implementation order and acceptance gates

1. **Implemented:** frame codec, blocking stream helpers, and an incremental decoder for nonblocking reads, with tests for round trips, fragmented/coalesced frames, malformed headers, unsupported kinds/versions, reserved flags, truncated input, and trailing bytes.
2. **Implemented:** count- and byte-bounded FIFO primitive. Rejected frames are returned to the caller so `BUSY` handling can preserve them for retry. Unit tests cover item and byte limits.
3. **Implemented, unverified:** Linux Unix socket creation with stale-socket protection, mode `0660`, `SO_PEERCRED` UID/GID authorization, and a 16-client cap. Tests exercise live/stale/non-socket path handling, UID/GID decisions, and actual local peer credentials.
4. **Implemented, unverified:** single-owner event loop, 128-frame/8 MiB publish ingress, 64-frame/4 MiB per-client egress, `BUSY` handling, slow-subscriber disconnect, status response, and runtime delivery fan-out.
5. **Implemented, unverified:** SIGINT/SIGTERM shutdown, bounded two-second ingress drain, final pump/drain attempt, and local status counters.
6. **Implemented, unverified:** local socket response encoding/decoding, bounded client egress queue tests, and same-process Unix-socket status plus two-client publish/relay/subscriber-delivery integration coverage. The multi-client test also fills a subscriber queue and asserts slow-client disconnect, then places accepted ingress in the shutdown queue and verifies the bounded drain retains it. Signal handling is tested for SIGTERM state capture. Shutdown now services nonblocking egress until queues empty or the original deadline expires. **Remaining:** obtain a real Rust format/check/test run; committed tests have not yet executed.

`deploy/systemd/venice-mesh-host.service.example` is a manual-install example only. No service has been installed, enabled, or started.
