# Local radio event gateway

The Rust radio bus exposes its HTTP/SSE handler only through
`/run/venice-radio/events.sock`. It does not bind a TCP port. A local
reverse proxy is responsible for exposing the browser endpoint on the same
origin as the radio page.

## Recommended free test proxy: Caddy

The repository includes a Caddyfile for a local month-long test. Caddy is free and open source; there is no trial timer. It listens on `:8080`, forwards `/events` to the Rust Unix socket, and forwards the remaining radio web paths (including `/live.mp3` and `/np.bin`) to Icecast on `127.0.0.1:8000`. This local test listener is plain HTTP; keep it on a trusted LAN. For a stable DNS name and public HTTPS, configure a real hostname and Caddy automatic HTTPS only after deployment/network prerequisites are ready.

`icecast.xml` is changed to bind `127.0.0.1`, so clients should use Caddy rather than bypassing the proxy on port 8000. Rotate all Icecast source, relay, and admin credentials before any real deployment; do not reuse example credentials.

Install Caddy using the official package instructions for the target Linux distribution, then validate the Caddyfile with `caddy validate --config ./Caddyfile` and run Caddy under a service account that can connect to `events.sock`. Ensure Rust and Caddy share a restricted `venice-radio` group. The included file is a deployment configuration, not a claim that Caddy has been installed or started.

## Nginx alternative (optional)

If you prefer Nginx, use this location snippet

Include this inside the existing Nginx virtual host that serves the Venice
Tag Radio page. The virtual host must also proxy or serve the existing
Icecast web paths (including `/live.mp3` and `/np.bin`) on that same origin.
Do not expose the Rust socket as a public TCP listener.

```nginx
location = /events {
    proxy_pass http://venice_radio_events;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header Connection "";
    proxy_buffering off;
    proxy_cache off;
    proxy_read_timeout 1h;
    add_header X-Accel-Buffering no;
}

location = /radio-health {
    proxy_pass http://venice_radio_events/health;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
}

upstream venice_radio_events {
    server unix:/run/venice-radio/events.sock;
}
```

Validate the complete Nginx configuration with `nginx -t` before reload.
The Nginx worker must have permission to connect to the socket. The Rust
service creates the socket with mode `0660`; provision a shared
`venice-radio` group and run both services with compatible group membership.
Do not solve permission problems by making the socket world-writable.

## Runtime paths and ownership

- Rust HTTP/SSE socket: `/run/venice-radio/events.sock`
- Radio telemetry datagram ingress: `/run/venice-radio/telemetry.sock`
- Verified beacon ingress: `/run/venice-radio/rust_bus.sock`
- Append-only event journal: `/var/lib/venice-radio/events.jsonl`

Create `/run/venice-radio` at service startup (it is volatile across reboot)
and provision `/var/lib/venice-radio` as persistent storage owned by the
radio service. Back up and rotate the journal under an explicit retention
policy; do not truncate it while adapters are reading it.

## Event journal and adapter outbox scope

The Rust bus now appends structured records with monotonically increasing sequence numbers, deterministic event IDs, SHA-256 payload hashes, and creation timestamps. The `radio_outbox.rs` module exposes bounded replay (`read_after`) and independent monotonic cursor persistence for named adapters. This is the durable outbox foundation, not a complete delivery worker: adapter polling loops, network senders, acknowledgement-after-remote-success, retry/backoff, dead-letter policy, retention/compaction, and crash-injection testing remain to be implemented. Matrix and Briar adapters must remain independent consumers with their own durable checkpoints.
Neither adapter may mutate the authoritative event record or invoke radio
controls directly.

## Browser

The radio page connects with same-origin `new EventSource("/events")`.
This assumes the page itself is served through the same reverse-proxy origin.
Icecast's static file server alone does not provide this reverse-proxy route.


## Matrix outbox consumer

The optional worker is at services/radio-adapters/matrix_consumer.py. It polls
the JSONL journal and maintains its own cursor at
/var/lib/venice-radio/cursors/matrix.seq. It does not modify Rust records.
It uses the Matrix Client-Server send API with a deterministic transaction ID
derived from the outbox event ID, so a retry after a send/ack crash repeats
the same transaction ID for the same sender device and room endpoint.

### Public event allowlist

Only verified beacon events (station number and bounded label) and commentary
(text normalized and limited to 500 characters) are forwarded. All other
event types are intentionally filtered and checkpointed, including FM gate
telemetry, raw telemetry, identity/device data, and call events. Review privacy
before adding any event type.

### Configuration and run

Create a dedicated Matrix service account, invite it to one approved room, and
provide its token through a root-readable environment file or secret manager.
Never commit credentials. Required variables are MATRIX_HOMESERVER,
MATRIX_ACCESS_TOKEN, MATRIX_ROOM_ID, and MATRIX_DEVICE_ID. HTTPS is required
unless MATRIX_ALLOW_INSECURE_HTTP=1 is explicitly set for a trusted LAN test.

Optional path overrides are VENICE_EVENT_JOURNAL, VENICE_MATRIX_CURSOR, and
VENICE_MATRIX_LOCK. Defaults are the Rust event journal, the matrix.seq cursor
under the cursors directory, and a process lock under /run/venice-radio.
The worker uses only Python's standard library:

    python3 services/radio-adapters/matrix_consumer.py

It is single-instance per host via an advisory process lock, retries transient
failures with exponential backoff, honors Matrix 429 retry hints, and does not
advance past a failed remote send. HTTP 401/403 pauses for operator correction.
A successful response must contain event_id before the cursor advances.

This is at-least-once delivery with stable Matrix transaction IDs, not a
distributed exactly-once guarantee. The journal reader currently scans from
the beginning; do not truncate or compact the journal during the soak.
No Matrix server, room, account, token, deployment, or live delivery has been
provisioned or tested by this change. Matrix remains optional and outbound-only.
