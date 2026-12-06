# Local radio event gateway

The Rust radio bus exposes its HTTP/SSE handler only through
`/run/venice-radio/events.sock`. It does not bind a TCP port. A local
reverse proxy is responsible for exposing the browser endpoint on the same
origin as the radio page.

## Nginx location snippet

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

## Event journal scope

The current journal is an append-only JSONL capture of events accepted by the
Rust bus. It is a persistence primitive, **not yet a complete transactional
outbox**: it does not yet implement per-adapter cursors, replay APIs, delivery
acknowledgements, compaction, or retry/dead-letter policy. Matrix and Briar
adapters must be independent consumers with their own durable checkpoints.
Neither adapter may mutate the authoritative event record or invoke radio
controls directly.

## Browser

The radio page connects with same-origin `new EventSource("/events")`.
This assumes the page itself is served through the same reverse-proxy origin.
Icecast's static file server alone does not provide this reverse-proxy route.
