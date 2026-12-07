# Venice Bridge Mesh Service Discovery and Route Hints

**Status:** Core implemented; transport adapters and live mesh integration are not implemented by this change.

## Purpose

Allow each independent Venice node to announce services it currently offers and allow peers to learn short-lived next-hop hints. No registry server, domain, VPS, Caddy instance, or Icecast instance is required. Each node keeps its own local view and exchanges records over whichever authorized transport is available.

## Boundaries

- `service_discovery.rs` is deterministic state logic only. It opens no sockets and does not select mDNS, BLE, Wi-Fi Aware, LoRa, MeshCore, Reticulum, or WireGuard.
- A transport adapter must authenticate the immediate peer and bind an advertisement's `node_id` to that verified identity before calling `ServiceRegistry::ingest`.
- Advertisement is not authorization. A discovered endpoint is untrusted input; callers must apply local-network destination policy and service-specific authorization before connecting.
- Endpoints are HTTP(S) service locators only. Never put credentials, bearer tokens, private keys, user names, or call media secrets in advertisements.
- Leases use monotonic time supplied by the runtime. Receivers clamp leases to five minutes and expire entries locally.
- Per-service sequence numbers prevent an older advertisement from replacing a newer one. Sequence state is local and does not create a global clock dependency.
- Routing entries are advisory next-hop hints, learned only from an authenticated neighbor. The route table prefers fewer hops, refreshes the same next hop, and expires stale routes.
- This module does not change the existing mesh flood/TTL forwarding path. Route hints must not be used to bypass message authentication, replay checks, destination policy, or the current relay hop limit.

## Advertisement v1

Fields: version, 16-byte node identity, service kind, HTTP(S) endpoint, monotonically increasing per-service sequence, and requested lease in milliseconds. See `schemas/service-advertisement-v1.schema.json`.

Service kinds initially supported:
- `radio_player`: local mobile player page (e.g. Caddy on port 8088).
- `radio_stream`: local stream mount (e.g. `/live.mp3`).
- `bridge_api`: optional local Bridge API endpoint.
- `venice_voice_signal`: signaling endpoint only; never advertise or relay WebRTC media credentials here.

A node advertises only services that are actually healthy and locally enabled. A service disappearing or failing health checks stops refresh; peers remove it when the lease expires. A node must not advertise a public hostname as a requirement for local access.

## Route hint behavior

A route hint contains destination NodeId, immediate next-hop NodeId, hop count, and lease expiry. A receiver records the authenticated neighbor as next hop and increments the neighbor's advertised hop count by one. It rejects self-routes and excessive hop counts. For a destination, a shorter route replaces a longer route; equal-cost alternatives are not multipath in v1. If the selected next hop disappears, the runtime must invalidate routes learned through that neighbor and allow fresh advertisements from remaining peers.

The current `RouteTable` is a deterministic route-selection primitive, not an end-to-end router. The transport/runtime must implement peer-down invalidation and forwarding integration separately. Do not change `Mesh::on_frame` flood behavior until a separately tested route-forwarding stage exists.

## LAN adapter status\n\nThe signed IPv4 multicast adapter is implemented in `lan_discovery.rs`; see `docs/architecture/LAN-DISCOVERY-ADAPTER.md`. It is link-local only (multicast TTL 1), verifies Ed25519 signatures and exact local enrollment, and feeds accepted advertisements into the registry. It does not yet establish authenticated mesh peers or gossip advertisements across LoRa/other mesh links.\n\n## Adapter contract (next integration stage)

1. Discover transport neighbors without assuming internet access.
2. Authenticate each neighbor using the existing Venice identity/enrollment boundary.
3. Exchange bounded v1 advertisements and route hints; reject oversized/unknown records.
4. Call the core registry with the authenticated NodeId and a monotonic timestamp.
5. Refresh advertisements periodically with increasing sequence numbers; stop refreshing when unhealthy.
6. On peer-down, remove services learned solely from that peer only if the adapter tracks provenance; expire remaining leases naturally.
7. Never forward discovery records across a transport unless that adapter explicitly supports bounded gossip and preserves authenticated origin.
8. Keep discovery separate from the radio player: a radio service may be absent while local messaging and mesh relaying remain available.

## Acceptance tests

The Rust module tests verify identity binding, endpoint bounds, stale sequence rejection, lease clamping/expiry, shortest-path selection, self-route rejection, and hop bounds. A later adapter milestone must add two-transport-node tests, three-node multi-hop discovery, peer loss/recovery, duplicate advertisements, malicious/expired lease cases, and an internet-disconnected radio browse test.
