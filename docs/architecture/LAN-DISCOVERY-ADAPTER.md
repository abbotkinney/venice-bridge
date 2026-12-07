# LAN Service Discovery Adapter

**Status:** Signed multicast adapter implemented; runtime scheduling and live multi-device validation remain pending.

## Wire behavior

- IPv4 administratively scoped multicast group: `239.255.77.77:47777/UDP`.
- Multicast TTL is fixed at 1; this is intended for one local link, not routed mesh gossip.
- One discovery agent per Venice node binds the UDP port and joins the group on the selected IPv4 interface.
- Datagram format is bounded to 512 bytes and signed with the node's enrolled Ed25519 key.
- The signature covers the domain separator, format magic, NodeId, public key, service kind, endpoint, sequence, and lease.
- The NodeId is re-derived from the Ed25519 public key; the receiving node then requires an exact match with its local membership registry.
- Unknown identities, invalid signatures, malformed packets, and stale service sequences are dropped and counted.
- The service registry clamps leases to five minutes and expires stale advertisements.

## API sketch

```rust
let discovery = LanDiscovery::bind(lan_interface_ipv4)?;
let advertisement = ServiceAdvertisement {
    version: 1,
    node_id: node_id_from_ed25519_public_key(&signing_key.verifying_key().to_bytes()),
    kind: ServiceKind::RadioPlayer,
    endpoint: "http://192.168.1.10:8088/".into(),
    sequence: next_sequence,
    lease_ms: 30_000,
};
discovery.announce(&advertisement, &signing_key)?;
let stats = discovery.poll_into(&membership, &mut registry, monotonic_now_ms)?;
```

The caller owns the timer, monotonic clock, signing-key lifecycle, health check, and sequence persistence. Only advertise services that are enabled and healthy. Do not place bearer tokens, credentials, private keys, or WebRTC media secrets in an endpoint.

## Separation from the mesh data plane

This adapter discovers services; it is not a `Transport` implementation for mesh frames and does not call `Mesh::peer_up`. The existing `Transport` peer handle is opaque and must not be inferred from an advertised NodeId or IP address. A separate authenticated peer-session stage must bind a discovered peer to the Venice identity before a LAN frame transport can be attached safely.

The adapter does not change flood/TTL forwarding, route selection, or LoRa airtime behavior. The multicast TTL of one is deliberate: cross-node mesh propagation is a later bounded-gossip stage over already authenticated mesh links, not IP multicast routed across the internet.

## Validation still required

- Two physical devices on the same Wi-Fi/LAN, with enrolled identities and no internet.
- Multiple simultaneous listeners on the target Linux/Android platform; the current standard-library socket binding expects one discovery agent per host.
- Wi-Fi client isolation behavior, multicast filtering, and interface selection.
- Peer restart and stale-advertisement expiry.
- Verify that a radio endpoint is reachable only after normal service authorization.
