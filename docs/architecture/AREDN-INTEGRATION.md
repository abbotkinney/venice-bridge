# AREDN Network Integration

**Status:** Architecture specification / inventory observations; adapter implementation not established  
**Owner boundary:** Venice Bridge integration; AREDN remains authoritative for its own mesh routing and operator-controlled RF configuration.  
**Related service:** Spectrum Manager  
**Related architecture:** [Repository Map](REPOSITORY-MAP.md)

## Purpose

Represent authorized AREDN network inventory and topology in Venice Bridge without taking ownership of, modifying, or routing through third-party AREDN infrastructure. The integration is read-only by default and separates physical RF links, wired device-to-device (DTD) links, and supernode/VPN relationships.

This is an integration specification, not evidence that a connector, live feed, peering relationship, or end-to-end route exists.

## Placement and ownership

- `adapters/aredn/`: protocol/source adapter, importers, normalized AREDN node/link records, provenance, and compatibility tests.
- `services/spectrum-manager/`: radio inventory, observed RF/radio status, link observations, telemetry ingestion/query API, and operational views.
- `apps/ftw-viewer/`: owner-facing visualization of inventory and topology; no secrets or privileged network controls in browser code.
- `docs/architecture/AREDN-INTEGRATION.md`: architecture and operating boundaries.
- Venice Oracle may later hold canonical project/network inventory history and cross-agent context; it is not required for local Bridge operation.

Spectrum Manager is the inventory and observability service. The AREDN adapter is the source-specific integration. Telemetry is the time-varying observation data that the adapter and authorized collectors submit. These are related, but not interchangeable names for one subsystem.

## Normalized topology model

Every node and link record must carry source, observed-at time, confidence/status, and provenance. Preserve the source's original identifiers and raw fields where permitted.

### Node record

Suggested fields:
- stable source node ID/name and source network;
- operator-provided display name/description;
- location and coordinate precision/classification;
- hardware, firmware, interface, antenna, bearing, height, and elevation when supplied;
- reported RF state, SSID, channel, frequency range, bandwidth, and mode;
- first/last observed timestamps;
- source URL/map snapshot or import batch ID;
- verification state: `reported`, `imported`, `operator_confirmed`, or `independently_verified`.

### Link record

Use an explicit `link_type`; never flatten all neighbors into one generic adjacency:

| Link type | Meaning | What it does not prove |
|---|---|---|
| `rf` | Source reports a radio-frequency neighbor/link | End-to-end IP reachability, permission to use, or current performance outside the observation window |
| `dtd` | AREDN reports a device-to-device connection, typically wired Ethernet | A wireless hop |
| `supernode` / `wireguard` | Reported supernode/VPN relationship | Direct RF connectivity or a direct physical link |
| `unknown` | Source relationship cannot safely be classified | Any assumed transport |

Store directional observations separately when the source reports bearing or endpoint-specific metrics. Preserve metric labels and units exactly; do not reinterpret ambiguous values such as paired dB figures without source documentation.

### Telemetry and event observations

Keep these distinct from static inventory:
- observed node/interface up/down and last-seen state;
- reported channel/frequency/bandwidth and radio association;
- link metrics as reported by the source, with units and endpoint;
- neighbor appearance/disappearance and route/topology changes;
- collector health, source freshness, parse errors, and unsupported fields.

A map's last-seen timestamp and RF-on flag are observations, not a live probe. A neighbor list is not automatically a verified end-to-end route. A traceroute observation must retain its actual route payload and hop semantics; gateway sightings are not equivalent to relay hops.

## Spectrum Manager relationship

Extend Spectrum Manager with an AREDN inventory/topology adapter and telemetry data model. Do not misclassify AREDN topology as AFC/GVP authorization.

Recommended logical modules:
- `adapters/aredn/import`: authorized map/API/file ingestion;
- `adapters/aredn/normalize`: source-to-canonical mapping and validation;
- `services/spectrum-manager/topology`: node/link inventory and query model;
- `services/spectrum-manager/telemetry`: time-series observations, freshness, and events;
- `apps/ftw-viewer`: topology layers and node detail views.

The existing SM-1/SM-2 Rust/Axum starter and FTW Viewer component are reference implementation material, not proof of code merged into this repository. SM-3 proposes SQLite persistence/audit/backup and must be reconciled into the existing service rather than replacing it. Preserve the existing SM API/authentication contracts and repository conventions.

## Import and security rules

1. Read-only by default. No remote shell, radio configuration changes, channel changes, reboot, tunnel creation, or routing changes through this adapter.
2. Ingest only public data or data the relevant operator has authorized us to access. Do not scrape private management interfaces or infer consent from map visibility.
3. Do not store WireGuard private keys, passwords, API tokens, or enrollment secrets in node inventory or logs.
4. Treat exact coordinates, MAC addresses, topology, and operator contact information as restricted operational data. Apply role-based access and minimize public display.
5. Validate payload size, schema version, timestamps, identifiers, and source provenance. Rate-limit ingestion and defend against replay/duplicate imports.
6. Preserve raw source values alongside normalized fields; unknown or malformed values become `unknown`/parse errors, not invented defaults.
7. No automated peering requests or operator contact. Human approval is required.
8. Never bridge AREDN into Venice user Wi-Fi, business networks, or general-purpose internet by default.

## Regulatory and transport boundaries

AREDN is an amateur-radio network. Any future traffic carried over it must be reviewed against applicable amateur-service rules and the participating operators' authorization. Do not use it as a general-purpose commercial/private-user backhaul. Do not infer legality from a map entry, hardware model, channel label, or another operator's configuration.

Reported frequency ranges must be preserved exactly and flagged for operator/regulatory review when a channel overlaps or crosses a regulatory allocation boundary. Spectrum Manager is an observability and inventory service, not an FCC authority, AFC provider, or substitute for equipment certification and operator authorization.

Supernode/WireGuard relationships depend on their configured IP connectivity; they are not independent RF links. Venice local Wi-Fi and local Bridge services must continue operating if an AREDN tunnel, Oracle VPS, or internet connection is unavailable.

## Initial owner-supplied observations (snapshot dated 2026-12-03)

The following are map records supplied by the project owner. They are historical observations, not live-verified inventory, operator permission, or proof of a working Venice route.

| Node | Reported location | Reported role / hardware | Reported relationship |
|---|---|---|---|
| `KN6PLV-supernode-lax` | 34.052, -118.244 | Vultr VC2; RF off | Supernode peers include `W6BI-SOCAL-SUPERNODE` |
| `W6BI-SOCAL-SUPERNODE` | 34.28953, -118.71601 | OpenWrt One; RF off | Supernode peer `KN6PLV-SUPERNODE-LAX`; DTD peers `W6BI-QTH-2G`, `W6BI-QTH-5G`, `W6BI-QTH-5G-1`, `W6BI-QTH-900M`, `W6BI-SHACK-NODE` |
| `W6BI-QTH-5G` | 34.29018, -118.71599 | NanoBeam AC Gen2; 5 GHz; RF on | Reported RF peer `W6BI-SVPD-5G`; DTD to local W6BI devices |
| `AB6UI-TUN-QTH` | 33.835, -118.368 | MikroTik hAP ac lite; RF off | WireGuard peer `N7GYL-HAP-AC3` |
| `AK6XH-tikgw` | 33.97239, -118.38508 | MikroTik hAP ac3; RF off | WireGuard peer `W6BI-SHACK-NODE`; operator description says seeking nearby RF peers |
| `N6GLA-WLA-VA-SW-5G` | 34.057941, -118.456568 | Rocket M5 XW; 5 GHz sector; RF on | Reported RF peer `AJ7C-5G-LHG-3`; DTD to VA/local equipment |
| `N6GLA-WLA-VA-SE-5G` | 34.058009, -118.456493 | Rocket M5 XW; 5 GHz sector; RF on | Reported RF peer `AJ7C-LBE5ACGEN2-MarycrestToGreaterLA_VA`; DTD to VA/local equipment |
| `AJ7C-LBE5acGen2-MarycrestToGreaterLA_VA` | 33.99972, -118.38358 | LiteBeam AC Gen2; 23 dBi dish; RF on | Reported RF peer `N6GLA-WLA-VA-SE-5G`; DTD to three MCM radios and `KO6CFE-LHG-MC2` |

Additional owner-supplied map entries include `AJ7C-Backbone` (reported 3.3–3.4 GHz Rocket M3 backbone node) and Culver City / Verdugo-related nodes. Their complete source records should be imported before treating them as normalized inventory.

### Initial topology hypothesis (not a verified route)

The map observations suggest:
- W6BI's local radios feed its supernode through reported DTD relationships.
- W6BI and KN6PLV-LAX are reported supernode peers.
- The West LA VA has two separate reported sector radios.
- The VA southeast sector reports an RF link to the Marycrest LiteBeam.
- Marycrest has additional DTD-connected radios that may form a local distribution site.

This does **not** establish a route from Marycrest to Venice. The next useful records are the Marycrest NE/NW sector radios and any authorized Venice-area RF node. Geographic proximity and antenna bearings are clues, not proof of RF coverage or a usable path.

## Implementation sequence

1. Inspect the actual repository tree and existing SM-1/SM-2 service before editing.
2. Add this specification and an inventory import format/schema without changing live network configuration.
3. Define canonical node/link types and provenance/freshness semantics.
4. Implement read-only AREDN import adapter with fixtures and parser tests.
5. Reconcile topology/link persistence with SM-3 migration and existing SM APIs.
6. Add access-controlled topology queries and an FTW Viewer layer.
7. Validate with operator-authorized sample exports and fixture-based tests.
8. Report exact files changed and tests actually run. No deployment, peering, or RF changes without separate explicit approval.

## Non-goals

- Replacing AREDN routing or operating an AREDN supernode on behalf of third parties.
- Automatically joining or tunneling into public/community networks.
- Changing channel, transmit power, antenna bearing, DFS behavior, or radio firmware.
- Treating the AREDN map as a real-time RF monitor or legal spectrum authorization source.
- Routing ordinary Venice community traffic over amateur radio without a separate rules review.
