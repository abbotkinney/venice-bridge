# SignalMatrix and Crow — Source-Level Adapter Audit

**Status:** PARTIAL SOURCE REVIEW — DESIGN ONLY  
**Audit date:** 2026-12-06  
**Venice Bridge branch:** `rebuild/venice-workspace-1.0`  
**Upstream revisions inspected:** SignalMatrix default branch `main` at inspection time; Crow default branch `main` at inspection time. Pin exact SHAs before relying on these findings in a build or deployment.

This audit reads implementation files, not only project summaries. It does not install, execute, modify, or deploy either upstream project. Findings below are static source observations, not runtime test results.

## 1. SignalMatrix source findings

Upstream: https://github.com/guywire/emergency-communications-hub

### Build and runtime boundary

- Python package `ech`, Python >= 3.11.
- Setuptools build backend; console entry point `ech = ech.main:main`.
- FastAPI/ASGI application, with Uvicorn, WebSockets and SQLite/aiosqlite among declared dependencies.
- Adapter contract is in `ech/adapters/base.py`.
- Main application loads adapter instances from configuration; README says adapters are disabled by default.
- Dashboard default documented port is 8765. This is a documented default, not a verified running service.

### Adapter contract: `ech/adapters/base.py`

The abstract `Adapter` contract describes:
1. `__init__(config)` — configuration/state setup without I/O;
2. `connect()`;
3. `receive()` — yields `NormalizedMessage` instances;
4. `send(msg)`;
5. `disconnect()`.

It also carries adapter health/connection state and router notification callbacks. This is a promising extension point for a Venice Bridge adapter, but Venice Bridge must not assume its own envelope or identity model maps directly to SignalMatrix's `NormalizedMessage`.

### AREDN paths are not one unified adapter

- `ech/adapters/aredn_ami.py` explicitly connects to an Asterisk Manager Interface (AMI), default TCP port 5038, to surface PBX call events. Its module documentation says this gives dispatch visibility and does not make SignalMatrix a PBX.
- `ech/adapters/asterisk_adapter.py` is a separate, broader Asterisk adapter. Its module documentation describes call logging, originate/click-to-call, paging, intercom and active-call tracking. These operations have materially higher impact than passive telemetry and require strict least-privilege credentials and operator approval.
- `ech/adapters/aredn_meshchat.py` documents direct MeshChat CGI access over AREDN IP. Its own source header warns that MeshChat and Raven are not compatible and says this adapter was left untested; it also calls out Crow as a more active Raven-derived project. Treat this adapter as **legacy/unverified**, not as a Crow connector.
- No source reviewed establishes a native Crow API client in SignalMatrix.

### Radio adapters

- `meshtastic_adapter.py` documents serial, TCP, BLE and browser/Web Serial modes. It wraps the official Python Meshtastic library and moves callback traffic into asyncio.
- `meshcore.py` documents the MeshCore Companion Protocol over USB serial, Wi-Fi TCP or BLE, via the MeshCore Python library.
- `aprs_is.py` and `aprs_kiss.py` are distinct APRS-IS and KISS/TNC paths.
- The project also contains `reticulum_adapter.py`, `pat_winlink.py`, MQTT and other adapters.

### Message routing: `ech/core/bridge.py`

The module documentation defines explicit endpoint-to-endpoint bridge rules rather than blindly copying every adapter feed. It describes channel/address filters, direction, traffic types, rate limits, prefixes, length limits, callsign requirements, bot suppression and dry-run mode. It also documents loop protection: bridge-created messages are not re-bridged, sent text is remembered to suppress network echoes, and repeated sender/text pairs are deduplicated within a window.

This is a stronger candidate for controlled cross-network policy than an unrestricted all-to-all relay. It still needs review against Venice Bridge identity, authorization, audit and envelope contracts before use.

### SignalMatrix findings / follow-up

1. Consider it a standalone Linux operations service or optional field service, not a Venice Bridge core crate.
2. The adapter base and explicit bridge rules are the main integration seams.
3. Do not use `aredn_meshchat.py` as evidence of Crow compatibility.
4. Keep Asterisk control operations disabled until a separate permission/approval model is reviewed.
5. Inspect the remaining adapter registration/configuration, authentication, database schema, WebSocket API, and bridge tests before writing a connector.
6. Record the exact upstream commit SHA, release and license text before pinning a dependency.

## 2. Crow source findings

Upstream: https://github.com/mathisono/Crow

### Runtime and deployment boundary

- The project is written primarily in OpenWrt/AREDN Ucode modules (`.uc`), not Python or Rust.
- README describes APK packaging for current AREDN firmware and IPK packaging for older opkg firmware.
- Crow is intended to run on an AREDN node. It is not a generic Linux daemon or VPS application.
- Backend configuration is stored in JSON configuration files; the configuration reference documents base and override files and warns that overrides are persistent state.
- USB MeshCore Companion requires device drivers and exclusive serial-port ownership.

### Router behavior: `router.uc`

The current source reviewed:
- Registers Meshtastic, MeshCore and APRS backend objects.
- Routes native AREDN MeshIP traffic to eligible configured radio backends.
- Has recent-message deduplication (bounded recent-ID list) and LoRa ingress scope filtering.
- Checks whether incoming radio messages are direct to the bridge device or belong to a locally joined bridge channel.
- Applies optional Gatekeeper checks before queueing/forwarding.
- Explicitly comments: **“We do not bridge Meshtastic <-> MeshCore here.”**
- The forwarding path refuses to forward encrypted traffic in its general router path (`!msg.encrypted` guard). This is a source observation; the exact treatment of each backend and strict policy must be tested on the pinned release.

This is important: Crow is not a general-purpose LoRa-to-LoRa mesh repeater between Meshtastic and MeshCore. Its routing model is primarily AREDN MeshIP plus selected external backend bridges.

### Native AREDN transport: `meship.uc`

The reviewed implementation uses UDP port 4404 and JSON-serializes Crow message objects for MeshIP transport between AREDN nodes. The module has an explicit bridge-mode setting. This is an AREDN-side interface, not a published generic REST API for SignalMatrix.

### Backend selection and radio ownership

- `meshtastic_backend.uc` dynamically loads either the UDP implementation or TCP Port-API implementation, avoiding simultaneous instantiation of both.
- `meshcore_backend.uc` selects among UDP, TCP Companion API and serial Companion API loaders. It explicitly avoids loading every backend at once to conserve memory on constrained AREDN routers.
- The configuration reference documents Meshtastic TCP Port-API (default port 4403) and MeshCore Companion TCP (default port 4403) as different protocol backends despite sharing a conventional port number. Do not infer protocol compatibility from port equality.
- MeshCore USB serial defaults to `/dev/ttyACM0` at 115200 baud in the inspected config reference; validate hardware/firmware specifics before use.

### Gatekeeper and trust

Crow's `STRICT_GATEKEEPER.md` describes an optional fail-closed policy for selected Meshtastic/MeshCore text ingress. It can drop encrypted Meshtastic protobuf packets, restrict to text, and whitelist callsign-like sender names. The document explicitly warns that display names are user-controlled and are not identity proof; stable node IDs/public keys are needed for stronger binding.

The general Gatekeeper is therefore a useful policy reference, but it is not a substitute for Venice Bridge's cryptographic identity, membership or authorization model.

### Licensing/provenance

The inspected Crow root listing did not contain a root-level `LICENSE` file. The repository's `CREDITS.md` describes Crow as derived from Raven and records upstream provenance. Individual vendored components have their own license notices (for example, the APK tooling and crypto components). This is insufficient to conclude the whole repository's redistribution terms. **Do not copy, bundle, or redistribute Crow until the maintainer confirms the applicable project license and third-party notices.**

## 3. Direct interoperability verdict

**No direct SignalMatrix ↔ Crow connector was found in the source inspected.**

The projects can be deployed as separate services in the same authorized network, but:
- SignalMatrix's AREDN MeshChat adapter targets MeshChat CGI and explicitly warns it is not Raven/Crow compatible.
- SignalMatrix's AREDN AMI adapter is a PBX event interface, not Crow MeshIP.
- Crow's MeshIP implementation is Ucode/UDP JSON on port 4404, not a documented SignalMatrix adapter API.
- Both projects can consume some of the same radio networks. Giving both ownership of one serial radio or duplicating the same ingress path risks contention and duplicate traffic.

### Recommended integration shape

1. Keep Crow on an AREDN node.
2. Keep SignalMatrix on a Linux field host or optional Linux server.
3. Make Venice Bridge the policy/identity/audit boundary.
4. Start with **read-only telemetry/observation** from one side; do not start with bidirectional message forwarding.
5. If a connector is later justified, specify a narrow authenticated adapter protocol with explicit message IDs, origin, channel, direction, TTL/hop budget, deduplication, rate limits, delivery receipts and audit events.
6. Never bridge private Venice Tag identity data, private messages or Venice Voice media through amateur-radio transport by default.
7. Keep local operations functional if the Oracle VPS/WireGuard path disappears.

## 4. Open verification items

- Pin exact commit SHAs for both upstream repositories and archive the inspected source references.
- Confirm SignalMatrix's current release/version and review its full LICENSE obligations.
- Obtain written license clarification for Crow and its derived Raven code before redistribution.
- Inspect Crow's full message schema, WebSocket service and authorization boundaries before considering any external connector.
- Inspect SignalMatrix's complete bridge-rule implementation and tests, auth/session model, adapter config loader and API routes.
- Verify actual radio adapter exclusivity, reconnect, queue limits, replay/deduplication and error behavior with simulated or shielded test equipment.
- Test no loops, no duplicate delivery, fail-closed behavior and local-only operation before any live network forwarding.

## 5. Scope

This is a static source review only. No upstream repository was cloned into Venice Bridge; no dependency was added; no radio or PBX connection was opened; no source code was changed; no test or deployment claim is made.
