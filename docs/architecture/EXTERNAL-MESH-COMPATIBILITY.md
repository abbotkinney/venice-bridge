# External Mesh Compatibility Assessment

**Status:** DESIGN ASSESSMENT — NOT IMPLEMENTED  
**Assessment date:** 2026-12-06  
**Target architecture:** Venice Bridge  
**Scope:** SignalMatrix (Emergency Communications Hub) and Crow (AREDN messaging)

This document records an architectural compatibility assessment. It is not evidence that either upstream project has been installed, modified, deployed, security-audited, or successfully connected to Venice Bridge. No upstream source has been copied into this repository.

## 1. Upstream projects

- SignalMatrix / Emergency Communications Hub: https://github.com/guywire/emergency-communications-hub
- Crow: https://github.com/mathisono/Crow

Treat upstream README claims as feature declarations until confirmed against the exact source revision, configuration, license, and runtime behavior selected for any future integration.

## 2. Intended roles

### SignalMatrix

Candidate Linux operations and situational-awareness service:
- Multi-network adapter framework and message dashboard.
- Mapping, node visibility, reports, alerts, and operational analytics.
- Documented integrations include Meshtastic, MeshCore, APRS, Reticulum/LXMF, Winlink/PAT, AREDN-related interfaces, MQTT, and Asterisk/PBX.
- Candidate host: Linux field gateway or server. A VPS may host server-side functions, but physical radios and serial/TNC devices still require a reachable local gateway.

### Crow

Candidate AREDN-side messaging service:
- Runs on supported AREDN router firmware.
- Native AREDN MeshIP messaging and documented external messaging backends.
- Documented backend families include Meshtastic, MeshCore, and APRS.
- Candidate host: an authorized AREDN node, not the Oracle VPS.

These are complementary candidate roles, not a proven direct integration. No documented ready-made SignalMatrix-to-Crow connector has been established by this assessment.

## 3. Compatibility summary

| Area | SignalMatrix | Crow | Venice Bridge assessment |
|---|---|---|---|
| AREDN | Documented AREDN-related PBX/AMI and MeshChat interfaces | Native MeshIP messaging | Different interfaces; direct interoperability unverified |
| Meshtastic | Adapter documented | UDP bridge and other documented backends | Both can interface; assign one owner per physical radio |
| MeshCore | Adapter documented | UDP, Companion API and/or serial options documented | Different connection modes; test independently |
| APRS | APRS-IS and KISS/TNC documented | APRS backends documented | Potentially overlapping; avoid duplicate ingestion |
| Reticulum/LXMF | Adapter documented | No equivalent native backend established in this review | SignalMatrix candidate |
| Winlink | PAT/Winlink integration documented | Winlink-related capabilities require version-specific verification | Do not assume equivalent functionality |
| Voice/PBX | Asterisk AMI adapter documented | Primarily messaging-oriented | SignalMatrix may expose PBX status; it is not a WebRTC media server |
| Operations UI | Linux web dashboard, maps and reports | AREDN-node messaging UI | Different operational purposes |
| Deployment | General Linux application | AREDN firmware application | Keep deployment boundaries separate |

The table records documented/project-described capabilities, not independently reproduced test results. Exact adapter names, protocols, ports, firmware compatibility, and feature availability must be checked against pinned upstream revisions before implementation.

## 4. Proposed Venice Bridge topology

```text
                    VENICE BRIDGE CONTROL PLANE
          identity / authorization / policy / discovery
              health / audit / routing coordination
                              |
                 documented adapter boundary
                     /                 \
                    /                   \
          SIGNALMATRIX                 CROW
       Linux operations UI        AREDN node service
       maps / reports              MeshIP / chat
       selected adapters           selected radio bridges
                    \                   /
                     \                 /
                 AUTHORIZED FIELD GATEWAY
             local radio ownership / transport
             explicit forwarding and filtering
                              |
           AREDN / Meshtastic / MeshCore / APRS
                              |
                  Venice.local community LAN
             Venice Tag / local music / Voice services
```

This is a target design only. The adapter boundary and message contract do not yet exist unless separately implemented elsewhere in the repository.

### Oracle VPS and WireGuard

- Oracle VPS may host central coordination, remote administration endpoints, and optionally SignalMatrix server-side functions.
- WireGuard may provide an authenticated encrypted IP path between an authorized field gateway and the VPS.
- Crow remains on the AREDN node where it can access AREDN services.
- Radios attached by USB/serial remain at a local gateway unless a supported remote radio interface is deliberately configured.
- Local radio and community-LAN functions must continue during VPS or internet outages.
- Do not expose radio control interfaces or dashboards directly to the public internet.

WireGuard is a transport/security layer; it does not by itself make a generic tunnel an AREDN XLink or prove that Crow can use that tunnel as a native peer.

## 5. Integration hazards and mandatory controls

### 5.1 Duplicate ingestion and forwarding loops

Because both projects may connect to overlapping networks, running the same radio backend in both can duplicate messages or create loops.

Required controls:
1. One process owns each physical radio/serial interface.
2. Define one authoritative ingress path for each network/channel.
3. Add message origin, network, channel, message ID, hop/forwarding metadata, and deduplication window to the Venice Bridge adapter contract.
4. Maintain an explicit forwarding allowlist and direction for every bridge.
5. Default to observe-only/client mode; forwarding must be an explicit operator-approved setting.
6. Test loop prevention and duplicate suppression before enabling bidirectional forwarding.

### 5.2 Encryption and trust boundaries

Do not assume end-to-end encryption survives a cross-network bridge. A bridge may decrypt an incoming message and re-transmit it through a network where it is visible to intermediate operators.

Before enabling any cross-network route:
- Document where encryption terminates and where plaintext exists.
- Classify traffic and prohibit sensitive/private content on unsuitable transports.
- Keep Venice Tag identity data, private messages, and Venice Voice call media separate from public mesh traffic.
- Do not carry encrypted user content over amateur-radio services where prohibited by applicable amateur-radio rules. Distinguish amateur-radio operations from Part 15/ISM Meshtastic use; the regulatory rules are not interchangeable.
- Treat AREDN transit as a separate trust domain; do not promise end-to-end confidentiality merely because a source LoRa network uses encryption.

### 5.3 Voice boundary

SignalMatrix's Asterisk AMI integration may be useful for PBX status or control-plane visibility, subject to permissions and source review. It is not a substitute for Venice Voice's WebRTC/LiveKit media and signaling architecture. Keep call media, identity, authorization, and telemetry interfaces separately defined.

### 5.4 Licensing and provenance

- SignalMatrix repository identifies GPL-3.0 licensing. Review obligations before copying, linking, modifying, or distributing it.
- Crow's applicable license must be confirmed from the exact upstream revision and any packaged components before reuse or redistribution. Do not assume that absence of a root-level license file grants permission.
- Prefer independent deployment and documented protocol/API integration over copying upstream source until licensing and maintenance implications are reviewed.
- Pin upstream repository URL, commit SHA, release/version, license evidence, and review date in any future dependency record.

## 6. Recommended verification plan

| Stage | Work | Acceptance evidence |
|---|---|---|
| 0 | Pin exact upstream revisions and inspect license files | Recorded commit SHAs, versions, license conclusions |
| 1 | Run SignalMatrix in simulation/no-radio mode | Dashboard and basic operations verified; no live radio access |
| 2 | Run Crow on one authorized test AREDN node | Local MeshIP messaging verified |
| 3 | Test one Meshtastic interface with one designated owner | Inbound/outbound behavior, IDs, deduplication, and failure handling recorded |
| 4 | Test one MeshCore interface independently | Connection mode and message semantics recorded |
| 5 | Inspect SignalMatrix AREDN and Asterisk adapter source | Exact API, auth, permissions, and supported operations documented |
| 6 | Inspect Crow MeshIP and bridge backends | Exact packet format, ports, modes, and forwarding semantics documented |
| 7 | Coexistence test | No duplicate messages, loops, conflicting radio ownership, or unintended forwarding |
| 8 | WireGuard/VPS test | Authenticated remote management works; local services remain functional offline |
| 9 | Security and regulatory review | Encryption boundaries, credentials, radio rules, and operator authorization approved |

Do not enable all adapters simultaneously. Begin with simulation and isolated, authorized test networks.

## 7. Architecture decisions

**Proposed, pending approval and implementation:**
1. Keep SignalMatrix and Crow as independent upstream services.
2. Use SignalMatrix as the candidate Linux operations/situational-awareness layer.
3. Use Crow as the candidate AREDN-native messaging service.
4. Put Venice Bridge policy, identity, discovery, health, and audit above them through explicit adapters.
5. Keep radio ownership and forwarding policy explicit; do not allow both services to own the same physical radio.
6. Preserve local-first operation; Oracle VPS is optional for local mesh operation.
7. Keep Venice Voice media independent from AREDN and general-purpose mesh forwarding.

**Not established:**
- A direct SignalMatrix-to-Crow connector.
- A shared message schema or authentication model.
- End-to-end encryption across bridged networks.
- Successful runtime compatibility on the user's current branch or hardware.
- License clearance for bundling Crow.
- Any deployment, radio transmission, or production configuration change.

## 8. Next engineering milestone

Perform a source-level adapter audit against pinned upstream commits. Produce a connector specification covering:
- transport and protocol;
- message schema and origin/deduplication identifiers;
- authentication and authorization;
- encryption termination and data classification;
- retry, queue, offline, and replay behavior;
- loop prevention and forwarding policy;
- telemetry and audit events;
- licensing and update ownership.

Only after that review should a Venice Bridge adapter be implemented. No Rust source-tree reorganization, production deployment, or live radio forwarding is authorized by this assessment.
