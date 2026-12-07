# Venice Bridge Passport prototype

**PASSPORT-001:** v0.2 data-model prototype  
**Status:** Experimental UI foundation; not connected to a live Canoe or Bridge.

## Implemented in this slice
- Responsive, dependency-free Passport surface and illustrative Canoe stamp.
- First-class capability and transport registries with the five mandatory statuses.
- Clear separation of reachability, bandwidth, latency, autonomy, energy cost, Harbour capacity and Canoe mobility.
- Technical specification panel that says "Not measured" instead of inventing values.
- Bundled local assets; no API calls, analytics, remote fonts or telemetry collection.

## Limitations
This is a local presentation prototype. It does not create or hold identity or credentials, authenticate to Bridge, query live discovery or authorization, synchronize a Canoe profile, measure hardware/network performance, or provide durable browser caching. A later signed local bundle or native host must supply stronger offline guarantees.

## Capability status
- **Verified:** actual implementation and evidence for the stated scope.
- **Designed:** architecture or protocol design exists; complete operation is not demonstrated.
- **Experimental:** implementation/evaluation exists with known limitations.
- **Planned:** roadmap only.
- **Unavailable:** absent or unreachable in this context.

The verified Caddy → Icecast → Chromium CI test used a generated tone. It does not verify a deployed radio station or complete Piper → Liquidsoap DJ chain.

## Canoe model
Keep these independent:
- Reachability: whether a permitted route exists.
- Bandwidth: data capacity.
- Latency: message/response time.
- Autonomy: useful local work without continuous upstream connectivity.
- Energy cost: estimated or measured energy required.
- Capacity: resources at a Harbour/node.
- Mobility: ability to change attachment points.

A Canoe can be designed for broad reach through opportunistic, multi-transport and store-carry-forward paths, but no software can promise arbitrary global reach. Real reach depends on peers, gateways, coverage, policy, power and physical conditions. Low-bandwidth transports must not be advertised as audio-streaming paths.

## Tests
Run from repository root:
```sh
python3 -m unittest discover -s passport/tests -v
node --check passport/passport.js
node --check passport/passport-data.js
```
These are static contract tests, not browser, hardware, interoperability or security certification tests.
