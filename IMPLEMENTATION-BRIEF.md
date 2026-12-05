# IMPLEMENTATION BRIEF — Venice Bridge Spectrum Manager SM-1 + SM-2

## Assignment

Implement the supplied `venice-spectrum-manager-sm1-sm2` package in the existing private
`venice-bridge` repository. Treat the package as the implementation baseline, not permission
to redesign the rest of the repository.

**Preserve the existing repository architecture and all existing apps/services.** In particular,
do not rename, move, delete, or rewrite:
- `apps/ftw-ring-android/`
- `apps/venice-bridge-android/`
- `apps/ftw-viewer/` (integrate the supplied component into its existing conventions)
- existing Bridge networking, VPN, deployment, or CI workflows

Do not deploy to the live Oracle VPS, change DNS, open firewall ports, or modify production
services without explicit owner approval.

## Milestone scope

### SM-1: Service foundation
1. Add the Rust/Axum Spectrum Manager service from this package under
   `services/spectrum-manager/`.
2. Implement public `GET /health` and `GET /ready`.
3. Implement bearer-token authentication for all `/api/v1/*` endpoints.
4. Add structured logging, graceful shutdown, Dockerfile, and Compose service.
5. Keep port 8080 internal to the Compose network. The service must not be exposed directly
   to the public internet.
6. Add tests and ensure formatting, tests, and Clippy pass.

### SM-2: Radio inventory and capabilities
1. Add radio registration/update, read/list, and heartbeat endpoints.
2. Validate required identifiers and telemetry ranges.
3. Store the following metadata: node ID, radio display name, manufacturer/model, firmware,
   FCC ID/serial when supplied, bands, channel widths, role, capabilities, reported
   authorization state, last seen, and latest heartbeat.
4. Do not store secrets, private keys, passwords, or enrollment credentials in radio records.
5. Mark the initial registry as in-memory and non-durable. Do not claim persistent inventory.
6. Keep AFC and GVP fields informational only. No frequency/power calculations, geolocation
   authorization decisions, AFC provider impersonation, or FCC approval claims.

## API contract

- `GET /health` — public liveness.
- `GET /ready` — public readiness.
- `GET /api/v1/radios` — authenticated inventory list.
- `GET /api/v1/radios/{radio_id}` — authenticated radio detail.
- `PUT /api/v1/radios/{radio_id}` — authenticated create/update.
- `POST /api/v1/radios/{radio_id}/heartbeat` — authenticated telemetry update.

Use the schemas supplied in `schemas/` as the contract. If the existing repo uses a different
API prefix, adapt only after documenting the mapping and keeping these semantics.

## Viewer integration

Integrate `apps/ftw-viewer/SpectrumDashboard.tsx` into the existing FTW Viewer stack.
Follow its existing framework, styling, routing, and API-client conventions. Do not replace
the entire viewer. Do not embed the Spectrum API token in browser-delivered JavaScript.
If the viewer is public, implement a same-origin backend/serverless proxy or authenticated
owner session before showing protected inventory. A Vite/React public environment variable
is not a secret.

## Security and operational constraints

- API token must be a unique secret, at least 32 characters, stored only in server-side
  environment/secrets, never committed.
- Do not add a public CORS wildcard.
- TLS must terminate at the existing trusted reverse proxy or private VPN boundary.
- Do not expose container port 8080 publicly.
- Add request size limits and rate limiting before public production exposure.
- Use HTTPS/WSS only for remote management.
- Keep local node-to-node Venice networking functional when the VPS is offline.
- Treat radio telemetry as untrusted input.
- Do not interpret scan/noise/channel-utilization data as proof of harmful interference.
- Do not populate authorized channels except from the certified radio's AFC process or an
  approved provider's authenticated result.
- `supports_gvp=true` is a reported device capability, not evidence of FCC designation,
  system approval, or operating authority.

## Repository integration steps

1. Inspect the current repository before editing. Report the actual top-level tree and identify
   existing Rust, Docker, CI, viewer, and reverse-proxy conventions.
2. Compare the supplied package to existing conventions. Avoid duplicate Compose files or
   conflicting ports; merge carefully where needed.
3. Copy the Rust service into `services/spectrum-manager/`, schemas into `protocol/` (or retain
   `schemas/` if that is the repo convention), deployment files into the existing deployment
   layout, and the viewer component into the current viewer source tree.
4. Add a short architecture note describing the service boundary and the fact that local
   networking is independent of VPS availability.
5. Update CI only for this service; do not replace existing working workflows.
6. Run `cargo fmt --check`, `cargo test`, `cargo clippy --all-targets --all-features -- -D warnings`,
   Docker build, and API smoke tests. Fix failures rather than merely reporting them.
7. If the viewer cannot safely call the protected API without exposing the token, stop and
   document the missing authenticated proxy/session. Do not leak the token to the browser.
8. Produce a change report listing exact files added/changed, tests actually run and their
   results, unresolved issues, and confirmation that no production deployment was performed.

## Acceptance criteria

- Service builds in CI.
- `/health` and `/ready` return HTTP 200 without credentials.
- Protected endpoints return HTTP 401 without a valid bearer token.
- A valid registration can be created, listed, and fetched.
- Heartbeat updates last-seen and telemetry.
- Invalid utilization/loss percentages outside 0–100 are rejected.
- Unknown radio ID returns 404.
- Secrets are absent from committed files and browser bundles.
- Existing Android apps, local networking, VPN, and current deployments remain unchanged.
- No claim is made that Venice Bridge grants AFC permissions or is an approved GVP operator.

## Explicitly out of scope

- AFC provider integration or submission of AFC requests.
- FCC GVP system/operator approval or geofence enforcement.
- RF tuning, transmit-power changes, channel selection, or radio firmware changes.
- Database persistence/migrations (future SM-3).
- Automatic public deployment or infrastructure changes.
- Changes to FTW Ring camera/security functions.

## Final response required from the coding agent

Return:
1. Summary of implementation.
2. Exact changed-file list.
3. Build/test commands and actual pass/fail output.
4. API examples and local run instructions.
5. Any security or integration blockers.
6. Clear statement: `Production deployment: NOT performed`.
