# Railway Rust backend test service

This service is a low-risk deployment smoke-test target for the Venice Bridge workspace. It exposes only process health and basic process-local telemetry.

## Endpoints

- GET /health — readiness/health response.
- GET /api/telemetry — process-local request counter.
- GET /metrics — minimal Prometheus text exposition.

## Deploy

Create a Railway project, connect the repository, and set the service root to the repository root. Railway detects the root railway.toml and builds with deploy/railway/Dockerfile. No database, secret, or public UDP listener is required.

The service listens on Railway's PORT environment variable and binds to 0.0.0.0.

## Scope and limitations

- This is not the existing Unix-datagram radio/beacon process in main.rs.
- It does not host the Mesh event pump or a persistent UDP transport.
- It does not provide a public WireGuard endpoint.
- Telemetry is in-memory and resets on restart.
- The minimal std::net HTTP loop is suitable for smoke testing, not yet a hardened production HTTP server. Add request timeouts, concurrency, structured logging, and authentication/rate limits before exposing administrative operations.

The Rust Mesh and deterministic in-memory adapter are exercised by unit tests in the library. A future persistent mesh service needs an explicit runtime, transport binding, peer enrollment, bounded queues, and shutdown behavior.
