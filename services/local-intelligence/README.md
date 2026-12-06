# Venice Local Intelligence Layer (V-LIL) — executable foundation

An isolated optional service; it does not modify Rust transport, clock, Prudence,
Glue Contract, Bridge identity, radio, or Venice Voice.

## Implemented

- Local Ollama inference via loopback-only HTTP adapter.
- SQLite agent registry; one-time generated bearer credentials; revocation.
- OBSERVE and RECOMMEND authority only; EXECUTE is rejected.
- Scope-checked inference, knowledge writes and retrieval.
- Prompt/document/event size limits and persisted inference tasks.
- Authenticated event ingestion with idempotent event IDs.
- Audit metadata only; no prompts, tokens, or private content in audit rows.
- No cloud provider, remote model endpoint, shell tool, filesystem tool, or model-issued action.

The listener binds to 127.0.0.1 and refuses non-loopback binding. Put a separately
configured authenticated TLS gateway in front for authorized LAN access.

## Run

Python 3.10+; no third-party Python packages required.

1. Install Ollama and download a model while online, e.g. qwen2.5:3b.
2. Start Ollama. With the model already present, inference is local and can run
   without internet connectivity.
3. Set a unique bootstrap token of at least 24 characters:
   export VENICE_AI_BOOTSTRAP_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
4. Start: python3 services/local-intelligence/service.py
5. Enroll an agent using the bootstrap token:
   curl -sS -X POST http://127.0.0.1:8765/api/v1/ai/agents -H "Authorization: Bearer $VENICE_AI_BOOTSTRAP_TOKEN" -H "Content-Type: application/json" -d '{"name":"local-console","authority":"recommend","scopes":["inference:run","knowledge:read","knowledge:write","events:write","manuals"]}'
6. The generated agent token is returned once. Store it in device secure storage.

## API

- GET /health
- GET /api/v1/ai/models
- POST /api/v1/ai/agents (bootstrap-token-only)
- POST /api/v1/ai/tasks
- POST /api/v1/ai/events
- POST /api/v1/ai/knowledge
- POST /api/v1/ai/knowledge/search

Agent endpoints require Authorization: Bearer token. Agent tokens are stored as
SHA-256 digests. Revocation is exposed on the trusted local Store API, not as a
self-service HTTP route.

## Tests

python3 -m unittest discover -s services/local-intelligence -v

Tests use a fake backend and verify policy/persistence without network access.
They do not claim actual Ollama hardware, WebRTC, multi-node, LoRa, or radio tests.

## Next integration gates

1. Bind enrollment and revocation to existing Bridge identity/governance.
2. Add signed canonical events using existing Bridge identity/wire conventions.
3. Add bounded background scheduling and resource-aware deferral.
4. Add llama.cpp adapter and model manager.
5. Add consent-gated Whisper/TTS and Venice Voice adapters.
6. Add read-only Spectrum Manager telemetry.
7. Add deterministic authenticated multi-node sync.

The service is optional: Bridge communications must work if it is stopped.
