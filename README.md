# Venice Bridge Sandbox 0.2

Temporary test service for the Venice Tag portal and Bridge heartbeat.

## Render deployment
1. Create a GitHub repository and upload these files (including `static/index.html`).
2. In Render, create a **Web Service** connected to this repository.
3. Runtime: Python.
4. Build command: `pip install -r requirements.txt`
5. Start command: `uvicorn app:app --host 0.0.0.0 --port $PORT`
6. Choose Free.
7. Deploy.

Render should create `BRIDGE_BOOTSTRAP_KEY` from `render.yaml`; if it doesn't, create an environment variable with a long random value.

## API
- `GET /health`
- `GET /api/portal/status`
- `POST /api/bridge/register` with `X-Bootstrap-Key`
- `POST /api/bridge/heartbeat` with `Authorization: Bearer <bridge token>`
- `GET /api/bridge/me` with bearer token
- `POST /api/portal/session` JSON `{"nickname":"..."}`
- `GET /api/portal/sessions`

**Sandbox warning:** Free hosting storage can be temporary; do not use this for real identities or production data.
