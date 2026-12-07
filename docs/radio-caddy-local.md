# Venice Tag Radio — local Caddy frontend

This is a no-domain, LAN-first web player and reverse proxy for the existing Icecast mount.

## What it provides

- Mobile-friendly static player at `http://<server-lan-ip>:8088/`.
- Proxies only `/live.mp3` to the local Icecast listener on `127.0.0.1:8000`.
- `/healthz` reports whether the Caddy frontend is responding. It does **not** verify that Icecast or the stream is healthy.
- Does not proxy Icecast's admin interface or expose its status endpoint.
- No domain, external tunnel, certificate, cloud media relay, or public hosting is required.

The Caddy container uses Linux host networking intentionally. This lets it reach an Icecast service bound to loopback while the Icecast port remains unavailable to other LAN devices. This deployment file is intended for a Linux host (such as Ubuntu); Docker Desktop host networking behaves differently.

## Prerequisites

- Linux host with Docker Engine and the Docker Compose plugin.
- Icecast2 installed and listening on port 8000.
- The active Icecast configuration must be the repository's `icecast.xml`, or must carry across its loopback bind setting.

Before deploying, replace the example source, relay, and admin passwords in `icecast.xml` with unique strong values. The Liquidsoap `VENICE_ICECAST_SOURCE_PASSWORD` must match Icecast's source password. Do not deploy the sample credentials.

## Configure Icecast

Back up the active Icecast configuration, then install/use the repository's `icecast.xml`. Its listener is deliberately set to `127.0.0.1`, not `0.0.0.0`. This prevents clients on the LAN from bypassing Caddy and connecting directly to Icecast.

Restart Icecast after installing the configuration. Confirm it is listening locally on `127.0.0.1:8000` before starting Caddy.

## Start the frontend

Run from the repository root:

```sh
docker compose -f deploy/caddy/compose.yaml up -d
docker compose -f deploy/caddy/compose.yaml logs -f radio-web
```

Open the player from a device on the same LAN:

```text
http://<server-lan-ip>:8088/
```

If the host already advertises `venice.local` through mDNS/DNS, this may also work:

```text
http://venice.local:8088/
```

Caddy does not create the `venice.local` name. Name resolution must already be provided by the LAN.

## Firewall and exposure

Allow inbound TCP port 8088 to the host for LAN clients. Do not open Icecast port 8000 to the LAN or the public internet. The Icecast listener is loopback-only; Caddy is the intended client entry point.

This is plain HTTP for a trusted local network. There is no domain-based public HTTPS in this no-domain profile. Do not port-forward 8088 to the public internet. For remote listening later, add a separately reviewed VPN or temporary tunnel design rather than exposing the local service directly.

## Smoke checks

- `http://<server-lan-ip>:8088/healthz` should return `ok` if Caddy is running.
- Open the player and press play. A successful `playing` event changes the UI to `ON AIR · CONNECTED`.
- If playback fails, check Icecast and Liquidsoap logs and verify that Icecast is listening on `127.0.0.1:8000`.

Stop the frontend with:

```sh
docker compose -f deploy/caddy/compose.yaml down
```

The named Caddy data/config volumes are retained by `down`; use `down -v` only if you deliberately want to remove them.
