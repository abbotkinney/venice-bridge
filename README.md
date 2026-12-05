# Oracle VPS deployment notes

1. Confirm the VPS OS, Docker/Compose availability, and existing reverse proxy before deployment.
2. Copy this service directory to the VPS or build it in CI.
3. Create `.env` from `.env.example`; generate a unique API token (at least 32 random characters).
4. Run `docker compose up -d --build`.
5. Put the service behind the existing HTTPS reverse proxy. Proxy to the Compose service on port 8080.
6. Do not publish port 8080 to the public internet. `expose` makes it available to other Compose services only.
7. Verify `GET /health` through the HTTPS hostname.
8. Verify protected access with a test radio before connecting any real radio.
9. Back up the deployment configuration and `.env` securely. Never put secrets in Git.

Example token generation on Linux:
`openssl rand -hex 32`

Rollback:
- Stop the service: `docker compose down`
- Restore the previous image/configuration from your deployment backup.
- Do not delete existing Bridge or FTW Ring services.
- This first version has in-memory inventory; a container restart clears registered radio records.
