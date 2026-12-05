# Venice Bridge runtime secret provisioning

The radio-bus binary no longer contains a default beacon HMAC key. It exits at startup if `VENICE_BEACON_HMAC_KEY_HEX` is missing or decodes to fewer than 32 bytes.

## Generate a key

Generate 32 random bytes and encode them as hexadecimal:

```sh
openssl rand -hex 32
```

Treat the output as a credential. Do not paste it into source files, issue reports, chat logs, or shell commands that may be retained in history.

## Runtime injection

For a systemd deployment, use a root-owned environment file outside the repository, for example:

```ini
VENICE_BEACON_HMAC_KEY_HEX=<64-hex-character-secret>
```

Set restrictive ownership and permissions:

```sh
sudo chown root:root /etc/venice-radio/venice-radio.env
sudo chmod 600 /etc/venice-radio/venice-radio.env
```

Reference it from the service unit:

```ini
[Service]
EnvironmentFile=/etc/venice-radio/venice-radio.env
```

Do not commit the environment file. Ensure the service account cannot read unrelated secrets and restrict access to process inspection and crash dumps.

## Rotation and compatibility

The sender and receiver must use the same key during a coordinated rotation. Deploy a versioned key identifier or an explicit dual-key overlap protocol before rotating a live fleet; the current 64-byte beacon format has no key identifier. Do not rotate a production key until all authorized senders and receivers have a coordinated migration plan.

## Important boundary

Environment variables reduce accidental source-code disclosure, but they are not a dedicated secret manager. For production, prefer a host secret manager or orchestrator secret facility with scoped access, auditability, and a documented rotation process.
