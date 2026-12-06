# Venice radio secrets

## Liquidsoap source password

The Liquidsoap playout reads `VENICE_ICECAST_SOURCE_PASSWORD` from its process
environment. Do not put the real value in this repository, a command-line
argument, or a checked-in `.env` file.

On the radio host, create the protected environment file:

```sh
sudo install -d -o root -g venice-radio -m 0750 /etc/venice-radio
sudo install -o root -g venice-radio -m 0640 /dev/null /etc/venice-radio/icecast.env
sudoedit /etc/venice-radio/icecast.env
```

Add exactly one line, using the same source password configured in the
Icecast server's protected configuration:

```ini
VENICE_ICECAST_SOURCE_PASSWORD=replace-with-a-long-random-value
```

The placeholder above is documentation only. Generate a unique random value
on the host; never commit the resulting file.

Install the Liquidsoap systemd drop-in:

```sh
sudo install -d -m 0755 /etc/systemd/system/liquidsoap.service.d
sudo tee /etc/systemd/system/liquidsoap.service.d/override.conf >/dev/null <<'EOF'
[Service]
EnvironmentFile=/etc/venice-radio/icecast.env
EOF
sudo systemctl daemon-reload
```

Before restarting Liquidsoap, ensure the Icecast daemon's own
`<source-password>` is set to the same value in its root-owned configuration.
Icecast does not read Liquidsoap's environment, so these are two separate
service configurations that must agree. Protect the Icecast configuration
(`root:icecast`, mode `0640`, adjusted for the host's service group).

Validate the Liquidsoap script with the installed Liquidsoap version, then
restart during a maintenance window:

```sh
sudo systemctl restart liquidsoap
sudo systemctl --no-pager --full status liquidsoap
```

Do not print the environment file or use `systemctl show -p Environment` in
shared logs; those can disclose the credential.

## Scope

This moves the Liquidsoap source credential out of the committed playout
script. The Icecast server still needs its matching source password in its
own protected configuration. The example `icecast.xml` in the repository is
a sample configuration, not a secret store.
