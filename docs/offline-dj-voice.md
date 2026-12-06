# Venice Tag offline DJ voice pipeline

## Playback behavior

DJ speech is a queued, one-way program-audio source, separate from two-way Venice Voice calls. It plays **between songs only**. The queue is selected with Liquidsoap \`fallback(track_sensitive=true, ...)\`, so an announcement cannot cut off or duck the current song. When the queue is empty, the ordinary music source is selected. Wrap the existing music source once, before its outputs, so the same composed program continues to feed Icecast and ALSA.

## Liquidsoap integration

The repository did not contain the playout script referenced by the root README when this integration was added. Do not replace or reconstruct that missing script. In the existing playout script:

1. Include the module near the top:
   \`%include "etc/liquidsoap/dj_voice.liq"\`
2. After the existing music source is fully configured, wrap it once:
   \`radio = venice_dj_voice_program(radio)\`
3. Keep the existing Icecast and ALSA outputs pointed at this same \`radio\` variable.

The module enables Liquidsoap's Unix-domain command socket at \`/run/venice-radio/liquidsoap.sock\` with mode 0660. It uses a filesystem-permission-controlled socket rather than unauthenticated TCP telnet. The Liquidsoap service user must be a member of group \`venice-radio\` and the runtime directory must be group-writable. Do not expose a command interface on the LAN.

The module sends bounded track metadata as a Unix datagram to \`/run/venice-radio/dj-request.sock\`. The worker generates a short link and pushes a completed WAV into the Liquidsoap request queue. If synthesis is late, the current song ends normally and the music playlist continues; that announcement may be skipped until the next eligible track. The worker limits the pending queue to one by default.

## Offline generation

- Piper performs local speech synthesis from a locally provisioned ONNX voice model. No voice model is downloaded by this service.
- Optional Ollama-compatible copy generation is allowed only at an explicit 127.0.0.1 or ::1 HTTP endpoint. Redirects are rejected. Leave the model unset to use a deterministic metadata-only sentence.
- If the local text model fails, metadata-only copy is used. If Piper, its model, or Liquidsoap is unavailable, the announcement is dropped and ordinary music continues.
- Audio is written to a temporary WAV and atomically renamed only after validation.
- WAV constraints: 16-bit PCM, mono/stereo, 16–48 kHz, 0.3–20 seconds by default.
- Track metadata is bounded; no event can supply an arbitrary output path.
- Generated files older than the configured retention period are pruned.
- No cloud text, voice, or media path is required.

## Host installation

Install Liquidsoap, socat, Python 3, and Piper. Provision a Piper ONNX model locally. Optionally install and preload a local Ollama model, bound to loopback.

Create a dedicated service account/group and runtime/storage directories. Add the Liquidsoap service account to \`venice-radio\` so it can create the command socket in the group-writable runtime directory and read completed clips. Set the Liquidsoap service's supplementary group to \`venice-radio\`.

Copy \`services/dj_voice/dj-voice.env.example\` to \`/etc/venice-radio/dj-voice.env\`, adjust model and checkout paths, and install \`deploy/systemd/venice-dj-voice.service\`. Start the DJ worker before Liquidsoap. Example:

- \`sudo useradd --system --home /nonexistent --shell /usr/sbin/nologin venice-radio\`
- \`sudo groupadd -f venice-radio\`
- \`sudo usermod -aG audio venice-radio\`
- \`sudo usermod -aG venice-radio liquidsoap\`
- \`sudo install -d -o venice-radio -g venice-radio -m 0750 /srv/venice-tag/dj-voice/ready\`
- \`sudo install -d -o root -g venice-radio -m 0750 /etc/venice-radio\`
- Install the env file and systemd unit, then run \`sudo systemctl daemon-reload\`
- \`sudo systemctl enable --now venice-dj-voice.service\`

The runtime directory is created by systemd with mode 0770; verify that the Liquidsoap service starts with group \`venice-radio\`. Restart Liquidsoap after changing group membership.

## Validation gates

Before enabling the integration on live output:

1. Confirm the installed Liquidsoap version and run \`liquidsoap --check\` (or the version-supported parse/typecheck command) on the complete playout script with this include.
2. Confirm the Unix command socket is owned by the expected user/group and mode 0660.
3. Test a short WAV push and verify the queue plays only after the current music track ends.
4. Verify Icecast and ALSA still consume the same final program source.
5. Test no-worker, no-Piper, malformed-WAV, full-queue, and disk-pressure cases; all must leave the ordinary music path available.

Repository CI covers Python worker tests only. It does not prove the installed Liquidsoap version, host permissions, codecs, audio device, Icecast mount, or uninterrupted live playout. Do not restart or deploy the live radio service as part of this repository change.
