# Venice Tag Radio — Ultralight Binary Playout & 915 MHz Metadata Stack

## Included Files
- `etc/icecast2/icecast.xml`: Low-latency local Icecast2 configuration (`venice.local:8000`)
- `etc/liquidsoap/venice_playout.liq`: Single-clock Liquidsoap playout script (Icecast + ALSA FM + Unix socket)
- `etc/venice-radio/fm_profile.json`: Part 15 FM profile (`91.9 MHz`, 200 kHz mask, RDS config)
- `services/fm-output/fm_safety_gate.py`: Fail-closed Part 15 authorization and ALSA mute gate
- `services/radio-gateway/binary_envelope_emitter.py`: 64-byte BLAKE2b + HMAC binary frame emitter
- `services/radio-gateway/915_rx_decoder.py`: Sweeping 915 MHz receiver serial decoder & deduplicator
- `services/rust-bus/Cargo.toml`: Ultralight Rust daemon dependencies
- `services/rust-bus/src/main.rs`: Zero-copy `NowPlayingBeacon` verifier & `/np.bin` atomic writer
- `firmware/cc1101_beacon_tx/cc1101_beacon_tx.ino`: ESP32-S3 + CC1101 50-channel hopping TX sketch
- `firmware/cc1101_sweep_rx/cc1101_sweep_rx.ino`: ESP32-S3 + CC1101 non-synchronous sweeping RX sketch
- `usr/share/icecast2/web/index.html`: Zero-JSON ultralight HTML5 audio + `DataView` binary player

## Quick Start
1. Extract this archive into your project root.
2. Build the Rust bus daemon: `cd services/rust-bus && cargo build --release`
3. Install system dependencies: `sudo apt install -y icecast2 liquidsoap socat python3-serial alsa-utils`
4. To arm the 91.9 MHz Part 15 output after bench verification: `sudo touch /etc/venice-radio/OPERATOR_AUTHORIZED`


## Offline DJ voice

Venice Tag Radio has an offline DJ voice integration module designed for **between-song announcements**. It queues locally synthesized Piper WAV clips in Liquidsoap; ordinary music is never ducked or preempted. Optional copy generation is restricted to a local loopback Ollama endpoint. The same final Liquidsoap program remains connected to Icecast and ALSA.

- Liquidsoap module: \`etc/liquidsoap/dj_voice.liq\`
- Worker: \`services/dj_voice/dj_voice_worker.py\`
- Deployment: \`deploy/systemd/venice-dj-voice.service\`
- Setup and safety gates: \`docs/offline-dj-voice.md\`

The main playout script referenced above is not currently present in this branch. Follow the integration steps in the DJ voice documentation; no live service is changed or restarted by this repository commit.
