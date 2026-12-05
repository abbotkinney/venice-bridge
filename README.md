# lora_link

The part of the app that talks to a Meshtastic LoRa node. Pure Rust, no dependencies, no I/O:
the phone's Bluetooth layer only carries out what this library tells it to.

| Module | What it does |
|---|---|
| `wire` | Hand-written protobuf codec for ToRadio, FromRadio, MeshPacket and Data, plus serial/TCP framing for the gateway |
| `beacon` | The 10-byte SOS beacon and 4-byte ACK that cross LoRa |
| `node_link` | Meshtastic Bluetooth session: MTU, want_config handshake, read/notify loop, send, reboot detection |
| `meshcore` | MeshCore companion-protocol session: frame builders and parsers, handshake, optional private channel, send, poll-until-empty receive |
| `gate` | Decides what may go to LoRa and when: priority classes with an airtime budget |

## Which radio

`beacon` and `gate` are radio-independent. Pick the session driver for the node the user carries:

| | Meshtastic (`node_link`) | MeshCore (`meshcore`) |
|---|---|---|
| Frame | protobuf inside GATT reads and writes | `[type][data]`, one frame per write or notification, little-endian |
| Receive | read FromRadio until empty, on FromNum notify | node pushes 0x83 "messages waiting", we poll 0x0A until "no more" |
| Our traffic | private port (256-511) | channel datagram (command 0x3E), data type 0xFF00-0xFFFE while testing |
| Max payload | about 200 (we cap there) | 165 (166 and 167 fail permanently) |
| BLE service | see Meshtastic's client API page | 6E400001-B5A3-F393-E0A9-E50E24DCCA9E (write 6E400002, notify 6E400003) |

MeshCore notes: set up our own channel (`channel_secret`) so we are not on the public channel, but a key
shipped inside the app is not private, only a filter. Use `gate::MESHCORE_OVERHEAD` and its default
62.5 kHz bandwidth: `Gate::default_eu868(sf, now).with_link(MESHCORE_OVERHEAD, 62_500)`.

## Wiring it into the app

1. Platform layer (Kotlin / Swift) connects to the node's Bluetooth service, discovers it, then calls `connected()`.
2. Loop: `pop_action()`, run it, report the result. Run one action at a time. (Meshtastic shown; for MeshCore the
   actions are only `RequestMtu` and `Write`, and every notification goes to `frame(bytes)`.)
   - `RequestMtu(n)` then call `mtu_set()` (even if the node refused)
   - `WriteToRadio(bytes)` write to the ToRadio characteristic
   - `ReadFromRadio` read the FromRadio characteristic once, then call `from_radio(bytes)` (empty bytes = drained)
   - FromNum notification: call `from_num(value)`
3. `pop_rx()` gives packets received on our private port. Decode their payload with `beacon::decode`.
4. To send: build a beacon (`Beacon::encode`), ask the `Gate` (`class_for`, then `try_send`), then `NodeLink::send`.
5. The mesh core should treat the node as one more peer, but only forward what the gate allows. Strip the Bluetooth
   header first: send the 10-byte beacon, not the 9- or 13-byte frame.

For the tower gateway (a small computer next to a node), use `wire::frame_stream` and `wire::Deframer` over serial or TCP port 4403.

## Ham Mode (`ham`)

Plaintext frames `[ver][callsign_len][callsign][kind][payload]`, no key anywhere in the API, an `IdTimer` that says when an ID frame is due (default 10 min, unverified), and `bridge_allowed` which refuses to move frames between ham and the encrypted network. Use it on a Meshtastic node set to ham mode (long name = callsign, empty channel key) on a ham-legal frequency and power. On MeshCore, channel traffic is always keyed, so ham mode there is a gray area: do not use it until you have confirmed locally.

It cannot prove a licence, check band plans or power, or settle whether LoRa modulation is legal where you are.

## Ordinary ham radios (`kiss`)

For a handheld or rig behind a Bluetooth packet modem (TNC), or a handheld with one built in. `kiss::message_frame(from, to, text, id, path)` returns a complete KISS frame to write to the device (split with `kiss::chunks`); feed notifications to `KissDeframer`, then `decode_ui` and `parse_aprs`. Covers KISS framing, AX.25 UI frames and APRS messages and acks (text up to 67 characters). The device's Bluetooth UUIDs are not in the crate: take them from the device's documentation.

## Regions (`gate`)

`Gate::default_eu868` keeps to the EU 1% duty cycle. `Gate::default_us915(sf, bw_hz, now_ms)` is the US preset: no legal duty cycle, so it uses a 10% airtime policy we chose (`US_POLICY_DUTY`) with the same priority shares (`DEFAULT_SHARES`: chat 50%, SOS 30%, ACK 10%, status 10%; SOS may also borrow what the others leave unused). Use `US_DTS_500` (SF11, 500 kHz): a 10-byte SOS takes about 206 ms and a 24-byte chat about 247 ms. `US_LONG_FAST` (SF11, 250 kHz, the Meshtastic default as I recall it) takes about 412 ms for the SOS and 494 ms for chat, over the 400 ms frequency-hopping dwell limit of 47 CFR 15.247, so below 500 kHz the gate refuses packets over 400 ms. If the node sends on one fixed frequency at 250 kHz, it is not meeting that rule; the fix is a 500 kHz preset, not this code.

## Run the tests

`cargo test`. On a phone, push to GitHub and read the Actions tab (`.github/workflows/ci.yml`).

## Not verified

- Meshtastic layouts come from a third-party write-up of mesh.proto, checked only against its one worked example. Check against your firmware's mesh.proto.
- MeshCore layouts come from its companion-protocol page and have no test vector from a real node. Check against your firmware version.
- MeshCore's group-data packet type is marked unverified in its own spec.
- Never run against a real node. Expect surprises in pairing, reconnection and queue handling (the node's QueueStatus is not yet respected).
- The BLE service and characteristic UUIDs are not in this crate (MeshCore's are in the table above). Take Meshtastic's from its client API page.
- `MESH_OVERHEAD` (20 bytes) and the airtime shares are estimates.
- GPL-3.0-or-later is chosen because Meshtastic's protobuf definitions are GPL-3.0. Check this before relying on it.
- Ham rules (callsign ID interval, encryption ban, spread-spectrum reading, third-party traffic, Italian equivalents) were not verified from primary sources. LR1121 band and power figures are also unverified.
- US preset: the 10% share is a guess. The 15.247 figures (400 ms dwell, 500 kHz digital-modulation bandwidth, 1 W vs 0.25 W) come from memory and a pasted summary, not the primary text. Whether a real LoRa 500 kHz signal has a 6 dB bandwidth of at least 500 kHz needs the radio's grant or a measurement. Verify the modem settings on a real node.
- `kiss`: formats come from memory of the KISS, AX.25 and APRS specs and are checked only by this crate's own tests, never against a real TNC or radio. APRS position reports are not built yet (only recognised as "other"). Which handhelds have a built-in Bluetooth modem was not verified.
