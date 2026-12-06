import hashlib
import hmac
import os
import socket
import struct
import time

SERIAL_PORT = "/dev/ttyACM1"
BAUD_RATE = 115200
RUST_IPC_SOCK = "/run/venice-radio/rust_bus.sock"
HMAC_KEY_ENV = "VENICE_RADIO_HMAC_KEY_HEX"
HMAC_KEY_BYTES = 32

seen_revs = {}


def load_shared_secret(environ=None) -> bytes:
    """Load a 256-bit HMAC key from the process environment; never use a default."""
    env = os.environ if environ is None else environ
    value = env.get(HMAC_KEY_ENV)
    if value is None:
        raise RuntimeError(f"Required environment variable {HMAC_KEY_ENV} is not set")
    value = value.strip()
    if len(value) != HMAC_KEY_BYTES * 2:
        raise RuntimeError(f"{HMAC_KEY_ENV} must contain exactly 64 hexadecimal characters")
    try:
        secret = bytes.fromhex(value)
    except ValueError as exc:
        raise RuntimeError(f"{HMAC_KEY_ENV} must be hexadecimal") from exc
    if len(secret) != HMAC_KEY_BYTES:
        raise RuntimeError(f"{HMAC_KEY_ENV} must decode to exactly 32 bytes")
    return secret


def verify_and_decode(frame: bytes, shared_secret: bytes):
    if len(shared_secret) != HMAC_KEY_BYTES:
        raise ValueError("shared_secret must be exactly 32 bytes")
    if len(frame) != 64 or frame[:2] != b"VT" or frame[2] != 0x11:
        return None

    expected_mac = hmac.new(shared_secret, frame[:48], hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(expected_mac, frame[48:64]):
        return None

    magic, ver_type, flags, station_id, rev, content_hash, issued_at, expires_at, raw_label = struct.unpack(
        "!2sBBHH8sII24s", frame[:48]
    )

    now = int(time.time())
    if issued_at > now or now > expires_at:
        return None

    label = raw_label.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    return {
        "station_id": station_id,
        "rev": rev,
        "flags": flags,
        "hash_hex": content_hash.hex(),
        "label": label,
    }


def main():
    # Import serial only in the executable path so the decoder can be unit-tested
    # without requiring hardware or pyserial.
    import serial

    shared_secret = load_shared_secret()
    ser = serial.Serial(SERIAL_PORT, BAUD_RATE, timeout=0.2)
    ipc = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)

    while True:
        b1 = ser.read(1)
        if b1 != b"V":
            continue
        b2 = ser.read(1)
        if b2 != b"T":
            continue

        rest = ser.read(62)
        if len(rest) != 62:
            continue

        frame = b"VT" + rest
        meta = verify_and_decode(frame, shared_secret)
        if not meta:
            continue

        if seen_revs.get(meta["station_id"]) == meta["rev"]:
            continue
        seen_revs[meta["station_id"]] = meta["rev"]

        print(
            f"[915-RX] Station 0x{meta['station_id']:04X} | Rev {meta['rev']} | "
            f"Hash {meta['hash_hex']} | {meta['label']}"
        )

        try:
            ipc.sendto(frame, RUST_IPC_SOCK)
        except OSError:
            pass


if __name__ == "__main__":
    main()
