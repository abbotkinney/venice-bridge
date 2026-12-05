import hmac
import time
import socket
import struct
import hashlib
import serial

SERIAL_PORT = "/dev/ttyACM1"
BAUD_RATE = 115200
RUST_IPC_SOCK = "/run/venice-radio/rust_bus.sock"
SHARED_SECRET = b"venice-tag-binary-secret-key"

seen_revs = {}


def verify_and_decode(frame: bytes):
    if len(frame) != 64 or frame[:2] != b"VT" or frame[2] != 0x11:
        return None

    expected_mac = hmac.new(SHARED_SECRET, frame[:48], hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(expected_mac, frame[48:64]):
        return None

    magic, ver_type, flags, station_id, rev, content_hash, issued_at, expires_at, raw_label = struct.unpack(
        "!2sBBHH8sII24s", frame[:48]
    )

    if int(time.time()) > expires_at:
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
        meta = verify_and_decode(frame)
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
