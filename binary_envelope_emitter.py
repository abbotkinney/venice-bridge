import os
import time
import hmac
import socket
import struct
import hashlib
import threading
import serial

from radio_security import load_shared_secret

PLAYOUT_SOCK = "/run/venice-radio/playout.sock"
RUST_IPC_SOCK = "/run/venice-radio/rust_bus.sock"
SERIAL_PORT = "/dev/ttyACM0"
BAUD_RATE = 115200

STATION_ID = 0x0902
BEACON_INTERVAL_SEC = 5.0

state_lock = threading.Lock()
current_frame = bytearray(64)
catalog_rev = 0


def compute_content_hash(filepath: str) -> bytes:
    h = hashlib.blake2b(digest_size=8)
    try:
        with open(filepath, "rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return h.digest()
    except OSError:
        return b"\x00" * 8


def pack_binary_envelope(content_hash: bytes, artist: str, title: str, rev: int, shared_secret: bytes) -> bytes:
    if len(shared_secret) != 32:
        raise ValueError("radio HMAC key must be exactly 32 bytes")
    if len(content_hash) != 8:
        raise ValueError("content hash must be exactly 8 bytes")

    now = int(time.time())
    expires = now + 300
    flags = 0x03

    raw_label = f"{artist} - {title}".strip(" -") or "Venice Tag Radio"
    label_bytes = raw_label.encode("utf-8")[:24].ljust(24, b"\x00")

    body = struct.pack(
        "!2sBBHH8sII24s",
        b"VT",
        0x11,
        flags,
        STATION_ID,
        rev & 0xFFFF,
        content_hash,
        now,
        expires,
        label_bytes,
    )

    mac = hmac.new(shared_secret, body, hashlib.sha256).digest()[:16]
    return body + mac


def forward_to_rust_ipc(frame: bytes):
    if not os.path.exists(RUST_IPC_SOCK):
        return
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(frame, RUST_IPC_SOCK)
    except OSError:
        pass


def playout_listener(shared_secret: bytes):
    global current_frame, catalog_rev
    os.makedirs(os.path.dirname(PLAYOUT_SOCK), exist_ok=True)
    if os.path.exists(PLAYOUT_SOCK):
        os.unlink(PLAYOUT_SOCK)

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(PLAYOUT_SOCK)
    srv.listen(4)

    while True:
        conn, _ = srv.accept()
        with conn:
            line = conn.recv(1024).decode("utf-8", errors="ignore").strip()
            if not line:
                continue
            parts = line.split("|", 2)
            filepath = parts[0] if len(parts) > 0 else ""
            artist = parts[1] if len(parts) > 1 else ""
            title = parts[2] if len(parts) > 2 else os.path.basename(filepath)

            digest = compute_content_hash(filepath)
            with state_lock:
                catalog_rev += 1
                frame = pack_binary_envelope(digest, artist, title, catalog_rev, shared_secret)
                current_frame[:] = frame

            forward_to_rust_ipc(frame)


def radio_beacon_loop():
    ser = None
    while True:
        with state_lock:
            frame = bytes(current_frame)

        if frame[:2] == b"VT":
            try:
                if ser is None or not ser.is_open:
                    ser = serial.Serial(SERIAL_PORT, BAUD_RATE, timeout=0.5)
                ser.write(frame)
                ser.flush()
            except serial.SerialException:
                ser = None

        time.sleep(BEACON_INTERVAL_SEC)


if __name__ == "__main__":
    shared_secret = load_shared_secret()
    t_sock = threading.Thread(target=playout_listener, args=(shared_secret,), daemon=True)
    t_sock.start()
    radio_beacon_loop()
