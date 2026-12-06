#!/usr/bin/env python3
"""Optional Matrix outbox consumer for Venice Tag Radio."""
from __future__ import annotations
import fcntl, hashlib, json, logging, os, sys, time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

LOG = logging.getLogger("venice.matrix")
DEFAULT_JOURNAL = "/var/lib/venice-radio/events.jsonl"
DEFAULT_CURSOR = "/var/lib/venice-radio/cursors/matrix.seq"
DEFAULT_LOCK = "/run/venice-radio/matrix-consumer.lock"
MAX_COMMENTARY_CHARS = 500

def matrix_message(record: dict) -> dict | None:
    """Render only explicitly approved, non-sensitive public event types."""
    payload = record.get("payload")
    if not isinstance(payload, dict):
        return None
    kind = payload.get("type", record.get("event_type"))
    if kind == "beacon" and payload.get("verified") is True:
        station = payload.get("station_id")
        if not isinstance(station, int) or isinstance(station, bool):
            return None
        label = payload.get("label")
        if not isinstance(label, str):
            label = "Venice Tag Radio"
        label = " ".join(label.split())[:120] or "Venice Tag Radio"
        body = f"Venice Tag Radio · {label} · station {station}"
    elif kind == "commentary":
        text = payload.get("text")
        if not isinstance(text, str):
            return None
        text = " ".join(text.split())[:MAX_COMMENTARY_CHARS]
        if not text:
            return None
        body = f"Venice Tag Radio · {text}"
    else:
        # FM gate, raw telemetry, identities, calls, and device data are excluded.
        return None
    return {"msgtype": "m.text", "body": body}

def read_after(journal: Path, sequence: int, limit: int) -> list[dict]:
    records = []
    if not journal.exists():
        return records
    with journal.open("r", encoding="utf-8") as source:
        for line_number, line in enumerate(source, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"corrupt outbox journal at line {line_number}") from exc
            if not isinstance(record, dict) or not isinstance(record.get("sequence"), int):
                raise ValueError(f"invalid outbox record at line {line_number}")
            if record["sequence"] > sequence:
                records.append(record)
                if len(records) >= max(1, limit):
                    break
    return records

def load_cursor(path: Path) -> int:
    try:
        value = path.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        return 0
    cursor = int(value)
    if cursor < 0:
        raise ValueError("Matrix cursor cannot be negative")
    return cursor

def save_cursor(path: Path, sequence: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("w", encoding="ascii") as output:
        output.write(f"{sequence}\n")
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, path)
    directory_fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)

def transaction_id(event_id: str) -> str:
    # Stable retry key for this sender/device and room send endpoint.
    digest = hashlib.sha256(event_id.encode("utf-8")).hexdigest()
    return "venice_" + digest[:48]

class MatrixClient:
    def __init__(self, homeserver: str, access_token: str, room_id: str,
                 device_id: str, timeout: float = 15.0):
        self.base = homeserver.rstrip("/")
        self.token = access_token
        self.room_id = room_id
        self.timeout = timeout
        if not self.base.startswith("https://") and os.getenv("MATRIX_ALLOW_INSECURE_HTTP") != "1":
            raise ValueError("Matrix homeserver must use HTTPS; explicit insecure-HTTP opt-in is LAN-only")
        if not device_id:
            raise ValueError("MATRIX_DEVICE_ID is required")
        self.device_id = device_id

    def send(self, txn_id: str, content: dict) -> None:
        room = quote(self.room_id, safe="")
        txn = quote(txn_id, safe="")
        url = f"{self.base}/_matrix/client/v3/rooms/{room}/send/m.room.message/{txn}"
        request = Request(url, data=json.dumps(content, separators=(",", ":")).encode("utf-8"),
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
            method="PUT")
        with urlopen(request, timeout=self.timeout) as response:
            if not 200 <= response.status < 300:
                raise RuntimeError(f"Matrix returned HTTP {response.status}")
            result = json.loads(response.read().decode("utf-8"))
            if not isinstance(result, dict) or not isinstance(result.get("event_id"), str):
                raise RuntimeError("Matrix response did not include event_id")

def deliver_batch(journal: Path, cursor_path: Path, client: MatrixClient,
                  batch_size: int = 100) -> int:
    cursor = load_cursor(cursor_path)
    records = read_after(journal, cursor, batch_size)
    advanced = 0
    for record in records:
        sequence = record["sequence"]
        if sequence <= cursor:
            continue
        message = matrix_message(record)
        if message is not None:
            event_id = record.get("event_id")
            if not isinstance(event_id, str) or not event_id:
                raise ValueError(f"outbox record {sequence} has no event_id")
            client.send(transaction_id(event_id), message)
        # Filtered records are intentionally checkpointed; sends checkpoint only
        # after the homeserver confirms success.
        save_cursor(cursor_path, sequence)
        cursor = sequence
        advanced += 1
    return advanced

def config():
    client = MatrixClient(os.environ["MATRIX_HOMESERVER"],
        os.environ["MATRIX_ACCESS_TOKEN"], os.environ["MATRIX_ROOM_ID"],
        os.environ["MATRIX_DEVICE_ID"])
    return (Path(os.getenv("VENICE_EVENT_JOURNAL", DEFAULT_JOURNAL)),
        Path(os.getenv("VENICE_MATRIX_CURSOR", DEFAULT_CURSOR)),
        Path(os.getenv("VENICE_MATRIX_LOCK", DEFAULT_LOCK)), client)

def run() -> int:
    logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    journal, cursor_path, lock_path, client = config()
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("w") as lock_file:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            LOG.error("another Matrix consumer instance holds the lock")
            return 2
        delay = 1.0
        while True:
            try:
                count = deliver_batch(journal, cursor_path, client)
                if count:
                    LOG.info("processed %d record(s); cursor=%d", count, load_cursor(cursor_path))
                delay = 1.0
                time.sleep(1.0 if count else 3.0)
            except (HTTPError, URLError, TimeoutError, OSError, ValueError, RuntimeError) as exc:
                retry_after = 0.0
                if isinstance(exc, HTTPError):
                    if exc.code in (401, 403):
                        LOG.error("Matrix auth/authorization failed; check token and room membership")
                        time.sleep(30.0)
                        continue
                    if exc.code == 429:
                        try:
                            retry_after = max(0.0, float(exc.headers.get("Retry-After", "0")))
                            retry_after = max(retry_after, int(exc.headers.get("Retry-After-Ms", "0")) / 1000.0)
                        except (TypeError, ValueError):
                            pass
                LOG.warning("delivery paused: %s", exc)
                time.sleep(max(retry_after, delay))
                delay = min(delay * 2.0, 60.0)

if __name__ == "__main__":
    try:
        sys.exit(run())
    except KeyError as exc:
        logging.basicConfig(level=logging.ERROR)
        LOG.error("missing required environment variable: %s", exc.args[0])
        sys.exit(2)
