#!/usr/bin/env python3
"""Offline Venice Tag DJ worker: track metadata -> local copy -> Piper -> Liquidsoap."""
import json
import logging
import os
import socket
import subprocess
import threading
import time
import uuid
import wave
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

LOG = logging.getLogger("venice-dj-voice")
MAX_EVENT_BYTES = 2048
MAX_TEXT_CHARS = 280

def clean_field(value, limit=100):
    value = "".join(c for c in str(value) if c.isprintable() and c not in "\r\n\x00")
    return " ".join(value.split())[:limit]

def parse_track_event(payload):
    if not payload or len(payload) > MAX_EVENT_BYTES:
        return None
    try:
        decoded = payload.decode("utf-8").strip()
    except UnicodeDecodeError:
        return None
    if "|" not in decoded:
        return None
    artist, title = decoded.split("|", 1)
    artist, title = clean_field(artist), clean_field(title)
    return (artist, title) if title else None

def require_loopback_url(url):
    parsed = urlparse(url)
    if (parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "::1"}
            or parsed.username is not None or parsed.password is not None
            or not parsed.port or parsed.fragment):
        raise ValueError("DJ text generation must use an explicit loopback HTTP endpoint")
    return url

def limit_spoken_copy(value, limit=24):
    """Bound generated speech by words as well as characters."""
    text = clean_field(value, MAX_TEXT_CHARS)
    return " ".join(text.split()[:limit])

def make_prompt(artist, title):
    return (
        "Write one short, natural radio link for an offline community station. "
        "Use only the supplied track metadata. Do not invent facts, dates, events, "
        "locations, artist biography, or endorsements. Do not mention AI or technology. "
        "Maximum 24 words. Return only the spoken sentence.\n"
        f"Artist: {artist or 'unknown'}\nTrack: {title}\nStation: Venice Tag Radio."
    )

def local_dj_copy(artist, title, endpoint, model, timeout):
    fallback = (f"You're listening to Venice Tag Radio. That was {title} by {artist}."
                if artist else f"You're listening to Venice Tag Radio. That was {title}.")
    if not model:
        return limit_spoken_copy(fallback)
    try:
        body = json.dumps({"model": model, "prompt": make_prompt(artist, title), "stream": False}).encode()
        req = Request(require_loopback_url(endpoint), data=body,
                      headers={"Content-Type": "application/json"}, method="POST")
        class NoRedirect(HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None
        with build_opener(NoRedirect).open(req, timeout=timeout) as response:
            result = json.loads(response.read(65536).decode("utf-8"))
        generated = result.get("response", "") if isinstance(result, dict) else ""
        return limit_spoken_copy(generated) or limit_spoken_copy(fallback)
    except Exception as exc:
        LOG.warning("Local text model unavailable; using metadata template: %s", exc)
        return limit_spoken_copy(fallback)

def validate_wav(path, max_seconds=20.0):
    with wave.open(str(path), "rb") as wav:
        channels = wav.getnchannels()
        width = wav.getsampwidth()
        rate = wav.getframerate()
        frames = wav.getnframes()
        duration = frames / float(rate or 1)
        if channels not in (1, 2) or width != 2 or not 16000 <= rate <= 48000:
            raise ValueError("Piper output must be 16-bit mono/stereo PCM at 16–48 kHz")
        if not 0.3 <= duration <= max_seconds:
            raise ValueError(f"DJ clip duration {duration:.2f}s outside allowed range")
        return duration

def find_executable(command):
    if os.path.sep in command:
        return command if os.access(command, os.X_OK) else None
    for directory in os.getenv("PATH", "").split(os.pathsep):
        candidate = Path(directory) / command
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None

class DJVoiceWorker:
    def __init__(self):
        self.socket_path = Path(os.getenv("DJ_VOICE_SOCKET", "/run/venice-radio/dj-request.sock"))
        self.liquidsoap_socket = Path(os.getenv("DJ_VOICE_LIQUIDSOAP_SOCKET", "/run/venice-radio/liquidsoap.sock"))
        self.ready_dir = Path(os.getenv("DJ_VOICE_READY_DIR", "/srv/venice-tag/dj-voice/ready"))
        self.piper_bin = os.getenv("DJ_VOICE_PIPER_BIN", "/usr/bin/piper")
        self.piper_model = Path(os.getenv("DJ_VOICE_PIPER_MODEL", "/var/lib/venice-radio/voices/en_US-lessac-medium.onnx"))
        self.ollama_url = os.getenv("DJ_VOICE_OLLAMA_URL", "http://127.0.0.1:11434/api/generate")
        self.ollama_model = os.getenv("DJ_VOICE_OLLAMA_MODEL", "")
        self.ollama_timeout = float(os.getenv("DJ_VOICE_OLLAMA_TIMEOUT", "12"))
        self.piper_timeout = float(os.getenv("DJ_VOICE_PIPER_TIMEOUT", "25"))
        self.max_seconds = float(os.getenv("DJ_VOICE_MAX_SECONDS", "20"))
        self.retention = int(os.getenv("DJ_VOICE_RETENTION_HOURS", "24")) * 3600
        self.max_pending = int(os.getenv("DJ_VOICE_MAX_PENDING", "1"))
        self.queue_name = "dj_voice_queue"
        self.busy = threading.Lock()
        if not 1 <= self.max_pending <= 5:
            raise ValueError("DJ_VOICE_MAX_PENDING must be between 1 and 5")

    def liquidsoap_command(self, command):
        if "\n" in command or "\r" in command:
            raise ValueError("Liquidsoap command must be one line")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(3)
            conn.connect(str(self.liquidsoap_socket))
            conn.sendall((command + "\n").encode("utf-8"))
            # Liquidsoap's Unix socket command server reads the request stream
            # through EOF. Half-close the write side before waiting for END.
            conn.shutdown(socket.SHUT_WR)
            response = bytearray()
            while not response.rstrip().endswith(b"END") and len(response) < 8192:
                chunk = conn.recv(1024)
                if not chunk:
                    break
                response.extend(chunk)
        reply = response.decode("utf-8", errors="replace")
        lines = [line.strip() for line in reply.splitlines() if line.strip()]
        # Liquidsoap versions differ on whether the END sentinel has a final
        # newline. Accept either representation, but still fail on explicit
        # command errors rather than matching the word "error" anywhere.
        if not lines or lines[-1] != "END" or any(
            line.lower().startswith(("error:", "error ")) for line in lines
        ):
            raise RuntimeError(f"Liquidsoap command failed: {reply[-500:]!r}")
        return reply

    def queue_depth(self):
        reply = self.liquidsoap_command(f"{self.queue_name}.queue")
        return sum(1 for line in reply.splitlines() if ".wav" in line)

    def enqueue(self, clip):
        path = str(clip)
        if any(c.isspace() for c in path) or not path.startswith("/"):
            raise ValueError("DJ clip path must be an absolute path without whitespace")
        if self.queue_depth() >= self.max_pending:
            raise RuntimeError("DJ voice queue is at its configured pending limit")
        self.liquidsoap_command(f"{self.queue_name}.push {path}")

    def cleanup(self):
        self.ready_dir.mkdir(parents=True, exist_ok=True)
        cutoff = time.time() - self.retention
        for path in self.ready_dir.glob("dj_*.wav"):
            try:
                if path.stat().st_mtime < cutoff:
                    path.unlink(missing_ok=True)
            except OSError as exc:
                LOG.warning("Could not prune %s: %s", path, exc)

    def synthesize(self, text):
        executable = find_executable(self.piper_bin)
        if not executable or not self.piper_model.is_file():
            raise FileNotFoundError("Piper executable or configured local voice model is missing")
        self.ready_dir.mkdir(parents=True, exist_ok=True)
        temp = self.ready_dir / f".tmp-{uuid.uuid4().hex}.wav"
        final = self.ready_dir / f"dj_{int(time.time())}_{uuid.uuid4().hex[:12]}.wav"
        try:
            subprocess.run([executable, "--model", str(self.piper_model), "--output_file", str(temp)],
                           input=text + "\n", text=True, check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                           timeout=self.piper_timeout)
            validate_wav(temp, self.max_seconds)
            os.replace(temp, final)  # Liquidsoap sees only a complete WAV.
            return final
        finally:
            temp.unlink(missing_ok=True)

    def process_event(self, payload):
        try:
            track = parse_track_event(payload)
            if track is None:
                LOG.warning("Ignored malformed DJ track event")
                return
            if self.queue_depth() >= self.max_pending:
                LOG.info("DJ queue already has pending speech; skipping this track")
                return
            artist, title = track
            self.cleanup()
            spoken = local_dj_copy(artist, title, self.ollama_url,
                                   self.ollama_model, self.ollama_timeout)
            clip = self.synthesize(spoken)
            try:
                self.enqueue(clip)
                LOG.info("Queued offline DJ link: %.180s", spoken)
            except Exception:
                clip.unlink(missing_ok=True)
                raise
        except Exception:
            LOG.exception("DJ voice generation failed; ordinary music remains available")

    def serve(self):
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        self.ready_dir.mkdir(parents=True, exist_ok=True)
        self.socket_path.unlink(missing_ok=True)
        server = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        server.bind(str(self.socket_path))
        os.chmod(self.socket_path, 0o660)
        LOG.info("Listening for Liquidsoap track events on %s", self.socket_path)
        try:
            while True:
                payload = server.recv(MAX_EVENT_BYTES + 1)
                if not self.busy.acquire(blocking=False):
                    LOG.info("Worker busy; dropping this track's DJ link")
                    continue
                def job(data=payload):
                    try:
                        self.process_event(data)
                    finally:
                        self.busy.release()
                threading.Thread(target=job, daemon=True).start()
        finally:
            server.close()
            self.socket_path.unlink(missing_ok=True)

def main():
    logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(message)s")
    DJVoiceWorker().serve()

if __name__ == "__main__":
    main()
