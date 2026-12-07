import tempfile
import unittest
import wave
from pathlib import Path
from unittest.mock import patch

from services.dj_voice.dj_voice_worker import (
    DJVoiceWorker, clean_field, limit_spoken_copy, local_dj_copy, make_prompt,
    parse_track_event, require_loopback_url, validate_wav,
)

class DJVoiceWorkerTests(unittest.TestCase):
    def test_parse_and_sanitize_event(self):
        self.assertEqual(parse_track_event("Artist\nName|Song\rTitle".encode()), ("ArtistName", "SongTitle"))
        self.assertIsNone(parse_track_event(b"bad"))
        self.assertIsNone(parse_track_event(b"\xff|song"))

    def test_event_is_bounded(self):
        self.assertIsNone(parse_track_event(b"a" * 2049))

    def test_prompt_is_metadata_grounded(self):
        prompt = make_prompt("Artist", "Track")
        self.assertIn("Artist: Artist", prompt)
        self.assertIn("Track: Track", prompt)
        self.assertIn("Do not invent facts", prompt)

    def test_only_explicit_loopback_endpoint(self):
        self.assertEqual(require_loopback_url("http://127.0.0.1:11434/api/generate"),
                         "http://127.0.0.1:11434/api/generate")
        for url in ("https://example.com/api/generate",
                    "http://localhost:11434/api/generate",
                    "http://192.168.1.4:11434/api/generate"):
            with self.assertRaises(ValueError):
                require_loopback_url(url)

    def test_spoken_copy_is_hard_limited_to_24_words(self):
        text = " ".join(f"word{i}" for i in range(40))
        self.assertEqual(len(limit_spoken_copy(text).split()), 24)

    def test_template_fallback_when_model_disabled(self):
        self.assertEqual(local_dj_copy("Artist", "Track", "http://127.0.0.1:11434/api/generate", "", 1),
                         "You're listening to Venice Tag Radio. That was Track by Artist.")

    def test_valid_wav(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "valid.wav"
            with wave.open(str(path), "wb") as wav:
                wav.setnchannels(1); wav.setsampwidth(2); wav.setframerate(22050)
                wav.writeframes(b"\x00\x00" * 22050)
            self.assertAlmostEqual(validate_wav(path), 1.0)

    def test_rejects_overlong_wav(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "long.wav"
            with wave.open(str(path), "wb") as wav:
                wav.setnchannels(1); wav.setsampwidth(2); wav.setframerate(22050)
                wav.writeframes(b"\x00\x00" * (22050 * 21))
            with self.assertRaises(ValueError):
                validate_wav(path)

    def test_clean_field_is_bounded(self):
        self.assertEqual(clean_field("a\nb"), "ab")
        self.assertEqual(len(clean_field("x" * 200, 40)), 40)

    def test_queue_limit_is_enforced(self):
        worker = DJVoiceWorker()
        with patch.object(worker, "liquidsoap_command", return_value="1: /ready/dj_1.wav\nEND\n"):
            self.assertEqual(worker.queue_depth(), 1)
        with patch.object(worker, "queue_depth", return_value=1):
            with self.assertRaises(RuntimeError):
                worker.enqueue(Path("/ready/dj_2.wav"))

    def test_liquidsoap_command_uses_unix_socket(self):
        worker = DJVoiceWorker()
        with patch("services.dj_voice.dj_voice_worker.socket.socket") as sock:
            instance = sock.return_value.__enter__.return_value
            instance.recv.side_effect = [b"12\nEND\n"]
            self.assertIn("END", worker.liquidsoap_command("dj_voice_queue.push /tmp/a.wav"))
            instance.shutdown.assert_called_once_with(__import__("socket").SHUT_WR)
            sock.assert_called_once()

    def test_liquidsoap_end_sentinel_without_trailing_newline(self):
        worker = DJVoiceWorker()
        with patch("services.dj_voice.dj_voice_worker.socket.socket") as sock:
            instance = sock.return_value.__enter__.return_value
            instance.recv.side_effect = [b"END"]
            self.assertEqual(worker.liquidsoap_command("dj_voice_queue.queue"), "END")

    def test_liquidsoap_command_error_is_rejected(self):
        worker = DJVoiceWorker()
        with patch("services.dj_voice.dj_voice_worker.socket.socket") as sock:
            instance = sock.return_value.__enter__.return_value
            instance.recv.side_effect = [b"ERROR: unknown command\nEND"]
            with self.assertRaises(RuntimeError):
                worker.liquidsoap_command("dj_voice_queue.no_such_command")

if __name__ == "__main__":
    unittest.main()
