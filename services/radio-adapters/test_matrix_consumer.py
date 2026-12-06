import json
import tempfile
import unittest
from pathlib import Path
from matrix_consumer import deliver_batch, load_cursor, matrix_message, read_after, save_cursor, transaction_id

class MatrixConsumerTests(unittest.TestCase):
    def test_public_allowlist(self):
        self.assertEqual(matrix_message({"payload":{"type":"beacon","verified":True,"station_id":7,"label":"Venice Radio"}}),
            {"msgtype":"m.text","body":"Venice Tag Radio · Venice Radio · station 7"})
        self.assertIsNone(matrix_message({"payload":{"type":"beacon","verified":False,"station_id":7}}))
        self.assertIsNone(matrix_message({"payload":{"type":"fm_gate","armed":True}}))
        self.assertIsNone(matrix_message({"payload":{"type":"private_call","user":"x"}}))

    def test_commentary_is_normalized_and_bounded(self):
        msg = matrix_message({"payload":{"type":"commentary","text":" hello\nworld "}})
        self.assertEqual(msg["body"], "Venice Tag Radio · hello world")
        self.assertLessEqual(len(msg["body"]), 530)

    def test_transaction_id_is_stable_and_opaque(self):
        self.assertEqual(transaction_id("event-1"), transaction_id("event-1"))
        self.assertNotEqual(transaction_id("event-1"), transaction_id("event-2"))
        self.assertTrue(transaction_id("event-1").startswith("venice_"))

    def test_cursor_atomic_write(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "cursors" / "matrix.seq"
            self.assertEqual(load_cursor(path), 0)
            save_cursor(path, 4)
            self.assertEqual(load_cursor(path), 4)

    def test_remote_failure_does_not_acknowledge_event(self):
        class FakeClient:
            def __init__(self): self.fail = True; self.sent = []
            def send(self, txn, content):
                if self.fail: raise RuntimeError("simulated send failure")
                self.sent.append((txn, content))
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); journal = root / "events.jsonl"; cursor = root / "matrix.seq"
            rows = [
                {"sequence":1,"event_id":"e1","payload":{"type":"fm_gate"}},
                {"sequence":2,"event_id":"e2","payload":{"type":"commentary","text":"hello"}},
            ]
            journal.write_text("".join(json.dumps(row)+"\n" for row in rows))
            client = FakeClient()
            with self.assertRaises(RuntimeError): deliver_batch(journal, cursor, client)
            self.assertEqual(load_cursor(cursor), 1)
            client.fail = False
            self.assertEqual(deliver_batch(journal, cursor, client), 1)
            self.assertEqual(load_cursor(cursor), 2)
            self.assertEqual(len(client.sent), 1)

    def test_read_after(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "events.jsonl"
            path.write_text('{"sequence":1}\n{"sequence":2}\n')
            self.assertEqual([r["sequence"] for r in read_after(path, 1, 10)], [2])

if __name__ == "__main__":
    unittest.main()
