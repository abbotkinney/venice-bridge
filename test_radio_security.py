import unittest

from radio_security import ENV_NAME, load_shared_secret


class RadioSecurityTests(unittest.TestCase):
    def test_loads_exactly_32_bytes_from_hex(self):
        key_hex = "ab" * 32
        self.assertEqual(load_shared_secret({ENV_NAME: key_hex}), bytes.fromhex(key_hex))

    def test_rejects_missing_key(self):
        with self.assertRaises(RuntimeError):
            load_shared_secret({})

    def test_rejects_short_key(self):
        with self.assertRaises(RuntimeError):
            load_shared_secret({ENV_NAME: "ab" * 31})

    def test_rejects_non_hex_key(self):
        with self.assertRaises(RuntimeError):
            load_shared_secret({ENV_NAME: "zz" * 32})

    def test_rejects_whitespace_and_prefixes(self):
        for value in (" " + "ab" * 32, "0x" + "ab" * 32, "ab" * 32 + "\n"):
            with self.subTest(value=value[:8]):
                with self.assertRaises(RuntimeError):
                    load_shared_secret({ENV_NAME: value})


if __name__ == "__main__":
    unittest.main()
