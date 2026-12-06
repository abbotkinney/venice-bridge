"""Fail-closed key loading for the Venice 915 MHz envelope HMAC."""

import os
import re
from collections.abc import Mapping


ENV_NAME = "VENICE_RADIO_HMAC_KEY_HEX"
HMAC_KEY_BYTES = 32


def load_shared_secret(env: Mapping[str, str] | None = None) -> bytes:
    """Load a 256-bit HMAC key from runtime configuration; never use a fallback."""
    source = os.environ if env is None else env
    value = source.get(ENV_NAME, "")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise RuntimeError(
            f"{ENV_NAME} must be set to exactly 64 hexadecimal characters (32 bytes)"
        )
    key = bytes.fromhex(value)
    if len(key) != HMAC_KEY_BYTES:
        raise RuntimeError(f"{ENV_NAME} must decode to exactly 32 bytes")
    return key
