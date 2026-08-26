"""Unit tests for vault parsing, decryption and export rendering."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import struct
import tempfile
import unittest

from phantomprivate.core import (
    NONCE_LEN,
    TAG_LEN,
    VAULT_MAGIC,
    VaultFormatError,
    decrypt_vault,
    derive_vault_key,
    encode_base58,
    load_vault,
    parse_accounts,
    render_export,
)


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    blocks = bytearray()
    counter = 0
    while len(blocks) < length:
        blocks.extend(
            hmac.new(key, nonce + counter.to_bytes(8, "big"), hashlib.sha256).digest()
        )
        counter += 1
    return bytes(blocks[:length])

