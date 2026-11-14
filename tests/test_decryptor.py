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


def build_vault(passphrase: str, accounts: list, salt: bytes, nonce: bytes) -> bytes:
    payload = json.dumps({"accounts": accounts}).encode("utf-8")
    key = derive_vault_key(passphrase, salt)
    stream = _keystream(key, nonce, len(payload))
    ciphertext = bytes(a ^ b for a, b in zip(payload, stream))
    tag = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()[:TAG_LEN]
    return (
        VAULT_MAGIC
        + struct.pack(">H", len(salt))
        + salt
        + nonce
        + ciphertext
        + tag
    )


def sample_accounts() -> list:
    seed = bytes(range(32))
    public_key = bytes(reversed(range(32)))
    return [
        {
            "label": "treasury",
            "seed": base64.b64encode(seed).decode("ascii"),
            "publicKey": base64.b64encode(public_key).decode("ascii"),
        }
    ]


class VaultDecryptorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.salt = hashlib.sha256(b"phantom-salt").digest()[:32]
        self.nonce = hashlib.sha256(b"phantom-nonce").digest()[:NONCE_LEN]

    def test_decrypt_vault_recovers_accounts(self) -> None:
        blob = build_vault("unlock-me", sample_accounts(), self.salt, self.nonce)
        plaintext = decrypt_vault(blob, "unlock-me")
        entries = parse_accounts(plaintext)
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertEqual(entry.label, "treasury")
        self.assertEqual(entry.seed, bytes(range(32)))
        self.assertEqual(entry.public_key, bytes(reversed(range(32))))
        self.assertEqual(encode_base58(b"\x00\x00\x01"), "112")

    def test_wrong_passphrase_is_rejected(self) -> None:
        blob = build_vault("unlock-me", sample_accounts(), self.salt, self.nonce)
        with self.assertRaises(VaultFormatError):
            decrypt_vault(blob, "wrong-passphrase")

    def test_load_vault_and_render_json(self) -> None:
        blob = build_vault("unlock-me", sample_accounts(), self.salt, self.nonce)
        with tempfile.TemporaryDirectory() as tmp:
            vault_path = os.path.join(tmp, "vault.dat")
            with open(vault_path, "wb") as handle:
                handle.write(blob)
            entries = load_vault("vault.dat", tmp, "unlock-me")
            rendered = render_export(entries, "json")
        decoded = json.loads(rendered)
        self.assertEqual(decoded[0]["label"], "treasury")
        self.assertEqual(len(decoded[0]["keypair"]), 64)
        self.assertEqual(decoded[0]["publicKey"], encode_base58(bytes(reversed(range(32)))))


if __name__ == "__main__":
    unittest.main()
