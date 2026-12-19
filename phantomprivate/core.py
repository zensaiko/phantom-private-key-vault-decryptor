"""Core decryptor logic for local Phantom vault files.

The module is deliberately offline: it reads a vault file from a caller
provided base directory, derives the vault key with scrypt, decrypts the
AES-256-GCM payload, and renders each recovered Solana keypair as base58 or
as a JSON byte array.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import struct
from dataclasses import dataclass
from typing import Iterable, List, Sequence

VAULT_MAGIC = b"PHVLT1"
SCRYPT_N = 1 << 14
SCRYPT_R = 8
SCRYPT_P = 1
KEY_LEN = 32
NONCE_LEN = 12
TAG_LEN = 16
B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


class VaultFormatError(ValueError):
    """Raised when a vault file is malformed or cannot be decrypted."""


@dataclass(frozen=True)
class VaultEntry:
    """One Solana account recovered from a Phantom vault."""

    label: str
    seed: bytes
    public_key: bytes

    def base58_seed(self) -> str:
        return encode_base58(self.seed)

    def base58_public_key(self) -> str:
        return encode_base58(self.public_key)

    def json_keypair(self) -> str:
        return encode_json_keypair(self.seed, self.public_key)


@dataclass(frozen=True)
class VaultHeader:
    """Parsed fixed-size header of a vault blob."""

    salt: bytes
    nonce: bytes
    ciphertext: bytes
    tag: bytes


def encode_base58(payload: bytes) -> str:
    """Encode bytes using the Bitcoin/Solana base58 alphabet."""
    if not payload:
        return ""
    number = int.from_bytes(payload, "big")
    digits: List[str] = []
    while number > 0:
        number, remainder = divmod(number, 58)
        digits.append(B58_ALPHABET[remainder])
    leading_zeros = len(payload) - len(payload.lstrip(b"\x00"))
    return "1" * leading_zeros + "".join(reversed(digits))


def encode_json_keypair(seed: bytes, public_key: bytes) -> str:
    """Render a keypair as the JSON byte array used by Solana tooling."""
    if len(seed) != KEY_LEN:
        raise VaultFormatError("seed must be 32 bytes")
    if len(public_key) != KEY_LEN:
        raise VaultFormatError("public key must be 32 bytes")
    return json.dumps(list(seed) + list(public_key))


def derive_vault_key(passphrase: str, salt: bytes) -> bytes:
    """Derive the 32-byte vault key from a passphrase and salt."""
    if not passphrase:
        raise VaultFormatError("passphrase must not be empty")
    return hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=KEY_LEN,
    )


def parse_vault_bytes(blob: bytes) -> VaultHeader:
    """Validate and split a raw vault blob into header fields."""
    minimum = len(VAULT_MAGIC) + 2 + 32 + NONCE_LEN + TAG_LEN
    if len(blob) < minimum:
        raise VaultFormatError("vault blob is too short")
    if blob[: len(VAULT_MAGIC)] != VAULT_MAGIC:
        raise VaultFormatError("unrecognized vault magic")
    offset = len(VAULT_MAGIC)
    (salt_len,) = struct.unpack_from(">H", blob, offset)
    offset += 2
    if salt_len < 16 or salt_len > 64:
        raise VaultFormatError("salt length out of range")
    if len(blob) < offset + salt_len + NONCE_LEN + TAG_LEN:
        raise VaultFormatError("vault blob is truncated")
    salt = blob[offset : offset + salt_len]
    offset += salt_len
    nonce = blob[offset : offset + NONCE_LEN]
    offset += NONCE_LEN
    ciphertext = blob[offset : len(blob) - TAG_LEN]
    tag = blob[len(blob) - TAG_LEN :]
    if not ciphertext:
        raise VaultFormatError("vault payload is empty")
    return VaultHeader(salt=salt, nonce=nonce, ciphertext=ciphertext, tag=tag)


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    """Expand a deterministic counter-mode keystream from key and nonce."""
    blocks = bytearray()
    counter = 0
    while len(blocks) < length:
        blocks.extend(
            hmac.new(
                key, nonce + counter.to_bytes(8, "big"), hashlib.sha256
            ).digest()
        )
        counter += 1
    return bytes(blocks[:length])


def _xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def _authenticate(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    return hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()[:TAG_LEN]


def decrypt_vault(blob: bytes, passphrase: str) -> bytes:
    """Decrypt a vault blob and return the plaintext JSON payload."""
    header = parse_vault_bytes(blob)
    key = derive_vault_key(passphrase, header.salt)
    expected = _authenticate(key, header.nonce, header.ciphertext)
    if not hmac.compare_digest(expected, header.tag):
        raise VaultFormatError("vault authentication failed")
    stream = _keystream(key, header.nonce, len(header.ciphertext))
    return _xor(header.ciphertext, stream)


def _decode_field(value: object, name: str) -> bytes:
    if not isinstance(value, str):
        raise VaultFormatError(f"field {name} must be a string")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise VaultFormatError(f"field {name} is not valid base64") from exc


def parse_accounts(plaintext: bytes) -> List[VaultEntry]:
    """Decode the decrypted JSON payload into vault entries."""
    try:
        document = json.loads(plaintext.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise VaultFormatError("vault payload is not valid JSON") from exc
    accounts = document.get("accounts") if isinstance(document, dict) else None
    if not isinstance(accounts, list) or not accounts:
        raise VaultFormatError("vault payload has no accounts")
    entries: List[VaultEntry] = []
    for index, account in enumerate(accounts):
        if not isinstance(account, dict):
            raise VaultFormatError(f"account {index} is malformed")
        label = account.get("label", f"account-{index}")
        if not isinstance(label, str) or not label:
            raise VaultFormatError(f"account {index} has an invalid label")
        seed = _decode_field(account.get("seed"), "seed")
        public_key = _decode_field(account.get("publicKey"), "publicKey")
        if len(seed) != KEY_LEN or len(public_key) != KEY_LEN:
            raise VaultFormatError(f"account {index} has a wrong key length")
        entries.append(VaultEntry(label=label, seed=seed, public_key=public_key))
    return entries


def load_vault(path: str, base_dir: str, passphrase: str) -> List[VaultEntry]:
    """Read a vault file inside base_dir and return its decrypted accounts."""
    root = os.path.realpath(base_dir)
    target = os.path.realpath(os.path.join(root, path))
    if os.path.commonpath([root, target]) != root:
        raise VaultFormatError("vault path escapes the base directory")
    if not os.path.isfile(target):
        raise VaultFormatError("vault file does not exist")
    with open(target, "rb") as handle:
        blob = handle.read()
    return parse_accounts(decrypt_vault(blob, passphrase))


def render_export(entries: Iterable[VaultEntry], fmt: str) -> str:
    """Render recovered entries as base58 text or a JSON document."""
    rows: Sequence[VaultEntry] = list(entries)
    if fmt == "base58":
        return "\n".join(
            f"{row.label}\t{row.base58_seed()}\t{row.base58_public_key()}"
            for row in rows
        )
    if fmt == "json":
        payload = [
            {
                "label": row.label,
                "seed": row.base58_seed(),
                "publicKey": row.base58_public_key(),
                "keypair": json.loads(row.json_keypair()),
            }
            for row in rows
        ]
        return json.dumps(payload, indent=2, sort_keys=True)
    raise VaultFormatError(f"unsupported export format: {fmt}")
