"""Offline Phantom vault decryptor and Solana keypair recovery helpers."""

from .core import (
    VaultEntry,
    VaultFormatError,
    decrypt_vault,
    encode_base58,
    encode_json_keypair,
    load_vault,
    parse_vault_bytes,
    render_export,
)

__version__ = "1.0.0"

__all__ = [
    "VaultEntry",
    "VaultFormatError",
    "__version__",
    "decrypt_vault",
    "encode_base58",
    "encode_json_keypair",
    "load_vault",
    "parse_vault_bytes",
    "render_export",
]
