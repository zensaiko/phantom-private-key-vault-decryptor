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
