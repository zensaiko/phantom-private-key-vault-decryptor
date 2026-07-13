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
