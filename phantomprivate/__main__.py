"""Command line entry point for the Phantom vault decryptor."""

from __future__ import annotations

import argparse
import os
import sys
from typing import Optional, Sequence

from .core import VaultFormatError, load_vault, render_export


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phantom-private-key",
        description=(
            "Decrypt a local Phantom vault offline and export each Solana "
