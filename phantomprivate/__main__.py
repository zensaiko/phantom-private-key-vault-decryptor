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
            "keypair as base58 or JSON."
        ),
    )
    parser.add_argument(
        "--vault",
        default="vault.dat",
        help="vault file path relative to --base-dir (default: vault.dat)",
    )
    parser.add_argument(
        "--base-dir",
        default=".",
        help="directory the vault path must stay inside (default: .)",
    )
    parser.add_argument(
        "--passphrase",
        default=os.environ.get("PHANTOM_VAULT_PASSPHRASE", ""),
        help="vault passphrase; falls back to PHANTOM_VAULT_PASSPHRASE",
    )
    parser.add_argument(
        "--format",
        dest="fmt",
        choices=("base58", "json"),
        default="base58",
        help="export format (default: base58)",
    )
    parser.add_argument(
        "--out",
        default="",
        help="optional output file; stdout is used when omitted",
    )
    return parser


def run(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not args.passphrase:
        parser.error("a passphrase is required via --passphrase or environment")
    try:
        entries = load_vault(args.vault, args.base_dir, args.passphrase)
        rendered = render_export(entries, args.fmt)
    except VaultFormatError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(rendered)
            handle.write("\n")
        print(f"exported {len(entries)} account(s) to {args.out}")
    else:
        print(rendered)
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    return run(argv)


if __name__ == "__main__":
    raise SystemExit(main())
