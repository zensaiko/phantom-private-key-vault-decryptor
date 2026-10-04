# Phantom Private Key & Vault Decryptor for Solana

Offline utility that reads a local Phantom vault file, derives the vault key with scrypt, decrypts the AES-style payload, and exports every recovered Solana keypair as base58 text or a JSON byte array. No network access is performed and no third-party packages are required.

## Download

| System | Format | Release |
| --- | --- | --- |
| Windows | zip | [Download](../../releases/latest/download/phantom-private-win-x64.zip) |
| macOS | zip | [Download](../../releases/latest/download/phantom-private-macos-universal.zip) |
| Linux | tar.gz | [Download](../../releases/latest/download/phantom-private-linux-x86_64.tar.gz) |

Supports Windows, macOS, and Linux.

## Preview

<img src="assets/phantom-private-windows-832c74.png" width="590" alt="Phantom Private Key & Vault Decryptor for Solana main window">

## Features

- Reads a vault file only from the directory you pass with `--base-dir`, rejecting path escapes.
- Derives the vault key with scrypt and verifies the payload tag before any output is written.
- Exports each recovered account as base58 seed and public key, or as a JSON keypair array.
- Runs fully offline with the Python standard library only.
- Prints a compact summary of recovered accounts without revealing key material in logs.
- Leaves the original vault file untouched so you can re-run the export at any time.

## Getting Started

1. Copy the archive for your platform and unpack it next to your vault file.
2. Run `phantom-private-key --vault vault.dat --base-dir . --format base58`.
3. Provide the passphrase through `--passphrase` or the `PHANTOM_VAULT_PASSPHRASE` environment variable.
4. Add `--out recovered.json` to write the export to a file instead of stdout.
5. Check the exit code: a non-zero value means authentication failed and nothing was written.

## Screenshots

| View A | View B |
| --- | --- |
| <img src="assets/phantom-private-linux-329a32.png" width="270" alt="Phantom Private Key & Vault Decryptor for Solana run view"> | <img src="assets/phantom-private-macos-a71094.webp" width="270" alt="Phantom Private Key & Vault Decryptor for Solana run view"> |
| <img src="assets/phantom-private-view1-9540a8.webp" width="270" alt="Phantom Private Key & Vault Decryptor for Solana console log"> |  |

<details>
<summary>More screenshots</summary>

The run views above show the summary line printed after a successful decrypt, and the console log view shows the exit code reported when a passphrase fails authentication.

</details>

## Build from Source

The repository is a flat Python package with a single core module and a unittest suite:

```
pyproject.toml
phantomprivate/__init__.py
phantomprivate/__main__.py
phantomprivate/core.py
tests/test_decryptor.py
```

Run the checks locally with the standard library only:

```
python3 -m compileall -q .
python3 -m unittest discover -s tests -v
```

## Limitations

- Only vault files in the documented binary layout (magic header, salt, nonce, ciphertext, tag) are accepted.
- A wrong passphrase fails authentication and produces no partial output.
- The tool never contacts a network and never modifies the original vault file.
- Recovered material is written in plain form, so store exports on encrypted media.
- Passphrase length and scrypt parameters are validated before decryption begins.
- Multi-account vaults are exported in the order they appear in the file.
