"""Encryption layer: scrypt key derivation + AES-256-GCM.

All cryptography is delegated to the `cryptography` package. This module only
wires the pieces together and defines the on-disk container format:

    {
      "header":     {"format": "vaultcli", "version": 1, "kdf": "scrypt",
                     "n": 32768, "r": 8, "p": 1, "salt": "<base64>"},
      "nonce":      "<base64, 12 bytes>",
      "ciphertext": "<base64, AES-256-GCM output incl. 16-byte tag>"
    }

The header is bound to the ciphertext as GCM "associated data", so changing
any KDF parameter or the salt makes decryption fail instead of silently
weakening the vault.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import unicodedata
from typing import Any, Dict

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

FORMAT_NAME = "vaultcli"
FORMAT_VERSION = 1

# ~100-200 ms and 32 MiB per unlock on a modern laptop.
DEFAULT_N = 2 ** 15
DEFAULT_R = 8
DEFAULT_P = 1

# Upper bounds so a hostile vault file cannot make us allocate gigabytes.
MAX_N = 2 ** 18
MAX_R = 16
MAX_P = 4

SALT_BYTES = 16
NONCE_BYTES = 12
KEY_BYTES = 32  # AES-256


class VaultError(Exception):
    """Base class for all expected vault problems."""


class WrongPasswordError(VaultError):
    """Wrong master password (or a vault that was modified)."""


class CorruptVaultError(VaultError):
    """The file is not a valid VaultCLI vault."""


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: Any, what: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError, TypeError):
        raise CorruptVaultError(f"vault file is damaged ({what} is not valid base64)") from None


def _aad(header: Dict[str, Any]) -> bytes:
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _password_bytes(password: str) -> bytes:
    # NFKC so the same typed password works across keyboards / operating systems.
    return unicodedata.normalize("NFKC", password).encode("utf-8")


def derive_key(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return Scrypt(salt=salt, length=KEY_BYTES, n=n, r=r, p=p).derive(_password_bytes(password))


def _check_kdf_params(n: Any, r: Any, p: Any) -> None:
    ok = (
        all(isinstance(v, int) and not isinstance(v, bool) for v in (n, r, p))
        and 2 <= n <= MAX_N
        and (n & (n - 1)) == 0
        and 1 <= r <= MAX_R
        and 1 <= p <= MAX_P
    )
    if not ok:
        raise CorruptVaultError("vault file has unsupported or unsafe key-derivation settings")


def encrypt(plaintext: bytes, password: str, n: int = DEFAULT_N, r: int = DEFAULT_R,
            p: int = DEFAULT_P) -> bytes:
    """Encrypt plaintext under a key derived from password. Fresh salt and nonce every call."""
    _check_kdf_params(n, r, p)
    salt = os.urandom(SALT_BYTES)
    nonce = os.urandom(NONCE_BYTES)
    header = {"format": FORMAT_NAME, "version": FORMAT_VERSION, "kdf": "scrypt",
              "n": n, "r": r, "p": p, "salt": _b64e(salt)}
    key = derive_key(password, salt, n, r, p)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, _aad(header))
    container = {"header": header, "nonce": _b64e(nonce), "ciphertext": _b64e(ciphertext)}
    return json.dumps(container, indent=2).encode("utf-8")


def decrypt(blob: bytes, password: str) -> bytes:
    """Decrypt a container produced by encrypt()."""
    try:
        container = json.loads(blob.decode("utf-8"))
        header = container["header"]
        nonce_text, ct_text = container["nonce"], container["ciphertext"]
    except (UnicodeDecodeError, ValueError, KeyError, TypeError):
        raise CorruptVaultError("this file is not a VaultCLI vault") from None

    if not isinstance(header, dict) or header.get("format") != FORMAT_NAME:
        raise CorruptVaultError("this file is not a VaultCLI vault")
    if header.get("version") != FORMAT_VERSION or header.get("kdf") != "scrypt":
        raise CorruptVaultError("unsupported vault version; update VaultCLI")
    n, r, p = header.get("n"), header.get("r"), header.get("p")
    _check_kdf_params(n, r, p)

    salt = _b64d(header.get("salt"), "salt")
    nonce = _b64d(nonce_text, "nonce")
    ciphertext = _b64d(ct_text, "ciphertext")
    if len(nonce) != NONCE_BYTES or len(salt) < 8 or len(ciphertext) < 16:
        raise CorruptVaultError("vault file is damaged (bad field sizes)")

    key = derive_key(password, salt, n, r, p)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, _aad(header))
    except InvalidTag:
        raise WrongPasswordError("wrong master password, or the vault file was modified") from None
