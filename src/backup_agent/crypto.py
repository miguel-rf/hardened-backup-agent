"""Authenticated AES-256-GCM encryption, key management, and SHA-256 integrity helpers."""

from __future__ import annotations

import base64
import hashlib
import os
import stat
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ENVELOPE_MAGIC = b"HBA2"
KEY_SIZE_BYTES = 32
NONCE_SIZE_BYTES = 12


class CryptoError(Exception):
    """Raised when encryption, decryption, or key validation fails."""


def generate_key_file(key_path: Path) -> Path:
    """Atomically generate a new 256-bit key with 0600 permissions; never overwrites."""
    key_path = key_path.expanduser()
    key_path.parent.mkdir(parents=True, exist_ok=True)
    raw_key = AESGCM.generate_key(bit_length=KEY_SIZE_BYTES * 8)
    encoded = base64.urlsafe_b64encode(raw_key) + b"\n"

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(str(key_path), flags, 0o600)
    except FileExistsError as exc:
        raise FileExistsError(
            f"Refusing to overwrite existing key file '{key_path}'. "
            "Overwriting a backup key makes all prior S3 backups unrecoverable."
        ) from exc

    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(encoded)
    except Exception:
        key_path.unlink(missing_ok=True)
        raise

    return key_path


def load_key_file(key_path: Path, *, enforce_posix_mode: bool = True) -> bytes:
    """Load and validate a 256-bit base64-encoded key from disk."""
    key_path = key_path.expanduser()
    if not key_path.is_file():
        raise FileNotFoundError(
            f"Backup key file '{key_path}' not found. "
            "Generate one once with 'backup-agent keygen --key-file <path>'."
        )

    if enforce_posix_mode and os.name == "posix":
        mode = stat.S_IMODE(key_path.stat().st_mode)
        if mode & 0o077:
            raise PermissionError(
                f"Key file '{key_path}' has overly permissive mode {oct(mode)}; "
                "restrict it with 'chmod 600' before use."
            )

    raw_text = key_path.read_bytes().strip()
    try:
        key = base64.urlsafe_b64decode(raw_text)
    except Exception as exc:
        raise CryptoError(f"Key file '{key_path}' is not valid base64") from exc

    if len(key) != KEY_SIZE_BYTES:
        raise CryptoError(
            f"Invalid key length ({len(key)} bytes); expected {KEY_SIZE_BYTES} bytes for AES-256-GCM"
        )
    return key


def encrypt_bytes(plaintext: bytes, key: bytes, *, aad: bytes) -> bytes:
    """Encrypt bytes using AES-256-GCM with a random 96-bit nonce and AAD binding."""
    if len(key) != KEY_SIZE_BYTES:
        raise CryptoError("AES-256-GCM requires a 32-byte key")
    nonce = os.urandom(NONCE_SIZE_BYTES)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return ENVELOPE_MAGIC + nonce + ciphertext


def decrypt_bytes(blob: bytes, key: bytes, *, aad: bytes) -> bytes:
    """Verify HBA2 header, GCM authentication tag, and AAD before returning plaintext."""
    if len(key) != KEY_SIZE_BYTES:
        raise CryptoError("AES-256-GCM requires a 32-byte key")
    header_len = len(ENVELOPE_MAGIC) + NONCE_SIZE_BYTES
    if len(blob) <= header_len or not blob.startswith(ENVELOPE_MAGIC):
        raise CryptoError("Invalid or unsupported encrypted backup envelope (expected HBA2)")

    nonce = blob[len(ENVELOPE_MAGIC) : header_len]
    ciphertext = blob[header_len:]
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except Exception as exc:
        raise CryptoError(
            "Decryption failed: wrong key, tampered ciphertext, or mismatched object AAD"
        ) from exc


def encrypt_file(input_path: Path, output_path: Path, key: bytes, *, aad: bytes) -> str:
    """Encrypt input_path to output_path and return the ciphertext SHA-256 hex digest."""
    encrypted = encrypt_bytes(input_path.read_bytes(), key, aad=aad)
    output_path.write_bytes(encrypted)
    return hashlib.sha256(encrypted).hexdigest()


def decrypt_file(input_path: Path, output_path: Path, key: bytes, *, aad: bytes) -> None:
    """Decrypt input_path into output_path verifying AES-256-GCM integrity and AAD."""
    plaintext = decrypt_bytes(input_path.read_bytes(), key, aad=aad)
    output_path.write_bytes(plaintext)


def sha256_file(path: Path) -> str:
    """Compute streaming SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()
