"""Unit tests for AES-256-GCM encryption, AAD binding, and safe key generation."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from backup_agent.crypto import (
    CryptoError,
    decrypt_bytes,
    encrypt_bytes,
    generate_key_file,
    load_key_file,
)


def test_generate_key_file_never_overwrites_and_sets_0600(tmp_path: Path) -> None:
    key_path = tmp_path / "vault.key"
    generate_key_file(key_path)

    if os.name == "posix":
        mode = stat.S_IMODE(key_path.stat().st_mode)
        assert mode == 0o600

    key = load_key_file(key_path)
    assert len(key) == 32

    with pytest.raises(FileExistsError):
        generate_key_file(key_path)


def test_load_key_file_rejects_world_readable_key_on_posix(tmp_path: Path) -> None:
    if os.name != "posix":
        pytest.skip("POSIX permission test")
    key_path = tmp_path / "weak.key"
    generate_key_file(key_path)
    os.chmod(key_path, 0o644)

    with pytest.raises(PermissionError):
        load_key_file(key_path, enforce_posix_mode=True)


def test_aes_256_gcm_roundtrip_unique_nonces_and_tamper_detection(tmp_path: Path) -> None:
    key_path = tmp_path / "backup.key"
    generate_key_file(key_path)
    key = load_key_file(key_path)

    aad = b"backup_20261229T120000Z.tar.gz.enc"
    plaintext = b"highly-confidential-production-ledger-dump"

    ct1 = encrypt_bytes(plaintext, key, aad=aad)
    ct2 = encrypt_bytes(plaintext, key, aad=aad)
    assert ct1 != ct2  # Unique 96-bit nonces
    assert decrypt_bytes(ct1, key, aad=aad) == plaintext
    assert decrypt_bytes(ct2, key, aad=aad) == plaintext

    # Flip a single bit in ciphertext -> GCM authentication must fail.
    tampered = bytearray(ct1)
    tampered[-1] ^= 0x01
    with pytest.raises(CryptoError):
        decrypt_bytes(bytes(tampered), key, aad=aad)

    # Swapping object filename (AAD mismatch) must also fail.
    with pytest.raises(CryptoError):
        decrypt_bytes(ct1, key, aad=b"backup_other.tar.gz.enc")
