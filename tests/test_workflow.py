"""End-to-end mocked S3 backup/restore workflow, pagination, and tamper verification tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from backup_agent.cli import run_backup, run_restore
from backup_agent.crypto import CryptoError, generate_key_file
from backup_agent.storage import META_SHA256, S3VaultStorage


class _FakePaginator:
    def __init__(self, pages: list[dict[str, Any]]) -> None:
        self._pages = pages

    def paginate(self, **_kwargs: Any) -> list[dict[str, Any]]:
        return self._pages


class _FakeS3Client:
    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}
        self.metadata: dict[str, dict[str, str]] = {}
        self.extra_args_seen: list[dict[str, Any]] = []
        self.timestamps: dict[str, datetime] = {}

    def upload_file(
        self,
        filename: str,
        _bucket: str,
        key: str,
        ExtraArgs: dict[str, Any] | None = None,
    ) -> None:
        self.objects[key] = Path(filename).read_bytes()
        extra = ExtraArgs or {}
        self.extra_args_seen.append(extra)
        self.metadata[key] = dict(extra.get("Metadata", {}))
        self.timestamps[key] = datetime.now(UTC)

    def head_object(self, Bucket: str, Key: str) -> dict[str, Any]:
        del Bucket
        return {"Metadata": self.metadata[Key]}

    def download_file(self, Bucket: str, Key: str, Filename: str) -> None:
        del Bucket
        Path(Filename).write_bytes(self.objects[Key])

    def get_paginator(self, name: str) -> _FakePaginator:
        assert name == "list_objects_v2"
        # Split across 2 pages and include a non-backup object to verify filtering & pagination.
        entries = [
            {"Key": k, "LastModified": self.timestamps[k], "Size": len(v)}
            for k, v in self.objects.items()
        ]
        entries.append(
            {
                "Key": "backups/README.txt",
                "LastModified": datetime.now(UTC) + timedelta(minutes=5),
                "Size": 10,
            }
        )
        mid = max(1, len(entries) // 2)
        return _FakePaginator([{"Contents": entries[:mid]}, {"Contents": entries[mid:]}])


def test_full_backup_and_restore_cycle_with_kms_and_sha256_check(tmp_path: Path) -> None:
    key_file = tmp_path / "vault.key"
    generate_key_file(key_file)

    src_dir = tmp_path / "critical_data"
    src_dir.mkdir()
    (src_dir / "config.yaml").write_text("mode: hardened\n", encoding="utf-8")

    fake_s3 = _FakeS3Client()
    storage = S3VaultStorage(bucket="secure-vault-test", s3_client=fake_s3)

    obj_key, digest = run_backup(
        source_dir=src_dir,
        key_path=key_file,
        storage=storage,
        kms_key_id="arn:aws:kms:eu-north-1:111122223333:key/demo",
    )
    assert obj_key.startswith("backups/backup_")
    assert fake_s3.extra_args_seen[0]["ServerSideEncryption"] == "aws:kms"
    assert fake_s3.metadata[obj_key][META_SHA256] == digest

    restore_dir = tmp_path / "restored"
    extracted = run_restore(dest_dir=restore_dir, key_path=key_file, storage=storage)
    assert any(m.endswith("config.yaml") for m in extracted)
    restored = (restore_dir / "critical_data" / "config.yaml").read_text(encoding="utf-8")
    assert restored == "mode: hardened\n"

    # Corrupt object in S3 -> SHA-256 verification must fail before decryption.
    corrupted = bytearray(fake_s3.objects[obj_key])
    corrupted[0] ^= 0xFF
    fake_s3.objects[obj_key] = bytes(corrupted)
    with pytest.raises(CryptoError, match="SHA-256 mismatch"):
        run_restore(dest_dir=tmp_path / "restored_corrupt", key_path=key_file, storage=storage)
