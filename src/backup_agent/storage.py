"""AWS S3 storage transport with pagination, SSE/KMS enforcement, and SHA-256 metadata."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import boto3

BACKUP_SUFFIX = ".tar.gz.enc"
META_SHA256 = "sha256"
META_CIPHER = "cipher"
CIPHER_ID = "aes-256-gcm-hba2"


@dataclass(frozen=True)
class BackupObject:
    key: str
    last_modified: datetime
    size: int


class S3VaultStorage:
    """Thin, testable S3 transport layer for encrypted backup objects."""

    def __init__(
        self,
        bucket: str,
        region: str = "eu-north-1",
        *,
        s3_client: Any | None = None,
    ) -> None:
        if not bucket or not bucket.strip():
            raise ValueError("AWS bucket name must be non-empty")
        self.bucket = bucket.strip()
        self.region = region
        self._s3 = s3_client if s3_client is not None else boto3.client("s3", region_name=region)

    def upload_backup(
        self,
        local_path: Path,
        object_key: str,
        *,
        sha256_hex: str,
        kms_key_id: str | None = None,
    ) -> None:
        """Upload encrypted payload with mandatory Server-Side Encryption and SHA-256 metadata."""
        extra_args: dict[str, Any] = {
            "Metadata": {
                META_SHA256: sha256_hex,
                META_CIPHER: CIPHER_ID,
            },
        }
        if kms_key_id:
            extra_args["ServerSideEncryption"] = "aws:kms"
            extra_args["SSEKMSKeyId"] = kms_key_id
        else:
            extra_args["ServerSideEncryption"] = "AES256"

        self._s3.upload_file(str(local_path), self.bucket, object_key, ExtraArgs=extra_args)

    def list_backups(self, prefix: str = "backups/") -> list[BackupObject]:
        """List all encrypted backup objects across all S3 pages, newest first."""
        paginator = self._s3.get_paginator("list_objects_v2")
        found: list[BackupObject] = []
        for page in paginator.paginate(Bucket=self.bucket, Prefix=prefix):
            for item in page.get("Contents", []):
                key = str(item["Key"])
                if key.endswith(BACKUP_SUFFIX):
                    found.append(
                        BackupObject(
                            key=key,
                            last_modified=item["LastModified"],
                            size=int(item.get("Size", 0)),
                        )
                    )
        found.sort(key=lambda obj: obj.last_modified, reverse=True)
        return found

    def find_latest_backup(self, prefix: str = "backups/") -> BackupObject | None:
        """Return the most recent encrypted backup object under prefix, or None."""
        backups = self.list_backups(prefix=prefix)
        return backups[0] if backups else None

    def download_backup(self, object_key: str, local_dest: Path) -> dict[str, str]:
        """Download object_key into an isolated local path and return its S3 metadata."""
        head = self._s3.head_object(Bucket=self.bucket, Key=object_key)
        metadata = {str(k).lower(): str(v) for k, v in head.get("Metadata", {}).items()}
        self._s3.download_file(self.bucket, object_key, str(local_dest))
        return metadata
