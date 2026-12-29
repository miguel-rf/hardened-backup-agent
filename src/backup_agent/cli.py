"""Command-line interface for hardened-backup-agent (keygen, backup, restore, list)."""

from __future__ import annotations

import argparse
import logging
import os
import sys
import tempfile
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from dotenv import load_dotenv

from backup_agent.archive import create_tar_gz, safe_extract_tar_gz
from backup_agent.crypto import (
    CryptoError,
    decrypt_file,
    encrypt_file,
    generate_key_file,
    load_key_file,
    sha256_file,
)
from backup_agent.storage import BACKUP_SUFFIX, META_SHA256, S3VaultStorage

logger = logging.getLogger("backup_agent")


def _default_key_path() -> Path:
    return Path(os.getenv("BACKUP_KEY_FILE", "./backup_key.key"))


def run_backup(
    *,
    source_dir: Path,
    key_path: Path,
    storage: S3VaultStorage,
    prefix: str = "backups/",
    kms_key_id: str | None = None,
    enforce_posix_mode: bool = True,
) -> tuple[str, str]:
    """Compress, AES-256-GCM encrypt, and upload source_dir using zero persistent temp files."""
    key = load_key_file(key_path, enforce_posix_mode=enforce_posix_mode)
    clean_prefix = prefix.lstrip("/")
    if clean_prefix and not clean_prefix.endswith("/"):
        clean_prefix += "/"

    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    object_name = f"backup_{timestamp}{BACKUP_SUFFIX}"
    object_key = f"{clean_prefix}{object_name}"
    aad = object_name.encode("utf-8")

    with tempfile.TemporaryDirectory(prefix="hba-backup-") as tmp:
        tmp_dir = Path(tmp)
        archive_path = tmp_dir / "payload.tar.gz"
        encrypted_path = tmp_dir / "payload.tar.gz.enc"

        logger.info("Creating tar.gz archive from %s", source_dir)
        create_tar_gz(source_dir, archive_path)

        logger.info("Encrypting archive with AES-256-GCM (AAD=%s)", object_name)
        digest = encrypt_file(archive_path, encrypted_path, key, aad=aad)
        archive_path.unlink(missing_ok=True)

        logger.info("Uploading %s (sha256=%s) to s3://%s", object_key, digest[:12], storage.bucket)
        storage.upload_backup(
            encrypted_path,
            object_key,
            sha256_hex=digest,
            kms_key_id=kms_key_id,
        )

    return object_key, digest


def run_restore(
    *,
    dest_dir: Path,
    key_path: Path,
    storage: S3VaultStorage,
    object_key: str | None = None,
    prefix: str = "backups/",
    enforce_posix_mode: bool = True,
) -> list[str]:
    """Download, verify SHA-256 + AES-256-GCM + AAD, and safely extract a backup archive."""
    key = load_key_file(key_path, enforce_posix_mode=enforce_posix_mode)

    target_key = object_key
    if not target_key:
        latest = storage.find_latest_backup(prefix=prefix)
        if latest is None:
            raise FileNotFoundError(
                f"No encrypted backups (*{BACKUP_SUFFIX}) found in s3://{storage.bucket}/{prefix}"
            )
        target_key = latest.key

    object_name = Path(target_key).name
    aad = object_name.encode("utf-8")

    with tempfile.TemporaryDirectory(prefix="hba-restore-") as tmp:
        tmp_dir = Path(tmp)
        encrypted_path = tmp_dir / "downloaded.tar.gz.enc"
        decrypted_path = tmp_dir / "decrypted.tar.gz"

        logger.info("Downloading s3://%s/%s", storage.bucket, target_key)
        metadata = storage.download_backup(target_key, encrypted_path)

        expected_sha = metadata.get(META_SHA256)
        if expected_sha:
            actual_sha = sha256_file(encrypted_path)
            if actual_sha != expected_sha:
                raise CryptoError(
                    f"Ciphertext SHA-256 mismatch for '{target_key}': "
                    f"expected {expected_sha}, got {actual_sha}"
                )

        logger.info("Decrypting %s with AES-256-GCM", object_name)
        decrypt_file(encrypted_path, decrypted_path, key, aad=aad)

        logger.info("Safely extracting archive into %s", dest_dir)
        return safe_extract_tar_gz(decrypted_path, dest_dir)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="backup-agent",
        description="Hardened client-side AES-256-GCM backup and restore agent for AWS S3 vaults.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_keygen = sub.add_parser("keygen", help="Generate a 256-bit key file (0600, no overwrite)")
    p_keygen.add_argument("--key-file", type=Path, default=_default_key_path())

    p_backup = sub.add_parser("backup", help="Compress, encrypt, and upload a directory to S3")
    p_backup.add_argument(
        "--source",
        type=Path,
        default=Path(os.getenv("BACKUP_SOURCE_DIR", "./data_to_backup")),
    )
    p_backup.add_argument("--bucket", default=os.getenv("AWS_BUCKET_NAME", ""))
    p_backup.add_argument("--region", default=os.getenv("AWS_REGION", "eu-north-1"))
    p_backup.add_argument("--prefix", default=os.getenv("BACKUP_S3_PREFIX", "backups/"))
    p_backup.add_argument("--key-file", type=Path, default=_default_key_path())
    p_backup.add_argument("--kms-key-id", default=os.getenv("AWS_KMS_KEY_ID"))

    p_restore = sub.add_parser("restore", help="Download, verify, decrypt, and extract a backup")
    p_restore.add_argument("--bucket", default=os.getenv("AWS_BUCKET_NAME", ""))
    p_restore.add_argument("--region", default=os.getenv("AWS_REGION", "eu-north-1"))
    p_restore.add_argument("--prefix", default=os.getenv("BACKUP_S3_PREFIX", "backups/"))
    p_restore.add_argument("--object-key", default=None)
    p_restore.add_argument("--dest", type=Path, default=Path("./restored_data"))
    p_restore.add_argument("--key-file", type=Path, default=_default_key_path())

    p_list = sub.add_parser("list", help="List available encrypted backups in S3")
    p_list.add_argument("--bucket", default=os.getenv("AWS_BUCKET_NAME", ""))
    p_list.add_argument("--region", default=os.getenv("AWS_REGION", "eu-north-1"))
    p_list.add_argument("--prefix", default=os.getenv("BACKUP_S3_PREFIX", "backups/"))

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    load_dotenv()
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "keygen":
            path = generate_key_file(args.key_file)
            logger.info("Generated 256-bit key file at %s (mode 0600)", path)
            return 0

        storage = S3VaultStorage(bucket=args.bucket, region=args.region)

        if args.command == "backup":
            key_obj, digest = run_backup(
                source_dir=args.source,
                key_path=args.key_file,
                storage=storage,
                prefix=args.prefix,
                kms_key_id=args.kms_key_id,
            )
            logger.info(
                "Backup uploaded successfully: s3://%s/%s (%s)",
                args.bucket,
                key_obj,
                digest,
            )
            return 0

        if args.command == "restore":
            members = run_restore(
                dest_dir=args.dest,
                key_path=args.key_file,
                storage=storage,
                object_key=args.object_key,
                prefix=args.prefix,
            )
            logger.info("Restored %d entries cleanly into %s", len(members), args.dest)
            return 0

        if args.command == "list":
            items = storage.list_backups(prefix=args.prefix)
            for item in items:
                print(f"{item.last_modified.isoformat()}\t{item.size}\t{item.key}")
            return 0
    except Exception as exc:
        logger.error("Operation failed: %s", exc)
        return 1

    return 2


if __name__ == "__main__":
    sys.exit(main())
