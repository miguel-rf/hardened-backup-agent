"""Safe tar.gz archive creation and Tar-Slip-resistant extraction (CWE-22)."""

from __future__ import annotations

import tarfile
from pathlib import Path, PurePosixPath


class UnsafeArchiveError(Exception):
    """Raised when a tar archive contains path traversal, links, or special device files."""


def create_tar_gz(source_dir: Path, archive_path: Path) -> Path:
    """Compress source_dir into a tar.gz archive, skipping symlinks and special device files."""
    source_dir = source_dir.resolve()
    if not source_dir.is_dir():
        raise FileNotFoundError(f"Source directory '{source_dir}' does not exist or is not a dir")

    def _safe_filter(info: tarfile.TarInfo) -> tarfile.TarInfo | None:
        if info.issym() or info.islnk() or info.isdev() or info.isfifo():
            return None
        return info

    with tarfile.open(archive_path, "w:gz") as tar:
        tar.add(source_dir, arcname=source_dir.name, filter=_safe_filter)
    return archive_path


def _validate_member(member: tarfile.TarInfo, dest_root: Path) -> None:
    if member.issym() or member.islnk() or member.isdev() or member.isfifo():
        raise UnsafeArchiveError(
            f"Refusing to extract special/link member '{member.name}' (type={member.type!r})"
        )

    raw_name = member.name.replace("\\", "/")
    posix = PurePosixPath(raw_name)
    if posix.is_absolute() or raw_name.startswith("/") or ":" in raw_name:
        raise UnsafeArchiveError(f"Refusing absolute or drive-qualified path '{member.name}'")

    if ".." in posix.parts:
        raise UnsafeArchiveError(f"Refusing path traversal member '{member.name}'")

    target = (dest_root / Path(*posix.parts)).resolve()
    if not target.is_relative_to(dest_root):
        raise UnsafeArchiveError(
            f"Archive member '{member.name}' resolves outside destination '{dest_root}'"
        )


def safe_extract_tar_gz(archive_path: Path, dest_dir: Path) -> list[str]:
    """Validate all tar members against Tar-Slip/links, then extract using Python's data filter."""
    dest_root = dest_dir.resolve()
    dest_root.mkdir(parents=True, exist_ok=True)

    extracted: list[str] = []
    with tarfile.open(archive_path, "r:gz") as tar:
        members = tar.getmembers()
        for member in members:
            _validate_member(member, dest_root)
            extracted.append(member.name)
        tar.extractall(path=dest_root, members=members, filter="data")  # nosec B202

    return extracted
