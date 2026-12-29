"""Security tests for Tar-Slip (CWE-22) and symlink escape prevention."""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest

from backup_agent.archive import UnsafeArchiveError, create_tar_gz, safe_extract_tar_gz


def test_create_and_safe_extract_roundtrip(tmp_path: Path) -> None:
    src = tmp_path / "source_data"
    (src / "nested").mkdir(parents=True)
    (src / "nested" / "ledger.txt").write_text("synthetic-record", encoding="utf-8")

    archive = tmp_path / "out.tar.gz"
    create_tar_gz(src, archive)

    dest = tmp_path / "restored"
    members = safe_extract_tar_gz(archive, dest)
    assert any(m.endswith("ledger.txt") for m in members)
    restored_text = (dest / "source_data" / "nested" / "ledger.txt").read_text(encoding="utf-8")
    assert restored_text == "synthetic-record"


def test_safe_extract_blocks_tar_slip_traversal(tmp_path: Path) -> None:
    malicious_tar = tmp_path / "tar_slip.tar.gz"
    with tarfile.open(malicious_tar, "w:gz") as tar:
        payload = b"pwned"
        info = tarfile.TarInfo(name="../../escaped.txt")
        info.size = len(payload)
        tar.addfile(info, io.BytesIO(payload))

    dest = tmp_path / "extract_here"
    with pytest.raises(UnsafeArchiveError):
        safe_extract_tar_gz(malicious_tar, dest)

    assert not (tmp_path / "escaped.txt").exists()


def test_safe_extract_blocks_symlinks_and_absolute_paths(tmp_path: Path) -> None:
    symlink_tar = tmp_path / "symlink.tar.gz"
    with tarfile.open(symlink_tar, "w:gz") as tar:
        info = tarfile.TarInfo(name="evil_link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        tar.addfile(info)

    with pytest.raises(UnsafeArchiveError):
        safe_extract_tar_gz(symlink_tar, tmp_path / "out_sym")

    abs_tar = tmp_path / "absolute.tar.gz"
    with tarfile.open(abs_tar, "w:gz") as tar:
        data = b"nope"
        info = tarfile.TarInfo(name="/tmp/absolute.txt")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))

    with pytest.raises(UnsafeArchiveError):
        safe_extract_tar_gz(abs_tar, tmp_path / "out_abs")
