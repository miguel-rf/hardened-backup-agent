"""Backward-compatible wrapper invoking 'backup-agent restore'."""

from __future__ import annotations

import sys

from backup_agent.cli import main

if __name__ == "__main__":
    sys.exit(main(["restore", *sys.argv[1:]]))
