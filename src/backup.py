"""Backward-compatible wrapper invoking 'backup-agent backup'."""

from __future__ import annotations

import sys

from backup_agent.cli import main

if __name__ == "__main__":
    sys.exit(main(["backup", *sys.argv[1:]]))
