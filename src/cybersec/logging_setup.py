"""Safe, size-bounded logging configuration for CLI worker operations."""
from __future__ import annotations

import logging
import os
import stat
from logging.handlers import RotatingFileHandler
from pathlib import Path

from cybersec.config import configured_data_dir


def _validate_rotation_paths(path: Path, backups: int) -> None:
    """Check all configured rotation slots before creating directories or files.

    Static path and hardlink checks only; not a race-proof kernel boundary.
    A log file must be a distinct regular file, never a protected DB/journal.
    """
    db = configured_data_dir() / "cybersec.db"
    protected = (db, *(Path(str(db) + ext) for ext in ("-wal", "-shm", "-journal")))
    slots = (path, *(Path(str(path) + f".{i}") for i in range(1, backups + 1)))
    resolved = set()
    for slot in slots:
        if slot.is_symlink():
            raise ValueError("Log destination or backup must not be a symbolic link")
        actual = slot.resolve()
        if actual in resolved:
            raise ValueError("Log destinations must be distinct")
        resolved.add(actual)
        for target in protected:
            other = target.resolve()
            if actual == other or actual in other.parents or other in actual.parents:
                raise ValueError("Log destination or backup overlaps database or journal")
        if slot.exists():
            info = slot.stat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("Log destination or backup must be a single-link regular file")
        for parent in slot.parents:
            if parent.exists() and not parent.is_dir():
                raise ValueError("Log destination parent must be a directory")


def configure_logging() -> None:
    """Validate settings before mutation; keep existing valid configuration idempotent."""
    logger = logging.getLogger("cybersec")
    if getattr(logger, "_cybersec_configured", False):
        return
    filename = os.environ.get("CYBERSEC_LOG_FILE", "").strip()
    file_handler = None
    if filename:
        try:
            max_bytes = int(os.environ.get("CYBERSEC_LOG_MAX_BYTES", str(5 * 1024 * 1024)))
            backups = int(os.environ.get("CYBERSEC_LOG_BACKUPS", "3"))
        except ValueError as exc:
            raise ValueError("CYBERSEC_LOG_MAX_BYTES and CYBERSEC_LOG_BACKUPS must be integers") from exc
        if not 1024 <= max_bytes <= 100 * 1024 * 1024:
            raise ValueError("CYBERSEC_LOG_MAX_BYTES must be between 1024 and 104857600")
        if not 1 <= backups <= 20:
            raise ValueError("CYBERSEC_LOG_BACKUPS must be between 1 and 20")
        path = Path(filename).expanduser()
        _validate_rotation_paths(path, backups)
        path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(path, maxBytes=max_bytes, backupCount=backups, encoding="utf-8")
    formatter = logging.Formatter("%(message)s")
    stream = logging.StreamHandler()
    stream.setFormatter(formatter)
    if file_handler is not None:
        file_handler.setFormatter(formatter)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.addHandler(stream)
    if file_handler is not None:
        logger.addHandler(file_handler)
    setattr(logger, "_cybersec_configured", True)
