"""Safe, size-bounded logging configuration for CLI worker operations."""
from __future__ import annotations

import logging
import os
from logging.handlers import RotatingFileHandler
from pathlib import Path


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
