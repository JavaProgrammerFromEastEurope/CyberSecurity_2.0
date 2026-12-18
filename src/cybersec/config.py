"""Application configuration and local paths."""
from __future__ import annotations

import os
from pathlib import Path


def configured_data_dir() -> Path:
    """Resolve the configured location without creating state."""
    configured = os.environ.get("CYBERSEC_HOME")
    return Path(configured).expanduser() if configured else Path.cwd() / ".cybersec"


def data_dir() -> Path:
    """Return the local state directory, honoring CYBERSEC_HOME if set."""
    path = configured_data_dir()
    path.mkdir(parents=True, exist_ok=True)
    return path


def database_path() -> Path:
    return data_dir() / "cybersec.db"
