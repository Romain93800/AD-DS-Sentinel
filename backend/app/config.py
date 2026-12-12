"""Application configuration.

Every value can be overridden with an environment variable prefixed ``ADS_``
(e.g. ``ADS_DATABASE_URL``). No Active Directory credential is ever configured
here: live collection runs under the Windows identity of the backend service.
"""
from __future__ import annotations

import os
import secrets
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_DIR = BACKEND_DIR.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ADS_", env_file=".env", extra="ignore")

    data_dir: Path = BACKEND_DIR / "data"
    database_url: str = ""  # defaults to sqlite file in data_dir
    collector_dir: Path = PROJECT_DIR / "collector"

    jwt_secret: str = ""  # generated and persisted (0600) in data_dir if empty
    jwt_ttl_minutes: int = 480
    jwt_algorithm: str = "HS256"

    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]

    # PowerShell engine
    powershell_path: str = ""  # auto-detected (pwsh, then powershell.exe) when empty
    collector_timeout_seconds: int = 3600
    remediation_timeout_seconds: int = 600
    diagnostic_timeout_seconds: int = 120

    max_snapshot_bytes: int = 512 * 1024 * 1024

    @property
    def snapshots_dir(self) -> Path:
        return self.data_dir / "snapshots"

    @property
    def runs_dir(self) -> Path:
        return self.data_dir / "runs"

    def resolved_database_url(self) -> str:
        return self.database_url or f"sqlite:///{self.data_dir / 'adsentinel.db'}"

    def resolved_jwt_secret(self) -> str:
        if self.jwt_secret:
            return self.jwt_secret
        path = self.data_dir / ".jwt_secret"
        if path.exists():
            return path.read_text().strip()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        value = secrets.token_urlsafe(64)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(value)
        return value


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    for d in (s.data_dir, s.snapshots_dir, s.runs_dir):
        d.mkdir(parents=True, exist_ok=True)
    return s
