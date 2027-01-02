"""Environment-driven settings for the SBOMForge REST API (zero hardcoded secrets)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if not raw:
        return default
    return int(raw)


def _env_origins() -> list[str]:
    raw = os.environ.get("SBOMFORGE_CORS_ORIGINS", "http://localhost:5173,http://localhost:8088,http://localhost:8080,http://127.0.0.1:5173")
    return [o.strip() for o in raw.split(",") if o.strip()]


def _default_db_url() -> str:
    env_url = os.environ.get("SBOMFORGE_DATABASE_URL") or os.environ.get("DATABASE_URL")
    if env_url:
        return env_url
    if os.environ.get("VERCEL"):
        return "sqlite:////tmp/sbomforge.db"  # noqa: S108 - Vercel serverless only allows writes in /tmp
    return "sqlite:///./data/sbomforge.db"


@dataclass(slots=True)
class ApiSettings:
    api_key: str = field(default_factory=lambda: os.environ.get("SBOMFORGE_API_KEY", ""))
    auth_required: bool = field(default_factory=lambda: os.environ.get("SBOMFORGE_AUTH_REQUIRED", "true").lower() not in {"0", "false", "no"})
    database_url: str = field(default_factory=_default_db_url)
    max_upload_bytes: int = field(default_factory=lambda: _env_int("SBOMFORGE_MAX_UPLOAD_MB", 50) * 1024 * 1024)
    max_uncompressed_bytes: int = field(default_factory=lambda: _env_int("SBOMFORGE_MAX_UNCOMPRESSED_MB", 200) * 1024 * 1024)
    max_files: int = field(default_factory=lambda: _env_int("SBOMFORGE_MAX_FILES", 10_000))
    max_compression_ratio: int = field(default_factory=lambda: _env_int("SBOMFORGE_MAX_COMPRESSION_RATIO", 100))
    scan_timeout_sec: int = field(default_factory=lambda: _env_int("SBOMFORGE_SCAN_TIMEOUT_SEC", 120))
    git_timeout_sec: int = field(default_factory=lambda: _env_int("SBOMFORGE_GIT_TIMEOUT_SEC", 60))
    rate_limit_per_min: int = field(default_factory=lambda: _env_int("SBOMFORGE_RATE_LIMIT_PER_MIN", 30))
    cors_origins: list[str] = field(default_factory=_env_origins)
    osv_cache_ttl_sec: int = field(default_factory=lambda: _env_int("SBOMFORGE_OSV_CACHE_TTL", 86_400))
    ai_provider: str = field(default_factory=lambda: os.environ.get("SBOMFORGE_AI_PROVIDER", ""))
    ai_url: str = field(default_factory=lambda: os.environ.get("SBOMFORGE_AI_URL", ""))
    ai_model: str = field(default_factory=lambda: os.environ.get("SBOMFORGE_AI_MODEL", ""))
    ai_api_key: str = field(default_factory=lambda: os.environ.get("SBOMFORGE_AI_API_KEY", ""))
    allow_local_ai: bool = field(default_factory=lambda: os.environ.get("SBOMFORGE_ALLOW_LOCAL_AI", "").lower() in {"1", "true", "yes"})
