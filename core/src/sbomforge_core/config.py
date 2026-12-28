"""Project configuration loader for `sbomforge.yaml`."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from sbomforge_core.models import Severity

DEFAULT_EXCLUDES: list[str] = [
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    "target",
    ".next",
    ".tox",
]


class PolicyConfig(BaseModel):
    fail_on_severity: Severity | None = None
    license_allow: list[str] = Field(default_factory=list)
    license_deny: list[str] = Field(default_factory=list)


class SbomForgeConfig(BaseModel):
    organization: str | None = None
    supplier: str = "NOASSERTION"
    author: str = "SBOMForge"
    internal_namespaces: list[str] = Field(default_factory=list)
    internal_registries: list[str] = Field(default_factory=list)
    exclude_paths: list[str] = Field(default_factory=lambda: list(DEFAULT_EXCLUDES))
    policy: PolicyConfig = Field(default_factory=PolicyConfig)

    def is_internal_name(self, name: str, namespace: str | None = None) -> bool:
        """Return True if a component name/namespace matches configured internal namespaces."""
        full = f"{namespace}/{name}" if namespace else name
        candidates = (name.lower(), full.lower())
        if namespace:
            candidates = (name.lower(), namespace.lower(), full.lower(), f"@{namespace}/{name}".lower())
        for prefix in self.internal_namespaces:
            p = prefix.strip().lower()
            if not p:
                continue
            p_norm = p.replace("_", "-")
            for c in candidates:
                c_norm = c.replace("_", "-")
                if c == p or c.startswith(p) or c_norm == p_norm or c_norm.startswith(p_norm):
                    return True
        return False

    def is_internal_registry(self, url: str | None) -> bool:
        if not url:
            return False
        low = url.lower()
        return any(reg.strip().lower() in low for reg in self.internal_registries if reg.strip())


def load_config(project_root: Path, config_path: Path | None = None) -> SbomForgeConfig:
    """Load `sbomforge.yaml` from an explicit path or the scanned project root."""
    candidate = config_path if config_path is not None else project_root / "sbomforge.yaml"
    if not candidate.exists():
        # Also accept .yml fallback when no explicit path was given
        if config_path is None:
            yml_alt = project_root / "sbomforge.yml"
            if yml_alt.exists():
                candidate = yml_alt
            else:
                return SbomForgeConfig()
        else:
            raise FileNotFoundError(f"Config file not found: {config_path}")

    raw = yaml.safe_load(candidate.read_text(encoding="utf-8"))
    if raw is None:
        return SbomForgeConfig()
    if not isinstance(raw, dict):
        raise ValueError(f"Invalid sbomforge config (expected mapping): {candidate}")
    return SbomForgeConfig.model_validate(raw)
