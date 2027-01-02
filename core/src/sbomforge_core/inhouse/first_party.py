"""First-party module, service, and monorepo sub-package detector with git & SHA-256 provenance."""

from __future__ import annotations

import hashlib
import json
import tomllib
from pathlib import Path

from defusedxml import ElementTree as SafeET

from sbomforge_core.config import SbomForgeConfig
from sbomforge_core.models import (
    Component,
    Confidence,
    Evidence,
    GitInfo,
    HashInfo,
    Origin,
    Scope,
)
from sbomforge_core.parsers.base import make_purl

_MODULE_MANIFESTS = {"pyproject.toml", "package.json", "go.mod", "pom.xml", "Cargo.toml"}
_WORKSPACE_PARENT_HINTS = {"packages", "services", "apps", "libs", "modules", "cmd", "internal"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _read_manifest_identity(path: Path) -> tuple[str | None, str | None, str]:
    """Return (name, version, ecosystem) from a first-party module manifest."""
    if path.name == "pyproject.toml":
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
            proj = data.get("project") or {}
            poetry = (data.get("tool") or {}).get("poetry") or {}
            name = proj.get("name") or poetry.get("name")
            ver = proj.get("version") or poetry.get("version")
            return (str(name) if name else None, str(ver) if ver else None, "pypi")
        except Exception:
            return (None, None, "pypi")
    if path.name == "package.json":
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return (
                    str(data["name"]) if isinstance(data.get("name"), str) else None,
                    str(data["version"]) if isinstance(data.get("version"), str) else None,
                    "npm",
                )
        except Exception:
            return (None, None, "npm")
    if path.name == "go.mod":
        try:
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                s = line.strip()
                if s.startswith("module "):
                    return (s.split(None, 1)[1].strip().strip('"'), None, "golang")
        except Exception:
            return (None, None, "golang")
    if path.name == "Cargo.toml":
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
            pkg = data.get("package") or {}
            return (
                str(pkg["name"]) if pkg.get("name") else None,
                str(pkg["version"]) if isinstance(pkg.get("version"), str) else None,
                "cargo",
            )
        except Exception:
            return (None, None, "cargo")
    if path.name == "pom.xml":
        try:
            root = SafeET.parse(path).getroot()
            if root is None:
                return (None, None, "maven")
            aid: str | None = None
            ver: str | None = None
            parent_ver: str | None = None
            for child in root:
                tag = child.tag.rsplit("}", 1)[-1] if "}" in child.tag else child.tag
                if tag == "artifactId" and child.text and child.text.strip():
                    aid = child.text.strip()
                elif tag == "version" and child.text and child.text.strip():
                    ver = child.text.strip()
                elif tag == "parent":
                    for pchild in child:
                        ptag = pchild.tag.rsplit("}", 1)[-1] if "}" in pchild.tag else pchild.tag
                        if ptag == "version" and pchild.text and pchild.text.strip():
                            parent_ver = pchild.text.strip()
            return (aid, ver or parent_ver, "maven")
        except Exception:
            return (None, None, "maven")
    return (None, None, "generic")


def detect_first_party_modules(
    root: Path,
    files: list[Path],
    config: SbomForgeConfig,
    git_info: GitInfo,
) -> list[Component]:
    """Detect sub-packages, services, and monorepo modules inside the scanned repository."""
    found: list[Component] = []
    seen_dirs: set[Path] = set()

    for fpath in files:
        if fpath.name not in _MODULE_MANIFESTS:
            continue
        rel = fpath.relative_to(root)
        # Root manifest is already represented by root_component
        if len(rel.parts) == 1:
            continue
        # Only inspect realistic monorepo/service locations (depth <= 4)
        if len(rel.parts) > 4:
            continue
        mod_dir = fpath.parent
        if mod_dir in seen_dirs:
            continue
        parent_names = {p.lower() for p in rel.parts[:-1]}
        is_hinted = bool(parent_names & _WORKSPACE_PARENT_HINTS) or len(rel.parts) == 2
        if not is_hinted:
            continue

        name, version, eco = _read_manifest_identity(fpath)
        if not name:
            name = mod_dir.name
        digest = sha256_file(fpath)
        seen_dirs.add(mod_dir)

        props: dict[str, str] = {"module_path": mod_dir.relative_to(root).as_posix()}
        if git_info.commit:
            props["git_commit"] = git_info.commit
        if git_info.remote_url:
            props["git_remote"] = git_info.remote_url
        if git_info.branch:
            props["git_branch"] = git_info.branch

        key = f"firstparty:{eco}:{name.lower()}@{version or 'local'}"
        found.append(
            Component(
                key=key,
                name=name,
                version=version or (git_info.commit[:12] if git_info.commit else None),
                ecosystem=eco,
                purl=make_purl("generic", name, version or (git_info.commit[:12] if git_info.commit else None)),
                origin=Origin.FIRST_PARTY,
                scope=Scope.RUNTIME,
                is_direct=True,
                supplier=config.supplier if config.supplier != "NOASSERTION" else None,
                hashes=[HashInfo(algorithm="SHA-256", value=digest)],
                evidence=[
                    Evidence(
                        file=rel.as_posix(),
                        method="git_module",
                        detail=f"First-party module in {mod_dir.relative_to(root).as_posix()}"
                        + (f" (git {git_info.commit[:12]})" if git_info.commit else ""),
                    )
                ],
                confidence=Confidence.HIGH,
                incomplete=False,
                properties=props,
            )
        )
    return found
