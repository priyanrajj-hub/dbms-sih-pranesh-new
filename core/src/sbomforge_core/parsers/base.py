"""Uniform plugin interface for all ecosystem manifest and lockfile parsers."""

from __future__ import annotations

import base64
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

from packageurl import PackageURL

from sbomforge_core.config import SbomForgeConfig
from sbomforge_core.models import (
    CompletenessIssue,
    Component,
    DependencyEdge,
    HashInfo,
)


@dataclass(slots=True)
class ParseContext:
    project_root: Path
    file_path: Path
    config: SbomForgeConfig
    all_files: set[Path] = field(default_factory=set)

    @property
    def rel_posix(self) -> str:
        return self.file_path.relative_to(self.project_root).as_posix()


@dataclass(slots=True)
class ParseResult:
    ecosystem: str
    is_lockfile: bool
    components: list[Component] = field(default_factory=list)
    edges: list[DependencyEdge] = field(default_factory=list)
    issues: list[CompletenessIssue] = field(default_factory=list)
    root_name: str | None = None
    root_version: str | None = None
    root_license: str | None = None
    workspace_members: set[str] = field(default_factory=set)


class ParserPlugin(ABC):
    """Base contract for every manifest/lockfile parser."""

    name: str
    ecosystem: str
    is_lockfile: bool = False
    priority: int = 10  # Higher value wins (lockfiles use >= 50, manifests use 10-30)

    @abstractmethod
    def match(self, path: Path) -> bool:
        """Return True if this parser handles `path`."""

    @abstractmethod
    def parse(self, ctx: ParseContext) -> ParseResult:
        """Parse `ctx.file_path` strictly without executing project code."""


def make_purl(
    purl_type: str,
    name: str,
    version: str | None = None,
    namespace: str | None = None,
    qualifiers: dict[str, str] | None = None,
) -> str:
    """Build a canonical PackageURL string."""
    clean_qualifiers = {k: v for k, v in (qualifiers or {}).items() if v} or None
    return PackageURL(
        type=purl_type,
        namespace=namespace or None,
        name=name,
        version=version or None,
        qualifiers=clean_qualifiers,
    ).to_string()


def canonical_key(
    ecosystem: str,
    name: str,
    version: str | None = None,
    namespace: str | None = None,
) -> str:
    """Stable deduplication key for a dependency."""
    ns = f"{namespace.lower()}/" if namespace else ""
    ver = version or "UNKNOWN"
    return f"{ecosystem.lower()}:{ns}{name.lower()}@{ver}"


def parse_sri_integrity(integrity: str | None) -> list[HashInfo]:
    """Decode an SRI integrity string (e.g. `sha512-...`, `sha256-...`) into HashInfo entries."""
    if not integrity:
        return []
    alg_map = {
        "sha512": "SHA-512",
        "sha384": "SHA-384",
        "sha256": "SHA-256",
        "sha1": "SHA-1",
    }
    hashes: list[HashInfo] = []
    for token in integrity.strip().split():
        if "-" not in token:
            continue
        alg_raw, b64_val = token.split("-", 1)
        alg = alg_map.get(alg_raw.lower())
        if not alg:
            continue
        try:
            padded = b64_val + "=" * (-len(b64_val) % 4)
            hex_digest = base64.b64decode(padded, validate=True).hex()
        except (ValueError, TypeError) as exc:
            logging.getLogger(__name__).debug("Skipping invalid SRI digest %r: %s", token, exc)
            continue
        hashes.append(HashInfo(algorithm=alg, value=hex_digest))
    return hashes


def parse_prefixed_hash(raw: str | None) -> HashInfo | None:
    """Parse `sha256:hex` or `sha256-hex` or `sha512:...` hash strings."""
    if not raw:
        return None
    s = raw.strip()
    sep = ":" if ":" in s else ("-" if "-" in s else "")
    if not sep:
        return None
    alg_raw, val = s.split(sep, 1)
    alg_map = {
        "sha256": "SHA-256",
        "sha512": "SHA-512",
        "sha384": "SHA-384",
        "sha1": "SHA-1",
        "md5": "MD5",
    }
    alg = alg_map.get(alg_raw.lower())
    if not alg:
        return None
    cleaned = val.strip().lower()
    if all(ch in "0123456789abcdef" for ch in cleaned) and cleaned:
        return HashInfo(algorithm=alg, value=cleaned)
    return None
