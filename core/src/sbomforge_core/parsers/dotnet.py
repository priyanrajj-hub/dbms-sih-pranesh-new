"""DotNet/NuGet ecosystem parsers: packages.lock.json and *.csproj (safe defusedxml)."""

from __future__ import annotations

import base64
import json
from pathlib import Path

from defusedxml import ElementTree as SafeET

from sbomforge_core.models import (
    CompletenessIssue,
    Component,
    Confidence,
    DependencyEdge,
    Evidence,
    HashInfo,
    Origin,
    Scope,
)
from sbomforge_core.parsers.base import (
    ParseContext,
    ParseResult,
    ParserPlugin,
    canonical_key,
    make_purl,
)


def _decode_nuget_content_hash(b64_val: str | None) -> list[HashInfo]:
    if not b64_val:
        return []
    try:
        raw = base64.b64decode(b64_val.strip(), validate=True)
        if len(raw) == 64:
            return [HashInfo(algorithm="SHA-512", value=raw.hex())]
        if len(raw) == 32:
            return [HashInfo(algorithm="SHA-256", value=raw.hex())]
    except Exception:
        return []
    return []


class PackagesLockJsonParser(ParserPlugin):
    name = "dotnet-packages-lock"
    ecosystem = "nuget"
    is_lockfile = True
    priority = 80

    def match(self, path: Path) -> bool:
        return path.name == "packages.lock.json"

    def parse(self, ctx: ParseContext) -> ParseResult:
        result = ParseResult(ecosystem="nuget", is_lockfile=True)
        data = json.loads(ctx.file_path.read_text(encoding="utf-8"))
        deps_root = data.get("dependencies") or {}
        if not isinstance(deps_root, dict):
            return result

        comp_by_key: dict[str, Component] = {}
        key_by_name: dict[str, str] = {}
        raw_edges: list[tuple[str, str]] = []

        for _tfm, pkgs in deps_root.items():
            if not isinstance(pkgs, dict):
                continue
            for pkg_name, meta in pkgs.items():
                if not isinstance(meta, dict):
                    continue
                kind = str(meta.get("type") or "").lower()
                is_project = kind == "project"
                version = str(meta["resolved"]) if meta.get("resolved") else None
                if is_project:
                    result.workspace_members.add(pkg_name)
                origin = Origin.FIRST_PARTY if (
                    is_project or ctx.config.is_internal_name(pkg_name)
                ) else Origin.THIRD_PARTY
                key = canonical_key("nuget", pkg_name, version)
                key_by_name[pkg_name.lower()] = key
                if key not in comp_by_key:
                    comp_by_key[key] = Component(
                        key=key,
                        name=pkg_name,
                        version=version,
                        ecosystem="nuget",
                        purl=make_purl("nuget", pkg_name, version),
                        origin=origin,
                        scope=Scope.RUNTIME,
                        is_direct=kind == "direct" or is_project,
                        hashes=_decode_nuget_content_hash(meta.get("contentHash")),
                        evidence=[
                            Evidence(
                                file=ctx.rel_posix,
                                method="lockfile",
                                detail=f"packages.lock.json ({_tfm}) {pkg_name}@{version or 'local'} [{kind or 'unknown'}]",
                            )
                        ],
                        confidence=Confidence.HIGH,
                        incomplete=version is None and not is_project,
                    )
                for child_name in meta.get("dependencies") or {}:
                    raw_edges.append((key, child_name.lower()))

        for parent_key, child_low in raw_edges:
            child_key = key_by_name.get(child_low)
            if child_key and child_key != parent_key:
                result.edges.append(DependencyEdge(parent=parent_key, child=child_key, scope=Scope.RUNTIME))
        result.components = list(comp_by_key.values())
        return result


class CsprojParser(ParserPlugin):
    name = "dotnet-csproj"
    ecosystem = "nuget"
    is_lockfile = False
    priority = 15

    def match(self, path: Path) -> bool:
        return path.suffix.lower() == ".csproj"

    def parse(self, ctx: ParseContext) -> ParseResult:
        result = ParseResult(ecosystem="nuget", is_lockfile=False)
        result.root_name = ctx.file_path.stem
        tree = SafeET.parse(ctx.file_path)
        root = tree.getroot()
        if root is None:
            return result

        has_missing_ver = False
        for elem in root.iter():
            tag = elem.tag.rsplit("}", 1)[-1]
            if tag == "PackageReference":
                pkg_id = elem.attrib.get("Include") or elem.attrib.get("Update")
                if not pkg_id:
                    continue
                ver = elem.attrib.get("Version")
                if ver is None:
                    for ch in elem:
                        if ch.tag.rsplit("}", 1)[-1] == "Version" and ch.text:
                            ver = ch.text.strip()
                is_incomplete = not ver or any(ch in ver for ch in ("*", "[", "(", "$"))
                if is_incomplete:
                    has_missing_ver = True
                version = None if is_incomplete else ver.strip()
                origin = Origin.FIRST_PARTY if ctx.config.is_internal_name(pkg_id) else Origin.THIRD_PARTY
                result.components.append(
                    Component(
                        key=canonical_key("nuget", pkg_id, version),
                        name=pkg_id,
                        version=version,
                        version_constraint=ver if is_incomplete else None,
                        ecosystem="nuget",
                        purl=make_purl("nuget", pkg_id, version),
                        origin=origin,
                        scope=Scope.RUNTIME,
                        is_direct=True,
                        evidence=[
                            Evidence(
                                file=ctx.rel_posix,
                                method="manifest",
                                detail=f"{ctx.file_path.name} PackageReference {pkg_id} {ver or 'unspecified'}",
                            )
                        ],
                        confidence=Confidence.MEDIUM if version else Confidence.LOW,
                        incomplete=is_incomplete,
                    )
                )
        if has_missing_ver or result.components:
            result.issues.append(
                CompletenessIssue(
                    file=ctx.rel_posix,
                    ecosystem="nuget",
                    reason="csproj lists direct NuGet references only; enable RestorePackagesWithLockFile and scan packages.lock.json for transitive deps.",
                )
            )
        return result


DOTNET_PARSERS: list[ParserPlugin] = [
    PackagesLockJsonParser(),
    CsprojParser(),
]
