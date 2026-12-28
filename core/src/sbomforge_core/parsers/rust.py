"""Rust ecosystem parsers: Cargo.lock and Cargo.toml."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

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

_EXACT_CARGO_VER_RE = re.compile(r"^=?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")


class CargoLockParser(ParserPlugin):
    name = "rust-cargo-lock"
    ecosystem = "cargo"
    is_lockfile = True
    priority = 80

    def match(self, path: Path) -> bool:
        return path.name == "Cargo.lock"

    def parse(self, ctx: ParseContext) -> ParseResult:
        result = ParseResult(ecosystem="cargo", is_lockfile=True)
        data = tomllib.loads(ctx.file_path.read_text(encoding="utf-8"))
        packages = data.get("package") or []

        key_by_name: dict[str, list[str]] = {}
        key_by_name_ver: dict[tuple[str, str], str] = {}
        entries: list[tuple[dict[str, object], Component]] = []

        for pkg in packages:
            if not isinstance(pkg, dict) or "name" not in pkg:
                continue
            name = str(pkg["name"])
            version = str(pkg["version"]) if pkg.get("version") is not None else None
            source = str(pkg.get("source") or "")
            checksum = str(pkg.get("checksum") or "")
            is_local = not source
            if is_local:
                result.workspace_members.add(name)
                if result.root_name is None:
                    result.root_name = name
                    result.root_version = version
            origin = Origin.FIRST_PARTY if (
                is_local or ctx.config.is_internal_name(name) or ctx.config.is_internal_registry(source)
            ) else Origin.THIRD_PARTY
            hashes = [HashInfo(algorithm="SHA-256", value=checksum.lower())] if len(checksum) == 64 else []
            key = canonical_key("cargo", name, version)
            key_by_name.setdefault(name, []).append(key)
            if version:
                key_by_name_ver[(name, version)] = key
            comp = Component(
                key=key,
                name=name,
                version=version,
                ecosystem="cargo",
                purl=make_purl("cargo", name, version),
                origin=origin,
                scope=Scope.RUNTIME,
                registry_url=source if source.startswith(("registry+", "git+")) else None,
                hashes=hashes,
                evidence=[
                    Evidence(
                        file=ctx.rel_posix,
                        method="lockfile",
                        detail=f"Cargo.lock [[package]] {name} {version or 'local'}",
                    )
                ],
                confidence=Confidence.HIGH,
                incomplete=version is None,
            )
            entries.append((pkg, comp))

        for pkg, comp in entries:
            for dep in pkg.get("dependencies") or []:
                if not isinstance(dep, str):
                    continue
                parts = dep.split()
                dname = parts[0]
                dver = parts[1] if len(parts) >= 2 else None
                child_key = key_by_name_ver.get((dname, dver)) if dver else None
                if child_key is None and dname in key_by_name:
                    child_key = key_by_name[dname][0]
                if child_key and child_key != comp.key:
                    result.edges.append(DependencyEdge(parent=comp.key, child=child_key, scope=Scope.RUNTIME))
            result.components.append(comp)
        return result


class CargoTomlParser(ParserPlugin):
    name = "rust-cargo-toml"
    ecosystem = "cargo"
    is_lockfile = False
    priority = 15

    def match(self, path: Path) -> bool:
        return path.name == "Cargo.toml"

    def parse(self, ctx: ParseContext) -> ParseResult:
        result = ParseResult(ecosystem="cargo", is_lockfile=False)
        data = tomllib.loads(ctx.file_path.read_text(encoding="utf-8"))
        pkg = data.get("package") or {}
        if isinstance(pkg.get("name"), str):
            result.root_name = pkg["name"]
            result.workspace_members.add(pkg["name"])
        if isinstance(pkg.get("version"), str):
            result.root_version = pkg["version"]
        if isinstance(pkg.get("license"), str):
            result.root_license = pkg["license"]

        ws = data.get("workspace") or {}
        for mem in ws.get("members") or []:
            if isinstance(mem, str):
                result.workspace_members.add(mem)

        has_ranges = False
        for sec, scope in (
            ("dependencies", Scope.RUNTIME),
            ("dev-dependencies", Scope.DEV),
            ("build-dependencies", Scope.BUILD),
        ):
            table = data.get(sec)
            if not isinstance(table, dict):
                continue
            for name, spec in table.items():
                is_local = isinstance(spec, dict) and "path" in spec
                raw_ver = spec if isinstance(spec, str) else (str(spec["version"]) if isinstance(spec, dict) and spec.get("version") else None)
                exact = None
                if raw_ver and _EXACT_CARGO_VER_RE.match(raw_ver.strip()):
                    exact = raw_ver.strip().lstrip("=")
                elif not is_local:
                    has_ranges = True
                dep_scope = Scope.OPTIONAL if (isinstance(spec, dict) and spec.get("optional")) else scope
                origin = Origin.FIRST_PARTY if (is_local or ctx.config.is_internal_name(name)) else Origin.THIRD_PARTY
                result.components.append(
                    Component(
                        key=canonical_key("cargo", name, exact),
                        name=name,
                        version=exact,
                        version_constraint=raw_ver if exact is None else None,
                        ecosystem="cargo",
                        purl=make_purl("cargo", name, exact),
                        origin=origin,
                        scope=dep_scope,
                        is_direct=True,
                        evidence=[Evidence(file=ctx.rel_posix, method="manifest", detail=f"Cargo.toml [{sec}] {name}")],
                        confidence=Confidence.MEDIUM if exact else Confidence.LOW,
                        incomplete=exact is None and not is_local,
                    )
                )
        if has_ranges:
            result.issues.append(
                CompletenessIssue(
                    file=ctx.rel_posix,
                    ecosystem="cargo",
                    reason="Cargo.toml declares version ranges without transitive resolution; add Cargo.lock for complete pins.",
                )
            )
        return result


RUST_PARSERS: list[ParserPlugin] = [
    CargoLockParser(),
    CargoTomlParser(),
]
