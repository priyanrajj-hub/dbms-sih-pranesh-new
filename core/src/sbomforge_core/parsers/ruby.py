"""Ruby ecosystem parser: Gemfile.lock (GEM/PATH specs, dependency graph, CHECKSUMS SHA-256)."""

from __future__ import annotations

import re
from pathlib import Path

from sbomforge_core.models import (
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
    parse_prefixed_hash,
)

_SPEC_RE = re.compile(r"^    ([A-Za-z0-9_.-]+)\s+\(([^)\s]+)\)$")
_DEP_RE = re.compile(r"^      ([A-Za-z0-9_.-]+)(?:\s+\(([^)]+)\))?$")
_DIRECT_DEP_RE = re.compile(r"^  ([A-Za-z0-9_.-]+)(?:!|\s+\([^)]+\))?$")
_CHECKSUM_RE = re.compile(r"^  ([A-Za-z0-9_.-]+)\s+\(([^)\s]+)\)\s+(sha256=[0-9a-fA-F]{64})")


class GemfileLockParser(ParserPlugin):
    name = "ruby-gemfile-lock"
    ecosystem = "gem"
    is_lockfile = True
    priority = 80

    def match(self, path: Path) -> bool:
        return path.name == "Gemfile.lock"

    def parse(self, ctx: ParseContext) -> ParseResult:
        result = ParseResult(ecosystem="gem", is_lockfile=True)
        lines = ctx.file_path.read_text(encoding="utf-8", errors="replace").splitlines()

        section = ""
        in_specs = False
        active_remote: str | None = None
        current_key: str | None = None
        comps: dict[str, Component] = {}
        key_by_name: dict[str, str] = {}
        raw_edges: list[tuple[str, str]] = []
        direct_names: set[str] = set()
        checksums: dict[tuple[str, str], HashInfo] = {}

        for line_no, raw in enumerate(lines, start=1):
            if not raw.strip():
                in_specs = False
                current_key = None
                continue
            if not raw.startswith(" "):
                section = raw.strip()
                in_specs = False
                current_key = None
                active_remote = None
                continue

            if section in {"GEM", "PATH", "GIT"}:
                s = raw.strip()
                if raw.startswith("  remote:"):
                    active_remote = s.split(":", 1)[1].strip()
                    continue
                if s == "specs:":
                    in_specs = True
                    continue
                if in_specs:
                    sm = _SPEC_RE.match(raw)
                    if sm:
                        name, ver = sm.group(1), sm.group(2)
                        is_path = section == "PATH"
                        origin = Origin.FIRST_PARTY if (
                            is_path or ctx.config.is_internal_name(name) or ctx.config.is_internal_registry(active_remote)
                        ) else Origin.THIRD_PARTY
                        key = canonical_key("gem", name, ver)
                        current_key = key
                        key_by_name[name.lower()] = key
                        comps[key] = Component(
                            key=key,
                            name=name,
                            version=ver,
                            ecosystem="gem",
                            purl=make_purl("gem", name, ver),
                            origin=origin,
                            scope=Scope.RUNTIME,
                            registry_url=active_remote if (active_remote and active_remote.startswith("http")) else None,
                            evidence=[
                                Evidence(
                                    file=ctx.rel_posix,
                                    method="lockfile",
                                    detail=f"Gemfile.lock {section} {name} ({ver})",
                                    line=line_no,
                                )
                            ],
                            confidence=Confidence.HIGH,
                            incomplete=False,
                        )
                        continue
                    dm = _DEP_RE.match(raw)
                    if dm and current_key:
                        raw_edges.append((current_key, dm.group(1).lower()))
            elif section == "DEPENDENCIES":
                ddm = _DIRECT_DEP_RE.match(raw)
                if ddm:
                    direct_names.add(ddm.group(1).lower())
            elif section == "CHECKSUMS":
                cm = _CHECKSUM_RE.match(raw)
                if cm:
                    hi = parse_prefixed_hash(cm.group(3).replace("=", ":"))
                    if hi:
                        checksums[(cm.group(1).lower(), cm.group(2))] = hi

        for key, comp in comps.items():
            comp.is_direct = comp.name.lower() in direct_names
            hi = checksums.get((comp.name.lower(), comp.version or ""))
            if hi:
                comp.hashes.append(hi)
            result.components.append(comp)
            _ = key

        for parent_key, child_name in raw_edges:
            ckey = key_by_name.get(child_name)
            if ckey and ckey != parent_key:
                result.edges.append(DependencyEdge(parent=parent_key, child=ckey, scope=Scope.RUNTIME))
        return result


RUBY_PARSERS: list[ParserPlugin] = [GemfileLockParser()]
