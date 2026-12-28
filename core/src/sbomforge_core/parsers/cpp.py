"""C/C++ ecosystem parsers: conan.lock (v0.4/v0.5) and vcpkg.json."""

from __future__ import annotations

import json
import re
from pathlib import Path

from sbomforge_core.models import (
    CompletenessIssue,
    Component,
    Confidence,
    Evidence,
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

_CONAN_REF_RE = re.compile(r"^(?P<name>[^/@#]+)/(?P<ver>[^@#\s]+)(?:@[^#]+)?(?:#(?P<rev>[0-9a-fA-F]+))?")


class ConanLockParser(ParserPlugin):
    name = "cpp-conan-lock"
    ecosystem = "conan"
    is_lockfile = True
    priority = 80

    def match(self, path: Path) -> bool:
        return path.name == "conan.lock"

    def parse(self, ctx: ParseContext) -> ParseResult:
        result = ParseResult(ecosystem="conan", is_lockfile=True)
        data = json.loads(ctx.file_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return result

        # Conan 2.x lockfile format (`requires`, `build_requires`, `python_requires`)
        if any(k in data for k in ("requires", "build_requires", "python_requires")):
            for sec, scope in (
                ("requires", Scope.RUNTIME),
                ("build_requires", Scope.BUILD),
                ("python_requires", Scope.BUILD),
            ):
                for ref in data.get(sec) or []:
                    if not isinstance(ref, str):
                        continue
                    m = _CONAN_REF_RE.match(ref.strip())
                    if not m:
                        continue
                    name, ver = m.group("name"), m.group("ver")
                    origin = Origin.FIRST_PARTY if ctx.config.is_internal_name(name) else Origin.THIRD_PARTY
                    props = {"conan_rrev": m.group("rev")} if m.group("rev") else {}
                    result.components.append(
                        Component(
                            key=canonical_key("conan", name, ver),
                            name=name,
                            version=ver,
                            ecosystem="conan",
                            purl=make_purl("conan", name, ver),
                            origin=origin,
                            scope=scope,
                            evidence=[Evidence(file=ctx.rel_posix, method="lockfile", detail=f"conan.lock {sec}: {ref}")],
                            confidence=Confidence.HIGH,
                            incomplete=False,
                            properties=props,
                        )
                    )
            return result

        # Conan 1.x graph_lock format
        nodes = ((data.get("graph_lock") or {}).get("nodes") or {})
        if isinstance(nodes, dict):
            for node_id, node in nodes.items():
                if node_id == "0" or not isinstance(node, dict):
                    continue
                ref = str(node.get("ref") or "")
                m = _CONAN_REF_RE.match(ref.strip())
                if not m:
                    continue
                name, ver = m.group("name"), m.group("ver")
                origin = Origin.FIRST_PARTY if ctx.config.is_internal_name(name) else Origin.THIRD_PARTY
                result.components.append(
                    Component(
                        key=canonical_key("conan", name, ver),
                        name=name,
                        version=ver,
                        ecosystem="conan",
                        purl=make_purl("conan", name, ver),
                        origin=origin,
                        scope=Scope.RUNTIME,
                        evidence=[Evidence(file=ctx.rel_posix, method="lockfile", detail=f"conan.lock node[{node_id}]: {ref}")],
                        confidence=Confidence.HIGH,
                        incomplete=False,
                    )
                )
        return result


class VcpkgJsonParser(ParserPlugin):
    name = "cpp-vcpkg-json"
    ecosystem = "vcpkg"
    is_lockfile = False
    priority = 15

    def match(self, path: Path) -> bool:
        return path.name == "vcpkg.json"

    def parse(self, ctx: ParseContext) -> ParseResult:
        result = ParseResult(ecosystem="vcpkg", is_lockfile=False)
        data = json.loads(ctx.file_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return result
        if isinstance(data.get("name"), str):
            result.root_name = data["name"]
        if isinstance(data.get("version"), str):
            result.root_version = data["version"]
        elif isinstance(data.get("version-string"), str):
            result.root_version = data["version-string"]

        overrides: dict[str, str] = {}
        for ov in data.get("overrides") or []:
            if isinstance(ov, dict) and ov.get("name") and (ov.get("version") or ov.get("version-string")):
                overrides[str(ov["name"]).lower()] = str(ov.get("version") or ov.get("version-string"))

        has_missing = False
        for dep in data.get("dependencies") or []:
            if isinstance(dep, str):
                name = dep
                constraint = None
                exact = overrides.get(name.lower())
            elif isinstance(dep, dict) and dep.get("name"):
                name = str(dep["name"])
                constraint = str(dep["version>="]) if dep.get("version>=") else None
                exact = overrides.get(name.lower())
            else:
                continue
            if exact is None:
                has_missing = True
            origin = Origin.FIRST_PARTY if ctx.config.is_internal_name(name) else Origin.THIRD_PARTY
            result.components.append(
                Component(
                    key=canonical_key("vcpkg", name, exact),
                    name=name,
                    version=exact,
                    version_constraint=constraint,
                    ecosystem="generic",
                    purl=make_purl("generic", name, exact, qualifiers={"ecosystem": "vcpkg"}),
                    origin=origin,
                    scope=Scope.RUNTIME,
                    is_direct=True,
                    evidence=[Evidence(file=ctx.rel_posix, method="manifest", detail=f"vcpkg.json dependency {name}")],
                    confidence=Confidence.MEDIUM if exact else Confidence.LOW,
                    incomplete=exact is None,
                )
            )
        if has_missing:
            result.issues.append(
                CompletenessIssue(
                    file=ctx.rel_posix,
                    ecosystem="vcpkg",
                    reason="vcpkg.json specifies minimum/baseline dependencies without resolved overrides; exact versions require vcpkg baseline resolution.",
                )
            )
        return result


CPP_PARSERS: list[ParserPlugin] = [
    ConanLockParser(),
    VcpkgJsonParser(),
]
