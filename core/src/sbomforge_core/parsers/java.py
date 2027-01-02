"""Java ecosystem parsers: pom.xml (safe defusedxml), gradle.lockfile, build.gradle(.kts)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING

from defusedxml import ElementTree as SafeET

if TYPE_CHECKING:
    from xml.etree.ElementTree import Element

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

_PROP_RE = re.compile(r"\$\{([^}]+)\}")
_GRADLE_STR_RE = re.compile(
    r"""(?P<cfg>implementation|api|compileOnly|runtimeOnly|testImplementation|testRuntimeOnly|testCompileOnly|annotationProcessor|kapt|ksp)\s*[\(\s]\s*["'](?P<group>[^:"'\s]+):(?P<artifact>[^:"'\s]+)(?::(?P<version>[^:"'\s@]+))?(?:@[^"']+)?["']"""
)
_GRADLE_MAP_RE = re.compile(
    r"""(?P<cfg>implementation|api|compileOnly|runtimeOnly|testImplementation|testRuntimeOnly|testCompileOnly|annotationProcessor)\s*\(?\s*group\s*[:=]\s*["'](?P<group>[^"']+)["']\s*,\s*name\s*[:=]\s*["'](?P<artifact>[^"']+)["'](?:\s*,\s*version\s*[:=]\s*["'](?P<version>[^"']+)["'])?"""
)


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _find_child(elem: Element, name: str) -> Element | None:
    for child in elem:
        if _local_tag(child.tag) == name:
            return child
    return None


def _child_text(elem: Element, name: str) -> str | None:
    child = _find_child(elem, name)
    if child is not None and child.text and child.text.strip():
        return child.text.strip()
    return None


def _interpolate(val: str | None, props: dict[str, str]) -> str | None:
    if not val:
        return None
    result = val
    for _ in range(5):
        replaced = _PROP_RE.sub(lambda m: props.get(m.group(1), m.group(0)), result)
        if replaced == result:
            break
        result = replaced
    return result


def _maven_scope(raw: str | None) -> Scope:
    s = (raw or "compile").strip().lower()
    if s == "test":
        return Scope.TEST
    if s in {"provided", "import"}:
        return Scope.OPTIONAL
    if s == "system":
        return Scope.BUILD
    return Scope.RUNTIME


def _gradle_scope(cfg: str) -> Scope:
    low = cfg.lower()
    if "test" in low:
        return Scope.TEST
    if "annotationprocessor" in low or low in {"kapt", "ksp"}:
        return Scope.BUILD
    if "compileonly" in low:
        return Scope.OPTIONAL
    return Scope.RUNTIME


class MavenPomParser(ParserPlugin):
    name = "java-maven-pom"
    ecosystem = "maven"
    is_lockfile = False
    priority = 25

    def match(self, path: Path) -> bool:
        return path.name == "pom.xml"

    def parse(self, ctx: ParseContext) -> ParseResult:
        result = ParseResult(ecosystem="maven", is_lockfile=False)
        tree = SafeET.parse(ctx.file_path)
        root = tree.getroot()
        if root is None:
            return result

        parent = _find_child(root, "parent")
        parent_gid = _child_text(parent, "groupId") if parent is not None else None
        parent_ver = _child_text(parent, "version") if parent is not None else None

        gid = _child_text(root, "groupId") or parent_gid
        aid = _child_text(root, "artifactId")
        ver = _child_text(root, "version") or parent_ver
        if aid:
            result.root_name = f"{gid}:{aid}" if gid else aid
            result.workspace_members.add(result.root_name)
        if ver:
            result.root_version = ver

        props: dict[str, str] = {}
        if gid:
            props["project.groupId"] = gid
            props["pom.groupId"] = gid
        if ver:
            props["project.version"] = ver
            props["pom.version"] = ver
        if parent_ver:
            props["project.parent.version"] = parent_ver
        props_elem = _find_child(root, "properties")
        if props_elem is not None:
            for pchild in props_elem:
                if pchild.text and pchild.text.strip():
                    props[_local_tag(pchild.tag)] = pchild.text.strip()

        # Collect dependencyManagement versions (BOM/parent pins)
        managed_versions: dict[tuple[str, str], str] = {}
        dm = _find_child(root, "dependencyManagement")
        dm_deps = _find_child(dm, "dependencies") if dm is not None else None
        if dm_deps is not None:
            for dep in dm_deps:
                if _local_tag(dep.tag) != "dependency":
                    continue
                dg = _interpolate(_child_text(dep, "groupId"), props)
                da = _interpolate(_child_text(dep, "artifactId"), props)
                dv = _interpolate(_child_text(dep, "version"), props)
                if dg and da and dv and "${" not in dv:
                    managed_versions[(dg, da)] = dv

        licenses_elem = _find_child(root, "licenses")
        if licenses_elem is not None:
            for lic in licenses_elem:
                if _local_tag(lic.tag) == "license":
                    lname = _child_text(lic, "name")
                    if lname and not result.root_license:
                        result.root_license = lname

        deps_elem = _find_child(root, "dependencies")
        has_unresolved = False
        if deps_elem is not None:
            for dep in deps_elem:
                if _local_tag(dep.tag) != "dependency":
                    continue
                dg = _interpolate(_child_text(dep, "groupId"), props)
                da = _interpolate(_child_text(dep, "artifactId"), props)
                if not dg or not da:
                    continue
                dv_raw = _interpolate(_child_text(dep, "version"), props)
                if not dv_raw:
                    dv_raw = managed_versions.get((dg, da))
                is_unresolved = not dv_raw or "${" in dv_raw or dv_raw.startswith(("[", "("))
                version = None if is_unresolved else dv_raw
                if is_unresolved:
                    has_unresolved = True
                opt_flag = (_child_text(dep, "optional") or "").lower() == "true"
                scope = Scope.OPTIONAL if opt_flag else _maven_scope(_child_text(dep, "scope"))
                origin = Origin.FIRST_PARTY if ctx.config.is_internal_name(da, dg) else Origin.THIRD_PARTY
                result.components.append(
                    Component(
                        key=canonical_key("maven", da, version, dg),
                        name=da,
                        namespace=dg,
                        version=version,
                        version_constraint=dv_raw if is_unresolved else None,
                        ecosystem="maven",
                        purl=make_purl("maven", da, version, dg),
                        origin=origin,
                        scope=scope,
                        is_direct=True,
                        evidence=[
                            Evidence(
                                file=ctx.rel_posix,
                                method="manifest",
                                detail=f"pom.xml dependency {dg}:{da}:{dv_raw or 'managed'}",
                            )
                        ],
                        confidence=Confidence.MEDIUM if version else Confidence.LOW,
                        incomplete=is_unresolved,
                    )
                )

        if has_unresolved:
            result.issues.append(
                CompletenessIssue(
                    file=ctx.rel_posix,
                    ecosystem="maven",
                    reason="pom.xml has unresolved/BOM-managed versions or ranges; Maven transitive resolution requires mvn dependency:tree (--deep).",
                )
            )
        elif result.components:
            result.issues.append(
                CompletenessIssue(
                    file=ctx.rel_posix,
                    ecosystem="maven",
                    reason="pom.xml lists direct dependencies only; transitive Maven artifacts are not resolved in static mode.",
                )
            )
        return result


class GradleLockfileParser(ParserPlugin):
    name = "java-gradle-lockfile"
    ecosystem = "maven"
    is_lockfile = True
    priority = 80

    def match(self, path: Path) -> bool:
        return path.name == "gradle.lockfile"

    def parse(self, ctx: ParseContext) -> ParseResult:
        result = ParseResult(ecosystem="maven", is_lockfile=True)
        for idx, raw_line in enumerate(
            ctx.file_path.read_text(encoding="utf-8", errors="replace").splitlines(),
            start=1,
        ):
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith("empty="):
                continue
            coord, _, cfgs = line.partition("=")
            parts = coord.split(":")
            if len(parts) < 3:
                continue
            group, artifact, version = parts[0].strip(), parts[1].strip(), parts[2].strip()
            cfg_list = [c.strip() for c in cfgs.split(",") if c.strip()]
            scopes = [_gradle_scope(c) for c in cfg_list]
            if Scope.RUNTIME in scopes:
                scope = Scope.RUNTIME
            elif Scope.OPTIONAL in scopes:
                scope = Scope.OPTIONAL
            elif Scope.BUILD in scopes:
                scope = Scope.BUILD
            elif Scope.TEST in scopes:
                scope = Scope.TEST
            else:
                scope = Scope.UNKNOWN
            origin = Origin.FIRST_PARTY if ctx.config.is_internal_name(artifact, group) else Origin.THIRD_PARTY
            result.components.append(
                Component(
                    key=canonical_key("maven", artifact, version, group),
                    name=artifact,
                    namespace=group,
                    version=version,
                    ecosystem="maven",
                    purl=make_purl("maven", artifact, version, group),
                    origin=origin,
                    scope=scope,
                    evidence=[
                        Evidence(
                            file=ctx.rel_posix,
                            method="lockfile",
                            detail=f"gradle.lockfile {coord}={cfgs}",
                            line=idx,
                        )
                    ],
                    confidence=Confidence.HIGH,
                    incomplete=False,
                )
            )
        return result


class BuildGradleParser(ParserPlugin):
    name = "java-build-gradle"
    ecosystem = "maven"
    is_lockfile = False
    priority = 15

    def match(self, path: Path) -> bool:
        return path.name in {"build.gradle", "build.gradle.kts"}

    def parse(self, ctx: ParseContext) -> ParseResult:
        result = ParseResult(ecosystem="maven", is_lockfile=False)
        text = ctx.file_path.read_text(encoding="utf-8", errors="replace")
        has_incomplete = False
        seen: set[tuple[str, str, str | None]] = set()

        for regex in (_GRADLE_STR_RE, _GRADLE_MAP_RE):
            for m in regex.finditer(text):
                cfg = m.group("cfg")
                group = m.group("group").strip()
                artifact = m.group("artifact").strip()
                ver_raw = m.group("version")
                ver_clean = ver_raw.strip() if ver_raw else None
                is_incomplete = not ver_clean or "$" in ver_clean or "+" in ver_clean
                if is_incomplete:
                    has_incomplete = True
                version = None if is_incomplete else ver_clean
                sig = (group, artifact, version)
                if sig in seen:
                    continue
                seen.add(sig)
                line_no = text.count("\n", 0, m.start()) + 1
                origin = Origin.FIRST_PARTY if ctx.config.is_internal_name(artifact, group) else Origin.THIRD_PARTY
                result.components.append(
                    Component(
                        key=canonical_key("maven", artifact, version, group),
                        name=artifact,
                        namespace=group,
                        version=version,
                        version_constraint=ver_clean if is_incomplete else None,
                        ecosystem="maven",
                        purl=make_purl("maven", artifact, version, group),
                        origin=origin,
                        scope=_gradle_scope(cfg),
                        is_direct=True,
                        evidence=[
                            Evidence(
                                file=ctx.rel_posix,
                                method="manifest",
                                detail=f"{ctx.file_path.name} {cfg} {group}:{artifact}:{ver_clean or 'unspecified'}",
                                line=line_no,
                            )
                        ],
                        confidence=Confidence.MEDIUM if version else Confidence.LOW,
                        incomplete=is_incomplete,
                    )
                )

        if has_incomplete:
            result.issues.append(
                CompletenessIssue(
                    file=ctx.rel_posix,
                    ecosystem="maven",
                    reason="Gradle build file has dynamic/missing dependency versions; add gradle.lockfile for complete pinning.",
                )
            )
        elif result.components:
            result.issues.append(
                CompletenessIssue(
                    file=ctx.rel_posix,
                    ecosystem="maven",
                    reason="Gradle build file lists direct dependencies only; transitive dependencies require gradle.lockfile.",
                )
            )
        return result


JAVA_PARSERS: list[ParserPlugin] = [
    GradleLockfileParser(),
    MavenPomParser(),
    BuildGradleParser(),
]
