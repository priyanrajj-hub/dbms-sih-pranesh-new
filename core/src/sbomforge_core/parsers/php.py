"""PHP ecosystem parsers: composer.lock and composer.json."""

from __future__ import annotations

import json
import re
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

_EXACT_COMPOSER_VER_RE = re.compile(r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")


def _split_composer_name(full: str) -> tuple[str | None, str]:
    if "/" in full:
        ns, name = full.split("/", 1)
        return ns, name
    return None, full


class ComposerLockParser(ParserPlugin):
    name = "php-composer-lock"
    ecosystem = "composer"
    is_lockfile = True
    priority = 80

    def match(self, path: Path) -> bool:
        return path.name == "composer.lock"

    def parse(self, ctx: ParseContext) -> ParseResult:
        result = ParseResult(ecosystem="composer", is_lockfile=True)
        data = json.loads(ctx.file_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return result

        key_by_name: dict[str, str] = {}
        entries: list[tuple[dict[str, object], Component]] = []

        for section, scope in (("packages", Scope.RUNTIME), ("packages-dev", Scope.DEV)):
            for pkg in data.get(section) or []:
                if not isinstance(pkg, dict) or not pkg.get("name"):
                    continue
                full_name = str(pkg["name"])
                ns, name = _split_composer_name(full_name)
                ver = str(pkg["version"]) if pkg.get("version") is not None else None
                dist = pkg.get("dist") if isinstance(pkg.get("dist"), dict) else {}
                shasum = str(dist["shasum"]) if dist and dist.get("shasum") else ""
                url = str(dist["url"]) if dist and dist.get("url") else None
                hashes = [HashInfo(algorithm="SHA-1", value=shasum.lower())] if len(shasum) == 40 else []
                lics = [str(x) for x in (pkg.get("license") or []) if x] if isinstance(pkg.get("license"), list) else []
                origin = Origin.FIRST_PARTY if (
                    ctx.config.is_internal_name(name, ns) or ctx.config.is_internal_registry(url)
                ) else Origin.THIRD_PARTY
                key = canonical_key("composer", name, ver, ns)
                key_by_name[full_name.lower()] = key
                comp = Component(
                    key=key,
                    name=name,
                    namespace=ns,
                    version=ver,
                    ecosystem="composer",
                    purl=make_purl("composer", name, ver, ns),
                    origin=origin,
                    scope=scope,
                    licenses=lics,
                    description=str(pkg["description"]) if pkg.get("description") else None,
                    download_url=url,
                    hashes=hashes,
                    evidence=[
                        Evidence(
                            file=ctx.rel_posix,
                            method="lockfile",
                            detail=f"composer.lock {section} {full_name} {ver or 'unknown'}",
                        )
                    ],
                    confidence=Confidence.HIGH,
                    incomplete=ver is None,
                )
                entries.append((pkg, comp))

        for pkg, comp in entries:
            req = pkg.get("require")
            if isinstance(req, dict):
                for dep_name in req:
                    if dep_name == "php" or dep_name.startswith("ext-"):
                        continue
                    ckey = key_by_name.get(str(dep_name).lower())
                    if ckey and ckey != comp.key:
                        result.edges.append(DependencyEdge(parent=comp.key, child=ckey, scope=comp.scope))
            result.components.append(comp)
        return result


class ComposerJsonParser(ParserPlugin):
    name = "php-composer-json"
    ecosystem = "composer"
    is_lockfile = False
    priority = 15

    def match(self, path: Path) -> bool:
        return path.name == "composer.json"

    def parse(self, ctx: ParseContext) -> ParseResult:
        result = ParseResult(ecosystem="composer", is_lockfile=False)
        data = json.loads(ctx.file_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return result
        if isinstance(data.get("name"), str):
            result.root_name = data["name"]
        if isinstance(data.get("version"), str):
            result.root_version = data["version"]
        if isinstance(data.get("license"), str):
            result.root_license = data["license"]

        has_ranges = False
        for sec, scope in (("require", Scope.RUNTIME), ("require-dev", Scope.DEV)):
            reqs = data.get(sec)
            if not isinstance(reqs, dict):
                continue
            for full_name, raw_ver in reqs.items():
                if full_name == "php" or full_name.startswith(("ext-", "lib-")):
                    continue
                ver_s = str(raw_ver).strip()
                exact = ver_s if _EXACT_COMPOSER_VER_RE.match(ver_s) else None
                if exact is None:
                    has_ranges = True
                ns, name = _split_composer_name(full_name)
                origin = Origin.FIRST_PARTY if ctx.config.is_internal_name(name, ns) else Origin.THIRD_PARTY
                result.components.append(
                    Component(
                        key=canonical_key("composer", name, exact, ns),
                        name=name,
                        namespace=ns,
                        version=exact,
                        version_constraint=ver_s if exact is None else None,
                        ecosystem="composer",
                        purl=make_purl("composer", name, exact, ns),
                        origin=origin,
                        scope=scope,
                        is_direct=True,
                        evidence=[Evidence(file=ctx.rel_posix, method="manifest", detail=f"composer.json {sec}.{full_name}={ver_s}")],
                        confidence=Confidence.MEDIUM if exact else Confidence.LOW,
                        incomplete=exact is None,
                    )
                )
        if has_ranges:
            result.issues.append(
                CompletenessIssue(
                    file=ctx.rel_posix,
                    ecosystem="composer",
                    reason="composer.json contains version ranges without resolved transitive dependencies; use composer.lock.",
                )
            )
        return result


PHP_PARSERS: list[ParserPlugin] = [
    ComposerLockParser(),
    ComposerJsonParser(),
]
