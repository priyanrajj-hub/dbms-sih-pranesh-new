"""Python ecosystem parsers: uv.lock, poetry.lock, Pipfile.lock, pyproject.toml, requirements*.txt."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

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
    parse_prefixed_hash,
)

_REQ_NAME_RE = re.compile(r"^requirements.*\.txt$", re.IGNORECASE)
_REQ_LOCK_RE = re.compile(r"^requirements.*\.lock$", re.IGNORECASE)
_HASH_OPT_RE = re.compile(r"--hash=([a-zA-Z0-9]+:[0-9a-fA-F]+)")
_INDEX_OPT_RE = re.compile(r"(?:--index-url|-i|--extra-index-url)\s+(\S+)")
_PINNED_EQ_RE = re.compile(r"^==([^=\s*]+)$")


def _read_text_auto(path: Path) -> str:
    """Decode UTF-16 LE/BE (Windows pip freeze output) or UTF-8 with optional BOM."""
    raw = path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    return raw.decode("utf-8-sig", errors="replace")


def _norm_pypi(name: str) -> str:
    return canonicalize_name(name)


def _extract_pinned_version(specifier: str) -> tuple[str | None, str | None]:
    """Return (exact_version, constraint). Only `==X.Y.Z` without wildcard counts as exact."""
    s = specifier.strip()
    if not s:
        return None, None
    # Handle single exact pin or comma-separated specs
    m = _PINNED_EQ_RE.match(s)
    if m:
        return m.group(1), s
    m_tri = re.fullmatch(r"===([^\s]+)", s)
    if m_tri:
        return m_tri.group(1), s
    return None, s


def _parse_req_string(raw: str) -> tuple[str, str | None, str | None] | None:
    """Parse a PEP 508 requirement string into (normalized_name, exact_version, constraint)."""
    try:
        req = Requirement(raw)
        name = _norm_pypi(req.name)
        exact, constraint = _extract_pinned_version(str(req.specifier))
        return name, exact, constraint
    except InvalidRequirement:
        return None


def _parse_requirements_file(
    path: Path,
    ctx: ParseContext,
    visited: set[Path],
    active_index: str | None = None,
    *,
    is_lockfile: bool = False,
) -> ParseResult:
    result = ParseResult(ecosystem="pypi", is_lockfile=is_lockfile)
    resolved = path.resolve(strict=False)
    if resolved in visited or not path.is_file():
        return result
    visited.add(resolved)

    try:
        rel_posix = path.resolve(strict=False).relative_to(ctx.project_root.resolve(strict=False)).as_posix()
    except ValueError:
        return result

    is_dev_file = any(tok in path.name.lower() for tok in ("dev", "test", "lint", "docs"))
    scope = Scope.DEV if is_dev_file else Scope.RUNTIME

    raw_lines = _read_text_auto(path).splitlines()
    logical_lines: list[tuple[int, str]] = []
    buf = ""
    start_line = 1
    for idx, line in enumerate(raw_lines, start=1):
        stripped = line.rstrip()
        if not buf:
            start_line = idx
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            buf += stripped
            logical_lines.append((start_line, buf.strip()))
            buf = ""
    if buf.strip():
        logical_lines.append((start_line, buf.strip()))

    current_index = active_index
    has_unpinned = False

    for line_no, text in logical_lines:
        if not text or text.startswith("#"):
            continue
        # Strip inline comment (careful not to strip URL fragments)
        if " #" in text:
            text = text.split(" #", 1)[0].strip()
        if not text:
            continue

        idx_m = _INDEX_OPT_RE.search(text)
        if idx_m:
            current_index = idx_m.group(1)
            continue

        if text.startswith(("-r ", "--requirement ", "-c ", "--constraint ")):
            parts = text.split(None, 1)
            if len(parts) == 2:
                inc = (path.parent / parts[1].strip()).resolve(strict=False)
                try:
                    inc.relative_to(ctx.project_root.resolve(strict=False))
                except ValueError:
                    continue
                sub = _parse_requirements_file(inc, ctx, visited, current_index)
                result.components.extend(sub.components)
                result.edges.extend(sub.edges)
                result.issues.extend(sub.issues)
            continue

        if text.startswith(("-e ", "--editable ")):
            target = text.split(None, 1)[1].strip()
            if target.startswith((".", "/", "\\")):
                result.workspace_members.add(target)
            continue

        if text.startswith("-"):
            continue

        hashes: list[HashInfo] = []
        for hm in _HASH_OPT_RE.finditer(text):
            hi = parse_prefixed_hash(hm.group(1))
            if hi:
                hashes.append(hi)
        cleaned = _HASH_OPT_RE.sub("", text).strip()

        parsed = _parse_req_string(cleaned)
        if parsed is None:
            continue
        name, exact_ver, constraint = parsed
        if exact_ver is None:
            has_unpinned = True

        purl = make_purl("pypi", name, exact_ver)
        origin = Origin.FIRST_PARTY if (
            ctx.config.is_internal_name(name) or ctx.config.is_internal_registry(current_index)
        ) else Origin.THIRD_PARTY
        key = canonical_key("pypi", name, exact_ver)
        comp = Component(
            key=key,
            name=name,
            version=exact_ver,
            version_constraint=constraint,
            ecosystem="pypi",
            purl=purl,
            origin=origin,
            scope=scope,
            is_direct=True,
            registry_url=current_index,
            hashes=hashes,
            evidence=[
                Evidence(
                    file=rel_posix,
                    method="lockfile" if is_lockfile else "manifest",
                    detail=f"requirement '{cleaned}'",
                    line=line_no,
                )
            ],
            confidence=(
                Confidence.HIGH if (exact_ver and (hashes or is_lockfile))
                else (Confidence.MEDIUM if exact_ver else Confidence.LOW)
            ),
            incomplete=exact_ver is None,
        )
        result.components.append(comp)

    if has_unpinned:
        result.issues.append(
            CompletenessIssue(
                file=rel_posix,
                ecosystem="pypi",
                reason="Manifest contains unpinned or ranged Python requirements; transitive dependencies are not resolved without a lockfile.",
            )
        )
    elif result.components and not is_lockfile:
        result.issues.append(
            CompletenessIssue(
                file=rel_posix,
                ecosystem="pypi",
                reason="requirements.txt without a lockfile may omit transitive dependencies if not compiled (e.g. pip-compile / uv lock).",
            )
        )
    return result


class RequirementsLockParser(ParserPlugin):
    name = "python-requirements-lock"
    ecosystem = "pypi"
    is_lockfile = True
    priority = 70

    def match(self, path: Path) -> bool:
        return bool(_REQ_LOCK_RE.match(path.name))

    def parse(self, ctx: ParseContext) -> ParseResult:
        return _parse_requirements_file(ctx.file_path, ctx, set(), is_lockfile=True)


class RequirementsTxtParser(ParserPlugin):
    name = "python-requirements"
    ecosystem = "pypi"
    is_lockfile = False
    priority = 20

    def match(self, path: Path) -> bool:
        return bool(_REQ_NAME_RE.match(path.name))

    def parse(self, ctx: ParseContext) -> ParseResult:
        return _parse_requirements_file(ctx.file_path, ctx, set())


class PyprojectTomlParser(ParserPlugin):
    name = "python-pyproject"
    ecosystem = "pypi"
    is_lockfile = False
    priority = 15

    def match(self, path: Path) -> bool:
        return path.name == "pyproject.toml"

    def parse(self, ctx: ParseContext) -> ParseResult:
        result = ParseResult(ecosystem="pypi", is_lockfile=False)
        data = tomllib.loads(ctx.file_path.read_text(encoding="utf-8"))
        project = data.get("project") or {}
        poetry = (data.get("tool") or {}).get("poetry") or {}

        raw_name = project.get("name") or poetry.get("name")
        if raw_name:
            result.root_name = str(raw_name)
            result.workspace_members.add(_norm_pypi(str(raw_name)))
        raw_ver = project.get("version") or poetry.get("version")
        if raw_ver:
            result.root_version = str(raw_ver)

        lic = project.get("license")
        if isinstance(lic, str):
            result.root_license = lic
        elif isinstance(lic, dict) and lic.get("text"):
            result.root_license = str(lic["text"])
        elif isinstance(poetry.get("license"), str):
            result.root_license = str(poetry["license"])

        deps_to_add: list[tuple[str, str | None, str | None, Scope, str]] = []

        # PEP 621 runtime dependencies
        for req_str in project.get("dependencies") or []:
            if isinstance(req_str, str):
                parsed = _parse_req_string(req_str)
                if parsed:
                    deps_to_add.append((*parsed, Scope.RUNTIME, f"project.dependencies: {req_str}"))

        # PEP 621 optional dependencies
        for group, reqs in (project.get("optional-dependencies") or {}).items():
            scope = Scope.DEV if group.lower() in {"dev", "test", "lint", "typing", "docs"} else Scope.OPTIONAL
            for req_str in reqs or []:
                if isinstance(req_str, str):
                    parsed = _parse_req_string(req_str)
                    if parsed:
                        deps_to_add.append((*parsed, scope, f"optional-dependencies.{group}: {req_str}"))

        # PEP 735 dependency-groups
        for group, items in (data.get("dependency-groups") or {}).items():
            scope = Scope.DEV if group.lower() in {"dev", "test", "lint", "docs", "typecheck"} else Scope.OPTIONAL
            for item in items or []:
                if isinstance(item, str):
                    parsed = _parse_req_string(item)
                    if parsed:
                        deps_to_add.append((*parsed, scope, f"dependency-groups.{group}: {item}"))

        # Poetry dependencies
        def _add_poetry_table(table: dict[str, object], scope: Scope, label: str) -> None:
            for dep_name, spec in table.items():
                if dep_name.lower() == "python":
                    continue
                norm = _norm_pypi(dep_name)
                if isinstance(spec, str):
                    exact, constraint = _extract_pinned_version(spec)
                    if exact is None and re.fullmatch(r"\d+\.\d+(\.\d+)?", spec.strip()):
                        exact = spec.strip()
                    deps_to_add.append((norm, exact, constraint or spec, scope, f"{label}: {dep_name}={spec}"))
                elif isinstance(spec, dict):
                    v = str(spec.get("version") or "")
                    dep_scope = Scope.OPTIONAL if spec.get("optional") else scope
                    exact, constraint = _extract_pinned_version(v)
                    if exact is None and re.fullmatch(r"\d+\.\d+(\.\d+)?", v.strip()):
                        exact = v.strip()
                    deps_to_add.append((norm, exact, constraint or (v or None), dep_scope, f"{label}: {dep_name}"))

        if isinstance(poetry.get("dependencies"), dict):
            _add_poetry_table(poetry["dependencies"], Scope.RUNTIME, "tool.poetry.dependencies")
        if isinstance(poetry.get("dev-dependencies"), dict):
            _add_poetry_table(poetry["dev-dependencies"], Scope.DEV, "tool.poetry.dev-dependencies")
        for gname, gdata in (poetry.get("group") or {}).items():
            if isinstance(gdata, dict) and isinstance(gdata.get("dependencies"), dict):
                gscope = Scope.DEV if gname.lower() in {"dev", "test", "lint", "docs"} else Scope.OPTIONAL
                _add_poetry_table(gdata["dependencies"], gscope, f"tool.poetry.group.{gname}")

        # Workspace members (uv)
        uv_ws = ((data.get("tool") or {}).get("uv") or {}).get("workspace") or {}
        for mem in uv_ws.get("members") or []:
            if isinstance(mem, str):
                result.workspace_members.add(mem)

        has_unpinned = False
        for name, exact, constraint, scope, detail in deps_to_add:
            if exact is None:
                has_unpinned = True
            origin = Origin.FIRST_PARTY if (
                ctx.config.is_internal_name(name) or name in result.workspace_members
            ) else Origin.THIRD_PARTY
            result.components.append(
                Component(
                    key=canonical_key("pypi", name, exact),
                    name=name,
                    version=exact,
                    version_constraint=constraint,
                    ecosystem="pypi",
                    purl=make_purl("pypi", name, exact),
                    origin=origin,
                    scope=scope,
                    is_direct=True,
                    evidence=[Evidence(file=ctx.rel_posix, method="manifest", detail=detail)],
                    confidence=Confidence.MEDIUM if exact else Confidence.LOW,
                    incomplete=exact is None,
                )
            )

        if has_unpinned:
            result.issues.append(
                CompletenessIssue(
                    file=ctx.rel_posix,
                    ecosystem="pypi",
                    reason="pyproject.toml declares version ranges without resolved transitive versions; pair with uv.lock or poetry.lock.",
                )
            )
        return result


class UvLockParser(ParserPlugin):
    name = "python-uv-lock"
    ecosystem = "pypi"
    is_lockfile = True
    priority = 80

    def match(self, path: Path) -> bool:
        return path.name == "uv.lock"

    def parse(self, ctx: ParseContext) -> ParseResult:
        result = ParseResult(ecosystem="pypi", is_lockfile=True)
        data = tomllib.loads(ctx.file_path.read_text(encoding="utf-8"))
        packages = data.get("package") or []

        # Map normalized name -> list of component keys (handle multi-version packages safely)
        key_by_name: dict[str, str] = {}
        pkg_meta: list[tuple[dict[str, object], Component]] = []
        virtual_names: set[str] = set()

        for pkg in packages:
            if not isinstance(pkg, dict) or "name" not in pkg:
                continue
            name = _norm_pypi(str(pkg["name"]))
            version = str(pkg["version"]) if pkg.get("version") is not None else None
            source = pkg.get("source") or {}
            if not isinstance(source, dict):
                source = {}
            registry = str(source["registry"]) if source.get("registry") else None

            is_virtual_or_local = any(k in source for k in ("virtual", "editable", "directory"))
            if is_virtual_or_local:
                virtual_names.add(name)
                result.workspace_members.add(name)

            hashes: list[HashInfo] = []
            seen_hashes: set[tuple[str, str]] = set()
            sdist = pkg.get("sdist")
            if isinstance(sdist, dict) and isinstance(sdist.get("hash"), str):
                hi = parse_prefixed_hash(sdist["hash"])
                if hi and (hi.algorithm, hi.value) not in seen_hashes:
                    seen_hashes.add((hi.algorithm, hi.value))
                    hashes.append(hi)
            for wh in pkg.get("wheels") or []:
                if isinstance(wh, dict) and isinstance(wh.get("hash"), str):
                    hi = parse_prefixed_hash(wh["hash"])
                    if hi and (hi.algorithm, hi.value) not in seen_hashes:
                        seen_hashes.add((hi.algorithm, hi.value))
                        hashes.append(hi)

            origin = Origin.FIRST_PARTY if (
                is_virtual_or_local
                or ctx.config.is_internal_name(name)
                or ctx.config.is_internal_registry(registry)
            ) else Origin.THIRD_PARTY

            key = canonical_key("pypi", name, version)
            key_by_name[name] = key

            comp = Component(
                key=key,
                name=name,
                version=version,
                ecosystem="pypi",
                purl=make_purl("pypi", name, version),
                origin=origin,
                scope=Scope.RUNTIME,
                is_direct=False,
                registry_url=registry,
                hashes=hashes,
                evidence=[
                    Evidence(
                        file=ctx.rel_posix,
                        method="lockfile",
                        detail=f"uv.lock [[package]] {name}=={version or 'local'}",
                    )
                ],
                confidence=Confidence.HIGH,
                incomplete=False,
            )
            pkg_meta.append((pkg, comp))

        # Build dependency edges and infer direct/dev scopes from virtual/workspace roots
        dev_names: set[str] = set()
        runtime_direct: set[str] = set()
        opt_names: set[str] = set()

        for pkg, comp in pkg_meta:
            src_name = comp.name
            for dep in pkg.get("dependencies") or []:
                if isinstance(dep, dict) and "name" in dep:
                    dname = _norm_pypi(str(dep["name"]))
                    if dname in key_by_name:
                        result.edges.append(
                            DependencyEdge(parent=comp.key, child=key_by_name[dname], scope=Scope.RUNTIME)
                        )
                        if src_name in virtual_names:
                            runtime_direct.add(dname)
            for _grp, deps in (pkg.get("optional-dependencies") or {}).items():
                for dep in deps or []:
                    if isinstance(dep, dict) and "name" in dep:
                        dname = _norm_pypi(str(dep["name"]))
                        if dname in key_by_name:
                            result.edges.append(
                                DependencyEdge(parent=comp.key, child=key_by_name[dname], scope=Scope.OPTIONAL)
                            )
                            if src_name in virtual_names:
                                opt_names.add(dname)
            for _grp, deps in (pkg.get("dev-dependencies") or {}).items():
                for dep in deps or []:
                    if isinstance(dep, dict) and "name" in dep:
                        dname = _norm_pypi(str(dep["name"]))
                        if dname in key_by_name:
                            result.edges.append(
                                DependencyEdge(parent=comp.key, child=key_by_name[dname], scope=Scope.DEV)
                            )
                            if src_name in virtual_names:
                                dev_names.add(dname)

        # Propagate dev-only reachability from root virtual packages
        runtime_reachable: set[str] = set()
        adj: dict[str, list[tuple[str, Scope]]] = {}
        name_by_key = {comp.key: comp.name for _, comp in pkg_meta}
        for edge in result.edges:
            adj.setdefault(edge.parent, []).append((edge.child, edge.scope))
        stack = [key_by_name[n] for n in (runtime_direct | opt_names) if n in key_by_name]
        while stack:
            cur = stack.pop()
            if cur in runtime_reachable:
                continue
            runtime_reachable.add(cur)
            for child_key, _ in adj.get(cur, []):
                if child_key not in runtime_reachable:
                    stack.append(child_key)

        for _, comp in pkg_meta:
            if comp.name in virtual_names:
                comp.is_direct = True
                if result.root_name is None:
                    result.root_name = comp.name
                    result.root_version = comp.version
            elif comp.name in runtime_direct:
                comp.is_direct = True
                comp.scope = Scope.RUNTIME
            elif comp.name in opt_names:
                comp.is_direct = True
                comp.scope = Scope.OPTIONAL
            elif comp.name in dev_names:
                comp.is_direct = True
                comp.scope = Scope.DEV
            elif comp.key not in runtime_reachable and dev_names:
                comp.scope = Scope.DEV
            result.components.append(comp)
            _ = name_by_key  # keep clarity
        return result


class PoetryLockParser(ParserPlugin):
    name = "python-poetry-lock"
    ecosystem = "pypi"
    is_lockfile = True
    priority = 80

    def match(self, path: Path) -> bool:
        return path.name == "poetry.lock"

    def parse(self, ctx: ParseContext) -> ParseResult:
        result = ParseResult(ecosystem="pypi", is_lockfile=True)
        data = tomllib.loads(ctx.file_path.read_text(encoding="utf-8"))
        packages = data.get("package") or []

        key_by_name: dict[str, str] = {}
        pkg_meta: list[tuple[dict[str, object], Component]] = []

        for pkg in packages:
            if not isinstance(pkg, dict) or "name" not in pkg:
                continue
            name = _norm_pypi(str(pkg["name"]))
            version = str(pkg["version"]) if pkg.get("version") is not None else None
            groups = pkg.get("groups")
            category = str(pkg.get("category") or "").lower()
            if isinstance(groups, list) and groups:
                gset = {str(g).lower() for g in groups}
                scope = Scope.RUNTIME if "main" in gset else (Scope.DEV if gset & {"dev", "test", "lint", "docs"} else Scope.OPTIONAL)
            elif category == "dev":
                scope = Scope.DEV
            elif pkg.get("optional"):
                scope = Scope.OPTIONAL
            else:
                scope = Scope.RUNTIME

            source = pkg.get("source") if isinstance(pkg.get("source"), dict) else {}
            registry = str(source["url"]) if source and source.get("url") else None
            is_local = bool(source and source.get("type") in {"directory", "file"})

            hashes: list[HashInfo] = []
            for fobj in pkg.get("files") or []:
                if isinstance(fobj, dict) and isinstance(fobj.get("hash"), str):
                    hi = parse_prefixed_hash(fobj["hash"])
                    if hi and hi not in hashes:
                        hashes.append(hi)

            origin = Origin.FIRST_PARTY if (
                is_local or ctx.config.is_internal_name(name) or ctx.config.is_internal_registry(registry)
            ) else Origin.THIRD_PARTY
            key = canonical_key("pypi", name, version)
            key_by_name[name] = key

            comp = Component(
                key=key,
                name=name,
                version=version,
                ecosystem="pypi",
                purl=make_purl("pypi", name, version),
                origin=origin,
                scope=scope,
                description=str(pkg["description"]) if pkg.get("description") else None,
                registry_url=registry,
                hashes=hashes,
                evidence=[
                    Evidence(
                        file=ctx.rel_posix,
                        method="lockfile",
                        detail=f"poetry.lock [[package]] {name}=={version or 'unknown'}",
                    )
                ],
                confidence=Confidence.HIGH,
                incomplete=False,
            )
            pkg_meta.append((pkg, comp))

        for pkg, comp in pkg_meta:
            deps = pkg.get("dependencies") or {}
            if isinstance(deps, dict):
                for dname_raw in deps:
                    dname = _norm_pypi(dname_raw)
                    if dname in key_by_name:
                        result.edges.append(
                            DependencyEdge(parent=comp.key, child=key_by_name[dname], scope=comp.scope)
                        )
            result.components.append(comp)
        return result


class PipfileLockParser(ParserPlugin):
    name = "python-pipfile-lock"
    ecosystem = "pypi"
    is_lockfile = True
    priority = 75

    def match(self, path: Path) -> bool:
        return path.name == "Pipfile.lock"

    def parse(self, ctx: ParseContext) -> ParseResult:
        result = ParseResult(ecosystem="pypi", is_lockfile=True)
        data = json.loads(ctx.file_path.read_text(encoding="utf-8"))
        sources = ((data.get("_meta") or {}).get("sources") or [])
        source_by_name = {
            str(s["name"]): str(s["url"])
            for s in sources
            if isinstance(s, dict) and s.get("name") and s.get("url")
        }

        for section, scope in (("default", Scope.RUNTIME), ("develop", Scope.DEV)):
            entries = data.get(section) or {}
            if not isinstance(entries, dict):
                continue
            for raw_name, meta in entries.items():
                if not isinstance(meta, dict):
                    continue
                name = _norm_pypi(raw_name)
                ver_raw = str(meta.get("version") or "")
                exact, constraint = _extract_pinned_version(ver_raw)
                idx_name = meta.get("index")
                registry = source_by_name.get(str(idx_name)) if idx_name else None
                hashes: list[HashInfo] = []
                for h in meta.get("hashes") or []:
                    if isinstance(h, str):
                        hi = parse_prefixed_hash(h)
                        if hi:
                            hashes.append(hi)
                origin = Origin.FIRST_PARTY if (
                    ctx.config.is_internal_name(name) or ctx.config.is_internal_registry(registry)
                ) else Origin.THIRD_PARTY
                result.components.append(
                    Component(
                        key=canonical_key("pypi", name, exact),
                        name=name,
                        version=exact,
                        version_constraint=constraint if exact is None else None,
                        ecosystem="pypi",
                        purl=make_purl("pypi", name, exact),
                        origin=origin,
                        scope=scope,
                        registry_url=registry,
                        hashes=hashes,
                        evidence=[
                            Evidence(
                                file=ctx.rel_posix,
                                method="lockfile",
                                detail=f"Pipfile.lock [{section}] {raw_name}{ver_raw}",
                            )
                        ],
                        confidence=Confidence.HIGH if exact else Confidence.LOW,
                        incomplete=exact is None,
                    )
                )
        return result


PYTHON_PARSERS: list[ParserPlugin] = [
    UvLockParser(),
    PoetryLockParser(),
    PipfileLockParser(),
    RequirementsLockParser(),
    RequirementsTxtParser(),
    PyprojectTomlParser(),
]
