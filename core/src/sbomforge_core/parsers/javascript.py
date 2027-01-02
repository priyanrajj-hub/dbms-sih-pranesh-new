"""JavaScript/TypeScript parsers: package-lock.json (v1-v3), yarn.lock (v1 & Berry), pnpm-lock.yaml (v5/v6/v9), package.json."""

from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

from sbomforge_core.models import (
    CompletenessIssue,
    Component,
    Confidence,
    DependencyEdge,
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
    parse_sri_integrity,
)

_EXACT_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")


def _split_npm_name(full_name: str) -> tuple[str | None, str]:
    """Split `@scope/pkg` into (`@scope`, `pkg`) or (`None`, `pkg`)."""
    s = full_name.strip()
    if s.startswith("@") and "/" in s:
        scope, name = s.split("/", 1)
        return scope, name
    return None, s


def _npm_name_from_lock_path(pkg_path: str) -> str:
    """Extract package name from `node_modules/@scope/pkg` or nested `.../node_modules/foo`."""
    marker = "node_modules/"
    idx = pkg_path.rfind(marker)
    return pkg_path[idx + len(marker) :] if idx >= 0 else pkg_path


def _extract_exact_npm_ver(spec: str | None) -> str | None:
    if not spec:
        return None
    s = spec.strip()
    return s if _EXACT_SEMVER_RE.match(s) else None


class PackageJsonParser(ParserPlugin):
    name = "js-package-json"
    ecosystem = "npm"
    is_lockfile = False
    priority = 15

    def match(self, path: Path) -> bool:
        return path.name == "package.json"

    def parse(self, ctx: ParseContext) -> ParseResult:
        result = ParseResult(ecosystem="npm", is_lockfile=False)
        data = json.loads(ctx.file_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return result

        if isinstance(data.get("name"), str):
            result.root_name = data["name"]
            result.workspace_members.add(data["name"])
        if isinstance(data.get("version"), str):
            result.root_version = data["version"]
        if isinstance(data.get("license"), str):
            result.root_license = data["license"]

        ws = data.get("workspaces")
        if isinstance(ws, list):
            result.workspace_members.update(str(w) for w in ws)
        elif isinstance(ws, dict) and isinstance(ws.get("packages"), list):
            result.workspace_members.update(str(w) for w in ws["packages"])

        sections = [
            ("dependencies", Scope.RUNTIME),
            ("devDependencies", Scope.DEV),
            ("optionalDependencies", Scope.OPTIONAL),
            ("peerDependencies", Scope.OPTIONAL),
        ]
        has_ranges = False
        for sec, scope in sections:
            deps = data.get(sec)
            if not isinstance(deps, dict):
                continue
            for full_name, raw_spec in deps.items():
                spec = str(raw_spec)
                is_local = spec.startswith(("workspace:", "file:", "link:", "portal:"))
                exact = None if is_local else _extract_exact_npm_ver(spec)
                if exact is None and not is_local:
                    has_ranges = True
                ns, pkg_name = _split_npm_name(full_name)
                origin = Origin.FIRST_PARTY if (
                    is_local or ctx.config.is_internal_name(pkg_name, ns)
                ) else Origin.THIRD_PARTY
                result.components.append(
                    Component(
                        key=canonical_key("npm", pkg_name, exact, ns),
                        name=pkg_name,
                        namespace=ns,
                        version=exact,
                        version_constraint=spec if exact is None else None,
                        ecosystem="npm",
                        purl=make_purl("npm", pkg_name, exact, ns),
                        origin=origin,
                        scope=scope,
                        is_direct=True,
                        evidence=[
                            Evidence(
                                file=ctx.rel_posix,
                                method="manifest",
                                detail=f"package.json {sec}.{full_name}={spec}",
                            )
                        ],
                        confidence=Confidence.MEDIUM if exact else Confidence.LOW,
                        incomplete=exact is None and not is_local,
                    )
                )
        if has_ranges:
            result.issues.append(
                CompletenessIssue(
                    file=ctx.rel_posix,
                    ecosystem="npm",
                    reason="package.json contains version ranges without resolved transitive dependencies; use package-lock.json, yarn.lock, or pnpm-lock.yaml.",
                )
            )
        return result


class PackageLockJsonParser(ParserPlugin):
    name = "js-package-lock"
    ecosystem = "npm"
    is_lockfile = True
    priority = 85

    def match(self, path: Path) -> bool:
        return path.name == "package-lock.json"

    def parse(self, ctx: ParseContext) -> ParseResult:
        result = ParseResult(ecosystem="npm", is_lockfile=True)
        data = json.loads(ctx.file_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return result

        result.root_name = data.get("name") if isinstance(data.get("name"), str) else None
        result.root_version = data.get("version") if isinstance(data.get("version"), str) else None
        lock_ver = int(data.get("lockfileVersion") or 1)

        if lock_ver >= 2 and isinstance(data.get("packages"), dict):
            self._parse_v2_v3(data["packages"], ctx, result)
        elif isinstance(data.get("dependencies"), dict):
            self._parse_v1(data["dependencies"], ctx, result, parent_key=None, is_root=True)
        return result

    def _parse_v2_v3(
        self,
        packages: dict[str, object],
        ctx: ParseContext,
        result: ParseResult,
    ) -> None:
        root_entry = packages.get("") if isinstance(packages.get(""), dict) else {}
        if isinstance(root_entry, dict):
            if isinstance(root_entry.get("name"), str) and not result.root_name:
                result.root_name = root_entry["name"]
            if isinstance(root_entry.get("version"), str) and not result.root_version:
                result.root_version = root_entry["version"]
            if isinstance(root_entry.get("license"), str):
                result.root_license = root_entry["license"]

        direct_runtime = set((root_entry.get("dependencies") or {}).keys()) if isinstance(root_entry, dict) else set()
        direct_dev = set((root_entry.get("devDependencies") or {}).keys()) if isinstance(root_entry, dict) else set()
        direct_opt = set((root_entry.get("optionalDependencies") or {}).keys()) if isinstance(root_entry, dict) else set()

        key_by_path: dict[str, str] = {}
        entry_map: list[tuple[str, dict[str, object], Component]] = []

        for pkg_path, raw_meta in packages.items():
            if pkg_path == "" or not isinstance(raw_meta, dict):
                continue
            if raw_meta.get("link"):
                # Symlink to a workspace member
                target = str(raw_meta.get("resolved") or "")
                if target in packages and isinstance(packages[target], dict):
                    t_name = packages[target].get("name")
                    if isinstance(t_name, str):
                        result.workspace_members.add(t_name)
                continue

            is_workspace = "node_modules/" not in pkg_path
            full_name = str(raw_meta["name"]) if isinstance(raw_meta.get("name"), str) else _npm_name_from_lock_path(pkg_path)
            if is_workspace:
                result.workspace_members.add(full_name)
                if not pkg_path.startswith("node_modules/"):
                    for dkey in (raw_meta.get("dependencies") or {}):
                        direct_runtime.add(dkey)
                    for dkey in (raw_meta.get("devDependencies") or {}):
                        direct_dev.add(dkey)

            ns, pkg_name = _split_npm_name(full_name)
            version = str(raw_meta["version"]) if isinstance(raw_meta.get("version"), str) else None
            resolved_url = str(raw_meta["resolved"]) if isinstance(raw_meta.get("resolved"), str) else None
            integrity = str(raw_meta["integrity"]) if isinstance(raw_meta.get("integrity"), str) else None
            lic_raw = raw_meta.get("license")
            licenses = [lic_raw] if isinstance(lic_raw, str) and lic_raw.strip() else []

            is_dev = bool(raw_meta.get("dev"))
            is_opt = bool(raw_meta.get("optional"))
            scope = Scope.DEV if is_dev else (Scope.OPTIONAL if is_opt else Scope.RUNTIME)

            is_direct: bool | None = None
            if pkg_path == f"node_modules/{full_name}":
                if full_name in direct_runtime:
                    is_direct = True
                    scope = Scope.RUNTIME
                elif full_name in direct_opt:
                    is_direct = True
                    scope = Scope.OPTIONAL
                elif full_name in direct_dev:
                    is_direct = True
                    scope = Scope.DEV
                else:
                    is_direct = False
            elif pkg_path.count("node_modules/") > 1:
                is_direct = False

            origin = Origin.FIRST_PARTY if (
                is_workspace
                or ctx.config.is_internal_name(pkg_name, ns)
                or ctx.config.is_internal_registry(resolved_url)
            ) else Origin.THIRD_PARTY

            key = canonical_key("npm", pkg_name, version, ns)
            key_by_path[pkg_path] = key
            comp = Component(
                key=key,
                name=pkg_name,
                namespace=ns,
                version=version,
                ecosystem="npm",
                purl=make_purl("npm", pkg_name, version, ns),
                origin=origin,
                scope=scope,
                is_direct=is_direct,
                licenses=licenses,
                registry_url=resolved_url,
                hashes=parse_sri_integrity(integrity),
                evidence=[
                    Evidence(
                        file=ctx.rel_posix,
                        method="lockfile",
                        detail=f"package-lock.json (v{int(bool(packages)) + 1}+) packages['{pkg_path}']",
                    )
                ],
                confidence=Confidence.HIGH,
                incomplete=version is None,
            )
            entry_map.append((pkg_path, raw_meta, comp))

        def _resolve_dep_path(from_path: str, dep_name: str) -> str | None:
            # Node module resolution walks up enclosing node_modules directories
            cur = from_path
            while True:
                candidate = f"{cur}/node_modules/{dep_name}" if cur else f"node_modules/{dep_name}"
                if candidate in key_by_path:
                    return key_by_path[candidate]
                if not cur:
                    break
                idx = cur.rfind("/node_modules/")
                if idx >= 0:
                    cur = cur[:idx]
                elif cur.startswith("node_modules/"):
                    cur = ""
                else:
                    cur = ""
            return None

        for pkg_path, raw_meta, comp in entry_map:
            for dep_sec, edge_scope in (
                ("dependencies", comp.scope),
                ("optionalDependencies", Scope.OPTIONAL),
            ):
                deps = raw_meta.get(dep_sec)
                if not isinstance(deps, dict):
                    continue
                for dep_name in deps:
                    child_key = _resolve_dep_path(pkg_path, dep_name)
                    if child_key and child_key != comp.key:
                        result.edges.append(
                            DependencyEdge(parent=comp.key, child=child_key, scope=edge_scope)
                        )
            result.components.append(comp)

    def _parse_v1(
        self,
        deps: dict[str, object],
        ctx: ParseContext,
        result: ParseResult,
        parent_key: str | None,
        is_root: bool,
    ) -> None:
        for full_name, raw_meta in deps.items():
            if not isinstance(raw_meta, dict):
                continue
            ns, pkg_name = _split_npm_name(full_name)
            version = str(raw_meta["version"]) if isinstance(raw_meta.get("version"), str) else None
            resolved_url = str(raw_meta["resolved"]) if isinstance(raw_meta.get("resolved"), str) else None
            integrity = str(raw_meta["integrity"]) if isinstance(raw_meta.get("integrity"), str) else None
            scope = Scope.DEV if raw_meta.get("dev") else (Scope.OPTIONAL if raw_meta.get("optional") else Scope.RUNTIME)
            origin = Origin.FIRST_PARTY if (
                ctx.config.is_internal_name(pkg_name, ns) or ctx.config.is_internal_registry(resolved_url)
            ) else Origin.THIRD_PARTY
            key = canonical_key("npm", pkg_name, version, ns)
            result.components.append(
                Component(
                    key=key,
                    name=pkg_name,
                    namespace=ns,
                    version=version,
                    ecosystem="npm",
                    purl=make_purl("npm", pkg_name, version, ns),
                    origin=origin,
                    scope=scope,
                    is_direct=is_root,
                    registry_url=resolved_url,
                    hashes=parse_sri_integrity(integrity),
                    evidence=[
                        Evidence(
                            file=ctx.rel_posix,
                            method="lockfile",
                            detail=f"package-lock.json (v1) dependencies.{full_name}",
                        )
                    ],
                    confidence=Confidence.HIGH,
                    incomplete=version is None,
                )
            )
            if parent_key:
                result.edges.append(DependencyEdge(parent=parent_key, child=key, scope=scope))
            # v1 `requires` maps name -> range
            nested = raw_meta.get("dependencies")
            if isinstance(nested, dict):
                self._parse_v1(nested, ctx, result, parent_key=key, is_root=False)


class YarnLockParser(ParserPlugin):
    name = "js-yarn-lock"
    ecosystem = "npm"
    is_lockfile = True
    priority = 82

    def match(self, path: Path) -> bool:
        return path.name == "yarn.lock"

    def parse(self, ctx: ParseContext) -> ParseResult:
        text = ctx.file_path.read_text(encoding="utf-8", errors="replace")
        if "__metadata:" in text[:500]:
            return self._parse_berry(text, ctx)
        return self._parse_v1(text, ctx)

    def _parse_berry(self, text: str, ctx: ParseContext) -> ParseResult:
        result = ParseResult(ecosystem="npm", is_lockfile=True)
        data = yaml.safe_load(text)
        if not isinstance(data, dict):
            return result

        key_by_descriptor: dict[str, str] = {}
        entries: list[tuple[dict[str, object], Component]] = []

        for header, meta in data.items():
            if header == "__metadata" or not isinstance(meta, dict):
                continue
            descriptors = [d.strip().strip('"') for d in str(header).split(",")]
            first = descriptors[0]
            # Descriptor format: `@scope/pkg@npm:^1.0.0` or `pkg@workspace:.`
            at_idx = first.find("@", 1) if first.startswith("@") else first.find("@")
            full_name = first[:at_idx] if at_idx > 0 else first
            ns, pkg_name = _split_npm_name(full_name)
            version = str(meta["version"]) if meta.get("version") is not None else None
            resolution = str(meta.get("resolution") or "")
            is_ws = "workspace:" in resolution
            if is_ws:
                result.workspace_members.add(full_name)
            checksum = str(meta["checksum"]) if meta.get("checksum") else None
            hashes = parse_sri_integrity(f"sha512-{checksum}") if (checksum and "-" not in checksum and len(checksum) > 40) else []
            origin = Origin.FIRST_PARTY if (
                is_ws or ctx.config.is_internal_name(pkg_name, ns) or ctx.config.is_internal_registry(resolution)
            ) else Origin.THIRD_PARTY
            key = canonical_key("npm", pkg_name, version, ns)
            for desc in descriptors:
                key_by_descriptor[desc] = key
            comp = Component(
                key=key,
                name=pkg_name,
                namespace=ns,
                version=version,
                ecosystem="npm",
                purl=make_purl("npm", pkg_name, version, ns),
                origin=origin,
                scope=Scope.UNKNOWN,
                registry_url=resolution if resolution.startswith("http") else None,
                hashes=hashes,
                evidence=[
                    Evidence(
                        file=ctx.rel_posix,
                        method="lockfile",
                        detail=f"yarn.lock (Berry) {full_name}@{version or 'unknown'}",
                    )
                ],
                confidence=Confidence.HIGH,
                incomplete=version is None,
            )
            entries.append((meta, comp))

        for meta, comp in entries:
            for dep_sec, edge_scope in (("dependencies", Scope.RUNTIME), ("optionalDependencies", Scope.OPTIONAL)):
                deps = meta.get(dep_sec)
                if not isinstance(deps, dict):
                    continue
                for dname, dspec in deps.items():
                    spec_str = str(dspec)
                    candidates = (f"{dname}@{spec_str}", f"{dname}@npm:{spec_str}")
                    for cand in candidates:
                        if cand in key_by_descriptor:
                            result.edges.append(
                                DependencyEdge(parent=comp.key, child=key_by_descriptor[cand], scope=edge_scope)
                            )
                            break
            result.components.append(comp)
        return result

    def _parse_v1(self, text: str, ctx: ParseContext) -> ParseResult:
        result = ParseResult(ecosystem="npm", is_lockfile=True)
        lines = text.splitlines()
        key_by_descriptor: dict[str, str] = {}
        entries: list[tuple[list[tuple[str, str, Scope]], Component]] = []

        i = 0
        while i < len(lines):
            line = lines[i]
            if not line or line.startswith("#") or line.startswith(" "):
                i += 1
                continue
            header = line.rstrip().rstrip(":")
            descriptors = [d.strip().strip('"') for d in header.split(",")]
            i += 1
            version: str | None = None
            resolved: str | None = None
            integrity: str | None = None
            deps: list[tuple[str, str, Scope]] = []
            in_deps: Scope | None = None

            while i < len(lines):
                sub = lines[i]
                if not sub.strip():
                    i += 1
                    break
                if not sub.startswith(" "):
                    break
                indent = len(sub) - len(sub.lstrip(" "))
                s = sub.strip()
                if indent == 2:
                    in_deps = None
                    if s.startswith("version "):
                        version = s.split(None, 1)[1].strip().strip('"')
                    elif s.startswith("resolved "):
                        resolved = s.split(None, 1)[1].strip().strip('"')
                    elif s.startswith("integrity "):
                        integrity = s.split(None, 1)[1].strip().strip('"')
                    elif s == "dependencies:":
                        in_deps = Scope.RUNTIME
                    elif s == "optionalDependencies:":
                        in_deps = Scope.OPTIONAL
                elif indent >= 4 and in_deps is not None:
                    parts = s.split(None, 1)
                    if len(parts) == 2:
                        deps.append((parts[0].strip('"'), parts[1].strip('"'), in_deps))
                i += 1

            first = descriptors[0]
            at_idx = first.find("@", 1) if first.startswith("@") else first.find("@")
            full_name = first[:at_idx] if at_idx > 0 else first
            ns, pkg_name = _split_npm_name(full_name)
            origin = Origin.FIRST_PARTY if (
                ctx.config.is_internal_name(pkg_name, ns) or ctx.config.is_internal_registry(resolved)
            ) else Origin.THIRD_PARTY
            key = canonical_key("npm", pkg_name, version, ns)
            for desc in descriptors:
                key_by_descriptor[desc] = key
            comp = Component(
                key=key,
                name=pkg_name,
                namespace=ns,
                version=version,
                ecosystem="npm",
                purl=make_purl("npm", pkg_name, version, ns),
                origin=origin,
                scope=Scope.UNKNOWN,
                registry_url=resolved,
                hashes=parse_sri_integrity(integrity),
                evidence=[
                    Evidence(
                        file=ctx.rel_posix,
                        method="lockfile",
                        detail=f"yarn.lock (v1) {full_name}@{version or 'unknown'}",
                    )
                ],
                confidence=Confidence.HIGH,
                incomplete=version is None,
            )
            entries.append((deps, comp))

        for deps, comp in entries:
            for dname, dspec, dscope in deps:
                child_key = key_by_descriptor.get(f"{dname}@{dspec}")
                if child_key:
                    result.edges.append(DependencyEdge(parent=comp.key, child=child_key, scope=dscope))
            result.components.append(comp)
        return result


class PnpmLockParser(ParserPlugin):
    name = "js-pnpm-lock"
    ecosystem = "npm"
    is_lockfile = True
    priority = 84

    def match(self, path: Path) -> bool:
        return path.name == "pnpm-lock.yaml"

    @staticmethod
    def _parse_pkg_key(raw_key: str) -> tuple[str | None, str, str | None]:
        """Parse pnpm package keys like `/lodash/4.17.21`, `/@scope/pkg@1.2.3(...)`, `@scope/pkg@1.2.3`."""
        k = raw_key.lstrip("/")
        # Strip peer suffix `(react@18.2.0)` or `_react@18.2.0`
        if "(" in k:
            k = k.split("(", 1)[0]
        if "@" in k:
            at_idx = k.find("@", 1) if k.startswith("@") else k.find("@")
            if at_idx > 0:
                full_name = k[:at_idx]
                version = k[at_idx + 1 :].split("_", 1)[0]
                ns, name = _split_npm_name(full_name)
                return ns, name, version
        # v5 format: `@scope/pkg/1.2.3` or `lodash/4.17.21`
        if "/" in k:
            base, ver = k.rsplit("/", 1)
            ver = ver.split("_", 1)[0]
            ns, name = _split_npm_name(base)
            return ns, name, ver
        ns, name = _split_npm_name(k)
        return ns, name, None

    @staticmethod
    def _load_merged_yaml(raw_text: str) -> dict[str, dict[object, object]] | None:
        """Load and merge one or more YAML documents (pnpm v9+ emits multiple `---` docs)."""
        packages: dict[object, object] = {}
        snapshots: dict[object, dict[object, object]] = {}
        importers: dict[object, dict[object, object]] = {}
        saw_dict = False

        for doc in yaml.safe_load_all(raw_text):
            if not isinstance(doc, dict):
                continue
            saw_dict = True

            doc_packages = doc.get("packages")
            if isinstance(doc_packages, dict):
                packages.update(doc_packages)

            doc_snapshots = doc.get("snapshots")
            if isinstance(doc_snapshots, dict):
                for snap_id, snap_meta in doc_snapshots.items():
                    if not isinstance(snap_meta, dict):
                        continue
                    existing_snap = snapshots.get(snap_id)
                    if existing_snap is None:
                        snapshots[snap_id] = dict(snap_meta)
                        continue
                    for k, v in snap_meta.items():
                        prev = existing_snap.get(k)
                        if isinstance(v, dict) and isinstance(prev, dict):
                            merged_nested = dict(prev)
                            merged_nested.update(v)
                            existing_snap[k] = merged_nested
                        else:
                            existing_snap[k] = v

            doc_importers = doc.get("importers")
            if isinstance(doc_importers, dict):
                for imp_path, imp_meta in doc_importers.items():
                    if not isinstance(imp_meta, dict):
                        continue
                    existing_imp = importers.setdefault(imp_path, {})
                    for sec, sec_val in imp_meta.items():
                        prev_sec = existing_imp.get(sec)
                        if isinstance(sec_val, dict) and isinstance(prev_sec, dict):
                            merged_sec = dict(prev_sec)
                            merged_sec.update(sec_val)
                            existing_imp[sec] = merged_sec
                        elif isinstance(sec_val, dict):
                            existing_imp[sec] = dict(sec_val)
                        else:
                            existing_imp[sec] = sec_val

        if not saw_dict:
            return None
        return {
            "packages": packages,
            "snapshots": snapshots,
            "importers": importers,
        }

    def parse(self, ctx: ParseContext) -> ParseResult:
        result = ParseResult(ecosystem="npm", is_lockfile=True)
        data = self._load_merged_yaml(ctx.file_path.read_text(encoding="utf-8"))
        if data is None:
            return result

        packages = data["packages"]
        snapshots = data["snapshots"]
        importers = data["importers"]

        key_by_pkg_id: dict[str, str] = {}
        comp_by_key: dict[str, Component] = {}

        if isinstance(packages, dict):
            for raw_id, meta in packages.items():
                if not isinstance(meta, dict):
                    continue
                ns, name, version = self._parse_pkg_key(str(raw_id))
                if not name:
                    continue
                res = meta.get("resolution") if isinstance(meta.get("resolution"), dict) else {}
                integrity = str(res["integrity"]) if res and res.get("integrity") else None
                tarball = str(res["tarball"]) if res and res.get("tarball") else None
                is_dev = bool(meta.get("dev"))
                is_opt = bool(meta.get("optional"))
                scope = Scope.DEV if is_dev else (Scope.OPTIONAL if is_opt else Scope.RUNTIME)
                origin = Origin.FIRST_PARTY if (
                    ctx.config.is_internal_name(name, ns) or ctx.config.is_internal_registry(tarball)
                ) else Origin.THIRD_PARTY
                key = canonical_key("npm", name, version, ns)
                key_by_pkg_id[str(raw_id)] = key
                if key not in comp_by_key:
                    comp_by_key[key] = Component(
                        key=key,
                        name=name,
                        namespace=ns,
                        version=version,
                        ecosystem="npm",
                        purl=make_purl("npm", name, version, ns),
                        origin=origin,
                        scope=scope,
                        is_direct=False,
                        registry_url=tarball,
                        hashes=parse_sri_integrity(integrity),
                        evidence=[
                            Evidence(
                                file=ctx.rel_posix,
                                method="lockfile",
                                detail=f"pnpm-lock.yaml packages['{raw_id}']",
                            )
                        ],
                        confidence=Confidence.HIGH,
                        incomplete=version is None,
                    )

        # Build edges from snapshots (v9) or packages (v5/v6)
        edge_source = snapshots if (isinstance(snapshots, dict) and snapshots) else packages
        if isinstance(edge_source, dict):
            for raw_id, meta in edge_source.items():
                if not isinstance(meta, dict):
                    continue
                parent_key = key_by_pkg_id.get(str(raw_id))
                if not parent_key:
                    ns, name, ver = self._parse_pkg_key(str(raw_id))
                    parent_key = canonical_key("npm", name, ver, ns)
                    if parent_key not in comp_by_key:
                        continue
                for sec, es in (("dependencies", Scope.RUNTIME), ("optionalDependencies", Scope.OPTIONAL)):
                    deps = meta.get(sec)
                    if not isinstance(deps, dict):
                        continue
                    for dname, dver in deps.items():
                        dver_s = str(dver).split("(", 1)[0].split("_", 1)[0]
                        dns, dpkg = _split_npm_name(str(dname))
                        child_key = canonical_key("npm", dpkg, dver_s, dns)
                        if child_key in comp_by_key:
                            result.edges.append(DependencyEdge(parent=parent_key, child=child_key, scope=es))

        # Apply direct flags and scopes from importers (root + workspace packages)
        if isinstance(importers, dict):
            for imp_path, imp in importers.items():
                if not isinstance(imp, dict):
                    continue
                if imp_path != ".":
                    result.workspace_members.add(str(imp_path))
                for sec, imp_scope in (
                    ("dependencies", Scope.RUNTIME),
                    ("optionalDependencies", Scope.OPTIONAL),
                    ("devDependencies", Scope.DEV),
                    ("packageManagerDependencies", Scope.DEV),
                    ("configDependencies", Scope.DEV),
                ):
                    deps = imp.get(sec)
                    if not isinstance(deps, dict):
                        continue
                    for dname, dmeta in deps.items():
                        ver_raw = str(dmeta.get("version") if isinstance(dmeta, dict) else dmeta)
                        if ver_raw.startswith(("link:", "workspace:")):
                            continue
                        ver_clean = ver_raw.split("(", 1)[0].split("_", 1)[0]
                        dns, dpkg = _split_npm_name(str(dname))
                        ckey = canonical_key("npm", dpkg, ver_clean, dns)
                        if ckey in comp_by_key:
                            comp_by_key[ckey].is_direct = True
                            if imp_scope == Scope.RUNTIME or comp_by_key[ckey].scope == Scope.UNKNOWN:
                                comp_by_key[ckey].scope = imp_scope

        result.components = list(comp_by_key.values())
        return result


JAVASCRIPT_PARSERS: list[ParserPlugin] = [
    PackageLockJsonParser(),
    PnpmLockParser(),
    YarnLockParser(),
    PackageJsonParser(),
]
