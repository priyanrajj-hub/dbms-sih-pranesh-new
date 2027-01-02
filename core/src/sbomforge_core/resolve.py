"""Merge parser outputs with lockfile precedence, deduplication, and first-party isolation."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path

from sbomforge_core.config import SbomForgeConfig
from sbomforge_core.models import (
    CompletenessIssue,
    Component,
    Confidence,
    DependencyEdge,
    Origin,
    Scope,
)
from sbomforge_core.parsers.base import ParseResult

_CONF_RANK = {Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}
_SCOPE_RANK = {
    Scope.UNKNOWN: 0,
    Scope.BUILD: 1,
    Scope.TEST: 2,
    Scope.DEV: 3,
    Scope.OPTIONAL: 4,
    Scope.RUNTIME: 5,
}


def _merge_component(existing: Component, incoming: Component) -> Component:
    """Merge duplicate components while keeping the highest-confidence truthful facts."""
    # Prefer versioned over unversioned
    if existing.version is None and incoming.version is not None:
        existing.version = incoming.version
        existing.purl = incoming.purl or existing.purl
        existing.incomplete = incoming.incomplete
    if existing.version_constraint is None and incoming.version_constraint is not None:
        existing.version_constraint = incoming.version_constraint

    # Origin precedence: first_party > vendored > unmanaged > third_party
    origin_rank = {
        Origin.THIRD_PARTY: 0,
        Origin.UNMANAGED: 1,
        Origin.VENDORED: 2,
        Origin.FIRST_PARTY: 3,
    }
    if origin_rank[incoming.origin] > origin_rank[existing.origin]:
        existing.origin = incoming.origin

    if _SCOPE_RANK[incoming.scope] > _SCOPE_RANK[existing.scope]:
        existing.scope = incoming.scope

    if incoming.is_direct is True:
        existing.is_direct = True
    elif existing.is_direct is None and incoming.is_direct is not None:
        existing.is_direct = incoming.is_direct

    if _CONF_RANK[incoming.confidence] > _CONF_RANK[existing.confidence]:
        existing.confidence = incoming.confidence
        existing.incomplete = incoming.incomplete

    seen_lic = set(existing.licenses)
    for lic in incoming.licenses:
        if lic and lic not in seen_lic:
            existing.licenses.append(lic)
            seen_lic.add(lic)

    seen_hashes = {(h.algorithm, h.value) for h in existing.hashes}
    for h in incoming.hashes:
        if (h.algorithm, h.value) not in seen_hashes:
            existing.hashes.append(h)
            seen_hashes.add((h.algorithm, h.value))

    seen_ev = {(e.file, e.method, e.detail, e.line) for e in existing.evidence}
    for ev in incoming.evidence:
        if (ev.file, ev.method, ev.detail, ev.line) not in seen_ev:
            existing.evidence.append(ev)
            seen_ev.add((ev.file, ev.method, ev.detail, ev.line))

    for field in ("supplier", "author", "description", "homepage", "download_url", "registry_url"):
        if getattr(existing, field) is None and getattr(incoming, field) is not None:
            setattr(existing, field, getattr(incoming, field))

    for k, v in incoming.properties.items():
        existing.properties.setdefault(k, v)
    return existing


def _identity_without_version(comp: Component) -> tuple[str, str, str]:
    return (comp.ecosystem.lower(), (comp.namespace or "").lower(), comp.name.lower())


def merge_parse_results(
    results: list[tuple[Path, ParseResult]],
    root_component: Component,
    config: SbomForgeConfig,
) -> tuple[list[Component], list[DependencyEdge], list[CompletenessIssue], list[str], list[str]]:
    """
    Merge ParseResults across directories and ecosystems.

    Returns (components, edges, issues, lockfiles_used, manifests_only).
    """
    lockfile_dirs: set[tuple[Path, str]] = set()
    lockfile_members_by_dir: dict[tuple[Path, str], set[str]] = defaultdict(set)
    manifest_workspace_dirs: set[tuple[Path, str]] = set()
    lockfiles_used: list[str] = []
    manifests_only: list[str] = []
    workspace_members: set[str] = set()

    for fpath, res in results:
        norm_members = {m.lower().replace("_", "-") for m in res.workspace_members}
        workspace_members.update(m.lower() for m in res.workspace_members)
        workspace_members.update(norm_members)
        if res.is_lockfile:
            lockfile_dirs.add((fpath.parent, res.ecosystem))
            lockfile_members_by_dir[(fpath.parent, res.ecosystem)].update(norm_members)
            lockfiles_used.append(fpath.as_posix())
        else:
            for mem in res.workspace_members:
                if any(sep in mem for sep in ("/", "\\")) or (fpath.parent / mem).is_dir():
                    manifest_workspace_dirs.add(((fpath.parent / mem).resolve(strict=False), res.ecosystem))

    def _is_covered_by_lockfile(fpath: Path, res: ParseResult) -> bool:
        if (fpath.parent, res.ecosystem) in lockfile_dirs:
            return True
        if res.is_lockfile:
            return False
        resolved_parent = fpath.parent.resolve(strict=False)
        norm_root = (res.root_name or "").lower().replace("_", "-")
        for ldir, eco in lockfile_dirs:
            if eco != res.ecosystem:
                continue
            try:
                resolved_parent.relative_to(ldir.resolve(strict=False))
            except ValueError:
                continue
            # Only treat an ancestor lockfile as covering a child manifest when the
            # manifest belongs to the ancestor workspace (never unrelated fixtures).
            if (resolved_parent, eco) in manifest_workspace_dirs or (
                norm_root and norm_root in lockfile_members_by_dir[(ldir, eco)]
            ):
                return True
        return False

    by_key: dict[str, Component] = {}
    versioned_ids: set[tuple[str, str, str]] = set()
    manifest_info_by_id: dict[tuple[str, str, str], list[Component]] = defaultdict(list)
    raw_edges: list[DependencyEdge] = []
    issues: list[CompletenessIssue] = []

    # Process lockfiles first so their versions & edges take precedence
    ordered = sorted(results, key=lambda pair: (0 if pair[1].is_lockfile else 1, pair[0].as_posix()))

    for fpath, res in ordered:
        has_lock_in_dir = _is_covered_by_lockfile(fpath, res)
        if not res.is_lockfile and not has_lock_in_dir:
            if res.components:
                manifests_only.append(fpath.as_posix())
            issues.extend(res.issues)
        elif res.is_lockfile:
            issues.extend(res.issues)

        for comp in res.components:
            # Enforce first-party isolation from sbomforge.yaml & workspace members
            if (
                config.is_internal_name(comp.name, comp.namespace)
                or config.is_internal_registry(comp.registry_url)
                or comp.name.lower() in workspace_members
                or comp.name.lower().replace("_", "-") in workspace_members
            ):
                comp.origin = Origin.FIRST_PARTY
                if comp.supplier is None and config.supplier != "NOASSERTION":
                    comp.supplier = config.supplier

            ident = _identity_without_version(comp)
            if res.is_lockfile:
                if comp.key in by_key:
                    _merge_component(by_key[comp.key], comp)
                else:
                    by_key[comp.key] = comp.model_copy(deep=True)
                if comp.version is not None:
                    versioned_ids.add(ident)
            else:
                # If a lockfile already pinned this package in the same ecosystem,
                # enrich matching lockfile entries (direct flag, scope, manifest evidence)
                # instead of emitting a duplicate unpinned component!
                if has_lock_in_dir and ident in versioned_ids:
                    manifest_info_by_id[ident].append(comp)
                    continue
                if comp.key in by_key:
                    _merge_component(by_key[comp.key], comp)
                else:
                    by_key[comp.key] = comp.model_copy(deep=True)
                if comp.version is not None:
                    versioned_ids.add(ident)

        raw_edges.extend(res.edges)

    # Apply manifest enrichment (direct flags, scope, evidence) to lockfile entries
    for comp in by_key.values():
        ident = _identity_without_version(comp)
        for mcomp in manifest_info_by_id.get(ident, []):
            if mcomp.is_direct is True:
                comp.is_direct = True
            if _SCOPE_RANK[mcomp.scope] > _SCOPE_RANK[comp.scope]:
                comp.scope = mcomp.scope
            # Only copy evidence & license, never overwrite pinned version
            seen_ev = {(e.file, e.method, e.detail, e.line) for e in comp.evidence}
            for ev in mcomp.evidence:
                if (ev.file, ev.method, ev.detail, ev.line) not in seen_ev:
                    comp.evidence.append(ev)
                    seen_ev.add((ev.file, ev.method, ev.detail, ev.line))
            for lic in mcomp.licenses:
                if lic not in comp.licenses:
                    comp.licenses.append(lic)

    # Deduplicate edges and connect direct / orphan roots to root_component
    seen_edges: set[tuple[str, str]] = set()
    edges: list[DependencyEdge] = []
    children_with_parent: set[str] = set()

    for edge in raw_edges:
        if edge.parent in by_key and edge.child in by_key and edge.parent != edge.child:
            pair = (edge.parent, edge.child)
            if pair not in seen_edges:
                seen_edges.add(pair)
                edges.append(edge)
                children_with_parent.add(edge.child)

    for comp in by_key.values():
        if comp.is_direct is True or comp.key not in children_with_parent:
            pair = (root_component.key, comp.key)
            if pair not in seen_edges:
                seen_edges.add(pair)
                edges.append(DependencyEdge(parent=root_component.key, child=comp.key, scope=comp.scope))

    # Deduplicate identical completeness issues while preserving order
    seen_issues: set[tuple[str, str, str]] = set()
    dedup_issues: list[CompletenessIssue] = []
    for iss in issues:
        ikey = (iss.file, iss.ecosystem, iss.reason)
        if ikey not in seen_issues:
            seen_issues.add(ikey)
            dedup_issues.append(iss)

    components = sorted(by_key.values(), key=lambda c: (c.ecosystem, c.namespace or "", c.name, c.version or ""))
    return components, edges, dedup_issues, sorted(set(lockfiles_used)), sorted(set(manifests_only))
