"""Go ecosystem parser: go.mod drives selected versions; go.sum only attaches dirhash metadata."""

from __future__ import annotations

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

_REQUIRE_LINE_RE = re.compile(r"^([^\s]+)\s+(v[^\s]+)(?:\s*//\s*(indirect))?$")
_REPLACE_LINE_RE = re.compile(r"^([^\s]+)(?:\s+(v[^\s]+))?\s*=>\s*([^\s]+)(?:\s+(v[^\s]+))?$")


def _split_go_module(module_path: str) -> tuple[str | None, str]:
    if "/" in module_path:
        ns, name = module_path.rsplit("/", 1)
        return ns, name
    return None, module_path


def _read_go_sum_hashes(sum_path: Path) -> dict[tuple[str, str], str]:
    """Read go.sum `h1:` dirhashes keyed by (module_path, version_without_go_mod)."""
    hashes: dict[tuple[str, str], str] = {}
    if not sum_path.is_file():
        return hashes
    for line in sum_path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) != 3:
            continue
        mod, ver, digest = parts
        if ver.endswith("/go.mod"):
            continue
        hashes[(mod, ver)] = digest
    return hashes


class GoModParser(ParserPlugin):
    name = "go-mod"
    ecosystem = "golang"
    is_lockfile = True  # In Go >=1.17, go.mod records the full MVS-selected dependency graph
    priority = 80

    def match(self, path: Path) -> bool:
        return path.name == "go.mod"

    def parse(self, ctx: ParseContext) -> ParseResult:
        result = ParseResult(ecosystem="golang", is_lockfile=True)
        sum_path = ctx.file_path.parent / "go.sum"
        sum_hashes = _read_go_sum_hashes(sum_path)

        requires: list[tuple[str, str, bool, int]] = []
        replaces: dict[str, tuple[str, str | None]] = {}
        block_mode: str | None = None

        for line_no, raw in enumerate(
            ctx.file_path.read_text(encoding="utf-8", errors="replace").splitlines(),
            start=1,
        ):
            # Keep `// indirect` marker for require lines before stripping other comments
            stripped = raw.strip()
            if not stripped or stripped.startswith("//"):
                continue
            if stripped == ")":
                block_mode = None
                continue
            if block_mode is None:
                if stripped.startswith("module "):
                    result.root_name = stripped.split(None, 1)[1].strip().strip('"')
                    result.workspace_members.add(result.root_name)
                    continue
                if stripped.startswith("require ("):
                    block_mode = "require"
                    continue
                if stripped.startswith("replace ("):
                    block_mode = "replace"
                    continue
                if stripped.startswith("require "):
                    body = stripped[len("require ") :].strip()
                    m = _REQUIRE_LINE_RE.match(body)
                    if m:
                        requires.append((m.group(1), m.group(2), bool(m.group(3)), line_no))
                    continue
                if stripped.startswith("replace "):
                    body = stripped[len("replace ") :].split("//", 1)[0].strip()
                    m = _REPLACE_LINE_RE.match(body)
                    if m:
                        replaces[m.group(1)] = (m.group(3), m.group(4))
                    continue
            elif block_mode == "require":
                m = _REQUIRE_LINE_RE.match(stripped)
                if m:
                    requires.append((m.group(1), m.group(2), bool(m.group(3)), line_no))
            elif block_mode == "replace":
                body = stripped.split("//", 1)[0].strip()
                m = _REPLACE_LINE_RE.match(body)
                if m:
                    replaces[m.group(1)] = (m.group(3), m.group(4))

        for mod_path, ver, is_indirect, line_no in requires:
            effective_mod = mod_path
            effective_ver = ver
            is_local_replace = False
            if mod_path in replaces:
                rep_target, rep_ver = replaces[mod_path]
                if rep_target.startswith((".", "/", "\\")):
                    is_local_replace = True
                else:
                    effective_mod = rep_target
                    effective_ver = rep_ver or ver

            ns, name = _split_go_module(effective_mod)
            origin = Origin.FIRST_PARTY if (
                is_local_replace or ctx.config.is_internal_name(name, ns)
            ) else Origin.THIRD_PARTY
            props: dict[str, str] = {}
            go_sum_h1 = sum_hashes.get((effective_mod, effective_ver))
            if go_sum_h1:
                # Preserve exact Go dirhash without mislabeling it as an archive SHA-256
                props["go_sum_dirhash"] = go_sum_h1
            if is_local_replace:
                props["replace_target"] = replaces[mod_path][0]

            result.components.append(
                Component(
                    key=canonical_key("golang", name, effective_ver, ns),
                    name=name,
                    namespace=ns,
                    version=effective_ver,
                    ecosystem="golang",
                    purl=make_purl("golang", name, effective_ver, ns),
                    origin=origin,
                    scope=Scope.RUNTIME,
                    is_direct=not is_indirect,
                    evidence=[
                        Evidence(
                            file=ctx.rel_posix,
                            method="lockfile",
                            detail=f"go.mod require {mod_path} {ver}" + (" // indirect" if is_indirect else ""),
                            line=line_no,
                        )
                    ]
                    + (
                        [
                            Evidence(
                                file=(ctx.file_path.parent / "go.sum").relative_to(ctx.project_root).as_posix(),
                                method="lockfile",
                                detail=f"go.sum dirhash {go_sum_h1}",
                            )
                        ]
                        if go_sum_h1
                        else []
                    ),
                    confidence=Confidence.HIGH if (go_sum_h1 or is_local_replace) else Confidence.MEDIUM,
                    incomplete=False,
                    properties=props,
                )
            )
        return result


class GoSumAloneParser(ParserPlugin):
    name = "go-sum-notice"
    ecosystem = "golang"
    is_lockfile = False
    priority = 10

    def match(self, path: Path) -> bool:
        return path.name == "go.sum"

    def parse(self, ctx: ParseContext) -> ParseResult:
        result = ParseResult(ecosystem="golang", is_lockfile=False)
        sibling_mod = ctx.file_path.parent / "go.mod"
        if not sibling_mod.is_file():
            result.issues.append(
                CompletenessIssue(
                    file=ctx.rel_posix,
                    ecosystem="golang",
                    reason=(
                        "go.sum was found without go.mod. Per Go semantics, go.sum retains historical "
                        "module checksums and is NOT the selected version list; no components were emitted from go.sum alone."
                    ),
                    severity="warning",
                )
            )
        return result


GO_PARSERS: list[ParserPlugin] = [
    GoModParser(),
    GoSumAloneParser(),
]
