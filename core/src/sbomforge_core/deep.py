"""Opt-in sandboxed `--deep` native resolver runner (CLI-only; NEVER called on untrusted API uploads)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from sbomforge_core.models import (
    CompletenessIssue,
    Component,
    Confidence,
    Evidence,
    Origin,
    Scope,
)
from sbomforge_core.parsers.base import canonical_key, make_purl


def _sandbox_env() -> dict[str, str]:
    """Minimal environment stripped of tokens/credentials when invoking native read-only list commands."""
    keep = ("PATH", "PATHEXT", "SYSTEMROOT", "TEMP", "TMP", "HOME", "USERPROFILE", "GOPATH", "GOMODCACHE", "GOCACHE", "npm_config_cache")
    return {k: v for k, v in os.environ.items() if k.upper() in {x.upper() for x in keep}}


def run_deep_resolution(project_root: Path, *, timeout_sec: int = 60) -> tuple[list[Component], list[CompletenessIssue], float]:
    """
    Run available native dependency-listing tools in read-only mode inside an isolated temp copy where feasible.

    Only invoked when the user explicitly passes `--deep` on the CLI.
    Returns (extra_components, issues, duration_ms).
    """
    t0 = time.perf_counter()
    extra: list[Component] = []
    issues: list[CompletenessIssue] = []

    with tempfile.TemporaryDirectory(prefix="sbomforge-deep-") as tmp:
        tmp_dir = Path(tmp)
        env = _sandbox_env()

        # Go: `go list -m -json all` reads go.mod without executing project code
        if (project_root / "go.mod").is_file():
            go_exe = shutil.which("go")
            if go_exe:
                shutil.copy2(project_root / "go.mod", tmp_dir / "go.mod")
                if (project_root / "go.sum").is_file():
                    shutil.copy2(project_root / "go.sum", tmp_dir / "go.sum")
                try:
                    res = subprocess.run(  # noqa: S603 - explicit vetted command list
                        [go_exe, "list", "-mod=readonly", "-m", "-json", "all"],
                        cwd=str(tmp_dir),
                        capture_output=True,
                        text=True,
                        timeout=timeout_sec,
                        env=env,
                        check=False,
                    )
                    if res.returncode == 0:
                        dec = json.JSONDecoder()
                        idx = 0
                        raw = res.stdout
                        while idx < len(raw):
                            while idx < len(raw) and raw[idx].isspace():
                                idx += 1
                            if idx >= len(raw):
                                break
                            try:
                                obj, idx = dec.raw_decode(raw, idx)
                            except json.JSONDecodeError as exc:
                                issues.append(
                                    CompletenessIssue(
                                        file="go.mod",
                                        ecosystem="golang",
                                        reason=f"--deep go list returned malformed JSON: {exc}",
                                    )
                                )
                                break
                            if obj.get("Main") or not obj.get("Path") or not obj.get("Version"):
                                continue
                            mod_path = str(obj["Path"])
                            ver = str(obj["Version"])
                            ns, name = mod_path.rsplit("/", 1) if "/" in mod_path else (None, mod_path)
                            extra.append(
                                Component(
                                    key=canonical_key("golang", name, ver, ns),
                                    name=name,
                                    namespace=ns,
                                    version=ver,
                                    ecosystem="golang",
                                    purl=make_purl("golang", name, ver, ns),
                                    origin=Origin.THIRD_PARTY,
                                    scope=Scope.RUNTIME,
                                    is_direct=not bool(obj.get("Indirect")),
                                    evidence=[Evidence(file="go.mod", method="deep_resolver", detail="go list -mod=readonly -m -json all")],
                                    confidence=Confidence.HIGH,
                                )
                            )
                    else:
                        issues.append(CompletenessIssue(file="go.mod", ecosystem="golang", reason=f"--deep go list failed: {res.stderr.strip()[:200]}"))
                except subprocess.TimeoutExpired:
                    issues.append(CompletenessIssue(file="go.mod", ecosystem="golang", reason=f"--deep go list timed out after {timeout_sec}s"))
            else:
                issues.append(CompletenessIssue(file="go.mod", ecosystem="golang", reason="--deep requested but `go` binary is unavailable."))

        # Notice for ecosystems requiring package installation/networked resolution if tools absent
        if (project_root / "pom.xml").is_file() and not shutil.which("mvn"):
            issues.append(CompletenessIssue(file="pom.xml", ecosystem="maven", reason="--deep requested but `mvn` is not installed on host."))
        if (project_root / "Cargo.toml").is_file() and not shutil.which("cargo"):
            issues.append(CompletenessIssue(file="Cargo.toml", ecosystem="cargo", reason="--deep requested but `cargo` is not installed on host."))

    return extra, issues, round((time.perf_counter() - t0) * 1000.0, 2)
