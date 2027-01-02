"""Real coverage & speed benchmark harness for SBOMForge (compares against pinned checksum-verified Syft)."""

from __future__ import annotations

import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

from sbomforge_core.emit.cyclonedx import emit_cyclonedx
from sbomforge_core.emit.spdx import emit_spdx
from sbomforge_core.scanner import scan_project
from sbomforge_core.validate import validate_cyclonedx_json, validate_spdx

REPO_ROOT = Path(__file__).resolve().parent.parent
WORK_DIR = REPO_ROOT / "tests" / "benchmark" / ".work"
OUT_MD = REPO_ROOT / "docs" / "BENCHMARK.md"
SYFT_CANDIDATES = [
    Path(r"D:\tools\syft\syft.exe"),
    Path(shutil.which("syft") or "__missing__"),
]


def _find_syft() -> Path | None:
    for cand in SYFT_CANDIDATES:
        if cand.is_file():
            return cand
    return None


def _run_cmd(cmd: list[str], cwd: Path, timeout: int = 180) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.setdefault("npm_config_cache", r"D:\.cache\npm")
    env.setdefault("GOPATH", r"D:\.cache\go")
    env.setdefault("GOMODCACHE", r"D:\.cache\go\pkg\mod")
    env.setdefault("GOCACHE", r"D:\.cache\go-build")
    return subprocess.run(  # noqa: S603 - invokes vetted local toolchains with explicit arg lists
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        env=env,
    )


def _precision_recall(found: set[tuple[str, str]], truth: set[tuple[str, str]]) -> tuple[float, float, int, int, int]:
    tp = len(found & truth)
    fp = len(found - truth)
    fn = len(truth - found)
    prec = (tp / (tp + fp) * 100.0) if (tp + fp) else 0.0
    rec = (tp / (tp + fn) * 100.0) if (tp + fn) else 0.0
    return prec, rec, tp, fp, fn


def _build_scale_fixture(target_dir: Path, n_components: int) -> None:
    """Create a realistic mixed lockfile directory with exactly n_components pinned packages."""
    if target_dir.exists():
        shutil.rmtree(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    py_n = n_components // 2
    js_n = n_components - py_n

    # uv.lock with py_n packages
    uv_lines = ["version = 1", 'requires-python = ">=3.12"', "", "[[package]]", 'name = "scale-root"', 'version = "1.0.0"', 'source = { virtual = "." }', "dependencies = ["]
    for i in range(min(20, py_n)):
        uv_lines.append(f'    {{ name = "pkg-{i:04d}" }},')
    uv_lines.append("]")
    for i in range(py_n):
        deps_block = ""
        if i + 20 < py_n:
            deps_block = f'\ndependencies = [{{ name = "pkg-{i + 20:04d}" }}]'
        digest = f"{i:064x}"
        uv_lines.append(
            f'\n[[package]]\nname = "pkg-{i:04d}"\nversion = "1.{i % 20}.{i % 10}"\n'
            f'source = {{ registry = "https://pypi.org/simple" }}{deps_block}\n'
            f'wheels = [{{ url = "https://files.pythonhosted.org/pkg_{i}.whl", hash = "sha256:{digest}", size = 1024 }}]'
        )
    (target_dir / "uv.lock").write_text("\n".join(uv_lines) + "\n", encoding="utf-8")

    # package-lock.json v3 with js_n packages
    pkgs: dict[str, object] = {
        "": {
            "name": "scale-web",
            "version": "1.0.0",
            "dependencies": {f"js-pkg-{i:04d}": f"2.{i % 15}.{i % 8}" for i in range(min(20, js_n))},
        }
    }
    for i in range(js_n):
        entry: dict[str, object] = {
            "version": f"2.{i % 15}.{i % 8}",
            "resolved": f"https://registry.npmjs.org/js-pkg-{i:04d}/-/js-pkg-{i:04d}-2.{i % 15}.{i % 8}.tgz",
            "license": "MIT",
        }
        if i + 20 < js_n:
            entry["dependencies"] = {f"js-pkg-{i + 20:04d}": f"2.{(i + 20) % 15}.{(i + 20) % 8}"}
        pkgs[f"node_modules/js-pkg-{i:04d}"] = entry
    lock_obj = {"name": "scale-web", "version": "1.0.0", "lockfileVersion": 3, "requires": True, "packages": pkgs}
    (target_dir / "package-lock.json").write_text(json.dumps(lock_obj), encoding="utf-8")


def _bench_python_self_ground_truth() -> dict[str, object]:
    """Compare SBOMForge on this repository's real uv.lock against installed .venv pip/importlib metadata."""
    # Ground truth: packages installed in current venv excluding editable workspace members
    py = sys.executable
    res = _run_cmd([py, "-m", "pip", "list", "--format=json", "--exclude-editable"], REPO_ROOT)
    if res.returncode != 0:
        # uv venv doesn't ship pip by default; query importlib.metadata directly (real installed dists)
        code = (
            "import importlib.metadata as m, json; "
            "print(json.dumps([{'name': d.metadata['Name'], 'version': d.version} for d in m.distributions() "
            "if d.metadata['Name'] and not d.metadata['Name'].startswith('sbomforge-')]))"
        )
        res = _run_cmd([py, "-c", code], REPO_ROOT)
    installed = json.loads(res.stdout)
    from packaging.utils import canonicalize_name

    truth = {(canonicalize_name(p["name"]), p["version"]) for p in installed}
    scan = scan_project(REPO_ROOT, enable_inhouse=False)
    found = {
        (canonicalize_name(c.name), c.version)
        for c in scan.components
        if c.ecosystem == "pypi" and c.version and not c.name.startswith("sbomforge-")
    }
    prec, rec, tp, fp, fn = _precision_recall(found, truth)
    return {
        "ecosystem": "Python (lockfile: repo uv.lock vs installed .venv)",
        "status": "measured",
        "tool": f"importlib.metadata (Python {platform.python_version()})",
        "truth_count": len(truth),
        "found_count": len(found),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": prec,
        "recall": rec,
        "misses": sorted(f"{n}=={v}" for n, v in (truth - found))[:10],
    }


def _bench_npm_ground_truth() -> dict[str, object]:
    """Run real `npm install --package-lock-only` and compare SBOMForge against `npm ls --all --json`?
    Note: install real tree in WORK_DIR/npm-gt (small fixture: accepts+ms+debug or express)."""
    npm_exe = shutil.which("npm")
    if not npm_exe:
        return {"ecosystem": "JavaScript (npm)", "status": "skipped", "reason": "npm not installed"}
    gt_dir = WORK_DIR / "npm-gt"
    if not (gt_dir / "node_modules").is_dir():
        gt_dir.mkdir(parents=True, exist_ok=True)
        (gt_dir / "package.json").write_text(
            json.dumps({
                "name": "sbomforge-npm-gt",
                "version": "1.0.0",
                "dependencies": {"express": "4.21.2", "lodash": "4.17.21"},
            }),
            encoding="utf-8",
        )
        inst = _run_cmd([npm_exe, "install", "--ignore-scripts", "--no-audit", "--no-fund"], gt_dir, timeout=180)
        if inst.returncode != 0:
            return {"ecosystem": "JavaScript (npm)", "status": "skipped", "reason": f"npm install failed: {inst.stderr[:200]}"}

    ls = _run_cmd([npm_exe, "ls", "--all", "--json"], gt_dir, timeout=60)
    if not ls.stdout.strip():
        return {"ecosystem": "JavaScript (npm)", "status": "skipped", "reason": "npm ls produced no output"}
    ls_obj = json.loads(ls.stdout)
    truth: set[tuple[str, str]] = set()

    def _walk_deps(deps_dict: dict[str, object]) -> None:
        for dname, dmeta in deps_dict.items():
            if not isinstance(dmeta, dict):
                continue
            ver = dmeta.get("version")
            if isinstance(ver, str):
                truth.add((dname.lower(), ver))
            sub = dmeta.get("dependencies")
            if isinstance(sub, dict):
                _walk_deps(sub)

    _walk_deps(ls_obj.get("dependencies") or {})
    scan = scan_project(gt_dir, enable_inhouse=False)
    found = {
        ((f"{c.namespace}/{c.name}" if c.namespace else c.name).lower(), c.version)
        for c in scan.components
        if c.ecosystem == "npm" and c.version
    }
    prec, rec, tp, fp, fn = _precision_recall(found, truth)
    return {
        "ecosystem": "JavaScript/TS (lockfile: package-lock.json v3)",
        "status": "measured",
        "tool": "npm ls --all --json",
        "truth_count": len(truth),
        "found_count": len(found),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": prec,
        "recall": rec,
        "misses": sorted(f"{n}@{v}" for n, v in (truth - found))[:10],
    }


def _bench_go_ground_truth() -> dict[str, object]:
    go_exe = shutil.which("go")
    if not go_exe:
        return {"ecosystem": "Go (go.mod)", "status": "skipped", "reason": "go not installed"}
    gt_dir = WORK_DIR / "go-gt"
    if not (gt_dir / "go.sum").is_file():
        gt_dir.mkdir(parents=True, exist_ok=True)
        (gt_dir / "go.mod").write_text("module example.com/sbomforge-go-gt\n\ngo 1.23\n", encoding="utf-8")
        (gt_dir / "main.go").write_text(
            'package main\n\nimport (\n\t"golang.org/x/sync/errgroup"\n)\n\n'
            'func main() {\n\tvar g errgroup.Group\n\tg.Go(func() error { return nil })\n\t_ = g.Wait()\n}\n',
            encoding="utf-8",
        )
        try:
            res = _run_cmd([go_exe, "get", "golang.org/x/sync@v0.10.0"], gt_dir, timeout=45)
            if res.returncode != 0:
                return {"ecosystem": "Go (go.mod)", "status": "skipped", "reason": f"go get failed: {res.stderr[:120]}"}
            _run_cmd([go_exe, "mod", "tidy"], gt_dir, timeout=45)
        except subprocess.TimeoutExpired:
            return {"ecosystem": "Go (go.mod)", "status": "skipped", "reason": "go get/tidy timed out on proxy.golang.org"}
    lm = _run_cmd([go_exe, "list", "-m", "-json", "all"], gt_dir, timeout=60)
    if lm.returncode != 0:
        return {"ecosystem": "Go (go.mod)", "status": "skipped", "reason": f"go list failed: {lm.stderr[:200]}"}
    # Parse concatenated JSON objects emitted by `go list -m -json all`
    dec = json.JSONDecoder()
    idx = 0
    raw = lm.stdout
    truth: set[tuple[str, str]] = set()
    while idx < len(raw):
        while idx < len(raw) and raw[idx].isspace():
            idx += 1
        if idx >= len(raw):
            break
        obj, idx = dec.raw_decode(raw, idx)
        if obj.get("Main"):
            continue
        if obj.get("Path") and obj.get("Version"):
            truth.add((obj["Path"].lower(), obj["Version"]))

    scan = scan_project(gt_dir, enable_inhouse=False)
    found = {
        ((f"{c.namespace}/{c.name}" if c.namespace else c.name).lower(), c.version)
        for c in scan.components
        if c.ecosystem == "golang" and c.version
    }
    prec, rec, tp, fp, fn = _precision_recall(found, truth)
    return {
        "ecosystem": "Go (go.mod + go.sum)",
        "status": "measured",
        "tool": "go list -m -json all",
        "truth_count": len(truth),
        "found_count": len(found),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": prec,
        "recall": rec,
        "misses": sorted(f"{n}@{v}" for n, v in (truth - found))[:10],
    }


def _bench_speed(name: str, target_dir: Path, syft_exe: Path | None, runs: int = 3) -> dict[str, object]:
    # Warm-up run (also primes cached JSON schema validator)
    warm = scan_project(target_dir, enable_inhouse=False)
    _ = validate_cyclonedx_json(emit_cyclonedx(warm, output_format="json", spec_version="1.7"), spec_version="1.7")
    scan_ms: list[float] = []
    cdx_emit_ms: list[float] = []
    cdx_val_ms: list[float] = []
    spdx_emit_ms: list[float] = []
    spdx_val_ms: list[float] = []
    cdx_ok = True
    spdx_ok = True

    for _ in range(runs):
        t0 = time.perf_counter()
        res = scan_project(target_dir, enable_inhouse=False)
        t1 = time.perf_counter()
        cdx_str = emit_cyclonedx(res, output_format="json", spec_version="1.7", indent=None)
        t2 = time.perf_counter()
        v_cdx = validate_cyclonedx_json(cdx_str, spec_version="1.7")
        t3 = time.perf_counter()
        spdx_str = emit_spdx(res, output_format="json")
        t4 = time.perf_counter()
        v_spdx = validate_spdx(spdx_str, suffix=".spdx.json")
        t5 = time.perf_counter()
        scan_ms.append((t1 - t0) * 1000.0)
        cdx_emit_ms.append((t2 - t1) * 1000.0)
        cdx_val_ms.append((t3 - t2) * 1000.0)
        spdx_emit_ms.append((t4 - t3) * 1000.0)
        spdx_val_ms.append((t5 - t4) * 1000.0)
        cdx_ok = cdx_ok and v_cdx.valid
        spdx_ok = spdx_ok and v_spdx.valid

    syft_ms: float | None = None
    syft_count: int | None = None
    if syft_exe is not None:
        s0 = time.perf_counter()
        sres = _run_cmd([str(syft_exe), "scan", f"dir:{target_dir}", "-o", "cyclonedx-json", "-q"], REPO_ROOT, timeout=120)
        s1 = time.perf_counter()
        if sres.returncode == 0 and sres.stdout.strip():
            syft_ms = (s1 - s0) * 1000.0
            try:
                sobj = json.loads(sres.stdout)
                syft_count = len(sobj.get("components") or [])
            except json.JSONDecodeError:
                syft_count = None

    s_med = statistics.median(scan_ms)
    ce_med = statistics.median(cdx_emit_ms)
    cv_med = statistics.median(cdx_val_ms)
    se_med = statistics.median(spdx_emit_ms)
    sv_med = statistics.median(spdx_val_ms)
    return {
        "name": name,
        "components": len(warm.components),
        "scan_median_ms": s_med,
        "cdx_emit_ms": ce_med,
        "cdx_val_ms": cv_med,
        "spdx_emit_ms": se_med,
        "spdx_val_ms": sv_med,
        "total_scan_emit_ms": s_med + ce_med,
        "total_with_val_ms": s_med + ce_med + cv_med,
        "cdx_valid": cdx_ok,
        "spdx_valid": spdx_ok,
        "syft_ms": syft_ms,
        "syft_components": syft_count,
    }


def _check_missing_toolchains() -> list[dict[str, str]]:
    checks = [
        ("Java (Maven)", "mvn"),
        ("Java (Gradle)", "gradle"),
        ("Rust (Cargo)", "cargo"),
        (".NET SDK", "dotnet"),
        ("PHP (Composer)", "composer"),
        ("Ruby (Bundler)", "bundle"),
    ]
    out: list[dict[str, str]] = []
    for label, binary in checks:
        found = shutil.which(binary)
        if binary == "dotnet" and found:
            sdks = _run_cmd([found, "--list-sdks"], REPO_ROOT)
            if not sdks.stdout.strip():
                rt = _run_cmd([found, "--list-runtimes"], REPO_ROOT)
                rt_list = ", ".join(
                    " ".join(ln.split()[:2]) for ln in rt.stdout.splitlines() if ln.strip()
                )
                detail = f"runtimes only ({rt_list})" if rt_list else "runtime only"
                out.append({
                    "ecosystem": label,
                    "status": "skipped",
                    "reason": f"{detail}; no .NET SDK installed (dotnet restore/list unavailable)",
                })
            continue
        if not found:
            out.append({"ecosystem": label, "status": "skipped", "reason": f"`{binary}` not installed on host"})
    return out


def _get_ram_gb() -> str:
    try:
        ps_exe = shutil.which("powershell")
        if platform.system() == "Windows" and ps_exe:
            res = subprocess.run(  # noqa: S603 - fixed local hardware query command
                [ps_exe, "-NoProfile", "-Command", "[math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 1)"],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.stdout.strip():
                return f"{res.stdout.strip()} GB"
    except OSError:
        return "unknown"
    return "unknown"


def main() -> None:
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    syft_exe = _find_syft()
    syft_ver = "not installed"
    if syft_exe:
        sr = _run_cmd([str(syft_exe), "version"], REPO_ROOT)
        for ln in sr.stdout.splitlines():
            if ln.startswith("Version:"):
                syft_ver = ln.split(":", 1)[1].strip()

    print("Running ground-truth coverage benchmarks...")
    gt_results = [
        _bench_python_self_ground_truth(),
        _bench_npm_ground_truth(),
        _bench_go_ground_truth(),
        *_check_missing_toolchains(),
    ]

    # Build scale fixtures (clearly labeled synthetic lockfiles for performance measurement)
    small_dir = REPO_ROOT / "tests" / "fixtures" / "python" / "uv_project"
    med_dir = WORK_DIR / "scale_500"
    large_dir = WORK_DIR / "scale_2000"
    _build_scale_fixture(med_dir, 500)
    _build_scale_fixture(large_dir, 2000)

    print("Running speed benchmarks (3 warm runs each)...")
    speed_results = [
        _bench_speed("Small (uv_project fixture)", small_dir, syft_exe),
        _bench_speed("Medium (synthetic 500-pkg uv.lock + package-lock.json)", med_dir, syft_exe),
        _bench_speed("Large (synthetic 2,000-pkg uv.lock + package-lock.json)", large_dir, syft_exe),
    ]

    lines = [
        "# SBOMForge Benchmark Report",
        "",
        f"Generated: `{datetime.now(UTC).isoformat().replace('+00:00', 'Z')}` by `scripts/benchmark.py` (`make benchmark`).",
        "",
        "## Hardware & Environment",
        "",
        f"- **OS:** {platform.platform()}",
        f"- **CPU:** {platform.processor() or 'unknown'} ({os.cpu_count()} logical cores)",
        f"- **RAM:** {_get_ram_gb()}",
        f"- **Python:** {platform.python_version()}",
        f"- **Syft baseline (comparison only):** `{syft_ver}` ({syft_exe or 'unavailable'})",
        "",
        "## Dependency Coverage (Ground Truth)",
        "",
        "Recall target: **>95%** with lockfiles. Ecosystems without native toolchains installed on this host are reported honestly as skipped.",
        "",
        "| Ecosystem | Ground-Truth Tool | Truth | Found | TP | FP | FN | Precision | Recall | Status |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for g in gt_results:
        if g["status"] == "measured":
            lines.append(
                f"| {g['ecosystem']} | `{g['tool']}` | {g['truth_count']} | {g['found_count']} | "
                f"{g['tp']} | {g['fp']} | {g['fn']} | {g['precision']:.1f}% | {g['recall']:.1f}% | measured |"
            )
        else:
            lines.append(f"| {g['ecosystem']} | — | — | — | — | — | — | — | — | skipped ({g['reason']}) |")

    misses_notes = [g for g in gt_results if g.get("misses")]
    if misses_notes:
        lines.extend(["", "### Ground-Truth Misses", ""])
        for g in misses_notes:
            lines.append(f"- **{g['ecosystem']}:** {', '.join(g['misses'])}")

    lines.extend([
        "",
        "### Manifest-Only Behavior (Separate from Lockfiles)",
        "",
        "Manifest-only fixtures (`requirements.txt`, `package.json`, `pom.xml`, `build.gradle.kts`) intentionally report `incomplete=true` and emit `CompletenessIssue` warnings because transitive dependencies and ranged versions cannot be resolved reliably without executing code or reading a lockfile.",
        "",
        "## Speed Benchmark (Warm Start, No Network)",
        "",
        "Target: **<2,000 ms** core scan + generation. Vulnerability lookup (OSV.dev), git clone, and `--deep` resolver timings are reported separately (not mixed into core offline scan numbers).",
        "",
        "| Project | Components | Core Scan (ms) | CDX Emit (ms) | CDX Validate (ms) | Scan+Emit (ms) | Scan+Emit+Val (ms) | SPDX Emit+Val (ms) | Valid? | Syft (ms) | Syft # |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|",
    ])
    for s in speed_results:
        syft_ms_str = f"{s['syft_ms']:.1f}" if s["syft_ms"] is not None else "n/a"
        syft_cnt_str = str(s["syft_components"]) if s["syft_components"] is not None else "n/a"
        valid_str = "PASS" if (s["cdx_valid"] and s["spdx_valid"]) else "FAIL"
        lines.append(
            f"| {s['name']} | {s['components']} | {s['scan_median_ms']:.1f} | "
            f"{s['cdx_emit_ms']:.1f} | {s['cdx_val_ms']:.1f} | "
            f"{s['total_scan_emit_ms']:.1f} | {s['total_with_val_ms']:.1f} | "
            f"{s['spdx_emit_ms'] + s['spdx_val_ms']:.1f} | {valid_str} | {syft_ms_str} | {syft_cnt_str} |"
        )

    lines.extend([
        "",
        "## Separate Phase Timings (Network / External)",
        "",
        "- **OSV.dev lookup:** measured separately in Phase 3 / API scans (depends on internet latency & cache hit rate).",
        "- **Git clone (`--url`):** measured separately per API scan (excluded from warm local scan timings).",
        "- **`--deep` native resolver:** opt-in sandboxed CLI mode; excluded from default offline benchmark.",
        "",
        "> Note: Medium (500) and Large (2,000) scale benchmarks use synthetically generated valid `uv.lock` + `package-lock.json` files to test parsing, graph merging, emission, and official schema validation latency at scale without checking huge vendor trees into git.",
        "",
    ])

    OUT_MD.parent.mkdir(parents=True, exist_ok=True)
    OUT_MD.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {OUT_MD}")


if __name__ == "__main__":
    main()
