# SBOMForge Benchmark Report

Generated: `2026-12-29T14:54:32.463199Z` by `scripts/benchmark.py` (`make benchmark`).

## Hardware & Environment

- **OS:** Windows-11-10.0.26320-SP0
- **CPU:** Intel64 Family 6 Model 183 Stepping 1, GenuineIntel (24 logical cores)
- **RAM:** 15.6 GB
- **Python:** 3.13.7
- **Syft baseline (comparison only):** `1.58.0` (D:\tools\syft\syft.exe)

## Dependency Coverage (Ground Truth)

Recall target: **>95%** with lockfiles. Ecosystems without native toolchains installed on this host are reported honestly as skipped.

| Ecosystem | Ground-Truth Tool | Truth | Found | TP | FP | FN | Precision | Recall | Status |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| Python (lockfile: repo uv.lock vs installed .venv) | `importlib.metadata (Python 3.13.7)` | 80 | 81 | 80 | 1 | 0 | 98.8% | 100.0% | measured |
| JavaScript/TS (lockfile: package-lock.json v3) | `npm ls --all --json` | 70 | 70 | 70 | 0 | 0 | 100.0% | 100.0% | measured |
| Go (go.mod + go.sum) | `go list -m -json all` | 1 | 1 | 1 | 0 | 0 | 100.0% | 100.0% | measured |
| Java (Maven) | — | — | — | — | — | — | — | — | skipped (`mvn` not installed on host) |
| Java (Gradle) | — | — | — | — | — | — | — | — | skipped (`gradle` not installed on host) |
| Rust (Cargo) | — | — | — | — | — | — | — | — | skipped (`cargo` not installed on host) |
| .NET SDK | — | — | — | — | — | — | — | — | skipped (dotnet runtime present, no SDK installed on host) |
| PHP (Composer) | — | — | — | — | — | — | — | — | skipped (`composer` not installed on host) |
| Ruby (Bundler) | — | — | — | — | — | — | — | — | skipped (`bundle` not installed on host) |

### Manifest-Only Behavior (Separate from Lockfiles)

Manifest-only fixtures (`requirements.txt`, `package.json`, `pom.xml`, `build.gradle.kts`) intentionally report `incomplete=true` and emit `CompletenessIssue` warnings because transitive dependencies and ranged versions cannot be resolved reliably without executing code or reading a lockfile.

## Speed Benchmark (Warm Start, No Network)

Target: **<2,000 ms** core scan + generation. Vulnerability lookup (OSV.dev), git clone, and `--deep` resolver timings are reported separately (not mixed into core offline scan numbers).

| Project | Components | Core Scan (ms) | CDX Emit (ms) | CDX Validate (ms) | Scan+Emit (ms) | Scan+Emit+Val (ms) | SPDX Emit+Val (ms) | Valid? | Syft (ms) | Syft # |
|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|
| Small (uv_project fixture) | 6 | 10.5 | 3.7 | 3.3 | 14.1 | 17.4 | 21.7 | PASS | 1764.2 | 7 |
| Medium (synthetic 500-pkg uv.lock + package-lock.json) | 501 | 65.3 | 360.7 | 662.8 | 426.0 | 1088.8 | 505.9 | PASS | 1591.7 | 504 |
| Large (synthetic 2,000-pkg uv.lock + package-lock.json) | 2001 | 251.7 | 1795.8 | 7302.6 | 2047.5 | 9350.1 | 5717.8 | PASS | 9648.6 | 2004 |

## Separate Phase Timings (Network / External)

- **OSV.dev lookup:** measured separately in Phase 3 / API scans (depends on internet latency & cache hit rate).
- **Git clone (`--url`):** measured separately per API scan (excluded from warm local scan timings).
- **`--deep` native resolver:** opt-in sandboxed CLI mode; excluded from default offline benchmark.

> Note: Medium (500) and Large (2,000) scale benchmarks use synthetically generated valid `uv.lock` + `package-lock.json` files to test parsing, graph merging, emission, and official schema validation latency at scale without checking huge vendor trees into git.
