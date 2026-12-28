---
name: add-a-parser
description: >-
  Use this skill when adding or modifying an ecosystem manifest or lockfile parser
  plugin inside SBOMForge (`core/src/sbomforge_core/parsers/`).
---

# Add a Parser Plugin

Every ecosystem parser lives in `core/src/sbomforge_core/parsers/` and implements the single `ParserPlugin` interface so `core/detect.py` and `core/resolve.py` treat all ecosystems uniformly.

## Steps

1. **Confirm the real file format.** Verify the exact manifest/lockfile schema from upstream documentation before writing parsing logic. Do not guess field names or version formats.
2. **Create or extend the parser module** under `core/src/sbomforge_core/parsers/<ecosystem>.py`:
   - Subclass or implement `ParserPlugin` from `parsers/base.py`.
   - Set unique `name`, canonical `ecosystem` (matching PURL type, e.g. `pypi`, `npm`, `maven`, `golang`, `cargo`, `nuget`, `composer`, `gem`, `conan`, `vcpkg`), `is_lockfile`, and `priority` (lockfiles always outrank manifests).
   - Implement `match(path: Path) -> bool` using case-safe filename checks.
   - Implement `parse(ctx: ParseContext) -> ParseResult` without executing any code or spawning subprocesses from the scanned repository.
3. **Populate canonical fields truthfully:**
   - Normalized `name`, exact `version` (or `None` + `incomplete=True` if only a version range exists).
   - Valid `purl` generated via `packageurl.PackageURL`.
   - `scope` (`runtime`, `dev`, `optional`, or `unknown`), `is_direct` when known, `hashes`, `licenses`, `supplier` — never invent missing values (leave `None` so emitters emit `NOASSERTION` or omit).
   - `DependencyEdge` relationships connecting parent to child using canonical component keys.
   - `Evidence` entry on every component (`file` relative POSIX path, `method="lockfile"|"manifest"`, `detail`, optional `line`) and `confidence` (`high` for pinned lockfile, `medium` for exact manifest, `low` for ranged manifest).
   - For lockfile-less ranges, append a clear `CompletenessIssue`.
4. **Register the plugin** in `core/src/sbomforge_core/parsers/__init__.py` (`BUILTIN_PARSERS`).
5. **Handle first-party isolation.** If the file contains workspace members, local path deps, or internal registries, mark them appropriately or preserve namespace/registry metadata so `resolve.py` applies `sbomforge.yaml` rules.
6. **Add fixtures and tests:**
   - Add realistic minimal lockfile and manifest-only fixtures under `tests/fixtures/<ecosystem>/`.
   - Test parsing, direct/transitive edges, scopes, hashes, PURLs, evidence, and incomplete flagging.
   - If the native toolchain is installed, add a ground-truth check under `tests/benchmark/`.
7. **Verify:**
   ```powershell
   uv run pytest tests/ -k <ecosystem> --cov=sbomforge_core
   uv run ruff check core/
   ```
   Confirm CycloneDX 1.7/1.6 and SPDX 2.3 validation pass on a scan of the fixture directory.
