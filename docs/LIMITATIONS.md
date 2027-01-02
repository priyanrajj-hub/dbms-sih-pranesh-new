# Known Limitations & Honest Gaps

"Complete SBOM" cannot be guaranteed statically for arbitrary unmanaged or dynamically loaded code. SBOMForge explicitly surfaces uncertainty (`incomplete=true`, `NOASSERTION`, `confidence=low`, `CompletenessIssue` warnings) instead of guessing.

## 1. Unmanaged & In-House Code Gaps
- **Dynamic imports / reflection:** Python `importlib.import_module(var)`, `__import__(expr)`, Java `Class.forName(...)`, JS computed `import(expr)` / `require(expr)`, and plugin loaders cannot be resolved reliably by static AST analysis.
- **Import-name-to-package ambiguity:** While common Python aliases (`yaml -> pyyaml`, `cv2 -> opencv-python`, `PIL -> pillow`, etc.) are mapped, obscure packages whose import name differs from their PyPI distribution name may appear under the import name with `confidence=low`.
- **Vendored code without banners/headers:** Stripped/obfuscated/re-minified C, C++, Go, or JS code that lacks `SPDX-License-Identifier`, version banners, copyright notices, or Maven `META-INF` metadata is flagged only by SHA-256 hash when inside `vendor/` / `third_party/`, with `version=null` and `incomplete=true`.
- **C/C++ static linking & headers:** Only `conan.lock` and `vcpkg.json` are parsed; arbitrary CMake `FetchContent`, git submodules without lockfiles, or system headers are outside static manifest coverage.
- **Generated / runtime artifacts:** Container OS packages (`apk`/`dpkg`/`rpm`), dynamically fetched binaries in CI scripts, and compiled native binaries without accompanying manifests/lockfiles are not inspected.

## 2. Ecosystem & Toolchain Limitations
- **Manifest-only projects** (`requirements.txt` with ranges, `package.json` without lockfile, `pom.xml`, `build.gradle.kts`, `*.csproj`, `composer.json`, `Cargo.toml`, `vcpkg.json`) cannot resolve transitive dependencies or ranged versions without executing code or reading a lockfile; SBOMForge marks them `incomplete=true`.
- **Go `go.sum` semantics:** `go.sum` alone is never treated as the selected dependency list; `go.mod` defines selected versions and `go.sum` supplies `h1:` dirhash provenance only (not mislabeled as raw archive SHA-256).
- **Missing native ground-truth tools on build host:** On this Windows host, `mvn`, `gradle`, `cargo`, `.NET SDK`, `composer`, and `bundle` were not installed, so ground-truth coverage benchmarks for those 6 toolchains are honestly marked `skipped` in `docs/BENCHMARK.md` until run in a container or CI host containing them.
- **OSV.dev metadata gaps:** First-party/private packages and unversioned AST/vendored discoveries are deliberately marked `not_checked` (never misreported as clean). OSV batch coverage depends on upstream advisory databases.
- **NTIA `Supplier Name`:** Most lockfiles (`uv.lock`, `package-lock.json`, `go.mod`, `Cargo.lock`) do not record upstream supplier legal entities. SBOMForge leaves unknown suppliers as `NOASSERTION` and honestly reports NTIA `Supplier Name` as failing/partial rather than fabricating values.

## 3. Performance & Spec Scope
- **2,000-component official JSON Schema validation:** On the 2,001-component synthetic fixture (`2027-01-02`, post `O(N²)` `bom.validate()` bypass in `emit_cyclonedx`), `Scan+Emit` finishes in **1,920.0 ms** with SAST (**1,099.5 ms** isolated `run_sast=False`, **< 2 s target met**), while pure-Python `jsonschema` strict Draft-07 validation adds **6,248.8 ms** (**8,168.9 ms** `Scan+Emit+Val`). Small (6) and Medium (501) `Scan+Emit+Val` finish well under 2 s (**737.8 ms** and **1,467.3 ms**). See [BENCHMARK.md](./BENCHMARK.md) and [results.tsv](../autoresearch/results.tsv).
- **SPDX 3.0.1:** Deferred as a stretch goal; SPDX **2.3** JSON and tag-value are fully implemented and validated.
- **API rate limiting & SSE bus:** In-memory per-process structures suit single-instance deployments; multi-replica production deployments should swap in Redis/PostgreSQL-backed coordination.
