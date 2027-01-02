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
- **Missing native ground-truth tools on build host:** On this Windows host, `mvn`, `gradle`, `cargo`, `composer`, and `bundle` are not installed, and `dotnet` has runtimes only (`6.0.16`, `8.0.21`) with **no .NET SDK** (`dotnet restore` / `dotnet list` unavailable), so ground-truth coverage benchmarks for those 6/9 ecosystems are honestly marked `skipped` in [BENCHMARK.md](./BENCHMARK.md) until run in a container or CI host containing them.
- **OSV.dev metadata gaps:** First-party/private packages and unversioned AST/vendored discoveries are deliberately marked `not_checked` (never misreported as clean). OSV batch coverage depends on upstream advisory databases.
- **NTIA `Supplier Name`:** Most lockfiles (`uv.lock`, `package-lock.json`, `go.mod`, `Cargo.lock`) do not record upstream supplier legal entities. SBOMForge leaves unknown suppliers as `NOASSERTION` and honestly reports NTIA `Supplier Name` as failing/partial rather than fabricating values.

## 3. Performance & Spec Scope
- **2,000-component official JSON Schema validation:** On the 2,001-component synthetic fixture ([BENCHMARK.md](./BENCHMARK.md), `2027-01-02T15:52:52Z`; post `cyclonedx.py` H1 direct JSON serializer and `spdx.py` H2 O(N) dedup), `Scan+Emit` finishes in **925.0 ms** with SAST (**45.3 ms** CDX emit; **205.9 ms** isolated `run_sast=False`; vs Syft `1.58.0` **2,007.5 ms**), and `SPDX Emit+Val` finishes in **1,974.9 ms** (**< 2 s target met**). Pure-Python `jsonschema` strict Draft-07 validation (`uniqueItems`) adds **3,930.7 ms** (**4,855.7 ms** `Scan+Emit+Val`). Small (6) and Medium (501) `Scan+Emit+Val` finish well under 2 s (**660.0 ms** and **1,064.5 ms**). See [BENCHMARK.md](./BENCHMARK.md) and [results.tsv](../autoresearch/results.tsv).
- **SPDX 3.0.1:** Deferred as a stretch goal; SPDX **2.3** JSON and tag-value are fully implemented and validated.
- **API rate limiting & SSE bus:** In-memory per-process structures suit single-instance deployments; multi-replica production deployments should swap in Redis/PostgreSQL-backed coordination.

## 4. Environment, Deployment & Tooling Gaps
- **Docker Desktop stopped locally:** The `docker` CLI (`29.5.2`) is installed, but the Linux engine daemon (`dockerDesktopLinuxEngine` pipe) is not running on this host. Container builds and the PostgreSQL 17 overlay (`docker-compose.postgres.yml`, `psycopg 3`) are defined and checked statically but were not runtime-tested against a live PostgreSQL container here; local preview (`:8001`) runs SQLite WAL (`sbomforge db status`).
- **Vercel deployment quota (HTTP 402):** Serverless deployment via `vercel.json` / `app.py` is currently blocked by HTTP 402 on the host account.
- **Figma Design file live:** [`SBOMForge — SIH1449 Architecture & UI Kit`](https://www.figma.com/design/i9e2Xbvkhn9UFQv9ZdNzux) (4 frames, 550 nodes, IBM Plex Sans/Mono); wireframe/token/flow spec lives in [SIH1449_COMPLIANCE.md](./SIH1449_COMPLIANCE.md).
- **`gstack` not installed:** The `gstack` CLI tooling is not installed on this host.
