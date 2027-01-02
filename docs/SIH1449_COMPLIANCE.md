# SIH1449 Compliance & Requirements Traceability Matrix

**Problem Statement:** NTRO — SIH1449 (`SAH/2023/S-3/0004`, Smart Automation) — Software Bill of Materials (SBOM) generation for custom-developed, polyglot, and in-house software.

> **Benchmark note:** Runtime and recall figures below match [BENCHMARK.md](./BENCHMARK.md) (`2027-01-02T15:52:52Z`) and [results.tsv](../autoresearch/results.tsv) (post `cyclonedx.py` H1 direct JSON serializer & `spdx.py` H2 O(N) dedup).

---

## 1. Requirements Traceability Matrix

| # | SIH1449 Requirement | Status | Verified Repo Evidence (Paths / Commands) | Honest Gaps / Notes |
|---|---|---|---|---|
| 1 | **Python implementation** | MET | Monorepo workspace (`pyproject.toml`, Python `>=3.12`; host `3.13.7`): `core/src/sbomforge_core/`, `cli/src/sbomforge_cli/main.py`, `api/src/sbomforge_api/main.py`. Locked via `uv.lock`. | `web/` frontend is TypeScript/React (consumed over REST/SSE). |
| 2 | **SPDX & CycloneDX standards** | MET | `core/src/sbomforge_core/emit/cyclonedx.py` (1.7 default & 1.6 JSON/XML + separate VDR/VEX), `core/src/sbomforge_core/emit/spdx.py` (2.3 JSON & tag-value), `core/src/sbomforge_core/validate.py` (strict schema validators), `core/src/sbomforge_core/emit/sign.py` (Ed25519 detached signing), `core/src/sbomforge_core/emit/reports.py` (HTML/CSV), `core/src/sbomforge_core/emit/sarif.py` (SARIF 2.1.0). Validated self-SBOMs in `docs/self-sbom/`. | SPDX `3.0.1` deferred as stretch goal. |
| 3 | **Custom / in-house & unmanaged code** | MET | `core/src/sbomforge_core/inhouse/first_party.py` (git commit/branch/remote + SHA-256), `core/src/sbomforge_core/inhouse/vendored.py` (`vendor/`/`third_party/` banners, SPDX headers, JAR `META-INF`, SHA-256), `core/src/sbomforge_core/inhouse/ast_imports.py` (Python `ast` + JS/TS `tree-sitter`). Private namespace/registry isolation via `sbomforge.yaml` (`origin=first_party`, never sent to OSV.dev). | Dynamic imports/reflection and stripped vendored binaries without headers are flagged `incomplete=true` / low confidence (see [LIMITATIONS.md](./LIMITATIONS.md)). |
| 4 | **Multi-ecosystem parsers (9)** | MET | `core/src/sbomforge_core/parsers/`: `python.py` (`uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements*.txt`, `pyproject.toml`), `javascript.py` (`package-lock.json`, `yarn.lock`, multi-doc `pnpm-lock.yaml` v9+, `package.json`), `java.py` (`pom.xml`, `gradle.lockfile`, `build.gradle*`), `go.py` (`go.mod`, `go.sum` notice), `rust.py` (`Cargo.lock`, `Cargo.toml`), `dotnet.py` (`packages.lock.json`, `*.csproj`), `php.py` (`composer.lock`, `composer.json`), `ruby.py` (`Gemfile.lock`), `cpp.py` (`conan.lock`, `vcpkg.json`). Multi-doc `web/pnpm-lock.yaml` parses `119/119` npm packages and workspace `uv.lock` resolves member manifests cleanly (self-scan `210` components, `351` edges, `incomplete=false`, `0` issues, `6/7` NTIA at `100.0%`). | Manifest-only projects without lockfiles report `incomplete=true` and `CompletenessIssue` warnings. |
| 5 | **>95% dependency coverage** | PARTIAL | Measured lockfile ground truth in [BENCHMARK.md](./BENCHMARK.md): **Python** `100.0%` recall (`82/82`, `98.8%` prec.), **JS/TS** `100.0%` recall (`70/70`, `100.0%` prec.), **Go** `100.0%` recall (`1/1`, `100.0%` prec.). | **6/9 ecosystems unmeasured locally:** `mvn`, `gradle`, `cargo`, `composer`, `bundle` missing; `dotnet` has runtimes only (`6.0.16`, `8.0.21`), no SDK (`dotnet restore`/`list` unavailable). |
| 6 | **<2s runtime (generation)** | PARTIAL | [BENCHMARK.md](./BENCHMARK.md) & [results.tsv](../autoresearch/results.tsv) (`exp2`/`exp3`): `Scan+Emit` (default `run_sast=True`) **657.1 ms** (Small, 6), **698.0 ms** (Medium, 501), **925.0 ms** (Large, 2,001; CDX emit **45.3 ms**; vs Syft `1.58.0` **2,007.5 ms**). Isolated `run_sast=False` Large `Scan+Emit`: **205.9 ms**. SPDX Emit+Val: **19.0 ms** / **206.9 ms** / **1,974.9 ms**. | Pure-Python `jsonschema` strict validation on Large (2,001) takes **3,930.7 ms** (**4,855.7 ms** `Scan+Emit+Val`). Small/Medium `Scan+Emit+Val` are **660.0 ms** / **1,064.5 ms**. |
| 7 | **REST API** | MET | `api/src/sbomforge_api/main.py` (FastAPI `/api/v1/*`, Swagger `/api/docs`): `/health`, `/api/v1/health`, `/api/v1/db/stats`, `/api/v1/db/osv-cache/clear`, `/api/v1/scans` (`POST`/`GET`/`DELETE`), `/events` (SSE), `/sbom?format=`, `/vulnerabilities`, `/security`, `/intel`, `/diff`, `/web-audit`, `/full-review`, `/code-audit`, `/lighthouse/import`, `/ai/*`. Constant-time `X-API-Key`, rate limit, zip-slip/bomb & SSRF guards, `deep=False` hardcoded. | Live preview `:8001` currently runs SQLite `preview.db` (`auth_required=false`, 14 scans, 146 OSV cache rows). In-memory rate limiter/SSE bus is single-instance. |
| 8 | **CLI** | MET | `cli/src/sbomforge_cli/main.py` (Typer): `scan`, `validate`, `report`, `diff`, `audit-url`, `serve`, `db status`, `db init`, `db clear-cache`. Documented stable exit codes: `0` OK, `1` error, `2` usage, `3` schema invalid, `4` `--fail-on` severity threshold, `5` SPDX license policy. | No `--version` root flag (version is exposed via API `/health` and package metadata). |
| 9 | **CI/CD integration** | MET | `action/action.yml` (GitHub composite action, `exit-code` output, 40-char SHA pins), `.github/workflows/ci.yml` (lint + pytest `>=80%` cov gate + self-SBOM + web build, 40-char SHA pins), `.gitlab-ci.yml` (pinned `python:3.13.7-slim`, preserves exact `0/3/4/5` gate code while generating/validating both CDX & SPDX), `Jenkinsfile` (declarative, pinned `python:3.13.7-slim`, same guard). | External CI runners have not been triggered from this local workspace audit. |
| 10 | **Vulnerability DBs & intel** | MET | `core/src/sbomforge_core/vuln/osv.py` (OSV.dev batch API, TTL cache, `--offline`, tri-state `vulnerable` / `no_known_vulnerabilities` / `not_checked`, strict `first_party` exclusion) + `core/src/sbomforge_core/vuln/kev_epss.py` (CISA KEV & FIRST.org EPSS enrichment for third-party CVEs only). | First-party/unversioned items stay `not_checked`. Live advisory coverage depends on upstream feeds/cache. |
| 11 | **Syft / Trivy note** | MET | Zero Syft runtime dependency — `core/` uses custom parsers. `D:\tools\syft\syft.exe` (`1.58.0`) is strictly an optional benchmark comparison baseline in `scripts/benchmark.py`. **Zero Trivy / `trivy-action`** anywhere in `action/`, `.gitlab-ci.yml`, `Jenkinsfile`, or `.github/workflows/ci.yml` (avoiding `CVE-2026-33634`, March 2026). | Keep policy intact on future CI templates. |
| 12 | **SQL / PostgreSQL + Docker** | PARTIAL | `core/src/sbomforge_core/storage.py` (SQLAlchemy 2.x; SQLite WAL default, PostgreSQL via `psycopg 3`, `SBOMFORGE_DATABASE_URL`/`DATABASE_URL`), `Dockerfile.api` (`python:3.13.7-slim`, SHA-256-verified `uv 0.14.0`, non-root `10001:10001`), `Dockerfile.web` (`node:24.18.0-alpine` -> `nginxinc/nginx-unprivileged:1.27.5-alpine`, non-root `101`), `docker-compose.yml`, `docker-compose.postgres.yml` (`postgres:17-alpine`). | **Docker Desktop daemon is stopped locally** (`dockerDesktopLinuxEngine` pipe absent), so Compose / PostgreSQL 17 runtime was not live-tested on this host. |
| 13 | **Hosting / Design / Tooling** | HONEST GAP | `vercel.json` / `app.py` (serverless config), `docs/MCP_SETUP.md`. | **Vercel HTTP 402** (account quota/billing gate blocks live deploy). **Figma Design file live:** [`SBOMForge — SIH1449 Architecture & UI Kit`](https://www.figma.com/design/i9e2Xbvkhn9UFQv9ZdNzux) (4 frames, 550 nodes, IBM Plex Sans/Mono). **`gstack` not installed** on this host. |

---

## 2. CLI Verification Summary (Actual `sbomforge.exe --help` vs CI/CD)

Verified against `D:\projects\sbomforge\.venv\Scripts\sbomforge.exe` and `cli/src/sbomforge_cli/main.py`:

- **Root commands:** `scan`, `validate`, `report`, `diff`, `audit-url`, `serve`, `db` (`status`, `init`, `clear-cache`). *(No `db query`, no `db search`, no root `--version`.)*
- **Exit codes:** `0` (`EXIT_OK`), `1` (`EXIT_ERROR`), `2` (`EXIT_USAGE`), `3` (`EXIT_VALIDATION_FAILED`), `4` (`EXIT_VULN_THRESHOLD`), `5` (`EXIT_LICENSE_POLICY`).
- **`action/action.yml`:** Flags `--format`, `--spec-version` (now gated to `cyclonedx` only), `--output`, `--vex-output`, `--vulns`, `--offline`, `--fail-on`, `--config` all match `scan`. Captures and exposes `outputs.exit-code` while returning exact exit code `0/3/4/5` and keeping `if: always()` artifact upload. 3/3 GitHub Actions pinned to full 40-char commit SHAs. Zero Trivy.
- **`.gitlab-ci.yml`:** Flags `--format`, `--spec-version`, `--output`, `--vex-output`, `--vulns`, `--fail-on`, and `validate` match CLI. Updated to capture `GATE_RC` / `SPDX_RC` so both CycloneDX and SPDX outputs run and validate (when written) before returning the exact non-zero exit code (`3`/`4`/`5`). Pinned `python:3.13.7-slim`. Zero Trivy.
- **`Jenkinsfile`:** Flags match CLI. Updated to guard SPDX scan (`SPDX_RC`) and conditional `validate` calls so exit `3` (missing file after schema failure) or exit `5` (license policy on SPDX) never masks the true exit code. Pinned `python:3.13.7-slim`. Zero Trivy.
- **`.github/workflows/ci.yml`** *(read-only audit):* All 6 `uses:` entries pinned to full 40-char commit SHAs; zero Trivy.

---

## 3. Figma-Ready UI/UX & Architecture Wireframe Spec

Live Figma Design file created: [`SBOMForge — SIH1449 Architecture & UI Kit`](https://www.figma.com/design/i9e2Xbvkhn9UFQv9ZdNzux) (4 frames, 550 nodes, IBM Plex Sans/Mono). Spec below mirrors the live app in `web/src/App.tsx`, `web/src/components/Layout.tsx`, and `web/src/index.css`.

### 3.1 Canvas & Layout Grid
- **Desktop frame:** `1280 × 800` (primary demo slides), max content container `1360px`, horizontal padding `24px` (`sm:px-6`), vertical padding `32px`.
- **Mobile frame:** `390 × 844`, horizontal scroll nav strip (`40px` height) beneath top bar.
- **Shell (`Layout`):** Sticky top bar `48px` (`BrandMark` 18×18 + `SBOMForge 0.1.0` + 7 primary nav links + live API dot/version badge + conditional `API key` modal trigger + Light/Dark toggle) + `<main>` + slim mono footer (`SBOMForge · SIH1449 | CycloneDX 1.7 / 1.6 · SPDX 2.3 · OSV.dev (third-party PURLs only)`).

### 3.2 Design Tokens (`web/src/index.css`)
- **Fonts:** UI = `IBM Plex Sans` (400/500/600); Mono/metrics/code = `IBM Plex Mono` (`.tabular` for KPIs & tables).
- **Light mode:** `bg #f6f6f3` · `surface #ffffff` · `surface-subtle #f0efe9` · `border #dfded8` · `border-strong #c8c6be` · `ink #141517` · `ink-secondary #4e5157` · `ink-muted #70737a` · `accent #0f5f5c` · `accent-soft #e6f2f1` · `btn-bg #141517` · `btn-ink #f6f6f3` · `ok #067647` · `warn #b45309` · `danger #b42318`.
- **Dark mode:** `bg #0d0e10` · `surface #141619` · `surface-subtle #1a1d21` · `border #25282e` · `border-strong #343840` · `ink #ecebe6` · `ink-secondary #a2a5ad` · `ink-muted #7d818b` · `accent #45b3a8` · `accent-soft rgba(69,179,168,0.12)` · `btn-bg #ecebe6` · `btn-ink #111214` · `ok #47cd89` · `warn #fbbf24` · `danger #f97066`.
- **Radii / strokes:** Cards & modals `6px` (`1px solid var(--border)`), buttons/inputs `4px`, pills full/4px, dotted graph canvas (`18px` radial dot grid).

### 3.3 Screen Map (8 Routes)
| Frame | Route | Primary Blocks |
|---|---|---|
| `01_Overview` | `/` | Hero value prop (SIH1449, 9 ecosystems, private isolation), CTA buttons (`New Scan`, `Full Review`), architecture summary & recent scans/health strip. |
| `02_NewScan` | `/scan` | Segmented source toggle (`Upload .zip` / `Git HTTPS URL`), options (`OSV vulns`, `Offline`, `SAST`, `Severity gate`), `Start Scan` -> live SSE stage stepper. |
| `03_FullReview` | `/review` | Unified URL + optional GitHub repo intake, Lighthouse JSON importer, DevTools telemetry & correlated P0–P3 report panel. |
| `04_Results` | `/scans/:id` | 6 KPI cards (Total / First-Party / Vendored / Unmanaged AST / Vulns / NTIA), filterable component table, Export bar (`CDX 1.7/1.6`, `SPDX JSON/TV`, `VEX`, `SARIF`, `HTML`, `CSV`), tabbed **Dependency Graph**, **Security**, **Intel**, right-hand **Evidence & Advisory Drawer**. |
| `05_HistoryDiff` | `/history` | Live **Database status bar** (dialect/latency/scans/OSV cache), persisted scan list + delete, side-by-side **Diff Picker** (`old` vs `new` -> Added/Removed/Upgraded/Downgraded). |
| `06_Compliance` | `/compliance` | **NTIA 7 Minimum Elements** checklist bars (`PASS`/`FAIL` + `%`), honest unknowns note (`NOASSERTION`), SPDX license policy summary. |
| `07_AiHub` | `/ai` | Local Ollama / open-weight model catalog, provider status, deterministic fallback badge (zero secret leakage). |
| `08_Docs` | `/docs` | Quick CLI cheatsheet (`scan`, `validate`, `diff`, `db`), exit codes `0/1/2/3/4/5`, API endpoint index. |

### 3.4 Reusable Figma Components
- `Header/Nav` (Light/Dark, Auth-Required on/off, API Ok/Offline states)
- `Card/KPI` (label + tabular mono figure + optional status tint)
- `Badge/Origin` (`first_party`, `third_party`, `vendored`, `unmanaged`)
- `Badge/VulnStatus` (`vulnerable`, `no_known_vulnerabilities`, `not_checked`)
- `Badge/Severity` (`critical`, `high`, `medium`, `low`, `unknown`)
- `Drawer/Evidence` (source file path + `lockfile`/`manifest`/`ast_import`/`vendored_header`/`git_module` + GHSA/KEV/EPSS list)
- `Graph/Canvas` (zoom/pan dot-grid container + node legend)
- `Bar/DbStatus` (SQLite WAL vs PostgreSQL 17, latency ms, row counts)
- `Modal/ApiKey` (`sessionStorage`, `X-API-Key`, Save/Clear/Cancel)

### 3.5 NTRO Demo Slide User Flows
1. **Scan & Private Isolation:** `01_Overview` -> `02_NewScan` (upload `polyglot-demo.zip`, `OSV=on`, `fail-on=high`) -> SSE stepper -> `04_Results` (`acme-token-svc` & `@acme/design-tokens` = `not_checked`).
2. **Evidence, Graph & Standards Export:** `04_Results` -> click `requests` -> `Drawer/Evidence` (`uv.lock` + `pyproject.toml` + advisories) -> switch to `Graph/Canvas` (dark mode) -> export `CDX 1.7`, `SPDX 2.3`, `VEX`.
3. **Persistence & Diff:** `05_HistoryDiff` -> highlight `Bar/DbStatus` -> pick baseline vs target scan -> compute diff (`Added/Removed/Upgraded/Downgraded`).
4. **Compliance & CI Gate:** `06_Compliance` -> NTIA 7-element bars (`Supplier Name 36.4%`, `Version 90.9%` on `pyyaml`) -> slide pairing CLI `exit 4` (`--fail-on high`) and `action/action.yml` / `.gitlab-ci.yml` / `Jenkinsfile`.

### 3.6 Architecture Diagram (for Figma System Slide)
```mermaid
flowchart LR
    DEV["Repo / .zip / HTTPS Git"] --> CLI["CLI (Typer) · exit 0/1/2/3/4/5"]
    DEV --> API["REST API (FastAPI v1 + SSE)"]
    CI["GitHub Action · GitLab CI · Jenkins\n(40-char SHAs · Zero Trivy)"] --> CLI
    WEB["React + TS Dashboard\n(8 Routes · Light/Dark)"] --> API
    CLI --> CORE["sbomforge_core\n9 Parsers · AST/Vendored · Policy · Sign"]
    API --> CORE
    CORE --> DB[("SQLite WAL / PostgreSQL 17\n(SQLAlchemy 2.x)")]
    CORE --> OSV["OSV.dev + KEV/EPSS\n(third-party PURLs only)"]
    CORE --> OUT["CDX 1.7/1.6 · SPDX 2.3\nVDR/VEX · SARIF · HTML · CSV"]
```
