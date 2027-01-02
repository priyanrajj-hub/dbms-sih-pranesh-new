# SBOMForge

Complete, tested **Software Bill of Materials (SBOM)** generator for custom-developed, polyglot, and in-house software (**SIH1449 — NTRO, Smart Automation**).

- **9 ecosystems with custom built-in parsers** (no Syft engine dependency): Python, JavaScript/TypeScript, Java, Go, Rust, .NET, PHP, Ruby, C/C++.
- **In-house & unmanaged code visibility:** first-party modules (git commit, remote, SHA-256), vendored/copied assets & JAR `META-INF`, and AST undeclared import detection (Python `ast` + JS/TS `tree-sitter`).
- **Private package isolation:** namespaces & registries in `sbomforge.yaml` are tagged `first_party` and **never** sent to OSV.dev or any external API.
- **Standards-strict outputs:** CycloneDX **1.7** (default) & **1.6** JSON/XML, SPDX **2.3** JSON & tag-value, separate VDR/VEX document, CSV & self-contained HTML reports, optional detached Ed25519 signing. Every emitted SBOM is validated against its official schema.
- **Vulnerabilities & compliance:** OSV.dev batch API with SQLite TTL cache, `--offline` mode, tri-state status (`vulnerable` / `no_known_vulnerabilities` / `not_checked`), SPDX licence allow/deny policy, severity gate, cross-format SBOM diff, and 7-element NTIA check.
- **Hardened REST API & Web Dashboard:** versioned FastAPI `/api/v1` service (API-key auth, zip-slip/symlink/zip-bomb guards, SSRF-blocked HTTPS git cloning, rate limits, non-root container) + responsive React/TypeScript/Tailwind dashboard (light/dark mode, live SSE scan progress, interactive dependency graph, diff, compliance).

---

## Architecture

```mermaid
flowchart LR
    CLI["cli/ (Typer)"] --> CORE["core/ (sbomforge_core)"]
    CI["action/ (GitHub Action · GitLab CI · Jenkinsfile)"] --> CLI
    WEB["web/ (React + TS + Vite + Tailwind)"] -->|REST + SSE| API["api/ (FastAPI v1)"]
    API --> CORE
    CORE --> DB[("SQLite / PostgreSQL\n(SQLAlchemy 2.x)")]
    CORE --> OSV["OSV.dev Batch API\n(third-party PURLs only)"]
    CORE --> OUT["CycloneDX 1.7/1.6 · SPDX 2.3\nVDR/VEX · CSV · HTML · Ed25519"]
```

---

## Screenshots (Real Live Scans)

| Landing | Results Table & Live OSV Findings |
|---|---|
| ![Landing](docs/screenshots/landing-light.png) | ![Results Table](docs/screenshots/results-table-light.png) |

| Evidence & Advisory Drawer | Interactive Dependency Graph (Dark Mode) |
|---|---|
| ![Evidence Drawer](docs/screenshots/results-drawer-light.png) | ![Dependency Graph](docs/screenshots/results-graph-dark.png) |

| History & SBOM Diff | NTIA 7 Minimum Elements & Compliance |
|---|---|
| ![History & Diff](docs/screenshots/history-diff-dark.png) | ![Compliance](docs/screenshots/compliance-dark.png) |

Additional captures: [new-scan-light.png](docs/screenshots/new-scan-light.png), [results-graph-light.png](docs/screenshots/results-graph-light.png), [docs-light.png](docs/screenshots/docs-light.png).

---

## Quick Start

### 1. Docker Compose (API + Website)
```bash
cp .env.example .env
# Optional: set SBOMFORGE_API_KEY and SBOMFORGE_AUTH_REQUIRED=true for locked-down hosts.
docker compose up --build
```
- Web UI: `http://localhost:8088` (override via `WEB_PORT` in `.env`)
- REST API & OpenAPI docs: `http://localhost:8000/api/docs` (set `API_PORT=8001` if port `8000` is occupied)

With **PostgreSQL 17** persistence (uses `psycopg` 3 driver):
```bash
# Set POSTGRES_PASSWORD in .env (URL-safe: python -c "import secrets; print(secrets.token_urlsafe(24))")
docker compose -f docker-compose.yml -f docker-compose.postgres.yml up --build
```

### 2. Local Development (`uv` + `pnpm`)
```bash
uv sync --all-packages
uv run pytest --cov=core/src/sbomforge_core --cov-report=term-missing
uv run ruff check core cli api tests scripts

# Start API
export SBOMFORGE_API_KEY=your-random-key
uv run sbomforge serve --host 127.0.0.1 --port 8000

# Start Web UI (in another terminal)
cd web && corepack pnpm install --frozen-lockfile && corepack pnpm dev
```

### 3. CLI
```bash
sbomforge scan . --format cyclonedx --output sbom.cdx.json --vulns --fail-on high
sbomforge scan . --format spdx --output sbom.spdx.json
sbomforge scan . --format spdx --tag-value --output sbom.spdx
sbomforge validate sbom.cdx.json
sbomforge diff old.cdx.json new.spdx.json
sbomforge report . --format html --output report.html
sbomforge db status
sbomforge db init
sbomforge db clear-cache --expired-only
```

---

## Benchmarks & Limitations

- Full measured report (hardware, ground-truth recall/precision, warm-start timings, Syft `v1.58.0` comparison): [docs/BENCHMARK.md](docs/BENCHMARK.md) · Web app & REST API benchmark (bundle, 12 endpoints, 8 Chromium routes): [docs/WEB_BENCHMARK.md](docs/WEB_BENCHMARK.md).
  - **Python** (`uv.lock` vs installed `.venv`): **100.0% recall** (82/82), **98.8% precision**.
  - **JavaScript/TS** (`package-lock.json` v3 vs `npm ls --all --json`): **100.0% recall** (70/70), **100.0% precision**.
  - **Go** (`go.mod` + `go.sum` vs `go list -m -json all`): **100.0% recall** (1/1), **100.0% precision**.
  - **Warm scan + CycloneDX emit:** Small (6) **657.1 ms** (includes `run_sast=True` subprocesses), Medium (501) **698.0 ms**, Large (2,001) **925.0 ms** (**< 2 s target met** with >1.0 s headroom; CDX emit **45.3 ms**; isolated `run_sast=False` median: **205.9 ms**). SPDX 2.3 Emit+Validate: **19.0 ms** / **206.9 ms** / **1,974.9 ms**. With strict CDX official schema validation: **660.0 ms** / **1,064.5 ms** / **4,855.7 ms** (vs Syft `v1.58.0`: 1,724.7 / 1,288.1 / 2,007.5 ms). See [autoresearch/results.tsv](autoresearch/results.tsv).
- Full NTRO SIH1449 traceability matrix & Figma wireframe spec: [docs/SIH1449_COMPLIANCE.md](docs/SIH1449_COMPLIANCE.md) · Live Figma deck: [SBOMForge — SIH1449 Architecture & UI Kit](https://www.figma.com/design/i9e2Xbvkhn9UFQv9ZdNzux).
- Known unmanaged-code and toolchain gaps: [docs/LIMITATIONS.md](docs/LIMITATIONS.md).
- Detailed docs: [Architecture](docs/ARCHITECTURE.md) · [CLI](docs/CLI.md) · [API](docs/API.md) · [Demo Script](docs/DEMO.md) · [MCP Setup](docs/MCP_SETUP.md).
- Self-generated SBOMs of SBOMForge itself: `docs/self-sbom/`.

## Supply-Chain Safety

- Python deps locked via `uv.lock`; JS deps locked via `web/pnpm-lock.yaml`.
- All GitHub Actions pinned to full 40-character commit SHAs.
- Downloaded binaries (`uv`, benchmark `syft`) verified against official SHA-256 checksums before execution.
- Zero Trivy or `trivy-action` usage (`CVE-2026-33634`, March 2026).
- Containers run as non-root (`uid 10001` API, `uid 101` Nginx).
