# SBOMForge 5-Minute Live Demo Script

Uses the included polyglot sample [`tests/fixtures/polyglot-demo`](../tests/fixtures/polyglot-demo) containing:
- First-party internal packages: `acme-token-svc` (private registry), `@acme/design-tokens`, `services/billing` (`acme-billing-core`, `git_module`), `github.com/acme/internal-crypto` (local `replace`)
- Vulnerable older OSS libraries: `requests==2.19.1`, `urllib3==1.24.1`, `lodash@4.17.20`
- Undeclared Python AST import: `pyyaml` (imported as `yaml` in `app/service.py`)
- Vendored asset: `vendor/jquery.min.js` (`jQuery v3.6.0`, MIT)

## Minute 0–1: Architecture & Rules
Open [README.md](../README.md) and [SIH1449_COMPLIANCE.md](./SIH1449_COMPLIANCE.md) to highlight two differentiators:
1. Custom built-in parsers across 9 ecosystems (`core/` is the single engine; zero Syft runtime dependency, zero Trivy).
2. `sbomforge.yaml` marks internal namespaces/registries first-party so private packages are **never** sent to OSV.dev.

## Minute 1–2: CLI Scan + Validation + Separate VEX + Failing CI Gate
```powershell
sbomforge scan tests\fixtures\polyglot-demo `
  --format cyclonedx --spec-version 1.7 `
  --output demo.cdx.json `
  --vex-output demo.vex.json `
  --vulns --fail-on high `
  --html-report demo-report.html
echo "Exit code: $LASTEXITCODE"   # Expect 4 (severity threshold exceeded; 5 on license policy, 3 on schema error)
```
Point out:
- `demo.cdx.json` validates strictly against CycloneDX 1.7 schema.
- `demo.vex.json` holds vulnerabilities separately from the base SBOM.
- Exit code `4` fails CI deterministically on `high`/`critical` findings (add `--offline` for air-gapped cache-only runs -> `vulns=0` on cold cache).

Emit SPDX 2.3, validate both formats, and check the database layer:
```powershell
sbomforge scan tests\fixtures\polyglot-demo --format spdx --output demo.spdx.json
sbomforge validate demo.cdx.json
sbomforge validate demo.spdx.json
sbomforge db status
```
Optional maintenance commands: `sbomforge db init`, `sbomforge db clear-cache --expired-only`. Remove temporary `demo.*` files after the walkthrough.

## Minute 2–4: Web Dashboard Walkthrough (`http://localhost:8088` Docker Compose, or `http://127.0.0.1:5173` Vite dev)
1. Show **Landing** with green `api 0.1.0` badge. If `SBOMFORGE_AUTH_REQUIRED=true` (Compose default), click **API key** and enter `SBOMFORGE_API_KEY`; when `auth_required=false` (local preview mode), the prompt is hidden.
2. Zip `tests\fixtures\polyglot-demo` first (it is not pre-zipped in git):
   ```powershell
   Compress-Archive -Path tests\fixtures\polyglot-demo\* -DestinationPath polyglot-demo.zip -Force
   ```
   Go to **New Scan**, upload `polyglot-demo.zip`, check **OSV Vulnerability Scan**, set **Severity Gate = high**, click **Start Scan** to watch live SSE stage progress.
3. On **Results**:
   - Highlight the summary cards (`11` total, `5` first-party, `1` vendored, `1` unmanaged AST, `13` edges, `PARTIAL` NTIA). Live OSV vulnerability counts depend on upstream advisory DB state (`0` when `--offline` with a cold cache).
   - Confirm `acme-token-svc` and `@acme/design-tokens` show **Not checked** (never sent to OSV.dev).
   - Click **requests** to open the Evidence & Vulnerabilities drawer (`lockfile · uv.lock`, `manifest · pyproject.toml`, GHSA advisories, fixed versions).
   - Switch to **Dependency Graph**, toggle dark mode, zoom/click nodes.
   - Click **CDX 1.7 JSON** and **SPDX JSON** download buttons.
4. Go to **History & Diff** -> note the live **Database** status bar (SQLite WAL by default, or PostgreSQL 17 when started via `docker compose -f docker-compose.yml -f docker-compose.postgres.yml up --build`), select two scans, and click **Compute Diff** (e.g., upgraded/removed packages).
5. Go to **Compliance** -> show honest **NTIA 7 Minimum Elements** checklist (`Supplier Name` `36.4%` partial because lockfiles omit supplier, `Version` `90.9%` because AST-found `pyyaml` has no version).

## Minute 4–5: Supply Chain Safety & Benchmarks
Open [docs/BENCHMARK.md](./BENCHMARK.md) and `.github/workflows/ci.yml`:
- Measured lockfile ground-truth results: Python (`82/82`, 100.0% recall / 98.8% precision), npm (`70/70`, 100.0% / 100.0%), Go (`1/1`, 100.0% / 100.0%). Self-scan now parses multi-doc `web/pnpm-lock.yaml` v9+ (`119/119` npm packages) and resolves workspace `uv.lock` members without duplicate `UNKNOWN` rows or false AST warnings (`210` components, `351` edges, `incomplete=false`, `0` issues, `6/7` NTIA elements at `100.0%`). 6/9 ecosystems remain skipped locally (see [LIMITATIONS.md](./LIMITATIONS.md)).
- Verified in [BENCHMARK.md](./BENCHMARK.md) (`2027-01-02T15:52:52Z`) / [results.tsv](../autoresearch/results.tsv): Small/Medium/Large (2,001) `Scan+Emit` under 1 s (**657.1 ms** / **698.0 ms** / **925.0 ms** default `run_sast=True` vs Syft `1.58.0` **2,007.5 ms**; CDX emit **45.3 ms**; isolated `run_sast=False` **205.9 ms**; SPDX Emit+Val **1,974.9 ms**); honest disclosure of strict `jsonschema` validation time (**3,930.7 ms** on 2,001 deps, **4,855.7 ms** `Scan+Emit+Val`).
- Full 40-char SHA-pinned GitHub Actions, locked `uv.lock` + `web/pnpm-lock.yaml`, zero Trivy (`CVE-2026-33634`), non-root Docker containers (`uid 10001` API, `uid 101` Nginx).
