# SBOMForge 5-Minute Live Demo Script

Uses the included polyglot sample [`tests/fixtures/polyglot-demo`](../tests/fixtures/polyglot-demo) containing:
- First-party internal packages: `acme-token-svc` (private registry), `@acme/design-tokens`, `services/billing` (`acme-billing-core`), `github.com/acme/internal-crypto` (local `replace`)
- Vulnerable older OSS libraries: `requests==2.19.1`, `urllib3==1.24.1`, `lodash@4.17.20`
- Undeclared Python AST import: `yaml` (`app/service.py`)
- Vendored asset: `vendor/jquery.min.js` (`jQuery v3.6.0`, MIT)

## Minute 0–1: Architecture & Rules
Open the README diagram and note two differentiators:
1. Custom built-in parsers across 9 ecosystems (`core/` is the single engine).
2. `sbomforge.yaml` marks internal namespaces/registries first-party so private packages are **never** sent to OSV.dev.

## Minute 1–2: CLI Scan + Validation + Separate VEX + Failing CI Gate
```powershell
sbomforge scan tests\fixtures\polyglot-demo `
  --format cyclonedx --spec-version 1.7 `
  --output demo.cdx.json `
  --vex-output demo.vex.json `
  --vulns --fail-on high `
  --html-report demo-report.html
echo "Exit code: $LASTEXITCODE"   # Expect 4 (severity threshold exceeded)
```
Point out:
- `demo.cdx.json` validates strictly against CycloneDX 1.7 schema.
- `demo.vex.json` holds vulnerabilities separately from the base SBOM.
- Exit code `4` fails CI deterministically on `high`/`critical` findings.

Emit SPDX 2.3 and validate both formats:
```powershell
sbomforge scan tests\fixtures\polyglot-demo --format spdx --output demo.spdx.json
sbomforge validate demo.cdx.json
sbomforge validate demo.spdx.json
```

## Minute 2–4: Web Dashboard Walkthrough (`http://localhost:8088` or `:5173`)
1. Show **Landing** with green `API v0.1.0` badge and click **API Key** -> enter `SBOMFORGE_API_KEY`.
2. Go to **New Scan**, upload `polyglot-demo.zip`, check **OSV Vulnerability Scan**, set **Severity Gate = high**, click **Start Scan** to watch live SSE stage progress.
3. On **Results**:
   - Highlight the 6 summary cards (`11` total, `5` first-party, `1` vendored, `1` unmanaged AST, `42` vulnerabilities, `PARTIAL` NTIA).
   - Confirm `acme-token-svc` and `@acme/design-tokens` show **Not checked** (never sent to OSV.dev).
   - Click **requests** to open the Evidence & Vulnerabilities drawer (`lockfile · uv.lock`, `manifest · pyproject.toml`, GHSA advisories, fixed versions).
   - Switch to **Dependency Graph**, toggle dark mode, zoom/click nodes.
   - Click **CDX 1.7 JSON** and **SPDX JSON** download buttons.
4. Go to **History & Diff**, select v1 vs v2, click **Compute Diff** -> `lodash: 4.17.20 → 4.17.21` upgraded.
5. Go to **Compliance** -> show honest **NTIA 7 Minimum Elements** checklist (`Supplier Name` partial because lockfiles omit supplier, `Version` 90.9% because AST-found `pyyaml` has no version).

## Minute 4–5: Supply Chain Safety & Benchmarks
Open [docs/BENCHMARK.md](./BENCHMARK.md) and `.github/workflows/ci.yml`:
- Real Python (100.0% recall / 98.8% precision), npm (100.0% / 100.0%), Go (100.0% / 100.0%) results.
- Small/Medium/Large (2,001) `Scan+Emit` all under 2 s (**1,920.0 ms** with SAST, **1,099.5 ms** isolated `run_sast=False`); honest disclosure of `jsonschema` validation time vs Syft `1.58.0`.
- Full 40-char SHA-pinned GitHub Actions, locked `uv.lock` + `pnpm-lock.yaml`, zero Trivy (`CVE-2026-33634`), non-root Docker containers.
