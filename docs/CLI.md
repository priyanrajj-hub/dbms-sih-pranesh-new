# SBOMForge CLI Reference

Binary entry point: `sbomforge` (package `sbomforge-cli`).

## Commands

### `sbomforge scan PATH`
Scan a project directory, emit a schema-validated SBOM, and optionally run OSV lookup, signing, reports, and policy gates.

```powershell
# CycloneDX 1.7 JSON (default)
sbomforge scan . --format cyclonedx --output sbom.cdx.json

# CycloneDX 1.6 XML (for older consumers)
sbomforge scan . --format cyclonedx --spec-version 1.6 --xml --output sbom.cdx.xml

# SPDX 2.3 JSON or tag-value
sbomforge scan . --format spdx --output sbom.spdx.json
sbomforge scan . --format spdx --tag-value --output sbom.spdx

# Vulnerability lookup (third-party PURLs only) + separate VDR/VEX + CI gate
sbomforge scan . --format cyclonedx --output sbom.cdx.json --vulns --vex-output sbom.vex.json --fail-on high

# Air-gapped / cached-only vulnerability check
sbomforge scan . --format cyclonedx --output sbom.cdx.json --vulns --offline

# Detached Ed25519 signature + HTML/CSV summary reports
sbomforge scan . --format cyclonedx --output sbom.cdx.json --sign-key priv.pem --html-report report.html --csv-report report.csv

# Opt-in sandboxed native resolver (CLI only)
sbomforge scan . --format cyclonedx --output sbom.cdx.json --deep
```

### `sbomforge validate FILE`
Auto-detects CycloneDX JSON/XML or SPDX JSON/tag-value and validates strictly against official schemas.

```powershell
sbomforge validate sbom.cdx.json
sbomforge validate sbom.spdx
```

### `sbomforge diff OLD NEW [--json]`
Cross-format comparison across CycloneDX JSON/XML and SPDX JSON/tag-value reporting added, removed, upgraded, downgraded, and unchanged components.

```powershell
sbomforge diff old.cdx.json new.spdx.json --json
```

### `sbomforge report PATH --format html|csv --output FILE`
Generates a self-contained HTML report (zero external CDN calls) or flat CSV inventory, and prints the 7-element NTIA table.

### `sbomforge serve --host HOST --port PORT`
Starts the FastAPI v1 REST service (`uvicorn sbomforge_api.main:app`).

## Stable Exit Codes

| Code | Meaning |
|---:|---|
| `0` | Success — valid SBOM and all policy/threshold checks passed |
| `1` | Runtime or I/O error |
| `2` | Invalid arguments, path, or configuration |
| `3` | Official schema validation failed (or emission error) |
| `4` | Vulnerability severity threshold exceeded (`--fail-on`) |
| `5` | SPDX licence allow/deny policy violated |
