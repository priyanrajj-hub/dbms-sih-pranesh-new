---
name: validate-sbom
description: >-
  Use this skill when validating generated CycloneDX (1.7/1.6 JSON/XML) or SPDX (2.3
  JSON/tag-value) SBOMs, checking NTIA minimum elements, or verifying VDR/VEX outputs.
---

# Validate an SBOM

SBOMForge treats any schema validation failure as a hard error (CLI exit code `3`).

## Steps

1. **Run the SBOMForge validator CLI** (uses `cyclonedx-python-lib` strict JSON/XML validators and `spdx-tools` full document validator):
   ```powershell
   uv run sbomforge validate path\to\sbom.cdx.json
   uv run sbomforge validate path\to\sbom.cdx.xml
   uv run sbomforge validate path\to\sbom.spdx.json
   uv run sbomforge validate path\to\sbom.spdx
   ```
2. **Verify spec-version compatibility** when targeting older consumers:
   ```powershell
   uv run sbomforge scan path\to\project --format cyclonedx --spec-version 1.6 --output out-1.6.cdx.json
   uv run sbomforge validate out-1.6.cdx.json
   ```
3. **Check NTIA Minimum Elements.** Confirm all seven elements are reported field-by-field (never silently omitted):
   1. Supplier Name
   2. Component Name
   3. Version of the Component
   4. Other Unique Identifiers (PURL / CPE / hash)
   5. Dependency Relationship
   6. Author of SBOM Data
   7. Timestamp
4. **Verify separate VDR/VEX output** (when `--vulns` is used): confirm vulnerability records live in the VEX document rather than polluting the base SBOM unexpectedly, and verify `not_checked` vs `no_known_vulnerabilities` distinction.
5. **Confirm exit codes:**
   - `0`: valid (and policy passed)
   - `3`: schema validation failure — inspect every error message and fix the emitter before proceeding.
6. **Confirm no fake data:** spot-check components missing upstream licence/supplier show `NOASSERTION` or are omitted per spec rather than guessed strings.
