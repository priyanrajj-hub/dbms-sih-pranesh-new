# SBOMForge Project Rules

These working rules apply to all work inside this repository.

## Engineering Discipline
- Never fake results. No mock data in production code, no hardcoded metrics, no placeholder buttons, no `TODO` stubs. If something fails, a toolchain is missing, or a target is missed, report it honestly.
- Check current library documentation (Context7 or primary upstream docs/source) before using an API. Do not guess signatures or schema fields.
- Ask before deleting files outside ephemeral build/temp outputs, installing system software, pushing to remote, deploying, or spending money.
- Never commit secrets, API keys, private signing keys, or tokens. Use `.env` locally (gitignored) and keep `.env.example` updated. Keep GitHub MCP tokens in `~/.gemini/config/mcp_config.json`, never inside the repository.
- After each phase: run real tests, show real output, and commit locally with a clear message.

## Architecture Boundaries
- `core/` (`sbomforge_core`) is the ONLY package that contains scanning, parsing, resolution, in-house detection, vulnerability lookup, policy evaluation, diffing, emitting, and validation logic.
- `cli/` (`sbomforge_cli`) and `api/` (`sbomforge_api`) are thin adapters that call `core/`. Never duplicate parsing or SBOM logic in CLI, API, or frontend code.
- `web/` talks only to the versioned REST API (`/api/v1/...`). Zero hardcoded scan results or sample data in UI bundles.
- Parsers implement the single `ParserPlugin` protocol in `core/src/sbomforge_core/parsers/base.py`. Prefer lockfiles over manifests; flag manifest-only ranges as incomplete.
- Never invent metadata (licence, supplier, hash, version). Use `NOASSERTION` or omit per spec.
- First-party/internal components (matching `sbomforge.yaml` `internal_namespaces`, `internal_registries`, or workspace modules) MUST NEVER be sent to OSV.dev or any external API.
- Default scans MUST NEVER execute code from the scanned repository. Sandboxed `--deep` resolution is explicit opt-in in the CLI only and disabled for untrusted API uploads.
- Distinguish vulnerability states explicitly: `vulnerable`, `no_known_vulnerabilities`, and `not_checked`. Emit vulnerabilities to a separate CycloneDX VDR/VEX document by default.

## Supply-Chain Safety (Mandatory)
- Pin every Python dependency via `uv.lock` and every JS dependency via `pnpm-lock.yaml`. Never use floating ranges or unpinned `latest` tags.
- Pin every GitHub Action in `.github/` and `action/` to a full 40-character commit SHA.
- Verify SHA-256 checksums of any downloaded binary (e.g., `uv`, `syft`) against the official release checksums before running it.
- Do NOT use Trivy or `trivy-action` (compromised in March 2026 under CVE-2026-33634). Syft is used solely as a benchmark comparison baseline, never as the SBOM engine.

## Security Requirements (API & Scanning)
- Enforce constant-time API-key auth (`X-API-Key`), upload size/file-count/compression-ratio limits (zip bombs), zip-slip path rejection, and symlink-escape blocking.
- Allow only `https://` public git URLs; resolve DNS and block loopback, RFC1918, link-local, CGNAT, IPv6 ULA, and metadata IPs; disable git hooks, symlinks, and non-https protocols; enforce timeouts and shallow clones.
- Scan uploads inside ephemeral temp directories removed in `finally` blocks. Run containers as non-root.

## Verification & Quality Gates
- Every emitted CycloneDX (1.7 / 1.6 JSON & XML) and SPDX (2.3 JSON & tag-value) document must pass official schema validation; invalid output is an error.
- Keep core test coverage at or above 80%.
- Keep `docs/BENCHMARK.md` generated exclusively from real runs via `make benchmark` (or `scripts/benchmark.ps1` / `python scripts/benchmark.py`), recording exact hardware and any skipped toolchains.
- Document known unmanaged-code blind spots honestly in `docs/LIMITATIONS.md`.
