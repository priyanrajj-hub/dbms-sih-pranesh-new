# SBOMForge REST API (v1)

Interactive OpenAPI docs are served live by the API at `/api/docs` (Swagger UI), `/api/redoc`, and `/api/v1/openapi.json`.

## Authentication
When `SBOMFORGE_AUTH_REQUIRED=true` (default), all `/api/v1/*` endpoints except `/health` require:
```http
X-API-Key: <SBOMFORGE_API_KEY>
```
Verification uses constant-time `hmac.compare_digest`. If `SBOMFORGE_API_KEY` is unset while auth is required, protected routes fail closed with HTTP `503`. Set `SBOMFORGE_AUTH_REQUIRED=false` for public web mode (disables the API-key prompt while keeping rate limiting and upload/SSRF guards active).

## Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/health` & `/api/v1/health` | No | Service health, version, uptime, live SQL `SELECT 1` ping, DB dialect/latency (`503` if degraded), AI/browser availability |
| `GET` | `/api/v1/db/stats` | Yes | SQL dialect, masked target, ping latency, scan counts, OSV cache row count, and pool size (for PostgreSQL) |
| `POST` | `/api/v1/db/osv-cache/clear?expired_only=false` | Yes | Purge all or expired cached OSV.dev advisory rows |
| `POST` | `/api/v1/scans` | Yes | Multipart `file` (`.zip`) **or** `git_url` (public `https://`). Form options: `run_sast`, `check_vulns`, `offline`, `fail_on`, `async_scan` (`202` + SSE). |
| `GET` | `/api/v1/scans?limit=100` | Yes | List persisted scans from SQLite/PostgreSQL |
| `GET` | `/api/v1/scans/{id}` | Yes | Full canonical `ScanResult` JSON (components, graph edges, evidence, NTIA, policy, security, ai_triage, undeclared imports) |
| `DELETE` | `/api/v1/scans/{id}` | Yes | Delete a persisted scan record from SQLite/PostgreSQL |
| `GET` | `/api/v1/scans/{id}/events` | Yes | Server-Sent Events (SSE) stream of scan lifecycle stages |
| `GET` | `/api/v1/scans/{id}/sbom?format=` | Yes | Download SBOM/report: `cyclonedx-json`, `cyclonedx-1.6-json`, `cyclonedx-xml`, `cyclonedx-1.6-xml`, `spdx-json`, `spdx-tv`, `vex-json`, `vex-xml`, `sarif`, `disclosure-md`, `csv`, `html` |
| `GET` | `/api/v1/scans/{id}/vulnerabilities` | Yes | Vulnerability summary (`checked`, `offline`, `skipped_first_party`, `component_status` tri-state map, `findings` incl. CISA KEV & EPSS) |
| `GET` | `/api/v1/scans/{id}/security` | Yes | Multi-language SAST, AST taint, API auth checks, deployments, leaks, bugs, redacted secrets, and IaC/CI/K8s/Terraform/Nginx findings |
| `GET` | `/api/v1/scans/{id}/intel` | Yes | Discovered deployments (Vercel, Netlify, Firebase, Cloudflare, Fly, Render, Next.js), live URLs, exposed sensitive artifacts, config syntax errors |
| `POST` | `/api/v1/scans/{id}/ai-triage` | Yes | Grounded open-source AI triage (Ollama or OpenAI-compatible open-weight model) with optional `{"model": "..."}` override and honest `deterministic-rules` fallback |
| `POST` | `/api/v1/scans/{id}/ai-consensus` | Yes | Runs 2–3 local open-weight models sequentially against redacted findings to produce agreement % and consensus verdicts (`unanimous_risk`, `majority_risk`, `split_review`, `likely_benign`) |
| `POST` | `/api/v1/scans/{id}/ai-chat` | Yes | Grounded defensive security copilot chat strictly over the scan's redacted dossier |
| `POST` | `/api/v1/scans/{id}/ai-patch` | Yes | Targeted defensive code/config remediation patch draft & verification checklist for a single finding |
| `GET` | `/api/v1/ai/models` | Yes | Lists reachable models from server-configured Ollama endpoint (never caller-supplied URLs) |
| `GET` | `/api/v1/ai/catalog` | Yes | Live local model metadata, verified cybersecurity LLM directory, provider `.env` presets, and built-in/external tool status |
| `POST` | `/api/v1/web-audit` | Yes | SSRF-guarded passive HTTPS/HTML audit + optional headless Chrome DevTools capture (`use_browser`), deep inspection, optional `ai_triage`, and `report_format: "json" \| "html" \| "sarif"` |
| `POST` | `/api/v1/full-review` | Yes | Unified URL → GitHub repo (explicit or auto-discovered) → Lighthouse-style + DevTools network/console audit → correlated P0–P3 logic solver → Cisco Foundation-Sec / open-weight AI council review |
| `POST` | `/api/v1/full-review/bounty-triage` | Yes | Weighted multi-model defensive bug-bounty triage (Foundation-Sec `1.5×`, specialist `1.2×`, general `1.0×`), deterministic noise/fixture filtering, RFC 9116 safe-harbor check & Markdown disclosure draft |
| `POST` | `/api/v1/code-audit` | Yes | Zero-execution pasted-code analyzer: syntax/parse checks (`Python`, `JSON`, `YAML`), multi-language SAST/secret scan, redacted line-numbered code excerpts & optional AI fix code |
| `POST` | `/api/v1/lighthouse/import` | Yes | Parse an exported Chrome DevTools Lighthouse JSON report (incl. authenticated pages) into real 4-category scores, Core Web Vitals, and `no-vulnerable-libraries` / CSP / console security findings |
| `POST` | `/api/v1/web-audit/ai-chat` | Yes | Grounded defensive copilot Q&A strictly over a web audit dossier |
| `POST` | `/api/v1/diff` | Yes | JSON body `{"old_scan_id", "new_scan_id"}` **or** multipart `old_file` + `new_file` |

## Security Controls Enforced

- **Upload hardening:** compressed size cap (`SBOMFORGE_MAX_UPLOAD_MB`), uncompressed total byte cap (`SBOMFORGE_MAX_UNCOMPRESSED_MB`), max entry count (`SBOMFORGE_MAX_FILES`), compression-ratio cap (`SBOMFORGE_MAX_COMPRESSION_RATIO`), streaming extraction byte enforcement (zip bomb defense).
- **Path & link hardening:** rejects null bytes, absolute paths, drive letters, `..` traversal (zip-slip), and POSIX symlinks.
- **SSRF protection on `git_url`:** `https://` only, rejects embedded credentials, DNS-resolves host and blocks loopback, RFC1918, link-local (`169.254.169.254`), CGNAT (`100.64.0.0/10`), multicast, reserved, IPv6 ULA, and IPv4-mapped IPv6 addresses. Clones shallowly with `-c protocol.allow=https -c core.symlinks=false -c core.hooksPath=/dev/null` and timeout.
- **Zero execution:** `deep=False` is hardcoded for all API scans.
- **Ephemeral cleanup:** temporary upload and clone directories are deleted inside `finally` blocks.
- **Rate limiting & headers:** sliding-window per-client limiter (`429`) and `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
