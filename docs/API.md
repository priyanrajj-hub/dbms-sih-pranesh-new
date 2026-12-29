# SBOMForge REST API (v1)

Interactive OpenAPI docs are served live by the API at `/api/docs` (Swagger UI), `/api/redoc`, and `/api/v1/openapi.json`.

## Authentication
All `/api/v1/*` endpoints except `/health` require:
```http
X-API-Key: <SBOMFORGE_API_KEY>
```
Verification uses constant-time `hmac.compare_digest`. If `SBOMFORGE_API_KEY` is unset, protected routes fail closed with HTTP `503`.

## Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/health` & `/api/v1/health` | No | Service health, version, uptime, database status, AI/browser availability |
| `POST` | `/api/v1/scans` | Yes | Multipart `file` (`.zip`) **or** `git_url` (public `https://`). Form options: `run_sast`, `check_vulns`, `offline`, `fail_on`, `async_scan` (`202` + SSE). |
| `GET` | `/api/v1/scans?limit=100` | Yes | List persisted scans from SQLite/PostgreSQL |
| `GET` | `/api/v1/scans/{id}` | Yes | Full canonical `ScanResult` JSON (components, graph edges, evidence, NTIA, policy, security, ai_triage, undeclared imports) |
| `GET` | `/api/v1/scans/{id}/events` | Yes | Server-Sent Events (SSE) stream of scan lifecycle stages |
| `GET` | `/api/v1/scans/{id}/sbom?format=` | Yes | Download SBOM/report: `cyclonedx-json`, `cyclonedx-1.6-json`, `cyclonedx-xml`, `cyclonedx-1.6-xml`, `spdx-json`, `spdx-tv`, `vex-json`, `vex-xml`, `sarif`, `csv`, `html` |
| `GET` | `/api/v1/scans/{id}/vulnerabilities` | Yes | Vulnerability summary (`checked`, `offline`, `skipped_first_party`, `component_status` tri-state map, `findings` incl. CISA KEV & EPSS) |
| `GET` | `/api/v1/scans/{id}/security` | Yes | Multi-language SAST (Python AST, JS/TS tree-sitter, Go, Java, C/C++, Rust, PHP, Ruby, C#, Kotlin, Scala, Swift, Shell, SQL), redacted secrets, and IaC/CI/K8s/Terraform/Nginx/npm lifecycle findings |
| `POST` | `/api/v1/scans/{id}/ai-triage` | Yes | Grounded open-source AI triage (Ollama or OpenAI-compatible open-weight model) with optional `{"model": "..."}` override and honest `deterministic-rules` fallback |
| `GET` | `/api/v1/ai/models` | Yes | Lists reachable models from server-configured Ollama endpoint (never caller-supplied URLs) |
| `POST` | `/api/v1/web-audit` | Yes | SSRF-guarded passive HTTPS/HTML audit + optional headless Chrome DevTools capture (`use_browser`), optional `ai_triage`, and `report_format: "json" | "html"` |
| `POST` | `/api/v1/diff` | Yes | JSON body `{"old_scan_id", "new_scan_id"}` **or** multipart `old_file` + `new_file` |

## Security Controls Enforced

- **Upload hardening:** compressed size cap (`SBOMFORGE_MAX_UPLOAD_MB`), uncompressed total byte cap (`SBOMFORGE_MAX_UNCOMPRESSED_MB`), max entry count (`SBOMFORGE_MAX_FILES`), compression-ratio cap (`SBOMFORGE_MAX_COMPRESSION_RATIO`), streaming extraction byte enforcement (zip bomb defense).
- **Path & link hardening:** rejects null bytes, absolute paths, drive letters, `..` traversal (zip-slip), and POSIX symlinks.
- **SSRF protection on `git_url`:** `https://` only, rejects embedded credentials, DNS-resolves host and blocks loopback, RFC1918, link-local (`169.254.169.254`), CGNAT (`100.64.0.0/10`), multicast, reserved, IPv6 ULA, and IPv4-mapped IPv6 addresses. Clones shallowly with `-c protocol.allow=https -c core.symlinks=false -c core.hooksPath=/dev/null` and timeout.
- **Zero execution:** `deep=False` is hardcoded for all API scans.
- **Ephemeral cleanup:** temporary upload and clone directories are deleted inside `finally` blocks.
- **Rate limiting & headers:** sliding-window per-client limiter (`429`) and `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
