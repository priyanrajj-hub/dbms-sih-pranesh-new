# SBOMForge Web App & REST API Benchmark

Generated: `2027-01-02T16:12:03.194576Z` by `scripts/benchmark_web.py`.

## Environment & Methodology

- **OS:** Windows-11-10.0.26320-SP0
- **CPU:** Intel64 Family 6 Model 183 Stepping 1, GenuineIntel (24 logical cores)
- **Python:** 3.13.7
- **Browser:** Playwright headless `system-chrome (chrome.exe)` (`1280x800`, fresh context per trial)
- **Servers under test (production mode, isolated temp DB copy):**
  - Frontend: `vite preview` serving built `web/dist/` (minified + code-split)
  - Backend: `uvicorn sbomforge_api.main:app` backed by a temporary SQLite WAL copy of `data/preview.db` (`SBOMFORGE_RATE_LIMIT_PER_MIN=1000`, `SBOMFORGE_AUTH_REQUIRED=false`)
- **Trials:** API `2` warmup + `7` measured trials per endpoint (sequential, parity verified, uploaded benchmark scans deleted after each group); Browser `1` warmup + `5` measured trials per route (`wait_until=networkidle` + `250 ms` settle).
- **Primary persisted scan fixture:** `35855bc8` (`sbomforge-workspace`, `210` components, `incomplete=False`).
- **Core offline parser/emitter benchmark (vs Syft):** see [BENCHMARK.md](./BENCHMARK.md).

## 1. Production Bundle Size (`web/dist`)

- **`index.html`:** `1.47 kB`
- **Total JS (24 asset files):** `505.4 kB` raw / **`145.79 kB` gzip**
- **Total CSS:** `34.58 kB` raw / **`7.04 kB` gzip**

| Chunk | Type | Raw (kB) | Gzip-9 (kB) |
|---|---|---:|---:|
| `index-Cwt4GDZ_.js` | js | 272.82 | 85.87 |
| `FullReviewPage-CDdIbPdA.js` | js | 64.57 | 14.52 |
| `ResultsPage-CUheOu9f.js` | js | 58.79 | 13.10 |
| `index-C-lcico5.css` | css | 34.58 | 7.04 |
| `WebAuditPanel-CDiaGJKP.js` | js | 33.70 | 7.47 |
| `NewScanPage-QalBEAHJ.js` | js | 15.20 | 4.72 |
| `HistoryPage-BnoqcIk_.js` | js | 14.61 | 3.84 |
| `AiHubPage-CG2QFBmX.js` | js | 13.53 | 3.50 |
| `DocsPage-WEmAHOQn.js` | js | 12.68 | 4.20 |
| `LandingPage-BybKSfQF.js` | js | 7.43 | 2.66 |

## 2. REST API Endpoint Latency (Warmup `2`, `7` Trials)

| Endpoint | Median (ms) | Min (ms) | Max (ms) | Payload (B) | Errors | Check |
|---|---:|---:|---:|---:|---:|---|
| `GET /api/v1/health` | **8.82** | 8.31 | 9.44 | 377 | 0 | PASS (status==ok & db==ok) |
| `GET /api/v1/db/stats` | **1.93** | 1.76 | 2.24 | 185 | 0 | PASS (ok==true & scans>0) |
| `GET /api/v1/scans?limit=100` | **4.98** | 4.47 | 5.93 | 6,129 | 0 | PASS (list non-empty) |
| `GET /api/v1/scans/35855bc8 (210 comps)` | **4.21** | 3.97 | 6.31 | 360,194 | 0 | PASS (components==210) |
| `GET /sbom?format=cyclonedx-json` | **12.26** | 11.25 | 13.09 | 421,971 | 0 | PASS (bomFormat==CycloneDX) |
| `GET /sbom?format=spdx-json` | **35.82** | 34.22 | 53.77 | 538,807 | 0 | PASS (spdxVersion==SPDX-2.3) |
| `GET /sbom?format=csv` | **4.98** | 4.50 | 5.74 | 40,441 | 0 | PASS (text/csv rows>100) |
| `GET /sbom?format=html` | **4.98** | 4.52 | 5.49 | 49,640 | 0 | PASS (text/html SBOM) |
| `POST /api/v1/diff (by scan ID)` | **4.89** | 4.60 | 5.72 | 18,830 | 0 | PASS (diff JSON keys) |
| `POST /api/v1/code-audit (static, no AI)` | **3.75** | 3.08 | 5.30 | 995 | 0 | PASS (SQLi flagged) |
| `POST /api/v1/scans (uv_project ZIP, offline)` | **13.68** | 12.61 | 14.69 | 201 | 0 | PASS (201 + 6 comps) |
| `POST /api/v1/scans (polyglot-demo ZIP, offline)` | **27.70** | 26.86 | 30.16 | 204 | 0 | PASS (201 + 11 comps) |

## 3. Production Web App Rendering (`vite preview`, `5` Trials / Route)

| Route | TTFB (ms) | FCP (ms) | LCP (ms) | CLS | DCL (ms) | Load med/max (ms) | Transfer (kB) | Reqs | Err (C/H) | DOM |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `/` | 2.4 | 316.0 | 628.0 | 0.0244 | 275.5 | 277.2 / 327.9 | 101.0 | 8 | 0/0 | PASS |
| `/scan` | 2.6 | 288.0 | 588.0 | 0.0004 | 241.8 | 243.5 / 270.6 | 113.0 | 12 | 0/0 | PASS |
| `/review` | 3.3 | 324.0 | 628.0 | 0.0121 | 272.2 | 274.0 / 291.7 | 129.5 | 16 | 0/0 | PASS |
| `/history` | 2.1 | 304.0 | 600.0 | 0.0577 | 257.1 | 259.2 / 300.4 | 109.5 | 11 | 0/0 | PASS |
| `/compliance` | 2.2 | 328.0 | 604.0 | 0.0004 | 279.5 | 281.1 / 310.5 | 460.5 | 13 | 0/0 | PASS |
| `/ai` | 2.4 | 316.0 | 668.0 | 0.0616 | 268.4 | 270.1 / 635.0 | 110.6 | 15 | 0/0 | PASS |
| `/docs` | 2.5 | 324.0 | 640.0 | 0.0616 | 280.9 | 282.4 / 307.5 | 102.1 | 7 | 0/0 | PASS |
| `/scans/35855bc841014d8b8870c1878059694a` | 2.7 | 352.0 | 696.0 | 0.0616 | 306.3 | 308.3 / 319.4 | 468.6 | 17 | 0/0 | PASS |

## 4. Notes, Limiters & Deployment Status

- **Limiter:** Loopback HTTP + SQLite WAL on a single Uvicorn worker; browser timings reflect local CPU/disk (zero CDN/TLS RTT) and exclude external OSV.dev/Ollama inference latency. `GET /api/v1/scans/{id}/sbom?format=spdx-json` is bounded by `spdx-tools` JSON serialization.
- **Core Web Vitals note:** Official Google Lighthouse CLI is not installed on this host, so paint/layout timings (`FCP`, `LCP`, `CLS`, `TTFB`) are captured directly from Chromium `PerformanceObserver` and Navigation Timing APIs.
- **Remote Vercel URL (`https://sbomforge.vercel.app`):** returned `HTTP 402` (`x-vercel-error: DEPLOYMENT_DISABLED`) at benchmark time, so live public-edge timings could not be measured until Vercel billing/plan access is restored or migrated.
- **Single-shot live `:8001` probe:** `/api/v1/health` HTTP `200` in `236.87 ms` (`db=sqlite`).
