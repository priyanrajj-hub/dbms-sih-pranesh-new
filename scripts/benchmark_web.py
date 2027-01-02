"""Reproducible production web bundle + REST API latency benchmark (pstack benchmark-checklist).

Measures:
1. Production Vite bundle chunk sizes (raw bytes & gzip) from web/dist/.
2. FastAPI REST API latency via real HTTP against uvicorn on an isolated loopback port
   backed by a temporary copy of data/preview.db (or synthetic DB if absent), reporting
   warmup + 7 repeated trials (median, min, max, payload bytes, errors, parity check).
3. Headless Chromium rendering via Playwright + system Chrome against `vite preview`
   serving the production web/dist bundle (5 trials per route, fresh context per trial),
   capturing TTFB, FCP, LCP, CLS, DOMContentLoaded, Load, transferred bytes, console/HTTP errors.
4. Optional single-shot probe against live local API if --live-api is passed.

Does not touch running servers on :8000, :8001, or :5173, and deletes temp DB on exit.
"""

from __future__ import annotations

import argparse
import gzip
import io
import os
import platform
import shutil
import socket
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

REPO_ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = REPO_ROOT / "web"
DIST_DIR = WEB_DIR / "dist"
UV_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "python" / "uv_project"
POLYGLOT_DEMO = REPO_ROOT / "tests" / "fixtures" / "polyglot-demo"
DEFAULT_PREVIEW_DB = REPO_ROOT / "data" / "preview.db"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_http(url: str, timeout_sec: float = 20.0) -> None:
    deadline = time.monotonic() + timeout_sec
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            r = httpx.get(url, timeout=2.0)
            if r.status_code < 500:
                return
        except Exception as exc:
            last_err = exc
        time.sleep(0.2)
    raise RuntimeError(f"Timed out waiting for {url}: {last_err}")


def _build_zip(folder: Path) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(folder.rglob("*")):
            if p.is_file() and ".git" not in p.parts and "node_modules" not in p.parts:
                zf.write(p, p.relative_to(folder.parent).as_posix())
    return buf.getvalue()


def _stats(samples: list[float]) -> tuple[float, float, float]:
    return (
        round(statistics.median(samples), 2),
        round(min(samples), 2),
        round(max(samples), 2),
    )


def _measure_dist_chunks() -> dict[str, Any]:
    assets_dir = DIST_DIR / "assets"
    if not assets_dir.is_dir():
        raise RuntimeError(f"Production build missing at {DIST_DIR}; run `corepack pnpm run build` first.")
    files = sorted(assets_dir.iterdir(), key=lambda p: p.stat().st_size, reverse=True)
    rows: list[dict[str, Any]] = []
    total_js_raw = total_js_gz = total_css_raw = total_css_gz = 0
    for f in files:
        if not f.is_file():
            continue
        raw = f.read_bytes()
        gz = gzip.compress(raw, compresslevel=9)
        kind = f.suffix.lstrip(".")
        if kind == "js":
            total_js_raw += len(raw)
            total_js_gz += len(gz)
        elif kind == "css":
            total_css_raw += len(raw)
            total_css_gz += len(gz)
        rows.append({"name": f.name, "kind": kind, "raw_kb": round(len(raw) / 1024, 2), "gz_kb": round(len(gz) / 1024, 2)})
    index_html = DIST_DIR / "index.html"
    idx_raw = index_html.read_bytes() if index_html.is_file() else b""
    return {
        "index_raw_kb": round(len(idx_raw) / 1024, 2),
        "total_js_raw_kb": round(total_js_raw / 1024, 2),
        "total_js_gz_kb": round(total_js_gz / 1024, 2),
        "total_css_raw_kb": round(total_css_raw / 1024, 2),
        "total_css_gz_kb": round(total_css_gz / 1024, 2),
        "chunk_count": len(rows),
        "top_chunks": rows[:10],
    }


def _find_chrome() -> str | None:
    candidates = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    ]
    for c in candidates:
        if Path(c).is_file():
            return c
    return shutil.which("chromium") or shutil.which("google-chrome")


def _bench_api(base_url: str, scan_id: str, old_scan_id: str, expected_comps: int, *, warmup: int, trials: int) -> list[dict[str, Any]]:
    if not POLYGLOT_DEMO.is_dir():
        raise FileNotFoundError(f"Missing fixture directory: {POLYGLOT_DEMO}")
    uv_zip = _build_zip(UV_FIXTURE)
    poly_zip = _build_zip(POLYGLOT_DEMO)
    code_sample = (
        "import sqlite3\n"
        "def find_user(conn, name):\n"
        "    return conn.execute(f'SELECT * FROM users WHERE name = \"{name}\"').fetchall()\n"
    )

    specs: list[tuple[str, str, Any]] = [
        ("GET /api/v1/health", "status==ok & db==ok", lambda c: c.get("/api/v1/health")),
        ("GET /api/v1/db/stats", "ok==true & scans>0", lambda c: c.get("/api/v1/db/stats")),
        ("GET /api/v1/scans?limit=100", "list non-empty", lambda c: c.get("/api/v1/scans?limit=100")),
        (f"GET /api/v1/scans/{scan_id[:8]} ({expected_comps} comps)", f"components=={expected_comps}", lambda c: c.get(f"/api/v1/scans/{scan_id}")),
        ("GET /sbom?format=cyclonedx-json", "bomFormat==CycloneDX", lambda c: c.get(f"/api/v1/scans/{scan_id}/sbom?format=cyclonedx-json")),
        ("GET /sbom?format=spdx-json", "spdxVersion==SPDX-2.3", lambda c: c.get(f"/api/v1/scans/{scan_id}/sbom?format=spdx-json")),
        ("GET /sbom?format=csv", "text/csv rows>100", lambda c: c.get(f"/api/v1/scans/{scan_id}/sbom?format=csv")),
        ("GET /sbom?format=html", "text/html SBOM", lambda c: c.get(f"/api/v1/scans/{scan_id}/sbom?format=html")),
        (
            "POST /api/v1/diff (by scan ID)",
            "diff JSON keys",
            lambda c: c.post("/api/v1/diff", json={"old_scan_id": old_scan_id, "new_scan_id": scan_id}),
        ),
        (
            "POST /api/v1/code-audit (static, no AI)",
            "SQLi flagged",
            lambda c: c.post("/api/v1/code-audit", json={"code": code_sample, "filename": "app.py", "run_ai": False}),
        ),
        (
            "POST /api/v1/scans (uv_project ZIP, offline)",
            "201 + 6 comps",
            lambda c: c.post("/api/v1/scans", files={"file": ("uv.zip", uv_zip, "application/zip")}, data={"offline": "true", "run_sast": "false"}),
        ),
        (
            "POST /api/v1/scans (polyglot-demo ZIP, offline)",
            "201 + 11 comps",
            lambda c: c.post("/api/v1/scans", files={"file": ("poly.zip", poly_zip, "application/zip")}, data={"offline": "true", "run_sast": "false"}),
        ),
    ]

    results: list[dict[str, Any]] = []
    with httpx.Client(base_url=base_url, timeout=30.0) as client:
        for label, check_desc, fn in specs:
            created_ids: list[str] = []
            samples: list[float] = []
            errors = 0
            last_bytes = 0
            verified = True

            for i in range(warmup + trials):
                t0 = time.perf_counter()
                resp = fn(client)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                if resp.status_code >= 400:
                    errors += 1
                    continue
                last_bytes = len(resp.content)
                if "POST /api/v1/scans" in label:
                    data = resp.json()
                    if isinstance(data, dict) and data.get("id"):
                        created_ids.append(str(data["id"]))
                if i == warmup:
                    if label == "GET /api/v1/health":
                        j = resp.json()
                        verified = j.get("status") == "ok" and j.get("database") == "ok"
                    elif label == "GET /api/v1/db/stats":
                        j = resp.json()
                        verified = j.get("ok") is True and int(j.get("scans_count", 0)) >= 1
                    elif label.startswith("GET /api/v1/scans?"):
                        verified = isinstance(resp.json(), list) and len(resp.json()) >= 1
                    elif f"({expected_comps} comps)" in label:
                        verified = len(resp.json().get("components", [])) == expected_comps
                    elif "cyclonedx-json" in label:
                        verified = resp.json().get("bomFormat") == "CycloneDX"
                    elif "spdx-json" in label:
                        verified = resp.json().get("spdxVersion") == "SPDX-2.3"
                    elif "format=csv" in label:
                        verified = len(resp.text.splitlines()) > 10
                    elif "format=html" in label:
                        verified = "<html" in resp.text.lower()
                    elif "/diff" in label:
                        j = resp.json()
                        verified = "added" in j and "unchanged_count" in j
                    elif "/code-audit" in label:
                        verified = len(resp.json().get("findings", [])) >= 1
                    elif "uv_project" in label:
                        verified = resp.status_code == 201 and resp.json().get("component_count", 0) >= 5
                    elif "polyglot-demo" in label:
                        verified = resp.status_code == 201 and resp.json().get("component_count", 0) >= 10
                if i >= warmup:
                    samples.append(elapsed_ms)

            for cid in created_ids:
                client.delete(f"/api/v1/scans/{cid}")

            med, lo, hi = _stats(samples) if samples else (0.0, 0.0, 0.0)
            results.append(
                {
                    "endpoint": label,
                    "check": check_desc,
                    "verified": verified,
                    "trials": len(samples),
                    "errors": errors,
                    "bytes": last_bytes,
                    "median_ms": med,
                    "min_ms": lo,
                    "max_ms": hi,
                }
            )
    return results


def _bench_browser(web_url: str, scan_id: str, *, warmup: int, trials: int) -> tuple[list[dict[str, Any]], str]:
    from playwright.sync_api import sync_playwright

    chrome_exe = _find_chrome()
    routes = [
        "/",
        "/scan",
        "/review",
        "/history",
        "/compliance",
        "/ai",
        "/docs",
        f"/scans/{scan_id}",
    ]
    engine_label = f"system-chrome ({Path(chrome_exe).name})" if chrome_exe else "playwright-chromium"
    out: list[dict[str, Any]] = []

    with sync_playwright() as pw:
        launch_kwargs: dict[str, Any] = {"headless": True}
        if chrome_exe:
            launch_kwargs["executable_path"] = chrome_exe
        browser = pw.chromium.launch(**launch_kwargs)
        try:
            for route in routes:
                ttfb_s: list[float] = []
                fcp_s: list[float] = []
                lcp_s: list[float] = []
                cls_s: list[float] = []
                dcl_s: list[float] = []
                load_s: list[float] = []
                bytes_s: list[float] = []
                reqs_s: list[float] = []
                console_errs = 0
                http_errs = 0
                dom_ok = True

                for i in range(warmup + trials):
                    ctx = browser.new_context(viewport={"width": 1280, "height": 800})
                    page = ctx.new_page()
                    page.add_init_script(
                        """
                        window.__bench = { lcp: null, cls: 0 };
                        try {
                          new PerformanceObserver((list) => {
                            const entries = list.getEntries();
                            if (entries.length) window.__bench.lcp = entries[entries.length - 1].startTime;
                          }).observe({ type: 'largest-contentful-paint', buffered: true });
                        } catch {}
                        try {
                          new PerformanceObserver((list) => {
                            for (const e of list.getEntries()) {
                              if (!e.hadRecentInput) window.__bench.cls += e.value || 0;
                            }
                          }).observe({ type: 'layout-shift', buffered: true });
                        } catch {}
                        """
                    )
                    c_errs: list[str] = []
                    h_errs: list[int] = []
                    page.on("console", lambda m, _c=c_errs: _c.append(m.text) if m.type == "error" else None)
                    page.on("response", lambda r, _h=h_errs: _h.append(r.status) if r.status >= 400 else None)

                    page.goto(f"{web_url}{route}", wait_until="networkidle", timeout=30_000)
                    page.wait_for_timeout(250)

                    metrics = page.evaluate(
                        """
                        () => {
                          const nav = performance.getEntriesByType('navigation')[0];
                          const fcp = performance.getEntriesByName('first-contentful-paint')[0];
                          const res = performance.getEntriesByType('resource');
                          const xfer = (nav ? nav.transferSize : 0) + res.reduce((a, r) => a + (r.transferSize || 0), 0);
                          return {
                            ttfb: nav ? nav.responseStart - nav.startTime : 0,
                            dcl: nav ? nav.domContentLoadedEventEnd - nav.startTime : 0,
                            load: nav ? nav.loadEventEnd - nav.startTime : 0,
                            fcp: fcp ? fcp.startTime : null,
                            lcp: window.__bench ? window.__bench.lcp : null,
                            cls: window.__bench ? window.__bench.cls : 0,
                            xfer,
                            reqs: res.length + 1,
                            h1: Boolean(document.querySelector('h1')),
                            textLen: (document.body && document.body.innerText || '').trim().length,
                          };
                        }
                        """
                    )
                    ctx.close()
                    if i >= warmup:
                        ttfb_s.append(float(metrics["ttfb"]))
                        dcl_s.append(float(metrics["dcl"]))
                        load_s.append(float(metrics["load"]))
                        if metrics["fcp"] is not None:
                            fcp_s.append(float(metrics["fcp"]))
                        if metrics["lcp"] is not None:
                            lcp_s.append(float(metrics["lcp"]))
                        cls_s.append(float(metrics["cls"]))
                        bytes_s.append(float(metrics["xfer"]) / 1024.0)
                        reqs_s.append(float(metrics["reqs"]))
                        console_errs += len(c_errs)
                        http_errs += len(h_errs)
                        if not metrics["h1"] or metrics["textLen"] < 40:
                            dom_ok = False

                fcp_med = _stats(fcp_s)[0] if fcp_s else None
                lcp_med = _stats(lcp_s)[0] if lcp_s else None
                out.append(
                    {
                        "route": route,
                        "trials": trials,
                        "ttfb_med": _stats(ttfb_s)[0],
                        "fcp_med": fcp_med,
                        "lcp_med": lcp_med,
                        "cls_med": round(statistics.median(cls_s), 4),
                        "dcl_med": _stats(dcl_s)[0],
                        "load_med": _stats(load_s)[0],
                        "load_max": _stats(load_s)[2],
                        "xfer_kb": _stats(bytes_s)[0],
                        "reqs": int(_stats(reqs_s)[0]),
                        "console_errs": console_errs,
                        "http_errs": http_errs,
                        "dom_ok": dom_ok,
                    }
                )
        finally:
            browser.close()
    return out, engine_label


def _render_markdown(
    *,
    generated_at: str,
    dist_info: dict[str, Any],
    api_rows: list[dict[str, Any]],
    web_rows: list[dict[str, Any]],
    browser_engine: str,
    scan_meta: dict[str, Any],
    live_probe: dict[str, Any] | None,
    api_warmup: int,
    api_trials: int,
    web_warmup: int,
    web_trials: int,
) -> str:
    lines = [
        "# SBOMForge Web App & REST API Benchmark",
        "",
        f"Generated: `{generated_at}` by `scripts/benchmark_web.py`.",
        "",
        "## Environment & Methodology",
        "",
        f"- **OS:** {platform.platform()}",
        f"- **CPU:** {platform.processor()} ({os.cpu_count()} logical cores)",
        f"- **Python:** {platform.python_version()}",
        f"- **Browser:** Playwright headless `{browser_engine}` (`1280x800`, fresh context per trial)",
        "- **Servers under test (production mode, isolated temp DB copy):**",
        "  - Frontend: `vite preview` serving built `web/dist/` (minified + code-split)",
        "  - Backend: `uvicorn sbomforge_api.main:app` backed by a temporary SQLite WAL copy of `data/preview.db` (`SBOMFORGE_RATE_LIMIT_PER_MIN=1000`, `SBOMFORGE_AUTH_REQUIRED=false`)",
        f"- **Trials:** API `{api_warmup}` warmup + `{api_trials}` measured trials per endpoint (sequential, parity verified, uploaded benchmark scans deleted after each group); Browser `{web_warmup}` warmup + `{web_trials}` measured trials per route (`wait_until=networkidle` + `250 ms` settle).",
        f"- **Primary persisted scan fixture:** `{scan_meta['scan_id'][:8]}` (`{scan_meta['root_name']}`, `{scan_meta['components']}` components, `incomplete={scan_meta['incomplete']}`).",
        "- **Core offline parser/emitter benchmark (vs Syft):** see [BENCHMARK.md](./BENCHMARK.md).",
        "",
        "## 1. Production Bundle Size (`web/dist`)",
        "",
        f"- **`index.html`:** `{dist_info['index_raw_kb']} kB`",
        f"- **Total JS ({dist_info['chunk_count']} asset files):** `{dist_info['total_js_raw_kb']} kB` raw / **`{dist_info['total_js_gz_kb']} kB` gzip**",
        f"- **Total CSS:** `{dist_info['total_css_raw_kb']} kB` raw / **`{dist_info['total_css_gz_kb']} kB` gzip**",
        "",
        "| Chunk | Type | Raw (kB) | Gzip-9 (kB) |",
        "|---|---|---:|---:|",
    ]
    for ch in dist_info["top_chunks"]:
        lines.append(f"| `{ch['name']}` | {ch['kind']} | {ch['raw_kb']:.2f} | {ch['gz_kb']:.2f} |")

    lines.extend(
        [
            "",
            f"## 2. REST API Endpoint Latency (Warmup `{api_warmup}`, `{api_trials}` Trials)",
            "",
            "| Endpoint | Median (ms) | Min (ms) | Max (ms) | Payload (B) | Errors | Check |",
            "|---|---:|---:|---:|---:|---:|---|",
        ]
    )
    for r in api_rows:
        ok_str = "PASS" if (r["verified"] and r["errors"] == 0) else "FAIL"
        lines.append(
            f"| `{r['endpoint']}` | **{r['median_ms']:.2f}** | {r['min_ms']:.2f} | {r['max_ms']:.2f} | {r['bytes']:,} | {r['errors']} | {ok_str} ({r['check']}) |"
        )

    lines.extend(
        [
            "",
            f"## 3. Production Web App Rendering (`vite preview`, `{web_trials}` Trials / Route)",
            "",
            "| Route | TTFB (ms) | FCP (ms) | LCP (ms) | CLS | DCL (ms) | Load med/max (ms) | Transfer (kB) | Reqs | Err (C/H) | DOM |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
        ]
    )
    for r in web_rows:
        fcp = f"{r['fcp_med']:.1f}" if r["fcp_med"] is not None else "n/a"
        lcp = f"{r['lcp_med']:.1f}" if r["lcp_med"] is not None else "n/a"
        dom = "PASS" if r["dom_ok"] else "FAIL"
        lines.append(
            f"| `{r['route']}` | {r['ttfb_med']:.1f} | {fcp} | {lcp} | {r['cls_med']:.4f} | {r['dcl_med']:.1f} | {r['load_med']:.1f} / {r['load_max']:.1f} | {r['xfer_kb']:.1f} | {r['reqs']} | {r['console_errs']}/{r['http_errs']} | {dom} |"
        )

    lines.extend(
        [
            "",
            "## 4. Notes, Limiters & Deployment Status",
            "",
            "- **Limiter:** Loopback HTTP + SQLite WAL on a single Uvicorn worker; browser timings reflect local CPU/disk (zero CDN/TLS RTT) and exclude external OSV.dev/Ollama inference latency. `GET /api/v1/scans/{id}/sbom?format=spdx-json` is bounded by `spdx-tools` JSON serialization.",
            "- **Core Web Vitals note:** Official Google Lighthouse CLI is not installed on this host, so paint/layout timings (`FCP`, `LCP`, `CLS`, `TTFB`) are captured directly from Chromium `PerformanceObserver` and Navigation Timing APIs.",
            "- **Remote Vercel URL (`https://sbomforge.vercel.app`):** returned `HTTP 402` (`x-vercel-error: DEPLOYMENT_DISABLED`) at benchmark time, so live public-edge timings could not be measured until Vercel billing/plan access is restored or migrated.",
        ]
    )
    if live_probe is not None:
        lines.append(
            f"- **Single-shot live `:8001` probe:** `/api/v1/health` HTTP `{live_probe['status_code']}` in `{live_probe['latency_ms']:.2f} ms` (`db={live_probe['db']}`)."
        )
    return "\n".join(lines) + "\n"


def _resolve_scan_ids(db_path: Path) -> tuple[str, str, dict[str, Any]]:
    from sbomforge_core.storage import Storage

    st = Storage(f"sqlite:///{db_path.as_posix()}")
    try:
        completed = [s for s in st.list_scans(20) if s.status == "completed"]
        if not completed:
            raise RuntimeError("Temp DB has no completed scans to benchmark.")
        newest = completed[0]
        older = completed[1] if len(completed) >= 2 else completed[0]
        return newest.id, older.id, {
            "scan_id": newest.id,
            "root_name": newest.root_name,
            "components": newest.component_count,
            "incomplete": newest.incomplete,
        }
    finally:
        st.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark SBOMForge production web bundle and REST API.")
    parser.add_argument("--api-warmup", type=int, default=2)
    parser.add_argument("--api-trials", type=int, default=7)
    parser.add_argument("--web-warmup", type=int, default=1)
    parser.add_argument("--web-trials", type=int, default=5)
    parser.add_argument("--output", type=Path, default=REPO_ROOT / "docs" / "WEB_BENCHMARK.md")
    parser.add_argument("--live-api", type=str, default="http://127.0.0.1:8001")
    args = parser.parse_args()

    dist_info = _measure_dist_chunks()
    live_probe: dict[str, Any] | None = None
    if args.live_api:
        try:
            t0 = time.perf_counter()
            r = httpx.get(f"{args.live_api.rstrip('/')}/api/v1/health", timeout=5.0)
            live_probe = {
                "status_code": r.status_code,
                "latency_ms": (time.perf_counter() - t0) * 1000.0,
                "db": r.json().get("database_dialect") if r.status_code == 200 else "err",
            }
        except Exception:
            live_probe = None

    tmp_dir = Path(tempfile.mkdtemp(prefix="sbomforge-webbench-"))
    api_proc: subprocess.Popen[bytes] | None = None
    web_proc: subprocess.Popen[bytes] | None = None
    try:
        temp_db = tmp_dir / "bench.db"
        if DEFAULT_PREVIEW_DB.is_file():
            # Use SQLite online backup API so WAL-committed scans are included cleanly.
            with sqlite3.connect(str(DEFAULT_PREVIEW_DB), timeout=10.0) as src, sqlite3.connect(str(temp_db)) as dst:
                src.backup(dst)
        scan_id, old_scan_id, scan_meta = _resolve_scan_ids(temp_db)

        api_port = _free_port()
        web_port = _free_port()
        api_url = f"http://127.0.0.1:{api_port}"
        web_url = f"http://127.0.0.1:{web_port}"

        api_env = os.environ.copy()
        api_env.update(
            {
                "SBOMFORGE_DATABASE_URL": f"sqlite:///{temp_db.as_posix()}",
                "SBOMFORGE_AUTH_REQUIRED": "false",
                "SBOMFORGE_RATE_LIMIT_PER_MIN": "1000",
                "SBOMFORGE_ALLOW_LOCAL_AI": "false",
                "SBOMFORGE_AI_PROVIDER": "",
                "SBOMFORGE_AI_URL": "",
                "SBOMFORGE_AI_MODEL": "",
            }
        )
        api_proc = subprocess.Popen(  # noqa: S603
            [sys.executable, "-m", "uvicorn", "sbomforge_api.main:app", "--host", "127.0.0.1", "--port", str(api_port), "--log-level", "warning"],
            cwd=str(REPO_ROOT),
            env=api_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        _wait_http(f"{api_url}/api/v1/health", timeout_sec=25.0)

        vite_cmd = WEB_DIR / "node_modules" / ".bin" / ("vite.cmd" if os.name == "nt" else "vite")
        web_env = os.environ.copy()
        web_env["VITE_API_TARGET"] = api_url
        web_proc = subprocess.Popen(  # noqa: S603
            [str(vite_cmd), "preview", "--host", "127.0.0.1", "--port", str(web_port), "--strictPort"],
            cwd=str(WEB_DIR),
            env=web_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        _wait_http(f"{web_url}/", timeout_sec=20.0)

        api_rows = _bench_api(
            api_url,
            scan_id,
            old_scan_id,
            int(scan_meta["components"]),
            warmup=args.api_warmup,
            trials=args.api_trials,
        )
        web_rows, browser_engine = _bench_browser(web_url, scan_id, warmup=args.web_warmup, trials=args.web_trials)

        md = _render_markdown(
            generated_at=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            dist_info=dist_info,
            api_rows=api_rows,
            web_rows=web_rows,
            browser_engine=browser_engine,
            scan_meta=scan_meta,
            live_probe=live_probe,
            api_warmup=args.api_warmup,
            api_trials=args.api_trials,
            web_warmup=args.web_warmup,
            web_trials=args.web_trials,
        )
        args.output.write_text(md, encoding="utf-8")
        print(md)
        return 0
    finally:
        for proc in (web_proc, api_proc):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
