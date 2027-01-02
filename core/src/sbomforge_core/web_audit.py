"""Passive defensive live-URL security auditor with optional SSRF-guarded headless Chrome DevTools capture."""

from __future__ import annotations

import contextlib
import hashlib
import html
import os
import re
import time
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from pydantic import BaseModel, Field

from sbomforge_core.models import AITriageReport, Confidence, SecurityFinding, Severity
from sbomforge_core.web_deep import (
    CspDirective,
    JsBundleReport,
    PublicFileCheck,
    TechSignal,
    TlsInfo,
    WebDeepInsights,
    WebDetectedLib,
    analyze_csp_directives,
    analyze_hsts,
    check_client_libs_osv,
    compute_grade_and_fixes,
    detect_client_libraries,
    fingerprint_tech_stack,
    inspect_hosting_errors,
    inspect_inline_scripts,
    inspect_public_metadata,
    inspect_same_origin_js_bundles,
    inspect_tls_certificate,
)
from sbomforge_core.web_diagnostics import (
    AssetCheck,
    HtmlDiagnostic,
    RedirectHop,
    TransportMetrics,
    WebPerfVitals,
    analyze_html_and_errors,
    check_page_assets_and_links,
)
from sbomforge_core.web_lighthouse import (
    LighthouseScores,
    NetworkRequestEntry,
    NetworkSummary,
    build_network_summary,
    compute_lighthouse_heuristic,
    run_official_lighthouse_cli,
)

_SECRET_CLIENT_RES: list[tuple[str, str, re.Pattern[str]]] = [
    ("WEB-SECRET-AWS", "AWS access key exposed in client HTML/JS", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("WEB-SECRET-GH", "GitHub token exposed in client HTML/JS", re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("WEB-SECRET-SK", "OpenAI/compatible secret key exposed in client HTML/JS", re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{32,})\b")),
    ("WEB-SECRET-STRIPE", "Stripe live secret key exposed in client HTML/JS", re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{24,})\b")),
    ("WEB-SECRET-HF", "HuggingFace token exposed in client HTML/JS", re.compile(r"\b(hf_[A-Za-z0-9]{30,})\b")),
    ("WEB-SECRET-GOOGLE", "Google API key pattern exposed in client HTML/JS", re.compile(r"\b(AIza[0-9A-Za-z_-]{35}|AQ\.[0-9A-Za-z_-]{35,})\b")),
]

_SYSTEM_BROWSER_CANDIDATES: list[tuple[str, str]] = [
    ("chrome", r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
    ("chrome", r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
    ("chrome", "/usr/bin/google-chrome"),
    ("chromium", "/usr/bin/chromium"),
    ("chromium", "/usr/bin/chromium-browser"),
    ("edge", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
    ("edge", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
]


class WebHeaderCheck(BaseModel):
    header: str
    present: bool
    value: str | None = None
    status: str  # pass | warn | fail
    detail: str


class WebCookieSummary(BaseModel):
    name: str
    domain: str = ""
    secure: bool = False
    http_only: bool = False
    same_site: str = ""


class WebAuditReport(BaseModel):
    url: str
    final_url: str
    status_code: int
    checked_at: str
    https_used: bool
    checks_passed: int
    checks_total: int
    headers: list[WebHeaderCheck] = Field(default_factory=list)
    findings: list[SecurityFinding] = Field(default_factory=list)
    browser_checked: bool = False
    browser_engine: str | None = None
    browser_note: str | None = None
    page_title: str | None = None
    load_ms: float | None = None
    rendered_html_sha256: str | None = None
    console_errors: list[str] = Field(default_factory=list)
    console_warnings: list[str] = Field(default_factory=list)
    page_errors: list[str] = Field(default_factory=list)
    failed_requests: list[str] = Field(default_factory=list)
    mixed_content_requests: list[str] = Field(default_factory=list)
    third_party_origins: list[str] = Field(default_factory=list)
    cookies_summary: list[WebCookieSummary] = Field(default_factory=list)
    storage_keys_flagged: list[str] = Field(default_factory=list)
    broken_images: list[str] = Field(default_factory=list)
    dom_duplicate_ids: list[str] = Field(default_factory=list)
    empty_buttons_count: int = 0
    redirect_chain: list[RedirectHop] = Field(default_factory=list)
    transport: TransportMetrics | None = None
    diagnostics: list[HtmlDiagnostic] = Field(default_factory=list)
    asset_checks: list[AssetCheck] = Field(default_factory=list)
    perf: WebPerfVitals | None = None
    network: NetworkSummary | None = None
    lighthouse: LighthouseScores | None = None
    tls: TlsInfo | None = None
    csp_directives: list[CspDirective] = Field(default_factory=list)
    tech_stack: list[TechSignal] = Field(default_factory=list)
    public_files: list[PublicFileCheck] = Field(default_factory=list)
    detected_libs: list[WebDetectedLib] = Field(default_factory=list)
    js_bundles: list[JsBundleReport] = Field(default_factory=list)
    insights: WebDeepInsights | None = None
    discovered_repos: list[str] = Field(default_factory=list)
    ai_triage: AITriageReport | None = None


class _HtmlSecurityParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.all_script_urls: list[str] = []
        self.external_scripts_no_sri: list[str] = []
        self.mixed_content: list[str] = []
        self.insecure_forms: list[str] = []
        self.inline_event_handlers: int = 0
        self.tabnabbing_links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        ad = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        for k in ad:
            if k.startswith("on"):
                self.inline_event_handlers += 1
        if t == "script":
            src = ad.get("src", "")
            if src:
                self.all_script_urls.append(src)
            if src.startswith("http://"):
                self.mixed_content.append(f"script:{src[:100]}")
            elif src.startswith(("https://", "//")) and not ad.get("integrity"):
                self.external_scripts_no_sri.append(src[:120])
        elif t in {"img", "iframe", "link", "video", "audio", "source"}:
            ref = ad.get("src") or ad.get("href") or ""
            if ref.startswith("http://"):
                self.mixed_content.append(f"{t}:{ref[:100]}")
        elif t == "form":
            act = ad.get("action", "")
            if act.startswith("http://"):
                self.insecure_forms.append(act[:100])
        elif t == "a" and ad.get("target", "").lower() == "_blank":
            rel_tokens = {tok.strip().lower() for tok in ad.get("rel", "").split()}
            if "noopener" not in rel_tokens and "noreferrer" not in rel_tokens:
                self.tabnabbing_links.append((ad.get("href") or "")[:100])


def _fid(rule: str, target: str) -> str:
    return f"{rule}-{hashlib.sha256(f'{rule}:{target}'.encode()).hexdigest()[:10]}"


def _redact(val: str) -> str:
    s = val.strip()
    return f"{s[:4]}***{s[-2:]} (len={len(s)})" if len(s) > 8 else f"*** (len={len(s)})"


def _now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def detect_browser_runtime() -> tuple[bool, str | None, str | None]:
    """Return (available, engine_label, executable_path) without launching a browser or downloading binaries."""
    try:
        import playwright.sync_api  # noqa: F401
    except Exception:
        return False, None, None

    env_path = os.environ.get("PLAYWRIGHT_EXECUTABLE_PATH", "").strip()
    if env_path and Path(env_path).is_file():
        return True, f"custom:{Path(env_path).name}", env_path

    for label, cand in _SYSTEM_BROWSER_CANDIDATES:
        if Path(cand).is_file():
            return True, f"system-{label}", cand

    # Check Playwright-managed Chromium without triggering any download
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            exe = p.chromium.executable_path
            if exe and Path(exe).is_file():
                return True, "playwright-chromium", exe
    except Exception:
        return False, None, None

    return False, None, None


def _run_browser_devtools_audit(
    target_url: str,
    *,
    executable_path: str,
    engine_label: str,
    validate_url_fn=None,
    timeout_sec: float = 20.0,
) -> dict[str, Any]:
    """Load target_url in headless Chrome/Edge via Playwright with SSRF route guards and collect DevTools signals."""
    from playwright.sync_api import sync_playwright

    target_origin = f"{urlparse(target_url).scheme}://{urlparse(target_url).netloc}".lower()
    target_https = target_url.lower().startswith("https://")
    validated_hosts: dict[str, bool] = {}
    console_errors: list[str] = []
    console_warnings: list[str] = []
    page_errors: list[str] = []
    failed_requests: list[str] = []
    mixed_requests: list[str] = []
    third_party_origins: set[str] = set()
    blocked_internal: list[str] = []

    def _host_allowed(req_url: str) -> bool:
        parsed = urlparse(req_url)
        scheme = parsed.scheme.lower()
        if scheme in {"data", "blob", "about"}:
            return True
        if scheme not in {"http", "https"}:
            return False
        if validate_url_fn is None:
            return True
        host_key = f"{scheme}://{parsed.netloc.lower()}"
        if host_key in validated_hosts:
            return validated_hosts[host_key]
        # Reject non-HTTPS sub-resources only from blocking SSRF? Validate scheme-normalized URL for SSRF check.
        check_url = req_url if scheme == "https" else f"https://{parsed.netloc}{parsed.path or '/'}"
        try:
            validate_url_fn(check_url)
            validated_hosts[host_key] = True
            return True
        except Exception:
            validated_hosts[host_key] = False
            if len(blocked_internal) < 10:
                blocked_internal.append(host_key)
            return False

    t0 = time.perf_counter()
    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True,
            executable_path=executable_path,
            args=[
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--disable-extensions",
                "--disable-background-networking",
            ],
        )
        context = browser.new_context(
            ignore_https_errors=False,
            java_script_enabled=True,
            service_workers="block",
            user_agent="sbomforge-devtools-audit/0.1",
        )
        try:
            def _route_guard(route) -> None:
                req_url = route.request.url
                if not _host_allowed(req_url):
                    route.abort("blockedbyclient")
                    return
                parsed = urlparse(req_url)
                if parsed.scheme in {"http", "https"}:
                    origin = f"{parsed.scheme}://{parsed.netloc}".lower()
                    if origin != target_origin:
                        third_party_origins.add(origin)
                    if target_https and parsed.scheme.lower() == "http":
                        mixed_requests.append(req_url[:140])
                route.continue_()

            context.route("**/*", _route_guard)
            page = context.new_page()

            def _on_console(msg) -> None:
                if msg.type == "error" and len(console_errors) < 25:
                    console_errors.append(msg.text[:240])
                elif msg.type == "warning" and len(console_warnings) < 20:
                    console_warnings.append(msg.text[:240])

            def _on_pageerror(exc) -> None:
                if len(page_errors) < 25:
                    page_errors.append(str(exc)[:240])

            def _on_requestfailed(req) -> None:
                if len(failed_requests) < 25:
                    reason = ""
                    fail_obj = getattr(req, "failure", None)
                    if isinstance(fail_obj, str):
                        reason = fail_obj
                    elif fail_obj is not None:
                        reason = str(fail_obj)
                    failed_requests.append(f"FAILED {req.url[:120]} ({reason or 'aborted'})")

            response_status_map: dict[str, int] = {}

            def _on_response(resp) -> None:
                with contextlib.suppress(Exception):
                    response_status_map[resp.url] = int(resp.status)
                if resp.status >= 400 and len(failed_requests) < 25:
                    failed_requests.append(f"HTTP {resp.status} {resp.url[:120]}")

            page.on("console", _on_console)
            page.on("pageerror", _on_pageerror)
            page.on("requestfailed", _on_requestfailed)
            page.on("response", _on_response)

            page.set_viewport_size({"width": 1280, "height": 720})
            page.goto(target_url, wait_until="load", timeout=int(timeout_sec * 1000))
            page.wait_for_timeout(1200)
            load_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            final_url = page.url or target_url

            dom_info = page.evaluate(
                """() => {
                  const title = document.title || '';
                  const tabnabbing = [];
                  for (const a of document.querySelectorAll('a[target="_blank"]')) {
                    const rel = (a.getAttribute('rel') || '').toLowerCase();
                    if (!rel.includes('noopener') && !rel.includes('noreferrer')) {
                      tabnabbing.push((a.getAttribute('href') || '').slice(0, 100));
                    }
                  }
                  const pwdInsecure = [];
                  if (location.protocol !== 'https:') {
                    const pwds = document.querySelectorAll('input[type="password"]');
                    if (pwds.length > 0) pwdInsecure.push(`${pwds.length} password input(s) over HTTP`);
                  }
                  const storageFlags = [];
                  const keyRe = /token|jwt|auth|secret|api[_-]?key|session|bearer/i;
                  for (const [storeName, store] of [['localStorage', window.localStorage], ['sessionStorage', window.sessionStorage]]) {
                    try {
                      for (let i = 0; i < store.length; i++) {
                        const k = store.key(i);
                        if (k && keyRe.test(k)) storageFlags.push(`${storeName}:${k}`);
                      }
                    } catch {}
                  }
                  const brokenImgs = [];
                  for (const img of document.querySelectorAll('img')) {
                    if (img.complete && img.naturalWidth === 0) {
                      brokenImgs.push((img.getAttribute('src') || '(no src)').slice(0, 120));
                    }
                  }
                  const idCounts = {};
                  for (const el of document.querySelectorAll('[id]')) {
                    const idv = el.id;
                    if (idv) idCounts[idv] = (idCounts[idv] || 0) + 1;
                  }
                  const dupIds = Object.entries(idCounts).filter(([, c]) => c > 1).map(([k, c]) => `#${k} (${c}x)`).slice(0, 10);
                  let emptyBtns = 0;
                  for (const btn of document.querySelectorAll('button')) {
                    const txt = (btn.innerText || btn.textContent || '').trim();
                    const lbl = (btn.getAttribute('aria-label') || btn.getAttribute('title') || '').trim();
                    if (!txt && !lbl) emptyBtns++;
                  }
                  const nav = performance.getEntriesByType('navigation')[0];
                  const fcpEntry = performance.getEntriesByName('first-contentful-paint')[0];
                  const resources = performance.getEntriesByType('resource');
                  const transferBytes = ((nav && nav.transferSize) || 0) + resources.reduce((acc, r) => acc + (r.transferSize || 0), 0);
                  const netEntries = resources.slice(0, 60).map((r) => ({
                    url: String(r.name || '').slice(0, 220),
                    initiatorType: String(r.initiatorType || 'other'),
                    transferSize: Number(r.transferSize || r.encodedBodySize || 0),
                    durationMs: Math.round(Number(r.duration || 0) * 10) / 10,
                  }));
                  const desktopOverflow = Math.max(0, document.documentElement.scrollWidth - window.innerWidth);
                  const bodyTextLen = ((document.body && document.body.innerText) || '').trim().length;
                  return {
                    title,
                    tabnabbing: tabnabbing.slice(0, 10),
                    pwdInsecure,
                    storageFlags: storageFlags.slice(0, 15),
                    brokenImgs: brokenImgs.slice(0, 15),
                    dupIds,
                    emptyBtns,
                    desktopOverflow,
                    bodyTextLen,
                    domNodes: document.getElementsByTagName('*').length,
                    ttfbMs: nav ? Math.round(nav.responseStart - nav.startTime) : null,
                    dclMs: nav ? Math.round(nav.domContentLoadedEventEnd - nav.startTime) : null,
                    loadEventMs: nav && nav.loadEventEnd > 0 ? Math.round(nav.loadEventEnd - nav.startTime) : null,
                    fcpMs: fcpEntry ? Math.round(fcpEntry.startTime) : null,
                    transferKb: Math.round((transferBytes / 1024) * 10) / 10,
                    netEntries,
                  };
                }"""
            )
            mobile_overflow = 0
            with contextlib.suppress(Exception):
                page.set_viewport_size({"width": 375, "height": 812})
                page.wait_for_timeout(200)
                mobile_overflow = int(page.evaluate("() => Math.max(0, document.documentElement.scrollWidth - window.innerWidth)"))
            rendered_html = (page.content() or "")[: 1024 * 1024]
            rendered_sha = hashlib.sha256(rendered_html.encode("utf-8", errors="replace")).hexdigest()

            cookies_summary: list[WebCookieSummary] = []
            for c in context.cookies()[:25]:
                cookies_summary.append(
                    WebCookieSummary(
                        name=str(c.get("name") or "")[:80],
                        domain=str(c.get("domain") or "")[:120],
                        secure=bool(c.get("secure")),
                        http_only=bool(c.get("httpOnly")),
                        same_site=str(c.get("sameSite") or ""),
                    )
                )

            net_entries: list[NetworkRequestEntry] = []
            for ne in (dom_info.get("netEntries") or []):
                u = str(ne.get("url") or "")
                if not u:
                    continue
                st = response_status_map.get(u)
                net_entries.append(
                    NetworkRequestEntry(
                        url=u,
                        resource_type=str(ne.get("initiatorType") or "other").lower(),
                        status_code=st,
                        transfer_bytes=int(ne.get("transferSize") or 0),
                        duration_ms=float(ne.get("durationMs") or 0.0),
                        failed=bool(st is not None and st >= 400),
                    )
                )

            return {
                "engine": engine_label,
                "final_url": final_url,
                "load_ms": load_ms,
                "title": str(dom_info.get("title") or "")[:200],
                "rendered_html": rendered_html,
                "rendered_sha256": rendered_sha,
                "console_errors": console_errors,
                "console_warnings": console_warnings,
                "page_errors": page_errors,
                "failed_requests": failed_requests,
                "mixed_requests": sorted(set(mixed_requests))[:20],
                "third_party_origins": sorted(third_party_origins)[:30],
                "tabnabbing": list(dom_info.get("tabnabbing") or []),
                "pwd_insecure": list(dom_info.get("pwdInsecure") or []),
                "storage_keys_flagged": list(dom_info.get("storageFlags") or []),
                "broken_images": list(dom_info.get("brokenImgs") or []),
                "dup_ids": list(dom_info.get("dupIds") or []),
                "empty_buttons": int(dom_info.get("emptyBtns") or 0),
                "network_entries": net_entries,
                "perf": {
                    "ttfb_ms": dom_info.get("ttfbMs"),
                    "dom_content_loaded_ms": dom_info.get("dclMs"),
                    "load_event_ms": dom_info.get("loadEventMs"),
                    "fcp_ms": dom_info.get("fcpMs"),
                    "dom_nodes": dom_info.get("domNodes"),
                    "transfer_kb": dom_info.get("transferKb"),
                    "desktop_overflow_px": int(dom_info.get("desktopOverflow") or 0),
                    "mobile_overflow_px": mobile_overflow,
                    "broken_images_count": len(dom_info.get("brokenImgs") or []),
                    "blank_page": int(dom_info.get("bodyTextLen") or 0) < 20,
                },
                "cookies_summary": cookies_summary,
                "blocked_internal": blocked_internal,
            }
        finally:
            with contextlib.suppress(Exception):
                context.close()
            with contextlib.suppress(Exception):
                browser.close()


def run_passive_web_audit(
    url: str,
    *,
    validate_url_fn=None,
    timeout_sec: float = 15.0,
    max_body_bytes: int = 2 * 1024 * 1024,
    use_browser: bool = False,
    deep_inspect: bool = False,
    check_lib_vulns: bool = False,
    http_client: httpx.Client | None = None,
) -> WebAuditReport:
    """
    Passively inspect HTTP security headers, cookies, CORS, HTML hygiene, exposed client secrets,
    and optionally run SSRF-guarded headless Chrome DevTools capture via Playwright.

    Never sends exploit payloads, fuzzing probes, or hidden-path guesses.
    Validates every redirect hop (and every browser sub-request) via `validate_url_fn` when supplied.
    """
    current = url.strip()
    owns_client = http_client is None
    client = http_client or httpx.Client(timeout=timeout_sec, follow_redirects=False)
    try:
        resp: httpx.Response | None = None
        redirect_chain: list[RedirectHop] = []
        ttfb_ms: float | None = None
        for _ in range(6):
            if validate_url_fn is not None:
                validate_url_fn(current)
            parsed = urlparse(current)
            if parsed.scheme.lower() not in {"https", "http"}:
                raise ValueError("Only https:// or http:// URLs are supported.")
            t_req = time.perf_counter()
            r = client.get(current, headers={"User-Agent": "sbomforge-passive-audit/0.1"})
            req_ms = round((time.perf_counter() - t_req) * 1000.0, 1)
            if r.status_code in {301, 302, 303, 307, 308}:
                loc = r.headers.get("location")
                redirect_chain.append(RedirectHop(url=current, status_code=r.status_code, location=loc, elapsed_ms=req_ms))
                if not loc:
                    resp = r
                    ttfb_ms = req_ms
                    break
                current = urljoin(current, loc)
                continue
            redirect_chain.append(RedirectHop(url=str(r.url) if r.url else current, status_code=r.status_code, elapsed_ms=req_ms))
            resp = r
            ttfb_ms = req_ms
            break
        if resp is None:
            raise ValueError("Too many redirects while fetching target URL.")

        hdrs = {k.lower(): v for k, v in resp.headers.items()}
        final_url = str(resp.url) if resp.url else current
        https_used = final_url.lower().startswith("https://")
        findings: list[SecurityFinding] = []
        seen_ids: set[str] = set()
        checks: list[WebHeaderCheck] = []

        def _add_finding(
            rule: str,
            sev: Severity,
            title: str,
            desc: str,
            rem: str,
            cwe: str,
            owasp: str,
            snippet: str = "",
            dedupe_key: str = "",
        ) -> None:
            fid = _fid(rule, dedupe_key or final_url)
            if fid in seen_ids:
                return
            seen_ids.add(fid)
            findings.append(
                SecurityFinding(
                    id=fid,
                    rule_id=rule,
                    category="web",
                    severity=sev,
                    confidence=Confidence.HIGH,
                    title=title,
                    description=desc,
                    remediation=rem,
                    file=final_url,
                    line=None,
                    cwe=cwe,
                    owasp=owasp,
                    snippet=snippet[:160],
                    context="web",
                )
            )

        def _check_header(
            name: str,
            severity: Severity,
            ok_msg: str,
            missing_msg: str,
            rem: str,
            cwe: str,
            owasp: str,
            warn_only: bool = False,
        ) -> None:
            val = hdrs.get(name.lower())
            present = bool(val)
            checks.append(
                WebHeaderCheck(
                    header=name,
                    present=present,
                    value=val[:200] if val else None,
                    status="pass" if present else ("warn" if warn_only else "fail"),
                    detail=ok_msg if present else missing_msg,
                )
            )
            if not present:
                _add_finding(f"WEB-HDR-{name.upper().replace('-', '_')}", severity, f"Missing {name} header", missing_msg, rem, cwe, owasp)

        if not https_used:
            _add_finding(
                "WEB-NO-HTTPS",
                Severity.HIGH,
                "Target did not serve over HTTPS",
                "Unencrypted HTTP exposes responses and cookies to interception.",
                "Redirect all traffic to HTTPS and enable HSTS.",
                "CWE-319",
                "A02:2021-Cryptographic Failures",
            )
        else:
            _check_header(
                "Strict-Transport-Security",
                Severity.MEDIUM,
                "HSTS enabled.",
                "Missing HSTS lets browsers downgrade initial connections to HTTP.",
                "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
                "CWE-319",
                "A02:2021-Cryptographic Failures",
            )

        _check_header(
            "Content-Security-Policy",
            Severity.MEDIUM,
            "CSP header present.",
            "No Content-Security-Policy header reduces defense-in-depth against XSS and unauthorized scripts.",
            "Define a strict CSP restricting script-src, object-src 'none', and frame-ancestors.",
            "CWE-693",
            "A05:2021-Security Misconfiguration",
        )
        _check_header(
            "X-Content-Type-Options",
            Severity.LOW,
            "MIME sniffing disabled.",
            "Missing X-Content-Type-Options: nosniff allows MIME-type confusion.",
            "Add 'X-Content-Type-Options: nosniff'.",
            "CWE-16",
            "A05:2021-Security Misconfiguration",
        )
        has_frame_prot = bool(hdrs.get("x-frame-options")) or ("frame-ancestors" in (hdrs.get("content-security-policy") or "").lower())
        checks.append(
            WebHeaderCheck(
                header="X-Frame-Options / frame-ancestors",
                present=has_frame_prot,
                value=hdrs.get("x-frame-options") or ("frame-ancestors in CSP" if has_frame_prot else None),
                status="pass" if has_frame_prot else "warn",
                detail="Clickjacking protection present." if has_frame_prot else "Neither X-Frame-Options nor CSP frame-ancestors is set.",
            )
        )
        if not has_frame_prot:
            _add_finding(
                "WEB-CLICKJACK",
                Severity.LOW,
                "Missing clickjacking protection",
                "Page can potentially be embedded in an attacker-controlled iframe.",
                "Set X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors 'none'.",
                "CWE-1021",
                "A05:2021-Security Misconfiguration",
            )
        _check_header(
            "Referrer-Policy",
            Severity.LOW,
            "Referrer-Policy set.",
            "Missing Referrer-Policy may leak full URLs/paths in cross-origin Referer headers.",
            "Add 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
            "CWE-200",
            "A05:2021-Security Misconfiguration",
            warn_only=True,
        )
        _check_header(
            "Permissions-Policy",
            Severity.LOW,
            "Permissions-Policy set.",
            "No Permissions-Policy header restricts powerful browser APIs (camera, microphone, geolocation).",
            "Add a minimal Permissions-Policy denying unused browser features.",
            "CWE-693",
            "A05:2021-Security Misconfiguration",
            warn_only=True,
        )

        # CORS wildcard + credentials
        acao = hdrs.get("access-control-allow-origin", "")
        acac = hdrs.get("access-control-allow-credentials", "").lower()
        if acao.strip() == "*" and acac == "true":
            _add_finding(
                "WEB-CORS-CREDS",
                Severity.HIGH,
                "Permissive CORS wildcard with credentials",
                "Access-Control-Allow-Origin: * paired with Allow-Credentials: true weakens origin isolation.",
                "Restrict Access-Control-Allow-Origin to an explicit allowlist.",
                "CWE-942",
                "A05:2021-Security Misconfiguration",
                snippet=f"ACAO={acao}, ACAC={acac}",
            )

        # Server / X-Powered-By banner disclosure
        for leak_hdr in ("server", "x-powered-by"):
            lv = hdrs.get(leak_hdr, "")
            if lv and re.search(r"\d+\.\d+", lv):
                _add_finding(
                    f"WEB-BANNER-{leak_hdr.upper().replace('-', '_')}",
                    Severity.LOW,
                    f"Version banner exposed via {leak_hdr}",
                    "Exposing exact server/runtime versions simplifies targeted fingerprinting.",
                    f"Suppress or genericize the {leak_hdr} response header.",
                    "CWE-200",
                    "A05:2021-Security Misconfiguration",
                    snippet=f"{leak_hdr}: {lv}",
                )

        # Cookie flags
        for raw_cookie in resp.headers.get_list("set-cookie"):
            low_c = raw_cookie.lower()
            cname = raw_cookie.split("=", 1)[0].strip()
            missing_flags: list[str] = []
            if https_used and "secure" not in low_c:
                missing_flags.append("Secure")
            if "httponly" not in low_c and re.search(r"sess|token|auth|jwt|sid", cname, re.IGNORECASE):
                missing_flags.append("HttpOnly")
            if "samesite" not in low_c:
                missing_flags.append("SameSite")
            if missing_flags:
                _add_finding(
                    "WEB-COOKIE-FLAGS",
                    Severity.MEDIUM if "Secure" in missing_flags or "HttpOnly" in missing_flags else Severity.LOW,
                    f"Cookie '{cname}' missing {', '.join(missing_flags)} attribute(s)",
                    "Cookies lacking security attributes are more exposed to interception, XSS theft, or CSRF.",
                    "Set Secure, HttpOnly (for session/auth cookies), and SameSite=Lax or Strict.",
                    "CWE-614",
                    "A05:2021-Security Misconfiguration",
                    snippet=f"Set-Cookie: {cname}=<redacted>",
                    dedupe_key=f"{final_url}:{cname}",
                )

        # Passive HTML & inline secret inspection
        ctype = hdrs.get("content-type", "").lower()
        body_text = (
            resp.content[:max_body_bytes].decode("utf-8", errors="replace")
            if ("html" in ctype or "javascript" in ctype or "json" in ctype)
            else ""
        )
        script_urls: list[str] = []
        if "html" in ctype and body_text:
            hp = _HtmlSecurityParser()
            with contextlib.suppress(Exception):
                hp.feed(body_text)
            script_urls = hp.all_script_urls
            if https_used and hp.mixed_content:
                _add_finding(
                    "WEB-MIXED-CONTENT",
                    Severity.MEDIUM,
                    f"Mixed HTTP content references ({len(hp.mixed_content)})",
                    "HTTPS page references plaintext http:// resources.",
                    "Switch all embedded resources to https://.",
                    "CWE-319",
                    "A02:2021-Cryptographic Failures",
                    snippet=", ".join(hp.mixed_content[:3]),
                )
            if hp.insecure_forms:
                _add_finding(
                    "WEB-INSECURE-FORM",
                    Severity.HIGH,
                    "Form submits over unencrypted HTTP",
                    "Data entered into this form may be transmitted in plaintext.",
                    "Update form action URLs to HTTPS.",
                    "CWE-319",
                    "A02:2021-Cryptographic Failures",
                    snippet=hp.insecure_forms[0],
                )
            base_host = urlparse(final_url).netloc.lower()
            third_party_no_sri = [
                u for u in hp.external_scripts_no_sri
                if urlparse(urljoin(final_url, u)).netloc.lower() not in {"", base_host}
            ]
            if third_party_no_sri:
                _add_finding(
                    "WEB-NO-SRI",
                    Severity.LOW,
                    f"Third-party external script(s) without Subresource Integrity ({len(third_party_no_sri)})",
                    "Cross-origin CDN/third-party scripts without integrity hashes cannot detect upstream tampering.",
                    'Add integrity="sha384-..." and crossorigin="anonymous" or self-host pinned assets.',
                    "CWE-353",
                    "A08:2021-Software and Data Integrity Failures",
                    snippet=third_party_no_sri[0],
                )
            if hp.tabnabbing_links:
                _add_finding(
                    "WEB-DOM-TABNABBING",
                    Severity.LOW,
                    f'target="_blank" link(s) missing rel="noopener" ({len(hp.tabnabbing_links)})',
                    "Links opening new tabs without noopener/noreferrer expose window.opener in legacy browsers.",
                    'Add rel="noopener noreferrer" to external target="_blank" links.',
                    "CWE-1022",
                    "A05:2021-Security Misconfiguration",
                    snippet=hp.tabnabbing_links[0],
                )
        if body_text:
            for srule, stitle, spat in _SECRET_CLIENT_RES:
                m = spat.search(body_text)
                if m:
                    _add_finding(
                        srule,
                        Severity.CRITICAL,
                        stitle,
                        "High-confidence credential pattern appeared in publicly served response body (redacted).",
                        "Remove secrets from client bundles/HTML immediately and rotate the exposed key.",
                        "CWE-798",
                        "A07:2021-Identification and Authentication Failures",
                        snippet=f"REDACTED: {_redact(m.group(1))}",
                    )

        # Optional headless Chrome DevTools inspection
        browser_checked = False
        browser_engine: str | None = None
        browser_note = "Passive HTTP/HTML inspection completed. Enable browser capture on a host with Playwright + Chrome/Chromium for DevTools console/network/DOM inspection."
        page_title: str | None = None
        load_ms: float | None = None
        rendered_sha: str | None = None
        console_errors: list[str] = []
        console_warnings: list[str] = []
        page_errors: list[str] = []
        failed_requests: list[str] = []
        mixed_requests: list[str] = []
        third_party_origins: list[str] = []
        cookies_summary: list[WebCookieSummary] = []
        storage_keys_flagged: list[str] = []
        broken_images: list[str] = []
        dom_duplicate_ids: list[str] = []
        empty_buttons_count = 0
        perf_vitals: WebPerfVitals | None = None
        network_summary: NetworkSummary | None = None

        if use_browser and "html" in ctype:
            avail, eng, exe = detect_browser_runtime()
            if avail and exe:
                try:
                    dt = _run_browser_devtools_audit(
                        final_url,
                        executable_path=exe,
                        engine_label=eng or "chrome",
                        validate_url_fn=validate_url_fn,
                        timeout_sec=max(timeout_sec, 20.0),
                    )
                    browser_checked = True
                    browser_engine = dt["engine"]
                    page_title = dt["title"] or None
                    load_ms = dt["load_ms"]
                    rendered_sha = dt["rendered_sha256"]
                    console_errors = dt["console_errors"]
                    console_warnings = dt.get("console_warnings") or []
                    page_errors = dt["page_errors"]
                    failed_requests = dt["failed_requests"]
                    mixed_requests = dt["mixed_requests"]
                    third_party_origins = dt["third_party_origins"]
                    cookies_summary = dt["cookies_summary"]
                    storage_keys_flagged = dt["storage_keys_flagged"]
                    broken_images = dt.get("broken_images") or []
                    dom_duplicate_ids = dt.get("dup_ids") or []
                    empty_buttons_count = int(dt.get("empty_buttons") or 0)
                    if isinstance(dt.get("perf"), dict):
                        perf_vitals = WebPerfVitals(**dt["perf"])
                    if dt.get("network_entries"):
                        network_summary = build_network_summary(dt["network_entries"])
                    blocked_note = (
                        f" Blocked {len(dt['blocked_internal'])} internal/disallowed sub-request host(s)."
                        if dt["blocked_internal"]
                        else ""
                    )
                    browser_note = (
                        f"Headless DevTools capture completed via {browser_engine} in {load_ms:.0f} ms "
                        f"({len(third_party_origins)} external origin(s), {len(console_errors)} console error(s), "
                        f"{len(page_errors)} JS exception(s), {len(failed_requests)} failed request(s)).{blocked_note}"
                    )

                    if page_errors:
                        _add_finding(
                            "WEB-DEVTOOLS-PAGEERROR",
                            Severity.MEDIUM,
                            f"Uncaught JavaScript exception(s) ({len(page_errors)})",
                            "Runtime JS exceptions degrade reliability and can expose stack traces or broken auth/guard logic.",
                            "Inspect the listed exception messages in Chrome DevTools and fix the failing module.",
                            "CWE-755",
                            "A05:2021-Security Misconfiguration",
                            snippet=page_errors[0],
                        )
                    if console_errors:
                        is_csp = any("content security policy" in e.lower() or "csp" in e.lower() for e in console_errors)
                        _add_finding(
                            "WEB-DEVTOOLS-CONSOLE",
                            Severity.MEDIUM if is_csp else Severity.LOW,
                            f"Browser console error(s) ({len(console_errors)})",
                            "Console errors may indicate CSP blocks, broken scripts, or runtime misconfigurations.",
                            "Resolve failing resources/errors reported in the DevTools console.",
                            "CWE-693" if is_csp else "CWE-755",
                            "A05:2021-Security Misconfiguration",
                            snippet=console_errors[0],
                        )
                    if failed_requests:
                        _add_finding(
                            "WEB-DEVTOOLS-FAILED-REQ",
                            Severity.LOW,
                            f"Failed network sub-request(s) ({len(failed_requests)})",
                            "Sub-resources returned HTTP 4xx/5xx or failed to load during page hydration.",
                            "Verify asset paths, CORS headers, and third-party availability.",
                            "CWE-755",
                            "A05:2021-Security Misconfiguration",
                            snippet=failed_requests[0],
                        )
                    if mixed_requests:
                        _add_finding(
                            "WEB-DEVTOOLS-MIXED-REQ",
                            Severity.MEDIUM,
                            f"Runtime mixed HTTP sub-request(s) ({len(mixed_requests)})",
                            "Page initiated plaintext http:// requests from an HTTPS origin at runtime.",
                            "Upgrade all runtime fetch/asset URLs to HTTPS.",
                            "CWE-319",
                            "A02:2021-Cryptographic Failures",
                            snippet=mixed_requests[0],
                        )
                    if dt["tabnabbing"]:
                        _add_finding(
                            "WEB-DOM-TABNABBING",
                            Severity.LOW,
                            f'Rendered target="_blank" link(s) missing rel="noopener" ({len(dt["tabnabbing"])})',
                            "Hydrated DOM anchors open new tabs without noopener/noreferrer.",
                            'Add rel="noopener noreferrer" to target="_blank" anchors.',
                            "CWE-1022",
                            "A05:2021-Security Misconfiguration",
                            snippet=dt["tabnabbing"][0],
                        )
                    if dt["pwd_insecure"]:
                        _add_finding(
                            "WEB-DOM-PWD-HTTP",
                            Severity.HIGH,
                            "Password input rendered over plaintext HTTP",
                            "Credentials entered on an HTTP page can be intercepted in transit.",
                            "Serve all authentication pages strictly over HTTPS.",
                            "CWE-319",
                            "A02:2021-Cryptographic Failures",
                            snippet=dt["pwd_insecure"][0],
                        )
                    if storage_keys_flagged:
                        _add_finding(
                            "WEB-DOM-STORAGE-TOKEN",
                            Severity.LOW,
                            f"Auth/token-like key(s) present in Web Storage ({len(storage_keys_flagged)})",
                            "Keys resembling tokens/credentials were observed in localStorage/sessionStorage (values not read).",
                            "Prefer HttpOnly, Secure, SameSite cookies for session tokens when feasible.",
                            "CWE-922",
                            "A04:2021-Insecure Design",
                            snippet=", ".join(storage_keys_flagged[:4]),
                        )
                    if broken_images:
                        _add_finding(
                            "WEB-DEVTOOLS-BROKEN-IMG",
                            Severity.LOW,
                            f"Broken rendered image(s) detected ({len(broken_images)})",
                            "Images completed loading with naturalWidth === 0 (404, bad MIME, or corrupt data).",
                            "Fix image paths, permissions, or fallback handlers.",
                            "CWE-755",
                            "A05:2021-Security Misconfiguration",
                            snippet=", ".join(broken_images[:3]),
                        )
                    if perf_vitals and perf_vitals.blank_page:
                        _add_finding(
                            "WEB-DEVTOOLS-BLANK-PAGE",
                            Severity.HIGH,
                            "Rendered page appears blank (< 20 chars visible text)",
                            "SPA hydration may have crashed or redirected to an empty shell.",
                            "Check console/JS exceptions and server responses.",
                            "CWE-755",
                            "A05:2021-Security Misconfiguration",
                        )
                    if perf_vitals and perf_vitals.mobile_overflow_px > 4:
                        _add_finding(
                            "WEB-DEVTOOLS-MOBILE-OVERFLOW",
                            Severity.LOW,
                            f"Mobile horizontal overflow ({perf_vitals.mobile_overflow_px} px at 375px width)",
                            "Fixed-width elements exceed the mobile viewport width.",
                            "Apply responsive max-width/overflow rules and test mobile breakpoints.",
                            "CWE-755",
                            "A05:2021-Security Misconfiguration",
                            snippet=f"+{perf_vitals.mobile_overflow_px}px at 375x812",
                        )
                    rendered_body = dt["rendered_html"]
                    for srule, stitle, spat in _SECRET_CLIENT_RES:
                        m = spat.search(rendered_body)
                        if m:
                            _add_finding(
                                f"{srule}-DOM",
                                Severity.CRITICAL,
                                f"{stitle} (rendered DOM)",
                                "High-confidence credential pattern appeared after client-side JS rendering (redacted).",
                                "Remove secrets from frontend bundles immediately and rotate the exposed key.",
                                "CWE-798",
                                "A07:2021-Identification and Authentication Failures",
                                snippet=f"REDACTED: {_redact(m.group(1))}",
                            )
                except Exception as exc:
                    browser_note = f"Headless DevTools launch failed ({type(exc).__name__}: {str(exc)[:140]}); passive HTTP/HTML results kept."
            else:
                browser_note = (
                    "Headless Chrome DevTools capture unavailable on this runtime "
                    "(Playwright or Chrome/Chromium binary not installed). Passive HTTP/HTML inspection completed."
                )

        # Deep passive inspection: transport, HTML/DOM/a11y/SEO diagnostics, TLS/X.509, CSP/HSTS, tech stack, public metadata, JS bundles & assets
        raw_ct = hdrs.get("content-type", "")
        transport = TransportMetrics(
            http_version=getattr(resp, "http_version", None),
            ttfb_ms=ttfb_ms,
            body_bytes=len(resp.content),
            content_type=raw_ct.split(";", 1)[0].strip() or None,
            content_encoding=hdrs.get("content-encoding") or None,
            cache_control=hdrs.get("cache-control") or None,
            etag_present=bool(hdrs.get("etag")),
            charset_declared="charset=" in raw_ct.lower(),
        )
        diagnostics: list[HtmlDiagnostic] = []
        asset_checks: list[AssetCheck] = []
        extracted_urls: dict[str, Any] = {}
        if "html" in ctype and body_text:
            diagnostics, diag_findings, extracted_urls = analyze_html_and_errors(
                body_text,
                final_url,
                hdrs,
                transport,
                redirect_chain,
            )
            for df in diag_findings:
                if df.id not in seen_ids:
                    seen_ids.add(df.id)
                    findings.append(df)

        for hf in inspect_hosting_errors(final_url, resp.status_code, hdrs):
            if hf.id not in seen_ids:
                seen_ids.add(hf.id)
                findings.append(hf)
        inline_gh_hints: list[str] = []
        if "html" in ctype and body_text:
            inline_findings, inline_gh_hints = inspect_inline_scripts(final_url, body_text, _SECRET_CLIENT_RES)
            for inf in inline_findings:
                if inf.id not in seen_ids:
                    seen_ids.add(inf.id)
                    findings.append(inf)

        csp_directives, csp_findings = analyze_csp_directives(hdrs.get("content-security-policy"), final_url)
        findings.extend(f for f in csp_findings if f.id not in seen_ids and not seen_ids.add(f.id))
        hsts_findings = analyze_hsts(hdrs.get("strict-transport-security"), final_url)
        findings.extend(f for f in hsts_findings if f.id not in seen_ids and not seen_ids.add(f.id))
        runtime_script_urls = [
            req.url
            for req in (network_summary.requests if network_summary else [])
            if req.resource_type == "script" and req.url
        ]
        all_script_urls = list(
            dict.fromkeys([urljoin(final_url, u) for u in script_urls] + runtime_script_urls)
        )
        tech_stack = fingerprint_tech_stack(hdrs, body_text)
        detected_libs = detect_client_libraries(all_script_urls)
        tls_info: TlsInfo | None = None
        public_files: list[PublicFileCheck] = []
        js_bundles: list[JsBundleReport] = []

        if deep_inspect:
            # Extra isolation header checks (informational)
            for iso_hdr, iso_detail in (
                ("Cross-Origin-Opener-Policy", "COOP isolates browsing context against cross-origin window attacks."),
                ("Cross-Origin-Resource-Policy", "CORP prevents unintended cross-origin reads of responses."),
            ):
                iv = hdrs.get(iso_hdr.lower())
                checks.append(WebHeaderCheck(
                    header=iso_hdr,
                    present=bool(iv),
                    value=iv[:120] if iv else None,
                    status="pass" if iv else "warn",
                    detail=f"{iso_hdr} set." if iv else iso_detail,
                ))
            if https_used:
                tls_info, tls_findings = inspect_tls_certificate(final_url, validate_url_fn=validate_url_fn)
                for tf in tls_findings:
                    if tf.id not in seen_ids:
                        seen_ids.add(tf.id)
                        findings.append(tf)
            public_files, pf_findings = inspect_public_metadata(final_url, client, validate_url_fn=validate_url_fn)
            for pf in pf_findings:
                if pf.id not in seen_ids:
                    seen_ids.add(pf.id)
                    findings.append(pf)
            if all_script_urls:
                js_bundles, js_findings = inspect_same_origin_js_bundles(
                    final_url,
                    all_script_urls,
                    client,
                    _SECRET_CLIENT_RES,
                    validate_url_fn=validate_url_fn,
                )
                for jf in js_findings:
                    if jf.id not in seen_ids:
                        seen_ids.add(jf.id)
                        findings.append(jf)
            sm_urls = [
                urljoin(b.url, b.source_map_hint)
                for b in js_bundles
                if b.source_map_hint and not b.source_map_hint.startswith("data:")
            ]
            if extracted_urls or sm_urls:
                asset_checks, asset_findings = check_page_assets_and_links(
                    final_url,
                    extracted_urls,
                    client,
                    js_sourcemap_urls=sm_urls,
                    validate_url_fn=validate_url_fn,
                )
                for af in asset_findings:
                    if af.id not in seen_ids:
                        seen_ids.add(af.id)
                        findings.append(af)
            if check_lib_vulns and detected_libs:
                lib_findings = check_client_libs_osv(
                    detected_libs,
                    client,
                    final_url,
                    hydrate_details=True,
                    check_kev=True,
                )
                for lf in lib_findings:
                    if lf.id not in seen_ids:
                        seen_ids.add(lf.id)
                        findings.append(lf)

        raw_repo_hints = [
            *inline_gh_hints,
            *(u for b in js_bundles for u in b.github_hints),
            *(h for pf in public_files for h in pf.highlights if "github.com/" in h.lower()),
        ]
        if body_text:
            import re as _re_gh

            raw_repo_hints.extend(
                m.group(0) for m in _re_gh.finditer(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", body_text, _re_gh.IGNORECASE)
            )
        discovered_repos_out = list(dict.fromkeys(raw_repo_hints))[:12]
        insights = compute_grade_and_fixes(hdrs, findings, https_used)
        lighthouse_scores: LighthouseScores | None = None
        if deep_inspect:
            if use_browser:
                lighthouse_scores = run_official_lighthouse_cli(final_url)
            if lighthouse_scores is None:
                lighthouse_scores = compute_lighthouse_heuristic(
                    https_used=https_used,
                    finding_rules={f.rule_id for f in findings},
                    diagnostic_codes={d.code for d in diagnostics},
                    transport=transport.model_dump() if transport else None,
                    perf=perf_vitals.model_dump() if perf_vitals else None,
                    console_errors_count=len(console_errors),
                    page_errors_count=len(page_errors),
                    broken_assets_count=sum(1 for a in asset_checks if not a.ok),
                    broken_images_count=len(broken_images),
                    public_files_present={pf.path for pf in public_files if pf.present},
                    redirect_hops=len(redirect_chain),
                )
        passed = sum(1 for c in checks if c.status == "pass")
        return WebAuditReport(
            url=url,
            final_url=final_url,
            status_code=resp.status_code,
            checked_at=_now_iso(),
            https_used=https_used,
            checks_passed=passed,
            checks_total=len(checks),
            headers=checks,
            findings=findings,
            browser_checked=browser_checked,
            browser_engine=browser_engine,
            browser_note=browser_note,
            page_title=page_title,
            load_ms=load_ms,
            rendered_html_sha256=rendered_sha,
            console_errors=console_errors,
            console_warnings=console_warnings,
            page_errors=page_errors,
            failed_requests=failed_requests,
            mixed_content_requests=mixed_requests,
            third_party_origins=third_party_origins,
            cookies_summary=cookies_summary,
            storage_keys_flagged=storage_keys_flagged,
            broken_images=broken_images,
            dom_duplicate_ids=dom_duplicate_ids,
            empty_buttons_count=empty_buttons_count,
            redirect_chain=redirect_chain,
            transport=transport,
            diagnostics=diagnostics,
            asset_checks=asset_checks,
            perf=perf_vitals,
            network=network_summary,
            lighthouse=lighthouse_scores,
            tls=tls_info,
            csp_directives=csp_directives,
            tech_stack=tech_stack,
            public_files=public_files,
            detected_libs=detected_libs,
            js_bundles=js_bundles,
            insights=insights,
            discovered_repos=discovered_repos_out,
        )
    finally:
        if owns_client:
            client.close()


def emit_web_audit_html(report: WebAuditReport) -> str:
    """Emit a self-contained offline HTML report for a WebAuditReport."""
    esc = html.escape
    hdr_rows = "".join(
        f"<tr><td>{esc(h.header)}</td><td class='{esc(h.status)}'>{esc(h.status.upper())}</td><td>{esc(h.detail)}</td></tr>"
        for h in report.headers
    )
    finding_rows = "".join(
        f"<tr><td><code>{esc(f.rule_id)}</code></td><td>{esc(f.severity.value.upper())}</td>"
        f"<td><strong>{esc(f.title)}</strong><br/>{esc(f.remediation)}</td>"
        f"<td><code>{esc(f.snippet)}</code></td></tr>"
        for f in report.findings
    ) or "<tr><td colspan='4'>No findings reported.</td></tr>"
    err_section = ""
    if report.console_errors or report.console_warnings or report.page_errors or report.failed_requests or report.broken_images:
        items = (
            "".join(f"<li><strong>[pageerror]</strong> {esc(e)}</li>" for e in report.page_errors)
            + "".join(f"<li><strong>[console-error]</strong> {esc(e)}</li>" for e in report.console_errors)
            + "".join(f"<li><strong>[console-warn]</strong> {esc(e)}</li>" for e in report.console_warnings)
            + "".join(f"<li><strong>[network]</strong> {esc(e)}</li>" for e in report.failed_requests)
            + "".join(f"<li><strong>[broken-img]</strong> {esc(e)}</li>" for e in report.broken_images)
        )
        err_section = f"<h2>Chrome DevTools Runtime Signals</h2><ul>{items}</ul>"
    diag_html = ""
    if report.diagnostics:
        drows = "".join(
            f"<tr><td><code>{esc(d.code)}</code></td><td>{esc(d.category.upper())}</td><td>{esc(d.severity.upper())}</td>"
            f"<td>{esc(d.message)}<br/><em>{esc(d.fix)}</em></td></tr>"
            for d in report.diagnostics
        )
        diag_html = f"<h2>HTML, DOM, Accessibility &amp; SEO Diagnostics ({len(report.diagnostics)})</h2><table><thead><tr><th>Code</th><th>Category</th><th>Severity</th><th>Issue &amp; Fix</th></tr></thead><tbody>{drows}</tbody></table>"
    asset_html = ""
    if report.asset_checks:
        arows = "".join(
            f"<tr><td>{esc(a.kind)}</td><td class='{'pass' if a.ok else 'fail'}'>{esc(str(a.status_code or 'ERR'))}</td>"
            f"<td><code>{esc(a.url)}</code></td><td>{esc(a.issue or a.content_type or 'OK')}</td></tr>"
            for a in report.asset_checks
        )
        asset_html = f"<h2>Asset, Link &amp; Source-Map Checks ({len(report.asset_checks)})</h2><table><thead><tr><th>Kind</th><th>Status</th><th>URL</th><th>Result</th></tr></thead><tbody>{arows}</tbody></table>"
    grade_html = (
        f" | Grade: <strong>{esc(report.insights.grade)} ({report.insights.score}/100)</strong>"
        if report.insights
        else ""
    )
    tls_html = ""
    if report.tls and report.tls.protocol:
        tls_html = (
            f"<h2>TLS &amp; Certificate</h2><p class='meta'>"
            f"Protocol: <code>{esc(report.tls.protocol)}</code> | Cipher: <code>{esc(report.tls.cipher or '')}</code> | "
            f"Issuer: <code>{esc(report.tls.issuer or '')}</code> | Expires in: <strong>{report.tls.days_remaining} day(s)</strong></p>"
        )
    libs_html = ""
    if report.detected_libs:
        lrows = "".join(
            f"<tr><td>{esc(lib.name)}</td><td>{esc(lib.version)}</td><td><code>{esc(lib.purl)}</code></td><td>{lib.vuln_count}</td></tr>"
            for lib in report.detected_libs
        )
        libs_html = f"<h2>Detected Client Libraries</h2><table><thead><tr><th>Library</th><th>Version</th><th>PURL</th><th>CVEs</th></tr></thead><tbody>{lrows}</tbody></table>"
    snip_html = ""
    if report.insights and report.insights.snippets.nginx:
        snip_html = f"<h2>Recommended Security Headers (Nginx)</h2><pre style='background:#0f172a;color:#e2e8f0;padding:12px;border-radius:6px;overflow-x:auto'>{esc(report.insights.snippets.nginx)}</pre>"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>SBOMForge Web Audit — {esc(report.final_url)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 24px; color: #111827; background: #f8fafc; }}
  h1, h2 {{ margin: 0 0 10px; }}
  .meta {{ color: #4b5563; font-size: 0.9rem; margin-bottom: 18px; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #d1d5db; margin-bottom: 20px; font-size: 0.85rem; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e5e7eb; vertical-align: top; }}
  th {{ background: #f3f4f6; }}
  .pass {{ color: #15803d; font-weight: 600; }}
  .warn {{ color: #b45309; font-weight: 600; }}
  .fail {{ color: #b91c1c; font-weight: 600; }}
  code {{ font-family: ui-monospace, monospace; font-size: 0.8rem; word-break: break-all; }}
</style>
</head>
<body>
  <h1>SBOMForge Passive Web Audit</h1>
  <div class="meta">
    Target: <code>{esc(report.final_url)}</code> | HTTP {report.status_code}{grade_html} |
    Headers: {report.checks_passed}/{report.checks_total} |
    DevTools: {esc(report.browser_engine or 'not run')} |
    Checked: {esc(report.checked_at)}
  </div>
  <p class="meta">{esc(report.browser_note or '')}</p>
  {tls_html}
  <h2>Security Headers</h2>
  <table><thead><tr><th>Header</th><th>Status</th><th>Detail</th></tr></thead><tbody>{hdr_rows}</tbody></table>
  {libs_html}
  <h2>Findings ({len(report.findings)})</h2>
  <table><thead><tr><th>Rule</th><th>Severity</th><th>Finding &amp; Remediation</th><th>Evidence</th></tr></thead><tbody>{finding_rows}</tbody></table>
  {diag_html}
  {asset_html}
  {err_section}
  {snip_html}
</body>
</html>
"""
