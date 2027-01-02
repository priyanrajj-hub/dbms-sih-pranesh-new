"""DevTools network waterfall summarization and Lighthouse-compatible 4-category scoring (uses official lighthouse CLI when installed, otherwise honest DevTools heuristics)."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


class NetworkRequestEntry(BaseModel):
    url: str
    resource_type: str = "other"  # document | script | stylesheet | image | font | fetch | xhr | other
    status_code: int | None = None
    transfer_bytes: int = 0
    duration_ms: float = 0.0
    failed: bool = False


class ResourceTypeStat(BaseModel):
    count: int = 0
    kb: float = 0.0


class NetworkSummary(BaseModel):
    total_requests: int = 0
    total_transfer_kb: float = 0.0
    failed_count: int = 0
    by_type: dict[str, ResourceTypeStat] = Field(default_factory=dict)
    slowest: list[NetworkRequestEntry] = Field(default_factory=list)
    largest: list[NetworkRequestEntry] = Field(default_factory=list)
    duplicate_urls: list[str] = Field(default_factory=list)
    requests: list[NetworkRequestEntry] = Field(default_factory=list)


class LighthouseAuditItem(BaseModel):
    category: str  # performance | accessibility | best_practices | seo
    id: str
    title: str
    passed: bool
    detail: str = ""


class LighthouseScores(BaseModel):
    engine: str = "devtools-heuristic"  # lighthouse-cli | devtools-heuristic
    performance: int = 0
    accessibility: int = 0
    best_practices: int = 0
    seo: int = 0
    audits: list[LighthouseAuditItem] = Field(default_factory=list)
    note: str = ""


def build_network_summary(entries: list[NetworkRequestEntry]) -> NetworkSummary:
    """Aggregate resource counts, transfer sizes, slowest/largest requests, and duplicate URLs."""
    if not entries:
        return NetworkSummary()
    by_type_bytes: dict[str, int] = {}
    by_type_count: dict[str, int] = {}
    url_counts: Counter[str] = Counter()
    total_bytes = 0
    failed = 0
    for e in entries:
        rt = e.resource_type or "other"
        by_type_count[rt] = by_type_count.get(rt, 0) + 1
        by_type_bytes[rt] = by_type_bytes.get(rt, 0) + max(0, e.transfer_bytes)
        total_bytes += max(0, e.transfer_bytes)
        url_counts[e.url] += 1
        if e.failed or (e.status_code is not None and e.status_code >= 400):
            failed += 1
    by_type = {
        k: ResourceTypeStat(count=by_type_count[k], kb=round(by_type_bytes[k] / 1024.0, 1))
        for k in sorted(by_type_count, key=lambda x: -by_type_bytes[x])
    }
    slowest = sorted(entries, key=lambda x: -x.duration_ms)[:8]
    largest = sorted(entries, key=lambda x: -x.transfer_bytes)[:8]
    dups = [u for u, c in url_counts.items() if c > 1][:10]
    return NetworkSummary(
        total_requests=len(entries),
        total_transfer_kb=round(total_bytes / 1024.0, 1),
        failed_count=failed,
        by_type=by_type,
        slowest=slowest,
        largest=largest,
        duplicate_urls=dups,
        requests=entries[:60],
    )


def run_official_lighthouse_cli(url: str, *, timeout_sec: float = 45.0) -> LighthouseScores | None:
    """Run official `lighthouse` CLI headless if installed on the host; returns None when absent or on error."""
    lh_bin = shutil.which("lighthouse")
    if not lh_bin:
        return None
    with tempfile.TemporaryDirectory(prefix="sbomforge-lh-") as tmp:
        out_path = Path(tmp) / "report.json"
        cmd = [
            lh_bin,
            url,
            "--quiet",
            "--output=json",
            f"--output-path={out_path}",
            "--chrome-flags=--headless=new --no-sandbox --disable-dev-shm-usage",
            "--only-categories=performance,accessibility,best-practices,seo",
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec, check=False)  # noqa: S603
            if proc.returncode != 0 or not out_path.is_file():
                return None
            data = json.loads(out_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            return None
    cats = data.get("categories") or {}
    def _sc(k: str) -> int:
        val = (cats.get(k) or {}).get("score")
        return int(round(float(val) * 100)) if isinstance(val, (int, float)) else 0
    audits: list[LighthouseAuditItem] = []
    raw_audits = data.get("audits") or {}
    for cat_key, cat_norm in (
        ("performance", "performance"),
        ("accessibility", "accessibility"),
        ("best-practices", "best_practices"),
        ("seo", "seo"),
    ):
        for ref in (cats.get(cat_key) or {}).get("auditRefs") or []:
            aid = ref.get("id")
            a = raw_audits.get(aid) or {}
            sc = a.get("score")
            if sc is None or not a.get("title"):
                continue
            if float(sc) < 1.0 and len(audits) < 40:
                audits.append(
                    LighthouseAuditItem(
                        category=cat_norm,
                        id=str(aid),
                        title=str(a["title"])[:140],
                        passed=False,
                        detail=str(a.get("displayValue") or "")[:100],
                    )
                )
    return LighthouseScores(
        engine="lighthouse-cli",
        performance=_sc("performance"),
        accessibility=_sc("accessibility"),
        best_practices=_sc("best-practices"),
        seo=_sc("seo"),
        audits=audits,
        note="Generated by official Google Lighthouse CLI.",
    )


def parse_lighthouse_json(data: dict[str, Any]) -> dict[str, Any]:
    """Parse an exported Chrome DevTools Lighthouse JSON report (including authenticated pages) without executing anything."""
    if not isinstance(data, dict) or not isinstance(data.get("categories"), dict) or not isinstance(data.get("audits"), dict):
        raise ValueError("Not a valid Chrome Lighthouse JSON report (missing categories/audits).")

    cats = data["categories"]
    raw_audits = data["audits"]
    ver = str(data.get("lighthouseVersion") or "unknown")[:20]
    url = str(data.get("finalDisplayedUrl") or data.get("finalUrl") or data.get("requestedUrl") or "")[:300]

    def _sc(k: str) -> int:
        val = (cats.get(k) or {}).get("score")
        return int(round(float(val) * 100)) if isinstance(val, (int, float)) else 0

    vitals: dict[str, str] = {}
    for vid, vlabel in (
        ("first-contentful-paint", "FCP"),
        ("largest-contentful-paint", "LCP"),
        ("total-blocking-time", "TBT"),
        ("cumulative-layout-shift", "CLS"),
        ("speed-index", "SI"),
        ("interactive", "TTI"),
    ):
        dv = (raw_audits.get(vid) or {}).get("displayValue")
        if dv:
            vitals[vlabel] = str(dv)[:40]

    audits: list[LighthouseAuditItem] = []
    seen_aid: set[str] = set()
    for cat_key, cat_norm in (
        ("performance", "performance"),
        ("accessibility", "accessibility"),
        ("best-practices", "best_practices"),
        ("seo", "seo"),
    ):
        for ref in (cats.get(cat_key) or {}).get("auditRefs") or []:
            aid = str(ref.get("id") or "")
            if not aid or aid in seen_aid:
                continue
            a = raw_audits.get(aid) or {}
            sc = a.get("score")
            if sc is None or not a.get("title"):
                continue
            if float(sc) < 0.9 and len(audits) < 40:
                seen_aid.add(aid)
                audits.append(
                    LighthouseAuditItem(
                        category=cat_norm,
                        id=aid,
                        title=str(a["title"])[:140],
                        passed=False,
                        detail=str(a.get("displayValue") or "")[:100],
                    )
                )

    security_findings: list[dict[str, Any]] = []
    vuln_audit = raw_audits.get("no-vulnerable-libraries") or {}
    for item in ((vuln_audit.get("details") or {}).get("items") or [])[:25]:
        if not isinstance(item, dict):
            continue
        lib = item.get("detectedLib") or {}
        lib_txt = str(lib.get("text") or "unknown-lib")
        lib_url = str(lib.get("url") or url)
        sev = str(item.get("highestSeverity") or "medium").lower()
        if sev not in {"critical", "high", "medium", "low"}:
            sev = "medium"
        cnt = int(item.get("vulnCount") or 1)
        security_findings.append({
            "id": f"LH-LIB-{lib_txt}",
            "rule_id": "LH-VULNERABLE-LIB",
            "severity": sev,
            "error_type": "Vulnerable Library (Auth/Live)",
            "title": f"Lighthouse detected vulnerable library: {lib_txt} ({cnt} advisory/advisories)",
            "location": lib_url,
            "code_snap": f"detectedLib: {lib_txt} | vulnCount={cnt} | highestSeverity={sev}",
            "remediation": f"Upgrade {lib_txt.split('@')[0]} to a patched release and remove unused legacy bundles.",
        })

    for aid, rule, sev, err_type, rem in (
        ("csp-xss", "LH-CSP-XSS", "medium", "HTTP Security Header / CSP", "Deploy a strict nonce/hash-based Content-Security-Policy."),
        ("is-on-https", "LH-NO-HTTPS", "high", "TLS / Transport", "Serve the page strictly over HTTPS and enable HSTS."),
        ("errors-in-console", "LH-CONSOLE-ERRORS", "low", "Runtime JS / Console Error", "Resolve runtime exceptions/errors logged in Chrome DevTools console."),
        ("deprecations", "LH-DEPRECATIONS", "low", "Deprecated Browser API", "Replace deprecated Web APIs reported in Chrome Lighthouse."),
        ("inspector-issues", "LH-INSPECTOR-ISSUES", "low", "Browser Inspector Issue", "Inspect the Chrome DevTools Issues panel and remediate flagged items."),
    ):
        a = raw_audits.get(aid) or {}
        sc = a.get("score")
        if sc is not None and float(sc) < 0.9:
            dv = str(a.get("displayValue") or "")
            items_list = (a.get("details") or {}).get("items") or []
            sample = ""
            if items_list and isinstance(items_list[0], dict):
                sample = str(items_list[0].get("description") or items_list[0].get("value") or items_list[0].get("issueType") or "")[:180]
            security_findings.append({
                "id": f"LH-{aid}",
                "rule_id": rule,
                "severity": sev,
                "error_type": err_type,
                "title": f"{a.get('title') or aid}" + (f" ({dv})" if dv else ""),
                "location": url or "imported-lighthouse.json",
                "code_snap": sample or f"{aid}: score={sc}",
                "remediation": rem,
            })

    vitals_note = " · ".join(f"{k}: {v}" for k, v in vitals.items())
    lh = LighthouseScores(
        engine=f"lighthouse-json (v{ver})",
        performance=_sc("performance"),
        accessibility=_sc("accessibility"),
        best_practices=_sc("best-practices"),
        seo=_sc("seo"),
        audits=audits,
        note=(f"Imported real Chrome Lighthouse v{ver} report" + (f" ({vitals_note})" if vitals_note else ".")),
    )
    return {
        "url": url,
        "version": ver,
        "vitals": vitals,
        "lighthouse": lh.model_dump(mode="json"),
        "security_findings": security_findings,
    }


def compute_lighthouse_heuristic(
    *,
    https_used: bool,
    finding_rules: set[str],
    diagnostic_codes: set[str],
    transport: dict[str, Any] | None,
    perf: dict[str, Any] | None,
    console_errors_count: int,
    page_errors_count: int,
    broken_assets_count: int,
    broken_images_count: int,
    public_files_present: set[str],
    redirect_hops: int,
) -> LighthouseScores:
    """Compute transparent Lighthouse-style 0-100 category scores from real captured HTTP/DOM/DevTools metrics."""
    audits: list[LighthouseAuditItem] = []

    def _check(cat: str, aid: str, title: str, ok: bool, detail: str = "") -> bool:
        audits.append(LighthouseAuditItem(category=cat, id=aid, title=title, passed=ok, detail=detail))
        return ok

    # Performance
    p_score = 100
    ttfb = (perf or {}).get("ttfb_ms") or (transport or {}).get("ttfb_ms")
    if isinstance(ttfb, (int, float)):
        if ttfb > 1500:
            p_score -= 20
            _check("performance", "ttfb", "Server response time (TTFB)", False, f"{ttfb:.0f} ms")
        elif ttfb > 800:
            p_score -= 10
            _check("performance", "ttfb", "Server response time (TTFB)", False, f"{ttfb:.0f} ms")
        else:
            _check("performance", "ttfb", "Server response time (TTFB)", True, f"{ttfb:.0f} ms")
    fcp = (perf or {}).get("fcp_ms")
    if isinstance(fcp, (int, float)):
        if fcp > 3000:
            p_score -= 25
            _check("performance", "fcp", "First Contentful Paint", False, f"{fcp:.0f} ms")
        elif fcp > 1800:
            p_score -= 12
            _check("performance", "fcp", "First Contentful Paint", False, f"{fcp:.0f} ms")
        else:
            _check("performance", "fcp", "First Contentful Paint", True, f"{fcp:.0f} ms")
    if not _check("performance", "compression", "Text compression enabled", "WEB-NO-COMPRESSION" not in diagnostic_codes):
        p_score -= 12
    if not _check("performance", "redirects", "Avoid long redirect chains", redirect_hops < 3, f"{redirect_hops} hop(s)"):
        p_score -= 8
    transfer_kb = (perf or {}).get("transfer_kb")
    if isinstance(transfer_kb, (int, float)) and transfer_kb > 3000:
        p_score -= 12
        _check("performance", "payload", "Total network payload", False, f"{transfer_kb:.0f} KB")
    elif isinstance(transfer_kb, (int, float)):
        _check("performance", "payload", "Total network payload", True, f"{transfer_kb:.0f} KB")
    dom_nodes = (perf or {}).get("dom_nodes")
    if isinstance(dom_nodes, int) and dom_nodes > 1500:
        p_score -= 8
        _check("performance", "dom-size", "Excessive DOM size", False, f"{dom_nodes} nodes")
    if not _check("performance", "cache-control", "Explicit Cache-Control policy", "WEB-NO-CACHE-CONTROL" not in diagnostic_codes):
        p_score -= 5

    # Accessibility
    a_score = 100
    for code, title, penalty in (
        ("WEB-A11Y-NO-LANG", "Document has <html lang> attribute", 15),
        ("WEB-A11Y-IMG-ALT", "Images have alt text", 15),
        ("WEB-A11Y-INPUT-LABEL", "Form inputs have labels", 15),
        ("WEB-A11Y-EMPTY-BTN", "Buttons have accessible names", 12),
        ("WEB-A11Y-EMPTY-LINK", "Links have discernible text", 12),
        ("WEB-A11Y-NO-H1", "Page has an <h1> heading", 8),
        ("WEB-A11Y-HEADING-SKIP", "Heading levels do not skip", 5),
    ):
        if not _check("accessibility", code, title, code not in diagnostic_codes):
            a_score -= penalty

    # Best Practices
    b_score = 100
    if not _check("best_practices", "https", "Uses HTTPS", https_used):
        b_score -= 30
    if not _check("best_practices", "csp", "Content-Security-Policy header set", "WEB-HDR-CONTENT_SECURITY_POLICY" not in finding_rules):
        b_score -= 12
    if not _check("best_practices", "xcto", "X-Content-Type-Options: nosniff", "WEB-HDR-X_CONTENT_TYPE_OPTIONS" not in finding_rules):
        b_score -= 5
    if not _check("best_practices", "console-errors", "No browser console errors", console_errors_count == 0, f"{console_errors_count} error(s)"):
        b_score -= min(18, console_errors_count * 5)
    if not _check("best_practices", "page-errors", "No uncaught JS exceptions", page_errors_count == 0, f"{page_errors_count} exception(s)"):
        b_score -= min(20, page_errors_count * 8)
    if not _check("best_practices", "broken-assets", "Referenced assets load cleanly", broken_assets_count == 0, f"{broken_assets_count} failed"):
        b_score -= min(15, broken_assets_count * 5)
    if not _check("best_practices", "broken-images", "No broken rendered images", broken_images_count == 0, f"{broken_images_count} broken"):
        b_score -= 8
    if not _check("best_practices", "dup-ids", "Unique DOM element IDs", "WEB-HTML-DUP-ID" not in diagnostic_codes):
        b_score -= 5
    if not _check("best_practices", "doctype", "Valid HTML5 doctype", "WEB-HTML-NO-DOCTYPE" not in diagnostic_codes):
        b_score -= 6
    if not _check("best_practices", "error-leaks", "No leaked server stack traces", not any(r.startswith("WEB-ERROR-") for r in finding_rules)):
        b_score -= 20
    if not _check("best_practices", "sourcemaps", "No public .map source maps", "WEB-SOURCEMAP-EXPOSED" not in finding_rules):
        b_score -= 8
    if not _check("best_practices", "mixed", "No mixed HTTP content", "WEB-MIXED-CONTENT" not in finding_rules and "WEB-DEVTOOLS-MIXED-REQ" not in finding_rules):
        b_score -= 10
    if not _check("best_practices", "outdated-libs", "No known CVEs in CDN scripts", "WEB-OUTDATED-LIB" not in finding_rules):
        b_score -= 15

    # SEO
    s_score = 100
    for code, title, penalty in (
        ("WEB-SEO-NO-TITLE", "Document has a <title>", 20),
        ("WEB-SEO-NO-DESC", "Document has a meta description", 15),
        ("WEB-SEO-NO-VIEWPORT", "Has a mobile viewport meta tag", 15),
        ("WEB-SEO-NO-CANONICAL", "Declares a canonical link", 8),
        ("WEB-SEO-OG-MISSING", "OpenGraph metadata present", 6),
        ("WEB-HTML-BAD-JSONLD", "Valid JSON-LD structured data", 12),
    ):
        if not _check("seo", code, title, code not in diagnostic_codes):
            s_score -= penalty
    if not _check("seo", "robots", "robots.txt published", "/robots.txt" in public_files_present):
        s_score -= 6
    if not _check("seo", "sitemap", "sitemap.xml published", "/sitemap.xml" in public_files_present):
        s_score -= 6
    if (perf or {}).get("mobile_overflow_px", 0) > 4:
        s_score -= 10
        _check("seo", "mobile-overflow", "Fits mobile viewport (375px)", False, f"+{perf['mobile_overflow_px']}px overflow")
    elif perf is not None:
        _check("seo", "mobile-overflow", "Fits mobile viewport (375px)", True)

    return LighthouseScores(
        engine="devtools-heuristic",
        performance=max(0, min(100, p_score)),
        accessibility=max(0, min(100, a_score)),
        best_practices=max(0, min(100, b_score)),
        seo=max(0, min(100, s_score)),
        audits=audits,
        note="Computed deterministically from real HTTP, DOM, asset, and Chrome DevTools metrics (official `lighthouse` CLI not installed).",
    )
