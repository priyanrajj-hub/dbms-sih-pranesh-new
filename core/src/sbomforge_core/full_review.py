"""Unified URL -> GitHub Repo -> DevTools/Lighthouse -> Multi-Model Cisco & Open-Weight Cybersecurity AI Review engine (strictly defensive, zero exploit payloads)."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel, Field

from sbomforge_core.ai_hub import _call_chat_raw, _redact_text
from sbomforge_core.ai_triage import _extract_json_block
from sbomforge_core.applicability import (
    ApplicabilitySummary,
    OwaspCategoryStatus,
    build_owasp_coverage_matrix,
    evaluate_applicability,
)
from sbomforge_core.models import SEVERITY_RANK, ScanResult
from sbomforge_core.web_audit import WebAuditReport

_GITHUB_REPO_RE = re.compile(
    r"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)(?:\.git)?(?:/|$|[\"'<>\s)#?])",
    re.IGNORECASE,
)

_NON_REPO_OWNERS = frozenset({
    "features", "pricing", "login", "signup", "join", "about", "topics", "sponsors",
    "orgs", "marketplace", "settings", "security", "docs", "explore", "enterprise",
    "trending", "collections", "events", "apps", "notifications", "issues", "pulls",
    "new", "site", "customer-stories", "solutions", "team", "blog", "readme", "contact",
    "jquery", "twbs", "facebook", "reactjs", "vercel", "angular", "vuejs", "lodash",
    "webpack", "babel", "moment", "fontawesome", "fortawesome", "axios", "google",
    "microsoft", "mozilla", "w3c", "ietf", "tc39", "github", "mrdoob", "chartjs", "d3",
})

_THINK_TAG_RE = re.compile(r"<think>(.*?)</think>", re.DOTALL | re.IGNORECASE)


class CorrelatedIssue(BaseModel):
    priority: str  # P0 | P1 | P2 | P3
    layer: str  # edge/headers | frontend bundle | backend API | dependency | data leak | config/CI | runtime/UX
    title: str
    root_cause: str
    logic_chain: str  # symptom -> cause -> fix verification
    url_evidence: str | None = None
    repo_evidence: str | None = None
    fix_steps: list[str] = Field(default_factory=list)
    verify_check: str = ""


class AiModelReviewVerdict(BaseModel):
    model: str
    is_cisco_model: bool = False
    executive_verdict: str
    reasoning_summary: str | None = None
    root_causes: list[dict[str, str]] = Field(default_factory=list)
    quick_wins: list[str] = Field(default_factory=list)
    blind_spots: list[str] = Field(default_factory=list)
    error: str | None = None


class FullReviewAiReport(BaseModel):
    models_requested: list[str] = Field(default_factory=list)
    models_succeeded: list[str] = Field(default_factory=list)
    cisco_model_used: bool = False
    generated_at: str
    verdicts: list[AiModelReviewVerdict] = Field(default_factory=list)
    note: str = ""


class RepoReviewSummary(BaseModel):
    scan_id: str | None = None
    repo_url: str
    root_name: str
    component_count: int = 0
    vuln_count: int = 0
    kev_count: int = 0
    security_count: int = 0
    deployments: list[str] = Field(default_factory=list)
    exposed_artifacts: list[str] = Field(default_factory=list)
    incomplete: bool = False
    duration_ms: float = 0.0


class CodeFindingSummary(BaseModel):
    id: str
    rule_id: str
    category: str
    severity: str
    title: str
    description: str
    file: str
    line: int | None = None
    cwe: str | None = None
    owasp: str | None = None
    snippet: str = ""
    code_excerpt: str = ""
    data_flow: str | None = None
    remediation: str = ""
    patch_suggestion: str = ""
    context: str | None = None


class FullReviewReport(BaseModel):
    url: str
    generated_at: str
    discovered_github_urls: list[str] = Field(default_factory=list)
    repo_error: str | None = None
    web_audit: WebAuditReport
    repo_summary: RepoReviewSummary | None = None
    action_plan: list[CorrelatedIssue] = Field(default_factory=list)
    code_findings: list[CodeFindingSummary] = Field(default_factory=list)
    applicability: ApplicabilitySummary = Field(default_factory=ApplicabilitySummary)
    owasp_matrix: list[OwaspCategoryStatus] = Field(default_factory=list)
    ai_review: FullReviewAiReport | None = None


def _now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def discover_github_repos(html_texts: list[str], *, max_urls: int = 8) -> list[str]:
    """Extract plausible public https://github.com/<owner>/<repo> links from page HTML/metadata."""
    found: list[str] = []
    seen: set[str] = set()
    for blob in html_texts:
        if not blob:
            continue
        for m in _GITHUB_REPO_RE.finditer(blob):
            owner, repo = m.group(1), m.group(2).removesuffix(".git")
            if owner.lower() in _NON_REPO_OWNERS:
                continue
            if repo.lower() in {"issues", "pulls", "releases", "wiki", "actions", "blob", "tree"}:
                continue
            canonical = f"https://github.com/{owner}/{repo}"
            key = canonical.lower()
            if key not in seen:
                seen.add(key)
                found.append(canonical)
            if len(found) >= max_urls:
                return found
    return found


def correlate_web_and_repo(web: WebAuditReport, scan: ScanResult | None) -> list[CorrelatedIssue]:
    """Deterministic logic solver connecting live URL findings/Lighthouse/DevTools errors to GitHub repo files."""
    plan: list[CorrelatedIssue] = []
    web_rules = {f.rule_id: f for f in web.findings}
    diag_codes = {d.code: d for d in web.diagnostics}

    deploy_files = [d.config_file for d in (scan.repo_intel.deployments if scan else [])]
    vercel_file = next((f for f in deploy_files if f.endswith("vercel.json")), None)
    netlify_file = next((f for f in deploy_files if f.endswith("netlify.toml")), None)
    nginx_file = next((f for f in (scan.metadata.files_scanned if scan else []) if "nginx" in f.lower()), None)
    edge_cfg = vercel_file or netlify_file or nginx_file

    # 0. Hosting / Vercel / Cloudflare / HTTP 5xx runtime errors
    for rule_id, hf in web_rules.items():
        if rule_id.startswith("WEB-HOST-"):
            plan.append(
                CorrelatedIssue(
                    priority="P0" if hf.severity.value == "critical" else ("P1" if hf.severity.value == "high" else "P2"),
                    layer="edge/headers",
                    title=hf.title,
                    root_cause=hf.description,
                    logic_chain=f"Live response triggered `{rule_id}` ({hf.snippet}) -> verify deployment health, logs, and config.",
                    url_evidence=hf.snippet or hf.file,
                    repo_evidence=edge_cfg,
                    fix_steps=[hf.remediation],
                    verify_check="Re-run Full Review and confirm HTTP 200 with zero WEB-HOST-* errors.",
                )
            )

    # 1. Critical exposed secrets (live URL <-> repo leaks)
    live_secrets = [f for f in web.findings if f.rule_id.startswith("WEB-SECRET-")]
    repo_leaks = [f for f in (scan.security.findings if scan else []) if f.category in {"secret", "leak"}]
    for ls in live_secrets[:3]:
        match_repo = next((rf for rf in repo_leaks if "env" in rf.rule_id.lower() or "secret" in rf.title.lower()), None)
        plan.append(
            CorrelatedIssue(
                priority="P0",
                layer="data leak",
                title=ls.title,
                root_cause="Credential pattern reached publicly served frontend HTML/JS bundle.",
                logic_chain=f"Live response ({ls.file}) exposes redacted key -> likely baked at build time from repo env/config -> rotate immediately.",
                url_evidence=f"{ls.rule_id}: {ls.snippet}",
                repo_evidence=f"{match_repo.file}:{match_repo.line or 0} ({match_repo.rule_id})" if match_repo else (edge_cfg or None),
                fix_steps=[
                    "Revoke and rotate the exposed credential immediately.",
                    "Move the secret server-side (remove from client bundles / NEXT_PUBLIC_ / VITE_ vars).",
                    "Re-deploy and confirm the pattern disappears from live audit.",
                ],
                verify_check="Re-run Full Review and confirm WEB-SECRET-* count is 0.",
            )
        )

    # 2. Repo-side critical exposed artifacts (.env, private keys, DB dumps, open Firebase write rules)
    if scan:
        for art in scan.repo_intel.exposed_artifacts[:3]:
            if art.severity.value == "critical":
                plan.append(
                    CorrelatedIssue(
                        priority="P0",
                        layer="data leak",
                        title=f"Committed sensitive artifact: {art.file}",
                        root_cause=art.detail,
                        logic_chain=f"Sensitive file '{art.file}' tracked in repo -> anyone with repo access (or misconfigured static server) can read credentials.",
                        repo_evidence=f"{art.file} ({art.kind}, {art.size_bytes} B)",
                        fix_steps=[
                            f"Remove `{art.file}` from version control and add it to `.gitignore`.",
                            "Rotate all secrets/keys stored in that file.",
                            "Scrub git history if already pushed to a shared remote.",
                        ],
                        verify_check="Re-scan repo and confirm exposed_artifacts no longer lists the file.",
                    )
                )
        for sf in scan.security.findings:
            if sf.rule_id == "DEPLOY-FIREBASE-OPEN-WRITE":
                plan.append(
                    CorrelatedIssue(
                        priority="P0",
                        layer="config/CI",
                        title="Open Firebase write rules (`allow write: if true`)",
                        root_cause="Unauthenticated write access permitted in database/storage rules.",
                        logic_chain=f"{sf.file}:{sf.line} allows public writes -> arbitrary client modification of live datastore.",
                        repo_evidence=f"{sf.file}:{sf.line}",
                        fix_steps=["Require `request.auth != null` and strict ownership checks in rules.", "Deploy updated rules and verify unauthorized writes are rejected."],
                        verify_check="Re-scan repo and verify DEPLOY-FIREBASE-OPEN-WRITE clears.",
                    )
                )

    # 3. CISA KEV / critical dependency CVEs
    if scan:
        kev_vulns = [v for v in scan.vulnerabilities.findings if v.in_kev]
        for kv in kev_vulns[:4]:
            live_match = next((lib for lib in web.detected_libs if lib.name.lower() == kv.component_name.lower()), None)
            fix_v = kv.fixed_versions[0] if kv.fixed_versions else "latest patched version"
            plan.append(
                CorrelatedIssue(
                    priority="P0",
                    layer="dependency",
                    title=f"Actively exploited CVE (KEV): {kv.id} in {kv.component_name}@{kv.component_version or '?'}",
                    root_cause="Package matches CISA Known Exploited Vulnerabilities catalog.",
                    logic_chain=(
                        f"Repo dependency {kv.component_name}@{kv.component_version or '?'} matches {kv.id}"
                        + (f" AND is actively loaded on live site ({live_match.source_url})." if live_match else " in repo lockfile.")
                    ),
                    url_evidence=live_match.source_url if live_match else None,
                    repo_evidence=f"{kv.component_purl or kv.component_name} (fix: {fix_v})",
                    fix_steps=[f"Upgrade `{kv.component_name}` to `{fix_v}`.", "Regenerate lockfile, run tests, and re-deploy."],
                    verify_check="Re-run Full Review with OSV check and confirm KEV count drops to 0.",
                )
            )

    # 4. Blank page / uncaught JS exception / server error leak
    if "WEB-DEVTOOLS-BLANK-PAGE" in web_rules or "WEB-DEVTOOLS-PAGEERROR" in web_rules or any(r.startswith("WEB-ERROR-") for r in web_rules):
        bug_sf = next((sf for sf in (scan.security.findings if scan else []) if sf.category in {"bug", "api"} and ("stack" in sf.rule_id.lower() or "catch" in sf.rule_id.lower() or "except" in sf.rule_id.lower())), None)
        ev_rule = next((r for r in web_rules if r == "WEB-DEVTOOLS-BLANK-PAGE" or r == "WEB-DEVTOOLS-PAGEERROR" or r.startswith("WEB-ERROR-")), "")
        f_obj = web_rules[ev_rule]
        plan.append(
            CorrelatedIssue(
                priority="P1",
                layer="runtime/UX",
                title=f_obj.title,
                root_cause="Unhandled runtime exception, SPA hydration failure, or leaked server stack trace.",
                logic_chain=f"Live URL triggered `{ev_rule}` -> user sees broken UI or internal error details" + (f" -> check repo error handler `{bug_sf.file}:{bug_sf.line or 0}`." if bug_sf else "."),
                url_evidence=f_obj.snippet or f_obj.file,
                repo_evidence=f"{bug_sf.file}:{bug_sf.line or 0} ({bug_sf.rule_id})" if bug_sf else None,
                fix_steps=[
                    "Inspect the failing stack/console trace in DevTools and add proper error boundaries/handlers.",
                    "Disable framework debug pages and return generic error responses in production.",
                ],
                verify_check="Re-run Full Review with Chrome DevTools enabled; confirm 0 page errors and valid page render.",
            )
        )

    # 5. API auth / taint findings matching JS bundle endpoints
    if scan:
        js_api_paths = sorted({ep for b in web.js_bundles for ep in b.api_endpoints})
        api_findings = [sf for sf in scan.security.findings if sf.category in {"api", "taint"}]
        for af in api_findings[:5]:
            matched_ep = next((ep for ep in js_api_paths if ep.split("?")[0].rstrip("/") in af.title or (len(ep) > 4 and ep.rsplit("/", 1)[-1] in af.title.lower())), None)
            plan.append(
                CorrelatedIssue(
                    priority="P1" if af.severity.value in {"critical", "high"} else "P2",
                    layer="backend API",
                    title=af.title,
                    root_cause=af.description,
                    logic_chain=(
                        f"Repo `{af.file}:{af.line or 0}` flagged `{af.rule_id}`"
                        + (f" and client JS bundle references `{matched_ep}`." if matched_ep else ".")
                    ),
                    url_evidence=f"JS bundle calls {matched_ep}" if matched_ep else None,
                    repo_evidence=f"{af.file}:{af.line or 0} ({af.rule_id})",
                    fix_steps=[af.remediation],
                    verify_check=f"Re-scan repo and confirm `{af.rule_id}` clears at `{af.file}:{af.line or 0}`.",
                )
            )

    # 6. Missing/weak HTTP security headers <-> edge config (vercel.json / netlify.toml / nginx)
    missing_hdrs = [r for r in web_rules if r.startswith("WEB-HDR-") or r in {"WEB-CLICKJACK", "WEB-CSP-SCRIPT-SRC", "WEB-CORS-CREDS"}]
    if missing_hdrs:
        plan.append(
            CorrelatedIssue(
                priority="P1" if "WEB-CORS-CREDS" in missing_hdrs or "WEB-NO-HTTPS" in web_rules else "P2",
                layer="edge/headers",
                title=f"{len(missing_hdrs)} HTTP security header/CORS gap(s) on live site",
                root_cause="Missing or overly permissive CSP/HSTS/XCTO/XFO/Referrer-Policy/CORS headers at edge or app middleware.",
                logic_chain=(
                    f"Live site grade is {web.insights.grade if web.insights else '?'} ({web.insights.score if web.insights else '?'}/100) "
                    f"with {', '.join(missing_hdrs[:4])}"
                    + (f" -> configure directly in `{edge_cfg}`." if edge_cfg else " -> add header rules at CDN, reverse proxy, or app middleware.")
                ),
                url_evidence=f"{web.checks_passed}/{web.checks_total} header checks passed",
                repo_evidence=edge_cfg,
                fix_steps=[
                    f"Copy the tailored Nginx/Vercel/Express/FastAPI snippet from the Web Audit panel into `{edge_cfg or 'your server config'}`.",
                    "Avoid `'unsafe-inline'`/`'unsafe-eval'` in CSP and avoid wildcard CORS with credentials.",
                ],
                verify_check="Re-run Full Review and confirm security grade reaches A/A+.",
            )
        )

    # 7. Vulnerable frontend CDN libraries <-> repo packages
    for lib in web.detected_libs:
        if lib.vuln_count > 0:
            repo_comp = next((c for c in (scan.components if scan else []) if c.name.lower() == lib.name.lower()), None)
            adv_sevs = {a.severity for a in lib.advisories}
            any_kev = any(a.in_kev for a in lib.advisories)
            lib_prio = (
                "P0" if (any_kev or "critical" in adv_sevs)
                else "P1" if "high" in adv_sevs
                else "P2" if ("medium" in adv_sevs or not lib.advisories)
                else "P3"
            )
            fix_ver = next((a.fixed_version for a in lib.advisories if a.fixed_version), None)
            plan.append(
                CorrelatedIssue(
                    priority=lib_prio,
                    layer="dependency",
                    title=f"Live vulnerable script library: {lib.name}@{lib.version} ({lib.vuln_count} CVE)",
                    root_cause="Publicly loaded frontend script matches known OSV.dev advisories.",
                    logic_chain=(
                        f"Page loads `{lib.source_url}` ({', '.join(lib.vuln_ids[:3])})"
                        + (f" matching repo component `{repo_comp.name}@{repo_comp.version or '?'}`." if repo_comp else ".")
                    ),
                    url_evidence=lib.source_url,
                    repo_evidence=f"{repo_comp.evidence[0].file}" if (repo_comp and repo_comp.evidence) else None,
                    fix_steps=[
                        f"Upgrade `{lib.name}` to >= `{fix_ver}`." if fix_ver else f"Upgrade `{lib.name}` to a patched version.",
                        "Pin Subresource Integrity (`integrity=`) or self-host via lockfile.",
                    ],
                    verify_check="Re-run Full Review and verify 0 CVEs on detected client libraries.",
                )
            )

    # 8. Broken assets / SPA MIME mismatch <-> rewrite config
    broken = [a for a in web.asset_checks if not a.ok]
    if broken:
        has_mime = "WEB-ASSET-MIME-MISMATCH" in web_rules
        plan.append(
            CorrelatedIssue(
                priority="P2",
                layer="frontend bundle",
                title=f"{len(broken)} broken asset/link/source-map check(s)" + (" (incl. MIME mismatch)" if has_mime else ""),
                root_cause="Missing static asset, wrong rewrite returning index.html for .js/.css, or publicly exposed .map file.",
                logic_chain=f"Asset check caught {broken[0].kind} ({broken[0].status_code or 'ERR'}): {broken[0].issue or broken[0].url}" + (f" -> inspect rewrite/build rules in `{edge_cfg}`." if edge_cfg else "."),
                url_evidence=broken[0].url,
                repo_evidence=edge_cfg,
                fix_steps=["Ensure missing assets are built/deployed and exclude static paths from SPA fallback rewrites.", "Block public `*.map` source-map serving in production."],
                verify_check="Re-run Full Review and verify all asset checks return OK.",
            )
        )

    # 9. Lighthouse & HTML/a11y/SEO quality items
    if web.lighthouse and min(web.lighthouse.performance, web.lighthouse.accessibility, web.lighthouse.seo) < 85:
        weak_cats = [
            f"{name} {score}"
            for name, score in (
                ("Performance", web.lighthouse.performance),
                ("Accessibility", web.lighthouse.accessibility),
                ("Best Practices", web.lighthouse.best_practices),
                ("SEO", web.lighthouse.seo),
            )
            if score < 85
        ]
        top_diags = list(diag_codes.keys())[:4]
        plan.append(
            CorrelatedIssue(
                priority="P3",
                layer="runtime/UX",
                title=f"Lighthouse quality gaps: {', '.join(weak_cats)}",
                root_cause="Performance, accessibility, SEO, or DOM hygiene issues detected on live page.",
                logic_chain=f"Captured DOM/network metrics flagged: {', '.join(top_diags) or 'category score below 85'}.",
                url_evidence=f"engine={web.lighthouse.engine}",
                repo_evidence="HTML templates / layout / CSS",
                fix_steps=[
                    "Enable gzip/Brotli compression, optimize TTFB/FCP, and trim oversized bundles/DOM.",
                    "Fix missing `<html lang>`, `<img alt>`, form `<label>`, `<meta description>`, and heading hierarchy.",
                ],
                verify_check="Re-run Full Review and confirm all 4 Lighthouse categories >= 90.",
            )
        )

    # Fallback: add top repo high/critical findings if not already covered
    if scan and len(plan) < 8:
        already = {p.title for p in plan}
        sorted_sf = sorted(
            scan.security.findings,
            key=lambda s: (
                1 if (s.context in {"test", "fixture"} or "/tests/" in f"/{s.file.lower()}") else 0,
                -SEVERITY_RANK.get(s.severity, 0),
            ),
        )
        for sf in sorted_sf[:4]:
            if sf.title in already or sf.severity.value not in {"critical", "high"}:
                continue
            is_test = sf.context in {"test", "fixture"} or "/tests/" in f"/{sf.file.lower()}"
            rel_file = re.sub(r"^.*?/sbomforge-(?:review|api)-[^/]+/[^/]+/", "", sf.file.replace("\\", "/"))
            plan.append(
                CorrelatedIssue(
                    priority="P3" if is_test else ("P1" if sf.severity.value == "critical" else "P2"),
                    layer="test/fixture" if is_test else ("config/CI" if sf.category in {"iac", "deployment"} else "backend API"),
                    title=f"{sf.title} [test fixture]" if is_test else sf.title,
                    root_cause=sf.description,
                    logic_chain=(
                        f"Test/fixture file `{rel_file}:{sf.line or 0}` triggered `{sf.rule_id}` — verify synthetic dummy value, not a live credential."
                        if is_test
                        else f"Static check `{sf.rule_id}` in `{rel_file}:{sf.line or 0}`."
                    ),
                    repo_evidence=f"{rel_file}:{sf.line or 0}",
                    fix_steps=[
                        "Confirm this test uses a synthetic dummy token (or generate it dynamically in code)."
                        if is_test
                        else sf.remediation
                    ],
                    verify_check=(
                        f"Add inline fixture marker or ignore test path if dummy; otherwise rotate and remove `{sf.rule_id}`."
                        if is_test
                        else f"Re-scan repo and confirm `{sf.rule_id}` clears."
                    ),
                )
            )

    prio_rank = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    plan.sort(key=lambda item: (prio_rank.get(item.priority, 9), item.layer, item.title))
    return plan


_REVIEW_SYSTEM = (
    "You are an expert defensive application security architect (operating inside SBOMForge). "
    "Review the correlated live website Audit + Lighthouse + DevTools Network/Console + GitHub Repository dossier below. "
    "Use disciplined step-by-step defensive root-cause reasoning. NEVER generate exploit payloads or offensive attack commands. "
    "NEVER invent CVEs, files, or URLs not present in the JSON dossier. "
    "Return strict JSON ONLY: "
    '{"executive_verdict": "2 concise sentences", '
    '"root_causes": [{"issue_ref": "title/rule", "layer": "edge|frontend|backend|dependency|leak|config", "reasoning": "cause->effect logic", "fix_order": "P0-P3", "verification": "how to verify fix"}], '
    '"quick_wins": ["item 1", "item 2"], "blind_spots": ["what could not be verified passively"]}.'
)


def _strip_think(raw: str) -> tuple[str, str | None]:
    m = _THINK_TAG_RE.search(raw)
    reasoning = m.group(1).strip()[:700] if m else None
    cleaned = _THINK_TAG_RE.sub("", raw).strip()
    return cleaned, reasoning


def run_cybersecurity_ai_review(
    web: WebAuditReport,
    scan: ScanResult | None,
    action_plan: list[CorrelatedIssue],
    *,
    models: list[str],
    provider: str,
    base_url: str,
    api_key: str = "",
    timeout_sec: float = 120.0,
    http_client: httpx.Client | None = None,
) -> FullReviewAiReport:
    """Query 1-3 open-weight cybersecurity models (prioritizing Cisco Foundation-Sec if present) for structured logic-based root-cause review."""
    # Prioritize Cisco Foundation-Sec models first when listed
    clean_models = sorted(
        [m.strip() for m in models if m and m.strip()][:3],
        key=lambda n: (
            0 if "foundation-sec" in n.lower()
            else (1 if any(k in n.lower() for k in ("zysec", "deephat", "deepseek-r1", "-sec", "sec-", "sentinel")) else 2)
        ),
    )
    if not clean_models or not provider.strip() or not base_url.strip():
        return FullReviewAiReport(
            models_requested=clean_models,
            generated_at=_now_iso(),
            verdicts=[],
            note="No open-source LLM backend reachable/selected — showing deterministic URL-to-GitHub logic solver plan above.",
        )

    dossier: dict[str, Any] = {
        "website_url": web.final_url,
        "status_code": web.status_code,
        "security_grade": f"{web.insights.grade} ({web.insights.score}/100)" if web.insights else None,
        "lighthouse": (
            {
                "engine": web.lighthouse.engine,
                "performance": web.lighthouse.performance,
                "accessibility": web.lighthouse.accessibility,
                "best_practices": web.lighthouse.best_practices,
                "seo": web.lighthouse.seo,
            }
            if web.lighthouse
            else None
        ),
        "network": (
            {
                "total_requests": web.network.total_requests,
                "total_transfer_kb": web.network.total_transfer_kb,
                "failed_count": web.network.failed_count,
                "duplicate_urls": web.network.duplicate_urls[:5],
            }
            if web.network
            else None
        ),
        "console_errors": web.console_errors[:8],
        "console_warnings": web.console_warnings[:6],
        "page_errors": web.page_errors[:5],
        "broken_images": web.broken_images[:5],
        "broken_assets": [a.url for a in web.asset_checks if not a.ok][:8],
        "top_diagnostics": [f"{d.code}: {d.message}" for d in web.diagnostics[:12]],
        "repo_scanned": scan.metadata.root_name if scan else None,
        "repo_components": len(scan.components) if scan else 0,
        "repo_vulns": len(scan.vulnerabilities.findings) if scan else 0,
        "repo_kev": sum(1 for v in scan.vulnerabilities.findings if v.in_kev) if scan else 0,
        "repo_deployments": [f"{d.platform}:{d.config_file}" for d in (scan.repo_intel.deployments if scan else [])],
        "correlated_action_plan": [
            {
                "priority": p.priority,
                "layer": p.layer,
                "title": p.title,
                "root_cause": _redact_text(p.root_cause)[:180],
                "url_evidence": p.url_evidence,
                "repo_evidence": p.repo_evidence,
            }
            for p in action_plan[:12]
        ],
    }

    user_json = json.dumps(dossier, indent=2)[:8500]
    verdicts: list[AiModelReviewVerdict] = []
    succeeded: list[str] = []
    cisco_used = False

    for mdl in clean_models:
        is_cisco = "foundation-sec" in mdl.lower()
        try:
            raw = _call_chat_raw(
                provider=provider,
                base_url=base_url,
                model=mdl,
                api_key=api_key,
                messages=[
                    {"role": "system", "content": _REVIEW_SYSTEM},
                    {"role": "user", "content": user_json},
                ],
                json_mode=True,
                timeout_sec=timeout_sec,
                http_client=http_client,
            )
            cleaned, reasoning_trace = _strip_think(raw)
            parsed = _extract_json_block(cleaned)
            rcs: list[dict[str, str]] = []
            for item in (parsed.get("root_causes") or [])[:6]:
                if isinstance(item, dict):
                    rcs.append({
                        "issue_ref": str(item.get("issue_ref") or "")[:120],
                        "layer": str(item.get("layer") or "config")[:40],
                        "reasoning": str(item.get("reasoning") or "")[:280],
                        "fix_order": str(item.get("fix_order") or "P2")[:10],
                        "verification": str(item.get("verification") or "")[:200],
                    })
            verdicts.append(
                AiModelReviewVerdict(
                    model=mdl,
                    is_cisco_model=is_cisco,
                    executive_verdict=str(parsed.get("executive_verdict") or cleaned[:320])[:600],
                    reasoning_summary=reasoning_trace,
                    root_causes=rcs,
                    quick_wins=[str(x)[:180] for x in (parsed.get("quick_wins") or [])[:5]],
                    blind_spots=[str(x)[:180] for x in (parsed.get("blind_spots") or [])[:4]],
                )
            )
            succeeded.append(mdl)
            if is_cisco:
                cisco_used = True
        except Exception as exc:
            verdicts.append(
                AiModelReviewVerdict(
                    model=mdl,
                    is_cisco_model=is_cisco,
                    executive_verdict="",
                    error=f"{type(exc).__name__}: {str(exc)[:140]}",
                )
            )

    return FullReviewAiReport(
        models_requested=clean_models,
        models_succeeded=succeeded,
        cisco_model_used=cisco_used,
        generated_at=_now_iso(),
        verdicts=verdicts,
        note=(
            "Cisco Foundation-Sec model active."
            if cisco_used
            else "Cisco Foundation-Sec-8B not installed locally — reviewed with selected open-weight models over redacted dossier only."
        ),
    )


def summarize_repo_for_review(repo_url: str, scan: ScanResult, scan_id: str | None) -> RepoReviewSummary:
    return RepoReviewSummary(
        scan_id=scan_id,
        repo_url=repo_url,
        root_name=scan.metadata.root_name,
        component_count=len(scan.components),
        vuln_count=len(scan.vulnerabilities.findings),
        kev_count=sum(1 for v in scan.vulnerabilities.findings if v.in_kev),
        security_count=len(scan.security.findings),
        deployments=[f"{d.platform} ({d.config_file})" for d in scan.repo_intel.deployments],
        exposed_artifacts=[a.file for a in scan.repo_intel.exposed_artifacts],
        incomplete=scan.metadata.incomplete,
        duration_ms=scan.metadata.duration_ms,
    )


def extract_domain(url: str) -> str:
    return urlparse(url).netloc or url


def enrich_full_review_coverage(report: FullReviewReport, scan: ScanResult | None) -> FullReviewReport:
    """Attach deterministic CVE applicability and OWASP Top 10 coverage matrix to a FullReviewReport."""
    report.applicability = evaluate_applicability(report.web_audit, scan)
    report.owasp_matrix = build_owasp_coverage_matrix(report.web_audit, scan)
    return report
