"""Tests for URL -> GitHub discovery, network waterfall, Lighthouse heuristic scoring, URL/repo correlation logic solver, and Cisco/open-weight AI review."""

from __future__ import annotations

import json

import httpx

from sbomforge_core.full_review import (
    correlate_web_and_repo,
    discover_github_repos,
    run_cybersecurity_ai_review,
)
from sbomforge_core.models import (
    Component,
    Confidence,
    DeploymentTarget,
    Origin,
    RepoIntelSummary,
    ScanMetadata,
    ScanResult,
    SecurityFinding,
    SecuritySummary,
    Severity,
    VulnerabilityFinding,
    VulnerabilitySummary,
)
from sbomforge_core.web_audit import WebAuditReport
from sbomforge_core.web_deep import WebDeepInsights, WebDetectedLib
from sbomforge_core.web_diagnostics import AssetCheck, HtmlDiagnostic, TransportMetrics
from sbomforge_core.web_lighthouse import (
    NetworkRequestEntry,
    build_network_summary,
    compute_lighthouse_heuristic,
)


def test_discover_github_repos_filters_non_repo_paths() -> None:
    html = (
        '<a href="https://github.com/features">Features</a>'
        '<a href="https://github.com/login">Login</a>'
        '<a href="https://github.com/acme/webapp.git">Source</a>'
        '<a href="https://github.com/acme/webapp/issues">Issues</a>'
        '<a href="https://github.com/fdtn-ai/foundation-sec-docs">Docs</a>'
    )
    found = discover_github_repos([html])
    assert found == ["https://github.com/acme/webapp", "https://github.com/fdtn-ai/foundation-sec-docs"]


def test_network_summary_and_lighthouse_heuristic() -> None:
    net = build_network_summary([
        NetworkRequestEntry(url="https://ex.com/app.js", resource_type="script", status_code=200, transfer_bytes=120_000, duration_ms=420.0),
        NetworkRequestEntry(url="https://ex.com/app.js", resource_type="script", status_code=200, transfer_bytes=120_000, duration_ms=100.0),
        NetworkRequestEntry(url="https://ex.com/missing.css", resource_type="stylesheet", status_code=404, transfer_bytes=0, duration_ms=80.0, failed=True),
    ])
    assert net.total_requests == 3
    assert net.failed_count == 1
    assert net.by_type["script"].count == 2
    assert net.duplicate_urls == ["https://ex.com/app.js"]
    assert net.slowest[0].duration_ms == 420.0

    lh = compute_lighthouse_heuristic(
        https_used=True,
        finding_rules={"WEB-HDR-CONTENT_SECURITY_POLICY", "WEB-SOURCEMAP-EXPOSED"},
        diagnostic_codes={"WEB-A11Y-NO-LANG", "WEB-SEO-NO-DESC", "WEB-NO-COMPRESSION"},
        transport={"ttfb_ms": 1900},
        perf={"fcp_ms": 2200, "transfer_kb": 1200, "dom_nodes": 800, "mobile_overflow_px": 0},
        console_errors_count=2,
        page_errors_count=1,
        broken_assets_count=1,
        broken_images_count=0,
        public_files_present={"/robots.txt"},
        redirect_hops=1,
    )
    assert lh.engine == "devtools-heuristic"
    assert 0 <= lh.performance < 80
    assert lh.accessibility == 85
    assert lh.best_practices < 70
    assert lh.seo < 90
    assert any(not a.passed and a.id == "console-errors" for a in lh.audits)


def test_correlate_web_and_repo_and_cisco_ai_priority() -> None:
    web = WebAuditReport(
        url="https://app.example.com",
        final_url="https://app.example.com",
        status_code=200,
        checked_at="2026-12-30T00:00:00Z",
        https_used=True,
        checks_passed=2,
        checks_total=8,
        findings=[
            SecurityFinding(
                id="f-hdr", rule_id="WEB-HDR-CONTENT_SECURITY_POLICY", category="web",
                severity=Severity.MEDIUM, confidence=Confidence.HIGH,
                title="Missing CSP", description="No CSP", remediation="Add CSP", file="https://app.example.com",
            ),
            SecurityFinding(
                id="f-sec", rule_id="WEB-SECRET-GH", category="web",
                severity=Severity.CRITICAL, confidence=Confidence.HIGH,
                title="GitHub token exposed in client HTML/JS", description="Token leaked",
                remediation="Rotate", file="https://app.example.com", snippet="REDACTED: ghp_***AB",
            ),
        ],
        detected_libs=[WebDetectedLib(name="jquery", version="3.5.1", purl="pkg:npm/jquery@3.5.1", source_url="https://cdn.example.com/jquery-3.5.1.js", vuln_count=1, vuln_ids=["GHSA-jq"])],
        asset_checks=[AssetCheck(url="https://app.example.com/app.js", kind="script", status_code=200, content_type="text/html", ok=False, issue="MIME mismatch")],
        diagnostics=[HtmlDiagnostic(code="WEB-A11Y-NO-LANG", category="a11y", severity="low", message="Missing lang")],
        transport=TransportMetrics(http_version="HTTP/1.1", body_bytes=5000),
        insights=WebDeepInsights(score=50, grade="D"),
    )
    scan = ScanResult(
        metadata=ScanMetadata(timestamp="2026-12-30T00:00:00Z", root_name="webapp", root_path="webapp", files_scanned=["vercel.json"]),
        root_component=Component(key="root:webapp", name="webapp", ecosystem="generic", origin=Origin.FIRST_PARTY, confidence=Confidence.HIGH),
        components=[Component(key="npm:jquery@3.5.1", name="jquery", version="3.5.1", ecosystem="npm", origin=Origin.THIRD_PARTY, confidence=Confidence.HIGH)],
        vulnerabilities=VulnerabilitySummary(
            checked=True,
            findings=[VulnerabilityFinding(id="CVE-2020-11022", component_key="npm:jquery@3.5.1", component_name="jquery", component_version="3.5.1", severity=Severity.MEDIUM, in_kev=True)],
        ),
        security=SecuritySummary(
            checked=True,
            files_scanned=2,
            findings=[SecurityFinding(id="l-1", rule_id="LEAK-VERCEL-ENV", category="leak", severity=Severity.HIGH, confidence=Confidence.HIGH, title="Plaintext secret", description="d", remediation="r", file="vercel.json")],
        ),
        repo_intel=RepoIntelSummary(checked=True, deployments=[DeploymentTarget(platform="vercel", config_file="vercel.json")]),
    )
    plan = correlate_web_and_repo(web, scan)
    assert plan[0].priority == "P0"
    assert any(p.repo_evidence == "vercel.json" and "header" in p.title.lower() for p in plan)
    assert any("KEV" in p.title and p.url_evidence is not None for p in plan)

    called: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        called.append(body["model"])
        raw = (
            "<think>Checking P0 credential leak and vercel.json header gap first.</think>"
            + json.dumps({
                "executive_verdict": "Rotate the leaked token and harden vercel.json headers immediately.",
                "root_causes": [{"issue_ref": "WEB-SECRET-GH", "layer": "leak", "reasoning": "Client bundle leaked token.", "fix_order": "P0", "verification": "Re-scan live URL."}],
                "quick_wins": ["Add CSP to vercel.json"],
                "blind_spots": ["Authenticated API flows not tested passively."],
            })
        )
        return httpx.Response(200, json={"message": {"content": raw}})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        ai_rep = run_cybersecurity_ai_review(
            web,
            scan,
            plan,
            models=["llama3.2:3b", "foundation-sec-8b-reasoning"],
            provider="ollama",
            base_url="http://127.0.0.1:11434",
            http_client=client,
        )
    assert called == ["foundation-sec-8b-reasoning", "llama3.2:3b"]
    assert ai_rep.cisco_model_used is True
    assert ai_rep.verdicts[0].is_cisco_model is True
    assert ai_rep.verdicts[0].reasoning_summary is not None
    assert "<think>" not in ai_rep.verdicts[0].executive_verdict
