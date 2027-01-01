"""Tests for defensive CVE applicability triage and OWASP Top 10 (2021) coverage matrix."""

from __future__ import annotations

from sbomforge_core.applicability import build_owasp_coverage_matrix, evaluate_applicability
from sbomforge_core.models import (
    Component,
    Confidence,
    Evidence,
    Origin,
    ScanMetadata,
    ScanResult,
    Scope,
    SecurityFinding,
    SecuritySummary,
    Severity,
    VulnerabilityFinding,
    VulnerabilitySummary,
)
from sbomforge_core.web_audit import WebAuditReport
from sbomforge_core.web_deep import WebDetectedLib


def test_applicability_and_owasp_matrix() -> None:
    web = WebAuditReport(
        url="https://example.com",
        final_url="https://example.com",
        status_code=200,
        checked_at="2027-01-01T00:00:00Z",
        https_used=True,
        checks_passed=2,
        checks_total=8,
        detected_libs=[
            WebDetectedLib(
                name="jquery",
                version="3.5.1",
                purl="pkg:npm/jquery@3.5.1",
                source_url="https://cdn.example.com/jquery.min.js?ver=3.5.1",
                vuln_count=1,
                vuln_ids=["CVE-2020-11022"],
            )
        ],
        findings=[
            SecurityFinding(
                id="w1",
                rule_id="WEB-HDR-CONTENT_SECURITY_POLICY",
                category="web",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                title="Missing CSP",
                description="d",
                remediation="r",
                file="https://example.com",
                cwe="CWE-693",
                owasp="A05:2021-Security Misconfiguration",
            )
        ],
    )
    # URL-only matrix honestly marks server-side categories as repo_required
    url_only = build_owasp_coverage_matrix(web, None)
    by_code_url = {c.code: c for c in url_only}
    assert by_code_url["A05"].status == "gaps_found"
    assert by_code_url["A03"].status == "repo_required"
    assert by_code_url["A09"].status == "passive_limit"

    scan = ScanResult(
        metadata=ScanMetadata(timestamp="2027-01-01T00:00:00Z", root_name="app", root_path="app"),
        root_component=Component(key="root:app", name="app", ecosystem="generic", origin=Origin.FIRST_PARTY, confidence=Confidence.HIGH),
        components=[
            Component(key="npm:jquery@3.5.1", name="jquery", version="3.5.1", ecosystem="npm", scope=Scope.RUNTIME, is_direct=True, evidence=[Evidence(file="package-lock.json", method="lockfile")]),
            Component(key="pypi:flask@2.0.0", name="flask", version="2.0.0", ecosystem="pypi", scope=Scope.RUNTIME, is_direct=True, evidence=[Evidence(file="uv.lock", method="lockfile")]),
            Component(key="pypi:pytest@8.4.2", name="pytest", version="8.4.2", ecosystem="pypi", scope=Scope.DEV, is_direct=True, evidence=[Evidence(file="uv.lock", method="lockfile")]),
        ],
        vulnerabilities=VulnerabilitySummary(
            checked=True,
            findings=[
                VulnerabilityFinding(id="CVE-2020-11022", component_key="npm:jquery@3.5.1", component_name="jquery", component_version="3.5.1", severity=Severity.MEDIUM),
                VulnerabilityFinding(id="GHSA-flask-1", component_key="pypi:flask@2.0.0", component_name="flask", component_version="2.0.0", severity=Severity.HIGH, in_kev=True, fixed_versions=["2.3.3"]),
                VulnerabilityFinding(id="GHSA-pytest-1", component_key="pypi:pytest@8.4.2", component_name="pytest", component_version="8.4.2", severity=Severity.MEDIUM, fixed_versions=["9.0.0"]),
            ],
        ),
        security=SecuritySummary(checked=True, files_scanned=2, findings=[]),
    )

    app_sum = evaluate_applicability(web, scan)
    assert app_sum.confirmed_live == 1
    assert app_sum.reachable_runtime == 1
    assert app_sum.dev_or_build_only == 1
    by_vid = {i.vuln_id: i for i in app_sum.items}
    assert by_vid["CVE-2020-11022"].status == "confirmed_live"
    assert by_vid["GHSA-flask-1"].priority_adjustment == "escalate"
    assert by_vid["GHSA-pytest-1"].status == "dev_or_build_only"

    full_matrix = {c.code: c for c in build_owasp_coverage_matrix(web, scan)}
    assert full_matrix["A06"].status == "gaps_found"
    assert full_matrix["A03"].status == "pass"
