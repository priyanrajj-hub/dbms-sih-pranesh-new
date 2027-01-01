"""Defensive CVE applicability/reachability triage ('can this vulnerability affect the website?') and honest OWASP Top 10 (2021) coverage matrix."""

from __future__ import annotations

from pydantic import BaseModel, Field

from sbomforge_core.models import SEVERITY_RANK, ScanResult, Scope, SecurityFinding
from sbomforge_core.web_audit import WebAuditReport


class ApplicabilityItem(BaseModel):
    vuln_id: str
    package: str
    version: str | None = None
    severity: str
    in_kev: bool = False
    status: str  # confirmed_live | reachable_runtime | transitive_runtime | dev_or_build_only | unverified
    surface: str  # client_browser_js | server_runtime | build_or_ci | unknown
    priority_adjustment: str  # escalate | normal | deprioritize
    reason: str
    evidence: str = ""
    fixed_version: str | None = None


class ApplicabilitySummary(BaseModel):
    total_evaluated: int = 0
    confirmed_live: int = 0
    reachable_runtime: int = 0
    transitive_runtime: int = 0
    dev_or_build_only: int = 0
    unverified: int = 0
    items: list[ApplicabilityItem] = Field(default_factory=list)


class OwaspCategoryStatus(BaseModel):
    code: str  # A01..A10
    title: str
    status: str  # pass | gaps_found | repo_required | passive_limit
    findings_count: int = 0
    evidence_sources: list[str] = Field(default_factory=list)
    note: str = ""


_OWASP_DEFS: list[tuple[str, str, tuple[str, ...], bool]] = [
    ("A01", "Broken Access Control", ("A01", "CWE-862", "CWE-639", "CWE-284", "CWE-200", "CWE-352"), True),
    ("A02", "Cryptographic Failures", ("A02", "CWE-319", "CWE-327", "CWE-295", "CWE-326"), False),
    ("A03", "Injection", ("A03", "CWE-79", "CWE-89", "CWE-78", "CWE-95", "CWE-94"), True),
    ("A04", "Insecure Design", ("A04", "CWE-922", "CWE-436"), True),
    ("A05", "Security Misconfiguration", ("A05", "CWE-693", "CWE-16", "CWE-942", "CWE-1021", "CWE-614", "CWE-540", "CWE-489", "CWE-209"), False),
    ("A06", "Vulnerable & Outdated Components", ("A06", "CWE-1104"), False),
    ("A07", "Identification & Auth Failures", ("A07", "CWE-798", "CWE-522", "CWE-287", "CWE-347", "CWE-384"), True),
    ("A08", "Software & Data Integrity Failures", ("A08", "CWE-353", "CWE-502"), False),
    ("A09", "Security Logging & Monitoring Failures", ("A09", "CWE-532", "CWE-778"), True),
    ("A10", "Server-Side Request Forgery (SSRF)", ("A10", "CWE-918"), True),
]


def evaluate_applicability(web: WebAuditReport, scan: ScanResult | None) -> ApplicabilitySummary:
    """Assess whether known dependency CVEs can realistically affect the live website using scope, directness, live JS presence, and KEV signals."""
    items: list[ApplicabilityItem] = []
    seen: set[tuple[str, str]] = set()
    live_libs = {lib.name.lower(): lib for lib in web.detected_libs}

    # 1. Live client-side JS library advisories (directly executed in every visitor's browser)
    for lib in web.detected_libs:
        if lib.advisories:
            for adv in lib.advisories[:8]:
                key = (adv.id, lib.name.lower())
                if key in seen:
                    continue
                seen.add(key)
                label = f"{adv.id} ({adv.cve_id})" if adv.cve_id else adv.id
                reason = (
                    f"{adv.summary} (loaded on live URL)."
                    if adv.summary
                    else "Library and version matched a script actively served on the live URL."
                )
                items.append(
                    ApplicabilityItem(
                        vuln_id=adv.id,
                        package=lib.name,
                        version=lib.version,
                        severity=adv.severity if adv.severity != "unknown" else "medium",
                        in_kev=adv.in_kev,
                        status="confirmed_live",
                        surface="client_browser_js",
                        priority_adjustment="escalate",
                        reason=f"{label}: {reason}" if adv.cve_id else reason,
                        evidence=lib.source_url,
                        fixed_version=adv.fixed_version,
                    )
                )
        else:
            for vid in lib.vuln_ids[:5]:
                key = (vid, lib.name.lower())
                if key in seen:
                    continue
                seen.add(key)
                items.append(
                    ApplicabilityItem(
                        vuln_id=vid,
                        package=lib.name,
                        version=lib.version,
                        severity="medium",
                        in_kev=False,
                        status="confirmed_live",
                        surface="client_browser_js",
                        priority_adjustment="escalate",
                        reason="Library and version matched a script actively served on the live URL (severity pending OSV detail fetch).",
                        evidence=lib.source_url,
                    )
                )

    # 2. Repository dependency CVEs cross-checked against live libs, scope, and directness
    if scan:
        comp_by_key = {c.key: c for c in scan.components}
        sorted_vulns = sorted(
            scan.vulnerabilities.findings,
            key=lambda v: (0 if v.in_kev else 1, -SEVERITY_RANK.get(v.severity, 0), v.id),
        )
        for v in sorted_vulns[:35]:
            key = (v.id, v.component_name.lower())
            if key in seen:
                continue
            seen.add(key)
            comp = comp_by_key.get(v.component_key)
            live_match = live_libs.get(v.component_name.lower())
            fix_v = v.fixed_versions[0] if v.fixed_versions else None

            if live_match is not None and (
                not v.component_version or live_match.version == v.component_version
            ):
                status = "confirmed_live"
                surface = "client_browser_js"
                prio = "escalate"
                reason = "Matches a library loaded directly by the live website URL."
                ev = live_match.source_url
            elif comp and comp.scope in {Scope.DEV, Scope.TEST, Scope.BUILD}:
                status = "dev_or_build_only"
                surface = "build_or_ci"
                prio = "deprioritize"
                reason = f"Declared in `{comp.scope.value}` scope — typically excluded from production runtime traffic."
                ev = comp.evidence[0].file if comp.evidence else comp.ecosystem
            elif comp and comp.scope == Scope.RUNTIME and comp.is_direct is True:
                status = "reachable_runtime"
                surface = "server_runtime"
                prio = "escalate" if v.in_kev else "normal"
                reason = "Direct runtime dependency in repository — inspect whether vulnerable API is invoked on request paths."
                ev = comp.evidence[0].file if comp.evidence else comp.ecosystem
            elif comp and comp.scope == Scope.RUNTIME:
                status = "transitive_runtime"
                surface = "server_runtime"
                prio = "escalate" if v.in_kev else "normal"
                reason = "Transitive runtime dependency — impact depends on whether the parent library invokes the affected function."
                ev = comp.evidence[0].file if comp.evidence else comp.ecosystem
            else:
                status = "unverified"
                surface = "unknown"
                prio = "escalate" if v.in_kev else "normal"
                reason = "Dependency scope or runtime reachability could not be proven from lockfile alone."
                ev = (comp.evidence[0].file if (comp and comp.evidence) else v.component_purl or v.component_name)

            items.append(
                ApplicabilityItem(
                    vuln_id=v.id,
                    package=v.component_name,
                    version=v.component_version,
                    severity=v.severity.value,
                    in_kev=v.in_kev,
                    status=status,
                    surface=surface,
                    priority_adjustment=prio,
                    reason=reason,
                    evidence=ev,
                    fixed_version=fix_v,
                )
            )

    order = {
        "confirmed_live": 0,
        "reachable_runtime": 1,
        "transitive_runtime": 2,
        "unverified": 3,
        "dev_or_build_only": 4,
    }
    items.sort(key=lambda x: (order.get(x.status, 9), 0 if x.in_kev else 1, x.vuln_id))

    return ApplicabilitySummary(
        total_evaluated=len(items),
        confirmed_live=sum(1 for i in items if i.status == "confirmed_live"),
        reachable_runtime=sum(1 for i in items if i.status == "reachable_runtime"),
        transitive_runtime=sum(1 for i in items if i.status == "transitive_runtime"),
        dev_or_build_only=sum(1 for i in items if i.status == "dev_or_build_only"),
        unverified=sum(1 for i in items if i.status == "unverified"),
        items=items,
    )


def _matches_owasp(sf: SecurityFinding, tokens: tuple[str, ...]) -> bool:
    ow = (sf.owasp or "").upper()
    cwe = (sf.cwe or "").upper()
    return any(tok in ow or tok == cwe for tok in tokens)


def build_owasp_coverage_matrix(web: WebAuditReport, scan: ScanResult | None) -> list[OwaspCategoryStatus]:
    """Build an honest OWASP Top 10 (2021) passive + source-repo coverage matrix."""
    repo_findings = scan.security.findings if scan else []
    repo_has_vulns = bool(scan and scan.vulnerabilities.findings)
    matrix: list[OwaspCategoryStatus] = []

    for code, title, tokens, needs_repo_for_full in _OWASP_DEFS:
        web_hits = [f for f in web.findings if _matches_owasp(f, tokens)]
        repo_hits = [f for f in repo_findings if _matches_owasp(f, tokens)]
        sources: list[str] = ["passive_web"]
        if scan:
            sources.append("source_repo")
        total = len(web_hits) + len(repo_hits)
        if code == "A06" and repo_has_vulns and scan:
            total += len(scan.vulnerabilities.findings)

        if total > 0:
            status = "gaps_found"
            note = f"{len(web_hits)} live URL finding(s)" + (f", {len(repo_hits)} repo finding(s)" if scan else "")
            if code == "A06" and repo_has_vulns and scan:
                note += f", {len(scan.vulnerabilities.findings)} dependency CVE(s)"
        elif code == "A09":
            status = "passive_limit"
            note = "Runtime server logging/alerting cannot be verified externally (or from static code alone)."
        elif needs_repo_for_full and not scan:
            status = "repo_required"
            note = "Cannot inspect server-side code logic from a public URL alone — link the source repo."
        else:
            status = "pass"
            note = "No matching issues found in inspected surface."

        matrix.append(
            OwaspCategoryStatus(
                code=code,
                title=title,
                status=status,
                findings_count=total,
                evidence_sources=sources,
                note=note,
            )
        )
    return matrix
