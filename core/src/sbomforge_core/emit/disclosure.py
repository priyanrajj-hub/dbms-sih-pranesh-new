"""Defensive bug-bounty / security disclosure report emitter (Markdown, zero exploit payloads)."""

from __future__ import annotations

from sbomforge_core.models import SEVERITY_RANK, ScanResult


def emit_disclosure_markdown(scan: ScanResult) -> str:
    """Emit a structured Markdown security disclosure & remediation report ready for AppSec / bug-bounty triage."""
    lines: list[str] = []
    meta = scan.metadata
    intel = scan.repo_intel
    vulns = sorted(
        scan.vulnerabilities.findings,
        key=lambda v: (0 if v.in_kev else 1, -SEVERITY_RANK.get(v.severity, 0), v.id),
    )
    sec_findings = sorted(
        scan.security.findings,
        key=lambda s: (-SEVERITY_RANK.get(s.severity, 0), s.category, s.file, s.line or 0),
    )
    kev_count = sum(1 for v in vulns if v.in_kev)
    ntia_status = "NOT EVALUATED" if scan.ntia is None else ("PASS" if scan.ntia.passed else "FAIL")

    lines.append(f"# Security & Disclosure Report — {meta.root_name}")
    lines.append("")
    lines.append(f"- **Generated:** {meta.timestamp} by {meta.tool_name} {meta.tool_version}")
    lines.append(f"- **Ecosystems:** {', '.join(meta.ecosystems_detected) or 'none'}")
    if meta.git.commit:
        lines.append(f"- **Commit:** `{meta.git.commit}`")
    lines.append(f"- **Components:** {len(scan.components)} (incomplete: `{str(meta.incomplete).lower()}`)")
    lines.append(f"- **NTIA Minimum Elements:** {ntia_status}")
    lines.append(f"- **Dependency CVEs:** {len(vulns)} ({kev_count} CISA KEV)")
    lines.append(f"- **Code / Deployment / Leak / Bug Findings:** {len(sec_findings)}")
    lines.append("")
    lines.append("> Scope note: Generated from static analysis, lockfiles, configuration inspection, and redacted metadata. Contains no exploit payloads or offensive instructions.")
    lines.append("")

    if intel.deployments or intel.live_urls:
        lines.append("## Discovered Deployments & Live URLs")
        lines.append("")
        if intel.deployments:
            lines.append("| Platform | Config File | Name / Project ID | Notes / Issues |")
            lines.append("|---|---|---|---|")
            for d in intel.deployments:
                ident = d.name or d.project_id or "—"
                notes = "; ".join(d.issues or d.details) or "No config issues detected"
                lines.append(f"| `{d.platform}` | `{d.config_file}` | `{ident}` | {notes} |")
            lines.append("")
        if intel.live_urls:
            lines.append("**Live URLs referenced in repository (inspect passively via Web URL audit):**")
            for u in intel.live_urls:
                lines.append(f"- {u}")
            lines.append("")

    if intel.exposed_artifacts or intel.config_errors:
        lines.append("## Exposed Artifacts & Configuration Errors")
        lines.append("")
        if intel.exposed_artifacts:
            lines.append("| File | Kind | Severity | Size (bytes) | Detail |")
            lines.append("|---|---|---|---|---|")
            for a in intel.exposed_artifacts:
                lines.append(f"| `{a.file}` | `{a.kind}` | `{a.severity.value}` | {a.size_bytes} | {a.detail} |")
            lines.append("")
        for err in intel.config_errors:
            lines.append(f"- **Config error:** {err}")
        lines.append("")

    lines.append("## Prioritized Findings Summary")
    lines.append("")
    if not vulns and not sec_findings:
        lines.append("No dependency CVEs or static security findings matched in this scan.")
        lines.append("")
        return "\n".join(lines)

    lines.append("| ID | Severity | Category | Target / Location | CWE / Intel |")
    lines.append("|---|---|---|---|---|")
    for v in vulns[:40]:
        intel_tag = "KEV" if v.in_kev else (f"EPSS {v.epss_score * 100:.1f}%" if v.epss_score is not None else "—")
        lines.append(f"| `{v.id}` | `{v.severity.value}` | `dependency_cve` | `{v.component_name}@{v.component_version or '?'}` | {intel_tag} |")
    for s in sec_findings[:60]:
        loc = f"{s.file}:{s.line}" if s.line else s.file
        lines.append(f"| `{s.rule_id}` | `{s.severity.value}` | `{s.category}` | `{loc}` | {s.cwe or '—'} |")
    lines.append("")

    lines.append("## Detailed Remediation Items")
    lines.append("")
    idx = 1
    for v in vulns[:25]:
        lines.append(f"### {idx}. {v.id} — {v.component_name}@{v.component_version or '?'}")
        lines.append(f"- **Severity:** `{v.severity.value}`" + (f" (CVSS {v.cvss_score})" if v.cvss_score is not None else "") + (" · **CISA KEV**" if v.in_kev else ""))
        if v.summary:
            lines.append(f"- **Impact:** {v.summary}")
        fix = f"Upgrade `{v.component_name}` to `{', '.join(v.fixed_versions[:3])}`." if v.fixed_versions else "No fixed release listed yet; assess reachability and track upstream advisory."
        lines.append(f"- **Remediation:** {fix}")
        if v.advisory_url:
            lines.append(f"- **Reference:** {v.advisory_url}")
        lines.append("")
        idx += 1

    for s in sec_findings[:40]:
        loc = f"{s.file}:{s.line}" if s.line else s.file
        lines.append(f"### {idx}. {s.title} (`{s.rule_id}`)")
        lines.append(f"- **Severity:** `{s.severity.value}` | **Category:** `{s.category}` | **Confidence:** `{s.confidence.value}`")
        lines.append(f"- **Location:** `{loc}`" + (f" | **CWE:** {s.cwe}" if s.cwe else "") + (f" | **OWASP:** {s.owasp}" if s.owasp else ""))
        lines.append(f"- **Description:** {s.description}")
        if s.data_flow:
            lines.append(f"- **Data flow:** `{s.data_flow}`")
        if s.call_chain:
            lines.append("- **Call chain:** " + " -> ".join(f"`{c}`" for c in s.call_chain))
        if s.snippet:
            clean_snip = s.snippet.replace("`", "'")
            lines.append(f"- **Redacted evidence:** `{clean_snip}`")
        lines.append(f"- **Remediation:** {s.remediation}")
        lines.append("- **Verification:** Apply fix, run automated test suite, re-scan with SBOMForge and confirm rule clears.")
        lines.append("")
        idx += 1

    return "\n".join(lines)
