"""OASIS SARIF 2.1.0 emitter for SBOMForge static security and dependency vulnerability findings."""

from __future__ import annotations

import json
from typing import Any

from sbomforge_core.models import ScanResult, Severity

_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.UNKNOWN: "note",
}

_DEFAULT_CVSS: dict[Severity, str] = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "7.5",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.UNKNOWN: "1.0",
}


def emit_sarif(scan: ScanResult, *, indent: int = 2) -> str:
    """Emit combined SAST/secret/IaC and dependency CVE findings as SARIF 2.1.0 JSON."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for sf in scan.security.findings:
        if sf.rule_id not in rules_by_id:
            props: dict[str, Any] = {
                "category": sf.category,
                "security-severity": _DEFAULT_CVSS.get(sf.severity, "5.0"),
                "tags": [t for t in ("security", sf.category, sf.cwe, sf.owasp) if t],
            }
            rules_by_id[sf.rule_id] = {
                "id": sf.rule_id,
                "name": sf.rule_id,
                "shortDescription": {"text": sf.title[:160]},
                "fullDescription": {"text": sf.description},
                "help": {"text": sf.remediation},
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(sf.severity, "warning")},
                "properties": props,
            }
        loc: dict[str, Any] = {
            "artifactLocation": {"uri": sf.file.replace("\\", "/")},
        }
        if sf.line and sf.line > 0:
            region: dict[str, Any] = {"startLine": sf.line}
            if sf.snippet:
                region["snippet"] = {"text": sf.snippet[:200]}
            loc["region"] = region
        results.append(
            {
                "ruleId": sf.rule_id,
                "level": _SARIF_LEVEL.get(sf.severity, "warning"),
                "message": {"text": f"{sf.title}. {sf.remediation}"},
                "locations": [{"physicalLocation": loc}],
                "partialFingerprints": {"primaryLocationLineHash": sf.id},
                "properties": {
                    "category": sf.category,
                    "confidence": sf.confidence.value,
                    "context": sf.context or "production",
                    "verification": sf.verification,
                    "data_flow": sf.data_flow,
                    "call_chain": sf.call_chain,
                    "patch_suggestion": sf.patch_suggestion,
                    "cwe": sf.cwe,
                    "owasp": sf.owasp,
                },
            }
        )

    for vf in scan.vulnerabilities.findings:
        rule_id = vf.id
        if rule_id not in rules_by_id:
            score_str = f"{vf.cvss_score:.1f}" if vf.cvss_score is not None else _DEFAULT_CVSS.get(vf.severity, "5.0")
            tags = ["security", "vulnerability", "supply-chain"]
            if vf.in_kev:
                tags.append("cisa-kev")
            help_text = (
                f"Upgrade {vf.component_name} from {vf.component_version or '?'} to {', '.join(vf.fixed_versions[:3])}."
                if vf.fixed_versions
                else f"No fixed version listed yet for {vf.component_name}@{vf.component_version or '?'}."
            )
            rule_obj: dict[str, Any] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": f"{vf.id} in {vf.component_name}"[:160]},
                "fullDescription": {"text": vf.summary or f"Known vulnerability {vf.id} reported by {vf.source}."},
                "help": {"text": help_text},
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(vf.severity, "warning")},
                "properties": {"security-severity": score_str, "tags": tags},
            }
            if vf.advisory_url:
                rule_obj["helpUri"] = vf.advisory_url
            rules_by_id[rule_id] = rule_obj

        kev_note = " [CISA KEV]" if vf.in_kev else ""
        epss_note = f" [EPSS {vf.epss_score * 100:.1f}%]" if vf.epss_score is not None else ""
        fix_note = f" Fix: {', '.join(vf.fixed_versions[:3])}." if vf.fixed_versions else ""
        results.append(
            {
                "ruleId": rule_id,
                "level": _SARIF_LEVEL.get(vf.severity, "warning"),
                "message": {
                    "text": f"{vf.component_name}@{vf.component_version or '?'} affected by {vf.id}{kev_note}{epss_note}.{fix_note}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": scan.metadata.lockfiles_used[0] if scan.metadata.lockfiles_used else "SBOM"},
                        }
                    }
                ],
                "properties": {
                    "component_purl": vf.component_purl,
                    "in_kev": vf.in_kev,
                    "epss_score": vf.epss_score,
                    "fixed_versions": vf.fixed_versions,
                },
            }
        )

    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": scan.metadata.tool_name,
                        "version": scan.metadata.tool_version,
                        "informationUri": "https://github.com/priyanrajj-hub/dbms-sih-pranesh-new",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=indent)
