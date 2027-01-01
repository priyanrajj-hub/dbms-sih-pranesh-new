"""Defensive weighted multi-model Bug-Bounty AI Triage & Responsible-Disclosure Report Drafter (strictly defensive, zero exploit payloads)."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any

import httpx
from pydantic import BaseModel, Field

from sbomforge_core.ai_hub import _call_chat_raw, _redact_text
from sbomforge_core.ai_triage import _extract_json_block
from sbomforge_core.full_review import FullReviewReport

_THINK_RE = re.compile(r"<think>(.*?)</think>", re.DOTALL | re.IGNORECASE)

_NOISE_PATTERNS = (
    "web-no-cache-control",
    "web-seo-",
    "web-a11y-",
    "web-no-compression",
    "web-no-http-charset",
    "web-slow-ttfb",
    "lighthouse quality gaps",
    "[test fixture]",
)
_INFO_PATTERNS = (
    "web-hdr-",
    "web-no-sri",
    "web-dom-tabnabbing",
    "web-robots-sensitive",
    "web-js-innerhtml",
    "web-sourcemap-hint",
    "web-clickjack",
    "web-csp-missing-dir",
    "web-hsts-short",
    "web-banner-",
)


class BountyModelVote(BaseModel):
    model: str
    weight: float
    verdict: str  # likely_valid | needs_manual_triage | informational_only | out_of_scope_noise
    rationale: str


SEVERITY_LEVELS: tuple[str, ...] = ("most_critical", "critical", "high", "medium", "low", "info")
_SEVERITY_LABELS: dict[str, str] = {
    "most_critical": "Most Critical",
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info / Noise",
}


class BountyTriageItem(BaseModel):
    item_id: str
    title: str
    layer: str
    severity_level: str = "info"  # most_critical | critical | high | medium | low | info
    signal_score: int  # 0..100
    deterministic_class: str  # likely_valid | needs_manual_triage | informational_only | out_of_scope_noise
    final_class: str  # likely_valid | needs_manual_triage | informational_only | out_of_scope_noise
    confidence_pct: float = 0.0
    defensive_impact: str
    remediation: str
    verification: str
    evidence: str = ""
    votes: list[BountyModelVote] = Field(default_factory=list)


class SafeHarborStatus(BaseModel):
    security_txt_present: bool = False
    highlights: list[str] = Field(default_factory=list)
    note: str = ""


class BountyTriageReport(BaseModel):
    target_url: str
    generated_at: str
    models_used: list[dict[str, Any]] = Field(default_factory=list)
    models_succeeded: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    safe_harbor: SafeHarborStatus
    severity_counts: dict[str, int] = Field(
        default_factory=lambda: {lvl: 0 for lvl in SEVERITY_LEVELS}
    )
    likely_valid_count: int = 0
    manual_triage_count: int = 0
    informational_count: int = 0
    noise_filtered_count: int = 0
    items: list[BountyTriageItem] = Field(default_factory=list)
    markdown_draft: str = ""
    note: str = ""


def model_weight(model_name: str) -> float:
    """Assign higher triage weight to domain-specialized defensive open-weight cybersecurity models."""
    low = model_name.lower()
    if "foundation-sec" in low:
        return 1.5
    if any(tok in low for tok in ("zysec", "deephat", "whiterabbit", "sentinel", "-sec", "sec-", "coder", "deepseek-r1")):
        return 1.2
    return 1.0


def _classify_baseline(title: str, priority: str, layer: str, url_ev: str, repo_ev: str) -> tuple[str, int]:
    low = f"{title} {layer} {url_ev} {repo_ev}".lower()
    if layer == "test/fixture" or any(p in low for p in _NOISE_PATTERNS):
        return "out_of_scope_noise", 15
    if priority == "P0":
        return "likely_valid", 95
    if any(p in low for p in _INFO_PATTERNS) and "cors" not in low and "no-https" not in low:
        return "informational_only", 30
    if priority == "P1":
        return "needs_manual_triage", 75
    if priority == "P2":
        return "needs_manual_triage", 55
    return "informational_only", 25


def classify_severity_level(
    *,
    final_class: str,
    priority: str,
    layer: str,
    in_kev: bool = False,
    cve_severity: str = "",
    evidence: str = "",
) -> str:
    """Map triaged defensive finding to explicit 6-tier severity level without inflating hygiene/noise."""
    layer_low = layer.lower()
    ev_low = evidence.lower()
    cve_sev = cve_severity.lower()
    if final_class == "out_of_scope_noise" or layer_low == "test/fixture":
        return "info"
    if final_class == "informational_only":
        return "low"
    if in_kev or (
        final_class == "likely_valid"
        and priority == "P0"
        and ("web-secret-" in ev_low or "data leak" in layer_low)
    ):
        return "most_critical"
    if cve_sev == "critical" or (priority == "P0" and not cve_sev):
        return "critical"
    if cve_sev == "high" or priority == "P1":
        return "high"
    if cve_sev == "medium" or priority == "P2":
        return "medium"
    return "low"


def _build_candidates(review: FullReviewReport) -> list[dict[str, Any]]:
    cands: list[dict[str, Any]] = []
    seen: set[str] = set()
    confirmed_live = [it for it in review.applicability.items if it.status == "confirmed_live"]
    live_pkg_keys = {f"{it.package}@{it.version or ''}".lower() for it in confirmed_live}
    for idx, p in enumerate(review.action_plan[:12], 1):
        t_low = p.title.lower()
        # Avoid double-counting rolled-up live library wrappers when individual CVE items are included below.
        if t_low.startswith("live vulnerable script library:") and any(
            pk in t_low for pk in live_pkg_keys if pk.rstrip("@")
        ):
            continue
        cid = f"AP-{idx}"
        cls, sc = _classify_baseline(p.title, p.priority, p.layer, p.url_evidence or "", p.repo_evidence or "")
        seen.add(t_low)
        cands.append({
            "item_id": cid,
            "title": p.title[:160],
            "layer": p.layer,
            "priority": p.priority,
            "in_kev": "kev" in t_low,
            "cve_severity": "",
            "baseline_class": cls,
            "signal_score": sc,
            "defensive_impact": _redact_text(p.root_cause)[:220],
            "remediation": (p.fix_steps[0] if p.fix_steps else p.logic_chain)[:220],
            "verification": p.verify_check[:180],
            "evidence": _redact_text(" | ".join(x for x in (p.url_evidence, p.repo_evidence) if x))[:200],
        })
    for app_it in confirmed_live[:10]:
        if len(cands) >= 18:
            break
        t = f"Live vulnerable library: {app_it.vuln_id} ({app_it.package}@{app_it.version or '?'})"
        if t.lower() in seen:
            continue
        seen.add(t.lower())
        cands.append({
            "item_id": f"CVE-{app_it.vuln_id}",
            "title": t,
            "layer": "dependency",
            "priority": "P0",
            "in_kev": bool(app_it.in_kev),
            "cve_severity": app_it.severity or "high",
            "baseline_class": "likely_valid",
            "signal_score": (
                95 if app_it.in_kev or app_it.severity == "critical"
                else 82 if app_it.severity == "high"
                else 62 if app_it.severity == "medium"
                else 35
            ),
            "defensive_impact": app_it.reason,
            "remediation": f"Upgrade {app_it.package} to {app_it.fixed_version or 'latest patched release'}.",
            "verification": "Re-run Full Review and confirm library CVE count drops to 0.",
            "evidence": app_it.evidence[:180],
        })
    return cands


def _check_safe_harbor(review: FullReviewReport) -> SafeHarborStatus:
    sec_txt = next((pf for pf in review.web_audit.public_files if pf.path == "/.well-known/security.txt"), None)
    if sec_txt and sec_txt.present:
        return SafeHarborStatus(
            security_txt_present=True,
            highlights=sec_txt.highlights[:5],
            note="RFC 9116 security.txt detected. Confirm written program scope & safe-harbor terms before any manual verification.",
        )
    return SafeHarborStatus(
        security_txt_present=False,
        highlights=[],
        note="No /.well-known/security.txt found. Verify explicit authorization and scope before any disclosure or testing.",
    )


_BOUNTY_SYSTEM = (
    "You are a defensive bug-bounty triage engineer. Classify each candidate strictly for responsible-disclosure report validity. "
    "Common web hygiene (missing Cache-Control, missing SEO tags, missing headers alone, test fixtures) is 'informational_only' or 'out_of_scope_noise', NOT P0/valid! "
    "NEVER generate exploit payloads, PoC attack scripts, or step-by-step hacking instructions. "
    "Allowed verdicts: 'likely_valid', 'needs_manual_triage', 'informational_only', 'out_of_scope_noise'. "
    "Return strict JSON ONLY: "
    '{"items": [{"item_id": "...", "verdict": "likely_valid|needs_manual_triage|informational_only|out_of_scope_noise", "rationale": "1 short defensive sentence"}]}.'
)


def _render_markdown_draft(report: BountyTriageReport) -> str:
    models_str = ", ".join(f"{m['name']} ({m['weight']}x)" for m in report.models_used) or "deterministic-baseline"
    sev_str = " · ".join(
        f"{_SEVERITY_LABELS[lvl]}: {report.severity_counts.get(lvl, 0)}" for lvl in SEVERITY_LEVELS
    )
    lines = [
        f"# Responsible Disclosure & Bug-Bounty Triage Draft — {report.target_url}",
        "",
        f"- **Generated:** {report.generated_at}",
        f"- **Models (weighted):** {models_str}",
        f"- **Safe-Harbor / `security.txt`:** {'Present' if report.safe_harbor.security_txt_present else 'Not found'} — {report.safe_harbor.note}",
        f"- **Severity Levels:** {sev_str}",
        f"- **Summary:** {report.likely_valid_count} likely valid · {report.manual_triage_count} manual triage · {report.informational_count} informational · {report.noise_filtered_count} noise/out-of-scope filtered",
        "",
        "> Scope & safety note: Defensive triage summary generated from passive metadata and source-code inspection. Contains zero exploit payloads or offensive attack commands. Verify program authorization before submitting.",
        "",
        "## Triage Table",
        "",
        "| ID | Level | Signal | Class | Confidence | Title |",
        "|---|---|---|---|---|---|",
    ]
    for it in report.items:
        lvl_lbl = _SEVERITY_LABELS.get(it.severity_level, it.severity_level)
        lines.append(
            f"| `{it.item_id}` | **{lvl_lbl}** | {it.signal_score} | `{it.final_class}` | {it.confidence_pct:.0f}% | {it.title} |"
        )
    lines.append("")

    reportable = [it for it in report.items if it.final_class in {"likely_valid", "needs_manual_triage"}]
    if reportable:
        lines.append("## Reportable Candidates (Verify Scope First)")
        lines.append("")
        for i, it in enumerate(reportable, 1):
            lvl_lbl = _SEVERITY_LABELS.get(it.severity_level, it.severity_level)
            lines.append(f"### {i}. [{lvl_lbl}] {it.title} (`{it.final_class}`)")
            lines.append(f"- **Level:** `{it.severity_level}` | **Layer:** `{it.layer}` | **Signal Score:** {it.signal_score}/100 | **Weighted Confidence:** {it.confidence_pct:.0f}%")
            if it.evidence:
                lines.append(f"- **Evidence (redacted):** `{it.evidence.replace('`', chr(39))}`")
            lines.append(f"- **Defensive Impact:** {it.defensive_impact}")
            lines.append(f"- **Recommended Fix:** {it.remediation}")
            lines.append(f"- **Verification Check:** {it.verification}")
            lines.append("")
    return "\n".join(lines)


def run_weighted_bounty_triage(
    review: FullReviewReport,
    *,
    models: list[str],
    provider: str,
    base_url: str,
    api_key: str = "",
    timeout_sec: float = 90.0,
    http_client: httpx.Client | None = None,
) -> BountyTriageReport:
    """Run weighted multi-model defensive bug-bounty triage over a FullReviewReport with noise filtering."""
    cands = _build_candidates(review)
    safe_harbor = _check_safe_harbor(review)

    # Preserve caller selection order capped to 3, prioritized by domain weight.
    clean_models = sorted(
        [m.strip() for m in models if m and m.strip()][:3],
        key=lambda n: -model_weight(n),
    )
    models_used = [{"name": m, "weight": model_weight(m)} for m in clean_models]
    votes_by_id: dict[str, list[BountyModelVote]] = {c["item_id"]: [] for c in cands}
    succeeded: list[str] = []
    errors: list[str] = []

    if clean_models and cands and provider.strip() and base_url.strip():
        payload = json.dumps(
            {"target": review.url, "candidates": [{k: v for k, v in c.items() if k != "remediation"} for c in cands]},
            indent=2,
        )
        valid_ids = {c["item_id"] for c in cands}
        allowed_v = {"likely_valid", "needs_manual_triage", "informational_only", "out_of_scope_noise"}
        for mdl in clean_models:
            w = model_weight(mdl)
            try:
                raw = _call_chat_raw(
                    provider=provider,
                    base_url=base_url,
                    model=mdl,
                    api_key=api_key,
                    messages=[
                        {"role": "system", "content": _BOUNTY_SYSTEM},
                        {"role": "user", "content": payload},
                    ],
                    json_mode=True,
                    timeout_sec=timeout_sec,
                    http_client=http_client,
                )
                cleaned = _THINK_RE.sub("", raw).strip()
                parsed = _extract_json_block(cleaned)
                seen_mdl: set[str] = set()
                for row in parsed.get("items") or []:
                    if not isinstance(row, dict):
                        continue
                    iid = str(row.get("item_id") or "").strip()
                    if iid not in valid_ids or iid in seen_mdl:
                        continue
                    seen_mdl.add(iid)
                    vrd = str(row.get("verdict") or "").strip().lower()
                    if vrd not in allowed_v:
                        vrd = "needs_manual_triage"
                    votes_by_id[iid].append(
                        BountyModelVote(
                            model=mdl,
                            weight=w,
                            verdict=vrd,
                            rationale=str(row.get("rationale") or "")[:200],
                        )
                    )
                succeeded.append(mdl)
            except Exception as exc:
                errors.append(f"{mdl}: {type(exc).__name__}")

    items: list[BountyTriageItem] = []
    for c in cands:
        iid = c["item_id"]
        vlist = votes_by_id.get(iid) or []
        base_cls = c["baseline_class"]
        if vlist:
            weights: dict[str, float] = {}
            total_w = 0.0
            for vt in vlist:
                weights[vt.verdict] = weights.get(vt.verdict, 0.0) + vt.weight
                total_w += vt.weight
            winner = max(weights, key=lambda k: weights[k])
            conf_pct = round((weights[winner] / total_w) * 100.0, 1) if total_w > 0 else 0.0
            # Guardrail: prevent noisy LLM over-escalation of deterministic noise/fixture items
            if base_cls == "out_of_scope_noise":
                final_cls = "out_of_scope_noise"
            elif base_cls == "informational_only" and winner == "likely_valid":
                final_cls = "informational_only"
            else:
                final_cls = winner
            if final_cls != winner and total_w > 0:
                conf_pct = round((weights.get(final_cls, 0.0) / total_w) * 100.0, 1)
        else:
            final_cls = base_cls
            conf_pct = 100.0

        sev_lvl = classify_severity_level(
            final_class=final_cls,
            priority=str(c.get("priority") or "P3"),
            layer=str(c.get("layer") or ""),
            in_kev=bool(c.get("in_kev")),
            cve_severity=str(c.get("cve_severity") or ""),
            evidence=str(c.get("evidence") or ""),
        )
        items.append(
            BountyTriageItem(
                item_id=iid,
                title=c["title"],
                layer=c["layer"],
                severity_level=sev_lvl,
                signal_score=c["signal_score"],
                deterministic_class=base_cls,
                final_class=final_cls,
                confidence_pct=conf_pct,
                defensive_impact=c["defensive_impact"],
                remediation=c["remediation"],
                verification=c["verification"],
                evidence=c["evidence"],
                votes=vlist,
            )
        )

    sev_order = {lvl: idx for idx, lvl in enumerate(SEVERITY_LEVELS)}
    order = {"likely_valid": 0, "needs_manual_triage": 1, "informational_only": 2, "out_of_scope_noise": 3}
    items.sort(key=lambda x: (sev_order.get(x.severity_level, 9), order.get(x.final_class, 9), -x.signal_score, x.title))
    sev_counts = {lvl: sum(1 for x in items if x.severity_level == lvl) for lvl in SEVERITY_LEVELS}

    rep = BountyTriageReport(
        target_url=review.url,
        generated_at=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        models_used=models_used,
        models_succeeded=succeeded,
        errors=errors,
        safe_harbor=safe_harbor,
        severity_counts=sev_counts,
        likely_valid_count=sum(1 for x in items if x.final_class == "likely_valid"),
        manual_triage_count=sum(1 for x in items if x.final_class == "needs_manual_triage"),
        informational_count=sum(1 for x in items if x.final_class == "informational_only"),
        noise_filtered_count=sum(1 for x in items if x.final_class == "out_of_scope_noise"),
        items=items,
        note="Weights: Cisco Foundation-Sec 1.5x · specialist security/coder models 1.2x · general models 1.0x. Noise/fixture items are capped deterministically.",
    )
    rep.markdown_draft = _render_markdown_draft(rep)
    return rep
