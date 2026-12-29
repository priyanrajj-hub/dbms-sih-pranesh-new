"""Open-source cybersecurity AI triage connector (Ollama / OpenAI-compatible open-weight LLM) with honest rule fallback."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any

import httpx

from sbomforge_core.models import (
    SEVERITY_RANK,
    AITriageItem,
    AITriageReport,
    ScanResult,
    Severity,
)

_SYSTEM_PROMPT = (
    "You are a defensive software supply-chain and application security engineer. "
    "Analyze ONLY the redacted findings supplied in JSON (never invent CVEs, packages, or exploit payloads). "
    "Prioritize by CISA KEV active exploitation, EPSS probability, severity, exposed secrets, and code risk. "
    "Respond with strict JSON only matching this schema: "
    '{"overview": "2-3 sentence risk summary", "items": [{"finding_id": "...", "title": "...", "priority": 1, "severity": "critical|high|medium|low|unknown", "summary": "...", "remediation": "..."}]}.'
)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _compact_findings_payload(scan: ScanResult, *, max_items: int = 25) -> list[dict[str, Any]]:
    """Build a strictly redacted, compact findings payload (never sends raw secrets or full files)."""
    entries: list[dict[str, Any]] = []
    # Prioritize KEV -> EPSS -> CVSS/severity for dependency CVEs
    sorted_vulns = sorted(
        scan.vulnerabilities.findings,
        key=lambda f: (
            0 if f.in_kev else 1,
            -(f.epss_score or 0.0),
            -SEVERITY_RANK.get(f.severity, 0),
            f.id,
        ),
    )
    for v in sorted_vulns[: max_items // 2 + 5]:
        entries.append({
            "finding_id": f"{v.id}:{v.component_name}",
            "kind": "dependency_cve",
            "id": v.id,
            "package": f"{v.component_name}@{v.component_version or '?'}",
            "severity": v.severity.value,
            "cvss": v.cvss_score,
            "in_kev": v.in_kev,
            "epss": v.epss_score,
            "fixed_versions": v.fixed_versions[:5],
            "summary": v.summary[:220],
        })

    for s in scan.security.findings[: max_items - len(entries)]:
        entries.append({
            "finding_id": s.id,
            "kind": f"code_{s.category}",
            "rule_id": s.rule_id,
            "title": s.title,
            "severity": s.severity.value,
            "cwe": s.cwe,
            "file": f"{s.file}:{s.line or 0}",
            "remediation_hint": s.remediation[:220],
            "snippet_redacted": s.snippet[:120],
        })
    return entries[:max_items]


def _deterministic_triage(scan: ScanResult, *, note: str | None = None) -> AITriageReport:
    """Honest rule-based prioritization & remediation when no open-source LLM backend is reachable."""
    items: list[AITriageItem] = []

    sorted_vulns = sorted(
        scan.vulnerabilities.findings,
        key=lambda f: (
            0 if f.in_kev else 1,
            -(f.epss_score or 0.0),
            -SEVERITY_RANK.get(f.severity, 0),
        ),
    )
    prio = 1
    for v in sorted_vulns[:12]:
        kev_tag = " [CISA KEV — actively exploited]" if v.in_kev else ""
        epss_tag = f" (EPSS {v.epss_score * 100:.1f}%)" if v.epss_score is not None else ""
        fix_txt = (
            f"Upgrade {v.component_name} from {v.component_version or '?'} to {', '.join(v.fixed_versions[:3])} and re-run tests."
            if v.fixed_versions
            else f"No upstream fix version listed yet for {v.component_name}@{v.component_version or '?'}; assess reachability or evaluate an alternative."
        )
        items.append(
            AITriageItem(
                finding_id=f"{v.id}:{v.component_name}",
                title=f"{v.id} in {v.component_name}@{v.component_version or '?'}{kev_tag}",
                priority=prio,
                severity=v.severity,
                summary=(v.summary[:220] or "Known vulnerability reported by OSV.dev.") + epss_tag,
                remediation=fix_txt,
            )
        )
        prio += 1

    for s in scan.security.findings[:12]:
        items.append(
            AITriageItem(
                finding_id=s.id,
                title=f"{s.title} ({s.file}{f':{s.line}' if s.line else ''})",
                priority=prio,
                severity=s.severity,
                summary=f"[{s.category.upper()}{' · ' + s.cwe if s.cwe else ''}] {s.description}",
                remediation=s.remediation,
            )
        )
        prio += 1

    v_cnt = len(scan.vulnerabilities.findings)
    s_cnt = len(scan.security.findings)
    kev_cnt = sum(1 for v in scan.vulnerabilities.findings if v.in_kev)
    crit_high = sum(1 for v in scan.vulnerabilities.findings if v.severity in {Severity.CRITICAL, Severity.HIGH}) + sum(
        1 for s in scan.security.findings if s.severity in {Severity.CRITICAL, Severity.HIGH}
    )
    overview = (
        f"Prioritized {len(items)} finding(s) across {v_cnt} dependency advisory/advisories "
        f"({kev_cnt} in CISA KEV) and {s_cnt} static code/config/secret issue(s) "
        f"({crit_high} critical/high total)."
    )
    if v_cnt == 0 and s_cnt == 0:
        overview = (
            "No dependency advisories or static code/secret/IaC issues were recorded for this scan."
            + (" Note: OSV vulnerability check was not enabled." if not scan.vulnerabilities.checked else "")
        )
    return AITriageReport(
        provider="deterministic-rules",
        model="rule-engine",
        generated_at=_now_iso(),
        overview=overview,
        items=items,
        note=note,
    )


def _extract_json_block(raw: str) -> dict[str, Any]:
    txt = raw.strip()
    m = re.search(r"\{.*\}", txt, re.DOTALL)
    if not m:
        raise ValueError("Model response did not contain a JSON object.")
    return json.loads(m.group(0))


def _coerce_severity(val: Any) -> Severity:
    low = str(val or "").strip().lower()
    for s in Severity:
        if s.value == low:
            return s
    return Severity.MEDIUM


def run_ai_triage(
    scan: ScanResult,
    *,
    provider: str = "",
    base_url: str = "",
    model: str = "",
    api_key: str = "",
    timeout_sec: float = 60.0,
    http_client: httpx.Client | None = None,
) -> AITriageReport:
    """
    Generate prioritized defensive triage using an open-source LLM (Ollama or OpenAI-compatible)
    or honestly fall back to deterministic rules when no AI backend is configured/reachable.
    """
    prov = provider.strip().lower()
    url = base_url.strip().rstrip("/")
    mdl = model.strip()

    if not prov or not url or not mdl:
        return _deterministic_triage(
            scan,
            note=(
                "No open-source LLM endpoint configured on server. "
                "Set SBOMFORGE_AI_PROVIDER=ollama, SBOMFORGE_AI_URL=http://127.0.0.1:11434, "
                "and SBOMFORGE_AI_MODEL=qwen2.5-coder:7b (or openai_compat for HuggingFace/vLLM/OpenRouter) for live AI triage."
            ),
        )

    payload_items = _compact_findings_payload(scan)
    if not payload_items:
        return _deterministic_triage(scan, note=f"Skipped LLM call ({prov}/{mdl}): zero findings to triage.")

    user_prompt = json.dumps(
        {
            "project": scan.metadata.root_name,
            "ecosystems": scan.metadata.ecosystems_detected,
            "findings": payload_items,
        },
        indent=2,
    )

    owns_client = http_client is None
    client = http_client or httpx.Client(timeout=timeout_sec)
    try:
        if prov == "ollama":
            resp = client.post(
                f"{url}/api/chat",
                json={
                    "model": mdl,
                    "stream": False,
                    "format": "json",
                    "messages": [
                        {"role": "system", "content": _SYSTEM_PROMPT},
                        {"role": "user", "content": user_prompt},
                    ],
                },
            )
            resp.raise_for_status()
            content = ((resp.json() or {}).get("message") or {}).get("content") or ""
        elif prov in {"openai_compat", "openai", "vllm", "lmstudio", "openrouter"}:
            headers = {"Content-Type": "application/json"}
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"
            resp = client.post(
                f"{url}/v1/chat/completions",
                headers=headers,
                json={
                    "model": mdl,
                    "temperature": 0.1,
                    "messages": [
                        {"role": "system", "content": _SYSTEM_PROMPT},
                        {"role": "user", "content": user_prompt},
                    ],
                },
            )
            resp.raise_for_status()
            choices = (resp.json() or {}).get("choices") or []
            content = ((choices[0].get("message") or {}).get("content") or "") if choices else ""
        else:
            return _deterministic_triage(scan, note=f"Unsupported AI provider '{prov}'; used deterministic rule engine.")

        parsed = _extract_json_block(content)
        items: list[AITriageItem] = []
        for idx, raw_item in enumerate(parsed.get("items") or [], start=1):
            if not isinstance(raw_item, dict):
                continue
            items.append(
                AITriageItem(
                    finding_id=str(raw_item.get("finding_id") or f"item-{idx}"),
                    title=str(raw_item.get("title") or "Finding")[:200],
                    priority=int(raw_item.get("priority") or idx),
                    severity=_coerce_severity(raw_item.get("severity")),
                    summary=str(raw_item.get("summary") or "")[:500],
                    remediation=str(raw_item.get("remediation") or "")[:600],
                )
            )
        items.sort(key=lambda x: x.priority)
        return AITriageReport(
            provider=prov,
            model=mdl,
            generated_at=_now_iso(),
            overview=str(parsed.get("overview") or "AI triage completed.")[:600],
            items=items,
            note="Redacted findings metadata sent only (no raw secrets or full source files).",
        )
    except Exception as exc:
        return _deterministic_triage(
            scan,
            note=f"Open-source AI backend ({prov}/{mdl}) unavailable ({type(exc).__name__}: {str(exc)[:140]}); fell back to deterministic rules.",
        )
    finally:
        if owns_client:
            client.close()
