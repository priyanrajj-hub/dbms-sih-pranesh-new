"""Open-source cybersecurity AI triage connector (Ollama / OpenAI-compatible open-weight LLM) with deterministic grounding."""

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
    SecurityFinding,
    Severity,
)
from sbomforge_core.security_scan import _classify_context

_SYSTEM_PROMPT = (
    "You are a defensive software supply-chain and application security engineer. "
    "Analyze ONLY the redacted findings supplied in JSON. Never invent CVEs, packages, finding_ids, or exploit payloads. "
    "Copy every finding_id verbatim from input. "
    "Ground every risk claim strictly in the provided fields: "
    "(1) Do NOT say a CVE is actively exploited unless in_kev is true. "
    "(2) If file_context is 'migration' or 'test', describe it as requiring manual reachability review, NOT confirmed exploitable. "
    "Prioritize by in_kev, epss_pct, severity, exposed secrets, and production code risk. "
    "Respond with strict JSON only matching this schema: "
    '{"overview": "2-3 sentence risk summary", "items": [{"finding_id": "...", "title": "...", "priority": 1, "severity": "critical|high|medium|low|unknown", "summary": "...", "remediation": "..."}]}.'
)

_OVERCLAIM_RE = re.compile(r"\bactive(?:ly)?\s+exploit(?:ed|ation)?\b|\bin\s+the\s+wild\b", re.IGNORECASE)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def list_ollama_models(
    base_url: str,
    *,
    timeout_sec: float = 4.0,
    http_client: httpx.Client | None = None,
) -> list[str]:
    """Return installed model names from an Ollama server (/api/tags), or [] if unreachable."""
    url = base_url.strip().rstrip("/")
    if not url:
        return []
    owns = http_client is None
    client = http_client or httpx.Client(timeout=timeout_sec)
    try:
        resp = client.get(f"{url}/api/tags")
        resp.raise_for_status()
        models = (resp.json() or {}).get("models") or []
        return [str(m.get("name")) for m in models if isinstance(m, dict) and m.get("name")]
    except Exception:
        return []
    finally:
        if owns:
            client.close()


def _compact_findings_payload(scan: ScanResult, *, max_items: int = 25) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Build strictly redacted, compact findings payload + ground-truth lookup map."""
    entries: list[dict[str, Any]] = []
    truth: dict[str, dict[str, Any]] = {}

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
        fid = f"{v.id}:{v.component_name}"
        rec = {
            "finding_id": fid,
            "kind": "dependency_cve",
            "id": v.id,
            "package": f"{v.component_name}@{v.component_version or '?'}",
            "severity": v.severity.value,
            "cvss": v.cvss_score,
            "in_kev": v.in_kev,
            "epss_pct": f"{v.epss_score * 100:.2f}%" if v.epss_score is not None else "unknown",
            "fixed_versions": v.fixed_versions[:5],
            "summary": v.summary[:220],
            "file_context": "dependency",
        }
        entries.append(rec)
        truth[fid] = rec

    for s in scan.security.findings[: max_items - len(entries)]:
        rec = {
            "finding_id": s.id,
            "kind": f"code_{s.category}",
            "rule_id": s.rule_id,
            "title": s.title,
            "severity": s.severity.value,
            "cwe": s.cwe,
            "file": f"{s.file}:{s.line or 0}",
            "file_context": s.context or _classify_context(s.file),
            "remediation_hint": s.remediation[:220],
            "snippet_redacted": s.snippet[:120],
        }
        entries.append(rec)
        truth[s.id] = rec
    return entries[:max_items], truth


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
        eff_ctx = s.context or _classify_context(s.file)
        ctx_tag = f" [{eff_ctx}]" if eff_ctx in {"migration", "test"} else ""
        items.append(
            AITriageItem(
                finding_id=s.id,
                title=f"{s.title} ({s.file}{f':{s.line}' if s.line else ''}){ctx_tag}",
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


def _ground_llm_items(
    raw_items: list[Any],
    truth: dict[str, dict[str, Any]],
) -> tuple[list[AITriageItem], int, int]:
    """Validate LLM outputs against real ground-truth findings; drop fabricated IDs and tag overclaims."""
    grounded: list[AITriageItem] = []
    dropped = 0
    corrected = 0
    seen_ids: set[str] = set()

    for idx, raw_item in enumerate(raw_items, start=1):
        if not isinstance(raw_item, dict):
            continue
        fid = str(raw_item.get("finding_id") or "").strip()
        gt = truth.get(fid)
        if gt is None or fid in seen_ids:
            dropped += 1
            continue
        seen_ids.add(fid)

        summary = str(raw_item.get("summary") or "")[:440]
        notes: list[str] = []
        if gt.get("kind") == "dependency_cve" and not gt.get("in_kev") and _OVERCLAIM_RE.search(summary):
            notes.append(f"[Ground truth: in_kev=false, EPSS={gt.get('epss_pct', 'unknown')}]")
            corrected += 1
        ctx = gt.get("file_context")
        if ctx in {"migration", "test"} and f"context: {ctx}" not in summary.lower():
            notes.append(f"[Context: {ctx} — verify untrusted input reachability]")
            corrected += 1
        if notes:
            summary = f"{summary} {' '.join(notes)}"[:560]

        grounded.append(
            AITriageItem(
                finding_id=fid,
                title=str(raw_item.get("title") or gt.get("title") or fid)[:200],
                priority=int(raw_item.get("priority") or idx),
                severity=_coerce_severity(gt.get("severity")),
                summary=summary,
                remediation=str(raw_item.get("remediation") or gt.get("remediation_hint") or "")[:600],
            )
        )
    grounded.sort(key=lambda x: x.priority)
    for new_p, item in enumerate(grounded, start=1):
        item.priority = new_p
    return grounded, dropped, corrected


def _call_llm_json(
    *,
    provider: str,
    url: str,
    model: str,
    api_key: str,
    user_prompt: str,
    timeout_sec: float,
    http_client: httpx.Client | None,
) -> dict[str, Any]:
    owns_client = http_client is None
    client = http_client or httpx.Client(timeout=timeout_sec)
    try:
        if provider == "ollama":
            resp = client.post(
                f"{url}/api/chat",
                json={
                    "model": model,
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
        elif provider in {"openai_compat", "openai", "vllm", "lmstudio", "openrouter"}:
            headers = {"Content-Type": "application/json"}
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"
            resp = client.post(
                f"{url}/v1/chat/completions",
                headers=headers,
                json={
                    "model": model,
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
            raise ValueError(f"Unsupported AI provider '{provider}'")
        return _extract_json_block(content)
    finally:
        if owns_client:
            client.close()


def run_ai_triage(
    scan: ScanResult,
    *,
    provider: str = "",
    base_url: str = "",
    model: str = "",
    api_key: str = "",
    timeout_sec: float = 90.0,
    http_client: httpx.Client | None = None,
) -> AITriageReport:
    """
    Generate grounded defensive triage using an open-source LLM (Ollama or OpenAI-compatible)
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

    payload_items, truth = _compact_findings_payload(scan)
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

    try:
        parsed = _call_llm_json(
            provider=prov,
            url=url,
            model=mdl,
            api_key=api_key,
            user_prompt=user_prompt,
            timeout_sec=timeout_sec,
            http_client=http_client,
        )
        items, dropped, corrected = _ground_llm_items(parsed.get("items") or [], truth)
        if not items:
            return _deterministic_triage(
                scan,
                note=f"Open-source AI ({prov}/{mdl}) returned zero matching finding IDs ({dropped} ungrounded dropped); fell back to deterministic rules.",
            )
        grounding_bits = ["Redacted findings metadata sent only (no raw secrets or full source files)."]
        if dropped:
            grounding_bits.append(f"Dropped {dropped} ungrounded/duplicate LLM item(s).")
        if corrected:
            grounding_bits.append(f"Annotated {corrected} item(s) with authoritative KEV/EPSS or file context.")
        return AITriageReport(
            provider=prov,
            model=mdl,
            generated_at=_now_iso(),
            overview=str(parsed.get("overview") or "AI triage completed.")[:600],
            items=items,
            note=" ".join(grounding_bits),
        )
    except Exception as exc:
        return _deterministic_triage(
            scan,
            note=f"Open-source AI backend ({prov}/{mdl}) unavailable ({type(exc).__name__}: {str(exc)[:140]}); fell back to deterministic rules.",
        )


def triage_web_findings(
    target_url: str,
    findings: list[SecurityFinding],
    *,
    extra_context: dict[str, Any] | None = None,
    provider: str = "",
    base_url: str = "",
    model: str = "",
    api_key: str = "",
    timeout_sec: float = 60.0,
    http_client: httpx.Client | None = None,
) -> AITriageReport:
    """Triage passive web-audit findings using configured open-source LLM or deterministic rules."""
    sorted_f = sorted(findings, key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.rule_id))
    det_items = [
        AITriageItem(
            finding_id=f.id,
            title=f.title,
            priority=idx,
            severity=f.severity,
            summary=f"[{f.cwe or 'WEB'}] {f.description}",
            remediation=f.remediation,
        )
        for idx, f in enumerate(sorted_f[:20], start=1)
    ]
    prov = provider.strip().lower()
    url = base_url.strip().rstrip("/")
    mdl = model.strip()
    if not findings or not prov or not url or not mdl:
        return AITriageReport(
            provider="deterministic-rules",
            model="rule-engine",
            generated_at=_now_iso(),
            overview=(
                f"Prioritized {len(det_items)} web-audit finding(s) for {target_url}."
                if findings
                else f"No passive web-audit findings raised for {target_url}."
            ),
            items=det_items,
            note="Deterministic rule ranking (no LLM called)." if findings else None,
        )

    entries: list[dict[str, Any]] = []
    truth: dict[str, dict[str, Any]] = {}
    for f in sorted_f[:20]:
        rec = {
            "finding_id": f.id,
            "kind": "web_audit",
            "rule_id": f.rule_id,
            "title": f.title,
            "severity": f.severity.value,
            "cwe": f.cwe,
            "file_context": "web",
            "remediation_hint": f.remediation[:220],
            "snippet_redacted": f.snippet[:120],
        }
        entries.append(rec)
        truth[f.id] = rec
    prompt_obj: dict[str, Any] = {"target_url": target_url, "findings": entries}
    if extra_context:
        prompt_obj["site_context"] = extra_context
    user_prompt = json.dumps(prompt_obj, indent=2)
    try:
        parsed = _call_llm_json(
            provider=prov,
            url=url,
            model=mdl,
            api_key=api_key,
            user_prompt=user_prompt,
            timeout_sec=timeout_sec,
            http_client=http_client,
        )
        items, dropped, corrected = _ground_llm_items(parsed.get("items") or [], truth)
        if not items:
            return AITriageReport(
                provider="deterministic-rules",
                model="rule-engine",
                generated_at=_now_iso(),
                overview=f"Prioritized {len(det_items)} web-audit finding(s) for {target_url}.",
                items=det_items,
                note=f"LLM returned zero matching finding IDs ({dropped} dropped); fell back to deterministic rules.",
            )
        note = "Redacted web-audit findings metadata sent only."
        if dropped or corrected:
            note += f" Grounded: dropped={dropped}, annotated={corrected}."
        return AITriageReport(
            provider=prov,
            model=mdl,
            generated_at=_now_iso(),
            overview=str(parsed.get("overview") or "Web audit AI triage completed.")[:600],
            items=items,
            note=note,
        )
    except Exception as exc:
        return AITriageReport(
            provider="deterministic-rules",
            model="rule-engine",
            generated_at=_now_iso(),
            overview=f"Prioritized {len(det_items)} web-audit finding(s) for {target_url}.",
            items=det_items,
            note=f"LLM unavailable ({type(exc).__name__}); used deterministic rules.",
        )
