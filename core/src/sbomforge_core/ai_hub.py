"""Open-source cybersecurity AI hub: live Ollama metadata catalog, multi-model consensus council, grounded defensive copilot chat, and targeted patch drafter."""

from __future__ import annotations

import json
import re
import shutil
from datetime import UTC, datetime
from typing import Any

import httpx
from pydantic import BaseModel, Field

from sbomforge_core.ai_triage import _compact_findings_payload, _extract_json_block
from sbomforge_core.models import ScanResult, SecurityFinding, Severity
from sbomforge_core.security_scan import _SECRET_PATTERNS
from sbomforge_core.web_audit import detect_browser_runtime

_RECOMMENDED_MODELS: list[dict[str, Any]] = [
    {
        "name": "Cisco Foundation-Sec-8B-Reasoning",
        "family": "Llama-3.1-8B (Cisco SFT + RLVR)",
        "best_for": "Multi-step cybersecurity reasoning, root-cause logic chains, threat modeling (<think> traces)",
        "license": "Open weights (Cisco Foundation AI)",
        "pull_cmd": None,
        "source_url": "https://huggingface.co/fdtn-ai/Foundation-Sec-8B-Reasoning",
    },
    {
        "name": "Cisco Foundation-Sec-8B",
        "family": "Llama-3.1-8B (Cisco security pre-trained)",
        "best_for": "CVE-to-CWE triage, CTI reports, vulnerability disclosures, incident response",
        "license": "Open weights (Cisco Foundation AI)",
        "pull_cmd": None,
        "source_url": "https://huggingface.co/fdtn-ai/Foundation-Sec-8B",
    },
    {
        "name": "Qwen2.5-Coder (7B / 14B)",
        "family": "Qwen2.5",
        "best_for": "Multi-language code auditing, taint reasoning, defensive patch drafting",
        "license": "Apache-2.0",
        "pull_cmd": "ollama pull qwen2.5-coder:14b",
        "source_url": "https://ollama.com/library/qwen2.5-coder",
    },
    {
        "name": "DeepSeek-R1 (8B)",
        "family": "DeepSeek / Llama-Qwen distill",
        "best_for": "Chain-of-thought root-cause analysis and architecture threat modeling",
        "license": "MIT",
        "pull_cmd": "ollama pull deepseek-r1:8b",
        "source_url": "https://ollama.com/library/deepseek-r1",
    },
    {
        "name": "ZySec-7B (SecurityLLM)",
        "family": "Domain-adapted 7B (DPO)",
        "best_for": "On-prem SOC triage & compliance (ISO 27001, PCI DSS, CIS) across 30+ domains",
        "license": "Apache-2.0",
        "pull_cmd": "ollama pull hf.co/ZySec-AI/ZySec-7B-GGUF:Q8_0",
        "source_url": "https://huggingface.co/ZySec-AI/ZySec-7B-GGUF",
    },
    {
        "name": "DeepHat-V1-7B (formerly WhiteRabbitNeo)",
        "family": "Qwen2.5-Coder-7B security fine-tune (131k ctx)",
        "best_for": "DevSecOps code review, blue/red-team defensive hardening, long-context repos",
        "license": "Community open weights",
        "pull_cmd": None,
        "source_url": "https://huggingface.co/DeepHat/DeepHat-V1-7B",
    },
    {
        "name": "Llama 3.2 (3B)",
        "family": "Llama-3.2",
        "best_for": "Fast secondary consensus reviewer & lightweight summarization",
        "license": "Llama 3.2 Community",
        "pull_cmd": "ollama pull llama3.2:3b",
        "source_url": "https://ollama.com/library/llama3.2",
    },
]

_PROVIDER_PRESETS: list[dict[str, str]] = [
    {
        "id": "ollama",
        "name": "Ollama (Local / Private)",
        "default_url": "http://host.docker.internal:11434",
        "example_model": "qwen2.5-coder:7b",
        "auth": "None (offline-capable)",
    },
    {
        "id": "lmstudio",
        "name": "LM Studio (Local OpenAI-compat)",
        "default_url": "http://host.docker.internal:1234",
        "example_model": "qwen2.5-coder-7b-instruct",
        "auth": "None (local)",
    },
    {
        "id": "vllm",
        "name": "vLLM (Self-hosted GPU server)",
        "default_url": "http://vllm:8000",
        "example_model": "fdtn-ai/Foundation-Sec-8B",
        "auth": "Optional bearer token",
    },
    {
        "id": "openrouter",
        "name": "OpenRouter (Open-weight HTTPS)",
        "default_url": "https://openrouter.ai/api",
        "example_model": "deepseek/deepseek-r1:free",
        "auth": "SBOMFORGE_AI_API_KEY in .env",
    },
    {
        "id": "openai_compat",
        "name": "HuggingFace Router / Groq",
        "default_url": "https://router.huggingface.co",
        "example_model": "Qwen/Qwen2.5-Coder-32B-Instruct",
        "auth": "SBOMFORGE_AI_API_KEY in .env",
    },
]


class InstalledModelInfo(BaseModel):
    name: str
    family: str | None = None
    parameter_size: str | None = None
    quantization: str | None = None
    size_gb: float | None = None
    context_length: int | None = None
    capabilities: list[str] = Field(default_factory=list)
    is_security_specialist: bool = False


class ToolStatusItem(BaseModel):
    name: str
    kind: str  # builtin | browser | external | threat_intel
    available: bool
    detail: str


class AiCatalogResponse(BaseModel):
    provider: str | None = None
    base_url_configured: bool = False
    default_model: str | None = None
    reachable: bool = False
    cisco_models_detected: bool = False
    installed_models: list[InstalledModelInfo] = Field(default_factory=list)
    recommended_models: list[dict[str, Any]] = Field(default_factory=list)
    provider_presets: list[dict[str, str]] = Field(default_factory=list)
    tools: list[ToolStatusItem] = Field(default_factory=list)


class ConsensusVote(BaseModel):
    model: str
    verdict: str  # confirmed | needs_review | likely_safe
    rationale: str


class ConsensusItem(BaseModel):
    finding_id: str
    title: str
    severity: Severity
    in_kev: bool = False
    epss_pct: str | None = None
    file_context: str = "production"
    consensus_verdict: str  # unanimous_risk | majority_risk | split_review | likely_benign
    agreement_pct: float
    votes: list[ConsensusVote] = Field(default_factory=list)


class ConsensusReport(BaseModel):
    models_queried: list[str] = Field(default_factory=list)
    models_succeeded: list[str] = Field(default_factory=list)
    generated_at: str
    items: list[ConsensusItem] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    note: str = ""


class ChatMessage(BaseModel):
    role: str  # user | assistant
    content: str


class ChatReply(BaseModel):
    provider: str
    model: str
    reply: str
    generated_at: str
    note: str | None = None


class PatchDraft(BaseModel):
    finding_id: str
    provider: str
    model: str
    root_cause: str
    patch_code: str
    verification_steps: list[str] = Field(default_factory=list)
    generated_at: str
    note: str | None = None


def _now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _redact_text(txt: str) -> str:
    out = txt
    for _rid, _title, _sev, pat in _SECRET_PATTERNS:
        out = pat.sub(lambda m: f"REDACTED_LEN_{len(m.group(1))}", out)
    return out


def fetch_ai_catalog(
    *,
    provider: str = "",
    base_url: str = "",
    default_model: str = "",
    timeout_sec: float = 4.0,
    http_client: httpx.Client | None = None,
) -> AiCatalogResponse:
    """Return live installed model metadata, recommended open-source security models, provider presets, and tool status."""
    prov = provider.strip().lower()
    url = base_url.strip().rstrip("/")
    installed: list[InstalledModelInfo] = []
    reachable = False

    if prov == "ollama" and url:
        owns = http_client is None
        client = http_client or httpx.Client(timeout=timeout_sec)
        try:
            r = client.get(f"{url}/api/tags")
            r.raise_for_status()
            reachable = True
            for m in (r.json() or {}).get("models") or []:
                if not isinstance(m, dict) or not m.get("name"):
                    continue
                det = m.get("details") or {}
                sz = m.get("size")
                mname = str(m["name"])
                mlow = mname.lower()
                is_spec = any(
                    tok in mlow
                    for tok in ("foundation-sec", "zysec", "deephat", "whiterabbit", "deepseek-r1", "coder", "sec-", "-sec", "sentinel")
                )
                installed.append(
                    InstalledModelInfo(
                        name=mname,
                        family=det.get("family"),
                        parameter_size=det.get("parameter_size"),
                        quantization=det.get("quantization_level"),
                        size_gb=round(float(sz) / (1024**3), 2) if isinstance(sz, (int, float)) else None,
                        context_length=int(det["context_length"]) if isinstance(det.get("context_length"), int) else None,
                        capabilities=[str(c) for c in (m.get("capabilities") or [])],
                        is_security_specialist=is_spec,
                    )
                )
        except Exception:
            reachable = False
        finally:
            if owns:
                client.close()
    elif prov and url and default_model:
        reachable = True
        installed.append(InstalledModelInfo(name=default_model, family=prov))

    browser_ok, browser_eng, _ = detect_browser_runtime()
    tools = [
        ToolStatusItem(name="AST Inter-Procedural Taint Engine", kind="builtin", available=True, detail="Python ast + repo-wide helper summaries"),
        ToolStatusItem(name="Tree-sitter JS/TS SAST & Taint", kind="builtin", available=True, detail="Comment-free AST security parsing"),
        ToolStatusItem(name="Multi-Language SAST + IaC + CI", kind="builtin", available=True, detail="12+ languages, K8s, Terraform, Nginx, GitHub Actions, MCP"),
        ToolStatusItem(name="Deep Web Analyzer (TLS/CSP/JS/OSV)", kind="builtin", available=True, detail="X.509 cert, CSP parser, JS bundle sinks, frontend CVEs"),
        ToolStatusItem(name="OSV.dev + CISA KEV + FIRST EPSS", kind="threat_intel", available=True, detail="Batch third-party CVE & exploitability enrichment"),
        ToolStatusItem(name="Playwright Chrome DevTools (Network + Vitals)", kind="browser", available=browser_ok, detail=f"Active ({browser_eng})" if browser_ok else "Available on host CLI (--browser); omitted from lean Docker image"),
        ToolStatusItem(name="Google Lighthouse CLI", kind="external", available=shutil.which("lighthouse") is not None, detail="Official CLI active" if shutil.which("lighthouse") is not None else "Optional — DevTools heuristic scoring active automatically"),
        ToolStatusItem(name="Bandit (Python SAST)", kind="external", available=shutil.which("bandit") is not None, detail="Auto-bridged when installed locally"),
        ToolStatusItem(name="Gitleaks (--redact)", kind="external", available=shutil.which("gitleaks") is not None, detail="Auto-bridged when installed locally"),
        ToolStatusItem(name="Semgrep OSS", kind="external", available=shutil.which("semgrep") is not None, detail="Not installed (optional external CLI)"),
    ]

    cisco_detected = any("foundation-sec" in m.name.lower() for m in installed)
    return AiCatalogResponse(
        provider=prov or None,
        base_url_configured=bool(url),
        default_model=default_model or None,
        reachable=reachable,
        cisco_models_detected=cisco_detected,
        installed_models=installed,
        recommended_models=_RECOMMENDED_MODELS,
        provider_presets=_PROVIDER_PRESETS,
        tools=tools,
    )


def _call_chat_raw(
    *,
    provider: str,
    base_url: str,
    model: str,
    api_key: str,
    messages: list[dict[str, str]],
    json_mode: bool = False,
    timeout_sec: float = 90.0,
    http_client: httpx.Client | None = None,
) -> str:
    prov = provider.strip().lower()
    url = base_url.strip().rstrip("/")
    owns = http_client is None
    client = http_client or httpx.Client(timeout=timeout_sec)
    try:
        if prov == "ollama":
            body: dict[str, Any] = {"model": model, "stream": False, "messages": messages}
            if json_mode:
                body["format"] = "json"
            r = client.post(f"{url}/api/chat", json=body)
            r.raise_for_status()
            return str(((r.json() or {}).get("message") or {}).get("content") or "")
        if prov in {"openai_compat", "openai", "vllm", "lmstudio", "openrouter"}:
            headers = {"Content-Type": "application/json"}
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"
            r = client.post(
                f"{url}/v1/chat/completions",
                headers=headers,
                json={"model": model, "temperature": 0.15, "messages": messages},
            )
            r.raise_for_status()
            choices = (r.json() or {}).get("choices") or []
            return str(((choices[0].get("message") or {}).get("content") or "") if choices else "")
        raise ValueError(f"Unsupported AI provider '{prov}'")
    finally:
        if owns:
            client.close()


_COUNCIL_SYSTEM = (
    "You are an independent defensive cybersecurity reviewer on a multi-model verification council. "
    "Evaluate each redacted finding strictly from the supplied metadata (do NOT invent CVEs or exploit payloads). "
    "Assign verdict strictly from: 'confirmed' (likely real risk), 'needs_review' (uncertain/reachability unverified), "
    "or 'likely_safe' (migration/test/parameterized/low practical risk). "
    "Return strict JSON ONLY: "
    '{"votes": [{"finding_id": "...", "verdict": "confirmed|needs_review|likely_safe", "rationale": "1 short sentence"}]}.'
)


def run_ai_consensus_council(
    scan: ScanResult,
    *,
    models: list[str],
    provider: str,
    base_url: str,
    api_key: str = "",
    max_findings: int = 12,
    timeout_sec: float = 90.0,
    http_client: httpx.Client | None = None,
) -> ConsensusReport:
    """Query 2-3 open-source models independently and compute grounded agreement & consensus verdicts."""
    clean_models = [m.strip() for m in models if m and m.strip()][:3]
    if not clean_models:
        return ConsensusReport(generated_at=_now_iso(), note="No models selected for consensus council.")

    payload, truth = _compact_findings_payload(scan, max_items=max_findings)
    if not payload:
        return ConsensusReport(models_queried=clean_models, generated_at=_now_iso(), note="Zero findings to review.")

    user_json = json.dumps({"project": scan.metadata.root_name, "findings": payload}, indent=2)
    votes_by_fid: dict[str, list[ConsensusVote]] = {fid: [] for fid in truth}
    succeeded: list[str] = []
    errors: list[str] = []

    for mdl in clean_models:
        try:
            raw = _call_chat_raw(
                provider=provider,
                base_url=base_url,
                model=mdl,
                api_key=api_key,
                messages=[
                    {"role": "system", "content": _COUNCIL_SYSTEM},
                    {"role": "user", "content": user_json},
                ],
                json_mode=True,
                timeout_sec=timeout_sec,
                http_client=http_client,
            )
            parsed = _extract_json_block(raw)
            seen_for_mdl: set[str] = set()
            for v in parsed.get("votes") or []:
                if not isinstance(v, dict):
                    continue
                fid = str(v.get("finding_id") or "").strip()
                if fid not in truth or fid in seen_for_mdl:
                    continue
                seen_for_mdl.add(fid)
                vrd = str(v.get("verdict") or "needs_review").strip().lower()
                if vrd not in {"confirmed", "needs_review", "likely_safe"}:
                    vrd = "needs_review"
                votes_by_fid[fid].append(
                    ConsensusVote(model=mdl, verdict=vrd, rationale=str(v.get("rationale") or "")[:220])
                )
            succeeded.append(mdl)
        except Exception as exc:
            errors.append(f"{mdl}: {type(exc).__name__}")

    items: list[ConsensusItem] = []
    for fid, gt in truth.items():
        vlist = votes_by_fid.get(fid) or []
        if not vlist:
            continue
        counts = {"confirmed": 0, "needs_review": 0, "likely_safe": 0}
        for vt in vlist:
            counts[vt.verdict] += 1
        top_count = max(counts.values())
        total = len(vlist)
        pct = round((top_count / total) * 100.0, 1)
        if counts["confirmed"] == total:
            c_verdict = "unanimous_risk"
        elif counts["confirmed"] > total / 2:
            c_verdict = "majority_risk"
        elif counts["likely_safe"] > total / 2:
            c_verdict = "likely_benign"
        else:
            c_verdict = "split_review"

        sev_str = str(gt.get("severity") or "medium").lower()
        sev = next((s for s in Severity if s.value == sev_str), Severity.MEDIUM)
        default_title = (
            f"{gt['id']} in {gt['package']}"
            if gt.get("id") and gt.get("package")
            else str(gt.get("title") or gt.get("id") or fid)
        )
        items.append(
            ConsensusItem(
                finding_id=fid,
                title=default_title[:180],
                severity=sev,
                in_kev=bool(gt.get("in_kev")),
                epss_pct=str(gt["epss_pct"]) if gt.get("epss_pct") else None,
                file_context=str(gt.get("file_context") or "production"),
                consensus_verdict=c_verdict,
                agreement_pct=pct,
                votes=vlist,
            )
        )

    order = {"unanimous_risk": 0, "majority_risk": 1, "split_review": 2, "likely_benign": 3}
    items.sort(key=lambda x: (order.get(x.consensus_verdict, 2), -int(x.in_kev), x.title))

    return ConsensusReport(
        models_queried=clean_models,
        models_succeeded=succeeded,
        generated_at=_now_iso(),
        items=items,
        errors=errors,
        note="Redacted findings metadata sent only. Ground-truth severity, KEV, EPSS, and file context enforced deterministically.",
    )


def run_grounded_ai_chat(
    *,
    context_label: str,
    dossier: dict[str, Any],
    messages: list[ChatMessage],
    provider: str,
    base_url: str,
    model: str,
    api_key: str = "",
    timeout_sec: float = 90.0,
    http_client: httpx.Client | None = None,
) -> ChatReply:
    """Grounded defensive security copilot Q&A strictly over the supplied redacted dossier."""
    prov = provider.strip().lower()
    if not prov or not base_url.strip() or not model.strip():
        return ChatReply(
            provider="deterministic-rules",
            model="rule-engine",
            reply=(
                "No open-source LLM backend is configured. Set SBOMFORGE_AI_PROVIDER=ollama, "
                "SBOMFORGE_AI_URL=http://host.docker.internal:11434, and SBOMFORGE_AI_MODEL=qwen2.5-coder:7b "
                "to enable live copilot chat."
            ),
            generated_at=_now_iso(),
            note="LLM unavailable — returned configuration hint.",
        )

    sys_prompt = (
        "You are SBOMForge Copilot, a defensive software supply-chain & application security engineer. "
        "Answer strictly using the redacted JSON dossier below. Never invent CVEs, files, line numbers, or packages. "
        "Never generate exploit payloads or offensive attack commands. "
        "Be concise, technical, and cite exact CVE IDs, rule IDs, file:line locations, KEV, and EPSS when relevant.\n\n"
        f"CONTEXT ({context_label}):\n{json.dumps(dossier, indent=2)[:8000]}"
    )
    convo: list[dict[str, str]] = [{"role": "system", "content": sys_prompt}]
    for msg in messages[-8:]:
        role = "assistant" if msg.role == "assistant" else "user"
        convo.append({"role": role, "content": _redact_text(msg.content)[:1500]})

    try:
        reply = _call_chat_raw(
            provider=prov,
            base_url=base_url,
            model=model,
            api_key=api_key,
            messages=convo,
            json_mode=False,
            timeout_sec=timeout_sec,
            http_client=http_client,
        )
        return ChatReply(
            provider=prov,
            model=model,
            reply=reply.strip()[:4000] or "(empty response from model)",
            generated_at=_now_iso(),
            note="Redacted context metadata sent only (zero raw secrets or full source repos).",
        )
    except Exception as exc:
        return ChatReply(
            provider="deterministic-rules",
            model="rule-engine",
            reply=f"AI backend ({prov}/{model}) could not be reached ({type(exc).__name__}: {str(exc)[:140]}).",
            generated_at=_now_iso(),
            note="Fallback message — backend unreachable.",
        )


def draft_finding_patch(
    finding: SecurityFinding,
    *,
    provider: str,
    base_url: str,
    model: str,
    api_key: str = "",
    timeout_sec: float = 90.0,
    http_client: httpx.Client | None = None,
) -> PatchDraft:
    """Ask the configured open-source LLM for a defensive code/config fix & verification checklist."""
    prov = provider.strip().lower()
    if not prov or not base_url.strip() or not model.strip():
        return PatchDraft(
            finding_id=finding.id,
            provider="deterministic-rules",
            model="rule-engine",
            root_cause=finding.description,
            patch_code=finding.patch_suggestion or finding.remediation,
            verification_steps=[
                "Apply the documented remediation at the flagged file and line.",
                "Re-run unit/integration tests and confirm no regressions.",
                "Re-scan with SBOMForge and verify the rule clears.",
            ],
            generated_at=_now_iso(),
            note="Deterministic remediation hint (no LLM configured).",
        )

    sys_p = (
        "You are a senior defensive security engineer drafting a minimal remediation patch. "
        "Never generate exploit payloads. Return strict JSON ONLY: "
        '{"root_cause": "1-2 sentences", "patch_code": "concise hardened code/config snippet", '
        '"verification_steps": ["step 1", "step 2", "step 3"]}.'
    )
    user_p = json.dumps({
        "rule_id": finding.rule_id,
        "cwe": finding.cwe,
        "title": finding.title,
        "file": f"{finding.file}:{finding.line or 0}",
        "context": finding.context or "production",
        "snippet_redacted": _redact_text(finding.snippet)[:240],
        "data_flow": finding.data_flow,
        "remediation_hint": finding.remediation[:300],
    }, indent=2)

    try:
        raw = _call_chat_raw(
            provider=prov,
            base_url=base_url,
            model=model,
            api_key=api_key,
            messages=[{"role": "system", "content": sys_p}, {"role": "user", "content": user_p}],
            json_mode=True,
            timeout_sec=timeout_sec,
            http_client=http_client,
        )
        parsed = _extract_json_block(raw)
        steps = [str(s)[:200] for s in (parsed.get("verification_steps") or [])[:5]]
        return PatchDraft(
            finding_id=finding.id,
            provider=prov,
            model=model,
            root_cause=str(parsed.get("root_cause") or finding.description)[:500],
            patch_code=str(parsed.get("patch_code") or finding.remediation)[:1200],
            verification_steps=steps or ["Re-run tests and re-scan with SBOMForge."],
            generated_at=_now_iso(),
            note="Generated from redacted finding metadata — review before merging.",
        )
    except Exception as exc:
        return PatchDraft(
            finding_id=finding.id,
            provider="deterministic-rules",
            model="rule-engine",
            root_cause=finding.description,
            patch_code=finding.patch_suggestion or finding.remediation,
            verification_steps=["Re-run tests and re-scan with SBOMForge."],
            generated_at=_now_iso(),
            note=f"LLM unavailable ({type(exc).__name__}); returned deterministic remediation hint.",
        )


def build_scan_dossier(scan: ScanResult) -> dict[str, Any]:
    """Compact redacted scan summary for grounded Copilot Q&A."""
    payload, _ = _compact_findings_payload(scan, max_items=20)
    return {
        "project": scan.metadata.root_name,
        "ecosystems": scan.metadata.ecosystems_detected,
        "total_components": len(scan.components),
        "first_party_count": sum(1 for c in scan.components if c.origin.value == "first_party"),
        "incomplete": scan.metadata.incomplete,
        "vuln_count": len(scan.vulnerabilities.findings),
        "kev_count": sum(1 for v in scan.vulnerabilities.findings if v.in_kev),
        "ntia_passed": scan.ntia.passed if scan.ntia else None,
        "ntia_missing": [el.element for el in (scan.ntia.elements if scan.ntia else []) if not el.passed],
        "top_findings": payload,
    }


def sanitize_chat_snippet(text: str) -> str:
    return re.sub(r"\s+", " ", _redact_text(text)).strip()[:300]
