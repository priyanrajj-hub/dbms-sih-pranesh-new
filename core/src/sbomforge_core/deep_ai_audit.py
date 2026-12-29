"""Multi-phase local LLM deep code vulnerability auditor (VulnHuntr / Cloudflare Security Audit pattern) with deterministic line verification."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import httpx

from sbomforge_core.models import Confidence, SecurityFinding, Severity
from sbomforge_core.security_scan import _SECRET_PATTERNS, _classify_context

_AUDIT_EXTS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".go", ".java", ".php", ".rb", ".rs", ".cs", ".c", ".cc", ".cpp", ".kt", ".scala",
}
_RISK_KEYWORDS: list[tuple[int, re.Pattern[str]]] = [
    (6, re.compile(r"@(?:app|router)\.(?:get|post|put|delete|patch|route)\b|\b(?:app|router)\.(?:get|post|put|delete|patch)\s*\(|@RequestMapping|http\.HandleFunc")),
    (5, re.compile(r"\b(?:execute|executemany|raw|SELECT\s+|INSERT\s+|UPDATE\s+|DELETE\s+FROM|cursor\.)\b", re.IGNORECASE)),
    (5, re.compile(r"\b(?:subprocess|os\.system|os\.popen|child_process|Runtime\.getRuntime|exec\(|eval\()")),
    (4, re.compile(r"\b(?:jwt|oauth|login|password|passwd|auth|permission|role|admin|secret|api_?key|csrf)\b", re.IGNORECASE)),
    (4, re.compile(r"\b(?:open\(|send_file|FileResponse|readFile|writeFile|requests\.|httpx\.|fetch\(|axios\.|urllib\.)")),
    (4, re.compile(r"\b(?:pickle|marshal|yaml\.load|unserialize|ObjectInputStream|BinaryFormatter|innerHTML|dangerouslySetInnerHTML)\b")),
]

_DEEP_SYSTEM_PROMPT = (
    "You are a principal defensive application security auditor performing source-code review "
    "(inspired by VulnHuntr and multi-phase security audit workflows). "
    "Analyze the provided REDACTED, LINE-NUMBERED source file carefully. "
    "Look for REAL, concrete vulnerabilities: SQL/command/code/template injection, SSRF, path traversal/LFI, "
    "XSS, missing authentication/authorization, IDOR (missing ownership check), mass assignment, "
    "insecure deserialization, race conditions/TOCTOU, sensitive data/stack-trace leaks, "
    "weak crypto/auth comparisons, and serious logic bugs/crashes. "
    "RULES: "
    "(1) Do NOT invent lines or report theoretical style nits. "
    "(2) Do NOT generate exploit payloads or attack commands. "
    "(3) Copy exact line_start/line_end and a short verbatim evidence_snippet from the file. "
    "(4) Return strict JSON ONLY: "
    '{"findings": [{"title": "...", "cwe": "CWE-...", "severity": "critical|high|medium|low", '
    '"line_start": 1, "line_end": 1, "evidence_snippet": "...", "data_flow": "input -> ... -> sink", '
    '"root_cause": "...", "remediation": "...", "patch_suggestion": "short defensive code fix"}]} '
    'or {"findings": []} if no real flaw exists.'
)


def _redact_source(text: str) -> str:
    out = text
    for _rid, _title, _sev, pat in _SECRET_PATTERNS:
        out = pat.sub(lambda m: f"REDACTED_LEN_{len(m.group(1))}", out)
    return out


def _numbered_excerpt(text: str, *, max_chars: int = 5500) -> str:
    redacted = _redact_source(text)
    numbered = [f"{idx:4d} | {ln}" for idx, ln in enumerate(redacted.splitlines(), start=1)]
    joined = "\n".join(numbered)
    return joined[:max_chars]


def _extract_json(raw: str) -> dict[str, Any]:
    m = re.search(r"\{.*\}", raw.strip(), re.DOTALL)
    if not m:
        raise ValueError("Model response did not contain JSON.")
    return json.loads(m.group(0))


def _coerce_sev(val: Any) -> Severity:
    low = str(val or "").strip().lower()
    for s in Severity:
        if s.value == low:
            return s
    return Severity.MEDIUM


def _verify_against_lines(lines: list[str], line_start: int, line_end: int, snippet: str) -> tuple[bool, str]:
    """Deterministically verify LLM-cited line numbers & snippet tokens against real file lines on disk."""
    total = len(lines)
    if total == 0 or line_start < 1 or line_start > total:
        return False, "invalid"
    hi = min(total, max(line_start, line_end or line_start))
    window_lo = max(1, line_start - 2)
    window_hi = min(total, hi + 2)
    window_txt = "\n".join(lines[window_lo - 1 : window_hi]).lower()

    real_line = lines[line_start - 1].strip()[:160]
    tokens = [t for t in re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", snippet.lower()) if t not in {"the", "and", "for", "from", "import", "return", "def", "const", "let", "var", "true", "false", "none"}]
    if tokens:
        hits = sum(1 for t in tokens[:8] if t in window_txt)
        if hits >= max(1, min(2, len(tokens))):
            return True, "verified_lines"
    # Even if snippet wasn't verbatim, keep line-bounded finding marked for manual verification
    if snippet.strip() and snippet.strip().lower()[:24] in window_txt:
        return True, "verified_lines"
    _ = real_line
    return True, "needs_manual_review"


def rank_attack_surface_files(
    root: Path,
    files: list[Path],
    existing_findings: list[SecurityFinding] | None = None,
    *,
    max_files: int = 4,
) -> list[tuple[int, str, Path]]:
    """Phase 1: Rank source files by attack-surface density and existing taint hits."""
    hit_bonus: dict[str, int] = {}
    for f in existing_findings or []:
        if f.category in {"taint", "api", "sast"}:
            hit_bonus[f.file] = hit_bonus.get(f.file, 0) + (12 if f.category == "taint" else 6)

    resolved_root = root.resolve(strict=False)
    scored: list[tuple[int, str, Path]] = []
    for fp in files:
        if fp.suffix.lower() not in _AUDIT_EXTS:
            continue
        try:
            st = fp.stat()
            if st.st_size < 40 or st.st_size > 256 * 1024:
                continue
            rel = fp.resolve(strict=False).relative_to(resolved_root).as_posix()
        except OSError:
            continue
        ctx = _classify_context(rel)
        if ctx in {"test", "migration"}:
            continue
        try:
            txt = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        score = hit_bonus.get(rel, 0)
        for weight, pat in _RISK_KEYWORDS:
            matches = len(pat.findall(txt))
            if matches:
                score += weight * min(matches, 3)
        if score > 0:
            scored.append((score, rel, fp))

    scored.sort(key=lambda x: (-x[0], x[1]))
    return scored[:max_files]


def run_deep_ai_code_audit(
    root: Path,
    files: list[Path],
    existing_findings: list[SecurityFinding],
    *,
    provider: str,
    base_url: str,
    model: str,
    api_key: str = "",
    max_files: int = 4,
    timeout_sec: float = 90.0,
    http_client: httpx.Client | None = None,
) -> tuple[list[SecurityFinding], dict[str, Any]]:
    """
    Phase 2 & 3: Audit top attack-surface files with a local/configured open-source LLM,
    then deterministically verify every cited file, line number, and evidence snippet on disk.
    """
    prov = provider.strip().lower()
    url = base_url.strip().rstrip("/")
    mdl = model.strip()
    if not prov or not url or not mdl:
        return [], {"ran": False, "reason": "No open-source LLM endpoint configured."}

    targets = rank_attack_surface_files(root, files, existing_findings, max_files=max_files)
    if not targets:
        return [], {"ran": False, "reason": "No high-risk source files discovered to audit."}

    existing_keys = {(f.file, f.line, (f.cwe or "").upper()) for f in existing_findings}
    out: list[SecurityFinding] = []
    verified_cnt = 0
    dropped_cnt = 0
    errors: list[str] = []

    owns = http_client is None
    client = http_client or httpx.Client(timeout=timeout_sec)
    try:
        for _score, rel, fp in targets:
            try:
                raw_text = fp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            real_lines = raw_text.splitlines()
            prompt = f"FILE: {rel} ({len(real_lines)} lines)\n```\n{_numbered_excerpt(raw_text)}\n```"

            try:
                if prov == "ollama":
                    resp = client.post(
                        f"{url}/api/chat",
                        json={
                            "model": mdl,
                            "stream": False,
                            "format": "json",
                            "messages": [
                                {"role": "system", "content": _DEEP_SYSTEM_PROMPT},
                                {"role": "user", "content": prompt},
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
                                {"role": "system", "content": _DEEP_SYSTEM_PROMPT},
                                {"role": "user", "content": prompt},
                            ],
                        },
                    )
                    resp.raise_for_status()
                    choices = (resp.json() or {}).get("choices") or []
                    content = ((choices[0].get("message") or {}).get("content") or "") if choices else ""
                else:
                    return out, {"ran": False, "reason": f"Unsupported AI provider '{prov}'."}

                parsed = _extract_json(content)
                for item in (parsed.get("findings") or [])[:8]:
                    if not isinstance(item, dict):
                        continue
                    ln_start = int(item.get("line_start") or 0)
                    ln_end = int(item.get("line_end") or ln_start)
                    ev_snip = str(item.get("evidence_snippet") or "")
                    ok, ver_tag = _verify_against_lines(real_lines, ln_start, ln_end, ev_snip)
                    if not ok:
                        dropped_cnt += 1
                        continue
                    cwe = str(item.get("cwe") or "").strip().upper() or None
                    if (rel, ln_start, cwe or "") in existing_keys:
                        continue
                    existing_keys.add((rel, ln_start, cwe or ""))
                    if ver_tag == "verified_lines":
                        verified_cnt += 1

                    # Replace LLM snippet with actual redacted source line from disk
                    auth_snip = _redact_source(real_lines[ln_start - 1].strip())[:160]
                    fid_hex = hashlib.sha256(f"AI:{rel}:{ln_start}:{item.get('title', '')}".encode()).hexdigest()[:10]
                    out.append(
                        SecurityFinding(
                            id=f"AI-DEEP-{fid_hex}",
                            rule_id=f"AI-DEEP-{cwe or 'LOGIC'}",
                            category="ai_deep",
                            severity=_coerce_sev(item.get("severity")),
                            confidence=Confidence.HIGH if ver_tag == "verified_lines" else Confidence.LOW,
                            title=str(item.get("title") or "Deep AI security finding")[:180],
                            description=str(item.get("root_cause") or "Potential flaw identified by multi-phase LLM code audit.")[:600],
                            remediation=str(item.get("remediation") or "Review and harden the flagged code path.")[:600],
                            file=rel,
                            line=ln_start,
                            cwe=cwe,
                            snippet=auth_snip,
                            context=_classify_context(rel),
                            data_flow=str(item.get("data_flow") or "")[:300] or None,
                            call_chain=[f"{rel}:{ln_start}" + (f"-{ln_end}" if ln_end > ln_start else "") + f" ({ver_tag})"],
                            verification=ver_tag,
                            patch_suggestion=str(item.get("patch_suggestion") or "")[:600] or None,
                        )
                    )
            except Exception as exc:
                errors.append(f"{rel}: {type(exc).__name__}")
    finally:
        if owns:
            client.close()

    return out, {
        "ran": True,
        "provider": prov,
        "model": mdl,
        "files_audited": [rel for _s, rel, _p in targets],
        "findings_added": len(out),
        "verified_lines": verified_cnt,
        "dropped_invalid": dropped_cnt,
        "errors": errors,
    }
