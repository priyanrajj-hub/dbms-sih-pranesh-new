"""Static multi-language code & syntax error finder with redacted line-numbered code excerpts and defensive fix-code suggestions (zero execution)."""

from __future__ import annotations

import ast
import contextlib
import hashlib
import json
import re
import shutil
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from pydantic import BaseModel, Field

from sbomforge_core.ai_hub import _call_chat_raw, _redact_text
from sbomforge_core.ai_triage import _extract_json_block
from sbomforge_core.deep_ai_audit import _verify_against_lines
from sbomforge_core.models import SEVERITY_RANK, Severity
from sbomforge_core.security_scan import run_security_scan

_MAX_CODE_BYTES = 128 * 1024
_THINK_RE = re.compile(r"<think>(.*?)</think>", re.DOTALL | re.IGNORECASE)

_LANG_TO_FILENAME: dict[str, str] = {
    "python": "snippet.py",
    "py": "snippet.py",
    "javascript": "snippet.js",
    "js": "snippet.js",
    "typescript": "snippet.ts",
    "ts": "snippet.ts",
    "tsx": "snippet.tsx",
    "jsx": "snippet.jsx",
    "java": "Snippet.java",
    "go": "snippet.go",
    "php": "snippet.php",
    "ruby": "snippet.rb",
    "rust": "snippet.rs",
    "csharp": "Snippet.cs",
    "cs": "Snippet.cs",
    "c": "snippet.c",
    "cpp": "snippet.cpp",
    "html": "index.html",
    "json": "config.json",
    "yaml": "config.yaml",
    "yml": "config.yaml",
    "dockerfile": "Dockerfile",
    "nginx": "nginx.conf",
    "sql": "query.sql",
}

_AI_CODE_SYSTEM = (
    "You are a defensive principal code reviewer. Analyze the provided REDACTED, LINE-NUMBERED source snippet "
    "for REAL bugs, syntax/runtime errors, logic defects, and security vulnerabilities. "
    "NEVER generate exploit payloads or offensive attack commands. "
    "Return strict JSON ONLY: "
    '{"findings": [{"title": "...", "category": "bug|sast|api|secret|iac", '
    '"severity": "critical|high|medium|low", "cwe": "CWE-...", '
    '"line": 1, "evidence_snippet": "exact line from input", '
    '"root_cause": "1 concise sentence", '
    '"remediation": "1 concise sentence", '
    '"patch_code": "concise fixed code snippet"}], '
    '"fixed_full_code": "optional complete fixed snippet if <= 80 lines, else empty string"}.'
)


class CodeFindingItem(BaseModel):
    id: str
    rule_id: str
    category: str  # syntax | bug | taint | api | sast | secret | leak | iac
    severity: str
    title: str
    description: str
    file: str
    line: int | None = None
    column: int | None = None
    cwe: str | None = None
    code_excerpt: str = ""
    data_flow: str | None = None
    remediation: str = ""
    patch_code: str = ""
    verification: str | None = None
    source: str = "static"  # static | parser | ai


class CodeAuditReport(BaseModel):
    filename: str
    language: str
    line_count: int
    checked_at: str
    models_used: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    severity_counts: dict[str, int] = Field(
        default_factory=lambda: {"critical": 0, "high": 0, "medium": 0, "low": 0}
    )
    findings: list[CodeFindingItem] = Field(default_factory=list)
    fixed_full_code: str = ""
    note: str = ""


def _detect_language(code: str, filename: str, language: str) -> tuple[str, str]:
    lang = (language or "").strip().lower()
    fname = (filename or "").strip()
    if fname:
        safe_name = Path(fname).name or "snippet.txt"
        if lang in {"", "auto"}:
            ext = Path(safe_name).suffix.lower()
            ext_map = {
                ".py": "python",
                ".js": "javascript",
                ".mjs": "javascript",
                ".cjs": "javascript",
                ".ts": "typescript",
                ".tsx": "tsx",
                ".jsx": "jsx",
                ".java": "java",
                ".go": "go",
                ".php": "php",
                ".rb": "ruby",
                ".rs": "rust",
                ".cs": "csharp",
                ".c": "c",
                ".cpp": "cpp",
                ".html": "html",
                ".json": "json",
                ".yml": "yaml",
                ".yaml": "yaml",
                ".conf": "nginx",
                ".sql": "sql",
            }
            lang = "dockerfile" if safe_name.lower() == "dockerfile" else ext_map.get(ext, "text")
        return lang, safe_name
    if lang and lang != "auto" and lang in _LANG_TO_FILENAME:
        return lang, _LANG_TO_FILENAME[lang]
    stripped = code.lstrip()
    if stripped.startswith(("{", "[")):
        return "json", "config.json"
    if stripped.lower().startswith(("<!doctype html", "<html")):
        return "html", "index.html"
    if re.search(r"^\s*(?:def |class |from .+ import |import )", code, re.MULTILINE):
        return "python", "snippet.py"
    if re.search(r"^\s*(?:package\s+\w+|func\s+\w+\()", code, re.MULTILINE):
        return "go", "snippet.go"
    if re.search(r"^\s*(?:public\s+class\s+|import\s+java\.)", code, re.MULTILINE):
        return "java", "Snippet.java"
    if re.search(r"^\s*<\?php", code):
        return "php", "snippet.php"
    if re.search(r"^\s*FROM\s+\S+", code, re.IGNORECASE):
        return "dockerfile", "Dockerfile"
    return "javascript", "snippet.js"


_SECRET_KEY_HINT_RE = re.compile(
    r"(?i)(?:api_?key|secret|token|pass(?:word|wd)?|pwd|auth|cred(?:ential)?|dsn|private_?key|client_?secret)"
)
_QUOTED_VAL_RE = re.compile(r"""(["'])(?:(?=(\\?))\2.){6,}?\1""")


def _redact_excerpt_line(line: str, *, force_redact: bool = False) -> str:
    red = _redact_text(line)
    if force_redact or _SECRET_KEY_HINT_RE.search(red):
        red = _QUOTED_VAL_RE.sub(lambda m: f"{m.group(1)}<REDACTED>{m.group(1)}", red)
    return red[:180]


def format_code_excerpt(
    lines: list[str],
    line_no: int | None,
    *,
    radius: int = 2,
    redact_line: bool = False,
) -> str:
    """Build a redacted line-numbered excerpt around a flagged line."""
    if not lines:
        return ""
    if line_no is None or line_no < 1:
        end = min(len(lines), 5)
        return "\n".join(f"{i:4d} | {_redact_excerpt_line(lines[i - 1], force_redact=redact_line)}" for i in range(1, end + 1))
    clamped = min(len(lines), max(1, line_no))
    lo = max(1, clamped - radius)
    hi = min(len(lines), clamped + radius)
    out: list[str] = []
    for i in range(lo, hi + 1):
        is_hit = i == clamped
        marker = ">" if is_hit else " "
        txt = _redact_excerpt_line(lines[i - 1], force_redact=redact_line and is_hit)
        out.append(f"{marker}{i:4d} | {txt}")
    return "\n".join(out)


def _check_syntax_errors(lang: str, fname: str, code: str, lines: list[str]) -> list[CodeFindingItem]:
    items: list[CodeFindingItem] = []
    if lang == "python":
        try:
            ast.parse(code, filename=fname)
        except SyntaxError as exc:
            ln = exc.lineno or 1
            items.append(
                CodeFindingItem(
                    id=f"SYN-PY-{ln}",
                    rule_id="SYNTAX-PYTHON",
                    category="syntax",
                    severity="high",
                    title=f"Python syntax error: {exc.msg}",
                    description=f"ast.parse failed at line {ln}, column {exc.offset or 0} (code was not executed).",
                    file=fname,
                    line=ln,
                    column=exc.offset,
                    code_excerpt=format_code_excerpt(lines, ln),
                    remediation="Fix the syntax error at the highlighted line and re-run analysis.",
                    source="parser",
                    verification="ast_parse",
                )
            )
    elif lang == "json":
        try:
            json.loads(code)
        except json.JSONDecodeError as exc:
            ln = exc.lineno or 1
            items.append(
                CodeFindingItem(
                    id=f"SYN-JSON-{ln}",
                    rule_id="SYNTAX-JSON",
                    category="syntax",
                    severity="high",
                    title=f"JSON syntax error: {exc.msg}",
                    description=f"json.loads failed at line {ln}, column {exc.colno or 0}.",
                    file=fname,
                    line=ln,
                    column=exc.colno,
                    code_excerpt=format_code_excerpt(lines, ln),
                    remediation="Fix trailing commas, missing quotes, or mismatched braces at the highlighted line.",
                    source="parser",
                    verification="json_parse",
                )
            )
    elif lang == "yaml":
        with contextlib.suppress(ImportError):
            import yaml

            try:
                yaml.safe_load(code)
            except yaml.YAMLError as exc:
                mark = getattr(exc, "problem_mark", None)
                ln = (mark.line + 1) if mark is not None else 1
                col = (mark.column + 1) if mark is not None else None
                items.append(
                    CodeFindingItem(
                        id=f"SYN-YAML-{ln}",
                        rule_id="SYNTAX-YAML",
                        category="syntax",
                        severity="high",
                        title=f"YAML syntax error: {str(exc).splitlines()[0][:120]}",
                        description=f"yaml.safe_load failed at line {ln}.",
                        file=fname,
                        line=ln,
                        column=col,
                        code_excerpt=format_code_excerpt(lines, ln),
                        remediation="Fix indentation or malformed mapping/sequence syntax at the highlighted line.",
                        source="parser",
                        verification="yaml_parse",
                    )
                )
    return items


def run_code_audit(
    code: str,
    *,
    filename: str = "",
    language: str = "auto",
    run_ai: bool = False,
    model: str = "",
    provider: str = "",
    base_url: str = "",
    api_key: str = "",
    timeout_sec: float = 90.0,
    http_client: httpx.Client | None = None,
) -> CodeAuditReport:
    """Statically inspect pasted source code for syntax errors, bugs, and security issues, returning line-numbered excerpts and fix code."""
    if not code or not code.strip():
        raise ValueError("Code input cannot be empty.")
    if len(code.encode("utf-8")) > _MAX_CODE_BYTES:
        raise ValueError(f"Code input exceeds {_MAX_CODE_BYTES // 1024} KB limit.")

    lang, fname = _detect_language(code, filename, language)
    lines = code.splitlines()
    findings: list[CodeFindingItem] = []

    # 1. Deterministic syntax/parse errors (zero execution)
    findings.extend(_check_syntax_errors(lang, fname, code, lines))

    # 2. Reuse multi-language static SAST, redacted secret, Dockerfile/Compose/YAML/Nginx scanner
    tmp_dir = Path(tempfile.mkdtemp(prefix="sbomforge-code-"))
    try:
        fpath = tmp_dir / fname
        fpath.write_text(code, encoding="utf-8")
        sec = run_security_scan(tmp_dir, [fpath])
        for sf in sec.findings:
            excerpt = format_code_excerpt(lines, sf.line) if lines else _redact_text(sf.snippet)
            findings.append(
                CodeFindingItem(
                    id=sf.id,
                    rule_id=sf.rule_id,
                    category=sf.category,
                    severity=sf.severity.value,
                    title=sf.title,
                    description=sf.description,
                    file=fname,
                    line=sf.line,
                    cwe=sf.cwe,
                    code_excerpt=excerpt or _redact_text(sf.snippet),
                    data_flow=sf.data_flow,
                    remediation=sf.remediation,
                    patch_code=sf.patch_suggestion or "",
                    verification=sf.verification or "static_rule",
                    source="static",
                )
            )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    # 3. Optional open-weight LLM bug & fix-code pass with deterministic line verification
    errors: list[str] = []
    models_used: list[str] = []
    fixed_full_code = ""
    if run_ai and provider.strip() and base_url.strip() and model.strip():
        numbered = "\n".join(f"{i:4d} | {_redact_text(ln)}" for i, ln in enumerate(lines, 1))[:9000]
        try:
            raw = _call_chat_raw(
                provider=provider,
                base_url=base_url,
                model=model,
                api_key=api_key,
                messages=[
                    {"role": "system", "content": _AI_CODE_SYSTEM},
                    {
                        "role": "user",
                        "content": f"Language: {lang}\nFile: {fname}\n\n{numbered}",
                    },
                ],
                json_mode=True,
                timeout_sec=timeout_sec,
                http_client=http_client,
            )
            cleaned = _THINK_RE.sub("", raw).strip()
            parsed: dict[str, Any] = _extract_json_block(cleaned)
            models_used.append(model)
            fixed_full_code = str(parsed.get("fixed_full_code") or "")[:12000]
            existing_sigs = {(f.line, f.cwe or "") for f in findings}
            for idx, row in enumerate(parsed.get("findings") or [], 1):
                if not isinstance(row, dict):
                    continue
                ln_raw = row.get("line")
                ln = int(ln_raw) if isinstance(ln_raw, (int, float)) and int(ln_raw) >= 1 else 1
                snip = str(row.get("evidence_snippet") or "")
                ok, ver = _verify_against_lines(lines, ln, ln, snip)
                if not ok:
                    continue
                cwe = str(row.get("cwe") or "") or None
                sev = str(row.get("severity") or "medium").lower()
                if sev not in {"critical", "high", "medium", "low"}:
                    sev = "medium"
                if (ln, cwe or "") in existing_sigs:
                    # Enrich existing static finding with AI fix patch if missing
                    for ef in findings:
                        if ef.line == ln and not ef.patch_code and row.get("patch_code"):
                            ef.patch_code = str(row.get("patch_code"))[:1600]
                    continue
                title_str = str(row.get("title") or "Code issue")
                fid = f"AI-{hashlib.sha256(f'{fname}:{ln}:{idx}:{title_str}'.encode()).hexdigest()[:8]}"
                findings.append(
                    CodeFindingItem(
                        id=fid,
                        rule_id=f"AI-{(str(row.get('category') or 'bug')).upper()}",
                        category=str(row.get("category") or "bug").lower(),
                        severity=sev,
                        title=str(row.get("title") or "Code issue")[:160],
                        description=str(row.get("root_cause") or "")[:360],
                        file=fname,
                        line=ln,
                        cwe=cwe,
                        code_excerpt=format_code_excerpt(lines, ln),
                        remediation=str(row.get("remediation") or "")[:360],
                        patch_code=str(row.get("patch_code") or "")[:1600],
                        verification=ver,
                        source="ai",
                    )
                )
        except Exception as exc:
            errors.append(f"{model}: {type(exc).__name__}")

    sev_rank = {s.value: r for s, r in SEVERITY_RANK.items()}
    findings.sort(key=lambda x: (-sev_rank.get(x.severity, 0), x.line or 0, x.title))
    counts = {
        "critical": sum(1 for f in findings if f.severity == Severity.CRITICAL.value),
        "high": sum(1 for f in findings if f.severity == Severity.HIGH.value),
        "medium": sum(1 for f in findings if f.severity == Severity.MEDIUM.value),
        "low": sum(1 for f in findings if f.severity == Severity.LOW.value),
    }

    return CodeAuditReport(
        filename=fname,
        language=lang,
        line_count=len(lines),
        checked_at=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        models_used=models_used,
        errors=errors,
        severity_counts=counts,
        findings=findings,
        fixed_full_code=fixed_full_code,
        note=(
            "Static analysis + syntax parsing only (submitted code is NEVER executed). "
            "Secrets are redacted before display or AI review."
        ),
    )
