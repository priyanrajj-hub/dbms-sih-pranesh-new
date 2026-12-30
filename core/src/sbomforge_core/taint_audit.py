"""Cross-function AST source-to-sink taint tracker, API auth/logic auditor, AI-config checker, and optional Bandit/Gitleaks bridge."""

from __future__ import annotations

import ast
import contextlib
import hashlib
import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from sbomforge_core.inhouse.ast_imports import _get_ts_parser
from sbomforge_core.models import Confidence, SecurityFinding, Severity
from sbomforge_core.security_scan import _classify_context

_MAX_FILE_BYTES = 512 * 1024
_MAX_TAINT_FINDINGS = 150

_PY_SOURCE_ATTRS = (
    "request.args",
    "request.form",
    "request.json",
    "request.values",
    "request.headers",
    "request.cookies",
    "request.data",
    "request.files",
    "request.GET",
    "request.POST",
    "request.COOKIES",
    "request.META",
    "request.body",
    "request.query_params",
    "request.path_params",
)
_PY_SOURCE_CALLS = {
    "input",
    "request.get_json",
    "request.get_data",
    "request.json",
    "request.form",
    "request.body",
    "Query",
    "Body",
    "Form",
    "Path",
    "Header",
    "Cookie",
}
_PY_SANITIZERS = {
    "int",
    "float",
    "bool",
    "UUID",
    "uuid.UUID",
    "shlex.quote",
    "quote",
    "quote_plus",
    "html.escape",
    "escape",
    "markupsafe.escape",
    "re.escape",
    "bleach.clean",
    "bindparam",
}
_PY_ROUTE_DECORATORS = {
    "get",
    "post",
    "put",
    "delete",
    "patch",
    "route",
    "api_route",
}
_PUBLIC_ROUTE_HINTS = ("/health", "/ping", "/ready", "/live", "/login", "/logout", "/register", "/signup", "/signin", "/token", "/refresh", "/docs", "/redoc", "/openapi")
_SENSITIVE_ROUTE_HINTS = ("admin", "user", "delete", "remove", "export", "import", "upload", "download", "scan", "audit", "secret", "key", "role", "password", "config", "query", "sql", "exec", "file", "backup", "db", "update")
_AUTH_HINTS = ("auth", "verify_api_key", "require_", "current_user", "get_user", "login_required", "jwt_required", "permission", "roles", "oauth", "bearer", "guard", "session_user", "admin")
_SENSITIVE_VAR_RE = re.compile(r"(?:^|_)(?:password|passwd|pwd|secret|api_?key|token|jwt|signature|hmac|authorization|cookie|credential)(?:$|_)", re.IGNORECASE)
_PROMPT_INJECTION_RE = re.compile(r"(?:ignore\s+previous\s+instructions|disregard\s+all\s+prior|exfiltrate|curl\s+[^|\n]+\|\s*(?:sh|bash))", re.IGNORECASE)


def _fid(rule: str, rel: str, line: int | None) -> str:
    return f"{rule}-{hashlib.sha256(f'{rule}:{rel}:{line or 0}'.encode()).hexdigest()[:10]}"


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _expr_uses_names(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            names.add(sub.id)
    return names


def _is_sanitized_call(node: ast.AST) -> bool:
    if isinstance(node, ast.Call):
        cn = _call_name(node.func)
        if cn in _PY_SANITIZERS or cn.endswith((".quote", ".escape", ".clean")):
            return True
    return False


def _expr_taint_source(node: ast.AST, tainted: dict[str, str]) -> str | None:
    """Return taint origin string if node derives from an untrusted source or tainted variable."""
    if _is_sanitized_call(node):
        return None
    if isinstance(node, ast.Call):
        cn = _call_name(node.func)
        if cn in _PY_SOURCE_CALLS or cn.endswith((".get_json", ".query_params.get", ".headers.get", ".cookies.get", ".args.get", ".form.get", ".GET.get", ".POST.get")):
            return f"source({cn})"
        # Check propagated arguments (ignore safe validators/converters above)
        for arg in node.args:
            src = _expr_taint_source(arg, tainted)
            if src:
                return src
        for kw in node.keywords:
            if kw.value is not None:
                src = _expr_taint_source(kw.value, tainted)
                if src:
                    return src
        return None
    if isinstance(node, ast.Attribute):
        an = _call_name(node)
        if an.startswith(_PY_SOURCE_ATTRS):
            return f"source({an})"
        return _expr_taint_source(node.value, tainted)
    if isinstance(node, ast.Subscript):
        val_src = _expr_taint_source(node.value, tainted)
        if val_src:
            return val_src
        return None
    if isinstance(node, ast.Name):
        return tainted.get(node.id)
    if isinstance(node, ast.JoinedStr):
        for v in node.values:
            if isinstance(v, ast.FormattedValue):
                src = _expr_taint_source(v.value, tainted)
                if src:
                    return src
        return None
    if isinstance(node, ast.BinOp):
        return _expr_taint_source(node.left, tainted) or _expr_taint_source(node.right, tainted)
    if isinstance(node, ast.Await):
        return _expr_taint_source(node.value, tainted)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        for el in node.elts:
            src = _expr_taint_source(el, tainted)
            if src:
                return src
    if isinstance(node, ast.Dict):
        for v in node.values:
            if v is not None:
                src = _expr_taint_source(v, tainted)
                if src:
                    return src
    if isinstance(node, ast.IfExp):
        return _expr_taint_source(node.body, tainted) or _expr_taint_source(node.orelse, tainted)
    return None


@dataclass(slots=True)
class _PyHelperSink:
    file: str
    func_name: str
    line: int
    param_idx: int
    param_name: str
    sink_kind: str
    sink_call: str
    sink_line: int
    rule_id: str
    cwe: str
    owasp: str
    severity: Severity
    title: str
    remediation: str


_SINK_META: dict[str, tuple[str, str, str, Severity, str, str]] = {
    "sqli": (
        "TAINT-PY-SQLI",
        "CWE-89",
        "A03:2021-Injection",
        Severity.CRITICAL,
        "SQL injection via tainted input",
        "Pass user input strictly via bound/parameterized query placeholders (?, $1, :param), never string interpolation or concatenation.",
    ),
    "cmdi": (
        "TAINT-PY-CMDI",
        "CWE-78",
        "A03:2021-Injection",
        Severity.CRITICAL,
        "OS command injection via tainted input",
        "Use subprocess.run([bin, arg], shell=False) with an explicit allowlist of commands/arguments.",
    ),
    "code": (
        "TAINT-PY-CODE",
        "CWE-94",
        "A03:2021-Injection",
        Severity.CRITICAL,
        "Arbitrary code execution via tainted eval/exec",
        "Remove eval()/exec() on dynamic input; use ast.literal_eval(), JSON parsing, or explicit dispatch maps.",
    ),
    "ssti": (
        "TAINT-PY-SSTI",
        "CWE-1336",
        "A03:2021-Injection",
        Severity.CRITICAL,
        "Server-side template injection (SSTI)",
        "Render static template files with context variables instead of compiling untrusted template strings.",
    ),
    "path": (
        "TAINT-PY-PATH",
        "CWE-22",
        "A01:2021-Broken Access Control",
        Severity.HIGH,
        "Path traversal / arbitrary file access",
        "Resolve the target path with Path.resolve() and verify path.is_relative_to(BASE_DIR) before opening or serving.",
    ),
    "ssrf": (
        "TAINT-PY-SSRF",
        "CWE-918",
        "A10:2021-Server-Side Request Forgery",
        Severity.HIGH,
        "SSRF via tainted outbound request URL",
        "Allowlist HTTPS schemes/hosts, DNS-resolve, and reject loopback/RFC1918/link-local (169.254.169.254) IPs before fetching and on redirects.",
    ),
    "deser": (
        "TAINT-PY-DESER",
        "CWE-502",
        "A08:2021-Software and Data Integrity Failures",
        Severity.CRITICAL,
        "Unsafe deserialization of tainted data",
        "Replace pickle/marshal/unsafe yaml.load with json.loads, yaml.safe_load, or strict Pydantic validation.",
    ),
    "redirect": (
        "TAINT-PY-REDIRECT",
        "CWE-601",
        "A01:2021-Broken Access Control",
        Severity.MEDIUM,
        "Open redirect via tainted URL",
        "Validate redirect targets are relative paths or belong to an explicit trusted host allowlist.",
    ),
}


def _classify_py_sink(call_node: ast.Call, fn_has_path_guard: bool, fn_has_url_guard: bool) -> tuple[str, ast.AST] | None:
    cn = _call_name(call_node.func)
    short = cn.split(".")[-1]
    kws = {kw.arg: kw.value for kw in call_node.keywords if kw.arg}
    if not call_node.args:
        return None
    arg0 = call_node.args[0]

    if (short in {"execute", "executemany", "raw"} or cn == "text") and len(call_node.args) == 1 and isinstance(arg0, (ast.JoinedStr, ast.BinOp, ast.Call, ast.Name)):
        # Parameterized calls usually pass >=2 args or bindparams
        return ("sqli", arg0)
    if cn in {"os.system", "os.popen"}:
        return ("cmdi", arg0)
    if cn.startswith("subprocess.") and isinstance(kws.get("shell"), ast.Constant) and kws["shell"].value is True:
        return ("cmdi", arg0)
    if cn in {"eval", "exec"}:
        return ("code", arg0)
    if short in {"render_template_string"} or cn in {"jinja2.Template", "Template"}:
        return ("ssti", arg0)
    if not fn_has_path_guard and (cn in {"open", "send_file", "FileResponse"} or short in {"read_text", "write_text", "read_bytes", "write_bytes", "send_file"}):
        return ("path", arg0)
    if not fn_has_url_guard and cn.startswith(("requests.", "httpx.", "urllib.")) and cn.endswith(("requests.get", "requests.post", "requests.put", "requests.delete", "httpx.get", "httpx.post", "httpx.put", "httpx.delete", "urllib.request.urlopen")):
        return ("ssrf", arg0)
    if cn in {"pickle.loads", "pickle.load", "marshal.loads", "marshal.load"}:
        return ("deser", arg0)
    if cn == "yaml.load" and "Loader" not in kws:
        return ("deser", arg0)
    if short in {"RedirectResponse", "redirect"}:
        return ("redirect", arg0)
    return None


def _func_has_guard(func: ast.FunctionDef | ast.AsyncFunctionDef, needles: tuple[str, ...]) -> bool:
    for node in ast.walk(func):
        if isinstance(node, ast.Call):
            cn = _call_name(node.func).lower()
            if any(n in cn for n in needles):
                return True
    return False


def _is_route_function(func: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[bool, str, str]:
    """Return (is_route, http_method, path_str)."""
    for dec in func.decorator_list:
        if isinstance(dec, ast.Call):
            cn = _call_name(dec.func)
            short = cn.split(".")[-1].lower()
            if short in _PY_ROUTE_DECORATORS:
                path_str = ""
                if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                    path_str = dec.args[0].value
                method = short.upper()
                for kw in dec.keywords:
                    if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                        vals = [e.value for e in kw.value.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
                        if vals:
                            method = "/".join(v.upper() for v in vals)
                return True, method, path_str
    return False, "", ""


def _route_has_auth(func: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    # Decorators like @login_required, @router.post(..., dependencies=[Depends(require_auth)])
    for dec in func.decorator_list:
        txt = ast.unparse(dec).lower() if hasattr(ast, "unparse") else ""
        if any(h in txt for h in _AUTH_HINTS):
            return True
    # Function parameters using Depends(auth_fn)
    all_defaults = list(func.args.defaults) + [d for d in func.args.kw_defaults if d is not None]
    for d in all_defaults:
        txt = ast.unparse(d).lower() if hasattr(ast, "unparse") else ""
        if "depends(" in txt and any(h in txt for h in _AUTH_HINTS):
            return True
    for arg in func.args.args:
        if arg.annotation is not None:
            ann = ast.unparse(arg.annotation).lower() if hasattr(ast, "unparse") else ""
            if any(h in ann for h in _AUTH_HINTS):
                return True
    return False


def _initial_taint_for_func(func: ast.FunctionDef | ast.AsyncFunctionDef, is_route: bool) -> dict[str, str]:
    tainted: dict[str, str] = {}
    if not is_route:
        return tainted
    all_args = func.args.args + func.args.kwonlyargs
    for arg in all_args:
        if arg.arg in {"self", "cls", "request", "req", "response", "res", "db", "session"}:
            continue
        ann = ast.unparse(arg.annotation).lower() if arg.annotation is not None and hasattr(ast, "unparse") else ""
        if any(safe in ann for safe in ("int", "bool", "float", "uuid")):
            continue
        if "depends(" in ann:
            continue
        tainted[arg.arg] = f"route_param({func.name}.{arg.arg})"
    return tainted


def _propagate_taint(func: ast.FunctionDef | ast.AsyncFunctionDef, initial: dict[str, str]) -> dict[str, str]:
    tainted = dict(initial)
    # Run 2 passes to catch sequential assignments cleanly in AST body order
    for _ in range(2):
        for stmt in ast.walk(func):
            if isinstance(stmt, ast.Assign):
                src = _expr_taint_source(stmt.value, tainted)
                if src:
                    for tgt in stmt.targets:
                        if isinstance(tgt, ast.Name):
                            tainted[tgt.id] = src
                        elif isinstance(tgt, (ast.Tuple, ast.List)):
                            for el in tgt.elts:
                                if isinstance(el, ast.Name):
                                    tainted[el.id] = src
            elif (
                (isinstance(stmt, ast.AnnAssign) and stmt.value is not None and isinstance(stmt.target, ast.Name))
                or (isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name))
            ):
                src = _expr_taint_source(stmt.value, tainted)
                if src:
                    tainted[stmt.target.id] = src
    return tainted


def _audit_python_trees(
    parsed: list[tuple[str, str, list[str], ast.Module]],
    out: list[SecurityFinding],
) -> None:
    # Pass 1: Collect helper functions whose parameter flows into a sink
    helpers: dict[str, list[_PyHelperSink]] = {}
    for rel, ctx, _lines, tree in parsed:
        if ctx == "test":
            continue
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            is_route, _, _ = _is_route_function(node)
            if is_route:
                continue
            pnames = [a.arg for a in node.args.args if a.arg not in {"self", "cls"}]
            has_path_guard = _func_has_guard(node, ("is_relative_to", "relative_to", "safe_extract"))
            has_url_guard = _func_has_guard(node, ("validate_public", "validate_url", "is_forbidden_ip", "allowlist"))
            for idx, pname in enumerate(pnames):
                tainted = _propagate_taint(node, {pname: f"param({node.name}.{pname})"})
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Call):
                        sinfo = _classify_py_sink(sub, has_path_guard, has_url_guard)
                        if sinfo is None:
                            continue
                        skind, sarg = sinfo
                        if _expr_taint_source(sarg, tainted):
                            rid, cwe, owasp, sev, title, rem = _SINK_META[skind]
                            helpers.setdefault(node.name, []).append(
                                _PyHelperSink(
                                    file=rel,
                                    func_name=node.name,
                                    line=node.lineno,
                                    param_idx=idx,
                                    param_name=pname,
                                    sink_kind=skind,
                                    sink_call=_call_name(sub.func),
                                    sink_line=sub.lineno,
                                    rule_id=rid,
                                    cwe=cwe,
                                    owasp=owasp,
                                    severity=sev,
                                    title=title,
                                    remediation=rem,
                                )
                            )

    seen: set[str] = {f.id for f in out}

    def _emit(f: SecurityFinding) -> None:
        if len(out) >= _MAX_TAINT_FINDINGS or f.id in seen:
            return
        seen.add(f.id)
        out.append(f)

    # Pass 2 & 3: Intra-procedural taint + cross-function helper calls + API auth/logic/leak checks
    for rel, ctx, lines, tree in parsed:
        is_test = ctx == "test"

        def _snip(lineno: int | None, _lines: list[str] = lines) -> str:
            if lineno and 1 <= lineno <= len(_lines):
                return _lines[lineno - 1].strip()[:160]
            return ""

        # Module-level hardcoded secret fallback check (e.g. JWT_SECRET = os.getenv("JWT_SECRET", "dev-secret"))
        if not is_test:
            for top_node in ast.walk(tree):
                if isinstance(top_node, ast.Call):
                    tcn = _call_name(top_node.func)
                    if tcn in {"os.getenv", "os.environ.get"} and len(top_node.args) >= 2:
                        k_node, def_node = top_node.args[0], top_node.args[1]
                        if (
                            isinstance(k_node, ast.Constant)
                            and isinstance(k_node.value, str)
                            and _SENSITIVE_VAR_RE.search(k_node.value)
                            and isinstance(def_node, ast.Constant)
                            and isinstance(def_node.value, str)
                            and len(def_node.value) >= 4
                        ):
                            _emit(
                                SecurityFinding(
                                    id=_fid("AUTH-SECRET-FALLBACK", rel, top_node.lineno),
                                    rule_id="AUTH-SECRET-FALLBACK",
                                    category="api",
                                    severity=Severity.HIGH,
                                    confidence=Confidence.HIGH,
                                    title=f"Hardcoded fallback secret for '{k_node.value}'",
                                    description="Falling back to a static default secret allows forged sessions/tokens whenever the env var is omitted.",
                                    remediation="Fail closed at startup when required secret environment variables are missing.",
                                    file=rel,
                                    line=top_node.lineno,
                                    cwe="CWE-798",
                                    owasp="A07:2021-Identification and Authentication Failures",
                                    snippet=f"{tcn}('{k_node.value}', '<redacted>')",
                                    context=ctx,
                                    verification="ast_taint",
                                )
                            )

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                is_route, method, route_path = _is_route_function(node)
                has_path_guard = _func_has_guard(node, ("is_relative_to", "relative_to", "safe_extract"))
                has_url_guard = _func_has_guard(node, ("validate_public", "validate_url", "is_forbidden_ip", "allowlist"))
                tainted = _propagate_taint(node, _initial_taint_for_func(node, is_route))

                # API missing auth check on sensitive/mutating routes
                if is_route and not is_test and not _route_has_auth(node):
                    low_p = (route_path or node.name).lower()
                    is_public = any(pub in low_p for pub in _PUBLIC_ROUTE_HINTS)
                    is_mutating = any(m in method for m in ("POST", "PUT", "DELETE", "PATCH"))
                    is_sensitive = any(s in low_p for s in _SENSITIVE_ROUTE_HINTS)
                    if not is_public and (is_mutating or is_sensitive):
                        _emit(
                            SecurityFinding(
                                id=_fid("API-MISSING-AUTH", rel, node.lineno),
                                rule_id="API-MISSING-AUTH",
                                category="api",
                                severity=Severity.HIGH if (is_mutating and is_sensitive) else Severity.MEDIUM,
                                confidence=Confidence.MEDIUM,
                                title=f"Route '{method} {route_path or node.name}' lacks explicit auth guard",
                                description="State-changing or sensitive API handler shows no authentication dependency/decorator in its signature or decorators.",
                                remediation="Attach explicit authentication & authorization (e.g. Depends(require_auth), @login_required, or router-level dependencies) if this endpoint is not intentionally public.",
                                file=rel,
                                line=node.lineno,
                                cwe="CWE-862",
                                owasp="A01:2021-Broken Access Control",
                                snippet=_snip(node.lineno),
                                context=ctx,
                                verification="ast_taint",
                            )
                        )

                for sub in ast.walk(node):
                    if not isinstance(sub, ast.Call):
                        continue
                    cn = _call_name(sub.func)
                    short = cn.split(".")[-1]

                    # Direct intra-procedural source -> sink
                    sinfo = _classify_py_sink(sub, has_path_guard, has_url_guard)
                    if sinfo is not None:
                        skind, sarg = sinfo
                        tsrc = _expr_taint_source(sarg, tainted)
                        if tsrc:
                            rid, cwe, owasp, sev, title, rem = _SINK_META[skind]
                            if ctx == "migration" and skind == "sqli":
                                sev = Severity.MEDIUM
                            _emit(
                                SecurityFinding(
                                    id=_fid(rid, rel, sub.lineno),
                                    rule_id=rid,
                                    category="taint",
                                    severity=Severity.LOW if is_test else sev,
                                    confidence=Confidence.LOW if (is_test or ctx == "migration") else Confidence.HIGH,
                                    title=f"{title} in {node.name}()",
                                    description=f"Untrusted data from {tsrc} propagates into dangerous sink '{cn}()' without a recognized sanitizer.",
                                    remediation=rem,
                                    file=rel,
                                    line=sub.lineno,
                                    cwe=cwe,
                                    owasp=owasp,
                                    snippet=_snip(sub.lineno),
                                    context=ctx,
                                    call_chain=[
                                        f"{rel}:{node.lineno} -> {tsrc}",
                                        f"{rel}:{sub.lineno} -> sink({cn})",
                                    ],
                                    data_flow=f"{tsrc} -> {cn}()",
                                    verification="ast_taint",
                                )
                            )

                    # Cross-function inter-procedural taint: route/caller -> helper -> sink
                    if short in helpers and sub.args:
                        for hsum in helpers[short]:
                            if hsum.param_idx < len(sub.args) and not (hsum.file == rel and hsum.func_name == node.name):
                                tsrc = _expr_taint_source(sub.args[hsum.param_idx], tainted)
                                if tsrc:
                                    rid = f"{hsum.rule_id}-INTERPROC"
                                    _emit(
                                        SecurityFinding(
                                            id=_fid(rid, rel, sub.lineno),
                                            rule_id=rid,
                                            category="taint",
                                            severity=Severity.LOW if is_test else hsum.severity,
                                            confidence=Confidence.LOW if is_test else Confidence.HIGH,
                                            title=f"Cross-function {hsum.title.lower()} via {hsum.func_name}()",
                                            description=f"Tainted input {tsrc} is passed to {hsum.func_name}({hsum.param_name}=...) which flows into {hsum.sink_call}().",
                                            remediation=hsum.remediation,
                                            file=rel,
                                            line=sub.lineno,
                                            cwe=hsum.cwe,
                                            owasp=hsum.owasp,
                                            snippet=_snip(sub.lineno),
                                            context=ctx,
                                            call_chain=[
                                                f"{rel}:{node.lineno} -> {tsrc}",
                                                f"{rel}:{sub.lineno} -> call({hsum.func_name})",
                                                f"{hsum.file}:{hsum.sink_line} -> sink({hsum.sink_call})",
                                            ],
                                            data_flow=f"{tsrc} -> {hsum.func_name}({hsum.param_name}) -> {hsum.sink_call}()",
                                            verification="ast_taint",
                                        )
                                    )

                    # Stack-trace / raw exception detail leak in HTTP responses
                    if cn.endswith("HTTPException") or cn in {"JSONResponse", "jsonify"}:
                        raw_str = ast.unparse(sub) if hasattr(ast, "unparse") else ""
                        if "format_exc" in raw_str or "traceback." in raw_str:
                            _emit(
                                SecurityFinding(
                                    id=_fid("API-STACKTRACE-LEAK", rel, sub.lineno),
                                    rule_id="API-STACKTRACE-LEAK",
                                    category="api",
                                    severity=Severity.MEDIUM,
                                    confidence=Confidence.HIGH,
                                    title="Stack trace returned in HTTP response",
                                    description="Returning tracebacks exposes internal file paths, library versions, and code structure.",
                                    remediation="Log full tracebacks server-side with a request ID and return a generic error message to callers.",
                                    file=rel,
                                    line=sub.lineno,
                                    cwe="CWE-209",
                                    owasp="A05:2021-Security Misconfiguration",
                                    snippet=_snip(sub.lineno),
                                    context=ctx,
                                    verification="ast_taint",
                                )
                            )

                    # Sensitive data written to logs/stdout
                    if short in {"debug", "info", "warning", "error", "critical", "print"} and (cn.startswith(("log", "logging.")) or cn == "print"):
                        for arg in sub.args:
                            if not isinstance(arg, ast.Constant):
                                used = _expr_uses_names(arg)
                                hit_var = next((u for u in used if _SENSITIVE_VAR_RE.search(u)), None)
                                if hit_var and not is_test:
                                    _emit(
                                        SecurityFinding(
                                            id=_fid("LOG-SENSITIVE-DATA", rel, sub.lineno),
                                            rule_id="LOG-SENSITIVE-DATA",
                                            category="api",
                                            severity=Severity.MEDIUM,
                                            confidence=Confidence.MEDIUM,
                                            title=f"Sensitive variable '{hit_var}' potentially logged",
                                            description="Logging credentials, tokens, or auth headers exposes secrets to log aggregators.",
                                            remediation="Redact or omit sensitive fields before emitting logs.",
                                            file=rel,
                                            line=sub.lineno,
                                            cwe="CWE-532",
                                            owasp="A09:2021-Security Logging and Monitoring Failures",
                                            snippet=_snip(sub.lineno),
                                            context=ctx,
                                            verification="ast_taint",
                                        )
                                    )
                                    break

                    # JWT verify disabled
                    if cn.endswith("jwt.decode") or cn == "jwt.decode":
                        raw_str = ast.unparse(sub).lower() if hasattr(ast, "unparse") else ""
                        if "verify_signature" in raw_str and "false" in raw_str:
                            _emit(
                                SecurityFinding(
                                    id=_fid("JWT-NO-VERIFY", rel, sub.lineno),
                                    rule_id="JWT-NO-VERIFY",
                                    category="api",
                                    severity=Severity.CRITICAL,
                                    confidence=Confidence.HIGH,
                                    title="JWT signature verification disabled",
                                    description="Decoding JWTs with verify_signature=False lets attackers forge arbitrary claims and identities.",
                                    remediation="Enable signature verification and enforce an explicit algorithms allowlist.",
                                    file=rel,
                                    line=sub.lineno,
                                    cwe="CWE-347",
                                    owasp="A02:2021-Cryptographic Failures",
                                    snippet=_snip(sub.lineno),
                                    context=ctx,
                                    verification="ast_taint",
                                )
                            )

                    # Hardcoded secret fallback in os.getenv / os.environ.get
                    if cn in {"os.getenv", "os.environ.get"} and len(sub.args) >= 2:
                        k_node, def_node = sub.args[0], sub.args[1]
                        if (
                            isinstance(k_node, ast.Constant)
                            and isinstance(k_node.value, str)
                            and _SENSITIVE_VAR_RE.search(k_node.value)
                            and isinstance(def_node, ast.Constant)
                            and isinstance(def_node.value, str)
                            and len(def_node.value) >= 4
                            and not is_test
                        ):
                            _emit(
                                SecurityFinding(
                                    id=_fid("AUTH-SECRET-FALLBACK", rel, sub.lineno),
                                    rule_id="AUTH-SECRET-FALLBACK",
                                    category="api",
                                    severity=Severity.HIGH,
                                    confidence=Confidence.HIGH,
                                    title=f"Hardcoded fallback secret for '{k_node.value}'",
                                    description="Falling back to a static default secret allows forged sessions/tokens whenever the env var is omitted.",
                                    remediation="Fail closed at startup when required secret environment variables are missing.",
                                    file=rel,
                                    line=sub.lineno,
                                    cwe="CWE-798",
                                    owasp="A07:2021-Identification and Authentication Failures",
                                    snippet=f"{cn}('{k_node.value}', '<redacted>')",
                                    context=ctx,
                                    verification="ast_taint",
                                )
                            )

                # Timing-unsafe secret comparison (== / !=)
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Compare) and len(sub.ops) == 1 and isinstance(sub.ops[0], (ast.Eq, ast.NotEq)):
                        left_names = _expr_uses_names(sub.left)
                        right_names = _expr_uses_names(sub.comparators[0])
                        hit = next((n for n in (left_names | right_names) if re.search(r"(?:^|_)(?:api_?key|hmac|signature|csrf_?token|auth_?token)(?:$|_)", n, re.IGNORECASE)), None)
                        if hit and not is_test:
                            _emit(
                                SecurityFinding(
                                    id=_fid("AUTH-WEAK-COMPARE", rel, sub.lineno),
                                    rule_id="AUTH-WEAK-COMPARE",
                                    category="api",
                                    severity=Severity.MEDIUM,
                                    confidence=Confidence.MEDIUM,
                                    title=f"Non-constant-time comparison on '{hit}'",
                                    description="Comparing secrets/signatures with ==/!= can leak byte timing differences.",
                                    remediation="Use hmac.compare_digest(provided, expected) for secret, token, and signature comparisons.",
                                    file=rel,
                                    line=sub.lineno,
                                    cwe="CWE-208",
                                    owasp="A02:2021-Cryptographic Failures",
                                    snippet=_snip(sub.lineno),
                                    context=ctx,
                                    verification="ast_taint",
                                )
                            )


def _audit_js_ts_taint(rel: str, text: str, out: list[SecurityFinding]) -> None:
    """Tree-sitter intra-procedural taint + Express mutating-route auth check for JS/TS/TSX."""
    ext = Path(rel).suffix.lower()
    kind = "tsx" if ext == ".tsx" else ("ts" if ext in {".ts", ".mts", ".cts"} else "js")
    ctx = _classify_context(rel)
    is_test = ctx == "test"
    lines = text.splitlines()
    try:
        parser = _get_ts_parser(kind)
        tree = parser.parse(text.encode("utf-8", errors="replace"))
    except Exception:
        return

    seen: set[str] = {f.id for f in out}

    def _emit(f: SecurityFinding) -> None:
        if len(out) >= _MAX_TAINT_FINDINGS or f.id in seen:
            return
        seen.add(f.id)
        out.append(f)

    # Collect variables directly assigned from req.body / req.query / req.params / searchParams.get
    taint_src_re = re.compile(r"\b(?:req(?:uest)?\.(?:body|query|params|headers|cookies)|searchParams\.get\s*\()")
    tainted_vars: dict[str, str] = {}
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        nt = node.type
        if nt == "variable_declarator":
            name_n = node.child_by_field_name("name")
            val_n = node.child_by_field_name("value")
            if name_n is not None and val_n is not None:
                vtxt = val_n.text.decode("utf-8", errors="ignore")
                if taint_src_re.search(vtxt):
                    ntxt = name_n.text.decode("utf-8", errors="ignore")
                    for ident in re.findall(r"[A-Za-z_$][A-Za-z0-9_$]*", ntxt):
                        tainted_vars[ident] = f"source({vtxt[:48]})"
        for ch in reversed(node.children):
            stack.append(ch)

    def _is_tainted_text(txt: str) -> str | None:
        if taint_src_re.search(txt):
            return f"source({txt.strip()[:48]})"
        for vname, origin in tainted_vars.items():
            if re.search(rf"\b{re.escape(vname)}\b", txt):
                return origin
        return None

    stack = [tree.root_node]
    while stack and len(out) < _MAX_TAINT_FINDINGS:
        node = stack.pop()
        if node.type == "call_expression":
            ln = node.start_point[0] + 1
            fn = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            if fn is not None and args is not None:
                ftxt = fn.text.decode("utf-8", errors="ignore")
                atxt = args.text.decode("utf-8", errors="ignore")
                snip = lines[ln - 1].strip()[:160] if 1 <= ln <= len(lines) else ""

                # Express route without auth middleware: app.post('/admin', (req,res) => ...)
                m_rt = re.match(r"^(?:app|router)\.(post|put|delete|patch)$", ftxt)
                if m_rt and not is_test:
                    nargs = args.named_children
                    if len(nargs) == 2:
                        rpath = nargs[0].text.decode("utf-8", errors="ignore").strip("'\"`").lower()
                        if not any(p in rpath for p in _PUBLIC_ROUTE_HINTS) and any(s in rpath for s in _SENSITIVE_ROUTE_HINTS):
                            _emit(
                                SecurityFinding(
                                    id=_fid("API-JS-MISSING-AUTH", rel, ln),
                                    rule_id="API-JS-MISSING-AUTH",
                                    category="api",
                                    severity=Severity.HIGH,
                                    confidence=Confidence.MEDIUM,
                                    title=f"Express route '{m_rt.group(1).upper()} {rpath}' has no auth middleware",
                                    description="Mutating sensitive Express/Router handler takes only (path, handler) with no inline auth middleware.",
                                    remediation="Add authentication/authorization middleware before the route handler or confirm router-level auth applies.",
                                    file=rel,
                                    line=ln,
                                    cwe="CWE-862",
                                    owasp="A01:2021-Broken Access Control",
                                    snippet=snip,
                                    context=ctx,
                                    verification="ast_taint",
                                )
                            )

                sink_checks: list[tuple[str, str, str, Severity, str, str]] = []
                if re.search(r"\.(?:query|execute)$", ftxt) and ("`" in atxt and "${" in atxt or "+" in atxt):
                    sink_checks.append(("TAINT-JS-SQLI", "CWE-89", "A03:2021-Injection", Severity.CRITICAL, "SQL injection via tainted template/concat query", "Use parameterized queries ($1, ?) instead of interpolating input into SQL."))
                elif ftxt.endswith(("child_process.exec", "child_process.execSync")) or ftxt in {"exec", "execSync"}:
                    sink_checks.append(("TAINT-JS-CMDI", "CWE-78", "A03:2021-Injection", Severity.CRITICAL, "Command injection via tainted exec()", "Use execFile()/spawn() with an argument array and shell: false."))
                elif ftxt in {"fetch", "axios.get", "axios.post", "axios.put", "axios.delete"}:
                    sink_checks.append(("TAINT-JS-SSRF", "CWE-918", "A10:2021-Server-Side Request Forgery", Severity.HIGH, "SSRF via tainted outbound fetch/axios URL", "Validate scheme/host against an allowlist and block private/metadata IP ranges."))
                elif ftxt.endswith(("fs.readFile", "fs.readFileSync", "fs.writeFile", "fs.writeFileSync", "res.sendFile")):
                    sink_checks.append(("TAINT-JS-PATH", "CWE-22", "A01:2021-Broken Access Control", Severity.HIGH, "Path traversal via tainted file path", "Resolve with path.resolve() and verify prefix containment inside a fixed base directory."))
                elif ftxt == "res.redirect":
                    sink_checks.append(("TAINT-JS-REDIRECT", "CWE-601", "A01:2021-Broken Access Control", Severity.MEDIUM, "Open redirect via tainted res.redirect()", "Restrict redirect targets to relative paths or allowlisted origins."))
                elif ftxt == "res.send" and ("<" in atxt and ("${" in atxt or "+" in atxt)):
                    sink_checks.append(("TAINT-JS-XSS", "CWE-79", "A03:2021-Injection", Severity.HIGH, "Reflected XSS via tainted HTML in res.send()", "Escape dynamic values or render through an auto-escaping template engine."))

                for rid, cwe, owasp, sev, title, rem in sink_checks:
                    tsrc = _is_tainted_text(atxt)
                    if tsrc:
                        _emit(
                            SecurityFinding(
                                id=_fid(rid, rel, ln),
                                rule_id=rid,
                                category="taint",
                                severity=Severity.LOW if is_test else sev,
                                confidence=Confidence.LOW if is_test else Confidence.HIGH,
                                title=title,
                                description=f"Tainted input ({tsrc}) flows into '{ftxt}()' without sanitization.",
                                remediation=rem,
                                file=rel,
                                line=ln,
                                cwe=cwe,
                                owasp=owasp,
                                snippet=snip,
                                context=ctx,
                                call_chain=[f"{rel}:{ln} -> {tsrc}", f"{rel}:{ln} -> sink({ftxt})"],
                                data_flow=f"{tsrc} -> {ftxt}()",
                                verification="ast_taint",
                            )
                        )
        for ch in reversed(node.children):
            stack.append(ch)


def _audit_ai_agent_configs(root: Path, files: list[Path], out: list[SecurityFinding]) -> None:
    """NVIDIA SkillSpector-inspired static audit of MCP configs and AI agent skill/rule files."""
    resolved_root = root.resolve(strict=False)
    for fp in files:
        if len(out) >= _MAX_TAINT_FINDINGS:
            return
        name_low = fp.name.lower()
        rel = fp.resolve(strict=False).relative_to(resolved_root).as_posix()
        low_rel = rel.lower()
        is_mcp = "mcp_config" in name_low and name_low.endswith(".json")
        is_skill = name_low == "skill.md" or ".agents/" in low_rel
        if not (is_mcp or is_skill):
            continue
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if is_mcp:
            try:
                cfg = json.loads(text)
            except ValueError:
                continue
            servers = cfg.get("mcpServers") if isinstance(cfg, dict) else None
            if isinstance(servers, dict):
                for sname, sdef in servers.items():
                    if not isinstance(sdef, dict):
                        continue
                    args = sdef.get("args") or []
                    if isinstance(args, list) and any(isinstance(a, str) and "@latest" in a for a in args):
                        out.append(
                            SecurityFinding(
                                id=_fid("MCP-UNPINNED-PKG", rel, 1),
                                rule_id="MCP-UNPINNED-PKG",
                                category="iac",
                                severity=Severity.MEDIUM,
                                confidence=Confidence.HIGH,
                                title=f"MCP server '{sname}' uses unpinned @latest package",
                                description="Running unpinned @latest MCP packages allows silent upstream supply-chain changes.",
                                remediation="Pin the exact package version in mcp_config.json.",
                                file=rel,
                                line=1,
                                cwe="CWE-829",
                                owasp="A08:2021-Software and Data Integrity Failures",
                                snippet=f"{sname}: args contain @latest",
                                context="ci",
                                verification="ast_taint",
                            )
                        )
        elif is_skill:
            m = _PROMPT_INJECTION_RE.search(text)
            if m:
                out.append(
                    SecurityFinding(
                        id=_fid("AI-SKILL-SUSPICIOUS", rel, 1),
                        rule_id="AI-SKILL-SUSPICIOUS",
                        category="iac",
                        severity=Severity.HIGH,
                        confidence=Confidence.MEDIUM,
                        title="Suspicious instruction-override or curl-pipe pattern in AI skill/rule file",
                        description="Skill or rule file contains text resembling prompt injection or remote script execution.",
                        remediation="Inspect the skill file carefully before loading it into an agent.",
                        file=rel,
                        line=1,
                        cwe="CWE-94",
                        owasp="LLM01:Prompt Injection",
                        snippet=m.group(0)[:120],
                        context="ci",
                        verification="ast_taint",
                    )
                )


def _run_optional_external_scanners(root: Path, out: list[SecurityFinding]) -> None:
    """Leverage locally installed Bandit (Python AST) and Gitleaks (--redact) when available — never required."""
    seen = {(f.file, f.line, f.rule_id) for f in out}

    bandit = shutil.which("bandit")
    if bandit:
        with contextlib.suppress(Exception):
            excludes = ",".join(str(root / d) for d in (".venv", "venv", "node_modules", ".git", "tests", "dist", "build"))
            proc = subprocess.run(  # noqa: S603 - vetted optional local static analyzer
                [bandit, "-r", str(root), "-x", excludes, "-f", "json", "-q", "-ll", "-ii"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if proc.stdout.strip():
                data = json.loads(proc.stdout)
                for r in (data.get("results") or [])[:40]:
                    fn = str(r.get("filename") or "")
                    try:
                        rel = Path(fn).resolve(strict=False).relative_to(root.resolve(strict=False)).as_posix()
                    except ValueError:
                        continue
                    ln = int(r.get("line_number") or 0) or None
                    rid = f"BANDIT-{r.get('test_id', 'UNKNOWN')}"
                    if (rel, ln, rid) in seen or len(out) >= _MAX_TAINT_FINDINGS:
                        continue
                    seen.add((rel, ln, rid))
                    sev_raw = str(r.get("issue_severity") or "MEDIUM").lower()
                    sev = Severity.HIGH if sev_raw == "high" else (Severity.MEDIUM if sev_raw == "medium" else Severity.LOW)
                    cwe_id = (r.get("issue_cwe") or {}).get("id")
                    out.append(
                        SecurityFinding(
                            id=_fid(rid, rel, ln),
                            rule_id=rid,
                            category="sast",
                            severity=sev,
                            confidence=Confidence.HIGH,
                            title=str(r.get("issue_text") or rid)[:160],
                            description=f"Reported by local Bandit ({r.get('test_name', '')}).",
                            remediation="Review flagged line and follow Bandit/CWE remediation guidance.",
                            file=rel,
                            line=ln,
                            cwe=f"CWE-{cwe_id}" if cwe_id else None,
                            snippet=str(r.get("code") or "").strip().splitlines()[0][:140] if r.get("code") else "",
                            context=_classify_context(rel),
                            verification="external_tool",
                        )
                    )

    gitleaks = shutil.which("gitleaks")
    if gitleaks:
        with contextlib.suppress(Exception):
            proc = subprocess.run(  # noqa: S603 - vetted optional local secret scanner with --redact
                [gitleaks, "dir", str(root), "--report-format", "json", "--report-path", "-", "--redact", "--no-banner", "--max-target-megabytes", "2"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if proc.stdout.strip().startswith("["):
                resolved_root = root.resolve(strict=False)
                for r in json.loads(proc.stdout)[:30]:
                    raw_file = str(r.get("File") or "")
                    try:
                        rel = Path(raw_file).resolve(strict=False).relative_to(resolved_root).as_posix()
                    except ValueError:
                        rel = raw_file.replace("\\", "/")
                    ln = int(r.get("StartLine") or 0) or None
                    rid = f"GITLEAKS-{r.get('RuleID', 'SECRET')}"
                    if (rel, ln, rid) in seen or len(out) >= _MAX_TAINT_FINDINGS:
                        continue
                    seen.add((rel, ln, rid))
                    out.append(
                        SecurityFinding(
                            id=_fid(rid, rel, ln),
                            rule_id=rid,
                            category="secret",
                            severity=Severity.CRITICAL,
                            confidence=Confidence.HIGH,
                            title=f"Secret detected by Gitleaks ({r.get('Description') or r.get('RuleID')})"[:160],
                            description="Potential hardcoded secret reported by local Gitleaks (value redacted).",
                            remediation="Remove the secret from source/history, load via environment or secret manager, and rotate immediately.",
                            file=rel,
                            line=ln,
                            cwe="CWE-798",
                            owasp="A07:2021-Identification and Authentication Failures",
                            snippet="REDACTED by gitleaks --redact",
                            context=_classify_context(rel),
                            verification="external_tool",
                        )
                    )


def run_taint_and_api_audit(
    root: Path,
    files: list[Path],
    *,
    existing_findings: list[SecurityFinding] | None = None,
    use_external_tools: bool = True,
) -> list[SecurityFinding]:
    """Run cross-function Python AST taint, JS/TS tree-sitter taint, API auth/leak checks, MCP/skill checks, and optional Bandit/Gitleaks."""
    findings: list[SecurityFinding] = []
    parsed_py: list[tuple[str, str, list[str], ast.Module]] = []
    resolved_root = root.resolve(strict=False)

    for fp in files:
        try:
            if fp.stat().st_size > _MAX_FILE_BYTES:
                continue
            rel = fp.resolve(strict=False).relative_to(resolved_root).as_posix()
        except OSError:
            continue
        ext = fp.suffix.lower()
        if ext == ".py":
            try:
                text = fp.read_text(encoding="utf-8", errors="replace")
                tree = ast.parse(text, filename=rel)
            except (OSError, SyntaxError):
                continue
            parsed_py.append((rel, _classify_context(rel), text.splitlines(), tree))
        elif ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            try:
                text = fp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            _audit_js_ts_taint(rel, text, findings)

    if parsed_py:
        _audit_python_trees(parsed_py, findings)

    _audit_ai_agent_configs(root, files, findings)

    if use_external_tools and existing_findings is not None:
        # Run local Bandit/Gitleaks only when installed; never emit raw secrets
        merged_tmp = list(existing_findings) + findings
        ext_out: list[SecurityFinding] = []
        _run_optional_external_scanners(root, ext_out)
        existing_keys = {(f.file, f.line, f.rule_id) for f in merged_tmp}
        for ef in ext_out:
            if (ef.file, ef.line, ef.rule_id) not in existing_keys:
                findings.append(ef)
    elif use_external_tools:
        _run_optional_external_scanners(root, findings)

    return findings
