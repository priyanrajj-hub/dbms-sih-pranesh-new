"""Static defensive security scanner: Python AST SAST, JS/TS patterns, redacted secrets, and Dockerfile/Compose checks."""

from __future__ import annotations

import ast
import hashlib
import json
import re
from pathlib import Path

from sbomforge_core.inhouse.ast_imports import _get_ts_parser
from sbomforge_core.models import (
    SEVERITY_RANK,
    Confidence,
    SecurityFinding,
    SecuritySummary,
    Severity,
)

_MAX_FILE_BYTES = 512 * 1024
_MAX_FINDINGS = 250
_JS_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
_TEXT_SECRET_EXTS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".java", ".rb",
    ".php", ".rs", ".cs", ".kt", ".kts", ".scala", ".swift", ".tf", ".conf",
    ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".sh", ".bash",
    ".env", ".properties", ".xml", ".sql",
}
_SKIP_SECRET_FILENAMES = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "uv.lock", "poetry.lock", "pipfile.lock", "cargo.lock", "composer.lock", "gemfile.lock", "requirements.lock"}
_PLACEHOLDER_MARKERS = ("example", "placeholder", "change-me", "changeme", "your-", "your_", "dummy", "sample", "replace", "xxxx", "todo", "test-secret", "mock", "localhost", "<")

# High-signal secret regexes (values are ALWAYS redacted before returning)
_SECRET_PATTERNS: list[tuple[str, str, Severity, re.Pattern[str]]] = [
    ("SEC-AWS-KEY", "AWS Access Key ID", Severity.CRITICAL, re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("SEC-GH-TOKEN", "GitHub personal access token", Severity.CRITICAL, re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("SEC-OPENAI-KEY", "OpenAI/compatible API key", Severity.CRITICAL, re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{32,})\b")),
    ("SEC-GOOGLE-KEY", "Google / Gemini API key", Severity.CRITICAL, re.compile(r"\b(AIza[0-9A-Za-z_-]{35}|AQ\.[0-9A-Za-z_-]{35,})\b")),
    ("SEC-STRIPE-KEY", "Stripe live API key", Severity.CRITICAL, re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{24,})\b")),
    ("SEC-HF-TOKEN", "HuggingFace access token", Severity.CRITICAL, re.compile(r"\b(hf_[A-Za-z0-9]{30,})\b")),
    ("SEC-NPM-TOKEN", "npm automation/publish token", Severity.CRITICAL, re.compile(r"\b(npm_[A-Za-z0-9]{36})\b")),
    ("SEC-SENDGRID-KEY", "SendGrid API key", Severity.CRITICAL, re.compile(r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b")),
    ("SEC-SLACK-TOKEN", "Slack API token", Severity.HIGH, re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{16,})\b")),
    ("SEC-PRIVATE-KEY", "Embedded private cryptographic key", Severity.CRITICAL, re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)")),
    ("SEC-DB-URI", "Database URI with inline credentials", Severity.HIGH, re.compile(r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/\"']+:[^@\s\"']+@[^/\s\"']+)")),
]

_JS_PATTERNS: list[tuple[str, str, Severity, str, str, str, re.Pattern[str]]] = [
    (
        "JS-DANGEROUS-HTML",
        "Potential XSS via dangerouslySetInnerHTML",
        Severity.HIGH,
        "CWE-79",
        "A03:2021-Injection",
        "Avoid injecting raw HTML; sanitize strictly with DOMPurify or render JSX elements directly.",
        re.compile(r"dangerouslySetInnerHTML\s*="),
    ),
    (
        "JS-INNERHTML",
        "Potential XSS via innerHTML/outerHTML assignment",
        Severity.HIGH,
        "CWE-79",
        "A03:2021-Injection",
        "Use textContent or safe DOM APIs instead of raw innerHTML/outerHTML assignment.",
        re.compile(r"\.(?:innerHTML|outerHTML)\s*="),
    ),
    (
        "JS-DOC-WRITE",
        "Potential XSS via document.write()",
        Severity.MEDIUM,
        "CWE-79",
        "A03:2021-Injection",
        "Replace document.write() with safe DOM manipulation methods.",
        re.compile(r"\bdocument\.write\s*\("),
    ),
    (
        "JS-EVAL",
        "Dynamic code execution via eval() or new Function()",
        Severity.HIGH,
        "CWE-95",
        "A03:2021-Injection",
        "Eliminate eval() and new Function(); parse structured data with JSON.parse().",
        re.compile(r"\b(?:eval|Function)\s*\("),
    ),
    (
        "JS-CHILD-EXEC",
        "Shell execution via child_process.exec()",
        Severity.HIGH,
        "CWE-78",
        "A03:2021-Injection",
        "Prefer execFile()/spawn() with an explicit argument array and shell: false.",
        re.compile(r"\bchild_process\.(?:exec|execSync)\s*\("),
    ),
    (
        "JS-TLS-OFF",
        "TLS certificate verification disabled",
        Severity.HIGH,
        "CWE-295",
        "A02:2021-Cryptographic Failures",
        "Remove rejectUnauthorized: false and configure proper CA trust bundles.",
        re.compile(r"rejectUnauthorized\s*:\s*false"),
    ),
    (
        "JS-LOCALSTORAGE-TOKEN",
        "Auth token stored in localStorage",
        Severity.MEDIUM,
        "CWE-922",
        "A04:2021-Insecure Design",
        "Store session tokens in HttpOnly, Secure, SameSite cookies instead of localStorage where possible.",
        re.compile(r"localStorage\.setItem\s*\(\s*['\"][^'\"]*(?:token|jwt|auth|secret|apikey|api_key)[^'\"]*['\"]", re.IGNORECASE),
    ),
]

_SECRET_VAR_RE = re.compile(r"(?:^|_)(?:secret|secret_key|jwt_secret|password|passwd|api_key|apikey|access_token|private_key)(?:$|_)", re.IGNORECASE)
_SQL_METHODS = {"execute", "executemany", "raw"}
_WEAK_HASHES = {"md5", "sha1"}
_DANGEROUS_XML_MODULES = {"xml.etree.ElementTree", "xml.dom.minidom", "xml.dom.pulldom", "xml.sax", "xml.etree.cElementTree"}


def _redact(value: str) -> str:
    clean = value.strip()
    if len(clean) <= 8:
        return f"*** (len={len(clean)})"
    return f"{clean[:4]}***{clean[-2:]} (len={len(clean)})"


def _finding_id(rule_id: str, rel: str, line: int | None) -> str:
    h = hashlib.sha256(f"{rule_id}:{rel}:{line or 0}".encode()).hexdigest()[:10]
    return f"{rule_id}-{h}"


def _is_test_or_example(rel: str) -> bool:
    low = rel.lower()
    name = Path(low).name
    return (
        "/tests/" in f"/{low}"
        or "/test/" in f"/{low}"
        or "/fixtures/" in f"/{low}"
        or name.startswith("test_")
        or ".test." in name
        or ".spec." in name
        or low.endswith((".example", ".sample", ".md"))
    )


def _classify_context(rel: str) -> str:
    low = rel.lower().replace("\\", "/")
    wrapped = f"/{low}"
    if _is_test_or_example(rel):
        return "test"
    if "/alembic/versions/" in wrapped or "/migrations/" in wrapped or "/db/migrate/" in wrapped:
        return "migration"
    if ".github/workflows/" in low or low.endswith(".gitlab-ci.yml") or Path(low).name == "jenkinsfile":
        return "ci"
    name = Path(low).name
    if name == "dockerfile" or name.startswith("dockerfile.") or (name.startswith("docker-compose") and name.endswith((".yml", ".yaml"))):
        return "container"
    if low.endswith(".tf") or (name.startswith("nginx") and name.endswith(".conf")):
        return "iac"
    return "production"


def _is_comment_line(ext: str, line: str) -> bool:
    s = line.strip()
    if not s:
        return True
    if ext in {".go", ".java", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".rs", ".cs", ".kt", ".kts", ".scala", ".swift", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
        return s.startswith(("//", "/*", "*"))
    if ext in {".sh", ".bash", ".rb", ".tf", ".conf"}:
        return s.startswith("#")
    if ext == ".php":
        return s.startswith(("//", "#", "/*", "*"))
    if ext == ".sql":
        return s.startswith(("--", "/*", "*"))
    return False


def _is_placeholder(val: str) -> bool:
    low = val.strip().lower()
    if len(low) < 8:
        return True
    return any(m in low for m in _PLACEHOLDER_MARKERS)


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _scan_python_ast(rel: str, text: str, lines: list[str], out: list[SecurityFinding]) -> None:
    try:
        tree = ast.parse(text, filename=rel)
    except SyntaxError:
        return
    is_test = _is_test_or_example(rel)
    ctx = _classify_context(rel)

    def _snip(lineno: int | None) -> str:
        if lineno and 1 <= lineno <= len(lines):
            return lines[lineno - 1].strip()[:140]
        return ""

    def _add(
        rule_id: str,
        severity: Severity,
        title: str,
        desc: str,
        rem: str,
        lineno: int | None,
        cwe: str,
        owasp: str,
        conf: Confidence = Confidence.HIGH,
        snippet: str | None = None,
    ) -> None:
        if len(out) >= _MAX_FINDINGS:
            return
        eff_conf = Confidence.LOW if (is_test or (ctx == "migration" and rule_id == "PY-SQL-INTERP")) else conf
        eff_desc = desc
        if ctx == "migration" and rule_id == "PY-SQL-INTERP":
            eff_desc += " Note: located in a database migration script — verify whether any value is untrusted."
        out.append(
            SecurityFinding(
                id=_finding_id(rule_id, rel, lineno),
                rule_id=rule_id,
                category="sast",
                severity=severity,
                confidence=eff_conf,
                title=title,
                description=eff_desc,
                remediation=rem,
                file=rel,
                line=lineno,
                cwe=cwe,
                owasp=owasp,
                snippet=snippet if snippet is not None else _snip(lineno),
                context=ctx,
            )
        )

    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            mod = getattr(node, "module", "") or ""
            names = [a.name for a in node.names]
            if mod in _DANGEROUS_XML_MODULES or any(n in _DANGEROUS_XML_MODULES for n in names):
                _add(
                    "PY-UNSAFE-XML",
                    Severity.MEDIUM,
                    "Potentially unsafe XML parser import",
                    "Standard library XML parsers can be vulnerable to entity expansion (XXE/billion laughs) on untrusted input.",
                    "Use defusedxml.ElementTree (or lxml with resolve_entities=False) for untrusted XML.",
                    node.lineno,
                    "CWE-611",
                    "A05:2021-Security Misconfiguration",
                )

        elif isinstance(node, ast.Call):
            cname = _call_name(node.func)
            kws = {kw.arg: kw.value for kw in node.keywords if kw.arg}

            if cname in {"os.system", "os.popen"}:
                _add(
                    "PY-OS-SYSTEM",
                    Severity.HIGH,
                    "OS command execution via shell",
                    f"Calling {cname} invokes a shell and risks command injection if any argument is untrusted.",
                    "Use subprocess.run([...], shell=False) with a validated argument list.",
                    node.lineno,
                    "CWE-78",
                    "A03:2021-Injection",
                )
            elif cname.startswith("subprocess.") and isinstance(kws.get("shell"), ast.Constant) and kws["shell"].value is True:
                _add(
                    "PY-SUBPROCESS-SHELL",
                    Severity.HIGH,
                    "subprocess call with shell=True",
                    "Passing shell=True to subprocess enables shell metacharacter injection.",
                    "Set shell=False and pass command arguments as a list.",
                    node.lineno,
                    "CWE-78",
                    "A03:2021-Injection",
                )
            elif cname in {"eval", "exec"}:
                _add(
                    "PY-EVAL-EXEC",
                    Severity.HIGH,
                    f"Dynamic code execution via {cname}()",
                    f"Calling {cname}() executes arbitrary Python code and can lead to RCE on untrusted input.",
                    "Replace with ast.literal_eval(), explicit dispatch maps, or JSON parsing.",
                    node.lineno,
                    "CWE-94",
                    "A03:2021-Injection",
                )
            elif cname in {"pickle.load", "pickle.loads", "marshal.load", "marshal.loads", "shelve.open"}:
                _add(
                    "PY-UNSAFE-DESER",
                    Severity.HIGH,
                    f"Unsafe deserialization via {cname}",
                    "Deserializing untrusted pickle/marshal/shelve streams enables arbitrary code execution.",
                    "Use JSON, MessagePack, or strict Pydantic schema validation instead.",
                    node.lineno,
                    "CWE-502",
                    "A08:2021-Software and Data Integrity Failures",
                )
            elif cname == "yaml.load" and "Loader" not in kws:
                _add(
                    "PY-YAML-LOAD",
                    Severity.HIGH,
                    "yaml.load() without SafeLoader",
                    "Calling yaml.load() without SafeLoader allows arbitrary object instantiation.",
                    "Use yaml.safe_load() instead.",
                    node.lineno,
                    "CWE-502",
                    "A08:2021-Software and Data Integrity Failures",
                )
            elif cname.split(".")[-1] in _WEAK_HASHES and (cname.startswith("hashlib.") or cname in _WEAK_HASHES):
                uf = kws.get("usedforsecurity")
                if not (isinstance(uf, ast.Constant) and uf.value is False):
                    _add(
                        "PY-WEAK-HASH",
                        Severity.MEDIUM,
                        f"Weak cryptographic hash ({cname})",
                        "MD5 and SHA-1 are collision-prone and unsafe for passwords, signatures, or integrity security checks.",
                        "Use SHA-256/SHA-512 for integrity, or bcrypt/Argon2 for passwords (pass usedforsecurity=False only for non-security checksums).",
                        node.lineno,
                        "CWE-327",
                        "A02:2021-Cryptographic Failures",
                    )
            elif cname.endswith(("requests.get", "requests.post", "requests.put", "requests.delete", "httpx.get", "httpx.post", "httpx.Client", "httpx.AsyncClient")):
                ver = kws.get("verify")
                if isinstance(ver, ast.Constant) and ver.value is False:
                    _add(
                        "PY-TLS-DISABLED",
                        Severity.HIGH,
                        "TLS certificate verification disabled (verify=False)",
                        "Disabling TLS verification exposes outbound calls to MITM interception.",
                        "Remove verify=False and supply a valid CA bundle if needed.",
                        node.lineno,
                        "CWE-295",
                        "A02:2021-Cryptographic Failures",
                    )
            elif cname.endswith("add_middleware") and node.args and _call_name(node.args[0]) == "CORSMiddleware":
                origins = kws.get("allow_origins")
                creds = kws.get("allow_credentials")
                wildcard = isinstance(origins, ast.List) and any(
                    isinstance(e, ast.Constant) and e.value == "*" for e in origins.elts
                )
                if wildcard and isinstance(creds, ast.Constant) and creds.value is True:
                    _add(
                        "PY-CORS-WILDCARD-CREDS",
                        Severity.HIGH,
                        "Permissive CORS wildcard combined with allow_credentials=True",
                        "Allowing '*' origins with credentials enables cross-origin data exposure.",
                        "Replace '*' with an explicit allowlist of trusted origins.",
                        node.lineno,
                        "CWE-942",
                        "A05:2021-Security Misconfiguration",
                    )
            elif cname.endswith("zipfile.ZipFile.extractall") or cname.endswith(".extractall"):
                _add(
                    "PY-ARCHIVE-EXTRACTALL",
                    Severity.MEDIUM,
                    "Unvalidated archive extraction (.extractall)",
                    "Calling extractall() on untrusted archives risks path traversal (zip-slip/tar-slip).",
                    "Validate every member path resolves inside the target directory and reject symlinks before extracting.",
                    node.lineno,
                    "CWE-22",
                    "A01:2021-Broken Access Control",
                    Confidence.MEDIUM,
                )
            elif (cname.split(".")[-1] in _SQL_METHODS or cname == "text") and node.args:
                arg0 = node.args[0]
                is_dyn = isinstance(arg0, (ast.JoinedStr, ast.BinOp)) or (
                    isinstance(arg0, ast.Call) and _call_name(arg0.func).endswith(".format")
                )
                if is_dyn:
                    _add(
                        "PY-SQL-INTERP",
                        Severity.HIGH,
                        "Potential SQL injection via dynamic query string",
                        f"String interpolation/concatenation passed directly to {cname}().",
                        "Use parameterized queries / bound parameters instead of formatting SQL strings.",
                        node.lineno,
                        "CWE-89",
                        "A03:2021-Injection",
                        Confidence.MEDIUM,
                    )
            elif cname in {"app.run", "uvicorn.run"} and isinstance(kws.get("debug"), ast.Constant) and kws["debug"].value is True:
                _add(
                    "PY-DEBUG-TRUE",
                    Severity.MEDIUM,
                    "Application debug mode enabled",
                    "Running with debug=True can expose tracebacks, secrets, or interactive debuggers.",
                    "Disable debug mode in production and drive it strictly from non-prod config.",
                    node.lineno,
                    "CWE-489",
                    "A05:2021-Security Misconfiguration",
                )

        elif isinstance(node, ast.Assign):
            for tgt in node.targets:
                if (
                    isinstance(tgt, ast.Name)
                    and _SECRET_VAR_RE.search(tgt.id)
                    and isinstance(node.value, ast.Constant)
                    and isinstance(node.value.value, str)
                ):
                    val = node.value.value
                    if not _is_placeholder(val) and not is_test:
                        _add(
                            "PY-HARDCODED-SECRET",
                            Severity.HIGH,
                            f"Possible hardcoded secret assigned to '{tgt.id}'",
                            "Credentials or signing keys hardcoded in source code risk exposure via VCS and container images.",
                            "Load secrets from environment variables or a secret manager and rotate any exposed value.",
                            node.lineno,
                            "CWE-798",
                            "A07:2021-Identification and Authentication Failures",
                            Confidence.MEDIUM,
                            snippet=f"{tgt.id} = '{_redact(val)}'",
                        )


def _scan_js(rel: str, text: str, out: list[SecurityFinding]) -> None:
    """AST-based JS/TS/TSX scanner via tree-sitter (ignores comments and string literals)."""
    is_test = _is_test_or_example(rel)
    ctx = _classify_context(rel)
    ext = Path(rel).suffix.lower()
    kind = "tsx" if ext == ".tsx" else ("ts" if ext in {".ts", ".mts", ".cts"} else "js")
    lines = text.splitlines()
    seen: set[tuple[str, int]] = set()

    def _emit(rule_id: str, title: str, sev: Severity, cwe: str, owasp: str, rem: str, line_no: int) -> None:
        if len(out) >= _MAX_FINDINGS or (rule_id, line_no) in seen:
            return
        seen.add((rule_id, line_no))
        snippet = lines[line_no - 1].strip()[:140] if 1 <= line_no <= len(lines) else ""
        out.append(
            SecurityFinding(
                id=_finding_id(rule_id, rel, line_no),
                rule_id=rule_id,
                category="sast",
                severity=sev,
                confidence=Confidence.LOW if is_test else Confidence.HIGH,
                title=title,
                description=f"AST-verified security pattern on line {line_no} of {rel}.",
                remediation=rem,
                file=rel,
                line=line_no,
                cwe=cwe,
                owasp=owasp,
                snippet=snippet,
                context=ctx,
            )
        )

    try:
        parser = _get_ts_parser(kind)
        tree = parser.parse(text.encode("utf-8", errors="replace"))
    except Exception:
        # Safe fallback to comment-filtered regex if parser fails
        for idx, line in enumerate(lines, start=1):
            if _is_comment_line(ext, line):
                continue
            for rule_id, title, sev, cwe, owasp, rem, pat in _JS_PATTERNS:
                if pat.search(line):
                    _emit(rule_id, title, sev, cwe, owasp, rem, idx)
        return

    stack = [tree.root_node]
    while stack and len(out) < _MAX_FINDINGS:
        node = stack.pop()
        nt = node.type
        ln = node.start_point[0] + 1
        if nt == "jsx_attribute":
            attr_name = node.children[0].text.decode("utf-8", errors="ignore") if node.children else ""
            if attr_name == "dangerouslySetInnerHTML":
                _emit("JS-DANGEROUS-HTML", "Potential XSS via dangerouslySetInnerHTML", Severity.HIGH, "CWE-79", "A03:2021-Injection", "Avoid injecting raw HTML; sanitize strictly with DOMPurify or render JSX directly.", ln)
        elif nt == "assignment_expression":
            left = node.child_by_field_name("left")
            if left is not None and left.type == "member_expression":
                prop = left.child_by_field_name("property")
                prop_txt = prop.text.decode("utf-8", errors="ignore") if prop is not None else ""
                if prop_txt in {"innerHTML", "outerHTML"}:
                    _emit("JS-INNERHTML", "Potential XSS via innerHTML/outerHTML assignment", Severity.HIGH, "CWE-79", "A03:2021-Injection", "Use textContent or safe DOM APIs instead of raw innerHTML/outerHTML assignment.", ln)
        elif nt == "call_expression":
            fn = node.child_by_field_name("function")
            if fn is not None:
                ftxt = fn.text.decode("utf-8", errors="ignore")
                if ftxt == "eval":
                    _emit("JS-EVAL", "Dynamic code execution via eval()", Severity.HIGH, "CWE-95", "A03:2021-Injection", "Eliminate eval(); parse structured data with JSON.parse().", ln)
                elif ftxt == "document.write":
                    _emit("JS-DOC-WRITE", "Potential XSS via document.write()", Severity.MEDIUM, "CWE-79", "A03:2021-Injection", "Replace document.write() with safe DOM manipulation methods.", ln)
                elif ftxt.endswith(("child_process.exec", "child_process.execSync")):
                    _emit("JS-CHILD-EXEC", "Shell execution via child_process.exec()", Severity.HIGH, "CWE-78", "A03:2021-Injection", "Prefer execFile()/spawn() with an explicit argument array and shell: false.", ln)
                elif ftxt == "localStorage.setItem":
                    args = node.child_by_field_name("arguments")
                    if args is not None and args.named_children:
                        k0 = args.named_children[0].text.decode("utf-8", errors="ignore")
                        if re.search(r"token|jwt|auth|secret|apikey|api_key", k0, re.IGNORECASE):
                            _emit("JS-LOCALSTORAGE-TOKEN", "Auth token stored in localStorage", Severity.MEDIUM, "CWE-922", "A04:2021-Insecure Design", "Store session tokens in HttpOnly, Secure, SameSite cookies instead of localStorage where possible.", ln)
        elif nt == "new_expression":
            ctor = node.child_by_field_name("constructor")
            if ctor is not None and ctor.text.decode("utf-8", errors="ignore") == "Function":
                _emit("JS-EVAL", "Dynamic code execution via new Function()", Severity.HIGH, "CWE-95", "A03:2021-Injection", "Eliminate new Function(); use explicit dispatch maps or JSON.parse().", ln)
        elif nt == "pair":
            key_node = node.child_by_field_name("key")
            val_node = node.child_by_field_name("value")
            if key_node is not None and val_node is not None:
                ktxt = key_node.text.decode("utf-8", errors="ignore").strip("'\"")
                vtxt = val_node.text.decode("utf-8", errors="ignore")
                if ktxt == "rejectUnauthorized" and vtxt == "false":
                    _emit("JS-TLS-OFF", "TLS certificate verification disabled", Severity.HIGH, "CWE-295", "A02:2021-Cryptographic Failures", "Remove rejectUnauthorized: false and configure proper CA trust bundles.", ln)
        for ch in reversed(node.children):
            stack.append(ch)


def _scan_secrets(rel: str, text: str, out: list[SecurityFinding]) -> None:
    if Path(rel).name.lower() in _SKIP_SECRET_FILENAMES or rel.lower().endswith(".example"):
        return
    is_test = _is_test_or_example(rel)
    for idx, line in enumerate(text.splitlines(), start=1):
        if len(out) >= _MAX_FINDINGS:
            return
        for rule_id, title, sev, pat in _SECRET_PATTERNS:
            m = pat.search(line)
            if not m:
                continue
            secret_val = m.group(1)
            if rule_id == "SEC-DB-URI":
                if _is_placeholder(secret_val) or "${" in secret_val:
                    continue
                if any(p in secret_val.lower() for p in (":postgres@", ":password@", ":admin@", ":placewise@")):
                    pass
            elif _is_placeholder(secret_val):
                continue
            out.append(
                SecurityFinding(
                    id=_finding_id(rule_id, rel, idx),
                    rule_id=rule_id,
                    category="secret",
                    severity=sev,
                    confidence=Confidence.LOW if is_test else Confidence.HIGH,
                    title=title,
                    description="Potential credential or private key committed to the repository (value redacted).",
                    remediation="Remove the secret from source and git history, load it from environment/secret storage, and rotate it immediately.",
                    file=rel,
                    line=idx,
                    cwe="CWE-798",
                    owasp="A07:2021-Identification and Authentication Failures",
                    snippet=f"REDACTED: {_redact(secret_val)}",
                )
            )


def _scan_dockerfile(rel: str, text: str, out: list[SecurityFinding]) -> None:
    has_user = False
    last_user_root = False
    for idx, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        up = line.upper()
        if up.startswith("FROM "):
            img = line.split(None, 1)[1].split()[0]
            if ":" not in img.split("/")[-1] or img.endswith(":latest"):
                out.append(
                    SecurityFinding(
                        id=_finding_id("IAC-DOCKER-LATEST", rel, idx),
                        rule_id="IAC-DOCKER-LATEST",
                        category="iac",
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        title="Unpinned base image tag in Dockerfile",
                        description=f"Base image '{img}' omits a version pin or uses :latest, reducing reproducibility and supply-chain integrity.",
                        remediation="Pin an explicit image version tag and ideally a sha256 digest.",
                        file=rel,
                        line=idx,
                        cwe="CWE-1104",
                        owasp="A06:2021-Vulnerable and Outdated Components",
                        snippet=line[:140],
                    )
                )
        elif up.startswith("USER "):
            has_user = True
            uname = line.split(None, 1)[1].strip().split(":", 1)[0].lower()
            last_user_root = uname in {"root", "0"}
    if not has_user or last_user_root:
        out.append(
            SecurityFinding(
                id=_finding_id("IAC-DOCKER-ROOT", rel, 1),
                rule_id="IAC-DOCKER-ROOT",
                category="iac",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                title="Container runs as root user",
                description="Dockerfile does not switch to a non-root USER, expanding blast radius if the service is compromised.",
                remediation="Create a dedicated non-root user/group and add a final USER instruction.",
                file=rel,
                line=1,
                cwe="CWE-250",
                owasp="A05:2021-Security Misconfiguration",
                snippet="Missing non-root USER instruction",
            )
        )


def _scan_compose(rel: str, text: str, out: list[SecurityFinding]) -> None:
    db_port_re = re.compile(r'["\']?(?:0\.0\.0\.0:)?(\d{4,5}):(5432|3306|6379|27017)["\']?')
    weak_pw_re = re.compile(r"(POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|MYSQL_PASSWORD|REDIS_PASSWORD)\s*:\s*['\"]?(\$\{[^}]+:-[^}]+\}|[^$\s'\"]+)", re.IGNORECASE)
    for idx, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if line.startswith("#"):
            continue
        if re.search(r"\bprivileged\s*:\s*true\b", line, re.IGNORECASE):
            out.append(
                SecurityFinding(
                    id=_finding_id("IAC-COMPOSE-PRIV", rel, idx),
                    rule_id="IAC-COMPOSE-PRIV",
                    category="iac",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    title="Privileged container enabled in Docker Compose",
                    description="privileged: true grants near-host capabilities and weakens container isolation.",
                    remediation="Remove privileged: true and grant only minimal required Linux capabilities (cap_drop: ALL).",
                    file=rel,
                    line=idx,
                    cwe="CWE-250",
                    owasp="A05:2021-Security Misconfiguration",
                    snippet=line[:140],
                )
            )
        if "/var/run/docker.sock" in line:
            out.append(
                SecurityFinding(
                    id=_finding_id("IAC-DOCKER-SOCK", rel, idx),
                    rule_id="IAC-DOCKER-SOCK",
                    category="iac",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    title="Docker socket mounted into container",
                    description="Mounting /var/run/docker.sock effectively gives the container root control over the host Docker daemon.",
                    remediation="Avoid mounting docker.sock or restrict via a narrowly scoped socket proxy.",
                    file=rel,
                    line=idx,
                    cwe="CWE-732",
                    owasp="A05:2021-Security Misconfiguration",
                    snippet=line[:140],
                )
            )
        if db_port_re.search(line) and "127.0.0.1:" not in line:
            out.append(
                SecurityFinding(
                    id=_finding_id("IAC-COMPOSE-DB-BIND", rel, idx),
                    rule_id="IAC-COMPOSE-DB-BIND",
                    category="iac",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    title="Database port bound on all interfaces",
                    description="Publishing a DB port without 127.0.0.1 exposes the service beyond localhost on non-firewalled networks.",
                    remediation="Bind local development DB ports to 127.0.0.1:<host>:<container> or keep them internal to the Compose network.",
                    file=rel,
                    line=idx,
                    cwe="CWE-200",
                    owasp="A05:2021-Security Misconfiguration",
                    snippet=line[:140],
                )
            )
        mpw = weak_pw_re.search(line)
        if mpw:
            var = mpw.group(1)
            out.append(
                SecurityFinding(
                    id=_finding_id("IAC-COMPOSE-WEAK-PW", rel, idx),
                    rule_id="IAC-COMPOSE-WEAK-PW",
                    category="iac",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    title=f"Default/inline database password for {var}",
                    description="Using an inline password or fallback default weakens credentials if deployed without overrides.",
                    remediation=f"Require {var} explicitly via '${{{var}:?Set {var} in .env}}' and never commit real credentials.",
                    file=rel,
                    line=idx,
                    cwe="CWE-798",
                    owasp="A07:2021-Identification and Authentication Failures",
                    snippet=f"{var}: REDACTED",
                )
            )


_MULTI_LANG_RULES: dict[str, list[tuple[str, str, Severity, str, str, str, re.Pattern[str]]]] = {
    ".go": [
        ("GO-EXEC-SHELL", "Shell command execution via exec.Command", Severity.HIGH, "CWE-78", "A03:2021-Injection", "Invoke binaries directly without 'sh -c' and validate arguments strictly.", re.compile(r'exec\.Command(?:Context)?\s*\([^)]*["\'](?:sh|bash)["\']\s*,\s*["\']-c["\']')),
        ("GO-TLS-SKIP", "TLS certificate verification skipped", Severity.HIGH, "CWE-295", "A02:2021-Cryptographic Failures", "Remove InsecureSkipVerify: true and configure trusted RootCAs.", re.compile(r"InsecureSkipVerify\s*:\s*true")),
        ("GO-WEAK-HASH", "Weak hash (MD5/SHA-1) used", Severity.MEDIUM, "CWE-327", "A02:2021-Cryptographic Failures", "Use crypto/sha256 or crypto/sha512 (bcrypt/argon2 for passwords).", re.compile(r"\b(?:md5|sha1)\.(?:New|Sum)\s*\(")),
        ("GO-TEMPLATE-HTML", "Unescaped HTML template cast", Severity.MEDIUM, "CWE-79", "A03:2021-Injection", "Use html/template auto-escaping instead of template.HTML on untrusted input.", re.compile(r"\btemplate\.(?:HTML|JS|URL)\s*\(")),
        ("GO-SQL-CONCAT", "Potential SQL injection via formatted query", Severity.HIGH, "CWE-89", "A03:2021-Injection", "Use parameterized queries ($1, ?) instead of fmt.Sprintf in SQL calls.", re.compile(r"\.(?:Query|QueryRow|Exec)(?:Context)?\s*\([^)]*fmt\.Sprintf\s*\(")),
    ],
    ".java": [
        ("JAVA-RUNTIME-EXEC", "Command execution via Runtime.exec()", Severity.HIGH, "CWE-78", "A03:2021-Injection", "Use ProcessBuilder with explicit argument arrays and strict input validation.", re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\(")),
        ("JAVA-DESER", "Unsafe Java deserialization (ObjectInputStream)", Severity.HIGH, "CWE-502", "A08:2021-Software and Data Integrity Failures", "Replace ObjectInputStream with JSON/Protobuf or apply an ObjectInputFilter allowlist.", re.compile(r"\bnew\s+ObjectInputStream\s*\(")),
        ("JAVA-SQL-CONCAT", "Potential SQL injection via string concatenation", Severity.HIGH, "CWE-89", "A03:2021-Injection", "Use PreparedStatement with bound parameters instead of concatenated SQL.", re.compile(r"\.(?:executeQuery|executeUpdate|execute)\s*\([^;]*\+")),
        ("JAVA-WEAK-HASH", "Weak MessageDigest algorithm (MD5/SHA-1)", Severity.MEDIUM, "CWE-327", "A02:2021-Cryptographic Failures", "Use SHA-256/SHA-512 or bcrypt/Argon2id.", re.compile(r'MessageDigest\.getInstance\s*\(\s*["\'](?:MD5|SHA-?1)["\']', re.IGNORECASE)),
        ("JAVA-XXE", "XML parser without explicit XXE hardening", Severity.MEDIUM, "CWE-611", "A05:2021-Security Misconfiguration", "Disable DOCTYPE declarations and external entity resolution on DocumentBuilderFactory/SAXParserFactory.", re.compile(r"DocumentBuilderFactory\.newInstance\s*\(")),
        ("JAVA-TRUST-ALL", "Empty X509TrustManager checkServerTrusted", Severity.HIGH, "CWE-295", "A02:2021-Cryptographic Failures", "Never bypass certificate validation; rely on the JVM truststore.", re.compile(r"checkServerTrusted\s*\([^)]*\)\s*\{\s*\}")),
    ],
    ".c": [
        ("C-UNSAFE-FUNC", "Memory-unsafe C library call", Severity.HIGH, "CWE-120", "A06:2021-Vulnerable and Outdated Components", "Replace gets/strcpy/strcat/sprintf with bounded fgets/strncpy/snprintf equivalents.", re.compile(r"\b(?:gets|strcpy|strcat|sprintf|vsprintf)\s*\(")),
        ("C-SYSTEM-POPEN", "Shell execution via system()/popen()", Severity.HIGH, "CWE-78", "A03:2021-Injection", "Use execve/posix_spawn with explicit argv arrays instead of shell strings.", re.compile(r"\b(?:system|popen)\s*\(")),
        ("C-MKTEMP", "Insecure temporary file creation (mktemp)", Severity.MEDIUM, "CWE-377", "A01:2021-Broken Access Control", "Use mkstemp() with restrictive permissions instead of mktemp().", re.compile(r"\bmktemp\s*\(")),
    ],
    ".rs": [
        ("RS-UNSAFE-BLOCK", "Rust unsafe block usage (manual memory-safety review)", Severity.LOW, "CWE-119", "A04:2021-Insecure Design", "Audit invariants strictly and isolate unsafe blocks to minimal audited wrappers.", re.compile(r"\bunsafe\s*\{")),
        ("RS-SHELL-EXEC", "Rust shell execution via sh -c", Severity.HIGH, "CWE-78", "A03:2021-Injection", "Pass the executable and arguments directly via Command::new(bin).args([...]).", re.compile(r'Command::new\s*\(\s*["\'](?:sh|bash)["\']\s*\)')),
        ("RS-TRANSMUTE", "mem::transmute usage (type/memory-safety risk)", Severity.MEDIUM, "CWE-843", "A04:2021-Insecure Design", "Prefer safe conversions (TryFrom/bytemuck) over mem::transmute.", re.compile(r"\btransmute\s*(?:::<[^>]+>)?\s*\(")),
        ("RS-TLS-OFF", "reqwest TLS verification disabled", Severity.HIGH, "CWE-295", "A02:2021-Cryptographic Failures", "Remove danger_accept_invalid_certs(true) outside isolated tests.", re.compile(r"danger_accept_invalid_certs\s*\(\s*true\s*\)")),
    ],
    ".php": [
        ("PHP-EVAL", "Dynamic PHP code execution via eval()", Severity.HIGH, "CWE-94", "A03:2021-Injection", "Remove eval(); use explicit logic or JSON decoding.", re.compile(r"\beval\s*\(")),
        ("PHP-SHELL", "OS command execution in PHP", Severity.HIGH, "CWE-78", "A03:2021-Injection", "Avoid shell functions on untrusted input; strictly escape with escapeshellarg().", re.compile(r"\b(?:shell_exec|passthru|system|proc_open|exec)\s*\(")),
        ("PHP-UNSERIALIZE", "Unsafe PHP unserialize()", Severity.HIGH, "CWE-502", "A08:2021-Software and Data Integrity Failures", "Use json_decode() or pass ['allowed_classes' => false].", re.compile(r"\bunserialize\s*\(")),
        ("PHP-WEAK-HASH", "Weak hash (md5/sha1) in PHP", Severity.MEDIUM, "CWE-327", "A02:2021-Cryptographic Failures", "Use password_hash() for passwords and hash('sha256', ...) for digests.", re.compile(r"\b(?:md5|sha1)\s*\(")),
        ("PHP-SQL-CONCAT", "Potential SQL injection in mysqli_query/mysql_query", Severity.HIGH, "CWE-89", "A03:2021-Injection", "Use PDO/mysqli prepared statements with bound parameters.", re.compile(r"\b(?:mysqli_query|mysql_query)\s*\([^;]*\$")),
    ],
    ".rb": [
        ("RB-EVAL", "Dynamic Ruby execution via eval()", Severity.HIGH, "CWE-94", "A03:2021-Injection", "Remove eval() and use safe dispatch tables.", re.compile(r"\beval\s*\(")),
        ("RB-MARSHAL", "Unsafe Ruby Marshal.load()", Severity.HIGH, "CWE-502", "A08:2021-Software and Data Integrity Failures", "Replace Marshal.load with JSON.parse for untrusted payloads.", re.compile(r"\bMarshal\.load\s*\(")),
        ("RB-YAML", "Unsafe Ruby YAML.load()", Severity.HIGH, "CWE-502", "A08:2021-Software and Data Integrity Failures", "Use YAML.safe_load instead of YAML.load.", re.compile(r"\bYAML\.load\s*\(")),
        ("RB-TLS-OFF", "Ruby TLS verification disabled (VERIFY_NONE)", Severity.HIGH, "CWE-295", "A02:2021-Cryptographic Failures", "Use OpenSSL::SSL::VERIFY_PEER with valid CA certificates.", re.compile(r"VERIFY_NONE")),
        ("RB-WEAK-HASH", "Weak hash (MD5/SHA1) in Ruby", Severity.MEDIUM, "CWE-327", "A02:2021-Cryptographic Failures", "Use Digest::SHA256 or bcrypt/argon2.", re.compile(r"Digest::(?:MD5|SHA1)\b")),
    ],
    ".cs": [
        ("CS-BINARY-FORMATTER", "Unsafe .NET BinaryFormatter deserialization", Severity.HIGH, "CWE-502", "A08:2021-Software and Data Integrity Failures", "Migrate away from BinaryFormatter to System.Text.Json.", re.compile(r"\bBinaryFormatter\b")),
        ("CS-TLS-OFF", "Disabled .NET TLS certificate validation", Severity.HIGH, "CWE-295", "A02:2021-Cryptographic Failures", "Validate server certificates properly instead of returning true.", re.compile(r"ServerCertificateValidationCallback\s*\+?=.*=>\s*true")),
        ("CS-WEAK-HASH", "Weak .NET hash (MD5/SHA1)", Severity.MEDIUM, "CWE-327", "A02:2021-Cryptographic Failures", "Use SHA256.Create() or Argon2/PBKDF2.", re.compile(r"\b(?:MD5|SHA1)\.Create\s*\(")),
        ("CS-SQL-INTERP", "Potential SQL injection in SqlCommand", Severity.HIGH, "CWE-89", "A03:2021-Injection", "Use SqlParameter bound values instead of string interpolation/concatenation.", re.compile(r'new\s+SqlCommand\s*\(\s*(?:\$"|[^,]*\+)')),
    ],
    ".sh": [
        ("SH-CURL-PIPE", "Remote script piped directly to shell", Severity.HIGH, "CWE-829", "A08:2021-Software and Data Integrity Failures", "Download script, verify SHA-256 checksum/signature, then inspect and execute.", re.compile(r"\b(?:curl|wget)\b[^|;\n]*\|\s*(?:sudo\s+)?(?:sh|bash)\b")),
        ("SH-CHMOD-777", "World-writable chmod 777 permission", Severity.MEDIUM, "CWE-732", "A05:2021-Security Misconfiguration", "Apply least-privilege permissions (e.g. 755/750/640).", re.compile(r"\bchmod\s+(?:-R\s+)?777\b")),
        ("SH-EVAL", "Dynamic shell eval usage", Severity.MEDIUM, "CWE-78", "A03:2021-Injection", "Avoid eval with interpolated variables; use shell arrays.", re.compile(r'\beval\s+"?\$')),
    ],
    ".sql": [
        ("SQL-GRANT-ALL", "Overly broad GRANT ALL PRIVILEGES", Severity.MEDIUM, "CWE-250", "A01:2021-Broken Access Control", "Grant only minimal table/operation privileges to application roles.", re.compile(r"\bGRANT\s+ALL\s+PRIVILEGES\b", re.IGNORECASE)),
        ("SQL-INLINE-PW", "Inline password in SQL DDL statement", Severity.HIGH, "CWE-798", "A07:2021-Identification and Authentication Failures", "Provision database role passwords via secret manager or runtime env, not committed SQL.", re.compile(r"\b(?:IDENTIFIED\s+BY|WITH\s+PASSWORD)\s+'[^']{4,}'", re.IGNORECASE)),
    ],
    ".kt": [
        ("KT-RUNTIME-EXEC", "Command execution via Runtime.exec() in Kotlin", Severity.HIGH, "CWE-78", "A03:2021-Injection", "Use ProcessBuilder with explicit argument arrays.", re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\(")),
        ("KT-WEAK-HASH", "Weak hash (MD5/SHA-1) in Kotlin", Severity.MEDIUM, "CWE-327", "A02:2021-Cryptographic Failures", "Use SHA-256/SHA-512 or Argon2/bcrypt.", re.compile(r'MessageDigest\.getInstance\s*\(\s*"(?:MD5|SHA-?1)"', re.IGNORECASE)),
        ("KT-WEBVIEW-JS", "Android WebView JavaScript enabled", Severity.LOW, "CWE-749", "A05:2021-Security Misconfiguration", "Disable javaScriptEnabled unless strictly required and never addJavascriptInterface on untrusted URLs.", re.compile(r"javaScriptEnabled\s*=\s*true")),
    ],
    ".scala": [
        ("SCALA-DESER", "Unsafe ObjectInputStream deserialization in Scala", Severity.HIGH, "CWE-502", "A08:2021-Software and Data Integrity Failures", "Replace ObjectInputStream with JSON/Protobuf and schema validation.", re.compile(r"\bnew\s+ObjectInputStream\s*\(")),
        ("SCALA-RUNTIME-EXEC", "Command execution via Runtime.exec() in Scala", Severity.HIGH, "CWE-78", "A03:2021-Injection", "Pass explicit argument arrays without invoking a shell.", re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\(")),
    ],
    ".swift": [
        ("SWIFT-ATS-OFF", "App Transport Security disabled (NSAllowsArbitraryLoads)", Severity.HIGH, "CWE-319", "A02:2021-Cryptographic Failures", "Remove NSAllowsArbitraryLoads or scope exceptions strictly to specific debug hosts.", re.compile(r"NSAllowsArbitraryLoads")),
        ("SWIFT-TLS-OFF", "Insecure HTTP URL or TLS bypass in Swift", Severity.MEDIUM, "CWE-295", "A02:2021-Cryptographic Failures", "Enforce certificate validation via URLSession delegate pinning or system truststore.", re.compile(r"URLCredential\s*\(\s*trust\s*:")),
    ],
    ".tf": [
        ("TF-OPEN-SG", "Security group rule allows 0.0.0.0/0 ingress", Severity.HIGH, "CWE-284", "A05:2021-Security Misconfiguration", "Restrict CIDR blocks to specific trusted ranges instead of 0.0.0.0/0.", re.compile(r'0\.0\.0\.0/0')),
        ("TF-PUBLIC-S3", "Public S3 bucket ACL configured", Severity.HIGH, "CWE-732", "A05:2021-Security Misconfiguration", "Set acl = \"private\" and enable aws_s3_bucket_public_access_block.", re.compile(r'acl\s*=\s*"public-read(?:-write)?"')),
        ("TF-UNENCRYPTED", "Storage encryption explicitly disabled", Severity.HIGH, "CWE-311", "A02:2021-Cryptographic Failures", "Enable encryption at rest (encrypted = true / SSE-KMS).", re.compile(r"\b(?:encrypted|storage_encrypted)\s*=\s*false\b")),
    ],
}
_EXT_ALIAS = {".cc": ".c", ".cpp": ".c", ".cxx": ".c", ".h": ".c", ".hpp": ".c", ".bash": ".sh", ".kts": ".kt"}


def _scan_multi_lang(rel: str, ext: str, text: str, out: list[SecurityFinding]) -> None:
    key = _EXT_ALIAS.get(ext, ext)
    rules = _MULTI_LANG_RULES.get(key)
    if not rules:
        return
    is_test = _is_test_or_example(rel)
    ctx = _classify_context(rel)
    cat = "iac" if key == ".tf" else "sast"
    for idx, line in enumerate(text.splitlines(), start=1):
        if len(out) >= _MAX_FINDINGS:
            return
        if _is_comment_line(ext, line):
            continue
        for rule_id, title, sev, cwe, owasp, rem, pat in rules:
            if pat.search(line):
                snippet = "REDACTED: inline SQL password" if rule_id == "SQL-INLINE-PW" else line.strip()[:140]
                out.append(
                    SecurityFinding(
                        id=_finding_id(rule_id, rel, idx),
                        rule_id=rule_id,
                        category=cat,
                        severity=sev,
                        confidence=Confidence.LOW if is_test else Confidence.MEDIUM,
                        title=title,
                        description=f"Matched defensive security rule on line {idx} of {rel}.",
                        remediation=rem,
                        file=rel,
                        line=idx,
                        cwe=cwe,
                        owasp=owasp,
                        snippet=snippet,
                        context=ctx,
                    )
                )


def _scan_package_json_scripts(rel: str, text: str, out: list[SecurityFinding]) -> None:
    """Flag risky npm install lifecycle scripts (supply-chain execution vector)."""
    if len(out) >= _MAX_FINDINGS:
        return
    try:
        obj = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return
    scripts = obj.get("scripts")
    if not isinstance(scripts, dict):
        return
    risky_hooks = {"preinstall", "install", "postinstall", "preuninstall", "postuninstall"}
    risk_re = re.compile(r"\b(?:curl|wget|powershell|iex|bash\s+-c|sh\s+-c|eval|child_process)\b|node\s+-e", re.IGNORECASE)
    for hook, cmd in scripts.items():
        if hook.lower() in risky_hooks and isinstance(cmd, str) and risk_re.search(cmd):
            out.append(
                SecurityFinding(
                    id=_finding_id("NPM-RISKY-LIFECYCLE", f"{rel}:{hook}", 1),
                    rule_id="NPM-RISKY-LIFECYCLE",
                    category="iac",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    title=f"Risky npm lifecycle script '{hook}'",
                    description="Install-time lifecycle script downloads or executes dynamic commands during npm install.",
                    remediation="Inspect the script carefully, prefer --ignore-scripts in CI, and replace remote fetches with pinned packages.",
                    file=rel,
                    line=1,
                    cwe="CWE-506",
                    owasp="A08:2021-Software and Data Integrity Failures",
                    snippet=f"{hook}: {cmd[:110]}",
                    context="production",
                )
            )


def _scan_nginx(rel: str, text: str, out: list[SecurityFinding]) -> None:
    low = text.lower()
    checks = [
        ("NGINX-SERVER-TOKENS", "server_tokens on exposes nginx version", Severity.LOW, "server_tokens on", "Set 'server_tokens off;' in nginx config.", "CWE-200"),
        ("NGINX-AUTOINDEX", "autoindex on exposes directory listings", Severity.MEDIUM, "autoindex on", "Disable 'autoindex off;' on public locations.", "CWE-548"),
    ]
    for rule_id, title, sev, needle, rem, cwe in checks:
        if needle in low and len(out) < _MAX_FINDINGS:
            out.append(
                SecurityFinding(
                    id=_finding_id(rule_id, rel, 1),
                    rule_id=rule_id,
                    category="iac",
                    severity=sev,
                    confidence=Confidence.HIGH,
                    title=title,
                    description=f"Found '{needle}' in nginx configuration.",
                    remediation=rem,
                    file=rel,
                    line=1,
                    cwe=cwe,
                    owasp="A05:2021-Security Misconfiguration",
                    snippet=needle,
                    context="iac",
                )
            )
    if "proxy_pass" in low and "x-content-type-options" not in low and len(out) < _MAX_FINDINGS:
        out.append(
            SecurityFinding(
                id=_finding_id("NGINX-MISSING-XCTO", rel, 1),
                rule_id="NGINX-MISSING-XCTO",
                category="iac",
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                title="Nginx reverse proxy omits X-Content-Type-Options header",
                description="No add_header X-Content-Type-Options nosniff found in nginx configuration.",
                remediation="Add 'add_header X-Content-Type-Options \"nosniff\" always;' inside server block.",
                file=rel,
                line=1,
                cwe="CWE-16",
                owasp="A05:2021-Security Misconfiguration",
                snippet="Missing X-Content-Type-Options",
                context="iac",
            )
        )


def _scan_yaml_iac(rel: str, text: str, out: list[SecurityFinding]) -> None:
    low_rel = rel.lower()
    is_gha = ".github/workflows/" in low_rel
    has_pr_target = "pull_request_target" in text
    for idx, raw in enumerate(text.splitlines(), start=1):
        if len(out) >= _MAX_FINDINGS:
            return
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if is_gha:
            if "trivy-action" in line.lower():
                out.append(
                    SecurityFinding(
                        id=_finding_id("CI-TRIVY-COMPROMISED", rel, idx),
                        rule_id="CI-TRIVY-COMPROMISED",
                        category="iac",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        title="Compromised trivy-action reference (CVE-2026-33634)",
                        description="trivy-action experienced a supply-chain compromise in March 2026 (CVE-2026-33634).",
                        remediation="Remove trivy-action immediately, rotate any CI secrets accessible to the workflow, and use SHA-pinned clean alternatives.",
                        file=rel,
                        line=idx,
                        cwe="CWE-506",
                        owasp="A08:2021-Software and Data Integrity Failures",
                        snippet=line[:140],
                    )
                )
            elif re.match(r"^(?:-\s+)?uses:\s*[^@\s]+@(?:main|master|latest|v\d+(?:\.\d+)*)\s*(?:#.*)?$", line, re.IGNORECASE):
                out.append(
                    SecurityFinding(
                        id=_finding_id("CI-UNPINNED-ACTION", rel, idx),
                        rule_id="CI-UNPINNED-ACTION",
                        category="iac",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        title="GitHub Action not pinned to full 40-char commit SHA",
                        description="Mutable branch/version tags can be moved upstream to run altered code inside CI.",
                        remediation="Pin the action to its full 40-character commit SHA.",
                        file=rel,
                        line=idx,
                        cwe="CWE-829",
                        owasp="A08:2021-Software and Data Integrity Failures",
                        snippet=line[:140],
                    )
                )
            if has_pr_target and "github.event.pull_request.head" in line:
                out.append(
                    SecurityFinding(
                        id=_finding_id("CI-PR-TARGET-HEAD", rel, idx),
                        rule_id="CI-PR-TARGET-HEAD",
                        category="iac",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        title="pull_request_target checks out untrusted PR head ref",
                        description="Combining pull_request_target with untrusted fork code can expose repository secrets.",
                        remediation="Use pull_request without secrets or avoid checking out untrusted head refs under pull_request_target.",
                        file=rel,
                        line=idx,
                        cwe="CWE-94",
                        owasp="A08:2021-Software and Data Integrity Failures",
                        snippet=line[:140],
                    )
                )
        else:
            if re.search(r"\b(?:hostNetwork|hostPID|hostIPC)\s*:\s*true\b", line):
                out.append(
                    SecurityFinding(
                        id=_finding_id("K8S-HOST-NS", rel, idx),
                        rule_id="K8S-HOST-NS",
                        category="iac",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        title="Kubernetes pod shares host namespace",
                        description="hostNetwork/hostPID/hostIPC weakens pod isolation from the node.",
                        remediation="Remove hostNetwork/hostPID/hostIPC unless strictly required for node-level infrastructure.",
                        file=rel,
                        line=idx,
                        cwe="CWE-250",
                        owasp="A05:2021-Security Misconfiguration",
                        snippet=line[:140],
                    )
                )
            if re.search(r"\brunAsUser\s*:\s*0\b", line):
                out.append(
                    SecurityFinding(
                        id=_finding_id("K8S-RUN-AS-ROOT", rel, idx),
                        rule_id="K8S-RUN-AS-ROOT",
                        category="iac",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        title="Container explicitly runs as UID 0 (root)",
                        description="Running containers as UID 0 increases privilege-escalation impact.",
                        remediation="Set runAsNonRoot: true and a non-zero runAsUser.",
                        file=rel,
                        line=idx,
                        cwe="CWE-250",
                        owasp="A05:2021-Security Misconfiguration",
                        snippet=line[:140],
                    )
                )


def run_security_scan(root: Path, files: list[Path]) -> SecuritySummary:
    """Run multi-language static SAST, redacted secret scanning, and IaC/CI checks across project files."""
    findings: list[SecurityFinding] = []
    scanned = 0
    resolved_root = root.resolve(strict=False)

    for fpath in files:
        if len(findings) >= _MAX_FINDINGS:
            break
        try:
            rel = fpath.resolve(strict=False).relative_to(resolved_root).as_posix()
            if fpath.stat().st_size > _MAX_FILE_BYTES:
                continue
        except OSError:
            continue

        name_low = fpath.name.lower()
        ext = fpath.suffix.lower()
        is_dockerfile = name_low == "dockerfile" or name_low.startswith("dockerfile.")
        is_compose = name_low.startswith("docker-compose") and ext in {".yml", ".yaml"}
        is_yaml = ext in {".yml", ".yaml"}
        is_py = ext == ".py"
        is_js = ext in _JS_EXTS
        is_pkg_json = name_low == "package.json"
        is_nginx = name_low.startswith("nginx") and ext == ".conf"
        is_multi = _EXT_ALIAS.get(ext, ext) in _MULTI_LANG_RULES
        is_secret_target = ext in _TEXT_SECRET_EXTS or name_low.startswith(".env")

        if not (is_dockerfile or is_compose or is_yaml or is_py or is_js or is_pkg_json or is_nginx or is_multi or is_secret_target):
            continue

        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        scanned += 1
        if is_py:
            _scan_python_ast(rel, text, text.splitlines(), findings)
        elif is_js:
            _scan_js(rel, text, findings)
        elif is_pkg_json:
            _scan_package_json_scripts(rel, text, findings)
        elif is_nginx:
            _scan_nginx(rel, text, findings)
        elif is_multi:
            _scan_multi_lang(rel, ext, text, findings)
        if is_dockerfile:
            _scan_dockerfile(rel, text, findings)
        if is_compose:
            _scan_compose(rel, text, findings)
        elif is_yaml:
            _scan_yaml_iac(rel, text, findings)
        if is_secret_target:
            _scan_secrets(rel, text, findings)

    findings.sort(
        key=lambda f: (
            -SEVERITY_RANK.get(f.severity, 0),
            f.category,
            f.file,
            f.line or 0,
        )
    )
    return SecuritySummary(checked=True, files_scanned=scanned, findings=findings)
