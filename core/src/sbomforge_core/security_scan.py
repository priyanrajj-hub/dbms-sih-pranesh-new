"""Static defensive security scanner: Python AST SAST, JS/TS patterns, redacted secrets, and Dockerfile/Compose checks."""

from __future__ import annotations

import ast
import hashlib
import re
from pathlib import Path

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
    ".php", ".rs", ".cs", ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".sh",
    ".env", ".conf", ".properties", ".xml", ".sql",
}
_SKIP_SECRET_FILENAMES = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "uv.lock", "poetry.lock", "pipfile.lock", "cargo.lock", "composer.lock", "gemfile.lock", "requirements.lock"}
_PLACEHOLDER_MARKERS = ("example", "placeholder", "change-me", "changeme", "your-", "your_", "dummy", "sample", "replace", "xxxx", "todo", "test-secret", "mock", "localhost", "<")

# High-signal secret regexes (values are ALWAYS redacted before returning)
_SECRET_PATTERNS: list[tuple[str, str, Severity, re.Pattern[str]]] = [
    ("SEC-AWS-KEY", "AWS Access Key ID", Severity.CRITICAL, re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("SEC-GH-TOKEN", "GitHub personal access token", Severity.CRITICAL, re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("SEC-OPENAI-KEY", "OpenAI/compatible API key", Severity.CRITICAL, re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{32,})\b")),
    ("SEC-GOOGLE-KEY", "Google / Gemini API key", Severity.CRITICAL, re.compile(r"\b(AIza[0-9A-Za-z_-]{35}|AQ\.[0-9A-Za-z_-]{35,})\b")),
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
    return (
        "/tests/" in f"/{low}"
        or "/test/" in f"/{low}"
        or Path(low).name.startswith("test_")
        or low.endswith((".example", ".sample", ".md"))
    )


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
        eff_conf = Confidence.LOW if is_test and conf == Confidence.HIGH else conf
        out.append(
            SecurityFinding(
                id=_finding_id(rule_id, rel, lineno),
                rule_id=rule_id,
                category="sast",
                severity=severity,
                confidence=eff_conf,
                title=title,
                description=desc,
                remediation=rem,
                file=rel,
                line=lineno,
                cwe=cwe,
                owasp=owasp,
                snippet=snippet if snippet is not None else _snip(lineno),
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
    is_test = _is_test_or_example(rel)
    for idx, line in enumerate(text.splitlines(), start=1):
        if len(out) >= _MAX_FINDINGS:
            return
        for rule_id, title, sev, cwe, owasp, rem, pat in _JS_PATTERNS:
            if pat.search(line):
                out.append(
                    SecurityFinding(
                        id=_finding_id(rule_id, rel, idx),
                        rule_id=rule_id,
                        category="sast",
                        severity=sev,
                        confidence=Confidence.LOW if is_test else Confidence.MEDIUM,
                        title=title,
                        description=f"Matched risky pattern on line {idx} of {rel}.",
                        remediation=rem,
                        file=rel,
                        line=idx,
                        cwe=cwe,
                        owasp=owasp,
                        snippet=line.strip()[:140],
                    )
                )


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


def run_security_scan(root: Path, files: list[Path]) -> SecuritySummary:
    """Run static SAST, redacted secret scanning, and Dockerfile/Compose checks across project files."""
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
        is_py = ext == ".py"
        is_js = ext in _JS_EXTS
        is_secret_target = ext in _TEXT_SECRET_EXTS or name_low.startswith(".env")

        if not (is_dockerfile or is_compose or is_py or is_js or is_secret_target):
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
        if is_dockerfile:
            _scan_dockerfile(rel, text, findings)
        if is_compose:
            _scan_compose(rel, text, findings)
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
