"""Defensive repository intelligence: deployment/hosting discovery (Vercel, Netlify, Firebase, Cloudflare, Fly, Render, Next.js), sensitive artifact & data-leak detection, high-entropy secrets, and config/error bug checks."""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from sbomforge_core.models import (
    Confidence,
    DeploymentTarget,
    ExposedArtifact,
    RepoIntelSummary,
    SecurityFinding,
    Severity,
)

_MAX_TEXT_BYTES = 512 * 1024
_MAX_SCANNED_TEXT_FILES = 300

_HOSTING_DOMAIN_RE = re.compile(
    r"https://[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9-]+)*"
    r"\.(?:vercel\.app|netlify\.app|pages\.dev|fly\.dev|onrender\.com|web\.app|firebaseapp\.com|railway\.app|github\.io|herokuapp\.com)"
    r"(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=-]*)?",
    re.IGNORECASE,
)

_PLACEHOLDER_URL_TOKENS = (
    "your-app",
    "your-site",
    "your-project",
    "example",
    "my-app",
    "my-project",
    "<",
    ">",
    "{",
    "}",
    "username.github.io",
    "org.github.io",
    "yourname.github.io",
)

_SECRET_KEY_NAME_RE = re.compile(
    r"(?:api[_-]?key|secret|token|password|passwd|auth[_-]?token|private[_-]?key|database[_-]?url|conn[_-]?str|webhook|jwt[_-]?secret|client[_-]?secret|access[_-]?key)",
    re.IGNORECASE,
)

_DB_URI_RE = re.compile(
    r"\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)://[^/\s:@\"']+:([^/\s@\"']+)@[^\s\"'`]+)",
    re.IGNORECASE,
)

_HIGH_ENTROPY_ASSIGN_RE = re.compile(
    r"""(?i)\b([a-z0-9_]*(?:secret|token|api[_-]?key|password|passwd|private[_-]?key|access[_-]?key|auth[_-]?key|webhook)[a-z0-9_]*)\b\s*[:=]\s*["']([A-Za-z0-9+/=_\-]{24,160})["']"""
)

_PLACEHOLDER_VAL_RE = re.compile(
    r"(?:changeme|example|placeholder|your[_-]|replace[_-]|dummy|sample|test[_-]|fake|xxxx|\$\{|\{\{|process\.env|os\.getenv|@)",
    re.IGNORECASE,
)

_SKIP_TEXT_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".woff", ".woff2", ".ttf",
    ".pdf", ".zip", ".tar", ".gz", ".jar", ".whl", ".so", ".dll", ".exe", ".lock", ".map",
}

_SOURCE_CODE_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".java", ".rb", ".php", ".cs"}
_CONFIG_TEXT_EXTS = {".json", ".toml", ".yaml", ".yml", ".ini", ".cfg", ".conf", ".env", ".rules", ".md"}
_JSON_CHECK_NAMES = {
    "package.json",
    "vercel.json",
    "firebase.json",
    ".firebaserc",
    "tsconfig.json",
    "composer.json",
    "vcpkg.json",
}

_ENV_SAFE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".defaults", ".schema")
_DB_DUMP_TOKENS = ("dump", "backup", "export", "prod", "production", "users", "customers", "data")

_PY_SILENT_EXCEPT_RE = re.compile(r"^\s*except(?:\s+BaseException|\s+Exception)?\s*:\s*\n\s*pass\b", re.MULTILINE)
_JS_EMPTY_CATCH_RE = re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}")

_REQUIRED_WEB_HEADERS = {
    "content-security-policy": "CSP",
    "strict-transport-security": "HSTS",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options",
    "referrer-policy": "Referrer-Policy",
}

_FIREBASE_OPEN_WRITE_RE = re.compile(r"allow\s+(?:write|create|update|delete|read\s*,\s*write)\s*:\s*if\s+true\b", re.IGNORECASE)
_FIREBASE_OPEN_READ_RE = re.compile(r"allow\s+read\s*:\s*if\s+true\b", re.IGNORECASE)


def _fid(rule_id: str, rel: str, line: int | None = None, extra: str = "") -> str:
    digest = hashlib.sha256(f"{rule_id}|{rel}|{line or 0}|{extra}".encode()).hexdigest()[:10]
    return f"{rule_id}-{digest}"


def _mask_secret(raw: str) -> str:
    return f"REDACTED_LEN_{len(raw)}"


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _is_placeholder_secret(val: str) -> bool:
    v = val.strip()
    if len(v) < 8:
        return True
    if _PLACEHOLDER_VAL_RE.search(v):
        return True
    if v.lower() in {"true", "false", "null", "none", "postgres", "password", "secret", "admin", "root", "localhost"}:
        return True
    return len(set(v)) <= 3


def _is_fixture_or_test_path(rel_posix: str) -> bool:
    low = rel_posix.lower()
    parts = low.split("/")
    return any(p in {"tests", "test", "__tests__", "fixtures", "fixture", "testdata", "mocks", "examples"} for p in parts[:-1])


def _extract_live_urls(text: str) -> list[str]:
    urls: list[str] = []
    seen: set[str] = set()
    for m in _HOSTING_DOMAIN_RE.finditer(text):
        u = m.group(0).rstrip(".,);:\"'`]")
        low = u.lower()
        if any(tok in low for tok in _PLACEHOLDER_URL_TOKENS):
            continue
        parsed = urlparse(u)
        if not parsed.hostname or "." not in parsed.hostname:
            continue
        origin = f"https://{parsed.hostname}" + (parsed.path if parsed.path and parsed.path != "/" else "")
        if origin not in seen:
            seen.add(origin)
            urls.append(origin)
        if len(urls) >= 15:
            break
    return urls


def _safe_read_text(path: Path) -> str | None:
    try:
        st = path.stat()
        if st.st_size > _MAX_TEXT_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None


def _analyze_vercel_json(rel: str, text: str) -> tuple[DeploymentTarget, list[SecurityFinding], list[str]]:
    findings: list[SecurityFinding] = []
    cfg_errs: list[str] = []
    target = DeploymentTarget(platform="vercel", config_file=rel)
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        msg = f"{rel}: invalid JSON syntax at line {exc.lineno}, col {exc.colno}: {exc.msg}"
        cfg_errs.append(msg)
        target.issues.append("Invalid JSON syntax")
        findings.append(
            SecurityFinding(
                id=_fid("CFG-INVALID-JSON", rel, exc.lineno),
                rule_id="CFG-INVALID-JSON",
                category="bug",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                title=f"Broken JSON configuration ({rel})",
                description=msg,
                remediation="Fix the JSON syntax error so deployments and parsers read the intended configuration.",
                file=rel,
                line=exc.lineno,
                cwe="CWE-20",
                snippet=text.splitlines()[exc.lineno - 1][:160] if exc.lineno <= len(text.splitlines()) else "",
                verification="heuristic",
            )
        )
        return target, findings, cfg_errs

    if not isinstance(data, dict):
        return target, findings, cfg_errs

    if isinstance(data.get("name"), str):
        target.name = data["name"]
    if isinstance(data.get("framework"), str):
        target.details.append(f"framework: {data['framework']}")
    if isinstance(data.get("regions"), list) and data["regions"]:
        target.details.append(f"regions: {', '.join(str(r) for r in data['regions'][:5])}")
    rewrites = data.get("rewrites") or []
    redirects = data.get("redirects") or []
    crons = data.get("crons") or []
    headers_cfg = data.get("headers") or []
    if isinstance(rewrites, list) and rewrites:
        target.details.append(f"{len(rewrites)} rewrite rule(s)")
    if isinstance(redirects, list) and redirects:
        target.details.append(f"{len(redirects)} redirect rule(s)")
    if isinstance(crons, list) and crons:
        target.details.append(f"{len(crons)} cron job(s)")
    if isinstance(data.get("builds"), list) and data["builds"]:
        target.details.append("legacy builds[] configuration present")

    # Header audit
    present_hdrs: set[str] = set()
    cors_star_src: str | None = None
    cors_creds = False
    if isinstance(headers_cfg, list):
        for entry in headers_cfg:
            if not isinstance(entry, dict):
                continue
            src = str(entry.get("source") or "/*")
            hdr_list = entry.get("headers") or []
            if not isinstance(hdr_list, list):
                continue
            for h in hdr_list:
                if not isinstance(h, dict):
                    continue
                k = str(h.get("key") or "").strip().lower()
                v = str(h.get("value") or "").strip()
                present_hdrs.add(k)
                if k == "access-control-allow-origin" and v == "*":
                    cors_star_src = src
                if k == "access-control-allow-credentials" and v.lower() == "true":
                    cors_creds = True

    if cors_star_src is not None:
        sev = Severity.HIGH if cors_creds else Severity.MEDIUM
        title = "Vercel wildcard CORS with credentials enabled" if cors_creds else "Vercel wildcard Access-Control-Allow-Origin"
        target.issues.append(title)
        findings.append(
            SecurityFinding(
                id=_fid("DEPLOY-VERCEL-CORS", rel, None, cors_star_src),
                rule_id="DEPLOY-VERCEL-CORS-CREDS" if cors_creds else "DEPLOY-VERCEL-CORS",
                category="deployment",
                severity=sev,
                confidence=Confidence.HIGH,
                title=title,
                description=f"Header rule on '{cors_star_src}' sets Access-Control-Allow-Origin: *{' with credentials' if cors_creds else ''}.",
                remediation="Restrict Access-Control-Allow-Origin to explicit trusted origins instead of '*'.",
                file=rel,
                cwe="CWE-942",
                owasp="A05:2021",
                context="deployment",
                verification="heuristic",
            )
        )

    missing_hdrs = [label for key, label in _REQUIRED_WEB_HEADERS.items() if key not in present_hdrs]
    if "x-frame-options" in present_hdrs or (
        "content-security-policy" in present_hdrs and "frame-ancestors" in text.lower()
    ):
        missing_hdrs = [m for m in missing_hdrs if m != "X-Frame-Options"]
    if missing_hdrs:
        issue_msg = f"Missing security headers: {', '.join(missing_hdrs)}"
        target.issues.append(issue_msg)
        findings.append(
            SecurityFinding(
                id=_fid("DEPLOY-VERCEL-HEADERS", rel),
                rule_id="DEPLOY-VERCEL-HEADERS",
                category="deployment",
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                title=f"Vercel config missing {len(missing_hdrs)} security header(s)",
                description=f"{rel} does not declare: {', '.join(missing_hdrs)}.",
                remediation="Add explicit headers rules in vercel.json (CSP, HSTS, X-Content-Type-Options, X-Frame-Options/frame-ancestors, Referrer-Policy).",
                file=rel,
                cwe="CWE-693",
                owasp="A05:2021",
                context="deployment",
                verification="heuristic",
            )
        )

    # External rewrite proxy check
    if isinstance(rewrites, list):
        for rw in rewrites:
            if not isinstance(rw, dict):
                continue
            dest = str(rw.get("destination") or "")
            if dest.startswith("http://") or dest.startswith("https://"):
                if "://" in dest and ("$1" in dest or ":path*" in dest or ":match*" in dest):
                    target.issues.append(f"Wildcard external rewrite -> {urlparse(dest).hostname or 'external'}")
                    findings.append(
                        SecurityFinding(
                            id=_fid("DEPLOY-VERCEL-EXT-REWRITE", rel, None, dest[:60]),
                            rule_id="DEPLOY-VERCEL-EXT-REWRITE",
                            category="deployment",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.MEDIUM,
                            title="Wildcard external proxy rewrite in vercel.json",
                            description=f"Rewrite destination forwards path parameters to an external origin ({urlparse(dest).hostname}).",
                            remediation="Confirm the upstream origin is intentional, uses HTTPS, and cannot reach unintended internal routes.",
                            file=rel,
                            cwe="CWE-918",
                            owasp="A10:2021",
                            context="deployment",
                            verification="heuristic",
                        )
                    )
                target.urls.extend(_extract_live_urls(dest))

    # Plaintext env secret check inside vercel.json
    for env_block_name in ("env", "build"):
        block = data.get(env_block_name)
        env_map = block.get("env") if env_block_name == "build" and isinstance(block, dict) else block
        if isinstance(env_map, dict):
            for k, v in env_map.items():
                if not isinstance(v, str):
                    continue
                if k.upper() in {"DEBUG", "FLASK_DEBUG", "DJANGO_DEBUG"} and v.lower() in {"1", "true", "yes"}:
                    target.issues.append(f"Debug flag enabled: {k}={v}")
                    findings.append(
                        SecurityFinding(
                            id=_fid("CFG-DEBUG-ENABLED", rel, None, k),
                            rule_id="CFG-DEBUG-ENABLED",
                            category="deployment",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            title=f"Debug mode enabled in {rel} ({k})",
                            description=f"Configuration sets {k}={v} in deployment config.",
                            remediation="Disable debug flags in production deployments; configure per-environment securely.",
                            file=rel,
                            cwe="CWE-489",
                            context="deployment",
                            verification="heuristic",
                        )
                    )
                if _SECRET_KEY_NAME_RE.search(k) and not v.startswith("@") and not _is_placeholder_secret(v):
                    target.issues.append(f"Hardcoded secret-like env key: {k}")
                    findings.append(
                        SecurityFinding(
                            id=_fid("LEAK-VERCEL-ENV", rel, None, k),
                            rule_id="LEAK-VERCEL-ENV",
                            category="leak",
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            title=f"Plaintext secret in Vercel config ({k})",
                            description=f"Key '{k}' in {rel} contains a hardcoded literal value instead of a Vercel environment variable reference.",
                            remediation="Move secrets to Vercel Project Environment Variables (encrypted) and rotate the exposed credential.",
                            file=rel,
                            cwe="CWE-798",
                            owasp="A07:2021",
                            snippet=f'"{k}": "{_mask_secret(v)}"',
                            context="deployment",
                            verification="heuristic",
                        )
                    )

    target.urls = sorted(set(target.urls))
    return target, findings, cfg_errs


def _analyze_netlify_toml(rel: str, text: str) -> tuple[DeploymentTarget, list[SecurityFinding]]:
    findings: list[SecurityFinding] = []
    target = DeploymentTarget(platform="netlify", config_file=rel)
    low = text.lower()
    if "[[headers]]" not in low:
        target.issues.append("No [[headers]] security header block declared")
        findings.append(
            SecurityFinding(
                id=_fid("DEPLOY-NETLIFY-HEADERS", rel),
                rule_id="DEPLOY-NETLIFY-HEADERS",
                category="deployment",
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                title="Netlify config defines no security headers",
                description=f"{rel} does not include any [[headers]] section.",
                remediation="Add [[headers]] rules for CSP, HSTS, X-Content-Type-Options, X-Frame-Options, and Referrer-Policy.",
                file=rel,
                cwe="CWE-693",
                context="deployment",
                verification="heuristic",
            )
        )
    if re.search(r"""access-control-allow-origin\s*=\s*["']\*["']""", text, re.IGNORECASE):
        target.issues.append("Wildcard Access-Control-Allow-Origin")
        findings.append(
            SecurityFinding(
                id=_fid("DEPLOY-NETLIFY-CORS", rel),
                rule_id="DEPLOY-NETLIFY-CORS",
                category="deployment",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                title="Netlify wildcard CORS header",
                description=f"{rel} allows Access-Control-Allow-Origin = '*'.",
                remediation="Scope CORS origins to explicit trusted domains.",
                file=rel,
                cwe="CWE-942",
                context="deployment",
                verification="heuristic",
            )
        )
    for ln_no, line in enumerate(text.splitlines(), 1):
        m = re.match(r"""^\s*([A-Za-z0-9_]+)\s*=\s*["']([^"']+)["']""", line)
        if m and _SECRET_KEY_NAME_RE.search(m.group(1)) and not _is_placeholder_secret(m.group(2)):
            target.issues.append(f"Hardcoded env key: {m.group(1)}")
            findings.append(
                SecurityFinding(
                    id=_fid("LEAK-NETLIFY-ENV", rel, ln_no, m.group(1)),
                    rule_id="LEAK-NETLIFY-ENV",
                    category="leak",
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    title=f"Plaintext secret-like env in netlify.toml ({m.group(1)})",
                    description=f"Line {ln_no} hardcodes '{m.group(1)}' in {rel}.",
                    remediation="Store sensitive values in Netlify UI/CLI encrypted environment variables and rotate if real.",
                    file=rel,
                    line=ln_no,
                    cwe="CWE-798",
                    snippet=f'{m.group(1)} = "{_mask_secret(m.group(2))}"',
                    context="deployment",
                    verification="heuristic",
                )
            )
    target.urls = _extract_live_urls(text)
    return target, findings


def _analyze_firebase_rules(rel: str, text: str) -> tuple[DeploymentTarget, list[SecurityFinding]]:
    findings: list[SecurityFinding] = []
    target = DeploymentTarget(platform="firebase", config_file=rel)
    for ln_no, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("//"):
            continue
        if _FIREBASE_OPEN_WRITE_RE.search(stripped):
            target.issues.append(f"Public write rule at line {ln_no}")
            findings.append(
                SecurityFinding(
                    id=_fid("DEPLOY-FIREBASE-OPEN-WRITE", rel, ln_no),
                    rule_id="DEPLOY-FIREBASE-OPEN-WRITE",
                    category="deployment",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    title="Firebase rules allow unrestricted public writes",
                    description=f"{rel}:{ln_no} permits unauthenticated write/read-write (`if true`).",
                    remediation="Require `request.auth != null` and strict document/role ownership predicates.",
                    file=rel,
                    line=ln_no,
                    cwe="CWE-862",
                    owasp="A01:2021",
                    snippet=stripped[:160],
                    context="deployment",
                    verification="heuristic",
                )
            )
        elif _FIREBASE_OPEN_READ_RE.search(stripped):
            target.issues.append(f"Public read rule at line {ln_no}")
            findings.append(
                SecurityFinding(
                    id=_fid("DEPLOY-FIREBASE-OPEN-READ", rel, ln_no),
                    rule_id="DEPLOY-FIREBASE-OPEN-READ",
                    category="deployment",
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    title="Firebase rules allow unrestricted public reads",
                    description=f"{rel}:{ln_no} allows any unauthenticated client to read matching documents (`if true`).",
                    remediation="Verify data is intentionally public; otherwise restrict reads with `request.auth != null`.",
                    file=rel,
                    line=ln_no,
                    cwe="CWE-200",
                    owasp="A01:2021",
                    snippet=stripped[:160],
                    context="deployment",
                    verification="heuristic",
                )
            )
    return target, findings


def _analyze_next_config(rel: str, text: str) -> tuple[DeploymentTarget, list[SecurityFinding]]:
    findings: list[SecurityFinding] = []
    target = DeploymentTarget(platform="nextjs", config_file=rel)
    if re.search(r"dangerouslyAllowSVG\s*:\s*true", text):
        target.issues.append("dangerouslyAllowSVG: true")
        findings.append(
            SecurityFinding(
                id=_fid("DEPLOY-NEXT-SVG-XSS", rel),
                rule_id="DEPLOY-NEXT-SVG-XSS",
                category="deployment",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                title="Next.js allows untrusted SVG rendering via Image optimizer",
                description=f"{rel} sets dangerouslyAllowSVG: true.",
                remediation="Disable dangerouslyAllowSVG or pair with strict contentDispositionType: 'attachment' and contentSecurityPolicy.",
                file=rel,
                cwe="CWE-79",
                context="deployment",
                verification="heuristic",
            )
        )
    if re.search(r"ignoreBuildErrors\s*:\s*true", text):
        target.issues.append("typescript.ignoreBuildErrors: true")
        findings.append(
            SecurityFinding(
                id=_fid("CFG-NEXT-IGNORE-TS", rel),
                rule_id="CFG-NEXT-IGNORE-TS",
                category="bug",
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                title="Next.js ignores TypeScript build errors",
                description=f"{rel} bypasses type checking during production builds.",
                remediation="Set ignoreBuildErrors: false and fix type errors in CI before shipping.",
                file=rel,
                context="deployment",
                verification="heuristic",
            )
        )
    if "headers" not in text:
        target.details.append("no custom headers() function declared")
    return target, findings


def _analyze_generic_deploy_toml_yaml(platform: str, rel: str, text: str) -> tuple[DeploymentTarget, list[SecurityFinding]]:
    findings: list[SecurityFinding] = []
    target = DeploymentTarget(platform=platform, config_file=rel)
    name_m = re.search(r"""^\s*(?:name|app)\s*[:=]\s*["']?([A-Za-z0-9._-]+)["']?""", text, re.MULTILINE)
    if name_m:
        target.name = name_m.group(1)
    if platform == "fly" and re.search(r"force_https\s*=\s*false", text, re.IGNORECASE):
        target.issues.append("force_https = false")
        findings.append(
            SecurityFinding(
                id=_fid("DEPLOY-FLY-NO-HTTPS", rel),
                rule_id="DEPLOY-FLY-NO-HTTPS",
                category="deployment",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                title="Fly.io service does not enforce HTTPS redirect",
                description=f"{rel} explicitly sets force_https = false.",
                remediation="Set force_https = true in fly.toml.",
                file=rel,
                cwe="CWE-319",
                context="deployment",
                verification="heuristic",
            )
        )
    for ln_no, line in enumerate(text.splitlines(), 1):
        m = re.match(r"""^\s*([A-Za-z0-9_]+)\s*[:=]\s*["']([^"']+)["']""", line)
        if m and _SECRET_KEY_NAME_RE.search(m.group(1)) and not _is_placeholder_secret(m.group(2)):
            if m.group(1).lower() in {"name", "app"}:
                continue
            target.issues.append(f"Hardcoded secret-like value: {m.group(1)}")
            findings.append(
                SecurityFinding(
                    id=_fid(f"LEAK-{platform.upper()}-ENV", rel, ln_no, m.group(1)),
                    rule_id=f"LEAK-{platform.upper()}-ENV",
                    category="leak",
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    title=f"Plaintext secret-like setting in {rel} ({m.group(1)})",
                    description=f"Line {ln_no} sets '{m.group(1)}' to a hardcoded value.",
                    remediation="Use platform-managed encrypted secrets instead of committing credentials.",
                    file=rel,
                    line=ln_no,
                    cwe="CWE-798",
                    snippet=f"{m.group(1)} = {_mask_secret(m.group(2))}",
                    context="deployment",
                    verification="heuristic",
                )
            )
    target.urls = _extract_live_urls(text)
    return target, findings


def _check_sensitive_artifact(root: Path, fpath: Path, rel: str) -> tuple[ExposedArtifact | None, SecurityFinding | None]:
    low_name = fpath.name.lower()
    low_rel = rel.lower()
    if _is_fixture_or_test_path(rel):
        return None, None

    try:
        sz = fpath.stat().st_size
    except OSError:
        sz = 0

    kind: str | None = None
    sev = Severity.HIGH
    detail = ""

    if (low_name == ".env" or low_name.startswith(".env.")) and not low_name.endswith(_ENV_SAFE_SUFFIXES):
        kind = "env_file"
        sev = Severity.CRITICAL
        detail = "Environment file committed to repository (commonly holds live API keys, DB URIs, and JWT secrets)."
    elif low_name in {"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"} or low_name.endswith((".pem", ".key", ".p12", ".pfx", ".jks")):
        kind = "private_key"
        sev = Severity.CRITICAL
        detail = "Private key / keystore artifact present in repository tree."
    elif low_name.endswith((".tfstate", ".tfstate.backup")):
        kind = "infra_state"
        sev = Severity.CRITICAL
        detail = "Terraform state file often stores plaintext infrastructure secrets and resource credentials."
    elif low_name.endswith((".sqlite", ".sqlite3", ".db")) and "migrations" not in low_rel:
        kind = "database_dump"
        sev = Severity.HIGH
        detail = "Embedded binary database file committed; verify no user/PII data is included."
    elif low_name.endswith(".sql") and any(tok in low_name for tok in _DB_DUMP_TOKENS) and "migration" not in low_rel and sz >= 1024:
        kind = "database_dump"
        sev = Severity.HIGH
        detail = "SQL dump/export file detected; verify no production records or credentials were committed."
    elif low_name in {"credentials.json", "kubeconfig", ".htpasswd"} or (
        low_name.startswith("service-account") and low_name.endswith(".json")
    ):
        kind = "credential_file"
        sev = Severity.CRITICAL
        detail = "Credential or service-account artifact committed to repository."
    elif low_name in {".npmrc", ".pypirc"}:
        txt = _safe_read_text(fpath) or ""
        if "_authtoken" in txt.lower() or "password" in txt.lower():
            kind = "auth_config"
            sev = Severity.HIGH
            detail = "Package registry auth config contains token/password directive."
    elif low_name.endswith((".bak", ".old", ".orig")) and not low_name.endswith(".lock.bak"):
        kind = "backup_file"
        sev = Severity.LOW
        detail = "Backup file committed; may expose older code, config, or secrets."

    if not kind:
        return None, None

    art = ExposedArtifact(file=rel, kind=kind, severity=sev, size_bytes=sz, detail=detail)
    sf = SecurityFinding(
        id=_fid("LEAK-SENSITIVE-FILE", rel),
        rule_id=f"LEAK-{kind.upper()}",
        category="leak",
        severity=sev,
        confidence=Confidence.HIGH,
        title=f"Committed sensitive artifact: {rel}",
        description=detail,
        remediation="Remove from version control, add pattern to .gitignore, rotate any exposed credentials, and scrub git history if previously pushed.",
        file=rel,
        cwe="CWE-312" if kind in {"env_file", "database_dump", "infra_state"} else "CWE-522",
        owasp="A05:2021",
        context="production",
        verification="heuristic",
    )
    return art, sf


def run_repo_intel(
    root: Path,
    files: list[Path],
    *,
    existing_findings: list[SecurityFinding] | None = None,
) -> tuple[RepoIntelSummary, list[SecurityFinding]]:
    """Run defensive deployment discovery, data-leak checks, entropy scanning, and config/error bug checks."""
    summary = RepoIntelSummary(checked=True)
    new_findings: list[SecurityFinding] = []
    seen_keys: set[tuple[str, int | None, str]] = {
        (f.file, f.line, f.rule_id) for f in (existing_findings or [])
    }
    live_url_set: set[str] = set()
    scanned_text = 0
    bug_hits = 0
    entropy_hits = 0

    def _add(sf: SecurityFinding) -> None:
        key = (sf.file, sf.line, sf.rule_id)
        if key not in seen_keys:
            seen_keys.add(key)
            new_findings.append(sf)

    for fpath in files:
        try:
            rel = fpath.relative_to(root).as_posix()
        except ValueError:
            continue
        low_name = fpath.name.lower()
        low_rel = rel.lower()

        # 1. Sensitive file artifacts
        art, art_sf = _check_sensitive_artifact(root, fpath, rel)
        if art is not None and art_sf is not None:
            summary.exposed_artifacts.append(art)
            _add(art_sf)

        # Skip heavy binary/lock/vendor files for text inspection
        if fpath.suffix.lower() in _SKIP_TEXT_EXTS:
            continue
        if any(seg in {"vendor", "third_party", "node_modules", ".venv", "dist", "build"} for seg in low_rel.split("/")[:-1]):
            continue

        is_deploy_cfg = (
            low_name in {
                "vercel.json", "netlify.toml", "firebase.json", ".firebaserc", "firestore.rules",
                "storage.rules", "wrangler.toml", "fly.toml", "render.yaml", "railway.toml",
                "app.yaml", "procfile", "next.config.js", "next.config.mjs", "next.config.cjs",
                "next.config.ts",
            }
            or low_rel.endswith(".vercel/project.json")
        )
        is_json_check = low_name in _JSON_CHECK_NAMES
        is_url_source = low_name in {"readme.md", "package.json"} or is_deploy_cfg

        if is_deploy_cfg or is_json_check or is_url_source:
            text = _safe_read_text(fpath)
            if text is None:
                continue

            if is_url_source:
                for u in _extract_live_urls(text):
                    live_url_set.add(u)

            if low_name == "vercel.json":
                tgt, fs, cerrs = _analyze_vercel_json(rel, text)
                summary.deployments.append(tgt)
                summary.config_errors.extend(cerrs)
                for f in fs:
                    _add(f)
                for u in tgt.urls:
                    live_url_set.add(u)
            elif low_rel.endswith(".vercel/project.json"):
                try:
                    pdata = json.loads(text)
                except json.JSONDecodeError:
                    pdata = {}
                if isinstance(pdata, dict):
                    summary.deployments.append(
                        DeploymentTarget(
                            platform="vercel",
                            config_file=rel,
                            project_id=str(pdata.get("projectId") or "") or None,
                            details=[f"orgId: {pdata['orgId']}"] if pdata.get("orgId") else [],
                            issues=["Committed .vercel/project.json exposes internal Vercel project/org IDs"] if pdata.get("projectId") else [],
                        )
                    )
            elif low_name == "netlify.toml":
                tgt, fs = _analyze_netlify_toml(rel, text)
                summary.deployments.append(tgt)
                for f in fs:
                    _add(f)
                for u in tgt.urls:
                    live_url_set.add(u)
            elif low_name in {"firestore.rules", "storage.rules"}:
                tgt, fs = _analyze_firebase_rules(rel, text)
                summary.deployments.append(tgt)
                for f in fs:
                    _add(f)
            elif low_name in {"firebase.json", ".firebaserc"}:
                try:
                    fb: Any = json.loads(text)
                    pid = None
                    if low_name == ".firebaserc" and isinstance(fb, dict):
                        projs = fb.get("projects") or {}
                        if isinstance(projs, dict) and projs.get("default"):
                            pid = str(projs["default"])
                    summary.deployments.append(DeploymentTarget(platform="firebase", config_file=rel, project_id=pid))
                except json.JSONDecodeError as exc:
                    msg = f"{rel}: invalid JSON syntax at line {exc.lineno}: {exc.msg}"
                    summary.config_errors.append(msg)
                    _add(
                        SecurityFinding(
                            id=_fid("CFG-INVALID-JSON", rel, exc.lineno),
                            rule_id="CFG-INVALID-JSON",
                            category="bug",
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            title=f"Broken JSON configuration ({rel})",
                            description=msg,
                            remediation="Fix the JSON syntax error before deployment.",
                            file=rel,
                            line=exc.lineno,
                            cwe="CWE-20",
                            verification="heuristic",
                        )
                    )
            elif low_name.startswith("next.config."):
                tgt, fs = _analyze_next_config(rel, text)
                summary.deployments.append(tgt)
                for f in fs:
                    _add(f)
            elif low_name in {"wrangler.toml", "fly.toml", "render.yaml", "railway.toml", "app.yaml", "procfile"}:
                plat_map = {
                    "wrangler.toml": "cloudflare",
                    "fly.toml": "fly",
                    "render.yaml": "render",
                    "railway.toml": "railway",
                    "app.yaml": "gcp_appengine",
                    "procfile": "heroku",
                }
                tgt, fs = _analyze_generic_deploy_toml_yaml(plat_map[low_name], rel, text)
                summary.deployments.append(tgt)
                for f in fs:
                    _add(f)
                for u in tgt.urls:
                    live_url_set.add(u)
            elif is_json_check and low_name != "vercel.json":
                try:
                    json.loads(text)
                except json.JSONDecodeError as exc:
                    # tsconfig.json permits comments; only flag non-tsconfig strict JSON files
                    if low_name != "tsconfig.json":
                        msg = f"{rel}: invalid JSON syntax at line {exc.lineno}: {exc.msg}"
                        summary.config_errors.append(msg)
                        _add(
                            SecurityFinding(
                                id=_fid("CFG-INVALID-JSON", rel, exc.lineno),
                                rule_id="CFG-INVALID-JSON",
                                category="bug",
                                severity=Severity.MEDIUM,
                                confidence=Confidence.HIGH,
                                title=f"Invalid JSON syntax ({rel})",
                                description=msg,
                                remediation="Fix JSON syntax errors to prevent broken builds or tooling failures.",
                                file=rel,
                                line=exc.lineno,
                                cwe="CWE-20",
                                verification="heuristic",
                            )
                        )
        elif low_name in {"dockerfile", "docker-compose.yml", "docker-compose.yaml"}:
            summary.deployments.append(DeploymentTarget(platform="docker", config_file=rel))

        # 2. Data-leak (DB URIs with passwords), high-entropy secrets, and error-swallowing bugs
        if scanned_text >= _MAX_SCANNED_TEXT_FILES or _is_fixture_or_test_path(rel):
            continue
        ext = fpath.suffix.lower()
        if ext not in _SOURCE_CODE_EXTS and ext not in _CONFIG_TEXT_EXTS:
            continue
        text = _safe_read_text(fpath)
        if not text:
            continue
        scanned_text += 1

        # DB URI with embedded password
        for m in _DB_URI_RE.finditer(text):
            full_uri, pwd = m.group(1), m.group(2)
            if _is_placeholder_secret(pwd):
                continue
            host_part = full_uri.split("@", 1)[-1].lower()
            is_local_compose = any(h in host_part for h in ("localhost", "127.0.0.1")) or low_name.startswith("docker-compose")
            ln = text.count("\n", 0, m.start()) + 1
            scheme = full_uri.split("://", 1)[0]
            _add(
                SecurityFinding(
                    id=_fid("LEAK-DB-URI", rel, ln),
                    rule_id="LEAK-DB-URI",
                    category="leak",
                    severity=Severity.MEDIUM if is_local_compose else Severity.HIGH,
                    confidence=Confidence.HIGH,
                    title=f"Database connection URI with embedded password ({scheme}://)",
                    description=f"Hardcoded {scheme} credentials detected in {rel}:{ln}.",
                    remediation="Inject connection strings via environment variables or secret manager and rotate the password.",
                    file=rel,
                    line=ln,
                    cwe="CWE-798",
                    owasp="A07:2021",
                    snippet=f"{scheme}://***:{_mask_secret(pwd)}@...",
                    context="container" if is_local_compose else "production",
                    verification="heuristic",
                )
            )

        # High-entropy secret literals (capped at 10 total to prevent noise)
        if entropy_hits < 10:
            for m in _HIGH_ENTROPY_ASSIGN_RE.finditer(text):
                var_name, literal = m.group(1), m.group(2)
                if _is_placeholder_secret(literal):
                    continue
                # Require mixed character classes and real entropy
                has_digit = any(ch.isdigit() for ch in literal)
                has_alpha = any(ch.isalpha() for ch in literal)
                if not (has_digit and has_alpha):
                    continue
                if _shannon_entropy(literal) < 4.1:
                    continue
                ln = text.count("\n", 0, m.start()) + 1
                entropy_hits += 1
                _add(
                    SecurityFinding(
                        id=_fid("LEAK-HIGH-ENTROPY", rel, ln, var_name),
                        rule_id="LEAK-HIGH-ENTROPY",
                        category="leak",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        title=f"High-entropy secret-like literal assigned to '{var_name}'",
                        description=f"Shannon entropy >= 4.1 on a {len(literal)}-char literal in {rel}:{ln}.",
                        remediation="Verify whether this is a live credential; if so, rotate it and load from environment/secret storage.",
                        file=rel,
                        line=ln,
                        cwe="CWE-798",
                        snippet=f"{var_name} = {_mask_secret(literal)}",
                        context="production",
                        verification="heuristic",
                    )
                )
                if entropy_hits >= 10:
                    break

        # Silent error-swallowing bugs (capped at 12 total)
        if bug_hits < 12 and ext == ".py":
            m_py = _PY_SILENT_EXCEPT_RE.search(text)
            if m_py:
                ln = text.count("\n", 0, m_py.start()) + 1
                bug_hits += 1
                _add(
                    SecurityFinding(
                        id=_fid("BUG-PY-SILENT-EXCEPT", rel, ln),
                        rule_id="BUG-PY-SILENT-EXCEPT",
                        category="bug",
                        severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        title="Silent exception handler (`except: pass`)",
                        description=f"{rel}:{ln} swallows exceptions without logging or re-raising, hiding runtime failures and security anomalies.",
                        remediation="Catch specific exception types and log or handle failures explicitly.",
                        file=rel,
                        line=ln,
                        cwe="CWE-396",
                        snippet=m_py.group(0).replace("\n", " ")[:120],
                        context="production",
                        verification="heuristic",
                    )
                )
        elif bug_hits < 12 and ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            m_js = _JS_EMPTY_CATCH_RE.search(text)
            if m_js:
                ln = text.count("\n", 0, m_js.start()) + 1
                bug_hits += 1
                _add(
                    SecurityFinding(
                        id=_fid("BUG-JS-EMPTY-CATCH", rel, ln),
                        rule_id="BUG-JS-EMPTY-CATCH",
                        category="bug",
                        severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        title="Empty catch block swallows runtime errors",
                        description=f"{rel}:{ln} discards caught errors without logging or handling.",
                        remediation="Log or surface the error cleanly (avoid silently failing auth or I/O paths).",
                        file=rel,
                        line=ln,
                        cwe="CWE-390",
                        snippet=m_js.group(0)[:120],
                        context="production",
                        verification="heuristic",
                    )
                )

    summary.live_urls = sorted(live_url_set)[:25]
    summary.high_entropy_hits = entropy_hits
    summary.bug_error_hits = bug_hits + len(summary.config_errors)
    summary.leak_signals_count = sum(1 for f in new_findings if f.category == "leak")
    return summary, new_findings
