"""Deep passive website analysis helpers: TLS/X.509, CSP/HSTS parsing, public hygiene files, tech fingerprinting, JS bundle & library CVE checks, grading, and tailored fix configs."""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import socket
import ssl
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from cryptography import x509
from pydantic import BaseModel, Field

from sbomforge_core.models import Confidence, SecurityFinding, Severity
from sbomforge_core.vuln.kev_epss import _load_kev_map
from sbomforge_core.vuln.osv import (
    OSV_VULN_URL,
    _extract_advisory_url,
    _extract_fixed_versions,
    _map_severity,
)


class TlsInfo(BaseModel):
    protocol: str | None = None
    cipher: str | None = None
    cipher_bits: int | None = None
    issuer: str | None = None
    subject: str | None = None
    sans: list[str] = Field(default_factory=list)
    not_before: str | None = None
    not_after: str | None = None
    days_remaining: int | None = None
    error: str | None = None


class CspDirective(BaseModel):
    directive: str
    values: list[str] = Field(default_factory=list)
    issues: list[str] = Field(default_factory=list)


class TechSignal(BaseModel):
    name: str
    category: str  # server | cdn | framework | library | analytics | auth
    evidence: str


class WebLibAdvisory(BaseModel):
    id: str
    cve_id: str | None = None
    severity: str = "unknown"  # critical | high | medium | low | unknown
    cvss_score: float | None = None
    epss_score: float | None = None
    in_kev: bool = False
    summary: str = ""
    fixed_version: str | None = None
    advisory_url: str | None = None


class WebDetectedLib(BaseModel):
    name: str
    version: str
    purl: str
    source_url: str
    vuln_count: int = 0
    vuln_ids: list[str] = Field(default_factory=list)
    advisories: list[WebLibAdvisory] = Field(default_factory=list)


class PublicFileCheck(BaseModel):
    path: str
    present: bool
    status_code: int | None = None
    detail: str = ""
    highlights: list[str] = Field(default_factory=list)


class JsBundleReport(BaseModel):
    url: str
    size_bytes: int
    sha256: str
    source_map_hint: str | None = None
    sinks_found: list[str] = Field(default_factory=list)
    api_endpoints: list[str] = Field(default_factory=list)
    github_hints: list[str] = Field(default_factory=list)
    secrets_redacted: int = 0


class ScoreDeduction(BaseModel):
    reason: str
    points: int
    severity: str


class HardeningSnippets(BaseModel):
    nginx: str = ""
    vercel_json: str = ""
    express_helmet: str = ""
    fastapi: str = ""


class WebDeepInsights(BaseModel):
    score: int = 100
    grade: str = "A+"
    deductions: list[ScoreDeduction] = Field(default_factory=list)
    quick_wins: list[str] = Field(default_factory=list)
    short_term: list[str] = Field(default_factory=list)
    architectural: list[str] = Field(default_factory=list)
    snippets: HardeningSnippets = Field(default_factory=HardeningSnippets)


_WEAK_CIPHER_RE = re.compile(r"\b(?:RC4|DES|3DES|NULL|EXPORT|MD5|ANON)\b", re.IGNORECASE)
_SENSITIVE_ROBOTS_RE = re.compile(r"/(?:admin|internal|backup|api|debug|config|wp-admin|dashboard|private|secret|staging|db|graphql)\b", re.IGNORECASE)

_CDN_LIB_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"cdnjs\.cloudflare\.com/ajax/libs/([A-Za-z0-9_.-]+)/(\d+\.\d+\.\d+[\w.-]*)/", re.IGNORECASE),
    re.compile(r"cdn\.jsdelivr\.net/npm/(@?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)@(\d+\.\d+\.\d+[\w.-]*)", re.IGNORECASE),
    re.compile(r"unpkg\.com/(@?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)@(\d+\.\d+\.\d+[\w.-]*)", re.IGNORECASE),
    re.compile(r"ajax\.googleapis\.com/ajax/libs/([A-Za-z0-9_.-]+)/(\d+\.\d+\.\d+[\w.-]*)/", re.IGNORECASE),
    re.compile(r"/([a-z][a-z0-9_.-]{1,28})-(\d+\.\d+\.\d+)(?:\.min)?\.js(?:$|\?)", re.IGNORECASE),
]

_CDN_LIB_ALIASES: dict[str, str] = {
    "jqueryui": "jquery-ui",
    "jquery-ui": "jquery-ui",
    "angularjs": "angular",
    "twitter-bootstrap": "bootstrap",
}

_KNOWN_QS_JS_LIBS: dict[str, str] = {
    "jquery": "jquery",
    "jquery-migrate": "jquery-migrate",
    "jquery-ui": "jquery-ui",
    "bootstrap": "bootstrap",
    "lodash": "lodash",
    "moment": "moment",
    "axios": "axios",
    "vue": "vue",
    "react": "react",
    "react-dom": "react-dom",
    "angular": "angular",
    "underscore": "underscore",
    "handlebars": "handlebars",
    "dompurify": "dompurify",
    "chart": "chart.js",
    "d3": "d3",
    "popper": "@popperjs/core",
    "swiper": "swiper",
    "select2": "select2",
    "datatables": "datatables.net",
    "marked": "marked",
    "prism": "prismjs",
    "js.cookie": "js-cookie",
}
_QS_VER_RE = re.compile(r"/([a-z][a-z0-9._-]{1,28}?)(?:\.min)?\.js\?(?:[^#]*&)?(?:ver|v)=(\d+\.\d+\.\d+[\w.-]*)", re.IGNORECASE)

_JS_SINK_RES: list[tuple[str, str, Severity, str, re.Pattern[str]]] = [
    ("WEB-JS-EVAL", "Dynamic eval()/new Function() in client bundle", Severity.MEDIUM, "CWE-95", re.compile(r"\b(?:eval|new\s+Function)\s*\(")),
    ("WEB-JS-INNERHTML", "innerHTML/outerHTML assignment in client bundle", Severity.LOW, "CWE-79", re.compile(r"\.(?:innerHTML|outerHTML)\s*=")),
    ("WEB-JS-DOCWRITE", "document.write() call in client bundle", Severity.LOW, "CWE-79", re.compile(r"\bdocument\.write\s*\(")),
    ("WEB-JS-POSTMSG-STAR", "postMessage(..., '*') wildcard targetOrigin", Severity.MEDIUM, "CWE-345", re.compile(r"\.postMessage\s*\([^)]{1,120},\s*['\"]\*['\"]\s*\)")),
    ("WEB-JS-HTTP-API", "Plaintext http:// API URL hardcoded in client JS", Severity.MEDIUM, "CWE-319", re.compile(r"""['"]http://(?!localhost|127\.0\.0\.1|www\.w3\.org|schemas\.)[A-Za-z0-9.-]+(?:/[A-Za-z0-9_./-]*)?['"]""")),
    ("WEB-JS-STORAGE-AUTH", "localStorage.setItem() with auth/token key in JS bundle", Severity.LOW, "CWE-922", re.compile(r"""localStorage\.setItem\s*\(\s*['"][^'"]*(?:token|jwt|auth|secret|api_?key)[^'"]*['"]""", re.IGNORECASE)),
]
_API_PATH_RE = re.compile(r"""['"](/(?:api|v\d|graphql|auth|oauth|admin)[A-Za-z0-9_./{}-]{0,60})['"]""")
_SOURCEMAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s]+)")
_GITHUB_HINT_RE = re.compile(r"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)(?:\.git)?", re.IGNORECASE)
_INLINE_SCRIPT_RE = re.compile(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL)
_VERCEL_ERROR_REMEDIATIONS: dict[str, tuple[str, Severity]] = {
    "DEPLOYMENT_DISABLED": ("Deployment disabled (often billing/fair-use limit or paused project). Check Vercel dashboard limits and re-enable.", Severity.HIGH),
    "FUNCTION_INVOCATION_FAILED": ("Serverless function threw an unhandled exception. Inspect Vercel runtime logs for the failing route.", Severity.HIGH),
    "MIDDLEWARE_INVOCATION_FAILED": ("Edge middleware crashed. Audit middleware exception handling and env vars.", Severity.HIGH),
    "MIDDLEWARE_INVOCATION_TIMEOUT": ("Edge middleware exceeded timeout limit. Remove slow external calls from middleware.", Severity.MEDIUM),
    "EDGE_FUNCTION_INVOCATION_FAILED": ("Edge function failed at runtime. Check Edge logs and Web API compatibility.", Severity.HIGH),
    "RESOURCE_EXHAUSTED": ("Hosting compute/bandwidth quota exhausted. Check plan quotas and cache rules.", Severity.HIGH),
    "NOT_FOUND": ("Vercel deployment or route returned NOT_FOUND. Verify routing rewrites and vercel.json outputDirectory.", Severity.MEDIUM),
}
_CF_ORIGIN_ERRORS: dict[int, str] = {
    520: "Origin returned an unknown/empty response to Cloudflare.",
    521: "Origin web server refused connection from Cloudflare.",
    522: "TCP connection timed out between Cloudflare and origin.",
    523: "Origin is unreachable from Cloudflare.",
    524: "Origin took too long to respond (timeout).",
    525: "TLS handshake failed between Cloudflare and origin.",
    526: "Origin TLS certificate failed strict validation.",
}

_TECH_RULES: list[tuple[str, str, str, str, re.Pattern[str]]] = [
    ("Cloudflare", "cdn", "header", "server", re.compile(r"cloudflare", re.IGNORECASE)),
    ("Vercel", "cdn", "header", "x-vercel-id", re.compile(r".+")),
    ("Netlify", "cdn", "header", "server", re.compile(r"netlify", re.IGNORECASE)),
    ("Nginx", "server", "header", "server", re.compile(r"nginx", re.IGNORECASE)),
    ("Apache", "server", "header", "server", re.compile(r"apache", re.IGNORECASE)),
    ("Express", "framework", "header", "x-powered-by", re.compile(r"express", re.IGNORECASE)),
    ("PHP", "framework", "header", "x-powered-by", re.compile(r"php", re.IGNORECASE)),
    ("ASP.NET", "framework", "header", "x-powered-by", re.compile(r"asp\.net", re.IGNORECASE)),
    ("Next.js", "framework", "html", "body", re.compile(r"__NEXT_DATA__|/_next/static/")),
    ("Nuxt", "framework", "html", "body", re.compile(r"__NUXT__|/_nuxt/")),
    ("Vite", "framework", "html", "body", re.compile(r"/assets/index-[A-Za-z0-9_-]+\.js|@vite/client")),
    ("WordPress", "framework", "html", "body", re.compile(r"/wp-content/|generator\" content=\"WordPress", re.IGNORECASE)),
    ("React", "library", "html", "body", re.compile(r"react-dom|__reactContainer|data-reactroot", re.IGNORECASE)),
    ("Vue", "library", "html", "body", re.compile(r"data-v-[0-9a-f]{6,}|vue\.runtime", re.IGNORECASE)),
    ("Angular", "framework", "html", "body", re.compile(r"ng-version=|app-root", re.IGNORECASE)),
    ("jQuery", "library", "html", "body", re.compile(r"jquery(?:-\d|\.min\.js)", re.IGNORECASE)),
    ("Bootstrap", "library", "html", "body", re.compile(r"bootstrap(?:\.min)?\.(?:css|js)", re.IGNORECASE)),
    ("Google Tag Manager / Analytics", "analytics", "html", "body", re.compile(r"googletagmanager\.com|google-analytics\.com|gtag\(")),
    ("Sentry", "analytics", "html", "body", re.compile(r"sentry\.io|__SENTRY__", re.IGNORECASE)),
    ("Stripe", "auth", "html", "body", re.compile(r"js\.stripe\.com", re.IGNORECASE)),
]


def _fid(rule: str, target: str) -> str:
    return f"{rule}-{hashlib.sha256(f'{rule}:{target}'.encode()).hexdigest()[:10]}"


def inspect_tls_certificate(url: str, *, validate_url_fn=None, timeout_sec: float = 6.0) -> tuple[TlsInfo, list[SecurityFinding]]:
    """Perform a read-only TLS handshake on an SSRF-validated HTTPS host and inspect its X.509 certificate."""
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return TlsInfo(error="Target is not HTTPS."), []
    if validate_url_fn is not None:
        validate_url_fn(url)
    host = parsed.hostname
    port = parsed.port or 443
    findings: list[SecurityFinding] = []
    try:
        ca_file = ssl.get_default_verify_paths().cafile
        if not ca_file:
            with contextlib.suppress(Exception):
                import certifi

                ca_file = certifi.where()
        ctx = ssl.create_default_context(cafile=ca_file)
        with (
            socket.create_connection((host, port), timeout=timeout_sec) as raw_sock,
            ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock,
        ):
            proto = tls_sock.version()
            cipher_tuple = tls_sock.cipher()
            cipher_name = cipher_tuple[0] if cipher_tuple else None
            cipher_bits = int(cipher_tuple[2]) if cipher_tuple and len(cipher_tuple) >= 3 and cipher_tuple[2] else None
            der = tls_sock.getpeercert(binary_form=True)
        if not der:
            return TlsInfo(protocol=proto, cipher=cipher_name, cipher_bits=cipher_bits, error="No peer certificate returned."), []
        cert = x509.load_der_x509_certificate(der)
        issuer = cert.issuer.rfc4514_string()
        subject = cert.subject.rfc4514_string()
        sans: list[str] = []
        with contextlib.suppress(x509.ExtensionNotFound):
            ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            sans = [str(v) for v in ext.value.get_values_for_type(x509.DNSName)[:20]]
        nb = cert.not_valid_before_utc
        na = cert.not_valid_after_utc
        days_left = (na - datetime.now(UTC)).days

        if proto in {"SSLv3", "TLSv1", "TLSv1.1"}:
            findings.append(SecurityFinding(
                id=_fid("WEB-TLS-WEAK-PROTO", url), rule_id="WEB-TLS-WEAK-PROTO", category="web",
                severity=Severity.HIGH, confidence=Confidence.HIGH,
                title=f"Deprecated TLS protocol negotiated ({proto})",
                description="TLS versions prior to 1.2 have known cryptographic weaknesses.",
                remediation="Disable TLS 1.0/1.1 and enforce TLS 1.2+ (prefer TLS 1.3).",
                file=url, cwe="CWE-327", owasp="A02:2021-Cryptographic Failures", snippet=str(proto), context="web",
            ))
        if cipher_name and _WEAK_CIPHER_RE.search(cipher_name):
            findings.append(SecurityFinding(
                id=_fid("WEB-TLS-WEAK-CIPHER", url), rule_id="WEB-TLS-WEAK-CIPHER", category="web",
                severity=Severity.HIGH, confidence=Confidence.HIGH,
                title=f"Weak TLS cipher suite negotiated ({cipher_name})",
                description="Weak ciphers expose encrypted sessions to downgrade or brute-force attacks.",
                remediation="Restrict server cipher suites to modern AEAD suites (AES-GCM, CHACHA20-POLY1305).",
                file=url, cwe="CWE-327", owasp="A02:2021-Cryptographic Failures", snippet=cipher_name, context="web",
            ))
        if days_left < 0:
            findings.append(SecurityFinding(
                id=_fid("WEB-TLS-EXPIRED", url), rule_id="WEB-TLS-EXPIRED", category="web",
                severity=Severity.CRITICAL, confidence=Confidence.HIGH,
                title="TLS certificate has expired",
                description=f"Certificate expired {abs(days_left)} day(s) ago ({na.isoformat()}).",
                remediation="Renew and deploy a valid TLS certificate immediately.",
                file=url, cwe="CWE-295", owasp="A02:2021-Cryptographic Failures", snippet=na.isoformat(), context="web",
            ))
        elif days_left < 30:
            findings.append(SecurityFinding(
                id=_fid("WEB-TLS-EXPIRING", url), rule_id="WEB-TLS-EXPIRING", category="web",
                severity=Severity.MEDIUM, confidence=Confidence.HIGH,
                title=f"TLS certificate expires soon ({days_left} days)",
                description=f"Certificate expires on {na.isoformat()}.",
                remediation="Enable automated certificate renewal (e.g. ACME/Certbot) before expiry.",
                file=url, cwe="CWE-295", owasp="A02:2021-Cryptographic Failures", snippet=na.isoformat(), context="web",
            ))

        return TlsInfo(
            protocol=proto,
            cipher=cipher_name,
            cipher_bits=cipher_bits,
            issuer=issuer[:160],
            subject=subject[:160],
            sans=sans,
            not_before=nb.isoformat().replace("+00:00", "Z"),
            not_after=na.isoformat().replace("+00:00", "Z"),
            days_remaining=days_left,
        ), findings
    except Exception as exc:
        return TlsInfo(error=f"{type(exc).__name__}: {str(exc)[:140]}"), []


def analyze_csp_directives(csp_value: str | None, url: str) -> tuple[list[CspDirective], list[SecurityFinding]]:
    """Parse Content-Security-Policy into directives and flag unsafe relaxations."""
    if not csp_value:
        return [], []
    directives: list[CspDirective] = []
    findings: list[SecurityFinding] = []
    seen_names: set[str] = set()
    for part in csp_value.split(";"):
        toks = part.strip().split()
        if not toks:
            continue
        dname = toks[0].lower()
        vals = toks[1:]
        seen_names.add(dname)
        issues: list[str] = []
        low_vals = [v.lower() for v in vals]
        if dname in {"script-src", "default-src"}:
            if "'unsafe-inline'" in low_vals:
                issues.append("allows 'unsafe-inline'")
            if "'unsafe-eval'" in low_vals:
                issues.append("allows 'unsafe-eval'")
            if "*" in low_vals:
                issues.append("wildcard '*' source")
        if dname == "script-src" and ("data:" in low_vals or "https:" in low_vals):
            issues.append("broad scheme allowance (data:/https:)")
        directives.append(CspDirective(directive=dname, values=vals[:12], issues=issues))
        if issues and dname in {"script-src", "default-src"}:
            findings.append(SecurityFinding(
                id=_fid(f"WEB-CSP-{dname.upper()}", url), rule_id=f"WEB-CSP-{dname.upper()}", category="web",
                severity=Severity.MEDIUM if "'unsafe-eval'" in low_vals or "*" in low_vals else Severity.LOW,
                confidence=Confidence.HIGH,
                title=f"Weak CSP {dname} directive ({', '.join(issues)})",
                description=f"CSP directive '{dname}' weakens XSS script containment.",
                remediation="Use cryptographic nonces/hashes instead of 'unsafe-inline'/'unsafe-eval' and list explicit script hosts.",
                file=url, cwe="CWE-693", owasp="A05:2021-Security Misconfiguration",
                snippet=f"{dname} {' '.join(vals)}"[:140], context="web",
            ))
    missing_hard = [d for d in ("object-src", "base-uri", "frame-ancestors") if d not in seen_names]
    if missing_hard:
        findings.append(SecurityFinding(
            id=_fid("WEB-CSP-MISSING-DIR", url), rule_id="WEB-CSP-MISSING-DIR", category="web",
            severity=Severity.LOW, confidence=Confidence.HIGH,
            title=f"CSP omits hardening directive(s): {', '.join(missing_hard)}",
            description="Omitting object-src 'none', base-uri 'self', or frame-ancestors leaves plugin/base-tag/framing gaps.",
            remediation="Add object-src 'none'; base-uri 'self'; frame-ancestors 'none' (or explicit origins).",
            file=url, cwe="CWE-693", owasp="A05:2021-Security Misconfiguration",
            snippet=f"Missing: {', '.join(missing_hard)}", context="web",
        ))
    return directives, findings


def analyze_hsts(hsts_value: str | None, url: str) -> list[SecurityFinding]:
    if not hsts_value:
        return []
    out: list[SecurityFinding] = []
    m = re.search(r"max-age=(\d+)", hsts_value, re.IGNORECASE)
    if m and int(m.group(1)) < 15_768_000:
        out.append(SecurityFinding(
            id=_fid("WEB-HSTS-SHORT", url), rule_id="WEB-HSTS-SHORT", category="web",
            severity=Severity.LOW, confidence=Confidence.HIGH,
            title=f"HSTS max-age is short ({m.group(1)}s)",
            description="Short HSTS max-age (< 180 days) reduces downgrade protection window.",
            remediation="Raise Strict-Transport-Security max-age to at least 31536000 (1 year).",
            file=url, cwe="CWE-319", owasp="A02:2021-Cryptographic Failures", snippet=hsts_value[:140], context="web",
        ))
    return out


def fingerprint_tech_stack(hdrs: dict[str, str], html_text: str) -> list[TechSignal]:
    out: list[TechSignal] = []
    seen: set[str] = set()
    for name, cat, kind, field, pat in _TECH_RULES:
        if name in seen:
            continue
        hay = hdrs.get(field, "") if kind == "header" else html_text
        if hay and pat.search(hay):
            seen.add(name)
            ev = f"{field}: {hay[:60]}" if kind == "header" else f"matched /{pat.pattern[:40]}/ in HTML"
            out.append(TechSignal(name=name, category=cat, evidence=ev))
    return out


def inspect_public_metadata(
    base_url: str,
    client: httpx.Client,
    *,
    validate_url_fn=None,
) -> tuple[list[PublicFileCheck], list[SecurityFinding]]:
    """Read-only check of 3 standard public metadata files: security.txt, robots.txt, sitemap.xml."""
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    checks: list[PublicFileCheck] = []
    findings: list[SecurityFinding] = []
    for path in ("/.well-known/security.txt", "/robots.txt", "/sitemap.xml"):
        full = urljoin(origin, path)
        try:
            cur_url = full
            r: httpx.Response | None = None
            for _ in range(4):
                if validate_url_fn is not None:
                    validate_url_fn(cur_url)
                hop = client.get(cur_url, headers={"User-Agent": "sbomforge-passive-audit/0.1"}, timeout=6.0)
                if hop.status_code in {301, 302, 303, 307, 308} and hop.headers.get("location"):
                    cur_url = urljoin(cur_url, hop.headers["location"])
                    continue
                r = hop
                break
            if r is None:
                checks.append(PublicFileCheck(path=path, present=False, detail="Too many redirects."))
                continue
            ok = r.status_code == 200 and len(r.content) > 0
            txt = r.text[:16_000] if ok else ""
            highlights: list[str] = []
            if path == "/.well-known/security.txt":
                if ok and "contact:" in txt.lower():
                    highlights = [ln.strip()[:100] for ln in txt.splitlines() if ln.lower().startswith(("contact:", "expires:", "policy:"))][:5]
                    exp_line = next((ln.split(":", 1)[1].strip() for ln in txt.splitlines() if ln.lower().startswith("expires:")), "")
                    if exp_line:
                        with contextlib.suppress(ValueError):
                            exp_dt = datetime.fromisoformat(exp_line.replace("Z", "+00:00"))
                            if exp_dt.tzinfo is None:
                                exp_dt = exp_dt.replace(tzinfo=UTC)
                            days_exp = (exp_dt - datetime.now(UTC)).days
                            if days_exp < 0:
                                findings.append(SecurityFinding(
                                    id=_fid("WEB-SECURITY-TXT-EXPIRED", base_url), rule_id="WEB-SECURITY-TXT-EXPIRED", category="web",
                                    severity=Severity.LOW, confidence=Confidence.HIGH,
                                    title=f"RFC 9116 security.txt expired ({abs(days_exp)}d ago)",
                                    description=f"security.txt Expires field ({exp_line}) is in the past.",
                                    remediation="Renew /.well-known/security.txt with an updated future Expires timestamp.",
                                    file=full, cwe="CWE-16", owasp="A05:2021-Security Misconfiguration",
                                    snippet=f"Expires: {exp_line}", context="web",
                                ))
                            elif days_exp < 30:
                                findings.append(SecurityFinding(
                                    id=_fid("WEB-SECURITY-TXT-EXPIRING", base_url), rule_id="WEB-SECURITY-TXT-EXPIRING", category="web",
                                    severity=Severity.LOW, confidence=Confidence.HIGH,
                                    title=f"RFC 9116 security.txt expires soon ({days_exp}d)",
                                    description=f"security.txt Expires field ({exp_line}) is less than 30 days away.",
                                    remediation="Refresh /.well-known/security.txt Expires timestamp before expiry.",
                                    file=full, cwe="CWE-16", owasp="A05:2021-Security Misconfiguration",
                                    snippet=f"Expires: {exp_line}", context="web",
                                ))
                    checks.append(PublicFileCheck(path=path, present=True, status_code=r.status_code, detail="RFC 9116 security.txt published.", highlights=highlights))
                else:
                    checks.append(PublicFileCheck(path=path, present=False, status_code=r.status_code, detail="No valid RFC 9116 security.txt found."))
            elif path == "/robots.txt":
                if ok and ("user-agent:" in txt.lower() or "disallow:" in txt.lower()):
                    disallowed = [ln.split(":", 1)[1].strip() for ln in txt.splitlines() if ln.lower().startswith("disallow:") and ln.split(":", 1)[1].strip()]
                    sens = [d for d in disallowed if _SENSITIVE_ROBOTS_RE.search(d)]
                    highlights = disallowed[:8]
                    checks.append(PublicFileCheck(path=path, present=True, status_code=r.status_code, detail=f"{len(disallowed)} Disallow rule(s), {len(sens)} sensitive path hint(s).", highlights=highlights))
                    if sens:
                        findings.append(SecurityFinding(
                            id=_fid("WEB-ROBOTS-SENSITIVE", base_url), rule_id="WEB-ROBOTS-SENSITIVE", category="web",
                            severity=Severity.LOW, confidence=Confidence.HIGH,
                            title=f"robots.txt advertises {len(sens)} sensitive path hint(s)",
                            description="Public robots.txt entries reveal admin/internal/API route hints to crawlers.",
                            remediation="Ensure listed routes enforce strict authentication (robots.txt is not access control).",
                            file=full, cwe="CWE-200", owasp="A01:2021-Broken Access Control",
                            snippet=", ".join(sens[:4]), context="web",
                        ))
                else:
                    checks.append(PublicFileCheck(path=path, present=False, status_code=r.status_code, detail="No robots.txt published."))
            elif path == "/sitemap.xml":
                if ok and "<loc>" in txt.lower():
                    locs = re.findall(r"<loc>([^<]+)</loc>", txt, re.IGNORECASE)
                    checks.append(PublicFileCheck(path=path, present=True, status_code=r.status_code, detail=f"Found {len(locs)} indexed URL(s).", highlights=locs[:6]))
                else:
                    checks.append(PublicFileCheck(path=path, present=False, status_code=r.status_code, detail="No sitemap.xml published."))
        except Exception as exc:
            checks.append(PublicFileCheck(path=path, present=False, detail=f"Skipped ({type(exc).__name__})."))
    return checks, findings


def detect_client_libraries(script_urls: list[str]) -> list[WebDetectedLib]:
    libs: list[WebDetectedLib] = []
    seen: set[tuple[str, str]] = set()
    for su in script_urls:
        matched = False
        for pat in _CDN_LIB_PATTERNS:
            m = pat.search(su)
            if m:
                raw_pkg = m.group(1).strip("/").lower()
                name = _CDN_LIB_ALIASES.get(raw_pkg, raw_pkg)
                ver = m.group(2).strip()
                if (name, ver) not in seen:
                    seen.add((name, ver))
                    libs.append(WebDetectedLib(name=name, version=ver, purl=f"pkg:npm/{name}@{ver}", source_url=su[:160]))
                matched = True
                break
        if matched:
            continue
        qm = _QS_VER_RE.search(su)
        if qm:
            raw_name = qm.group(1).strip().lower()
            pkg = _KNOWN_QS_JS_LIBS.get(raw_name)
            ver = qm.group(2).strip()
            if pkg and (pkg, ver) not in seen:
                seen.add((pkg, ver))
                libs.append(WebDetectedLib(name=pkg, version=ver, purl=f"pkg:npm/{pkg}@{ver}", source_url=su[:160]))
    return libs[:25]


_WEB_KEV_CACHE: dict[str, Any] = {"ts": 0.0, "map": {}}
_SEV_ORDER = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.UNKNOWN: 0,
}


def _get_web_kev_map(client: httpx.Client) -> dict[str, str]:
    now = datetime.now(UTC).timestamp()
    if _WEB_KEV_CACHE["map"] and (now - float(_WEB_KEV_CACHE["ts"])) < 3600.0:
        return _WEB_KEV_CACHE["map"]
    kmap = _load_kev_map(client, storage=None, offline=False)
    if kmap:
        _WEB_KEV_CACHE["ts"] = now
        _WEB_KEV_CACHE["map"] = kmap
    return kmap


def check_client_libs_osv(
    libs: list[WebDetectedLib],
    client: httpx.Client,
    site_url: str,
    *,
    hydrate_details: bool = True,
    check_kev: bool = False,
    max_detail_fetches: int = 15,
) -> list[SecurityFinding]:
    """Query OSV.dev batch API for detected frontend libraries and hydrate real severity/CVEs/fixed versions."""
    if not libs:
        return []
    findings: list[SecurityFinding] = []
    detail_cache: dict[str, dict[str, Any]] = {}
    try:
        resp = client.post(
            "https://api.osv.dev/v1/querybatch",
            json={"queries": [{"package": {"purl": lib.purl}} for lib in libs]},
            timeout=10.0,
        )
        if resp.status_code >= 400:
            return []
        results = (resp.json() or {}).get("results") or []
        kev_map: dict[str, str] = {}
        if check_kev:
            with contextlib.suppress(Exception):
                kev_map = _get_web_kev_map(client)
        fetches = 0
        for lib, res in zip(libs, results, strict=False):
            vulns = res.get("vulns") or []
            if not vulns:
                continue
            vids = [str(v.get("id")) for v in vulns if v.get("id")]
            lib.vuln_count = len(vids)
            lib.vuln_ids = vids[:8]
            advisories: list[WebLibAdvisory] = []
            max_sev = Severity.UNKNOWN
            for vid in vids[:8]:
                vobj: dict[str, Any] = {}
                if hydrate_details:
                    if vid in detail_cache:
                        vobj = detail_cache[vid]
                    elif fetches < max_detail_fetches:
                        fetches += 1
                        try:
                            vr = client.get(OSV_VULN_URL.format(vuln_id=vid), timeout=4.0)
                            if vr.status_code == 200:
                                vobj = vr.json() or {}
                        except Exception:
                            vobj = {}
                        detail_cache[vid] = vobj
                sev_enum, cvss = _map_severity(vobj) if vobj else (Severity.UNKNOWN, None)
                aliases = [str(a) for a in (vobj.get("aliases") or []) if isinstance(a, str)]
                cve_id = next((a.upper() for a in aliases if a.upper().startswith("CVE-")), None)
                in_kev = bool(cve_id and cve_id in kev_map) or (vid.upper() in kev_map)
                fixed_list = _extract_fixed_versions(vobj) if vobj else []
                summary = str(vobj.get("summary") or vobj.get("details") or "")[:240]
                adv_url = _extract_advisory_url(vid, vobj) if vobj else f"https://osv.dev/vulnerability/{vid}"
                if in_kev and _SEV_ORDER[sev_enum] < _SEV_ORDER[Severity.HIGH]:
                    sev_enum = Severity.CRITICAL
                if _SEV_ORDER[sev_enum] > _SEV_ORDER[max_sev]:
                    max_sev = sev_enum
                advisories.append(
                    WebLibAdvisory(
                        id=vid,
                        cve_id=cve_id,
                        severity=sev_enum.value,
                        cvss_score=cvss,
                        in_kev=in_kev,
                        summary=summary,
                        fixed_version=fixed_list[0] if fixed_list else None,
                        advisory_url=adv_url,
                    )
                )
            lib.advisories = advisories
            # Batched FIRST.org EPSS lookup for public CVE IDs (best-effort, zero secrets sent)
            if check_kev:
                cve_ids = sorted({a.cve_id for a in advisories if a.cve_id})
                if cve_ids:
                    with contextlib.suppress(Exception):
                        er = client.get(
                            "https://api.first.org/data/v1/epss",
                            params={"cve": ",".join(cve_ids[:50])},
                            timeout=5.0,
                        )
                        if er.status_code == 200:
                            epss_map = {
                                str(row.get("cve") or "").upper(): round(float(row["epss"]), 4)
                                for row in ((er.json() or {}).get("data") or [])
                                if isinstance(row, dict) and row.get("epss") is not None
                            }
                            for adv in advisories:
                                if adv.cve_id and adv.cve_id in epss_map:
                                    adv.epss_score = epss_map[adv.cve_id]
            finding_sev = max_sev if max_sev != Severity.UNKNOWN else Severity.MEDIUM
            fix_hint = next((a.fixed_version for a in advisories if a.fixed_version), None)
            rem = (
                f"Upgrade {lib.name} to >= {fix_hint} and pin Subresource Integrity (SRI) hashes."
                if fix_hint
                else f"Upgrade {lib.name} to the latest patched release and pin Subresource Integrity (SRI) hashes."
            )
            findings.append(SecurityFinding(
                id=_fid("WEB-OUTDATED-LIB", f"{lib.name}@{lib.version}"), rule_id="WEB-OUTDATED-LIB", category="web",
                severity=finding_sev, confidence=Confidence.HIGH,
                title=f"Vulnerable frontend library: {lib.name}@{lib.version} ({len(vids)} advisory/advisories)",
                description=f"OSV.dev matched known vulnerabilities ({', '.join(vids[:5])}) for publicly loaded script.",
                remediation=rem,
                file=lib.source_url or site_url, cwe="CWE-1104", owasp="A06:2021-Vulnerable and Outdated Components",
                snippet=", ".join(f"{a.cve_id or a.id} ({a.severity})" for a in advisories[:4])[:160], context="web",
            ))
    except Exception:
        return []
    return findings


_EXCERPT_SECRET_HINT_RE = re.compile(
    r"(?i)(?:api_?key|secret|token|pass(?:word|wd)?|pwd|client_?secret|private_?key|auth_?token)\s*[:=]"
)
_EXCERPT_QUOTED_RE = re.compile(r"""(["'])(?:(?=(\\?))\2.){6,}?\1""")


def format_code_excerpt(
    lines: list[str],
    line_no: int | None,
    *,
    radius: int = 2,
    redact_line: bool = False,
    secret_res: list[tuple[str, str, re.Pattern[str]]] | None = None,
) -> str:
    """Build a redacted line-numbered excerpt without importing ai_hub/web_audit."""
    if not lines:
        return ""
    clamped = min(len(lines), max(1, line_no or 1))
    lo = max(1, clamped - radius)
    hi = min(len(lines), clamped + radius)
    out: list[str] = []
    for i in range(lo, hi + 1):
        is_hit = i == clamped
        txt = lines[i - 1]
        for _sr, _st, spat in secret_res or []:
            txt = spat.sub(lambda m: m.group(0).replace(m.group(1), "<REDACTED>"), txt)
        if (redact_line and is_hit) or _EXCERPT_SECRET_HINT_RE.search(txt):
            txt = _EXCERPT_QUOTED_RE.sub(lambda m: f"{m.group(1)}<REDACTED>{m.group(1)}", txt)
        out.append(f"{'>' if is_hit else ' '}{i:4d} | {txt[:180]}")
    return "\n".join(out)


def _extract_github_hints(text: str, *, limit: int = 8) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for m in _GITHUB_HINT_RE.finditer(text or ""):
        owner = m.group(1)
        repo = m.group(2).removesuffix(".git")
        cand = f"https://github.com/{owner}/{repo}"
        key = cand.lower()
        if key not in seen:
            seen.add(key)
            out.append(cand)
        if len(out) >= limit:
            break
    return out


def inspect_hosting_errors(
    url: str,
    status_code: int,
    headers_map: dict[str, str],
) -> list[SecurityFinding]:
    """Passively detect Vercel, Netlify, Cloudflare, CloudFront, and HTTP 4xx/5xx hosting/deployment error states."""
    findings: list[SecurityFinding] = []
    ver_err = (headers_map.get("x-vercel-error") or "").strip().upper()
    if ver_err:
        desc, sev = _VERCEL_ERROR_REMEDIATIONS.get(
            ver_err,
            (f"Vercel reported error code '{ver_err}'. Check Vercel deployment/runtime logs.", Severity.MEDIUM),
        )
        ver_id = headers_map.get("x-vercel-id") or ""
        findings.append(SecurityFinding(
            id=_fid(f"WEB-HOST-VERCEL-{ver_err}", url),
            rule_id=f"WEB-HOST-VERCEL-{ver_err}",
            category="web",
            severity=sev,
            confidence=Confidence.HIGH,
            title=f"Vercel deployment/runtime error: {ver_err} (HTTP {status_code})",
            description=desc,
            remediation="Resolve the Vercel error in the project dashboard/logs, verify environment variables, and re-deploy.",
            file=url,
            cwe="CWE-755",
            owasp="A05:2021-Security Misconfiguration",
            snippet=f"x-vercel-error: {ver_err}" + (f" | x-vercel-id: {ver_id}" if ver_id else ""),
            context="web",
        ))
    if headers_map.get("cf-ray") and status_code in _CF_ORIGIN_ERRORS:
        findings.append(SecurityFinding(
            id=_fid(f"WEB-HOST-CF-{status_code}", url),
            rule_id=f"WEB-HOST-CF-{status_code}",
            category="web",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            title=f"Cloudflare origin error HTTP {status_code}",
            description=_CF_ORIGIN_ERRORS[status_code],
            remediation="Check origin server health, firewall allowlists, TLS certificate validity, and upstream latency.",
            file=url,
            cwe="CWE-755",
            owasp="A05:2021-Security Misconfiguration",
            snippet=f"HTTP {status_code} | cf-ray: {headers_map.get('cf-ray', '')[:60]}",
            context="web",
        ))
    if headers_map.get("x-amz-cf-id") and "error from cloudfront" in (headers_map.get("x-cache") or "").lower():
        findings.append(SecurityFinding(
            id=_fid("WEB-HOST-CLOUDFRONT-ERROR", url),
            rule_id="WEB-HOST-CLOUDFRONT-ERROR",
            category="web",
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            title=f"CloudFront origin error (HTTP {status_code})",
            description="CloudFront returned an error cached from or generated against the origin.",
            remediation="Inspect origin server logs, CloudFront behavior rules, and SSL/TLS origin policy.",
            file=url,
            cwe="CWE-755",
            owasp="A05:2021-Security Misconfiguration",
            snippet=f"x-cache: {headers_map.get('x-cache', '')[:80]}",
            context="web",
        ))
    if status_code >= 500 and not findings:
        findings.append(SecurityFinding(
            id=_fid(f"WEB-HOST-HTTP-{status_code}", url),
            rule_id="WEB-HOST-HTTP-ERROR",
            category="web",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            title=f"Server error response (HTTP {status_code})",
            description=f"Target returned HTTP {status_code} on passive GET, indicating an application or upstream outage.",
            remediation="Inspect server/reverse-proxy logs, add graceful fallback handling, and monitor availability.",
            file=url,
            cwe="CWE-755",
            owasp="A05:2021-Security Misconfiguration",
            snippet=f"HTTP {status_code}",
            context="web",
        ))
    elif status_code in {402, 403, 404} and not ver_err and not findings:
        platform = (
            "Netlify" if headers_map.get("x-nf-request-id")
            else "Vercel" if headers_map.get("x-vercel-id")
            else "Fly.io" if headers_map.get("fly-request-id")
            else "Render" if headers_map.get("x-render-origin-server")
            else "Railway" if headers_map.get("x-railway-edge")
            else "Web server"
        )
        findings.append(SecurityFinding(
            id=_fid(f"WEB-HOST-HTTP-{status_code}", url),
            rule_id="WEB-HOST-HTTP-ERROR",
            category="web",
            severity=Severity.MEDIUM if status_code == 402 else Severity.LOW,
            confidence=Confidence.HIGH,
            title=f"{platform} returned HTTP {status_code} on landing URL",
            description="Landing URL returned an access, billing/quota, or missing-route HTTP error.",
            remediation="Confirm deployment status, route configuration, and public accessibility of this URL.",
            file=url,
            cwe="CWE-755",
            owasp="A05:2021-Security Misconfiguration",
            snippet=f"HTTP {status_code} ({platform})",
            context="web",
        ))
    return findings


def inspect_inline_scripts(
    base_url: str,
    html_text: str,
    secret_res: list[tuple[str, str, re.Pattern[str]]],
    *,
    max_blocks: int = 8,
) -> tuple[list[SecurityFinding], list[str]]:
    """Scan inline <script> blocks in publicly served HTML for risky DOM sinks, redacted secrets, and GitHub links."""
    findings: list[SecurityFinding] = []
    gh_hints: list[str] = []
    if not html_text:
        return findings, gh_hints
    html_lines = html_text.splitlines()
    for idx, m_blk in enumerate(_INLINE_SCRIPT_RE.finditer(html_text), 1):
        if idx > max_blocks:
            break
        code = m_blk.group(1) or ""
        if len(code.strip()) < 10:
            continue
        base_line = html_text[: m_blk.start(1)].count("\n") + 1
        gh_hints.extend(_extract_github_hints(code, limit=4))
        for srid, stitle, ssev, scwe, spat in _JS_SINK_RES:
            m = spat.search(code)
            if m:
                ln = base_line + code[: m.start()].count("\n")
                excerpt = format_code_excerpt(html_lines, ln, secret_res=secret_res)
                findings.append(SecurityFinding(
                    id=_fid(f"{srid}-INLINE", f"{base_url}:{ln}"),
                    rule_id=srid,
                    category="web",
                    severity=ssev,
                    confidence=Confidence.MEDIUM,
                    title=f"{stitle} (inline <script> #{idx})",
                    description="Potentially unsafe client-side pattern found in inline HTML script.",
                    remediation="Replace unsafe DOM/eval APIs with safe alternatives (textContent, strict origins, HTTPS).",
                    file=base_url,
                    line=ln,
                    cwe=scwe,
                    owasp="A03:2021-Injection",
                    snippet=excerpt or m.group(0)[:140],
                    context="web",
                ))
        for sec_rule, sec_title, sec_pat in secret_res:
            m = sec_pat.search(code)
            if m:
                ln = base_line + code[: m.start()].count("\n")
                excerpt = format_code_excerpt(html_lines, ln, redact_line=True, secret_res=secret_res)
                findings.append(SecurityFinding(
                    id=_fid(f"{sec_rule}-INLINE", f"{base_url}:{ln}"),
                    rule_id=f"{sec_rule}-INLINE",
                    category="web",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    title=f"{sec_title} (inline <script> #{idx})",
                    description="High-confidence credential pattern found in publicly served inline script (redacted).",
                    remediation="Rotate the exposed credential immediately and move secret handling server-side.",
                    file=base_url,
                    line=ln,
                    cwe="CWE-798",
                    owasp="A07:2021-Identification and Authentication Failures",
                    snippet=excerpt or "REDACTED",
                    context="web",
                ))
    return findings, list(dict.fromkeys(gh_hints))[:8]


def inspect_same_origin_js_bundles(
    base_url: str,
    script_urls: list[str],
    client: httpx.Client,
    secret_res: list[tuple[str, str, re.Pattern[str]]],
    *,
    validate_url_fn=None,
    max_bundles: int = 4,
    max_bytes: int = 512 * 1024,
) -> tuple[list[JsBundleReport], list[SecurityFinding]]:
    """Fetch up to 4 same-origin JS bundles passively and check for redacted secrets, risky sinks, source maps, and API paths."""
    base_netloc = urlparse(base_url).netloc.lower()
    same_origin: list[str] = []
    seen_urls: set[str] = set()
    for raw_u in script_urls:
        abs_u = urljoin(base_url, raw_u)
        p = urlparse(abs_u)
        if p.scheme.lower() in {"https", "http"} and p.netloc.lower() == base_netloc and abs_u not in seen_urls:
            seen_urls.add(abs_u)
            same_origin.append(abs_u)

    reports: list[JsBundleReport] = []
    findings: list[SecurityFinding] = []
    for js_url in same_origin[:max_bundles]:
        with contextlib.suppress(Exception):
            if validate_url_fn is not None:
                validate_url_fn(js_url)
            r = client.get(js_url, headers={"User-Agent": "sbomforge-passive-audit/0.1"}, timeout=8.0)
            if r.status_code != 200 or len(r.content) == 0:
                continue
            blob = r.content[:max_bytes]
            txt = blob.decode("utf-8", errors="replace")
            sha = hashlib.sha256(blob).hexdigest()
            sm_match = _SOURCEMAP_RE.search(txt)
            sm_hint = sm_match.group(1)[:120] if sm_match else None
            if sm_hint:
                findings.append(SecurityFinding(
                    id=_fid("WEB-SOURCEMAP-HINT", js_url), rule_id="WEB-SOURCEMAP-HINT", category="web",
                    severity=Severity.LOW, confidence=Confidence.HIGH,
                    title="JavaScript bundle references a source map",
                    description="Source maps can reveal unminified application source code, comments, and internal route structures.",
                    remediation="Avoid publishing .map files to public production origins (upload privately to error tracking).",
                    file=js_url, cwe="CWE-540", owasp="A05:2021-Security Misconfiguration",
                    snippet=f"sourceMappingURL={sm_hint}", context="web",
                ))
            sinks_found: list[str] = []
            txt_lines = txt.splitlines()
            for srid, stitle, ssev, scwe, spat in _JS_SINK_RES:
                m = spat.search(txt)
                if m:
                    sinks_found.append(srid)
                    ln = txt[: m.start()].count("\n") + 1
                    fname = urlparse(js_url).path.rsplit("/", 1)[-1] or js_url
                    excerpt = format_code_excerpt(txt_lines, ln, secret_res=secret_res)
                    is_static_tmpl = (
                        srid == "WEB-JS-INNERHTML"
                        and bool(re.search(r"innerHTML\s*=\s*[`'\"]\s*<[a-z]", txt[m.start() : m.end() + 80], re.IGNORECASE))
                        and "${" not in txt[m.start() : m.end() + 80]
                    )
                    desc = (
                        f"Matched likely static HTML template assignment in {js_url} (line {ln}) — verify no untrusted input reaches this sink."
                        if is_static_tmpl
                        else f"Matched pattern in served JS bundle {js_url} (line {ln})."
                    )
                    findings.append(SecurityFinding(
                        id=_fid(srid, js_url), rule_id=srid, category="web",
                        severity=ssev, confidence=Confidence.MEDIUM,
                        title=f"{stitle} ({fname})" + (" [static template?]" if is_static_tmpl else ""),
                        description=desc,
                        remediation="Audit the flagged bundle call site for untrusted data flow and replace with safe APIs.",
                        file=js_url, line=ln, cwe=scwe, owasp="A03:2021-Injection",
                        snippet=excerpt or m.group(0)[:140], context="web",
                    ))
            secrets_hit = 0
            for sec_rule, sec_title, sec_pat in secret_res:
                m = sec_pat.search(txt)
                if m:
                    secrets_hit += 1
                    ln = txt[: m.start()].count("\n") + 1
                    excerpt = format_code_excerpt(txt_lines, ln, redact_line=True, secret_res=secret_res)
                    findings.append(SecurityFinding(
                        id=_fid(f"{sec_rule}-JS", js_url), rule_id=f"{sec_rule}-JS", category="web",
                        severity=Severity.CRITICAL, confidence=Confidence.HIGH,
                        title=f"{sec_title} (in JS bundle)",
                        description="High-confidence credential pattern discovered in publicly served JavaScript (redacted).",
                        remediation="Remove the secret from frontend code immediately, move server-side, and rotate the key.",
                        file=js_url, line=ln, cwe="CWE-798", owasp="A07:2021-Identification and Authentication Failures",
                        snippet=excerpt or "REDACTED", context="web",
                    ))
            api_paths = sorted(set(_API_PATH_RE.findall(txt)))[:20]
            gh_hints = _extract_github_hints(txt, limit=6)
            reports.append(JsBundleReport(
                url=js_url,
                size_bytes=len(blob),
                sha256=sha,
                source_map_hint=sm_hint,
                sinks_found=sinks_found,
                api_endpoints=api_paths,
                github_hints=gh_hints,
                secrets_redacted=secrets_hit,
            ))
    return reports, findings


def compute_grade_and_fixes(
    headers_map: dict[str, str],
    findings: list[SecurityFinding],
    https_used: bool,
) -> WebDeepInsights:
    """Compute a transparent 0-100 score, A+..F letter grade, roadmap, and tailored security-header config snippets."""
    score = 100
    deductions: list[ScoreDeduction] = []

    def _deduct(reason: str, pts: int, sev: str) -> None:
        nonlocal score
        score -= pts
        deductions.append(ScoreDeduction(reason=reason, points=-pts, severity=sev))

    if not https_used:
        _deduct("Site did not serve over HTTPS", 35, "critical")

    seen_rules = {f.rule_id for f in findings}
    if "WEB-HDR-STRICT_TRANSPORT_SECURITY" in seen_rules:
        _deduct("Missing Strict-Transport-Security (HSTS)", 10, "medium")
    if "WEB-HDR-CONTENT_SECURITY_POLICY" in seen_rules:
        _deduct("Missing Content-Security-Policy (CSP)", 15, "medium")
    if any(r.startswith("WEB-CSP-") for r in seen_rules):
        _deduct("Weak/incomplete CSP directives", 8, "medium")
    if "WEB-HDR-X_CONTENT_TYPE_OPTIONS" in seen_rules:
        _deduct("Missing X-Content-Type-Options: nosniff", 6, "low")
    if "WEB-CLICKJACK" in seen_rules:
        _deduct("Missing X-Frame-Options / frame-ancestors", 6, "low")
    if "WEB-HDR-REFERRER_POLICY" in seen_rules:
        _deduct("Missing Referrer-Policy", 4, "low")
    if "WEB-HDR-PERMISSIONS_POLICY" in seen_rules:
        _deduct("Missing Permissions-Policy", 4, "low")
    if "WEB-CORS-CREDS" in seen_rules:
        _deduct("CORS wildcard '*' with credentials", 20, "high")
    if any(r.startswith("WEB-SECRET-") for r in seen_rules):
        _deduct("Exposed credential pattern in client HTML/JS", 30, "critical")
    if "WEB-OUTDATED-LIB" in seen_rules:
        _deduct("Vulnerable frontend library matched OSV.dev", 20, "high")
    if "WEB-TLS-EXPIRED" in seen_rules or "WEB-TLS-WEAK-PROTO" in seen_rules:
        _deduct("TLS certificate expired or deprecated protocol", 25, "critical")
    if "WEB-COOKIE-FLAGS" in seen_rules:
        _deduct("Cookie missing Secure/HttpOnly/SameSite", 8, "medium")
    if "WEB-MIXED-CONTENT" in seen_rules or "WEB-DEVTOOLS-MIXED-REQ" in seen_rules:
        _deduct("Mixed HTTP content on HTTPS page", 10, "medium")
    if "WEB-DEVTOOLS-PAGEERROR" in seen_rules:
        _deduct("Uncaught runtime JavaScript exception(s)", 6, "medium")
    if "WEB-REDIRECT-DOWNGRADE" in seen_rules:
        _deduct("Redirect chain downgrades HTTPS to HTTP", 15, "high")
    if any(r.startswith("WEB-ERROR-") for r in seen_rules):
        _deduct("Server error/debug stack trace leaked in response", 15, "high")
    if "WEB-SOURCEMAP-EXPOSED" in seen_rules:
        _deduct("Publicly accessible JavaScript source map (.map)", 8, "medium")
    if "WEB-BROKEN-ASSET" in seen_rules or "WEB-ASSET-MIME-MISMATCH" in seen_rules:
        _deduct("Broken page asset or MIME mismatch (SPA 404 fallback)", 6, "medium")
    if "WEB-DEVTOOLS-BLANK-PAGE" in seen_rules:
        _deduct("Rendered page appears blank", 15, "high")
    if "WEB-DEVTOOLS-BROKEN-IMG" in seen_rules:
        _deduct("Broken rendered image(s) in DOM", 4, "low")

    score = max(0, min(100, score))
    grade = (
        "A+" if score >= 95
        else "A" if score >= 85
        else "B" if score >= 75
        else "C" if score >= 60
        else "D" if score >= 45
        else "F"
    )

    # Tailored header recommendations
    rec_headers: dict[str, str] = {}
    if https_used and not headers_map.get("strict-transport-security"):
        rec_headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"
    if not headers_map.get("content-security-policy"):
        rec_headers["Content-Security-Policy"] = "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; img-src 'self' data: https:; script-src 'self'"
    if not headers_map.get("x-content-type-options"):
        rec_headers["X-Content-Type-Options"] = "nosniff"
    if not headers_map.get("x-frame-options") and "frame-ancestors" not in (headers_map.get("content-security-policy") or "").lower():
        rec_headers["X-Frame-Options"] = "DENY"
    if not headers_map.get("referrer-policy"):
        rec_headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    if not headers_map.get("permissions-policy"):
        rec_headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if not headers_map.get("cross-origin-opener-policy"):
        rec_headers["Cross-Origin-Opener-Policy"] = "same-origin"

    nginx = "\n".join([f'add_header {k} "{v}" always;' for k, v in rec_headers.items()]) or "# All baseline headers already set."
    vercel_obj = {
        "headers": [
            {
                "source": "/(.*)",
                "headers": [{"key": k, "value": v} for k, v in rec_headers.items()],
            }
        ]
    }
    vercel_json = json.dumps(vercel_obj, indent=2)
    express_helmet = (
        "import helmet from 'helmet';\n"
        "app.use(helmet({\n"
        "  hsts: { maxAge: 31536000, includeSubDomains: true, preload: true },\n"
        "  contentSecurityPolicy: {\n"
        "    directives: { defaultSrc: [\"'self'\"], objectSrc: [\"'none'\"], frameAncestors: [\"'none'\"] }\n"
        "  },\n"
        "  referrerPolicy: { policy: 'strict-origin-when-cross-origin' }\n"
        "}));"
    )
    fastapi_lines = "\n".join(f'    response.headers.setdefault("{k}", "{v}")' for k, v in rec_headers.items())
    fastapi_snip = (
        "@app.middleware('http')\n"
        "async def security_headers(request, call_next):\n"
        "    response = await call_next(request)\n"
        f"{fastapi_lines or '    pass'}\n"
        "    return response"
    )

    quick_wins = [f"Add {k}" for k in list(rec_headers.keys())[:4]]
    short_term = []
    if "WEB-OUTDATED-LIB" in seen_rules:
        short_term.append("Upgrade vulnerable CDN/JS libraries flagged by OSV.dev and pin SRI hashes.")
    if "WEB-COOKIE-FLAGS" in seen_rules:
        short_term.append("Set Secure, HttpOnly, and SameSite attributes on session/auth cookies.")
    if "WEB-SOURCEMAP-HINT" in seen_rules:
        short_term.append("Stop serving public .map files in production bundles.")
    if not short_term:
        short_term.append("Publish /.well-known/security.txt (RFC 9116) for vulnerability disclosure.")
    architectural = [
        "Enforce nonce-based CSP and eliminate inline scripts/styles.",
        "Run continuous dependency + SARIF scanning in CI/CD before each release.",
    ]

    return WebDeepInsights(
        score=score,
        grade=grade,
        deductions=deductions,
        quick_wins=quick_wins,
        short_term=short_term,
        architectural=architectural,
        snippets=HardeningSnippets(
            nginx=nginx,
            vercel_json=vercel_json,
            express_helmet=express_helmet,
            fastapi=fastapi_snip,
        ),
    )


def emit_web_audit_sarif(url: str, findings: list[SecurityFinding]) -> str:
    """Emit WebAudit findings in OASIS SARIF 2.1.0 format."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    sev_map = {
        Severity.CRITICAL: ("error", "9.5"),
        Severity.HIGH: ("error", "7.5"),
        Severity.MEDIUM: ("warning", "5.5"),
        Severity.LOW: ("note", "3.0"),
        Severity.UNKNOWN: ("note", "1.0"),
    }
    for sf in findings:
        lvl, score = sev_map.get(sf.severity, ("warning", "5.0"))
        if sf.rule_id not in rules:
            rules[sf.rule_id] = {
                "id": sf.rule_id,
                "name": sf.rule_id,
                "shortDescription": {"text": sf.title[:160]},
                "fullDescription": {"text": sf.description},
                "help": {"text": sf.remediation},
                "defaultConfiguration": {"level": lvl},
                "properties": {"security-severity": score, "tags": [t for t in ("security", "web", sf.cwe) if t]},
            }
        results.append({
            "ruleId": sf.rule_id,
            "level": lvl,
            "message": {"text": f"{sf.title}. {sf.remediation}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": sf.file or url}}}],
            "partialFingerprints": {"primaryLocationLineHash": sf.id},
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "SBOMForge-WebAudit", "version": "0.1.0", "rules": list(rules.values())}},
            "results": results,
        }],
    }, indent=2)
