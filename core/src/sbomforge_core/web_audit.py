"""Passive defensive live-URL security auditor: headers, TLS, cookies, CORS, HTML hygiene, and optional Chrome DevTools check."""

from __future__ import annotations

import contextlib
import hashlib
import re
from datetime import UTC, datetime
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import httpx
from pydantic import BaseModel, Field

from sbomforge_core.models import Confidence, SecurityFinding, Severity

_SECRET_CLIENT_RES: list[tuple[str, str, re.Pattern[str]]] = [
    ("WEB-SECRET-AWS", "AWS access key exposed in client HTML/JS", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("WEB-SECRET-GH", "GitHub token exposed in client HTML/JS", re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("WEB-SECRET-SK", "OpenAI/compatible secret key exposed in client HTML/JS", re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{32,})\b")),
    ("WEB-SECRET-GOOGLE", "Google API key pattern exposed in client HTML/JS", re.compile(r"\b(AQ\.[0-9A-Za-z_-]{35,})\b")),
]


class WebHeaderCheck(BaseModel):
    header: str
    present: bool
    value: str | None = None
    status: str  # pass | warn | fail
    detail: str


class WebAuditReport(BaseModel):
    url: str
    final_url: str
    status_code: int
    checked_at: str
    https_used: bool
    checks_passed: int
    checks_total: int
    headers: list[WebHeaderCheck] = Field(default_factory=list)
    findings: list[SecurityFinding] = Field(default_factory=list)
    browser_checked: bool = False
    browser_note: str | None = None
    console_errors: list[str] = Field(default_factory=list)
    failed_requests: list[str] = Field(default_factory=list)


class _HtmlSecurityParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.external_scripts_no_sri: list[str] = []
        self.mixed_content: list[str] = []
        self.insecure_forms: list[str] = []
        self.inline_event_handlers: int = 0
        self.password_autocomplete_off: int = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        ad = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        for k in ad:
            if k.startswith("on"):
                self.inline_event_handlers += 1
        if t == "script":
            src = ad.get("src", "")
            if src.startswith("http://"):
                self.mixed_content.append(f"script:{src[:100]}")
            elif src.startswith(("https://", "//")) and not ad.get("integrity"):
                self.external_scripts_no_sri.append(src[:120])
        elif t in {"img", "iframe", "link", "video", "audio", "source"}:
            ref = ad.get("src") or ad.get("href") or ""
            if ref.startswith("http://"):
                self.mixed_content.append(f"{t}:{ref[:100]}")
        elif t == "form":
            act = ad.get("action", "")
            if act.startswith("http://"):
                self.insecure_forms.append(act[:100])


def _fid(rule: str, target: str) -> str:
    return f"{rule}-{hashlib.sha256(f'{rule}:{target}'.encode()).hexdigest()[:10]}"


def _redact(val: str) -> str:
    s = val.strip()
    return f"{s[:4]}***{s[-2:]} (len={len(s)})" if len(s) > 8 else f"*** (len={len(s)})"


def _now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def run_passive_web_audit(
    url: str,
    *,
    validate_url_fn=None,
    timeout_sec: float = 15.0,
    max_body_bytes: int = 2 * 1024 * 1024,
    http_client: httpx.Client | None = None,
) -> WebAuditReport:
    """
    Passively inspect HTTP security headers, cookies, CORS, HTML hygiene, and exposed client secrets.

    Never sends exploit payloads, fuzzing probes, or hidden-path guesses.
    Validates every redirect hop via `validate_url_fn` when supplied.
    """
    current = url.strip()
    owns_client = http_client is None
    client = http_client or httpx.Client(timeout=timeout_sec, follow_redirects=False)
    try:
        resp: httpx.Response | None = None
        for _ in range(5):
            if validate_url_fn is not None:
                validate_url_fn(current)
            parsed = urlparse(current)
            if parsed.scheme.lower() not in {"https", "http"}:
                raise ValueError("Only https:// or http:// URLs are supported.")
            r = client.get(current, headers={"User-Agent": "sbomforge-passive-audit/0.1"})
            if r.status_code in {301, 302, 303, 307, 308}:
                loc = r.headers.get("location")
                if not loc:
                    break
                current = urljoin(current, loc)
                continue
            resp = r
            break
        if resp is None:
            raise ValueError("Too many redirects while fetching target URL.")

        hdrs = {k.lower(): v for k, v in resp.headers.items()}
        final_url = str(resp.url) if resp.url else current
        https_used = final_url.lower().startswith("https://")
        findings: list[SecurityFinding] = []
        checks: list[WebHeaderCheck] = []

        def _add_finding(rule: str, sev: Severity, title: str, desc: str, rem: str, cwe: str, owasp: str, snippet: str = "") -> None:
            findings.append(
                SecurityFinding(
                    id=_fid(rule, final_url),
                    rule_id=rule,
                    category="web",
                    severity=sev,
                    confidence=Confidence.HIGH,
                    title=title,
                    description=desc,
                    remediation=rem,
                    file=final_url,
                    line=None,
                    cwe=cwe,
                    owasp=owasp,
                    snippet=snippet[:160],
                )
            )

        def _check_header(name: str, severity: Severity, ok_msg: str, missing_msg: str, rem: str, cwe: str, owasp: str, warn_only: bool = False) -> None:
            val = hdrs.get(name.lower())
            present = bool(val)
            checks.append(
                WebHeaderCheck(
                    header=name,
                    present=present,
                    value=val[:200] if val else None,
                    status="pass" if present else ("warn" if warn_only else "fail"),
                    detail=ok_msg if present else missing_msg,
                )
            )
            if not present:
                _add_finding(f"WEB-HDR-{name.upper().replace('-', '_')}", severity, f"Missing {name} header", missing_msg, rem, cwe, owasp)

        if not https_used:
            _add_finding(
                "WEB-NO-HTTPS",
                Severity.HIGH,
                "Target did not serve over HTTPS",
                "Unencrypted HTTP exposes responses and cookies to interception.",
                "Redirect all traffic to HTTPS and enable HSTS.",
                "CWE-319",
                "A02:2021-Cryptographic Failures",
            )
        else:
            _check_header(
                "Strict-Transport-Security",
                Severity.MEDIUM,
                "HSTS enabled.",
                "Missing HSTS lets browsers downgrade initial connections to HTTP.",
                "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
                "CWE-319",
                "A02:2021-Cryptographic Failures",
            )

        _check_header(
            "Content-Security-Policy",
            Severity.MEDIUM,
            "CSP header present.",
            "No Content-Security-Policy header reduces defense-in-depth against XSS and unauthorized scripts.",
            "Define a strict CSP restricting script-src, object-src 'none', and frame-ancestors.",
            "CWE-693",
            "A05:2021-Security Misconfiguration",
        )
        _check_header(
            "X-Content-Type-Options",
            Severity.LOW,
            "MIME sniffing disabled.",
            "Missing X-Content-Type-Options: nosniff allows MIME-type confusion.",
            "Add 'X-Content-Type-Options: nosniff'.",
            "CWE-16",
            "A05:2021-Security Misconfiguration",
        )
        has_frame_prot = bool(hdrs.get("x-frame-options")) or ("frame-ancestors" in (hdrs.get("content-security-policy") or "").lower())
        checks.append(
            WebHeaderCheck(
                header="X-Frame-Options / frame-ancestors",
                present=has_frame_prot,
                value=hdrs.get("x-frame-options") or ("frame-ancestors in CSP" if has_frame_prot else None),
                status="pass" if has_frame_prot else "warn",
                detail="Clickjacking protection present." if has_frame_prot else "Neither X-Frame-Options nor CSP frame-ancestors is set.",
            )
        )
        if not has_frame_prot:
            _add_finding(
                "WEB-CLICKJACK",
                Severity.LOW,
                "Missing clickjacking protection",
                "Page can potentially be embedded in an attacker-controlled iframe.",
                "Set X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors 'none'.",
                "CWE-1021",
                "A05:2021-Security Misconfiguration",
            )
        _check_header(
            "Referrer-Policy",
            Severity.LOW,
            "Referrer-Policy set.",
            "Missing Referrer-Policy may leak full URLs/paths in cross-origin Referer headers.",
            "Add 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
            "CWE-200",
            "A05:2021-Security Misconfiguration",
            warn_only=True,
        )
        _check_header(
            "Permissions-Policy",
            Severity.LOW,
            "Permissions-Policy set.",
            "No Permissions-Policy header restricts powerful browser APIs (camera, microphone, geolocation).",
            "Add a minimal Permissions-Policy denying unused browser features.",
            "CWE-693",
            "A05:2021-Security Misconfiguration",
            warn_only=True,
        )

        # CORS wildcard + credentials
        acao = hdrs.get("access-control-allow-origin", "")
        acac = hdrs.get("access-control-allow-credentials", "").lower()
        if acao.strip() == "*" and acac == "true":
            _add_finding(
                "WEB-CORS-CREDS",
                Severity.HIGH,
                "Permissive CORS wildcard with credentials",
                "Access-Control-Allow-Origin: * paired with Allow-Credentials: true weakens origin isolation.",
                "Restrict Access-Control-Allow-Origin to an explicit allowlist.",
                "CWE-942",
                "A05:2021-Security Misconfiguration",
                snippet=f"ACAO={acao}, ACAC={acac}",
            )

        # Server / X-Powered-By banner disclosure
        for leak_hdr in ("server", "x-powered-by"):
            lv = hdrs.get(leak_hdr, "")
            if lv and re.search(r"\d+\.\d+", lv):
                _add_finding(
                    f"WEB-BANNER-{leak_hdr.upper().replace('-', '_')}",
                    Severity.LOW,
                    f"Version banner exposed via {leak_hdr}",
                    "Exposing exact server/runtime versions simplifies targeted fingerprinting.",
                    f"Suppress or genericize the {leak_hdr} response header.",
                    "CWE-200",
                    "A05:2021-Security Misconfiguration",
                    snippet=f"{leak_hdr}: {lv}",
                )

        # Cookie flags
        for raw_cookie in resp.headers.get_list("set-cookie"):
            low_c = raw_cookie.lower()
            cname = raw_cookie.split("=", 1)[0].strip()
            missing_flags: list[str] = []
            if https_used and "secure" not in low_c:
                missing_flags.append("Secure")
            if "httponly" not in low_c and re.search(r"sess|token|auth|jwt|sid", cname, re.IGNORECASE):
                missing_flags.append("HttpOnly")
            if "samesite" not in low_c:
                missing_flags.append("SameSite")
            if missing_flags:
                _add_finding(
                    "WEB-COOKIE-FLAGS",
                    Severity.MEDIUM if "Secure" in missing_flags or "HttpOnly" in missing_flags else Severity.LOW,
                    f"Cookie '{cname}' missing {', '.join(missing_flags)} attribute(s)",
                    "Cookies lacking security attributes are more exposed to interception, XSS theft, or CSRF.",
                    "Set Secure, HttpOnly (for session/auth cookies), and SameSite=Lax or Strict.",
                    "CWE-614",
                    "A05:2021-Security Misconfiguration",
                    snippet=f"Set-Cookie: {cname}=<redacted>",
                )

        # Passive HTML & inline secret inspection
        ctype = hdrs.get("content-type", "").lower()
        body_text = resp.content[:max_body_bytes].decode("utf-8", errors="replace") if ("html" in ctype or "javascript" in ctype or "json" in ctype) else ""
        if "html" in ctype and body_text:
            hp = _HtmlSecurityParser()
            with contextlib.suppress(Exception):
                hp.feed(body_text)
            if https_used and hp.mixed_content:
                _add_finding(
                    "WEB-MIXED-CONTENT",
                    Severity.MEDIUM,
                    f"Mixed HTTP content references ({len(hp.mixed_content)})",
                    "HTTPS page references plaintext http:// resources.",
                    "Switch all embedded resources to https://.",
                    "CWE-319",
                    "A02:2021-Cryptographic Failures",
                    snippet=", ".join(hp.mixed_content[:3]),
                )
            if hp.insecure_forms:
                _add_finding(
                    "WEB-INSECURE-FORM",
                    Severity.HIGH,
                    "Form submits over unencrypted HTTP",
                    "Data entered into this form may be transmitted in plaintext.",
                    "Update form action URLs to HTTPS.",
                    "CWE-319",
                    "A02:2021-Cryptographic Failures",
                    snippet=hp.insecure_forms[0],
                )
            if hp.external_scripts_no_sri:
                _add_finding(
                    "WEB-NO-SRI",
                    Severity.LOW,
                    f"External script(s) without Subresource Integrity ({len(hp.external_scripts_no_sri)})",
                    "Third-party CDN scripts without integrity hashes cannot detect upstream tampering.",
                    "Add integrity=\"sha384-...\" and crossorigin=\"anonymous\" or self-host pinned assets.",
                    "CWE-353",
                    "A08:2021-Software and Data Integrity Failures",
                    snippet=hp.external_scripts_no_sri[0],
                )
        if body_text:
            for srule, stitle, spat in _SECRET_CLIENT_RES:
                m = spat.search(body_text)
                if m:
                    _add_finding(
                        srule,
                        Severity.CRITICAL,
                        stitle,
                        "High-confidence credential pattern appeared in publicly served response body (redacted).",
                        "Remove secrets from client bundles/HTML immediately and rotate the exposed key.",
                        "CWE-798",
                        "A07:2021-Identification and Authentication Failures",
                        snippet=f"REDACTED: {_redact(m.group(1))}",
                    )

        passed = sum(1 for c in checks if c.status == "pass")
        return WebAuditReport(
            url=url,
            final_url=final_url,
            status_code=resp.status_code,
            checked_at=_now_iso(),
            https_used=https_used,
            checks_passed=passed,
            checks_total=len(checks),
            headers=checks,
            findings=findings,
            browser_checked=False,
            browser_note="Passive HTTP/HTML inspection completed. Headless Chrome DevTools capture requires Playwright on the host (not bundled in serverless runtime).",
        )
    finally:
        if owns_client:
            client.close()
