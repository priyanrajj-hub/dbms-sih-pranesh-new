"""Deep passive URL diagnostics: redirect chain, transport/perf metrics, HTML/DOM/SEO/a11y validator, asset/link/manifest/MIME checker, source-map verification, and error-trace leak checks."""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
from collections import Counter
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from pydantic import BaseModel

from sbomforge_core.models import Confidence, SecurityFinding, Severity

_VOID_TAGS = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
})

_DEPRECATED_TAGS = frozenset({"center", "font", "marquee", "blink", "frame", "frameset", "big", "strike"})

_SERVER_ERROR_LEAK_RES: list[tuple[str, Severity, str, re.Pattern[str]]] = [
    ("WEB-ERROR-TRACEBACK", Severity.MEDIUM, "Python traceback leaked in HTTP response", re.compile(r"Traceback \(most recent call last\):")),
    ("WEB-ERROR-SQL", Severity.HIGH, "Database/SQL error text exposed in HTTP response", re.compile(r"(?:SQLSTATE\[[0-9A-Z]{5}\]|psycopg2\.errors\.|sqlite3\.OperationalError|You have an error in your SQL syntax|ORA-\d{5})", re.IGNORECASE)),
    ("WEB-ERROR-PHP", Severity.MEDIUM, "PHP warning/fatal error exposed in HTTP response", re.compile(r"(?:Fatal error|Warning|Notice):.{0,120}\bin\s+/\S+\.php\s+on\s+line\s+\d+")),
    ("WEB-ERROR-JVM", Severity.MEDIUM, "Java/JVM stack trace exposed in HTTP response", re.compile(r"Exception in thread \"[^\"]+\"|[a-zA-Z0-9_.]+\.(?:NullPointerException|IllegalStateException|SQLException):")),
    ("WEB-ERROR-NODE", Severity.MEDIUM, "Node/JS stack trace exposed in HTTP response", re.compile(r"\b(?:ReferenceError|TypeError|SyntaxError):[^\n<]{3,100}\n\s+at\s+\S+:\d+:\d+")),
    ("WEB-ERROR-DEBUG-PAGE", Severity.HIGH, "Framework debug mode page detected", re.compile(r"(?:You(?:'|&#x27;)re seeing this error because you have <code>DEBUG = True</code>|Werkzeug Debugger|__NEXT_ERROR__.*\"stack\":)")),
]


class RedirectHop(BaseModel):
    url: str
    status_code: int
    location: str | None = None
    elapsed_ms: float | None = None


class TransportMetrics(BaseModel):
    http_version: str | None = None
    ttfb_ms: float | None = None
    body_bytes: int = 0
    content_type: str | None = None
    content_encoding: str | None = None
    cache_control: str | None = None
    etag_present: bool = False
    charset_declared: bool = False


class HtmlDiagnostic(BaseModel):
    code: str
    category: str  # html | a11y | seo | dom | debug | perf
    severity: str  # high | medium | low | info
    message: str
    element: str | None = None
    line: int | None = None
    fix: str = ""


class AssetCheck(BaseModel):
    url: str
    kind: str  # script | stylesheet | image | link | favicon | manifest | sourcemap
    status_code: int | None = None
    content_type: str | None = None
    size_bytes: int | None = None
    elapsed_ms: float | None = None
    ok: bool = True
    issue: str | None = None


class WebPerfVitals(BaseModel):
    ttfb_ms: float | None = None
    dom_content_loaded_ms: float | None = None
    load_event_ms: float | None = None
    fcp_ms: float | None = None
    dom_nodes: int | None = None
    transfer_kb: float | None = None
    desktop_overflow_px: int = 0
    mobile_overflow_px: int = 0
    broken_images_count: int = 0
    blank_page: bool = False


class _PageQualityParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.has_doctype = False
        self.html_lang: str | None = None
        self.has_meta_charset = False
        self.has_viewport = False
        self.has_description = False
        self.has_canonical = False
        self.has_og_title = False
        self.has_og_desc = False
        self.has_meta_csp = False
        self.meta_refresh: tuple[int, str] | None = None
        self.titles: list[str] = []
        self._in_title = False
        self._title_buf: list[str] = []
        self._svg_depth = 0
        self._in_jsonld = False
        self._jsonld_buf: list[str] = []
        self._jsonld_line = 0
        self.jsonld_blocks: list[tuple[int, str]] = []
        self.ids: Counter[str] = Counter()
        self.headings: list[tuple[int, int]] = []  # (level, line)
        self.deprecated_tags: list[tuple[str, int]] = []
        self.tag_mismatches: list[tuple[str, str, int]] = []
        self._stack: list[tuple[str, int]] = []
        self.imgs_missing_alt: list[tuple[str, int]] = []
        self.empty_src_elems: list[tuple[str, int]] = []
        self.empty_links: list[int] = []
        self.js_href_links: list[tuple[str, int]] = []
        self._in_anchor = False
        self._anchor_has_label = False
        self._anchor_has_text = False
        self._anchor_line = 0
        self.label_fors: set[str] = set()
        self.inputs: list[dict[str, Any]] = []
        self.buttons: list[dict[str, Any]] = []
        self._in_button = False
        self._button_has_text = False
        self._button_meta: dict[str, Any] = {}
        self._in_label = False
        # Collected URLs for passive asset/link validation
        self.favicon_urls: list[str] = []
        self.manifest_url: str | None = None
        self.stylesheet_urls: list[str] = []
        self.script_urls: list[str] = []
        self.image_urls: list[str] = []
        self.anchor_urls: list[str] = []

    def handle_decl(self, decl: str) -> None:
        if decl.strip().lower().startswith("doctype html"):
            self.has_doctype = True

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        ln = self.getpos()[0]
        ad = {k.lower(): (v or "") for k, v in attrs}

        if t in _DEPRECATED_TAGS and len(self.deprecated_tags) < 10:
            self.deprecated_tags.append((t, ln))

        if t == "html":
            lang = ad.get("lang", "").strip()
            if lang:
                self.html_lang = lang

        elem_id = ad.get("id", "").strip()
        if elem_id:
            self.ids[elem_id] += 1

        if t == "meta":
            if "charset" in ad and ad["charset"].strip():
                self.has_meta_charset = True
            he = ad.get("http-equiv", "").strip().lower()
            content = ad.get("content", "").strip()
            if he == "content-type" and "charset=" in content.lower():
                self.has_meta_charset = True
            elif he == "content-security-policy":
                self.has_meta_csp = True
            elif he == "refresh":
                self.meta_refresh = (ln, content[:120])
            name = ad.get("name", "").strip().lower()
            prop = ad.get("property", "").strip().lower()
            if name == "viewport" and content:
                self.has_viewport = True
            elif name == "description" and content:
                self.has_description = True
            if prop == "og:title" and content:
                self.has_og_title = True
            elif prop == "og:description" and content:
                self.has_og_desc = True

        if t == "svg":
            self._svg_depth += 1

        if t == "title" and self._svg_depth == 0:
            self._in_title = True
            self._title_buf = []

        elif t == "link":
            rels = {r.strip().lower() for r in ad.get("rel", "").split()}
            href = ad.get("href", "").strip()
            if "canonical" in rels and href:
                self.has_canonical = True
            if "icon" in rels and href:
                self.favicon_urls.append(href)
            if "manifest" in rels and href and not self.manifest_url:
                self.manifest_url = href
            if "stylesheet" in rels:
                if not href:
                    self.empty_src_elems.append(("link[rel=stylesheet]", ln))
                else:
                    self.stylesheet_urls.append(href)

        elif t == "script":
            stype = ad.get("type", "").strip().lower()
            if stype == "application/ld+json":
                self._in_jsonld = True
                self._jsonld_buf = []
                self._jsonld_line = ln
            elif "src" in ad:
                src = ad.get("src", "").strip()
                if not src:
                    self.empty_src_elems.append(("script", ln))
                else:
                    self.script_urls.append(src)

        elif t == "img":
            src = ad.get("src", "").strip()
            if "src" in ad and not src and not ad.get("data-src") and not ad.get("srcset"):
                self.empty_src_elems.append(("img", ln))
            elif src and not src.startswith(("data:", "blob:")):
                self.image_urls.append(src)
            if "alt" not in ad and ad.get("aria-hidden", "").lower() != "true" and ad.get("role", "").lower() != "presentation":
                self.imgs_missing_alt.append((src[:80] or "(no src)", ln))

        elif t in {"h1", "h2", "h3", "h4", "h5", "h6"}:
            self.headings.append((int(t[1]), ln))

        elif t == "a":
            href = ad.get("href", "").strip()
            if href.lower().startswith("javascript:"):
                self.js_href_links.append((href[:80], ln))
            elif href and not href.startswith(("#", "mailto:", "tel:", "data:", "javascript:")):
                self.anchor_urls.append(href)
            self._in_anchor = True
            self._anchor_line = ln
            self._anchor_has_text = False
            self._anchor_has_label = bool(ad.get("aria-label", "").strip() or ad.get("title", "").strip())

        elif t == "label":
            self._in_label = True
            lf = ad.get("for", "").strip()
            if lf:
                self.label_fors.add(lf)

        elif t in {"input", "select", "textarea"}:
            itype = ad.get("type", "text").strip().lower()
            if itype not in {"hidden", "submit", "reset", "button", "image"}:
                self.inputs.append({
                    "tag": t,
                    "type": itype,
                    "id": elem_id,
                    "name": ad.get("name", "").strip(),
                    "has_aria": bool(ad.get("aria-label", "").strip() or ad.get("aria-labelledby", "").strip() or ad.get("title", "").strip()),
                    "has_placeholder": bool(ad.get("placeholder", "").strip()),
                    "in_label": self._in_label,
                    "autocomplete": ad.get("autocomplete", "").strip(),
                    "line": ln,
                })

        elif t == "button":
            self._in_button = True
            self._button_has_text = False
            self._button_meta = {
                "has_aria": bool(ad.get("aria-label", "").strip() or ad.get("aria-labelledby", "").strip() or ad.get("title", "").strip()),
                "line": ln,
            }

        if t not in _VOID_TAGS and t != "svg":
            self._stack.append((t, ln))

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        ln = self.getpos()[0]
        if t == "svg" and self._svg_depth > 0:
            self._svg_depth -= 1
            return
        if t == "title" and self._in_title and self._svg_depth == 0:
            self.titles.append("".join(self._title_buf).strip())
            self._in_title = False
        elif t == "script" and self._in_jsonld:
            self.jsonld_blocks.append((self._jsonld_line, "".join(self._jsonld_buf)))
            self._in_jsonld = False
        elif t == "a" and self._in_anchor:
            if not self._anchor_has_text and not self._anchor_has_label:
                self.empty_links.append(self._anchor_line)
            self._in_anchor = False
        elif t == "label":
            self._in_label = False
        elif t == "button" and self._in_button:
            self._button_meta["has_text"] = self._button_has_text
            self.buttons.append(self._button_meta)
            self._in_button = False

        if t in _VOID_TAGS or t == "svg":
            return
        if self._stack and self._stack[-1][0] == t:
            self._stack.pop()
        elif self._stack:
            # Find matching ancestor if present to avoid cascading errors
            for i in range(len(self._stack) - 1, -1, -1):
                if self._stack[i][0] == t:
                    if len(self.tag_mismatches) < 8:
                        self.tag_mismatches.append((self._stack[-1][0], t, ln))
                    del self._stack[i:]
                    break
            else:
                if len(self.tag_mismatches) < 8:
                    self.tag_mismatches.append((self._stack[-1][0], t, ln))

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_buf.append(data)
        if self._in_jsonld:
            self._jsonld_buf.append(data)
        if self._in_anchor and data.strip():
            self._anchor_has_text = True
        if self._in_button and data.strip():
            self._button_has_text = True


def _fid(rule: str, target: str) -> str:
    return f"{rule}-{hashlib.sha256(f'{rule}:{target}'.encode()).hexdigest()[:10]}"


def analyze_html_and_errors(
    html_text: str,
    final_url: str,
    hdrs: dict[str, str],
    transport: TransportMetrics,
    redirects: list[RedirectHop],
) -> tuple[list[HtmlDiagnostic], list[SecurityFinding], dict[str, Any]]:
    """Run deep passive HTML, DOM, accessibility, SEO, transport, and leaked server-error diagnostics."""
    diags: list[HtmlDiagnostic] = []
    findings: list[SecurityFinding] = []
    urls_out: dict[str, Any] = {
        "favicon_urls": [],
        "manifest_url": None,
        "stylesheet_urls": [],
        "script_urls": [],
        "image_urls": [],
        "anchor_urls": [],
    }

    def _d(
        code: str,
        cat: str,
        sev: str,
        msg: str,
        detail: str = "",
        *,
        elem: str | None = None,
        line: int | None = None,
        fix: str = "",
    ) -> None:
        diags.append(
            HtmlDiagnostic(
                code=code,
                category=cat,
                severity=sev,
                message=msg,
                element=elem,
                line=line,
                fix=fix or detail,
            )
        )

    def _f(rule: str, sev: Severity, title: str, desc: str, rem: str, cwe: str, snippet: str = "") -> None:
        findings.append(SecurityFinding(
            id=_fid(rule, f"{final_url}:{title[:40]}"),
            rule_id=rule,
            category="web",
            severity=sev,
            confidence=Confidence.HIGH,
            title=title,
            description=desc,
            remediation=rem,
            file=final_url,
            cwe=cwe,
            owasp="A05:2021-Security Misconfiguration",
            snippet=snippet[:160],
            context="web",
        ))

    # 1. Redirect chain & transport checks
    if len(redirects) >= 3:
        _d("WEB-REDIRECT-CHAIN", "perf", "low", f"Long redirect chain ({len(redirects)} hops) slows page load.", "Point links directly to the final canonical URL.", fix="Collapse intermediate redirects into a single 301/308 hop.")
    for i in range(len(redirects) - 1):
        cur_s = urlparse(redirects[i].url).scheme.lower()
        nxt_s = urlparse(redirects[i + 1].url).scheme.lower()
        if cur_s == "https" and nxt_s == "http":
            _d("WEB-REDIRECT-DOWNGRADE", "dom", "high", f"HTTPS downgraded to HTTP redirect hop ({redirects[i + 1].url[:80]}).", "Serve every redirect target over HTTPS.", line=None, fix="Update server/proxy redirect rules to enforce https://.")
            _f("WEB-REDIRECT-DOWNGRADE", Severity.HIGH, "Redirect chain downgrades HTTPS to HTTP", "An HTTPS URL redirected to plaintext HTTP.", "Enforce HTTPS across all redirect hops and enable HSTS.", "CWE-319", redirects[i + 1].url[:120])

    if transport.ttfb_ms is not None and transport.ttfb_ms > 1500:
        _d("WEB-SLOW-TTFB", "perf", "low", f"Slow time-to-first-byte ({transport.ttfb_ms:.0f} ms > 1500 ms).", "Add caching/CDN edge delivery or optimize server-side rendering.", fix="Target TTFB under 500–800 ms.")
    if transport.body_bytes > 10_240 and not transport.content_encoding:
        _d("WEB-NO-COMPRESSION", "perf", "low", f"Response ({transport.body_bytes // 1024} KB) served without gzip/brotli/zstd Content-Encoding.", "Enable Brotli or gzip compression on text/HTML/JS/CSS responses.", fix="Configure gzip/br in Nginx, CDN, or reverse proxy.")
    if not transport.cache_control:
        _d("WEB-NO-CACHE-CONTROL", "perf", "info", "No Cache-Control header declared on document response.", "Set an explicit Cache-Control header (e.g. no-store for auth pages, short max-age/s-maxage for public pages).", fix="Declare explicit caching policy.")
    if not transport.charset_declared:
        _d("WEB-NO-HTTP-CHARSET", "html", "info", "HTTP Content-Type header omits charset parameter.", "Send `Content-Type: text/html; charset=utf-8` to avoid encoding glitches.", fix="Add charset=utf-8 to Content-Type header.")

    # 2. Server error / debug leaks in body
    for erule, esev, etitle, epat in _SERVER_ERROR_LEAK_RES:
        m = epat.search(html_text)
        if m:
            snip = re.sub(r"\s+", " ", m.group(0))[:140]
            _d(erule, "debug", esev.value, etitle, "Suppress stack traces and disable debug mode in production.", elem=snip[:80], fix="Return generic error pages and log details server-side only.")
            _f(erule, esev, etitle, "Production response exposed internal exception/debug text.", "Disable framework debug mode and return sanitized error responses.", "CWE-209", snip)

    # 3. Parse HTML structure, DOM, accessibility, and SEO
    hp = _PageQualityParser()
    with contextlib.suppress(Exception):
        hp.feed(html_text)
    urls_out = {
        "favicon_urls": hp.favicon_urls[:4],
        "manifest_url": hp.manifest_url,
        "stylesheet_urls": hp.stylesheet_urls[:8],
        "script_urls": hp.script_urls[:8],
        "image_urls": hp.image_urls[:8],
        "anchor_urls": hp.anchor_urls[:12],
    }

    if not hp.has_doctype:
        _d("WEB-HTML-NO-DOCTYPE", "html", "low", "Missing <!doctype html> triggers browser quirks mode.", "Add <!doctype html> as line 1 of every HTML document.", fix="Prepend <!doctype html>.")
    if not hp.html_lang:
        _d("WEB-A11Y-NO-LANG", "a11y", "low", "<html> tag is missing a `lang` attribute (WCAG 3.1.1).", "Screen readers need lang to pronounce content correctly.", elem="<html>", fix='Add lang="en" (or appropriate BCP 47 tag).')
    if not hp.has_meta_charset and not transport.charset_declared:
        _d("WEB-HTML-NO-CHARSET", "html", "low", "No charset declared in HTTP header or <meta charset>.", "Add <meta charset=\"utf-8\"> inside <head>.", fix='<meta charset="utf-8" />')
    if not hp.has_viewport:
        _d("WEB-SEO-NO-VIEWPORT", "seo", "low", "Missing <meta name=\"viewport\"> — mobile screens will zoom out poorly.", "Declare responsive viewport meta tag.", fix='<meta name="viewport" content="width=device-width, initial-scale=1" />')

    if not hp.titles or not hp.titles[0]:
        _d("WEB-SEO-NO-TITLE", "seo", "low", "Missing or empty <title> element.", "Provide a descriptive unique page title.", fix="<title>Page Name — Brand</title>")
    else:
        if len(hp.titles) > 1:
            _d("WEB-HTML-DUP-TITLE", "html", "low", f"Multiple <title> tags found ({len(hp.titles)}).", "Keep a single <title> element inside <head>.", fix="Remove duplicate <title> elements.")
        if len(hp.titles[0]) > 70:
            _d("WEB-SEO-LONG-TITLE", "seo", "info", f"<title> length is {len(hp.titles[0])} chars (commonly truncated > 60–70).", "Trim title text for clearer browser tabs and search snippets.", elem=hp.titles[0][:70])

    if not hp.has_description:
        _d("WEB-SEO-NO-DESC", "seo", "info", "Missing <meta name=\"description\"> tag.", "Add a concise page description (50–160 chars).", fix='<meta name="description" content="..." />')
    if not hp.has_canonical:
        _d("WEB-SEO-NO-CANONICAL", "seo", "info", "Missing <link rel=\"canonical\"> hint.", "Declare canonical URL to prevent duplicate-indexing drift.", fix='<link rel="canonical" href="https://..." />')
    if not hp.has_og_title or not hp.has_og_desc:
        missing_og = [k for k, ok in (("og:title", hp.has_og_title), ("og:description", hp.has_og_desc)) if not ok]
        _d("WEB-SEO-OG-MISSING", "seo", "info", f"Missing OpenGraph tag(s): {', '.join(missing_og)}.", "Add OpenGraph tags for clean link previews.", fix="Add og:title and og:description meta tags.")

    if hp.meta_refresh:
        _d("WEB-HTML-META-REFRESH", "html", "low", f"Uses <meta http-equiv=\"refresh\"> ({hp.meta_refresh[1]}).", "Prefer HTTP 301/302 redirects instead of meta refresh.", line=hp.meta_refresh[0], fix="Replace with server-side HTTP redirect.")

    dup_ids = [(k, v) for k, v in hp.ids.items() if v > 1]
    if dup_ids:
        sample = ", ".join(f"#{k} ({v}x)" for k, v in dup_ids[:5])
        _d("WEB-HTML-DUP-ID", "dom", "medium", f"Duplicate HTML id attribute(s) detected: {sample}.", "Duplicate IDs break getElementById(), ARIA bindings, and form label clicks.", elem=sample, fix="Ensure every id attribute in the document is unique.")
        _f("WEB-HTML-DUP-ID", Severity.LOW, f"Duplicate HTML id attributes ({len(dup_ids)})", f"Duplicate DOM IDs found: {sample}.", "Assign unique id values to all elements.", "CWE-436", sample)

    for ln_j, raw_j in hp.jsonld_blocks:
        try:
            json.loads(raw_j)
        except json.JSONDecodeError as exc:
            _d("WEB-HTML-BAD-JSONLD", "dom", "medium", f"Invalid JSON-LD structured data at line {ln_j}: {exc.msg}.", "Broken JSON-LD causes search-engine parsing errors.", elem=f"line {ln_j}", line=ln_j, fix="Fix the JSON syntax inside <script type='application/ld+json'>.")
            _f("WEB-HTML-BAD-JSONLD", Severity.LOW, "Malformed JSON-LD structured data script", f"JSON syntax error inside application/ld+json at line {ln_j}: {exc.msg}.", "Fix the JSON syntax error.", "CWE-20", raw_j.strip()[:120])

    if hp.empty_src_elems:
        sample = ", ".join(f"{el}:{ln}" for el, ln in hp.empty_src_elems[:5])
        _d("WEB-HTML-EMPTY-SRC", "dom", "medium", f"Empty src/href attribute(s) trigger duplicate self-requests: {sample}.", "Empty src/href makes browsers re-request the current HTML page as a script/image/stylesheet.", elem=sample, fix="Provide a valid URL or omit the attribute.")

    if hp.js_href_links:
        sample = ", ".join(f"{href} (L{ln})" for href, ln in hp.js_href_links[:3])
        _d("WEB-HTML-JS-HREF", "dom", "medium", f"Anchor uses `javascript:` URI ({len(hp.js_href_links)} found).", "javascript: URIs break CSP, accessibility, and middle-click navigation.", elem=sample, fix="Replace with <button type='button'> and an event listener.")

    if hp.tag_mismatches:
        sample = ", ".join(f"<{exp}> closed by </{got}> (L{ln})" for exp, got, ln in hp.tag_mismatches[:4])
        _d("WEB-HTML-BAD-TAG", "html", "low", f"Mismatched HTML closing tag(s): {sample}.", "Mismatched nesting causes unpredictable DOM rendering across browsers.", elem=sample, fix="Close elements in proper LIFO nesting order.")

    if hp.deprecated_tags:
        sample = ", ".join(f"<{tg}> (L{ln})" for tg, ln in hp.deprecated_tags[:4])
        _d("WEB-HTML-DEPRECATED", "html", "info", f"Deprecated HTML tag(s): {sample}.", "Replace obsolete presentation tags with modern CSS/HTML5.", elem=sample, fix="Use CSS styling instead.")

    if hp.imgs_missing_alt:
        sample = ", ".join(f"{src} (L{ln})" for src, ln in hp.imgs_missing_alt[:3])
        _d("WEB-A11Y-IMG-ALT", "a11y", "low", f"{len(hp.imgs_missing_alt)} <img> element(s) missing `alt` text.", "Add descriptive alt text or alt=\"\" for decorative images.", elem=sample, fix='Add alt="..." attribute.')

    if hp.headings:
        h1s = [ln for lvl, ln in hp.headings if lvl == 1]
        if not h1s:
            _d("WEB-A11Y-NO-H1", "a11y", "info", "No <h1> heading found on the page.", "Include a single primary <h1> heading for document structure and SEO.", fix="Add one <h1> describing the main page topic.")
        elif len(h1s) > 1:
            _d("WEB-A11Y-MULTI-H1", "a11y", "info", f"Multiple <h1> headings found ({len(h1s)}).", "Prefer a single top-level <h1> per view where possible.", fix="Use <h2>–<h6> for subsections.")
        for idx in range(len(hp.headings) - 1):
            cur_lvl, _ = hp.headings[idx]
            nxt_lvl, nxt_ln = hp.headings[idx + 1]
            if nxt_lvl - cur_lvl > 1:
                _d("WEB-A11Y-HEADING-SKIP", "a11y", "info", f"Heading level skipped from <h{cur_lvl}> to <h{nxt_lvl}> (line {nxt_ln}).", "Do not skip heading levels so assistive navigation stays coherent.", line=nxt_ln, fix=f"Use <h{cur_lvl + 1}> instead of <h{nxt_lvl}>.")
                break

    unlabeled_inputs = [
        inp for inp in hp.inputs
        if not inp["in_label"]
        and not inp["has_aria"]
        and not (inp["id"] and inp["id"] in hp.label_fors)
    ]
    if unlabeled_inputs:
        sample = ", ".join(f"{i['tag']}[type={i['type']}] (L{i['line']})" for i in unlabeled_inputs[:3])
        _d("WEB-A11Y-INPUT-LABEL", "a11y", "low", f"{len(unlabeled_inputs)} form control(s) missing associated <label> or aria-label.", "Bind <label for='id'> or add aria-label (placeholder alone is insufficient).", elem=sample, fix="Attach explicit <label> elements.")

    insecure_pwd_type = [inp for inp in hp.inputs if inp["type"] == "text" and re.search(r"passw(?:or)?d|pwd", inp["name"] + inp["id"], re.IGNORECASE)]
    if insecure_pwd_type:
        _d("WEB-DOM-PWD-TEXT", "dom", "medium", f"Password-named field uses type='text' (line {insecure_pwd_type[0]['line']}).", "Password fields rendered as text leak shoulder-surfed input and disable password managers.", line=insecure_pwd_type[0]["line"], fix='Set type="password" and appropriate autocomplete.')

    empty_btns = [b for b in hp.buttons if not b.get("has_text") and not b.get("has_aria")]
    if empty_btns:
        _d("WEB-A11Y-EMPTY-BTN", "a11y", "low", f"{len(empty_btns)} <button> element(s) have no visible text or aria-label.", "Icon-only buttons need aria-label for keyboard/screen-reader users.", line=empty_btns[0]["line"], fix='Add aria-label="Description" to icon buttons.')

    if hp.empty_links:
        _d("WEB-A11Y-EMPTY-LINK", "a11y", "low", f"{len(hp.empty_links)} link(s) have no accessible text or aria-label.", "Add descriptive link text or aria-label.", line=hp.empty_links[0], fix="Provide visible text or aria-label on <a>.")

    # Warn if CSP meta tag exists alongside HTTP CSP (can intersect unexpectedly)
    if hp.has_meta_csp and hdrs.get("content-security-policy"):
        _d("WEB-HTML-DUAL-CSP", "html", "info", "Both HTTP Content-Security-Policy header and <meta http-equiv='Content-Security-Policy'> exist.", "Multiple CSP policies intersect and can unexpectedly block assets.", fix="Consolidate into one HTTP CSP header.")

    return diags, findings, urls_out


def check_page_assets_and_links(
    base_url: str,
    extracted_urls: dict[str, Any],
    client: httpx.Client,
    *,
    js_sourcemap_urls: list[str] | None = None,
    validate_url_fn=None,
    max_checks: int = 16,
    timeout_sec: float = 5.0,
) -> tuple[list[AssetCheck], list[SecurityFinding]]:
    """
    Passively verify assets, favicon, web manifest, source-map references, and sample same-origin links
    referenced directly by the fetched HTML/JS. Strictly read-only, capped, and SSRF-validated.
    """
    parsed_base = urlparse(base_url)
    origin = f"{parsed_base.scheme}://{parsed_base.netloc}"
    base_host = parsed_base.netloc.lower()

    queue: list[tuple[str, str]] = []  # (abs_url, kind)
    seen: set[str] = set()

    def _enqueue(raw: str | None, kind: str) -> None:
        if not raw or len(queue) >= max_checks:
            return
        abs_u = urljoin(base_url, raw).split("#", 1)[0]
        p = urlparse(abs_u)
        if p.scheme.lower() not in {"https", "http"}:
            return
        if abs_u in seen:
            return
        seen.add(abs_u)
        queue.append((abs_u, kind))

    # Prioritize critical runtime & hygiene resources first
    if extracted_urls.get("favicon_urls"):
        _enqueue(extracted_urls["favicon_urls"][0], "favicon")
    else:
        _enqueue(urljoin(origin, "/favicon.ico"), "favicon")
    if extracted_urls.get("manifest_url"):
        _enqueue(extracted_urls["manifest_url"], "manifest")
    for sm in (js_sourcemap_urls or [])[:3]:
        _enqueue(sm, "sourcemap")
    for u in (extracted_urls.get("script_urls") or [])[:4]:
        _enqueue(u, "script")
    for u in (extracted_urls.get("stylesheet_urls") or [])[:3]:
        _enqueue(u, "stylesheet")
    for u in (extracted_urls.get("image_urls") or [])[:3]:
        _enqueue(u, "image")
    for u in (extracted_urls.get("anchor_urls") or []):
        abs_a = urljoin(base_url, u)
        if urlparse(abs_a).netloc.lower() == base_host:
            _enqueue(abs_a, "link")

    checks: list[AssetCheck] = []
    findings: list[SecurityFinding] = []
    for abs_u, kind in queue[:max_checks]:
        if validate_url_fn is not None:
            try:
                validate_url_fn(abs_u)
            except Exception as exc:
                checks.append(AssetCheck(url=abs_u[:200], kind=kind, ok=False, issue=f"Blocked by SSRF guard ({type(exc).__name__})"))
                continue
        try:
            import time

            t0 = time.perf_counter()
            need_body = kind in {"manifest"}
            if need_body:
                r = client.get(abs_u, headers={"User-Agent": "sbomforge-asset-check/0.1"}, timeout=timeout_sec)
            else:
                r = client.head(abs_u, headers={"User-Agent": "sbomforge-asset-check/0.1"}, timeout=timeout_sec, follow_redirects=True)
                if r.status_code in {403, 405, 501}:
                    r = client.get(abs_u, headers={"User-Agent": "sbomforge-asset-check/0.1", "Range": "bytes=0-1024"}, timeout=timeout_sec)
            elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
            ctype = (r.headers.get("content-type") or "").split(";", 1)[0].strip().lower() or None
            clen = r.headers.get("content-length")
            size_b = int(clen) if (clen and clen.isdigit()) else (len(r.content) if need_body else None)

            ok = r.status_code < 400
            issue: str | None = None

            if kind == "sourcemap":
                if r.status_code == 200:
                    ok = False
                    issue = "Publicly accessible .map source map returned HTTP 200"
                    findings.append(SecurityFinding(
                        id=_fid("WEB-SOURCEMAP-EXPOSED", abs_u),
                        rule_id="WEB-SOURCEMAP-EXPOSED",
                        category="web",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        title="JavaScript source map publicly accessible (HTTP 200)",
                        description=f"Referenced source map {abs_u} is served publicly, exposing unminified source code.",
                        remediation="Remove .map files from public web roots or block *.map at your CDN/server.",
                        file=abs_u,
                        cwe="CWE-540",
                        owasp="A05:2021-Security Misconfiguration",
                        snippet=f"HTTP {r.status_code} {ctype or ''}",
                        context="web",
                    ))
                else:
                    ok = True
                    issue = f"Not exposed (HTTP {r.status_code})"
            elif not ok:
                issue = f"Broken {kind} returned HTTP {r.status_code}"
                if kind in {"script", "stylesheet"} or r.status_code >= 500:
                    findings.append(SecurityFinding(
                        id=_fid("WEB-BROKEN-ASSET", abs_u),
                        rule_id="WEB-BROKEN-ASSET",
                        category="web",
                        severity=Severity.MEDIUM if (kind in {"script", "stylesheet"} or r.status_code >= 500) else Severity.LOW,
                        confidence=Confidence.HIGH,
                        title=f"Broken {kind} URL (HTTP {r.status_code})",
                        description=f"Resource referenced by page returned HTTP {r.status_code}: {abs_u}",
                        remediation="Fix the resource path, deploy missing assets, or resolve the server error.",
                        file=abs_u,
                        cwe="CWE-755",
                        owasp="A05:2021-Security Misconfiguration",
                        snippet=f"HTTP {r.status_code}",
                        context="web",
                    ))
            elif kind == "script" and ctype and "text/html" in ctype:
                ok = False
                issue = "MIME mismatch: script URL returned text/html (likely SPA fallback 404)"
                findings.append(SecurityFinding(
                    id=_fid("WEB-ASSET-MIME-MISMATCH", abs_u),
                    rule_id="WEB-ASSET-MIME-MISMATCH",
                    category="web",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    title="Script asset returned text/html instead of JavaScript",
                    description=f"Classic SPA fallback bug: missing JS file returned HTML ({abs_u}).",
                    remediation="Ensure static asset routes do not rewrite to index.html and fix the asset path.",
                    file=abs_u,
                    cwe="CWE-436",
                    snippet=f"Content-Type: {ctype}",
                    context="web",
                ))
            elif kind == "stylesheet" and ctype and "text/html" in ctype:
                ok = False
                issue = "MIME mismatch: stylesheet URL returned text/html"
            elif kind == "manifest" and ok:
                try:
                    mdata = json.loads(r.content[:65_536].decode("utf-8", errors="replace"))
                    if not isinstance(mdata, dict) or (not mdata.get("name") and not mdata.get("short_name")):
                        issue = "manifest.json missing name/short_name"
                        ok = False
                except json.JSONDecodeError as exc:
                    ok = False
                    issue = f"Invalid manifest JSON: {exc.msg}"
                    findings.append(SecurityFinding(
                        id=_fid("WEB-BAD-MANIFEST", abs_u),
                        rule_id="WEB-BAD-MANIFEST",
                        category="web",
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        title="Web App Manifest contains invalid JSON",
                        description=f"{abs_u} failed JSON parsing: {exc.msg}",
                        remediation="Fix JSON syntax in the linked manifest file.",
                        file=abs_u,
                        cwe="CWE-20",
                        snippet=exc.msg[:100],
                        context="web",
                    ))

            checks.append(AssetCheck(
                url=abs_u[:200],
                kind=kind,
                status_code=r.status_code,
                content_type=ctype,
                size_bytes=size_b,
                elapsed_ms=elapsed,
                ok=ok,
                issue=issue,
            ))
        except Exception as exc:
            if kind == "favicon" and "/favicon.ico" in abs_u:
                checks.append(AssetCheck(url=abs_u[:200], kind=kind, ok=True, issue=f"Optional check failed ({type(exc).__name__})"))
            else:
                checks.append(AssetCheck(url=abs_u[:200], kind=kind, ok=False, issue=f"{type(exc).__name__}: {str(exc)[:100]}"))

    return checks, findings
