"""Tests for deep passive website URL diagnostics: redirects, transport, HTML/DOM/a11y/SEO, error leaks, asset/MIME/manifest/source-map checks."""

from __future__ import annotations

import httpx

from sbomforge_core.web_audit import emit_web_audit_html, run_passive_web_audit
from sbomforge_core.web_diagnostics import (
    RedirectHop,
    TransportMetrics,
    analyze_html_and_errors,
    check_page_assets_and_links,
)


def test_html_dom_a11y_seo_and_error_leak_diagnostics() -> None:
    bad_html = (
        "<html><head>"
        "<title>First</title><title>Second</title>"
        '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'">'
        '<script type="application/ld+json">{broken json</script>'
        "</head><body>"
        "<h1>Main</h1><h3>Skipped</h3>"
        '<div id="dup"></div><span id="dup"></span>'
        '<p>Closed wrong</b></p>'
        '<img src="/ok.png">'
        '<img src="">'
        '<a href="javascript:void(0)">click</a>'
        '<a href="/empty"></a>'
        '<button></button>'
        '<input type="text" name="user_password">'
        "<div>Traceback (most recent call last):</div>"
        "</body></html>"
    )
    transport = TransportMetrics(
        http_version="HTTP/1.1",
        ttfb_ms=1800.0,
        body_bytes=20_000,
        content_type="text/html",
        content_encoding=None,
        cache_control=None,
        etag_present=False,
        charset_declared=False,
    )
    redirects = [
        RedirectHop(url="https://start.example.com/", status_code=302, location="http://mid.example.com/"),
        RedirectHop(url="http://mid.example.com/", status_code=302, location="https://example.com/"),
        RedirectHop(url="https://example.com/", status_code=200),
    ]
    diags, findings, urls = analyze_html_and_errors(
        bad_html,
        "https://example.com/",
        {"content-security-policy": "default-src 'self'"},
        transport,
        redirects,
    )
    codes = {d.code for d in diags}
    for expected in (
        "WEB-REDIRECT-CHAIN",
        "WEB-REDIRECT-DOWNGRADE",
        "WEB-SLOW-TTFB",
        "WEB-NO-COMPRESSION",
        "WEB-NO-CACHE-CONTROL",
        "WEB-NO-HTTP-CHARSET",
        "WEB-ERROR-TRACEBACK",
        "WEB-HTML-NO-DOCTYPE",
        "WEB-A11Y-NO-LANG",
        "WEB-SEO-NO-VIEWPORT",
        "WEB-HTML-DUP-TITLE",
        "WEB-SEO-NO-DESC",
        "WEB-SEO-NO-CANONICAL",
        "WEB-SEO-OG-MISSING",
        "WEB-HTML-DUP-ID",
        "WEB-HTML-BAD-JSONLD",
        "WEB-HTML-EMPTY-SRC",
        "WEB-HTML-JS-HREF",
        "WEB-HTML-BAD-TAG",
        "WEB-A11Y-IMG-ALT",
        "WEB-A11Y-HEADING-SKIP",
        "WEB-A11Y-INPUT-LABEL",
        "WEB-DOM-PWD-TEXT",
        "WEB-A11Y-EMPTY-BTN",
        "WEB-A11Y-EMPTY-LINK",
        "WEB-HTML-DUAL-CSP",
    ):
        assert expected in codes, f"Missing {expected}; got {sorted(codes)}"

    frules = {f.rule_id for f in findings}
    assert {"WEB-REDIRECT-DOWNGRADE", "WEB-ERROR-TRACEBACK", "WEB-HTML-DUP-ID", "WEB-HTML-BAD-JSONLD"} <= frules
    assert "/ok.png" in urls["image_urls"]


def test_asset_checks_mime_mismatch_manifest_and_sourcemap() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        p = req.url.path
        if p == "/missing.js":
            return httpx.Response(404, headers={"content-type": "text/html"})
        if p == "/spa-fallback.js":
            return httpx.Response(200, headers={"content-type": "text/html; charset=utf-8"})
        if p == "/manifest.json":
            return httpx.Response(200, text="{bad-manifest", headers={"content-type": "application/json"})
        if p == "/app.js.map":
            return httpx.Response(200, headers={"content-type": "application/json"})
        if p == "/assets/app.js":
            return httpx.Response(200, text="//# sourceMappingURL=/app.js.map", headers={"content-type": "application/javascript"})
        if p == "/broken-page":
            return httpx.Response(500, headers={"content-type": "text/html"})
        if p == "/favicon.ico":
            return httpx.Response(200, headers={"content-type": "image/x-icon"})
        return httpx.Response(
            200,
            headers={"content-type": "text/html; charset=utf-8"},
            text=(
                "<!doctype html><html lang='en'><head>"
                "<title>Site</title>"
                "<meta name='viewport' content='width=device-width, initial-scale=1'>"
                "<link rel='manifest' href='/manifest.json'>"
                "<script src='/assets/app.js'></script>"
                "<script src='/missing.js'></script>"
                "<script src='/spa-fallback.js'></script>"
                "</head><body><h1>Hi</h1><a href='/broken-page'>Broken</a></body></html>"
            ),
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        checks, findings = check_page_assets_and_links(
            "https://example.com/",
            {
                "favicon_urls": [],
                "manifest_url": "/manifest.json",
                "script_urls": ["/missing.js", "/spa-fallback.js"],
                "stylesheet_urls": [],
                "image_urls": [],
                "anchor_urls": ["/broken-page"],
            },
            client,
            js_sourcemap_urls=["https://example.com/app.js.map"],
        )
        rules = {f.rule_id for f in findings}
        assert "WEB-BROKEN-ASSET" in rules
        assert "WEB-ASSET-MIME-MISMATCH" in rules
        assert "WEB-BAD-MANIFEST" in rules
        assert "WEB-SOURCEMAP-EXPOSED" in rules
        assert any(not c.ok and c.kind == "sourcemap" for c in checks)

        rep = run_passive_web_audit("https://example.com/", deep_inspect=True, http_client=client)
        assert rep.transport is not None
        assert len(rep.redirect_chain) == 1
        assert len(rep.asset_checks) >= 4
        html_out = emit_web_audit_html(rep)
        assert "Asset, Link &amp; Source-Map Checks" in html_out
        assert "HTML, DOM, Accessibility &amp; SEO Diagnostics" in html_out


def test_svg_title_does_not_trigger_duplicate_title() -> None:
    html_doc = (
        "<!doctype html><html lang='en'><head>"
        "<meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'>"
        "<title>Single Title</title>"
        "</head><body><h1>Main</h1><svg><title>Icon label</title></svg></body></html>"
    )
    diags, _findings, _urls = analyze_html_and_errors(
        html_doc,
        "https://example.com/",
        {"content-type": "text/html; charset=utf-8"},
        TransportMetrics(http_version="HTTP/1.1", body_bytes=200, content_type="text/html", charset_declared=True),
        [],
    )
    codes = {d.code for d in diags}
    assert "WEB-HTML-DUP-TITLE" not in codes
    assert "WEB-SEO-NO-TITLE" not in codes
