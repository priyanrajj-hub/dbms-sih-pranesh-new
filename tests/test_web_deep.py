"""Tests for deep passive website analysis: CSP/HSTS parsing, tech stack, public metadata, JS bundles, client lib OSV check, grading, snippets, and SARIF."""

from __future__ import annotations

import json

import httpx

from sbomforge_core.web_audit import _SECRET_CLIENT_RES, emit_web_audit_html, run_passive_web_audit
from sbomforge_core.web_deep import (
    analyze_csp_directives,
    analyze_hsts,
    check_client_libs_osv,
    compute_grade_and_fixes,
    detect_client_libraries,
    emit_web_audit_sarif,
    fingerprint_tech_stack,
    inspect_hosting_errors,
    inspect_inline_scripts,
    inspect_public_metadata,
    inspect_same_origin_js_bundles,
)


def test_csp_hsts_tech_and_client_libs() -> None:
    dirs, csp_f = analyze_csp_directives("default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'", "https://example.com")
    assert len(dirs) == 2
    rules = {f.rule_id for f in csp_f}
    assert "WEB-CSP-SCRIPT-SRC" in rules
    assert "WEB-CSP-MISSING-DIR" in rules

    hsts_f = analyze_hsts("max-age=300", "https://example.com")
    assert hsts_f and hsts_f[0].rule_id == "WEB-HSTS-SHORT"

    tech = fingerprint_tech_stack({"server": "cloudflare", "x-vercel-id": "bom1::abc"}, '<div id="__NEXT_DATA__"></div>')
    names = {t.name for t in tech}
    assert {"Cloudflare", "Vercel", "Next.js"} <= names

    libs = detect_client_libraries([
        "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.5.1/jquery.min.js",
        "https://cdn.jsdelivr.net/npm/lodash@4.17.20/lodash.min.js",
        "https://example.org/wp-includes/js/jquery/jquery.min.js?ver=3.7.1",
        "https://example.org/wp-content/plugins/foo/js.cookie.js?ver=3.0.5",
        "https://ajax.googleapis.com/ajax/libs/jqueryui/1.11.4/jquery-ui.min.js",
    ])
    assert {lib.purl for lib in libs} == {
        "pkg:npm/jquery@3.5.1",
        "pkg:npm/lodash@4.17.20",
        "pkg:npm/jquery@3.7.1",
        "pkg:npm/js-cookie@3.0.5",
        "pkg:npm/jquery-ui@1.11.4",
    }


def test_public_metadata_js_bundles_osv_grade_and_sarif() -> None:
    fake_tok = "ghp_" + "B" * 36

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "api.osv.dev" and req.url.path == "/v1/querybatch":
            return httpx.Response(200, json={"results": [{"vulns": [{"id": "GHSA-jquery-test"}]}]})
        if req.url.host == "api.osv.dev" and req.url.path == "/v1/vulns/GHSA-jquery-test":
            return httpx.Response(
                200,
                json={
                    "id": "GHSA-jquery-test",
                    "aliases": ["CVE-2020-11023"],
                    "summary": "Potential XSS vulnerability in jQuery",
                    "database_specific": {"severity": "MODERATE"},
                    "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.5.0"}]}]}],
                },
            )
        if req.url.path == "/.well-known/security.txt":
            return httpx.Response(200, text="Contact: mailto:sec@example.com\nExpires: 2027-01-01\n")
        if req.url.path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /admin\nDisallow: /public-ok\n")
        if req.url.path == "/sitemap.xml":
            return httpx.Response(200, text="<urlset><url><loc>https://example.com/</loc></url></urlset>")
        if req.url.path == "/assets/app.js":
            return httpx.Response(
                200,
                text=(
                    f'fetch("/api/v1/users"); window.postMessage("x", "*"); '
                    f'const k="{fake_tok}"; //# sourceMappingURL=app.js.map'
                ),
            )
        return httpx.Response(
            200,
            headers={"content-type": "text/html", "server": "nginx/1.25.0"},
            text='<html><body><script src="/assets/app.js"></script><script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.5.1/jquery.min.js"></script></body></html>',
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        pf, pf_f = inspect_public_metadata("https://example.com", client)
        assert any(p.path == "/.well-known/security.txt" and p.present for p in pf)
        assert any(f.rule_id == "WEB-ROBOTS-SENSITIVE" for f in pf_f)

        bundles, js_f = inspect_same_origin_js_bundles("https://example.com", ["/assets/app.js"], client, _SECRET_CLIENT_RES)
        assert len(bundles) == 1
        assert "/api/v1/users" in bundles[0].api_endpoints
        assert bundles[0].secrets_redacted == 1
        assert any(f.rule_id == "WEB-SOURCEMAP-HINT" for f in js_f)
        assert any(f.rule_id == "WEB-JS-POSTMSG-STAR" for f in js_f)
        for f in js_f:
            assert fake_tok not in f.snippet

        libs = detect_client_libraries(["https://cdnjs.cloudflare.com/ajax/libs/jquery/3.5.1/jquery.min.js"])
        lib_f = check_client_libs_osv(libs, client, "https://example.com")
        assert lib_f and libs[0].vuln_count == 1
        assert libs[0].advisories and libs[0].advisories[0].severity == "medium"
        assert libs[0].advisories[0].cve_id == "CVE-2020-11023"
        assert libs[0].advisories[0].fixed_version == "3.5.0"
        assert lib_f[0].severity.value == "medium"

        rep = run_passive_web_audit("https://example.com", deep_inspect=False, http_client=client)
        assert rep.insights is not None
        insights = compute_grade_and_fixes({}, [*rep.findings, *js_f, *lib_f], https_used=True)
        assert insights.grade in {"D", "F"}
        assert "Content-Security-Policy" in insights.snippets.nginx
        assert "helmet" in insights.snippets.express_helmet
        assert "Content-Security-Policy" in insights.snippets.vercel_json

        sarif = json.loads(emit_web_audit_sarif("https://example.com", js_f))
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"][0]["results"]) >= 3

        html_doc = emit_web_audit_html(rep)
        assert "Grade:" in html_doc


def test_sitemap_redirect_and_same_origin_sri_filtering() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/sitemap.xml":
            return httpx.Response(301, headers={"location": "/sitemap_index.xml"})
        if req.url.path == "/sitemap_index.xml":
            return httpx.Response(200, text="<sitemapindex><sitemap><loc>https://example.com/post-sitemap.xml</loc></sitemap></sitemapindex>")
        if req.url.path == "/robots.txt":
            return httpx.Response(404)
        if req.url.path == "/.well-known/security.txt":
            return httpx.Response(404)
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text=(
                "<!doctype html><html lang='en'><head><title>T</title></head><body>"
                "<script src='https://example.com/static/app.js'></script>"
                "<script src='https://cdn.thirdparty.net/lib.js'></script>"
                "</body></html>"
            ),
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        pf, _ = inspect_public_metadata("https://example.com", client)
        sm = next(p for p in pf if p.path == "/sitemap.xml")
        assert sm.present is True
        rep = run_passive_web_audit("https://example.com", deep_inspect=False, http_client=client)
        sri = [f for f in rep.findings if f.rule_id == "WEB-NO-SRI"]
        assert len(sri) == 1
        assert "(1)" in sri[0].title
        assert "cdn.thirdparty.net" in sri[0].snippet


def test_hosting_errors_inline_scripts_and_repo_hints() -> None:
    v_errs = inspect_hosting_errors(
        "https://sbomforge.vercel.app",
        402,
        {"x-vercel-error": "DEPLOYMENT_DISABLED", "x-vercel-id": "bom1::test"},
    )
    assert len(v_errs) == 1
    assert v_errs[0].rule_id == "WEB-HOST-VERCEL-DEPLOYMENT_DISABLED"
    assert v_errs[0].severity.value == "high"

    cf_errs = inspect_hosting_errors("https://example.org", 522, {"cf-ray": "abc123"})
    assert len(cf_errs) == 1 and cf_errs[0].rule_id == "WEB-HOST-CF-522"

    fake_tok = "ghp_" + "D" * 36
    html_doc = (
        "<html><body>\n"
        "<script>\n"
        f'const tok = "{fake_tok}";\n'
        'document.body.innerHTML = location.hash;\n'
        "// repo: https://github.com/acme-org/web-app\n"
        "</script>\n"
        "</body></html>"
    )
    inf, gh = inspect_inline_scripts("https://example.org", html_doc, _SECRET_CLIENT_RES)
    assert any(f.rule_id == "WEB-JS-INNERHTML" and f.line == 4 for f in inf)
    assert any(f.rule_id.endswith("-INLINE") and f.line == 3 for f in inf)
    for f in inf:
        assert fake_tok not in f.snippet
    assert "https://github.com/acme-org/web-app" in gh


def test_expired_security_txt_and_assignment_redaction() -> None:
    from sbomforge_core.web_deep import format_code_excerpt

    lines = [
        '"use strict"; const authority = "public";',
        'const fake_db_pwd = "Sup3rSecr3tValue!";',
    ]
    out = format_code_excerpt(lines, 1)
    assert '"use strict"' in out
    assert '"public"' in out
    assert "Sup3rSecr3tValue!" not in out
    assert "<REDACTED>" in out

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/.well-known/security.txt":
            return httpx.Response(200, text="Contact: mailto:sec@example.org\nExpires: 2020-01-01T00:00:00Z\n")
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        _, pf_f = inspect_public_metadata("https://example.org", client)
        assert any(f.rule_id == "WEB-SECURITY-TXT-EXPIRED" for f in pf_f)
