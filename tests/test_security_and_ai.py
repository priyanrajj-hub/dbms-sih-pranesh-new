"""Tests for requirements.lock (incl. UTF-16), static SAST/secrets/IaC scanner, KEV/EPSS enrichment, and AI triage."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from sbomforge_core.ai_triage import run_ai_triage
from sbomforge_core.models import Origin, Severity, VulnerabilityFinding
from sbomforge_core.scanner import scan_project
from sbomforge_core.vuln.kev_epss import enrich_kev_epss


def test_requirements_lock_utf16_parsed_as_lockfile(tmp_path: Path) -> None:
    lock = tmp_path / "requirements.lock"
    lock.write_bytes("fastapi==0.168.1\nbcrypt==4.3.0\n".encode("utf-16"))
    scan = scan_project(tmp_path, run_sast=False)
    by_name = {c.name: c for c in scan.components}
    assert "fastapi" in by_name
    assert by_name["fastapi"].version == "0.168.1"
    assert by_name["fastapi"].evidence[0].method == "lockfile"
    assert by_name["fastapi"].purl == "pkg:pypi/fastapi@0.168.1"
    assert scan.metadata.incomplete is False


def test_static_sast_secrets_redacted_and_iac(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "import subprocess\n"
        "import pickle\n"
        "import hashlib\n"
        "API_KEY = 'supersecretvalue123456'\n"
        "subprocess.run('ls', shell=True)\n"
        "pickle.loads(b'x')\n"
        "hashlib.md5(b'x')\n",
        encoding="utf-8",
    )
    (tmp_path / "web.tsx").write_text(
        "export const X = ({ h }: { h: string }) => <div dangerouslySetInnerHTML={{ __html: h }} />;\n",
        encoding="utf-8",
    )
    (tmp_path / "Dockerfile").write_text("FROM python:latest\nCMD ['python']\n", encoding="utf-8")
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  db:\n    image: postgres:16\n    privileged: true\n    ports:\n      - '5432:5432'\n",
        encoding="utf-8",
    )
    # Synthetic token string constructed without committing a literal secret pattern
    fake_tok = "AKIA" + "0123456789ABCDEF"
    (tmp_path / "cfg.py").write_text(f"AWS = '{fake_tok}'\n", encoding="utf-8")

    scan = scan_project(tmp_path, run_sast=True)
    rules = {f.rule_id for f in scan.security.findings}
    assert "PY-SUBPROCESS-SHELL" in rules
    assert "PY-UNSAFE-DESER" in rules
    assert "PY-WEAK-HASH" in rules
    assert "PY-HARDCODED-SECRET" in rules
    assert "JS-DANGEROUS-HTML" in rules
    assert "IAC-DOCKER-LATEST" in rules
    assert "IAC-DOCKER-ROOT" in rules
    assert "IAC-COMPOSE-PRIV" in rules
    assert "IAC-COMPOSE-DB-BIND" in rules
    assert "SEC-AWS-KEY" in rules

    # Raw secret must NEVER appear unredacted in findings
    for f in scan.security.findings:
        assert "supersecretvalue123456" not in f.snippet
        assert fake_tok not in f.snippet


def test_kev_epss_enrichment_and_ai_triage_ollama_and_fallback(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("import os\nos.system('echo hi')\n", encoding="utf-8")
    scan = scan_project(tmp_path, run_sast=True)
    scan.vulnerabilities.checked = True
    scan.vulnerabilities.findings.append(
        VulnerabilityFinding(
            id="GHSA-demo-1",
            aliases=["CVE-2026-99999"],
            component_key="npm:demo@1.0.0",
            component_name="demo",
            component_version="1.0.0",
            severity=Severity.HIGH,
            summary="Synthetic test advisory",
            fixed_versions=["1.0.1"],
        )
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if "cisa.gov" in request.url.host:
            return httpx.Response(200, json={"vulnerabilities": [{"cveID": "CVE-2026-99999", "dateAdded": "2026-02-01"}]})
        if "api.first.org" in request.url.host:
            return httpx.Response(200, json={"data": [{"cve": "CVE-2026-99999", "epss": "0.875", "percentile": "0.99"}]})
        if request.url.path == "/api/chat":
            return httpx.Response(
                200,
                json={
                    "message": {
                        "content": json.dumps({
                            "overview": "Upgrade demo first due to KEV exploitation.",
                            "items": [{
                                "finding_id": "GHSA-demo-1:demo",
                                "title": "Upgrade demo",
                                "priority": 1,
                                "severity": "high",
                                "summary": "KEV active exploitation.",
                                "remediation": "Upgrade to 1.0.1.",
                            }],
                        })
                    }
                },
            )
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        stats = enrich_kev_epss(scan.vulnerabilities, http_client=client)
        assert stats["kev_hits"] == 1
        assert stats["epss_hits"] == 1
        assert scan.vulnerabilities.findings[0].in_kev is True
        assert scan.vulnerabilities.findings[0].epss_score == 0.875

        ai_rep = run_ai_triage(
            scan,
            provider="ollama",
            base_url="http://127.0.0.1:11434",
            model="qwen2.5-coder:7b",
            http_client=client,
        )
        assert ai_rep.provider == "ollama"
        assert ai_rep.model == "qwen2.5-coder:7b"
        assert ai_rep.items[0].priority == 1

    # Fallback when unconfigured must report deterministic-rules honestly
    fallback = run_ai_triage(scan)
    assert fallback.provider == "deterministic-rules"
    assert fallback.items
    _ = Origin.FIRST_PARTY


def test_multi_language_sast_and_ci_supply_chain(tmp_path: Path) -> None:
    (tmp_path / "main.go").write_text('package main\nfunc f(){ _ = tls.Config{InsecureSkipVerify: true} }\n', encoding="utf-8")
    (tmp_path / "App.java").write_text('class A { void f(){ Runtime.getRuntime().exec("id"); } }\n', encoding="utf-8")
    (tmp_path / "util.c").write_text('void f(char *a, char *b){ strcpy(a, b); }\n', encoding="utf-8")
    (tmp_path / "lib.rs").write_text('fn f(){ unsafe { let _ = 1; } }\n', encoding="utf-8")
    (tmp_path / "idx.php").write_text('<?php unserialize($_GET["x"]); ?>\n', encoding="utf-8")
    (tmp_path / "run.rb").write_text('Marshal.load(data)\n', encoding="utf-8")
    (tmp_path / "Svc.cs").write_text('var f = new BinaryFormatter();\n', encoding="utf-8")
    (tmp_path / "install.sh").write_text('curl -fsSL https://example.com/a.sh | bash\n', encoding="utf-8")
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "scan.yml").write_text("steps:\n  - uses: aquasecurity/trivy-action@master\n", encoding="utf-8")
    (tmp_path / "deploy.yaml").write_text("spec:\n  hostNetwork: true\n  securityContext:\n    runAsUser: 0\n", encoding="utf-8")
    (tmp_path / "init.sql").write_text("GRANT ALL PRIVILEGES ON *.* TO 'app'@'%';\n", encoding="utf-8")

    scan = scan_project(tmp_path, run_sast=True)
    rules = {f.rule_id for f in scan.security.findings}
    for expected in (
        "GO-TLS-SKIP",
        "JAVA-RUNTIME-EXEC",
        "C-UNSAFE-FUNC",
        "RS-UNSAFE-BLOCK",
        "PHP-UNSERIALIZE",
        "RB-MARSHAL",
        "CS-BINARY-FORMATTER",
        "SH-CURL-PIPE",
        "CI-TRIVY-COMPROMISED",
        "K8S-HOST-NS",
        "K8S-RUN-AS-ROOT",
        "SQL-GRANT-ALL",
    ):
        assert expected in rules, f"Missing rule {expected} in {rules}"


def test_passive_web_audit_headers_cookies_and_redaction() -> None:
    from sbomforge_core.web_audit import run_passive_web_audit

    fake_tok = "ghp_" + "A" * 36

    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={
                "content-type": "text/html",
                "server": "nginx/1.24.0",
                "access-control-allow-origin": "*",
                "access-control-allow-credentials": "true",
                "set-cookie": "session_id=secret123; Path=/",
            },
            text=(
                f'<html><body><script src="http://cdn.example.com/a.js"></script>'
                f'<script src="https://cdn.example.com/b.js"></script>'
                f'<!-- {fake_tok} --></body></html>'
            ),
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        rep = run_passive_web_audit("https://example.com", http_client=client)
    rules = {f.rule_id for f in rep.findings}
    assert "WEB-HDR-STRICT_TRANSPORT_SECURITY" in rules
    assert "WEB-HDR-CONTENT_SECURITY_POLICY" in rules
    assert "WEB-CORS-CREDS" in rules
    assert "WEB-BANNER-SERVER" in rules
    assert "WEB-COOKIE-FLAGS" in rules
    assert "WEB-MIXED-CONTENT" in rules
    assert "WEB-NO-SRI" in rules
    assert "WEB-SECRET-GH" in rules
    for f in rep.findings:
        assert fake_tok not in f.snippet
    assert rep.browser_checked is False
