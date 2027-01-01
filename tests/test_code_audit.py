"""Tests for static multi-language code & syntax error inspector with redacted excerpts and AI line verification."""

from __future__ import annotations

import json

import httpx

from sbomforge_core.code_audit import run_code_audit


def test_python_syntax_error_and_sast_with_redaction() -> None:
    bad_py = "def broken(x\n    return eval(x)\n"
    rep = run_code_audit(bad_py, language="python")
    assert rep.language == "python"
    assert rep.filename == "snippet.py"
    assert any(f.rule_id == "SYNTAX-PYTHON" and f.line == 1 for f in rep.findings)
    assert any(">   1 |" in f.code_excerpt for f in rep.findings)

    fake_key = "ghp_" + "C" * 36
    vuln_py = f'import os\nTOKEN = "{fake_key}"\ndef run(cmd):\n    return eval(cmd)\n'
    rep2 = run_code_audit(vuln_py, filename="app.py")
    assert rep2.findings
    assert any("eval" in f.title.lower() or "code" in f.title.lower() or "secret" in f.category for f in rep2.findings)
    for f in rep2.findings:
        assert fake_key not in f.code_excerpt


def test_json_syntax_error() -> None:
    rep = run_code_audit('{\n  "name": "demo",\n  "bad": [1, 2, }\n', language="json")
    assert rep.language == "json"
    assert any(f.rule_id == "SYNTAX-JSON" and f.line == 3 for f in rep.findings)


def test_ai_code_review_with_verified_fix_code() -> None:
    sample = "def get_user(cursor, uid):\n    cursor.execute(f'SELECT * FROM users WHERE id = {uid}')\n    return cursor.fetchone()\n"

    def handler(req: httpx.Request) -> httpx.Response:
        _ = req
        payload = {
            "findings": [
                {
                    "title": "Parameterized query missing (SQL injection risk)",
                    "category": "sast",
                    "severity": "high",
                    "cwe": "CWE-89",
                    "line": 2,
                    "evidence_snippet": "cursor.execute(f'SELECT * FROM users WHERE id = {uid}')",
                    "root_cause": "User input interpolated directly into SQL string.",
                    "remediation": "Use parameterized query placeholders.",
                    "patch_code": "cursor.execute('SELECT * FROM users WHERE id = ?', (uid,))",
                }
            ],
            "fixed_full_code": "def get_user(cursor, uid):\n    cursor.execute('SELECT * FROM users WHERE id = ?', (uid,))\n    return cursor.fetchone()\n",
        }
        return httpx.Response(200, json={"message": {"content": json.dumps(payload)}})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        rep = run_code_audit(
            sample,
            language="python",
            run_ai=True,
            model="qwen2.5-coder:7b",
            provider="ollama",
            base_url="http://127.0.0.1:11434",
            http_client=client,
        )

    assert rep.models_used == ["qwen2.5-coder:7b"]
    assert any("cursor.execute('SELECT * FROM users WHERE id = ?', (uid,))" in f.patch_code for f in rep.findings)
    assert "SELECT * FROM users WHERE id = ?" in rep.fixed_full_code


def test_format_code_excerpt_redacts_secret_lines() -> None:
    from sbomforge_core.code_audit import format_code_excerpt

    lines = [
        'def load():',
        '    fake_secret = "vR9k2mPq7xZ4nW8jL1cT6bY3fH5gD0sA"',
        '    fake_db_pwd = "Sup3rSecr3tDbPass!"',
        '    return True',
    ]
    out = format_code_excerpt(lines, 2, redact_line=True)
    assert "vR9k2mPq7xZ4nW8jL1cT6bY3fH5gD0sA" not in out
    assert "Sup3rSecr3tDbPass!" not in out
    assert "<REDACTED>" in out
