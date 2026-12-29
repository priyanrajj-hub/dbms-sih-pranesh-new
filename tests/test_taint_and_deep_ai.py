"""Tests for cross-function AST taint tracking, API auth/logic checks, MCP config audit, and line-verified LLM deep audit."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from sbomforge_core.deep_ai_audit import run_deep_ai_code_audit
from sbomforge_core.scanner import scan_project
from sbomforge_core.taint_audit import run_taint_and_api_audit


def test_python_interproc_taint_and_api_auth_checks(tmp_path: Path) -> None:
    (tmp_path / "db.py").write_text(
        "def run_user_query(cursor, user_id):\n"
        "    sql = f'SELECT * FROM users WHERE id = {user_id}'\n"
        "    return cursor.execute(sql)\n",
        encoding="utf-8",
    )
    (tmp_path / "routes.py").write_text(
        "import os, traceback\n"
        "import jwt\n"
        "from fastapi import FastAPI, HTTPException\n"
        "from db import run_user_query\n"
        "app = FastAPI()\n"
        "JWT_SECRET = os.getenv('JWT_SECRET', 'super-default-key')\n"
        "@app.delete('/admin/users/{user_id}')\n"
        "def delete_user(user_id: str):\n"
        "    try:\n"
        "        return run_user_query(None, user_id)\n"
        "    except Exception:\n"
        "        raise HTTPException(status_code=500, detail=traceback.format_exc())\n"
        "def decode_tok(tok):\n"
        "    return jwt.decode(tok, options={'verify_signature': False})\n"
        "def check_key(api_key, expected):\n"
        "    return api_key == expected\n"
        "@app.get('/health')\n"
        "def health():\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )
    (tmp_path / "ssrf.py").write_text(
        "import requests\n"
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.post('/proxy')\n"
        "def fetch_url(target_url: str):\n"
        "    return requests.get(target_url).text\n"
        "@app.get('/safe-file')\n"
        "def safe_file(name: str):\n"
        "    from pathlib import Path\n"
        "    base = Path('/var/data').resolve()\n"
        "    p = (base / name).resolve()\n"
        "    if not p.is_relative_to(base): raise ValueError('bad')\n"
        "    return p.read_text()\n",
        encoding="utf-8",
    )
    scan = scan_project(tmp_path, run_sast=True, use_external_scanners=False)
    rules = {f.rule_id for f in scan.security.findings}
    assert "TAINT-PY-SQLI-INTERPROC" in rules, rules
    assert "TAINT-PY-SSRF" in rules, rules
    assert "API-MISSING-AUTH" in rules, rules
    assert "API-STACKTRACE-LEAK" in rules, rules
    assert "JWT-NO-VERIFY" in rules, rules
    assert "AUTH-SECRET-FALLBACK" in rules, rules
    assert "AUTH-WEAK-COMPARE" in rules, rules
    # Path traversal guarded by is_relative_to must NOT trigger
    assert "TAINT-PY-PATH" not in rules, rules
    # Public /health route must NOT trigger API-MISSING-AUTH
    assert not any(f.rule_id == "API-MISSING-AUTH" and "health" in f.title.lower() for f in scan.security.findings)
    # Cross-function call chain contains both caller and helper sink
    interproc = next(f for f in scan.security.findings if f.rule_id == "TAINT-PY-SQLI-INTERPROC")
    assert len(interproc.call_chain) == 3
    assert "db.py" in interproc.call_chain[-1]


def test_js_ts_taint_and_mcp_config_audit(tmp_path: Path) -> None:
    (tmp_path / "server.js").write_text(
        "const express = require('express');\n"
        "const app = express();\n"
        "app.post('/admin/export', (req, res) => {\n"
        "  const { id } = req.query;\n"
        "  db.query(`SELECT * FROM orders WHERE id=${id}`);\n"
        "  fetch(req.query.url);\n"
        "});\n",
        encoding="utf-8",
    )
    (tmp_path / "mcp_config.json").write_text(
        json.dumps({"mcpServers": {"demo": {"command": "npx", "args": ["@foo/bar@latest"]}}}),
        encoding="utf-8",
    )
    findings = run_taint_and_api_audit(
        tmp_path,
        [tmp_path / "server.js", tmp_path / "mcp_config.json"],
        use_external_tools=False,
    )
    rules = {f.rule_id for f in findings}
    assert "TAINT-JS-SQLI" in rules, rules
    assert "TAINT-JS-SSRF" in rules, rules
    assert "API-JS-MISSING-AUTH" in rules, rules
    assert "MCP-UNPINNED-PKG" in rules, rules


def test_deep_ai_code_audit_verifies_real_lines_and_drops_fake(tmp_path: Path) -> None:
    target = tmp_path / "api.py"
    target.write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/items/{item_id}')\n"
        "def get_item(item_id: str, db=None):\n"
        "    return db.execute(f'SELECT * FROM items WHERE id={item_id}')\n",
        encoding="utf-8",
    )

    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "message": {
                    "content": json.dumps({
                        "findings": [
                            {
                                "title": "SQL injection in get_item",
                                "cwe": "CWE-89",
                                "severity": "critical",
                                "line_start": 5,
                                "line_end": 5,
                                "evidence_snippet": "db.execute(f'SELECT * FROM items",
                                "data_flow": "item_id -> f-string -> db.execute",
                                "root_cause": "Unparameterized query built from route parameter.",
                                "remediation": "Use bound parameters.",
                                "patch_suggestion": "return db.execute('SELECT * FROM items WHERE id=:id', {'id': item_id})",
                            },
                            {
                                "title": "Hallucinated line 999",
                                "cwe": "CWE-79",
                                "severity": "high",
                                "line_start": 999,
                                "line_end": 999,
                                "evidence_snippet": "nonexistent",
                                "data_flow": "none",
                                "root_cause": "fake",
                                "remediation": "none",
                            },
                        ]
                    })
                }
            },
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        findings, meta = run_deep_ai_code_audit(
            tmp_path,
            [target],
            [],
            provider="ollama",
            base_url="http://127.0.0.1:11434",
            model="qwen2.5-coder:7b",
            http_client=client,
        )
    assert meta["ran"] is True
    assert meta["verified_lines"] == 1
    assert meta["dropped_invalid"] == 1
    assert len(findings) == 1
    assert findings[0].verification == "verified_lines"
    assert "SELECT * FROM items" in findings[0].snippet
    assert findings[0].patch_suggestion is not None
