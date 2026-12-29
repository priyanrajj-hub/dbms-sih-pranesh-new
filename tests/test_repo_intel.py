"""Tests for defensive repository intelligence: deployments (Vercel/Netlify/Firebase/Fly/Next), leaks, entropy, bugs, and disclosure report."""

from __future__ import annotations

import json
from pathlib import Path

from sbomforge_core.emit.disclosure import emit_disclosure_markdown
from sbomforge_core.scanner import scan_project


def test_repo_intel_deployments_leaks_and_disclosure(tmp_path: Path) -> None:
    fake_secret = "vR9k2mPq7xZ4nW8jL1cT6bY3fH5gD0sA"
    fake_db_pwd = "Sup3rSecr3tDbPass!"
    (tmp_path / "vercel.json").write_text(
        json.dumps({
            "name": "my-vercel-app",
            "framework": "nextjs",
            "headers": [
                {
                    "source": "/api/(.*)",
                    "headers": [
                        {"key": "Access-Control-Allow-Origin", "value": "*"},
                        {"key": "Access-Control-Allow-Credentials", "value": "true"},
                    ],
                }
            ],
            "rewrites": [{"source": "/proxy/:path*", "destination": "https://upstream.example.org/:path*"}],
            "env": {"STRIPE_SECRET": fake_secret, "DEBUG": "true"},
        }),
        encoding="utf-8",
    )
    (tmp_path / ".vercel").mkdir()
    (tmp_path / ".vercel" / "project.json").write_text(
        json.dumps({"projectId": "prj_12345", "orgId": "team_67890"}),
        encoding="utf-8",
    )
    (tmp_path / "firestore.rules").write_text(
        "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{db}/documents {\n    allow read, write: if true;\n  }\n}\n",
        encoding="utf-8",
    )
    (tmp_path / "fly.toml").write_text('app = "my-fly-svc"\nforce_https = false\n', encoding="utf-8")
    (tmp_path / "next.config.mjs").write_text(
        "export default { images: { dangerouslyAllowSVG: true }, typescript: { ignoreBuildErrors: true } };\n",
        encoding="utf-8",
    )
    (tmp_path / "README.md").write_text(
        "Live demo: https://sbom-demo-prod.vercel.app and https://your-app.vercel.app\n"
        "API docs: https://docs-site.netlify.app/v1\n",
        encoding="utf-8",
    )
    # Sensitive artifacts (real vs safe)
    (tmp_path / ".env").write_text("SECRET_KEY=dummy_env_value_123456\n", encoding="utf-8")
    (tmp_path / ".env.example").write_text("SECRET_KEY=changeme\n", encoding="utf-8")
    (tmp_path / "prod_dump.sql").write_text("INSERT INTO users VALUES (1);\n" * 60, encoding="utf-8")
    (tmp_path / "broken.json").write_text("{bad json", encoding="utf-8")
    (tmp_path / "package.json").write_text("{not valid json", encoding="utf-8")
    (tmp_path / "app.py").write_text(
        f'DATABASE_URL = "postgresql://admin:{fake_db_pwd}@db.corp.internal:5432/app"\n'
        f'custom_api_token = "{fake_secret}"\n'
        "def f():\n    try:\n        return 1\n    except Exception:\n        pass\n",
        encoding="utf-8",
    )
    (tmp_path / "client.js").write_text("try { doWork(); } catch (e) {}\n", encoding="utf-8")

    scan = scan_project(tmp_path, run_sast=True, use_external_scanners=False)
    intel = scan.repo_intel
    assert intel.checked is True

    platforms = {d.platform for d in intel.deployments}
    assert {"vercel", "firebase", "fly", "nextjs"}.issubset(platforms)
    assert any(d.project_id == "prj_12345" for d in intel.deployments)

    assert "https://sbom-demo-prod.vercel.app" in intel.live_urls
    assert "https://docs-site.netlify.app/v1" in intel.live_urls
    assert all("your-app.vercel.app" not in u for u in intel.live_urls)

    art_files = {a.file for a in intel.exposed_artifacts}
    assert ".env" in art_files
    assert "prod_dump.sql" in art_files
    assert ".env.example" not in art_files

    rules = {f.rule_id for f in scan.security.findings}
    assert "DEPLOY-VERCEL-CORS-CREDS" in rules
    assert "DEPLOY-VERCEL-HEADERS" in rules
    assert "DEPLOY-VERCEL-EXT-REWRITE" in rules
    assert "CFG-DEBUG-ENABLED" in rules
    assert "LEAK-VERCEL-ENV" in rules
    assert "DEPLOY-FIREBASE-OPEN-WRITE" in rules
    assert "DEPLOY-FLY-NO-HTTPS" in rules
    assert "DEPLOY-NEXT-SVG-XSS" in rules
    assert "CFG-NEXT-IGNORE-TS" in rules
    assert "CFG-INVALID-JSON" in rules
    assert "LEAK-DB-URI" in rules
    assert "LEAK-HIGH-ENTROPY" in rules
    assert "BUG-PY-SILENT-EXCEPT" in rules
    assert "BUG-JS-EMPTY-CATCH" in rules

    # Raw secrets must never leak into findings or disclosure report
    all_json = scan.model_dump_json()
    assert fake_secret not in all_json
    assert fake_db_pwd not in all_json

    md = emit_disclosure_markdown(scan)
    assert "# Security & Disclosure Report" in md
    assert "https://sbom-demo-prod.vercel.app" in md
    assert "DEPLOY-FIREBASE-OPEN-WRITE" in md
    assert ".env" in md
    assert fake_secret not in md
    assert fake_db_pwd not in md
    assert "Contains no exploit payloads" in md
