"""Tests for open-source cybersecurity AI hub: catalog, consensus council, grounded copilot chat, and patch drafter."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from sbomforge_core.ai_hub import (
    ChatMessage,
    build_scan_dossier,
    draft_finding_patch,
    fetch_ai_catalog,
    run_ai_consensus_council,
    run_grounded_ai_chat,
)
from sbomforge_core.models import (
    Component,
    Confidence,
    Origin,
    ScanMetadata,
    ScanResult,
    SecurityFinding,
    SecuritySummary,
    Severity,
    VulnerabilityFinding,
    VulnerabilitySummary,
)


def _sample_scan() -> ScanResult:
    comp = Component(
        key="pypi:flask@2.0.0",
        name="flask",
        version="2.0.0",
        ecosystem="pypi",
        purl="pkg:pypi/flask@2.0.0",
        origin=Origin.THIRD_PARTY,
        confidence=Confidence.HIGH,
    )
    vuln = VulnerabilityFinding(
        id="GHSA-demo-1234",
        component_key=comp.key,
        component_name="flask",
        component_version="2.0.0",
        severity=Severity.HIGH,
        in_kev=True,
        epss_score=0.42,
        summary="Demo vulnerability for council testing",
    )
    sec = SecurityFinding(
        id="sec-1",
        rule_id="PY-EVAL",
        category="sast",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Unsafe eval call",
        description="Dynamic eval executes untrusted expressions.",
        remediation="Use ast.literal_eval instead of eval.",
        file="app/handler.py",
        line=12,
        cwe="CWE-95",
        snippet="eval(user_expr)",
        context="production",
    )
    return ScanResult(
        metadata=ScanMetadata(
            timestamp="2026-12-29T00:00:00Z",
            root_name="demo-app",
            root_path="demo-app",
        ),
        root_component=Component(
            key="root:demo-app",
            name="demo-app",
            ecosystem="generic",
            origin=Origin.FIRST_PARTY,
            confidence=Confidence.HIGH,
        ),
        components=[comp],
        vulnerabilities=VulnerabilitySummary(checked=True, findings=[vuln]),
        security=SecuritySummary(checked=True, files_scanned=1, findings=[sec]),
    )


def test_fetch_ai_catalog_parses_ollama_metadata() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        assert req.url.path == "/api/tags"
        return httpx.Response(
            200,
            json={
                "models": [
                    {
                        "name": "qwen2.5-coder:7b",
                        "size": 5_025_000_000,
                        "capabilities": ["completion", "tools"],
                        "details": {
                            "family": "qwen2",
                            "parameter_size": "7.6B",
                            "quantization_level": "Q4_K_M",
                            "context_length": 32768,
                        },
                    },
                    {
                        "name": "sentinelaudit-sec:latest",
                        "size": 4_500_000_000,
                        "details": {"family": "llama", "parameter_size": "8B"},
                    },
                ]
            },
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        cat = fetch_ai_catalog(
            provider="ollama",
            base_url="http://127.0.0.1:11434",
            default_model="qwen2.5-coder:7b",
            http_client=client,
        )
    assert cat.reachable is True
    assert len(cat.installed_models) == 2
    m = cat.installed_models[0]
    assert m.is_security_specialist is True
    assert cat.installed_models[1].is_security_specialist is True
    assert m.name == "qwen2.5-coder:7b"
    assert m.parameter_size == "7.6B"
    assert m.quantization == "Q4_K_M"
    assert m.size_gb is not None and m.size_gb > 4.5
    assert m.context_length == 32768
    assert "tools" in m.capabilities
    assert len(cat.recommended_models) >= 4
    assert len(cat.provider_presets) >= 4
    assert any(t.name.startswith("AST Inter-Procedural") and t.available for t in cat.tools)


def test_consensus_council_aggregates_and_drops_fabricated_ids() -> None:
    scan = _sample_scan()
    calls: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        mdl = body["model"]
        calls.append(mdl)
        if mdl == "qwen2.5-coder:7b":
            votes = [
                {"finding_id": "GHSA-demo-1234:flask", "verdict": "confirmed", "rationale": "KEV active."},
                {"finding_id": "sec-1", "verdict": "confirmed", "rationale": "Direct eval on input."},
                {"finding_id": "FAKE-999", "verdict": "confirmed", "rationale": "Hallucinated."},
            ]
        else:
            votes = [
                {"finding_id": "GHSA-demo-1234:flask", "verdict": "confirmed", "rationale": "High risk KEV."},
                {"finding_id": "sec-1", "verdict": "likely_safe", "rationale": "Maybe internal."},
            ]
        return httpx.Response(200, json={"message": {"content": json.dumps({"votes": votes})}})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        rep = run_ai_consensus_council(
            scan,
            models=["qwen2.5-coder:7b", "llama3.2:3b"],
            provider="ollama",
            base_url="http://127.0.0.1:11434",
            http_client=client,
        )
    assert calls == ["qwen2.5-coder:7b", "llama3.2:3b"]
    assert rep.models_succeeded == ["qwen2.5-coder:7b", "llama3.2:3b"]
    assert rep.errors == []
    by_id = {it.finding_id: it for it in rep.items}
    assert "FAKE-999" not in by_id
    assert by_id["GHSA-demo-1234:flask"].consensus_verdict == "unanimous_risk"
    assert by_id["GHSA-demo-1234:flask"].agreement_pct == 100.0
    assert by_id["GHSA-demo-1234:flask"].in_kev is True
    assert by_id["sec-1"].consensus_verdict == "split_review"
    assert by_id["sec-1"].agreement_pct == 50.0


def test_grounded_chat_redacts_secrets_and_falls_back_unconfigured() -> None:
    scan = _sample_scan()
    dossier = build_scan_dossier(scan)
    captured_payload: list[dict] = []

    def handler(req: httpx.Request) -> httpx.Response:
        captured_payload.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(200, json={"message": {"content": "Fix GHSA-demo-1234 first (KEV)."}})

    secret_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        reply = run_grounded_ai_chat(
            context_label="scan:demo-app",
            dossier=dossier,
            messages=[ChatMessage(role="user", content=f"Check token {secret_token}")],
            provider="ollama",
            base_url="http://127.0.0.1:11434",
            model="qwen2.5-coder:7b",
            http_client=client,
        )
    assert "GHSA-demo-1234" in reply.reply
    sent_text = json.dumps(captured_payload[0])
    assert secret_token not in sent_text
    assert "REDACTED_LEN_" in sent_text

    fallback = run_grounded_ai_chat(
        context_label="scan:demo-app",
        dossier=dossier,
        messages=[ChatMessage(role="user", content="Hi")],
        provider="",
        base_url="",
        model="",
    )
    assert fallback.provider == "deterministic-rules"
    assert "SBOMFORGE_AI_PROVIDER" in fallback.reply


def test_draft_finding_patch_live_and_fallback(tmp_path: Path) -> None:
    _ = tmp_path
    finding = _sample_scan().security.findings[0]

    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "message": {
                    "content": json.dumps({
                        "root_cause": "eval() runs arbitrary code.",
                        "patch_code": "import ast\nvalue = ast.literal_eval(user_expr)",
                        "verification_steps": ["Run pytest", "Re-scan"],
                    })
                }
            },
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        draft = draft_finding_patch(
            finding,
            provider="ollama",
            base_url="http://127.0.0.1:11434",
            model="qwen2.5-coder:7b",
            http_client=client,
        )
    assert draft.provider == "ollama"
    assert "literal_eval" in draft.patch_code
    assert draft.verification_steps == ["Run pytest", "Re-scan"]

    fb = draft_finding_patch(finding, provider="", base_url="", model="")
    assert fb.provider == "deterministic-rules"
    assert "literal_eval" in fb.patch_code
