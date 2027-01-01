"""Tests for defensive weighted multi-model bug-bounty triage and responsible-disclosure drafting."""

from __future__ import annotations

import json

import httpx

from sbomforge_core.bounty_ai import (
    classify_severity_level,
    model_weight,
    run_weighted_bounty_triage,
)
from sbomforge_core.full_review import CorrelatedIssue, FullReviewReport
from sbomforge_core.web_audit import WebAuditReport
from sbomforge_core.web_deep import PublicFileCheck


def test_model_weights() -> None:
    assert model_weight("hf.co/mradermacher/Foundation-Sec-8B-Instruct-GGUF:Q4_K_M") == 1.5
    assert model_weight("sentinelaudit-sec:latest") == 1.2
    assert model_weight("qwen2.5-coder:7b") == 1.2
    assert model_weight("llama3.2:3b") == 1.0


def test_weighted_bounty_triage_caps_noise_and_weights_cisco() -> None:
    review = FullReviewReport(
        url="https://app.example.com",
        generated_at="2027-01-01T00:00:00Z",
        web_audit=WebAuditReport(
            url="https://app.example.com",
            final_url="https://app.example.com",
            status_code=200,
            checked_at="2027-01-01T00:00:00Z",
            https_used=True,
            checks_passed=2,
            checks_total=8,
            public_files=[
                PublicFileCheck(
                    path="/.well-known/security.txt",
                    present=True,
                    status_code=200,
                    highlights=["Contact: mailto:sec@example.com"],
                )
            ],
        ),
        action_plan=[
            CorrelatedIssue(
                priority="P0",
                layer="data leak",
                title="Exposed credential in client bundle",
                root_cause="Live key pattern exposed.",
                logic_chain="Client HTML exposed redacted key.",
                url_evidence="WEB-SECRET-GH",
                fix_steps=["Rotate credential and move server-side."],
                verify_check="Confirm absent on re-scan.",
            ),
            CorrelatedIssue(
                priority="P3",
                layer="test/fixture",
                title="Secret detected by Gitleaks [test fixture]",
                root_cause="Dummy token in test file.",
                logic_chain="Test fixture triggered rule.",
                repo_evidence="tests/test_api_security.py:27",
                fix_steps=["Confirm synthetic dummy value."],
                verify_check="Ignore test fixture if dummy.",
            ),
            CorrelatedIssue(
                priority="P2",
                layer="edge/headers",
                title="6 HTTP security header/CORS gap(s) on live site",
                root_cause="Missing baseline headers.",
                logic_chain="Header gap.",
                url_evidence="WEB-HDR-CONTENT_SECURITY_POLICY",
                fix_steps=["Add CSP/HSTS."],
                verify_check="Re-check headers.",
            ),
        ],
    )

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        mdl = body["model"]
        if "Foundation-Sec" in mdl:
            rows = [
                {"item_id": "AP-1", "verdict": "likely_valid", "rationale": "Real exposed credential."},
                {"item_id": "AP-2", "verdict": "out_of_scope_noise", "rationale": "Synthetic test fixture."},
                {"item_id": "AP-3", "verdict": "needs_manual_triage", "rationale": "Check CORS impact."},
            ]
        else:
            # Noisy model attempts to over-escalate test fixture & header gap
            rows = [
                {"item_id": "AP-1", "verdict": "informational_only", "rationale": "Low."},
                {"item_id": "AP-2", "verdict": "likely_valid", "rationale": "Over-escalated."},
                {"item_id": "AP-3", "verdict": "informational_only", "rationale": "Headers only."},
            ]
        return httpx.Response(200, json={"message": {"content": json.dumps({"items": rows})}})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        rep = run_weighted_bounty_triage(
            review,
            models=["llama3.2:3b", "Foundation-Sec-8B-Instruct"],
            provider="ollama",
            base_url="http://127.0.0.1:11434",
            http_client=client,
        )

    assert rep.safe_harbor.security_txt_present is True
    assert rep.models_succeeded == ["Foundation-Sec-8B-Instruct", "llama3.2:3b"]
    by_id = {it.item_id: it for it in rep.items}
    # Cisco 1.5x outweighs llama3.2 1.0x -> likely_valid wins (60%)
    assert by_id["AP-1"].final_class == "likely_valid"
    assert by_id["AP-1"].confidence_pct == 60.0
    # Deterministic noise guardrail keeps test fixture out_of_scope_noise
    assert by_id["AP-2"].final_class == "out_of_scope_noise"
    assert by_id["AP-2"].confidence_pct == 60.0
    assert rep.noise_filtered_count == 1
    assert "# Responsible Disclosure & Bug-Bounty Triage Draft" in rep.markdown_draft
    assert "zero exploit payloads" in rep.markdown_draft.lower()


def test_guardrail_confidence_matches_final_class() -> None:
    review = FullReviewReport(
        url="https://app.example.com",
        generated_at="2027-01-01T00:00:00Z",
        web_audit=WebAuditReport(
            url="https://app.example.com",
            final_url="https://app.example.com",
            status_code=200,
            checked_at="2027-01-01T00:00:00Z",
            https_used=True,
            checks_passed=8,
            checks_total=8,
        ),
        action_plan=[
            CorrelatedIssue(
                priority="P3",
                layer="runtime/ux",
                title="Lighthouse quality gaps: SEO 59",
                root_cause="Missing meta description.",
                logic_chain="SEO hygiene only.",
                url_evidence="WEB-SEO-NO-DESC",
                fix_steps=["Add meta description."],
                verify_check="Re-check Lighthouse.",
            )
        ],
    )

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        mdl = body["model"]
        verdict = "informational_only" if "Foundation-Sec" in mdl else "out_of_scope_noise"
        rows = [{"item_id": "AP-1", "verdict": verdict, "rationale": "Hygiene item."}]
        return httpx.Response(200, json={"message": {"content": json.dumps({"items": rows})}})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        rep = run_weighted_bounty_triage(
            review,
            models=["sentinelaudit-sec:latest", "Foundation-Sec-8B-Instruct"],
            provider="ollama",
            base_url="http://127.0.0.1:11434",
            http_client=client,
        )

    it = rep.items[0]
    assert it.final_class == "out_of_scope_noise"
    # sentinelaudit-sec (1.2x) / (1.5x + 1.2x) = 44.4% agreed with the guardrail-capped class
    assert it.confidence_pct == 44.4
    assert it.severity_level == "info"
    assert rep.severity_counts["info"] == 1
    assert "| ID | Level | Signal | Class | Confidence | Title |" in rep.markdown_draft


def test_severity_levels_mapping_and_counts() -> None:
    assert classify_severity_level(
        final_class="likely_valid", priority="P0", layer="data leak", evidence="WEB-SECRET-GH"
    ) == "most_critical"
    assert classify_severity_level(
        final_class="likely_valid", priority="P0", layer="dependency", in_kev=True, cve_severity="high"
    ) == "most_critical"
    assert classify_severity_level(
        final_class="likely_valid", priority="P0", layer="dependency", in_kev=False, cve_severity="critical"
    ) == "critical"
    assert classify_severity_level(
        final_class="likely_valid", priority="P0", layer="dependency", in_kev=False, cve_severity="high"
    ) == "high"
    assert classify_severity_level(
        final_class="likely_valid", priority="P0", layer="dependency", in_kev=False, cve_severity="medium"
    ) == "medium"
    assert classify_severity_level(
        final_class="needs_manual_triage", priority="P1", layer="backend API"
    ) == "high"
    assert classify_severity_level(
        final_class="likely_valid", priority="P2", layer="edge/headers"
    ) == "medium"
    assert classify_severity_level(
        final_class="informational_only", priority="P2", layer="edge/headers"
    ) == "low"
    assert classify_severity_level(
        final_class="out_of_scope_noise", priority="P3", layer="test/fixture"
    ) == "info"
    assert classify_severity_level(
        final_class="likely_valid", priority="P0", layer="test/fixture"
    ) == "info"


def test_deduplicates_live_lib_wrapper_against_cve_items() -> None:
    from sbomforge_core.applicability import ApplicabilityItem, ApplicabilitySummary

    review = FullReviewReport(
        url="https://app.example.com",
        generated_at="2027-01-01T00:00:00Z",
        web_audit=WebAuditReport(
            url="https://app.example.com",
            final_url="https://app.example.com",
            status_code=200,
            checked_at="2027-01-01T00:00:00Z",
            https_used=True,
            checks_passed=8,
            checks_total=8,
        ),
        action_plan=[
            CorrelatedIssue(
                priority="P1",
                layer="dependency",
                title="Live vulnerable script library: js-cookie@3.0.5 (1 CVE)",
                root_cause="Matched OSV advisory.",
                logic_chain="Loaded live.",
                url_evidence="https://app.example.com/js.cookie.js?ver=3.0.5",
                fix_steps=["Upgrade js-cookie."],
                verify_check="Re-scan.",
            )
        ],
        applicability=ApplicabilitySummary(
            total_evaluated=1,
            confirmed_live=1,
            items=[
                ApplicabilityItem(
                    vuln_id="GHSA-qjx8-664m-686j",
                    package="js-cookie",
                    version="3.0.5",
                    severity="high",
                    status="confirmed_live",
                    surface="client_browser_js",
                    priority_adjustment="escalate",
                    reason="Served on live URL.",
                    evidence="https://app.example.com/js.cookie.js?ver=3.0.5",
                )
            ],
        ),
    )

    rep = run_weighted_bounty_triage(
        review,
        models=[],
        provider="",
        base_url="",
    )
    assert len(rep.items) == 1
    assert rep.items[0].item_id == "CVE-GHSA-qjx8-664m-686j"
    assert rep.items[0].severity_level == "high"
    assert rep.severity_counts["high"] == 1
    assert rep.severity_counts["critical"] == 0
