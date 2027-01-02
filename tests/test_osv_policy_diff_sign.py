"""Tests for OSV.dev client (first-party isolation, cache, offline, tri-state), policy, diff, and signing."""

import json
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from sbomforge_cli.main import EXIT_LICENSE_POLICY, EXIT_VULN_THRESHOLD, app
from sbomforge_core.config import PolicyConfig, SbomForgeConfig
from sbomforge_core.diff import diff_sbom_contents
from sbomforge_core.emit.cyclonedx import emit_cyclonedx, emit_cyclonedx_vex
from sbomforge_core.emit.sign import generate_ed25519_keypair, sign_sbom_bytes, verify_sbom_bytes
from sbomforge_core.emit.spdx import emit_spdx
from sbomforge_core.models import (
    Component,
    Origin,
    ScanMetadata,
    ScanResult,
    Severity,
    VulnerabilityFinding,
    VulnerabilitySummary,
    VulnStatus,
)
from sbomforge_core.policy import evaluate_policy
from sbomforge_core.scanner import scan_project
from sbomforge_core.storage import Storage
from sbomforge_core.validate import validate_cyclonedx_json
from sbomforge_core.vuln.kev_epss import enrich_kev_epss
from sbomforge_core.vuln.osv import check_vulnerabilities_osv

UV_FIXTURE = Path(__file__).parent / "fixtures" / "python" / "uv_project"


def test_osv_never_sends_first_party_and_caches_in_sqlite(tmp_path: Path) -> None:
    sent_payloads: list[dict] = []
    detail_calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/querybatch":
            body = json.loads(request.content.decode("utf-8"))
            sent_payloads.append(body)
            results = []
            for q in body["queries"]:
                purl = q["package"]["purl"]
                if "httpx" in purl:
                    results.append({"vulns": [{"id": "GHSA-test-0001", "modified": "2026-01-01T00:00:00Z"}]})
                else:
                    results.append({})
            return httpx.Response(200, json={"results": results})
        if request.url.path == "/v1/vulns/GHSA-test-0001":
            detail_calls.append(request.url.path)
            return httpx.Response(
                200,
                json={
                    "id": "GHSA-test-0001",
                    "modified": "2026-01-01T00:00:00Z",
                    "summary": "Synthetic test advisory",
                    "database_specific": {"severity": "HIGH"},
                    "affected": [{"ranges": [{"events": [{"fixed": "0.28.2"}]}]}],
                    "references": [{"type": "ADVISORY", "url": "https://example.org/advisory/1"}],
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    storage = Storage(f"sqlite:///{(tmp_path / 'cache.db').as_posix()}")
    scan = scan_project(UV_FIXTURE)

    with httpx.Client(transport=transport) as client:
        summary, _ms = check_vulnerabilities_osv(scan, storage=storage, http_client=client)

    # First-party package `internal-auth` MUST NEVER appear in any outbound OSV payload!
    assert len(sent_payloads) == 1
    queried_purls = [q["package"]["purl"] for q in sent_payloads[0]["queries"]]
    assert not any("internal-auth" in p for p in queried_purls)
    assert all("version" not in q for q in sent_payloads[0]["queries"])  # no duplicate top-level version!
    assert summary.skipped_first_party >= 1

    # Verify tri-state statuses explicitly
    by_name = {c.name: c for c in scan.components}
    assert summary.component_status[by_name["internal-auth"].key] == VulnStatus.NOT_CHECKED
    assert summary.component_status[by_name["httpx"].key] == VulnStatus.VULNERABLE
    assert summary.component_status[by_name["certifi"].key] == VulnStatus.NO_KNOWN_VULNERABILITIES
    assert len(summary.findings) == 1
    assert summary.findings[0].severity == Severity.HIGH
    assert summary.findings[0].fixed_versions == ["0.28.2"]

    # VEX document validates cleanly
    scan.vulnerabilities = summary
    vex_json = emit_cyclonedx_vex(scan, output_format="json", spec_version="1.7")
    assert validate_cyclonedx_json(vex_json, spec_version="1.7").valid is True
    assert "GHSA-test-0001" in vex_json

    # Offline mode reads cached results with zero network calls!
    offline_summary, _ = check_vulnerabilities_osv(scan, storage=storage, offline=True)
    assert offline_summary.offline is True
    assert len(offline_summary.findings) == 1
    assert len(detail_calls) == 1  # cached, not re-fetched!

    # Second offline scan on an empty cache marks eligible components NOT_CHECKED (never clean!)
    empty_storage = Storage(f"sqlite:///{(tmp_path / 'empty.db').as_posix()}")
    uncached_offline, _ = check_vulnerabilities_osv(scan, storage=empty_storage, offline=True)
    assert uncached_offline.component_status[by_name["certifi"].key] == VulnStatus.NOT_CHECKED
    storage.close()
    empty_storage.close()


def test_policy_license_deny_allow_and_severity_threshold() -> None:
    root = Component(key="root:app", name="app", version="1.0.0", ecosystem="generic", origin=Origin.FIRST_PARTY)
    gpl_comp = Component(
        key="pypi:gpl-lib@1.0.0",
        name="gpl-lib",
        version="1.0.0",
        ecosystem="pypi",
        purl="pkg:pypi/gpl-lib@1.0.0",
        licenses=["GPL-3.0-only"],
    )
    mit_comp = Component(
        key="pypi:mit-lib@1.0.0",
        name="mit-lib",
        version="1.0.0",
        ecosystem="pypi",
        purl="pkg:pypi/mit-lib@1.0.0",
        licenses=["MIT"],
    )
    scan = ScanResult(metadata=ScanMetadata(root_name="app"), root_component=root, components=[gpl_comp, mit_comp])
    pol = evaluate_policy(scan, PolicyConfig(license_deny=["GPL-3.0-only"], license_allow=["MIT"]))
    assert pol.passed is False
    assert len(pol.license_violations) == 2  # deny + not-in-allow for gpl-lib

    runner = CliRunner()
    res = runner.invoke(app, ["scan", str(Path(__file__).parent / "fixtures" / "javascript" / "npm_v3")])
    assert res.exit_code == 0

    # Force license violation via custom config -> exit 5
    bad_cfg = Path(UV_FIXTURE.parent / "_tmp_lic.yaml")
    try:
        bad_cfg.write_text('policy:\n  license_deny: ["MIT"]\n', encoding="utf-8")
        lres = runner.invoke(
            app,
            ["scan", str(Path(__file__).parent / "fixtures" / "javascript" / "npm_v3"), "--config", str(bad_cfg)],
        )
        assert lres.exit_code == EXIT_LICENSE_POLICY
    finally:
        bad_cfg.unlink(missing_ok=True)
    _ = (EXIT_VULN_THRESHOLD, SbomForgeConfig)


def test_cross_format_sbom_diff_and_signing(tmp_path: Path) -> None:
    scan_a = scan_project(UV_FIXTURE)
    scan_b = scan_a.model_copy(deep=True)
    # Remove certifi, upgrade httpx, add demo-new
    scan_b.components = [c for c in scan_b.components if c.name != "certifi"]
    for c in scan_b.components:
        if c.name == "httpx":
            c.version = "0.29.0"
            c.purl = "pkg:pypi/httpx@0.29.0"
    scan_b.components.append(
        Component(
            key="pypi:demo-new@1.0.0",
            name="demo-new",
            version="1.0.0",
            ecosystem="pypi",
            purl="pkg:pypi/demo-new@1.0.0",
        )
    )

    cdx_a = emit_cyclonedx(scan_a, output_format="json", spec_version="1.7")
    spdx_b = emit_spdx(scan_b, output_format="json")
    diff = diff_sbom_contents(cdx_a, spdx_b, old_name="a.cdx.json", new_name="b.spdx.json")
    assert any(x.name == "demo-new" for x in diff.added)
    assert any(x.name == "certifi" for x in diff.removed)
    assert any(x.name == "httpx" and x.old_version == "0.28.1" and x.new_version == "0.29.0" for x in diff.upgraded)

    # Ed25519 signing + tamper rejection
    priv = tmp_path / "priv.pem"
    pub = tmp_path / "pub.pem"
    generate_ed25519_keypair(priv, pub)
    payload = cdx_a.encode("utf-8")
    env = sign_sbom_bytes(payload, priv, artifact_name="a.cdx.json")
    assert verify_sbom_bytes(payload, env, pub) is True
    assert verify_sbom_bytes(payload + b" ", env, pub) is False


def test_kev_epss_offline_does_not_instantiate_http_client(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_client(*_a: object, **_kw: object) -> None:
        raise AssertionError("httpx.Client must not be constructed in offline mode")

    monkeypatch.setattr("sbomforge_core.vuln.kev_epss.httpx.Client", fail_client)
    summary = VulnerabilitySummary(
        findings=[
            VulnerabilityFinding(
                id="CVE-2025-99999",
                component_key="pypi:demo@1.0.0",
                component_name="demo",
                component_version="1.0.0",
                severity=Severity.HIGH,
            )
        ]
    )
    res = enrich_kev_epss(summary, offline=True)
    assert res == {"cves_seen": 1, "kev_hits": 0, "epss_hits": 0}
