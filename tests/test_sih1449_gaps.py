"""SIH1449 (SAH/2023/S-3/0004) behavior-level gap tests.

Covers real uncovered paths across:
- core/src/sbomforge_core/deep.py
- core/src/sbomforge_core/vuln/osv.py
- core/src/sbomforge_core/vuln/kev_epss.py
- core/src/sbomforge_core/policy.py
- core/src/sbomforge_core/emit/sign.py
- core/src/sbomforge_core/validate.py
- core/src/sbomforge_core/inhouse/first_party.py
- CLI exit codes (0, 2, 3, 4, 5) and separate VDR/VEX emission

All network interactions are mocked (zero live outbound requests).
"""

from __future__ import annotations

import base64
import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from typer.testing import CliRunner

from sbomforge_cli.main import (
    EXIT_LICENSE_POLICY,
    EXIT_OK,
    EXIT_USAGE,
    EXIT_VALIDATION_FAILED,
    EXIT_VULN_THRESHOLD,
    app,
)
from sbomforge_core.config import PolicyConfig, SbomForgeConfig
from sbomforge_core.deep import _sandbox_env, run_deep_resolution
from sbomforge_core.emit.cyclonedx import emit_cyclonedx, emit_cyclonedx_vex
from sbomforge_core.emit.sign import (
    generate_ed25519_keypair,
    sign_sbom_bytes,
    verify_sbom_bytes,
)
from sbomforge_core.emit.spdx import emit_spdx
from sbomforge_core.inhouse.first_party import detect_first_party_modules
from sbomforge_core.models import (
    Component,
    GitInfo,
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
from sbomforge_core.validate import (
    validate_cyclonedx_json,
    validate_cyclonedx_xml,
    validate_sbom_file,
    validate_spdx,
)
from sbomforge_core.vuln.kev_epss import CISA_KEV_URL, FIRST_EPSS_URL, enrich_kev_epss
from sbomforge_core.vuln.osv import check_vulnerabilities_osv

UV_FIXTURE = Path(__file__).parent / "fixtures" / "python" / "uv_project"
NPM_FIXTURE = Path(__file__).parent / "fixtures" / "javascript" / "npm_v3"


def _make_scan(components: list[Component], findings: list[VulnerabilityFinding] | None = None) -> ScanResult:
    root = Component(
        key="root:app@1.0.0",
        name="app",
        version="1.0.0",
        ecosystem="generic",
        origin=Origin.FIRST_PARTY,
    )
    return ScanResult(
        metadata=ScanMetadata(root_name="app", root_version="1.0.0"),
        root_component=root,
        components=components,
        vulnerabilities=VulnerabilitySummary(findings=findings or []),
    )


def _sqlite_storage(db_path: Path) -> Storage:
    return Storage(f"sqlite:///{db_path.as_posix()}")


# ---------------------------------------------------------------------------
# deep.py: sandbox env stripping + Go JSON stream + error/timeout/missing tools
# ---------------------------------------------------------------------------


def test_deep_sandbox_env_strips_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_secret")
    monkeypatch.setenv("SBOMFORGE_AI_API_KEY", "sk-secret")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")
    monkeypatch.setenv("GOPATH", "/tmp/gopath")

    env = _sandbox_env()
    assert "GITHUB_TOKEN" not in env
    assert "SBOMFORGE_AI_API_KEY" not in env
    assert "AWS_SECRET_ACCESS_KEY" not in env
    assert env.get("GOPATH") == "/tmp/gopath"


def test_deep_resolution_go_success_direct_and_indirect(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "go.mod").write_text("module example.com/app\n\ngo 1.22\n", encoding="utf-8")
    (tmp_path / "go.sum").write_text("example.com/a v1.2.3 h1:abc=\n", encoding="utf-8")

    go_stream = (
        json.dumps({"Path": "example.com/app", "Main": True})
        + "\n"
        + json.dumps({"Path": "example.com/direct", "Version": "v1.2.3"})
        + "\n"
        + json.dumps({"Path": "github.com/org/indirect", "Version": "v0.4.0", "Indirect": True})
        + "\n"
        + json.dumps({"Path": "example.com/no-version"})
        + "\n"
    )
    captured: dict[str, object] = {}

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        captured["cmd"] = cmd
        cwd = Path(str(kwargs["cwd"]))
        captured["has_go_mod"] = (cwd / "go.mod").is_file()
        captured["has_go_sum"] = (cwd / "go.sum").is_file()
        captured["env"] = kwargs["env"]
        return SimpleNamespace(returncode=0, stdout=go_stream, stderr="")

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/go" if name == "go" else None)
    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setenv("SBOMFORGE_AI_API_KEY", "should-be-stripped")

    extra, issues, duration_ms = run_deep_resolution(tmp_path, timeout_sec=15)
    assert issues == []
    assert duration_ms >= 0.0
    assert captured["cmd"] == ["/usr/bin/go", "list", "-mod=readonly", "-m", "-json", "all"]
    assert captured["has_go_mod"] is True
    assert captured["has_go_sum"] is True
    assert "SBOMFORGE_AI_API_KEY" not in (captured["env"] or {})  # type: ignore[operator]

    by_name = {c.name: c for c in extra}
    assert set(by_name.keys()) == {"direct", "indirect"}
    assert by_name["direct"].is_direct is True
    assert by_name["direct"].namespace == "example.com"
    assert by_name["direct"].purl == "pkg:golang/example.com/direct@v1.2.3"
    assert by_name["direct"].evidence[0].method == "deep_resolver"
    assert by_name["indirect"].is_direct is False
    assert by_name["indirect"].namespace == "github.com/org"


def test_deep_resolution_go_failure_timeout_and_missing_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
    (tmp_path / "pom.xml").write_text("<project/>", encoding="utf-8")

    # 1. go binary missing + mvn missing
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    extra, issues, _ = run_deep_resolution(tmp_path)
    assert extra == []
    reasons = " | ".join(i.reason for i in issues)
    assert "`go` binary is unavailable" in reasons
    assert "`mvn` is not installed" in reasons

    # 2. go returns non-zero
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/go" if name == "go" else None)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_kw: SimpleNamespace(returncode=1, stdout="", stderr="module lookup disabled"),
    )
    extra, issues, _ = run_deep_resolution(tmp_path)
    assert extra == []
    assert any("go list failed" in i.reason and "module lookup disabled" in i.reason for i in issues)

    # 3. go times out
    def raise_timeout(*_a: object, **_kw: object) -> None:
        raise subprocess.TimeoutExpired(cmd=["go"], timeout=5)

    monkeypatch.setattr(subprocess, "run", raise_timeout)
    extra, issues, _ = run_deep_resolution(tmp_path, timeout_sec=5)
    assert extra == []
    assert any("timed out after 5s" in i.reason for i in issues)


# ---------------------------------------------------------------------------
# vuln/osv.py: strict private isolation, severity score fallback, errors, cache
# ---------------------------------------------------------------------------


def test_osv_private_namespace_and_ineligible_components_never_sent(tmp_path: Path) -> None:
    requests_seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests_seen.append(request)
        raise AssertionError(f"Unexpected outbound request: {request.url}")

    comps = [
        Component(
            key="pypi:acme-secret@1.0.0",
            name="acme-secret",
            version="1.0.0",
            ecosystem="pypi",
            purl="pkg:pypi/acme-secret@1.0.0",
            origin=Origin.FIRST_PARTY,
        ),
        Component(
            key="npm:unversioned",
            name="unversioned",
            version=None,
            ecosystem="npm",
            purl="pkg:npm/unversioned",
            origin=Origin.THIRD_PARTY,
        ),
        Component(
            key="pypi:bad-purl@1.0.0",
            name="bad-purl",
            version="1.0.0",
            ecosystem="pypi",
            purl="not-a-purl",
            origin=Origin.THIRD_PARTY,
        ),
        Component(
            key="docker:alpine@3.19",
            name="alpine",
            version="3.19",
            ecosystem="docker",
            purl="pkg:docker/alpine@3.19",
            origin=Origin.THIRD_PARTY,
        ),
        Component(
            key="unmanaged:pypi:pyyaml",
            name="pyyaml",
            version=None,
            ecosystem="pypi",
            purl="pkg:pypi/pyyaml",
            origin=Origin.UNMANAGED,
        ),
    ]
    scan = _make_scan(comps)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        summary, _ = check_vulnerabilities_osv(scan, http_client=client)

    assert requests_seen == []
    assert summary.skipped_first_party == 1
    assert summary.skipped_no_purl == 4
    assert all(st == VulnStatus.NOT_CHECKED for st in summary.component_status.values())


def test_osv_severity_score_bands_fixed_versions_and_advisory_fallback() -> None:
    scores = {
        "crit": ("V-CRIT", 9.8, Severity.CRITICAL, "https://advisory.example/crit"),
        "high": ("V-HIGH", 7.5, Severity.HIGH, "https://web.example/high"),
        "med": ("V-MED", 5.0, Severity.MEDIUM, "https://osv.dev/vulnerability/V-MED"),
        "low": ("V-LOW", 2.1, Severity.LOW, "https://osv.dev/vulnerability/V-LOW"),
        "zero": ("V-ZERO", 0.0, Severity.UNKNOWN, "https://osv.dev/vulnerability/V-ZERO"),
    }
    comps = [
        Component(
            key=f"pypi:{name}@1.0.0",
            name=name,
            version="1.0.0",
            ecosystem="pypi",
            purl=f"pkg:pypi/{name}@1.0.0",
            origin=Origin.THIRD_PARTY,
        )
        for name in scores
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/querybatch":
            body = json.loads(request.content.decode("utf-8"))
            results = []
            for q in body["queries"]:
                pkg_name = q["package"]["purl"].split("/")[-1].split("@")[0]
                vid = scores[pkg_name][0]
                results.append({"vulns": [{"id": vid, "modified": "2026-02-01T00:00:00Z"}]})
            return httpx.Response(200, json={"results": results})
        vid = request.url.path.rsplit("/", 1)[-1]
        for _name, (svid, sc, _exp_sev, exp_url) in scores.items():
            if svid == vid:
                refs = []
                if vid == "V-CRIT":
                    refs = [{"type": "ADVISORY", "url": exp_url}]
                elif vid == "V-HIGH":
                    refs = [{"type": "WEB", "url": exp_url}]
                return httpx.Response(
                    200,
                    json={
                        "id": vid,
                        "severity": ["skip-non-dict", {"type": "CVSS_V3", "score": sc}],
                        "affected": [
                            "skip-non-dict",
                            {
                                "ranges": [
                                    "skip-non-dict",
                                    {"events": [{"fixed": "2.0.0"}, {"fixed": "2.0.0"}, {"fixed": "2.1.0"}]},
                                ]
                            },
                        ],
                        "references": refs,
                    },
                )
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        summary, _ = check_vulnerabilities_osv(_make_scan(comps), http_client=client)

    by_id = {f.id: f for f in summary.findings}
    for _name, (vid, sc, exp_sev, exp_url) in scores.items():
        finding = by_id[vid]
        assert finding.severity == exp_sev
        assert finding.cvss_score == sc
        assert finding.fixed_versions == ["2.0.0", "2.1.0"]
        assert finding.advisory_url == exp_url


def test_osv_handles_batch_error_mismatch_detail_error_and_stale_cache(tmp_path: Path) -> None:
    c1 = Component(
        key="pypi:alpha@1.0.0",
        name="alpha",
        version="1.0.0",
        ecosystem="pypi",
        purl="pkg:pypi/alpha@1.0.0",
    )
    c2 = Component(
        key="pypi:beta@1.0.0",
        name="beta",
        version="1.0.0",
        ecosystem="pypi",
        purl="pkg:pypi/beta@1.0.0",
    )
    scan = _make_scan([c1, c2])

    # 1. Batch HTTP 500
    with httpx.Client(transport=httpx.MockTransport(lambda _r: httpx.Response(500))) as client:
        s_err, _ = check_vulnerabilities_osv(scan, http_client=client)
    assert any("OSV batch query failed" in e for e in s_err.lookup_errors)
    assert s_err.component_status[c1.key] == VulnStatus.NOT_CHECKED
    assert s_err.component_status[c2.key] == VulnStatus.NOT_CHECKED

    # 2. Batch length mismatch
    with httpx.Client(
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"results": [{}]}))
    ) as client:
        s_mis, _ = check_vulnerabilities_osv(scan, http_client=client)
    assert any("length mismatch" in e for e in s_mis.lookup_errors)
    assert s_mis.component_status[c1.key] == VulnStatus.NOT_CHECKED

    # 3. Detail HTTP 500 fallback + vuln cache modified invalidation
    storage = _sqlite_storage(tmp_path / "osv.db")
    try:
        storage.put_osv_cache(
            "vuln:GHSA-mod-1",
            {"id": "GHSA-mod-1", "summary": "old summary"},
            modified="2025-01-01T00:00:00Z",
        )
        detail_fetches: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v1/querybatch":
                return httpx.Response(
                    200,
                    json={
                        "results": [
                            {"vulns": [{"id": "GHSA-mod-1", "modified": "2026-01-01T00:00:00Z"}]},
                            {"vulns": [{"id": "GHSA-fail-1", "modified": "2026-01-01T00:00:00Z"}]},
                        ]
                    },
                )
            detail_fetches.append(request.url.path)
            if request.url.path.endswith("GHSA-mod-1"):
                return httpx.Response(
                    200,
                    json={"id": "GHSA-mod-1", "summary": "updated summary", "modified": "2026-01-01T00:00:00Z"},
                )
            return httpx.Response(503)

        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            s_ok, _ = check_vulnerabilities_osv(scan, storage=storage, http_client=client)

        assert "/v1/vulns/GHSA-mod-1" in detail_fetches
        assert any("OSV detail fetch failed for GHSA-fail-1" in e for e in s_ok.lookup_errors)
        by_id = {f.id: f for f in s_ok.findings}
        assert by_id["GHSA-mod-1"].summary == "updated summary"
        assert by_id["GHSA-fail-1"].component_name == "beta"

        # 4. Cached purl hit with missing vuln detail row falls back gracefully in offline mode
        storage.put_osv_cache(
            "purl:pkg:pypi/gamma@1.0.0",
            {"vulns": [{"id": "GHSA-missing-detail", "modified": "2026-01-01T00:00:00Z"}]},
        )
        c3 = Component(
            key="pypi:gamma@1.0.0",
            name="gamma",
            version="1.0.0",
            ecosystem="pypi",
            purl="pkg:pypi/gamma@1.0.0",
        )
        s_off, _ = check_vulnerabilities_osv(_make_scan([c3]), storage=storage, offline=True)
        assert s_off.component_status[c3.key] == VulnStatus.VULNERABLE
        assert s_off.findings[0].id == "GHSA-missing-detail"
    finally:
        storage.close()


def test_osv_owns_and_closes_default_client(monkeypatch: pytest.MonkeyPatch) -> None:
    closed = {"value": False}

    class FakeClient:
        def __init__(self, timeout: float = 30.0) -> None:
            self.timeout = timeout

        def post(self, _url: str, json: dict) -> httpx.Response:
            return httpx.Response(
                200,
                json={"results": [{} for _ in json["queries"]]},
                request=httpx.Request("POST", _url),
            )

        def close(self) -> None:
            closed["value"] = True

    monkeypatch.setattr("sbomforge_core.vuln.osv.httpx.Client", FakeClient)
    comp = Component(
        key="pypi:requests@2.32.3",
        name="requests",
        version="2.32.3",
        ecosystem="pypi",
        purl="pkg:pypi/requests@2.32.3",
    )
    summary, _ = check_vulnerabilities_osv(_make_scan([comp]))
    assert closed["value"] is True
    assert summary.component_status[comp.key] == VulnStatus.NO_KNOWN_VULNERABILITIES


# ---------------------------------------------------------------------------
# vuln/kev_epss.py: cache, offline, no-CVE short-circuit, errors, owned client
# ---------------------------------------------------------------------------


def _sample_finding(fid: str, aliases: list[str] | None = None) -> VulnerabilityFinding:
    return VulnerabilityFinding(
        id=fid,
        aliases=aliases or [],
        component_key="pypi:demo@1.0.0",
        component_name="demo",
        component_version="1.0.0",
        component_purl="pkg:pypi/demo@1.0.0",
        severity=Severity.HIGH,
    )


def test_kev_epss_no_cves_and_offline_cache(tmp_path: Path) -> None:
    non_cve = VulnerabilitySummary(findings=[_sample_finding("GHSA-aaaa-bbbb-cccc")])
    assert enrich_kev_epss(non_cve, offline=True) == {"cves_seen": 0, "kev_hits": 0, "epss_hits": 0}

    storage = _sqlite_storage(tmp_path / "kev.db")
    try:
        # Offline with empty cache leaves KEV/EPSS unset
        summary_empty = VulnerabilitySummary(findings=[_sample_finding("CVE-2024-11111")])
        res_empty = enrich_kev_epss(summary_empty, storage=storage, offline=True)
        assert res_empty == {"cves_seen": 1, "kev_hits": 0, "epss_hits": 0}
        assert summary_empty.findings[0].in_kev is False

        # Populate KEV cache -> offline hit populates in_kev without network
        storage.put_osv_cache("feed:cisa_kev", {"cves": {"CVE-2024-11111": "2024-06-01"}})
        summary_cached = VulnerabilitySummary(
            findings=[_sample_finding("GHSA-1111-2222-3333", aliases=["cve-2024-11111"])]
        )
        res_cached = enrich_kev_epss(summary_cached, storage=storage, offline=True)
        assert res_cached == {"cves_seen": 1, "kev_hits": 1, "epss_hits": 0}
        assert summary_cached.findings[0].in_kev is True
        assert summary_cached.findings[0].kev_date_added == "2024-06-01"
    finally:
        storage.close()


def test_kev_epss_network_fetch_error_resilience_and_owned_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    storage = _sqlite_storage(tmp_path / "kev_net.db")
    try:
        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url) == CISA_KEV_URL:
                return httpx.Response(
                    200,
                    json={"vulnerabilities": [{"cveID": "CVE-2025-22222", "dateAdded": "2025-03-10"}]},
                )
            if str(request.url).startswith(FIRST_EPSS_URL):
                return httpx.Response(
                    200,
                    json={
                        "data": [
                            "not-a-dict",
                            {"cve": "CVE-1999-99999", "epss": "0.1", "percentile": "0.2"},
                            {"cve": "CVE-2025-22222", "epss": "0.87654", "percentile": "0.99123"},
                        ]
                    },
                )
            return httpx.Response(404)

        summary = VulnerabilitySummary(findings=[_sample_finding("CVE-2025-22222")])
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            res = enrich_kev_epss(summary, storage=storage, http_client=client)
        assert res == {"cves_seen": 1, "kev_hits": 1, "epss_hits": 1}
        assert summary.findings[0].in_kev is True
        assert summary.findings[0].epss_score == 0.8765
        assert summary.findings[0].epss_percentile == 0.9912

        # Both upstream feeds failing must not crash
        summary_err = VulnerabilitySummary(findings=[_sample_finding("CVE-2025-33333")])
        with httpx.Client(transport=httpx.MockTransport(lambda _r: httpx.Response(503))) as client:
            res_err = enrich_kev_epss(summary_err, http_client=client)
        assert res_err == {"cves_seen": 1, "kev_hits": 0, "epss_hits": 0}
        assert summary_err.findings[0].in_kev is False
        assert summary_err.findings[0].epss_score is None
    finally:
        storage.close()

    # Default owned client path (mocked, closed cleanly)
    closed = {"value": False}

    class FakeClient:
        def __init__(self, timeout: float = 10.0) -> None:
            self.timeout = timeout

        def get(self, url: str, params: dict | None = None) -> httpx.Response:
            req = httpx.Request("GET", url, params=params)
            if url == CISA_KEV_URL:
                return httpx.Response(200, json={"vulnerabilities": []}, request=req)
            return httpx.Response(200, json={"data": []}, request=req)

        def close(self) -> None:
            closed["value"] = True

    monkeypatch.setattr("sbomforge_core.vuln.kev_epss.httpx.Client", FakeClient)
    summary_own = VulnerabilitySummary(findings=[_sample_finding("CVE-2025-44444")])
    enrich_kev_epss(summary_own)
    assert closed["value"] is True


# ---------------------------------------------------------------------------
# policy.py: invalid SPDX expression, NOASSERTION skip, severity threshold
# ---------------------------------------------------------------------------


def test_policy_handles_invalid_expression_noassertion_and_severity_threshold() -> None:
    comps = [
        Component(
            key="pypi:weird@1.0.0",
            name="weird",
            version="1.0.0",
            ecosystem="pypi",
            licenses=["NOASSERTION", " ", "MIT AND (broken"],
        ),
        Component(
            key="pypi:internal@1.0.0",
            name="internal",
            version="1.0.0",
            ecosystem="pypi",
            origin=Origin.FIRST_PARTY,
            licenses=["GPL-3.0-only"],
        ),
    ]
    findings = [
        VulnerabilityFinding(
            id="GHSA-high-1",
            component_key="pypi:weird@1.0.0",
            component_name="weird",
            component_version="1.0.0",
            severity=Severity.HIGH,
        ),
        VulnerabilityFinding(
            id="GHSA-low-1",
            component_key="pypi:weird@1.0.0",
            component_name="weird",
            component_version="1.0.0",
            severity=Severity.LOW,
        ),
    ]
    scan = _make_scan(comps, findings)
    pol = evaluate_policy(
        scan,
        PolicyConfig(license_allow=["MIT"], license_deny=["GPL-3.0-only"], fail_on_severity=Severity.LOW),
        fail_on_override=Severity.HIGH,
    )
    assert pol.passed is False
    assert pol.fail_on_severity == Severity.HIGH
    # First-party GPL-3.0-only ignored; invalid expr falls back to raw string and fails allow-list
    assert len(pol.license_violations) == 1
    assert pol.license_violations[0].component_name == "weird"
    assert pol.license_violations[0].rule == "license_allow"
    # Only HIGH finding meets fail_on_override=HIGH
    assert [v.detail.split()[0] for v in pol.severity_violations] == ["GHSA-high-1"]


# ---------------------------------------------------------------------------
# emit/sign.py: Ed25519 round-trip + reject non-Ed25519 / wrong alg / wrong key
# ---------------------------------------------------------------------------


def test_ed25519_sign_verify_round_trip_and_negative_cases(tmp_path: Path) -> None:
    priv_a = tmp_path / "a_priv.pem"
    pub_a = tmp_path / "a_pub.pem"
    priv_b = tmp_path / "b_priv.pem"
    pub_b = tmp_path / "b_pub.pem"
    generate_ed25519_keypair(priv_a, pub_a)
    generate_ed25519_keypair(priv_b, pub_b)

    payload = b'{"bomFormat":"CycloneDX","specVersion":"1.7"}'
    env_json = sign_sbom_bytes(payload, priv_a, artifact_name="demo.cdx.json")
    assert verify_sbom_bytes(payload, env_json, pub_a) is True
    assert verify_sbom_bytes(payload + b"!", env_json, pub_a) is False

    # Same sha256, different Ed25519 public key -> InvalidSignature -> False
    assert verify_sbom_bytes(payload, env_json, pub_b) is False

    # Wrong algorithm rejected
    bad_alg = json.loads(env_json)
    bad_alg["algorithm"] = "rsa-pss"
    assert verify_sbom_bytes(payload, json.dumps(bad_alg), pub_a) is False

    # Forged signature with valid sha256 -> InvalidSignature -> False
    forged = json.loads(env_json)
    forged["signature_b64"] = base64.b64encode(b"\x00" * 64).decode("ascii")
    forged["sha256"] = hashlib.sha256(payload).hexdigest()
    assert verify_sbom_bytes(payload, json.dumps(forged), pub_a) is False

    # Non-Ed25519 private/public keys rejected
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_priv_path = tmp_path / "rsa_priv.pem"
    rsa_pub_path = tmp_path / "rsa_pub.pem"
    rsa_priv_path.write_bytes(
        rsa_priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    rsa_pub_path.write_bytes(
        rsa_priv.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    with pytest.raises(ValueError, match="Ed25519"):
        sign_sbom_bytes(payload, rsa_priv_path)
    assert verify_sbom_bytes(payload, env_json, rsa_pub_path) is False


# ---------------------------------------------------------------------------
# validate.py: invalid JSON/XML/SPDX and format auto-detection
# ---------------------------------------------------------------------------


def test_validate_formats_and_error_paths(tmp_path: Path) -> None:
    assert validate_cyclonedx_json("{not-json").valid is False
    assert validate_cyclonedx_json('{"bomFormat":"CycloneDX","specVersion":"9.9"}').valid is False
    assert validate_cyclonedx_xml("<bom/>", spec_version="9.9").valid is False

    bad_xml = '<bom xmlns="http://cyclonedx.org/schema/bom/1.7"><bad/></bom>'
    rep_xml = validate_cyclonedx_xml(bad_xml, spec_version="1.7")
    assert rep_xml.valid is False
    assert rep_xml.errors

    assert validate_spdx("not valid spdx", suffix=".spdx").valid is False

    # Invalid SPDX JSON missing required fields triggers validation messages
    bad_spdx_json = json.dumps({"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT"})
    assert validate_spdx(bad_spdx_json, suffix=".spdx.json").valid is False

    # Auto-detection across XML, invalid JSON, unknown JSON, tag-value, unknown extension
    xml_path = tmp_path / "ok.cdx.xml"
    scan = scan_project(UV_FIXTURE)
    xml_path.write_text(emit_cyclonedx(scan, output_format="xml", spec_version="1.6"), encoding="utf-8")
    xml_rep = validate_sbom_file(xml_path)
    assert xml_rep.valid is True
    assert xml_rep.format == "cyclonedx-xml"
    assert xml_rep.spec_version == "1.6"

    tv_path = tmp_path / "ok.spdx"
    tv_path.write_text(emit_spdx(scan, output_format="tag-value"), encoding="utf-8")
    tv_rep = validate_sbom_file(tv_path)
    assert tv_rep.valid is True
    assert tv_rep.format == "spdx-tagvalue"

    bad_json_file = tmp_path / "bad.json"
    bad_json_file.write_text("{oops", encoding="utf-8")
    assert validate_sbom_file(bad_json_file).format == "unknown-json"

    unknown_json = tmp_path / "unknown.json"
    unknown_json.write_text('{"hello":"world"}', encoding="utf-8")
    assert validate_sbom_file(unknown_json).valid is False

    unknown_txt = tmp_path / "notes.txt"
    unknown_txt.write_text("plain text", encoding="utf-8")
    assert validate_sbom_file(unknown_txt).format == "unknown"


# ---------------------------------------------------------------------------
# inhouse/first_party.py: multi-ecosystem sub-packages + git provenance
# ---------------------------------------------------------------------------


def test_first_party_modules_multi_language_and_git_props(tmp_path: Path) -> None:
    web = tmp_path / "apps" / "web"
    web.mkdir(parents=True)
    web_pkg = web / "package.json"
    web_pkg.write_text('{"name":"@acme/web","version":"2.0.0"}', encoding="utf-8")

    svc_go = tmp_path / "services" / "gateway"
    svc_go.mkdir(parents=True)
    go_mod = svc_go / "go.mod"
    go_mod.write_text("module github.com/acme/gateway\n\ngo 1.22\n", encoding="utf-8")

    crate = tmp_path / "libs" / "crypto-rs"
    crate.mkdir(parents=True)
    cargo = crate / "Cargo.toml"
    cargo.write_text('[package]\nname = "acme-crypto"\nversion = "0.5.0"\n', encoding="utf-8")

    # Invalid JSON fallback uses directory name
    broken = tmp_path / "modules" / "broken-ui"
    broken.mkdir(parents=True)
    broken_pkg = broken / "package.json"
    broken_pkg.write_text("{not-json", encoding="utf-8")

    # Deep (>4 parts) and unhinted nested paths are ignored
    too_deep = tmp_path / "a" / "b" / "c" / "d" / "pyproject.toml"
    too_deep.parent.mkdir(parents=True)
    too_deep.write_text('[project]\nname = "ignored"\n', encoding="utf-8")

    unhinted = tmp_path / "misc" / "sub" / "pyproject.toml"
    unhinted.parent.mkdir(parents=True)
    unhinted.write_text('[project]\nname = "ignored-sub"\n', encoding="utf-8")

    # Duplicate manifest in same directory only emits one module
    dup_cargo = web / "Cargo.toml"
    dup_cargo.write_text('[package]\nname = "dup"\n', encoding="utf-8")

    git = GitInfo(commit="a" * 40, branch="main", remote_url="https://github.com/acme/monorepo.git")
    files = [web_pkg, dup_cargo, go_mod, cargo, broken_pkg, too_deep, unhinted]
    found = detect_first_party_modules(tmp_path, files, SbomForgeConfig(supplier="Acme"), git)
    by_name = {c.name: c for c in found}

    assert set(by_name.keys()) == {"@acme/web", "github.com/acme/gateway", "acme-crypto", "broken-ui"}
    assert by_name["@acme/web"].ecosystem == "npm"
    assert by_name["@acme/web"].version == "2.0.0"
    assert by_name["@acme/web"].properties["git_commit"] == "a" * 40
    assert by_name["@acme/web"].properties["git_branch"] == "main"
    assert by_name["@acme/web"].properties["git_remote"] == "https://github.com/acme/monorepo.git"
    assert by_name["github.com/acme/gateway"].ecosystem == "golang"
    assert by_name["github.com/acme/gateway"].version == "a" * 12
    assert by_name["acme-crypto"].ecosystem == "cargo"
    assert all(c.origin == Origin.FIRST_PARTY for c in found)


# ---------------------------------------------------------------------------
# CLI exit codes (0, 2, 3, 4, 5) + separate VDR/VEX + signing envelope
# ---------------------------------------------------------------------------


def test_cli_exit_codes_vex_and_sign_envelope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = CliRunner()

    # Exit 2: invalid --spec-version and missing --sign-key
    assert runner.invoke(app, ["scan", str(UV_FIXTURE), "--spec-version", "1.5"]).exit_code == EXIT_USAGE
    assert (
        runner.invoke(app, ["scan", str(UV_FIXTURE), "--sign-key", str(tmp_path / "missing.pem")]).exit_code
        == EXIT_USAGE
    )
    assert runner.invoke(app, ["validate", str(tmp_path / "missing.cdx.json")]).exit_code == EXIT_USAGE

    # Exit 3: validation failure on corrupt SBOM
    bad_cdx = tmp_path / "bad.cdx.json"
    bad_cdx.write_text('{"bomFormat":"CycloneDX","specVersion":"1.7","extra":1}', encoding="utf-8")
    assert runner.invoke(app, ["validate", str(bad_cdx)]).exit_code == EXIT_VALIDATION_FAILED

    # Exit 0 + separate CycloneDX 1.6 XML VEX + Ed25519 .sig.json envelope
    priv = tmp_path / "ed_priv.pem"
    pub = tmp_path / "ed_pub.pem"
    generate_ed25519_keypair(priv, pub)
    out_xml = tmp_path / "sbom.cdx.xml"
    vex_xml = tmp_path / "sbom.vex.xml"
    res_ok = runner.invoke(
        app,
        [
            "scan",
            str(UV_FIXTURE),
            "--spec-version",
            "1.6",
            "--xml",
            "--output",
            str(out_xml),
            "--vex-output",
            str(vex_xml),
            "--sign-key",
            str(priv),
        ],
    )
    assert res_ok.exit_code == EXIT_OK, res_ok.output
    assert validate_cyclonedx_xml(out_xml.read_text(encoding="utf-8"), spec_version="1.6").valid is True
    assert validate_cyclonedx_xml(vex_xml.read_text(encoding="utf-8"), spec_version="1.6").valid is True
    sig_file = out_xml.with_suffix(out_xml.suffix + ".sig.json")
    assert sig_file.is_file()
    sig_env = json.loads(sig_file.read_text(encoding="utf-8"))
    assert sig_env["algorithm"] == "ed25519"
    assert sig_env["artifact"] == out_xml.name

    # Exit 4: --fail-on high when mocked OSV returns a HIGH finding (zero network)
    def fake_osv(scan: ScanResult, **_kwargs: object) -> tuple[VulnerabilitySummary, float]:
        target = next(c for c in scan.components if c.origin == Origin.THIRD_PARTY)
        return (
            VulnerabilitySummary(
                checked=True,
                skipped_first_party=sum(1 for c in scan.components if c.origin == Origin.FIRST_PARTY),
                component_status={target.key: VulnStatus.VULNERABLE},
                findings=[
                    VulnerabilityFinding(
                        id="GHSA-cli-high",
                        component_key=target.key,
                        component_name=target.name,
                        component_version=target.version,
                        component_purl=target.purl,
                        severity=Severity.HIGH,
                    )
                ],
            ),
            1.2,
        )

    monkeypatch.setattr("sbomforge_core.scanner.check_vulnerabilities_osv", fake_osv)
    monkeypatch.setattr(
        "sbomforge_core.scanner.enrich_kev_epss",
        lambda *_a, **_kw: {"cves_seen": 0, "kev_hits": 0, "epss_hits": 0},
    )
    out_vuln = tmp_path / "vuln.cdx.json"
    res_vuln = runner.invoke(
        app,
        [
            "scan",
            str(UV_FIXTURE),
            "--vulns",
            "--fail-on",
            "high",
            "--output",
            str(out_vuln),
        ],
    )
    assert res_vuln.exit_code == EXIT_VULN_THRESHOLD
    default_vex = out_vuln.with_suffix(out_vuln.suffix + ".vex.json")
    assert default_vex.is_file()
    assert "GHSA-cli-high" in default_vex.read_text(encoding="utf-8")

    # Exit 5: license policy violation
    lic_cfg = tmp_path / "deny.yaml"
    lic_cfg.write_text('policy:\n  license_deny: ["MIT"]\n', encoding="utf-8")
    res_lic = runner.invoke(app, ["scan", str(NPM_FIXTURE), "--config", str(lic_cfg)])
    assert res_lic.exit_code == EXIT_LICENSE_POLICY

    # Also prove VEX emission directly for CycloneDX 1.7 JSON & SPDX 2.3 JSON round-trip
    scan = scan_project(UV_FIXTURE)
    assert validate_cyclonedx_json(emit_cyclonedx_vex(scan, output_format="json", spec_version="1.7")).valid is True
    assert validate_spdx(emit_spdx(scan, output_format="json"), suffix=".spdx.json").valid is True
