"""Unit tests for Python ecosystem parsers."""

from pathlib import Path

from sbomforge_core.models import Confidence, Origin, Scope
from sbomforge_core.scanner import scan_project

FIXTURES = Path(__file__).parent / "fixtures" / "python"


def test_uv_lock_precedence_graph_and_first_party() -> None:
    scan = scan_project(FIXTURES / "uv_project")
    by_name = {c.name: c for c in scan.components}

    assert scan.metadata.incomplete is False
    assert scan.metadata.root_name == "demo-py-app"
    assert scan.metadata.organization == "Acme Internal"
    assert "pypi" in scan.metadata.ecosystems_detected
    assert "uv.lock" in scan.metadata.lockfiles_used
    assert scan.metadata.manifests_only == []

    # httpx has lockfile pin + hashes + manifest enrichment
    httpx = by_name["httpx"]
    assert httpx.version == "0.28.1"
    assert httpx.purl == "pkg:pypi/httpx@0.28.1"
    assert httpx.is_direct is True
    assert httpx.scope == Scope.RUNTIME
    assert httpx.confidence == Confidence.HIGH
    assert any(h.algorithm == "SHA-256" for h in httpx.hashes)
    assert {e.method for e in httpx.evidence} == {"lockfile", "manifest"}

    # transitive dependency
    certifi = by_name["certifi"]
    assert certifi.is_direct is False
    assert certifi.scope == Scope.RUNTIME

    # dev dependency
    pytest_comp = by_name["pytest"]
    assert pytest_comp.scope == Scope.DEV
    assert pytest_comp.is_direct is True

    # internal package flagged first-party via namespace and private registry
    internal = by_name["internal-auth"]
    assert internal.origin == Origin.FIRST_PARTY
    assert internal.is_first_party is True
    assert internal.supplier == "Acme Internal"

    # Graph edges include httpx -> certifi and httpx -> idna
    edge_pairs = {(e.parent, e.child) for e in scan.edges}
    assert (httpx.key, certifi.key) in edge_pairs
    assert (httpx.key, by_name["idna"].key) in edge_pairs


def test_requirements_manifest_only_flagged_incomplete() -> None:
    scan = scan_project(FIXTURES / "manifest_only")
    by_name = {c.name: c for c in scan.components}

    assert scan.metadata.incomplete is True
    assert "requirements.txt" in scan.metadata.manifests_only
    assert "flask" in by_name
    assert by_name["flask"].version == "2.3.2"
    assert any(h.algorithm == "SHA-256" for h in by_name["flask"].hashes)
    assert "click" in by_name  # included via -r requirements-base.txt
    assert by_name["requests"].version is None
    assert by_name["requests"].incomplete is True
    assert by_name["requests"].confidence == Confidence.LOW
    assert by_name["pyyaml"].version is None


def test_poetry_lock_parser() -> None:
    scan = scan_project(FIXTURES / "poetry_project")
    by_name = {c.name: c for c in scan.components}

    assert scan.metadata.incomplete is False
    assert by_name["urllib3"].version == "2.2.3"
    assert by_name["urllib3"].scope == Scope.RUNTIME
    assert by_name["ruff"].scope == Scope.DEV
    assert any(h.algorithm == "SHA-256" for h in by_name["urllib3"].hashes)


def test_pipfile_lock_parser_and_private_index() -> None:
    scan = scan_project(FIXTURES / "pipenv_project")
    by_name = {c.name: c for c in scan.components}

    assert scan.metadata.incomplete is False
    assert by_name["itsdangerous"].version == "2.2.0"
    assert by_name["itsdangerous"].scope == Scope.RUNTIME
    assert by_name["coverage"].scope == Scope.DEV
    assert by_name["acme-core"].registry_url == "https://pypi.acme.internal/simple"
