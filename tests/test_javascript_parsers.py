"""Unit tests for JavaScript/TypeScript ecosystem parsers."""

from pathlib import Path

from sbomforge_core.config import SbomForgeConfig
from sbomforge_core.models import Confidence, Origin, Scope
from sbomforge_core.scanner import scan_project

FIXTURES = Path(__file__).parent / "fixtures" / "javascript"


def test_package_lock_v3_with_internal_registry() -> None:
    cfg = SbomForgeConfig(
        supplier="Acme Corp",
        internal_namespaces=["@acme/"],
        internal_registries=["npm.acme.internal"],
    )
    scan = scan_project(FIXTURES / "npm_v3", config_override=cfg)
    by_name = {f"{c.namespace}/{c.name}" if c.namespace else c.name: c for c in scan.components}

    assert scan.metadata.incomplete is False
    assert "package-lock.json" in scan.metadata.lockfiles_used
    assert scan.metadata.manifests_only == []

    express = by_name["express"]
    assert express.version == "4.21.2"
    assert express.is_direct is True
    assert express.scope == Scope.RUNTIME
    assert express.licenses == ["MIT"]
    assert any(h.algorithm == "SHA-512" for h in express.hashes)

    accepts = by_name["accepts"]
    assert accepts.is_direct is False
    edge_pairs = {(e.parent, e.child) for e in scan.edges}
    assert (express.key, accepts.key) in edge_pairs

    ui_kit = by_name["@acme/ui-kit"]
    assert ui_kit.origin == Origin.FIRST_PARTY
    assert ui_kit.purl == "pkg:npm/%40acme/ui-kit@1.0.3"
    assert by_name["vitest"].scope == Scope.DEV


def test_package_json_manifest_only_incomplete() -> None:
    scan = scan_project(FIXTURES / "manifest_only")
    by_name = {c.name: c for c in scan.components}

    assert scan.metadata.incomplete is True
    assert by_name["zod"].version == "3.23.8"
    assert by_name["zod"].confidence == Confidence.MEDIUM
    assert by_name["lodash"].version is None
    assert by_name["lodash"].incomplete is True
    assert by_name["typescript"].scope == Scope.DEV


def test_yarn_v1_and_berry_parsers() -> None:
    v1 = scan_project(FIXTURES / "yarn_v1")
    v1_names = {c.name: c for c in v1.components}
    assert v1_names["debug"].version == "4.3.7"
    assert v1_names["ms"].version == "2.1.3"
    assert (v1_names["debug"].key, v1_names["ms"].key) in {(e.parent, e.child) for e in v1.edges}

    berry = scan_project(FIXTURES / "yarn_berry")
    b_names = {c.name: c for c in berry.components}
    assert b_names["debug"].version == "4.3.7"
    assert b_names["ms"].version == "2.1.3"
    assert (b_names["debug"].key, b_names["ms"].key) in {(e.parent, e.child) for e in berry.edges}


def test_pnpm_v9_parser() -> None:
    scan = scan_project(FIXTURES / "pnpm_v9")
    by_name = {c.name: c for c in scan.components}

    assert scan.metadata.incomplete is False
    assert by_name["chalk"].version == "5.3.0"
    assert by_name["chalk"].is_direct is True
    assert by_name["chalk"].scope == Scope.RUNTIME
    assert by_name["eslint"].scope == Scope.DEV
    assert (by_name["chalk"].key, by_name["ansi-styles"].key) in {(e.parent, e.child) for e in scan.edges}
