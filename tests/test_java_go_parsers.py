"""Unit tests for Java (Maven/Gradle) and Go parsers."""

from pathlib import Path

from sbomforge_core.config import SbomForgeConfig
from sbomforge_core.models import Confidence, Origin, Scope
from sbomforge_core.scanner import scan_project

FIXTURES = Path(__file__).parent / "fixtures"


def test_maven_pom_properties_bom_and_first_party() -> None:
    cfg = SbomForgeConfig(internal_namespaces=["com.acme"])
    scan = scan_project(FIXTURES / "java" / "maven", config_override=cfg)
    by_name = {c.name: c for c in scan.components}

    assert scan.metadata.root_name == "com.acme:acme-service"
    assert scan.metadata.root_version == "2.4.0"
    assert scan.metadata.incomplete is True  # pom.xml lists direct deps only
    assert by_name["jackson-databind"].version == "2.18.2"
    assert by_name["jackson-databind"].purl == "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.18.2"
    assert by_name["slf4j-api"].version == "2.0.16"
    assert by_name["junit-jupiter"].scope == Scope.TEST
    assert by_name["acme-common"].origin == Origin.FIRST_PARTY
    assert by_name["acme-common"].version == "2.4.0"


def test_gradle_lockfile_and_kts_manifest() -> None:
    locked = scan_project(FIXTURES / "java" / "gradle")
    l_names = {c.name: c for c in locked.components}
    assert locked.metadata.incomplete is False
    assert l_names["guava"].version == "33.3.1-jre"
    assert l_names["guava"].scope == Scope.RUNTIME
    assert l_names["guava"].confidence == Confidence.HIGH
    assert l_names["junit-jupiter"].scope == Scope.TEST

    kts = scan_project(FIXTURES / "java" / "gradle_manifest")
    k_names = {c.name: c for c in kts.components}
    assert kts.metadata.incomplete is True
    assert k_names["commons-lang3"].version == "3.17.0"
    assert k_names["mockito-core"].scope == Scope.TEST
    assert k_names["logback-classic"].version is None  # dynamic 1.5.+ flagged incomplete
    assert k_names["logback-classic"].incomplete is True


def test_go_mod_uses_sum_for_dirhash_only() -> None:
    scan = scan_project(FIXTURES / "go" / "mod_project")
    by_name = {c.name: c for c in scan.components}

    assert scan.metadata.root_name == "github.com/acme/demo-go"
    assert "unused" not in by_name  # stale go.sum line MUST NOT appear as a dependency
    gin = by_name["gin"]
    assert gin.version == "v1.10.0"
    assert gin.is_direct is True
    assert gin.properties["go_sum_dirhash"].startswith("h1:n0000")
    assert gin.hashes == []  # go.sum h1 dirhash is NOT mislabeled as archive SHA-256

    xnet = by_name["net"]
    assert xnet.is_direct is False

    internal = by_name["internal-util"]
    assert internal.origin == Origin.FIRST_PARTY


def test_go_sum_alone_emits_no_components_and_warns() -> None:
    scan = scan_project(FIXTURES / "go" / "sum_only")
    assert scan.components == []
    assert any("go.sum" in i.reason and "NOT the selected version list" in i.reason for i in scan.metadata.completeness_issues)
