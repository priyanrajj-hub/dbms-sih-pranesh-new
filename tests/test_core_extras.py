"""Additional unit tests covering git provenance, cross-format diffs, composer.json, conan v1, JAR MANIFEST.MF, and storage."""

import shutil
import subprocess
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from sbomforge_core.deep import run_deep_resolution
from sbomforge_core.detect import read_git_info
from sbomforge_core.diff import diff_sbom_contents, diff_scan_results
from sbomforge_core.emit.cyclonedx import emit_cyclonedx
from sbomforge_core.emit.spdx import emit_spdx
from sbomforge_core.inhouse.vendored import detect_vendored_libraries
from sbomforge_core.scanner import scan_project
from sbomforge_core.storage import Storage

UV_FIXTURE = Path(__file__).parent / "fixtures" / "python" / "uv_project"


def test_read_git_info_and_strips_remote_creds(tmp_path: Path) -> None:
    gd = tmp_path / ".git"
    (gd / "refs" / "heads").mkdir(parents=True)
    (gd / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    sha = "a" * 40
    (gd / "refs" / "heads" / "main").write_text(sha + "\n", encoding="utf-8")
    (gd / "config").write_text(
        '[remote "origin"]\n\turl = https://user:secret@github.com/org/repo.git\n',
        encoding="utf-8",
    )
    info = read_git_info(tmp_path)
    assert info.commit == sha
    assert info.branch == "main"
    assert info.remote_url == "https://github.com/org/repo.git"
    assert "secret" not in (info.remote_url or "")

    # packed-refs fallback
    (gd / "refs" / "heads" / "main").unlink()
    (gd / "packed-refs").write_text(f"# pack-refs\n{'b' * 40} refs/heads/main\n", encoding="utf-8")
    assert read_git_info(tmp_path).commit == "b" * 40


def test_composer_json_and_conan_v1_and_jar_manifest(tmp_path: Path) -> None:
    php_dir = tmp_path / "php_m"
    php_dir.mkdir()
    (php_dir / "composer.json").write_text(
        '{"name": "acme/site", "version": "1.0.0", "license": "MIT", "require": {"php": ">=8.2", "guzzlehttp/guzzle": "^7.9"}}',
        encoding="utf-8",
    )
    pscan = scan_project(php_dir)
    assert pscan.metadata.incomplete is True
    assert any(c.name == "guzzle" for c in pscan.components)

    conan_dir = tmp_path / "conan_v1"
    conan_dir.mkdir()
    (conan_dir / "conan.lock").write_text(
        '{"graph_lock": {"nodes": {"0": {"ref": "app/1.0"}, "1": {"ref": "boost/1.86.0@user/channel"}}}}',
        encoding="utf-8",
    )
    cscan = scan_project(conan_dir)
    assert any(c.name == "boost" and c.version == "1.86.0" for c in cscan.components)

    vdir = tmp_path / "vendor"
    vdir.mkdir()
    jar = vdir / "custom-lib.jar"
    with zipfile.ZipFile(jar, "w") as zf:
        zf.writestr(
            "META-INF/MANIFEST.MF",
            "Manifest-Version: 1.0\nImplementation-Title: CustomLib\nImplementation-Version: 2.3.4\nImplementation-Vendor: Acme\n",
        )
    vcomps = detect_vendored_libraries(tmp_path, [jar])
    assert any(c.name == "CustomLib" and c.version == "2.3.4" and c.supplier == "Acme" for c in vcomps)


def test_xml_and_tagvalue_diff_and_storage_crud(tmp_path: Path) -> None:
    scan_a = scan_project(UV_FIXTURE)
    scan_b = scan_a.model_copy(deep=True)
    for c in scan_b.components:
        if c.name == "idna":
            c.version = "3.9"  # downgraded
            c.purl = "pkg:pypi/idna@3.9"

    xml_a = emit_cyclonedx(scan_a, output_format="xml", spec_version="1.7")
    tv_b = emit_spdx(scan_b, output_format="tag-value")
    d1 = diff_sbom_contents(xml_a, tv_b, old_name="a.cdx.xml", new_name="b.spdx")
    assert any(x.name == "idna" and x.direction == "downgraded" for x in d1.downgraded)

    d2 = diff_scan_results(scan_a.model_dump(mode="json"), scan_b.model_dump(mode="json"))
    assert any(x.name == "idna" and x.direction == "downgraded" for x in d2.downgraded)

    storage = Storage(f"sqlite:///{(tmp_path / 'store.db').as_posix()}")
    try:
        storage.save_scan(
            scan_id="s1",
            root_name="demo",
            root_version="0.1.0",
            source_type="local",
            source_label="uv_project",
            duration_ms=10.5,
            component_count=len(scan_a.components),
            vuln_count=0,
            incomplete=False,
            policy_passed=True,
            result_json=scan_a.model_dump_json(),
        )
        assert storage.get_scan("s1") is not None
        assert len(storage.list_scans()) == 1
        storage.put_osv_cache("purl:pkg:pypi/foo@1.0.0", {"vulns": []}, modified="2026-01-01")
        assert storage.get_osv_cache("purl:pkg:pypi/foo@1.0.0", max_age_sec=3600) is not None
    finally:
        storage.close()


def test_deep_resolution_without_go_mod(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    (tmp_path / "Cargo.toml").write_text('[package]\nname = "x"\nversion = "0.1.0"\n', encoding="utf-8")
    extra, issues, _ms = run_deep_resolution(tmp_path, timeout_sec=10)
    assert extra == []
    assert any("cargo" in i.reason.lower() for i in issues)


def test_deep_resolution_go_malformed_json_emits_issue(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/go" if name == "go" else None)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_kw: SimpleNamespace(returncode=0, stdout='{"Path":"ok","Version":"v1.0.0"}\n{broken', stderr=""),
    )
    extra, issues, _ms = run_deep_resolution(tmp_path)
    assert len(extra) == 1
    assert extra[0].name == "ok"
    assert any("malformed JSON" in i.reason for i in issues)
