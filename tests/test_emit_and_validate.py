"""Integration tests for CycloneDX 1.7/1.6, SPDX 2.3, validation, NTIA check, and reports."""

import json
from pathlib import Path

from sbomforge_core.emit.cyclonedx import emit_cyclonedx, emit_cyclonedx_vex
from sbomforge_core.emit.reports import emit_csv, emit_html
from sbomforge_core.emit.spdx import emit_spdx
from sbomforge_core.scanner import scan_project
from sbomforge_core.validate import (
    validate_cyclonedx_json,
    validate_cyclonedx_xml,
    validate_sbom_file,
    validate_spdx,
)

UV_FIXTURE = Path(__file__).parent / "fixtures" / "python" / "uv_project"
NPM_FIXTURE = Path(__file__).parent / "fixtures" / "javascript" / "npm_v3"


def test_cyclonedx_1_7_and_1_6_json_and_xml_validate() -> None:
    scan = scan_project(UV_FIXTURE)
    for spec in ("1.7", "1.6"):
        cdx_json = emit_cyclonedx(scan, output_format="json", spec_version=spec)
        rep_j = validate_cyclonedx_json(cdx_json, spec_version=spec)
        assert rep_j.valid, f"CycloneDX {spec} JSON errors: {rep_j.errors}"
        parsed = json.loads(cdx_json)
        assert parsed["specVersion"] == spec
        assert parsed["dependencies"]

        cdx_xml = emit_cyclonedx(scan, output_format="xml", spec_version=spec)
        rep_x = validate_cyclonedx_xml(cdx_xml, spec_version=spec)
        assert rep_x.valid, f"CycloneDX {spec} XML errors: {rep_x.errors}"

        vex_json = emit_cyclonedx_vex(scan, output_format="json", spec_version=spec)
        rep_v = validate_cyclonedx_json(vex_json, spec_version=spec)
        assert rep_v.valid, f"CycloneDX VEX {spec} errors: {rep_v.errors}"


def test_spdx_2_3_json_and_tag_value_validate(tmp_path: Path) -> None:
    scan = scan_project(NPM_FIXTURE)
    spdx_json = emit_spdx(scan, output_format="json")
    rep_j = validate_spdx(spdx_json, suffix=".spdx.json")
    assert rep_j.valid, f"SPDX JSON errors: {rep_j.errors}"
    parsed = json.loads(spdx_json)
    assert parsed["spdxVersion"] == "SPDX-2.3"
    assert len(parsed["packages"]) >= len(scan.components)

    spdx_tv = emit_spdx(scan, output_format="tag-value")
    rep_tv = validate_spdx(spdx_tv, suffix=".spdx")
    assert rep_tv.valid, f"SPDX tag-value errors: {rep_tv.errors}"

    p = tmp_path / "out.spdx.json"
    p.write_text(spdx_json, encoding="utf-8")
    assert validate_sbom_file(p).valid is True


def test_validator_rejects_corrupt_documents(tmp_path: Path) -> None:
    bad_json = '{"bomFormat": "CycloneDX", "specVersion": "1.7", "bogusField": true}'
    rep = validate_cyclonedx_json(bad_json, spec_version="1.7")
    assert rep.valid is False
    assert rep.errors

    p = tmp_path / "bad.cdx.json"
    p.write_text(bad_json, encoding="utf-8")
    assert validate_sbom_file(p).valid is False


def test_ntia_check_and_reports_have_no_fake_data() -> None:
    scan = scan_project(UV_FIXTURE)
    assert scan.ntia is not None
    elements = {e.element: e for e in scan.ntia.elements}
    assert set(elements.keys()) == {
        "Supplier Name",
        "Component Name",
        "Version of the Component",
        "Other Unique Identifiers",
        "Dependency Relationship",
        "Author of SBOM Data",
        "Timestamp",
    }
    # Third-party PyPI lockfile components have no supplier in uv.lock, so Supplier Name must NOT fake-pass
    assert elements["Supplier Name"].passed is False
    assert elements["Component Name"].passed is True
    assert elements["Version of the Component"].passed is True
    assert elements["Author of SBOM Data"].passed is True
    assert elements["Timestamp"].passed is True

    csv_out = emit_csv(scan)
    assert "internal-auth" in csv_out
    assert "NOASSERTION" in csv_out

    html_out = emit_html(scan)
    assert "SBOMForge Report" in html_out
    assert "https://" not in html_out  # strictly zero external CDN references
    assert "not checked" in html_out
