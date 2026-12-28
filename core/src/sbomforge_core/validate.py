"""Official schema validation (CycloneDX 1.7/1.6 JSON/XML, SPDX 2.3 JSON/tag-value) and NTIA minimum elements."""

from __future__ import annotations

import json
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from cyclonedx.validation.xml import XmlValidator
from spdx_tools.spdx.parser.parse_anything import parse_file as spdx_parse_file
from spdx_tools.spdx.validation.document_validator import validate_full_spdx_document

from sbomforge_core.models import NTIAElementResult, NTIAReport, ScanResult

_CDX_VERSION_MAP = {
    "1.7": SchemaVersion.V1_7,
    "1.6": SchemaVersion.V1_6,
    "1.5": SchemaVersion.V1_5,
    "1.4": SchemaVersion.V1_4,
}


@dataclass(slots=True)
class ValidationReport:
    valid: bool
    format: str
    spec_version: str
    errors: list[str] = field(default_factory=list)


_CDX_JSON_VALIDATORS: dict[SchemaVersion, JsonStrictValidator] = {}
_CDX_XML_VALIDATORS: dict[SchemaVersion, XmlValidator] = {}


def _get_cdx_json_validator(sv: SchemaVersion) -> JsonStrictValidator:
    if sv not in _CDX_JSON_VALIDATORS:
        _CDX_JSON_VALIDATORS[sv] = JsonStrictValidator(schema_version=sv)
    return _CDX_JSON_VALIDATORS[sv]


def _get_cdx_xml_validator(sv: SchemaVersion) -> XmlValidator:
    if sv not in _CDX_XML_VALIDATORS:
        _CDX_XML_VALIDATORS[sv] = XmlValidator(schema_version=sv)
    return _CDX_XML_VALIDATORS[sv]


def _format_validation_errors(err: object) -> list[str]:
    items = err if isinstance(err, (list, tuple)) else [err]
    out: list[str] = []
    for item in items:
        data = getattr(item, "data", None)
        if data is not None:
            msg = getattr(data, "message", None)
            out.append(str(msg if msg is not None else data))
        else:
            out.append(str(item))
    return out


def validate_cyclonedx_json(content: str, *, spec_version: str | None = None) -> ValidationReport:
    """Strictly validate CycloneDX JSON against the official JSON schema."""
    try:
        parsed = json.loads(content)
    except json.JSONDecodeError as exc:
        return ValidationReport(False, "cyclonedx-json", spec_version or "unknown", [f"Invalid JSON: {exc}"])
    detected = spec_version or str(parsed.get("specVersion") or "1.7")
    sv = _CDX_VERSION_MAP.get(detected)
    if sv is None:
        return ValidationReport(False, "cyclonedx-json", detected, [f"Unsupported CycloneDX specVersion: {detected}"])
    validator = _get_cdx_json_validator(sv)
    err = validator.validate_str(content, all_errors=True)
    if not err:
        return ValidationReport(True, "cyclonedx-json", detected)
    return ValidationReport(False, "cyclonedx-json", detected, _format_validation_errors(err))


def validate_cyclonedx_xml(content: str, *, spec_version: str = "1.7") -> ValidationReport:
    """Validate CycloneDX XML against the official XSD schema."""
    detected = spec_version
    for ver in ("1.7", "1.6", "1.5", "1.4"):
        if f"cyclonedx.org/schema/bom/{ver}" in content:
            detected = ver
            break
    sv = _CDX_VERSION_MAP.get(detected)
    if sv is None:
        return ValidationReport(False, "cyclonedx-xml", detected, [f"Unsupported CycloneDX XML version: {detected}"])
    validator = _get_cdx_xml_validator(sv)
    err = validator.validate_str(content, all_errors=True)
    if not err:
        return ValidationReport(True, "cyclonedx-xml", detected)
    return ValidationReport(False, "cyclonedx-xml", detected, _format_validation_errors(err))


def validate_spdx(content: str, *, suffix: str = ".spdx.json") -> ValidationReport:
    """Parse and fully validate an SPDX 2.3 JSON or tag-value document."""
    fmt_label = "spdx-json" if suffix.endswith(".json") else "spdx-tagvalue"
    with tempfile.NamedTemporaryFile(mode="w", suffix=suffix, encoding="utf-8", delete=False) as tf:
        tf.write(content)
        tmp_path = Path(tf.name)
    try:
        doc = spdx_parse_file(str(tmp_path))
        messages = validate_full_spdx_document(doc, "SPDX-2.3")
        if messages:
            return ValidationReport(
                False,
                fmt_label,
                "2.3",
                [f"{m.validation_message} ({getattr(m.context, 'spdx_id', '')})" for m in messages],
            )
        return ValidationReport(True, fmt_label, "2.3")
    except Exception as exc:
        return ValidationReport(False, fmt_label, "2.3", [str(exc)])
    finally:
        tmp_path.unlink(missing_ok=True)


def validate_sbom_file(path: Path) -> ValidationReport:
    """Auto-detect SBOM format from content/extension and validate against the official schema."""
    content = path.read_text(encoding="utf-8")
    name = path.name.lower()
    stripped = content.lstrip()
    if stripped.startswith("<"):
        return validate_cyclonedx_xml(content)
    if stripped.startswith("{"):
        try:
            obj = json.loads(content)
        except json.JSONDecodeError as exc:
            return ValidationReport(False, "unknown-json", "unknown", [f"Invalid JSON: {exc}"])
        if obj.get("bomFormat") == "CycloneDX":
            return validate_cyclonedx_json(content)
        if "spdxVersion" in obj:
            return validate_spdx(content, suffix=".spdx.json")
        return ValidationReport(False, "unknown-json", "unknown", ["Unrecognized JSON SBOM format"])
    if name.endswith((".spdx", ".tv", ".tag")) or stripped.startswith("SPDXVersion:"):
        return validate_spdx(content, suffix=".spdx")
    return ValidationReport(False, "unknown", "unknown", [f"Unrecognized SBOM format for {path.name}"])


def evaluate_ntia_minimum_elements(scan: ScanResult) -> NTIAReport:
    """Field-by-field check against the 7 NTIA SBOM Minimum Elements."""
    comps = scan.components
    total = len(comps)

    def _ratio(count: int) -> float:
        return 100.0 if total == 0 else round((count / total) * 100.0, 1)

    # 1. Supplier Name
    sup_missing = [c.name for c in comps if not c.supplier or c.supplier.upper() == "NOASSERTION"]
    sup_ok_count = total - len(sup_missing)
    sup_passed = total > 0 and len(sup_missing) == 0

    # 2. Component Name
    name_missing = [c.key for c in comps if not c.name.strip()]
    name_ok_count = total - len(name_missing)
    name_passed = total > 0 and len(name_missing) == 0

    # 3. Version of the Component
    ver_missing = [c.name for c in comps if not c.version]
    ver_ok_count = total - len(ver_missing)
    ver_passed = total > 0 and len(ver_missing) == 0

    # 4. Other Unique Identifiers (PURL or hash)
    uid_missing = [c.name for c in comps if not c.purl and not c.hashes]
    uid_ok_count = total - len(uid_missing)
    uid_passed = total > 0 and len(uid_missing) == 0

    # 5. Dependency Relationship
    edge_nodes = {e.parent for e in scan.edges} | {e.child for e in scan.edges}
    rel_missing = [c.name for c in comps if c.key not in edge_nodes]
    rel_ok_count = total - len(rel_missing)
    rel_passed = (total == 0) or (len(scan.edges) > 0 and len(rel_missing) == 0)

    # 6. Author of SBOM Data
    author_ok = bool(scan.metadata.author and scan.metadata.author.strip() and scan.metadata.author.upper() != "NOASSERTION")

    # 7. Timestamp
    ts_ok = bool(scan.metadata.timestamp and scan.metadata.timestamp.strip())

    elements = [
        NTIAElementResult(
            element="Supplier Name",
            passed=sup_passed,
            coverage_pct=_ratio(sup_ok_count),
            detail=f"{sup_ok_count}/{total} components carry a known supplier name (unknowns stay NOASSERTION).",
            missing_examples=sup_missing[:5],
        ),
        NTIAElementResult(
            element="Component Name",
            passed=name_passed,
            coverage_pct=_ratio(name_ok_count),
            detail=f"{name_ok_count}/{total} components carry a name.",
            missing_examples=name_missing[:5],
        ),
        NTIAElementResult(
            element="Version of the Component",
            passed=ver_passed,
            coverage_pct=_ratio(ver_ok_count),
            detail=f"{ver_ok_count}/{total} components carry an exact resolved version.",
            missing_examples=ver_missing[:5],
        ),
        NTIAElementResult(
            element="Other Unique Identifiers",
            passed=uid_passed,
            coverage_pct=_ratio(uid_ok_count),
            detail=f"{uid_ok_count}/{total} components carry a PURL or cryptographic hash.",
            missing_examples=uid_missing[:5],
        ),
        NTIAElementResult(
            element="Dependency Relationship",
            passed=rel_passed,
            coverage_pct=_ratio(rel_ok_count),
            detail=f"{len(scan.edges)} graph edges covering {rel_ok_count}/{total} components.",
            missing_examples=rel_missing[:5],
        ),
        NTIAElementResult(
            element="Author of SBOM Data",
            passed=author_ok,
            coverage_pct=100.0 if author_ok else 0.0,
            detail=f"Author: {scan.metadata.author or 'missing'}",
        ),
        NTIAElementResult(
            element="Timestamp",
            passed=ts_ok,
            coverage_pct=100.0 if ts_ok else 0.0,
            detail=f"Timestamp: {scan.metadata.timestamp or 'missing'}",
        ),
    ]
    return NTIAReport(passed=all(el.passed for el in elements), elements=elements)
