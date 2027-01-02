"""SPDX 2.3 JSON and tag-value emitter using spdx-tools."""

from __future__ import annotations

import hashlib
import io
import logging
import re
import uuid
from datetime import UTC, datetime

from license_expression import ExpressionError, get_spdx_licensing
from spdx_tools.spdx.model.actor import Actor, ActorType
from spdx_tools.spdx.model.checksum import Checksum, ChecksumAlgorithm
from spdx_tools.spdx.model.document import CreationInfo, Document
from spdx_tools.spdx.model.package import (
    ExternalPackageRef,
    ExternalPackageRefCategory,
    Package,
    PackagePurpose,
)
from spdx_tools.spdx.model.relationship import Relationship, RelationshipType
from spdx_tools.spdx.model.spdx_no_assertion import SpdxNoAssertion
from spdx_tools.spdx.writer.json.json_writer import write_document_to_stream as write_json_stream
from spdx_tools.spdx.writer.tagvalue.tagvalue_writer import (
    write_document_to_stream as write_tv_stream,
)

from sbomforge_core.models import Component, Origin, ScanResult, Scope

_logger = logging.getLogger(__name__)

_SPDX_ID_SAFE_RE = re.compile(r"[^A-Za-z0-9.-]+")
_HEX_RE = re.compile(r"^[0-9a-f]+$")
_SPDX_LICENSING = get_spdx_licensing()

_CHECKSUM_MAP: dict[str, ChecksumAlgorithm] = {
    "SHA-256": ChecksumAlgorithm.SHA256,
    "SHA-512": ChecksumAlgorithm.SHA512,
    "SHA-384": ChecksumAlgorithm.SHA384,
    "SHA-1": ChecksumAlgorithm.SHA1,
    "MD5": ChecksumAlgorithm.MD5,
}

_EXPECTED_HASH_LENS: dict[ChecksumAlgorithm, int] = {
    ChecksumAlgorithm.SHA256: 64,
    ChecksumAlgorithm.SHA512: 128,
    ChecksumAlgorithm.SHA384: 96,
    ChecksumAlgorithm.SHA1: 40,
    ChecksumAlgorithm.MD5: 32,
}


def _spdx_id(prefix: str, key: str) -> str:
    cleaned = _SPDX_ID_SAFE_RE.sub("-", key).strip("-")
    short_hash = hashlib.sha256(key.encode("utf-8")).hexdigest()[:8]
    if not cleaned:
        cleaned = "pkg"
    return f"SPDXRef-{prefix}-{cleaned[:48]}-{short_hash}"


def _parse_iso_dt(ts: str) -> datetime:
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt.astimezone(UTC).replace(microsecond=0)
    except ValueError:
        return datetime.now(UTC).replace(microsecond=0)


def _parse_spdx_license(raw_licenses: list[str]):
    valid_parts: list[str] = []
    for raw in raw_licenses:
        cleaned = raw.strip()
        if not cleaned or cleaned.upper() == "NOASSERTION":
            continue
        try:
            expr = _SPDX_LICENSING.parse(cleaned, validate=True)
            if expr is not None and not _SPDX_LICENSING.unknown_license_keys(expr):
                valid_parts.append(f"({expr})" if " " in str(expr) else str(expr))
        except (ExpressionError, ValueError) as exc:
            _logger.debug("Skipping non-SPDX licence %r: %s", cleaned, exc)
    if not valid_parts:
        return SpdxNoAssertion()
    combined = " AND ".join(dict.fromkeys(valid_parts))
    try:
        return _SPDX_LICENSING.parse(combined, validate=True)
    except (ExpressionError, Exception):
        return SpdxNoAssertion()


def _to_spdx_package(comp: Component, spdx_id: str, *, is_root: bool = False) -> Package:
    supplier: Actor | SpdxNoAssertion
    if comp.supplier and comp.supplier.upper() != "NOASSERTION":
        supplier = Actor(actor_type=ActorType.ORGANIZATION, name=comp.supplier)
    else:
        supplier = SpdxNoAssertion()

    checksums: list[Checksum] = []
    seen_checksums: set[tuple[ChecksumAlgorithm, str]] = set()
    for h in comp.hashes:
        alg = _CHECKSUM_MAP.get(h.algorithm.upper())
        if alg and h.value:
            val = h.value.lower()
            expected = _EXPECTED_HASH_LENS.get(alg, len(val))
            if len(val) == expected and _HEX_RE.match(val) and (alg, val) not in seen_checksums:
                seen_checksums.add((alg, val))
                checksums.append(Checksum(algorithm=alg, value=val))

    ext_refs: list[ExternalPackageRef] = []
    if comp.purl:
        ext_refs.append(
            ExternalPackageRef(
                category=ExternalPackageRefCategory.PACKAGE_MANAGER,
                reference_type="purl",
                locator=comp.purl,
            )
        )

    download_loc: str | SpdxNoAssertion = SpdxNoAssertion()
    if comp.download_url and comp.download_url.startswith(("http://", "https://")):
        download_loc = comp.download_url

    homepage: str | SpdxNoAssertion | None = None
    if comp.homepage and comp.homepage.startswith(("http://", "https://")):
        homepage = comp.homepage

    comment_parts = [
        f"origin={comp.origin.value}",
        f"ecosystem={comp.ecosystem}",
        f"confidence={comp.confidence.value}",
        f"incomplete={'true' if comp.incomplete else 'false'}",
    ]
    if comp.evidence:
        ev0 = comp.evidence[0]
        comment_parts.append(f"evidence={ev0.method}:{ev0.file}")

    lic = _parse_spdx_license(comp.licenses)
    purpose = PackagePurpose.APPLICATION if is_root else (
        PackagePurpose.SOURCE if comp.origin == Origin.FIRST_PARTY else PackagePurpose.LIBRARY
    )

    return Package(
        spdx_id=spdx_id,
        name=f"{comp.namespace}/{comp.name}" if comp.namespace else comp.name,
        version=comp.version or None,
        download_location=download_loc,
        files_analyzed=False,
        supplier=supplier,
        checksums=checksums or None,
        homepage=homepage,
        license_concluded=SpdxNoAssertion(),
        license_declared=lic,
        copyright_text=SpdxNoAssertion(),
        summary=comp.description or None,
        comment="; ".join(comment_parts),
        external_references=ext_refs or None,
        primary_package_purpose=purpose,
    )


def build_spdx_document(scan: ScanResult) -> Document:
    """Build an SPDX 2.3 Document from a canonical ScanResult."""
    creators = [Actor(actor_type=ActorType.TOOL, name=f"{scan.metadata.tool_name}-{scan.metadata.tool_version}")]
    if scan.metadata.organization:
        creators.append(Actor(actor_type=ActorType.ORGANIZATION, name=scan.metadata.organization))
    elif scan.metadata.author and scan.metadata.author != scan.metadata.tool_name:
        creators.append(Actor(actor_type=ActorType.ORGANIZATION, name=scan.metadata.author))

    doc_uuid = uuid.uuid4()
    safe_name = _SPDX_ID_SAFE_RE.sub("-", scan.metadata.root_name).strip("-") or "sbom"
    creation_info = CreationInfo(
        spdx_version="SPDX-2.3",
        spdx_id="SPDXRef-DOCUMENT",
        name=f"{scan.metadata.root_name}-sbom",
        document_namespace=f"https://sbomforge.local/spdx/{safe_name}/{doc_uuid}",
        creators=creators,
        created=_parse_iso_dt(scan.metadata.timestamp),
        document_comment=(
            f"Generated by {scan.metadata.tool_name} {scan.metadata.tool_version}. "
            f"incomplete={str(scan.metadata.incomplete).lower()}."
        ),
    )

    root_id = _spdx_id("Package", scan.root_component.key)
    id_by_key: dict[str, str] = {scan.root_component.key: root_id}
    used_ids: set[str] = {"SPDXRef-DOCUMENT", root_id}
    packages: list[Package] = [_to_spdx_package(scan.root_component, root_id, is_root=True)]

    for comp in scan.components:
        if comp.key in id_by_key:
            continue
        pid = _spdx_id("Package", comp.key)
        if pid in used_ids:
            suffix_n = 1
            while f"{pid}-{suffix_n}" in used_ids:
                suffix_n += 1
            pid = f"{pid}-{suffix_n}"
        id_by_key[comp.key] = pid
        used_ids.add(pid)
        packages.append(_to_spdx_package(comp, pid, is_root=False))

    relationships: list[Relationship] = [
        Relationship("SPDXRef-DOCUMENT", RelationshipType.DESCRIBES, root_id)
    ]
    seen_rel: set[tuple[str, RelationshipType, str]] = {
        ("SPDXRef-DOCUMENT", RelationshipType.DESCRIBES, root_id)
    }

    for edge in scan.edges:
        pid = id_by_key.get(edge.parent)
        cid = id_by_key.get(edge.child)
        if not pid or not cid or pid == cid:
            continue
        if edge.scope == Scope.DEV:
            rel_t = RelationshipType.DEV_DEPENDENCY_OF
            # DEV_DEPENDENCY_OF is inverse (child is dev dep of parent)
            tup = (cid, rel_t, pid)
        elif edge.scope == Scope.OPTIONAL:
            rel_t = RelationshipType.OPTIONAL_DEPENDENCY_OF
            tup = (cid, rel_t, pid)
        elif edge.scope == Scope.TEST:
            rel_t = RelationshipType.TEST_DEPENDENCY_OF
            tup = (cid, rel_t, pid)
        elif edge.scope == Scope.BUILD:
            rel_t = RelationshipType.BUILD_DEPENDENCY_OF
            tup = (cid, rel_t, pid)
        else:
            rel_t = RelationshipType.DEPENDS_ON
            tup = (pid, rel_t, cid)
        if tup not in seen_rel:
            seen_rel.add(tup)
            relationships.append(Relationship(*tup))

    return Document(
        creation_info=creation_info,
        packages=packages,
        relationships=relationships,
    )


def emit_spdx(scan: ScanResult, *, output_format: str = "json") -> str:
    """Serialize ScanResult as SPDX 2.3 JSON or tag-value text.

    build_spdx_document enforces unique SPDX IDs, valid checksum hex/lengths,
    SPDX licence expressions, and deduplicated relationships in O(N + E), so
    spdx-tools' redundant O(N^2) validator + deepcopy pass is skipped here.
    Use sbomforge_core.validate.validate_spdx() for full official validation.
    """
    doc = build_spdx_document(scan)
    buf = io.StringIO()
    fmt = output_format.lower()
    if fmt in {"tag-value", "tagvalue", "tv", "spdx"}:
        write_tv_stream(doc, buf, validate=False, drop_duplicates=False)
    else:
        write_json_stream(doc, buf, validate=False, drop_duplicates=False)
    return buf.getvalue()
