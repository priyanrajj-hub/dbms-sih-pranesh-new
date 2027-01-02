"""CycloneDX 1.7 and 1.6 (JSON and XML) and VDR/VEX emitter using cyclonedx-python-lib."""

from __future__ import annotations

import json
import logging
import uuid
from datetime import UTC, datetime
from decimal import Decimal

from cyclonedx.contrib.bom.utils import BomDependencyGraphFlatMerger, BomRefDiscriminator
from cyclonedx.contrib.license.factories import LicenseFactory
from cyclonedx.model import (
    ExternalReference,
    ExternalReferenceType,
    HashAlgorithm,
    HashType,
    Property,
    XsUri,
)
from cyclonedx.model.bom import Bom, BomMetaData
from cyclonedx.model.component import Component as CdxComponent
from cyclonedx.model.component import ComponentScope, ComponentType
from cyclonedx.model.contact import OrganizationalContact, OrganizationalEntity
from cyclonedx.model.dependency import Dependency
from cyclonedx.model.tool import ToolRepository
from cyclonedx.model.vulnerability import (
    BomTarget,
    Vulnerability,
    VulnerabilityAdvisory,
    VulnerabilityRating,
    VulnerabilitySeverity,
    VulnerabilitySource,
)
from cyclonedx.output import make_outputter
from cyclonedx.schema import OutputFormat, SchemaVersion
from cyclonedx.schema.schema import SCHEMA_VERSIONS
from packageurl import PackageURL

from sbomforge_core.models import (
    Component,
    Origin,
    ScanResult,
    Scope,
    Severity,
    VulnerabilityFinding,
)

_logger = logging.getLogger(__name__)

_HASH_ALG_MAP: dict[str, HashAlgorithm] = {
    "SHA-256": HashAlgorithm.SHA_256,
    "SHA-512": HashAlgorithm.SHA_512,
    "SHA-384": HashAlgorithm.SHA_384,
    "SHA-1": HashAlgorithm.SHA_1,
    "MD5": HashAlgorithm.MD5,
}

_SCOPE_MAP: dict[Scope, ComponentScope | None] = {
    Scope.RUNTIME: ComponentScope.REQUIRED,
    Scope.OPTIONAL: ComponentScope.OPTIONAL,
    Scope.DEV: ComponentScope.EXCLUDED,
    Scope.TEST: ComponentScope.EXCLUDED,
    Scope.BUILD: ComponentScope.OPTIONAL,
    Scope.UNKNOWN: None,
}

_SEVERITY_MAP: dict[Severity, VulnerabilitySeverity] = {
    Severity.CRITICAL: VulnerabilitySeverity.CRITICAL,
    Severity.HIGH: VulnerabilitySeverity.HIGH,
    Severity.MEDIUM: VulnerabilitySeverity.MEDIUM,
    Severity.LOW: VulnerabilitySeverity.LOW,
    Severity.UNKNOWN: VulnerabilitySeverity.UNKNOWN,
}

_SCHEMA_MAP: dict[str, SchemaVersion] = {
    "1.7": SchemaVersion.V1_7,
    "1.6": SchemaVersion.V1_6,
}


def _parse_iso_dt(ts: str) -> datetime:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return datetime.now(UTC)


def _safe_purl(raw: str | None) -> PackageURL | None:
    if not raw:
        return None
    try:
        return PackageURL.from_string(raw)
    except ValueError:
        return None


def _build_licenses(
    raw_licenses: list[str],
    factory: LicenseFactory,
    cache: dict[str, list] | None = None,
) -> list:
    out = []
    for lic in raw_licenses:
        cleaned = lic.strip()
        if not cleaned or cleaned.upper() == "NOASSERTION":
            continue
        if cache is not None and cleaned in cache:
            out.extend(cache[cleaned])
            continue
        try:
            made = [factory.make_from_string(cleaned)]
            if cache is not None:
                cache[cleaned] = made
            out.extend(made)
        except Exception as exc:
            if cache is not None:
                cache[cleaned] = []
            _logger.debug("Skipping unparseable CycloneDX licence %r: %s", cleaned, exc)
    return out


def _make_cdx_component(
    comp: Component,
    factory: LicenseFactory,
    schema_version: SchemaVersion,
    *,
    is_root: bool = False,
    license_cache: dict[str, list] | None = None,
) -> CdxComponent:
    hashes: list[HashType] = []
    for h in comp.hashes:
        alg = _HASH_ALG_MAP.get(h.algorithm.upper())
        if alg and h.value:
            try:
                hashes.append(HashType(alg=alg, content=h.value.lower()))
            except ValueError:
                continue

    props: list[Property] = [
        Property(name="sbomforge:origin", value=comp.origin.value),
        Property(name="sbomforge:ecosystem", value=comp.ecosystem),
        Property(name="sbomforge:confidence", value=comp.confidence.value),
        Property(name="sbomforge:incomplete", value="true" if comp.incomplete else "false"),
    ]
    if comp.is_direct is not None:
        props.append(Property(name="sbomforge:direct", value="true" if comp.is_direct else "false"))
    if comp.version_constraint:
        props.append(Property(name="sbomforge:version_constraint", value=comp.version_constraint))
    for i, ev in enumerate(comp.evidence[:10]):
        summary = f"{ev.method}:{ev.file}" + (f":{ev.line}" if ev.line else "")
        props.append(Property(name=f"sbomforge:evidence:{i}", value=summary))
    for k, v in comp.properties.items():
        props.append(Property(name=f"sbomforge:{k}", value=str(v)))

    ext_refs: list[ExternalReference] = []
    if comp.homepage and comp.homepage.startswith(("http://", "https://")):
        try:
            ext_refs.append(ExternalReference(url=XsUri(comp.homepage), type=ExternalReferenceType.WEBSITE))
        except Exception as exc:
            _logger.debug("Skipping invalid homepage URI %r: %s", comp.homepage, exc)
    if comp.download_url and comp.download_url.startswith(("http://", "https://")):
        try:
            ext_refs.append(ExternalReference(url=XsUri(comp.download_url), type=ExternalReferenceType.DISTRIBUTION))
        except Exception as exc:
            _logger.debug("Skipping invalid download URI %r: %s", comp.download_url, exc)
    if is_root and comp.properties.get("git_remote", "").startswith(("http://", "https://")):
        try:
            ext_refs.append(
                ExternalReference(url=XsUri(comp.properties["git_remote"]), type=ExternalReferenceType.VCS)
            )
        except Exception as exc:
            _logger.debug("Skipping invalid VCS URI %r: %s", comp.properties["git_remote"], exc)

    supplier = (
        OrganizationalEntity(name=comp.supplier)
        if comp.supplier and comp.supplier.upper() != "NOASSERTION"
        else None
    )
    licenses = _build_licenses(comp.licenses, factory, license_cache)
    is_external = None
    if schema_version == SchemaVersion.V1_7:
        is_external = comp.origin == Origin.THIRD_PARTY

    ctype = ComponentType.APPLICATION if is_root else ComponentType.LIBRARY
    if comp.origin == Origin.UNMANAGED:
        ctype = ComponentType.LIBRARY

    return CdxComponent(
        name=comp.name,
        type=ctype,
        bom_ref=comp.key,
        group=comp.namespace or None,
        version=comp.version or None,
        description=comp.description or None,
        scope=None if is_root else _SCOPE_MAP.get(comp.scope),
        is_external=is_external,
        supplier=supplier,
        hashes=hashes or None,
        licenses=licenses or None,
        purl=_safe_purl(comp.purl),
        external_references=ext_refs or None,
        properties=props,
    )


def _build_metadata(scan: ScanResult, factory: LicenseFactory, schema_version: SchemaVersion) -> BomMetaData:
    tool_comp = CdxComponent(
        name=scan.metadata.tool_name,
        version=scan.metadata.tool_version,
        type=ComponentType.APPLICATION,
    )
    authors = [OrganizationalContact(name=scan.metadata.author)] if scan.metadata.author else None
    supplier = (
        OrganizationalEntity(name=scan.metadata.supplier)
        if scan.metadata.supplier and scan.metadata.supplier.upper() != "NOASSERTION"
        else None
    )
    meta_props: list[Property] = [
        Property(name="sbomforge:incomplete", value="true" if scan.metadata.incomplete else "false"),
        Property(name="sbomforge:deep_mode", value="true" if scan.metadata.deep_mode else "false"),
    ]
    if scan.metadata.git.commit:
        meta_props.append(Property(name="sbomforge:git_commit", value=scan.metadata.git.commit))
    if scan.metadata.git.branch:
        meta_props.append(Property(name="sbomforge:git_branch", value=scan.metadata.git.branch))
    if scan.metadata.ecosystems_detected:
        meta_props.append(
            Property(name="sbomforge:ecosystems", value=",".join(scan.metadata.ecosystems_detected))
        )
    if scan.metadata.manifests_only:
        meta_props.append(
            Property(name="sbomforge:manifests_only", value=",".join(scan.metadata.manifests_only))
        )

    root_cdx = _make_cdx_component(scan.root_component, factory, schema_version, is_root=True)
    return BomMetaData(
        timestamp=_parse_iso_dt(scan.metadata.timestamp),
        tools=ToolRepository(components=[tool_comp]),
        authors=authors,
        supplier=supplier,
        component=root_cdx,
        properties=meta_props,
    )


def build_cyclonedx_bom(
    scan: ScanResult,
    *,
    spec_version: str = "1.7",
    include_vulnerabilities: bool = False,
) -> Bom:
    """Build a CycloneDX Bom model from a canonical ScanResult."""
    if spec_version not in _SCHEMA_MAP:
        raise ValueError(f"Unsupported CycloneDX spec version: {spec_version} (expected 1.6 or 1.7)")
    schema_version = _SCHEMA_MAP[spec_version]
    factory = LicenseFactory()
    license_cache: dict[str, list] = {}

    metadata = _build_metadata(scan, factory, schema_version)
    cdx_by_key: dict[str, CdxComponent] = {scan.root_component.key: metadata.component}  # type: ignore[dict-item]
    components: list[CdxComponent] = []
    for comp in scan.components:
        cdx_c = _make_cdx_component(comp, factory, schema_version, is_root=False, license_cache=license_cache)
        cdx_by_key[comp.key] = cdx_c
        components.append(cdx_c)

    vulns = (
        [_to_cdx_vulnerability(f) for f in scan.vulnerabilities.findings]
        if include_vulnerabilities and scan.vulnerabilities.findings
        else None
    )

    # Build dependency graph in O(N + E) instead of O(N^2) Bom.register_dependency() linear scans.
    deps_map: dict[str, set[str]] = {}
    for edge in scan.edges:
        if edge.parent in cdx_by_key and edge.child in cdx_by_key:
            deps_map.setdefault(edge.parent, set()).add(edge.child)

    dep_objs = [
        Dependency(
            ref=comp_obj.bom_ref,
            dependencies=[Dependency(ref=cdx_by_key[ck].bom_ref) for ck in sorted(deps_map.get(key, ()))],
        )
        for key, comp_obj in cdx_by_key.items()
    ]

    return Bom(
        serial_number=uuid.uuid4(),
        version=1,
        metadata=metadata,
        components=components,
        dependencies=dep_objs,
        vulnerabilities=vulns,
    )


def _to_cdx_vulnerability(finding: VulnerabilityFinding) -> Vulnerability:
    ratings: list[VulnerabilityRating] = []
    if finding.severity != Severity.UNKNOWN or finding.cvss_score is not None:
        score = Decimal(str(round(finding.cvss_score, 1))) if finding.cvss_score is not None else None
        ratings.append(
            VulnerabilityRating(
                source=VulnerabilitySource(name=finding.source),
                severity=_SEVERITY_MAP.get(finding.severity, VulnerabilitySeverity.UNKNOWN),
                score=score,
            )
        )
    advisories: list[VulnerabilityAdvisory] = []
    if finding.advisory_url and finding.advisory_url.startswith(("http://", "https://")):
        try:
            advisories.append(VulnerabilityAdvisory(url=XsUri(finding.advisory_url)))
        except Exception as exc:
            _logger.debug("Skipping invalid advisory URI %r: %s", finding.advisory_url, exc)
    recommendation = None
    if finding.fixed_versions:
        recommendation = f"Upgrade {finding.component_name} to {', '.join(finding.fixed_versions)}"

    return Vulnerability(
        id=finding.id,
        source=VulnerabilitySource(
            name=finding.source,
            url=XsUri(f"https://osv.dev/vulnerability/{finding.id}"),
        ),
        ratings=ratings or None,
        description=finding.summary or None,
        recommendation=recommendation,
        advisories=advisories or None,
        affects=[BomTarget(ref=finding.component_key)],
    )


def emit_cyclonedx(
    scan: ScanResult,
    *,
    output_format: str = "json",
    spec_version: str = "1.7",
    include_vulnerabilities: bool = False,
    indent: int = 2,
) -> str:
    """Serialize ScanResult as CycloneDX JSON or XML (skips deprecated O(N^2) bom.validate when graph is complete)."""
    bom = build_cyclonedx_bom(
        scan,
        spec_version=spec_version,
        include_vulnerabilities=include_vulnerabilities,
    )
    sv = _SCHEMA_MAP[spec_version]
    if output_format.lower() == "xml":
        outputter = make_outputter(bom, OutputFormat.XML, sv)
        return outputter.output_as_string(indent=indent)
    outputter = make_outputter(bom, OutputFormat.JSON, sv)
    # build_cyclonedx_bom already emits one Dependency entry per component in O(N + E),
    # so bypass cyclonedx-python-lib's deprecated O(N^2) bom.validate() -> register_dependency() scan.
    with BomRefDiscriminator.from_bom(bom), BomDependencyGraphFlatMerger(bom):
        bom_json = json.loads(bom.as_json(view_=SCHEMA_VERSIONS[sv]))  # type: ignore[attr-defined]
    bom_json["$schema"] = outputter._get_schema_uri()  # noqa: SLF001
    bom_json["bomFormat"] = "CycloneDX"
    bom_json["specVersion"] = sv.to_version()
    return json.dumps(bom_json, indent=indent)


def emit_cyclonedx_vex(
    scan: ScanResult,
    *,
    output_format: str = "json",
    spec_version: str = "1.7",
    indent: int = 2,
) -> str:
    """Emit a separate CycloneDX VDR/VEX document capturing vulnerability status and findings."""
    if spec_version not in _SCHEMA_MAP:
        raise ValueError(f"Unsupported CycloneDX spec version: {spec_version}")
    schema_version = _SCHEMA_MAP[spec_version]
    factory = LicenseFactory()
    metadata = _build_metadata(scan, factory, schema_version)
    metadata.properties.add(
        Property(name="sbomforge:vex_checked", value="true" if scan.vulnerabilities.checked else "false")
    )
    metadata.properties.add(
        Property(name="sbomforge:vex_offline", value="true" if scan.vulnerabilities.offline else "false")
    )
    if scan.vulnerabilities.checked_at:
        metadata.properties.add(
            Property(name="sbomforge:vex_checked_at", value=scan.vulnerabilities.checked_at)
        )
    metadata.properties.add(
        Property(
            name="sbomforge:vex_skipped_first_party",
            value=str(scan.vulnerabilities.skipped_first_party),
        )
    )

    affected_keys = {f.component_key for f in scan.vulnerabilities.findings}
    license_cache: dict[str, list] = {}
    cdx_components = [
        _make_cdx_component(c, factory, schema_version, license_cache=license_cache)
        for c in scan.components
        if c.key in affected_keys
    ]
    vulns = [_to_cdx_vulnerability(f) for f in scan.vulnerabilities.findings]

    bom = Bom(
        serial_number=uuid.uuid4(),
        version=1,
        metadata=metadata,
        components=cdx_components or None,
        vulnerabilities=vulns or None,
    )
    fmt = OutputFormat.XML if output_format.lower() == "xml" else OutputFormat.JSON
    outputter = make_outputter(bom, fmt, schema_version)
    return outputter.output_as_string(indent=indent)
