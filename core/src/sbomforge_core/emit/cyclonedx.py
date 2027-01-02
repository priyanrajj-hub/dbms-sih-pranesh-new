"""CycloneDX 1.7 and 1.6 (JSON and XML) and VDR/VEX emitter using cyclonedx-python-lib."""

from __future__ import annotations

import json
import logging
import re
import uuid
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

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
from cyclonedx.model.license import LicenseExpression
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

_SCOPE_JSON_MAP: dict[Scope, str] = {
    Scope.RUNTIME: "required",
    Scope.OPTIONAL: "optional",
    Scope.DEV: "excluded",
    Scope.TEST: "excluded",
    Scope.BUILD: "optional",
}

_HASH_HEX_LEN: dict[str, int] = {
    "SHA-256": 64,
    "SHA-512": 128,
    "SHA-384": 96,
    "SHA-1": 40,
    "MD5": 32,
}

_HEX_RE = re.compile(r"^[0-9a-f]+$")

_SCHEMA_MAP: dict[str, SchemaVersion] = {
    "1.7": SchemaVersion.V1_7,
    "1.6": SchemaVersion.V1_6,
}

_SCHEMA_URI_MAP: dict[str, str] = {
    "1.7": "http://cyclonedx.org/schema/bom-1.7.schema.json",
    "1.6": "http://cyclonedx.org/schema/bom-1.6.schema.json",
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


def _build_licenses_json(
    raw_licenses: list[str],
    factory: LicenseFactory,
    cache: dict[str, tuple[str, dict[str, Any]] | None],
) -> list[dict[str, Any]] | None:
    expr_entry: dict[str, Any] | None = None
    expr_key: str | None = None
    disjunctive: dict[tuple[str, str], dict[str, Any]] = {}
    for lic in raw_licenses:
        cleaned = lic.strip()
        if not cleaned or cleaned.upper() == "NOASSERTION":
            continue
        if cleaned in cache:
            parsed = cache[cleaned]
        else:
            try:
                made = factory.make_from_string(cleaned)
                if isinstance(made, LicenseExpression):
                    parsed = ("expr", {"expression": made.value})
                elif getattr(made, "id", None):
                    parsed = ("id", {"license": {"id": made.id}})
                else:
                    parsed = ("name", {"license": {"name": made.name}})
            except Exception as exc:
                _logger.debug("Skipping unparseable CycloneDX licence %r: %s", cleaned, exc)
                parsed = None
            cache[cleaned] = parsed
        if parsed is None:
            continue
        kind, payload = parsed
        if kind == "expr":
            val = payload["expression"]
            if expr_key is None or val < expr_key:
                expr_key = val
                expr_entry = payload
        else:
            key = payload["license"].get("id") or payload["license"].get("name") or ""
            disjunctive[(kind, key)] = payload
    if expr_entry is not None:
        return [expr_entry]
    if not disjunctive:
        return None
    return [disjunctive[k] for k in sorted(disjunctive)]


def _safe_purl_str(raw: str | None) -> str | None:
    if not raw:
        return None
    try:
        return PackageURL.from_string(raw).to_string()
    except ValueError:
        return None


def _make_cdx_component_dict(
    comp: Component,
    factory: LicenseFactory,
    spec_version: str,
    *,
    is_root: bool = False,
    license_cache: dict[str, tuple[str, dict[str, Any]] | None],
) -> dict[str, Any]:
    d: dict[str, Any] = {
        "bom-ref": comp.key,
        "name": comp.name,
        "type": "application" if is_root else "library",
    }
    if comp.description:
        d["description"] = comp.description

    ext_refs: dict[tuple[str, str], dict[str, str]] = {}
    if comp.homepage and comp.homepage.startswith(("http://", "https://")):
        try:
            url = str(XsUri(comp.homepage))
            ext_refs[("website", url)] = {"type": "website", "url": url}
        except Exception as exc:
            _logger.debug("Skipping invalid homepage URI %r: %s", comp.homepage, exc)
    if comp.download_url and comp.download_url.startswith(("http://", "https://")):
        try:
            url = str(XsUri(comp.download_url))
            ext_refs[("distribution", url)] = {"type": "distribution", "url": url}
        except Exception as exc:
            _logger.debug("Skipping invalid download URI %r: %s", comp.download_url, exc)
    if is_root and comp.properties.get("git_remote", "").startswith(("http://", "https://")):
        try:
            url = str(XsUri(comp.properties["git_remote"]))
            ext_refs[("vcs", url)] = {"type": "vcs", "url": url}
        except Exception as exc:
            _logger.debug("Skipping invalid VCS URI %r: %s", comp.properties["git_remote"], exc)
    if ext_refs:
        d["externalReferences"] = [ext_refs[k] for k in sorted(ext_refs)]

    if comp.namespace:
        d["group"] = comp.namespace

    if comp.hashes:
        hashes: dict[tuple[str, str], dict[str, str]] = {}
        for h in comp.hashes:
            alg = h.algorithm.upper()
            if alg in _HASH_ALG_MAP and h.value:
                val = h.value.lower()
                if len(val) == _HASH_HEX_LEN[alg] and _HEX_RE.match(val):
                    hashes[(alg, val)] = {"alg": alg, "content": val}
                else:
                    try:
                        ht = HashType(alg=_HASH_ALG_MAP[alg], content=val)
                        hashes[(alg, ht.content)] = {"alg": alg, "content": ht.content}
                    except ValueError:
                        continue
        if hashes:
            d["hashes"] = [hashes[k] for k in sorted(hashes)]

    if spec_version == "1.7":
        d["isExternal"] = comp.origin == Origin.THIRD_PARTY

    licenses = _build_licenses_json(comp.licenses, factory, license_cache)
    if licenses:
        d["licenses"] = licenses

    prop_pairs: set[tuple[str, str]] = {
        ("sbomforge:origin", comp.origin.value),
        ("sbomforge:ecosystem", comp.ecosystem),
        ("sbomforge:confidence", comp.confidence.value),
        ("sbomforge:incomplete", "true" if comp.incomplete else "false"),
    }
    if comp.is_direct is not None:
        prop_pairs.add(("sbomforge:direct", "true" if comp.is_direct else "false"))
    if comp.version_constraint:
        prop_pairs.add(("sbomforge:version_constraint", comp.version_constraint))
    for i, ev in enumerate(comp.evidence[:10]):
        summary = f"{ev.method}:{ev.file}" + (f":{ev.line}" if ev.line else "")
        prop_pairs.add((f"sbomforge:evidence:{i}", summary))
    for k, v in comp.properties.items():
        prop_pairs.add((f"sbomforge:{k}", str(v)))
    d["properties"] = [{"name": n, "value": v} for n, v in sorted(prop_pairs)]

    purl_str = _safe_purl_str(comp.purl)
    if purl_str:
        d["purl"] = purl_str

    if not is_root:
        scope_val = _SCOPE_JSON_MAP.get(comp.scope)
        if scope_val:
            d["scope"] = scope_val

    if comp.supplier and comp.supplier.upper() != "NOASSERTION":
        d["supplier"] = {"name": comp.supplier}

    if comp.version:
        d["version"] = comp.version

    return d


def _build_cyclonedx_json_dict(
    scan: ScanResult,
    *,
    spec_version: str,
    include_vulnerabilities: bool,
) -> dict[str, Any]:
    sv = _SCHEMA_MAP[spec_version]
    factory = LicenseFactory()
    license_cache: dict[str, tuple[str, dict[str, Any]] | None] = {}

    meta_props: set[tuple[str, str]] = {
        ("sbomforge:incomplete", "true" if scan.metadata.incomplete else "false"),
        ("sbomforge:deep_mode", "true" if scan.metadata.deep_mode else "false"),
    }
    if scan.metadata.git.commit:
        meta_props.add(("sbomforge:git_commit", scan.metadata.git.commit))
    if scan.metadata.git.branch:
        meta_props.add(("sbomforge:git_branch", scan.metadata.git.branch))
    if scan.metadata.ecosystems_detected:
        meta_props.add(("sbomforge:ecosystems", ",".join(scan.metadata.ecosystems_detected)))
    if scan.metadata.manifests_only:
        meta_props.add(("sbomforge:manifests_only", ",".join(scan.metadata.manifests_only)))

    tool_dict: dict[str, str] = {"name": scan.metadata.tool_name, "type": "application"}
    if scan.metadata.tool_version:
        tool_dict["version"] = scan.metadata.tool_version

    root_dict = _make_cdx_component_dict(
        scan.root_component,
        factory,
        spec_version,
        is_root=True,
        license_cache=license_cache,
    )
    metadata: dict[str, Any] = {}
    if scan.metadata.author:
        metadata["authors"] = [{"name": scan.metadata.author}]
    metadata["component"] = root_dict
    metadata["properties"] = [{"name": n, "value": v} for n, v in sorted(meta_props)]
    if scan.metadata.supplier and scan.metadata.supplier.upper() != "NOASSERTION":
        metadata["supplier"] = {"name": scan.metadata.supplier}
    metadata["timestamp"] = _parse_iso_dt(scan.metadata.timestamp).isoformat()
    metadata["tools"] = {"components": [tool_dict]}

    used_refs: set[str] = {scan.root_component.key}
    comp_dicts: list[dict[str, Any]] = []
    valid_refs: set[str] = {scan.root_component.key}
    for comp in scan.components:
        cd = _make_cdx_component_dict(
            comp,
            factory,
            spec_version,
            is_root=False,
            license_cache=license_cache,
        )
        if comp.key in used_refs:
            alt = f"{comp.key}#{len(used_refs)}"
            while alt in used_refs:
                alt = f"{alt}_"
            cd["bom-ref"] = alt
            used_refs.add(alt)
        else:
            used_refs.add(comp.key)
            valid_refs.add(comp.key)
        comp_dicts.append(cd)

    comp_dicts.sort(
        key=lambda c: (
            c.get("type", ""),
            c.get("group", ""),
            c.get("name", ""),
            c.get("version", ""),
            c.get("bom-ref", ""),
        )
    )

    deps_map: dict[str, set[str]] = {}
    for edge in scan.edges:
        if edge.parent in valid_refs and edge.child in valid_refs:
            deps_map.setdefault(edge.parent, set()).add(edge.child)

    dependencies: list[dict[str, Any]] = []
    for ref in sorted(valid_refs):
        children = deps_map.get(ref)
        if children:
            dependencies.append({"ref": ref, "dependsOn": sorted(children)})
        else:
            dependencies.append({"ref": ref})

    bom_dict: dict[str, Any] = {
        "$schema": _SCHEMA_URI_MAP[spec_version],
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": metadata,
        "components": comp_dicts,
        "dependencies": dependencies,
    }
    if include_vulnerabilities and scan.vulnerabilities.findings:
        view_cls = SCHEMA_VERSIONS[sv]
        bom_dict["vulnerabilities"] = [
            json.loads(_to_cdx_vulnerability(f).as_json(view_=view_cls))  # type: ignore[attr-defined]
            for f in scan.vulnerabilities.findings
        ]
    return bom_dict


def emit_cyclonedx(
    scan: ScanResult,
    *,
    output_format: str = "json",
    spec_version: str = "1.7",
    include_vulnerabilities: bool = False,
    indent: int = 2,
) -> str:
    """Serialize ScanResult as CycloneDX JSON or XML."""
    if spec_version not in _SCHEMA_MAP:
        raise ValueError(f"Unsupported CycloneDX spec version: {spec_version} (expected 1.6 or 1.7)")
    if output_format.lower() == "xml":
        bom = build_cyclonedx_bom(
            scan,
            spec_version=spec_version,
            include_vulnerabilities=include_vulnerabilities,
        )
        outputter = make_outputter(bom, OutputFormat.XML, _SCHEMA_MAP[spec_version])
        return outputter.output_as_string(indent=indent)
    bom_dict = _build_cyclonedx_json_dict(
        scan,
        spec_version=spec_version,
        include_vulnerabilities=include_vulnerabilities,
    )
    return json.dumps(bom_dict, indent=indent)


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
