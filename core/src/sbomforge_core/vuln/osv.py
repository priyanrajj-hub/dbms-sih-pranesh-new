"""OSV.dev batch vulnerability client with SQLite cache, offline mode, and strict first-party exclusion."""

from __future__ import annotations

import logging
import time
from datetime import UTC, datetime
from typing import Any

import httpx

from sbomforge_core.models import (
    Component,
    Origin,
    ScanResult,
    Severity,
    VulnerabilityFinding,
    VulnerabilitySummary,
    VulnStatus,
)
from sbomforge_core.storage import Storage

_logger = logging.getLogger(__name__)
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"
_MAX_BATCH_SIZE = 1000
_DEFAULT_CACHE_TTL = 86_400

_OSV_SUPPORTED_TYPES = {
    "pypi", "npm", "maven", "golang", "cargo", "nuget", "composer", "gem", "conan",
}


def _map_severity(vuln_obj: dict[str, Any]) -> tuple[Severity, float | None]:
    """Extract severity and numeric score honestly from OSV advisory fields (never invent a score)."""
    db_spec = vuln_obj.get("database_specific") or {}
    raw_sev = str(db_spec.get("severity") or "").upper()
    sev_map = {
        "CRITICAL": Severity.CRITICAL,
        "HIGH": Severity.HIGH,
        "MODERATE": Severity.MEDIUM,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
    }
    score: float | None = None
    for sev_entry in vuln_obj.get("severity") or []:
        if not isinstance(sev_entry, dict):
            continue
        raw_score = sev_entry.get("score")
        if isinstance(raw_score, (int, float)):
            score = float(raw_score)
            break
    sev = sev_map.get(raw_sev, Severity.UNKNOWN)
    if sev == Severity.UNKNOWN and score is not None:
        if score >= 9.0:
            sev = Severity.CRITICAL
        elif score >= 7.0:
            sev = Severity.HIGH
        elif score >= 4.0:
            sev = Severity.MEDIUM
        elif score > 0.0:
            sev = Severity.LOW
    return sev, score


def _extract_fixed_versions(vuln_obj: dict[str, Any]) -> list[str]:
    fixed: list[str] = []
    seen: set[str] = set()
    for aff in vuln_obj.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        for rng in aff.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for ev in rng.get("events") or []:
                if isinstance(ev, dict) and ev.get("fixed"):
                    fv = str(ev["fixed"])
                    if fv not in seen:
                        seen.add(fv)
                        fixed.append(fv)
    return fixed


def _extract_advisory_url(vuln_id: str, vuln_obj: dict[str, Any]) -> str:
    refs = vuln_obj.get("references") or []
    for pref in ("ADVISORY", "WEB"):
        for r in refs:
            if isinstance(r, dict) and r.get("type") == pref and str(r.get("url", "")).startswith("https://"):
                return str(r["url"])
    return f"https://osv.dev/vulnerability/{vuln_id}"


def _is_eligible_for_osv(comp: Component) -> tuple[bool, str]:
    """Enforce strict rule: first-party/private components are NEVER sent to public APIs."""
    if comp.origin == Origin.FIRST_PARTY:
        return False, "first_party"
    if not comp.purl or not comp.version:
        return False, "no_purl_or_version"
    # Extract PURL type (`pkg:<type>/...`)
    if not comp.purl.startswith("pkg:"):
        return False, "no_purl"
    purl_type = comp.purl[4:].split("/", 1)[0].lower()
    if purl_type not in _OSV_SUPPORTED_TYPES:
        return False, "unsupported_ecosystem"
    return True, "ok"


def _build_finding(comp: Component, vuln_obj: dict[str, Any]) -> VulnerabilityFinding:
    vid = str(vuln_obj.get("id") or "UNKNOWN")
    sev, score = _map_severity(vuln_obj)
    summary = str(vuln_obj.get("summary") or vuln_obj.get("details") or "")[:500]
    aliases = [str(a) for a in (vuln_obj.get("aliases") or []) if isinstance(a, str)]
    return VulnerabilityFinding(
        id=vid,
        aliases=aliases,
        component_key=comp.key,
        component_name=f"{comp.namespace}/{comp.name}" if comp.namespace else comp.name,
        component_version=comp.version,
        component_purl=comp.purl,
        severity=sev,
        cvss_score=score,
        summary=summary,
        fixed_versions=_extract_fixed_versions(vuln_obj),
        advisory_url=_extract_advisory_url(vid, vuln_obj),
        modified=str(vuln_obj["modified"]) if vuln_obj.get("modified") else None,
        source="osv.dev",
    )


def check_vulnerabilities_osv(
    scan: ScanResult,
    *,
    storage: Storage | None = None,
    offline: bool = False,
    cache_ttl_sec: int = _DEFAULT_CACHE_TTL,
    timeout_sec: float = 30.0,
    http_client: httpx.Client | None = None,
) -> tuple[VulnerabilitySummary, float]:
    """
    Query OSV.dev batch API for eligible public third-party PURLs.

    Returns (VulnerabilitySummary, lookup_duration_ms).
    Never sends first-party or unversioned components over the network.
    """
    t0 = time.perf_counter()
    summary = VulnerabilitySummary(
        checked=True,
        offline=offline,
        checked_at=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
    )

    eligible: list[Component] = []
    for comp in scan.components:
        ok, reason = _is_eligible_for_osv(comp)
        if not ok:
            summary.component_status[comp.key] = VulnStatus.NOT_CHECKED
            if reason == "first_party":
                summary.skipped_first_party += 1
            else:
                summary.skipped_no_purl += 1
        else:
            eligible.append(comp)

    if not eligible:
        return summary, round((time.perf_counter() - t0) * 1000.0, 2)

    # Check cache first
    to_query: list[Component] = []
    batch_hits: dict[str, list[dict[str, Any]]] = {}

    for comp in eligible:
        if not comp.purl:
            summary.component_status[comp.key] = VulnStatus.NOT_CHECKED
            continue
        if storage is not None:
            cached = storage.get_osv_cache(f"purl:{comp.purl}", max_age_sec=None if offline else cache_ttl_sec)
            if cached is not None:
                payload, _ = cached
                batch_hits[comp.key] = payload.get("vulns") or []
                continue
        if offline:
            summary.component_status[comp.key] = VulnStatus.NOT_CHECKED
        else:
            to_query.append(comp)

    owns_client = False
    client = http_client
    if to_query and not offline:
        if client is None:
            client = httpx.Client(timeout=timeout_sec)
            owns_client = True
        try:
            for start in range(0, len(to_query), _MAX_BATCH_SIZE):
                chunk = to_query[start : start + _MAX_BATCH_SIZE]
                # OSV rule: versioned PURL must NOT include a top-level `version` field
                queries = [{"package": {"purl": c.purl}} for c in chunk]
                try:
                    resp = client.post(OSV_BATCH_URL, json={"queries": queries})
                    resp.raise_for_status()
                    data = resp.json()
                except Exception as exc:
                    msg = f"OSV batch query failed: {exc}"
                    _logger.warning(msg)
                    summary.lookup_errors.append(msg)
                    for c in chunk:
                        summary.component_status[c.key] = VulnStatus.NOT_CHECKED
                    continue

                results = data.get("results") or []
                if len(results) != len(chunk):
                    msg = f"OSV batch response length mismatch ({len(results)} vs {len(chunk)})"
                    summary.lookup_errors.append(msg)
                    for c in chunk:
                        summary.component_status[c.key] = VulnStatus.NOT_CHECKED
                    continue

                for comp, item in zip(chunk, results, strict=True):
                    vuln_refs = (item.get("vulns") or []) if isinstance(item, dict) else []
                    batch_hits[comp.key] = vuln_refs
                    if storage is not None and comp.purl:
                        storage.put_osv_cache(f"purl:{comp.purl}", {"vulns": vuln_refs})

            # Resolve full advisory details with SQLite cache keyed by vuln id + modified timestamp
            vuln_detail_cache: dict[str, dict[str, Any]] = {}
            for _ckey, refs in batch_hits.items():
                for ref in refs:
                    vid = str(ref.get("id") or "")
                    mod = str(ref.get("modified") or "")
                    if not vid or vid in vuln_detail_cache:
                        continue
                    if storage is not None:
                        vcached = storage.get_osv_cache(f"vuln:{vid}")
                        if vcached is not None:
                            vpayload, vmod = vcached
                            if not mod or vmod == mod:
                                vuln_detail_cache[vid] = vpayload
                                continue
                    try:
                        vr = client.get(OSV_VULN_URL.format(vuln_id=vid))
                        vr.raise_for_status()
                        vobj = vr.json()
                        vuln_detail_cache[vid] = vobj
                        if storage is not None:
                            storage.put_osv_cache(f"vuln:{vid}", vobj, modified=mod or str(vobj.get("modified") or ""))
                    except Exception as exc:
                        summary.lookup_errors.append(f"OSV detail fetch failed for {vid}: {exc}")
                        vuln_detail_cache[vid] = {"id": vid, "modified": mod}
        finally:
            if owns_client and client is not None:
                client.close()
    else:
        vuln_detail_cache = {}

    # Materialize findings and tri-state component statuses
    for comp in eligible:
        if comp.key not in batch_hits:
            summary.component_status.setdefault(comp.key, VulnStatus.NOT_CHECKED)
            continue
        refs = batch_hits[comp.key]
        if not refs:
            summary.component_status[comp.key] = VulnStatus.NO_KNOWN_VULNERABILITIES
            continue
        summary.component_status[comp.key] = VulnStatus.VULNERABLE
        for ref in refs:
            vid = str(ref.get("id") or "")
            vobj = vuln_detail_cache.get(vid)
            if vobj is None and storage is not None:
                vcached = storage.get_osv_cache(f"vuln:{vid}")
                vobj = vcached[0] if vcached else {"id": vid, "modified": ref.get("modified")}
            if vobj is None:
                vobj = {"id": vid, "modified": ref.get("modified")}
            summary.findings.append(_build_finding(comp, vobj))

    return summary, round((time.perf_counter() - t0) * 1000.0, 2)
