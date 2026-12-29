"""Free, zero-key public threat-intel enrichment: CISA KEV & FIRST.org EPSS (third-party CVEs only)."""

from __future__ import annotations

import logging
import re

import httpx

from sbomforge_core.models import VulnerabilitySummary
from sbomforge_core.storage import Storage

_logger = logging.getLogger(__name__)
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_KEV_CACHE_KEY = "feed:cisa_kev"
_CACHE_TTL = 86_400


def _collect_cves(summary: VulnerabilitySummary) -> dict[str, list[int]]:
    """Map uppercase CVE ID -> finding indices from third-party OSV findings."""
    mapping: dict[str, list[int]] = {}
    for idx, f in enumerate(summary.findings):
        for cand in [f.id, *f.aliases]:
            up = cand.strip().upper()
            if _CVE_RE.match(up):
                mapping.setdefault(up, []).append(idx)
    return mapping


def _load_kev_map(
    client: httpx.Client,
    *,
    storage: Storage | None,
    offline: bool,
) -> dict[str, str]:
    """Return {CVE_ID: dateAdded} from SQLite cache or CISA KEV feed."""
    if storage is not None:
        cached = storage.get_osv_cache(_KEV_CACHE_KEY, max_age_sec=None if offline else _CACHE_TTL)
        if cached is not None:
            payload, _ = cached
            if isinstance(payload, dict) and isinstance(payload.get("cves"), dict):
                return {str(k): str(v) for k, v in payload["cves"].items()}
    if offline:
        return {}
    try:
        resp = client.get(CISA_KEV_URL)
        resp.raise_for_status()
        raw = resp.json()
        vulns = raw.get("vulnerabilities") or []
        kev_map = {
            str(v["cveID"]).upper(): str(v.get("dateAdded") or "")
            for v in vulns
            if isinstance(v, dict) and v.get("cveID")
        }
        if storage is not None:
            storage.put_osv_cache(_KEV_CACHE_KEY, {"cves": kev_map})
        return kev_map
    except Exception as exc:
        _logger.warning("CISA KEV fetch failed: %s", exc)
        return {}


def enrich_kev_epss(
    summary: VulnerabilitySummary,
    *,
    storage: Storage | None = None,
    offline: bool = False,
    timeout_sec: float = 10.0,
    http_client: httpx.Client | None = None,
) -> dict[str, int]:
    """
    Enrich public third-party CVE findings in-place with CISA KEV status & FIRST EPSS scores.

    Only sends public CVE identifiers (never private package names or source code).
    """
    cve_map = _collect_cves(summary)
    if not cve_map:
        return {"cves_seen": 0, "kev_hits": 0, "epss_hits": 0}

    owns_client = False
    client = http_client
    if client is None and not offline:
        client = httpx.Client(timeout=timeout_sec)
        owns_client = True

    kev_hits = 0
    epss_hits = 0
    try:
        kev_map = _load_kev_map(client, storage=storage, offline=offline) if client is not None else _load_kev_map(httpx.Client(), storage=storage, offline=True)
        for cve, indices in cve_map.items():
            if cve in kev_map:
                for i in indices:
                    summary.findings[i].in_kev = True
                    summary.findings[i].kev_date_added = kev_map[cve] or None
                kev_hits += 1

        if client is not None and not offline:
            all_cves = sorted(cve_map.keys())
            for start in range(0, len(all_cves), 100):
                chunk = all_cves[start : start + 100]
                try:
                    resp = client.get(FIRST_EPSS_URL, params={"cve": ",".join(chunk)})
                    resp.raise_for_status()
                    data = (resp.json() or {}).get("data") or []
                    for row in data:
                        if not isinstance(row, dict):
                            continue
                        cid = str(row.get("cve") or "").upper()
                        if cid not in cve_map:
                            continue
                        score = float(row["epss"]) if row.get("epss") is not None else None
                        pct = float(row["percentile"]) if row.get("percentile") is not None else None
                        for i in cve_map[cid]:
                            summary.findings[i].epss_score = round(score, 4) if score is not None else None
                            summary.findings[i].epss_percentile = round(pct, 4) if pct is not None else None
                        epss_hits += 1
                except Exception as exc:
                    _logger.warning("EPSS lookup failed: %s", exc)
    finally:
        if owns_client and client is not None:
            client.close()

    return {"cves_seen": len(cve_map), "kev_hits": kev_hits, "epss_hits": epss_hits}
