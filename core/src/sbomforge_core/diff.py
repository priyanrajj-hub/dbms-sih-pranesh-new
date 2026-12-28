"""Cross-format SBOM diff engine (CycloneDX JSON/XML and SPDX JSON/tag-value)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from defusedxml import ElementTree as SafeET
from packaging.version import InvalidVersion, Version
from pydantic import BaseModel, Field
from spdx_tools.spdx.parser.parse_anything import parse_file as spdx_parse_file


class DiffComponentEntry(BaseModel):
    identity: str  # ecosystem:namespace/name or name
    name: str
    version: str | None = None
    purl: str | None = None
    ecosystem: str = "generic"


class VersionChangeEntry(BaseModel):
    identity: str
    name: str
    old_version: str | None
    new_version: str | None
    direction: str  # upgraded | downgraded | changed
    purl_old: str | None = None
    purl_new: str | None = None


class SbomDiffResult(BaseModel):
    added: list[DiffComponentEntry] = Field(default_factory=list)
    removed: list[DiffComponentEntry] = Field(default_factory=list)
    upgraded: list[VersionChangeEntry] = Field(default_factory=list)
    downgraded: list[VersionChangeEntry] = Field(default_factory=list)
    changed: list[VersionChangeEntry] = Field(default_factory=list)
    unchanged_count: int = 0


def _id_from_fields(name: str, group: str | None, purl: str | None) -> tuple[str, str]:
    eco = "generic"
    if purl and purl.startswith("pkg:"):
        eco = purl[4:].split("/", 1)[0].lower()
    full = f"{group}/{name}" if group else name
    return f"{eco}:{full.lower()}", eco


def _extract_components_from_text(content: str, filename: str = "sbom.json") -> dict[str, DiffComponentEntry]:
    stripped = content.lstrip()
    entries: dict[str, DiffComponentEntry] = {}

    if stripped.startswith("{"):
        data = json.loads(content)
        if data.get("bomFormat") == "CycloneDX":
            for c in data.get("components") or []:
                name = str(c.get("name") or "")
                if not name:
                    continue
                grp = str(c["group"]) if c.get("group") else None
                ver = str(c["version"]) if c.get("version") is not None else None
                purl = str(c["purl"]) if c.get("purl") else None
                ident, eco = _id_from_fields(name, grp, purl)
                entries[ident] = DiffComponentEntry(
                    identity=ident,
                    name=f"{grp}/{name}" if grp else name,
                    version=ver,
                    purl=purl,
                    ecosystem=eco,
                )
            return entries
        if "spdxVersion" in data:
            for pkg in data.get("packages") or []:
                name = str(pkg.get("name") or "")
                if not name:
                    continue
                ver = str(pkg["versionInfo"]) if pkg.get("versionInfo") is not None else None
                purl = None
                for ref in pkg.get("externalRefs") or []:
                    if isinstance(ref, dict) and ref.get("referenceType") == "purl":
                        purl = str(ref.get("referenceLocator") or "")
                        break
                ident, eco = _id_from_fields(name, None, purl)
                entries[ident] = DiffComponentEntry(identity=ident, name=name, version=ver, purl=purl, ecosystem=eco)
            return entries
        raise ValueError("Unrecognized JSON SBOM format (expected CycloneDX or SPDX 2.3).")

    if stripped.startswith("<"):
        root = SafeET.fromstring(content)
        comps_el = None
        for ch in root:
            if ch.tag.rsplit("}", 1)[-1] == "components":
                comps_el = ch
                break
        if comps_el is not None:
            for c in comps_el:
                if c.tag.rsplit("}", 1)[-1] != "component":
                    continue
                name = grp = ver = purl = None
                for sub in c:
                    tag = sub.tag.rsplit("}", 1)[-1]
                    if tag == "name" and sub.text:
                        name = sub.text.strip()
                    elif tag == "group" and sub.text:
                        grp = sub.text.strip()
                    elif tag == "version" and sub.text:
                        ver = sub.text.strip()
                    elif tag == "purl" and sub.text:
                        purl = sub.text.strip()
                if name:
                    ident, eco = _id_from_fields(name, grp, purl)
                    entries[ident] = DiffComponentEntry(
                        identity=ident,
                        name=f"{grp}/{name}" if grp else name,
                        version=ver,
                        purl=purl,
                        ecosystem=eco,
                    )
        return entries

    # SPDX tag-value fallback
    suffix = Path(filename).suffix or ".spdx"
    if suffix not in {".spdx", ".tv", ".tag"}:
        suffix = ".spdx"
    with tempfile.NamedTemporaryFile(mode="w", suffix=suffix, encoding="utf-8", delete=False) as tf:
        tf.write(content)
        tmp = Path(tf.name)
    try:
        doc = spdx_parse_file(str(tmp))
        for pkg in doc.packages:
            purl = None
            for ref in pkg.external_references or []:
                if ref.reference_type == "purl":
                    purl = ref.locator
                    break
            ident, eco = _id_from_fields(pkg.name, None, purl)
            entries[ident] = DiffComponentEntry(
                identity=ident,
                name=pkg.name,
                version=pkg.version,
                purl=purl,
                ecosystem=eco,
            )
        return entries
    finally:
        tmp.unlink(missing_ok=True)


def _compare_versions(old_v: str | None, new_v: str | None) -> str:
    if old_v == new_v:
        return "same"
    if not old_v or not new_v:
        return "changed"
    try:
        vo = Version(old_v.lstrip("v"))
        vn = Version(new_v.lstrip("v"))
        if vn > vo:
            return "upgraded"
        if vn < vo:
            return "downgraded"
        return "same"
    except InvalidVersion:
        return "upgraded" if new_v > old_v else "downgraded"


def diff_sbom_contents(old_content: str, new_content: str, *, old_name: str = "old.json", new_name: str = "new.json") -> SbomDiffResult:
    """Compare two SBOM documents (CycloneDX or SPDX) and report added, removed, upgraded, downgraded."""
    old_map = _extract_components_from_text(old_content, old_name)
    new_map = _extract_components_from_text(new_content, new_name)
    return _diff_maps(old_map, new_map)


def diff_scan_results(old_scan_dict: dict[str, Any], new_scan_dict: dict[str, Any]) -> SbomDiffResult:
    """Compare two stored ScanResult JSON dictionaries directly."""

    def _to_map(d: dict[str, Any]) -> dict[str, DiffComponentEntry]:
        out: dict[str, DiffComponentEntry] = {}
        for c in d.get("components") or []:
            name = str(c.get("name") or "")
            ns = str(c["namespace"]) if c.get("namespace") else None
            ver = str(c["version"]) if c.get("version") is not None else None
            purl = str(c["purl"]) if c.get("purl") else None
            eco = str(c.get("ecosystem") or "generic")
            full = f"{ns}/{name}" if ns else name
            ident = f"{eco}:{full.lower()}"
            out[ident] = DiffComponentEntry(identity=ident, name=full, version=ver, purl=purl, ecosystem=eco)
        return out

    return _diff_maps(_to_map(old_scan_dict), _to_map(new_scan_dict))


def _diff_maps(old_map: dict[str, DiffComponentEntry], new_map: dict[str, DiffComponentEntry]) -> SbomDiffResult:
    res = SbomDiffResult()
    old_keys = set(old_map)
    new_keys = set(new_map)

    for k in sorted(new_keys - old_keys):
        res.added.append(new_map[k])
    for k in sorted(old_keys - new_keys):
        res.removed.append(old_map[k])

    for k in sorted(old_keys & new_keys):
        o = old_map[k]
        n = new_map[k]
        direction = _compare_versions(o.version, n.version)
        if direction == "same":
            res.unchanged_count += 1
        else:
            change = VersionChangeEntry(
                identity=k,
                name=n.name,
                old_version=o.version,
                new_version=n.version,
                direction=direction,
                purl_old=o.purl,
                purl_new=n.purl,
            )
            if direction == "upgraded":
                res.upgraded.append(change)
            elif direction == "downgraded":
                res.downgraded.append(change)
            else:
                res.changed.append(change)
    return res
