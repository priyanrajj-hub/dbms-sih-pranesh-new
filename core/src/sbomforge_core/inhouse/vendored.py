"""Vendored and copied library detector: vendor/, third_party/, minified JS/CSS, license headers, JAR META-INF."""

from __future__ import annotations

import hashlib
import io
import re
import zipfile
from pathlib import Path

from sbomforge_core.models import (
    Component,
    Confidence,
    Evidence,
    HashInfo,
    Origin,
    Scope,
)
from sbomforge_core.parsers.base import make_purl

_VENDOR_DIRS = {"vendor", "third_party", "third-party", "thirdparty", "vendored", "extern", "external"}
_MAX_JAR_BYTES = 50 * 1024 * 1024
_MAX_HEADER_BYTES = 8192

_SPDX_ID_RE = re.compile(r"SPDX-License-Identifier\s*:\s*([A-Za-z0-9.+-]+(?:\s+(?:OR|AND)\s+[A-Za-z0-9.+-]+)*)")
_BANNER_VER_RE = re.compile(
    r"(?:^|[\s*/!@])(?P<name>jquery|lodash|bootstrap|moment|underscore|d3|chart\.js|three|leaflet|axios|zepto|backbone|handlebars|mustache|popper(?:\.js)?)\s+v?(?P<ver>\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)",
    re.IGNORECASE,
)
_COPYRIGHT_RE = re.compile(r"Copyright\s+(?:\(c\)|©)?\s*\d{4}[^\n*]{1,80}", re.IGNORECASE)
_MIN_EXTS = {".min.js", ".min.css", ".bundle.js"}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _inspect_jar(path: Path, rel_posix: str) -> Component | None:
    """Safely inspect JAR META-INF/maven/*/pom.properties or MANIFEST.MF without extracting to disk."""
    try:
        if path.stat().st_size > _MAX_JAR_BYTES:
            return None
        digest = _sha256_file(path)
        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
            # Prefer Maven pom.properties for exact groupId/artifactId/version
            pom_props = [n for n in names if n.startswith("META-INF/maven/") and n.endswith("/pom.properties")]
            if pom_props:
                info = zf.getinfo(pom_props[0])
                if info.file_size <= 65536:
                    raw = zf.read(info).decode("utf-8", errors="replace")
                    kv: dict[str, str] = {}
                    for line in raw.splitlines():
                        s = line.strip()
                        if s and not s.startswith("#") and "=" in s:
                            k, v = s.split("=", 1)
                            kv[k.strip()] = v.strip()
                    gid = kv.get("groupId")
                    aid = kv.get("artifactId")
                    ver = kv.get("version")
                    if gid and aid:
                        return Component(
                            key=f"vendored:maven:{gid}/{aid}@{ver or 'unknown'}",
                            name=aid,
                            namespace=gid,
                            version=ver,
                            ecosystem="maven",
                            purl=make_purl("maven", aid, ver, gid),
                            origin=Origin.VENDORED,
                            scope=Scope.RUNTIME,
                            hashes=[HashInfo(algorithm="SHA-256", value=digest)],
                            evidence=[
                                Evidence(
                                    file=rel_posix,
                                    method="jar_metadata",
                                    detail=f"{pom_props[0]} ({gid}:{aid}:{ver or 'unknown'})",
                                )
                            ],
                            confidence=Confidence.HIGH if ver else Confidence.MEDIUM,
                            incomplete=ver is None,
                        )

            # Fallback to META-INF/MANIFEST.MF
            if "META-INF/MANIFEST.MF" in names:
                info = zf.getinfo("META-INF/MANIFEST.MF")
                if info.file_size <= 65536:
                    raw = zf.read(info).decode("utf-8", errors="replace")
                    kv = {}
                    for line in raw.splitlines():
                        if ":" in line and not line.startswith(" "):
                            k, v = line.split(":", 1)
                            kv[k.strip()] = v.strip()
                    title = kv.get("Implementation-Title") or kv.get("Bundle-Name") or path.stem
                    ver = kv.get("Implementation-Version") or kv.get("Bundle-Version")
                    vendor = kv.get("Implementation-Vendor") or kv.get("Bundle-Vendor")
                    return Component(
                        key=f"vendored:jar:{title.lower()}@{ver or 'unknown'}",
                        name=title,
                        version=ver,
                        ecosystem="maven",
                        purl=make_purl("generic", title, ver),
                        origin=Origin.VENDORED,
                        scope=Scope.RUNTIME,
                        supplier=vendor,
                        hashes=[HashInfo(algorithm="SHA-256", value=digest)],
                        evidence=[
                            Evidence(
                                file=rel_posix,
                                method="jar_metadata",
                                detail=f"MANIFEST.MF ({title} {ver or 'unknown'})",
                            )
                        ],
                        confidence=Confidence.MEDIUM if ver else Confidence.LOW,
                        incomplete=ver is None,
                    )
    except (zipfile.BadZipFile, OSError, KeyError):
        return None
    return None


def _is_minified(path: Path, sample_text: str) -> bool:
    name_low = path.name.lower()
    if any(name_low.endswith(ext) for ext in _MIN_EXTS):
        return True
    if name_low.endswith((".js", ".css")) and sample_text:
        lines = sample_text.splitlines()
        if lines and max(len(ln) for ln in lines[:5]) > 600:
            return True
    return False


def detect_vendored_libraries(root: Path, files: list[Path]) -> list[Component]:
    """Detect vendored/copied third-party code, JARs, minified assets, and license-header drops."""
    found: dict[str, Component] = {}
    vendor_license_dirs: dict[Path, list[tuple[str, str, list[str]]]] = {}

    for fpath in files:
        rel = fpath.relative_to(root)
        rel_posix = rel.as_posix()
        parts_low = [p.lower() for p in rel.parts]
        in_vendor = any(p in _VENDOR_DIRS for p in parts_low[:-1])

        # 1. Embedded JAR metadata anywhere in the repo (excluding build/target already filtered)
        if fpath.suffix.lower() == ".jar":
            comp = _inspect_jar(fpath, rel_posix)
            if comp and comp.key not in found:
                found[comp.key] = comp
            continue

        # 2. Text header inspection for vendor/ or minified JS/CSS
        is_min_name = any(fpath.name.lower().endswith(ext) for ext in _MIN_EXTS)
        if not in_vendor and not is_min_name:
            continue
        if fpath.suffix.lower() not in {".js", ".mjs", ".cjs", ".css", ".py", ".go", ".c", ".h", ".cc", ".cpp", ".java", ".ts"}:
            continue

        try:
            with fpath.open("rb") as fh:
                head_bytes = fh.read(_MAX_HEADER_BYTES)
            head_text = head_bytes.decode("utf-8", errors="ignore")
        except OSError:
            continue

        spdx_matches = [m.group(1).strip() for m in _SPDX_ID_RE.finditer(head_text)]
        banner_m = _BANNER_VER_RE.search(head_text[:2000])
        is_min = _is_minified(fpath, head_text)

        if banner_m:
            bname = banner_m.group("name").lower()
            bver = banner_m.group("ver")
            digest = _sha256_file(fpath)
            key = f"vendored:asset:{bname}@{bver}"
            if key not in found:
                found[key] = Component(
                    key=key,
                    name=bname,
                    version=bver,
                    ecosystem="npm" if fpath.suffix.lower() in {".js", ".css", ".mjs", ".cjs"} else "generic",
                    purl=make_purl("generic", bname, bver),
                    origin=Origin.VENDORED,
                    scope=Scope.RUNTIME,
                    licenses=list(dict.fromkeys(spdx_matches)),
                    hashes=[HashInfo(algorithm="SHA-256", value=digest)],
                    evidence=[
                        Evidence(
                            file=rel_posix,
                            method="vendored_header",
                            detail=f"Banner matched {bname} {bver}" + (" (minified)" if is_min else ""),
                            line=1,
                        )
                    ],
                    confidence=Confidence.MEDIUM,
                    incomplete=False,
                )
            continue

        if is_min and in_vendor:
            digest = _sha256_file(fpath)
            base_name = re.sub(r"\.(min|bundle)\.(js|css)$", "", fpath.name, flags=re.IGNORECASE)
            key = f"vendored:min:{base_name.lower()}@{digest[:12]}"
            if key not in found:
                found[key] = Component(
                    key=key,
                    name=base_name,
                    version=None,
                    ecosystem="generic",
                    purl=make_purl("generic", base_name),
                    origin=Origin.VENDORED,
                    scope=Scope.RUNTIME,
                    licenses=list(dict.fromkeys(spdx_matches)),
                    hashes=[HashInfo(algorithm="SHA-256", value=digest)],
                    evidence=[
                        Evidence(
                            file=rel_posix,
                            method="hash_match",
                            detail="Minified vendored asset (version not detected in banner)",
                        )
                    ],
                    confidence=Confidence.LOW,
                    incomplete=True,
                )
            continue

        # 3. Group vendored directory drops with SPDX/copyright headers by first subfolder under vendor/
        if in_vendor and (spdx_matches or _COPYRIGHT_RE.search(head_text[:2000])):
            v_idx = next(i for i, p in enumerate(parts_low[:-1]) if p in _VENDOR_DIRS)
            sub_dir = Path(*rel.parts[: min(v_idx + 2, len(rel.parts) - 1)]) if v_idx + 1 < len(rel.parts) - 1 else Path(*rel.parts[: v_idx + 1])
            vendor_license_dirs.setdefault(sub_dir, []).append((rel_posix, _sha256_bytes(head_bytes), spdx_matches))

    for sub_dir, entries in vendor_license_dirs.items():
        lib_name = sub_dir.name
        lics = sorted({lic for _, _, llist in entries for lic in llist})
        # Deterministic composite hash across sorted entry digests
        agg = hashlib.sha256("".join(sorted(d for _, d, _ in entries)).encode("utf-8")).hexdigest()
        key = f"vendored:dir:{lib_name.lower()}@{agg[:12]}"
        if key not in found:
            found[key] = Component(
                key=key,
                name=lib_name,
                version=None,
                ecosystem="generic",
                purl=make_purl("generic", lib_name),
                origin=Origin.VENDORED,
                scope=Scope.RUNTIME,
                licenses=lics,
                hashes=[HashInfo(algorithm="SHA-256", value=agg)],
                evidence=[
                    Evidence(
                        file=sub_dir.as_posix(),
                        method="vendored_header",
                        detail=f"Vendored directory ({len(entries)} file(s) with license/copyright header)",
                    )
                ],
                confidence=Confidence.LOW,
                incomplete=True,
                properties={"vendored_files_matched": str(len(entries))},
            )
    _ = io  # explicit
    return sorted(found.values(), key=lambda c: c.key)
