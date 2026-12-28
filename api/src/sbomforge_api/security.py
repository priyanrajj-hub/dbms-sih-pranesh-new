"""Security hardening helpers: constant-time auth, zip-slip/bomb/symlink guards, SSRF-safe git URL check, rate limit."""

from __future__ import annotations

import hmac
import ipaddress
import os
import shutil
import socket
import stat
import subprocess
import threading
import time
import zipfile
from collections import deque
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

from fastapi import HTTPException, status

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


class SecurityValidationError(ValueError):
    """Raised when an uploaded archive or git URL violates security policy."""


def verify_api_key(provided: str | None, expected: str) -> None:
    """Constant-time API-key verification (fail closed when server key is unset)."""
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Server API key is not configured (set SBOMFORGE_API_KEY).",
        )
    if not provided or not hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-API-Key header.",
        )


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_forbidden_ip(ip_obj.ipv4_mapped)
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    return bool(isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET)


def validate_public_https_git_url(raw_url: str, *, resolve_dns: bool = True) -> str:
    """Allow only public https:// git URLs with no embedded credentials or private/metadata IPs."""
    url = raw_url.strip()
    if not url or any(ch in url for ch in ("\x00", "\n", "\r", " ")):
        raise SecurityValidationError("Invalid git URL.")
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https":
        raise SecurityValidationError("Only https:// git URLs are permitted.")
    if parsed.username or parsed.password:
        raise SecurityValidationError("Embedded credentials in git URLs are forbidden.")
    host = parsed.hostname
    if not host:
        raise SecurityValidationError("Git URL must include a hostname.")
    if host.lower() in {"localhost", "metadata.google.internal"} or host.lower().endswith(".local"):
        raise SecurityValidationError("Private or internal git hostnames are forbidden.")

    # Direct IP literal check
    try:
        ip_lit = ipaddress.ip_address(host)
    except ValueError:
        ip_lit = None
    if ip_lit is not None:
        if _is_forbidden_ip(ip_lit):
            raise SecurityValidationError(f"Forbidden git IP address: {host}")
        return url

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise SecurityValidationError(f"Could not resolve git host '{host}': {exc}") from exc
        if not infos:
            raise SecurityValidationError(f"Git host '{host}' resolved to no addresses.")
        for info in infos:
            addr = info[4][0]
            try:
                ip_obj = ipaddress.ip_address(addr)
            except ValueError as exc:
                raise SecurityValidationError(f"Invalid resolved address '{addr}'.") from exc
            if _is_forbidden_ip(ip_obj):
                raise SecurityValidationError(f"Git host '{host}' resolves to forbidden address {addr}.")
    return url


def clone_public_repo(url: str, dest: Path, *, timeout_sec: int = 60, resolve_dns: bool = True) -> float:
    """Shallow-clone a validated public HTTPS git repo with hooks, symlinks, and non-HTTPS disabled."""
    clean_url = validate_public_https_git_url(url, resolve_dns=resolve_dns)
    git_exe = shutil.which("git")
    if not git_exe:
        raise RuntimeError("git binary not available on server.")
    env = {
        "PATH": os.environ.get("PATH", ""),
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        "TEMP": os.environ.get("TEMP", ""),
        "TMP": os.environ.get("TMP", ""),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": "https",
    }
    t0 = time.perf_counter()
    res = subprocess.run(  # noqa: S603 - explicit vetted git command with SSRF validation
        [
            git_exe,
            "-c", "protocol.allow=https",
            "-c", "core.symlinks=false",
            "-c", "core.fsmonitor=false",
            "-c", f"core.hooksPath={os.devnull}",
            "clone",
            "--depth", "1",
            "--no-recurse-submodules",
            "--no-tags",
            "--",
            clean_url,
            str(dest),
        ],
        capture_output=True,
        text=True,
        timeout=timeout_sec,
        env=env,
        check=False,
    )
    if res.returncode != 0:
        raise SecurityValidationError(f"git clone failed: {(res.stderr or res.stdout).strip()[:300]}")
    return round((time.perf_counter() - t0) * 1000.0, 2)


def safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    *,
    max_uncompressed_bytes: int,
    max_files: int,
    max_compression_ratio: int,
) -> int:
    """
    Safely extract a zip archive while blocking zip-slip, symlink escape, and zip bombs.

    Returns the number of extracted regular files.
    """
    resolved_dest = dest_dir.resolve(strict=True)
    if not zipfile.is_zipfile(zip_path):
        raise SecurityValidationError("Uploaded file is not a valid ZIP archive.")

    total_declared = 0
    file_count = 0

    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > max_files:
            raise SecurityValidationError(f"Archive exceeds maximum entry count ({len(infos)} > {max_files}).")

        # Pre-flight validation pass before writing any bytes
        for info in infos:
            name = info.filename
            if "\x00" in name:
                raise SecurityValidationError("Archive entry contains null byte.")
            if name.startswith(("/", "\\")):
                raise SecurityValidationError(f"Absolute path forbidden in archive: {name}")
            if len(name) >= 2 and name[1] == ":" and name[0].isalpha():
                raise SecurityValidationError(f"Drive-letter path forbidden in archive: {name}")
            norm_name = name.replace("\\", "/")
            pp = PurePosixPath(norm_name)
            if ".." in pp.parts:
                raise SecurityValidationError(f"Path traversal (zip-slip) forbidden in archive: {name}")

            # Check Unix symlink mode bits
            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode == stat.S_IFLNK:
                raise SecurityValidationError(f"Symlinks are forbidden in uploaded archives: {name}")

            if info.file_size < 0:
                raise SecurityValidationError(f"Invalid entry size in archive: {name}")
            total_declared += info.file_size
            if total_declared > max_uncompressed_bytes:
                raise SecurityValidationError("Archive exceeds maximum uncompressed size limit (possible zip bomb).")
            if info.compress_size > 0 and info.file_size > 1024:
                ratio = info.file_size / info.compress_size
                if ratio > max_compression_ratio:
                    raise SecurityValidationError(
                        f"Archive entry '{name}' exceeds compression ratio limit ({ratio:.1f}:1 > {max_compression_ratio}:1)."
                    )
            elif info.compress_size == 0 and info.file_size > 1024:
                raise SecurityValidationError(f"Suspicious zero-compressed entry in archive: {name}")

        # Actual extraction with streaming byte counter (never trusts ZIP header sizes alone!)
        actual_total = 0
        for info in infos:
            if info.is_dir():
                continue
            target = (resolved_dest / PurePosixPath(info.filename.replace("\\", "/"))).resolve(strict=False)
            try:
                target.relative_to(resolved_dest)
            except ValueError as exc:
                raise SecurityValidationError(f"Extracted path escapes sandbox: {info.filename}") from exc
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, target.open("wb") as out:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    actual_total += len(chunk)
                    if actual_total > max_uncompressed_bytes:
                        raise SecurityValidationError("Extracted payload exceeded byte limit (zip bomb blocked).")
                    out.write(chunk)
            file_count += 1
    return file_count


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter keyed by client IP/API key."""

    def __init__(self, limit_per_minute: int) -> None:
        self.limit = limit_per_minute
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    def allow(self, key: str) -> bool:
        if self.limit <= 0:
            return True
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            q = self._hits.setdefault(key, deque())
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True
