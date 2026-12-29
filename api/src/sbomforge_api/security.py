"""Security hardening helpers: constant-time auth, zip-slip/bomb/symlink guards, SSRF-safe git URL check, rate limit."""

from __future__ import annotations

import hmac
import ipaddress
import os
import re
import shutil
import socket
import stat
import subprocess
import tempfile
import threading
import time
import zipfile
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath
from urllib.parse import quote, urljoin, urlparse

import httpx
from fastapi import HTTPException, status

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_GITHUB_HOST_ALLOWLIST = {"github.com", "www.github.com"}
_GITHUB_DOWNLOAD_HOSTS = {"api.github.com", "codeload.github.com", "github.com", "raw.githubusercontent.com"}
_SAFE_GH_SEGMENT = re.compile(r"^[A-Za-z0-9._-]+$")
_SAFE_GH_REF = re.compile(r"^[A-Za-z0-9._/-]+$")
_SPARSE_SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "dist", "build", "__pycache__", ".next", ".turbo"}
_SPARSE_MANIFEST_NAMES = {
    "pyproject.toml",
    "poetry.lock",
    "uv.lock",
    "pipfile.lock",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "pom.xml",
    "gradle.lockfile",
    "build.gradle",
    "build.gradle.kts",
    "go.mod",
    "go.sum",
    "cargo.toml",
    "cargo.lock",
    "packages.lock.json",
    "composer.json",
    "composer.lock",
    "gemfile.lock",
    "conan.lock",
    "vcpkg.json",
    "requirements.lock",
    "sbomforge.yaml",
    "sbomforge.yml",
    "dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "vercel.json",
    "netlify.toml",
    "firebase.json",
    ".firebaserc",
    "firestore.rules",
    "storage.rules",
    "wrangler.toml",
    "fly.toml",
    "render.yaml",
    "railway.toml",
    "app.yaml",
    "procfile",
    "next.config.js",
    "next.config.mjs",
    "next.config.cjs",
    "next.config.ts",
    "tsconfig.json",
    "readme.md",
}
_SPARSE_SOURCE_EXTS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs",
    ".go", ".java", ".c", ".cc", ".cpp", ".h", ".hpp",
    ".rs", ".php", ".rb", ".cs", ".kt", ".kts", ".scala", ".swift",
    ".sh", ".bash", ".sql", ".tf", ".conf", ".toml", ".rules", ".yml", ".yaml",
}
_SPARSE_VENDOR_DIRS = {"vendor", "third_party"}
_SPARSE_MAX_SOURCE_FILES = 150
_SPARSE_MAX_MANIFEST_BYTES = 5 * 1024 * 1024
_SPARSE_MAX_SOURCE_BYTES = 256 * 1024
_SPARSE_MAX_TOTAL_BYTES = 15 * 1024 * 1024


class SecurityValidationError(ValueError):
    """Raised when an uploaded archive or git URL violates security policy."""


class ArchiveTooLargeError(SecurityValidationError):
    """Raised when a remote repository archive exceeds download size limits."""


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


def parse_github_repo_url(raw_url: str) -> tuple[str, str, str | None] | None:
    """Return (owner, repo, ref) for a public https://github.com repository URL, or None."""
    parsed = urlparse(raw_url.strip())
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return None
    if parsed.hostname.lower() not in _GITHUB_HOST_ALLOWLIST:
        return None
    if parsed.port not in (None, 443):
        return None
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        return None
    owner = parts[0]
    repo = parts[1].removesuffix(".git")
    if not owner or not repo or owner in {".", ".."} or repo in {".", ".."}:
        return None
    if not _SAFE_GH_SEGMENT.match(owner) or not _SAFE_GH_SEGMENT.match(repo):
        return None
    ref: str | None = None
    if len(parts) == 2:
        return (owner, repo, None)
    if len(parts) >= 4 and parts[2] == "tree":
        raw_ref = "/".join(parts[3:])
        if ".." in raw_ref.split("/") or not _SAFE_GH_REF.match(raw_ref):
            return None
        ref = raw_ref
        return (owner, repo, ref)
    return None


def _stream_validated_archive(
    start_url: str,
    zip_dest: Path,
    *,
    max_download_bytes: int,
    timeout_sec: int,
    resolve_dns: bool,
    http_client: httpx.Client | None = None,
) -> None:
    """Download an HTTPS zip archive while validating every redirect hop against SSRF rules."""
    headers = {"User-Agent": "sbomforge-api/0.1"}
    current_url = start_url
    owns_client = http_client is None
    client = http_client or httpx.Client(timeout=timeout_sec, follow_redirects=False)
    try:
        for _ in range(4):
            validate_public_https_git_url(current_url, resolve_dns=resolve_dns)
            host = (urlparse(current_url).hostname or "").lower()
            if host not in _GITHUB_DOWNLOAD_HOSTS:
                raise SecurityValidationError(f"Unexpected archive download host: {host}")
            with client.stream("GET", current_url, headers=headers) as resp:
                if resp.status_code in {301, 302, 303, 307, 308}:
                    loc = resp.headers.get("location")
                    if not loc:
                        raise SecurityValidationError("Archive redirect missing Location header.")
                    current_url = urljoin(current_url, loc)
                    continue
                if resp.status_code == 404:
                    raise FileNotFoundError(current_url)
                if resp.status_code >= 400:
                    raise SecurityValidationError(
                        f"Repository archive download failed (HTTP {resp.status_code})."
                    )
                cl = resp.headers.get("content-length")
                if cl and cl.isdigit() and int(cl) > max_download_bytes:
                    raise ArchiveTooLargeError(
                        f"Repository archive exceeds download limit of {max_download_bytes // (1024 * 1024)} MB."
                    )
                total = 0
                with zip_dest.open("wb") as out:
                    for chunk in resp.iter_bytes(chunk_size=65536):
                        total += len(chunk)
                        if total > max_download_bytes:
                            raise ArchiveTooLargeError(
                                f"Repository archive exceeds download limit of {max_download_bytes // (1024 * 1024)} MB."
                            )
                        out.write(chunk)
                return
        raise SecurityValidationError("Too many redirects while downloading repository archive.")
    except httpx.HTTPError as exc:
        raise SecurityValidationError(f"Repository archive request failed: {exc}") from exc
    finally:
        if owns_client:
            client.close()


def _classify_sparse_entry(path: str, size: int) -> int | None:
    """Return priority (0=manifest, 1=vendored, 2=source) or None to skip."""
    if "\x00" in path or path.startswith(("/", "\\")):
        return None
    pp = PurePosixPath(path)
    if ".." in pp.parts or (len(path) >= 2 and path[1] == ":" and path[0].isalpha()):
        return None
    lower_parts = [p.lower() for p in pp.parts[:-1]]
    if any(p in _SPARSE_SKIP_DIRS for p in lower_parts):
        return None
    name_low = pp.name.lower()
    if (
        name_low in _SPARSE_MANIFEST_NAMES
        or (name_low.startswith("requirements") and name_low.endswith((".txt", ".lock")))
        or name_low.startswith("dockerfile.")
        or name_low.endswith(".csproj")
    ):
        return 0 if size <= _SPARSE_MAX_MANIFEST_BYTES else None
    if any(p in _SPARSE_VENDOR_DIRS for p in lower_parts) and size <= 2 * 1024 * 1024:
        return 1
    if pp.suffix.lower() in _SPARSE_SOURCE_EXTS and size <= _SPARSE_MAX_SOURCE_BYTES:
        return 2
    return None


def download_github_sparse_files(
    owner: str,
    repo: str,
    ref: str | None,
    dest: Path,
    *,
    timeout_sec: int = 60,
    resolve_dns: bool = True,
    http_client: httpx.Client | None = None,
) -> tuple[float, dict[str, object]]:
    """Fetch only SBOM-relevant files from a large public GitHub repo via Trees + raw endpoints."""
    t0 = time.perf_counter()
    tree_ref = quote(ref or "HEAD", safe="/")
    tree_url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/{tree_ref}?recursive=1"
    validate_public_https_git_url(tree_url, resolve_dns=resolve_dns)

    owns_client = http_client is None
    client = http_client or httpx.Client(timeout=timeout_sec, follow_redirects=False)
    try:
        headers = {"User-Agent": "sbomforge-api/0.1", "Accept": "application/vnd.github+json"}
        tr = client.get(tree_url, headers=headers)
        if tr.status_code == 404:
            raise SecurityValidationError(f"GitHub repository '{owner}/{repo}' not found or private.")
        if tr.status_code >= 400:
            raise SecurityValidationError(f"GitHub tree API failed (HTTP {tr.status_code}).")
        payload = tr.json()
        entries = payload.get("tree") or []
        truncated = bool(payload.get("truncated"))

        manifests: list[tuple[str, int]] = []
        vendored: list[tuple[str, int]] = []
        sources: list[tuple[str, int]] = []
        for entry in entries:
            if entry.get("type") != "blob":
                continue
            epath = str(entry.get("path") or "")
            esize = int(entry.get("size") or 0)
            prio = _classify_sparse_entry(epath, esize)
            if prio == 0:
                manifests.append((epath, esize))
            elif prio == 1:
                vendored.append((epath, esize))
            elif prio == 2:
                sources.append((epath, esize))

        selected: list[tuple[str, int]] = []
        total_est = 0
        for bucket in (manifests, vendored[:40], sources[:_SPARSE_MAX_SOURCE_FILES]):
            for epath, esize in bucket:
                if total_est + esize > _SPARSE_MAX_TOTAL_BYTES:
                    continue
                selected.append((epath, esize))
                total_est += esize

        dest.mkdir(parents=True, exist_ok=True)
        resolved_dest = dest.resolve(strict=True)
        raw_ref = quote(ref or "HEAD", safe="/")

        def _fetch_one(item: tuple[str, int]) -> bool:
            epath, _ = item
            raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{raw_ref}/{quote(epath, safe='/')}"
            validate_public_https_git_url(raw_url, resolve_dns=resolve_dns)
            if (urlparse(raw_url).hostname or "").lower() != "raw.githubusercontent.com":
                return False
            target = (resolved_dest / PurePosixPath(epath)).resolve(strict=False)
            try:
                target.relative_to(resolved_dest)
            except ValueError:
                return False
            r = client.get(raw_url, headers={"User-Agent": "sbomforge-api/0.1"})
            if r.status_code != 200 or len(r.content) > _SPARSE_MAX_MANIFEST_BYTES:
                return False
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(r.content)
            return True

        fetched = 0
        with ThreadPoolExecutor(max_workers=8) as pool:
            for ok in pool.map(_fetch_one, selected):
                if ok:
                    fetched += 1

        meta: dict[str, object] = {
            "github_fetch_mode": "sparse_tree",
            "sparse_files_fetched": fetched,
            "sparse_source_files_total": len(sources),
            "sparse_tree_truncated": truncated,
        }
        return round((time.perf_counter() - t0) * 1000.0, 2), meta
    except httpx.HTTPError as exc:
        raise SecurityValidationError(f"GitHub sparse fetch failed: {exc}") from exc
    finally:
        if owns_client:
            client.close()


def download_github_repo_zip(
    url: str,
    dest: Path,
    *,
    max_download_bytes: int,
    max_uncompressed_bytes: int,
    max_files: int,
    max_compression_ratio: int,
    timeout_sec: int = 60,
    resolve_dns: bool = True,
    http_client: httpx.Client | None = None,
    fallback_sparse: bool = True,
) -> tuple[float, dict[str, object]]:
    """Download and safely extract a public GitHub repo archive (or sparse SBOM files if >limit)."""
    clean_url = validate_public_https_git_url(url, resolve_dns=resolve_dns)
    gh = parse_github_repo_url(clean_url)
    if gh is None:
        raise SecurityValidationError(
            "git binary is unavailable on this serverless runtime; "
            "pass a public https://github.com/<owner>/<repo> URL or upload a ZIP archive."
        )
    owner, repo, ref = gh
    if ref:
        candidates = [f"https://api.github.com/repos/{owner}/{repo}/zipball/{quote(ref, safe='/')}"]
    else:
        candidates = [
            f"https://codeload.github.com/{owner}/{repo}/zip/HEAD",
            f"https://api.github.com/repos/{owner}/{repo}/zipball",
        ]

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="sbomforge-gh-", dir=str(dest.parent)) as tmp:
        tmp_path = Path(tmp)
        zip_path = tmp_path / "repo.zip"
        downloaded = False
        too_large_exc: ArchiveTooLargeError | None = None
        for candidate in candidates:
            try:
                _stream_validated_archive(
                    candidate,
                    zip_path,
                    max_download_bytes=max_download_bytes,
                    timeout_sec=timeout_sec,
                    resolve_dns=resolve_dns,
                    http_client=http_client,
                )
                downloaded = True
                break
            except ArchiveTooLargeError as exc:
                zip_path.unlink(missing_ok=True)
                too_large_exc = exc
                break
            except FileNotFoundError:
                zip_path.unlink(missing_ok=True)
                continue
        if too_large_exc is not None:
            if fallback_sparse:
                return download_github_sparse_files(
                    owner,
                    repo,
                    ref,
                    dest,
                    timeout_sec=timeout_sec,
                    resolve_dns=resolve_dns,
                    http_client=http_client,
                )
            raise too_large_exc
        if not downloaded:
            raise SecurityValidationError(
                f"GitHub repository '{owner}/{repo}'{f' (ref {ref})' if ref else ''} not found or private."
            )

        extract_root = tmp_path / "extract"
        extract_root.mkdir(parents=True, exist_ok=True)
        safe_extract_zip(
            zip_path,
            extract_root,
            max_uncompressed_bytes=max_uncompressed_bytes,
            max_files=max_files,
            max_compression_ratio=max_compression_ratio,
        )
        children = list(extract_root.iterdir())
        source_dir = children[0] if (len(children) == 1 and children[0].is_dir()) else extract_root
        if dest.exists():
            shutil.rmtree(dest)
        shutil.move(str(source_dir), str(dest))
    return round((time.perf_counter() - t0) * 1000.0, 2), {"github_fetch_mode": "zipball"}


def clone_public_repo(url: str, dest: Path, *, timeout_sec: int = 60, resolve_dns: bool = True) -> float:
    """Shallow-clone a validated public HTTPS git repo with hooks, symlinks, and non-HTTPS disabled."""
    clean_url = validate_public_https_git_url(url, resolve_dns=resolve_dns)
    git_exe = shutil.which("git")
    if not git_exe:
        raise SecurityValidationError("git binary not available on server.")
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
