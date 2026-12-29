"""End-to-end API and security hardening tests (auth, zip-slip, symlink, zip bomb, SSRF, rate limit, cleanup)."""

from __future__ import annotations

import io
import shutil
import socket
import stat
import tempfile
import zipfile
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from sbomforge_api.main import create_app
from sbomforge_api.security import (
    SecurityValidationError,
    download_github_repo_zip,
    parse_github_repo_url,
    validate_public_https_git_url,
)
from sbomforge_api.settings import ApiSettings
from sbomforge_core.validate import validate_cyclonedx_json, validate_spdx

TEST_KEY = "test-secret-api-key-123456"


def _make_client(tmp_path: Path, **overrides) -> TestClient:
    cfg = ApiSettings(
        api_key=TEST_KEY,
        database_url=f"sqlite:///{(tmp_path / 'api.db').as_posix()}",
        max_upload_bytes=2 * 1024 * 1024,
        max_uncompressed_bytes=5 * 1024 * 1024,
        max_files=50,
        max_compression_ratio=20,
        rate_limit_per_min=overrides.pop("rate_limit_per_min", 100),
        **overrides,
    )
    return TestClient(create_app(cfg))


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


@pytest.mark.security
def test_api_health_auth_and_headers(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        hr = client.get("/api/v1/health")
        assert hr.status_code == 200
        assert hr.headers["X-Content-Type-Options"] == "nosniff"
        assert hr.headers["X-Frame-Options"] == "DENY"

        # Missing/wrong key -> 401
        assert client.get("/api/v1/scans").status_code == 401
        assert client.get("/api/v1/scans", headers={"X-API-Key": "wrong"}).status_code == 401
        assert client.get("/api/v1/scans", headers={"X-API-Key": TEST_KEY}).status_code == 200


@pytest.mark.security
def test_api_scan_zip_downloads_diff_and_cleanup(tmp_path: Path) -> None:
    z1 = _zip_bytes({
        "proj/pyproject.toml": b'[project]\nname="api-demo"\nversion="0.1.0"\ndependencies=["httpx==0.28.1"]\n',
        "proj/package.json": b'{"name":"web","version":"0.1.0","dependencies":{"lodash":"4.17.20"}}\n',
    })
    z2 = _zip_bytes({
        "proj/pyproject.toml": b'[project]\nname="api-demo"\nversion="0.2.0"\ndependencies=["httpx==0.29.0"]\n',
        "proj/package.json": b'{"name":"web","version":"0.2.0","dependencies":{"lodash":"4.17.21"}}\n',
    })
    headers = {"X-API-Key": TEST_KEY}
    with _make_client(tmp_path) as client:
        r1 = client.post("/api/v1/scans", headers=headers, files={"file": ("v1.zip", z1, "application/zip")})
        assert r1.status_code == 201, r1.text
        id1 = r1.json()["id"]

        r2 = client.post("/api/v1/scans", headers=headers, files={"file": ("v2.zip", z2, "application/zip")})
        assert r2.status_code == 201, r2.text
        id2 = r2.json()["id"]

        # Downloads validate cleanly
        cdx = client.get(f"/api/v1/scans/{id1}/sbom?format=cyclonedx-json", headers=headers)
        assert cdx.status_code == 200
        assert validate_cyclonedx_json(cdx.text, spec_version="1.7").valid is True

        spdx = client.get(f"/api/v1/scans/{id1}/sbom?format=spdx-json", headers=headers)
        assert spdx.status_code == 200
        assert validate_spdx(spdx.text, suffix=".spdx.json").valid is True

        vex = client.get(f"/api/v1/scans/{id1}/sbom?format=vex-json", headers=headers)
        assert vex.status_code == 200
        assert validate_cyclonedx_json(vex.text, spec_version="1.7").valid is True

        # Vuln endpoint reports tri-state honestly when not checked
        vres = client.get(f"/api/v1/scans/{id1}/vulnerabilities", headers=headers)
        assert vres.status_code == 200
        assert vres.json()["checked"] is False

        # Diff by ID detects upgrades
        dres = client.post("/api/v1/diff", headers=headers, json={"old_scan_id": id1, "new_scan_id": id2})
        assert dres.status_code == 200
        assert len(dres.json()["upgraded"]) == 2

        # Ephemeral temp dirs cleaned up
        leftover = list(Path(tempfile.gettempdir()).glob("sbomforge-api-*"))
        assert leftover == []


@pytest.mark.security
def test_api_blocks_zip_slip_symlink_and_zip_bomb(tmp_path: Path) -> None:
    headers = {"X-API-Key": TEST_KEY}
    with _make_client(tmp_path) as client:
        # 1. Zip-slip
        slip = _zip_bytes({"../evil.txt": b"pwned"})
        r_slip = client.post("/api/v1/scans", headers=headers, files={"file": ("slip.zip", slip, "application/zip")})
        assert r_slip.status_code == 400
        assert "zip-slip" in r_slip.text.lower() or "traversal" in r_slip.text.lower()

        # 2. Symlink entry
        sbuf = io.BytesIO()
        with zipfile.ZipFile(sbuf, "w") as zf:
            zi = zipfile.ZipInfo("evil_link")
            zi.create_system = 3  # Unix
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(zi, "/etc/passwd")
        r_sym = client.post("/api/v1/scans", headers=headers, files={"file": ("sym.zip", sbuf.getvalue(), "application/zip")})
        assert r_sym.status_code == 400
        assert "symlink" in r_sym.text.lower()

        # 3. Zip bomb (high compression ratio)
        bomb = _zip_bytes({"big.txt": b"A" * (500 * 1024)})
        r_bomb = client.post("/api/v1/scans", headers=headers, files={"file": ("bomb.zip", bomb, "application/zip")})
        assert r_bomb.status_code == 400
        assert "ratio" in r_bomb.text.lower() or "bomb" in r_bomb.text.lower()


@pytest.mark.security
@pytest.mark.parametrize(
    "bad_url",
    [
        "http://github.com/org/repo.git",
        "file:///etc/passwd",
        "ssh://git@github.com/org/repo.git",
        "https://user:pass@github.com/org/repo.git",
        "https://127.0.0.1/repo.git",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/internal.git",
        "https://192.168.1.5/internal.git",
        "https://100.64.0.1/internal.git",
        "https://[::1]/repo.git",
        "https://[::ffff:127.0.0.1]/repo.git",
        "https://localhost/repo.git",
    ],
)
def test_ssrf_git_url_validation_blocks_unsafe_targets(bad_url: str) -> None:
    with pytest.raises(SecurityValidationError):
        validate_public_https_git_url(bad_url, resolve_dns=False)


@pytest.mark.security
def test_api_rate_limit(tmp_path: Path) -> None:
    headers = {"X-API-Key": TEST_KEY}
    with _make_client(tmp_path, rate_limit_per_min=2) as client:
        assert client.get("/api/v1/scans", headers=headers).status_code == 200
        assert client.get("/api/v1/scans", headers=headers).status_code == 200
        assert client.get("/api/v1/scans", headers=headers).status_code == 429


@pytest.mark.security
def test_github_archive_fallback_and_redirect_ssrf(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert parse_github_repo_url("https://github.com/org/repo.git") == ("org", "repo", None)
    assert parse_github_repo_url("https://github.com/org/repo/tree/main") == ("org", "repo", "main")
    assert parse_github_repo_url("https://gitlab.com/org/repo") is None
    assert parse_github_repo_url("https://github.com/org/../evil") is None

    archive = _zip_bytes({
        "org-repo-abc123/package.json": b'{"name":"gh-demo","version":"1.0.0","dependencies":{"lodash":"4.17.21"}}\n',
    })

    def ok_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "codeload.github.com":
            return httpx.Response(200, content=archive)
        return httpx.Response(404)

    dest = tmp_path / "repo"
    with httpx.Client(transport=httpx.MockTransport(ok_handler), follow_redirects=False) as client:
        ms, meta = download_github_repo_zip(
            "https://github.com/org/repo",
            dest,
            max_download_bytes=2 * 1024 * 1024,
            max_uncompressed_bytes=5 * 1024 * 1024,
            max_files=50,
            max_compression_ratio=20,
            resolve_dns=False,
            http_client=client,
        )
    assert ms >= 0.0
    assert meta["github_fetch_mode"] == "zipball"
    assert (dest / "package.json").is_file()

    # Large zipball (content-length over cap) triggers sparse GitHub Trees + raw fallback skipping binaries
    def sparse_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "codeload.github.com":
            return httpx.Response(200, headers={"content-length": str(99 * 1024 * 1024)}, content=b"")
        if request.url.host == "api.github.com" and "/git/trees/" in request.url.path:
            return httpx.Response(
                200,
                json={
                    "truncated": False,
                    "tree": [
                        {"type": "blob", "path": "models/big.glb", "size": 50_000_000},
                        {"type": "blob", "path": "package.json", "size": 80},
                        {"type": "blob", "path": "../escape.json", "size": 10},
                    ],
                },
            )
        if request.url.host == "raw.githubusercontent.com" and request.url.path.endswith("/package.json"):
            return httpx.Response(200, content=b'{"name":"sparse-demo","version":"1.0.0"}')
        return httpx.Response(404)

    sparse_dest = tmp_path / "repo_sparse"
    with httpx.Client(transport=httpx.MockTransport(sparse_handler), follow_redirects=False) as client:
        _ms2, meta2 = download_github_repo_zip(
            "https://github.com/org/repo",
            sparse_dest,
            max_download_bytes=5 * 1024 * 1024,
            max_uncompressed_bytes=5 * 1024 * 1024,
            max_files=50,
            max_compression_ratio=20,
            resolve_dns=False,
            http_client=client,
        )
    assert meta2["github_fetch_mode"] == "sparse_tree"
    assert meta2["sparse_files_fetched"] == 1
    assert (sparse_dest / "package.json").is_file()
    assert not (sparse_dest / "models" / "big.glb").exists()

    def evil_redirect(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "https://127.0.0.1/secret.zip"})

    with (
        httpx.Client(transport=httpx.MockTransport(evil_redirect), follow_redirects=False) as client,
        pytest.raises(SecurityValidationError),
    ):
        download_github_repo_zip(
            "https://github.com/org/repo",
            tmp_path / "repo_bad",
            max_download_bytes=2 * 1024 * 1024,
            max_uncompressed_bytes=5 * 1024 * 1024,
            max_files=50,
            max_compression_ratio=20,
            resolve_dns=False,
            http_client=client,
        )

    # Without git binary, non-GitHub URLs must return 400 (never unhandled 500)
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    headers = {"X-API-Key": TEST_KEY}
    with _make_client(tmp_path) as client:
        r = client.post("/api/v1/scans", headers=headers, data={"git_url": "https://gitlab.com/org/repo.git"})
        assert r.status_code == 400
        assert "github.com" in r.text.lower()


def test_public_web_mode_disables_key_prompt_and_keeps_rate_limit(tmp_path: Path) -> None:
    app = create_app(
        ApiSettings(
            api_key="",
            auth_required=False,
            database_url=f"sqlite:///{tmp_path / 'pub.db'}",
            rate_limit_per_min=2,
        )
    )
    client = TestClient(app)
    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["auth_required"] is False
    assert client.get("/api/v1/scans").status_code == 200
    assert client.get("/api/v1/scans").status_code == 200
    assert client.get("/api/v1/scans").status_code == 429
