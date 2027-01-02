"""Tests for SQLite WAL / PostgreSQL storage layer, DB API routes, CLI db commands, and Compose YAML."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from typer.testing import CliRunner

from sbomforge_api.main import create_app
from sbomforge_api.settings import ApiSettings
from sbomforge_cli.main import app as cli_app
from sbomforge_core.storage import (
    OsvCacheRecord,
    Storage,
    create_db_engine,
    normalize_db_url,
    redact_db_url,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
TEST_KEY = "test-db-api-key-987654321"


def test_normalize_and_redact_db_urls() -> None:
    assert normalize_db_url("postgres://u:p@db:5432/app") == "postgresql+psycopg://u:p@db:5432/app"
    assert normalize_db_url("postgresql://u:p@db:5432/app") == "postgresql+psycopg://u:p@db:5432/app"
    assert normalize_db_url("postgresql+psycopg2://u:p@db:5432/app") == "postgresql+psycopg2://u:p@db:5432/app"
    assert normalize_db_url("sqlite:///./data/test.db") == "sqlite:///./data/test.db"

    redacted = redact_db_url("postgres://sbomforge:super-secret-pw@db.internal:5432/sbomforge")
    assert "super-secret-pw" not in redacted
    assert "db.internal:5432/sbomforge" in redacted
    assert redacted.startswith("postgresql+psycopg://")

    assert redact_db_url("sqlite:///:memory:") == "sqlite:///:memory:"
    assert redact_db_url("sqlite:///C:/secret/dir/preview.db", mask_sqlite_path=True) == "sqlite:///preview.db"
    assert redact_db_url("not-a-url") == "<invalid-database-url>"


def test_postgres_engine_kwargs_and_no_sqlite_pragmas() -> None:
    fake_engine = MagicMock()
    with (
        patch("sbomforge_core.storage.create_engine", return_value=fake_engine) as mock_ce,
        patch("sbomforge_core.storage.Base.metadata.create_all") as mock_create,
        patch("sbomforge_core.storage.event.listens_for") as mock_listen,
    ):
        create_db_engine("postgres://user:pw@db.local:5432/sbomforge")

    args, kwargs = mock_ce.call_args
    assert args[0] == "postgresql+psycopg://user:pw@db.local:5432/sbomforge"
    assert "connect_args" not in kwargs
    assert kwargs["pool_pre_ping"] is True
    assert kwargs["pool_size"] == 5
    assert kwargs["max_overflow"] == 10
    assert kwargs["pool_recycle"] == 1800
    mock_listen.assert_not_called()
    mock_create.assert_called_once_with(fake_engine)


def test_settings_accepts_database_url_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SBOMFORGE_DATABASE_URL", raising=False)
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@db.example:5432/sbom")
    cfg = ApiSettings()
    assert cfg.database_url == "postgresql://u:p@db.example:5432/sbom"


def test_sqlite_wal_stats_delete_clear_and_integrity_upsert(tmp_path: Path) -> None:
    db_file = tmp_path / "wal_test.db"
    st = Storage(f"sqlite:///{db_file.as_posix()}")
    try:
        assert st.dialect_name == "sqlite"
        with st.engine.connect() as conn:
            mode = conn.execute(text("PRAGMA journal_mode")).scalar()
            assert str(mode).lower() == "wal"

        ok, latency_ms, err = st.ping()
        assert ok is True
        assert err is None
        assert latency_ms >= 0.0

        st.save_scan(
            scan_id="scan-1",
            root_name="alpha",
            root_version="1.0.0",
            source_type="local",
            source_label="alpha",
            duration_ms=12.3,
            component_count=5,
            vuln_count=1,
            incomplete=False,
            policy_passed=False,
            status="completed",
            result_json="{}",
        )
        st.save_scan(
            scan_id="scan-2",
            root_name="beta",
            root_version=None,
            source_type="git",
            source_label="https://github.com/org/beta",
            duration_ms=0.0,
            component_count=0,
            vuln_count=0,
            incomplete=True,
            policy_passed=False,
            status="failed",
            error_message="boom",
            result_json="{}",
        )

        # Insert fresh + stale OSV cache entries
        st.put_osv_cache("purl:pkg:pypi/fresh@1.0.0", {"vulns": []}, modified="2026-01-01")
        st.put_osv_cache("purl:pkg:pypi/stale@0.1.0", {"vulns": []}, modified="2025-01-01")
        with st.session() as sess:
            rec = sess.get(OsvCacheRecord, "purl:pkg:pypi/stale@0.1.0")
            assert rec is not None
            rec.fetched_at = datetime.now(UTC) - timedelta(days=5)
            sess.commit()

        info = st.stats(mask_sqlite_path=True)
        assert info["ok"] is True
        assert info["dialect"] == "sqlite"
        assert info["target"] == "sqlite:///wal_test.db"
        assert info["scans_count"] == 2
        assert info["scans_completed"] == 1
        assert info["scans_failed"] == 1
        assert info["osv_cache_count"] == 2

        # Expired-only clear keeps fresh entry
        assert st.clear_osv_cache(expired_only=True, max_age_sec=86_400) == 1
        assert st.get_osv_cache("purl:pkg:pypi/fresh@1.0.0") is not None
        assert st.get_osv_cache("purl:pkg:pypi/stale@0.1.0") is None
        assert st.clear_osv_cache(expired_only=False) == 1

        # Simulate concurrent insert IntegrityError race on put_osv_cache
        orig_session = st.session
        first = True

        def flaky_session():
            nonlocal first
            s = orig_session()
            if first:
                first = False
                orig_commit = s.commit

                def fail_once():
                    s.commit = orig_commit  # type: ignore[method-assign]
                    # Simulate a winning concurrent thread inserting the row first
                    with orig_session() as winner:
                        winner.add(
                            OsvCacheRecord(
                                cache_key="purl:pkg:pypi/fresh@1.0.0",
                                modified="2026-01-99",
                                payload_json='{"vulns": []}',
                                fetched_at=datetime.now(UTC),
                            )
                        )
                        winner.commit()
                    raise IntegrityError("INSERT", {}, Exception("unique"))

                s.commit = fail_once  # type: ignore[method-assign]
            return s

        with patch.object(st, "session", side_effect=flaky_session):
            st.put_osv_cache("purl:pkg:pypi/fresh@1.0.0", {"vulns": [{"id": "X"}]}, modified="2026-02-02")
        assert st.get_osv_cache("purl:pkg:pypi/fresh@1.0.0") == ({"vulns": [{"id": "X"}]}, "2026-02-02")

        assert st.delete_scan("scan-1") is True
        assert st.delete_scan("scan-1") is False
        assert st.get_scan("scan-1") is None
    finally:
        st.close()


def test_api_db_health_stats_delete_and_clear_cache(tmp_path: Path) -> None:
    cfg = ApiSettings(
        api_key=TEST_KEY,
        auth_required=True,
        database_url=f"sqlite:///{(tmp_path / 'api_db.db').as_posix()}",
        rate_limit_per_min=100,
    )
    app = create_app(cfg)
    headers = {"X-API-Key": TEST_KEY}
    with TestClient(app) as client:
        hr = client.get("/api/v1/health")
        assert hr.status_code == 200
        hdata = hr.json()
        assert hdata["status"] == "ok"
        assert hdata["database"] == "ok"
        assert hdata["database_dialect"] == "sqlite"
        assert isinstance(hdata["database_latency_ms"], (int, float))

        # Auth required on DB endpoints
        assert client.get("/api/v1/db/stats").status_code == 401
        assert client.post("/api/v1/db/osv-cache/clear").status_code == 401
        assert client.delete("/api/v1/scans/missing").status_code == 401

        st_storage: Storage = app.state.storage
        st_storage.save_scan(
            scan_id="del-1",
            root_name="svc",
            root_version="1.0.0",
            source_type="local",
            source_label="svc",
            duration_ms=5.0,
            component_count=1,
            vuln_count=0,
            incomplete=False,
            policy_passed=True,
            result_json="{}",
        )
        st_storage.put_osv_cache("purl:pkg:pypi/requests@2.32.0", {"vulns": []}, modified="2026-01-01")

        stats_r = client.get("/api/v1/db/stats", headers=headers)
        assert stats_r.status_code == 200
        sdata = stats_r.json()
        assert sdata["target"] == "sqlite:///api_db.db"
        assert sdata["scans_count"] == 1
        assert sdata["osv_cache_count"] == 1

        clr_r = client.post("/api/v1/db/osv-cache/clear", headers=headers)
        assert clr_r.status_code == 200
        assert clr_r.json() == {"deleted": 1, "expired_only": False}

        del_r = client.delete("/api/v1/scans/del-1", headers=headers)
        assert del_r.status_code == 200
        assert del_r.json() == {"deleted": True, "id": "del-1"}
        assert client.delete("/api/v1/scans/del-1", headers=headers).status_code == 404

        # Degraded DB health returns HTTP 503
        with patch.object(st_storage, "ping", return_value=(False, 1.2, "OperationalError")):
            deg = client.get("/health")
            assert deg.status_code == 503
            assert deg.json()["status"] == "degraded"
            assert deg.json()["database"] == "error"
            assert deg.json()["database_error"] == "OperationalError"


def test_cli_db_commands(tmp_path: Path) -> None:
    runner = CliRunner()
    db_url = f"sqlite:///{(tmp_path / 'cli.db').as_posix()}"

    r_init = runner.invoke(cli_app, ["db", "init", "--db-url", db_url])
    assert r_init.exit_code == 0, r_init.output
    assert "READY" in r_init.output

    st = Storage(db_url)
    st.put_osv_cache("purl:pkg:pypi/click@8.1.7", {"vulns": []}, modified="2026-01-01")
    st.close()

    r_status = runner.invoke(cli_app, ["db", "status", "--db-url", db_url])
    assert r_status.exit_code == 0, r_status.output
    assert "dialect=sqlite" in r_status.output
    assert "osv_cache=1" in r_status.output

    r_clear = runner.invoke(cli_app, ["db", "clear-cache", "--db-url", db_url])
    assert r_clear.exit_code == 0, r_clear.output
    assert "cleared 1" in r_clear.output


def test_docker_compose_files_valid_and_hardened() -> None:
    base_raw = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    pg_raw = (REPO_ROOT / "docker-compose.postgres.yml").read_text(encoding="utf-8")
    base = yaml.safe_load(base_raw)
    pg = yaml.safe_load(pg_raw)

    assert "api" in base["services"] and "web" in base["services"]
    assert "healthcheck" in base["services"]["api"]
    assert base["services"]["api"]["read_only"] is True
    assert "no-new-privileges:true" in base["services"]["api"]["security_opt"]

    db_svc = pg["services"]["db"]
    assert db_svc["image"].startswith("postgres:17")
    assert "healthcheck" in db_svc
    assert any(str(p).startswith("127.0.0.1:") for p in db_svc["ports"])
    assert "POSTGRES_PASSWORD" in db_svc["environment"]
    assert "postgresql+psycopg://" in pg["services"]["api"]["environment"]["SBOMFORGE_DATABASE_URL"]
    assert pg["services"]["api"]["depends_on"]["db"]["condition"] == "service_healthy"
