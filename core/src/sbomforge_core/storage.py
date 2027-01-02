"""SQLAlchemy 2.x storage layer (SQLite WAL default, PostgreSQL via psycopg 3)."""

from __future__ import annotations

import json
import os
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import (
    DateTime,
    Float,
    Integer,
    String,
    Text,
    create_engine,
    delete,
    event,
    func,
    select,
    text,
)
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker
from sqlalchemy.pool import StaticPool

DEFAULT_DB_URL = "sqlite:///./data/sbomforge.db"


class Base(DeclarativeBase):
    pass


class ScanRecord(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    root_name: Mapped[str] = mapped_column(String(255), index=True)
    root_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    source_type: Mapped[str] = mapped_column(String(32))  # zip | git | local
    source_label: Mapped[str] = mapped_column(String(512), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0)
    clone_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    vuln_lookup_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    component_count: Mapped[int] = mapped_column(Integer, default=0)
    vuln_count: Mapped[int] = mapped_column(Integer, default=0)
    incomplete: Mapped[bool] = mapped_column(default=False)
    policy_passed: Mapped[bool] = mapped_column(default=True)
    status: Mapped[str] = mapped_column(String(32), default="completed")
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    result_json: Mapped[str] = mapped_column(Text)


class OsvCacheRecord(Base):
    __tablename__ = "osv_cache"

    cache_key: Mapped[str] = mapped_column(String(512), primary_key=True)  # e.g. purl:<purl> or vuln:<id>
    modified: Mapped[str | None] = mapped_column(String(64), nullable=True)
    payload_json: Mapped[str] = mapped_column(Text)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


def normalize_db_url(raw_url: str) -> str:
    """Normalize PostgreSQL PaaS URLs to SQLAlchemy psycopg 3 dialect."""
    url = raw_url.strip()
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://") :]
    return url


def redact_db_url(raw_url: str, *, mask_sqlite_path: bool = False) -> str:
    """Return a credential-free display string for a SQLAlchemy database URL."""
    norm = normalize_db_url(raw_url)
    try:
        parsed = make_url(norm)
    except Exception:
        return "<invalid-database-url>"
    if parsed.get_backend_name() == "sqlite":
        db_name = parsed.database or ""
        if db_name == ":memory:" or not db_name:
            return "sqlite:///:memory:"
        if mask_sqlite_path:
            return f"sqlite:///{Path(db_name).name}"
    return parsed.render_as_string(hide_password=True)


def _ensure_sqlite_parent(db_url: str) -> None:
    if db_url.startswith("sqlite:///") and not db_url.startswith("sqlite:///:memory:"):
        raw_path = db_url[len("sqlite:///") :]
        parent = Path(raw_path).parent
        parent.mkdir(parents=True, exist_ok=True)


def create_db_engine(db_url: str | None = None) -> Engine:
    raw = db_url or os.environ.get("SBOMFORGE_DATABASE_URL") or os.environ.get("DATABASE_URL") or DEFAULT_DB_URL
    url = normalize_db_url(raw)
    _ensure_sqlite_parent(url)
    kwargs: dict[str, Any] = {"future": True}
    is_sqlite = url.startswith("sqlite:")
    is_memory = is_sqlite and ":memory:" in url
    if is_sqlite:
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 10}
        if is_memory:
            kwargs["poolclass"] = StaticPool
    else:
        kwargs["pool_pre_ping"] = True
        kwargs["pool_size"] = 5
        kwargs["max_overflow"] = 10
        kwargs["pool_recycle"] = 1800

    engine = create_engine(url, **kwargs)
    if is_sqlite and not is_memory:

        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_conn: Any, _conn_rec: Any) -> None:
            cur = dbapi_conn.cursor()
            try:
                cur.execute("PRAGMA journal_mode=WAL")
                cur.execute("PRAGMA synchronous=NORMAL")
                cur.execute("PRAGMA busy_timeout=5000")
                cur.execute("PRAGMA foreign_keys=ON")
            finally:
                cur.close()

    Base.metadata.create_all(engine)
    return engine


class Storage:
    """Thin session wrapper for scan history and OSV caching."""

    def __init__(self, db_url: str | None = None) -> None:
        raw = db_url or os.environ.get("SBOMFORGE_DATABASE_URL") or os.environ.get("DATABASE_URL") or DEFAULT_DB_URL
        self.db_url = normalize_db_url(raw)
        self.engine = create_db_engine(self.db_url)
        self._session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)

    @property
    def dialect_name(self) -> str:
        return self.engine.dialect.name

    @property
    def redacted_url(self) -> str:
        return redact_db_url(self.db_url)

    def ensure_schema(self) -> None:
        Base.metadata.create_all(self.engine)

    def session(self) -> Session:
        return self._session_factory()

    def ping(self) -> tuple[bool, float, str | None]:
        t0 = time.perf_counter()
        try:
            with self.engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return True, round((time.perf_counter() - t0) * 1000.0, 2), None
        except Exception as exc:
            return False, round((time.perf_counter() - t0) * 1000.0, 2), type(exc).__name__

    def stats(self, *, mask_sqlite_path: bool = False) -> dict[str, Any]:
        ok, latency_ms, err = self.ping()
        payload: dict[str, Any] = {
            "ok": ok,
            "dialect": self.dialect_name,
            "target": redact_db_url(self.db_url, mask_sqlite_path=mask_sqlite_path),
            "latency_ms": latency_ms,
            "error": err,
            "scans_count": 0,
            "scans_completed": 0,
            "scans_failed": 0,
            "osv_cache_count": 0,
            "pool_size": None,
        }
        if not ok:
            return payload
        pool = getattr(self.engine, "pool", None)
        if self.dialect_name != "sqlite" and pool is not None and hasattr(pool, "size"):
            try:
                payload["pool_size"] = int(pool.size())
            except Exception:
                payload["pool_size"] = None
        try:
            with self.session() as sess:
                payload["scans_count"] = int(sess.scalar(select(func.count()).select_from(ScanRecord)) or 0)
                payload["scans_completed"] = int(
                    sess.scalar(select(func.count()).select_from(ScanRecord).where(ScanRecord.status == "completed")) or 0
                )
                payload["scans_failed"] = int(
                    sess.scalar(select(func.count()).select_from(ScanRecord).where(ScanRecord.status == "failed")) or 0
                )
                payload["osv_cache_count"] = int(sess.scalar(select(func.count()).select_from(OsvCacheRecord)) or 0)
        except Exception as exc:
            payload["ok"] = False
            payload["error"] = type(exc).__name__
        return payload

    def get_osv_cache(self, cache_key: str, max_age_sec: int | None = None) -> tuple[dict[str, Any], str | None] | None:
        with self.session() as sess:
            rec = sess.get(OsvCacheRecord, cache_key)
            if rec is None:
                return None
            if max_age_sec is not None:
                fetched = rec.fetched_at
                if fetched.tzinfo is None:
                    fetched = fetched.replace(tzinfo=UTC)
                age = (datetime.now(UTC) - fetched).total_seconds()
                if age > max_age_sec:
                    return None
            return json.loads(rec.payload_json), rec.modified

    def put_osv_cache(self, cache_key: str, payload: dict[str, Any], modified: str | None = None) -> None:
        now = datetime.now(UTC)
        encoded = json.dumps(payload)
        with self.session() as sess:
            existing = sess.get(OsvCacheRecord, cache_key)
            if existing is None:
                sess.add(OsvCacheRecord(cache_key=cache_key, modified=modified, payload_json=encoded, fetched_at=now))
                try:
                    sess.commit()
                    return
                except IntegrityError:
                    sess.rollback()
                    existing = sess.get(OsvCacheRecord, cache_key)
            if existing is not None:
                existing.modified = modified
                existing.payload_json = encoded
                existing.fetched_at = now
                sess.commit()

    def clear_osv_cache(self, *, expired_only: bool = False, max_age_sec: int = 86_400) -> int:
        with self.session() as sess:
            if expired_only:
                cutoff = datetime.now(UTC) - timedelta(seconds=max(0, max_age_sec))
                stmt = delete(OsvCacheRecord).where(OsvCacheRecord.fetched_at < cutoff)
            else:
                stmt = delete(OsvCacheRecord)
            res = sess.execute(stmt)
            sess.commit()
            return int(res.rowcount or 0)

    def save_scan(
        self,
        *,
        scan_id: str,
        root_name: str,
        root_version: str | None,
        source_type: str,
        source_label: str,
        duration_ms: float,
        component_count: int,
        vuln_count: int,
        incomplete: bool,
        policy_passed: bool,
        result_json: str,
        status: str = "completed",
        clone_ms: float | None = None,
        vuln_lookup_ms: float | None = None,
        error_message: str | None = None,
    ) -> ScanRecord:
        with self.session() as sess:
            rec = sess.get(ScanRecord, scan_id)
            now = datetime.now(UTC)
            if rec is None:
                rec = ScanRecord(
                    id=scan_id,
                    root_name=root_name,
                    root_version=root_version,
                    source_type=source_type,
                    source_label=source_label,
                    created_at=now,
                    duration_ms=duration_ms,
                    clone_ms=clone_ms,
                    vuln_lookup_ms=vuln_lookup_ms,
                    component_count=component_count,
                    vuln_count=vuln_count,
                    incomplete=incomplete,
                    policy_passed=policy_passed,
                    status=status,
                    error_message=error_message,
                    result_json=result_json,
                )
                sess.add(rec)
                try:
                    sess.commit()
                    return rec
                except IntegrityError:
                    sess.rollback()
                    rec = sess.get(ScanRecord, scan_id)
            if rec is not None:
                rec.root_name = root_name
                rec.root_version = root_version
                rec.duration_ms = duration_ms
                rec.clone_ms = clone_ms
                rec.vuln_lookup_ms = vuln_lookup_ms
                rec.component_count = component_count
                rec.vuln_count = vuln_count
                rec.incomplete = incomplete
                rec.policy_passed = policy_passed
                rec.status = status
                rec.error_message = error_message
                rec.result_json = result_json
                sess.commit()
            return rec  # type: ignore[return-value]

    def list_scans(self, limit: int = 100) -> list[ScanRecord]:
        with self.session() as sess:
            stmt = select(ScanRecord).order_by(ScanRecord.created_at.desc()).limit(limit)
            return list(sess.scalars(stmt).all())

    def get_scan(self, scan_id: str) -> ScanRecord | None:
        with self.session() as sess:
            return sess.get(ScanRecord, scan_id)

    def delete_scan(self, scan_id: str) -> bool:
        with self.session() as sess:
            rec = sess.get(ScanRecord, scan_id)
            if rec is None:
                return False
            sess.delete(rec)
            sess.commit()
            return True

    def close(self) -> None:
        self.engine.dispose()
