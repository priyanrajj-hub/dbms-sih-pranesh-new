"""SQLAlchemy 2.x storage layer (SQLite default, PostgreSQL-replaceable via DATABASE_URL)."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import DateTime, Float, Integer, String, Text, create_engine, select
from sqlalchemy.engine import Engine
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


def _ensure_sqlite_parent(db_url: str) -> None:
    if db_url.startswith("sqlite:///") and not db_url.startswith("sqlite:///:memory:"):
        raw_path = db_url[len("sqlite:///") :]
        parent = Path(raw_path).parent
        parent.mkdir(parents=True, exist_ok=True)


def create_db_engine(db_url: str | None = None) -> Engine:
    url = db_url or os.environ.get("SBOMFORGE_DATABASE_URL") or DEFAULT_DB_URL
    _ensure_sqlite_parent(url)
    kwargs: dict[str, Any] = {"future": True}
    if url.startswith("sqlite:"):
        kwargs["connect_args"] = {"check_same_thread": False}
        if ":memory:" in url:
            kwargs["poolclass"] = StaticPool
    engine = create_engine(url, **kwargs)
    Base.metadata.create_all(engine)
    return engine


class Storage:
    """Thin session wrapper for scan history and OSV caching."""

    def __init__(self, db_url: str | None = None) -> None:
        self.engine = create_db_engine(db_url)
        self._session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)

    def session(self) -> Session:
        return self._session_factory()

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
        with self.session() as sess:
            existing = sess.get(OsvCacheRecord, cache_key)
            encoded = json.dumps(payload)
            if existing is None:
                sess.add(OsvCacheRecord(cache_key=cache_key, modified=modified, payload_json=encoded, fetched_at=now))
            else:
                existing.modified = modified
                existing.payload_json = encoded
                existing.fetched_at = now
            sess.commit()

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
            else:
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
            return rec

    def list_scans(self, limit: int = 100) -> list[ScanRecord]:
        with self.session() as sess:
            stmt = select(ScanRecord).order_by(ScanRecord.created_at.desc()).limit(limit)
            return list(sess.scalars(stmt).all())

    def get_scan(self, scan_id: str) -> ScanRecord | None:
        with self.session() as sess:
            return sess.get(ScanRecord, scan_id)

    def close(self) -> None:
        self.engine.dispose()
