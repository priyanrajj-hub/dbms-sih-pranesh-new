"""FastAPI REST service (versioned /api/v1) for SBOMForge."""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeout
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import (
    Depends,
    FastAPI,
    File,
    Form,
    Header,
    HTTPException,
    Query,
    Request,
    UploadFile,
    status,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, Response, StreamingResponse
from pydantic import BaseModel

from sbomforge_api.security import (
    SecurityValidationError,
    SlidingWindowRateLimiter,
    clone_public_repo,
    download_github_repo_zip,
    safe_extract_zip,
    validate_public_https_git_url,
    verify_api_key,
)
from sbomforge_api.settings import ApiSettings
from sbomforge_core import __version__
from sbomforge_core.ai_hub import (
    ChatMessage,
    build_scan_dossier,
    draft_finding_patch,
    fetch_ai_catalog,
    run_ai_consensus_council,
    run_grounded_ai_chat,
)
from sbomforge_core.ai_triage import list_ollama_models, run_ai_triage, triage_web_findings
from sbomforge_core.bounty_ai import run_weighted_bounty_triage
from sbomforge_core.code_audit import format_code_excerpt, run_code_audit
from sbomforge_core.diff import diff_sbom_contents, diff_scan_results
from sbomforge_core.emit.cyclonedx import emit_cyclonedx, emit_cyclonedx_vex
from sbomforge_core.emit.disclosure import emit_disclosure_markdown
from sbomforge_core.emit.reports import emit_csv, emit_html
from sbomforge_core.emit.sarif import emit_sarif
from sbomforge_core.emit.spdx import emit_spdx
from sbomforge_core.full_review import (
    FullReviewReport,
    correlate_web_and_repo,
    discover_github_repos,
    enrich_full_review_coverage,
    run_cybersecurity_ai_review,
    summarize_repo_for_review,
)
from sbomforge_core.models import ScanResult, Severity
from sbomforge_core.scanner import scan_project
from sbomforge_core.storage import Storage
from sbomforge_core.web_audit import (
    detect_browser_runtime,
    emit_web_audit_html,
    run_passive_web_audit,
)
from sbomforge_core.web_deep import emit_web_audit_sarif
from sbomforge_core.web_lighthouse import parse_lighthouse_json

_STARTED_AT = time.monotonic()


class DiffByIdRequest(BaseModel):
    old_scan_id: str
    new_scan_id: str


class AiTriageRequest(BaseModel):
    provider: str | None = None
    base_url: str | None = None
    model: str | None = None


class ConsensusRequest(BaseModel):
    models: list[str]


class ChatRequest(BaseModel):
    messages: list[ChatMessage]
    model: str | None = None


class PatchRequest(BaseModel):
    finding_id: str
    model: str | None = None


class WebChatRequest(BaseModel):
    report: dict[str, Any]
    messages: list[ChatMessage]
    model: str | None = None


def _compact_web_dossier(raw_report: dict[str, Any]) -> dict[str, Any]:
    insights = raw_report.get("insights") if isinstance(raw_report.get("insights"), dict) else {}
    tls = raw_report.get("tls") if isinstance(raw_report.get("tls"), dict) else {}
    findings = raw_report.get("findings") if isinstance(raw_report.get("findings"), list) else []
    bundles = raw_report.get("js_bundles") if isinstance(raw_report.get("js_bundles"), list) else []
    libs = raw_report.get("detected_libs") if isinstance(raw_report.get("detected_libs"), list) else []
    tech = raw_report.get("tech_stack") if isinstance(raw_report.get("tech_stack"), list) else []
    headers = raw_report.get("headers") if isinstance(raw_report.get("headers"), list) else []
    csp = raw_report.get("csp_directives") if isinstance(raw_report.get("csp_directives"), list) else []
    return {
        "url": str(raw_report.get("final_url") or raw_report.get("url") or "")[:300],
        "status_code": raw_report.get("status_code"),
        "grade": insights.get("grade"),
        "score": insights.get("score"),
        "deductions": (insights.get("deductions") or [])[:12],
        "tls": {
            "protocol": tls.get("protocol"),
            "cipher": tls.get("cipher"),
            "days_remaining": tls.get("days_remaining"),
            "error": tls.get("error"),
        },
        "headers_failed": [
            {"header": h.get("header"), "status": h.get("status"), "detail": str(h.get("detail") or "")[:140]}
            for h in headers
            if isinstance(h, dict) and h.get("status") != "pass"
        ][:12],
        "csp_directive_count": len(csp),
        "csp_issues": [
            {"directive": d.get("directive"), "issues": d.get("issues")}
            for d in csp
            if isinstance(d, dict) and d.get("issues")
        ][:10],
        "tech_stack": [t.get("name") for t in tech if isinstance(t, dict) and t.get("name")][:15],
        "detected_libs": [
            {
                "name": lb.get("name"),
                "version": lb.get("version"),
                "vuln_count": lb.get("vuln_count"),
                "vuln_ids": (lb.get("vuln_ids") or [])[:5],
            }
            for lb in libs
            if isinstance(lb, dict)
        ][:15],
        "js_bundles": [
            {
                "url": str(b.get("url") or "")[:200],
                "size_bytes": b.get("size_bytes"),
                "sinks_found": (b.get("sinks_found") or [])[:8],
                "secrets_redacted": b.get("secrets_redacted"),
                "source_map_hint": b.get("source_map_hint"),
                "api_endpoints_sample": (b.get("api_endpoints") or [])[:8],
            }
            for b in bundles
            if isinstance(b, dict)
        ][:8],
        "console_errors": len(raw_report.get("console_errors") or []),
        "console_warnings": len(raw_report.get("console_warnings") or []),
        "page_errors": len(raw_report.get("page_errors") or []),
        "failed_requests": len(raw_report.get("failed_requests") or []),
        "mixed_content": len(raw_report.get("mixed_content_requests") or []),
        "broken_images": len(raw_report.get("broken_images") or []),
        "redirect_hops": len(raw_report.get("redirect_chain") or []),
        "transport": raw_report.get("transport"),
        "perf": raw_report.get("perf"),
        "diagnostics": (raw_report.get("diagnostics") or [])[:20],
        "broken_assets": [
            a for a in (raw_report.get("asset_checks") or []) if isinstance(a, dict) and not a.get("ok")
        ][:12],
        "findings": [
            {
                "rule_id": f.get("rule_id"),
                "severity": f.get("severity"),
                "title": str(f.get("title") or "")[:140],
                "cwe": f.get("cwe"),
                "remediation": str(f.get("remediation") or "")[:200],
            }
            for f in findings[:15]
            if isinstance(f, dict)
        ],
    }


class WebAuditRequest(BaseModel):
    url: str
    use_browser: bool = True
    deep_inspect: bool = True
    check_lib_vulns: bool = True
    ai_triage: bool = False
    model: str | None = None
    report_format: str = "json"  # json | html | sarif


class FullReviewRequest(BaseModel):
    url: str
    repo_url: str | None = None
    auto_discover_repo: bool = True
    use_browser: bool = True
    check_vulns: bool = True
    run_ai: bool = True
    models: list[str] = []


class BountyTriageRequest(BaseModel):
    review: dict[str, Any]
    models: list[str] | None = None


class CodeAuditRequest(BaseModel):
    code: str
    filename: str = ""
    language: str = "auto"
    run_ai: bool = False
    model: str | None = None


class ProgressBus:
    """In-memory scan stage event history for SSE streaming."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._events: dict[str, list[dict[str, str]]] = {}

    def push(self, scan_id: str, stage: str, message: str) -> None:
        with self._lock:
            self._events.setdefault(scan_id, []).append({"stage": stage, "message": message})

    def list_from(self, scan_id: str, idx: int) -> list[dict[str, str]]:
        with self._lock:
            evs = self._events.get(scan_id, [])
            return list(evs[idx:])


def create_app(settings_override: ApiSettings | None = None) -> FastAPI:
    settings = settings_override or ApiSettings()
    storage = Storage(settings.database_url)
    limiter = SlidingWindowRateLimiter(settings.rate_limit_per_min)
    bus = ProgressBus()
    executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="sbomforge-scan")

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        executor.shutdown(wait=False)
        storage.close()

    app = FastAPI(
        title="SBOMForge API",
        version=__version__,
        description="Versioned REST API for generating, validating, diffing, and auditing polyglot & in-house SBOMs.",
        openapi_url="/api/v1/openapi.json",
        docs_url="/api/docs",
        redoc_url="/api/redoc",
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.storage = storage

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "X-API-Key"],
    )

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def require_auth(
        request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> str:
        if settings.auth_required:
            verify_api_key(x_api_key, settings.api_key)
            client_id = (request.client.host if request.client else "unknown") + ":" + (x_api_key or "")[:8]
        else:
            client_id = (request.client.host if request.client else "unknown") + ":public"
        if not limiter.allow(client_id):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Retry shortly.",
            )
        return client_id

    def _run_scan_job(
        scan_id: str,
        *,
        source_type: str,
        source_label: str,
        zip_temp_file: Path | None,
        git_url: str | None,
        run_sast: bool,
        deep_ai: bool,
        ai_model: str | None,
        check_vulns: bool,
        offline: bool,
        fail_on: Severity | None,
    ) -> dict[str, Any]:
        tmp_dir = Path(tempfile.mkdtemp(prefix="sbomforge-api-"))
        clone_ms: float | None = None
        fetch_meta: dict[str, object] = {}
        try:
            bus.push(scan_id, "prepare", "Preparing isolated temporary workspace")
            if source_type == "zip" and zip_temp_file is not None:
                extract_root = tmp_dir / "src"
                extract_root.mkdir(parents=True, exist_ok=True)
                bus.push(scan_id, "extract", "Validating and extracting archive")
                safe_extract_zip(
                    zip_temp_file,
                    extract_root,
                    max_uncompressed_bytes=settings.max_uncompressed_bytes,
                    max_files=settings.max_files,
                    max_compression_ratio=settings.max_compression_ratio,
                )
                # If archive contains a single top-level wrapper folder, scan inside it cleanly
                children = [p for p in extract_root.iterdir()]
                target = children[0] if (len(children) == 1 and children[0].is_dir()) else extract_root
            elif source_type == "git" and git_url is not None:
                slug = git_url.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
                safe_slug = re.sub(r"[^A-Za-z0-9._-]+", "-", slug).strip(".-") or "repo"
                target = tmp_dir / safe_slug
                if shutil.which("git"):
                    bus.push(scan_id, "clone", "Cloning validated public HTTPS repository")
                    clone_ms = clone_public_repo(git_url, target, timeout_sec=settings.git_timeout_sec)
                else:
                    bus.push(scan_id, "clone", "Fetching public GitHub repository over HTTPS")
                    clone_ms, fetch_meta = download_github_repo_zip(
                        git_url,
                        target,
                        max_download_bytes=max(settings.max_upload_bytes, 25 * 1024 * 1024),
                        max_uncompressed_bytes=settings.max_uncompressed_bytes,
                        max_files=settings.max_files,
                        max_compression_ratio=settings.max_compression_ratio,
                        timeout_sec=settings.git_timeout_sec,
                    )
            else:
                raise SecurityValidationError("Missing scan source.")

            # HARD RULE: deep=False on all API scans (never execute uploaded code)
            ai_cfg = None
            if deep_ai and settings.ai_provider and settings.ai_url and (ai_model or settings.ai_model):
                ai_cfg = {
                    "provider": settings.ai_provider,
                    "base_url": settings.ai_url,
                    "model": (ai_model or settings.ai_model).strip(),
                    "api_key": settings.ai_api_key,
                }
            result = scan_project(
                target,
                deep=False,
                enable_inhouse=True,
                run_sast=run_sast,
                deep_ai=bool(ai_cfg),
                ai_config=ai_cfg,
                check_vulns=check_vulns,
                offline=offline,
                fail_on=fail_on,
                storage=storage if check_vulns else None,
                progress=lambda st, msg: bus.push(scan_id, st, msg),
            )
            result.metadata.root_path = source_label
            if clone_ms is not None:
                result.metadata.extra["clone_ms"] = clone_ms
            if fetch_meta:
                result.metadata.extra.update(fetch_meta)
            vuln_ms = result.metadata.extra.get("vuln_lookup_ms")

            storage.save_scan(
                scan_id=scan_id,
                root_name=result.metadata.root_name,
                root_version=result.metadata.root_version,
                source_type=source_type,
                source_label=source_label,
                duration_ms=result.metadata.duration_ms,
                clone_ms=clone_ms,
                vuln_lookup_ms=float(vuln_ms) if isinstance(vuln_ms, (int, float)) else None,
                component_count=len(result.components),
                vuln_count=len(result.vulnerabilities.findings),
                incomplete=result.metadata.incomplete,
                policy_passed=result.policy.passed,
                status="completed",
                result_json=result.model_dump_json(),
            )
            bus.push(scan_id, "completed", f"Scan complete: {len(result.components)} components")
            return {
                "id": scan_id,
                "status": "completed",
                "root_name": result.metadata.root_name,
                "component_count": len(result.components),
                "vuln_count": len(result.vulnerabilities.findings),
                "security_count": len(result.security.findings),
                "incomplete": result.metadata.incomplete,
                "policy_passed": result.policy.passed,
                "duration_ms": result.metadata.duration_ms,
            }
        except Exception as exc:
            bus.push(scan_id, "failed", str(exc))
            storage.save_scan(
                scan_id=scan_id,
                root_name=source_label[:120] or "failed-scan",
                root_version=None,
                source_type=source_type,
                source_label=source_label,
                duration_ms=0.0,
                clone_ms=clone_ms,
                component_count=0,
                vuln_count=0,
                incomplete=True,
                policy_passed=False,
                status="failed",
                error_message=str(exc),
                result_json="{}",
            )
            raise
        finally:
            if zip_temp_file is not None:
                zip_temp_file.unlink(missing_ok=True)
            shutil.rmtree(tmp_dir, ignore_errors=True)

    @app.get("/health", tags=["health"])
    @app.get("/api/v1/health", tags=["health"])
    def health() -> JSONResponse:
        browser_ok, browser_engine, _ = detect_browser_runtime()
        db_ok, db_latency_ms, db_err = storage.ping()
        payload = {
            "status": "ok" if db_ok else "degraded",
            "version": __version__,
            "uptime_sec": round(time.monotonic() - _STARTED_AT, 1),
            "database": "ok" if db_ok else "error",
            "database_dialect": storage.dialect_name,
            "database_latency_ms": db_latency_ms,
            "database_error": db_err,
            "serverless": bool(os.environ.get("VERCEL")),
            "git_available": shutil.which("git") is not None,
            "git_archive_fallback": True,
            "ai_configured": bool(settings.ai_provider and settings.ai_url and settings.ai_model),
            "ai_provider": settings.ai_provider or None,
            "ai_model": settings.ai_model or None,
            "browser_available": browser_ok,
            "browser_engine": browser_engine,
            "lighthouse_available": shutil.which("lighthouse") is not None,
            "auth_required": settings.auth_required,
        }
        return JSONResponse(
            content=payload,
            status_code=status.HTTP_200_OK if db_ok else status.HTTP_503_SERVICE_UNAVAILABLE,
        )

    @app.get("/api/v1/db/stats", tags=["health"], dependencies=[Depends(require_auth)])
    def db_stats() -> dict[str, Any]:
        return storage.stats(mask_sqlite_path=True)

    @app.post("/api/v1/db/osv-cache/clear", tags=["health"], dependencies=[Depends(require_auth)])
    def db_clear_osv_cache(expired_only: bool = Query(default=False)) -> dict[str, Any]:
        deleted = storage.clear_osv_cache(
            expired_only=expired_only,
            max_age_sec=settings.osv_cache_ttl_sec,
        )
        return {"deleted": deleted, "expired_only": expired_only}

    @app.get("/api/v1/ai/models", tags=["security"], dependencies=[Depends(require_auth)])
    def ai_models() -> dict[str, Any]:
        prov = settings.ai_provider.strip().lower()
        models: list[str] = []
        if prov == "ollama" and settings.ai_url:
            models = list_ollama_models(settings.ai_url)
        elif settings.ai_model:
            models = [settings.ai_model]
        return {
            "provider": prov or None,
            "default_model": settings.ai_model or None,
            "models": models,
        }

    @app.get("/api/v1/ai/catalog", tags=["security"], dependencies=[Depends(require_auth)])
    def ai_catalog() -> dict[str, Any]:
        return fetch_ai_catalog(
            provider=settings.ai_provider,
            base_url=settings.ai_url,
            default_model=settings.ai_model,
        ).model_dump(mode="json")

    @app.post("/api/v1/scans", tags=["scans"], dependencies=[Depends(require_auth)])
    async def create_scan(
        file: UploadFile | None = File(default=None),  # noqa: B008
        git_url: str | None = Form(default=None),
        run_sast: bool = Form(default=True),
        deep_ai: bool = Form(default=False),
        ai_model: str | None = Form(default=None),
        check_vulns: bool = Form(default=False),
        offline: bool = Form(default=False),
        fail_on: Severity | None = Form(default=None),  # noqa: B008
        async_scan: bool = Form(default=False),
    ) -> Response:
        if (file is None and not git_url) or (file is not None and git_url):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Provide either a ZIP 'file' upload or a public https 'git_url' (not both).",
            )

        scan_id = uuid.uuid4().hex
        zip_temp_file: Path | None = None
        if file is not None:
            source_type = "zip"
            source_label = (file.filename or "upload.zip")[:255]
            fd, raw_tmp = tempfile.mkstemp(prefix="sbomforge-up-", suffix=".zip")
            zip_temp_file = Path(raw_tmp)
            total_written = 0
            try:
                with open(fd, "wb") as out:
                    while True:
                        chunk = await file.read(65536)
                        if not chunk:
                            break
                        total_written += len(chunk)
                        if total_written > settings.max_upload_bytes:
                            raise HTTPException(
                                status_code=status.HTTP_413_CONTENT_ENTITY_TOO_LARGE,
                                detail=f"Upload exceeds limit of {settings.max_upload_bytes // (1024 * 1024)} MB.",
                            )
                        out.write(chunk)
            except Exception:
                zip_temp_file.unlink(missing_ok=True)
                raise
        else:
            source_type = "git"
            source_label = (git_url or "").strip()

        storage.save_scan(
            scan_id=scan_id,
            root_name=source_label[:120] or "pending",
            root_version=None,
            source_type=source_type,
            source_label=source_label,
            duration_ms=0.0,
            component_count=0,
            vuln_count=0,
            incomplete=False,
            policy_passed=True,
            status="running",
            result_json="{}",
        )
        bus.push(scan_id, "queued", "Scan accepted")

        fut = executor.submit(
            _run_scan_job,
            scan_id,
            source_type=source_type,
            source_label=source_label,
            zip_temp_file=zip_temp_file,
            git_url=git_url,
            run_sast=run_sast,
            deep_ai=deep_ai,
            ai_model=ai_model,
            check_vulns=check_vulns,
            offline=offline,
            fail_on=fail_on,
        )

        if async_scan:
            return JSONResponse(status_code=status.HTTP_202_ACCEPTED, content={"id": scan_id, "status": "running"})

        try:
            summary = await asyncio.get_running_loop().run_in_executor(
                None,
                lambda: fut.result(timeout=settings.scan_timeout_sec),
            )
            return JSONResponse(status_code=status.HTTP_201_CREATED, content=summary)
        except FuturesTimeout as exc:
            raise HTTPException(
                status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                detail=f"Scan timed out after {settings.scan_timeout_sec}s.",
            ) from exc
        except SecurityValidationError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    @app.get("/api/v1/scans", tags=["scans"], dependencies=[Depends(require_auth)])
    def list_scans(
        limit: int = Query(default=100, ge=1, le=500),
    ) -> list[dict[str, Any]]:
        recs = storage.list_scans(limit=limit)
        return [
            {
                "id": r.id,
                "root_name": r.root_name,
                "root_version": r.root_version,
                "source_type": r.source_type,
                "source_label": r.source_label,
                "created_at": r.created_at.isoformat(),
                "duration_ms": r.duration_ms,
                "clone_ms": r.clone_ms,
                "vuln_lookup_ms": r.vuln_lookup_ms,
                "component_count": r.component_count,
                "vuln_count": r.vuln_count,
                "incomplete": r.incomplete,
                "policy_passed": r.policy_passed,
                "status": r.status,
                "error_message": r.error_message,
            }
            for r in recs
        ]

    @app.get("/api/v1/scans/{scan_id}", tags=["scans"], dependencies=[Depends(require_auth)])
    def get_scan(scan_id: str) -> dict[str, Any]:
        rec = storage.get_scan(scan_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="Scan not found.")
        if rec.status != "completed":
            return {"id": rec.id, "status": rec.status, "error_message": rec.error_message}
        data = json.loads(rec.result_json)
        data["id"] = rec.id
        data["status"] = rec.status
        data["source_type"] = rec.source_type
        data["source_label"] = rec.source_label
        data["created_at"] = rec.created_at.isoformat()
        return data

    @app.delete("/api/v1/scans/{scan_id}", tags=["scans"], dependencies=[Depends(require_auth)])
    def delete_scan(scan_id: str) -> dict[str, Any]:
        if not storage.delete_scan(scan_id):
            raise HTTPException(status_code=404, detail="Scan not found.")
        return {"deleted": True, "id": scan_id}

    @app.get("/api/v1/scans/{scan_id}/events", tags=["scans"], dependencies=[Depends(require_auth)])
    async def scan_events(scan_id: str) -> StreamingResponse:
        rec = storage.get_scan(scan_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="Scan not found.")

        async def _stream():
            idx = 0
            for _ in range(300):
                events = bus.list_from(scan_id, idx)
                for ev in events:
                    idx += 1
                    yield f"data: {json.dumps(ev)}\n\n"
                    if ev["stage"] in {"completed", "failed"}:
                        return
                cur = storage.get_scan(scan_id)
                if cur and cur.status in {"completed", "failed"} and not bus.list_from(scan_id, idx):
                    yield f"data: {json.dumps({'stage': cur.status, 'message': cur.error_message or 'Done'})}\n\n"
                    return
                await asyncio.sleep(0.25)

        return StreamingResponse(_stream(), media_type="text/event-stream")

    @app.get("/api/v1/scans/{scan_id}/sbom", tags=["scans"], dependencies=[Depends(require_auth)])
    def download_sbom(
        scan_id: str,
        format: str = Query(default="cyclonedx-json"),
    ) -> Response:
        rec = storage.get_scan(scan_id)
        if rec is None or rec.status != "completed":
            raise HTTPException(status_code=404, detail="Completed scan not found.")
        scan = ScanResult.model_validate_json(rec.result_json)
        fmt = format.lower()
        name_slug = rec.root_name.replace("/", "_").replace(":", "_")[:60] or scan_id[:8]

        if fmt in {"cyclonedx-json", "cyclonedx", "cdx"}:
            return Response(
                content=emit_cyclonedx(scan, output_format="json", spec_version="1.7"),
                media_type="application/vnd.cyclonedx+json",
                headers={"Content-Disposition": f'attachment; filename="{name_slug}.cdx.json"'},
            )
        if fmt == "cyclonedx-1.6-json":
            return Response(
                content=emit_cyclonedx(scan, output_format="json", spec_version="1.6"),
                media_type="application/vnd.cyclonedx+json",
                headers={"Content-Disposition": f'attachment; filename="{name_slug}-1.6.cdx.json"'},
            )
        if fmt == "cyclonedx-xml":
            return Response(
                content=emit_cyclonedx(scan, output_format="xml", spec_version="1.7"),
                media_type="application/vnd.cyclonedx+xml",
                headers={"Content-Disposition": f'attachment; filename="{name_slug}.cdx.xml"'},
            )
        if fmt == "cyclonedx-1.6-xml":
            return Response(
                content=emit_cyclonedx(scan, output_format="xml", spec_version="1.6"),
                media_type="application/vnd.cyclonedx+xml",
                headers={"Content-Disposition": f'attachment; filename="{name_slug}-1.6.cdx.xml"'},
            )
        if fmt in {"spdx-json", "spdx"}:
            return Response(
                content=emit_spdx(scan, output_format="json"),
                media_type="application/spdx+json",
                headers={"Content-Disposition": f'attachment; filename="{name_slug}.spdx.json"'},
            )
        if fmt in {"spdx-tv", "spdx-tag-value"}:
            return PlainTextResponse(
                content=emit_spdx(scan, output_format="tag-value"),
                headers={"Content-Disposition": f'attachment; filename="{name_slug}.spdx"'},
            )
        if fmt == "vex-json":
            return Response(
                content=emit_cyclonedx_vex(scan, output_format="json", spec_version="1.7"),
                media_type="application/vnd.cyclonedx+json",
                headers={"Content-Disposition": f'attachment; filename="{name_slug}.vex.json"'},
            )
        if fmt == "vex-xml":
            return Response(
                content=emit_cyclonedx_vex(scan, output_format="xml", spec_version="1.7"),
                media_type="application/vnd.cyclonedx+xml",
                headers={"Content-Disposition": f'attachment; filename="{name_slug}.vex.xml"'},
            )
        if fmt == "csv":
            return Response(
                content=emit_csv(scan),
                media_type="text/csv; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{name_slug}.csv"'},
            )
        if fmt == "html":
            return Response(
                content=emit_html(scan),
                media_type="text/html; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{name_slug}.html"'},
            )
        if fmt in {"sarif", "sarif-json"}:
            return Response(
                content=emit_sarif(scan),
                media_type="application/sarif+json",
                headers={"Content-Disposition": f'attachment; filename="{name_slug}.sarif.json"'},
            )
        if fmt in {"disclosure-md", "disclosure"}:
            return Response(
                content=emit_disclosure_markdown(scan),
                media_type="text/markdown; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{name_slug}-disclosure.md"'},
            )
        raise HTTPException(status_code=400, detail=f"Unsupported format: {format}")

    @app.get("/api/v1/scans/{scan_id}/vulnerabilities", tags=["scans"], dependencies=[Depends(require_auth)])
    def get_vulnerabilities(scan_id: str) -> dict[str, Any]:
        rec = storage.get_scan(scan_id)
        if rec is None or rec.status != "completed":
            raise HTTPException(status_code=404, detail="Completed scan not found.")
        scan = ScanResult.model_validate_json(rec.result_json)
        return scan.vulnerabilities.model_dump(mode="json")

    @app.get("/api/v1/scans/{scan_id}/security", tags=["scans"], dependencies=[Depends(require_auth)])
    def get_security_findings(scan_id: str) -> dict[str, Any]:
        rec = storage.get_scan(scan_id)
        if rec is None or rec.status != "completed":
            raise HTTPException(status_code=404, detail="Completed scan not found.")
        scan = ScanResult.model_validate_json(rec.result_json)
        return scan.security.model_dump(mode="json")

    @app.get("/api/v1/scans/{scan_id}/intel", tags=["scans"], dependencies=[Depends(require_auth)])
    def get_repo_intel(scan_id: str) -> dict[str, Any]:
        rec = storage.get_scan(scan_id)
        if rec is None or rec.status != "completed":
            raise HTTPException(status_code=404, detail="Completed scan not found.")
        scan = ScanResult.model_validate_json(rec.result_json)
        return scan.repo_intel.model_dump(mode="json")

    @app.post("/api/v1/scans/{scan_id}/ai-triage", tags=["scans"], dependencies=[Depends(require_auth)])
    def ai_triage_endpoint(scan_id: str, body: AiTriageRequest | None = None) -> dict[str, Any]:
        rec = storage.get_scan(scan_id)
        if rec is None or rec.status != "completed":
            raise HTTPException(status_code=404, detail="Completed scan not found.")
        scan = ScanResult.model_validate_json(rec.result_json)

        provider = settings.ai_provider
        base_url = settings.ai_url
        model = settings.ai_model
        api_key = settings.ai_api_key
        if body is not None:
            if body.provider:
                provider = body.provider.strip()
            if body.model:
                model = body.model.strip()
            if body.base_url:
                cand_url = body.base_url.strip()
                if not settings.allow_local_ai:
                    try:
                        cand_url = validate_public_https_git_url(cand_url, resolve_dns=True)
                    except SecurityValidationError as exc:
                        raise HTTPException(status_code=400, detail=f"Invalid AI base_url: {exc}") from exc
                base_url = cand_url
                api_key = ""  # never forward server AI key to caller-supplied endpoint

        report = run_ai_triage(
            scan,
            provider=provider,
            base_url=base_url,
            model=model,
            api_key=api_key,
        )
        scan.ai_triage = report
        storage.save_scan(
            scan_id=rec.id,
            root_name=rec.root_name,
            root_version=rec.root_version,
            source_type=rec.source_type,
            source_label=rec.source_label,
            duration_ms=rec.duration_ms,
            clone_ms=rec.clone_ms,
            vuln_lookup_ms=rec.vuln_lookup_ms,
            component_count=rec.component_count,
            vuln_count=rec.vuln_count,
            incomplete=rec.incomplete,
            policy_passed=rec.policy_passed,
            status=rec.status,
            result_json=scan.model_dump_json(),
        )
        return report.model_dump(mode="json")

    @app.post("/api/v1/scans/{scan_id}/ai-consensus", tags=["security"], dependencies=[Depends(require_auth)])
    def ai_consensus_endpoint(scan_id: str, body: ConsensusRequest) -> dict[str, Any]:
        rec = storage.get_scan(scan_id)
        if rec is None or rec.status != "completed":
            raise HTTPException(status_code=404, detail="Completed scan not found.")
        scan = ScanResult.model_validate_json(rec.result_json)
        return run_ai_consensus_council(
            scan,
            models=body.models,
            provider=settings.ai_provider,
            base_url=settings.ai_url,
            api_key=settings.ai_api_key,
        ).model_dump(mode="json")

    @app.post("/api/v1/scans/{scan_id}/ai-chat", tags=["security"], dependencies=[Depends(require_auth)])
    def ai_scan_chat_endpoint(scan_id: str, body: ChatRequest) -> dict[str, Any]:
        rec = storage.get_scan(scan_id)
        if rec is None or rec.status != "completed":
            raise HTTPException(status_code=404, detail="Completed scan not found.")
        scan = ScanResult.model_validate_json(rec.result_json)
        chosen_model = (body.model or settings.ai_model).strip()
        return run_grounded_ai_chat(
            context_label=f"scan:{scan.metadata.root_name}",
            dossier=build_scan_dossier(scan),
            messages=body.messages,
            provider=settings.ai_provider,
            base_url=settings.ai_url,
            model=chosen_model,
            api_key=settings.ai_api_key,
        ).model_dump(mode="json")

    @app.post("/api/v1/scans/{scan_id}/ai-patch", tags=["security"], dependencies=[Depends(require_auth)])
    def ai_patch_endpoint(scan_id: str, body: PatchRequest) -> dict[str, Any]:
        rec = storage.get_scan(scan_id)
        if rec is None or rec.status != "completed":
            raise HTTPException(status_code=404, detail="Completed scan not found.")
        scan = ScanResult.model_validate_json(rec.result_json)
        finding = next((f for f in scan.security.findings if f.id == body.finding_id), None)
        if finding is None:
            raise HTTPException(status_code=404, detail="Security finding not found.")
        chosen_model = (body.model or settings.ai_model).strip()
        return draft_finding_patch(
            finding,
            provider=settings.ai_provider,
            base_url=settings.ai_url,
            model=chosen_model,
            api_key=settings.ai_api_key,
        ).model_dump(mode="json")

    @app.post("/api/v1/web-audit/ai-chat", tags=["security"], dependencies=[Depends(require_auth)])
    def ai_web_chat_endpoint(body: WebChatRequest) -> dict[str, Any]:
        dossier = _compact_web_dossier(body.report)
        chosen_model = (body.model or settings.ai_model).strip()
        return run_grounded_ai_chat(
            context_label=f"web-audit:{dossier.get('url') or 'target'}",
            dossier=dossier,
            messages=body.messages,
            provider=settings.ai_provider,
            base_url=settings.ai_url,
            model=chosen_model,
            api_key=settings.ai_api_key,
        ).model_dump(mode="json")

    @app.post("/api/v1/web-audit", tags=["security"], dependencies=[Depends(require_auth)])
    def web_audit_endpoint(body: WebAuditRequest) -> Response:
        target_url = body.url.strip()
        try:
            validate_public_https_git_url(target_url, resolve_dns=True)
            report = run_passive_web_audit(
                target_url,
                validate_url_fn=lambda u: validate_public_https_git_url(u, resolve_dns=True),
                use_browser=body.use_browser,
                deep_inspect=body.deep_inspect,
                check_lib_vulns=body.check_lib_vulns,
            )
            if body.ai_triage:
                ctx = {
                    "grade": report.insights.grade if report.insights else None,
                    "score": report.insights.score if report.insights else None,
                    "tls_protocol": report.tls.protocol if report.tls else None,
                    "tls_days_remaining": report.tls.days_remaining if report.tls else None,
                    "tech_stack": [t.name for t in report.tech_stack],
                    "detected_libs": [f"{lib.name}@{lib.version} (vulns={lib.vuln_count})" for lib in report.detected_libs],
                    "js_bundles_scanned": len(report.js_bundles),
                    "api_endpoints_sample": sorted({ep for b in report.js_bundles for ep in b.api_endpoints})[:15],
                    "console_errors": len(report.console_errors),
                    "console_warnings": len(report.console_warnings),
                    "page_errors": len(report.page_errors),
                    "diagnostics_count": len(report.diagnostics),
                    "broken_assets": [a.url for a in report.asset_checks if not a.ok][:10],
                    "redirect_hops": len(report.redirect_chain),
                    "ttfb_ms": report.transport.ttfb_ms if report.transport else None,
                }
                report.ai_triage = triage_web_findings(
                    report.final_url,
                    report.findings,
                    extra_context=ctx,
                    provider=settings.ai_provider,
                    base_url=settings.ai_url,
                    model=(body.model or settings.ai_model),
                    api_key=settings.ai_api_key,
                )
            rfmt = body.report_format.lower()
            if rfmt == "html":
                return Response(
                    content=emit_web_audit_html(report),
                    media_type="text/html; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="sbomforge-web-audit.html"'},
                )
            if rfmt == "sarif":
                return Response(
                    content=emit_web_audit_sarif(report.final_url, report.findings),
                    media_type="application/sarif+json",
                    headers={"Content-Disposition": 'attachment; filename="sbomforge-web-audit.sarif.json"'},
                )
            return JSONResponse(content=report.model_dump(mode="json"))
        except SecurityValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Web audit failed: {exc}") from exc

    @app.post("/api/v1/full-review", tags=["security"], dependencies=[Depends(require_auth)])
    def full_review_endpoint(body: FullReviewRequest) -> dict[str, Any]:
        target_url = body.url.strip()
        try:
            validate_public_https_git_url(target_url, resolve_dns=True)
            web_report = run_passive_web_audit(
                target_url,
                validate_url_fn=lambda u: validate_public_https_git_url(u, resolve_dns=True),
                use_browser=body.use_browser,
                deep_inspect=True,
                check_lib_vulns=True,
            )
        except SecurityValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Website audit failed: {exc}") from exc

        discovered_repos: list[str] = []
        chosen_repo = (body.repo_url or "").strip() or None
        if body.auto_discover_repo and not chosen_repo:
            if web_report.discovered_repos:
                discovered_repos = discover_github_repos(web_report.discovered_repos)
            if not discovered_repos:
                try:
                    import httpx as _httpx

                    validate_public_https_git_url(web_report.final_url, resolve_dns=True)
                    with _httpx.Client(timeout=8.0, follow_redirects=True) as hcl:
                        r_html = hcl.get(web_report.final_url, headers={"User-Agent": "sbomforge-passive-audit/0.1"})
                        if r_html.status_code < 400:
                            discovered_repos = discover_github_repos([r_html.content[:512_000].decode("utf-8", errors="ignore")])
                except Exception:
                    discovered_repos = []
            if discovered_repos:
                chosen_repo = discovered_repos[0]

        from sbomforge_core.full_review import CodeFindingSummary

        scan_obj: ScanResult | None = None
        repo_summary = None
        repo_error: str | None = None
        code_findings: list[CodeFindingSummary] = []
        if chosen_repo:
            tmp_dir = Path(tempfile.mkdtemp(prefix="sbomforge-review-"))
            try:
                safe_repo_url = validate_public_https_git_url(chosen_repo, resolve_dns=True)
                slug = safe_repo_url.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
                safe_slug = re.sub(r"[^A-Za-z0-9._-]+", "-", slug).strip(".-") or "repo"
                target_dir = tmp_dir / safe_slug
                clone_ms: float | None = None
                if shutil.which("git"):
                    clone_ms = clone_public_repo(safe_repo_url, target_dir, timeout_sec=settings.git_timeout_sec)
                else:
                    clone_ms, _ = download_github_repo_zip(
                        safe_repo_url,
                        target_dir,
                        max_download_bytes=max(settings.max_upload_bytes, 25 * 1024 * 1024),
                        max_uncompressed_bytes=settings.max_uncompressed_bytes,
                        max_files=settings.max_files,
                        max_compression_ratio=settings.max_compression_ratio,
                        timeout_sec=settings.git_timeout_sec,
                    )
                scan_obj = scan_project(
                    target_dir,
                    deep=False,
                    enable_inhouse=True,
                    run_sast=True,
                    check_vulns=body.check_vulns,
                    offline=False,
                    storage=storage if body.check_vulns else None,
                )
                scan_obj.metadata.root_path = safe_repo_url
                scan_id = uuid.uuid4().hex
                vuln_ms = scan_obj.metadata.extra.get("vuln_lookup_ms")
                storage.save_scan(
                    scan_id=scan_id,
                    root_name=scan_obj.metadata.root_name,
                    root_version=scan_obj.metadata.root_version,
                    source_type="git",
                    source_label=safe_repo_url,
                    duration_ms=scan_obj.metadata.duration_ms,
                    clone_ms=clone_ms,
                    vuln_lookup_ms=float(vuln_ms) if isinstance(vuln_ms, (int, float)) else None,
                    component_count=len(scan_obj.components),
                    vuln_count=len(scan_obj.vulnerabilities.findings),
                    incomplete=scan_obj.metadata.incomplete,
                    policy_passed=scan_obj.policy.passed,
                    status="completed",
                    result_json=scan_obj.model_dump_json(),
                )
                repo_summary = summarize_repo_for_review(safe_repo_url, scan_obj, scan_id)
                root_res = target_dir.resolve(strict=False)
                lines_cache: dict[str, list[str]] = {}
                for sf in scan_obj.security.findings[:40]:
                    excerpt = ""
                    rel_f = (sf.file or "").lstrip("/\\")
                    if rel_f and ".." not in Path(rel_f).parts:
                        if rel_f not in lines_cache:
                            cand_p = (root_res / rel_f).resolve(strict=False)
                            try:
                                if cand_p.is_file() and cand_p.is_relative_to(root_res) and cand_p.stat().st_size <= 512 * 1024:
                                    lines_cache[rel_f] = cand_p.read_text(encoding="utf-8", errors="replace").splitlines()
                                else:
                                    lines_cache[rel_f] = []
                            except OSError:
                                lines_cache[rel_f] = []
                        if lines_cache[rel_f]:
                            excerpt = format_code_excerpt(
                                lines_cache[rel_f],
                                sf.line,
                                redact_line=sf.category in {"secret", "leak"},
                            )
                    code_findings.append(
                        CodeFindingSummary(
                            id=sf.id,
                            rule_id=sf.rule_id,
                            category=sf.category,
                            severity=sf.severity.value,
                            title=sf.title,
                            description=sf.description[:320],
                            file=sf.file,
                            line=sf.line,
                            cwe=sf.cwe,
                            owasp=sf.owasp,
                            snippet=sf.snippet[:300],
                            code_excerpt=excerpt,
                            data_flow=sf.data_flow,
                            remediation=sf.remediation[:320],
                            patch_suggestion=sf.patch_suggestion or "",
                            context=sf.context,
                        )
                    )
            except Exception as exc:
                repo_error = f"{type(exc).__name__}: {str(exc)[:180]}"
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)

        action_plan = correlate_web_and_repo(web_report, scan_obj)
        ai_review = None
        if body.run_ai:
            chosen_models = [m for m in body.models if m.strip()]
            if not chosen_models and settings.ai_model:
                chosen_models = [settings.ai_model]
            ai_review = run_cybersecurity_ai_review(
                web_report,
                scan_obj,
                action_plan,
                models=chosen_models,
                provider=settings.ai_provider,
                base_url=settings.ai_url,
                api_key=settings.ai_api_key,
            )

        from datetime import UTC, datetime

        report = FullReviewReport(
            url=web_report.final_url,
            generated_at=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            discovered_github_urls=discovered_repos,
            repo_error=repo_error,
            web_audit=web_report,
            repo_summary=repo_summary,
            action_plan=action_plan,
            code_findings=code_findings,
            ai_review=ai_review,
        )
        enrich_full_review_coverage(report, scan_obj)
        return report.model_dump(mode="json")

    @app.post("/api/v1/full-review/bounty-triage", tags=["security"], dependencies=[Depends(require_auth)])
    def full_review_bounty_triage_endpoint(body: BountyTriageRequest) -> dict[str, Any]:
        try:
            review = FullReviewReport.model_validate(body.review)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid FullReviewReport payload: {exc}") from exc
        if body.models is None:
            chosen_models = [settings.ai_model] if settings.ai_model else []
        else:
            chosen_models = [m.strip() for m in body.models if m.strip()]
        return run_weighted_bounty_triage(
            review,
            models=chosen_models,
            provider=settings.ai_provider,
            base_url=settings.ai_url,
            api_key=settings.ai_api_key,
        ).model_dump(mode="json")

    @app.post("/api/v1/code-audit", tags=["security"], dependencies=[Depends(require_auth)])
    def code_audit_endpoint(body: CodeAuditRequest) -> dict[str, Any]:
        chosen_model = (body.model or settings.ai_model).strip()
        try:
            return run_code_audit(
                body.code,
                filename=body.filename,
                language=body.language,
                run_ai=body.run_ai,
                model=chosen_model,
                provider=settings.ai_provider,
                base_url=settings.ai_url,
                api_key=settings.ai_api_key,
            ).model_dump(mode="json")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/v1/lighthouse/import", tags=["security"], dependencies=[Depends(require_auth)])
    async def lighthouse_import_endpoint(request: Request) -> dict[str, Any]:
        max_bytes = 10 * 1024 * 1024
        ctype = (request.headers.get("content-type") or "").lower()
        raw_bytes: bytes
        if "multipart/form-data" in ctype:
            form = await request.form()
            upload = form.get("file")
            if upload is None or not hasattr(upload, "read"):
                raise HTTPException(status_code=400, detail="Missing 'file' field in multipart upload.")
            raw_bytes = await upload.read()
        else:
            raw_bytes = await request.body()
        if not raw_bytes:
            raise HTTPException(status_code=400, detail="Uploaded Lighthouse JSON is empty.")
        if len(raw_bytes) > max_bytes:
            raise HTTPException(status_code=413, detail="Lighthouse JSON exceeds 10 MB limit.")
        try:
            data = json.loads(raw_bytes.decode("utf-8"))
            return parse_lighthouse_json(data)
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid JSON: {exc.msg}") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/v1/diff", tags=["diff"], dependencies=[Depends(require_auth)])
    async def diff_endpoint(request: Request) -> dict[str, Any]:
        ctype = request.headers.get("content-type", "")
        if "multipart/form-data" in ctype:
            form = await request.form()
            old_f = form.get("old_file")
            new_f = form.get("new_file")
            if not old_f or not new_f or not hasattr(old_f, "read") or not hasattr(new_f, "read"):
                raise HTTPException(status_code=400, detail="Provide 'old_file' and 'new_file' SBOM uploads.")
            old_txt = (await old_f.read()).decode("utf-8", errors="replace")
            new_txt = (await new_f.read()).decode("utf-8", errors="replace")
            diff = diff_sbom_contents(
                old_txt,
                new_txt,
                old_name=getattr(old_f, "filename", "old.json"),
                new_name=getattr(new_f, "filename", "new.json"),
            )
            return diff.model_dump(mode="json")

        body = DiffByIdRequest.model_validate(await request.json())
        old_rec = storage.get_scan(body.old_scan_id)
        new_rec = storage.get_scan(body.new_scan_id)
        if old_rec is None or new_rec is None or old_rec.status != "completed" or new_rec.status != "completed":
            raise HTTPException(status_code=404, detail="One or both scan IDs were not found or not completed.")
        diff = diff_scan_results(json.loads(old_rec.result_json), json.loads(new_rec.result_json))
        return diff.model_dump(mode="json")

    return app


# Module-level app for `uvicorn sbomforge_api.main:app`
app = create_app()
